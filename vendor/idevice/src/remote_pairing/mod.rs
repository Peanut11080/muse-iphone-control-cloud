//! Remote Pairing

use crate::IdeviceError;
use base64::Engine as _;
use errors::RemotePairingError;

use chacha20poly1305::{
    ChaCha20Poly1305, Key, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use ed25519_dalek::{Signature, Signer as _, VerifyingKey};
use hkdf::Hkdf;
use idevice_srp::{client::SrpClient, groups::G_3072};
use plist_macro::plist;
use plist_macro::{PlistConvertible, PlistExt};
use rand::Rng as _;
use serde::Serialize;
use sha2::Sha512;
use tracing::{debug, warn};
use x25519_dalek::{EphemeralSecret, PublicKey as X25519PublicKey};

pub mod errors;
mod lockdown;
mod opack;
mod peer_device;
mod responder;
mod rp_pairing_file;
mod socket;
pub mod tls_psk;
mod tlv;
pub mod tunnel;

// export
pub use lockdown::RemotePairingLockdownService;
pub use peer_device::{PeerDevice, compute_auth_tag};
pub use responder::{PAIRABLE_HOST_SERVICE_TYPE, PairableHost, PairableHostInfo};
pub use rp_pairing_file::RpPairingFile;
pub use socket::{RpPairingSocket, RpPairingSocketProvider};
#[cfg(feature = "openssl")]
pub use tunnel::connect_tls_psk_tunnel;
pub use tunnel::{
    CdTunnel, TunnelInfo, connect_tls_psk_tunnel_native, connect_tls_psk_tunnel_native_with_mtu,
};

/// Constant-time byte-slice equality (returns `false` immediately only when lengths differ).
pub(super) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    std::hint::black_box(diff) == 0
}

const RPPAIRING_MAGIC: &[u8] = b"RPPairing";
const WIRE_PROTOCOL_VERSION: u8 = 19;

pub struct RemotePairingClient<R: RpPairingSocketProvider> {
    inner: R,
    sequence_number: usize,
    encrypted_sequence_number: u64,
    sending_host: String,

    /// The shared secret from X25519 (pair-verify) or SRP (initial pairing).
    /// Used as PSK for the TLS tunnel and to derive per-message encryption keys.
    encryption_key: Vec<u8>,

    client_cipher: ChaCha20Poly1305,
    server_cipher: ChaCha20Poly1305,

    paired_peer_device: Option<PeerDevice>,
}

/// Peer identity learned (or confirmed) by a successful Pair-Verify.
/// See [`RemotePairingClient::validate_pairing_tofu`].
#[derive(Debug, Clone)]
pub struct TofuPeerIdentity {
    pub peer_identifier: String,
    /// The peer's long-term Ed25519 key, when pinned beforehand or carried
    /// in the M2 envelope; `None` when the envelope did not include it.
    pub peer_public_key: Option<VerifyingKey>,
    /// Whether the M2 signature was verified against `peer_public_key`.
    pub signature_verified: bool,
}

impl<R: RpPairingSocketProvider> RemotePairingClient<R> {
    pub fn new(inner: R, sending_host: &str) -> Self {
        // Initial ciphers are placeholders; they will be re-derived from
        // the actual encryption_key once pair-verify or pairing completes.
        let initial_key = vec![0u8; 32];
        let (client_cipher, server_cipher) = Self::derive_main_ciphers(&initial_key);

        Self {
            inner,
            sequence_number: 0,
            encrypted_sequence_number: 0,
            sending_host: sending_host.to_string(),
            encryption_key: initial_key,
            client_cipher,
            server_cipher,
            paired_peer_device: None,
        }
    }

    fn derive_main_ciphers(key: &[u8]) -> (ChaCha20Poly1305, ChaCha20Poly1305) {
        let hk = Hkdf::<sha2::Sha512>::new(None, key);
        let mut okm = [0u8; 32];
        hk.expand(b"ClientEncrypt-main", &mut okm).unwrap();
        let client_cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&okm));

        let hk = Hkdf::<sha2::Sha512>::new(None, key);
        let mut okm = [0u8; 32];
        hk.expand(b"ServerEncrypt-main", &mut okm).unwrap();
        let server_cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&okm));

        (client_cipher, server_cipher)
    }

    /// Returns the encryption key established during pairing.
    /// This is used as TLS-PSK for tunnel connections.
    pub fn encryption_key(&self) -> &[u8] {
        &self.encryption_key
    }

    /// Performs the RPPairing handshake and authenticates the session.
    ///
    /// - When `pairing_file` already pins both `peer_public_key` and
    ///   `peer_identifier`, this runs `handshake(true)` followed by mutual-auth
    ///   [`Self::validate_pairing`]. It **never** automatically falls back to
    ///   [`Self::pair`] when verification fails (including `PairVerifyFailed`
    ///   from a peer `ErrorResponse`), because an active attacker could trigger
    ///   `ErrorResponse` + `awaitingUserConsent` (`000000`) to replace the
    ///   pinned identity. Callers that intentionally want to re-pair must opt
    ///   in explicitly.
    /// - When `pairing_file` has neither `peer_public_key` nor `peer_identifier`
    ///   set (a fresh or legacy unpinned pairing file), this sends
    ///   `handshake(false)` and runs [`Self::pair`] (TOFU initial pairing or
    ///   legacy migration).
    /// - When only one of `peer_public_key` or `peer_identifier` is set, the
    ///   file is rejected with [`IdeviceError::DeviceIdentityVerification`].
    ///
    /// Both halves work against either of the services tvOS advertises. A
    /// successful return does not mean the connection can carry a tunnel, though:
    /// only `_remotepairing._tcp` serves [`Self::create_tcp_listener`], so on tvOS
    /// pairing and tunnel creation are worth keeping as separate connections.
    pub async fn connect<Fut>(
        &mut self,
        pairing_file: &mut RpPairingFile,
        pin_callback: impl Fn() -> Fut,
    ) -> Result<(), IdeviceError>
    where
        Fut: std::future::Future<Output = String>,
    {
        match (
            pairing_file.peer_public_key.is_some(),
            pairing_file.peer_identifier.is_some(),
        ) {
            (false, false) => {
                // Fresh (or legacy unpinned) pairing file: request direct pair-setup
                // without asking the peer to expect pair-verify first.
                self.handshake(false).await?;
                self.pair(pairing_file, pin_callback).await
            }
            (true, true) => {
                // Pinned pairing file: authenticate mutually via Pair-Verify only.
                // Never auto-fallback to Pair-Setup on PairVerifyFailed; callers must
                // opt in explicitly to re-pairing.
                self.handshake(true).await?;
                self.validate_pairing(pairing_file).await
            }
            (true, false) | (false, true) => {
                warn!("RpPairingFile has partial peer identity pin; refusing to connect");
                Err(IdeviceError::DeviceIdentityVerification)
            }
        }
    }

    /// Returns peer device info captured during this client's successful `pair()` flow.
    pub fn paired_peer_device(&self) -> Result<&PeerDevice, IdeviceError> {
        self.paired_peer_device
            .as_ref()
            .ok_or(IdeviceError::UnexpectedResponse(
                "paired peer device info is only available after a successful pair() call".into(),
            ))
    }

    /// Mutually authenticates a previously paired device via HAP Pair-Verify.
    ///
    /// Requires both `peer_public_key` and `peer_identifier` to be pinned on
    /// `pairing_file`; legacy unpinned or partially pinned files are rejected
    /// with [`IdeviceError::DeviceIdentityVerification`].
    pub async fn validate_pairing(
        &mut self,
        pairing_file: &mut RpPairingFile,
    ) -> Result<(), IdeviceError> {
        self.validate_pairing_inner(pairing_file, false).await.map(|_| ())
    }

    /// TOFU variant for migrating a legacy pairing file (e.g. an `.rppair`
    /// written by another tool) that carries `alt_irk` but no pinned peer
    /// identity. Runs the same Pair-Verify exchange; the peer identifier is
    /// learned from the decrypted M2 envelope and, when the envelope also
    /// carries the peer's long-term Ed25519 `PublicKey`, the M2 signature is
    /// verified against it before M3 is sent. Real-device M2 envelopes
    /// observed so far contain only `Identifier` + `Signature`, in which case
    /// `signature_verified` is false and trust rests on the device accepting
    /// our M3 in M4 (it only does so for a host identity in its pair record)
    /// plus the caller pinning the learned identifier for later contacts.
    /// A previously pinned `peer_identifier` is still enforced.
    pub async fn validate_pairing_tofu(
        &mut self,
        pairing_file: &mut RpPairingFile,
    ) -> Result<TofuPeerIdentity, IdeviceError> {
        self.validate_pairing_inner(pairing_file, true).await
    }

    async fn validate_pairing_inner(
        &mut self,
        pairing_file: &mut RpPairingFile,
        tofu: bool,
    ) -> Result<TofuPeerIdentity, IdeviceError> {
        // Fully unpinned + strict: still run the verifyManualPairing prelude
        // (the device was told attemptPairVerify in the handshake and will
        // not answer setupManualPairing until this phase ends), but never
        // trust the response: end the phase with pairVerifyFailed and
        // reject, so the caller enters user-consent Pair-Setup. Half-pinned
        // files keep the immediate rejection below.
        let mut unpinned_prelude = false;
        let (expected_peer_key, expected_peer_id) = match (
            pairing_file.peer_public_key,
            pairing_file.peer_identifier.as_deref(),
        ) {
            (Some(pk), Some(id)) => (Some(pk), Some(id.to_owned())),
            (None, id) if tofu => (None, id.map(str::to_owned)),
            (None, None) => {
                unpinned_prelude = true;
                (None, None)
            }
            _ => {
                warn!("RpPairingFile missing pinned peer_public_key or peer_identifier");
                return Err(IdeviceError::DeviceIdentityVerification);
            }
        };

        let x_private_key = EphemeralSecret::random_from_rng(&mut rand::rng());
        let x_public_key = X25519PublicKey::from(&x_private_key);

        let pairing_data = tlv::serialize_tlv8(&[
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::State,
                data: vec![0x01],
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::PublicKey,
                data: x_public_key.to_bytes().to_vec(),
            },
        ]);
        let pairing_data = R::serialize_bytes(&pairing_data);
        self.send_pairing_data(plist!({
            "data": pairing_data,
            "kind": "verifyManualPairing",
            "startNewSession": true
        }))
        .await?;
        eprintln!("pair-verify: verifyManualPairing sent, waiting response");
        debug!("Waiting for response from verifyManualPairing");

        let pairing_data = self.receive_pairing_data().await?;
        eprintln!("pair-verify: verifyManualPairing response received");

        let data = match R::deserialize_bytes(pairing_data) {
            Some(d) => d,
            None => {
                return Err(IdeviceError::UnexpectedResponse(
                    "failed to deserialize pair-verify response bytes".into(),
                ));
            }
        };

        let data = tlv::deserialize_tlv8(&data)?;

        if data
            .iter()
            .any(|x| x.tlv_type == tlv::PairingDataComponentType::ErrorResponse)
        {
            eprintln!("pair-verify: peer returned ErrorResponse, sending pairVerifyFailed");
            self.send_pair_verified_failed().await?;
            return Err(RemotePairingError::PairVerifyFailed.into());
        }

        if unpinned_prelude {
            // Only a well-formed M2 (single State == 0x02) ends the prelude
            // as "answered but unverifiable"; anything else is a protocol
            // failure and rejects without the clean phase ending.
            tlv::expect_single_state(&data, 0x02).map_err(|e| {
                warn!("Pair-Verify prelude response State missing, duplicated, or not 0x02");
                IdeviceError::from(e)
            })?;
            // Peer answered M2 but we have no pinned identity to verify it
            // against. End the phase cleanly and reject; never learn trust
            // from this exchange (that would be TOFU).
            eprintln!("pair-verify: unpinned prelude got M2, ending phase, rejecting");
            self.send_pair_verified_failed().await?;
            return Err(IdeviceError::DeviceIdentityVerification);
        }

        // Outer TLV must be exactly Pair-Verify M2 (single State == 0x02).
        tlv::expect_single_state(&data, 0x02).map_err(|e| {
            warn!("Pair-Verify M2 outer TLV State missing, duplicated, or not 0x02");
            IdeviceError::from(e)
        })?;

        let peer_pub_bytes: [u8; 32] =
            tlv::collect_component_data(&data, tlv::PairingDataComponentType::PublicKey)
                .try_into()
                .map_err(|v: Vec<u8>| {
                    warn!("Device X25519 public key isn't 32 bytes (got {})", v.len());
                    IdeviceError::DeviceIdentityVerification
                })?;
        let device_public_key = x25519_dalek::PublicKey::from(peer_pub_bytes);
        let shared_secret = x_private_key.diffie_hellman(&device_public_key);
        if !shared_secret.was_contributory() {
            warn!("Pair-Verify X25519 shared secret is non-contributory");
            return Err(IdeviceError::DeviceIdentityVerification);
        }

        // Derive encryption key with HKDF-SHA512
        let hk =
            Hkdf::<sha2::Sha512>::new(Some(b"Pair-Verify-Encrypt-Salt"), shared_secret.as_bytes());

        let mut okm = [0u8; 32];
        hk.expand(b"Pair-Verify-Encrypt-Info", &mut okm)
            .map_err(|_| IdeviceError::DeviceIdentityVerification)?;

        // ChaCha20Poly1305 AEAD cipher
        let cipher = ChaCha20Poly1305::new(chacha20poly1305::Key::from_slice(&okm));

        // Mutual authentication: decrypt and verify the device's M2 identity proof
        // BEFORE sending our M3 signature or trusting `shared_secret`.
        let m2_encrypted =
            tlv::collect_component_data(&data, tlv::PairingDataComponentType::EncryptedData);
        if m2_encrypted.is_empty() {
            warn!("Pair-Verify M2 missing EncryptedData");
            return Err(IdeviceError::DeviceIdentityVerification);
        }
        let m2_plaintext = cipher
            .decrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                Payload {
                    msg: &m2_encrypted,
                    aad: &[],
                },
            )
            .map_err(|e| {
                warn!("Pair-Verify M2 decryption failed: {e:?}");
                IdeviceError::DeviceIdentityVerification
            })?;
        let m2_inner = tlv::deserialize_tlv8(&m2_plaintext).map_err(|e| {
            warn!("Pair-Verify M2 inner TLV malformed: {e:?}");
            IdeviceError::DeviceIdentityVerification
        })?;
        let m2_peer_id =
            tlv::collect_component_data(&m2_inner, tlv::PairingDataComponentType::Identifier);
        if m2_peer_id.is_empty() {
            warn!("Pair-Verify M2 missing peer identifier");
            return Err(IdeviceError::DeviceIdentityVerification);
        }
        if let Some(expected) = &expected_peer_id {
            if !ct_eq(&m2_peer_id, expected.as_bytes()) {
                warn!("Pair-Verify M2 peer identifier mismatch");
                return Err(IdeviceError::DeviceIdentityVerification);
            }
        }
        let m2_sig_bytes =
            tlv::collect_component_data(&m2_inner, tlv::PairingDataComponentType::Signature);
        let m2_sig = Signature::from_slice(&m2_sig_bytes).map_err(|_| {
            warn!("Pair-Verify M2 missing or invalid 64-byte signature");
            IdeviceError::DeviceIdentityVerification
        })?;
        // TOFU migration: some envelopes may carry the peer's long-term
        // Ed25519 public key; when present it must verify the M2 signature
        // (and match the pin, if any) before we trust or learn it.
        let m2_peer_key_bytes =
            tlv::collect_component_data(&m2_inner, tlv::PairingDataComponentType::PublicKey);
        let learned_peer_key = if m2_peer_key_bytes.is_empty() {
            None
        } else {
            let arr: [u8; 32] = m2_peer_key_bytes.as_slice().try_into().map_err(|_| {
                warn!(
                    "Pair-Verify M2 peer public key isn't 32 bytes (got {})",
                    m2_peer_key_bytes.len()
                );
                IdeviceError::DeviceIdentityVerification
            })?;
            Some(VerifyingKey::from_bytes(&arr).map_err(|_| {
                warn!("Pair-Verify M2 peer public key is not a valid Ed25519 key");
                IdeviceError::DeviceIdentityVerification
            })?)
        };
        if let (Some(expected), Some(learned)) = (expected_peer_key, learned_peer_key) {
            if expected != learned {
                warn!("Pair-Verify M2 peer public key does not match pinned key");
                return Err(IdeviceError::DeviceIdentityVerification);
            }
        }
        let verify_key = expected_peer_key.or(learned_peer_key);
        let signature_verified = match verify_key {
            Some(key) => {
                let mut device_signbuf = Vec::with_capacity(32 + m2_peer_id.len() + 32);
                device_signbuf.extend_from_slice(device_public_key.as_bytes());
                device_signbuf.extend_from_slice(&m2_peer_id);
                device_signbuf.extend_from_slice(x_public_key.as_bytes());
                // verify_strict: reject small-order/weak keys and
                // non-canonical signatures; a pinned Apple LTPK is a normal
                // prime-order key and is unaffected.
                key.verify_strict(&device_signbuf, &m2_sig).map_err(|_| {
                    warn!("Pair-Verify M2 Ed25519 signature verification failed");
                    IdeviceError::DeviceIdentityVerification
                })?;
                true
            }
            None => false,
        };
        let learned_peer_id = String::from_utf8(m2_peer_id.clone()).map_err(|_| {
            warn!("Pair-Verify M2 peer identifier is not UTF-8");
            IdeviceError::DeviceIdentityVerification
        })?;

        let ed25519_signing_key = &mut pairing_file.e_private_key;

        let mut signbuf = Vec::with_capacity(32 + pairing_file.identifier.len() + 32);
        signbuf.extend_from_slice(x_public_key.as_bytes()); // 32 bytes
        signbuf.extend_from_slice(pairing_file.identifier.as_bytes()); // variable
        signbuf.extend_from_slice(device_public_key.as_bytes()); // 32 bytes

        let signature: Signature = ed25519_signing_key.sign(&signbuf);

        let plaintext = vec![
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::Identifier,
                data: pairing_file.identifier.as_bytes().to_vec(),
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::Signature,
                data: signature.to_bytes().to_vec(),
            },
        ];
        let plaintext = tlv::serialize_tlv8(&plaintext);
        let nonce = Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg03"); // 12-byte nonce
        let ciphertext = cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &plaintext,
                    aad: &[],
                },
            )
            .map_err(RemotePairingError::ChachaEncryption)?;

        let msg = vec![
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::State,
                data: [0x03].to_vec(),
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::EncryptedData,
                data: ciphertext,
            },
        ];

        debug!("Waiting for signbuf response");
        self.send_pairing_data(plist! ({
            "data": R::serialize_bytes(&tlv::serialize_tlv8(&msg)),
            "kind": "verifyManualPairing",
            "startNewSession": false
        }))
        .await?;
        let res = self.receive_pairing_data().await?;

        let data = match R::deserialize_bytes(res) {
            Some(d) => d,
            None => {
                return Err(IdeviceError::UnexpectedResponse(
                    "failed to deserialize pair-verify signature response bytes".into(),
                ));
            }
        };
        let data = tlv::deserialize_tlv8(&data)?;
        debug!("Verify TLV: {data:#?}");

        // Check if the device responded with an error (e.g. pairing forgotten on device)
        if data
            .iter()
            .any(|x| x.tlv_type == tlv::PairingDataComponentType::ErrorResponse)
        {
            debug!("Verification failed in M4, device reported an error.");
            self.send_pair_verified_failed().await?;
            return Err(RemotePairingError::PairVerifyFailed.into());
        }

        // Outer TLV must be exactly Pair-Verify M4 (single State == 0x04)
        // before the shared secret is committed below.
        tlv::expect_single_state(&data, 0x04).map_err(|e| {
            warn!("Pair-Verify M4 outer TLV State missing, duplicated, or not 0x04");
            IdeviceError::from(e)
        })?;

        // Only commit the shared secret and derive main encryption ciphers after
        // BOTH M2 (device identity) and M4 (host acceptance) succeed.
        self.encryption_key = shared_secret.as_bytes().to_vec();
        let (cc, sc) = Self::derive_main_ciphers(&self.encryption_key);
        self.client_cipher = cc;
        self.server_cipher = sc;

        Ok(TofuPeerIdentity {
            peer_identifier: learned_peer_id,
            peer_public_key: verify_key,
            signature_verified,
        })
    }

    pub async fn send_pair_verified_failed(&mut self) -> Result<(), IdeviceError> {
        self.inner
            .send_plain(
                plist!({
                    "event": {
                        "_0": {
                            "pairVerifyFailed": {}
                        }
                    }
                }),
                self.sequence_number,
            )
            .await?;
        self.sequence_number += 1;
        Ok(())
    }

    pub async fn attempt_pair_verify(&mut self) -> Result<plist::Value, IdeviceError> {
        self.handshake(true).await
    }

    pub async fn handshake(
        &mut self,
        attempt_pair_verify: bool,
    ) -> Result<plist::Value, IdeviceError> {
        debug!("Sending handshake (attemptPairVerify={attempt_pair_verify})");
        self.inner
            .send_plain(
                plist!({
                    "request": {
                        "_0": {
                            "handshake": {
                                "_0": {
                                    "hostOptions": {
                                        "attemptPairVerify": attempt_pair_verify
                                    },
                                    "wireProtocolVersion": plist::Value::Integer(WIRE_PROTOCOL_VERSION.into()),
                                }
                            }
                        }
                    }
                }),
                self.sequence_number,
            )
            .await?;
        self.sequence_number += 1;

        debug!("Waiting for attemptPairVerify response");
        let response = self.inner.recv_plain().await?;

        let response = response
            .as_dictionary()
            .and_then(|x| x.get("response"))
            .and_then(|x| x.as_dictionary())
            .and_then(|x| x.get("_1"))
            .and_then(|x| x.as_dictionary())
            .and_then(|x| x.get("handshake"))
            .and_then(|x| x.as_dictionary())
            .and_then(|x| x.get("_0"));

        match response {
            Some(v) => Ok(v.to_owned()),
            None => Err(IdeviceError::UnexpectedResponse(
                "missing handshake response in attemptPairVerify".into(),
            )),
        }
    }

    pub async fn pair<Fut>(
        &mut self,
        pairing_file: &mut RpPairingFile,
        pin_callback: impl Fn() -> Fut,
    ) -> Result<(), IdeviceError>
    where
        Fut: std::future::Future<Output = String>,
    {
        let (salt, public_key, pin) = self.request_pair_consent(pin_callback).await?;
        let key = self.init_srp_context(&salt, &public_key, &pin).await?;

        // Mutate a clone so any failure during M5/M6 leaves the caller's
        // RpPairingFile (host keys and any existing pinned identity) untouched.
        let mut candidate = pairing_file.clone();
        let tlv = self.save_pair_record_on_peer(&mut candidate, &key).await?;
        let verified = peer_device::verify_pair_setup_peer_identity(
            &tlv,
            &key,
            b"Pair-Setup-Accessory-Sign-Salt",
            b"Pair-Setup-Accessory-Sign-Info",
        )?;

        candidate.alt_irk = Some(verified.peer_device.alt_irk.clone());
        candidate.peer_public_key = Some(verified.peer_public_key);
        candidate.peer_identifier = Some(verified.peer_identifier);

        self.encryption_key = key;
        let (cc, sc) = Self::derive_main_ciphers(&self.encryption_key);
        self.client_cipher = cc;
        self.server_cipher = sc;
        *pairing_file = candidate;
        self.paired_peer_device = Some(verified.peer_device);

        Ok(())
    }

    /// Returns salt and public key and pin
    async fn request_pair_consent<Fut>(
        &mut self,
        pin_callback: impl Fn() -> Fut,
    ) -> Result<(Vec<u8>, Vec<u8>, String), IdeviceError>
    where
        Fut: std::future::Future<Output = String>,
    {
        let tlv = tlv::serialize_tlv8(&[
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::Method,
                data: vec![0x00],
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::State,
                data: vec![0x01],
            },
        ]);
        let tlv = R::serialize_bytes(&tlv);
        self.send_pairing_data(plist!({
            "data": tlv,
            "kind": "setupManualPairing",
            "sendingHost": &self.sending_host,
            "startNewSession": true
        }))
        .await?;
        eprintln!("pair-setup: setupManualPairing sent, waiting first event");
        let response = self.inner.recv_plain().await?;
        eprintln!("pair-setup: first event received");
        let response = match response
            .get_by("event")
            .and_then(|x| x.get_by("_0"))
            .and_then(|x| x.as_dictionary())
        {
            Some(r) => r,
            None => {
                return Err(IdeviceError::UnexpectedResponse(
                    "missing event._0 in pair consent response".into(),
                ));
            }
        };

        let mut pin = None;

        let pairing_data = match if let Some(err) = response.get("pairingRejectedWithError") {
            let context = err
                .get_by("wrappedError")
                .and_then(|x| x.get_by("userInfo"))
                .and_then(|x| x.get_by("NSLocalizedDescription"))
                .and_then(|x| x.as_string())
                .map(|x| x.to_string());
            return Err(RemotePairingError::PairingRejected(context.unwrap_or_default()).into());
        } else if response.get("awaitingUserConsent").is_some() {
            eprintln!("pair-setup: awaitingUserConsent, waiting pairing data");
            pin = Some("000000".to_string());
            Some(self.receive_pairing_data().await?)
        } else {
            // On Apple TV, we can get the pin now
            response
                .get_by("pairingData")
                .and_then(|x| x.get_by("_0"))
                .and_then(|x| x.get_by("data"))
                .map(|x| x.to_owned())
        } {
            Some(p) => p,
            None => {
                return Err(IdeviceError::UnexpectedResponse(
                    "missing pairing data in pair consent response".into(),
                ));
            }
        };

        let tlv = tlv::deserialize_tlv8(&match R::deserialize_bytes(pairing_data) {
            Some(t) => t,
            None => {
                return Err(IdeviceError::UnexpectedResponse(
                    "failed to deserialize pairing data bytes in pair consent".into(),
                ));
            }
        })?;
        debug!("Received pairingData response: {tlv:#?}");

        let mut salt = Vec::new();
        let mut public_key = Vec::new();
        for t in tlv {
            match t.tlv_type {
                tlv::PairingDataComponentType::Salt => {
                    salt = t.data;
                }
                tlv::PairingDataComponentType::PublicKey => {
                    public_key.extend(t.data);
                }
                tlv::PairingDataComponentType::ErrorResponse => {
                    warn!("Pairing data contained error response");
                    return Err(IdeviceError::UnexpectedResponse(
                        "pairing data contained error response during pair consent".into(),
                    ));
                }
                _ => {
                    continue;
                }
            }
        }

        let pin = match pin {
            Some(p) => p,
            None => pin_callback().await,
        };

        if salt.is_empty() || public_key.is_empty() {
            warn!("Pairing data did not contain salt or public key");
            return Err(IdeviceError::UnexpectedResponse(
                "pairing data missing salt or public key".into(),
            ));
        }

        Ok((salt, public_key, pin))
    }

    /// Returns the encryption key
    async fn init_srp_context(
        &mut self,
        salt: &[u8],
        public_key: &[u8],
        pin: &str,
    ) -> Result<Vec<u8>, IdeviceError> {
        let client = SrpClient::<Sha512>::new(
            &G_3072, // PRIME_3072 + generator
        );

        let mut a_private = [0u8; 32];
        rand::rng().fill_bytes(&mut a_private);

        let a_public = client.compute_public_ephemeral(&a_private);

        let verifier = match client.process_reply(
            &a_private,
            "Pair-Setup".as_bytes(),
            &pin.as_bytes()[..6],
            salt,
            public_key,
            false,
        ) {
            Ok(v) => v,
            Err(e) => {
                warn!("SRP verifier creation failed: {e:?}");
                return Err(RemotePairingError::SrpAuthFailed.into());
            }
        };

        let client_proof = verifier.proof();

        let tlv = tlv::serialize_tlv8(&[
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::State,
                data: vec![0x03],
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::PublicKey,
                data: a_public[..254].to_vec(),
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::PublicKey,
                data: a_public[254..].to_vec(),
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::Proof,
                data: client_proof.to_vec(),
            },
        ]);
        let tlv = R::serialize_bytes(&tlv);

        self.send_pairing_data(plist!({
            "data": tlv,
            "kind": "setupManualPairing",
            "sendingHost": &self.sending_host,
            "startNewSession": false,

        }))
        .await?;

        let response = self.receive_pairing_data().await?;
        let response = tlv::deserialize_tlv8(&match R::deserialize_bytes(response.to_owned()) {
            Some(r) => r,
            None => {
                return Err(IdeviceError::UnexpectedResponse(
                    "failed to deserialize SRP proof response bytes".into(),
                ));
            }
        })?;

        debug!("Proof response: {response:#?}");

        // Outer TLV must be exactly Pair-Setup M4 (single State == 0x04)
        // before the SRP server proof is trusted.
        tlv::expect_single_state(&response, 0x04).map_err(|e| {
            warn!("Pair-Setup M4 outer TLV State missing, duplicated, or not 0x04");
            IdeviceError::from(e)
        })?;

        let proof = match response
            .iter()
            .find(|x| x.tlv_type == tlv::PairingDataComponentType::Proof)
        {
            Some(p) => &p.data,
            None => {
                warn!("Proof response did not contain server proof");
                return Err(IdeviceError::UnexpectedResponse(
                    "missing server proof in SRP response".into(),
                ));
            }
        };

        match verifier.verify_server(proof) {
            Ok(_) => Ok(verifier.key().to_vec()),
            Err(e) => {
                warn!("Server auth failed: {e:?}");
                Err(RemotePairingError::SrpAuthFailed.into())
            }
        }
    }

    async fn save_pair_record_on_peer(
        &mut self,
        pairing_file: &mut RpPairingFile,
        encryption_key: &[u8],
    ) -> Result<Vec<tlv::TLV8Entry>, IdeviceError> {
        let salt = b"Pair-Setup-Encrypt-Salt";
        let info = b"Pair-Setup-Encrypt-Info";

        let hk = Hkdf::<Sha512>::new(Some(salt), encryption_key);
        let mut setup_encryption_key = [0u8; 32];
        hk.expand(info, &mut setup_encryption_key)
            .expect("HKDF expand failed");

        pairing_file.recreate_signing_keys();

        let hk = Hkdf::<Sha512>::new(Some(b"Pair-Setup-Controller-Sign-Salt"), encryption_key);

        let mut signbuf = Vec::with_capacity(32 + pairing_file.identifier.len() + 32);

        let mut hkdf_out = [0u8; 32];
        hk.expand(b"Pair-Setup-Controller-Sign-Info", &mut hkdf_out)
            .expect("HKDF expand failed");

        signbuf.extend_from_slice(&hkdf_out);

        signbuf.extend_from_slice(pairing_file.identifier.as_bytes());
        signbuf.extend_from_slice(pairing_file.e_public_key.as_bytes());

        let signature = pairing_file.e_private_key.sign(&signbuf);

        let device_info = crate::plist!({
            "altIRK": b"\xe9\xe8-\xc0jIykVoT\x00\x19\xb1\xc7{".to_vec(),
            "btAddr": "11:22:33:44:55:66",
            "mac": b"\x11\x22\x33\x44\x55\x66".to_vec(),
            "remotepairing_serial_number": "AAAAAAAAAAAA",
            "accountID": pairing_file.identifier.as_str(),
            "model": "computer-model",
            "name": self.sending_host.as_str()
        });
        let device_info = opack::plist_to_opack(&device_info);

        let tlv = tlv::serialize_tlv8(&[
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::Identifier,
                data: pairing_file.identifier.as_bytes().to_vec(),
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::PublicKey,
                data: pairing_file.e_public_key.to_bytes().to_vec(),
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::Signature,
                data: signature.to_bytes().to_vec(),
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::Info,
                data: device_info,
            },
        ]);

        let key = Key::from_slice(&setup_encryption_key); // 32 bytes
        let cipher = ChaCha20Poly1305::new(key);

        let nonce = Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg05"); // 12 bytes

        let plaintext = &tlv;

        let ciphertext = match cipher.encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: b"",
            },
        ) {
            Ok(c) => c,
            Err(e) => {
                warn!("Chacha encryption failed: {e:?}");
                return Err(RemotePairingError::ChachaEncryption(e).into());
            }
        };
        debug!("ciphertext len: {}", ciphertext.len());

        let mut m5_entries: Vec<tlv::TLV8Entry> = ciphertext
            .chunks(255)
            .map(|chunk| tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::EncryptedData,
                data: chunk.to_vec(),
            })
            .collect();
        m5_entries.push(tlv::TLV8Entry {
            tlv_type: tlv::PairingDataComponentType::State,
            data: vec![0x05],
        });
        let tlv = tlv::serialize_tlv8(&m5_entries);
        let tlv = R::serialize_bytes(&tlv);

        debug!("Sending encrypted data");
        self.send_pairing_data(plist!({
            "data": tlv,
            "kind": "setupManualPairing",
            "sendingHost": &self.sending_host,
            "startNewSession": false,
        }))
        .await?;

        debug!("Waiting for encrypted data");
        let response = match R::deserialize_bytes(self.receive_pairing_data().await?) {
            Some(r) => r,
            None => {
                warn!("Pairing data response was not deserializable");
                return Err(IdeviceError::UnexpectedResponse(
                    "failed to deserialize pair record response bytes".into(),
                ));
            }
        };

        let tlv = tlv::deserialize_tlv8(&response)?;

        if tlv::contains_component(&tlv, tlv::PairingDataComponentType::ErrorResponse) {
            warn!("TLV contained error response");
            return Err(IdeviceError::UnexpectedResponse(
                "TLV error response in pair record save".into(),
            ));
        }

        // Outer TLV must be exactly Pair-Setup M6 (single State == 0x06)
        // before its EncryptedData is decrypted and trusted.
        tlv::expect_single_state(&tlv, 0x06).map_err(|e| {
            warn!("Pair-Setup M6 outer TLV State missing, duplicated, or not 0x06");
            IdeviceError::from(e)
        })?;

        let mut encrypted_data = Vec::new();
        for t in tlv {
            match t.tlv_type {
                tlv::PairingDataComponentType::EncryptedData => encrypted_data.extend(t.data),
                tlv::PairingDataComponentType::ErrorResponse => {
                    warn!("TLV contained error response");
                    return Err(IdeviceError::UnexpectedResponse(
                        "TLV error response in pair record save".into(),
                    ));
                }
                _ => {}
            }
        }

        let nonce = Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg06");

        let plaintext = cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &encrypted_data,
                    aad: b"",
                },
            )
            .map_err(RemotePairingError::ChachaEncryption)?;

        let tlv = tlv::deserialize_tlv8(&plaintext)?;

        debug!("Decrypted plaintext TLV: {tlv:?}");
        Ok(tlv)
    }

    /// Send an encrypted request and receive an encrypted response.
    /// Used for post-pairing RPCs like creating tunnel listeners.
    pub async fn send_receive_encrypted_request(
        &mut self,
        request: plist::Value,
    ) -> Result<plist::Value, IdeviceError> {
        let plaintext = serde_json::to_vec(
            &plist::to_value(&request).map_err(|e| IdeviceError::InternalError(e.to_string()))?,
        )
        .map_err(|e| IdeviceError::InternalError(e.to_string()))?;

        // Build nonce: 8-byte LE sequence number + 4 zero bytes
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes[..8].copy_from_slice(&self.encrypted_sequence_number.to_le_bytes());
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = self
            .client_cipher
            .encrypt(
                nonce,
                Payload {
                    msg: &plaintext,
                    aad: b"",
                },
            )
            .map_err(|e| IdeviceError::RemotePairing(RemotePairingError::ChachaEncryption(e)))?;

        self.inner
            .send_encrypted(ciphertext, self.sequence_number)
            .await?;
        self.sequence_number += 1;

        // Receive encrypted response
        let response = self.inner.recv_plain().await?;
        let encrypted_data = response
            .get_by("message")
            .and_then(|m| m.get_by("streamEncrypted"))
            .and_then(|s| s.get_by("_0"))
            .and_then(|d| {
                // Could be bytes directly or base64
                R::deserialize_bytes(d.to_owned())
            })
            .ok_or(IdeviceError::UnexpectedResponse(
                "missing encrypted data in streamEncrypted response".into(),
            ))?;

        let decrypted = self
            .server_cipher
            .decrypt(
                nonce,
                Payload {
                    msg: &encrypted_data,
                    aad: b"",
                },
            )
            .map_err(|e| IdeviceError::RemotePairing(RemotePairingError::ChachaEncryption(e)))?;

        self.encrypted_sequence_number += 1;

        let value: plist::Value = serde_json::from_slice(&decrypted)
            .map_err(|e| IdeviceError::InternalError(e.to_string()))?;

        // Extract response._1
        let result = value
            .get_by("response")
            .and_then(|r| r.get_by("_1"))
            .cloned()
            .ok_or(IdeviceError::UnexpectedResponse(
                "missing response._1 in encrypted response".into(),
            ))?;

        Ok(result)
    }

    /// Send a request to create a TCP tunnel listener on the device.
    /// Returns the port the device is listening on.
    ///
    /// Not every endpoint that accepts pairing serves this. tvOS advertises a
    /// second `_remotepairing-manual-pairing._tcp` service which handles both
    /// pair-setup and pair-verify but reportedly rejects this request, so a device
    /// paired over that service must be reconnected over `_remotepairing._tcp`
    /// before a tunnel can be requested.
    pub async fn create_tcp_listener(&mut self) -> Result<u16, IdeviceError> {
        let request = plist!({
            "request": {
                "_0": {
                    "createListener": {
                        "key": base64::engine::general_purpose::STANDARD.encode(&self.encryption_key),
                        "transportProtocolType": "tcp"
                    }
                }
            }
        });

        let response = self.send_receive_encrypted_request(request).await?;
        debug!("createListener response: {response:#?}");

        let port = response
            .get_by("createListener")
            .and_then(|c| c.get_by("port"))
            .and_then(|p| p.as_unsigned_integer())
            .ok_or_else(|| {
                IdeviceError::UnexpectedResponse(format!(
                    "missing createListener.port in response: {response:?}"
                ))
            })?;

        Ok(port as u16)
    }

    async fn send_pairing_data(
        &mut self,
        pairing_data: impl Serialize + PlistConvertible,
    ) -> Result<(), IdeviceError> {
        self.inner
            .send_plain(
                plist!({
                    "event": {
                        "_0": {
                            "pairingData": {
                                "_0": pairing_data
                            }
                        }
                    }
                }),
                self.sequence_number,
            )
            .await?;

        self.sequence_number += 1;
        Ok(())
    }

    async fn receive_pairing_data(&mut self) -> Result<plist::Value, IdeviceError> {
        let response = self.inner.recv_plain().await?;

        let response = match response.get_by("event").and_then(|x| x.get_by("_0")) {
            Some(r) => r,
            None => {
                return Err(IdeviceError::UnexpectedResponse(
                    "missing event._0 in pairing data response".into(),
                ));
            }
        };

        if let Some(data) = response
            .get_by("pairingData")
            .and_then(|x| x.get_by("_0"))
            .and_then(|x| x.get_by("data"))
        {
            Ok(data.to_owned())
        } else if let Some(err) = response.get_by("pairingRejectedWithError") {
            let context = err
                .get_by("wrappedError")
                .and_then(|x| x.get_by("userInfo"))
                .and_then(|x| x.get_by("NSLocalizedDescription"))
                .and_then(|x| x.as_string())
                .map(|x| x.to_string());
            Err(RemotePairingError::PairingRejected(context.unwrap_or_default()).into())
        } else {
            Err(IdeviceError::UnexpectedResponse(
                "pairing data response contained neither data nor rejection".into(),
            ))
        }
    }
}

impl<R: RpPairingSocketProvider> std::fmt::Debug for RemotePairingClient<R> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemotePairingClient")
            .field("inner", &self.inner)
            .field("sequence_number", &self.sequence_number)
            .field("sending_host", &self.sending_host)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use tokio::io::duplex;

    fn build_m2_reply(
        client_xpub: &[u8],
        server_sk: &SigningKey,
        server_id: &str,
        tamper_sig: bool,
        omit_encrypted: bool,
        include_peer_key: bool,
    ) -> plist::Value {
        build_m2_reply_with_states(
            client_xpub,
            server_sk,
            server_id,
            tamper_sig,
            omit_encrypted,
            include_peer_key,
            &[vec![0x02]],
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_m2_reply_with_states(
        client_xpub: &[u8],
        server_sk: &SigningKey,
        server_id: &str,
        tamper_sig: bool,
        omit_encrypted: bool,
        include_peer_key: bool,
        m2_states: &[Vec<u8>],
    ) -> plist::Value {
        let dev_xpriv = EphemeralSecret::random_from_rng(&mut rand::rng());
        let dev_xpub = X25519PublicKey::from(&dev_xpriv);
        let client_arr: [u8; 32] = client_xpub.try_into().unwrap();
        let shared = dev_xpriv.diffie_hellman(&X25519PublicKey::from(client_arr));

        let mut okm = [0u8; 32];
        Hkdf::<Sha512>::new(Some(b"Pair-Verify-Encrypt-Salt"), shared.as_bytes())
            .expand(b"Pair-Verify-Encrypt-Info", &mut okm)
            .unwrap();
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&okm));

        let mut signbuf = Vec::new();
        signbuf.extend_from_slice(dev_xpub.as_bytes());
        signbuf.extend_from_slice(server_id.as_bytes());
        signbuf.extend_from_slice(client_xpub);
        let mut sig = server_sk.sign(&signbuf).to_bytes();
        if tamper_sig {
            sig[0] ^= 0x80;
        }

        let mut inner_entries = vec![
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::Identifier,
                data: server_id.as_bytes().to_vec(),
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::Signature,
                data: sig.to_vec(),
            },
        ];
        if include_peer_key {
            inner_entries.push(tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::PublicKey,
                data: VerifyingKey::from(server_sk).to_bytes().to_vec(),
            });
        }
        let inner = tlv::serialize_tlv8(&inner_entries);
        let enc = cipher
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PV-Msg02"),
                Payload {
                    msg: &inner,
                    aad: &[],
                },
            )
            .unwrap();

        let mut outer: Vec<tlv::TLV8Entry> = m2_states
            .iter()
            .map(|state| tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::State,
                data: state.clone(),
            })
            .collect();
        outer.push(tlv::TLV8Entry {
            tlv_type: tlv::PairingDataComponentType::PublicKey,
            data: dev_xpub.as_bytes().to_vec(),
        });
        if !omit_encrypted {
            outer.push(tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::EncryptedData,
                data: enc,
            });
        }
        let encoded = base64::engine::general_purpose::STANDARD.encode(tlv::serialize_tlv8(&outer));
        plist!({
            "event": {
                "_0": {
                    "pairingData": {
                        "_0": {
                            "data": encoded,
                            "kind": "verifyManualPairing",
                            "startNewSession": false
                        }
                    }
                }
            }
        })
    }

    async fn run_mock_pv_server(
        server_sock: tokio::io::DuplexStream,
        server_sk: SigningKey,
        server_id: String,
        tamper_sig: bool,
        omit_encrypted: bool,
        expect_m3: bool,
        include_peer_key: bool,
    ) -> bool {
        run_mock_pv_server_with_states(
            server_sock,
            server_sk,
            server_id,
            tamper_sig,
            omit_encrypted,
            expect_m3,
            include_peer_key,
            vec![vec![0x02]],
            vec![vec![0x04]],
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_mock_pv_server_with_states(
        server_sock: tokio::io::DuplexStream,
        server_sk: SigningKey,
        server_id: String,
        tamper_sig: bool,
        omit_encrypted: bool,
        expect_m3: bool,
        include_peer_key: bool,
        m2_states: Vec<Vec<u8>>,
        m4_states: Vec<Vec<u8>>,
    ) -> bool {
        let mut sock = RpPairingSocket::new_device(server_sock);
        let m1_msg = sock.recv_plain().await.unwrap();
        let m1_b64 = m1_msg
            .get_by("event")
            .and_then(|v| v.get_by("_0"))
            .and_then(|v| v.get_by("pairingData"))
            .and_then(|v| v.get_by("_0"))
            .and_then(|v| v.get_by("data"))
            .and_then(|v| v.as_string())
            .unwrap();
        let m1_tlv = tlv::deserialize_tlv8(
            &base64::engine::general_purpose::STANDARD
                .decode(m1_b64)
                .unwrap(),
        )
        .unwrap();
        let client_xpub =
            tlv::collect_component_data(&m1_tlv, tlv::PairingDataComponentType::PublicKey);

        let m2 = build_m2_reply_with_states(
            &client_xpub,
            &server_sk,
            &server_id,
            tamper_sig,
            omit_encrypted,
            include_peer_key,
            &m2_states,
        );
        sock.send_plain(m2, 0).await.unwrap();

        if !expect_m3 {
            // Client must drop/abort without ever sending M3!
            return sock.recv_plain().await.is_err();
        }
        let _m3 = sock.recv_plain().await.unwrap();
        let m4_entries: Vec<tlv::TLV8Entry> = m4_states
            .iter()
            .map(|state| tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::State,
                data: state.clone(),
            })
            .collect();
        let m4_tlv = tlv::serialize_tlv8(&m4_entries);
        let m4 = plist!({
            "event": {
                "_0": {
                    "pairingData": {
                        "_0": {
                            "data": base64::engine::general_purpose::STANDARD.encode(m4_tlv),
                            "kind": "verifyManualPairing",
                            "startNewSession": false
                        }
                    }
                }
            }
        });
        sock.send_plain(m4, 1).await.unwrap();
        true
    }

    #[tokio::test]
    async fn validate_pairing_accepts_valid_m2_and_rejects_impersonation() {
        let server_sk = SigningKey::generate(&mut rand::rng());
        let server_vk = VerifyingKey::from(&server_sk);
        let server_id = "11111111-2222-4333-8444-555555555555";

        // 1. Valid M2 succeeds
        let (c, s) = duplex(8192);
        let srv = tokio::spawn(run_mock_pv_server(
            s,
            server_sk.clone(),
            server_id.into(),
            false,
            false,
            true,
            false,
        ));
        let mut rpf = RpPairingFile::generate("test-host");
        rpf.peer_public_key = Some(server_vk);
        rpf.peer_identifier = Some(server_id.into());
        let mut client = RemotePairingClient::new(RpPairingSocket::new(c), "test-host");
        client
            .validate_pairing(&mut rpf)
            .await
            .expect("valid M2 should pass");
        assert!(srv.await.unwrap());

        // 2. Tampered M2 signature fails BEFORE M3
        let (c, s) = duplex(8192);
        let srv = tokio::spawn(run_mock_pv_server(
            s,
            server_sk.clone(),
            server_id.into(),
            true,
            false,
            false,
            false,
        ));
        let mut client = RemotePairingClient::new(RpPairingSocket::new(c), "test-host");
        let err = client.validate_pairing(&mut rpf).await.unwrap_err();
        drop(client);
        assert!(matches!(err, IdeviceError::DeviceIdentityVerification));
        assert!(srv.await.unwrap(), "client must not send M3 on bad M2 sig");

        // 3. Wrong peer identifier fails BEFORE M3
        let (c, s) = duplex(8192);
        let srv = tokio::spawn(run_mock_pv_server(
            s,
            server_sk.clone(),
            "WRONG-PEER-ID".into(),
            false,
            false,
            false,
            false,
        ));
        let mut client = RemotePairingClient::new(RpPairingSocket::new(c), "test-host");
        let err = client.validate_pairing(&mut rpf).await.unwrap_err();
        drop(client);
        assert!(matches!(err, IdeviceError::DeviceIdentityVerification));
        assert!(
            srv.await.unwrap(),
            "client must not send M3 on wrong peer id"
        );

        // 4. Missing M2 EncryptedData fails BEFORE M3
        let (c, s) = duplex(8192);
        let srv = tokio::spawn(run_mock_pv_server(
            s,
            server_sk.clone(),
            server_id.into(),
            false,
            true,
            false,
            false,
        ));
        let mut client = RemotePairingClient::new(RpPairingSocket::new(c), "test-host");
        let err = client.validate_pairing(&mut rpf).await.unwrap_err();
        drop(client);
        assert!(matches!(err, IdeviceError::DeviceIdentityVerification));
        assert!(srv.await.unwrap());

        // 5. Unpinned file: verifyManualPairing prelude is really sent; peer
        // ErrorResponse ends the phase with pairVerifyFailed and
        // PairVerifyFailed, so the caller can enter user-consent Pair-Setup.
        let (c, s) = duplex(8192);
        let srv = tokio::spawn(async move {
            let mut sock = RpPairingSocket::new_device(s);
            let m1 = sock.recv_plain().await.unwrap();
            let kind = m1
                .get_by("event")
                .and_then(|v| v.get_by("_0"))
                .and_then(|v| v.get_by("pairingData"))
                .and_then(|v| v.get_by("_0"))
                .and_then(|v| v.get_by("kind"))
                .and_then(|v| v.as_string())
                .unwrap()
                .to_owned();
            assert_eq!(kind, "verifyManualPairing");
            let err_entries = vec![tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::ErrorResponse,
                data: vec![0x01],
            }];
            sock.send_plain(pairing_event_plist("verifyManualPairing", &err_entries), 0)
                .await
                .unwrap();
            let failed = sock.recv_plain().await.unwrap();
            failed
                .get_by("event")
                .and_then(|v| v.get_by("_0"))
                .and_then(|v| v.get_by("pairVerifyFailed"))
                .is_some()
        });
        let mut legacy = RpPairingFile::generate("test-host");
        let mut client = RemotePairingClient::new(RpPairingSocket::new(c), "test-host");
        let err = client.validate_pairing(&mut legacy).await.unwrap_err();
        assert!(matches!(
            err,
            IdeviceError::RemotePairing(RemotePairingError::PairVerifyFailed)
        ));
        assert!(srv.await.unwrap(), "client must send pairVerifyFailed");
    }

    #[tokio::test]
    async fn validate_pairing_rejects_bad_outer_state() {
        let server_sk = SigningKey::generate(&mut rand::rng());
        let server_vk = VerifyingKey::from(&server_sk);
        let server_id = "11111111-2222-4333-8444-555555555555";

        let mut rpf = RpPairingFile::generate("test-host");
        rpf.peer_public_key = Some(server_vk);
        rpf.peer_identifier = Some(server_id.into());

        // Bad M2 outer State (wrong / missing / duplicated): the otherwise
        // valid, correctly signed M2 must be rejected BEFORE M3 is sent.
        for (what, m2_states) in [
            ("wrong M2 state", vec![vec![0x03]]),
            ("missing M2 state", vec![]),
            ("duplicated M2 state", vec![vec![0x02], vec![0x02]]),
        ] {
            let (c, s) = duplex(8192);
            let srv = tokio::spawn(run_mock_pv_server_with_states(
                s,
                server_sk.clone(),
                server_id.into(),
                false,
                false,
                false,
                false,
                m2_states,
                vec![vec![0x04]],
            ));
            let mut client = RemotePairingClient::new(RpPairingSocket::new(c), "test-host");
            let err = client.validate_pairing(&mut rpf).await.unwrap_err();
            drop(client);
            assert!(
                matches!(
                    err,
                    IdeviceError::RemotePairing(RemotePairingError::MalformedTlv)
                ),
                "{what}: unexpected error {err:?}"
            );
            assert!(srv.await.unwrap(), "{what}: client must not send M3");
        }

        // Bad M4 outer State: valid M2/M3, but M4 carries State 0x05, so the
        // exchange must fail instead of committing the shared secret.
        let (c, s) = duplex(8192);
        let srv = tokio::spawn(run_mock_pv_server_with_states(
            s,
            server_sk.clone(),
            server_id.into(),
            false,
            false,
            true,
            false,
            vec![vec![0x02]],
            vec![vec![0x05]],
        ));
        let mut client = RemotePairingClient::new(RpPairingSocket::new(c), "test-host");
        let err = client.validate_pairing(&mut rpf).await.unwrap_err();
        drop(client);
        assert!(
            matches!(
                err,
                IdeviceError::RemotePairing(RemotePairingError::MalformedTlv)
            ),
            "wrong M4 state: unexpected error {err:?}"
        );
        assert!(srv.await.unwrap());
    }

    #[tokio::test]
    async fn validate_pairing_tofu_learns_peer_identity_for_legacy_file() {
        let server_sk = SigningKey::generate(&mut rand::rng());
        let server_vk = VerifyingKey::from(&server_sk);
        let server_id = "11111111-2222-4333-8444-555555555555";

        // 1. Real-device M2 shape (Identifier + Signature, no peer key):
        // learns the identifier, signature cannot be verified.
        let (c, s) = duplex(8192);
        let srv = tokio::spawn(run_mock_pv_server(
            s,
            server_sk.clone(),
            server_id.into(),
            false,
            false,
            true,
            false,
        ));
        let mut legacy = RpPairingFile::generate("test-host");
        legacy.alt_irk = Some(vec![0xaa; 16]);
        let mut client = RemotePairingClient::new(RpPairingSocket::new(c), "test-host");
        let learned = client
            .validate_pairing_tofu(&mut legacy)
            .await
            .expect("TOFU migration should pass");
        assert_eq!(learned.peer_identifier, server_id);
        assert!(learned.peer_public_key.is_none());
        assert!(!learned.signature_verified);
        assert!(srv.await.unwrap());

        // 2. M2 carrying the peer public key: signature verified, key learned.
        let (c, s) = duplex(8192);
        let srv = tokio::spawn(run_mock_pv_server(
            s,
            server_sk.clone(),
            server_id.into(),
            false,
            false,
            true,
            true,
        ));
        let mut client = RemotePairingClient::new(RpPairingSocket::new(c), "test-host");
        let learned = client
            .validate_pairing_tofu(&mut legacy)
            .await
            .expect("TOFU with peer key should pass");
        assert_eq!(learned.peer_identifier, server_id);
        assert_eq!(learned.peer_public_key, Some(server_vk));
        assert!(learned.signature_verified);
        assert!(srv.await.unwrap());

        // 3. Tampered signature with peer key in envelope fails before M3.
        let (c, s) = duplex(8192);
        let srv = tokio::spawn(run_mock_pv_server(
            s,
            server_sk.clone(),
            server_id.into(),
            true,
            false,
            false,
            true,
        ));
        let mut client = RemotePairingClient::new(RpPairingSocket::new(c), "test-host");
        let err = client.validate_pairing_tofu(&mut legacy).await.unwrap_err();
        drop(client);
        assert!(matches!(err, IdeviceError::DeviceIdentityVerification));
        assert!(srv.await.unwrap(), "client must not send M3 on bad M2 sig");

        // 4. Previously pinned identifier is enforced in TOFU mode.
        legacy.peer_identifier = Some("99999999-8888-4777-8666-555555555555".into());
        let (c, s) = duplex(8192);
        let srv = tokio::spawn(run_mock_pv_server(
            s,
            server_sk.clone(),
            server_id.into(),
            false,
            false,
            false,
            false,
        ));
        let mut client = RemotePairingClient::new(RpPairingSocket::new(c), "test-host");
        let err = client.validate_pairing_tofu(&mut legacy).await.unwrap_err();
        drop(client);
        assert!(matches!(err, IdeviceError::DeviceIdentityVerification));
        assert!(srv.await.unwrap(), "client must not send M3 on pinned-id mismatch");
    }

    fn pairing_event_plist(kind: &str, entries: &[tlv::TLV8Entry]) -> plist::Value {
        let encoded =
            base64::engine::general_purpose::STANDARD.encode(tlv::serialize_tlv8(entries));
        plist!({
            "event": {
                "_0": {
                    "pairingData": {
                        "_0": {
                            "data": encoded,
                            "kind": kind,
                            "startNewSession": false
                        }
                    }
                }
            }
        })
    }

    fn extract_pairing_tlv(msg: &plist::Value) -> Vec<tlv::TLV8Entry> {
        let b64 = msg
            .get_by("event")
            .and_then(|v| v.get_by("_0"))
            .and_then(|v| v.get_by("pairingData"))
            .and_then(|v| v.get_by("_0"))
            .and_then(|v| v.get_by("data"))
            .and_then(|v| v.as_string())
            .expect("pairingData.data");
        tlv::deserialize_tlv8(
            &base64::engine::general_purpose::STANDARD
                .decode(b64)
                .unwrap(),
        )
        .unwrap()
    }

    /// Drives a full `awaitingUserConsent` ("000000") Pair-Setup M1–M6 exchange as a
    /// mock peer, signing M6 with `peer_sk` / `peer_id` (optionally tampering the sig).
    async fn run_mock_srp_pair_server(
        sock: &mut RpPairingSocket<tokio::io::DuplexStream>,
        seq: &mut usize,
        peer_sk: &SigningKey,
        peer_id: &str,
        tamper_m6_sig: bool,
    ) {
        let _m1 = sock.recv_plain().await.unwrap();
        complete_mock_srp_pair_after_m1(sock, seq, peer_sk, peer_id, tamper_m6_sig).await;
    }

    async fn complete_mock_srp_pair_after_m1(
        sock: &mut RpPairingSocket<tokio::io::DuplexStream>,
        seq: &mut usize,
        peer_sk: &SigningKey,
        peer_id: &str,
        tamper_m6_sig: bool,
    ) {
        use idevice_srp::server::SrpServer;

        // Send awaitingUserConsent -> client sets PIN to "000000" and awaits M2
        sock.send_plain(
            plist!({
                "event": {
                    "_0": {
                        "awaitingUserConsent": {}
                    }
                }
            }),
            *seq,
        )
        .await
        .unwrap();
        *seq += 1;

        let srp_client = SrpClient::<Sha512>::new(&G_3072);
        let srp_server = SrpServer::<Sha512>::new(&G_3072);
        let mut salt = [0u8; 16];
        rand::rng().fill_bytes(&mut salt);
        let verifier = srp_client.compute_verifier(b"Pair-Setup", b"000000", &salt);
        let (b_priv, b_pub) = loop {
            let mut b = [0u8; 32];
            rand::rng().fill_bytes(&mut b);
            let b_pub = srp_server.compute_public_ephemeral(&b, &verifier);
            if b_pub.len() == 384 {
                break (b, b_pub);
            }
        };

        let mut m2_entries = vec![
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::State,
                data: vec![0x02],
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::Salt,
                data: salt.to_vec(),
            },
        ];
        for chunk in b_pub.chunks(255) {
            m2_entries.push(tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::PublicKey,
                data: chunk.to_vec(),
            });
        }
        sock.send_plain(pairing_event_plist("setupManualPairing", &m2_entries), *seq)
            .await
            .unwrap();
        *seq += 1;

        // M3 from client
        let m3_msg = sock.recv_plain().await.unwrap();
        let m3 = extract_pairing_tlv(&m3_msg);
        let a_pub = tlv::collect_component_data(&m3, tlv::PairingDataComponentType::PublicKey);
        let client_proof = tlv::collect_component_data(&m3, tlv::PairingDataComponentType::Proof);
        let srv_verifier = srp_server
            .process_reply(&b_priv, &verifier, &a_pub, b"Pair-Setup", &salt)
            .unwrap();
        srv_verifier.verify_client(&client_proof).unwrap();
        let session_key = srv_verifier.key().to_vec();

        // M4 server proof
        sock.send_plain(
            pairing_event_plist(
                "setupManualPairing",
                &[
                    tlv::TLV8Entry {
                        tlv_type: tlv::PairingDataComponentType::State,
                        data: vec![0x04],
                    },
                    tlv::TLV8Entry {
                        tlv_type: tlv::PairingDataComponentType::Proof,
                        data: srv_verifier.proof().to_vec(),
                    },
                ],
            ),
            *seq,
        )
        .await
        .unwrap();
        *seq += 1;

        // M5 from client
        let _m5_msg = sock.recv_plain().await.unwrap();

        // Build M6 signed by peer_sk
        let mut setup_key = [0u8; 32];
        Hkdf::<Sha512>::new(Some(b"Pair-Setup-Encrypt-Salt"), &session_key)
            .expand(b"Pair-Setup-Encrypt-Info", &mut setup_key)
            .unwrap();
        let cipher = ChaCha20Poly1305::new(Key::from_slice(&setup_key));

        let mut acc_x = [0u8; 32];
        Hkdf::<Sha512>::new(Some(b"Pair-Setup-Accessory-Sign-Salt"), &session_key)
            .expand(b"Pair-Setup-Accessory-Sign-Info", &mut acc_x)
            .unwrap();
        let peer_vk = VerifyingKey::from(peer_sk);
        let mut signbuf = Vec::new();
        signbuf.extend_from_slice(&acc_x);
        signbuf.extend_from_slice(peer_id.as_bytes());
        signbuf.extend_from_slice(peer_vk.as_bytes());
        let mut sig = peer_sk.sign(&signbuf).to_bytes();
        if tamper_m6_sig {
            sig[0] ^= 0x80;
        }

        let info = opack::plist_to_opack(&plist!({
            "altIRK": vec![0x42u8; 16],
            "accountID": peer_id,
            "remotepairing_udid": "00008130-00AA00AA00AA00AA",
            "model": "iPhone16,2",
            "name": "Mock iPhone",
        }));
        let m6_plain = tlv::serialize_tlv8(&[
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::Identifier,
                data: peer_id.as_bytes().to_vec(),
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::PublicKey,
                data: peer_vk.to_bytes().to_vec(),
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::Signature,
                data: sig.to_vec(),
            },
            tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::Info,
                data: info,
            },
        ]);
        let m6_cipher = cipher
            .encrypt(
                Nonce::from_slice(b"\x00\x00\x00\x00PS-Msg06"),
                Payload {
                    msg: &m6_plain,
                    aad: b"",
                },
            )
            .unwrap();

        let mut m6_entries: Vec<tlv::TLV8Entry> = m6_cipher
            .chunks(255)
            .map(|chunk| tlv::TLV8Entry {
                tlv_type: tlv::PairingDataComponentType::EncryptedData,
                data: chunk.to_vec(),
            })
            .collect();
        m6_entries.push(tlv::TLV8Entry {
            tlv_type: tlv::PairingDataComponentType::State,
            data: vec![0x06],
        });
        sock.send_plain(pairing_event_plist("setupManualPairing", &m6_entries), *seq)
            .await
            .unwrap();
        *seq += 1;
    }

    #[tokio::test]
    async fn connect_does_not_downgrade_pinned_file_on_m2_error_response() {
        let legit_sk = SigningKey::generate(&mut rand::rng());
        let legit_vk = VerifyingKey::from(&legit_sk);
        let legit_id = "11111111-2222-4333-8444-555555555555";

        let mut rpf = RpPairingFile::generate("test-host");
        rpf.peer_public_key = Some(legit_vk);
        rpf.peer_identifier = Some(legit_id.into());
        rpf.alt_irk = Some(vec![0xaa; 16]);
        let orig_priv = rpf.private_key_bytes();
        let orig_pub = rpf.public_key_bytes();

        let (c, s) = duplex(16384);
        let attacker = tokio::spawn(async move {
            let mut sock = RpPairingSocket::new_device(s);
            let mut seq = 0;
            // 1. Handshake
            let _hs = sock.recv_plain().await.unwrap();
            sock.send_plain(
                plist!({
                    "response": {
                        "_1": {
                            "handshake": {
                                "_0": {}
                            }
                        }
                    }
                }),
                seq,
            )
            .await
            .unwrap();
            seq += 1;

            // 2. Receive Pair-Verify M1, respond with ErrorResponse to try forcing downgrade
            let _m1 = sock.recv_plain().await.unwrap();
            sock.send_plain(
                pairing_event_plist(
                    "verifyManualPairing",
                    &[
                        tlv::TLV8Entry {
                            tlv_type: tlv::PairingDataComponentType::State,
                            data: vec![0x02],
                        },
                        tlv::TLV8Entry {
                            tlv_type: tlv::PairingDataComponentType::ErrorResponse,
                            data: vec![0x02],
                        },
                    ],
                ),
                seq,
            )
            .await
            .unwrap();
            seq += 1;

            // 3. Client sends pairVerifyFailed and MUST NOT fall back to setupManualPairing
            let pv_failed = sock.recv_plain().await.unwrap();
            assert!(
                pv_failed
                    .get_by("event")
                    .and_then(|v| v.get_by("_0"))
                    .and_then(|v| v.get_by("pairVerifyFailed"))
                    .is_some(),
                "expected pairVerifyFailed event"
            );

            // If a vulnerable client fell back to pair(), it sends setupManualPairing
            // and the attacker completes awaitingUserConsent ("000000") + attacker M6.
            if sock.recv_plain().await.is_ok() {
                let attacker_sk = SigningKey::generate(&mut rand::rng());
                complete_mock_srp_pair_after_m1(
                    &mut sock,
                    &mut seq,
                    &attacker_sk,
                    "99999999-8888-4777-8666-555555555555",
                    false,
                )
                .await;
                return true;
            }
            false
        });

        let mut client = RemotePairingClient::new(RpPairingSocket::new(c), "test-host");
        let err = client
            .connect(&mut rpf, || async {
                panic!("pin_callback must not run for a pinned pairing file")
            })
            .await
            .unwrap_err();
        assert_eq!(
            client.encryption_key(),
            &[0u8; 32],
            "encryption key must stay uncommitted on PairVerifyFailed"
        );
        drop(client);

        assert!(matches!(
            err,
            IdeviceError::RemotePairing(RemotePairingError::PairVerifyFailed)
        ));
        assert!(
            !attacker.await.unwrap(),
            "pinned connect() must not fall back to pair() on M2 ErrorResponse"
        );
        assert_eq!(rpf.private_key_bytes(), orig_priv);
        assert_eq!(rpf.public_key_bytes(), orig_pub);
        assert_eq!(rpf.peer_public_key, Some(legit_vk));
        assert_eq!(rpf.peer_identifier.as_deref(), Some(legit_id));
        assert_eq!(rpf.alt_irk.as_deref(), Some(&[0xaa; 16][..]));
    }

    #[tokio::test]
    async fn connect_rejects_half_pinned_pairing_file() {
        let peer_sk = SigningKey::generate(&mut rand::rng());
        let peer_vk = VerifyingKey::from(&peer_sk);

        let (c1, _s1) = duplex(1024);
        let mut only_key = RpPairingFile::generate("test-host");
        only_key.peer_public_key = Some(peer_vk);
        let mut client1 = RemotePairingClient::new(RpPairingSocket::new(c1), "test-host");
        let err1 = client1
            .connect(&mut only_key, || async { "000000".to_string() })
            .await
            .unwrap_err();
        assert!(matches!(err1, IdeviceError::DeviceIdentityVerification));

        let (c2, _s2) = duplex(1024);
        let mut only_id = RpPairingFile::generate("test-host");
        only_id.peer_identifier = Some("11111111-2222-4333-8444-555555555555".into());
        let mut client2 = RemotePairingClient::new(RpPairingSocket::new(c2), "test-host");
        let err2 = client2
            .connect(&mut only_id, || async { "000000".to_string() })
            .await
            .unwrap_err();
        assert!(matches!(err2, IdeviceError::DeviceIdentityVerification));
    }

    #[tokio::test]
    async fn pair_failure_preserves_caller_pairing_file() {
        let legit_sk = SigningKey::generate(&mut rand::rng());
        let legit_vk = VerifyingKey::from(&legit_sk);
        let legit_id = "11111111-2222-4333-8444-555555555555";

        let attacker_sk = SigningKey::generate(&mut rand::rng());
        let attacker_vk = VerifyingKey::from(&attacker_sk);
        let attacker_id = "99999999-8888-4777-8666-555555555555";

        // 1. Tampered M6 fails AFTER save_pair_record_on_peer() and leaves rpf intact
        let mut rpf = RpPairingFile::generate("test-host");
        rpf.peer_public_key = Some(legit_vk);
        rpf.peer_identifier = Some(legit_id.into());
        rpf.alt_irk = Some(vec![0xbb; 16]);
        let orig_priv = rpf.private_key_bytes();
        let orig_pub = rpf.public_key_bytes();

        let (c, s) = duplex(16384);
        let sk_clone = attacker_sk.clone();
        let srv = tokio::spawn(async move {
            let mut sock = RpPairingSocket::new_device(s);
            let mut seq = 0;
            run_mock_srp_pair_server(&mut sock, &mut seq, &sk_clone, attacker_id, true).await;
        });

        let mut client = RemotePairingClient::new(RpPairingSocket::new(c), "test-host");
        let err = client
            .pair(&mut rpf, || async { "000000".to_string() })
            .await
            .unwrap_err();
        srv.await.unwrap();
        assert!(matches!(err, IdeviceError::DeviceIdentityVerification));
        assert_eq!(client.encryption_key(), &[0u8; 32]);
        assert_eq!(rpf.private_key_bytes(), orig_priv);
        assert_eq!(rpf.public_key_bytes(), orig_pub);
        assert_eq!(rpf.peer_public_key, Some(legit_vk));
        assert_eq!(rpf.peer_identifier.as_deref(), Some(legit_id));
        assert_eq!(rpf.alt_irk.as_deref(), Some(&[0xbb; 16][..]));

        // 2. Valid M6 succeeds end-to-end and commits the new peer pin + keys
        let mut fresh = RpPairingFile::generate("test-host");
        let fresh_orig_priv = fresh.private_key_bytes();
        let (c2, s2) = duplex(16384);
        let srv2 = tokio::spawn(async move {
            let mut sock = RpPairingSocket::new_device(s2);
            let mut seq = 0;
            run_mock_srp_pair_server(&mut sock, &mut seq, &attacker_sk, attacker_id, false).await;
        });

        let mut client2 = RemotePairingClient::new(RpPairingSocket::new(c2), "test-host");
        client2
            .pair(&mut fresh, || async { "000000".to_string() })
            .await
            .expect("valid M6 should commit");
        srv2.await.unwrap();
        assert_ne!(fresh.private_key_bytes(), fresh_orig_priv);
        assert_eq!(fresh.peer_public_key, Some(attacker_vk));
        assert_eq!(fresh.peer_identifier.as_deref(), Some(attacker_id));
        assert_eq!(fresh.alt_irk.as_deref(), Some(&[0x42; 16][..]));
        assert_ne!(client2.encryption_key(), &[0u8; 32]);
    }
}
