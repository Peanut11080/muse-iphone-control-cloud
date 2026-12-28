//! RemotePairing (B-route) direct transport for cross-subnet / VPN control.
//!
//! Enabled by environment (single-phone deployments, e.g. a cloud server reaching the
//! phone over Tailscale where network lockdown is dropped by the phone):
//! - `ICTL_RP_ADDR=ip:port` — the phone's `_remotepairing._tcp` endpoint, or
//! - `ICTL_DIRECT_IP=ip` with optional `ICTL_RP_PORT` (default 49152).
//! - `ICTL_RP_PAIRING_FILE` — where the RpPairingFile lives
//!   (default `/var/lib/iphone-control/rp-pairing.plist`, written 0600).
//! - `ICTL_RP_HOST` — host name shown to the phone during pairing (default `iphone-control`).
//!
//! First contact with no pinned pairing file runs Pair-Setup; the phone asks the user
//! for consent (`awaitingUserConsent`, PIN `000000`). Later contacts run Pair-Verify
//! with the pinned peer identity and never fall back to re-pairing on failure.
//!
//! Migration: a pairing file copied from another tool (e.g. Windows `iph.exe`'s
//! `.rppair`) carries `alt_irk` but no pinned peer identity. That is treated as
//! already paired: Pair-Verify runs in TOFU mode, the peer identifier learned
//! from M2 (and the peer public key, if the envelope carries one) is pinned
//! back into the file atomically, and later contacts enforce the pin.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use idevice::remote_pairing::{
    RemotePairingClient, RpPairingFile, RpPairingSocket, connect_tls_psk_tunnel_native_with_mtu,
};
use idevice::rsd::RsdHandshake;
use idevice::tcp::handle::AdapterHandle;
use idevice::{RsdService, lockdown::LockdownClient};
use tokio::net::TcpStream;

use ictl_protocol::env;

use crate::{DeviceError, Result};

const MTU: u16 = 1280;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Pair-Setup waits for the user to accept on the phone.
const PAIR_TIMEOUT: Duration = Duration::from_secs(180);
const VERIFY_TIMEOUT: Duration = Duration::from_secs(30);

pub fn addr() -> Option<SocketAddr> {
    if let Ok(v) = std::env::var(env::RP_ADDR) {
        if let Ok(a) = v.trim().parse::<SocketAddr>() {
            return Some(a);
        }
    }
    let ip = std::env::var(env::DIRECT_IP).ok()?;
    let ip = ip.trim().parse::<std::net::IpAddr>().ok()?;
    let port = std::env::var(env::RP_PORT)
        .ok()
        .and_then(|v| v.trim().parse::<u16>().ok())
        .unwrap_or(49152);
    Some(SocketAddr::new(ip, port))
}

pub fn enabled() -> bool {
    addr().is_some()
}

fn pairing_path() -> PathBuf {
    std::env::var_os(env::RP_PAIRING_FILE)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/var/lib/iphone-control/rp-pairing.plist"))
}

fn host_name() -> String {
    std::env::var(env::RP_HOST).unwrap_or_else(|_| "iphone-control".to_string())
}

/// Step-by-step RP diagnostics. tracing goes to stderr (the systemd journal for the
/// daemon), which is not where anyone looks first, so also append to
/// `<pairing dir>/logs/rp.log` (next to daemon.log in the usual layout).
/// `ICTL_RP_LOG` overrides the path; `ICTL_RP_LOG=off` disables the file.
pub fn log(msg: &str) {
    tracing::info!("RemotePairing: {msg}");
    let path = match std::env::var(env::RP_LOG) {
        Ok(v) if v == "off" => return,
        Ok(v) if !v.trim().is_empty() => PathBuf::from(v.trim()),
        _ => pairing_path()
            .parent()
            .map(|d| d.join("logs").join("rp.log"))
            .unwrap_or_else(|| PathBuf::from("rp.log")),
    };
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    use std::io::Write;
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{secs} RemotePairing: {msg}");
    }
}

fn log_err(step: &str, e: &DeviceError) {
    log(&format!("{step} FAILED: {e} [{e:?}]"));
}

/// Rebuild stage markers for latency alignment. Start markers matter most:
/// when a caller deadline abandons the rebuild future, the last start
/// marker names the stage that was still running. Logging only; no
/// timeout or behaviour change.
fn align_stage_start(stage: &str, total: Instant) -> Instant {
    tracing::info!(
        "align event=rebuild_stage_start stage={stage} total_elapsed_ms={}",
        total.elapsed().as_millis()
    );
    Instant::now()
}

fn align_stage_end(stage: &str, total: Instant, stage_start: Instant) {
    tracing::info!(
        "align event=rebuild_stage_end stage={stage} elapsed_ms={} total_elapsed_ms={} outcome=ok",
        stage_start.elapsed().as_millis(),
        total.elapsed().as_millis()
    );
}

/// Whether an already-paired RpPairingFile exists on disk: fully pinned, or
/// a migrated legacy file (`alt_irk` + pinned peer identifier, no peer key —
/// see the module docs). A legacy file with `alt_irk` alone also counts: it
/// was paired by another tool and migrates on first contact, so callers must
/// not treat it as a fresh Pair-Setup consent wait.
pub fn paired_on_disk() -> bool {
    let path = pairing_path();
    std::fs::read(&path)
        .ok()
        .and_then(|b| RpPairingFile::from_bytes(&b).ok())
        .is_some_and(|f| {
            (f.peer_public_key.is_some() && f.peer_identifier.is_some()) || f.alt_irk.is_some()
        })
}

async fn load_or_generate() -> Result<(RpPairingFile, bool)> {
    let path = pairing_path();
    match tokio::fs::read(&path).await {
        Ok(bytes) => Ok((RpPairingFile::from_bytes(&bytes)?, false)),
        // Only a missing file means "generate a fresh identity"; any other error
        // (permissions, corruption) must not silently replace a pinned pairing.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            Ok((RpPairingFile::generate(&host_name()), true))
        }
        Err(e) => Err(e.into()),
    }
}

async fn save(rpf: &RpPairingFile) -> Result<()> {
    let path = pairing_path();
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await?;
    }
    // Atomic: temp file in the same directory, 0600, then rename over the target.
    let tmp = path.with_extension("plist.tmp");
    tokio::fs::write(&tmp, rpf.to_bytes()).await?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        tokio::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).await?;
    }
    tokio::fs::rename(&tmp, &path).await?;
    Ok(())
}

async fn dial(addr: SocketAddr, stage: &str, total: Instant) -> Result<TcpStream> {
    let stage_start = align_stage_start(stage, total);
    log(&format!("TCP connect to {addr} ..."));
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(addr))
        .await
        .map_err(|_| DeviceError::Timeout("RemotePairing connect".into()))?
        .map_err(|e| {
            log(&format!("TCP connect to {addr} FAILED: {e}"));
            DeviceError::from(e)
        })?;
    let _ = stream.set_nodelay(true);
    align_stage_end(stage, total, stage_start);
    log(&format!("TCP connected to {addr}"));
    Ok(stream)
}

/// One fresh RemotePairing tunnel: control channel (pair or verify), createListener,
/// TLS-PSK + CDTunnel, jktcp adapter, RSD handshake. The control connection is dropped
/// afterwards; the tunnel does not depend on it (verified upstream, docs/dev/
/// remote-pairing-research.md 4.1 #3).
fn create_lock() -> &'static tokio::sync::Mutex<()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
}

pub async fn fresh_tunnel() -> Result<(AdapterHandle, RsdHandshake)> {
    let total = Instant::now();
    tracing::info!("align event=rebuild_start kind=fresh_tunnel");
    // Serialize creation: first Pair-Setup can wait up to PAIR_TIMEOUT for consent on
    // the phone, and concurrent creators must not race two identities into the file.
    let stage_start = align_stage_start("create_lock", total);
    let _guard = create_lock().lock().await;
    align_stage_end("create_lock", total, stage_start);
    let addr = addr().ok_or(DeviceError::NotConnected)?;
    let (mut rpf, fresh) = load_or_generate().await?;
    let pinned = rpf.peer_public_key.is_some() && rpf.peer_identifier.is_some();
    // Legacy file from another tool: paired (has alt_irk) but peer identity
    // not pinned yet, or only the identifier pinned by an earlier migration.
    let migratable = !fresh && !pinned && rpf.alt_irk.is_some() && rpf.peer_public_key.is_none();
    let partial = !migratable && (rpf.peer_public_key.is_some() != rpf.peer_identifier.is_some());
    log(&format!(
        "fresh tunnel to {addr}: pairing file {} (fresh={fresh}, pinned={pinned}, migratable={migratable}, alt_irk={})",
        pairing_path().display(),
        rpf.alt_irk.is_some()
    ));
    if partial {
        let e = DeviceError::IdentityVerification;
        log_err("partial peer identity pin in pairing file, refusing", &e);
        return Err(e);
    }
    let stream = dial(addr, "dial_control", total).await?;
    let mut rpc = RemotePairingClient::new(RpPairingSocket::new(stream), &host_name());
    // Handshake gets its own short timeout: if the phone silently drops a
    // non-LAN control channel, fail in seconds with a named step instead of
    // sitting out the whole Pair-Setup consent budget.
    let attempt_verify = pinned || migratable;
    log(&format!("handshake (attemptPairVerify={attempt_verify}) ..."));
    let stage_start = align_stage_start("handshake", total);
    tokio::time::timeout(VERIFY_TIMEOUT, rpc.handshake(attempt_verify))
        .await
        .map_err(|_| DeviceError::Timeout("RemotePairing handshake: no response from phone".into()))?
        .map_err(|e| {
            let e = DeviceError::from(e);
            log_err("handshake", &e);
            e
        })?;
    align_stage_end("handshake", total, stage_start);
    log("handshake OK");
    if pinned {
        log("Pair-Verify ...");
        let stage_start = align_stage_start("pair_verify", total);
        tokio::time::timeout(VERIFY_TIMEOUT, rpc.validate_pairing(&mut rpf))
            .await
            .map_err(|_| DeviceError::Timeout("RemotePairing Pair-Verify".into()))?
            .map_err(|e| {
                let e = DeviceError::from(e);
                log_err("Pair-Verify", &e);
                e
            })?;
        align_stage_end("pair_verify", total, stage_start);
        log("Pair-Verify OK");
    } else if migratable {
        log("legacy pairing file (alt_irk, no pinned peer): Pair-Verify TOFU migration ...");
        let stage_start = align_stage_start("pair_verify_tofu", total);
        let learned = tokio::time::timeout(VERIFY_TIMEOUT, rpc.validate_pairing_tofu(&mut rpf))
            .await
            .map_err(|_| DeviceError::Timeout("RemotePairing Pair-Verify (TOFU migration)".into()))?
            .map_err(|e| {
                let e = DeviceError::from(e);
                log_err("Pair-Verify TOFU migration", &e);
                e
            })?;
        align_stage_end("pair_verify_tofu", total, stage_start);
        log(&format!(
            "Pair-Verify TOFU migration OK: peer_identifier={} peer_public_key={} signature_verified={}",
            learned.peer_identifier,
            if learned.peer_public_key.is_some() { "learned" } else { "not in M2 envelope" },
            learned.signature_verified
        ));
        if !learned.signature_verified {
            log("note: M2 envelope carried no peer public key, so the M2 signature could not be verified; trust rests on the phone accepting our host identity (M4) and the peer identifier pinned below");
        }
        // Stage the pin in memory only. It is saved after the tunnel's RSD
        // handshake reports the expected UDID (below), so a wrong or spoofed
        // endpoint cannot get its identifier pinned by a failed migration.
        rpf.peer_identifier = Some(learned.peer_identifier);
        if let Some(key) = learned.peer_public_key {
            rpf.peer_public_key = Some(key);
        }
    } else {
        log("no pinned pairing: Pair-Setup, waiting for consent on the phone (up to 180s; unlock it and accept if prompted)");
        let stage_start = align_stage_start("pair_setup", total);
        tokio::time::timeout(PAIR_TIMEOUT, rpc.pair(&mut rpf, async || "000000".to_string()))
            .await
            .map_err(|_| {
                DeviceError::Timeout(
                    "RemotePairing Pair-Setup: no consent/completion from phone in 180s".into(),
                )
            })?
            .map_err(|e| {
                let e = DeviceError::from(e);
                log_err("Pair-Setup", &e);
                e
            })?;
        align_stage_end("pair_setup", total, stage_start);
        log("Pair-Setup OK");
    }
    if !migratable && (fresh || !pinned) && !paired_on_disk() {
        save(&rpf).await?;
        log(&format!("pairing file saved to {}", pairing_path().display()));
    }
    log("createListener ...");
    let stage_start = align_stage_start("create_listener", total);
    let port = tokio::time::timeout(VERIFY_TIMEOUT, rpc.create_tcp_listener())
        .await
        .map_err(|_| DeviceError::Timeout("RemotePairing createListener".into()))?
        .map_err(|e| {
            let e = DeviceError::from(e);
            log_err("createListener", &e);
            e
        })?;
    align_stage_end("create_listener", total, stage_start);
    log(&format!("createListener OK: tunnel port {port}"));
    let key = rpc.encryption_key().to_vec();
    drop(rpc);
    let tunnel_stream = dial(SocketAddr::new(addr.ip(), port), "dial_tunnel", total).await?;
    log("TLS-PSK + CDTunnel ...");
    let stage_start = align_stage_start("tls_psk_tunnel", total);
    let tunnel = tokio::time::timeout(
        VERIFY_TIMEOUT,
        connect_tls_psk_tunnel_native_with_mtu(tunnel_stream, &key, MTU),
    )
    .await
    .map_err(|_| DeviceError::Timeout("RemotePairing TLS-PSK tunnel".into()))?
    .map_err(|e| {
        let e = DeviceError::from(e);
        log_err("TLS-PSK tunnel", &e);
        e
    })?;
    align_stage_end("tls_psk_tunnel", total, stage_start);
    let client_ip: std::net::IpAddr = tunnel
        .info
        .client_address
        .parse()
        .map_err(|_| DeviceError::Idevice("bad tunnel client address".into()))?;
    let server_ip: std::net::IpAddr = tunnel
        .info
        .server_address
        .parse()
        .map_err(|_| DeviceError::Idevice("bad tunnel server address".into()))?;
    let rsd_port = tunnel.info.server_rsd_port;
    log(&format!("tunnel up: client {client_ip}, server {server_ip}, RSD port {rsd_port}"));
    let mut adapter = idevice::tcp::adapter::Adapter::new(Box::new(tunnel.into_inner()), client_ip, server_ip);
    adapter.set_mss((MTU as usize).min(8192).saturating_sub(60));
    let mut handle = adapter.to_async_handle();
    let stage_start = align_stage_start("rsd_connect", total);
    let rsd_stream = tokio::time::timeout(VERIFY_TIMEOUT, handle.connect(rsd_port))
        .await
        .map_err(|_| DeviceError::Timeout("RemotePairing RSD connect".into()))?
        .map_err(|e| {
            let e = DeviceError::from(e);
            log_err("RSD connect", &e);
            e
        })?;
    align_stage_end("rsd_connect", total, stage_start);
    let stage_start = align_stage_start("rsd_handshake", total);
    let handshake = tokio::time::timeout(VERIFY_TIMEOUT, RsdHandshake::new(rsd_stream))
        .await
        .map_err(|_| DeviceError::Timeout("RemotePairing RSD handshake".into()))?
        .map_err(|e| {
            let e = DeviceError::from(e);
            log_err("RSD handshake", &e);
            e
        })?;
    // Cross-check the tunnel endpoint's self-reported identity. This does
    // not authenticate a determined MITM (a fake endpoint can claim any
    // UDID), but it catches wrong-device/wrong-address contacts and gates
    // pinning a migrated peer identifier.
    align_stage_end("rsd_handshake", total, stage_start);
    let rsd_udid = handshake
        .properties
        .get("UniqueDeviceID")
        .and_then(|v| v.as_string())
        .map(str::to_owned);
    log(&format!(
        "RSD identity: UniqueDeviceID={} ProductType={} OSVersion={}",
        rsd_udid.as_deref().unwrap_or("<missing>"),
        handshake.properties.get("ProductType").and_then(|v| v.as_string()).unwrap_or("?"),
        handshake.properties.get("OSVersion").and_then(|v| v.as_string()).unwrap_or("?"),
    ));
    if let Ok(expected) = std::env::var(env::EXPECTED_UDID) {
        let expected = expected.trim();
        if !expected.is_empty()
            && !rsd_udid.as_deref().is_some_and(|u| u.eq_ignore_ascii_case(expected))
        {
            let e = DeviceError::IdentityVerification;
            log_err(&format!("RSD UniqueDeviceID does not match ICTL_EXPECTED_UDID={expected}"), &e);
            return Err(e);
        }
    } else {
        log("note: ICTL_EXPECTED_UDID not set; RSD UDID not cross-checked");
    }
    if migratable {
        save(&rpf).await?;
        log(&format!(
            "migrated pairing file saved to {} (peer_identifier pinned, peer_public_key {})",
            pairing_path().display(),
            if rpf.peer_public_key.is_some() { "pinned" } else { "still absent" }
        ));
    }
    tracing::info!(
        "align event=rebuild_end kind=fresh_tunnel total_elapsed_ms={} outcome=ok",
        total.elapsed().as_millis()
    );
    log("RSD handshake OK: tunnel ready");
    Ok((handle, handshake))
}

struct Cached {
    adapter: AdapterHandle,
    handshake: RsdHandshake,
}

fn cache() -> &'static tokio::sync::Mutex<Option<Cached>> {
    static CACHE: OnceLock<tokio::sync::Mutex<Option<Cached>>> = OnceLock::new();
    CACHE.get_or_init(|| tokio::sync::Mutex::new(None))
}

/// Shared tunnel for short service queries and discovery keep-alive. Rebuilt when the
/// adapter has exited; callers that see a query fail should `invalidate()` once.
pub async fn cached_tunnel() -> Result<(AdapterHandle, RsdHandshake)> {
    let mut slot = cache().lock().await;
    if let Some(c) = slot.as_ref() {
        if !c.adapter.is_closed() {
            return Ok((c.adapter.clone(), c.handshake.clone()));
        }
        *slot = None;
    }
    let (adapter, handshake) = fresh_tunnel().await?;
    *slot = Some(Cached { adapter: adapter.clone(), handshake: handshake.clone() });
    Ok((adapter, handshake))
}

pub async fn invalidate() {
    *cache().lock().await = None;
}

/// Connect an RSD shim service over the cached tunnel, rebuilding it once on failure.
pub async fn service<T: RsdService>() -> Result<T> {
    // While unpaired, building a tunnel can mean a 180s Pair-Setup consent wait;
    // retrying it immediately just doubles the silence and re-prompts the phone.
    let attempts = if paired_on_disk() { 2 } else { 1 };
    for attempt in 0..attempts {
        let (mut adapter, mut handshake) = cached_tunnel().await?;
        match T::connect_rsd(&mut adapter, &mut handshake).await {
            Ok(c) => return Ok(c),
            Err(e) => {
                let e = DeviceError::from(e);
                log_err(&format!("RSD service connect (attempt {})", attempt + 1), &e);
                invalidate().await;
                if attempt + 1 == attempts {
                    return Err(e);
                }
            }
        }
    }
    unreachable!()
}

/// `com.apple.mobile.lockdown.remote.trusted` over the cached tunnel.
pub async fn lockdown() -> Result<LockdownClient> {
    service::<LockdownClient>().await
}

pub async fn passcode_locked() -> Result<bool> {
    let mut client = lockdown().await?;
    let v = client.get_value(Some("PasswordProtected"), None).await.map_err(|e| {
        let e = DeviceError::from(e);
        log_err("lockdown.remote.trusted PasswordProtected", &e);
        e
    })?;
    let locked = v
        .as_boolean()
        .ok_or_else(|| DeviceError::Idevice(format!("PasswordProtected: {v:?}")))?;
    log(&format!("lockdown.remote.trusted OK: PasswordProtected={locked}"));
    Ok(locked)
}
