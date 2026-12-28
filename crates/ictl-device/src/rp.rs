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
use std::sync::atomic::{AtomicU64, Ordering};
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


// ---- Pure-diagnostic service-build tracing (no behavior change) ----
// Distinguishes duplicate fresh_tunnel builds across the session path
// (open_rp_tunnel) and the cached service path (service/cached_tunnel),
// and whether a built tunnel was committed to / reused from / discarded
// from the cache. Logging only: no locks, waits, retries or criteria
// changes. `cache_gen` bumps on every cache commit/discard/invalidate,
// so a late build finishing after a newer generation committed is
// traceable by comparing its build_start cache_gen with the commit gen.
static SVC_BUILD_SEQ: AtomicU64 = AtomicU64::new(0);
static SVC_CACHE_GEN: AtomicU64 = AtomicU64::new(0);

fn svc_cache_gen() -> u64 { SVC_CACHE_GEN.load(Ordering::Relaxed) }

pub(crate) fn cache_gen() -> u64 { svc_cache_gen() }

fn svc_diag_line(event: &str, caller: &str, build_id: u64, cache_gen: u64, elapsed_ms: u128, outcome: &str) -> String {
    format!("svc_diag event={event} caller={caller} build_id={build_id} cache_gen={cache_gen} elapsed_ms={elapsed_ms} outcome={outcome}")
}

fn svc_diag(event: &str, caller: &str, build_id: u64, cache_gen: u64, elapsed_ms: u128, outcome: &str) {
    tracing::info!("{}", svc_diag_line(event, caller, build_id, cache_gen, elapsed_ms, outcome));
}

/// Logs `event=build_cancel` if the build future is dropped (outer
/// deadline abandon) before `finish` is called.
struct SvcBuildGuard { caller: &'static str, build_id: u64, cache_gen: u64, start: Instant, finished: bool }
impl SvcBuildGuard {
    fn finish(mut self, outcome: &str) {
        self.finished = true;
        svc_diag("build_end", self.caller, self.build_id, svc_cache_gen(), self.start.elapsed().as_millis(), outcome);
    }
}
impl Drop for SvcBuildGuard {
    fn drop(&mut self) {
        if !self.finished {
            svc_diag("build_cancel", self.caller, self.build_id, self.cache_gen, self.start.elapsed().as_millis(), "cancelled");
        }
    }
}

pub async fn fresh_tunnel() -> Result<(AdapterHandle, RsdHandshake)> {
    fresh_tunnel_as("unknown").await
}

pub async fn fresh_tunnel_as(caller: &'static str) -> Result<(AdapterHandle, RsdHandshake)> {
    let build_id = SVC_BUILD_SEQ.fetch_add(1, Ordering::Relaxed) + 1;
    let guard = SvcBuildGuard { caller, build_id, cache_gen: svc_cache_gen(), start: Instant::now(), finished: false };
    svc_diag("build_start", caller, build_id, guard.cache_gen, 0, "start");
    let result = fresh_tunnel_inner().await;
    guard.finish(if result.is_ok() { "ok" } else { "err" });
    result
}

async fn fresh_tunnel_inner() -> Result<(AdapterHandle, RsdHandshake)> {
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


// ---- Session tunnel lease singleflight (ownership refactor candidate) ----
//
// Preparing (background DDI check) and a request-side recovery can both
// call `fresh_tunnel_as("session_open_tunnel")` for the same phone at the
// same time. The physical build (dial, Pair-Verify, createListener,
// TLS-PSK, RSD) is identical work; `create_lock` serializes it, so the
// second caller queues and then rebuilds from scratch.
//
// This registry makes the *in-flight build* singleflight for the session
// class only, under a stable key taken from the connection layer itself:
// the RP endpoint, the pairing file path, a hash of the pairing file
// bytes (which contain the pinned peer identifier + public key), and the
// expected-UDID cross-check setting. Sharing is offered only when the
// pairing file is fully pinned; Pair-Setup / TOFU migration builds (no
// verified identity yet) are never shared. A changed endpoint, pairing
// file, or expected UDID yields a different key and never joins.
//
// Each waiter receives its own lease: a clone of the adapter handle plus
// a clone of the RSD handshake. Service connections, direction/lock
// checks, frame freshness and sending stay per-Tunnel/per-request.
// `shared` tells the Tunnel its adapter has other lease holders, so its
// `close()` must only release its own lease (drop the clone) and never
// send the adapter Die that would kill the other holders. The driver
// task ends when the last clone (and stream) drops, exactly once.
//
// The build runs in a registry-owned task: one waiter's deadline
// abandoning its wait does not cancel the build for the others. When the
// last waiter leaves before completion, the build is aborted and the
// slot cleared. `revoke_session_leases` bumps the generation, aborts any
// in-flight build and fails its waiters; a late completion from a revoked
// generation is discarded, never published.
#[derive(Clone, PartialEq, Eq)]
struct LeaseKey {
    addr: SocketAddr,
    pairing_path: PathBuf,
    pairing_hash: u64,
    expected_udid: Option<String>,
}

fn lease_key() -> Option<LeaseKey> {
    let addr = addr()?;
    let path = pairing_path();
    let bytes = std::fs::read(&path).ok()?;
    let rpf = RpPairingFile::from_bytes(&bytes).ok()?;
    // Only a fully pinned identity may be shared: the build's Pair-Verify
    // then authenticates the same peer for every lease holder.
    if rpf.peer_public_key.is_none() || rpf.peer_identifier.is_none() {
        return None;
    }
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut h);
    Some(LeaseKey {
        addr,
        pairing_path: path,
        pairing_hash: h.finish(),
        expected_udid: std::env::var(env::EXPECTED_UDID).ok().filter(|v| !v.trim().is_empty()),
    })
}

/// Ticket bound to one lease generation (epoch) and, when sharing was
/// offered, the verified identity key (endpoint + pairing path + pairing
/// bytes hash incl. pinned peer + expected UDID). Every service open and
/// input submission on a leased tunnel checks the ticket first: after
/// `revoke_session_leases` bumps the epoch, tickets from the revoked epoch
/// are refused, while tickets issued afterwards (new epoch) stay valid.
/// Revoking therefore only affects the corresponding generation; one
/// waiter's cancellation never touches another holder's ticket.
#[derive(Clone)]
pub struct LeaseTicket {
    epoch_state: std::sync::Arc<AtomicU64>,
    epoch: u64,
    key: Option<LeaseKey>,
}

impl std::fmt::Debug for LeaseTicket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseTicket").field("epoch", &self.epoch).finish_non_exhaustive()
    }
}

impl LeaseTicket {
    fn current<T>(reg: &SharedRegistry<T>, key: Option<LeaseKey>) -> Self {
        let epoch_state = {
            let g = reg.lock().unwrap_or_else(|p| p.into_inner());
            std::sync::Arc::clone(&g.epoch_state)
        };
        let epoch = epoch_state.load(Ordering::SeqCst);
        Self { epoch_state, epoch, key }
    }

    pub fn is_valid(&self) -> bool {
        self.epoch_state.load(Ordering::SeqCst) == self.epoch
    }

    /// Generation gate for opening a service or submitting input.
    pub fn check(&self) -> Result<()> {
        if self.is_valid() {
            Ok(())
        } else {
            Err(DeviceError::Idevice(
                "session tunnel lease revoked: generation no longer current".into(),
            ))
        }
    }

    fn at_epoch(reg: &SharedRegistry<(AdapterHandle, RsdHandshake)>, epoch: u64, key: Option<LeaseKey>) -> Self {
        let epoch_state = {
            let g = reg.lock().unwrap_or_else(|p| p.into_inner());
            std::sync::Arc::clone(&g.epoch_state)
        };
        Self { epoch_state, epoch, key }
    }

    /// Publish gate: epoch still current and the verified identity key
    /// (endpoint + pairing bytes incl. pinned peer + expected UDID) is
    /// unchanged since this ticket was issued. Used when a build/probe
    /// completes, not on the per-input hot path (`check`).
    pub fn check_identity(&self) -> Result<()> {
        self.check()?;
        if lease_key() != self.key {
            return Err(DeviceError::Idevice(
                "session tunnel lease identity changed during build".into(),
            ));
        }
        Ok(())
    }

    /// Isolated ticket for offline tests (own epoch, not the global one).
    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn isolated_for_test() -> Self {
        Self {
            epoch_state: std::sync::Arc::new(AtomicU64::new(0)),
            epoch: 0,
            key: None,
        }
    }

    #[cfg(any(test, feature = "test-hooks"))]
    #[doc(hidden)]
    pub fn revoke_for_test(&self) {
        self.epoch_state.fetch_add(1, Ordering::SeqCst);
    }
}

type LeaseOutcome<T> = std::result::Result<(T, bool, LeaseTicket), String>;

struct InFlight<T> {
    key: LeaseKey,
    generation: u64,
    waiters: usize,
    tx: tokio::sync::watch::Sender<Option<LeaseOutcome<T>>>,
    abort: tokio::task::AbortHandle,
}

struct LeaseRegistry<T> {
    generation: u64,
    /// Lease epoch: bumped only by revoke. Tickets carry the epoch they
    /// were issued in; a later acquire (new build generation, same epoch)
    /// does not invalidate earlier completed leases.
    epoch_state: std::sync::Arc<AtomicU64>,
    inflight: Option<InFlight<T>>,
}

impl<T> Default for LeaseRegistry<T> {
    fn default() -> Self {
        Self {
            generation: 0,
            epoch_state: std::sync::Arc::new(AtomicU64::new(0)),
            inflight: None,
        }
    }
}

type SharedRegistry<T> = std::sync::Arc<std::sync::Mutex<LeaseRegistry<T>>>;

fn session_registry() -> &'static SharedRegistry<(AdapterHandle, RsdHandshake)> {
    static REG: OnceLock<SharedRegistry<(AdapterHandle, RsdHandshake)>> = OnceLock::new();
    REG.get_or_init(|| std::sync::Arc::new(std::sync::Mutex::new(LeaseRegistry::default())))
}

/// Revoke the current lease generation: any in-flight build's waiters
/// fail, a late completion is discarded, and every already-issued ticket
/// from this epoch fails its generation gate, so a completed lease can no
/// longer open services or submit input. The adapter itself is not
/// force-closed (that would kill other holders); it ends when the last
/// holder's clone drops, exactly once. Leases issued after the revoke
/// carry the new epoch and are unaffected.
pub fn revoke_session_leases() {
    revoke_registry(session_registry());
    // The cached service tunnel belongs to the revoked epoch too: drop
    // the cache's adapter clone now so the driver can end when the last
    // in-flight probe clone drops. If a build holds the cache lock, the
    // epoch check on commit/reuse discards it instead.
    if let Ok(mut slot) = cache().try_lock() {
        if slot.take().is_some() {
            SVC_CACHE_GEN.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn current_epoch() -> u64 {
    let reg = session_registry();
    let g = reg.lock().unwrap_or_else(|p| p.into_inner());
    g.epoch_state.load(Ordering::SeqCst)
}

fn revoke_registry<T>(reg: &SharedRegistry<T>) {
    let taken = {
        let mut g = reg.lock().unwrap_or_else(|p| p.into_inner());
        g.generation = g.generation.wrapping_add(1);
        g.epoch_state.fetch_add(1, Ordering::SeqCst);
        g.inflight.take()
    };
    if let Some(f) = taken {
        f.abort.abort();
        let _ = f.tx.send(Some(Err("session tunnel lease revoked".to_string())));
    }
}

struct WaiterGuard<T> {
    reg: SharedRegistry<T>,
    generation: u64,
    done: bool,
}

impl<T> Drop for WaiterGuard<T> {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let abort = {
            let mut g = self.reg.lock().unwrap_or_else(|p| p.into_inner());
            match g.inflight.as_mut() {
                Some(f) if f.generation == self.generation => {
                    f.waiters = f.waiters.saturating_sub(1);
                    if f.waiters == 0 {
                        g.inflight.take().map(|f| f.abort)
                    } else {
                        None
                    }
                }
                _ => None,
            }
        };
        if let Some(a) = abort {
            a.abort();
        }
    }
}

/// Join the in-flight build for `key`, or start it. The build future is
/// spawned once; every waiter has its own wait (its own deadline applies
/// outside), and abandoning one wait never cancels the build while other
/// waiters remain.
async fn acquire_lease<T, F, Fut>(reg: SharedRegistry<T>, key: LeaseKey, build: F) -> LeaseOutcome<T>
where
    T: Clone + Send + Sync + 'static,
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = std::result::Result<T, String>> + Send + 'static,
{
    let ticket = LeaseTicket::current(&reg, Some(key.clone()));
    let (mut rx, generation) = {
        let mut g = reg.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(f) = g.inflight.as_mut() {
            if f.key == key {
                f.waiters += 1;
                (f.tx.subscribe(), f.generation)
            } else {
                // Different identity/endpoint: never join. The physical
                // build still serializes on create_lock inside the build.
                return Err("lease key mismatch: build separately".to_string());
            }
        } else {
            g.generation = g.generation.wrapping_add(1);
            let generation = g.generation;
            let (tx, rx) = tokio::sync::watch::channel(None);
            let reg2 = std::sync::Arc::clone(&reg);
            let tx2 = tx.clone();
            let fut = build();
            let handle = tokio::spawn(async move {
                let result = fut.await;
                let publish = {
                    let mut g = reg2.lock().unwrap_or_else(|p| p.into_inner());
                    match g.inflight.as_ref() {
                        Some(f) if f.generation == generation => {
                            let shared = f.waiters > 1;
                            g.inflight = None;
                            Some(result.map(|v| (v, shared, ticket.clone())))
                        }
                        // Revoked or superseded: discard, never publish.
                        _ => None,
                    }
                };
                if let Some(outcome) = publish {
                    let _ = tx2.send(Some(outcome));
                }
            });
            g.inflight = Some(InFlight { key, generation, waiters: 1, tx, abort: handle.abort_handle() });
            (rx, generation)
        }
    };
    let mut guard = WaiterGuard { reg, generation, done: false };
    loop {
        if let Some(outcome) = rx.borrow().clone() {
            guard.done = true;
            return outcome;
        }
        if rx.changed().await.is_err() {
            guard.done = true;
            return Err("session tunnel build ended without a result".to_string());
        }
    }
}

/// Session-class tunnel with lease sharing. Returns the adapter, the RSD
/// handshake, and whether other lease holders share this adapter.
pub async fn fresh_session_tunnel() -> Result<(AdapterHandle, RsdHandshake, bool, LeaseTicket)> {
    // Capture the ticket before building: a revoke during the build
    // invalidates the issued lease instead of publishing a live one.
    let Some(key) = lease_key() else {
        let ticket = LeaseTicket::current(session_registry(), None);
        let (a, h) = fresh_tunnel_as("session_open_tunnel").await?;
        // No-key (unpinned) build: a revoke or identity appearing during
        // the build must not publish this tunnel as current.
        ticket.check_identity()?;
        return Ok((a, h, false, ticket));
    };
    let fallback_ticket = LeaseTicket::current(session_registry(), Some(key.clone()));
    match acquire_lease(session_registry().clone(), key, || async {
        fresh_tunnel_as("session_open_tunnel").await.map_err(|e| e.to_string())
    })
    .await
    {
        Ok(((a, h), shared, ticket)) => {
            // Identity/endpoint changed while building: do not publish a
            // lease bound to the old verified identity.
            if ticket.key.is_some() && lease_key() != ticket.key {
                return Err(DeviceError::Idevice(
                    "session tunnel lease identity changed during build".into(),
                ));
            }
            ticket.check()?;
            Ok((a, h, shared, ticket))
        }
        Err(e) if e.starts_with("lease key mismatch") => {
            let (a, h) = fresh_tunnel_as("session_open_tunnel").await?;
            fallback_ticket.check_identity()?;
            Ok((a, h, false, fallback_ticket))
        }
        Err(e) => Err(DeviceError::Idevice(e)),
    }
}

struct Cached {
    adapter: AdapterHandle,
    handshake: RsdHandshake,
    /// Lease epoch this adapter was authenticated in; a revoke makes it
    /// unusable for new probes (they rebuild under the new epoch).
    epoch: u64,
    /// Verified identity key at commit; reuse only while unchanged.
    key: Option<LeaseKey>,
}

fn cache() -> &'static tokio::sync::Mutex<Option<Cached>> {
    static CACHE: OnceLock<tokio::sync::Mutex<Option<Cached>>> = OnceLock::new();
    CACHE.get_or_init(|| tokio::sync::Mutex::new(None))
}

/// Shared tunnel for short service queries and discovery keep-alive. Rebuilt when the
/// adapter has exited; callers that see a query fail should `invalidate()` once.
pub async fn cached_tunnel() -> Result<(AdapterHandle, RsdHandshake)> {
    cached_tunnel_as("unknown").await
}

pub async fn cached_tunnel_as(caller: &'static str) -> Result<(AdapterHandle, RsdHandshake)> {
    let (adapter, handshake, _ticket) = cached_tunnel_ticketed(caller).await?;
    Ok((adapter, handshake))
}

/// Cached tunnel plus the ticket of the epoch/identity it was
/// authenticated under, so probe callers can re-check after their query:
/// a late answer from a revoked epoch is discarded, never published as
/// new health / lock / rotation evidence.
pub(crate) async fn cached_tunnel_ticketed(
    caller: &'static str,
) -> Result<(AdapterHandle, RsdHandshake, LeaseTicket)> {
    let start = Instant::now();
    let epoch = current_epoch();
    let key = lease_key();
    let mut slot = cache().lock().await;
    if let Some(c) = slot.as_ref() {
        if !c.adapter.is_closed() && c.epoch == epoch && c.key == key {
            svc_diag("cache_reuse", caller, 0, svc_cache_gen(), start.elapsed().as_millis(), "hit");
            let ticket = LeaseTicket::at_epoch(session_registry(), epoch, key);
            return Ok((c.adapter.clone(), c.handshake.clone(), ticket));
        }
        *slot = None;
        let new_gen = SVC_CACHE_GEN.fetch_add(1, Ordering::Relaxed) + 1;
        svc_diag("cache_discard", caller, 0, new_gen, start.elapsed().as_millis(), "closed_or_revoked_or_identity_changed");
    } else {
        svc_diag("cache_miss", caller, 0, svc_cache_gen(), start.elapsed().as_millis(), "empty");
    }
    let (adapter, handshake) = fresh_tunnel_as(caller).await?;
    // Revoke / identity change during the build: do not commit or hand
    // out an adapter authenticated under the old generation.
    let ticket = LeaseTicket::at_epoch(session_registry(), epoch, key.clone());
    ticket.check_identity()?;
    *slot = Some(Cached { adapter: adapter.clone(), handshake: handshake.clone(), epoch, key });
    let new_gen = SVC_CACHE_GEN.fetch_add(1, Ordering::Relaxed) + 1;
    svc_diag("cache_commit", caller, SVC_BUILD_SEQ.load(Ordering::Relaxed), new_gen, start.elapsed().as_millis(), "committed");
    Ok((adapter, handshake, ticket))
}

pub async fn invalidate() {
    invalidate_as("unknown").await
}

pub async fn invalidate_as(caller: &'static str) {
    let start = Instant::now();
    let mut slot = cache().lock().await;
    let had = slot.is_some();
    *slot = None;
    let new_gen = SVC_CACHE_GEN.fetch_add(1, Ordering::Relaxed) + 1;
    svc_diag("cache_invalidate", caller, 0, new_gen, start.elapsed().as_millis(), if had { "had_entry" } else { "was_empty" });
}

async fn invalidate_epoch(epoch: u64, caller: &'static str) {
    let mut slot = cache().lock().await;
    if slot.as_ref().is_some_and(|c| c.epoch == epoch) {
        *slot = None;
        SVC_CACHE_GEN.fetch_add(1, Ordering::Relaxed);
        svc_diag("cache_invalidate", caller, 0, svc_cache_gen(), 0, "epoch_match");
    }
}

/// Connect an RSD shim service over the cached tunnel, rebuilding it once on failure.
pub async fn service<T: RsdService>() -> Result<T> {
    service_as::<T>("unknown").await
}

pub async fn service_as<T: RsdService>(caller: &'static str) -> Result<T> {
    Ok(service_ticketed_as::<T>(caller).await?.0)
}

/// Like [`service_as`], also returning the epoch ticket so the caller can
/// re-check after its query before publishing the answer.
pub(crate) async fn service_ticketed_as<T: RsdService>(
    caller: &'static str,
) -> Result<(T, LeaseTicket)> {
    // While unpaired, building a tunnel can mean a 180s Pair-Setup consent wait;
    // retrying it immediately just doubles the silence and re-prompts the phone.
    let attempts = if paired_on_disk() { 2 } else { 1 };
    for attempt in 0..attempts {
        let attempt_start = Instant::now();
        svc_diag("service_attempt", caller, 0, svc_cache_gen(), 0, if attempt == 0 { "attempt1" } else { "attempt2" });
        let (mut adapter, mut handshake, ticket) = cached_tunnel_ticketed(caller).await?;
        let connect_stage = crate::diag::DistinguishStage::start(
            caller, "connect_rsd", "cached", svc_cache_gen() as i64, attempt as u64 + 1);
        let connect_result = T::connect_rsd(&mut adapter, &mut handshake).await;
        connect_stage.finish(connect_result.is_ok());
        match connect_result {
            Ok(c) => {
                // Connect finished after a revoke: discard the service,
                // do not hand an old-epoch connection to the caller.
                ticket.check()?;
                svc_diag("service_ok", caller, 0, svc_cache_gen(), attempt_start.elapsed().as_millis(), "ok");
                return Ok((c, ticket));
            }
            Err(e) => {
                let e = DeviceError::from(e);
                log_err(&format!("RSD service connect (attempt {})", attempt + 1), &e);
                svc_diag("service_fail", caller, 0, svc_cache_gen(), attempt_start.elapsed().as_millis(), "connect_rsd_err");
                // A failure that lands after a revoke must not trigger a
                // rebuild/retry under the old request.
                ticket.check()?;
                invalidate_epoch(ticket.epoch, caller).await;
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

pub async fn lockdown_as(caller: &'static str) -> Result<LockdownClient> {
    service_as::<LockdownClient>(caller).await
}

pub(crate) async fn lockdown_ticketed_as(
    caller: &'static str,
) -> Result<(LockdownClient, LeaseTicket)> {
    service_ticketed_as::<LockdownClient>(caller).await
}

pub async fn passcode_locked() -> Result<bool> {
    passcode_locked_as("unknown").await
}

pub async fn passcode_locked_as(caller: &'static str) -> Result<bool> {
    let (mut client, ticket) = lockdown_ticketed_as(caller).await?;
    let query_stage = crate::diag::DistinguishStage::start(
        caller, "query", "cached", svc_cache_gen() as i64, 0);
    let query_result = client.get_value(Some("PasswordProtected"), None).await;
    query_stage.finish(query_result.is_ok());
    let v = query_result.map_err(|e| {
        let e = DeviceError::from(e);
        log_err("lockdown.remote.trusted PasswordProtected", &e);
        e
    })?;
    // Late answer from a revoked epoch: not new lock/health evidence.
    ticket.check()?;
    let locked = v
        .as_boolean()
        .ok_or_else(|| DeviceError::Idevice(format!("PasswordProtected: {v:?}")))?;
    log(&format!("lockdown.remote.trusted OK: PasswordProtected={locked}"));
    Ok(locked)
}

#[cfg(test)]
mod svc_diag_tests {
    use super::svc_diag_line;

    fn field<'a>(line: &'a str, key: &str) -> &'a str {
        line.split_whitespace().find_map(|kv| kv.strip_prefix(key).and_then(|v| v.strip_prefix('='))).unwrap_or("")
    }

    #[test]
    fn three_duplicate_build_callers_are_distinguishable() {
        // r19 shape: A session build cancelled, B keep-alive service build
        // committed to cache, C session build again ignoring cache.
        let lines = [
            svc_diag_line("build_start", "session_open_tunnel", 1, 0, 0, "start"),
            svc_diag_line("build_cancel", "session_open_tunnel", 1, 0, 10500, "cancelled"),
            svc_diag_line("service_attempt", "keep_alive", 0, 0, 0, "attempt2"),
            svc_diag_line("build_start", "keep_alive", 2, 0, 0, "start"),
            svc_diag_line("build_end", "keep_alive", 2, 1, 2616, "ok"),
            svc_diag_line("cache_commit", "keep_alive", 2, 1, 2616, "committed"),
            svc_diag_line("build_start", "session_open_tunnel", 3, 1, 0, "start"),
            svc_diag_line("build_end", "session_open_tunnel", 3, 1, 2744, "ok"),
        ];
        let builds: Vec<_> = lines.iter().filter(|l| field(l, "event") == "build_start").collect();
        assert_eq!(builds.len(), 3);
        assert_eq!(field(builds[0], "caller"), "session_open_tunnel");
        assert_eq!(field(builds[1], "caller"), "keep_alive");
        assert_eq!(field(builds[2], "caller"), "session_open_tunnel");
        let ids: Vec<_> = builds.iter().map(|l| field(l, "build_id")).collect();
        assert_eq!(ids, ["1", "2", "3"]);
        // Only B committed to cache; A cancelled, C built outside cache.
        assert_eq!(lines.iter().filter(|l| field(l, "event") == "cache_commit").count(), 1);
        assert_eq!(lines.iter().filter(|l| field(l, "event") == "build_cancel").count(), 1);
    }

    #[test]
    fn late_old_generation_build_is_traceable() {
        // A build that started at cache_gen=0 but ends after gen=1
        // committed is identifiable as late/old-generation from the log.
        let start = svc_diag_line("build_start", "probe_lock", 7, 0, 0, "start");
        let commit = svc_diag_line("cache_commit", "keep_alive", 8, 1, 900, "committed");
        let late_end = svc_diag_line("build_end", "probe_lock", 7, 1, 12000, "ok");
        assert!(field(&start, "cache_gen") < field(&commit, "cache_gen"));
        assert_eq!(field(&start, "build_id"), field(&late_end, "build_id"));
        assert_ne!(field(&start, "caller"), field(&commit, "caller"));
    }
}

#[cfg(test)]
mod lease_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering as AOrd};

    fn key(hash: u64) -> LeaseKey {
        LeaseKey {
            addr: "127.0.0.1:49152".parse().unwrap(),
            pairing_path: PathBuf::from("/tmp/rp-pairing.plist"),
            pairing_hash: hash,
            expected_udid: Some("UDID-1".into()),
        }
    }

    fn cache_test_lock() -> &'static tokio::sync::Mutex<()> {
        static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
        LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
    }

    fn registry() -> SharedRegistry<u64> {
        std::sync::Arc::new(std::sync::Mutex::new(LeaseRegistry::default()))
    }

    #[tokio::test(start_paused = true)]
    async fn same_key_builds_once_and_shares() {
        let reg = registry();
        let builds = std::sync::Arc::new(AtomicUsize::new(0));
        let mk = |builds: std::sync::Arc<AtomicUsize>| {
            move || async move {
                builds.fetch_add(1, AOrd::SeqCst);
                tokio::time::sleep(Duration::from_millis(500)).await;
                Ok(7u64)
            }
        };
        let a = tokio::spawn(acquire_lease(reg.clone(), key(1), mk(builds.clone())));
        tokio::task::yield_now().await;
        let b = tokio::spawn(acquire_lease(reg.clone(), key(1), mk(builds.clone())));
        let (ra, rb) = tokio::join!(a, b);
        assert_eq!(builds.load(AOrd::SeqCst), 1, "same key must build once");
        let ra = ra.unwrap().unwrap(); assert_eq!((ra.0, ra.1), (7, true)); assert!(ra.2.is_valid());
        let rb = rb.unwrap().unwrap(); assert_eq!((rb.0, rb.1), (7, true)); assert!(rb.2.is_valid());
    }

    #[tokio::test(start_paused = true)]
    async fn different_key_never_joins() {
        let reg = registry();
        let builds = std::sync::Arc::new(AtomicUsize::new(0));
        let b1 = builds.clone();
        let a = tokio::spawn(acquire_lease(reg.clone(), key(1), move || async move {
            b1.fetch_add(1, AOrd::SeqCst);
            tokio::time::sleep(Duration::from_millis(500)).await;
            Ok(1u64)
        }));
        tokio::task::yield_now().await;
        // Different pairing hash (identity/auth changed): refused join.
        let r = acquire_lease(reg.clone(), key(2), || async { Ok(2u64) }).await;
        assert!(r.unwrap_err().starts_with("lease key mismatch"));
        let a = a.await.unwrap().unwrap(); assert_eq!((a.0, a.1), (1, false));
        assert_eq!(builds.load(AOrd::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_deadline_cancel_b_still_succeeds() {
        let reg = registry();
        let builds = std::sync::Arc::new(AtomicUsize::new(0));
        let mk = |builds: std::sync::Arc<AtomicUsize>| {
            move || async move {
                builds.fetch_add(1, AOrd::SeqCst);
                tokio::time::sleep(Duration::from_secs(2)).await;
                Ok(9u64)
            }
        };
        // A waits with its own 300ms deadline (the 11s rule, scaled).
        let a = tokio::spawn(tokio::time::timeout(
            Duration::from_millis(300),
            acquire_lease(reg.clone(), key(1), mk(builds.clone())),
        ));
        tokio::task::yield_now().await;
        let b = tokio::spawn(acquire_lease(reg.clone(), key(1), mk(builds.clone())));
        assert!(a.await.unwrap().is_err(), "A hits its own deadline");
        assert_eq!(b.await.unwrap().unwrap().0, 9, "B unaffected by A's cancel");
        assert_eq!(builds.load(AOrd::SeqCst), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn all_waiters_cancel_aborts_build_and_clears() {
        let reg = registry();
        let dropped = std::sync::Arc::new(AtomicUsize::new(0));
        struct Guard(std::sync::Arc<AtomicUsize>);
        impl Drop for Guard {
            fn drop(&mut self) { self.0.fetch_add(1, AOrd::SeqCst); }
        }
        let d = dropped.clone();
        let a = tokio::spawn(tokio::time::timeout(
            Duration::from_millis(200),
            acquire_lease(reg.clone(), key(1), move || async move {
                let _g = Guard(d);
                tokio::time::sleep(Duration::from_secs(30)).await;
                Ok(1u64)
            }),
        ));
        tokio::task::yield_now().await;
        assert!(a.await.unwrap().is_err());
        tokio::task::yield_now().await;
        tokio::time::sleep(Duration::from_millis(1)).await;
        assert_eq!(dropped.load(AOrd::SeqCst), 1, "last waiter leaving aborts the build");
        assert!(reg.lock().unwrap().inflight.is_none(), "slot cleared, no orphan");
        // Next acquire is a fresh generation and can succeed.
        let r = acquire_lease(reg.clone(), key(1), || async { Ok(3u64) }).await;
        let r = r.unwrap(); assert_eq!((r.0, r.1), (3, false));
    }

    #[tokio::test(start_paused = true)]
    async fn silence_deadlines_are_independent() {
        let reg = registry();
        let mk = || async {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Ok(1u64)
        };
        let a = tokio::spawn(tokio::time::timeout(Duration::from_secs(1), acquire_lease(reg.clone(), key(1), mk)));
        tokio::task::yield_now().await;
        let b = tokio::spawn(tokio::time::timeout(Duration::from_secs(2), acquire_lease(reg.clone(), key(1), mk)));
        assert!(a.await.unwrap().is_err());
        assert!(b.await.unwrap().is_err());
        tokio::task::yield_now().await;
        assert!(reg.lock().unwrap().inflight.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn build_failure_shared_then_next_rebuilds() {
        let reg = registry();
        let builds = std::sync::Arc::new(AtomicUsize::new(0));
        let mk = |builds: std::sync::Arc<AtomicUsize>| {
            move || async move {
                let n = builds.fetch_add(1, AOrd::SeqCst);
                tokio::time::sleep(Duration::from_millis(100)).await;
                if n == 0 { Err("dial failed".to_string()) } else { Ok(5u64) }
            }
        };
        let a = tokio::spawn(acquire_lease(reg.clone(), key(1), mk(builds.clone())));
        tokio::task::yield_now().await;
        let b = tokio::spawn(acquire_lease(reg.clone(), key(1), mk(builds.clone())));
        assert!(a.await.unwrap().is_err());
        assert!(b.await.unwrap().is_err());
        assert_eq!(builds.load(AOrd::SeqCst), 1);
        let r = acquire_lease(reg.clone(), key(1), mk(builds.clone())).await;
        let r = r.unwrap(); assert_eq!((r.0, r.1), (5, false));
        assert_eq!(builds.load(AOrd::SeqCst), 2, "failure does not poison the next acquire");
    }

    #[tokio::test(start_paused = true)]
    async fn revoke_fails_waiters_and_late_completion_discarded() {
        let reg = registry();
        let a = tokio::spawn(acquire_lease(reg.clone(), key(1), || async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(1u64)
        }));
        tokio::task::yield_now().await;
        revoke_registry(&reg);
        let r = a.await.unwrap();
        assert!(r.unwrap_err().contains("revoked"));
        // A new generation builds fresh; the revoked build never publishes.
        let r = acquire_lease(reg.clone(), key(1), || async { Ok(2u64) }).await;
        let r = r.unwrap(); assert_eq!((r.0, r.1), (2, false)); assert!(r.2.is_valid(), "new epoch ticket valid");
    }


    #[tokio::test]
    async fn cached_tunnel_after_revoke_is_not_reused() {
        let _cache_guard = cache_test_lock().lock().await;
        if addr().is_some() { return; } // offline only: rebuild must fail NotConnected, never dial
        let (ours, _peer) = tokio::io::duplex(4096);
        let ip = |n: u16| std::net::IpAddr::V6(std::net::Ipv6Addr::new(0xfd00,0,0,0,0,0,0,n));
        let adapter = idevice::tcp::adapter::Adapter::new(Box::new(ours), ip(1), ip(2)).to_async_handle();
        {
            let mut slot = cache().lock().await;
            *slot = Some(Cached { adapter, handshake: RsdHandshake { services: Default::default(), protocol_version: 0, properties: Default::default(), uuid: String::new() }, epoch: current_epoch(), key: lease_key() });
        }
        revoke_session_leases();
        let r = cached_tunnel_as("probe_lock").await;
        assert!(r.is_err(), "cached adapter from revoked epoch must not be handed out again");
        invalidate_as("probe_lock").await;
    }


    #[tokio::test]
    async fn ticket_identity_gate_rejects_changed_identity_and_revoked_epoch() {
        let reg = registry();
        let done = acquire_lease(reg.clone(), key(1), || async { Ok(1u64) }).await.unwrap();
        // Global lease_key() (env/pairing on this host) is not key(1):
        // publish gate must refuse even though epoch check passes.
        assert!(done.2.check().is_ok());
        assert!(done.2.check_identity().is_err());
        revoke_registry(&reg);
        assert!(done.2.check_identity().is_err());
    }

    #[tokio::test]
    async fn cached_invalidate_drops_cache_reference_last_clone_ends_driver() {
        let _cache_guard = cache_test_lock().lock().await;
        use tokio::io::AsyncReadExt;
        let (ours, mut peer) = tokio::net::UnixStream::pair().unwrap();
        let ip = |n: u16| std::net::IpAddr::V6(std::net::Ipv6Addr::new(0xfd00,0,0,0,0,0,0,n));
        let adapter = idevice::tcp::adapter::Adapter::new(Box::new(ours), ip(1), ip(2)).to_async_handle();
        let watcher = adapter.clone();
        {
            let mut slot = cache().lock().await;
            *slot = Some(Cached { adapter, handshake: RsdHandshake { services: Default::default(), protocol_version: 0, properties: Default::default(), uuid: String::new() }, epoch: current_epoch(), key: lease_key() });
        }
        invalidate_as("probe_lock").await;
        assert!(cache().lock().await.is_none());
        let mut buf = [0u8; 16];
        assert!(tokio::time::timeout(Duration::from_millis(200), peer.read(&mut buf)).await.is_err(),
            "EOF before last clone drops");
        drop(watcher);
        let n = tokio::time::timeout(Duration::from_secs(3), peer.read(&mut buf)).await
            .expect("EOF after last clone").unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn cached_probe_connect_failure_after_revoke_does_not_retry_rebuild() {
        let _cache_guard = cache_test_lock().lock().await;
        use tokio::io::AsyncReadExt;
        if addr().is_some() { return; }
        let (ours, mut peer) = tokio::io::duplex(65536);
        let ip = |n: u16| std::net::IpAddr::V6(std::net::Ipv6Addr::new(0xfd00,0,0,0,0,0,0,n));
        let adapter = idevice::tcp::adapter::Adapter::new(Box::new(ours), ip(1), ip(2)).to_async_handle();
        let mut handshake = RsdHandshake { services: Default::default(), protocol_version: 0, properties: Default::default(), uuid: String::new() };
        handshake.services.insert(
            "com.apple.mobile.lockdown.remote.trusted".into(),
            idevice::rsd::RsdService { entitlement: String::new(), port: 62078, uses_remote_xpc: false, features: None, service_version: None },
        );
        {
            let mut slot = cache().lock().await;
            *slot = Some(Cached { adapter, handshake, epoch: current_epoch(), key: lease_key() });
        }
        let task = tokio::spawn(passcode_locked_as("probe_lock"));
        let mut buf = [0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut buf)).await
            .expect("probe connect bytes").unwrap();
        assert!(n > 0, "connect request issued");
        revoke_session_leases();
        drop(peer);
        let r = tokio::time::timeout(Duration::from_secs(5), task).await
            .expect("probe must finish").unwrap();
        let e = r.unwrap_err().to_string();
        assert!(e.contains("revoked"), "expected revoked, got: {e}");
        invalidate_as("probe_lock").await;
    }

    #[tokio::test(start_paused = true)]
    async fn completed_lease_ticket_revoked_only_its_epoch() {
        let reg = registry();
        let old = acquire_lease(reg.clone(), key(1), || async { Ok(1u64) }).await.unwrap();
        assert!(old.2.check().is_ok());
        // A later acquire in the same epoch does not invalidate it.
        let also = acquire_lease(reg.clone(), key(1), || async { Ok(2u64) }).await.unwrap();
        assert!(old.2.is_valid() && also.2.is_valid());
        revoke_registry(&reg);
        assert!(old.2.check().is_err(), "revoked epoch ticket must fail the gate");
        assert!(also.2.check().is_err());
        // Leases issued after the revoke carry the new epoch and work.
        let new = acquire_lease(reg.clone(), key(1), || async { Ok(3u64) }).await.unwrap();
        assert!(new.2.check().is_ok(), "revoke affects only its generation");
        assert!(old.2.check().is_err(), "old ticket stays revoked");
    }

    #[tokio::test(start_paused = true)]
    async fn independent_lease_registry_long_300() {
        use std::sync::Arc;
        use tokio::time::{Duration, Instant, timeout};
        let reg = registry();
        let builds = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicUsize::new(0));
        struct Active(Arc<AtomicUsize>, Arc<AtomicUsize>);
        impl Drop for Active {
            fn drop(&mut self) {
                self.0.fetch_sub(1, AOrd::SeqCst);
                self.1.fetch_add(1, AOrd::SeqCst);
            }
        }
        let make = |delay: Duration, value: u64, fail: bool| {
            let (builds, active, dropped) = (builds.clone(), active.clone(), dropped.clone());
            move || async move {
                builds.fetch_add(1, AOrd::SeqCst);
                active.fetch_add(1, AOrd::SeqCst);
                let _guard = Active(active, dropped);
                tokio::time::sleep(delay).await;
                if fail { Err("synthetic build failure".into()) } else { Ok(value) }
            }
        };
        async fn wait_for(reg: &SharedRegistry<u64>, n: usize) {
            for _ in 0..1000 {
                if reg.lock().unwrap().inflight.as_ref().is_some_and(|f| f.waiters == n) { return; }
                tokio::task::yield_now().await;
            }
            panic!("never reached {n} waiters");
        }
        let mut rng: u64 = 975068;
        for round in 0..300u64 {
            rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
            let mode = rng % 6;
            let start = Instant::now();
            let before = builds.load(AOrd::SeqCst);
            let (delay, a_budget, fail) = match mode {
                0 => (Duration::from_millis(400), Duration::from_secs(11), false),
                1 => (Duration::from_secs(2), Duration::from_secs(1), false),
                2 | 3 => (Duration::from_secs(60), Duration::from_secs(1), false),
                4 => (Duration::from_millis(300), Duration::from_secs(11), true),
                _ => (Duration::from_millis(400), Duration::from_secs(11), false),
            };
            let a = tokio::spawn(timeout(a_budget, acquire_lease(reg.clone(), key(1), make(delay, round, fail))));
            wait_for(&reg, 1).await;
            let mut new_acquires = 0;
            let mut errors = 0;
            let mut cancelled = 0;
            let mut success = 0;
            if mode == 5 {
                let b = acquire_lease(reg.clone(), key(2), make(delay, round+1, false)).await;
                assert!(b.unwrap_err().contains("lease key mismatch"));
                errors += 1;
                assert_eq!(a.await.unwrap().unwrap().unwrap().0, round);
                success += 1;
            } else {
                let b = tokio::spawn(timeout(Duration::from_secs(11), acquire_lease(reg.clone(), key(1), make(delay, round, fail))));
                wait_for(&reg, 2).await;
                if mode == 3 {
                    while active.load(AOrd::SeqCst) != 1 { tokio::task::yield_now().await; }
                    revoke_registry(&reg);
                }
                for x in [a.await.unwrap(), b.await.unwrap()] {
                    match x {
                        Ok(Ok(v)) => { assert_eq!(v.0,round,"wrong build result round {round}"); success += 1; }
                        Ok(Err(_)) => errors += 1,
                        Err(_) => cancelled += 1,
                    }
                }
                assert_eq!((success,errors,cancelled),match mode {
                    0=>(2,0,0), 1=>(1,0,1), 2=>(0,0,2), 3|4=>(0,2,0), _=>unreachable!()
                },"round {round} mode {mode}");
            }
            for _ in 0..1000 {
                if active.load(AOrd::SeqCst)==0 { break; }
                tokio::task::yield_now().await;
            }
            assert!(reg.lock().unwrap().inflight.is_none(),"round {round}: slot residual");
            assert_eq!(active.load(AOrd::SeqCst),0,"round {round}: build residual");
            assert_eq!(builds.load(AOrd::SeqCst)-before,1,"round {round}: duplicate construction");
            if matches!(mode,2|3|4) {
                let next = acquire_lease(reg.clone(), key(1), make(Duration::ZERO, round+1000, false)).await.unwrap();
                assert_eq!(next.0,round+1000);
                new_acquires += 1;
            }
            assert!(reg.lock().unwrap().inflight.is_none());
            assert_eq!(active.load(AOrd::SeqCst),0);
            assert_eq!(builds.load(AOrd::SeqCst),dropped.load(AOrd::SeqCst));
            println!("LEASE_LONG {}", serde_json::json!({
                "round": round, "seed":975068, "mode":mode, "success":success,
                "errors":errors, "cancelled":cancelled, "builds":builds.load(AOrd::SeqCst)-before,
                "recovery_builds":new_acquires,"virtual_ms":start.elapsed().as_millis(),
                "active_after_drop":active.load(AOrd::SeqCst), "slot_empty":true
            }));
        }
    }
}
