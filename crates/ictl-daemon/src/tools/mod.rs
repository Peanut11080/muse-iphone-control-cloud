//! 各工具请求的实现：优先 WDA，WDA 连不上时坐标类操作退到 HID。调用方持有设备锁。

pub(crate) mod feed_settle;
mod input;
mod keys;
mod launch;
mod native;
mod observe;
mod scroll;

pub(crate) use input::{Stroke, TapTarget};

use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::Engine;
use ictl_device::{
    AppInfo, Button, ClipboardRestore, DeviceError, HidSession, Rotation, ScreenSize, Tunnel, apps, hid::ascii_to_usage,
};
use ictl_imaging::{self as imaging, fmt_g};
use ictl_ui::{self as elements, TapPoint, Tree};
use ictl_unlock::UnlockError;
use ictl_wda::client::SPRINGBOARD;
use ictl_wda::http::DeviceTransport;
use ictl_wda::{Launch, WdaClient, WdaError};

use crate::core::{After, Daemon, Inner, LastRead, Route, hid_supported, wda_down, wda_unavailable};
use crate::error::Error;
use crate::notify::Event;
use crate::protocol::{Delivery, FailureStage};
use crate::protocol::{ElementData, StatusData};
use crate::protocol::{Response, TouchPhase};
use observe::*;
pub(crate) use observe::{Repeats, Seen};

/// Diagnostic-only stage timer: a dropped async future still reports the last unfinished stage.
struct AxDiagStage {
    stage: &'static str,
    attempt: Option<(u32, bool)>,
    started: tokio::time::Instant,
    outcome: &'static str,
}

impl AxDiagStage {
    fn new(stage: &'static str) -> Self {
        Self { stage, attempt: None, started: tokio::time::Instant::now(), outcome: "cancel" }
    }

    fn attempt(number: u32, confirming: bool) -> Self {
        let mut stage = Self::new("retry_attempt");
        stage.attempt = Some((number, confirming));
        stage
    }

    fn finish(mut self, outcome: &'static str) {
        self.outcome = outcome;
    }
}

impl Drop for AxDiagStage {
    fn drop(&mut self) {
        let elapsed_ms = self.started.elapsed().as_millis();
        if let Some((number, confirming)) = self.attempt {
            tracing::info!(
                "ax_diag attempt={} confirming={} stage={} outcome={} elapsed_ms={}",
                number, confirming, self.stage, self.outcome, elapsed_ms
            );
        } else {
            tracing::info!("ax_diag stage={} outcome={} elapsed_ms={}", self.stage, self.outcome, elapsed_ms);
        }
    }
}

/// 锁屏后至少等这么久再自动解锁：锁屏过渡没走完就唤醒，WDA 第一下上滑卡约 16 秒后报 `point.x != INFINITY`
pub(crate) const LOCK_SETTLE: Duration = Duration::from_secs(3);
/// Short TTL for recently confirmed unlocked state (cleared immediately on lock, reconnect, or check error)
const UNLOCK_CACHE_TTL: Duration = Duration::from_millis(1500);
/// 元素少于这么多个就按画面判断是否稳定（游戏只有几个状态栏元素；普通 App 页面通常几十个）
const VISUAL_SETTLE_BELOW: usize = 12;
/// 两帧缩略图平均逐像素差低于这个值算静止（0～255）。游戏背景的轻微摆动约 1～2，消除动画几十
const VISUAL_STILL: f64 = 3.0;
/// 整体静止时，某一小块的平均差超过这个值算「还有一小块在动」（加载圈、小动画）。完全没动的两帧差是 0。
/// 只在画面大部分是空白时才提醒（[`imaging::mostly_blank`]），游戏、地图的待机动画不算
const LOCAL_MOTION: f64 = 4.0;
/// 等界面稳定时，前后两次元素位置差不超过这么多点就算没动（惯性滚动的尾巴）
const STILL_TOLERANCE: i64 = 3;
/// 滑动后最多等这么久让列表停下（快速滑动的惯性滚动约 2 秒）
const SCROLL_SETTLE: Duration = Duration::from_millis(2500);
/// 滑动时读到的树这么久之内还能当 settle 比较的起点
const SWIPED_TREE_FRESH: Duration = Duration::from_secs(1);
/// WDA 不可用时 status 里说明哪些功能用不了
const NEEDS_WDA: &str =
    "读界面元素、按名字点击、启动 App 要等 WDA 恢复；输入中文改经剪贴板粘贴，要点手机弹出的「允许粘贴」";
const NEEDS_WDA_EN: &str = "reading elements, tapping by text and launching apps wait until WDA is back; non-ASCII text is pasted through the pasteboard instead, which needs a tap on the phone's “Allow Paste” prompt";
/// HID 粘贴后过这么久还原剪贴板：留时间给调用方截图、点「允许粘贴」（Poki 等 45 秒）
pub(crate) const PASTE_RESTORE_AFTER: Duration = Duration::from_secs(45);
/// 按 Home 后最多等这么久，确认主屏到了前台（iPhone 12 mini 上 IOHID 的 Home 约 1.3～1.5 秒）
const HOME_SETTLE: Duration = Duration::from_secs(2);
/// Per-attempt PNG fetch cap: normal fetches 2.5-7.7s measured; beyond 9s
/// the connection is treated as dead rather than waiting the device 30s.
const PNG_FETCH_TIMEOUT: Duration = Duration::from_secs(9);
/// Hard screenshot deadline from the screenshot entry (monotonic clock):
/// frame wait, shared-recovery wait and every PNG attempt draw from this
/// one remaining budget, never re-timed. 13s leaves room for a ~3s tap
/// plus image processing inside the 20s round bound; a normal PNG
/// (2s frame wait + up to 7.7s fetch) still fits.
pub(crate) const SCREENSHOT_DEADLINE: Duration = Duration::from_secs(13);
/// A retry (shared recovery + fresh capture) only starts when the
/// remaining budget can still hold a normal PNG fetch.
const PNG_MIN_RETRY_REMAINING: Duration = Duration::from_secs(6);
fn screenshot_remaining(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}
/// The screenshot deadline runs from when the request arrived
/// (`queued_at`), not from when it finally got the device lock:
/// queueing behind a supervision round (attach + developer-mode +
/// preparing) otherwise sits outside the budget entirely -- a
/// measured cold screenshot queued 10.2 s, then spent a fresh 13 s
/// budget, for 20.6 s end to end.
pub(crate) fn screenshot_deadline_from(queued_at: Instant) -> Instant {
    queued_at + SCREENSHOT_DEADLINE
}
/// Exhausted screenshot budget: refuse before any capture/cache path.
/// A zero-duration `timeout` still polls a ready future once, so every
/// stage must check this explicitly instead of relying on timeout(0).
pub(crate) fn screenshot_deadline_error() -> Error {
    ictl_l10n::tr!(
        "截图截止已到（排队或查锁屏超时），未开始抓图",
        "Screenshot deadline exceeded before capture (queueing or lock probe)"
    )
    .into()
}
fn screenshot_check_deadline(deadline: Instant) -> crate::error::Result<()> {
    if screenshot_remaining(deadline).is_zero() {
        return Err(screenshot_deadline_error());
    }
    Ok(())
}
/// Per-attempt fetch cap: the 9s unresponsive cap, further bounded by
/// whatever is left of the screenshot deadline.
fn png_attempt_budget(deadline: Instant) -> Duration {
    PNG_FETCH_TIMEOUT.min(screenshot_remaining(deadline))
}
fn png_retry_fits_budget(deadline: Instant) -> bool {
    screenshot_remaining(deadline) >= PNG_MIN_RETRY_REMAINING
}
/// Hard pre-send deadline for one tap, from the tap request entry
/// (monotonic clock): the lock/rotation probe, its ensure-unlocked
/// fallback, the HID orientation check and waiting on / leading the
/// shared session recovery all draw from this one remaining budget,
/// never re-timed per stage. Measured normal stages: probe ~1.7s,
/// HID open ~2.1s, send ~50ms; a slow-but-successful recovery tap
/// took ~10.2s end to end. 11s therefore does not kill normal slow
/// links, while silent probes can no longer stack 5s + 5s + a fresh
/// 13s orientation screenshot into ~29s. The send itself is not
/// bounded by this deadline: once sent, delivery-unknown is reported
/// as such and never re-tapped.
const TAP_PRESEND_DEADLINE: Duration = Duration::from_secs(11);
fn tap_remaining(deadline: Option<Instant>) -> Option<Duration> {
    deadline.map(|d| d.saturating_duration_since(Instant::now()))
}
/// Budget exhausted before anything was sent: explicit NotSent.
fn tap_budget_error() -> Error {
    Error::preflight(ictl_l10n::tr!(
        "点按发送前等待超过总预算，未发送",
        "Tap pre-send wait exceeded its deadline; the tap was not sent"
    ))
}
/// Runs one pre-send stage bounded by whatever is left of the tap
/// deadline (unbounded when `deadline` is None, i.e. other gestures).
/// A stage that would start with no budget left does not start.
async fn tap_stage<T>(
    deadline: Option<Instant>,
    fut: impl std::future::Future<Output = crate::error::Result<T>>,
) -> crate::error::Result<T> {
    match tap_remaining(deadline) {
        None => fut.await,
        Some(left) if left.is_zero() => Err(tap_budget_error()),
        Some(left) => match tokio::time::timeout(left, fut).await {
            Ok(r) => r,
            Err(_) => Err(tap_budget_error()),
        },
    }
}

/// Pure-diagnostic orientation-check logging (no behaviour change):
/// one unified exit line per check plus PNG capture start/end/cancel,
/// so a NotSent can be attributed to the exact guard sub-condition
/// instead of inferred from error text and timing. Records only
/// booleans, dimensions, ages and generation/display match flags —
/// never frame data or private content. No added waits, locks or
/// retries; direction criteria and send behaviour are unchanged.
static ORIENTATION_DIAG_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

/// Evidence snapshot for one orientation exit, captured before the
/// production filter discards it.
#[derive(Clone, Copy, Default)]
pub(crate) struct OrientationEvidenceDiag {
    pub present: bool,
    pub age_ms: i64,
    pub rotation_deg: i64,
    pub generation_match: bool,
    pub display_id_present: bool,
    pub display_id_match: bool,
    pub display_deg: i64,
    pub session_rebuilt: bool,
}

/// Primary guard sub-condition, in the order the production filter
/// would reject. All booleans are also logged, so overlapping
/// conditions stay distinguishable.
pub(crate) fn orientation_exit_reason(
    w: u32,
    h: u32,
    ev: &OrientationEvidenceDiag,
) -> &'static str {
    if w == 0 || h == 0 || w == h {
        return "invalid_size";
    }
    if !ev.present {
        return "evidence_missing";
    }
    if !ev.generation_match {
        return "generation_mismatch";
    }
    if !ev.display_id_present {
        return "display_id_missing";
    }
    if !ev.display_id_match {
        return "display_id_mismatch";
    }
    if ev.age_ms > HID_ROTATION_MAX_AGE.as_millis() as i64 {
        return "evidence_expired";
    }
    if ev.session_rebuilt {
        return "session_rebuilt";
    }
    if ev.display_deg < 0 {
        return "display_deg_missing";
    }
    if ev.display_deg != ev.rotation_deg {
        return "display_deg_mismatch";
    }
    let landscape = ev.rotation_deg == 90 || ev.rotation_deg == 270;
    if landscape != (w > h) {
        return "class_mismatch";
    }
    "ok"
}

pub(crate) struct OrientationDiag {
    id: u64,
    started: Instant,
    generation_before: u64,
    logged: bool,
    #[cfg(test)]
    sink: Option<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
}

impl OrientationDiag {
    fn start(generation_before: u64, already_probed: bool, remaining_ms: i64) -> Self {
        let d = Self {
            id: ORIENTATION_DIAG_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            started: Instant::now(),
            generation_before,
            logged: false,
            #[cfg(test)]
            sink: None,
        };
        d.emit(&format!(
            "align event=orientation_diag_start diag_id={} generation_before={} already_probed={} remaining_budget_ms={}",
            d.id, generation_before, already_probed, remaining_ms
        ));
        d
    }
    #[cfg(test)]
    fn start_collecting(generation_before: u64, sink: std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> Self {
        let mut d = Self::start(generation_before, false, -1);
        d.sink = Some(sink);
        d
    }
    fn emit(&self, line: &str) {
        #[cfg(test)]
        if let Some(sink) = &self.sink {
            sink.lock().unwrap().push(line.to_string());
            return;
        }
        tracing::info!("{line}");
    }
    fn exit(&mut self, source: &str, reason: &str, generation: u64, extra: &str) {
        self.logged = true;
        self.emit(&format!(
            "align event=orientation_diag_exit diag_id={} source={} reason={} elapsed_ms={} generation_before={} generation={} {}",
            self.id, source, reason, self.started.elapsed().as_millis(), self.generation_before, generation, extra
        ));
    }
}

impl Drop for OrientationDiag {
    fn drop(&mut self) {
        if !self.logged {
            self.emit(&format!(
                "align event=orientation_diag_exit diag_id={} source=none reason=cancelled elapsed_ms={} generation_before={} generation=-1",
                self.id, self.started.elapsed().as_millis(), self.generation_before
            ));
        }
    }
}

/// PNG capture guard: start line before the fetch await, end line
/// with outcome ok/err, cancel line from Drop when an outer deadline
/// abandons the future. `image_obtained` says whether PNG bytes were
/// actually received.
pub(crate) struct PngDiag {
    id: u64,
    started: Instant,
    budget_ms: u128,
    generation: u64,
    finished: bool,
    #[cfg(test)]
    sink: Option<std::sync::Arc<std::sync::Mutex<Vec<String>>>>,
}

impl PngDiag {
    fn start(budget: Duration, generation: u64) -> Self {
        let d = Self {
            id: ORIENTATION_DIAG_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            started: Instant::now(),
            budget_ms: budget.as_millis(),
            generation,
            finished: false,
            #[cfg(test)]
            sink: None,
        };
        d.emit(&format!(
            "align event=png_capture_start diag_id={} budget_ms={} generation={}",
            d.id, d.budget_ms, generation
        ));
        d
    }
    #[cfg(test)]
    fn start_collecting(budget: Duration, generation: u64, sink: std::sync::Arc<std::sync::Mutex<Vec<String>>>) -> Self {
        let mut d = Self::start(budget, generation);
        d.sink = Some(sink);
        d
    }
    fn emit(&self, line: &str) {
        #[cfg(test)]
        if let Some(sink) = &self.sink {
            sink.lock().unwrap().push(line.to_string());
            return;
        }
        tracing::info!("{line}");
    }
    fn finish(mut self, outcome: &str, image_obtained: bool, bytes: usize) {
        self.finished = true;
        self.emit(&format!(
            "align event=png_capture_end diag_id={} outcome={} image_obtained={} bytes={} elapsed_ms={} budget_ms={} generation={}",
            self.id, outcome, image_obtained, bytes, self.started.elapsed().as_millis(), self.budget_ms, self.generation
        ));
    }
}

impl Drop for PngDiag {
    fn drop(&mut self) {
        if !self.finished {
            self.emit(&format!(
                "align event=png_capture_end diag_id={} outcome=cancel image_obtained=false bytes=0 elapsed_ms={} budget_ms={} generation={}",
                self.id, self.started.elapsed().as_millis(), self.budget_ms, self.generation
            ));
        }
    }
}

/// 按电源键后最多等这么久，等 WDA 报锁屏（iPhone 12 mini 实测约 1 秒）
const LOCK_WAIT: Duration = Duration::from_secs(3);

/// How long the read-only lock/rotation probe gets alone before the
/// shared session recovery is started beside it. A hot lockdown probe
/// answers in ~7-450ms; a silent one otherwise burns its full 3-5s
/// timeout before recovery (measured 5.7-11.3s even when it succeeds)
/// even starts, and probe + recovery serially cannot fit the 11s tap
/// pre-send deadline on a cold session.
const PROBE_GRACE: Duration = Duration::from_millis(500);

/// How fresh successful communication evidence must be for an open
/// HID session to count as confirmed live (fast path, serial probe).
/// Older than this — or none at all — the session is unconfirmed
/// however `hid_open` reads: an idle RST leaves the flag set on a
/// dead connection, and trusting it serially burned the probe's
/// full 1.8-5.0s before recovery started (cold taps never reached
/// the probe/recovery race). Unconfirmed goes through the probe +
/// PROBE_GRACE shared-recovery race instead. 20s keeps continuous
/// tap/screenshot rounds confirmed while a 60s idle is not.
const SESSION_EVIDENCE_TTL: Duration = Duration::from_secs(20);

/// Whether the current session may take the fast path: HID open
/// *and* fresh successful-communication evidence for this session
/// generation. Pure, so the stale-flag case is unit-testable.
fn session_confirmed_live(hid_open: bool, hid: &crate::core::HidState, now: Instant) -> bool {
    hid_open && hid.confirmed_live(now, SESSION_EVIDENCE_TTL)
}

/// The evidence a verified HID rotation was determined under: the HID
/// session generation, the published display view (id + rotation), and
/// the confirmed-rotation record at that moment. Opening the session
/// (`hid_by`) can rebuild it (generation bump via teardown) or refresh
/// the active display (view cleared/replaced) after verification and
/// before the send; a rotation verified under evidence that has since
/// changed must not be sent. Re-checked immediately before the send
/// closure runs, under the same pre-send deadline (no re-timing, no
/// re-probe, no re-tap: mismatch is `Delivery::NotSent`).
#[derive(Clone, PartialEq, Eq, Debug)]
struct OrientationEvidence {
    rotation: Rotation,
    generation: u64,
    display: Option<(String, u16)>,
    confirmed: Option<(Rotation, u64, Option<String>)>,
}

impl OrientationEvidence {
    fn capture(g: &Inner, rotation: Rotation) -> Self {
        Self {
            rotation,
            generation: g.session.hid.generation,
            display: g.dev.display.as_ref().map(|v| (v.id.clone(), v.rotation)),
            confirmed: g
                .dev
                .confirmed_rotation()
                .map(|c| (c.rotation, c.generation, c.display_id.clone())),
        }
    }

    fn still_valid(&self, g: &Inner) -> bool {
        *self == Self::capture(g, self.rotation)
    }
}

/// Outcome of racing the read-only probe against the one shared
/// recovery under the tap's single pre-send deadline.
enum ProbeRace<P, R> {
    /// Probe answered within the grace window: the recovery future
    /// was never polled, so no session was rebuilt speculatively.
    ProbeOnly(P),
    /// Probe answered after recovery had started; both finished
    /// inside the deadline.
    Both(P, R),
    /// Recovery finished first: the probe future is dropped, so a
    /// late probe answer can neither overwrite the recovered session
    /// nor trigger a second send.
    Recovered(R),
    /// The shared deadline expired. Both futures are dropped, so
    /// nothing can send late. `recovery_started` tells the caller a
    /// half-open session may need dropping.
    TimedOut { recovery_started: bool },
}

/// Probe first for `grace`; if it has not answered, start `recovery`
/// beside it. Both draw from the same `deadline` — neither is
/// re-timed. Once recovery has started it is awaited even if the
/// probe then answers (the send needs that session); if recovery
/// answers first the probe is dropped unread.
async fn race_probe_recovery<P, R>(
    probe: impl std::future::Future<Output = P>,
    recovery: impl std::future::Future<Output = R>,
    grace: Duration,
    deadline: Instant,
) -> ProbeRace<P, R> {
    let mut probe = Box::pin(probe);
    let grace_left = grace.min(deadline.saturating_duration_since(Instant::now()));
    match tokio::time::timeout(grace_left, &mut probe).await {
        Ok(p) => return ProbeRace::ProbeOnly(p),
        Err(_) if Instant::now() >= deadline => {
            return ProbeRace::TimedOut { recovery_started: false };
        }
        Err(_) => {}
    }
    tracing::info!("align event=probe_silent_recovery_started grace_ms={}", grace.as_millis());
    let mut recovery = Box::pin(recovery);
    let mut probe_done: Option<P> = None;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return ProbeRace::TimedOut { recovery_started: true };
        }
        tokio::select! {
            biased;
            r = &mut recovery => {
                return match probe_done {
                    Some(p) => ProbeRace::Both(p, r),
                    None => ProbeRace::Recovered(r),
                };
            }
            p = &mut probe, if probe_done.is_none() => {
                probe_done = Some(p);
            }
            _ = tokio::time::sleep(left) => {
                return ProbeRace::TimedOut { recovery_started: true };
            }
        }
    }
}

/// Converts a protocol [`crate::protocol::ElementSelector`] + `text` into an [`elements::Selector`]
pub(super) fn ui_selector<'a>(text: &'a str, sel: &'a crate::protocol::ElementSelector) -> elements::Selector<'a> {
    let mode = match sel.mode {
        crate::protocol::MatchMode::Auto => elements::MatchMode::Auto,
        crate::protocol::MatchMode::Exact => elements::MatchMode::Exact,
        crate::protocol::MatchMode::Contains => elements::MatchMode::Contains,
    };
    elements::Selector { text, kind: sel.kind.as_deref(), id: sel.id.as_deref(), mode }
}

/// Human-readable description of a selector target; matches plain `text` verbatim when no extra filters are set
pub(super) fn describe_selector(text: &str, sel: &crate::protocol::ElementSelector) -> String {
    if sel.is_empty() {
        return text.to_owned();
    }
    let mut parts = Vec::new();
    if !text.is_empty() {
        parts.push(format!("\"{text}\""));
    }
    if let Some(kind) = sel.kind.as_deref().filter(|s| !s.is_empty()) {
        parts.push(format!("kind={kind}"));
    }
    if let Some(id) = sel.id.as_deref().filter(|s| !s.is_empty()) {
        parts.push(format!("id=\"{id}\""));
    }
    match sel.mode {
        crate::protocol::MatchMode::Auto => {}
        crate::protocol::MatchMode::Exact => parts.push("match=exact".to_owned()),
        crate::protocol::MatchMode::Contains => parts.push("match=contains".to_owned()),
    }
    parts.join(", ")
}

impl Daemon {
    /// 配置了密码就在锁屏时自动解锁；没配置而手机锁着则报错（与 toolkit 一致）
    pub(crate) async fn ensure_unlocked(&self, g: &mut Inner) -> crate::error::Result<()> {
        if unlock_cache_fresh(g.cache.unlocked_at, g.dev.last_lock, Instant::now()) {
            return Ok(());
        }
        let cfg = self.unlock_cfg(g.conn.device().map(|d| d.udid.as_str()));
        let t0 = Instant::now();
        if let Some(left) = g.dev.last_lock.and_then(|t| LOCK_SETTLE.checked_sub(t.elapsed())) {
            tokio::time::sleep(left).await;
        }
        let device = g.conn.device().cloned();
        let r = match self.route(g) {
            Route::Wda { client: wda, .. } => {
                let mut screen = WdaLockScreen::new(wda, async || query_passcode_locked(device.as_ref()).await);
                ictl_unlock::ensure_unlocked(&mut screen, &cfg).await
            }
            Route::Native => Box::pin(self.native_unlock(g, &cfg)).await,
            // nothing reads the lock screen without WDA: the action says what it can't do
            Route::Hid | Route::Unavailable => return Ok(()),
        };
        match r {
            Ok(ictl_unlock::Outcome::Unlocked) => {
                let took = t0.elapsed();
                // the answer says so (`dispatch`), and the event log: the action took seconds longer than usual
                g.dev.unlocked = Some(took);
                g.cache.unlocked_at = Some(Instant::now());
                g.cache.elements = None;
                g.cache.screenshot = None;
                g.cache.sparse_pid = None;
                self.log.log(&ictl_l10n::log_trf!(
                    "已自动解锁(用时 {:.1} 秒)",
                    "Unlocked automatically ({:.1} s)",
                    took.as_secs_f64()
                ));
                Ok(())
            }
            Ok(ictl_unlock::Outcome::NotLocked) => {
                g.cache.unlocked_at = Some(Instant::now());
                Ok(())
            }
            Err(e @ (UnlockError::WrongPasscode | UnlockError::Uncertain(_))) => {
                g.cache.unlocked_at = None;
                self.notify(g, Event::UnlockDisabled);
                Err(ictl_l10n::trf!("{e},已推送通知", "{e}, notification sent").into())
            }
            Err(UnlockError::NoPasscode) if self.cfg.legacy_passcode_file().is_file() => {
                g.cache.unlocked_at = None;
                Err(ictl_l10n::tr!("手机已锁屏,需要人工解锁:旧版本保存的锁屏密码没记是哪台设备的,同时接着几台时不会用它;\
在这台设备连着时运行 iphone-control passcode set 重新设置", "The phone is locked and has to be unlocked by hand: the passcode saved by an older version has no device, and it isn't used while several devices are connected; run iphone-control passcode set while this device is connected to set it again")
                    .into())
            }
            Err(e) => {
                g.cache.unlocked_at = None;
                Err(e.into())
            }
        }
    }

    /// Native gesture preflight: verifies the phone is unlocked and measures live interface rotation in a single
    /// parallel round trip (`passcode_locked` + `interface_rotation`), or skips `passcode_locked` when the short
    /// unlock TTL is warm. Falls back to full [`Self::ensure_unlocked`] (discarding the pre-unlock rotation) if
    /// locked, recently locked, or unreadable.
    pub(super) async fn prepare_native_gesture(&self, g: &mut Inner) -> crate::error::Result<Option<Rotation>> {
        Ok(self.prepare_native_gesture_by(g, None).await?.0)
    }

    pub(super) async fn prepare_native_gesture_by(
        &self,
        g: &mut Inner,
        deadline: Option<Instant>,
    ) -> crate::error::Result<(Option<Rotation>, bool)> {
        let now = Instant::now();
        // Cold/unconfirmed session: the probe and the shared
        // recovery race under the one tap deadline instead of running
        // serially (see race_probe_recovery). Confirmed-live session
        // (fresh communication evidence, not just hid_open) or no
        // deadline (other gestures): unchanged serial probe.
        let hid_open = g.session.tunnel.as_ref().is_some_and(|t| !t.is_closed() && t.hid_open());
        let needs_open = !session_confirmed_live(hid_open, &g.session.hid, now);
        tracing::info!(
            "align event=gesture_session_judged hid_open={} needs_open={} deadline={} evidence_age_ms={}",
            hid_open,
            needs_open,
            deadline.is_some(),
            g.session.hid.healthy.map(|(_, at)| now.saturating_duration_since(at).as_millis() as i64).unwrap_or(-1)
        );
        if needs_open && hid_open {
            tracing::info!(
                "align event=session_unconfirmed hid_open=true evidence_age_ms={}",
                g.session.hid.healthy.map(|(_, at)| now.saturating_duration_since(at).as_millis() as i64).unwrap_or(-1)
            );
        }
        let probe_generation = g.session.hid.generation;
        if unlock_cache_fresh(g.cache.unlocked_at, g.dev.last_lock, now) {
            tracing::info!("align event=gesture_probe_start mode=rotation_only");
            let t_probe = Instant::now();
            let rot = match (deadline, needs_open, g.conn.device().cloned()) {
                (Some(dl), true, Some(device)) => {
                    let probe = async move { device.interface_rotation().await.ok().flatten() };
                    let recovery = async { self.hid_by(g, deadline).await.map(|_| ()) };
                    match race_probe_recovery(probe, recovery, PROBE_GRACE, dl).await {
                        // Probe answered alone: its success is fresh
                        // evidence for this generation. In Both, the
                        // probe started on the old session; only the
                        // recovery's fresh open marks the new one.
                        ProbeRace::ProbeOnly(rot) => {
                            if rot.is_some() {
                                g.session.hid.mark_healthy(probe_generation);
                            }
                            rot
                        }
                        ProbeRace::Both(rot, Ok(())) => rot,
                        ProbeRace::Both(_, Err(e)) => return Err(e),
                        // Recovery won; probe dropped unread. Rotation
                        // unknown: the one bounded orientation check
                        // confirms it on the recovered session.
                        ProbeRace::Recovered(Ok(())) => None,
                        ProbeRace::Recovered(Err(e)) => return Err(e),
                        ProbeRace::TimedOut { recovery_started } => {
                            if recovery_started {
                                let _ = tokio::time::timeout(Duration::from_secs(1), self.drop_tunnel(g)).await;
                            }
                            return Err(tap_budget_error());
                        }
                    }
                }
                _ => {
                    let rot = tap_stage(deadline, async { Ok(self.native_rotation(g).await) }).await?;
                    if rot.is_some() {
                        g.session.hid.mark_healthy(probe_generation);
                    }
                    rot
                }
            };
            tracing::info!("align event=gesture_probe_end mode=rotation_only elapsed_ms={} rotation_known={}", t_probe.elapsed().as_millis(), rot.is_some());
            if let Some(r) = rot {
                self.observe_rotation(g, r, crate::core::RotationSource::SpringBoard).await;
            }
            return Ok((rot, true));
        }
        let settling_lock = g.dev.last_lock.is_some_and(|t| now.saturating_duration_since(t) < LOCK_SETTLE);
        if !settling_lock && let Some(device) = g.conn.device().cloned() {
            tracing::info!("align event=gesture_probe_start mode=lock_and_rotation");
            let t_probe = Instant::now();
            // Bounded by the tap deadline as a whole: a silent probe
            // exhausting the budget errors as not-sent here instead of
            // falling through to another full-timeout stage. On a cold
            // session the shared recovery starts beside a silent
            // probe after PROBE_GRACE, same deadline.
            let (locked_res, rot_res) = match (deadline, needs_open) {
                (Some(dl), true) => {
                    let probe = async move {
                        tokio::join!(device.passcode_locked(), Box::pin(device.interface_rotation()))
                    };
                    let recovery = async { self.hid_by(g, deadline).await.map(|_| ()) };
                    match race_probe_recovery(probe, recovery, PROBE_GRACE, dl).await {
                        ProbeRace::ProbeOnly(p) => {
                            if p.0.is_ok() || p.1.as_ref().is_ok_and(|r| r.is_some()) {
                                g.session.hid.mark_healthy(probe_generation);
                            }
                            p
                        }
                        ProbeRace::Both(p, Ok(())) => p,
                        ProbeRace::Both(_, Err(e)) => return Err(e),
                        // Recovery won; probe dropped unread. Lock and
                        // rotation unknown: proceed like the unreadable
                        // probe path below (orientation check on the
                        // recovered session, no touch sent yet).
                        ProbeRace::Recovered(Ok(())) => {
                            tracing::info!("align event=gesture_probe_end mode=lock_and_rotation elapsed_ms={} recovered_first=true", t_probe.elapsed().as_millis());
                            return Ok((None, true));
                        }
                        ProbeRace::Recovered(Err(e)) => return Err(e),
                        ProbeRace::TimedOut { recovery_started } => {
                            if recovery_started {
                                let _ = tokio::time::timeout(Duration::from_secs(1), self.drop_tunnel(g)).await;
                            }
                            return Err(tap_budget_error());
                        }
                    }
                }
                _ => {
                    let p = tap_stage(deadline, async {
                        Ok(tokio::join!(device.passcode_locked(), Box::pin(device.interface_rotation())))
                    })
                    .await?;
                    if p.0.is_ok() || p.1.as_ref().is_ok_and(|r| r.is_some()) {
                        g.session.hid.mark_healthy(probe_generation);
                    }
                    p
                }
            };
            tracing::info!("align event=gesture_probe_end mode=lock_and_rotation elapsed_ms={} locked={:?} rotation_known={}", t_probe.elapsed().as_millis(), locked_res.as_ref().ok(), rot_res.as_ref().ok().is_some_and(|r| r.is_some()));
            if matches!(locked_res, Ok(false)) {
                g.cache.unlocked_at = Some(Instant::now());
                let rot = rot_res.ok().flatten();
                if let Some(r) = rot {
                    self.observe_rotation(g, r, crate::core::RotationSource::SpringBoard).await;
                }
                return Ok((rot, true));
            }
            g.cache.unlocked_at = None;
            if locked_res.is_err() {
                // Unreadable is not locked: the probe already spent its
                // full silence timeout on this session, and the
                // ensure-unlocked fallback would repeat the identical
                // lock query on the same silent session for another
                // full timeout (measured: prep 8.9-10.0s of an 11s tap
                // budget, while HID/media were alive and the following
                // screenshot returned a frame in 0.2-0.4s). Proceed to
                // HID: opening it leads/joins the shared recovery if
                // the session really is dead, and the orientation
                // check still runs when rotation is unknown. Only a
                // confirmed locked phone takes the unlock path below.
                let rot = rot_res.ok().flatten();
                tracing::info!("align event=gesture_probe_unreadable_skip_fallback rotation_known={}", rot.is_some());
                if let Some(r) = rot {
                    self.observe_rotation(g, r, crate::core::RotationSource::SpringBoard).await;
                }
                return Ok((rot, true));
            }
        }
        tracing::info!("align event=gesture_probe_fallback_ensure_unlocked");
        let t_unlock = Instant::now();
        let r = tap_stage(deadline, self.ensure_unlocked(g)).await;
        tracing::info!("align event=gesture_probe_fallback_end elapsed_ms={} ok={}", t_unlock.elapsed().as_millis(), r.is_ok());
        r?;
        // Unlock path discards any pre-unlock rotation and did not
        // complete a usable probe for this request.
        Ok((None, false))
    }

    pub(crate) async fn screen(&self, g: &mut Inner) -> crate::error::Result<ScreenSize> {
        let native = match self.route(g) {
            Route::Wda { client: w, then } => {
                if let Ok(s) = w.screen_size().await {
                    return Ok(s);
                }
                then == After::Native
            }
            Route::Native => true,
            Route::Hid | Route::Unavailable => false,
        };
        let saved = g.persisted.screen_for(g.conn.device().map(|d| d.udid.as_str()));
        // 原生控制每次读界面都记下尺寸（[`Self::ax_read`]）：按现在的方向给
        if native && let Some(s) = saved {
            let landscape = g.dev.last_rotation().is_some_and(|(_, r)| r.is_landscape());
            return Ok(if landscape { ScreenSize { width: s.height, height: s.width } } else { s });
        }
        // 这台设备记下的尺寸（别的设备的不用；旧版本没记是哪台，照用）
        saved
            .or(self.cfg.screen_fallback)
            .ok_or_else(|| ictl_l10n::tr!("WDA 不可用,也不知道屏幕尺寸;等 WDA 起来一次,或在 ~/.config/iphone-control/env 里设 SCREEN_W/SCREEN_H", "WDA is unavailable and the screen size is unknown; wait for WDA to start once, or set SCREEN_W/SCREEN_H in ~/.config/iphone-control/env").into())
    }

    /// 每次 HID 触摸前核对方向：原生路线与 WDA 掉线时的 HID 后备路线（iOS 27+）均优先问 SpringBoard
    /// （lockdown 热连接约 7 ms，可精准区分四个方向、免截图）；问不到时再回退到截图核对横竖（截图只给宽高，
    /// 不能分辨横屏左右，短暂掉线时借用 30 秒内且匹配的实测方向，过期或不匹配就不触摸）。
    ///
    /// Backstop: callers already gate HID fallback on [`After::has_hid`] before entering this helper; rejecting
    /// `After::None` / `Route::Unavailable` here ensures a future caller without that guard still fails fast with
    /// [`wda_down`] rather than taking a pointless screenshot.
    pub(crate) async fn hid_touch_rotation(&self, g: &mut Inner) -> crate::error::Result<Rotation> {
        self.hid_touch_rotation_by(g, None, false).await
    }

    /// One bounded orientation check per request. When the gesture
    /// probe already asked SpringBoard this request and got no answer
    /// (`already_probed`), do not ask again (measured: probe 3-5s +
    /// re-probe + `sample_display` re-probe stacked inside the 11s tap
    /// budget while HID/media were alive). Go straight to the single
    /// screenshot confirmation: its dimensions confirm the current
    /// orientation class, and the exact cached direction is reused
    /// only when it is fresh, matches those dimensions and the
    /// published display geometry, and the session was not rebuilt
    /// for this check. Rotation change, rebuild or anything
    /// unconfirmable errors without sending.
    pub(crate) async fn hid_touch_rotation_by(
        &self,
        g: &mut Inner,
        deadline: Option<Instant>,
        already_probed: bool,
    ) -> crate::error::Result<Rotation> {
        let mut diag = OrientationDiag::start(
            g.session.hid.generation,
            already_probed,
            tap_remaining(deadline).map_or(-1, |d| d.as_millis() as i64),
        );
        match self.route(g) {
            Route::Wda { then: After::Native | After::Hid, .. } | Route::Native | Route::Hid => {}
            Route::Wda { then: After::None, .. } | Route::Unavailable => {
                diag.exit("route", "route_unavailable", g.session.hid.generation, "");
                return Err(wda_down(&g.conn.state, g.conn.info.as_ref()).into());
            }
        }
        let t_check = Instant::now();
        tracing::info!("align event=orientation_check_start already_probed={already_probed}");
        // SpringBoard 直接给出四个方向（lockdown 服务，不用截图，走 120 秒热连接约 7 ms）。
        // 本请求已探过且无答案时不再重探，sample_display 同样会重探，一并跳过。
        if !already_probed {
            match tap_stage(deadline, async { Ok(self.native_rotation(g).await) }).await {
                Ok(Some(r)) => {
                    self.observe_rotation(g, r, crate::core::RotationSource::SpringBoard).await;
                    tracing::info!("align event=orientation_check_end source=springboard elapsed_ms={}", t_check.elapsed().as_millis());
                    diag.exit("springboard", "ok", g.session.hid.generation, &format!("rotation_deg={}", r.degrees()));
                    return Ok(r);
                }
                Ok(None) => {}
                Err(e) => {
                    diag.exit("springboard", "probe_error", g.session.hid.generation, "");
                    return Err(e);
                }
            }
        }
        // Fresh-frame reuse: the three measured orientation-check
        // failures (iso-20f r9/r13/r15) waited only to confirm
        // direction, while the HEVC frame stream was alive seconds
        // earlier. If a frame arrived within the last 2s in this
        // session and an exact direction was confirmed under the
        // same session generation and the same published display
        // view (no observed rotation since), reuse that direction
        // with the frame dimensions instead of a PNG capture.
        // Dimensions alone never suffice (a 180-degree flip keeps
        // width/height): no confirmed direction, a generation or
        // display-view change, or a class mismatch all fall through
        // to the PNG check below. This only skips the orientation
        // picture; operations needing a new screen still capture.
        if g.session.tunnel.as_ref().is_some_and(|t| !t.is_closed())
            && g.conn.device().is_some_and(|d| !self.recovery.fault_open(&d.udid))
            && let Some(cache) = g.session.hid.latest_frame.as_ref()
            && let Some(frame) = cache.preview()
            && frame.generation == cache.generation()
            && frame.age_ms() <= 2000
            && let Some((w, h)) = imaging::jpeg_size(&frame.jpeg)
        {
            let confirmed = g.dev.confirmed_rotation().map(|c| {
                (c.at.elapsed(), c.rotation, c.generation,
                 c.display_id.is_some() && c.display_id.as_deref() == g.dev.display.as_ref().map(|v| v.id.as_str()))
            });
            let display_deg = g.dev.display.as_ref().map(|v| v.rotation);
            if let Some(rot) = orientation_from_fresh_frame(w, h, confirmed, g.session.hid.generation, display_deg) {
                tracing::info!("align event=orientation_check_end source=latest_frame elapsed_ms={} frame={w}x{h} seq={} age_ms={}", t_check.elapsed().as_millis(), frame.seq, frame.age_ms());
                diag.exit("latest_frame", "ok", g.session.hid.generation, &format!("shot={w}x{h} frame_age_ms={} rotation_deg={}", frame.age_ms(), rot.degrees()));
                return Ok(rot);
            }
        }
        // A screenshot that has to rebuild the session confirms the
        // new session's dimensions only; a direction cached from the
        // old session must not be reused across that rebuild.
        let before_generation = g.session.hid.generation;
        let session_rebuilt = g.session.tunnel.as_ref().is_none_or(Tunnel::is_closed)
            || g.conn.device().is_some_and(|d| self.recovery.fault_open(&d.udid));
        // The orientation screenshot draws from the tap's remaining
        // budget, not a fresh screenshot deadline starting now.
        let shot_deadline = match deadline {
            Some(d) => d.min(Instant::now() + SCREENSHOT_DEADLINE),
            None => Instant::now() + SCREENSHOT_DEADLINE,
        };
        if tap_remaining(deadline).is_some_and(|left| left.is_zero()) {
            diag.exit("screenshot", "budget_exhausted_before_png", g.session.hid.generation, "png_started=false image_obtained=false");
            return Err(tap_budget_error());
        }
        // Bounded as a whole, including the screenshot path's own
        // cleanup after its capture budget expires (observed: PNG
        // cancelled at budget, then tunnel drop waited ~10s more,
        // pushing one tap to 14s). Cancelling that cleanup is safe:
        // the tunnel is take()n before closing and the HID marker
        // stays for orphan recovery.
        let png_started = Instant::now();
        let png = match tap_stage(deadline, async { self.hid_screenshot_by(g, shot_deadline).await }).await {
            Ok(png) => png,
            Err(e) => {
                diag.exit("screenshot", "png_error", g.session.hid.generation, &format!(
                    "png_started=true image_obtained=false png_elapsed_ms={} remaining_budget_ms={}",
                    png_started.elapsed().as_millis(),
                    tap_remaining(deadline).map_or(-1, |d| d.as_millis() as i64)
                ));
                return Err(ictl_l10n::trf!(
                    "核对 HID 方向失败，没有发送触摸：{e}",
                    "Checking the HID orientation failed, no touch sent: {e}"
                ).into());
            }
        };
        let png_elapsed_ms = png_started.elapsed().as_millis();
        let Some((w, h)) = imaging::png_size(&png) else {
            diag.exit("screenshot", "png_size_unreadable", g.session.hid.generation, &format!(
                "png_started=true image_obtained=true png_bytes={} png_elapsed_ms={png_elapsed_ms}", png.len()
            ));
            return Err(ictl_l10n::tr!("无法读取截图尺寸，没有发送触摸", "Can't read the screenshot size, no touch sent").into());
        };
        let session_rebuilt = session_rebuilt || before_generation != g.session.hid.generation;
        // Diagnostic snapshot before the production filter discards it.
        let ev = match g.dev.confirmed_rotation() {
            Some(c) => OrientationEvidenceDiag {
                present: true,
                age_ms: c.at.elapsed().as_millis() as i64,
                rotation_deg: c.rotation.degrees() as i64,
                generation_match: c.generation == g.session.hid.generation,
                display_id_present: c.display_id.is_some(),
                display_id_match: c.display_id.is_some()
                    && c.display_id.as_deref() == g.dev.display.as_ref().map(|v| v.id.as_str()),
                display_deg: g.dev.display.as_ref().map_or(-1, |v| v.rotation as i64),
                session_rebuilt,
            },
            None => OrientationEvidenceDiag {
                present: false,
                age_ms: -1,
                rotation_deg: -1,
                generation_match: false,
                display_id_present: false,
                display_id_match: false,
                display_deg: g.dev.display.as_ref().map_or(-1, |v| v.rotation as i64),
                session_rebuilt,
            },
        };
        let known = g.dev.confirmed_rotation().filter(|c| {
            c.generation == g.session.hid.generation
                && c.display_id.is_some()
                && c.display_id.as_deref() == g.dev.display.as_ref().map(|v| v.id.as_str())
        }).map(|c| (c.at.elapsed(), c.rotation));
        let display_deg = g.dev.display.as_ref().map(|v| v.rotation);
        let reason = orientation_exit_reason(w, h, &ev);
        let extra = format!(
            "png_started=true image_obtained=true png_bytes={} png_elapsed_ms={png_elapsed_ms} shot={w}x{h} evidence_present={} evidence_age_ms={} evidence_rotation_deg={} generation_match={} display_id_present={} display_id_match={} display_deg={} session_rebuilt={session_rebuilt} remaining_budget_ms={}",
            png.len(), ev.present, ev.age_ms, ev.rotation_deg, ev.generation_match,
            ev.display_id_present, ev.display_id_match, ev.display_deg,
            tap_remaining(deadline).map_or(-1, |d| d.as_millis() as i64)
        );
        match orientation_from_shot(w, h, known, display_deg, session_rebuilt) {
            Ok(rot) => {
                tracing::info!("align event=orientation_check_end source=screenshot elapsed_ms={} shot={w}x{h} session_rebuilt={session_rebuilt}", t_check.elapsed().as_millis());
                diag.exit("screenshot", "ok", g.session.hid.generation, &extra);
                Ok(rot)
            }
            Err(e) => {
                diag.exit("screenshot", reason, g.session.hid.generation, &extra);
                Err(e.into())
            }
        }
    }

    /// A screenshot as PNG for comparing pictures: through WDA, or natively through the tunnel; otherwise WDA's
    /// "unavailable". Returns the PNG bytes and the source label used by `imaging::answer`
    async fn raw_png(&self, g: &mut Inner) -> crate::error::Result<(Vec<u8>, &'static str)> {
        match self.route(g) {
            Route::Wda { client: w, .. } => Ok((w.screenshot_png().await?, "WDA")),
            Route::Native => Ok((self.hid_screenshot(g).await?, "CoreDevice")),
            Route::Hid | Route::Unavailable => Err(wda_unavailable(g)),
        }
    }

    /// A tap at a point: through WDA, or natively through HID (reusing an already-measured `rotation` when present).
    async fn tap_at_with_rotation(
        &self,
        g: &mut Inner,
        x: f64,
        y: f64,
        rotation: Option<Rotation>,
    ) -> crate::error::Result<()> {
        match self.route(g) {
            Route::Wda { client: w, .. } => w.tap(x, y).await.map_err(Error::wda_input),
            Route::Native => Box::pin(self.native_tap_with_rotation(g, x, y, rotation)).await,
            Route::Hid | Route::Unavailable => Err(Error::preflight(wda_down(&g.conn.state, g.conn.info.as_ref()))),
        }
    }

    /// Records the size of the display the tunnel uses now (a foldable: the inner or the cover one) as this phone's
    /// screen size, so screenshots and touches right after a fold or unfold use it before the next element read
    /// ([`native::display_size_to_record`]). Invalidates any cached display view when the size changes. True if the size changed
    pub(crate) async fn record_display_size(&self, g: &mut Inner) -> bool {
        let Some(t) = g.session.tunnel.as_ref() else {
            return false;
        };
        let Some(display) = t.current_display().and_then(|d| d.points) else {
            return false;
        };
        let sizes = t.display_sizes().to_vec();
        let Some(udid) = g.conn.device().map(|d| d.udid.clone()) else {
            return false;
        };
        let Some(size) = native::display_size_to_record(g.persisted.screen_for(Some(&udid)), display, &sizes) else {
            return false;
        };
        tracing::info!("Screen size of {udid} is now {}x{} (display in use)", size.width, size.height);
        let changed = g.persisted.record_screen(&udid, size);
        if changed {
            g.persisted.save_async(self.cfg.state_file()).await;
            self.update_display(g, None).await;
            if let Some(hid) = g.session.tunnel.as_mut().and_then(Tunnel::open_hid) {
                hid.screen = size.portrait();
            }
        }
        changed
    }

    /// Refreshes which display the open tunnel targets (cached on single-display phones and within `DISPLAY_TTL` on
    /// foldables), closes an open HID session bound to a different display, and records the new display's size.
    pub(crate) async fn refresh_active_display(&self, g: &mut Inner) -> bool {
        let Some(tunnel) = g.session.tunnel.as_mut() else {
            return false;
        };
        let want = tunnel.target_display().await.map_or(ictl_device::display::DEFAULT_HID_DISPLAY, |d| d.id);
        let stale_hid = match tunnel.open_hid().map(|h| h.display_id()) {
            Some(open) if open != want => {
                tracing::info!("The HID session is on display {open}, the phone now uses display {want}: reopening it");
                true
            }
            _ => false,
        };
        if stale_hid {
            crate::core::close_hid(g).await;
        }
        let resized = self.record_display_size(g).await;
        stale_hid || resized
    }

    /// Records a live-session failure as the current fault epoch
    /// ([`crate::core::recovery`]): the next consumer that needs the session
    /// leads the one rebuild for this fault, and no consumer rebuilds twice.
    /// The failed command itself is never replayed — a HID command whose
    /// delivery is unknown stays unknown.
    pub(crate) fn note_session_fault(&self, g: &Inner, cause: &str) {
        if let Some(device) = g.conn.device() {
            self.recovery.mark_fault(&device.udid, cause);
        }
    }

    /// Claims the single session rebuild for `udid` when no live session can
    /// be reused. `Ok(Some(guard))`: this caller leads the rebuild and must
    /// report it via [`Self::finish_recovery`]. `Ok(None)`: this call is
    /// nested under the leader ancestor already rebuilding for this epoch
    /// (callers hold `&mut Inner`, so no other task can be the leader) —
    /// join that one rebuild and capture fresh from its session. `Err`: the
    /// epoch's rebuild already failed — error explicitly, never rebuild a
    /// second time for the same fault. Consumers that do not hold `Inner`
    /// instead wait on the shared outcome
    /// ([`crate::core::SessionRecovery::wait_outcome`]).
    fn claim_recovery(&self, udid: &str, who: &str) -> Result<Option<crate::core::RecoveryGuard>, String> {
        use crate::core::RecoveryClaim;
        match self.recovery.claim(udid, who) {
            RecoveryClaim::Leader(epoch) => Ok(Some(self.recovery.guard(epoch))),
            RecoveryClaim::Wait(epoch, _rx) => {
                tracing::info!("session recovery epoch={epoch} joined by {who} (nested under leader)");
                Ok(None)
            }
            RecoveryClaim::AlreadyFailed { epoch, error } => Err(ictl_l10n::trf!(
                "会话恢复已失败（epoch {epoch}）：{error}；同一次故障不二次重建",
                "Session recovery already failed (epoch {epoch}): {error}; not rebuilding again for the same fault"
            )),
        }
    }

    /// The rebuild leader reports its outcome for the epoch it claimed.
    fn finish_recovery(&self, guard: Option<crate::core::RecoveryGuard>, result: &Result<impl Sized, impl std::fmt::Display>) {
        if let Some(guard) = guard {
            guard.finish(match result {
                Ok(_) => crate::core::RecoveryOutcome::Succeeded,
                Err(e) => crate::core::RecoveryOutcome::Failed(e.to_string()),
            });
        }
    }

    /// 经隧道截图（WDA 不可用时）。失败就丢掉隧道，下次重建。
    /// 隧道已不在时这就是 PNG 回退的重建：同一次故障只许一处发起——
    /// latest-frame 重启已失败时这里明确报错，不再二次重建收费；
    /// 恢复成功则在新会话上现抓 PNG，绝不回旧帧。
    /// Drop the tunnel without letting cleanup drag the response past
    /// the caller's deadline. What must be done before the next
    /// capture is synchronous and happens even when the wait is cut:
    /// the tunnel is take()n first inside `close_tunnel_only` (never
    /// reused, a late PNG result dies with its dropped future), and
    /// on expiry the unconfirmed HID stop is recorded as an orphan
    /// (marker kept, lost contact kept) for the next session /
    /// supervision to clear. Waiting for the HID stop acknowledgement
    /// itself (measured ~3s after a cancelled PNG) is not required
    /// before returning or before a re-capture, which rebuilds
    /// through the shared recovery epoch instead of colliding with
    /// this old request.
    async fn drop_tunnel_by(&self, g: &mut Inner, deadline: Instant) {
        let contact = g.session.tunnel.as_ref().and_then(Tunnel::hid_contact);
        if tokio::time::timeout(screenshot_remaining(deadline), self.drop_tunnel(g)).await.is_err() {
            tracing::info!("align event=png_cleanup_deferred_at_deadline");
            crate::core::hid_closed(g, false, contact);
        }
    }

    async fn hid_screenshot(&self, g: &mut Inner) -> crate::error::Result<Vec<u8>> {
        self.hid_screenshot_by(g, Instant::now() + SCREENSHOT_DEADLINE).await
    }

    async fn hid_screenshot_by(&self, g: &mut Inner, deadline: Instant) -> crate::error::Result<Vec<u8>> {
        // One hard deadline for the whole capture: a dead connection (RST)
        // may never surface as an error from the virtual stream read, so
        // each attempt is capped by min(9s, remaining) instead of the
        // device layer's 30s, and an explicit disconnect error ends the
        // attempt at once. On failure reuse the shared single-flight
        // recovery and re-capture once only if the remaining budget can
        // still hold a normal fetch. Never an old frame, never a re-tap.
        let started = Instant::now();
        let mut attempt = 0;
        loop {
            attempt += 1;
            let device = g.conn.device().cloned().ok_or(ictl_l10n::tr!("手机未连接", "Phone not connected"))?;
            let needs_tunnel = g.session.tunnel.as_ref().is_none_or(Tunnel::is_closed);
            if needs_tunnel && attempt > 1 && !png_retry_fits_budget(deadline) {
                return Err(ictl_l10n::trf!(
                    "截图剩余预算不足以恢复会话并重抓（剩 {}ms），不重试",
                    "Screenshot budget too low to recover the session and re-capture ({}ms left), not retrying",
                    screenshot_remaining(deadline).as_millis()
                ).into());
            }
            let guard = if needs_tunnel {
                self.claim_recovery(&device.udid, "png_screenshot").map_err(|e| -> crate::error::Error { e.into() })?
            } else {
                None
            };
            let result = self.hid_screenshot_on_tunnel(g, &device, deadline).await;
            if guard.is_some() {
                self.finish_recovery(guard, &result);
            } else if let Err(e) = &result {
                // A deadline/budget refusal is not a session fault: the
                // rebuilt session is healthy and must not be rebuilt again.
                let msg = e.to_string();
                if !msg.contains("deadline") && !msg.contains("总预算") {
                    self.note_session_fault(g, &format!("png screenshot failed: {e}"));
                }
            }
            match result {
                Ok(png) => return Ok(png),
                Err(e) => {
                    let elapsed = started.elapsed();
                    if attempt >= 2 || !png_retry_fits_budget(deadline) {
                        tracing::info!("png screenshot giving up attempt={attempt} elapsed={}ms: {e}", elapsed.as_millis());
                        return Err(e);
                    }
                    tracing::info!("png screenshot attempt={attempt} failed after {}ms ({e}); shared recovery then one fresh re-capture", elapsed.as_millis());
                }
            }
        }
    }

    async fn hid_screenshot_on_tunnel(
        &self,
        g: &mut Inner,
        device: &ictl_device::Device,
        deadline: Instant,
    ) -> crate::error::Result<Vec<u8>> {
        // The device lane is serialized, so a recovery led here has no
        // other waiter: bounding it by the remaining deadline cannot
        // cancel another request's shared recovery (a waiter only ever
        // times out its own wait, see SessionRecovery::wait_outcome).
        let generation_before = g.session.hid.generation;
        let t = match tokio::time::timeout(screenshot_remaining(deadline), self.ensure_tunnel(g, device)).await {
            Ok(r) => r?,
            Err(_) => {
                tracing::info!("align event=png_capture_end outcome=recovery_timeout image_obtained=false bytes=0 budget_ms={} generation={}", png_attempt_budget(deadline).as_millis(), generation_before);
                return Err(ictl_l10n::tr!("截图总预算内会话恢复未完成，已停止等待", "Session recovery did not finish within the screenshot deadline").into());
            }
        };
        let budget = png_attempt_budget(deadline);
        if budget.is_zero() {
            tracing::info!("align event=png_capture_end outcome=not_started image_obtained=false bytes=0 elapsed_ms=0 budget_ms=0 generation={}", generation_before);
            return Err(ictl_l10n::tr!("截图已超过总预算，未抓图", "Screenshot deadline exceeded before capture").into());
        }
        let png_diag = PngDiag::start(budget, generation_before);
        // boxed: the screenshot service's future is large (tens of KB), and every tool that may take one carries it
        // Timeout cancels the future; the kept connection was take()n before
        // awaiting inside screenshot_png, so no half-read stream is pooled
        // and any late result is discarded with the dropped future.
        match tokio::time::timeout(budget, Box::pin(t.screenshot_png())).await {
            Err(_) => {
                png_diag.finish("timeout", false, 0);
                if budget < PNG_FETCH_TIMEOUT {
                    // The caller deadline truncated this attempt below
                    // the 9s unresponsive cap (idle-first tap: probe +
                    // successful recovery spent 8285ms of 11s, leaving
                    // ~2715ms, inside the normal 2.5-7.7s PNG range).
                    // Expiry here is not evidence the session died, so
                    // keep the tunnel/HID session and mark no fault
                    // (the deadline error already skips fault marking
                    // in `hid_screenshot_by`); dropping it forced a
                    // redundant rebuild on the next request. Safe to
                    // cancel: `screenshot_png` take()s its kept
                    // connection before awaiting and only restores it
                    // after a complete Ok, so no half-read stream is
                    // pooled. A truly dead session is still dropped by
                    // the next full-window check (9s PNG silence below,
                    // an explicit capture error, probe/AX/HID failure).
                    tracing::info!("align event=png_deadline_session_kept budget_ms={} cap_ms={}", budget.as_millis(), PNG_FETCH_TIMEOUT.as_millis());
                } else {
                    self.drop_tunnel_by(g, deadline).await;
                }
                Err(ictl_l10n::trf!("PNG 抓图 {}ms 无响应，已取消（截图总预算）", "PNG capture unresponsive for {}ms, cancelled (screenshot deadline)", budget.as_millis()).into())
            }
            Ok(r) => match r {
            Ok(p) => {
                png_diag.finish("ok", true, p.len());
                self.record_display_size(g).await;
                Ok(p)
            }
            Err(e) => {
                png_diag.finish("err", false, 0);
                self.drop_tunnel_by(g, deadline).await;
                Err(e.into())
            }
            }
        }
    }

    /// HID 会话（WDA 不可用时的后备路线）。开不起来就丢掉隧道，下次重建
    pub(crate) async fn hid<'a>(&self, g: &'a mut Inner) -> crate::error::Result<&'a mut HidSession> {
        let rate = video_bitrate(g);
        self.hid_at(g, rate).await
    }

    pub(crate) async fn hid_by<'a>(
        &self,
        g: &'a mut Inner,
        deadline: Option<Instant>,
    ) -> crate::error::Result<&'a mut HidSession> {
        let rate = video_bitrate(g);
        self.hid_at_by(g, rate, deadline).await
    }

    /// [`Self::hid`], its screen video capped at `max_bitrate` if it has to be opened.
    /// Opening a session that isn't live is the fault epoch's one rebuild
    /// ([`Self::claim_recovery`]): a screenshot and a HID action faulting
    /// together rebuild once between them, and a failed rebuild is reported
    /// to the next consumer instead of being charged a second time.
    pub(crate) async fn hid_at<'a>(
        &self,
        g: &'a mut Inner,
        max_bitrate: u32,
    ) -> crate::error::Result<&'a mut HidSession> {
        self.hid_at_by(g, max_bitrate, None).await
    }

    /// [`Self::hid_at`] bounded by a tap's remaining pre-send budget:
    /// waiting on / leading the shared recovery and opening HID draw
    /// from the same deadline. The device lane is serialized, so a
    /// recovery led here has no other waiter to cancel; abandoning it
    /// at the deadline records the epoch failed (guard drop) and the
    /// tunnel is dropped so no half-open session is reused. Nothing
    /// has been sent yet, so the error is explicit NotSent.
    pub(crate) async fn hid_at_by<'a>(
        &self,
        g: &'a mut Inner,
        max_bitrate: u32,
        deadline: Option<Instant>,
    ) -> crate::error::Result<&'a mut HidSession> {
        // 低版本建隧道只会报 service not found：直接说清楚
        if !self.after_wda(g).has_hid() {
            return Err(wda_down(&g.conn.state, g.conn.info.as_ref()).into());
        }
        let device = g.conn.device().cloned().ok_or(ictl_l10n::tr!("手机未连接", "Phone not connected"))?;
        let hid_open = g.session.tunnel.as_ref().is_some_and(|t| !t.is_closed() && t.hid_open());
        // Tap path only: an open HID flag without fresh evidence is
        // unconfirmed (idle RST leaves it set on a dead connection),
        // so recovery rebuilds instead of reusing the stale session.
        // Other gestures keep the previous behaviour.
        let stale_open = deadline.is_some() && hid_open && !session_confirmed_live(true, &g.session.hid, Instant::now());
        let needs_open = !hid_open || stale_open;
        let guard = if needs_open {
            self.claim_recovery(&device.udid, "hid_open").map_err(|e| -> crate::error::Error { e.into() })?
        } else {
            None
        };
        if stale_open && guard.is_some() {
            // Leader of this fault epoch: isolate the stale tunnel
            // before rebuilding on it. Cleanup is capped (the tunnel
            // is take()n first, so abandoning the wait still leaves
            // nothing stale to reuse; the unconfirmed stop is kept
            // as an orphan for the next session to clear).
            if tap_remaining(deadline).is_some_and(|left| left.is_zero()) {
                self.finish_recovery(guard, &Err::<(), _>(&tap_budget_error()));
                return Err(tap_budget_error());
            }
            let contact = g.session.tunnel.as_ref().and_then(Tunnel::hid_contact);
            let cap = tap_remaining(deadline).unwrap_or(Duration::from_secs(1)).min(Duration::from_secs(1));
            if tokio::time::timeout(cap, self.drop_tunnel(g)).await.is_err() {
                crate::core::hid_closed(g, false, contact);
            }
            tracing::info!("align event=session_unconfirmed_rebuild");
        }
        // The opened session reference is discarded and re-borrowed
        // below so the timeout branch can drop a half-open tunnel.
        let opened: crate::error::Result<()> = match tap_remaining(deadline) {
            None => self.hid_at_open(g, &device, max_bitrate).await.map(|_| ()),
            Some(left) if left.is_zero() => Err(tap_budget_error()),
            Some(left) => match tokio::time::timeout(left, self.hid_at_open(g, &device, max_bitrate)).await {
                Ok(r) => r.map(|_| ()),
                Err(_) => {
                    // Cancelled mid-open: drop whatever half-open
                    // session remains. Not sent, never re-tapped.
                    // Cleanup gets a short grace only; the tunnel is
                    // take()n before closing, so abandoning the wait
                    // leaves no half-open session to reuse.
                    tracing::info!("align event=rebuild_deadline_expired epoch={:?} remaining_budget_ms=0",
                        guard.as_ref().map(|g| g.epoch()));
                    let contact = g.session.tunnel.as_ref().and_then(Tunnel::hid_contact);
                    if tokio::time::timeout(Duration::from_secs(1), self.drop_tunnel(g)).await.is_err() {
                        crate::core::hid_closed(g, false, contact);
                    }
                    Err(tap_budget_error())
                }
            },
        };
        match opened {
            Ok(()) => {
                self.finish_recovery(guard, &Ok::<(), String>(()));
                Ok(g.session.tunnel.as_mut().and_then(Tunnel::open_hid).expect("刚建好"))
            }
            Err(e) => {
                if guard.is_some() {
                    self.finish_recovery(guard, &Err::<(), _>(&e));
                } else if !e.to_string().contains("未发送") && !e.to_string().contains("not sent") {
                    // A budget refusal is not a session fault.
                    self.recovery.mark_fault(&device.udid, &format!("hid open failed: {e}"));
                }
                Err(e)
            }
        }
    }

    async fn hid_at_open<'a>(
        &self,
        g: &'a mut Inner,
        device: &ictl_device::Device,
        max_bitrate: u32,
    ) -> crate::error::Result<&'a mut HidSession> {
        let device = device.clone();
        let t_tun = Instant::now();
        tracing::info!("align event=rebuild_stage_start stage=hid_ensure_tunnel total_elapsed_ms=0");
        let ensure_res = self.ensure_tunnel(g, &device).await;
        tracing::info!(
            "align event=rebuild_stage_end stage=hid_ensure_tunnel elapsed_ms={} outcome={}",
            t_tun.elapsed().as_millis(),
            if ensure_res.is_ok() { "ok" } else { "err" }
        );
        let _ = ensure_res
            .map_err(|e| ictl_l10n::trf!("HID 后备路线不可用：{e}", "HID fallback unavailable: {e}"))?;
        let tunnel_ms = t_tun.elapsed().as_millis();
        // A foldable folded or unfolded since the last call: refresh which display is in use (even when HID is closed),
        // close an open session bound to the old display, and record the new display's size before reading `screen`.
        let t_stage = Instant::now();
        tracing::info!(
            "align event=rebuild_stage_start stage=refresh_display total_elapsed_ms={}",
            t_tun.elapsed().as_millis()
        );
        self.refresh_active_display(g).await;
        tracing::info!(
            "align event=rebuild_stage_end stage=refresh_display elapsed_ms={} total_elapsed_ms={} outcome=ok",
            t_stage.elapsed().as_millis(),
            t_tun.elapsed().as_millis()
        );
        // HID 触摸按设备竖放的坐标归一化
        let t_stage = Instant::now();
        tracing::info!(
            "align event=rebuild_stage_start stage=screen total_elapsed_ms={}",
            t_tun.elapsed().as_millis()
        );
        let screen = self.screen(g).await?.portrait();
        tracing::info!(
            "align event=rebuild_stage_end stage=screen elapsed_ms={} total_elapsed_ms={} outcome=ok",
            t_stage.elapsed().as_millis(),
            t_tun.elapsed().as_millis()
        );
        let was_open = g.session.tunnel.as_ref().is_some_and(Tunnel::hid_open);
        if !was_open {
            if let Some(left) = crate::core::hid_reopen_in(g.session.hid.closed_at.map(|t| t.elapsed())) {
                tracing::debug!("waiting {} ms before reopening HID", left.as_millis());
                tokio::time::sleep(left).await;
            }
            g.session.hid.closed_at = None;
            // Media can already be running when opening the HID clients fails. Keep the marker
            // through failures and daemon exits until the phone acknowledges a stop.
            let udid =
                g.session.hid_orphans.keys().find(|u| u.eq_ignore_ascii_case(&device.udid)).unwrap_or(&device.udid);
            g.session.hid.marker = crate::hidmark::mark(&self.cfg.hid_marker_dir(), udid);
        }
        let tunnel = g.session.tunnel.as_mut().expect("刚建好");
        let t_hid = Instant::now();
        tracing::info!(
            "align event=rebuild_stage_start stage=hid_open total_elapsed_ms={} was_open={was_open}",
            t_tun.elapsed().as_millis()
        );
        let hid_res = Box::pin(tunnel.hid(screen, max_bitrate)).await;
        tracing::info!(
            "align event=rebuild_stage_end stage=hid_open elapsed_ms={} total_elapsed_ms={} outcome={}",
            t_hid.elapsed().as_millis(),
            t_tun.elapsed().as_millis(),
            if hid_res.is_ok() { "ok" } else { "err" }
        );
        tracing::info!("tap timing ensure_tunnel={}ms hid_open={}ms was_open={}", tunnel_ms, t_hid.elapsed().as_millis(), was_open);
        if let Err(e) = hid_res {
            self.drop_tunnel(g).await;
            return Err(ictl_l10n::trf!("HID 后备路线不可用：{e}", "HID fallback unavailable: {e}").into());
        }
        if !was_open {
            // A fresh HID open is successful communication on this
            // generation. Reusing an already-open session is not
            // evidence and must not refresh the timestamp.
            let generation = g.session.hid.generation;
            g.session.hid.mark_healthy(generation);
        }
        // the gesture a lost session left with a finger down (a viewer drag during an unplug): finished where it was,
        // before anything else is sent, or the phone swallows the next one
        if !was_open && let Some(contact) = crate::core::take_lost_contact(g, &device.udid) {
            let hid = g.session.tunnel.as_mut().and_then(Tunnel::open_hid).expect("刚建好");
            match hid.finish_at(contact).await {
                Ok(()) => tracing::info!("finished the gesture the lost HID session left down on {}", device.udid),
                Err(e) => tracing::warn!("finishing the gesture left down on {} failed: {e}", device.udid),
            }
        }
        Ok(g.session.tunnel.as_mut().and_then(Tunnel::open_hid).expect("刚建好"))
    }

    async fn hid_do<F>(&self, g: &mut Inner, f: F) -> crate::error::Result<()>
    where
        F: for<'h> FnOnce(
            &'h mut HidSession,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = ictl_device::Result<()>> + Send + 'h>>,
    {
        self.hid_do_by(g, None, f).await
    }

    async fn hid_do_by<F>(&self, g: &mut Inner, deadline: Option<Instant>, f: F) -> crate::error::Result<()>
    where
        F: for<'h> FnOnce(
            &'h mut HidSession,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = ictl_device::Result<()>> + Send + 'h>>,
    {
        self.hid_do_checked(g, deadline, || true, None, f).await
    }

    async fn hid_do_checked<F, C>(
        &self, g: &mut Inner, deadline: Option<Instant>, mut allow: C,
        evidence: Option<OrientationEvidence>, f: F,
    ) -> crate::error::Result<()>
    where
        C: FnMut() -> bool,
        F: for<'h> FnOnce(
            &'h mut HidSession,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = ictl_device::Result<()>> + Send + 'h>>,
    {
        // Pre-send only: opening (incl. shared recovery) is bounded by
        // the tap deadline; the send below is not, so a sent-but-
        // unacknowledged command stays Delivery::Unknown, unretried.
        // Captured before opening: if opening rebuilds the session
        // the generation moves on and this ack cannot mark the new
        // session (its fresh open already did); if it reuses the
        // session, the ack is that generation's evidence.
        let send_generation = g.session.hid.generation;
        // The opened-session reference is dropped at once so the
        // pre-send checks below can read `g` again; it is re-borrowed
        // after them. No await intervenes, and the caller holds the
        // device lock, so nothing can change between check and send.
        self.hid_by(g, deadline)
            .await
            .map_err(|e| Error::action(Delivery::NotSent, FailureStage::Connect, e))?;
        if tap_remaining(deadline).is_some_and(|left| left.is_zero()) {
            return Err(tap_budget_error());
        }
        if !allow() {
            return Err(Error::preflight(ictl_l10n::tr!("点按已取消，未发送", "Tap cancelled before submission")));
        }
        if let Some(evidence) = &evidence
            && !evidence.still_valid(g)
        {
            tracing::info!(
                "align event=orientation_evidence_stale generation={}->{} display_changed={}",
                evidence.generation,
                g.session.hid.generation,
                evidence.display.as_ref().map(|(id, _)| id.as_str())
                    != g.dev.display.as_ref().map(|v| v.id.as_str())
            );
            return Err(Error::preflight(ictl_l10n::tr!(
                "方向核对后会话或画面已变化，没有发送触摸；重新确认方向后再试",
                "The session or display changed after the orientation check, no touch sent; confirm the direction and retry"
            )));
        }
        let hid = g.session.tunnel.as_mut().and_then(Tunnel::open_hid).expect("hid_by opened it");
        tracing::info!("align event=hid_send_start");
        let t_send = Instant::now();
        let r = f(hid).await;
        if r.is_ok() {
            // Only this generation's ack counts as evidence; a late
            // ack from a torn-down session must not mark its
            // replacement healthy.
            g.session.hid.mark_healthy(send_generation);
        }
        match &r {
            Ok(()) => tracing::info!("align event=hid_ack elapsed_ms={}", t_send.elapsed().as_millis()),
            Err(e) => tracing::info!("align event=hid_send_error elapsed_ms={} error={e}", t_send.elapsed().as_millis()),
        }
        g.session.hid.used = Some(Instant::now());
        match r {
            Ok(()) => Ok(()),
            // 参数问题（例如不能输入的字符），连接没坏，不用重建
            Err(e @ DeviceError::InvalidInput(_)) => Err(Error::preflight(e)),
            Err(e) => {
                // Delivery is unknown: never replay the command. Open the
                // fault epoch so the next consumer (often the screenshot
                // checking the screen) leads the one rebuild for it.
                self.note_session_fault(g, &format!("hid command failed: {e}"));
                self.drop_tunnel(g).await;
                Err(Error::action(
                    Delivery::Unknown,
                    FailureStage::Send,
                    ictl_l10n::trf!("HID 命令失败: {e}", "HID command failed: {e}"),
                ))
            }
        }
    }

    /// Like [`Self::hid_do`], setting `h.rotation` from `measured` (or probing via [`Self::hid_touch_rotation`] first).
    async fn hid_do_rotated<F>(&self, g: &mut Inner, measured: Option<Rotation>, f: F) -> crate::error::Result<()>
    where
        F: for<'h> FnOnce(
            &'h mut HidSession,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = ictl_device::Result<()>> + Send + 'h>>,
    {
        self.hid_do_rotated_by(g, measured, None, false, f).await
    }

    pub(super) async fn hid_do_rotated_by<F>(
        &self,
        g: &mut Inner,
        measured: Option<Rotation>,
        deadline: Option<Instant>,
        already_probed: bool,
        f: F,
    ) -> crate::error::Result<()>
    where
        F: for<'h> FnOnce(
            &'h mut HidSession,
        )
            -> std::pin::Pin<Box<dyn std::future::Future<Output = ictl_device::Result<()>> + Send + 'h>>,
    {
        self.hid_do_rotated_checked(g, measured, deadline, already_probed, || true, f).await
    }

    pub(super) async fn hid_do_rotated_checked<F, C>(
        &self, g: &mut Inner, measured: Option<Rotation>, deadline: Option<Instant>,
        already_probed: bool, allow: C, f: F,
    ) -> crate::error::Result<()>
    where
        C: FnMut() -> bool,
        F: for<'h> FnOnce(&'h mut HidSession)
            -> std::pin::Pin<Box<dyn std::future::Future<Output = ictl_device::Result<()>> + Send + 'h>>,
    {
        let rot = match measured {
            Some(r) => r,
            None => self.hid_touch_rotation_by(g, deadline, already_probed).await.map_err(Error::preflight)?,
        };
        // Bind the verified rotation to the evidence it was determined
        // under; `hid_do_checked` refuses (NotSent) if opening the
        // session changed that evidence before the send.
        let evidence = OrientationEvidence::capture(g, rot);
        self.hid_do_checked(g, deadline, allow, Some(evidence), move |h| {
            h.rotation = rot;
            f(h)
        })
        .await
    }

    /// 接着多台、或选定的那台没接时，说明在控制哪台、怎么切换；只接着一台时为空（输出和原来一样）
    pub(crate) fn devices_line(&self, g: &Inner) -> Option<String> {
        let pinned = self.pinned(g);
        let current = g.conn.device().map(|d| d.udid.as_str());
        // one select refuses (another instance has it, or it is registered to one) is said so, as `devices` does
        let infos: Vec<_> = self.connected_infos(g).into_iter().filter(|i| Some(i.udid.as_str()) != current).collect();
        let sw = self.switchable(current, infos.iter().map(|i| i.udid.as_str()));
        let free = sw.free(current, infos.iter().map(|i| i.udid.as_str()));
        let others: Vec<String> = infos
            .iter()
            .map(|i| match sw.elsewhere.get(&i.udid) {
                Some(e) => ictl_l10n::trf!("{}({})", "{} ({})", crate::core::device_label(i), e.describe()),
                None => crate::core::device_label(i),
            })
            .collect();
        let how = match (&self.cfg.instance, &self.cfg.udid) {
            // a named instance's device is its registration's: it doesn't switch
            (Some(n), _) => ictl_l10n::trf!(
                "(实例 {n} 只控制登记给它的这台)",
                " (the instance {n} controls only the device registered for it)"
            ),
            (None, Some(_)) => ictl_l10n::tr!(
                "(IPHONE_UDID 固定了设备,要换先改 ~/.config/iphone-control/env)",
                " (IPHONE_UDID pins the device; change ~/.config/iphone-control/env to switch)"
            )
            .into(),
            // every other device another instance's (or registered to one): nothing to switch to
            (None, None) if !free => String::new(),
            (None, None) => ictl_l10n::tr!(
                ";用 iphone-control select 或 iphone_select_device 工具切换",
                "; switch with iphone-control select or the iphone_select_device tool"
            )
            .into(),
        };
        let waiting_wifi =
            g.conn.missing.as_ref().filter(|m| m.link == ictl_device::Link::Wifi).map(|m| m.udid.as_str());
        match (current, &pinned, waiting_wifi) {
            (None, Some(p), _) => Some(ictl_l10n::trf!(
                "设备: 选定的 {p} 没连接{}{how}",
                "Device: the selected {p} is not connected{}{how}",
                if others.is_empty() {
                    String::new()
                } else {
                    ictl_l10n::trf!(",接着的有 {}", ", connected are {}", others.join(ictl_l10n::tr!("、", ", ")))
                }
            )),
            (None, None, Some(u)) if !others.is_empty() => Some(ictl_l10n::trf!(
                "设备: 仍在等待离线的 Wi-Fi 设备 {u},另外接着 {}{how}",
                "Device: still holding for offline Wi-Fi device {u}; also connected {}{how}",
                others.join(ictl_l10n::tr!("、", ", "))
            )),
            (Some(_), _, _) if !others.is_empty() => {
                let me = g.conn.info.as_ref().map(crate::core::device_label).unwrap_or_default();
                let mode = if pinned.is_some() {
                    ictl_l10n::tr!("选定", "selected")
                } else if sw.no_auto {
                    // beside named instances: kept, but not selected (nothing replaces it if it goes)
                    ictl_l10n::tr!("没选定", "not selected")
                } else {
                    ictl_l10n::tr!("自动选", "automatic")
                };
                Some(ictl_l10n::trf!(
                    "设备: 正在控制 {me}({mode});另外接着 {}{how}",
                    "Device: controlling {me} ({mode}); also connected {}{how}",
                    others.join(ictl_l10n::tr!("、", ", "))
                ))
            }
            _ => None,
        }
    }

    /// The status for people and agents, and the same as data for programs (the control page)
    pub(crate) async fn status(&self, g: &mut Inner) -> (String, StatusData) {
        let mut daemon_line = ictl_l10n::trf!("守护进程: {}", "Daemon: {}", self.state_describe(g));
        if let Some(issue) = self.connection_issue(g) {
            daemon_line.push_str(&format!(" · {issue}"));
        }
        if let Some(link) = g.conn.handoff {
            daemon_line.push_str(&ictl_l10n::trf!(" · 正在换到 {link}", " · Switching to {link}"));
        }
        // A sleeping Wi-Fi phone may retain its old WDA session during the grace period.
        if g.waiting() || self.usb_route_invalidated(g) {
            return (daemon_line, StatusData::default());
        }
        if let Some(d) = g.conn.device() {
            let links = g.conn.links.get(&d.udid).map(Vec::as_slice).unwrap_or_default();
            if d.link() == ictl_device::Link::Wifi || links.contains(&ictl_device::Link::Wifi) {
                daemon_line.push_str(" · ");
                daemon_line.push_str(crate::devices::link_label(d.link(), links));
            }
        }
        if let Some(l) = self.devices_line(g) {
            daemon_line = format!("{l}\n{daemon_line}");
        }
        let device = g.conn.device().cloned();
        let hid_fallback = hid_supported(g.conn.info.as_ref());
        let unlock = self.unlock_cfg(device.as_ref().map(|d| d.udid.as_str()));
        let w = match self.route(g) {
            Route::Wda { client: w, .. } => w,
            Route::Native => {
                if g.conn.state == crate::machine::DeviceState::Ready {
                    let (text, data) = Box::pin(self.native_status(g, &unlock)).await;
                    return (format!("{text}\n{daemon_line}"), data);
                }
                let text = format!("{}\n{daemon_line}", wda_down(&g.conn.state, g.conn.info.as_ref()));
                return (text, StatusData { native: true, ..Default::default() });
            }
            Route::Hid => {
                let text = format!("{}\n{}\n{daemon_line}", wda_down(&g.conn.state, g.conn.info.as_ref()), needs_wda());
                return (text, StatusData::default());
            }
            Route::Unavailable => {
                let text = format!("{}\n{daemon_line}", wda_down(&g.conn.state, g.conn.info.as_ref()));
                return (text, StatusData::default());
            }
        };
        let r = wda_status_with(async || query_passcode_locked(device.as_ref()).await, w, &unlock).await;
        match r {
            Ok((t, data)) => (format!("{t}\n{daemon_line}"), data),
            Err(e) => (wda_status_error_text(&e, hid_fallback, &daemon_line), StatusData::default()),
        }
    }

    pub(crate) async fn screenshot(
        &self,
        g: &mut Inner,
        region: Option<(f64, f64, f64, f64)>,
        max_age: Duration,
    ) -> crate::error::Result<Response> {
        self.screenshot_queued(g, region, max_age, Instant::now()).await
    }

    pub(crate) async fn screenshot_queued(
        &self,
        g: &mut Inner,
        region: Option<(f64, f64, f64, f64)>,
        max_age: Duration,
        queued_at: Instant,
    ) -> crate::error::Result<Response> {
        let result = self.screenshot_inner(g, region, max_age, queued_at).await;
        // Request boundary: a PNG that never returned may have led
        // the shared recovery and left its failure recorded. That
        // failure was already reported to this screenshot's caller
        // (or superseded by a successful capture); closing the
        // recorded-failure epoch here stops the finished screenshot
        // from occupying the next tap's recovery slot, where the tap
        // would eat `AlreadyFailed` instead of rebuilding. The old
        // connection itself was already isolated: `drop_tunnel_by`
        // take()s the tunnel before closing, so no re-capture or tap
        // ever runs concurrently on it. In-flight recovery is not
        // touched (see `close_failed_epoch`).
        if let Some(device) = g.conn.device() {
            // Epoch-scoped: snapshot the parked failure at this
            // boundary (claims run under `&mut Inner`, so it is this
            // request's or a pre-existing reported one) and close
            // only that epoch; a newer session fault recorded after
            // this snapshot can never be cleared by this late exit.
            if let Some(epoch) = self.recovery.failed_epoch(&device.udid) {
                self.recovery.close_failed_epoch(&device.udid, epoch, "screenshot");
            }
        }
        result
    }

    async fn screenshot_inner(
        &self,
        g: &mut Inner,
        region: Option<(f64, f64, f64, f64)>,
        max_age: Duration,
        queued_at: Instant,
    ) -> crate::error::Result<Response> {
        // Hard deadline from request arrival; queueing for the device
        // lock and the lock probe below both draw from it.
        let deadline = screenshot_deadline_from(queued_at);
        tracing::info!(
            "align event=screenshot_start queued_ms={} remaining_ms={}",
            queued_at.elapsed().as_millis(),
            screenshot_remaining(deadline).as_millis()
        );
        screenshot_check_deadline(deadline)?;
        let unlock_started = Instant::now();
        match tokio::time::timeout(screenshot_remaining(deadline), self.ensure_unlocked(g)).await {
            Ok(r) => r?,
            Err(_) => {
                tracing::info!(
                    "align event=screenshot_ensure_unlocked elapsed_ms={} outcome=deadline",
                    unlock_started.elapsed().as_millis()
                );
                return Err(screenshot_deadline_error());
            }
        }
        screenshot_check_deadline(deadline)?;
        tracing::info!(
            "align event=screenshot_ensure_unlocked elapsed_ms={} outcome=ok remaining_ms={}",
            unlock_started.elapsed().as_millis(),
            screenshot_remaining(deadline).as_millis()
        );
        // Latest-frame cache (env-gated, default off): fresh HEVC frame beats PNG;
        // any miss/staleness falls through to the unchanged PNG path below.
        let mut force_png = false;
        if region.is_none() && feed_settle::latest_frame_enabled() {
            let total_started = Instant::now();
            let mut session_ms = 0u128;
            if g.session.hid.latest_frame.as_ref().is_some_and(|c| c.is_invalid()) {
                g.session.hid.latest_frame = None;
            }
            if g.session.hid.latest_frame.is_none() {
                if let Route::Native = self.route(g) {
                    let session_started = Instant::now();
                    // Reuse a healthy open HID session's feed when there is one:
                    // closing/reopening HID (media renegotiation + initial IDR)
                    // was the multi-second cost on the first screenshot after
                    // idle. Only restart when no feed is available, so the
                    // device re-sends an initial IDR after subscribe.
                    let existing = g.session.tunnel.as_mut().and_then(Tunnel::open_hid).and_then(|h| h.screen_feed());
                    if let Some(feed) = existing {
                        g.session.hid.latest_frame = feed_settle::LatestFrameCache::spawn(feed);
                    }
                    if g.session.hid.latest_frame.is_none() {
                        // Decoupled: a screenshot must not restart HID just
                        // to obtain an HEVC feed. HID open (media +
                        // universalhid/indigo + surface listing) can eat
                        // the whole screenshot deadline, and its recorded
                        // recovery failure then blocks the PNG fallback
                        // (AlreadyFailed / zero budget) even though PNG
                        // only needs the tunnel + screencaptureservice.
                        // Reuse an already-open HID feed above; otherwise
                        // fall through to PNG on the tunnel. Authentication
                        // (open_tunnel Pair-Verify), lease checks
                        // (screenshot_png) and orientation guards are
                        // unchanged; no input is sent here. The next tap
                        // opens HID and later screenshots reuse its feed.
                        tracing::info!("screenshot latest_frame unavailable, PNG only (no HID restart)");
                    }
                    session_ms = session_started.elapsed().as_millis();
                }
            }
            // Keep the session counted as used so idle-close does not tear it
            // down between consecutive screenshots.
            g.session.hid.used = Some(Instant::now());
            // Operation mode (max_age == 0): only a frame from the current
            // session whose source arrived after this request. Preview mode
            // (max_age > 0) may explicitly use an older frame, age annotated.
            let cache = g.session.hid.latest_frame.as_ref();
            let frame = match cache {
                Some(c) if max_age.is_zero() => {
                    // Frame wait shares the screenshot deadline; timing out
                    // here only stops waiting, it cancels no shared recovery.
                    tokio::time::timeout(screenshot_remaining(deadline), c.wait_new_frame(total_started))
                        .await
                        .ok()
                        .flatten()
                }
                Some(c) => c.preview().filter(|f| f.received_at.elapsed() <= max_age),
                None => None,
            };
            if let Some(f) = frame {
                screenshot_check_deadline(deadline)?;
                tracing::info!("screenshot via latest_frame gen={} seq={} age={}ms bytes={} session={session_ms}ms total={}ms", f.generation, f.seq, f.age_ms(), f.jpeg.len(), total_started.elapsed().as_millis());
                return Ok(Response::image(
                    base64::engine::general_purpose::STANDARD.encode(&*f.jpeg),
                    format!("latest frame gen={} seq={} age={}ms", f.generation, f.seq, f.age_ms()),
                    None,
                ));
            }
            // No new frame within the existing wait budget: re-capture PNG,
            // bypassing the PNG cache. No timeout extension, no synthetic taps.
            force_png = true;
            tracing::info!("screenshot latest_frame miss, re-capturing PNG session={session_ms}ms total={}ms", total_started.elapsed().as_millis());
        }
        if !force_png {
        if let Some((shot, age)) = reusable_shot(&g.cache.screenshot, max_age, g.dev.unlocked.is_some()) {
            screenshot_check_deadline(deadline)?;
            let (img, thumb, png_len, via) = (Arc::clone(&shot.img), shot.thumb.clone(), shot.png_len, shot.via);
            if via == "WDA" {
                // Display sampling is preflight only; bound it by the same
                // budget and never let it resurrect an expired request.
                let _ = tokio::time::timeout(screenshot_remaining(deadline), self.sample_display(g, false)).await;
                screenshot_check_deadline(deadline)?;
            }
            let screen = tokio::time::timeout(screenshot_remaining(deadline), self.screen(g))
                .await
                .map_err(|_| screenshot_deadline_error())??;
            screenshot_check_deadline(deadline)?;
            let lang = ictl_l10n::lang();
            let processed = Instant::now();
            let (jpeg, caption, geometry) = tokio::time::timeout(
                screenshot_remaining(deadline),
                tokio::task::spawn_blocking(move || {
                    ictl_l10n::with_lang(lang, || imaging::answer_decoded(&img, screen, region, via))
                }),
            )
            .await
            .map_err(|_| screenshot_deadline_error())?
            .map_err(|e| ictl_l10n::trf!("图像处理任务异常：{e}", "Image processing task failed: {e}"))??;
            screenshot_check_deadline(deadline)?;
            tracing::debug!(
                "screenshot via {via} (cached, age {} ms): {png_len} bytes of PNG, processed in {} ms",
                age.as_millis(),
                processed.elapsed().as_millis()
            );
            g.cache.seen.saw_thumb(thumb);
            return Ok(Response::image(
                base64::engine::general_purpose::STANDARD.encode(jpeg),
                caption,
                Some(geometry),
            ));
        }
        }
        screenshot_check_deadline(deadline)?;
        let fetched = Instant::now();
        let wda_or_after = match self.route(g) {
            Route::Wda { client: w, then } => match tokio::time::timeout(screenshot_remaining(deadline), w.screenshot_png()).await {
                Ok(Ok(p)) => Ok(p),
                Ok(Err(_)) | Err(_) => Err(then),
            },
            Route::Native => Err(After::Native),
            Route::Hid => Err(After::Hid),
            Route::Unavailable => Err(After::None),
        };
        let (png, via) = match wda_or_after {
            Ok(p) => {
                // 给短暂 WDA 掉线时的 HID 留一份近期方向；不把方向永久缓存到磁盘。
                let _ = tokio::time::timeout(screenshot_remaining(deadline), self.sample_display(g, false)).await;
                screenshot_check_deadline(deadline)?;
                (p, "WDA")
            }
            Err(After::None) => return Err(wda_down(&g.conn.state, g.conn.info.as_ref()).into()),
            // the picture comes from CoreDevice's screencaptureservice either way; driven natively that is the
            // normal path, without it WDA is down and «HID» tells the agent so (taps say «via HID» too)
            Err(after @ (After::Native | After::Hid)) => (
                self.hid_screenshot_by(g, deadline)
                    .await
                    .map_err(|e| ictl_l10n::trf!("HID 命令失败: {e}", "HID command failed: {e}"))?,
                if after == After::Native { "CoreDevice" } else { "HID" },
            ),
        };
        screenshot_check_deadline(deadline)?;
        let screen = tokio::time::timeout(screenshot_remaining(deadline), self.screen(g))
            .await
            .map_err(|_| screenshot_deadline_error())??;
        screenshot_check_deadline(deadline)?;
        // 解码、缩放、JPEG 编码是 CPU 活（1290×2796），放到阻塞线程，不卡住主循环
        // 说明文字在阻塞线程里生成：带上这个请求的语言
        let lang = ictl_l10n::lang();
        let (png_len, processed) = (png.len(), Instant::now());
        let fetch_ms = processed.duration_since(fetched).as_millis();
        let (jpeg, caption, geometry, thumb) = tokio::time::timeout(
            screenshot_remaining(deadline),
            tokio::task::spawn_blocking(move || {
                ictl_l10n::with_lang(lang, || imaging::answer(&png, screen, region, via))
            }),
        )
        .await
        .map_err(|_| screenshot_deadline_error())?
        .map_err(|e| ictl_l10n::trf!("图像处理任务异常：{e}", "Image processing task failed: {e}"))??;
        screenshot_check_deadline(deadline)?;
        tracing::info!(
            "screenshot via {via}: {png_len} bytes of PNG fetch={fetch_ms} ms process={} ms",
            processed.elapsed().as_millis()
        );
        // 区域放大也记整屏：下一个操作做完后比的是整个画面
        g.cache.seen.saw_thumb(thumb);
        Ok(Response::image(base64::engine::general_purpose::STANDARD.encode(jpeg), caption, Some(geometry)))
    }
}

/// Returns the cached decoded screenshot when the caller accepts cached frames (`!max_age.is_zero()`), this request
/// didn't just unlock the phone, and the frame is within `max_age`
pub(super) fn reusable_shot(
    cache: &Option<crate::core::CachedShot>,
    max_age: Duration,
    unlocked_now: bool,
) -> Option<(&crate::core::CachedShot, Duration)> {
    reusable_shot_at(cache, max_age, unlocked_now, Instant::now())
}

/// Whether the recently confirmed unlocked state is still within [`UNLOCK_CACHE_TTL`] and outside [`LOCK_SETTLE`].
fn unlock_cache_fresh(unlocked_at: Option<Instant>, last_lock: Option<Instant>, now: Instant) -> bool {
    if last_lock.is_some_and(|t| now.saturating_duration_since(t) < LOCK_SETTLE) {
        return false;
    }
    unlocked_at.is_some_and(|t| now.saturating_duration_since(t) < UNLOCK_CACHE_TTL)
}

fn reusable_shot_at(
    cache: &Option<crate::core::CachedShot>,
    max_age: Duration,
    unlocked_now: bool,
    now: Instant,
) -> Option<(&crate::core::CachedShot, Duration)> {
    if max_age.is_zero() || unlocked_now {
        return None;
    }
    let shot = cache.as_ref()?;
    let age = now.saturating_duration_since(shot.at);
    (age <= max_age).then_some((shot, age))
}

/// 只给 WDA 短暂掉线留窗口。缓存不能跨进程重启、跨设备或长期代替方向查询。
const HID_ROTATION_MAX_AGE: Duration = Duration::from_secs(30);

/// 当前截图必须能确定横竖；横屏还需近期 WDA 旋转角。仅凭宽高无法识别 WDA 离线期间的 180° 翻转，
/// 所以后备操作期间不要翻转设备；恢复 WDA 后重新确认方向。
pub(crate) fn hid_rotation(w: u32, h: u32, known: Option<(Duration, Rotation)>) -> Result<Rotation, String> {
    if w == 0 || h == 0 || w == h {
        return Err(ictl_l10n::tr!(
            "截图尺寸无效，无法核对 HID 方向，没有发送触摸",
            "Invalid screenshot size, can't check the HID orientation, no touch sent"
        )
        .into());
    }
    let recent = known.filter(|(age, _)| *age <= HID_ROTATION_MAX_AGE).map(|(_, r)| r);
    if w > h {
        return recent.filter(|r| r.is_landscape()).ok_or_else(|| {
            ictl_l10n::tr!("当前为横屏，但没有近期且匹配的 WDA 旋转角，没有发送 HID 触摸；等 WDA 恢复后重试，或转回竖屏", "The screen is landscape but there is no recent matching WDA rotation, no HID touch sent; retry once WDA is back, or rotate to portrait").into()
        });
    }
    Ok(if recent == Some(Rotation::UpsideDown) { Rotation::UpsideDown } else { Rotation::Portrait })
}

/// PNG size confirms only orientation class, never the exact direction.
/// Require live-confirmed, current-view evidence even for portrait.
pub(crate) fn orientation_from_shot(
    w: u32,
    h: u32,
    known: Option<(Duration, Rotation)>,
    display_deg: Option<u16>,
    session_rebuilt: bool,
) -> Result<Rotation, String> {
    let usable = known.filter(|(age, r)| {
        w > 0 && h > 0 && w != h
            && *age <= HID_ROTATION_MAX_AGE && !session_rebuilt
            && display_deg == Some(r.degrees())
            && r.is_landscape() == (w > h)
    });
    usable.map(|(_, r)| r).ok_or_else(|| ictl_l10n::tr!(
        "无法确认当前会话的确切方向，没有发送触摸；重新确认方向后再试",
        "Cannot confirm the exact direction in the current session, no touch sent; confirm the direction and retry"
    ).into())
}

/// Exact direction reuse from a fresh frame: only when an exact
/// direction was confirmed (not dimensions alone), it is fresh,
/// bound to the current session generation and the same published
/// display view (so no observed rotation intervened), agrees with
/// the display geometry, and the frame's orientation class matches.
/// `None` means do not skip the picture check. A 180-degree flip
/// keeps frame dimensions, so a confirmed direction whose display
/// view was invalidated/replaced by the flip, or that disagrees
/// with the current display degrees, is refused here.
pub(crate) fn orientation_from_fresh_frame(
    w: u32,
    h: u32,
    confirmed: Option<(Duration, Rotation, u64, bool)>,
    session_generation: u64,
    display_deg: Option<u16>,
) -> Option<Rotation> {
    if w == 0 || h == 0 || w == h {
        return None;
    }
    let (age, r, generation, same_display_view) = confirmed?;
    if age > HID_ROTATION_MAX_AGE
        || generation != session_generation
        || !same_display_view
        || display_deg != Some(r.degrees())
        || r.is_landscape() != (w > h)
    {
        return None;
    }
    Some(r)
}

/// 判断画面动没动用的缩略图。解码是 CPU 活，放到阻塞线程
async fn thumbnail(png: Arc<Vec<u8>>) -> crate::error::Result<Vec<u8>> {
    // 阻塞线程上没有请求的语言，带过去（解码失败的报错会返回给调用方）
    let lang = ictl_l10n::lang();
    tokio::task::spawn_blocking(move || ictl_l10n::with_lang(lang, || imaging::thumbnail(&png)))
        .await
        .map_err(|e| ictl_l10n::trf!("图像处理任务异常：{e}", "Image processing task failed: {e}"))?
        .map_err(Into::into)
}

/// Decodes a settled screenshot PNG once on a blocking thread, returning both the decoded image (cached for a
/// following `then=screenshot`) and its motion-comparison thumbnail.
async fn decode_with_thumb(png: Vec<u8>) -> crate::error::Result<(ictl_imaging::DecodedImage, Vec<u8>)> {
    let lang = ictl_l10n::lang();
    tokio::task::spawn_blocking(move || ictl_l10n::with_lang(lang, || imaging::decode_with_thumb(&png)))
        .await
        .map_err(|e| ictl_l10n::trf!("图像处理任务异常：{e}", "Image processing task failed: {e}"))?
        .map_err(Into::into)
}

/// The status's lock line
pub(super) fn lock_text(locked: bool, uncertain: bool, unlock: &ictl_unlock::UnlockConfig) -> String {
    let mut lock = if uncertain {
        ictl_l10n::tr!("可能已锁屏(屏幕上是锁屏样式的界面,WDA 说没锁;配置了自动解锁时操作前会先尝试解锁)", "possibly locked (the screen looks like the lock screen though WDA says unlocked; with auto-unlock configured, actions try to unlock first)").to_owned()
    } else if !locked {
        ictl_l10n::tr!("未锁屏", "unlocked").to_owned()
    } else if unlock.disabled_by_failure() {
        ictl_l10n::tr!("已锁屏(自动解锁之前失败过已停用,需要人工解锁,核对密码后运行 iphone-control unlock-reset)", "locked (auto-unlock was disabled after an earlier failure; unlock by hand, check the passcode, then run iphone-control unlock-reset)").to_owned()
    } else if unlock.enabled() {
        ictl_l10n::tr!("已锁屏(操作时会自动解锁)", "locked (actions unlock automatically)").to_owned()
    } else {
        ictl_l10n::tr!("已锁屏(未配置自动解锁,需要人工解锁)", "locked (no auto-unlock configured; unlock by hand)")
            .to_owned()
    };
    if !locked && unlock.disabled_by_failure() {
        lock += ictl_l10n::tr!(";自动解锁已停用", "; auto-unlock disabled");
    }
    lock
}

fn needs_wda() -> &'static str {
    if ictl_l10n::is_en() { NEEDS_WDA_EN } else { NEEDS_WDA }
}

fn wda_status_error_text(e: &WdaError, hid_fallback: bool, daemon_line: &str) -> String {
    if hid_fallback { format!("{e}\n{}\n{daemon_line}", needs_wda()) } else { format!("{e}\n{daemon_line}") }
}

pub(super) async fn query_passcode_locked(device: Option<&ictl_device::Device>) -> Option<bool> {
    match device?.passcode_locked().await {
        Ok(locked) => Some(locked),
        Err(e) => {
            tracing::debug!("lockdown PasswordProtected failed during WDA lock check: {e}");
            None
        }
    }
}

/// Checks lock state on a WDA device, combining WDA's trusted fast path with lockdown's `PasswordProtected`:
/// - Reads `/wda/locked` first (unless `reported` was already fetched). When WDA's lock state is synced
///   (`lock_state_trusted`) and either WDA says unlocked (`!wda_locked`) or `strict` is set, returns directly without
///   touching lockdown — keeping unlocked `Daemon::status` (polled every 10 s by the viewer), `ensure_unlocked`, and
///   `wait_for` free of lockdown I/O.
/// - Otherwise queries lockdown's `PasswordProtected`: `Some(true)` is authoritative (never `true` for Notification
///   Center, and works on Touch ID lock screens whose SpringBoard XML lacks `call-to-action-label` when off or showing
///   notifications).
/// - `Some(false)` (unlocked, Notification Center, no passcode set, or passcode grace window) or `None` (lockdown
///   unavailable/failed) falls back to [`WdaClient::check_lock`] with `Some(wda_locked)` (reusing the `/wda/locked`
///   answer already fetched above).
pub(super) async fn check_wda_lock_with<T: ictl_wda::http::Transport>(
    passcode_locked: impl AsyncFnOnce() -> Option<bool>,
    wda: &mut WdaClient<T>,
    reported: Option<bool>,
    strict: bool,
) -> Result<ictl_wda::client::LockCheck, WdaError> {
    let wda_locked = match reported {
        Some(v) => v,
        None => wda.wda_reports_locked().await?,
    };
    if wda.lock_state_trusted() && (!wda_locked || strict) {
        return Ok(ictl_wda::client::LockCheck { locked: wda_locked, uncertain: false, tree: None });
    }
    if passcode_locked().await == Some(true) {
        return Ok(ictl_wda::client::LockCheck { locked: true, uncertain: false, tree: None });
    }
    wda.check_lock(Some(wda_locked), strict).await
}

pub(super) async fn check_wda_lock<T: ictl_wda::http::Transport>(
    device: Option<&ictl_device::Device>,
    wda: &mut WdaClient<T>,
    reported: Option<bool>,
    strict: bool,
) -> Result<ictl_wda::client::LockCheck, WdaError> {
    check_wda_lock_with(async || query_passcode_locked(device).await, wda, reported, strict).await
}

/// Wraps [`WdaClient`] for [`ictl_unlock::ensure_unlocked`] so [`ictl_unlock::Screen::check_lock`] consults lockdown's
/// `PasswordProtected` before falling back to SpringBoard XML heuristics.
struct WdaLockScreen<'a, T: ictl_wda::http::Transport, F> {
    wda: &'a mut WdaClient<T>,
    passcode_locked: F,
}

impl<'a, T: ictl_wda::http::Transport, F> WdaLockScreen<'a, T, F> {
    fn new(wda: &'a mut WdaClient<T>, passcode_locked: F) -> Self {
        Self { wda, passcode_locked }
    }
}

impl<T: ictl_wda::http::Transport, F: AsyncFnMut() -> Option<bool>> ictl_unlock::Screen for WdaLockScreen<'_, T, F> {
    type Waits = ictl_wda::IdleSettings;

    async fn reports_locked(&mut self) -> ictl_unlock::ScreenResult<bool> {
        ictl_unlock::Screen::reports_locked(self.wda).await
    }
    fn lock_state_trusted(&self) -> bool {
        ictl_unlock::Screen::lock_state_trusted(self.wda)
    }
    async fn check_lock(
        &mut self,
        reported: Option<bool>,
        strict: bool,
    ) -> ictl_unlock::ScreenResult<ictl_unlock::LockCheck> {
        Ok(check_wda_lock_with(&mut self.passcode_locked, self.wda, reported, strict).await?.into())
    }
    async fn quick_waits(&mut self) -> ictl_unlock::ScreenResult<Option<Self::Waits>> {
        ictl_unlock::Screen::quick_waits(self.wda).await
    }
    async fn restore_waits(&mut self, to: Self::Waits) -> ictl_unlock::ScreenResult<()> {
        ictl_unlock::Screen::restore_waits(self.wda, to).await
    }
    async fn press_home(&mut self, round: u32) -> ictl_unlock::ScreenResult<()> {
        ictl_unlock::Screen::press_home(self.wda, round).await
    }
    async fn view(&mut self) -> ictl_unlock::ScreenResult<elements::View> {
        ictl_unlock::Screen::view(self.wda).await
    }
    async fn swipe(&mut self, from: (f64, f64), to: (f64, f64), ms: u64) -> ictl_unlock::ScreenResult<()> {
        ictl_unlock::Screen::swipe(self.wda, from, to, ms).await
    }
    async fn tap(&mut self, x: f64, y: f64, press_ms: u64) -> ictl_unlock::ScreenResult<()> {
        ictl_unlock::Screen::tap(self.wda, x, y, press_ms).await
    }
    async fn elements(&mut self) -> ictl_unlock::ScreenResult<Vec<elements::Element>> {
        ictl_unlock::Screen::elements(self.wda).await
    }
    async fn passcode_field(&mut self) -> ictl_unlock::ScreenResult<Option<(u32, u32)>> {
        ictl_unlock::Screen::passcode_field(self.wda).await
    }
}

async fn wda_status_with<T: ictl_wda::http::Transport>(
    passcode_locked: impl AsyncFnOnce() -> Option<bool>,
    w: &mut WdaClient<T>,
    unlock: &ictl_unlock::UnlockConfig,
) -> Result<(String, StatusData), WdaError> {
    let ready = w.ready().await?;
    let app = w.active_app().await?;
    let s = w.screen_size().await?;
    let check = check_wda_lock_with(passcode_locked, w, None, false).await?;
    let locked = check.locked;
    let lock = lock_text(locked, check.uncertain, unlock);
    let data = StatusData {
        wda_ready: ready,
        locked: Some(locked || check.uncertain),
        possibly_locked: check.uncertain,
        foreground: Some(app.clone()).filter(|a| !a.is_empty()),
        width: Some(s.width),
        height: Some(s.height),
        native: false,
    };
    let ready = if ready { "True" } else { "False" };
    let text = ictl_l10n::trf!(
        "WDA 就绪: {ready}\n锁屏: {lock}\n前台 App: {app}\n屏幕: {}x{} 点",
        "WDA ready: {ready}\nLocked: {lock}\nForeground app: {app}\nScreen: {}x{} points",
        fmt_g(s.width),
        fmt_g(s.height)
    );
    Ok((text, data))
}

/// The screen video's bitrate cap for a HID session opened now: low while a page in low-bandwidth mode watches
/// (`crate::screen` opens the session again when that changes)
pub(crate) fn video_bitrate(g: &Inner) -> u32 {
    if g.session.low_bandwidth_viewers > 0 { ictl_device::LOW_BANDWIDTH_BITRATE } else { ictl_device::FULL_BITRATE }
}

#[cfg(test)]
mod tests {
    use super::input::*;
    use super::keys::*;
    use super::*;

    /// 操作前后的界面：树比树，没有树比画面，什么都没有不说
    #[test]
    fn screen_change_is_judged_by_tree_then_picture() {
        use super::observe::{Change, Seen, compare};
        let tree = |label: &str, y: i64| {
            let xml = format!(
                r#"<XCUIElementTypeApplication type="XCUIElementTypeApplication" label="A" x="0" y="0" width="430" height="932"><XCUIElementTypeButton type="XCUIElementTypeButton" label="{label}" x="20" y="{y}" width="100" height="44"/></XCUIElementTypeApplication>"#
            );
            elements::parse_tree(
                &xml,
                elements::View { screen: ScreenSize { width: 430.0, height: 932.0 }, rotation: None },
            )
        };
        let mut before = Seen::default();
        before.saw_tree(&tree("确定", 100));
        assert_eq!(compare(&before, Some(&tree("确定", 102)), None), Change::Same, "moved within the tolerance");
        assert_eq!(compare(&before, Some(&tree("确定", 300)), None), Change::Changed);
        assert_eq!(compare(&before, Some(&tree("取消", 100)), None), Change::Changed);
        // no tree after (a game, a map): the picture, if one was taken before
        assert_eq!(compare(&before, None, Some(&[0u8; 10])), Change::Unknown);
        let n = (imaging::THUMB_W * imaging::THUMB_H) as usize;
        let mut pic = Seen::default();
        pic.saw_thumb(vec![200; n]);
        assert_eq!(compare(&pic, None, Some(&vec![200; n])), Change::Same);
        // one small area changed (a switch flipped): the mean hardly moves, the tile does
        let mut flipped = vec![200u8; n];
        for y in 0..8 {
            for x in 0..8 {
                flipped[y * imaging::THUMB_W as usize + x] = 40;
            }
        }
        assert_eq!(compare(&pic, None, Some(&flipped)), Change::Changed);
        assert_eq!(compare(&Seen::default(), Some(&tree("确定", 100)), None), Change::Unknown);
        assert!(super::observe::change_text(Change::Unknown).is_empty());
    }

    /// 边滑边找只在文字完全相同时停下：找「App」时屏幕上只有「Apple账户」，包含它但不算找到，要接着滑
    #[test]
    fn a_scroll_search_stops_only_on_an_exact_match() {
        let row = |label: &str, y: u32| {
            format!(
                r#"<XCUIElementTypeButton type="XCUIElementTypeButton" label="{label}" name="{label}" x="20" y="{y}" width="390" height="52"/>"#
            )
        };
        let xml = |rows: &str| {
            format!(
                r#"<XCUIElementTypeApplication type="XCUIElementTypeApplication" x="0" y="0" width="430" height="932"><XCUIElementTypeWindow type="XCUIElementTypeWindow" x="0" y="0" width="430" height="932">{rows}</XCUIElementTypeWindow></XCUIElementTypeApplication>"#
            )
        };
        let screen = ictl_device::ScreenSize { width: 430.0, height: 932.0 };
        let top = elements::parse_tree(&xml(&row("Apple账户、iCloud+等", 200)), screen);
        assert!(input::reachable(&top, elements::Selector::text("App"), 0), "a row that contains it");
        assert!(!input::reachable_exact(&top, elements::Selector::text("App"), 0), "but not the one asked for");
        let bottom = elements::parse_tree(&xml(&(row("钱包与 Apple Pay", 300) + &row("App", 600))), screen);
        assert!(input::reachable_exact(&bottom, elements::Selector::text("App"), 0));
    }

    /// 边滑边找的一次滑动在屏幕正中竖着滑，往下找时手指往上；滑的距离不到半屏，前后两屏有重叠
    #[test]
    fn a_search_scroll_is_a_short_vertical_stroke_in_the_middle() {
        let (from, to) = input::search_stroke(375.0, 812.0, true);
        assert_eq!(from, (188.0, 552.0));
        assert_eq!(to, (188.0, 268.0));
        assert!(from.1 - to.1 < 812.0 / 2.0);
        assert_eq!(input::search_stroke(375.0, 812.0, false), (to, from));
    }

    /// 同一个操作原样重做、界面还是没变，从第二次起说是第几次；换了操作、参数不同、界面变了都重新数，
    /// 没法比（操作前没看过界面）的那次不数也不清零
    #[test]
    fn the_same_action_leaving_the_screen_unchanged_is_counted() {
        use super::observe::{Change, Repeats, repeat_text};
        use crate::protocol::Request;
        let tap = |x| Request::Tap { x, y: 640.0, count: 1 };
        let mut r = Repeats::default();
        let mut run = |req: &Request, c| {
            r.start(req);
            r.settled(c)
        };
        assert_eq!(run(&tap(232.0), Change::Same), 1);
        assert_eq!(run(&tap(232.0), Change::Same), 2);
        assert_eq!(run(&tap(232.0), Change::Unknown), 0);
        assert_eq!(run(&tap(232.0), Change::Same), 3);
        // another point is another action
        assert_eq!(run(&tap(100.0), Change::Same), 1);
        assert_eq!(run(&tap(100.0), Change::Changed), 0);
        assert_eq!(run(&tap(100.0), Change::Same), 1);
        // something else in between starts the count again
        assert_eq!(run(&Request::PressButton { button: "home".into() }, Change::Unknown), 0);
        assert_eq!(run(&tap(100.0), Change::Same), 1);
        // a settle without an action counts nothing
        assert_eq!(r.settled(Change::Same), 0);
        assert!(repeat_text(0).is_empty() && repeat_text(1).is_empty());
        assert!(repeat_text(3).contains('3'));
    }

    /// 太久以前看过的界面不拿来比；拿走以后就没了
    #[test]
    fn seen_screens_are_taken_once() {
        use super::observe::Seen;
        let mut s = Seen::default();
        assert!(s.take_fresh().is_none());
        s.saw_thumb(vec![1]);
        assert!(s.take_fresh().is_some());
        assert!(s.take_fresh().is_none());
    }

    /// 默认先短按电源键；记过这台设备上它不灵，就先用 WDA 的。两种都会试
    #[test]
    fn a_failed_lock_says_why_not_that_wda_is_down() {
        let m = lock_failed(&[
            "still not locked 3 s after pressing the power key via IOHID".into(),
            "WDA's lock returned an error: x".into(),
        ]);
        assert!(m.contains("3 s") && m.contains("WDA's lock returned an error: x"), "{m}");
        assert!(!m.contains("unavailable") && !m.contains("不可用") && !m.contains("掉线"), "{m}");
    }

    #[test]
    fn lock_order_follows_what_worked_on_this_device() {
        assert_eq!(lock_order(false), [LockWay::PowerKey, LockWay::Wda]);
        assert_eq!(lock_order(true), [LockWay::Wda, LockWay::PowerKey]);
        let mut p = crate::core::Persisted::default();
        assert!(!p.ways_for(Some("A")).lock_via_wda, "a new device starts with the power key");
        assert!(p.record_ways("A", |w| w.lock_via_wda = true));
        assert!(!p.record_ways("a", |w| w.lock_via_wda = true), "the same device, nothing new");
        assert!(
            p.ways_for(Some("a")).lock_via_wda && !p.ways_for(Some("B")).lock_via_wda && !p.ways_for(None).lock_via_wda
        );
        // kept in state.json; an older one without it reads as nothing known
        let back: crate::core::Persisted = serde_json::from_str(&serde_json::to_string(&p).unwrap()).unwrap();
        assert_eq!(back.ways_for(Some("A")), p.ways_for(Some("A")));
        let old: crate::core::Persisted = serde_json::from_str(r#"{"team_id":null,"selected_udid":null}"#).unwrap();
        assert!(old.button_ways.is_empty());
    }

    #[tokio::test]
    async fn missing_hid_session_allows_retry_for_down_only() {
        let d = crate::core::tests::test_daemon("touch-no-hid");
        let mut g = d.inner.lock().await;
        // Older devices cannot open a HID session. Only a Down that already passed
        // coordinate preparation can opt in to the whole-gesture fallback.
        g.conn.info = Some(ictl_device::DeviceInfo { product_version: "18.0".into(), ..Default::default() });
        for phase in [TouchPhase::Down, TouchPhase::Move, TouchPhase::Up] {
            g.session.hid.touch_rotation = Some(Rotation::Portrait);
            let err = d.send_touch(&mut g, phase, 20., 50.).await.unwrap_err();
            assert!(
                matches!(err, Response::Error { retry_as_gesture, .. } if retry_as_gesture == (phase == TouchPhase::Down))
            );
            assert!(g.session.hid.touch_rotation.is_none());
        }
    }

    /// Without WDA, a device below iOS 27 gets the usual "no HID fallback" for taps, swipes and a finger, at once:
    /// not an orientation error after a screenshot (iPad mini 5, iPadOS 26: "turn it to portrait")
    #[tokio::test]
    async fn no_hid_fallback_is_said_before_any_orientation_check() {
        let d = crate::core::tests::test_daemon("no-hid-touch");
        let mut g = d.inner.lock().await;
        g.conn.info = Some(ictl_device::DeviceInfo { product_version: "26.7.3".into(), ..Default::default() });
        g.conn.state = crate::machine::DeviceState::WdaStarting { last_error: None };
        let down = |e: &str| e.contains("没有 HID 后备路线") || e.contains("no HID fallback");
        let tap = d.tap(&mut g, 20., 50., 1, None).await.unwrap_err().to_string();
        assert!(down(&tap), "{tap}");
        let swipe = d
            .swipe(&mut g, Stroke { from: (20., 50.), to: (20., 300.), seconds: 0.3, hold: 0.0 }, None, false)
            .await
            .unwrap_err()
            .to_string();
        assert!(down(&swipe), "{swipe}");
        // a finger: the same, and the page may still send the whole gesture once WDA is back
        match d.touch(&mut g, TouchPhase::Down, 20., 50., None).await {
            Err(Response::Error { message, retry_as_gesture: true, .. }) => assert!(down(&message), "{message}"),
            other => panic!("{other:?}"),
        }
        assert!(g.session.hid.touch_rotation.is_none());
    }

    #[test]
    fn hid_rotation_requires_fresh_matching_landscape() {
        use Rotation::*;
        let fresh = |r| Some((Duration::ZERO, r));
        assert_eq!(hid_rotation(2796, 1290, fresh(TopToLeft)), Ok(TopToLeft));
        assert_eq!(hid_rotation(2796, 1290, fresh(TopToRight)), Ok(TopToRight));
        assert!(hid_rotation(2796, 1290, None).is_err());
        assert!(hid_rotation(2796, 1290, fresh(Portrait)).is_err());
        assert!(hid_rotation(2796, 1290, Some((Duration::from_secs(31), TopToLeft))).is_err());
        assert_eq!(hid_rotation(1290, 2796, fresh(TopToLeft)), Ok(Portrait));
        assert_eq!(hid_rotation(1290, 2796, fresh(UpsideDown)), Ok(UpsideDown));
        assert_eq!(hid_rotation(1290, 2796, None), Ok(Portrait));
        assert!(hid_rotation(0, 2796, fresh(Portrait)).is_err());
        assert!(hid_rotation(100, 100, fresh(Portrait)).is_err());
    }

    #[test]
    fn orientation_from_shot_reuse_guards() {
        use Rotation::*;
        let fresh = |r| Some((Duration::ZERO, r));
        // Screenshot confirms class, fresh exact direction reused.
        assert_eq!(orientation_from_shot(1290, 2796, fresh(Portrait), Some(0), false), Ok(Portrait));
        assert_eq!(orientation_from_shot(2796, 1290, fresh(TopToLeft), Some(270), false), Ok(TopToLeft));
        // Rotated since the cache (either way): exact direction
        // unconfirmable from dimensions, do not send.
        assert!(orientation_from_shot(1290, 2796, fresh(TopToLeft), None, false).is_err());
        assert!(orientation_from_shot(2796, 1290, fresh(Portrait), None, false).is_err());
        // Session rebuilt for this check: cached landscape exact
        // direction must not cross the rebuild.
        assert!(orientation_from_shot(2796, 1290, fresh(TopToLeft), Some(270), true).is_err());
        // Display geometry disagrees with the cache: no reuse.
        assert!(orientation_from_shot(2796, 1290, fresh(TopToLeft), Some(90), false).is_err());
        // Stale cache: neither landscape nor portrait can prove direction.
        assert!(orientation_from_shot(2796, 1290, Some((Duration::from_secs(31), TopToLeft)), None, false).is_err());
        assert!(orientation_from_shot(1290, 2796, Some((Duration::from_secs(31), UpsideDown)), None, false).is_err());
    }

    #[test]
    fn orientation_exit_reason_distinguishes_each_guard() {
        let ok_ev = OrientationEvidenceDiag {
            present: true, age_ms: 100, rotation_deg: 0,
            generation_match: true, display_id_present: true,
            display_id_match: true, display_deg: 0, session_rebuilt: false,
        };
        assert_eq!(orientation_exit_reason(1290, 2796, &ok_ev), "ok");
        assert_eq!(orientation_exit_reason(0, 2796, &ok_ev), "invalid_size");
        assert_eq!(orientation_exit_reason(100, 100, &ok_ev), "invalid_size");
        let mut ev = ok_ev; ev.present = false;
        assert_eq!(orientation_exit_reason(1290, 2796, &ev), "evidence_missing");
        let mut ev = ok_ev; ev.generation_match = false;
        assert_eq!(orientation_exit_reason(1290, 2796, &ev), "generation_mismatch");
        let mut ev = ok_ev; ev.display_id_present = false; ev.display_id_match = false;
        assert_eq!(orientation_exit_reason(1290, 2796, &ev), "display_id_missing");
        let mut ev = ok_ev; ev.display_id_match = false;
        assert_eq!(orientation_exit_reason(1290, 2796, &ev), "display_id_mismatch");
        let mut ev = ok_ev; ev.age_ms = 31_000;
        assert_eq!(orientation_exit_reason(1290, 2796, &ev), "evidence_expired");
        let mut ev = ok_ev; ev.session_rebuilt = true;
        assert_eq!(orientation_exit_reason(1290, 2796, &ev), "session_rebuilt");
        let mut ev = ok_ev; ev.display_deg = -1;
        assert_eq!(orientation_exit_reason(1290, 2796, &ev), "display_deg_missing");
        let mut ev = ok_ev; ev.display_deg = 180;
        assert_eq!(orientation_exit_reason(1290, 2796, &ev), "display_deg_mismatch");
        // Landscape evidence against portrait shot, degrees agreeing
        // with the evidence: only the class can reject.
        let mut ev = ok_ev; ev.rotation_deg = 270; ev.display_deg = 270;
        assert_eq!(orientation_exit_reason(1290, 2796, &ev), "class_mismatch");
        // Every reason is distinct.
        let reasons = ["ok","invalid_size","evidence_missing","generation_mismatch",
            "display_id_missing","display_id_mismatch","evidence_expired","session_rebuilt",
            "display_deg_missing","display_deg_mismatch","class_mismatch"];
        let mut uniq = reasons.to_vec(); uniq.sort(); uniq.dedup();
        assert_eq!(uniq.len(), reasons.len());
    }

    #[tokio::test(start_paused = true)]
    async fn orientation_and_png_diag_cancel_lines() {
        use std::sync::{Arc, Mutex};
        // PNG guard abandoned by an outer deadline: one cancel line,
        // image not obtained; finished guard emits no cancel.
        let sink: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let sink2 = sink.clone();
        let run = async move {
            let _g = PngDiag::start_collecting(Duration::from_secs(9), 3, sink2);
            tokio::time::sleep(Duration::from_secs(3600)).await;
        };
        assert!(tokio::time::timeout(Duration::from_secs(2), run).await.is_err());
        let lines = sink.lock().unwrap().clone();
        assert!(lines.iter().any(|l| l.contains("png_capture_end") && l.contains("outcome=cancel") && l.contains("image_obtained=false")), "{lines:?}");
        let sink: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        PngDiag::start_collecting(Duration::from_secs(9), 3, sink.clone()).finish("ok", true, 123);
        let lines = sink.lock().unwrap().clone();
        assert!(lines.iter().any(|l| l.contains("outcome=ok") && l.contains("image_obtained=true") && l.contains("bytes=123")), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("cancel")), "{lines:?}");
        // Orientation guard dropped without exit: cancelled reason.
        let sink: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        drop(OrientationDiag::start_collecting(5, sink.clone()));
        let lines = sink.lock().unwrap().clone();
        assert!(lines.iter().any(|l| l.contains("orientation_diag_exit") && l.contains("reason=cancelled")), "{lines:?}");
        // Explicit exit: exactly that reason, no cancelled line.
        let sink: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let mut d = OrientationDiag::start_collecting(5, sink.clone());
        d.exit("screenshot", "evidence_expired", 5, "evidence_age_ms=31000");
        drop(d);
        let lines = sink.lock().unwrap().clone();
        assert_eq!(lines.iter().filter(|l| l.contains("orientation_diag_exit")).count(), 1, "{lines:?}");
        assert!(lines[0].contains("reason=evidence_expired"), "{lines:?}");
    }

    #[test]
    fn orientation_from_fresh_frame_reuse_guards() {
        use Rotation::*;
        let ok = |r| Some((Duration::ZERO, r, 7, true));
        // Normal reuse: fresh frame + exact direction confirmed in
        // the same session generation and display view.
        assert_eq!(orientation_from_fresh_frame(645, 1398, ok(Portrait), 7, Some(0)), Some(Portrait));
        assert_eq!(orientation_from_fresh_frame(1398, 645, ok(TopToLeft), 7, Some(270)), Some(TopToLeft));
        // Dimensions alone (no confirmed direction): never skip the
        // picture check, portrait included.
        assert_eq!(orientation_from_fresh_frame(645, 1398, None, 7, Some(0)), None);
        // 180-degree flip: frame dimensions unchanged, but the flip
        // invalidated/replaced the display view or the display now
        // reports the opposite degrees: refused.
        assert_eq!(orientation_from_fresh_frame(645, 1398, Some((Duration::ZERO, Portrait, 7, false)), 7, Some(0)), None);
        assert_eq!(orientation_from_fresh_frame(645, 1398, ok(Portrait), 7, Some(180)), None);
        assert_eq!(orientation_from_fresh_frame(1398, 645, ok(TopToLeft), 7, Some(90)), None);
        // Session rebuilt (generation bumped): old confirmation
        // must not cross into the new session.
        assert_eq!(orientation_from_fresh_frame(645, 1398, ok(Portrait), 8, Some(0)), None);
        // Stale confirmation or class change: fall through.
        assert_eq!(orientation_from_fresh_frame(645, 1398, Some((Duration::from_secs(31), Portrait, 7, true)), 7, Some(0)), None);
        assert_eq!(orientation_from_fresh_frame(1398, 645, ok(Portrait), 7, Some(0)), None);
    }

    #[test]
    fn png_retry_budget() {
        let now = Instant::now();
        // Plenty left: retry allowed, attempt capped at the 9s fetch cap.
        assert!(png_retry_fits_budget(now + Duration::from_secs(10)));
        assert_eq!(png_attempt_budget(now + Duration::from_secs(10)), PNG_FETCH_TIMEOUT);
        // Remaining shrinks with the one deadline and is never re-timed:
        // under a normal fetch, no retry; attempt budget is what is left.
        assert!(!png_retry_fits_budget(now + Duration::from_secs(5)));
        assert!(png_attempt_budget(now + Duration::from_secs(5)) <= Duration::from_secs(5));
        assert!(png_attempt_budget(now + Duration::from_secs(5)) > Duration::from_secs(4));
        // Deadline passed: zero budget, no attempt, no retry.
        assert_eq!(png_attempt_budget(now - Duration::from_secs(1)), Duration::ZERO);
        assert!(!png_retry_fits_budget(now - Duration::from_secs(1)));
        assert!(PNG_FETCH_TIMEOUT > Duration::from_millis(7700));
        // Frame wait (2s) + slow normal fetch (7.7s) fits the deadline.
        assert!(SCREENSHOT_DEADLINE > Duration::from_millis(9700));
    }

    #[test]
    fn tap_presend_budget() {
        // Normal slow stages fit: probe 1.7s + HID open 2.1s, and a
        // slow-but-successful recovery tap measured ~10.2s end to end.
        assert!(TAP_PRESEND_DEADLINE > Duration::from_millis(10200));
        // Silent stages cannot stack past it: 5s probe + 5s fallback
        // leaves under a second, never a fresh orientation budget.
        let deadline = Instant::now() + TAP_PRESEND_DEADLINE - Duration::from_secs(10);
        let left = tap_remaining(Some(deadline)).unwrap();
        assert!(left < Duration::from_millis(1100) && left > Duration::from_millis(900));
        assert_eq!(tap_remaining(Some(Instant::now() - Duration::from_secs(1))), Some(Duration::ZERO));
        assert_eq!(tap_remaining(None), None);
        // Budget exhaustion before sending is explicit NotSent.
        let r = tap_budget_error().response();
        let tap = crate::protocol::Request::Tap { x: 0., y: 0., count: 1 };
        assert_eq!(r.delivery(&tap), Delivery::NotSent);
    }

    #[tokio::test]
    async fn tap_stage_silent_probe_does_not_stack() {
        // A silent stage is cut at the shared deadline, and the next
        // stage does not start with a fresh budget.
        let deadline = Some(Instant::now() + Duration::from_millis(60));
        let r: crate::error::Result<()> = tap_stage(deadline, async {
            tokio::time::sleep(Duration::from_secs(5)).await;
            Ok(())
        })
        .await;
        assert!(r.is_err());
        let r2: crate::error::Result<()> = tap_stage(deadline, async { Ok(()) }).await;
        assert!(r2.is_err(), "exhausted budget must not start the next stage");
        // A normal slow stage inside the budget is not killed early.
        let ok: crate::error::Result<u8> = tap_stage(Some(Instant::now() + Duration::from_secs(2)), async {
            tokio::time::sleep(Duration::from_millis(50)).await;
            Ok(7)
        })
        .await;
        assert_eq!(ok.unwrap(), 7);
    }

    #[tokio::test]
    async fn probe_race_healthy_probe_first_no_rebuild() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let rebuilds = Arc::new(AtomicUsize::new(0));
        let r = rebuilds.clone();
        let outcome = race_probe_recovery(
            async {
                tokio::time::sleep(Duration::from_millis(10)).await;
                "unlocked"
            },
            async move {
                r.fetch_add(1, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(10)).await;
                "rebuilt"
            },
            Duration::from_millis(200),
            Instant::now() + Duration::from_secs(2),
        )
        .await;
        assert!(matches!(outcome, ProbeRace::ProbeOnly("unlocked")));
        assert_eq!(rebuilds.load(Ordering::SeqCst), 0, "recovery future must never be polled");
    }

    #[tokio::test]
    async fn probe_race_silent_probe_recovery_first_sends_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct DropMark(Arc<AtomicUsize>);
        impl Drop for DropMark {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        let probe_dropped = Arc::new(AtomicUsize::new(0));
        let sends = Arc::new(AtomicUsize::new(0));
        let d = probe_dropped.clone();
        let outcome = race_probe_recovery(
            async move {
                let _mark = DropMark(d);
                tokio::time::sleep(Duration::from_secs(5)).await;
                "late-probe"
            },
            async {
                tokio::time::sleep(Duration::from_millis(30)).await;
                "recovered"
            },
            Duration::from_millis(20),
            Instant::now() + Duration::from_secs(2),
        )
        .await;
        // Caller sends exactly once, on the recovered session only.
        if matches!(outcome, ProbeRace::Recovered("recovered")) {
            sends.fetch_add(1, Ordering::SeqCst);
        } else {
            panic!("recovery should win over a silent probe");
        }
        assert_eq!(probe_dropped.load(Ordering::SeqCst), 1, "losing probe dropped, cannot overwrite");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(sends.load(Ordering::SeqCst), 1, "no late second send");
    }

    #[tokio::test]
    async fn probe_race_both_timeout_never_sends_late() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let sends = Arc::new(AtomicUsize::new(0));
        let outcome = race_probe_recovery(
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                "probe"
            },
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                "recovered"
            },
            Duration::from_millis(20),
            Instant::now() + Duration::from_millis(90),
        )
        .await;
        assert!(matches!(outcome, ProbeRace::TimedOut { recovery_started: true }));
        // Caller reports NotSent and sends nothing; dropped futures
        // cannot complete later and send.
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(sends.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn stale_hid_open_flag_is_unconfirmed_and_races_recovery() {
        // Measured cold-tap failure: idle RST left hid_open=true on a
        // dead connection with no recent evidence, so the tap took
        // the serial-probe fast path and never reached the race.
        let mut hid = crate::core::HidState::default();
        let now = Instant::now();
        assert!(!session_confirmed_live(true, &hid, now), "open flag alone is not evidence");
        // Evidence from before a 60s idle is stale too.
        let generation = hid.generation;
        hid.healthy = Some((generation, now - Duration::from_secs(60)));
        assert!(!session_confirmed_live(true, &hid, now), "60s-old evidence is unconfirmed");
        // Unconfirmed + silent probe: recovery starts after the
        // grace beside the probe and wins; exactly one send.
        use std::sync::atomic::{AtomicUsize, Ordering};
        let sends = Arc::new(AtomicUsize::new(0));
        let outcome = race_probe_recovery(
            async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                "late-probe"
            },
            async {
                tokio::time::sleep(Duration::from_millis(30)).await;
                "rebuilt"
            },
            Duration::from_millis(20),
            Instant::now() + Duration::from_secs(2),
        )
        .await;
        if matches!(outcome, ProbeRace::Recovered("rebuilt")) {
            sends.fetch_add(1, Ordering::SeqCst);
        } else {
            panic!("unconfirmed session must reach parallel recovery");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(sends.load(Ordering::SeqCst), 1, "no late or double send");
    }

    #[test]
    fn fresh_evidence_is_confirmed_and_old_receipt_cannot_mark_new_session() {
        let mut hid = crate::core::HidState::default();
        let generation = hid.generation;
        assert!(hid.mark_healthy(generation));
        assert!(session_confirmed_live(true, &hid, Instant::now()), "fresh evidence: fast path, no rebuild");
        assert!(!session_confirmed_live(false, &hid, Instant::now()), "closed HID is never confirmed");
        // Session torn down and replaced: generation moves on, the
        // old session's late ack is refused and the new session
        // stays unconfirmed until its own evidence arrives.
        hid.clear_active();
        assert_ne!(hid.generation, generation);
        assert!(!hid.mark_healthy(generation), "old receipt must not mark the new session");
        assert!(!session_confirmed_live(true, &hid, Instant::now()));
        let new_gen = hid.generation;
        assert!(hid.mark_healthy(new_gen));
        assert!(session_confirmed_live(true, &hid, Instant::now()));
    }

    #[test]
    fn screenshot_deadline_counts_queueing_not_just_capture() {
        // Measured cold run: 10.2 s queued behind supervision, then a
        // fresh 13 s budget gave 20.6 s end to end. The deadline must
        // run from arrival, so a long queue leaves only the remainder.
        let queued_at = Instant::now() - Duration::from_millis(10_191);
        let remaining = screenshot_remaining(screenshot_deadline_from(queued_at));
        assert!(remaining < Duration::from_secs(3), "remaining {remaining:?}");
        assert!(remaining > Duration::from_secs(2), "remaining {remaining:?}");
        // A queue longer than the whole budget leaves nothing: the
        // lock probe is bounded by the same remainder and no PNG
        // attempt starts on a fresh budget.
        let stale = Instant::now() - SCREENSHOT_DEADLINE - Duration::from_secs(1);
        assert_eq!(screenshot_remaining(screenshot_deadline_from(stale)), Duration::ZERO);
    }

    #[tokio::test]
    async fn screenshot_deadline_wait_does_not_cancel_shared_work() {
        // Timing out while *waiting* on shared work must not cancel it:
        // the leader keeps running for other waiters.
        let (tx, rx) = tokio::sync::oneshot::channel::<u8>();
        let leader = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            let _ = tx.send(7);
        });
        let waited = tokio::time::timeout(Duration::from_millis(20), rx).await;
        assert!(waited.is_err());
        leader.await.unwrap();
    }

    #[test]
    fn no_match_with_filter_names_the_filter() {
        ictl_l10n::with_lang(ictl_l10n::Lang::Zh, || {
            assert_eq!(no_elements_text("", 0), "没有找到带文字的元素");
            assert_eq!(no_elements_text("通用", 0), "没有找到带文字的元素");
            let t = no_elements_text("通用", 12);
            assert!(t.contains("\"通用\"") && t.contains("12 个"), "{t}");
        });
    }

    #[test]
    fn input_readback_requires_new_evidence_in_the_same_field() {
        assert!(newly_typed("", "130 1234 5678", "13012345678"));
        assert!(!newly_typed("", "helloworld", "hello world"));
        assert!(!newly_typed("", "hello", "hello "));
        assert!(newly_typed("", "hello world", "hello world"));
        assert!(!newly_typed("1", "11", "11"));
        assert!(newly_typed("ab", "a测b", "测"));
        assert!(newly_typed("abc", "abcabc", "abc"));
        assert!(!newly_typed("abc", "abc", "abc"));
        assert!(!newly_typed("", "故宫博", "故宫博物院"));
    }

    #[test]
    fn input_repair_requires_a_stable_new_prefix() {
        assert_eq!(missing_suffix("abc", "abc故宫", "abc故宫", "故宫博物院"), Some("博物院"));
        assert_eq!(missing_suffix("abc故宫", "abc故宫", "abc故宫", "故宫博物院"), None);
        assert_eq!(missing_suffix("", "故", "故宫", "故宫博物院"), None);
        assert_eq!(missing_suffix("abc", "def故宫", "def故宫", "故宫博物院"), None);
        for text in ["hi\n", "hi\t", "hi ", "hi\nmore"] {
            assert_eq!(missing_suffix("", "hi", "hi", text), None);
        }
        assert_eq!(missing_suffix("", "138 0013 8", "13800138", "13800138000"), Some("000"));
        assert_eq!(missing_suffix("138 00", "138 0013 8", "13800138", "138000"), Some("000"));
        assert_eq!(missing_suffix("", "138 00", "138001", "13800138"), None);
    }

    #[test]
    fn unlock_cache_respects_ttl_and_lock_settle() {
        let t0 = Instant::now();
        assert!(!unlock_cache_fresh(None, None, t0));
        assert!(unlock_cache_fresh(Some(t0), None, t0 + Duration::from_millis(500)));
        assert!(!unlock_cache_fresh(Some(t0), None, t0 + UNLOCK_CACHE_TTL));
        // a recent lock disables the unlock cache until LOCK_SETTLE has passed
        assert!(!unlock_cache_fresh(Some(t0), Some(t0), t0 + Duration::from_millis(500)));
        assert!(unlock_cache_fresh(Some(t0 + LOCK_SETTLE), Some(t0), t0 + LOCK_SETTLE + Duration::from_millis(200)));
    }

    #[test]
    fn cached_settled_screenshot_reused_only_when_fresh_and_allowed() {
        let t0 = Instant::now();
        let img = Arc::new(ictl_imaging::solid_decoded_for_test(4, 4, [10, 20, 30, 255]));
        let shot = Some(crate::core::CachedShot { at: t0, img, thumb: vec![1, 2, 3], png_len: 123, via: "CoreDevice" });
        let max = Duration::from_millis(1500);
        // fresh and allowed
        let (hit, age) = reusable_shot_at(&shot, max, false, t0 + Duration::from_millis(200)).unwrap();
        assert_eq!(hit.via, "CoreDevice");
        assert_eq!(age, Duration::from_millis(200));
        // exact boundary still hits
        assert!(reusable_shot_at(&shot, max, false, t0 + max).is_some());
        // expired misses
        assert!(reusable_shot_at(&shot, max, false, t0 + max + Duration::from_millis(1)).is_none());
        // standalone screenshot (max_age == 0) never reuses cache
        assert!(reusable_shot_at(&shot, Duration::ZERO, false, t0).is_none());
        // request that just unlocked the phone never reuses a pre-unlock frame
        assert!(reusable_shot_at(&shot, max, true, t0).is_none());
        // empty cache misses
        assert!(reusable_shot_at(&None, max, false, t0).is_none());
    }

    #[tokio::test]
    async fn screenshot_reuses_cached_png_and_clears_it_on_drop_session() {
        let d = crate::core::tests::test_daemon("shot-cache");
        let png = ictl_imaging::solid_png_for_test(40, 80, [30, 120, 210, 255]);
        let png_len = png.len();
        let (decoded, thumb) = imaging::decode_with_thumb(&png).unwrap();
        let mut g = d.inner.lock().await;
        g.persisted = serde_json::from_str(r#"{"screen":{"width":40.0,"height":80.0}}"#).unwrap();
        g.cache.screenshot = Some(crate::core::CachedShot {
            at: Instant::now(),
            img: Arc::new(decoded),
            thumb: thumb.clone(),
            png_len,
            via: "CoreDevice",
        });
        // max_age > 0 hits decoded cache without needing WDA, live tunnel, or unlock query, and supports region cropping
        let resp = d.screenshot(&mut g, Some((0.0, 0.0, 20.0, 40.0)), Duration::from_secs(2)).await.unwrap();
        match resp {
            Response::Image { jpeg_base64, geometry: Some(geo), .. } => {
                assert!(!jpeg_base64.is_empty());
                assert_eq!(geo.point_width, 40.0);
                assert_eq!(geo.point_height, 80.0);
                assert_eq!(geo.region.width, 20.0);
                assert_eq!(geo.region.height, 40.0);
            }
            other => panic!("expected cached image response, got {other:?}"),
        }
        assert_eq!(
            g.cache.seen.thumb.as_deref(),
            Some(thumb.as_slice()),
            "cached screenshot records exact cached thumb"
        );
        // max_age == 0 bypasses cache and fails because no device is attached
        assert!(d.screenshot(&mut g, None, Duration::ZERO).await.is_err());
        // drop_session invalidates cached screenshot and seen fingerprint
        d.drop_session(&mut g).await;
        assert!(g.cache.screenshot.is_none());
        assert!(g.cache.seen.thumb.is_none());
    }

    #[tokio::test]
    async fn wda_lock_check_prefers_lockdown_password_protected_and_falls_back_to_wda() {
        use std::collections::VecDeque;
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct MockWda {
            replies: Mutex<VecDeque<(u16, String)>>,
            calls: AtomicUsize,
        }
        impl MockWda {
            fn new(replies: &[&str]) -> Self {
                Self {
                    replies: Mutex::new(replies.iter().map(|s| (200, (*s).to_owned())).collect()),
                    calls: AtomicUsize::new(0),
                }
            }
        }
        impl ictl_wda::http::Transport for &MockWda {
            async fn send(
                &self,
                _method: &str,
                _path: &str,
                _body: Option<Vec<u8>>,
                _timeout: Duration,
            ) -> std::io::Result<(u16, Vec<u8>)> {
                self.calls.fetch_add(1, Ordering::SeqCst);
                let (code, body) = self.replies.lock().unwrap().pop_front().expect("unexpected WDA HTTP call");
                Ok((code, body.into_bytes()))
            }
        }

        let nc_xml =
            serde_json::to_string(include_str!("../../../ictl-ui/tests/fixtures/notification-center-ios27.xml"))
                .unwrap();
        let nc = format!(r#"{{"value":{nc_xml}}}"#);
        let home_xml = serde_json::to_string(
            r#"<XCUIElementTypeApplication type="XCUIElementTypeApplication" name="SpringBoard" x="0" y="0" width="768" height="1024"><XCUIElementTypeIcon type="XCUIElementTypeIcon" label="设置" x="60" y="100" width="60" height="60"/></XCUIElementTypeApplication>"#,
        )
        .unwrap();
        let home = format!(r#"{{"value":{home_xml}}}"#);
        let sb = r#"{"value":{"bundleId":"com.apple.springboard"}}"#;
        let ready = r#"{"value":{"ready":true},"sessionId":"s1"}"#;
        let scr = r#"{"value":{"screenSize":{"width":768,"height":1024}}}"#;
        let orient = r#"{"value":"LANDSCAPE"}"#;
        let yes = r#"{"value":true}"#;
        let no = r#"{"value":false}"#;

        // 1) PasswordProtected=true short-circuits BEFORE /source (fixes Touch ID lock screen where SpringBoard XML
        //    lacks call-to-action-label and parses as CoverSheet::NotificationCenter):
        //    - reported=None queries /wda/locked once (1 WDA call), then PasswordProtected=true -> locked without /source;
        //    - reported=Some(true) makes 0 WDA calls, then PasswordProtected=true -> locked without /source.
        let m1 = MockWda::new(&[yes, sb, &nc]);
        let mut w1 = WdaClient::new(&m1);
        let c = check_wda_lock_with(async || Some(true), &mut w1, None, false).await.unwrap();
        assert!(c.locked && !c.uncertain && c.tree.is_none());
        assert_eq!(m1.calls.load(Ordering::SeqCst), 1, "only /wda/locked before PasswordProtected short-circuit");
        let c_rep = check_wda_lock_with(async || Some(true), &mut w1, Some(true), false).await.unwrap();
        assert!(c_rep.locked && !c_rep.uncertain && c_rep.tree.is_none());
        assert_eq!(m1.calls.load(Ordering::SeqCst), 1, "reported=Some(true) must not re-query /wda/locked");

        // 2) PasswordProtected=false falls back to WDA reusing Some(wda_locked) (no duplicate /wda/locked):
        //    unlocked Notification Center stays unlocked (non-strict), while strict=true treats CoverSheet as locked.
        let m2 = MockWda::new(&[yes, sb, &nc, yes, sb, &nc]);
        let mut w2 = WdaClient::new(&m2);
        let c_nc = check_wda_lock_with(async || Some(false), &mut w2, None, false).await.unwrap();
        assert!(!c_nc.locked && !c_nc.uncertain, "unlocked Notification Center must remain unlocked: {c_nc:?}");
        assert_eq!(m2.calls.load(Ordering::SeqCst), 3, "must reuse wda_locked without a second /wda/locked call");
        let c_strict = check_wda_lock_with(async || Some(false), &mut w2, None, true).await.unwrap();
        assert!(
            c_strict.locked && !c_strict.uncertain,
            "strict fallback must treat CoverSheet as locked: {c_strict:?}"
        );
        assert_eq!(m2.calls.load(Ordering::SeqCst), 6);

        // 3) Lockdown error (None) falls back to WDA cleanly and warms lock_state_trusted; once trusted, unlocked
        //    (and strict locked) checks return directly with 0 lockdown queries.
        let m3 = MockWda::new(&[no, sb, &home, no, yes]);
        let mut w3 = WdaClient::new(&m3);
        let c_err = check_wda_lock_with(async || None, &mut w3, None, false).await.unwrap();
        assert!(!c_err.locked && !c_err.uncertain);
        assert!(w3.lock_state_trusted());

        let trusted_pp_calls = AtomicUsize::new(0);
        let c_fast_unlocked = check_wda_lock_with(
            async || {
                trusted_pp_calls.fetch_add(1, Ordering::SeqCst);
                Some(true)
            },
            &mut w3,
            None,
            false,
        )
        .await
        .unwrap();
        assert!(!c_fast_unlocked.locked && !c_fast_unlocked.uncertain);
        assert_eq!(trusted_pp_calls.load(Ordering::SeqCst), 0, "trusted unlocked check must not query lockdown");

        let c_fast_strict_locked = check_wda_lock_with(
            async || {
                trusted_pp_calls.fetch_add(1, Ordering::SeqCst);
                Some(false)
            },
            &mut w3,
            None,
            true,
        )
        .await
        .unwrap();
        assert!(c_fast_strict_locked.locked && !c_fast_strict_locked.uncertain);
        assert_eq!(trusted_pp_calls.load(Ordering::SeqCst), 0, "trusted strict locked check must not query lockdown");

        // 4) wda_status_with:
        //    - Touch ID locked (wda_locked=true, PasswordProtected=true) -> Locked: locked without /source;
        //    - Unlocked Notification Center (wda_locked=true, PasswordProtected=false, NC XML) -> Locked: unlocked;
        //    - Unlocked Home warms lock_state_trusted, then subsequent trusted unlocked wda_status_with makes 0
        //      lockdown queries (keeps viewer's 10 s status polling free of lockdown I/O).
        let d = crate::core::tests::test_daemon("wda-lock-check");
        let unlock = d.unlock_cfg(Some("test-ipad"));
        let m4 = MockWda::new(&[
            ready, sb, scr, ready, orient, yes, // status #1: locked via PasswordProtected=true
            ready, sb, orient, yes, sb, &nc, // status #2: unlocked NC
            ready, sb, orient, no, sb, &home, // status #3: unlocked Home -> warms lock_state_trusted
            ready, sb, orient, no, // status #4: trusted unlocked -> 0 lockdown queries
        ]);
        let mut w4 = WdaClient::new(&m4);
        let (txt_locked, data_locked) =
            ictl_l10n::scope(ictl_l10n::Lang::En, wda_status_with(async || Some(true), &mut w4, &unlock))
                .await
                .unwrap();
        assert!(txt_locked.contains("Locked: locked"), "{txt_locked}");
        assert_eq!(data_locked.locked, Some(true));
        assert!(!data_locked.possibly_locked);

        let (txt_nc, data_nc) =
            ictl_l10n::scope(ictl_l10n::Lang::En, wda_status_with(async || Some(false), &mut w4, &unlock))
                .await
                .unwrap();
        assert!(txt_nc.contains("Locked: unlocked"), "{txt_nc}");
        assert_eq!(data_nc.locked, Some(false));
        assert!(!data_nc.possibly_locked);

        let (txt_warm, data_warm) =
            ictl_l10n::scope(ictl_l10n::Lang::En, wda_status_with(async || Some(false), &mut w4, &unlock))
                .await
                .unwrap();
        assert!(txt_warm.contains("Locked: unlocked"), "{txt_warm}");
        assert_eq!(data_warm.locked, Some(false));
        assert!(w4.lock_state_trusted());

        let status_pp_calls = AtomicUsize::new(0);
        let (txt_fast, data_fast) = ictl_l10n::scope(
            ictl_l10n::Lang::En,
            wda_status_with(
                async || {
                    status_pp_calls.fetch_add(1, Ordering::SeqCst);
                    Some(false)
                },
                &mut w4,
                &unlock,
            ),
        )
        .await
        .unwrap();
        assert!(txt_fast.contains("Locked: unlocked"), "{txt_fast}");
        assert_eq!(data_fast.locked, Some(false));
        assert_eq!(
            status_pp_calls.load(Ordering::SeqCst),
            0,
            "trusted unlocked wda_status_with must not query lockdown"
        );

        // 5) WdaLockScreen + ensure_unlocked (no passcode configured):
        //    - Touch ID locked (wda_locked=true, NC XML) with PasswordProtected=true -> refuses with NoPasscode;
        //    - Stale WDA adopted while locked (wda_locked=false, !trusted) with PasswordProtected=true -> NoPasscode;
        //    - Unlocked Notification Center (wda_locked=true, NC XML) with PasswordProtected=false -> NotLocked;
        //    - Unlocked trusted fast path skips PasswordProtected entirely (0 lockdown queries).
        let m5a = MockWda::new(&[yes, sb, &nc]);
        let mut w5a = WdaClient::new(&m5a);
        let mut s5a = WdaLockScreen::new(&mut w5a, async || Some(true));
        assert!(matches!(ictl_unlock::ensure_unlocked(&mut s5a, &unlock).await, Err(UnlockError::NoPasscode)));
        assert_eq!(m5a.calls.load(Ordering::SeqCst), 1, "PasswordProtected=true must short-circuit WDA /source");

        let m5b = MockWda::new(&[no, sb, &nc]);
        let mut w5b = WdaClient::new(&m5b);
        let mut s5b = WdaLockScreen::new(&mut w5b, async || Some(true));
        assert!(matches!(ictl_unlock::ensure_unlocked(&mut s5b, &unlock).await, Err(UnlockError::NoPasscode)));
        assert_eq!(m5b.calls.load(Ordering::SeqCst), 1, "PasswordProtected=true must short-circuit stale-WDA /source");

        let m5c = MockWda::new(&[yes, sb, &nc]);
        let mut w5c = WdaClient::new(&m5c);
        let mut s5c = WdaLockScreen::new(&mut w5c, async || Some(false));
        assert_eq!(ictl_unlock::ensure_unlocked(&mut s5c, &unlock).await.unwrap(), ictl_unlock::Outcome::NotLocked);

        // Warm lock_state_trusted on unlocked Home, then ensure_unlocked hot path must NOT query PasswordProtected.
        let m5d = MockWda::new(&[no, sb, &home, no]);
        let mut w5d = WdaClient::new(&m5d);
        assert!(!w5d.locked().await.unwrap());
        assert!(w5d.lock_state_trusted());
        let pp_calls = AtomicUsize::new(0);
        let mut s5d = WdaLockScreen::new(&mut w5d, async || {
            pp_calls.fetch_add(1, Ordering::SeqCst);
            Some(false)
        });
        assert_eq!(ictl_unlock::ensure_unlocked(&mut s5d, &unlock).await.unwrap(), ictl_unlock::Outcome::NotLocked);
        assert_eq!(pp_calls.load(Ordering::SeqCst), 0, "trusted unlocked fast path must not query lockdown");
    }

    #[tokio::test]
    async fn daemon_wda_lock_wiring_uses_device_passcode_locked_across_status_unlock_and_wait() {
        use std::sync::Mutex;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let nc_xml = include_str!("../../../ictl-ui/tests/fixtures/notification-center-ios27.xml").to_owned();
        let home_xml = r#"<XCUIElementTypeApplication type="XCUIElementTypeApplication" name="SpringBoard" x="0" y="0" width="768" height="1024"><XCUIElementTypeIcon type="XCUIElementTypeIcon" label="设置" x="60" y="100" width="60" height="60"/></XCUIElementTypeApplication>"#.to_owned();
        let clock_xml = r#"<XCUIElementTypeApplication type="XCUIElementTypeApplication" name="Clock" x="0" y="0" width="768" height="1024"><XCUIElementTypeButton type="XCUIElementTypeButton" label="闹钟" x="60" y="100" width="80" height="44"/></XCUIElementTypeApplication>"#.to_owned();

        let wda_locked = Arc::new(AtomicBool::new(false));
        let active_app = Arc::new(Mutex::new("com.apple.springboard".to_owned()));
        let source_xml = Arc::new(Mutex::new(home_xml.clone()));
        let passcode_locked = Arc::new(AtomicBool::new(false));
        let lockdown_queries = Arc::new(AtomicUsize::new(0));

        let d = crate::core::tests::test_daemon("wda-lock-wiring");
        let mux_sock = d.path().join("mux.sock");
        let listener = tokio::net::UnixListener::bind(&mux_sock).unwrap();

        let mux_task = {
            let wda_locked = wda_locked.clone();
            let active_app = active_app.clone();
            let source_xml = source_xml.clone();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = listener.accept().await {
                    let wda_locked = wda_locked.clone();
                    let active_app = active_app.clone();
                    let source_xml = source_xml.clone();
                    tokio::spawn(async move {
                        let mut hdr = [0u8; 16];
                        if s.read_exact(&mut hdr).await.is_err() {
                            return;
                        }
                        let size = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
                        let tag = u32::from_le_bytes(hdr[12..16].try_into().unwrap());
                        let mut req_body = vec![0u8; size.saturating_sub(16)];
                        if s.read_exact(&mut req_body).await.is_err() {
                            return;
                        }
                        let ok_plist = br#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>MessageType</key><string>Result</string><key>Number</key><integer>0</integer></dict></plist>"#;
                        let mut resp = Vec::with_capacity(16 + ok_plist.len());
                        resp.extend_from_slice(&((16 + ok_plist.len()) as u32).to_le_bytes());
                        resp.extend_from_slice(&1u32.to_le_bytes());
                        resp.extend_from_slice(&8u32.to_le_bytes());
                        resp.extend_from_slice(&tag.to_le_bytes());
                        resp.extend_from_slice(ok_plist);
                        if s.write_all(&resp).await.is_err() || s.flush().await.is_err() {
                            return;
                        }

                        // Minimal HTTP/1.1 keep-alive WDA mock server over the connected usbmuxd stream.
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 2048];
                        loop {
                            let header_end = loop {
                                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                    break pos + 4;
                                }
                                match s.read(&mut tmp).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                }
                            };
                            let head = String::from_utf8_lossy(&buf[..header_end]).into_owned();
                            let mut lines = head.lines();
                            let req_line = lines.next().unwrap_or("");
                            let mut parts = req_line.split_whitespace();
                            let method = parts.next().unwrap_or("GET");
                            let path = parts.next().unwrap_or("/");
                            let content_len: usize = lines
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok())?
                                })
                                .unwrap_or(0);
                            while buf.len() < header_end + content_len {
                                match s.read(&mut tmp).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                }
                            }
                            buf.drain(..header_end + content_len);

                            let body = if path == "/status" {
                                r#"{"value":{"ready":true},"sessionId":"s1"}"#.to_owned()
                            } else if path == "/session" {
                                r#"{"value":{"sessionId":"s1"}}"#.to_owned()
                            } else if path == "/wda/activeAppInfo" {
                                let app = active_app.lock().unwrap().clone();
                                format!(r#"{{"value":{{"bundleId":{}}}}}"#, serde_json::to_string(&app).unwrap())
                            } else if path == "/wda/screen" {
                                r#"{"value":{"screenSize":{"width":768,"height":1024}}}"#.to_owned()
                            } else if path.ends_with("/orientation") {
                                r#"{"value":"LANDSCAPE"}"#.to_owned()
                            } else if path == "/wda/locked" {
                                format!(r#"{{"value":{}}}"#, wda_locked.load(Ordering::SeqCst))
                            } else if path.starts_with("/source") {
                                let xml = source_xml.lock().unwrap().clone();
                                format!(r#"{{"value":{}}}"#, serde_json::to_string(&xml).unwrap())
                            } else if path.ends_with("/appium/settings") && method == "GET" {
                                r#"{"value":{"waitForIdleTimeout":10.0,"animationCoolOffTimeout":2.0}}"#.to_owned()
                            } else if path.ends_with("/appium/settings") && method == "POST" {
                                r#"{"value":{}}"#.to_owned()
                            } else {
                                panic!("unexpected mock WDA request: {method} {path}");
                            };
                            let http = format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                                body.len()
                            );
                            if s.write_all(http.as_bytes()).await.is_err() || s.flush().await.is_err() {
                                return;
                            }
                        }
                    });
                }
            })
        };

        let ep = ictl_device::Endpoint {
            udid: "TEST-IPAD-UDID".into(),
            device_id: 9,
            link: ictl_device::Link::Usb,
            network_address: None,
        };
        let device = ictl_device::Device::from_endpoint_at(
            &ep,
            ictl_device::UsbmuxdAddr::UnixSocket(mux_sock.to_string_lossy().into_owned()),
        );
        let mut lockdown_peer = device.seed_kept_lockdown_for_test();
        let lockdown_task = {
            let passcode_locked = passcode_locked.clone();
            let lockdown_queries = lockdown_queries.clone();
            tokio::spawn(async move {
                while let Ok(len) = lockdown_peer.read_u32().await {
                    let mut req = vec![0u8; len as usize];
                    if lockdown_peer.read_exact(&mut req).await.is_err() {
                        break;
                    }
                    let req_str = std::str::from_utf8(&req).unwrap_or("");
                    assert!(req_str.contains("PasswordProtected"), "unexpected lockdown request: {req_str}");
                    lockdown_queries.fetch_add(1, Ordering::SeqCst);
                    let val_tag = if passcode_locked.load(Ordering::SeqCst) { "<true/>" } else { "<false/>" };
                    let reply = format!(
                        r#"<?xml version="1.0" encoding="UTF-8"?><!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"><plist version="1.0"><dict><key>Value</key>{val_tag}</dict></plist>"#
                    );
                    if lockdown_peer.write_u32(reply.len() as u32).await.is_err()
                        || lockdown_peer.write_all(reply.as_bytes()).await.is_err()
                        || lockdown_peer.flush().await.is_err()
                    {
                        break;
                    }
                }
            })
        };

        let transport = DeviceTransport::new(device.usb_provider().unwrap(), ictl_wda::runner::WDA_PORT);
        let (runner, client, _) =
            ictl_wda::WdaRunner::attach(transport.clone(), Duration::from_secs(2), None).await.unwrap();

        let mut g = d.inner.lock().await;
        g.conn.set_device_for_test(Some(device));
        g.conn.info = Some(ictl_device::DeviceInfo {
            udid: ep.udid.clone(),
            name: "Lab iPad".into(),
            product_type: "iPad11,1".into(),
            product_version: "26.7.3".into(),
        });
        g.conn.state = crate::machine::DeviceState::Ready;
        g.session.runner = Some(runner);
        g.session.wda = Some(client);

        // 1) Daemon::status cold unlocked -> warms lock_state_trusted (1 lockdown query); second unlocked status makes
        //    0 additional lockdown queries.
        let (txt1, data1) = ictl_l10n::scope(ictl_l10n::Lang::En, d.status(&mut g)).await;
        assert!(txt1.contains("Locked: unlocked"), "{txt1}");
        assert_eq!(data1.locked, Some(false));
        assert!(g.session.wda.as_ref().unwrap().lock_state_trusted());
        assert_eq!(lockdown_queries.load(Ordering::SeqCst), 1);

        let (txt2, data2) = ictl_l10n::scope(ictl_l10n::Lang::En, d.status(&mut g)).await;
        assert!(txt2.contains("Locked: unlocked"), "{txt2}");
        assert_eq!(data2.locked, Some(false));
        assert_eq!(
            lockdown_queries.load(Ordering::SeqCst),
            1,
            "trusted unlocked Daemon::status must not query lockdown"
        );

        // 2) Daemon::status on Touch ID lock screen (wda_locked=true, NC XML, PasswordProtected=true) -> Locked: locked.
        wda_locked.store(true, Ordering::SeqCst);
        passcode_locked.store(true, Ordering::SeqCst);
        *source_xml.lock().unwrap() = nc_xml.clone();
        let (txt_locked, data_locked) = ictl_l10n::scope(ictl_l10n::Lang::En, d.status(&mut g)).await;
        assert!(txt_locked.contains("Locked: locked"), "{txt_locked}");
        assert_eq!(data_locked.locked, Some(true));
        assert!(!data_locked.possibly_locked);
        assert_eq!(lockdown_queries.load(Ordering::SeqCst), 2);

        // 3) Daemon::status on unlocked Notification Center (wda_locked=true, NC XML, PasswordProtected=false) -> unlocked.
        passcode_locked.store(false, Ordering::SeqCst);
        let (txt_nc, data_nc) = ictl_l10n::scope(ictl_l10n::Lang::En, d.status(&mut g)).await;
        assert!(txt_nc.contains("Locked: unlocked"), "{txt_nc}");
        assert_eq!(data_nc.locked, Some(false));
        assert_eq!(lockdown_queries.load(Ordering::SeqCst), 3);

        // 4) Daemon::ensure_unlocked (no passcode): Touch ID locked refuses; unlocked NC passes.
        g.cache.unlocked_at = None;
        passcode_locked.store(true, Ordering::SeqCst);
        let err = ictl_l10n::scope(ictl_l10n::Lang::En, d.ensure_unlocked(&mut g)).await.unwrap_err();
        assert!(err.to_string().contains("locked"), "{err}");
        assert_eq!(lockdown_queries.load(Ordering::SeqCst), 4);

        passcode_locked.store(false, Ordering::SeqCst);
        d.ensure_unlocked(&mut g).await.unwrap();
        assert_eq!(lockdown_queries.load(Ordering::SeqCst), 5);

        // 5) Daemon::wait_for(disappeared=true) with stale WDA (!lock_state_trusted, wda_locked=false) while
        //    PasswordProtected=true and activeAppInfo still names an unlocked app: must report locked instead of
        //    falsely claiming the element disappeared.
        let (fresh_runner, fresh_client, _) =
            ictl_wda::WdaRunner::attach(transport, Duration::from_secs(2), None).await.unwrap();
        g.session.runner = Some(fresh_runner);
        g.session.wda = Some(fresh_client);
        g.cache.unlocked_at = Some(Instant::now());
        wda_locked.store(false, Ordering::SeqCst);
        *active_app.lock().unwrap() = "com.apple.mobiletimer".into();
        *source_xml.lock().unwrap() = clock_xml;
        passcode_locked.store(true, Ordering::SeqCst);

        let err_wait = ictl_l10n::scope(
            ictl_l10n::Lang::En,
            d.wait_for(&mut g, "Target", &Default::default(), Duration::from_secs(2), true, &mut || true),
        )
        .await
        .unwrap_err();
        assert!(err_wait.to_string().contains("locked"), "{err_wait}");
        assert_eq!(lockdown_queries.load(Ordering::SeqCst), 6);

        // Once genuinely unlocked (PasswordProtected=false), wait_for confirms disappeared and warms trust,
        // so a subsequent wait_for(disappeared=true) makes 0 additional lockdown queries.
        passcode_locked.store(false, Ordering::SeqCst);
        let ok_wait = ictl_l10n::scope(
            ictl_l10n::Lang::En,
            d.wait_for(&mut g, "Target", &Default::default(), Duration::from_secs(2), true, &mut || true),
        )
        .await
        .unwrap();
        assert!(ok_wait.contains("Target"), "{ok_wait}");
        assert!(g.session.wda.as_ref().unwrap().lock_state_trusted());
        assert_eq!(lockdown_queries.load(Ordering::SeqCst), 7);

        let ok_wait_fast = ictl_l10n::scope(
            ictl_l10n::Lang::En,
            d.wait_for(&mut g, "Target", &Default::default(), Duration::from_secs(2), true, &mut || true),
        )
        .await
        .unwrap();
        assert!(ok_wait_fast.contains("Target"), "{ok_wait_fast}");
        assert_eq!(
            lockdown_queries.load(Ordering::SeqCst),
            7,
            "trusted unlocked Daemon::wait_for must not query lockdown"
        );

        mux_task.abort();
        lockdown_task.abort();
    }

    #[tokio::test]
    async fn status_omits_hid_fallback_hint_when_device_lacks_hid() {
        let d = crate::core::tests::test_daemon("status-hid-hint");
        let mut g = d.inner.lock().await;
        g.conn.state = crate::machine::DeviceState::WdaStarting { last_error: None };

        // iOS 26.7.3 (Route::Unavailable): must NOT append iOS 27 HID pasteboard fallback hint.
        g.conn.info = Some(ictl_device::DeviceInfo { product_version: "26.7.3".into(), ..Default::default() });
        let (txt_ios26, _) = ictl_l10n::scope(ictl_l10n::Lang::En, d.status(&mut g)).await;
        assert!(txt_ios26.contains("has no HID fallback"), "{txt_ios26}");
        assert!(
            !txt_ios26.contains("Allow Paste") && !txt_ios26.contains("pasted through the pasteboard"),
            "{txt_ios26}"
        );

        // iOS 27.2.1 forced to WDA backend (Route::Hid while WDA starting): MUST include needs_wda() hint.
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = crate::config::Config::for_test(dir.path());
        cfg.ios_backend = crate::config::IosBackend::Wda;
        let d_wda = Daemon::new(cfg);
        let mut g_wda = d_wda.inner.lock().await;
        g_wda.conn.state = crate::machine::DeviceState::WdaStarting { last_error: None };
        g_wda.conn.info = Some(ictl_device::DeviceInfo { product_version: "27.2.1".into(), ..Default::default() });
        let (txt_ios27, _) = ictl_l10n::scope(ictl_l10n::Lang::En, d_wda.status(&mut g_wda)).await;
        assert!(txt_ios27.contains("Allow Paste"), "{txt_ios27}");

        // Error formatting helper obeys hid_fallback too.
        let err = WdaError::Unavailable(ictl_l10n::text!("断开了", "gone"));
        ictl_l10n::with_lang(ictl_l10n::Lang::En, || {
            let no_hid = wda_status_error_text(&err, false, "Daemon: Ready");
            assert!(!no_hid.contains("Allow Paste"), "{no_hid}");
            let with_hid = wda_status_error_text(&err, true, "Daemon: Ready");
            assert!(with_hid.contains("Allow Paste"), "{with_hid}");
        });
    }

    /// Folding or unfolding a foldable phone must update the recorded screen size even when HID is closed,
    /// invalidate any cached display view, and reject a stale viewer touch carrying the previous display's view token.
    #[tokio::test]
    async fn foldable_display_change_invalidates_view_and_rejects_stale_touch() {
        use ictl_device::display::{DeviceDisplay, DisplayWish};

        // Per-daemon display wish (no process-global state).
        let dir1 = tempfile::tempdir().unwrap();
        let mut cfg1 = crate::config::Config::for_test(dir1.path());
        cfg1.display = Some("2".into());
        let d_override = Daemon::new(cfg1);
        assert_eq!(d_override.display_wish(), DisplayWish::Id(2));

        let d = crate::core::tests::test_daemon("foldable-display");
        assert_eq!(d.display_wish(), DisplayWish::Auto);
        *d.test_interface_rotation.lock().unwrap() = Some(Arc::new(|| Some(Rotation::Portrait)));

        let ep = ictl_device::Endpoint {
            udid: "TEST-FOLDABLE-UDID".into(),
            device_id: 11,
            link: ictl_device::Link::Usb,
            network_address: None,
        };
        let cover_size = ScreenSize { width: 466.0, height: 678.0 };
        let inner_size = ScreenSize { width: 669.0, height: 951.0 };
        let duo = |inner_active: bool| {
            vec![
                DeviceDisplay {
                    id: 1,
                    unique_id: "987-654-321".into(),
                    active: !inner_active,
                    primary: true,
                    name: Some("Cover".into()),
                    integrated: Some(true),
                    points: Some(cover_size),
                },
                DeviceDisplay {
                    id: 2,
                    unique_id: "123-456-789".into(),
                    active: inner_active,
                    primary: false,
                    name: Some("Inner".into()),
                    integrated: Some(true),
                    points: Some(inner_size),
                },
            ]
        };

        let (mut tunnel, _peer) = ictl_device::Tunnel::for_test_duplex();
        let mut g = d.inner.lock().await;
        g.conn.set_device_for_test(Some(ictl_device::Device::from_endpoint(&ep)));
        g.conn.info = Some(ictl_device::DeviceInfo {
            udid: ep.udid.clone(),
            name: "Foldable".into(),
            product_type: "iPhone19,4".into(),
            product_version: "27.3".into(),
        });
        g.conn.state = crate::machine::DeviceState::Ready;
        g.cache.unlocked_at = Some(Instant::now());

        // 1) Even with no persisted screen size yet and HID closed, refresh_active_display records the active display.
        tunnel.seed_displays_for_test(&duo(false));
        g.session.tunnel = Some(tunnel);
        assert!(d.refresh_active_display(&mut g).await);
        assert_eq!(d.screen(&mut g).await.unwrap(), cover_size);

        // Publish a cover display view token (simulating the viewer watching the cover display).
        assert!(d.update_display(&mut g, Some((cover_size, Rotation::Portrait))).await);
        let cover_view_id = g.dev.display.as_ref().unwrap().id.clone();

        // 2) Phone unfolds to inner display while rotation stays Portrait and HID is closed:
        //    a viewer touch carrying the cover display's view token must be rejected and update geometry + view token.
        g.session.tunnel.as_mut().unwrap().seed_displays_for_test(&duo(true));
        let err = d.prepare_coordinates(&mut g, Some(&cover_view_id), true).await.unwrap_err();
        assert!(!err.to_string().is_empty());
        assert_eq!(g.persisted.screen_for(Some(&ep.udid)), Some(inner_size));
        let inner_view = g.dev.display.as_ref().expect("new display view minted");
        assert_ne!(inner_view.id, cover_view_id);
        assert_eq!((inner_view.width, inner_view.height), (inner_size.width, inner_size.height));

        // A touch with the new inner view token succeeds.
        let inner_view_id = inner_view.id.clone();
        assert_eq!(d.prepare_coordinates(&mut g, Some(&inner_view_id), true).await.unwrap(), Some(Rotation::Portrait));

        // 3) Direct record_display_size after folding back invalidates g.dev.display and updates persisted screen once.
        g.session.tunnel.as_mut().unwrap().seed_displays_for_test(&duo(false));
        assert!(d.record_display_size(&mut g).await);
        assert_eq!(g.persisted.screen_for(Some(&ep.udid)), Some(cover_size));
        assert!(g.dev.display.is_none(), "record_display_size must invalidate stale DisplayView");
        assert!(!d.record_display_size(&mut g).await, "unchanged display size is a no-op");
    }
}

#[cfg(test)]
mod acceptance_tests;
