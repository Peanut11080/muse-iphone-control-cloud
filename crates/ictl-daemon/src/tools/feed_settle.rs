//! Visual settle backed by the already-open HID 60 fps HEVC screen stream ([`ictl_device::ScreenFeed`]).
//!
//! When native control has an open HID session and `ffmpeg` is available on the host, the phone is
//! already pushing hardware-encoded HEVC frames over the tunnel. Decoding them directly to
//! `THUMB_W × THUMB_H` grayscale frames avoids transferring 2.5–5.3 MB lossless PNGs on every settle
//! poll, cutting settle latency on both USB and Wi-Fi. If the stream is unavailable, `ffmpeg` isn't
//! installed, or no decoded frame arrives within [`FIRST_FRAME_TIMEOUT`], callers fall back
//! transparently to the CoreDevice PNG polling loop.

use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use ictl_device::ScreenFeed;
use ictl_video::process::{PipedFfmpeg, drain_stderr, format_errors_clipped};
use tokio::io::AsyncReadExt;
use tokio::sync::{Notify, broadcast::error::RecvError, watch};

use crate::tools::{LOCAL_MOTION, VISUAL_STILL};
use ictl_imaging as imaging;

/// Minimum capture-time separation between two HEVC frames compared for stillness.
/// Slightly wider than the PNG loop's 150 ms sleep (whose actual capture gap includes ~250–300 ms
/// of CoreDevice PNG transfer) so brief pauses between match-3 cascades aren't mistaken for still.
pub(super) const FEED_STILL_WINDOW: Duration = Duration::from_millis(250);
/// Minimum spacing between thumbnails retained in [`FeedTracker`]'s sliding window (~8 entries max).
const TRACKER_SAMPLE_STEP: Duration = Duration::from_millis(30);
/// Minimum separation between two HEVC thumbnails checked by [`motion_from_feed`].
const MOTION_SAMPLE_GAP: Duration = Duration::from_millis(150);
/// Maximum time to wait for the first decoded thumbnail from `ffmpeg` before falling back to PNG polling.
/// Wide enough to survive iOS ignoring an early PLI/FIR right after a prior settle's keyframe (retried
/// via [`KEYFRAME_RETRY`]; `media.rs` paces requests to every 300 ms). Broken `ffmpeg` exits immediately
/// on EOF instead of waiting out this budget.
const FIRST_FRAME_TIMEOUT: Duration = Duration::from_millis(750);
/// How long an idle `ffmpeg` decoder stays warm between consecutive settle/motion calls before exiting.
const IDLE_KEEPALIVE: Duration = Duration::from_secs(8);
/// Re-request a keyframe at this cadence while still waiting for an IDR (even if 60 fps delta frames
/// keep arriving) or if the feed goes silent on a static VFR screen.
const KEYFRAME_RETRY: Duration = Duration::from_millis(150);

const THUMB_BYTES: usize = (imaging::THUMB_W * imaging::THUMB_H) as usize;

/// Outcome of inspecting one decoded thumbnail in [`FeedTracker`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Verdict {
    /// Still gathering frames or picture is still moving.
    Moving,
    /// Two frames separated by at least [`FEED_STILL_WINDOW`] are below [`VISUAL_STILL`].
    Still { local_motion: bool },
}

/// Sliding-window motion tracker over timestamped `THUMB_W × THUMB_H` grayscale thumbnails.
/// Pure and deterministic so it can be thoroughly unit-tested without `ffmpeg` or a live phone.
pub(super) struct FeedTracker {
    window: Duration,
    step: Duration,
    history: VecDeque<(Instant, Vec<u8>)>,
}

impl FeedTracker {
    pub(super) fn new(window: Duration) -> Self {
        Self { window, step: TRACKER_SAMPLE_STEP, history: VecDeque::with_capacity(12) }
    }

    pub(super) fn reset(&mut self) {
        self.history.clear();
    }

    /// Consumes a decoded thumbnail captured at `at` and returns whether the screen has settled.
    pub(super) fn push(&mut self, at: Instant, thumb: &[u8]) -> Verdict {
        // Find the newest frame in history that is at least `self.window` older than `at`.
        let mut match_idx = None;
        for (i, (prev_at, _)) in self.history.iter().enumerate() {
            if at.saturating_duration_since(*prev_at) >= self.window {
                match_idx = Some(i);
            } else {
                break;
            }
        }
        if let Some(idx) = match_idx {
            // Drop any frames strictly older than `idx` — future frames are even newer.
            if idx > 0 {
                self.history.drain(..idx);
            }
            if let Some((_, prev_thumb)) = self.history.front() {
                let m = imaging::thumb_motion(prev_thumb, thumb);
                if m.mean < VISUAL_STILL {
                    let local_motion = m.max_tile >= LOCAL_MOTION && imaging::mostly_blank(thumb);
                    return Verdict::Still { local_motion };
                }
            }
        }
        let should_keep =
            self.history.back().is_none_or(|(last_at, _)| at.saturating_duration_since(*last_at) >= self.step);
        if should_keep {
            self.history.push_back((at, thumb.to_vec()));
        }
        Verdict::Moving
    }
}

/// Aborts the background HEVC writer task on drop (including cancellation or early return).
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Resolves an executable `ffmpeg` path once per process from [`crate::protocol::ffmpeg_paths`].
fn cached_ffmpeg() -> Option<&'static Path> {
    static FFMPEG: OnceLock<Option<PathBuf>> = OnceLock::new();
    FFMPEG.get_or_init(|| find_ffmpeg(&crate::protocol::ffmpeg_paths())).as_deref()
}

fn find_ffmpeg(candidates: &[PathBuf]) -> Option<PathBuf> {
    for p in candidates {
        if p.components().count() > 1 {
            if is_executable(p) {
                return Some(p.clone());
            }
            continue;
        }
        if let Some(path_var) = std::env::var_os("PATH") {
            for dir in std::env::split_paths(&path_var) {
                let full = dir.join(p);
                if is_executable(&full) {
                    return Some(full);
                }
            }
        }
    }
    None
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else { return false };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[derive(Clone)]
struct DecodedFrame {
    seq: u64,
    epoch: usize,
    lag_epoch: usize,
    at: Instant,
    thumb: Vec<u8>,
}

struct SharedControl {
    active: AtomicBool,
    epoch: AtomicUsize,
    written_epoch: AtomicUsize,
    lag_epoch: AtomicUsize,
    rx_frames: AtomicUsize,
    written_frames: AtomicUsize,
    stderr_tail: Arc<Mutex<VecDeque<String>>>,
    wake: Notify,
}

/// Ensures the writer pauses immediately if a settle/motion future exits early or is cancelled.
struct DeactivateGuard(Arc<SharedControl>);

impl Drop for DeactivateGuard {
    fn drop(&mut self) {
        self.0.active.store(false, Ordering::Release);
        self.0.wake.notify_one();
    }
}

/// Warm `ffmpeg` HEVC -> grayscale thumbnail decoder reused across consecutive settle/motion calls.
///
/// While idle between calls the writer pauses (0% CPU); after [`IDLE_KEEPALIVE`] of inactivity the writer
/// exits, closing `ffmpeg`'s stdin so the process shuts down cleanly. Dropping `FeedDecoder` aborts all
/// tasks and kills `ffmpeg` via `kill_on_drop(true)`.
pub(crate) struct FeedDecoder {
    ctrl: Arc<SharedControl>,
    frames: watch::Receiver<Option<DecodedFrame>>,
    writer: AbortOnDrop,
    reader: AbortOnDrop,
    _stderr: AbortOnDrop,
}

impl FeedDecoder {
    fn is_alive(&self) -> bool {
        !self.writer.0.is_finished() && !self.reader.0.is_finished()
    }

    fn spawn(feed: ScreenFeed) -> Option<Self> {
        let Some(ffmpeg) = cached_ffmpeg() else { tracing::info!("latest_frame spawn: no ffmpeg"); return None };
        let Some(mut rx) = feed.subscribe() else { tracing::info!("latest_frame spawn: feed stopped"); return None };
        // Ask for an IDR before spawning ffmpeg so the phone encodes it in parallel with process startup.
        feed.request_keyframe();

        // Match `imaging::thumb_of`'s `FilterType::Nearest` (`flags=neighbor`) and normalize limited-range
        // YUV to full-range `0..255` (`out_range=pc`) so `VISUAL_STILL` and `LOCAL_MOTION` keep identical
        // sensitivity across the HEVC and PNG settle paths.
        let vf = format!("scale={}:{}:flags=neighbor:out_range=pc,format=gray", imaging::THUMB_W, imaging::THUMB_H);
        let args = decoder_args(&vf);
        let PipedFfmpeg { mut child, mut stdin, mut stdout, stderr } = PipedFfmpeg::spawn(ffmpeg, &args).ok()?;
        let ctrl = Arc::new(SharedControl {
            active: AtomicBool::new(false),
            epoch: AtomicUsize::new(0),
            written_epoch: AtomicUsize::new(0),
            lag_epoch: AtomicUsize::new(0),
            rx_frames: AtomicUsize::new(0),
            written_frames: AtomicUsize::new(0),
            stderr_tail: Arc::new(Mutex::new(VecDeque::with_capacity(2))),
            wake: Notify::new(),
        });

        let stderr_tail = Arc::clone(&ctrl.stderr_tail);
        let _stderr = AbortOnDrop(tokio::spawn(drain_stderr(stderr, "feed_settle ffmpeg", stderr_tail, 2)));

        let writer_ctrl = Arc::clone(&ctrl);
        let writer = AbortOnDrop(tokio::spawn(async move {
            let mut need_key = true;
            // `spawn()` already requested an IDR for epoch 1; only drain/re-request on subsequent epochs so
            // epoch 1 keeps the in-flight IDR instead of hitting `media.rs`'s 300 ms PLI cooldown.
            let mut last_epoch = 1usize;
            let mut last_written = Instant::now();
            let mut retry = tokio::time::interval(KEYFRAME_RETRY);
            retry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            retry.tick().await;
            loop {
                if !writer_ctrl.active.load(Ordering::Acquire) {
                    tokio::select! {
                        _ = writer_ctrl.wake.notified() => continue,
                        _ = tokio::time::sleep(IDLE_KEEPALIVE) => {
                            if !writer_ctrl.active.load(Ordering::Acquire) {
                                break;
                            }
                            continue;
                        }
                    }
                }
                let cur_epoch = writer_ctrl.epoch.load(Ordering::Acquire);
                if cur_epoch != last_epoch {
                    last_epoch = cur_epoch;
                    need_key = true;
                    // Drop any stale HEVC frames buffered during idle before requesting a fresh IDR.
                    while matches!(rx.try_recv(), Ok(_) | Err(tokio::sync::broadcast::error::TryRecvError::Lagged(_))) {
                    }
                    feed.request_keyframe();
                    last_written = Instant::now();
                    retry.reset();
                }
                tokio::select! {
                    _ = writer_ctrl.wake.notified() => continue,
                    r = rx.recv() => match r {
                        Ok(frame) => {
                            writer_ctrl.rx_frames.fetch_add(1, Ordering::Relaxed);
                            if need_key && !frame.key {
                                continue;
                            }
                            if need_key {
                                // Publish `written_epoch` BEFORE writing the IDR so the reader task cannot
                                // wake up from `stdout.read_exact` and stamp the first frame with the old epoch.
                                writer_ctrl.written_epoch.store(cur_epoch, Ordering::Release);
                                need_key = false;
                            }
                            last_written = Instant::now();
                            if ictl_video::hevc::write_frame(&mut stdin, &frame.data).await.is_err() {
                                break;
                            }
                            writer_ctrl.written_frames.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(RecvError::Lagged(_)) => {
                            need_key = true;
                            writer_ctrl.lag_epoch.fetch_add(1, Ordering::AcqRel);
                            feed.request_keyframe();
                        }
                        Err(RecvError::Closed) => break,
                    },
                    _ = retry.tick() => {
                        if need_key || last_written.elapsed() >= KEYFRAME_RETRY {
                            feed.request_keyframe();
                        }
                    }
                }
            }
        }));

        let (frames_tx, frames) = watch::channel(None);
        let reader_ctrl = Arc::clone(&ctrl);
        let reader = AbortOnDrop(tokio::spawn(async move {
            let mut buf = vec![0u8; THUMB_BYTES];
            let mut seq = 0u64;
            loop {
                if stdout.read_exact(&mut buf).await.is_err() {
                    break;
                }
                seq += 1;
                let frame = DecodedFrame {
                    seq,
                    epoch: reader_ctrl.written_epoch.load(Ordering::Acquire),
                    lag_epoch: reader_ctrl.lag_epoch.load(Ordering::Acquire),
                    at: Instant::now(),
                    thumb: buf.clone(),
                };
                if frames_tx.send(Some(frame)).is_err() {
                    break;
                }
            }
            // Reap ffmpeg immediately after stdout closes (e.g. IDLE_KEEPALIVE exits writer and drops stdin)
            // so the daemon never holds a `<defunct>` zombie while `FeedDecoder` sits idle.
            if tokio::time::timeout(Duration::from_secs(2), child.wait()).await.is_err() {
                let _ = child.start_kill();
                let _ = child.wait().await;
            }
        }));

        Some(Self { ctrl, frames, writer, reader, _stderr })
    }

    fn begin_use(&mut self) -> (usize, u64, usize, DeactivateGuard) {
        let my_epoch = self.ctrl.epoch.fetch_add(1, Ordering::AcqRel) + 1;
        let start_seq = self.frames.borrow_and_update().as_ref().map_or(0, |f| f.seq);
        let lag_epoch = self.ctrl.lag_epoch.load(Ordering::Acquire);
        self.ctrl.active.store(true, Ordering::Release);
        self.ctrl.wake.notify_one();
        (my_epoch, start_seq, lag_epoch, DeactivateGuard(Arc::clone(&self.ctrl)))
    }

    async fn next_frame(&mut self, epoch: usize, last_seq: &mut u64, until: Instant) -> NextFrame {
        loop {
            if let Some(frame) =
                self.frames.borrow_and_update().as_ref().filter(|f| f.seq > *last_seq && f.epoch == epoch).cloned()
            {
                *last_seq = frame.seq;
                return NextFrame::Frame(frame);
            }
            let Some(remaining) = until.checked_duration_since(Instant::now()) else {
                return NextFrame::Timeout;
            };
            match tokio::time::timeout(remaining, self.frames.changed()).await {
                Ok(Ok(())) => continue,
                Ok(Err(_)) => return NextFrame::Ended,
                Err(_) => return NextFrame::Timeout,
            }
        }
    }
}

enum NextFrame {
    Frame(DecodedFrame),
    Timeout,
    Ended,
}

fn acquire_decoder(slot: &mut Option<FeedDecoder>, feed: ScreenFeed) -> Option<&mut FeedDecoder> {
    if slot.as_ref().is_some_and(|d| !d.is_alive()) {
        *slot = None;
    }
    if slot.is_none() {
        *slot = FeedDecoder::spawn(feed);
    }
    slot.as_mut()
}

/// Attempts to visually settle the screen using the live HEVC `feed`, reusing a warm [`FeedDecoder`] when available.
///
/// Returns `Some((message, final_thumb))` when the feed produced frames and either settled or reached `max`;
/// returns `None` when `ffmpeg` isn't available, the decoder ended before producing a frame, or no decoded frame
/// arrived within [`FIRST_FRAME_TIMEOUT`], so the caller can fall back to PNG polling.
pub(super) async fn settle_from_feed(
    slot: &mut Option<FeedDecoder>,
    feed: ScreenFeed,
    t0: Instant,
    max: Duration,
) -> Option<(String, Vec<u8>)> {
    acquire_decoder(slot, feed)?;
    run_settle_on_slot(slot, t0, max).await
}

async fn run_settle_on_slot(slot: &mut Option<FeedDecoder>, t0: Instant, max: Duration) -> Option<(String, Vec<u8>)> {
    let decoder = slot.as_mut()?;
    let (epoch, mut last_seq, mut last_lag, _guard) = decoder.begin_use();
    let deadline = t0 + max;
    let first_deadline = (Instant::now() + FIRST_FRAME_TIMEOUT).min(deadline);

    let mut tracker = FeedTracker::new(FEED_STILL_WINDOW);
    let mut decoded = 0usize;
    let mut last_thumb: Option<Vec<u8>> = None;
    let mut local_rechecked = false;
    let mut broken = false;

    let outcome = loop {
        let wait_until = if decoded > 0 { deadline } else { first_deadline };
        match decoder.next_frame(epoch, &mut last_seq, wait_until).await {
            NextFrame::Frame(frame) => {
                decoded += 1;
                if frame.lag_epoch != last_lag {
                    last_lag = frame.lag_epoch;
                    tracker.reset();
                }
                let verdict = tracker.push(frame.at, &frame.thumb);
                last_thumb = Some(frame.thumb);
                match verdict {
                    Verdict::Moving => {}
                    Verdict::Still { local_motion } => {
                        // A brief UI fade-in on a mostly blank screen (e.g. a tab-bar highlight finishing at ~0.3 s)
                        // can trip `local_motion` on the very first 250 ms window; confirm across one extra window
                        // when budget allows so real spinners are still flagged without false positives.
                        if local_motion
                            && !local_rechecked
                            && deadline.saturating_duration_since(Instant::now())
                                >= FEED_STILL_WINDOW + Duration::from_millis(100)
                        {
                            local_rechecked = true;
                            tracker.reset();
                            if let Some(t) = last_thumb.as_deref() {
                                let _ = tracker.push(frame.at, t);
                            }
                            continue;
                        }
                        let local = if local_motion {
                            ictl_l10n::tr!(
                                ";但有一小块还在动(可能是加载圈或小动画),内容可能还没加载完,要等结果用 iphone_wait_for 或稍后再截图",
                                "; but a small area is still moving (perhaps a spinner or a small animation), content may still be loading; to wait for a result use iphone_wait_for or take a screenshot later"
                            )
                        } else {
                            ""
                        };
                        tracing::debug!(
                            "visual settle via HEVC ScreenFeed: still in {:.2} s (local_motion={local_motion}, rx={}, written={}, decoded={decoded})",
                            t0.elapsed().as_secs_f64(),
                            decoder.ctrl.rx_frames.load(Ordering::Relaxed),
                            decoder.ctrl.written_frames.load(Ordering::Relaxed),
                        );
                        let msg = ictl_l10n::trf!(
                            "画面已静止({:.1} 秒){local}",
                            "Picture still ({:.1} s){local}",
                            t0.elapsed().as_secs_f64()
                        );
                        break Some((msg, last_thumb.take().expect("just set")));
                    }
                }
            }
            NextFrame::Ended => {
                broken = true;
                let err_tail = stderr_summary(&decoder.ctrl.stderr_tail);
                tracing::debug!(
                    "feed_settle fallback: ffmpeg stdout ended (rx={}, written={}, decoded={decoded}, stderr={err_tail:?})",
                    decoder.ctrl.rx_frames.load(Ordering::Relaxed),
                    decoder.ctrl.written_frames.load(Ordering::Relaxed),
                );
                break None;
            }
            NextFrame::Timeout => {
                if decoded == 0 {
                    broken = true;
                    let err_tail = stderr_summary(&decoder.ctrl.stderr_tail);
                    tracing::debug!(
                        "feed_settle fallback: timed out waiting for first decoded frame (rx={}, written={}, stderr={err_tail:?})",
                        decoder.ctrl.rx_frames.load(Ordering::Relaxed),
                        decoder.ctrl.written_frames.load(Ordering::Relaxed),
                    );
                    break None;
                }
                break last_thumb.take().map(|thumb| (still_moving_msg(max), thumb));
            }
        }
    };

    drop(_guard);
    if broken {
        *slot = None;
    }
    outcome
}

/// Checks whether a middle-empty screen still has localized motion (e.g. a custom loading spinner) using two HEVC
/// frames separated by at least [`MOTION_SAMPLE_GAP`], reusing the warm [`FeedDecoder`].
///
/// Returns `Some(true)` if moving on a mostly blank screen, `Some(false)` if still or busy, and `None` when the
/// feed/decoder is unavailable so the caller can fall back to CoreDevice PNG capture.
pub(super) async fn motion_from_feed(slot: &mut Option<FeedDecoder>, feed: ScreenFeed) -> Option<bool> {
    acquire_decoder(slot, feed)?;
    run_motion_on_slot(slot).await
}

async fn run_motion_on_slot(slot: &mut Option<FeedDecoder>) -> Option<bool> {
    let decoder = slot.as_mut()?;
    let (epoch, mut last_seq, mut last_lag, _guard) = decoder.begin_use();
    let mut deadline = Instant::now() + FIRST_FRAME_TIMEOUT + MOTION_SAMPLE_GAP;
    let first_deadline = Instant::now() + FIRST_FRAME_TIMEOUT;
    let mut first: Option<(Instant, Vec<u8>)> = None;
    let mut broken = false;

    let result = loop {
        let wait_until = if first.is_some() { deadline } else { first_deadline };
        match decoder.next_frame(epoch, &mut last_seq, wait_until).await {
            NextFrame::Frame(frame) => {
                if frame.lag_epoch != last_lag {
                    last_lag = frame.lag_epoch;
                    deadline = deadline.max(frame.at + Duration::from_millis(500));
                    first = Some((frame.at, frame.thumb));
                    continue;
                }
                match &first {
                    None => {
                        // Allow at least 500 ms after the first decoded frame so static VFR screens survive
                        // `media.rs`'s 300 ms PLI cooldown without falling back to CoreDevice PNG captures.
                        deadline = deadline.max(frame.at + Duration::from_millis(500));
                        first = Some((frame.at, frame.thumb));
                    }
                    Some((t1, thumb1)) if frame.at.saturating_duration_since(*t1) >= MOTION_SAMPLE_GAP => {
                        let m = imaging::thumb_motion(thumb1, &frame.thumb);
                        let moving = (m.mean >= VISUAL_STILL || m.max_tile >= LOCAL_MOTION)
                            && imaging::mostly_blank(&frame.thumb);
                        break Some(moving);
                    }
                    Some(_) => {}
                }
            }
            NextFrame::Ended => {
                broken = true;
                break None;
            }
            NextFrame::Timeout => {
                if first.is_none() {
                    broken = true;
                }
                break None;
            }
        }
    };

    drop(_guard);
    if broken {
        *slot = None;
    }
    result
}

fn decoder_args(vf: &str) -> [&str; 27] {
    [
        "-hide_banner",
        "-loglevel",
        "error",
        "-nostats",
        "-probesize",
        "32",
        "-analyzeduration",
        "0",
        // No `-fflags nobuffer`: with it, ffmpeg's HEVC input drops the initial parameter sets / IDR
        // and subsequent delta frames fail with missing RPS references.
        "-flags",
        "low_delay",
        // Skip HEVC in-loop deblocking and SAO filters: frames are downscaled ~28x to 48x104 grayscale
        // motion thumbnails where loop-filter CPU overhead yields negligible difference.
        "-skip_loop_filter",
        "all",
        "-threads",
        "1",
        "-f",
        "hevc",
        "-i",
        "pipe:0",
        "-vf",
        vf,
        "-f",
        "rawvideo",
        "-pix_fmt",
        "gray",
        "-flush_packets",
        "1",
        "pipe:1",
    ]
}

fn stderr_summary(tail: &Mutex<VecDeque<String>>) -> String {
    format_errors_clipped(tail, 200)
}

fn still_moving_msg(max: Duration) -> String {
    ictl_l10n::trf!(
        "{:.1} 秒内画面一直在动,按最后的状态返回",
        "The picture kept moving for {:.1} s, returning the last state",
        max.as_secs_f64()
    )
}

/// One decoded JPEG bound to its source frame: session generation, source
/// sequence and source receive instant travel with the image, so frame age is
/// measured from when the source frame arrived, never from decode completion,
/// and a backlogged old frame can never be relabelled as new.
#[derive(Clone)]
pub(crate) struct LatestDecodedFrame {
    pub generation: u64,
    pub seq: u64,
    pub received_at: Instant,
    pub jpeg: Arc<Vec<u8>>,
}
impl LatestDecodedFrame {
    pub fn age_ms(&self) -> u128 { self.received_at.elapsed().as_millis() }
    /// Operation mode acceptance: same session generation and the source
    /// frame arrived after this request started.
    pub fn is_new_for(&self, generation: u64, request_started: Instant) -> bool {
        self.generation == generation && self.received_at >= request_started
    }
}
struct FrameMeta { seq: u64, received_at: Instant }

/// Counters distinguishing PNG-fallback causes at wait timeout:
/// no source frame arrived, source arrived but no JPEG was produced in
/// time, or a JPEG was produced but rejected by the freshness check.
#[derive(Default)]
struct LatestDiag {
    // Once source/output correspondence is uncertain, refuse frames until
    // a new decoder is created. Never clear metadata under a running child.
    invalid: AtomicBool,
    src_frames: std::sync::atomic::AtomicU64,
    src_keyframes: std::sync::atomic::AtomicU64,
    decoded: std::sync::atomic::AtomicU64,
    last_src_at: Mutex<Option<Instant>>,
    last_decoded_src_at: Mutex<Option<Instant>>,
}

pub(crate) struct LatestFrameCache {
    feed: ScreenFeed,
    generation: u64,
    slot: watch::Receiver<Option<LatestDecodedFrame>>,
    diag: Arc<LatestDiag>,
    metas: Arc<Mutex<VecDeque<FrameMeta>>>,
    // Retained for the cache's whole life: dropping the child would let
    // kill_on_drop kill ffmpeg the moment spawn() returned (the bug that
    // left this cache permanently empty). On drop, tasks abort and
    // kill_on_drop terminates + reaps ffmpeg.
    _child: tokio::process::Child,
    _writer: AbortOnDrop,
    _reader: AbortOnDrop,
    _stderr: AbortOnDrop,
}
/// How long a screenshot waits for a genuinely new frame before PNG fallback.
const KEYFRAME_WAIT: Duration = Duration::from_millis(2000);
pub(crate) fn keyframe_is_new(before: Option<u64>, after: u64) -> bool {
    before.is_none_or(|b| after > b)
}
pub(crate) fn latest_frame_enabled() -> bool {
    std::env::var(ictl_protocol::env::LATEST_FRAME).is_ok_and(|v| v == "1")
}
impl LatestFrameCache {
    pub(crate) fn spawn(feed: ScreenFeed) -> Option<Self> {
        static NEXT_GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let generation = NEXT_GENERATION.fetch_add(1, Ordering::Relaxed);
        let Some(ffmpeg) = cached_ffmpeg() else { tracing::info!("latest_frame spawn: no ffmpeg"); return None };
        let Some(mut rx) = feed.subscribe() else { tracing::info!("latest_frame spawn: feed stopped"); return None };
        // Decoder startup only: one IDR request so ffmpeg can start. Healthy
        // continuous decoding does not ask per screenshot; recovery after
        // lag/drop asks again in the writer loop.
        feed.request_keyframe();
        let args = ["-hide_banner","-loglevel","error","-xerror","-nostats","-probesize","32768","-analyzeduration","0","-flags","low_delay","-threads","1","-f","hevc","-i","pipe:0","-fps_mode","passthrough","-q:v","3","-f","mjpeg","-flush_packets","1","pipe:1"];
        let PipedFfmpeg { child, mut stdin, mut stdout, stderr } = PipedFfmpeg::spawn(ffmpeg, &args).ok()?;
        let (tx, slot) = watch::channel(None);
        let tail = Arc::new(Mutex::new(VecDeque::with_capacity(2)));
        let _stderr = AbortOnDrop(tokio::spawn(drain_stderr(stderr, "latest_frame ffmpeg", tail, 20)));
        // FIFO can only be used conservatively for a stream declaring no
        // reorder. Decoder skips may make labels older than the picture;
        // never clear/rebase the FIFO while this decoder can still output.
        let metas: Arc<Mutex<VecDeque<FrameMeta>>> = Arc::new(Mutex::new(VecDeque::new()));
        let diag = Arc::new(LatestDiag::default());
        let diag_w = Arc::clone(&diag);
        let diag_r = Arc::clone(&diag);
        let metas_w = Arc::clone(&metas);
        let feed_w = feed.clone();
        let _writer = AbortOnDrop(tokio::spawn(async move { let feed = feed_w;
            let mut need_key = true;
            let mut seq = 0u64;
            if let Some(kf) = feed.last_keyframe() {
                if ictl_device::hevc_no_reorder(&kf.data) != Some(true) {
                    tracing::info!("latest_frame unsafe/unknown SPS reorder, falling back to PNG");
                    diag_w.invalid.store(true, Ordering::Release);
                    return;
                }
                // Replay is decoder warm-up only; its meta is stamped in the
                // past so it can never pass operation-mode newness. It must
                // NOT clear need_key: following live deltas reference a
                // chain this fresh decoder never received, and decoding
                // them against the replayed reference reproduces the old
                // picture (skip blocks copy it) under a fresh meta — the
                // rc1 stale-screenshot failure. Only a live keyframe,
                // elicited by the need_key PLI pacing below, may validate
                // subsequent frames.
                seq += 1;
                metas_w.lock().unwrap().push_back(FrameMeta { seq, received_at: Instant::now() - Duration::from_secs(3600) });
                if ictl_video::hevc::write_frame(&mut stdin, &kf.data).await.is_err() {
                    diag_w.invalid.store(true, Ordering::Release); return;
                }
            }
            let mut last_key_req = Instant::now();
            loop {
                let recv = if need_key {
                    match tokio::time::timeout(Duration::from_millis(300), rx.recv()).await {
                        Ok(r) => r,
                        Err(_) => { feed.request_keyframe(); continue; }
                    }
                } else { rx.recv().await };
                match recv {
                    Ok(frame) => {
                        let received_at = frame.received_at;
                        diag_w.src_frames.fetch_add(1, Ordering::Relaxed);
                        if frame.key { diag_w.src_keyframes.fetch_add(1, Ordering::Relaxed); }
                        *diag_w.last_src_at.lock().unwrap() = Some(received_at);
                        if need_key && !frame.key {
                            if last_key_req.elapsed() > Duration::from_millis(300) { feed.request_keyframe(); last_key_req = Instant::now(); }
                            continue; // undecodable without IDR; don't queue meta
                        }
                        if frame.key && ictl_device::hevc_no_reorder(&frame.data) != Some(true) {
                            tracing::info!("latest_frame unsafe/unknown SPS reorder, falling back to PNG");
                            break;
                        }
                        need_key = false;
                        seq += 1;
                        { let mut q = metas_w.lock().unwrap();
                          if q.len() >= 240 || q.back().is_some_and(|m| m.received_at > received_at) {
                              tracing::info!("latest_frame metadata overflow/ordering fault; invalidating decoder");
                              feed.request_keyframe(); break;
                          }
                          q.push_back(FrameMeta { seq, received_at }); }
                        if ictl_video::hevc::write_frame(&mut stdin, &frame.data).await.is_err() { break; }
                    }
                    Err(RecvError::Lagged(_)) => {
                        tracing::info!("latest_frame feed lag; invalidating decoder instead of rebasing FIFO");
                        feed.request_keyframe(); break;
                    }
                    Err(RecvError::Closed) => break,
                }
            }
            diag_w.invalid.store(true, Ordering::Release);
        }));
        let metas_r = Arc::clone(&metas);
        let _reader = AbortOnDrop(tokio::spawn(async move {
            let metas = metas_r;
            let mut buf: Vec<u8> = Vec::with_capacity(1 << 20);
            let mut chunk = [0u8; 65536];
            'decode: loop {
                match stdout.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if diag_r.invalid.load(Ordering::Acquire) { break; }
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() > 3 * 1024 * 1024 { break; }
                        while let Some(end) = find_jpeg_end(&buf) {
                            let frame: Vec<u8> = buf.drain(..end).collect();
                            if frame.starts_with(&[0xFF, 0xD8]) {
                                if let Some(meta) = metas.lock().unwrap().pop_front() {
                                    diag_r.decoded.fetch_add(1, Ordering::Relaxed);
                                    *diag_r.last_decoded_src_at.lock().unwrap() = Some(meta.received_at);
                                    tracing::debug!("latest_frame decoded gen={generation} seq={} age={}ms bytes={}", meta.seq, meta.received_at.elapsed().as_millis(), frame.len());
                                    let _ = tx.send(Some(LatestDecodedFrame { generation, seq: meta.seq, received_at: meta.received_at, jpeg: Arc::new(frame) }));
                                } else { break 'decode; }
                            } else { break 'decode; }
                        }
                    }
                }
            }
            diag_r.invalid.store(true, Ordering::Release);
        }));
        tracing::debug!("latest_frame cache started gen={generation}");
        Some(Self { feed, generation, slot, diag, metas, _child: child, _writer, _reader, _stderr })
    }
    pub(crate) fn generation(&self) -> u64 { self.generation }
    pub(crate) fn is_invalid(&self) -> bool { self.diag.invalid.load(Ordering::Acquire) }
    /// Operation mode: wait (existing budget, not extended) for a frame from
    /// this session whose source arrived after `request_started`. No IDR is
    /// requested here; healthy decoding is continuous. None => caller must
    /// re-capture PNG bypassing caches.
    pub(crate) async fn wait_new_frame(&self, request_started: Instant) -> Option<LatestDecodedFrame> {
        let deadline = request_started + KEYFRAME_WAIT;
        let src0 = self.diag.src_frames.load(Ordering::Relaxed);
        let dec0 = self.diag.decoded.load(Ordering::Relaxed);
        let mut last_ask = request_started;
        let mut pli_asks = 0u64;
        loop {
            if self.is_invalid() { return None; }
            if let Some(f) = self.preview() {
                if f.is_new_for(self.generation, request_started) { return Some(f); }
            }
            if Instant::now() >= deadline {
                let src_delta = self.diag.src_frames.load(Ordering::Relaxed) - src0;
                let dec_delta = self.diag.decoded.load(Ordering::Relaxed) - dec0;
                let last_dec_src = *self.diag.last_decoded_src_at.lock().unwrap();
                // Classify: no source frame at all / source arrived but no
                // JPEG produced / JPEG produced but its source predates the
                // request (freshness rejection, decoder backlog).
                let cause = if src_delta == 0 {
                    "no_source_frame"
                } else if dec_delta == 0 {
                    "no_jpeg_produced"
                } else if last_dec_src.is_some_and(|t| t < request_started) {
                    "freshness_rejected_backlog"
                } else {
                    "other"
                };
                tracing::info!(
                    "screenshot no new HEVC frame within {}ms gen={} cause={} src_delta={} dec_delta={} metas_pending={} slot_seq={:?} pli_asks={}; re-capturing PNG",
                    KEYFRAME_WAIT.as_millis(), self.generation, cause, src_delta, dec_delta,
                    self.metas.lock().unwrap().len(),
                    self.slot.borrow().as_ref().map(|f| f.seq), pli_asks
                );
                return None;
            }
            // Evidence (2026-12-25 isolation): PNG fallbacks are dominated by
            // no_source_frame — on a static screen the device sends no new
            // frames at all, so waiting alone can never produce a fresh
            // frame. Elicit one IDR via PLI/FIR (paced in media.rs) only
            // when no source frame has arrived; healthy flowing streams
            // are not asked. Freshness rules unchanged.
            if self.diag.src_frames.load(Ordering::Relaxed) == src0
                && last_ask.elapsed() >= Duration::from_millis(300)
            {
                self.feed.request_keyframe();
                pli_asks += 1;
                tracing::info!("align event=hevc_pli_ask gen={} ask={} elapsed_ms={}", self.generation, pli_asks, request_started.elapsed().as_millis());
                last_ask = Instant::now();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    /// Preview mode only: latest decoded frame however old, age annotated by caller.
    pub(crate) fn preview(&self) -> Option<LatestDecodedFrame> {
        let frame = self.slot.borrow().clone();
        if self.is_invalid() { None } else { frame }
    }
}
fn find_jpeg_end(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == [0xFF, 0xD9]).map(|i| i + 2)
}

#[cfg(test)]
mod tests {
    #[test]
    fn keyframe_newness_uses_seq_not_length() {
        // Same byte length, changed picture: seq advanced => new (length check missed this).
        assert!(super::keyframe_is_new(Some(7), 8));
        // Stored frame unchanged (static screen, PLI unanswered): never new,
        // so wait_new_frame times out to PNG instead of returning the old frame.
        assert!(!super::keyframe_is_new(Some(7), 7));
        assert!(super::keyframe_is_new(None, 1));
    }

    #[test]
    fn operation_mode_rejects_old_session_and_pre_request_frames() {
        let t0 = Instant::now();
        let mk = |generation, received_at| super::LatestDecodedFrame { generation, seq: 1, received_at, jpeg: Arc::new(vec![0xFF,0xD8]) };
        // Backlogged frame received before the request: never new, however
        // recently it finished decoding.
        assert!(!mk(3, t0 - Duration::from_millis(10)).is_new_for(3, t0));
        // Previous session generation: never new.
        assert!(!mk(2, t0 + Duration::from_millis(10)).is_new_for(3, t0));
        // Current session, source arrived after request: new.
        assert!(mk(3, t0 + Duration::from_millis(10)).is_new_for(3, t0));
        // Age is from source receive time.
        assert!(mk(3, t0 - Duration::from_millis(800)).age_ms() >= 800);
    }

    #[test]
    fn jpeg_end_and_stale_frame_rejected() {
        assert_eq!(super::find_jpeg_end(&[0xFF,0xD8,1,0xFF,0xD9,9]), Some(5));
        assert_eq!(super::find_jpeg_end(&[1,2,3]), None);
    }

    use super::*;

    #[test]
    fn decoder_args_skip_loop_filter_without_nobuffer() {
        let vf = format!("scale={}:{}:flags=neighbor:out_range=pc,format=gray", imaging::THUMB_W, imaging::THUMB_H);
        let args = decoder_args(&vf);
        let skip_idx = args.iter().position(|&a| a == "-skip_loop_filter").expect("skip_loop_filter present");
        assert_eq!(args[skip_idx + 1], "all");
        let input_idx = args.iter().position(|&a| a == "-i").expect("input flag present");
        assert!(skip_idx < input_idx, "-skip_loop_filter must precede -i pipe:0");
        assert!(!args.contains(&"nobuffer"), "must not pass -fflags nobuffer to HEVC input");
    }

    #[test]
    fn tracker_waits_for_full_window_and_detects_stillness_without_quantization_lag() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut tracker = FeedTracker::new(ms(250));
        let frame_a = vec![40u8; THUMB_BYTES];
        let frame_b = vec![180u8; THUMB_BYTES];

        // Moving animation for the first 300 ms
        assert_eq!(tracker.push(t0, &frame_a), Verdict::Moving);
        assert_eq!(tracker.push(t0 + ms(100), &frame_b), Verdict::Moving);
        assert_eq!(tracker.push(t0 + ms(250), &frame_b), Verdict::Moving, "diff vs frame_a at t0 is large");

        // Screen stays at frame_b from t=100ms onward; at t=350ms, newest anchor >= 250ms old is t=100ms (frame_b)
        assert_eq!(tracker.push(t0 + ms(300), &frame_b), Verdict::Moving, "200 ms since frame_b isn't enough");
        assert_eq!(
            tracker.push(t0 + ms(350), &frame_b),
            Verdict::Still { local_motion: false },
            "250 ms after frame_b settled, immediately still"
        );
    }

    #[test]
    fn tracker_flags_localized_spinner_on_blank_screen() {
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let mut tracker = FeedTracker::new(ms(250));
        let blank = vec![240u8; THUMB_BYTES];
        let mut with_spinner = blank.clone();
        for (x, y) in [(24, 50), (25, 50), (24, 51), (25, 51), (24, 52), (25, 52)] {
            with_spinner[y * imaging::THUMB_W as usize + x] = 40;
        }
        assert_eq!(tracker.push(t0, &blank), Verdict::Moving);
        assert_eq!(tracker.push(t0 + ms(250), &with_spinner), Verdict::Still { local_motion: true });

        // Resetting clears the pre-fade frame so a settled fade doesn't re-trigger `local_motion`,
        // while a persistent spinner still does if it changes again on the second window.
        tracker.reset();
        assert_eq!(tracker.push(t0 + ms(250), &with_spinner), Verdict::Moving);
        assert_eq!(tracker.push(t0 + ms(500), &with_spinner), Verdict::Still { local_motion: false });
    }

    fn test_decoder() -> (Option<FeedDecoder>, watch::Sender<Option<DecodedFrame>>, Arc<SharedControl>) {
        let ctrl = Arc::new(SharedControl {
            active: AtomicBool::new(false),
            epoch: AtomicUsize::new(0),
            written_epoch: AtomicUsize::new(0),
            lag_epoch: AtomicUsize::new(0),
            rx_frames: AtomicUsize::new(0),
            written_frames: AtomicUsize::new(0),
            stderr_tail: Arc::new(Mutex::new(VecDeque::with_capacity(2))),
            wake: Notify::new(),
        });
        let (tx, frames) = watch::channel(None);
        let decoder = FeedDecoder {
            ctrl: Arc::clone(&ctrl),
            frames,
            writer: AbortOnDrop(tokio::spawn(std::future::pending::<()>())),
            reader: AbortOnDrop(tokio::spawn(std::future::pending::<()>())),
            _stderr: AbortOnDrop(tokio::spawn(std::future::pending::<()>())),
        };
        (Some(decoder), tx, ctrl)
    }

    async fn poll_once<F: std::future::Future>(fut: &mut std::pin::Pin<&mut F>) -> std::task::Poll<F::Output> {
        std::future::poll_fn(|cx| std::task::Poll::Ready(fut.as_mut().poll(cx))).await
    }

    fn spinner_thumb(base: &[u8], x0: usize, y0: usize) -> Vec<u8> {
        let mut out = base.to_vec();
        for dy in 0..3 {
            for dx in 0..2 {
                out[(y0 + dy) * imaging::THUMB_W as usize + (x0 + dx)] = 40;
            }
        }
        out
    }

    #[tokio::test]
    async fn settle_on_slot_filters_stale_epochs_resets_on_lag_and_reuses_warm_slot_when_still() {
        let (mut slot, tx, ctrl) = test_decoder();
        let t0 = Instant::now();
        let ms = Duration::from_millis;
        let frame_a = vec![120u8; THUMB_BYTES];

        // Epoch 1: stale epoch 0 ignored, lag_epoch bump resets tracker so it waits another full window,
        // and once settled the warm slot is kept and `ctrl.active` is deactivated.
        {
            let fut = ictl_l10n::scope(ictl_l10n::Lang::En, run_settle_on_slot(&mut slot, t0, Duration::from_secs(3)));
            tokio::pin!(fut);
            assert!(poll_once(&mut fut).await.is_pending());
            assert!(ctrl.active.load(Ordering::Acquire), "decoder must be active while settling");
            assert_eq!(ctrl.epoch.load(Ordering::Acquire), 1);

            tx.send(Some(DecodedFrame { seq: 1, epoch: 0, lag_epoch: 0, at: t0, thumb: frame_a.clone() })).unwrap();
            assert!(poll_once(&mut fut).await.is_pending(), "stale epoch frame must be ignored");

            tx.send(Some(DecodedFrame { seq: 2, epoch: 1, lag_epoch: 0, at: t0, thumb: frame_a.clone() })).unwrap();
            assert!(poll_once(&mut fut).await.is_pending(), "first frame only starts the window");

            // Jump 300 ms (> 250 ms) with a new lag_epoch: tracker must reset rather than settling immediately.
            tx.send(Some(DecodedFrame { seq: 3, epoch: 1, lag_epoch: 1, at: t0 + ms(300), thumb: frame_a.clone() }))
                .unwrap();
            assert!(poll_once(&mut fut).await.is_pending(), "lag_epoch bump must reset tracker history");

            tx.send(Some(DecodedFrame { seq: 4, epoch: 1, lag_epoch: 1, at: t0 + ms(550), thumb: frame_a.clone() }))
                .unwrap();
            let std::task::Poll::Ready(Some((msg, thumb))) = poll_once(&mut fut).await else {
                panic!("expected settle after 250 ms post-lag window");
            };
            assert!(msg.contains("Picture still"), "unexpected message: {msg}");
            assert!(!msg.contains("small area is still moving"), "must not flag spinner on still frame: {msg}");
            assert_eq!(thumb, frame_a);
        }
        assert!(!ctrl.active.load(Ordering::Acquire), "DeactivateGuard must pause writer on completion");
        assert!(slot.is_some(), "warm decoder slot must be retained after normal settle");

        // Epoch 2 reuses the same warm decoder, ignores leftover epoch 1 frames, and deactivates on cancellation.
        ctrl.lag_epoch.store(1, Ordering::Release);
        {
            let fut = run_settle_on_slot(&mut slot, t0, Duration::from_secs(3));
            tokio::pin!(fut);
            assert!(poll_once(&mut fut).await.is_pending());
            assert_eq!(ctrl.epoch.load(Ordering::Acquire), 2);
            assert!(ctrl.active.load(Ordering::Acquire));

            tx.send(Some(DecodedFrame { seq: 5, epoch: 1, lag_epoch: 1, at: t0 + ms(600), thumb: frame_a.clone() }))
                .unwrap();
            assert!(poll_once(&mut fut).await.is_pending(), "previous epoch frame must be ignored on reuse");
        }
        assert!(!ctrl.active.load(Ordering::Acquire), "dropping settle future mid-wait must deactivate writer");
        assert!(slot.is_some());
    }

    #[tokio::test]
    async fn settle_on_slot_rechecks_local_motion_once_clearing_fade_but_flagging_persistent_spinner() {
        let (mut slot, tx, _ctrl) = test_decoder();
        let ms = Duration::from_millis;
        let blank = vec![240u8; THUMB_BYTES];
        let spinner_a = spinner_thumb(&blank, 24, 50);
        let spinner_b = spinner_thumb(&blank, 26, 50);

        // Case 1: one-shot fade trips `local_motion` on the first 250 ms window, triggers one recheck window,
        // and clears the warning when the second 250 ms window is completely still.
        let t0 = Instant::now();
        {
            let fut = ictl_l10n::scope(ictl_l10n::Lang::En, run_settle_on_slot(&mut slot, t0, Duration::from_secs(3)));
            tokio::pin!(fut);
            assert!(poll_once(&mut fut).await.is_pending());

            tx.send(Some(DecodedFrame { seq: 1, epoch: 1, lag_epoch: 0, at: t0, thumb: blank.clone() })).unwrap();
            assert!(poll_once(&mut fut).await.is_pending());

            tx.send(Some(DecodedFrame { seq: 2, epoch: 1, lag_epoch: 0, at: t0 + ms(250), thumb: spinner_a.clone() }))
                .unwrap();
            assert!(
                poll_once(&mut fut).await.is_pending(),
                "first local_motion with enough budget must recheck across one extra window"
            );

            tx.send(Some(DecodedFrame { seq: 3, epoch: 1, lag_epoch: 0, at: t0 + ms(500), thumb: spinner_a.clone() }))
                .unwrap();
            let std::task::Poll::Ready(Some((msg, thumb))) = poll_once(&mut fut).await else {
                panic!("settled fade should finish after one recheck window");
            };
            assert!(msg.contains("Picture still"), "unexpected msg: {msg}");
            assert!(!msg.contains("small area is still moving"), "rechecked fade must clear local_motion: {msg}");
            assert_eq!(thumb, spinner_a);
        }

        // Case 2: persistent spinner still changes during the recheck window -> flagged and does not loop again.
        let t1 = Instant::now();
        {
            let fut = ictl_l10n::scope(ictl_l10n::Lang::En, run_settle_on_slot(&mut slot, t1, Duration::from_secs(3)));
            tokio::pin!(fut);
            assert!(poll_once(&mut fut).await.is_pending());

            tx.send(Some(DecodedFrame { seq: 4, epoch: 2, lag_epoch: 0, at: t1, thumb: blank.clone() })).unwrap();
            assert!(poll_once(&mut fut).await.is_pending());

            tx.send(Some(DecodedFrame { seq: 5, epoch: 2, lag_epoch: 0, at: t1 + ms(250), thumb: spinner_a.clone() }))
                .unwrap();
            assert!(poll_once(&mut fut).await.is_pending(), "initial local_motion triggers one recheck");

            tx.send(Some(DecodedFrame { seq: 6, epoch: 2, lag_epoch: 0, at: t1 + ms(500), thumb: spinner_b.clone() }))
                .unwrap();
            let std::task::Poll::Ready(Some((msg, thumb))) = poll_once(&mut fut).await else {
                panic!("persistent spinner must finish after the single recheck without looping again");
            };
            assert!(msg.contains("small area is still moving"), "persistent spinner must keep warning: {msg}");
            assert_eq!(thumb, spinner_b);
        }
    }

    #[tokio::test]
    async fn settle_on_slot_evicts_slot_on_ended_or_first_frame_timeout_but_keeps_on_moving_timeout() {
        // 1) Decoder channel ended -> returns None and clears the broken slot.
        let (mut slot, tx, ctrl) = test_decoder();
        {
            let fut = run_settle_on_slot(&mut slot, Instant::now(), Duration::from_secs(3));
            tokio::pin!(fut);
            assert!(poll_once(&mut fut).await.is_pending());
            drop(tx);
            assert_eq!(poll_once(&mut fut).await, std::task::Poll::Ready(None));
        }
        assert!(slot.is_none(), "Ended decoder must be evicted from slot");
        assert!(!ctrl.active.load(Ordering::Acquire));

        // 2) Timeout with zero decoded frames -> returns None and evicts broken slot.
        let (mut slot, _tx, ctrl) = test_decoder();
        let out = run_settle_on_slot(&mut slot, Instant::now(), Duration::from_millis(35)).await;
        assert!(out.is_none(), "zero-frame timeout must fall back to PNG polling");
        assert!(slot.is_none(), "zero-frame timeout must evict decoder slot");
        assert!(!ctrl.active.load(Ordering::Acquire));

        // 3) Timeout after at least one decoded frame -> returns moving message + last thumb and KEEPS warm slot.
        let (mut slot, tx, ctrl) = test_decoder();
        let frame = vec![77u8; THUMB_BYTES];
        let t0 = Instant::now();
        let max = Duration::from_millis(40);
        let (msg, thumb) = {
            let fut = ictl_l10n::scope(ictl_l10n::Lang::En, run_settle_on_slot(&mut slot, t0, max));
            tokio::pin!(fut);
            assert!(poll_once(&mut fut).await.is_pending());
            tx.send(Some(DecodedFrame { seq: 1, epoch: 1, lag_epoch: 0, at: t0, thumb: frame.clone() })).unwrap();
            assert!(poll_once(&mut fut).await.is_pending());
            fut.await.expect("moving timeout after decoded frame must return last thumb")
        };
        assert!(msg.contains("kept moving"), "unexpected moving timeout msg: {msg}");
        assert_eq!(thumb, frame);
        assert!(slot.is_some(), "healthy decoder that only hit max budget must stay warm in slot");
        assert!(!ctrl.active.load(Ordering::Acquire));
    }

    #[tokio::test]
    async fn motion_on_slot_detects_blank_motion_ignores_busy_screen_resets_on_lag_and_evicts_on_end() {
        let (mut slot, tx, ctrl) = test_decoder();
        let ms = Duration::from_millis;
        let blank = vec![240u8; THUMB_BYTES];
        let spinner_a = spinner_thumb(&blank, 24, 50);

        // 1) Localized motion on a mostly blank screen -> Some(true), warm slot kept.
        let t0 = Instant::now();
        {
            let fut = run_motion_on_slot(&mut slot);
            tokio::pin!(fut);
            assert!(poll_once(&mut fut).await.is_pending());
            tx.send(Some(DecodedFrame { seq: 1, epoch: 1, lag_epoch: 0, at: t0, thumb: blank.clone() })).unwrap();
            assert!(poll_once(&mut fut).await.is_pending());
            // Below MOTION_SAMPLE_GAP (150 ms) is not compared yet.
            tx.send(Some(DecodedFrame { seq: 2, epoch: 1, lag_epoch: 0, at: t0 + ms(80), thumb: spinner_a.clone() }))
                .unwrap();
            assert!(poll_once(&mut fut).await.is_pending());
            tx.send(Some(DecodedFrame { seq: 3, epoch: 1, lag_epoch: 0, at: t0 + ms(160), thumb: spinner_a.clone() }))
                .unwrap();
            assert_eq!(poll_once(&mut fut).await, std::task::Poll::Ready(Some(true)));
        }
        assert!(slot.is_some());
        assert!(!ctrl.active.load(Ordering::Acquire));

        // 2) Motion on a busy (non-blank) screen -> Some(false) because `mostly_blank` gates the check.
        let busy_a: Vec<u8> = (0..THUMB_BYTES).map(|i| ((i * 17) % 256) as u8).collect();
        let busy_b: Vec<u8> = (0..THUMB_BYTES).map(|i| ((i * 17 + 60) % 256) as u8).collect();
        assert!(!imaging::mostly_blank(&busy_b), "fixture must represent a non-blank screen");
        let t1 = Instant::now();
        {
            let fut = run_motion_on_slot(&mut slot);
            tokio::pin!(fut);
            assert!(poll_once(&mut fut).await.is_pending());
            tx.send(Some(DecodedFrame { seq: 4, epoch: 2, lag_epoch: 0, at: t1, thumb: busy_a })).unwrap();
            assert!(poll_once(&mut fut).await.is_pending());
            tx.send(Some(DecodedFrame { seq: 5, epoch: 2, lag_epoch: 0, at: t1 + ms(160), thumb: busy_b })).unwrap();
            assert_eq!(poll_once(&mut fut).await, std::task::Poll::Ready(Some(false)));
        }
        assert!(slot.is_some());

        // 3) lag_epoch bump resets `first`, preventing comparison against the pre-lag frame.
        let t2 = Instant::now();
        {
            let fut = run_motion_on_slot(&mut slot);
            tokio::pin!(fut);
            assert!(poll_once(&mut fut).await.is_pending());
            tx.send(Some(DecodedFrame { seq: 6, epoch: 3, lag_epoch: 0, at: t2, thumb: blank.clone() })).unwrap();
            assert!(poll_once(&mut fut).await.is_pending());
            tx.send(Some(DecodedFrame { seq: 7, epoch: 3, lag_epoch: 1, at: t2 + ms(200), thumb: spinner_a.clone() }))
                .unwrap();
            assert!(poll_once(&mut fut).await.is_pending(), "lag_epoch bump must reset baseline frame");
            tx.send(Some(DecodedFrame { seq: 8, epoch: 3, lag_epoch: 1, at: t2 + ms(360), thumb: spinner_a.clone() }))
                .unwrap();
            assert_eq!(
                poll_once(&mut fut).await,
                std::task::Poll::Ready(Some(false)),
                "identical post-lag frames must report still"
            );
        }
        assert!(slot.is_some());

        // 4) Decoder ended -> returns None and evicts the slot.
        ctrl.lag_epoch.store(1, Ordering::Release);
        {
            let fut = run_motion_on_slot(&mut slot);
            tokio::pin!(fut);
            assert!(poll_once(&mut fut).await.is_pending());
            drop(tx);
            assert_eq!(poll_once(&mut fut).await, std::task::Poll::Ready(None));
        }
        assert!(slot.is_none());
        assert!(!ctrl.active.load(Ordering::Acquire));
    }

    #[cfg(unix)]
    #[test]
    fn find_ffmpeg_skips_directories_and_non_executables_and_picks_first_executable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing-ffmpeg");
        let as_dir = dir.path().join("as-dir");
        let no_exec = dir.path().join("no-exec");
        let first_exec = dir.path().join("first-exec");
        let second_exec = dir.path().join("second-exec");

        std::fs::create_dir(&as_dir).unwrap();
        std::fs::write(&no_exec, b"not executable").unwrap();
        std::fs::set_permissions(&no_exec, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::write(&first_exec, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&first_exec, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(&second_exec, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&second_exec, std::fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(find_ffmpeg(&[missing.clone(), as_dir.clone(), no_exec.clone()]), None);
        assert_eq!(find_ffmpeg(&[missing, as_dir, no_exec, first_exec.clone(), second_exec]), Some(first_exec));
    }
}

#[cfg(test)]
#[path = "hevc_acceptance.rs"]
mod hevc_acceptance;
