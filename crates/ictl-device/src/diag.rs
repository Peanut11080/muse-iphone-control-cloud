//! Pure-diagnostic stage logging for the HID-open path.
//!
//! Each real await boundary inside `Tunnel::hid` gets a start line before
//! the await and an end line after it (outcome ok/err), or a cancel line
//! from `Drop` when an outer deadline abandons the future mid-stage. The
//! last start without an end — equivalently the single cancel line —
//! identifies the unfinished sub-stage. Logging only: no added waits,
//! retries, locks, or behaviour change; no addresses, credentials, or
//! frame data are recorded. `diag_id` correlates one open attempt; the
//! daemon's surrounding rebuild_stage/epoch lines give request context.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT_DIAG_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) fn next_diag_id() -> u64 {
    NEXT_DIAG_ID.fetch_add(1, Ordering::Relaxed)
}

#[cfg(test)]
pub(crate) type Sink = std::sync::Arc<std::sync::Mutex<Vec<String>>>;

pub(crate) struct Stage {
    diag_id: u64,
    stage: &'static str,
    budget: Option<Duration>,
    started: tokio::time::Instant,
    finished: bool,
    #[cfg(test)]
    sink: Option<Sink>,
}

impl Stage {
    pub(crate) fn start(diag_id: u64, stage: &'static str, budget: Option<Duration>) -> Self {
        let s = Self {
            diag_id,
            stage,
            budget,
            started: tokio::time::Instant::now(),
            finished: false,
            #[cfg(test)]
            sink: None,
        };
        s.emit(&format!(
            "align event=hid_open_stage_start diag_id={} stage={} budget_ms={}",
            s.diag_id,
            s.stage,
            budget.map_or(-1, |b| b.as_millis() as i64)
        ));
        s
    }

    #[cfg(test)]
    pub(crate) fn start_collecting(diag_id: u64, stage: &'static str, budget: Option<Duration>, sink: Sink) -> Self {
        let mut s = Self::start(diag_id, stage, budget);
        // Re-emit into the sink instead of relying on the log line above.
        s.sink = Some(sink);
        s.emit(&format!(
            "align event=hid_open_stage_start diag_id={} stage={} budget_ms={}",
            s.diag_id,
            s.stage,
            budget.map_or(-1, |b| b.as_millis() as i64)
        ));
        s
    }

    fn emit(&self, line: &str) {
        #[cfg(test)]
        if let Some(sink) = &self.sink {
            sink.lock().unwrap().push(line.to_string());
            return;
        }
        tracing::info!("{line}");
    }

    pub(crate) fn finish(mut self, ok: bool) {
        self.finished = true;
        let elapsed = self.started.elapsed();
        let remaining = self
            .budget
            .map_or(-1, |b| b.as_millis() as i64 - elapsed.as_millis() as i64);
        self.emit(&format!(
            "align event=hid_open_stage_end diag_id={} stage={} elapsed_ms={} remaining_budget_ms={} outcome={}",
            self.diag_id,
            self.stage,
            elapsed.as_millis(),
            remaining,
            if ok { "ok" } else { "err" }
        ));
    }
}

impl Drop for Stage {
    fn drop(&mut self) {
        if !self.finished {
            let elapsed = self.started.elapsed();
            let remaining = self
                .budget
                .map_or(-1, |b| b.as_millis() as i64 - elapsed.as_millis() as i64);
            self.emit(&format!(
                "align event=hid_open_stage_end diag_id={} stage={} elapsed_ms={} remaining_budget_ms={} outcome=cancel",
                self.diag_id,
                self.stage,
                elapsed.as_millis(),
                remaining
            ));
        }
    }
}


/// Process-wide monotonic origin so distinguish-stage start/end lines from
/// different callers/adapters can be ordered and windowed against each
/// other (`mono_ms`) without relying on wall-clock log timestamps.
fn mono_origin() -> std::time::Instant {
    static ORIGIN: OnceLock<std::time::Instant> = OnceLock::new();
    *ORIGIN.get_or_init(std::time::Instant::now)
}

fn mono_ms() -> u128 {
    mono_origin().elapsed().as_millis()
}

/// Pure-diagnostic stage guard for the double-silence distinguish
/// experiment: probe `connect_rsd`/`query` on the cached adapter and PNG
/// `png_target_display`/`kept_take_screenshot`/`new_connect_rsd`/
/// `take_screenshot` on the session adapter. Start line before the real
/// await, end line after it (ok/err), cancel line from `Drop` when an
/// outer limit abandons the future mid-stage. Logging only: no added
/// waits, retries, locks, network requests, or criteria changes; no
/// addresses, credentials, display ids, or frame data are recorded.
/// `cache_gen` is -1 where the stage has no cached-adapter generation.
pub(crate) struct DistinguishStage {
    seq: u64,
    caller: &'static str,
    stage: &'static str,
    adapter: &'static str,
    cache_gen: i64,
    attempt: u64,
    started: tokio::time::Instant,
    finished: bool,
    #[cfg(test)]
    sink: Option<Sink>,
}

impl DistinguishStage {
    pub(crate) fn start(
        caller: &'static str,
        stage: &'static str,
        adapter: &'static str,
        cache_gen: i64,
        attempt: u64,
    ) -> Self {
        let s = Self {
            seq: next_diag_id(),
            caller,
            stage,
            adapter,
            cache_gen,
            attempt,
            started: tokio::time::Instant::now(),
            finished: false,
            #[cfg(test)]
            sink: None,
        };
        s.emit_start();
        s
    }

    #[cfg(test)]
    pub(crate) fn start_collecting(
        caller: &'static str,
        stage: &'static str,
        adapter: &'static str,
        cache_gen: i64,
        attempt: u64,
        sink: Sink,
    ) -> Self {
        let mut s = Self::start(caller, stage, adapter, cache_gen, attempt);
        s.sink = Some(sink);
        s.emit_start();
        s
    }

    fn emit(&self, line: &str) {
        #[cfg(test)]
        if let Some(sink) = &self.sink {
            sink.lock().unwrap().push(line.to_string());
            return;
        }
        tracing::info!("{line}");
    }

    fn emit_start(&self) {
        self.emit(&format!(
            "align event=distinguish_stage_start seq={} caller={} stage={} adapter={} cache_gen={} attempt={} mono_ms={}",
            self.seq, self.caller, self.stage, self.adapter, self.cache_gen, self.attempt,
            mono_ms()
        ));
    }

    pub(crate) fn finish(mut self, ok: bool) {
        self.finished = true;
        self.emit(&format!(
            "align event=distinguish_stage_end seq={} caller={} stage={} adapter={} cache_gen={} attempt={} mono_ms={} elapsed_ms={} outcome={}",
            self.seq, self.caller, self.stage, self.adapter, self.cache_gen, self.attempt,
            mono_ms(), self.started.elapsed().as_millis(),
            if ok { "ok" } else { "err" }
        ));
    }
}

impl Drop for DistinguishStage {
    fn drop(&mut self) {
        if !self.finished {
            self.emit(&format!(
                "align event=distinguish_stage_end seq={} caller={} stage={} adapter={} cache_gen={} attempt={} mono_ms={} elapsed_ms={} outcome=cancel",
                self.seq, self.caller, self.stage, self.adapter, self.cache_gen, self.attempt,
                mono_ms(), self.started.elapsed().as_millis()
            ));
        }
    }
}

/// The stage names in open order, for tests that block each one in turn.
#[cfg(test)]
pub(crate) const OPEN_STAGES: &[&str] = &[
    "hid_target_display",
    "media_connect",
    "media_bind_udp_audio",
    "media_bind_udp_video",
    "media_start_audio",
    "media_start_video",
    "hid_client_sleep",
    "universalhid_connect",
    "indigo_connect",
    "surface_keys_ready",
];

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    /// Simulate the open sequence with the same Stage guard production
    /// uses, blocking forever at `block_at`, abandoned by an outer
    /// deadline (paused clock). The single cancel line must name the
    /// blocked stage; earlier stages end ok, later ones never start.
    #[tokio::test(start_paused = true)]
    async fn blocking_each_stage_identifies_it() {
        for (i, &block_at) in OPEN_STAGES.iter().enumerate() {
            let sink: Sink = Arc::new(Mutex::new(Vec::new()));
            let sink2 = sink.clone();
            let run = async move {
                for &name in OPEN_STAGES {
                    let stage = Stage::start_collecting(7, name, Some(Duration::from_secs(20)), sink2.clone());
                    if name == block_at {
                        tokio::time::sleep(Duration::from_secs(3600)).await;
                    }
                    stage.finish(true);
                }
            };
            let timed = tokio::time::timeout(Duration::from_secs(11), run).await;
            assert!(timed.is_err(), "{block_at}: outer deadline abandons the open");
            let lines = sink.lock().unwrap().clone();
            let starts: Vec<&str> = lines.iter().filter(|l| l.contains("stage_start")).map(|l| l.as_str()).collect();
            let ends: Vec<&str> = lines.iter().filter(|l| l.contains("stage_end")).map(|l| l.as_str()).collect();
            assert_eq!(starts.len(), i + 1, "{block_at}: later stages never start: {lines:?}");
            assert_eq!(ends.len(), i + 1, "{block_at}: {lines:?}");
            let cancels: Vec<&&str> = ends.iter().filter(|l| l.contains("outcome=cancel")).collect();
            assert_eq!(cancels.len(), 1, "{block_at}: exactly one cancel: {lines:?}");
            assert!(cancels[0].contains(&format!("stage={block_at} ")), "{block_at}: {lines:?}");
            assert!(
                ends[..i].iter().all(|l| l.contains("outcome=ok")),
                "{block_at}: earlier stages ok: {lines:?}"
            );
            // No start is left without its end/cancel pair.
            for s in &starts {
                let name = s.split("stage=").nth(1).unwrap().split(' ').next().unwrap();
                assert!(ends.iter().any(|e| e.contains(&format!("stage={name} "))), "{block_at}/{name}");
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn error_outcome_and_remaining_budget() {
        let sink: Sink = Arc::new(Mutex::new(Vec::new()));
        let stage = Stage::start_collecting(9, "media_connect", Some(Duration::from_secs(10)), sink.clone());
        tokio::time::sleep(Duration::from_secs(3)).await;
        stage.finish(false);
        let lines = sink.lock().unwrap().clone();
        assert_eq!(lines.len(), 2);
        assert!(lines[1].contains("outcome=err"), "{lines:?}");
        assert!(lines[1].contains("remaining_budget_ms=7000"), "{lines:?}");
        // Finished stages emit no cancel on drop.
        assert!(!lines.iter().any(|l| l.contains("cancel")));
    }

    /// Distinguish stages: a stage abandoned mid-await emits exactly one
    /// cancel naming caller/stage/adapter/cache_gen; finished stages emit
    /// ok/err and no cancel. Paused clock: elapsed is exact.
    #[tokio::test(start_paused = true)]
    async fn distinguish_stage_cancel_and_finish() {
        let sink: Sink = Arc::new(Mutex::new(Vec::new()));
        let sink2 = sink.clone();
        let run = async move {
            let connect = DistinguishStage::start_collecting(
                "probe_lock", "connect_rsd", "cached", 1, 1, sink2.clone());
            tokio::time::sleep(Duration::from_secs(3600)).await;
            connect.finish(true);
        };
        let timed = tokio::time::timeout(Duration::from_secs(5), run).await;
        assert!(timed.is_err());
        let lines = sink.lock().unwrap().clone();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[0].contains("distinguish_stage_start"), "{lines:?}");
        assert!(lines[0].contains("caller=probe_lock stage=connect_rsd adapter=cached cache_gen=1 attempt=1"), "{lines:?}");
        assert!(lines[1].contains("distinguish_stage_end"), "{lines:?}");
        assert!(lines[1].contains("outcome=cancel"), "{lines:?}");
        assert!(lines[1].contains("elapsed_ms=5000"), "{lines:?}");

        let sink: Sink = Arc::new(Mutex::new(Vec::new()));
        let stage = DistinguishStage::start_collecting(
            "screenshot_png", "kept_take_screenshot", "session", -1, 0, sink.clone());
        tokio::time::sleep(Duration::from_millis(250)).await;
        stage.finish(false);
        let lines = sink.lock().unwrap().clone();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(lines[1].contains("outcome=err"), "{lines:?}");
        assert!(lines[1].contains("elapsed_ms=250"), "{lines:?}");
        assert!(!lines.iter().any(|l| l.contains("cancel")), "{lines:?}");
    }
}
