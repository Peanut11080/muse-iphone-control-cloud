//! Independent acceptance probes for 97506a8. No live device, production
//! configuration, or network other than the intentionally silent loopback peer.
use super::*;
use crate::core::{HidState, RecoveryClaim, RecoveryOutcome, SessionRecovery};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::sync::Notify;

struct StageCapture {
    lines: Arc<Mutex<Vec<String>>>,
    handshake: Arc<Notify>,
}
struct Message(String);
impl tracing::field::Visit for Message {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.0 = value.to_owned();
        }
    }
}
impl tracing::Subscriber for StageCapture {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        *meta.level() <= tracing::Level::INFO
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        if message.0.contains("align event=") {
            if message.0.contains("rebuild_stage_start stage=handshake ") {
                self.handshake.notify_one();
            }
            self.lines.lock().unwrap().push(message.0);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// Exercise the actual HID open / RP tunnel / handshake path, not a
/// reimplemented timeout. A separate process gives the fixture its own
/// env vars; the only destination is a loopback listener that never responds.
/// Once the handshake is reached, advance Tokio's clock to the shared bound.
#[test]
fn stalled_rebuild_reports_stage_and_remaining_budget() {
    const CHILD: &str = "ICTL_TEST_ACCEPTANCE_STALL_CHILD";
    if std::env::var_os(CHILD).is_some() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let d = crate::core::tests::test_daemon("offline-stalled-rp");
            let mut g = d.inner.lock().await;
            let endpoint = ictl_device::Endpoint {
                udid: "ACCEPTANCE-MOCK".into(),
                device_id: 1,
                link: ictl_device::Link::Wifi,
                network_address: None,
            };
            g.conn.set_device_for_test(Some(ictl_device::Device::from_endpoint(&endpoint)));
            g.conn.info = Some(ictl_device::DeviceInfo {
                product_version: "27.3".into(),
                ..Default::default()
            });
            let lines = Arc::new(Mutex::new(Vec::new()));
            let handshake = Arc::new(Notify::new());
            let _trace = tracing::subscriber::set_default(StageCapture {
                lines: lines.clone(),
                handshake: handshake.clone(),
            });
            let sends = Arc::new(AtomicUsize::new(0));
            let count = sends.clone();
            let budget = TAP_PRESEND_DEADLINE - PROBE_GRACE;
            assert_eq!(budget, Duration::from_millis(10500));
            let start = tokio::time::Instant::now();
            let deadline = Instant::now() + budget;
            let result = {
                let action = d.hid_do_by(&mut g, Some(deadline), move |_hid| {
                    count.fetch_add(1, Ordering::SeqCst);
                    Box::pin(async { Ok(()) })
                });
                tokio::pin!(action);
                tokio::select! {
                    v = &mut action => panic!("ended before mock handshake stalled: {v:?}"),
                    _ = handshake.notified() => {},
                    _ = tokio::time::sleep(Duration::from_secs(3)) => panic!("loopback handshake not reached"),
                }
                tokio::time::pause();
                let left = (start + budget).saturating_duration_since(tokio::time::Instant::now());
                tokio::time::advance(left + Duration::from_millis(5)).await;
                tokio::time::timeout(Duration::from_millis(500), &mut action)
                    .await.expect("rebuild still running beyond its budget")
            };
            let elapsed = start.elapsed();
            let error = result.expect_err("stalled handshake must not send");
            assert_eq!(error.response().delivery(&crate::protocol::Request::Tap {
                x: 1., y: 1., count: 1
            }), Delivery::NotSent);
            assert_eq!(sends.load(Ordering::SeqCst), 0);
            assert!(g.session.tunnel.is_none());
            assert!(elapsed >= budget && elapsed <= budget + Duration::from_millis(100),
                "virtual elapsed was {elapsed:?}");
            let lines = lines.lock().unwrap();
            println!("virtual elapsed_ms={} sends={}", elapsed.as_millis(), sends.load(Ordering::SeqCst));
            for line in lines.iter() { println!("{line}"); }
            let last = lines.iter().rev().find(|s| s.contains("rebuild_stage_start")).expect("no stage start");
            assert!(last.contains("stage=handshake "), "wrong last unfinished stage: {last}");
            assert!(!lines.iter().any(|s| s.contains("rebuild_stage_end stage=handshake ")));
            assert!(lines.iter().any(|s| s.contains("remaining_ms=") || s.contains("remaining_budget_ms=") || s.contains("budget_left_ms=")),
                "deadline exits without logging remaining budget for the unfinished stage");
        });
        return;
    }

    let mock = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("loopback test peer");
    let temp = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tools::acceptance_tests::stalled_rebuild_reports_stage_and_remaining_budget", "--nocapture"])
        .env(CHILD, "1")
        .env(ictl_protocol::env::RP_ADDR, mock.local_addr().unwrap().to_string())
        .env(ictl_protocol::env::RP_PAIRING_FILE, temp.path().join("mock-pairing.plist"))
        .env(ictl_protocol::env::RP_LOG, "off")
        .output().expect("run isolated loopback child");
    println!("{}", String::from_utf8_lossy(&output.stdout));
    assert!(output.status.success(), "child failure:\n{}", String::from_utf8_lossy(&output.stderr));
}

/// Deterministic variant of the existing recovery waiter regression. This
/// covers the actual SessionRecovery state machine; the final send is a
/// counter, not a claim that two daemon device-lane requests run in parallel.
#[tokio::test(start_paused = true)]
async fn shared_recovery_expired_waiter_does_not_send_surviving_waiter_sends_once() {
    let recovery = Arc::new(SessionRecovery::default());
    let RecoveryClaim::Leader(epoch) = recovery.claim("MOCK", "leader") else { panic!("leader") };
    let RecoveryClaim::Wait(a_epoch, a_rx) = recovery.claim("MOCK", "tap_a") else { panic!("wait A") };
    let RecoveryClaim::Wait(b_epoch, b_rx) = recovery.claim("MOCK", "tap_b") else { panic!("wait B") };
    assert_eq!((a_epoch,b_epoch), (epoch,epoch));
    let sends_a = Arc::new(AtomicUsize::new(0));
    let sends_b = Arc::new(AtomicUsize::new(0));
    let wait = |rx, dur, sends: Arc<AtomicUsize>| async move {
        let result = SessionRecovery::wait_outcome(rx, dur).await;
        if matches!(result, Some(RecoveryOutcome::Succeeded)) {
            sends.fetch_add(1, Ordering::SeqCst);
        }
        result
    };
    let (a, b, _) = tokio::join!(
        wait(a_rx, Duration::from_millis(500), sends_a.clone()),
        wait(b_rx, Duration::from_secs(5), sends_b.clone()),
        async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert_eq!(sends_a.load(Ordering::SeqCst), 0);
            assert_eq!(sends_b.load(Ordering::SeqCst), 0);
            assert!(recovery.fault_open("MOCK"), "A's timeout must not cancel leader");
            recovery.finish(epoch, RecoveryOutcome::Succeeded);
        }
    );
    assert_eq!(a, None);
    assert_eq!(b, Some(RecoveryOutcome::Succeeded));
    tokio::time::advance(Duration::from_secs(30)).await;
    assert_eq!(sends_a.load(Ordering::SeqCst), 0);
    assert_eq!(sends_b.load(Ordering::SeqCst), 1);
    assert_eq!(recovery.rebuild_count(), 1);
    assert!(!recovery.fault_open("MOCK"));
}

/// Deliver the old receipt after the replacement is installed, and once
/// more after a current receipt. Neither may refresh the current TTL.
#[tokio::test(start_paused = true)]
async fn delayed_old_receipt_cannot_create_or_refresh_new_generation_evidence() {
    let hid = Arc::new(Mutex::new(HidState::default()));
    let old = hid.lock().unwrap().generation;
    assert!(hid.lock().unwrap().mark_healthy(old));
    let delayed = hid.clone();
    let late = async move {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let mut h = delayed.lock().unwrap();
        assert!(!h.mark_healthy(old));
        assert!(!session_confirmed_live(true, &h, Instant::now()));
    };
    let replace = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let mut h = hid.lock().unwrap();
        h.reset();
        assert_ne!(h.generation, old);
    };
    tokio::join!(late, replace);
    let mut h = hid.lock().unwrap();
    let current = h.generation;
    assert!(h.mark_healthy(current));
    let evidence = h.healthy;
    assert!(!h.mark_healthy(old));
    assert_eq!(h.healthy, evidence, "old ack must not extend the TTL");
    let (_, at) = evidence.unwrap();
    assert!(session_confirmed_live(true, &h, at + SESSION_EVIDENCE_TTL - Duration::from_millis(1)));
    assert!(!session_confirmed_live(true, &h, at + SESSION_EVIDENCE_TTL));
}

/// A completion that becomes ready exactly at the cutoff is not an
/// authorization to issue input. Keep B's longer wait independent.
#[tokio::test(start_paused = true)]
async fn recovery_completion_at_deadline_is_not_send_authority() {
    let recovery=SessionRecovery::default();
    let RecoveryClaim::Leader(epoch)=recovery.claim("MOCK","leader") else {panic!()};
    let RecoveryClaim::Wait(_,a)=recovery.claim("MOCK","A") else {panic!()};
    let RecoveryClaim::Wait(_,b)=recovery.claim("MOCK","B") else {panic!()};
    let bound=Duration::from_millis(10500);
    let a=SessionRecovery::wait_outcome(a,bound);
    let b=SessionRecovery::wait_outcome(b,bound+Duration::from_secs(1));
    tokio::pin!(a,b);
    // Manually poll both waits once, before advancing the shared clock.
    std::future::poll_fn(|cx| {
        use std::future::Future;
        assert!(a.as_mut().poll(cx).is_pending());
        assert!(b.as_mut().poll(cx).is_pending());
        std::task::Poll::Ready(())
    }).await;
    tokio::time::advance(bound).await;
    recovery.finish(epoch,RecoveryOutcome::Succeeded);
    let (a,b)=tokio::join!(a,b);
    println!("exact cutoff: A={a:?}, B={b:?}, rebuilds={}",recovery.rebuild_count());
    assert_eq!(a,None,"the ready inner result must not beat the deadline");
    assert_eq!(b,Some(RecoveryOutcome::Succeeded));
    assert_eq!(recovery.rebuild_count(),1);
}

#[test]
fn png_orientation_cannot_guess_portrait_or_cross_rotation_or_rebuild() {
    use Rotation::*;
    let fresh=|r|Some((Duration::ZERO,r));
    assert_eq!(orientation_from_shot(1290,2796,fresh(Portrait),Some(0),false),Ok(Portrait));
    assert_eq!(orientation_from_shot(1290,2796,fresh(UpsideDown),Some(180),false),Ok(UpsideDown));
    let cases=[
        ("unknown",None,Some(0),false),
        ("observed 180 flip",fresh(Portrait),Some(180),false),
        ("rebuilt",fresh(Portrait),Some(0),true),
        ("stale",Some((Duration::from_secs(31),UpsideDown)),Some(180),false),
        ("missing view",fresh(Portrait),None,false),
    ];
    let mut guessed=Vec::new();
    for (name,direction,display,rebuilt) in cases {
        let out=orientation_from_shot(1290,2796,direction,display,rebuilt);
        println!("orientation {name}: {out:?}");
        if out.is_ok(){guessed.push(name);}
    }
    assert!(guessed.is_empty(),"dimension-only direction guesses: {guessed:?}");
}

/// Real daemon capture timeout: a caller-truncated budget (150ms, far
/// below the 9s unresponsive cap) cancels the reply but keeps the
/// tunnel -- expiry is not evidence the session died. The kept tunnel
/// serves the next capture without a rebuild. Only the injected
/// screenshot reply is test-only, at the Tunnel service boundary.
#[tokio::test]
async fn png_silence_within_truncated_budget_cancels_reply_and_keeps_tunnel() {
    let d=crate::core::tests::test_daemon("round3-png-silent");
    let mut g=d.inner.lock().await;
    let ep=ictl_device::Endpoint {udid:"PNG-MOCK".into(),device_id:7,link:ictl_device::Link::Usb,network_address:None};
    g.conn.set_device_for_test(Some(ictl_device::Device::from_endpoint_at(&ep,ictl_device::UsbmuxdAddr::TcpSocket("127.0.0.1:9".parse().unwrap()))));
    let (mut t,_peer)=Tunnel::for_test_duplex();
    let (tx,rx)=tokio::sync::oneshot::channel();
    let calls=Arc::new(AtomicUsize::new(0));
    t.seed_png_for_test(rx,calls.clone(),Duration::from_secs(3));
    g.session.tunnel=Some(t);
    g.session.hid.marker=crate::hidmark::mark(&d.cfg.hid_marker_dir(),"PNG-MOCK");
    let old_gen=g.session.hid.generation;
    let rebuilds_before=d.recovery.rebuild_count();
    let start=Instant::now();
    let result=d.hid_screenshot_by(&mut g,start+Duration::from_millis(150)).await;
    let elapsed=start.elapsed();
    println!("silent PNG truncated: elapsed_ms={} calls={} result={:?} tunnel_kept={} orphan={} fault_open={}",elapsed.as_millis(),calls.load(Ordering::SeqCst),result.is_err(),g.session.tunnel.is_some(),g.session.hid_lost_here.contains("PNG-MOCK"),d.recovery.fault_open("PNG-MOCK"));
    assert!(result.is_err());
    assert_eq!(calls.load(Ordering::SeqCst),1);
    assert!(elapsed <Duration::from_millis(350),"deadline response bound exceeded: {elapsed:?}");
    assert!(g.session.tunnel.is_some(),"truncated PNG timeout must keep the tunnel");
    assert_eq!(g.session.hid.generation,old_gen);
    assert!(!g.session.hid_lost_here.contains("PNG-MOCK"),"nothing was torn down, no orphan");
    assert!(!d.recovery.fault_open("PNG-MOCK"),"deadline expiry is not a session fault");
    assert!(tx.send(Ok(vec![1,2,3])).is_err(),"late capture accepted after cancellation");
    // The same kept tunnel serves the next capture; no rebuild claimed.
    let (tx,rx)=tokio::sync::oneshot::channel();
    let next_calls=Arc::new(AtomicUsize::new(0));
    g.session.tunnel.as_mut().unwrap().seed_png_for_test(rx,next_calls.clone(),Duration::ZERO);
    tx.send(Ok(vec![4,5,6])).unwrap();
    let next=Instant::now();
    let png=d.hid_screenshot_by(&mut g,next+Duration::from_millis(300)).await.unwrap();
    println!("kept-tunnel capture: elapsed_ms={} calls={} bytes={png:?} rebuilds {}->{}",next.elapsed().as_millis(),next_calls.load(Ordering::SeqCst),rebuilds_before,d.recovery.rebuild_count());
    assert_eq!(png,vec![4,5,6]);
    assert_eq!(next_calls.load(Ordering::SeqCst),1);
    assert_eq!(d.recovery.rebuild_count(),rebuilds_before,"kept tunnel must not rebuild");
}

/// Decoupling: PNG capture needs only the tunnel, not an open HID
/// session. With no HID/feed at all, a seeded PNG reply succeeds with
/// zero recovery rebuilds and no generation change -- HID silence or
/// a slow surface listing cannot block the screenshot path.
#[tokio::test]
async fn png_capture_without_hid_session_succeeds_without_rebuild() {
    let d=crate::core::tests::test_daemon("png-no-hid");
    let mut g=d.inner.lock().await;
    let ep=ictl_device::Endpoint {udid:"PNG-MOCK".into(),device_id:7,link:ictl_device::Link::Usb,network_address:None};
    g.conn.set_device_for_test(Some(ictl_device::Device::from_endpoint_at(&ep,ictl_device::UsbmuxdAddr::TcpSocket("127.0.0.1:9".parse().unwrap()))));
    let (mut t,_peer)=Tunnel::for_test_duplex();
    assert!(!t.hid_open(), "precondition: no HID session");
    let (tx,rx)=tokio::sync::oneshot::channel();
    let calls=Arc::new(AtomicUsize::new(0));
    t.seed_png_for_test(rx,calls.clone(),Duration::ZERO);
    tx.send(Ok(vec![7,8,9])).unwrap();
    g.session.tunnel=Some(t);
    let gen_before=g.session.hid.generation;
    let rebuilds=d.recovery.rebuild_count();
    let png=d.hid_screenshot_by(&mut g,Instant::now()+Duration::from_millis(500)).await.unwrap();
    assert_eq!(png,vec![7,8,9]);
    assert_eq!(calls.load(Ordering::SeqCst),1);
    assert_eq!(d.recovery.rebuild_count(),rebuilds,"PNG-only capture must not claim HID recovery");
    assert_eq!(g.session.hid.generation,gen_before);
    assert!(!g.session.tunnel.as_ref().unwrap().hid_open(),"capture must not open HID");
}

#[tokio::test]
async fn png_disconnect_does_not_retry_beyond_remaining_budget() {
    let d=crate::core::tests::test_daemon("round3-png-disconnected");
    let mut g=d.inner.lock().await;
    let ep=ictl_device::Endpoint {udid:"PNG-MOCK".into(),device_id:7,link:ictl_device::Link::Usb,network_address:None};
    g.conn.set_device_for_test(Some(ictl_device::Device::from_endpoint_at(&ep,ictl_device::UsbmuxdAddr::TcpSocket("127.0.0.1:9".parse().unwrap()))));
    let (mut t,_peer)=Tunnel::for_test_duplex();
    let (tx,rx)=tokio::sync::oneshot::channel();
    let calls=Arc::new(AtomicUsize::new(0));
    t.seed_png_for_test(rx,calls.clone(),Duration::from_secs(3));
    drop(tx);
    g.session.tunnel=Some(t);
    let before=d.recovery.rebuild_count();
    let start=Instant::now();
    let outcome=d.hid_screenshot_by(&mut g,start+Duration::from_millis(120)).await;
    println!("disconnected PNG: elapsed_ms={} calls={} rebuilds={}",start.elapsed().as_millis(),calls.load(Ordering::SeqCst),d.recovery.rebuild_count()-before);
    assert!(outcome.is_err());
    assert_eq!(calls.load(Ordering::SeqCst),1);
    assert!(start.elapsed()<Duration::from_millis(320));
    assert!(g.session.tunnel.is_none());
    assert_eq!(d.recovery.rebuild_count(),before,"no budget for second rebuild");
    let crate::core::RecoveryClaim::Leader(epoch)=d.recovery.claim("PNG-MOCK","next_tap") else {panic!("old PNG still owns recovery")};
    d.recovery.finish(epoch,crate::core::RecoveryOutcome::Succeeded);
}

// ---- Orientation TOCTOU: direction verified, then `hid_by` rebuilds the
// session (generation bump) and/or refreshes the display (view cleared)
// before the send closure runs. The verified rotation must not be sent
// under evidence that changed after verification. Injection is through
// the real `hid_do_rotated_checked` -> `hid_touch_rotation_by` (SpringBoard
// hook) -> `hid_do_checked` -> `hid_by` -> `refresh_active_display` path;
// only the phone-side HID session is seeded (`HidSession::for_test`).

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ToctouCase {
    /// Nothing changes inside `hid_by`: must still send once.
    Control,
    /// HID closed at verification, opened inside `hid_by` with no
    /// generation/display change (cold tap): must still send once.
    ColdOpen,
    /// Display size/view changes inside `hid_by`, generation unchanged.
    DisplayOnly,
    /// Stale-display HID closed (generation bump) and reopened inside
    /// `hid_by`, published view unchanged.
    GenerationOnly,
    /// Both generation and display view change inside `hid_by`.
    GenerationAndDisplay,
}

struct ToctouOutcome {
    sends: usize,
    rotations: Vec<Rotation>,
    result: crate::error::Result<()>,
    generation_before: u64,
    generation_after: u64,
    view_before: Option<String>,
    view_after: Option<String>,
}

async fn run_toctou_case(case: ToctouCase) -> ToctouOutcome {
    use ictl_device::display::DeviceDisplay;
    let cover = ScreenSize { width: 466.0, height: 678.0 };
    let inner = ScreenSize { width: 669.0, height: 951.0 };
    let (inner_active, persisted, view_size, open_display, next_display) = match case {
        ToctouCase::Control => (false, cover, cover, Some(1), None),
        ToctouCase::ColdOpen => (false, cover, cover, None, Some(1)),
        ToctouCase::DisplayOnly => (true, cover, cover, Some(2), None),
        ToctouCase::GenerationOnly => (true, inner, inner, Some(1), Some(2)),
        ToctouCase::GenerationAndDisplay => (true, cover, cover, Some(1), Some(2)),
    };
    let duo = vec![
        DeviceDisplay {
            id: 1, unique_id: "987-654-321".into(), active: !inner_active, primary: true,
            name: Some("Cover".into()), integrated: Some(true), points: Some(cover),
        },
        DeviceDisplay {
            id: 2, unique_id: "123-456-789".into(), active: inner_active, primary: false,
            name: Some("Inner".into()), integrated: Some(true), points: Some(inner),
        },
    ];
    let d = crate::core::tests::test_daemon("toctou-orientation");
    *d.test_interface_rotation.lock().unwrap() = Some(Arc::new(|| Some(Rotation::Portrait)));
    let ep = ictl_device::Endpoint {
        udid: "TOCTOU-MOCK".into(), device_id: 11, link: ictl_device::Link::Usb, network_address: None,
    };
    let (mut tunnel, _tunnel_peer) = Tunnel::for_test_duplex();
    tunnel.seed_displays_for_test(&duo);
    let mut peers = Vec::new();
    if let Some(display_id) = open_display {
        let (hid, touch_peer, indigo_peer) = HidSession::for_test(persisted, display_id).await;
        peers.push(touch_peer);
        peers.push(indigo_peer);
        tunnel.seed_hid_for_test(hid);
    }
    if let Some(display_id) = next_display {
        let (hid, touch_peer, indigo_peer) = HidSession::for_test(persisted, display_id).await;
        peers.push(touch_peer);
        peers.push(indigo_peer);
        tunnel.seed_next_hid_for_test(hid);
    }
    let mut g = d.inner.lock().await;
    g.conn.set_device_for_test(Some(ictl_device::Device::from_endpoint(&ep)));
    g.conn.info = Some(ictl_device::DeviceInfo {
        udid: ep.udid.clone(), name: "Foldable".into(),
        product_type: "iPhone19,4".into(), product_version: "27.3".into(),
    });
    g.conn.state = crate::machine::DeviceState::Ready;
    g.cache.unlocked_at = Some(Instant::now());
    g.session.tunnel = Some(tunnel);
    g.persisted.record_screen(&ep.udid, persisted);
    assert!(d.update_display(&mut g, Some((view_size, Rotation::Portrait))).await);
    let view_before = g.dev.display.as_ref().map(|v| v.id.clone());
    let generation_before = g.session.hid.generation;
    // Fresh communication evidence: an open seeded session is confirmed
    // live, so `hid_by` does not take the stale-session rebuild path.
    assert!(g.session.hid.mark_healthy(generation_before));

    let sends = Arc::new(AtomicUsize::new(0));
    let rotations = Arc::new(Mutex::new(Vec::new()));
    let (count, seen) = (sends.clone(), rotations.clone());
    let result = d
        .hid_do_rotated_checked(
            &mut g,
            None,
            Some(Instant::now() + TAP_PRESEND_DEADLINE),
            false,
            || true,
            move |h| {
                count.fetch_add(1, Ordering::SeqCst);
                seen.lock().unwrap().push(h.rotation);
                Box::pin(async { Ok(()) })
            },
        )
        .await;
    let outcome = ToctouOutcome {
        sends: sends.load(Ordering::SeqCst),
        rotations: rotations.lock().unwrap().clone(),
        result,
        generation_before,
        generation_after: g.session.hid.generation,
        view_before,
        view_after: g.dev.display.as_ref().map(|v| v.id.clone()),
    };
    println!(
        "toctou {case:?}: sends={} rotations={:?} ok={} generation {}->{} view {:?}->{:?}",
        outcome.sends, outcome.rotations, outcome.result.is_ok(),
        outcome.generation_before, outcome.generation_after,
        outcome.view_before, outcome.view_after,
    );
    drop(peers);
    outcome
}

fn assert_toctou_refused(case: ToctouCase, outcome: ToctouOutcome) {
    assert_eq!(
        outcome.sends, 0,
        "{case:?}: rotation verified under old evidence was sent after it changed inside hid_by"
    );
    let err = outcome.result.expect_err("changed evidence must refuse, not send");
    assert_eq!(
        err.response().delivery(&crate::protocol::Request::Tap { x: 1., y: 1., count: 1 }),
        Delivery::NotSent,
        "{case:?}: refusal must be NotSent (no retry/re-tap by caller)"
    );
}

#[tokio::test]
async fn toctou_unchanged_evidence_still_sends_once() {
    let outcome = run_toctou_case(ToctouCase::Control).await;
    assert_eq!(outcome.generation_before, outcome.generation_after);
    assert_eq!(outcome.view_before, outcome.view_after);
    assert!(outcome.result.is_ok(), "control must send: {:?}", outcome.result.err());
    assert_eq!(outcome.sends, 1);
    assert_eq!(outcome.rotations, vec![Rotation::Portrait]);
}

#[tokio::test]
async fn toctou_cold_open_inside_hid_by_still_sends_once() {
    let outcome = run_toctou_case(ToctouCase::ColdOpen).await;
    assert_eq!(outcome.generation_before, outcome.generation_after);
    assert_eq!(outcome.view_before, outcome.view_after);
    assert!(outcome.result.is_ok(), "cold open must send: {:?}", outcome.result.err());
    assert_eq!(outcome.sends, 1);
}

#[tokio::test]
async fn toctou_display_change_inside_hid_by_must_not_send() {
    let outcome = run_toctou_case(ToctouCase::DisplayOnly).await;
    assert_eq!(outcome.generation_before, outcome.generation_after, "display-only case must not bump generation");
    assert_ne!(outcome.view_before, outcome.view_after, "display view must actually change inside hid_by");
    assert_toctou_refused(ToctouCase::DisplayOnly, outcome);
}

#[tokio::test]
async fn toctou_generation_change_inside_hid_by_must_not_send() {
    let outcome = run_toctou_case(ToctouCase::GenerationOnly).await;
    assert_ne!(outcome.generation_before, outcome.generation_after, "generation must actually change inside hid_by");
    assert_eq!(outcome.view_before, outcome.view_after, "generation-only case must keep the view");
    assert_toctou_refused(ToctouCase::GenerationOnly, outcome);
}

#[tokio::test]
async fn toctou_generation_and_display_change_inside_hid_by_must_not_send() {
    let outcome = run_toctou_case(ToctouCase::GenerationAndDisplay).await;
    assert_ne!(outcome.generation_before, outcome.generation_after);
    assert_ne!(outcome.view_before, outcome.view_after);
    assert_toctou_refused(ToctouCase::GenerationAndDisplay, outcome);
}

// ---- Idle-first serial path (phase1 2026-12-27): the probe/recovery
// serially spent 8285ms of the 11s tap budget (500ms grace + 7784ms
// successful epoch-3 recovery), rotation stayed unknown, and the
// orientation PNG only had the remaining ~2715ms -- far below the 9s
// unresponsive cap and inside the normal 2.5-7.7s PNG range. That
// truncated timeout is caller-deadline expiry, not evidence the just
// rebuilt session died: it must not drop the tunnel (which forced the
// redundant epoch-4 rebuild on the next request), must not mark a
// fault, and must still send nothing. A full 9s of PNG silence is
// evidence and still drops the tunnel.

#[tokio::test(start_paused = true)]
async fn idle_serial_orientation_png_deadline_keeps_session_and_does_not_send() {
    let d = crate::core::tests::test_daemon("idle-serial-orientation");
    let ep = ictl_device::Endpoint {
        udid: "IDLE-SERIAL-MOCK".into(), device_id: 13, link: ictl_device::Link::Usb, network_address: None,
    };
    let screen = ScreenSize { width: 430.0, height: 932.0 };
    let (mut tunnel, _tunnel_peer) = Tunnel::for_test_duplex();
    let (hid, _touch_peer, _indigo_peer) = HidSession::for_test(screen, 1).await;
    tunnel.seed_hid_for_test(hid);
    let (_png_tx, png_rx) = tokio::sync::oneshot::channel();
    let png_calls = Arc::new(AtomicUsize::new(0));
    tunnel.seed_png_for_test(png_rx, png_calls.clone(), Duration::from_secs(3));
    let mut g = d.inner.lock().await;
    g.conn.set_device_for_test(Some(ictl_device::Device::from_endpoint(&ep)));
    g.conn.info = Some(ictl_device::DeviceInfo {
        udid: ep.udid.clone(), name: "Mock".into(),
        product_type: "iPhone16,1".into(), product_version: "27.3".into(),
    });
    g.conn.state = crate::machine::DeviceState::Ready;
    g.cache.unlocked_at = Some(Instant::now());
    g.session.tunnel = Some(tunnel);
    g.session.hid.marker = crate::hidmark::mark(&d.cfg.hid_marker_dir(), "IDLE-SERIAL-MOCK");
    g.persisted.record_screen(&ep.udid, screen);
    assert!(d.update_display(&mut g, Some((screen, Rotation::Portrait))).await);
    // Just-rebuilt session: fresh healthy evidence, but no confirmed
    // exact direction for this generation and no latest frame, exactly
    // the phase1 orientation entry state (already_probed, unknown).
    let generation_before = g.session.hid.generation;
    assert!(g.session.hid.mark_healthy(generation_before));
    assert!(g.dev.confirmed_rotation().is_none());
    assert!(g.session.hid.latest_frame.is_none());
    let rebuilds_before = d.recovery.rebuild_count();

    // Remaining budget after probe+recovery: 11000 - 8285 = 2715ms.
    let remaining = TAP_PRESEND_DEADLINE - Duration::from_millis(8285);
    assert_eq!(remaining, Duration::from_millis(2715));
    assert!(remaining < PNG_FETCH_TIMEOUT);
    let sends = Arc::new(AtomicUsize::new(0));
    let count = sends.clone();
    let result = {
        let action = d.hid_do_rotated_checked(
            &mut g,
            None,
            Some(Instant::now() + remaining),
            true,
            || true,
            move |_h| {
                count.fetch_add(1, Ordering::SeqCst);
                Box::pin(async { Ok(()) })
            },
        );
        tokio::pin!(action);
        std::future::poll_fn(|cx| {
            use std::future::Future;
            assert!(action.as_mut().poll(cx).is_pending(), "silent PNG must still be waiting");
            std::task::Poll::Ready(())
        }).await;
        assert_eq!(png_calls.load(Ordering::SeqCst), 1, "orientation must reach the PNG check");
        tokio::time::advance(remaining + Duration::from_millis(5)).await;
        action.await
    };
    let err = result.expect_err("unknown direction must not send");
    let err_text = err.to_string();
    let delivery = err.response().delivery(&crate::protocol::Request::Tap { x: 58., y: 656., count: 1 });
    println!(
        "idle-serial: budget_ms={} png_calls={} sends={} delivery={delivery:?} tunnel_kept={} hid_open={} generation {}->{} rebuilds {}->{} fault_open={} orphan={} err={err_text}",
        remaining.as_millis(),
        png_calls.load(Ordering::SeqCst),
        sends.load(Ordering::SeqCst),
        g.session.tunnel.is_some(),
        g.session.tunnel.as_ref().is_some_and(Tunnel::hid_open),
        generation_before, g.session.hid.generation,
        rebuilds_before, d.recovery.rebuild_count(),
        d.recovery.fault_open(&ep.udid),
        g.session.hid_lost_here.contains(&ep.udid),
    );
    assert_eq!(sends.load(Ordering::SeqCst), 0);
    assert_eq!(delivery, Delivery::NotSent);
    assert!(g.session.tunnel.is_some(), "caller-deadline PNG timeout dropped the just-rebuilt tunnel");
    assert!(!g.session.tunnel.as_ref().unwrap().is_closed());
    assert!(g.session.tunnel.as_ref().unwrap().hid_open(), "HID session must survive with the tunnel");
    assert_eq!(g.session.hid.generation, generation_before);
    assert!(!d.recovery.fault_open(&ep.udid), "deadline expiry must not mark a session fault");
    assert!(!g.session.hid_lost_here.contains(&ep.udid), "no orphan when nothing was torn down");
    // Next request (phase1: list_elements) reuses the session: no
    // epoch-4-style rebuild is claimed.
    let device = g.conn.device().cloned().unwrap();
    d.ensure_tunnel(&mut g, &device).await.expect("next request reuses kept tunnel");
    println!("idle-serial next-request: rebuilds {}->{}", rebuilds_before, d.recovery.rebuild_count());
    assert_eq!(d.recovery.rebuild_count(), rebuilds_before, "next request must not rebuild");
}

// Real time for this one: the retry gate reads the std deadline, so a
// paused Tokio clock would leave 13s of std budget after a virtual 9s
// and charge a retry that real time would not fit.
#[tokio::test]
async fn png_full_unresponsive_window_still_drops_tunnel() {
    let d = crate::core::tests::test_daemon("idle-serial-png-full-window");
    let mut g = d.inner.lock().await;
    let ep = ictl_device::Endpoint { udid: "PNG-FULL-MOCK".into(), device_id: 7, link: ictl_device::Link::Usb, network_address: None };
    g.conn.set_device_for_test(Some(ictl_device::Device::from_endpoint_at(&ep, ictl_device::UsbmuxdAddr::TcpSocket("127.0.0.1:9".parse().unwrap()))));
    let (mut t, _peer) = Tunnel::for_test_duplex();
    let (_tx, rx) = tokio::sync::oneshot::channel();
    let calls = Arc::new(AtomicUsize::new(0));
    t.seed_png_for_test(rx, calls.clone(), Duration::ZERO);
    g.session.tunnel = Some(t);
    g.session.hid.marker = crate::hidmark::mark(&d.cfg.hid_marker_dir(), "PNG-FULL-MOCK");
    let generation_before = g.session.hid.generation;
    // Full screenshot deadline: the PNG attempt gets the whole 9s
    // unresponsive cap, not a caller-truncated budget.
    let started = Instant::now();
    let result = d.hid_screenshot_by(&mut g, started + SCREENSHOT_DEADLINE).await;
    println!(
        "png-full-window: budget_ms={} elapsed_ms={} calls={} err={:?} tunnel_kept={} generation {}->{} orphan={}",
        PNG_FETCH_TIMEOUT.as_millis(), started.elapsed().as_millis(), calls.load(Ordering::SeqCst),
        result.as_ref().err().map(|e| e.to_string()),
        g.session.tunnel.is_some(), generation_before, g.session.hid.generation,
        g.session.hid_lost_here.contains("PNG-FULL-MOCK"),
    );
    assert!(result.is_err());
    assert_eq!(calls.load(Ordering::SeqCst), 1, "no retry fits after the full window");
    assert!(g.session.tunnel.is_none(), "9s of PNG silence must still drop the tunnel");
    assert_ne!(g.session.hid.generation, generation_before);
}

#[tokio::test]
async fn orientation_png_dimensions_alone_still_do_not_send() {
    // A returned portrait PNG proves only the orientation class. With
    // no confirmed exact direction in this session, the tap is refused
    // (NotSent, zero sends) rather than guessing Portrait vs UpsideDown.
    let d = crate::core::tests::test_daemon("idle-serial-unknown-direction");
    let ep = ictl_device::Endpoint {
        udid: "UNKNOWN-DIR-MOCK".into(), device_id: 13, link: ictl_device::Link::Usb, network_address: None,
    };
    let screen = ScreenSize { width: 430.0, height: 932.0 };
    let (mut tunnel, _tunnel_peer) = Tunnel::for_test_duplex();
    let (png_tx, png_rx) = tokio::sync::oneshot::channel();
    let png_calls = Arc::new(AtomicUsize::new(0));
    tunnel.seed_png_for_test(png_rx, png_calls.clone(), Duration::ZERO);
    png_tx.send(Ok(ictl_imaging::solid_png_for_test(430, 932, [0, 0, 0, 255]))).unwrap();
    let mut g = d.inner.lock().await;
    g.conn.set_device_for_test(Some(ictl_device::Device::from_endpoint(&ep)));
    g.conn.info = Some(ictl_device::DeviceInfo {
        udid: ep.udid.clone(), name: "Mock".into(),
        product_type: "iPhone16,1".into(), product_version: "27.3".into(),
    });
    g.conn.state = crate::machine::DeviceState::Ready;
    g.cache.unlocked_at = Some(Instant::now());
    g.session.tunnel = Some(tunnel);
    g.persisted.record_screen(&ep.udid, screen);
    assert!(d.update_display(&mut g, Some((screen, Rotation::Portrait))).await);
    assert!(g.dev.confirmed_rotation().is_none());
    let sends = Arc::new(AtomicUsize::new(0));
    let count = sends.clone();
    let result = d.hid_do_rotated_checked(
        &mut g,
        None,
        Some(Instant::now() + TAP_PRESEND_DEADLINE),
        true,
        || true,
        move |_h| {
            count.fetch_add(1, Ordering::SeqCst);
            Box::pin(async { Ok(()) })
        },
    ).await;
    let err = result.expect_err("dimensions alone must not authorize a send");
    println!(
        "unknown-direction: png_calls={} sends={} tunnel_kept={} err={err}",
        png_calls.load(Ordering::SeqCst), sends.load(Ordering::SeqCst), g.session.tunnel.is_some(),
    );
    assert_eq!(png_calls.load(Ordering::SeqCst), 1);
    assert_eq!(sends.load(Ordering::SeqCst), 0);
    assert_eq!(
        err.response().delivery(&crate::protocol::Request::Tap { x: 58., y: 656., count: 1 }),
        Delivery::NotSent,
    );
    assert!(g.session.tunnel.is_some());
}

/// Entry-level decoupling control: with latest-frame enabled but no
/// HEVC feed and no open HID session, the public `screenshot()` entry
/// must go straight to PNG. Pre-decoupling it restarted HID just to
/// obtain a feed; that rebuild (slow, timed out, or failed) recorded
/// a recovery epoch and the PNG fallback then reported AlreadyFailed
/// / zero budget without ever capturing, even though a PNG reply was
/// ready on the existing tunnel. Here the mock HID open fails fast
/// (no displayservice on the duplex peer), reproducing the recorded-
/// failure half of that coupling; the silent loopback endpoint also
/// proves no rebuild connection is attempted. Post-decoupling the
/// seeded PNG reply must return promptly, with zero recovery
/// rebuilds, no generation change, and HID still closed.
#[test]
fn screenshot_entry_png_not_blocked_by_hid_rebuild() {
    const CHILD: &str = "ICTL_TEST_SCREENSHOT_DECOUPLE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let d = crate::core::tests::test_daemon("screenshot-decouple-entry");
            let mut g = d.inner.lock().await;
            let ep = ictl_device::Endpoint { udid: "DECOUPLE-MOCK".into(), device_id: 7, link: ictl_device::Link::Usb, network_address: None };
            g.conn.set_device_for_test(Some(ictl_device::Device::from_endpoint_at(&ep, ictl_device::UsbmuxdAddr::TcpSocket(addr))));
            g.conn.info = Some(ictl_device::DeviceInfo { product_version: "27.3".into(), ..Default::default() });
            g.persisted.record_screen("DECOUPLE-MOCK", ictl_device::ScreenSize { width: 160.0, height: 284.0 });
            let (mut tunnel, _peer) = Tunnel::for_test_duplex();
            assert!(!tunnel.hid_open(), "precondition: no HID session/feed");
            let (reply, rx) = tokio::sync::oneshot::channel();
            let png_calls = Arc::new(AtomicUsize::new(0));
            tunnel.seed_png_for_test(rx, png_calls.clone(), Duration::ZERO);
            reply.send(Ok(ictl_imaging::solid_png_for_test(160, 284, [255, 255, 255, 255]))).unwrap();
            g.session.tunnel = Some(tunnel);
            assert!(g.session.hid.latest_frame.is_none(), "precondition: no HEVC feed");
            g.cache.unlocked_at = Some(Instant::now());
            let gen_before = g.session.hid.generation;
            let rebuilds = d.recovery.rebuild_count();
            let started = Instant::now();
            let response = d.screenshot(&mut g, None, Duration::ZERO).await
                .expect("PNG screenshot must not be blocked by HID rebuild");
            let elapsed = started.elapsed();
            let crate::protocol::Response::Image { caption, .. } = response else { panic!("expected image") };
            println!("screenshot-entry decouple: elapsed_ms={} png_calls={} rebuilds={} caption={caption}",
                elapsed.as_millis(), png_calls.load(Ordering::SeqCst), d.recovery.rebuild_count());
            assert!(elapsed < Duration::from_secs(5), "screenshot took {elapsed:?}; HID rebuild leaked into PNG path");
            assert_eq!(png_calls.load(Ordering::SeqCst), 1);
            assert!(!caption.contains("latest frame"), "{caption}");
            assert_eq!(d.recovery.rebuild_count(), rebuilds, "screenshot must not claim HID recovery");
            assert_eq!(g.session.hid.generation, gen_before);
            assert!(!g.session.tunnel.as_ref().unwrap().hid_open(), "screenshot must not open HID");
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err(), "screenshot must not even connect for an HID rebuild");
        });
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "tools::acceptance_tests::screenshot_entry_png_not_blocked_by_hid_rebuild", "--nocapture"])
        .env(CHILD, "1").env(ictl_protocol::env::LATEST_FRAME, "1")
        .output().unwrap();
    println!("{}", String::from_utf8_lossy(&output.stdout));
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
}

/// Zero-duration timeout still polls a ready future. Expired screenshot
/// must not enter capture or cached-image paths even with instant unlock.
#[tokio::test]
async fn audit_expired_screenshot_does_not_return_ready_preview() {
    let d = crate::core::tests::test_daemon("expired-preview");
    let png = ictl_imaging::solid_png_for_test(40, 80, [30, 120, 210, 255]);
    let (decoded, thumb) = imaging::decode_with_thumb(&png).unwrap();
    let mut g = d.inner.lock().await;
    g.persisted = serde_json::from_str(r#"{"screen":{"width":40.0,"height":80.0}}"#).unwrap();
    g.cache.screenshot = Some(crate::core::CachedShot {
        at: Instant::now(), img: Arc::new(decoded), thumb, png_len: png.len(), via: "CoreDevice",
    });
    g.cache.unlocked_at = Some(Instant::now());
    let queued_at = Instant::now() - SCREENSHOT_DEADLINE - Duration::from_millis(10);
    let result = d.screenshot_queued(&mut g, Some((0., 0., 20., 40.)), Duration::from_secs(2), queued_at).await;
    let image = matches!(result, Ok(Response::Image { .. }));
    println!("remaining_ms=0 ready_preview_returned={image}");
    assert!(!image, "an expired screenshot returned a cached image");
}
