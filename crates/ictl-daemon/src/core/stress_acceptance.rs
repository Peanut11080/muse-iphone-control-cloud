//! Independent integration/fault tests using a loopback-only simulated
//! usbmuxd + WDA peer. No real USB device, pairing, or network service.
use super::*;
use crate::protocol::{Delivery, Request, Response};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, oneshot};

#[derive(Default)]
struct PeerState {
    connections: AtomicUsize,
    active: AtomicUsize,
    session_count: AtomicUsize,
    get_settings: AtomicUsize,
    set_settings: AtomicUsize,
    session_seen: Notify,
    distinct_session_ids: AtomicBool,
    stalled_session_reply_attempted: Notify,
    action_paths: std::sync::Mutex<Vec<String>>,
    lockdown_queries: AtomicUsize,
    release_session: Notify,
    stall_session: AtomicBool,
    lose_next_ack: AtomicBool,
    arm_stall_connect_after_settings: AtomicBool,
    stall_next_connect: AtomicBool,
    connect_seen: Notify,
    release_connect: Notify,
    actions: std::sync::Mutex<Vec<f64>>,
}

struct TestPeer {
    addr: std::net::SocketAddr,
    state: Arc<PeerState>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for TestPeer {
    fn drop(&mut self) { self.task.abort(); }
}
impl TestPeer {
    async fn new(stall: bool) -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(PeerState::default());
        state.stall_session.store(stall, Ordering::SeqCst);
        let s = state.clone();
        let task = tokio::spawn(async move {
            let mut peers = tokio::task::JoinSet::new();
            loop {
                tokio::select! {
                    r = listener.accept() => {
                        let (stream, _) = r.unwrap();
                        assert!(stream.peer_addr().unwrap().ip().is_loopback());
                        s.connections.fetch_add(1, Ordering::SeqCst);
                        let s = s.clone();
                        peers.spawn(async move { serve(stream, s).await; });
                    },
                    Some(r) = peers.join_next(), if !peers.is_empty() => { r.expect("mock peer task"); }
                }
            }
        });
        Self { addr, state, task }
    }

    async fn daemon(&self) -> tests::TestDaemon {
        let d = tests::test_daemon("offline-wda-integration");
        let ep = ictl_device::Endpoint {
            udid: "OFFLINE-MOCK".into(), device_id: 42, link: ictl_device::Link::Usb, network_address: None
        };
        let device = Device::from_endpoint_at(&ep, ictl_device::UsbmuxdAddr::TcpSocket(self.addr));
        if self.state.distinct_session_ids.load(Ordering::SeqCst) {
            // Reuse the existing daemon lock-wiring test fixture. The
            // second request runs after unlock TTL; exercise the ordinary
            // PasswordProtected check rather than forge a warm cache.
            let mut peer = device.seed_kept_lockdown_for_test();
            let state = self.state.clone();
            tokio::spawn(async move {
                while let Ok(len) = peer.read_u32().await {
                    assert!(len < 64 * 1024);
                    let mut req = vec![0;len as usize];
                    if peer.read_exact(&mut req).await.is_err() { break; }
                    assert!(String::from_utf8_lossy(&req).contains("PasswordProtected"));
                    state.lockdown_queries.fetch_add(1, Ordering::SeqCst);
                    let reply = br#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>Value</key><false/></dict></plist>"#;
                    if peer.write_u32(reply.len() as u32).await.is_err() || peer.write_all(reply).await.is_err() || peer.flush().await.is_err() { break; }
                }
            });
        }
        let transport = DeviceTransport::new(device.usb_provider().unwrap(), ictl_wda::runner::WDA_PORT);
        let (runner, client, _) = ictl_wda::WdaRunner::attach(transport, Duration::from_secs(2), None)
            .await.expect("attach mock WDA");
        {
            let mut g = d.inner.lock().await;
            g.conn.set_device_for_test(Some(device));
            g.conn.connected = vec![ep];
            g.conn.state = crate::machine::DeviceState::Ready;
            g.conn.usb_mux_generation = d.mux_generation();
            g.conn.info = Some(ictl_device::DeviceInfo {
                udid: "OFFLINE-MOCK".into(), name: "Mock".into(), product_type: "iPad11,1".into(),
                product_version: "26.7.3".into()
            });
            g.session.runner = Some(runner);
            g.session.wda = Some(client);
            g.cache.unlocked_at = Some(Instant::now());
        }
        d.fake_controlled("OFFLINE-MOCK");
        d
    }

    fn actions(&self) -> Vec<f64> { self.state.actions.lock().unwrap().clone() }
}

struct Active(Arc<PeerState>);
impl Drop for Active { fn drop(&mut self) { self.0.active.fetch_sub(1, Ordering::SeqCst); } }

async fn serve(mut stream: TcpStream, state: Arc<PeerState>) {
    stream.set_nodelay(true).unwrap();
    state.active.fetch_add(1, Ordering::SeqCst);
    let _active = Active(state.clone());
    // Actual usbmuxd plist framing; same response shape as existing Unix fixture,
    // over TCP loopback to avoid the acceptance environment's AF_UNIX restriction.
    let mut header = [0u8; 16];
    if stream.read_exact(&mut header).await.is_err() { return; }
    let size = u32::from_le_bytes(header[0..4].try_into().unwrap()) as usize;
    assert!((16..=65536).contains(&size));
    let mut request = vec![0; size-16];
    if stream.read_exact(&mut request).await.is_err() { return; }
    assert!(String::from_utf8_lossy(&request).contains("Connect"));
    if state.stall_next_connect.swap(false, Ordering::SeqCst) {
        state.connect_seen.notify_one();
        state.release_connect.notified().await;
    }
    let reply = br#"<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>MessageType</key><string>Result</string><key>Number</key><integer>0</integer></dict></plist>"#;
    let mut frame = Vec::new();
    frame.extend_from_slice(&((16+reply.len()) as u32).to_le_bytes());
    frame.extend_from_slice(&1u32.to_le_bytes());
    frame.extend_from_slice(&8u32.to_le_bytes());
    frame.extend_from_slice(&header[12..16]);
    frame.extend_from_slice(reply);
    if stream.write_all(&frame).await.is_err() { return; }
    let mut stream = BufReader::new(stream);
    loop {
        let mut line = String::new();
        if stream.read_line(&mut line).await.unwrap_or(0) == 0 { return; }
        let mut parts = line.split_whitespace();
        let method = parts.next().unwrap_or("").to_owned();
        let path = parts.next().unwrap_or("").to_owned();
        let mut len: usize = 0;
        loop {
            line.clear();
            if stream.read_line(&mut line).await.unwrap_or(0) == 0 { return; }
            if line == "\r\n" { break; }
            if let Some((k,v)) = line.split_once(':') {
                if k.eq_ignore_ascii_case("content-length") { len = v.trim().parse().unwrap(); }
            }
        }
        assert!(len < 1024*1024);
        let mut body = vec![0; len];
        if stream.read_exact(&mut body).await.is_err() { return; }
        let mut stalled_session = false;
        let unique_reply;
        let response = if path == "/status" {
            r#"{"value":{"ready":true},"sessionId":"mock"}"#
        } else if method == "POST" && path == "/session" {
            let n = state.session_count.fetch_add(1, Ordering::SeqCst) + 1;
            if state.stall_session.swap(false, Ordering::SeqCst) {
                stalled_session = true;
                state.session_seen.notify_one();
                state.release_session.notified().await;
            }
            if state.distinct_session_ids.load(Ordering::SeqCst) {
                unique_reply = serde_json::json!({"value":{"sessionId":format!("mock-{n}")},"sessionId":format!("mock-{n}")}).to_string();
                &unique_reply
            } else {
                r#"{"value":{"sessionId":"mock"},"sessionId":"mock"}"#
            }
        } else if path.ends_with("/appium/settings") && method == "GET" {
            state.get_settings.fetch_add(1, Ordering::SeqCst);
            r#"{"value":{"waitForIdleTimeout":10.0,"animationCoolOffTimeout":2.0}}"#
        } else if path.ends_with("/appium/settings") && method == "POST" {
            state.set_settings.fetch_add(1, Ordering::SeqCst);
            r#"{"value":{}}"#
        } else if path.ends_with("/actions") && method == "POST" {
            let value: serde_json::Value = serde_json::from_slice(&body).expect("actions JSON");
            let x = value["actions"][0]["actions"].as_array().unwrap().iter()
                .find_map(|a| a["x"].as_f64()).expect("mock gesture x");
            state.actions.lock().unwrap().push(x);
            state.action_paths.lock().unwrap().push(path.clone());
            if state.lose_next_ack.swap(false, Ordering::SeqCst) { return; }
            r#"{"value":null}"#
        } else if path.ends_with("/wda/locked") {
            r#"{"value":false}"#
        } else if path.ends_with("/wda/activeAppInfo") {
            r#"{"value":{"bundleId":"com.example.mock"}}"#
        } else if path.ends_with("/wda/screen") {
            r#"{"value":{"screenSize":{"width":768,"height":1024}}}"#
        } else if method == "DELETE" && path.starts_with("/session/") {
            r#"{"value":null}"#
        } else {
            panic!("unexpected mock request {method} {path}");
        };
        let close = path.ends_with("/appium/settings") && method == "POST"
            && state.arm_stall_connect_after_settings.swap(false, Ordering::SeqCst);
        if close { state.stall_next_connect.store(true, Ordering::SeqCst); }
        let connection = if close { "Connection: close\r\n" } else { "" };
        let output = format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{connection}Content-Length: {}\r\n\r\n{}", response.len(),response);
        let wrote = stream.get_mut().write_all(output.as_bytes()).await;
        if stalled_session { state.stalled_session_reply_attempted.notify_one(); }
        if wrote.is_err() { return; }
        if close { return; }
    }
}

fn tap(x: f64) -> Request { Request::Tap { x, y: 10., count: 1 } }
fn call(d: Arc<Daemon>, x: f64, gone: Option<oneshot::Receiver<()>>, queued: Instant)
    -> tokio::task::JoinHandle<Response> {
    tokio::task::spawn_local(async move {
        d.handle(tap(x), queued, CallCtx { gone, ..Default::default() }).await
    })
}
async fn result(h: tokio::task::JoinHandle<Response>) -> Response {
    tokio::time::timeout(Duration::from_secs(5), h).await.expect("mock dispatch hung").unwrap()
}
async fn saw_session(p: &TestPeer) {
    tokio::time::timeout(Duration::from_secs(3), p.state.session_seen.notified()).await.expect("no session startup");
}
async fn wait_queued(d: &Daemon, min: usize) {
    tokio::time::timeout(Duration::from_secs(3), async {
        while d.waiting.load(Ordering::SeqCst) < min { tokio::task::yield_now().await; }
    }).await.expect("requests did not enter device queue");
}

// Request A has entered the real WDA session setup but no POST /actions
// has been sent. Cancel A, then let setup complete; B should be valid.
// This deliberately tests the stronger no-late-send contract, not the
// existing documented "finish admitted actions" policy.
#[tokio::test]
async fn cancelled_before_wda_gesture_must_not_send_after_session_setup() {
    tokio::task::LocalSet::new().run_until(async {
    let p = TestPeer::new(true).await;
    let d = p.daemon().await;
    let (cancel, gone) = oneshot::channel();
    let a = call(Arc::clone(&d), 11., Some(gone), Instant::now());
    saw_session(&p).await;
    assert!(p.actions().is_empty());
    cancel.send(()).unwrap();
    let b = call(Arc::clone(&d), 22., None, Instant::now());
    wait_queued(&d, 1).await;
    p.state.release_session.notify_one();
    let ra = result(a).await;
    let rb = result(b).await;
    let actions = p.actions();
    println!("real dispatch: A={:?} B={:?} actions={actions:?}",
        ra.delivery(&tap(11.)), rb.delivery(&tap(22.)));
    assert_eq!(rb.delivery(&tap(22.)), Delivery::Sent);
    assert_eq!(actions.iter().filter(|x| **x == 22.).count(), 1);
    assert_eq!(actions.iter().filter(|x| **x == 11.).count(), 0,
        "cancelled A reached /actions after session setup");
    assert_eq!(ra.delivery(&tap(11.)), Delivery::NotSent);
    }).await;
}

#[tokio::test]
async fn queued_cancellations_and_stale_requests_never_reach_mock_wire() {
    tokio::task::LocalSet::new().run_until(async {
    let p = TestPeer::new(true).await;
    let d = p.daemon().await;
    let first = call(Arc::clone(&d), 1., None, Instant::now());
    saw_session(&p).await;
    let mut queued = Vec::new();
    for i in 0..32 {
        let (tx, rx) = oneshot::channel();
        let x = 100. + i as f64;
        let h = call(Arc::clone(&d), x, Some(rx), Instant::now());
        queued.push((i,tx,h));
    }
    let stale = call(Arc::clone(&d), 900., None, Instant::now()-Duration::from_secs(31));
    wait_queued(&d, 33).await;
    let mut active = Vec::new();
    let mut cancelled = Vec::new();
    for (i,tx,h) in queued {
        if i%2==0 { tx.send(()).unwrap(); cancelled.push(h); } else { active.push((tx,h)); }
    }
    // Let cancellation wakeups run while first still holds the device lane.
    for h in cancelled { assert_eq!(result(h).await.delivery(&tap(100.)), Delivery::NotSent); }
    let start = Instant::now();
    p.state.release_session.notify_one();
    assert_eq!(result(first).await.delivery(&tap(1.)), Delivery::Sent);
    for (_tx,h) in active { assert_eq!(result(h).await.delivery(&tap(101.)), Delivery::Sent); }
    assert_eq!(result(stale).await.delivery(&tap(900.)), Delivery::NotSent);
    let mut actions = p.actions();
    actions.sort_by(|a,b| a.total_cmp(b));
    let expected = std::iter::once(1.).chain((0..32).filter(|i|i%2==1).map(|i|100.+i as f64)).collect::<Vec<_>>();
    println!("queue pressure: 33 queued, 16 canceled, 1 stale, actions={}, elapsed_ms={}, connections={}, settings_reads={}, settings_writes={}",
        actions.len(),start.elapsed().as_millis(),p.state.connections.load(Ordering::SeqCst),
        p.state.get_settings.load(Ordering::SeqCst),p.state.set_settings.load(Ordering::SeqCst));
    assert_eq!(actions, expected);
    assert_eq!(p.state.session_count.load(Ordering::SeqCst), 1);
    assert_eq!(d.waiting.load(Ordering::SeqCst), 0);
    }).await;
}

#[tokio::test]
async fn lost_wda_action_ack_is_unknown_and_not_replayed() {
    tokio::task::LocalSet::new().run_until(async {
    let p = TestPeer::new(false).await;
    let d = p.daemon().await;
    p.state.lose_next_ack.store(true, Ordering::SeqCst);
    let a = result(call(Arc::clone(&d), 41., None, Instant::now())).await;
    println!("lost acknowledgment: {:?} wire={:?}",a.delivery(&tap(41.)),p.actions());
    assert_eq!(a.delivery(&tap(41.)), Delivery::Unknown);
    assert_eq!(p.actions(), vec![41.]);
    let b = result(call(Arc::clone(&d), 42., None, Instant::now())).await;
    assert_eq!(b.delivery(&tap(42.)), Delivery::Sent);
    assert_eq!(p.actions(), vec![41.,42.]);
    }).await;
}

/// Cancellation at an even later pre-send boundary: session and settings are
/// complete; the fresh mux connection for the gesture itself is still pending.
#[tokio::test]
async fn cancellation_during_wda_connect_must_not_send_action() {
    tokio::task::LocalSet::new().run_until(async {
        let p = TestPeer::new(false).await;
        let d = p.daemon().await;
        p.state.arm_stall_connect_after_settings.store(true, Ordering::SeqCst);
        let (cancel, gone) = oneshot::channel();
        let a = call(Arc::clone(&d), 55., Some(gone), Instant::now());
        tokio::time::timeout(Duration::from_secs(3), p.state.connect_seen.notified()).await.expect("gesture connect not reached");
        assert!(p.actions().is_empty());
        cancel.send(()).unwrap();
        let b = call(Arc::clone(&d), 56., None, Instant::now());
        wait_queued(&d, 1).await;
        p.state.release_connect.notify_one();
        let a = result(a).await;
        let b = result(b).await;
        println!("connect cancellation: A={:?} B={:?} wire={:?}", a.delivery(&tap(55.)), b.delivery(&tap(56.)), p.actions());
        assert_eq!(b.delivery(&tap(56.)), Delivery::Sent);
        assert_eq!(p.actions(), vec![56.], "cancelled A submitted after transport connection");
        assert_eq!(a.delivery(&tap(55.)), Delivery::NotSent);
    }).await;
}

#[tokio::test]
async fn invalidated_mux_during_session_setup_must_not_send_to_old_attachment() {
    tokio::task::LocalSet::new().run_until(async {
        let p = TestPeer::new(true).await;
        let d = p.daemon().await;
        let a = call(Arc::clone(&d), 71., None, Instant::now());
        saw_session(&p).await;
        assert!(p.actions().is_empty());
        d.mux_session.send_replace(d.mux_generation()+1);
        p.state.release_session.notify_one();
        let r = result(a).await;
        println!("attachment invalidated before send: {:?} wire={:?}",r.delivery(&tap(71.)),p.actions());
        assert!(p.actions().is_empty(), "sent to invalidated mux generation");
        assert_eq!(r.delivery(&tap(71.)), Delivery::NotSent);
    }).await;
}

#[tokio::test]
async fn wrong_attachment_view_and_task_token_never_reach_mock_wire() {
    let p = TestPeer::new(false).await;
    let d = p.daemon().await;
    let contexts = [
        ("wrong_udid", CallCtx { expect_udid: Some("OTHER-MOCK".into()), ..Default::default() }),
        ("wrong_endpoint", CallCtx { expect_endpoint: Some("old-attachment".into()), ..Default::default() }),
        ("wrong_view", CallCtx { expect_view: Some("old-view".into()), ..Default::default() }),
        ("unknown_task", CallCtx { task: Some("synthetic-unknown-token".into()), ..Default::default() }),
    ];
    for (name,ctx) in contexts {
        let r = d.handle(tap(72.), Instant::now(), ctx).await;
        println!("permission/identity {name}: {:?}",r.delivery(&tap(72.)));
        assert_eq!(r.delivery(&tap(72.)), Delivery::NotSent, "{name}");
    }
    assert!(p.actions().is_empty());
}

/// Short repeated fault/repair stress: 100 sequential real requests, every
/// tenth actual HTTP action is consumed by mock and its response is dropped.
/// No action may be submitted twice; all clients/kept sockets must close.
#[tokio::test]
async fn repeated_wda_ack_loss_does_not_replay_or_leak_connections() {
    tokio::task::LocalSet::new().run_until(async {
        let p = TestPeer::new(false).await;
        let d = p.daemon().await;
        let t0 = Instant::now();
        for i in 0..100 {
            let lose = i%10==0;
            p.state.lose_next_ack.store(lose, Ordering::SeqCst);
            let x = 200. + i as f64;
            // Ensure the mock is genuinely testing transport rather than real
            // device lock-state probes when this test runs on a very slow host.
            d.inner.lock().await.cache.unlocked_at = Some(Instant::now());
            let r = result(call(Arc::clone(&d), x, None, Instant::now())).await;
            assert_eq!(r.delivery(&tap(x)), if lose {Delivery::Unknown} else {Delivery::Sent}, "action {i}: {r:?}");
        }
        assert_eq!(p.actions(),(200..300).map(|x|x as f64).collect::<Vec<_>>());
        let connections=p.state.connections.load(Ordering::SeqCst);
        let sessions=p.state.session_count.load(Ordering::SeqCst);
        println!("100 actions / 10 injected ack losses, elapsed_ms={}, connections={connections}, sessions={sessions}, settings_reads={}, settings_writes={}",
            t0.elapsed().as_millis(),p.state.get_settings.load(Ordering::SeqCst),p.state.set_settings.load(Ordering::SeqCst));
        drop(d);
        tokio::time::timeout(Duration::from_secs(2), async {
            while p.state.active.load(Ordering::SeqCst)!=0 { tokio::task::yield_now().await; }
        }).await.expect("WDA fixture connections retained after daemon drop");
    }).await;
}

#[tokio::test(start_paused = true)]
async fn recovery_storm_many_epochs_and_waiters_never_duplicate_leader() {
    let recovery = Arc::new(SessionRecovery::default());
    let start=Instant::now();
    let mut previous = None;
    let mut observed=0;
    for n in 0..100 {
        let epoch = recovery.mark_fault("MOCK-A", "synthetic reset");
        let RecoveryClaim::Leader(leader) = recovery.claim("MOCK-A","leader") else {panic!("duplicate or missing leader")};
        assert_eq!(epoch,leader);
        if let Some(old)=previous {
            recovery.finish(old,RecoveryOutcome::Succeeded);
            assert!(recovery.fault_open("MOCK-A"),"old result cleared new epoch");
        }
        let mut joins=Vec::new();
        for _ in 0..32 {
            let RecoveryClaim::Wait(joined,rx)=recovery.claim("mock-a","follower") else {panic!("second leader")};
            assert_eq!(joined,epoch);
            joins.push(tokio::spawn(SessionRecovery::wait_outcome(rx,Duration::from_secs(3))));
        }
        let outcome=if n%3==0 {RecoveryOutcome::Failed("synthetic failure".into())} else {RecoveryOutcome::Succeeded};
        recovery.finish(epoch,outcome.clone());
        for h in joins { assert_eq!(h.await.unwrap(),Some(outcome.clone())); observed+=1; }
        if let RecoveryOutcome::Failed(_) = outcome {
            assert!(recovery.close_failed_epoch("MOCK-A",epoch,"test"));
        }
        assert!(!recovery.fault_open("MOCK-A"));
        previous=Some(epoch);
    }
    assert_eq!(recovery.rebuild_count(),100);
    assert_eq!(observed,3200);
    println!("100 epochs, {observed} waiter outcomes, 100 leaders, elapsed_ms={}",start.elapsed().as_millis());
}

/// The native pre-send deadline is also the advertised bound for Tap
/// through WDA. Keep POST /session silent until the 11s budget expires,
/// while the mock peer still accepts requests when released.
#[tokio::test]
async fn silent_wda_session_setup_does_not_hold_tap_past_presend_deadline() {
    tokio::task::LocalSet::new().run_until(async{
        let p=TestPeer::new(true).await;
        let d=p.daemon().await;
        let start=Instant::now();
        let mut h=call(Arc::clone(&d),81.,None,start);
        saw_session(&p).await;
        let waited=tokio::time::timeout(Duration::from_millis(11400),&mut h).await;
        let elapsed=start.elapsed().as_millis();
        let on_time=waited.is_ok();
        let response=match waited{
            Ok(r)=>r.unwrap(),
            Err(_)=>{p.state.release_session.notify_one();result(h).await}
        };
        let actions=p.actions();
        println!("silent WDA preparation: elapsed_ms={elapsed}, on_time={on_time}, delivery={:?}, wire={actions:?}",response.delivery(&tap(81.)));
        assert!(on_time,"silent WDA setup held the tap beyond the shared pre-send budget");
        assert_eq!(response.delivery(&tap(81.)),Delivery::NotSent);
        assert!(actions.is_empty());
        p.state.release_session.notify_one();
    }).await;
}

#[tokio::test]
async fn slow_successful_wda_preflight_still_submits_once() {
    tokio::task::LocalSet::new().run_until(async{
        let p=TestPeer::new(true).await;
        let d=p.daemon().await;
        let start=Instant::now();
        let h=call(Arc::clone(&d),82.,None,start);
        saw_session(&p).await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        p.state.release_session.notify_one();
        let response=result(h).await;
        println!("slow WDA preparation: elapsed_ms={} delivery={:?} wire={:?} sessions={} connections={}",
            start.elapsed().as_millis(),response.delivery(&tap(82.)),p.actions(),
            p.state.session_count.load(Ordering::SeqCst),p.state.connections.load(Ordering::SeqCst));
        assert_eq!(response.delivery(&tap(82.)),Delivery::Sent);
        assert_eq!(p.actions(),vec![82.]);
    }).await;
}

#[tokio::test]
async fn slow_preparation_and_silent_connect_share_one_deadline() {
    tokio::task::LocalSet::new().run_until(async{
        let p=TestPeer::new(true).await;
        p.state.arm_stall_connect_after_settings.store(true,Ordering::SeqCst);
        let d=p.daemon().await;
        let start=Instant::now();
        let mut h=call(Arc::clone(&d),83.,None,start);
        saw_session(&p).await;
        // Spend >1s before the dial so the independent 10s dial cap
        // would exceed the single 11s pre-send budget.
        tokio::time::sleep(Duration::from_secs(2)).await;
        p.state.release_session.notify_one();
        tokio::time::timeout(Duration::from_secs(2),p.state.connect_seen.notified()).await.expect("no stalled dial");
        let remaining=Duration::from_millis(11400).saturating_sub(start.elapsed());
        let waited=tokio::time::timeout(remaining,&mut h).await;
        let elapsed=start.elapsed().as_millis();
        let on_time=waited.is_ok();
        let response=match waited{
            Ok(r)=>r.unwrap(),
            Err(_)=>{p.state.release_connect.notify_one();result(h).await}
        };
        println!("slow+silent WDA connect: elapsed_ms={elapsed}, on_time={on_time}, delivery={:?}, wire={:?}",response.delivery(&tap(83.)),p.actions());
        assert!(on_time,"dial consumed a separate full timeout");
        assert_eq!(response.delivery(&tap(83.)),Delivery::NotSent);
        assert!(p.actions().is_empty());
        p.state.release_connect.notify_one();
    }).await;
}

/// A expires on POST /session, B queues while A is still waiting, then a
/// distinctly numbered new session sends B once. Release the old reply
/// only after B, and check C still uses B's session. This demonstrates local
/// transport/session isolation, not the real WDA server's session lifecycle.
#[tokio::test]
async fn expired_session_reply_after_surviving_tap_cannot_replace_new_session() {
    tokio::task::LocalSet::new().run_until(async {
        let p=TestPeer::new(true).await;
        p.state.distinct_session_ids.store(true, Ordering::SeqCst);
        let d=p.daemon().await;
        let start=Instant::now();
        let mut a=call(Arc::clone(&d),91.,None,start);
        saw_session(&p).await;
        // A's actual 11s budget, not a forged expired timestamp. B arrives
        // shortly before the deadline, not 11 seconds before admission.
        tokio::time::sleep(Duration::from_millis(10500).saturating_sub(start.elapsed())).await;
        let b=call(Arc::clone(&d),92.,None,Instant::now());
        wait_queued(&d,1).await;
        let a_wait=tokio::time::timeout(Duration::from_millis(11400).saturating_sub(start.elapsed()),&mut a).await;
        let elapsed=start.elapsed().as_millis();
        if a_wait.is_err() {
            // Cleanly unstick the original version so this negative
            // control terminates and retains the actual wire evidence.
            p.state.release_session.notify_one();
            let ra=result(a).await;
            let rb=result(b).await;
            println!("late-session A missed deadline: elapsed_ms={elapsed} A={:?} B={:?} wire={:?}",
                ra.delivery(&tap(91.)),rb.delivery(&tap(92.)),p.actions());
            panic!("A held admission beyond its pre-send deadline");
        }
        let ra=a_wait.unwrap().unwrap();
        let rb=result(b).await;
        assert_eq!(ra.delivery(&tap(91.)),Delivery::NotSent);
        assert_eq!(rb.delivery(&tap(92.)),Delivery::Sent);
        assert_eq!(p.actions(),vec![92.]);
        assert_eq!(*p.state.action_paths.lock().unwrap(),vec!["/session/mock-2/actions"]);
        // No late A response can arrive before B's successful action.
        p.state.release_session.notify_one();
        tokio::time::timeout(Duration::from_secs(2),p.state.stalled_session_reply_attempted.notified()).await.expect("mock never attempted late reply");
        let rc=result(call(Arc::clone(&d),93.,None,Instant::now())).await;
        let paths=p.state.action_paths.lock().unwrap().clone();
        println!("late-session A={:?} B={:?} C={:?} elapsed_ms={elapsed} sessions={} wire={:?} paths={paths:?}",
            ra.delivery(&tap(91.)),rb.delivery(&tap(92.)),rc.delivery(&tap(93.)),
            p.state.session_count.load(Ordering::SeqCst),p.actions());
        assert_eq!(rc.delivery(&tap(93.)),Delivery::Sent);
        assert_eq!(p.actions(),vec![92.,93.]);
        assert_eq!(paths,vec!["/session/mock-2/actions","/session/mock-2/actions"]);
        assert_eq!(p.state.session_count.load(Ordering::SeqCst),2);
        assert!(p.state.lockdown_queries.load(Ordering::SeqCst)>0, "expired unlock cache must be checked through mock lockdown");
    }).await;
}

/// Independent acceptance: expiration must release a waiter while the
/// supervision lane still owns Inner, without cancelling that owner.
#[tokio::test]
async fn audit_screenshot_queue_deadline_returns_before_owner_releases() {
    let d = tests::test_daemon("audit-screenshot-queue-deadline");
    let owner = d.inner.lock().await;
    let queued_at = Instant::now() - Duration::from_millis(12_900);
    let req = Request::Screenshot { region: None, max_age_ms: 0 };
    let call = d.handle(req, queued_at, CallCtx::default());
    tokio::pin!(call);
    let response = tokio::time::timeout(Duration::from_millis(300), &mut call).await;
    println!("owner_held=true deadline_ms=13000 age_ms={} request_finished={}", queued_at.elapsed().as_millis(), response.is_ok());
    assert!(d.inner.try_lock().is_err(), "waiter must not cancel owner");
    drop(owner);
    assert!(response.is_ok(), "request still waiting for Inner after absolute screenshot deadline");
    assert!(matches!(response.unwrap(), Response::Error { .. }), "expired request must fail");
}

/// Two expired screenshot waiters share one owner: both release at the
/// deadline, the owner is untouched, and a later request is not blocked
/// by the expired waiters once the owner lets go.
#[tokio::test]
async fn screenshot_queue_deadline_shared_owner_and_next_request() {
    let d = tests::test_daemon("screenshot-queue-shared-owner");
    let owner = d.inner.lock().await;
    let queued_at = Instant::now() - Duration::from_millis(12_900);
    let mk = || {
        d.handle(
            Request::Screenshot { region: None, max_age_ms: 0 },
            queued_at,
            CallCtx::default(),
        )
    };
    let (r1, r2) = tokio::time::timeout(Duration::from_millis(500), async { tokio::join!(mk(), mk()) })
        .await
        .expect("both expired waiters must return before owner releases");
    assert!(matches!(r1, Response::Error { .. }));
    assert!(matches!(r2, Response::Error { .. }));
    assert!(d.inner.try_lock().is_err(), "waiters must not cancel owner");
    drop(owner);
    let next = tokio::time::timeout(
        Duration::from_secs(2),
        d.handle(
            Request::Screenshot { region: None, max_age_ms: 0 },
            Instant::now(),
            CallCtx::default(),
        ),
    )
    .await
    .expect("next request must not be blocked by expired waiters");
    assert!(matches!(next, Response::Error { .. }), "no device in test daemon");
}
