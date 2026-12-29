//! End-to-end decoder cache test using a synthetic, pre-generated HEVC stream.
//! The encoder used no B frames. Packet offsets and key flags came from ffprobe.
use super::*;
use ictl_device::ScreenFrame;

fn fixture() -> Vec<ScreenFrame> {
    let raw = include_bytes!("../../testdata/acceptance/synthetic.hevc");
    let packets: Vec<(usize, usize, bool)> =
        serde_json::from_str(include_str!("../../testdata/acceptance/synthetic-packets.json")).unwrap();
    packets.into_iter().map(|(p, n, key)| ScreenFrame {
        received_at: Instant::now(), key, data: Arc::new(raw[p..p+n].to_vec())
    }).collect()
}

/// Test the actual LatestFrameCache spawn/writer/reader/freshness path rather
/// than reimplementing is_new_for with manually forged metadata. With a
/// current-thread runtime the writer cannot dequeue until the test yields.
#[tokio::test(flavor = "current_thread")]
async fn frames_queued_before_request_must_not_be_relabelled_as_fresh() {
    let (feed, tx, _keyframe_requests) = ScreenFeed::test_channel();
    let cache = LatestFrameCache::spawn(feed).expect("ffmpeg fixture required");
    let frames = fixture();
    assert_eq!(frames.len(), 60);
    assert_eq!(ictl_device::hevc_no_reorder(&frames[0].data), Some(true));
    for f in frames { tx.send(f).expect("decoder subscribed"); }
    // All frames have already arrived at the broadcast producer; the writer
    // has not been polled. No new source packets are published after this point.
    let started = Instant::now();
    let result = cache.wait_new_frame(started).await;
    // A stream that produced nothing cannot validate the freshness logic.
    let decoded = cache.preview().expect("fixture did not decode");
    println!("pre-request packets=60; source_count={} decoded={} accepted={:?} age_ms={}",
        cache.diag.src_frames.load(Ordering::SeqCst), cache.diag.decoded.load(Ordering::SeqCst),
        result.as_ref().map(|f|f.seq), decoded.age_ms());
    assert!(result.is_none(), "pre-request frame relabelled as new by actual decoder cache");
}

/// Positive control: same exact bytes, but all source packets published
/// after request entry. Ensures the stale test is not relying on broken
/// FFmpeg, a dead feed or a parser that never produces JPEGs.
#[tokio::test(flavor = "current_thread")]
async fn post_request_frames_are_decoded_and_accepted() {
    let (feed, tx, _keyframe_requests) = ScreenFeed::test_channel();
    let cache = LatestFrameCache::spawn(feed).expect("ffmpeg fixture required");
    let started = Instant::now();
    for f in fixture() { tx.send(f).expect("decoder subscribed"); }
    let result = cache.wait_new_frame(started).await.expect("new JPEG from synthetic source");
    assert!(result.is_new_for(cache.generation(), started));
    assert!(result.jpeg.starts_with(&[0xff,0xd8]) && result.jpeg.ends_with(&[0xff,0xd9]));
}

/// Repeated start/stop: bound child lifetime and make sure a previous cache
/// cannot retain a broadcast subscription after all its async tasks stop.
/// Each iteration actually spawns a decoder and consumes a sample.
#[tokio::test(flavor = "current_thread")]
async fn repeated_decoder_restart_drops_subscriptions_and_children() {
    let mut pids = Vec::new();
    for n in 0..12 {
        let (feed, tx, _keyframe_requests) = ScreenFeed::test_channel();
        let cache = LatestFrameCache::spawn(feed).expect("ffmpeg fixture required");
        if let Some(pid) = cache._child.id() { pids.push(pid); }
        let started = Instant::now();
        for f in fixture() { tx.send(f).unwrap(); }
        let decoded = cache.wait_new_frame(started).await;
        // Closing input would flush the decoder; we instead ensure it is
        // actually alive at the point of a cancellation, not just after EOF.
        assert!(decoded.is_some(), "iteration {n}: decoder did not produce a frame");
        drop(cache);
        tokio::time::timeout(Duration::from_secs(2), async {
            while tx.receiver_count()!=0 { tokio::task::yield_now().await; }
        }).await.expect("decoder left a broadcast subscriber");
    }
    #[cfg(target_os="linux")]
    {
        tokio::time::timeout(Duration::from_secs(3), async {
            while pids.iter().any(|p| std::path::Path::new(&format!("/proc/{p}")).exists()) {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }).await.expect("ffmpeg children still present after cache drops");
    }
    println!("restarted 12 decoders, tracked {} child PIDs",pids.len());
}

/// A decoder with nonzero reorder depth cannot support FIFO correlation.
/// This synthetic fixture contains 21 B-frames and ffprobe shows 22/30
/// display positions differ from their input packet order.
#[tokio::test(flavor = "current_thread")]
async fn reordered_hevc_must_fall_back_instead_of_asserting_fifo_freshness() {
    let (feed, tx, _keyframe_requests) = ScreenFeed::test_channel();
    let cache = LatestFrameCache::spawn(feed).expect("ffmpeg fixture required");
    let raw = include_bytes!("../../testdata/acceptance/reordered.hevc");
    let packets: Vec<(usize,usize,bool)> =
        serde_json::from_str(include_str!("../../testdata/acceptance/reordered-packets.json")).unwrap();
    assert_eq!(packets.len(),30);
    let (p,n,_)=packets[0];
    assert_eq!(ictl_device::hevc_no_reorder(&raw[p..p+n]),Some(false));
    assert_eq!(ictl_device::hevc_no_reorder(&[0,0,0,1,0x42,1]),None);
    let started=Instant::now();
    for (p,n,key) in packets {
        tx.send(ScreenFrame { received_at: Instant::now(), key, data: Arc::new(raw[p..p+n].to_vec()) }).unwrap();
    }
    let result=cache.wait_new_frame(started).await;
    println!("reordered HEVC operation accepted seq={:?}", result.as_ref().map(|f|f.seq));
    assert!(result.is_none(),"FIFO-based cache accepted a stream whose frame order is not FIFO");
}

/// Force broadcast lag before the sole decoder worker can drain any input.
/// Clearing metadata while retaining a live decoder cannot establish safe
/// correspondence with outstanding JPEGs, so the cache must fail closed.
#[tokio::test(flavor="current_thread")]
async fn decoder_lag_must_fail_closed_rather_than_reuse_a_desynced_mapping() {
    let (feed,tx,_requests)=ScreenFeed::test_channel();
    let cache=LatestFrameCache::spawn(feed).expect("ffmpeg fixture required");
    let started=Instant::now();
    for _ in 0..3 { for f in fixture() { tx.send(f).unwrap(); } }
    let result=cache.wait_new_frame(started).await;
    println!("180 queued frames with capacity <180: operation accepted={:?}",result.as_ref().map(|f|f.seq));
    assert!(result.is_none(),"lagged decoder returned data after discarding the FIFO mapping");
}
/// Exercise the actual screenshot branch. The local mock has a decoded
/// cached frame, but it is already older than the requested maximum age.
/// Environment is process-local; no device is configured, so a safe fallback
/// must return an error rather than silently serving the old picture.
#[test]
fn preview_respects_requested_maximum_age() {
    const CHILD: &str = "ICTL_TEST_ROUND2_PREVIEW_CHILD";
    if std::env::var_os(CHILD).is_some() {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            let (feed,tx,_requests)=ScreenFeed::test_channel();
            let cache=LatestFrameCache::spawn(feed).expect("ffmpeg fixture required");
            let start=Instant::now();
            for f in fixture() { tx.send(f).unwrap(); }
            let f=cache.wait_new_frame(start).await.expect("decoded fixture");
            assert_eq!(f.generation,cache.generation());
            tokio::time::sleep(Duration::from_millis(30)).await;
            let age=cache.preview().unwrap().age_ms();
            assert!(age>1);
            let d=crate::core::tests::test_daemon("offline-age-limit");
            let mut g=d.inner.lock().await;
            g.session.hid.latest_frame=Some(cache);
            g.cache.unlocked_at=Some(Instant::now());
            let response=d.screenshot_inner(&mut g,None,Duration::from_millis(1),Instant::now()).await;
            let stale_image=matches!(response,Ok(crate::protocol::Response::Image{..}));
            println!("preview max_age_ms=1 actual_age_ms={age} returned_image={stale_image}");
            assert!(!stale_image,"preview ignored max_age_ms");
        });
        return;
    }
    let output=std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact","tools::feed_settle::hevc_acceptance::preview_respects_requested_maximum_age","--nocapture"])
        .env(CHILD,"1").env(ictl_protocol::env::LATEST_FRAME,"1")
        .output().unwrap();
    println!("{}",String::from_utf8_lossy(&output.stdout));
    assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
}

/// Run the actual screenshot decision path twice. During the first
/// operation no new packets arrive (old page, idle); PNG must be
/// captured once. During the next operation the source switches to a
/// distinct white page, which must be returned without another PNG.
/// Only the service boundary is mocked; ffmpeg, frame wait, and
/// screenshot decision are real.
#[test]
fn idle_then_page_change_returns_fresh_image_and_counts_png_fallback() {
    const CHILD: &str="ICTL_TEST_ROUND3_HEVC_PAGE_CHILD";
    if std::env::var_os(CHILD).is_some(){
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async{
            use crate::core::tests::test_daemon;
            use std::sync::atomic::AtomicUsize;
            let (feed,tx,mut key_requests)=ScreenFeed::test_channel();
            let cache=LatestFrameCache::spawn(feed).expect("ffmpeg fixture required");
            let start=Instant::now();
            for f in fixture(){tx.send(f).unwrap();}
            let first=cache.wait_new_frame(start).await.expect("first page decodes");
            let old_thumb=ictl_imaging::thumbnail(&first.jpeg).unwrap();
            assert!(old_thumb.iter().map(|x|*x as u64).sum::<u64>()/(old_thumb.len() as u64) < 220);
            // Wait until all source packets have been accepted by the
            // cache and the pending decoder output has drained.
            tokio::time::timeout(Duration::from_secs(2),async{
                while cache.diag.src_frames.load(Ordering::SeqCst)<60{tokio::time::sleep(Duration::from_millis(10)).await;}
            }).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            while key_requests.try_recv().is_ok(){}
            let d=test_daemon("round3-hevc-page");
            let mut g=d.inner.lock().await;
            let ep=ictl_device::Endpoint{udid:"PAGE-MOCK".into(),device_id:1,link:ictl_device::Link::Usb,network_address:None};
            g.conn.set_device_for_test(Some(ictl_device::Device::from_endpoint_at(&ep,ictl_device::UsbmuxdAddr::TcpSocket("127.0.0.1:9".parse().unwrap()))));
            g.conn.info=Some(ictl_device::DeviceInfo{product_version:"27.3".into(),..Default::default()});
            g.persisted.record_screen("PAGE-MOCK",ictl_device::ScreenSize{width:160.0,height:284.0});
            let (mut tunnel,_peer)=ictl_device::Tunnel::for_test_duplex();
            let (reply,rx)=tokio::sync::oneshot::channel();
            let png_calls=Arc::new(AtomicUsize::new(0));
            tunnel.seed_png_for_test(rx,png_calls.clone(),Duration::ZERO);
            reply.send(Ok(ictl_imaging::solid_png_for_test(160,284,[0,0,0,255]))).unwrap();
            g.session.tunnel=Some(tunnel);
            g.session.hid.latest_frame=Some(cache);
            g.cache.unlocked_at=Some(Instant::now());
            let t=Instant::now();
            let idle=d.screenshot_inner(&mut g,None,Duration::ZERO,Instant::now()).await;
            let idle_ms=t.elapsed().as_millis();
            let num_pli=std::iter::from_fn(||key_requests.try_recv().ok()).count();
            let idle_caption=match idle.unwrap(){crate::protocol::Response::Image{caption,..}=>caption,other=>panic!("{other:?}")};
            println!("idle wait_ms={idle_ms} png_calls={} key_requests={num_pli} caption={idle_caption}",png_calls.load(Ordering::SeqCst));
            assert_eq!(png_calls.load(Ordering::SeqCst),1,"idle must not reuse old page");
            assert!(!idle_caption.contains("latest frame"));
            // Supply distinct white HEVC only after entering the next
            // screenshot, so the cache cannot satisfy it with the old page.
            let raw=include_bytes!("../../testdata/acceptance/white-page.hevc");
            let packets:Vec<(usize,usize,bool)>=serde_json::from_str(include_str!("../../testdata/acceptance/white-page-packets.json")).unwrap();
            let (reply,rx)=tokio::sync::oneshot::channel();
            g.session.tunnel.as_mut().unwrap().seed_png_for_test(rx,png_calls.clone(),Duration::ZERO);
            reply.send(Ok(ictl_imaging::solid_png_for_test(160,284,[0,0,0,255]))).unwrap();
            g.cache.unlocked_at=Some(Instant::now());
            let t=Instant::now();
            let producer=async{
                tokio::time::sleep(Duration::from_millis(30)).await;
                for (p,n,key) in packets {
                    tx.send(ScreenFrame { received_at: Instant::now(), key,data:Arc::new(raw[p..p+n].to_vec()) }).unwrap();
                }
            };
            let (response,())=tokio::join!(d.screenshot_inner(&mut g,None,Duration::ZERO,Instant::now()),producer);
            let ms=t.elapsed().as_millis();
            let crate::protocol::Response::Image{jpeg_base64,caption,..}=response.unwrap() else{panic!("no image")};
            let data=base64::Engine::decode(&base64::engine::general_purpose::STANDARD,jpeg_base64).unwrap();
            let thumb=ictl_imaging::thumbnail(&data).unwrap();
            let luma=thumb.iter().map(|x|*x as u64).sum::<u64>()/thumb.len() as u64;
            println!("changed page wait_ms={ms} png_calls_total={} mean_luma={luma} caption={caption}",png_calls.load(Ordering::SeqCst));
            assert_eq!(png_calls.load(Ordering::SeqCst),1,"fresh HEVC should not trigger a second PNG");
            assert!(caption.contains("latest frame"),"{caption}");
            assert!(luma>240,"returned old page or wrong content");
        });
        return;
    }
    let output=std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact","tools::feed_settle::hevc_acceptance::idle_then_page_change_returns_fresh_image_and_counts_png_fallback","--nocapture"])
        .env(CHILD,"1").env(ictl_protocol::env::LATEST_FRAME,"1").output().unwrap();
    println!("{}",String::from_utf8_lossy(&output.stdout));
    assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
}

/// A decoder can still have a fresh JPEG when the HID/mux session is
/// already marked faulty. Exercise the real orientation entry, rather
/// than only the pure dimension predicate. A healthy session may use
/// its current confirmed view; a faulted session must not reuse it.
#[tokio::test(flavor="current_thread")]
async fn faulted_session_must_not_reuse_fresh_orientation_frame() {
    use std::sync::atomic::AtomicUsize;
    let (feed,tx,_req)=ScreenFeed::test_channel();
    let cache=LatestFrameCache::spawn(feed).unwrap();
    let start=Instant::now();
    for f in fixture(){tx.send(f).unwrap();}
    let _=cache.wait_new_frame(start).await.unwrap();
    let d=crate::core::tests::test_daemon("round3-fault-orientation");
    let mut g=d.inner.lock().await;
    let ep=ictl_device::Endpoint{udid:"ORIENT-MOCK".into(),device_id:7,link:ictl_device::Link::Usb,network_address:None};
    g.conn.set_device_for_test(Some(ictl_device::Device::from_endpoint_at(&ep,ictl_device::UsbmuxdAddr::TcpSocket("127.0.0.1:9".parse().unwrap()))));
    g.conn.info=Some(ictl_device::DeviceInfo{product_version:"27.3".into(),..Default::default()});
    let (mut tunnel,_peer)=ictl_device::Tunnel::for_test_duplex();
    let (reply,rx)=tokio::sync::oneshot::channel();
    let png_calls=Arc::new(AtomicUsize::new(0));
    tunnel.seed_png_for_test(rx,png_calls.clone(),Duration::ZERO);
    reply.send(Ok(ictl_imaging::solid_png_for_test(160,284,[0,0,0,255]))).unwrap();
    g.session.tunnel=Some(tunnel);
    g.session.hid.latest_frame=Some(cache);
    d.record_display_sample(&mut g,Some(ictl_device::ScreenSize{width:160.0,height:284.0}),Some(ictl_device::Rotation::Portrait),false,crate::core::RotationSource::SpringBoard).await;
    let first=d.hid_touch_rotation_by(&mut g,Some(Instant::now()+Duration::from_secs(1)),true).await.unwrap();
    assert_eq!(first,ictl_device::Rotation::Portrait);
    assert_eq!(png_calls.load(Ordering::SeqCst),0,"confirmed current frame should avoid orientation PNG");
    d.recovery.mark_fault("ORIENT-MOCK","mock attachment known lost");
    let result=d.hid_touch_rotation_by(&mut g,Some(Instant::now()+Duration::from_secs(1)),true).await;
    println!("faulted orientation: {result:?}, png_calls={}",png_calls.load(Ordering::SeqCst));
    assert!(result.is_err(),"known-faulty session reused the prior direction");
}

/// Publish old-page source packets before entering the real screenshot decision.
/// A white fresh PNG is ready at the mocked service boundary. Only the source
/// packet timing differs from the ordinary idle/changed-page test.
#[test]
fn queued_old_page_falls_back_to_fresh_png_once() {
    const CHILD: &str = "ICTL_TEST_ROUND4_OLD_PAGE_CHILD";
    if std::env::var_os(CHILD).is_some() {
        tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(async {
            use std::sync::atomic::AtomicUsize;
            let (feed, tx, _requests) = ScreenFeed::test_channel();
            let cache = LatestFrameCache::spawn(feed).expect("ffmpeg required");
            let d = crate::core::tests::test_daemon("round4-old-queued-page");
            let mut g = d.inner.lock().await;
            let ep = ictl_device::Endpoint {udid:"OLD-PAGE-MOCK".into(),device_id:1,link:ictl_device::Link::Usb,network_address:None};
            g.conn.set_device_for_test(Some(ictl_device::Device::from_endpoint_at(&ep,ictl_device::UsbmuxdAddr::TcpSocket("127.0.0.1:9".parse().unwrap()))));
            g.conn.info = Some(ictl_device::DeviceInfo{product_version:"27.3".into(),..Default::default()});
            g.persisted.record_screen("OLD-PAGE-MOCK",ictl_device::ScreenSize{width:160.0,height:284.0});
            let (mut tunnel,_peer) = ictl_device::Tunnel::for_test_duplex();
            let (reply, rx) = tokio::sync::oneshot::channel();
            let png_calls=Arc::new(AtomicUsize::new(0));
            tunnel.seed_png_for_test(rx,png_calls.clone(),Duration::ZERO);
            reply.send(Ok(ictl_imaging::solid_png_for_test(160,284,[255,255,255,255]))).unwrap();
            g.session.tunnel=Some(tunnel);
            g.session.hid.latest_frame=Some(cache);
            g.cache.unlocked_at=Some(Instant::now());
            // No yields or new source packets between pre-request send and screenshot.
            for frame in fixture() { tx.send(frame).unwrap(); }
            let start=Instant::now();
            let result=d.screenshot_inner(&mut g,None,Duration::ZERO,Instant::now()).await.unwrap();
            let crate::protocol::Response::Image{jpeg_base64,caption,..}=result else{panic!("expected image")};
            let jpeg=base64::Engine::decode(&base64::engine::general_purpose::STANDARD,jpeg_base64).unwrap();
            let thumb=ictl_imaging::thumbnail(&jpeg).unwrap();
            let luma=thumb.iter().map(|x|*x as u64).sum::<u64>()/(thumb.len() as u64);
            let source_count=g.session.hid.latest_frame.as_ref().map(|c|c.diag.src_frames.load(Ordering::SeqCst));
            println!("queued screenshot: elapsed_ms={} png_calls={} mean_luma={luma} source_count={source_count:?} caption={caption}",start.elapsed().as_millis(),png_calls.load(Ordering::SeqCst));
            assert_eq!(png_calls.load(Ordering::SeqCst),1,"must capture a fresh PNG, not serve queued old page");
            assert!(luma>240 && !caption.contains("latest frame"), "did not return white PNG");
        });
        return;
    }
    let output=std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact","tools::feed_settle::hevc_acceptance::queued_old_page_falls_back_to_fresh_png_once","--nocapture"])
        .env(CHILD,"1").env(ictl_protocol::env::LATEST_FRAME,"1").output().unwrap();
    println!("{}",String::from_utf8_lossy(&output.stdout));
    assert!(output.status.success(),"{}",String::from_utf8_lossy(&output.stderr));
}

/// Regression (rc1 real-device freshness failure): a decoder cache spawned
/// after the screen changed replays the stored pre-change keyframe for
/// warm-up. The next live frames on a static screen are deltas whose
/// reference chain this fresh decoder does not have; decoding them against
/// the replayed reference reproduces the old picture (skip blocks copy the
/// reference), yet their meta is fresh. The cache must keep requiring a
/// live keyframe after replay and never serve that delta-decoded old page.
#[tokio::test(flavor = "current_thread")]
async fn replayed_keyframe_must_not_validate_following_delta_as_fresh() {
    let (feed, tx, _keyframe_requests) = ScreenFeed::test_channel();
    let frames = fixture();
    // Stored keyframe = old page, as last_key holds after an unwatched
    // interval (no subscriber => assembler emits nothing, last_key stale).
    feed.set_last_keyframe_for_test(frames[0].clone());
    let cache = LatestFrameCache::spawn(feed).expect("ffmpeg fixture required");
    let started = Instant::now();
    // Live deltas flush ffmpeg's probe buffer and decoder delay, as
    // continuous phone frames would. Only after they have had time to be
    // (wrongly) served does the live keyframe arrive.
    for f in &frames[1..40] {
        let mut delta = f.clone();
        delta.received_at = Instant::now();
        tx.send(delta).unwrap();
    }
    // Live keyframe (same fixture picture/params as the replay, like a
    // phone IDR after PLI) only arrives after the deltas had their chance.
    let live_key = frames[0].clone();
    let producer = async move {
        tokio::time::sleep(Duration::from_millis(1500)).await;
        for _ in 0..8 {
            let mut kf = live_key.clone();
            kf.received_at = Instant::now();
            tx.send(kf).unwrap();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let ((result, elapsed_ms), ()) = tokio::join!(async { let r = cache.wait_new_frame(started).await; (r, started.elapsed().as_millis()) }, producer);
    println!("diag src={} decoded={} invalid={} metas={} preview_seq={:?}",
        cache.diag.src_frames.load(Ordering::SeqCst), cache.diag.decoded.load(Ordering::SeqCst),
        cache.is_invalid(), cache.metas.lock().unwrap().len(), cache.slot.borrow().as_ref().map(|f| f.seq));
    let result = result.expect("fresh live keyframe must be served");
    let thumb = ictl_imaging::thumbnail(&result.jpeg).unwrap();
    let luma = thumb.iter().map(|x| *x as u64).sum::<u64>() / thumb.len() as u64;
    println!("replay+delta+key: served seq={} mean_luma={luma} elapsed_ms={elapsed_ms}", result.seq);
    // The delta-decoded old page was available within ~50 ms; a correct
    // cache cannot serve anything until the live keyframe at 1500 ms.
    assert!(elapsed_ms >= 1400, "served delta-decoded old page before live keyframe, seq={} elapsed_ms={elapsed_ms}", result.seq);
}

// Independent audit: send ONLY non-key frames before the live IDR. The
// supplied fixture has an additional IDR at index 30, so the sender in
// the submitted test (frames[1..40]) is not strictly delta-only.
#[tokio::test(flavor = "current_thread")]
async fn audit_replay_without_live_key_must_not_be_fresh() {
    let (feed, tx, mut requests) = ScreenFeed::test_channel();
    let frames = fixture();
    feed.set_last_keyframe_for_test(frames[0].clone());
    let cache = LatestFrameCache::spawn(feed).expect("ffmpeg required");
    while requests.try_recv().is_ok() {}
    let start = Instant::now();
    let deltas: Vec<_> = frames[1..].iter().take_while(|f| !f.key).cloned().collect();
    assert_eq!(deltas.len(), 29);
    for mut f in deltas {
        assert!(!f.key);
        f.received_at = Instant::now();
        tx.send(f).unwrap();
    }
    let result = cache.wait_new_frame(start).await;
    let asks = std::iter::from_fn(|| requests.try_recv().ok()).count();
    println!("strict delta only: result={:?} source={} decoded={} pli={} elapsed_ms={}", result.as_ref().map(|f| f.seq), cache.diag.src_frames.load(Ordering::SeqCst), cache.diag.decoded.load(Ordering::SeqCst), asks, start.elapsed().as_millis());
    assert!(result.is_none(), "replay plus live deltas yielded mislabeled fresh image");
    assert!(asks > 0, "no retry request for live IDR");
}

#[tokio::test(flavor = "current_thread")]
async fn audit_replay_then_distinct_page_must_return_new_pixels() {
    let (feed, tx, _requests) = ScreenFeed::test_channel();
    let old = fixture();
    feed.set_last_keyframe_for_test(old[0].clone());
    let cache = LatestFrameCache::spawn(feed).expect("ffmpeg required");
    let raw = include_bytes!("../../testdata/acceptance/white-page.hevc");
    let packets: Vec<(usize,usize,bool)> = serde_json::from_str(include_str!("../../testdata/acceptance/white-page-packets.json")).unwrap();
    let start=Instant::now();
    let delta_only: Vec<_> = packets[1..].iter().take_while(|p| !p.2).collect();
    assert_eq!(delta_only.len(),29);
    for &(p,n,key) in delta_only {
        assert!(!key);
        tx.send(ScreenFrame { received_at: Instant::now(), key, data: Arc::new(raw[p..p+n].to_vec()) }).unwrap();
    }
    // Keep the source open through the read, like a connected device.
    let _source_keepalive = tx.clone();
    let producer=async move {
        tokio::time::sleep(Duration::from_millis(700)).await;
        let idr_at=Instant::now();
        for (p,n,key) in packets {
            tx.send(ScreenFrame { received_at: Instant::now(), key, data: Arc::new(raw[p..p+n].to_vec()) }).unwrap();
        }
        idr_at
    };
    let ((result, elapsed), idr_at) = tokio::join!(async { let result=cache.wait_new_frame(start).await; (result, start.elapsed().as_millis()) },producer);
    println!("distinct diagnostics: result={:?} src={} decoded={} invalid={} pending={} elapsed_ms={}",result.as_ref().map(|f|f.seq),cache.diag.src_frames.load(Ordering::SeqCst),cache.diag.decoded.load(Ordering::SeqCst),cache.is_invalid(),cache.metas.lock().unwrap().len(),elapsed);
    let result=result.expect("expected live distinct page");
    let thumb=ictl_imaging::thumbnail(&result.jpeg).unwrap();
    let mean=thumb.iter().map(|x|*x as u64).sum::<u64>()/thumb.len() as u64;
    println!("distinct page: seq={} luma={} elapsed_ms={} frame_after_live_idr={}",result.seq,mean,elapsed,result.received_at>=idr_at);
    assert!(result.received_at>=idr_at,"result stamped before live IDR");
    assert!(mean>240,"old or wrong page returned");
}
