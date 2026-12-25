//! Bodies are streamed in both directions and never held whole; WebSocket
//! connections pass through; idle streams are closed.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, Response};
use http_body_util::BodyExt;
use oxarium_http_router_testkit::client::{self, H1, H2};
use oxarium_http_router_testkit::routes::{CertSpec, ServiceSpec, UpstreamSpec};
use oxarium_http_router_testkit::upstream::{
    self, ChannelBody, RepeatBody, Upstream, echo, handler, ws_accept, ws_echo, ws_frame, ws_read_frame,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::harness::{
    H2_CONTINUATION, H2_DATA, H2_END_STREAM, H2_HEADERS, H2_WINDOW_UPDATE, Stack, app_host, eventually, h2_await,
    h2_fill, h2_frame, h2_request, rss_without_logs,
};

/// Generous: the tests run on shared, loaded machines.
const STEP: Duration = Duration::from_secs(20);

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn responses_reach_the_client_chunk_by_chunk() {
    let stack = Stack::start(&[]).await;
    // The upstream sends a chunk only when the test says so.
    let (chunks_tx, chunks_rx) = mpsc::channel::<mpsc::Receiver<Bytes>>(1);
    let chunks_rx = Arc::new(tokio::sync::Mutex::new(chunks_rx));
    let app = Upstream::start(handler(move |_| {
        let chunks_rx = chunks_rx.clone();
        async move {
            let (tx, body) = ChannelBody::new(1);
            let mut source = chunks_rx.lock().await.recv().await.unwrap();
            tokio::spawn(async move {
                while let Some(chunk) = source.recv().await {
                    if tx.send(chunk).await.is_err() {
                        break;
                    }
                }
            });
            Response::builder().header("content-type", "text/event-stream").body(body.boxed()).unwrap()
        }
    }))
    .await;
    let host = stack.app("events", app.addr).await;

    for h2 in [false, true] {
        let (feed, source) = mpsc::channel::<Bytes>(1);
        chunks_tx.send(source).await.unwrap();
        let mut body = if h2 {
            let mut conn = stack.h2(&host).await;
            let resp =
                conn.start(H2::request(Method::GET, &host, "/events").body(client::no_body()).unwrap()).await.unwrap();
            std::mem::forget(conn);
            resp.into_body()
        } else {
            let mut conn = stack.h1(&host).await;
            let resp = conn
                .start(client::request(Method::GET, &host, "/events").body(client::no_body()).unwrap())
                .await
                .unwrap();
            std::mem::forget(conn);
            resp.into_body()
        };
        // Each chunk arrives while the response is still open and before
        // the upstream has produced the next one.
        for i in 0..5 {
            let chunk = Bytes::from(format!("data: event {i}\n\n"));
            feed.send(chunk.clone()).await.unwrap();
            let frame =
                tokio::time::timeout(STEP, body.frame()).await.expect("a chunk was held back").unwrap().unwrap();
            assert_eq!(frame.into_data().unwrap(), chunk);
        }
        drop(feed);
        // The end of the upstream's body ends the response (HTTP/2 may
        // carry it in an empty DATA frame).
        loop {
            match tokio::time::timeout(STEP, body.frame()).await.expect("the response did not end") {
                None => break,
                Some(frame) => assert!(frame.unwrap().into_data().unwrap().is_empty()),
            }
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_bodies_reach_the_upstream_chunk_by_chunk() {
    let stack = Stack::start(&[]).await;
    // The upstream reports every chunk it receives.
    let (seen_tx, mut seen_rx) = mpsc::channel::<usize>(16);
    let app = Upstream::start(handler(move |req| {
        let seen_tx = seen_tx.clone();
        async move {
            let mut body = req.into_body();
            let mut total = 0;
            while let Some(Ok(frame)) = body.frame().await {
                if let Ok(data) = frame.into_data() {
                    total += data.len();
                    let _ = seen_tx.send(data.len()).await;
                }
            }
            upstream::text(200, &total.to_string())
        }
    }))
    .await;
    let host = stack.app("ingest", app.addr).await;

    for h2 in [false, true] {
        let (feed, body) = ChannelBody::new(1);
        let host2 = host.clone();
        let pending = if h2 {
            let mut conn = stack.h2(&host).await;
            tokio::spawn(async move {
                conn.send(H2::request(Method::POST, &host2, "/ingest").body(body.boxed()).unwrap()).await.unwrap()
            })
        } else {
            let mut conn = stack.h1(&host).await;
            tokio::spawn(async move {
                conn.send(client::request(Method::POST, &host2, "/ingest").body(body.boxed()).unwrap()).await.unwrap()
            })
        };
        // The upstream has each chunk before the client sends the next:
        // the router cannot be waiting for the whole body.
        for i in 1..=5usize {
            feed.send(Bytes::from(vec![b'x'; 1000 * i])).await.unwrap();
            let mut got = 0;
            while got < 1000 * i {
                got += tokio::time::timeout(STEP, seen_rx.recv()).await.expect("a chunk was held back").unwrap();
            }
            assert_eq!(got, 1000 * i);
        }
        drop(feed);
        let r = pending.await.unwrap();
        assert_eq!((r.status, r.text().as_str()), (200, "15000"));
    }
}

/// Samples this process's resident memory (without the captured logs) until
/// stopped; returns the peak.
fn watch_rss() -> (Arc<AtomicU64>, tokio::task::JoinHandle<()>) {
    let peak = Arc::new(AtomicU64::new(0));
    let p = peak.clone();
    let task = tokio::spawn(async move {
        loop {
            p.fetch_max(rss_without_logs(), Ordering::Relaxed);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    });
    (peak, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn large_bodies_pass_in_bounded_memory() {
    const SIZE: u64 = 192 << 20;
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(handler(|req| async move {
        if req.method() == Method::GET {
            // A download produced on the fly.
            return Response::new(RepeatBody::new(SIZE).boxed());
        }
        // An upload counted and thrown away.
        let mut body = req.into_body();
        let mut total = 0u64;
        while let Some(Ok(frame)) = body.frame().await {
            total += frame.data_ref().map_or(0, |d| d.len() as u64);
        }
        upstream::text(200, &total.to_string())
    }))
    .await;
    let host = app_host("big");
    stack
        .update(|r| {
            let mut service =
                ServiceSpec::new("big", "env-a", "big").upstream(UpstreamSpec::running("big-1", app.addr));
            service.max_body_bytes = Some(1 << 30);
            r.service(service);
            r.host(&host, "big", Some("wild"));
        })
        .await;

    let before = rss_without_logs();
    let (peak, sampler) = watch_rss();

    // Upload, with a declared length and chunked.
    let mut conn = stack.h1(&host).await;
    let req = client::request(Method::POST, &host, "/up").body(RepeatBody::new(SIZE).boxed()).unwrap();
    assert_eq!(conn.send(req).await.unwrap().text(), SIZE.to_string());
    let (tx, body) = ChannelBody::new(2);
    let feeder = tokio::spawn(async move {
        let chunk = Bytes::from(vec![7u8; 64 * 1024]);
        for _ in 0..(SIZE / (64 * 1024)) {
            tx.send(chunk.clone()).await.unwrap();
        }
    });
    let req = client::request(Method::POST, &host, "/up").body(body.boxed()).unwrap();
    assert_eq!(conn.send(req).await.unwrap().text(), SIZE.to_string());
    feeder.await.unwrap();

    // Download over HTTP/1.1 and HTTP/2, read without keeping it.
    let resp = conn.start(client::request(Method::GET, &host, "/down").body(client::no_body()).unwrap()).await.unwrap();
    let mut h2 = stack.h2(&host).await;
    let resp2 = h2.start(H2::request(Method::GET, &host, "/down").body(client::no_body()).unwrap()).await.unwrap();
    for resp in [resp, resp2] {
        assert_eq!(resp.status(), 200);
        let mut body = resp.into_body();
        let mut total = 0u64;
        while let Some(frame) = body.frame().await {
            total += frame.unwrap().data_ref().map_or(0, |d| d.len() as u64);
        }
        assert_eq!(total, SIZE);
    }

    sampler.abort();
    let grown = peak.load(Ordering::Relaxed).saturating_sub(before);
    // 768 MiB went through this process (client, router and upstream
    // together). Holding even one body whole would add 192 MiB.
    assert!(grown < 96 << 20, "memory grew by {} MiB while streaming", grown >> 20);

    // A slow reader is not outrun either: with the client not reading, the
    // router stops taking from the upstream.
    let produced = Arc::new(AtomicU64::new(0));
    let counting = {
        let produced = produced.clone();
        Upstream::start(handler(move |_| {
            let produced = produced.clone();
            async move {
                let (tx, body) = ChannelBody::new(1);
                tokio::spawn(async move {
                    let chunk = Bytes::from(vec![1u8; 64 * 1024]);
                    while tx.send(chunk.clone()).await.is_ok() {
                        produced.fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    }
                });
                Response::new(body.boxed())
            }
        }))
        .await
    };
    let host = stack.app("endless", counting.addr).await;
    let mut conn = stack.h1(&host).await;
    let resp = conn.start(client::request(Method::GET, &host, "/").body(client::no_body()).unwrap()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let stalled_at = produced.load(Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        produced.load(Ordering::Relaxed),
        stalled_at,
        "the upstream kept producing for a client that does not read"
    );
    assert!(
        stalled_at < 64 << 20,
        "{} MiB were taken from the upstream for a client that does not read",
        stalled_at >> 20
    );
    drop(resp);
}

pub async fn ws_handshake<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, host: &str) -> String {
    let key = "dGhlIHNhbXBsZSBub25jZQ==";
    let request = format!(
        "GET /socket HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\nOrigin: https://{host}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await.unwrap();
    let head = tokio::time::timeout(STEP, client::read_head(stream)).await.unwrap().unwrap();
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    let lower = head.to_ascii_lowercase();
    assert!(lower.contains("upgrade: websocket"), "{head}");
    assert!(lower.contains("connection: upgrade"), "{head}");
    assert!(head.contains(&ws_accept(key)), "{head}");
    head
}

pub async fn ws_roundtrip<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, payload: &[u8]) {
    stream.write_all(&ws_frame(payload, Some([0x12, 0x34, 0x56, 0x78]))).await.unwrap();
    let (opcode, echoed) = tokio::time::timeout(STEP, ws_read_frame(stream)).await.unwrap().unwrap();
    assert_eq!(opcode, 0x1);
    assert_eq!(echoed, payload);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_echo_through_both_listeners() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(ws_echo("ws")).await;
    let host = stack.app("chat", app.addr).await;
    stack
        .update(|r| {
            r.environment("env-a", &["127.0.0.2"]);
        })
        .await;

    // Public listener.
    let mut tls = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    let head = ws_handshake(&mut tls, &host).await;
    assert!(head.to_ascii_lowercase().contains("x-seen-forwarded-for: 127.0.0.1"), "{head}");
    ws_roundtrip(&mut tls, b"hello").await;
    ws_roundtrip(&mut tls, &vec![b'z'; 70_000]).await;
    // Messages in both directions keep working after a pause.
    tokio::time::sleep(Duration::from_millis(300)).await;
    ws_roundtrip(&mut tls, b"still here").await;
    let state = stack.router.services.get("chat");
    assert_eq!(state.in_flight.load(Ordering::Relaxed), 1);

    // Internal listener (plain HTTP/1.1).
    let mut tcp = client::tcp_connect(stack.internal, Some("127.0.0.2".parse().unwrap())).await.unwrap();
    ws_handshake(&mut tcp, "chat.internal").await;
    ws_roundtrip(&mut tcp, b"from another service").await;
    assert_eq!(state.in_flight.load(Ordering::Relaxed), 2);

    // Closing either end closes the tunnel and frees the request slot.
    tls.write_all(
        &ws_frame(b"", Some([0; 4]))
            .iter()
            .enumerate()
            .map(|(i, b)| if i == 0 { 0x88 } else { *b })
            .collect::<Vec<_>>(),
    )
    .await
    .unwrap();
    let mut rest = Vec::new();
    assert!(tokio::time::timeout(STEP, tls.read_to_end(&mut rest)).await.is_ok(), "the tunnel stayed open");
    drop(tcp);
    // `tls` is still open on the client's side: a peer that never closes
    // does not keep the slot.
    eventually("the tunnels to close", STEP, || async { state.in_flight.load(Ordering::Relaxed) == 0 }).await;
    drop(tls);

    // The tunnel's bytes are counted for the service.
    eventually("the tunnel bytes to be reported", STEP, || async {
        let reports = stack.reports_for("chat");
        let sum = |field: &str| reports.iter().map(|s| s[field].as_u64().unwrap()).sum::<u64>();
        sum("bytes_in") > 70_000 && sum("bytes_out") > 70_000 && sum("status_2xx") == 2
    })
    .await;

    // The same service still answers ordinary requests, and an upgrade the
    // app does not accept is an ordinary response.
    let plain = Upstream::start(echo("plain")).await;
    let host = stack.app("plain", plain.addr).await;
    let mut tls = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    let request = format!(
        "GET /socket HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    tls.write_all(request.as_bytes()).await.unwrap();
    let head = tokio::time::timeout(STEP, client::read_head(&mut tls)).await.unwrap().unwrap();
    assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn idle_streams_are_closed() {
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_IDLE_STREAM_TIMEOUT_MS", "2000")]).await;
    let app = Upstream::start(ws_echo("ws")).await;
    let host = stack.app("chat", app.addr).await;

    // A WebSocket with traffic stays; a silent one is closed.
    let mut tls = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    ws_handshake(&mut tls, &host).await;
    for _ in 0..5 {
        tokio::time::sleep(Duration::from_millis(600)).await;
        ws_roundtrip(&mut tls, b"ping").await;
    }
    let started = Instant::now();
    let mut rest = Vec::new();
    assert!(tokio::time::timeout(STEP, tls.read_to_end(&mut rest)).await.is_ok(), "the idle tunnel stayed open");
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(1500) && elapsed < Duration::from_secs(20), "{elapsed:?}");

    // A response body that stalls is cut off.
    let stalling = Upstream::start(handler(|_| async {
        let (tx, body) = ChannelBody::new(1);
        tokio::spawn(async move {
            let _ = tx.send(Bytes::from_static(b"first")).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(tx);
        });
        Response::new(body.boxed())
    }))
    .await;
    let host = stack.app("stall", stalling.addr).await;
    let mut conn = H1::tls(stack.https, &host, &stack.tls()).await.unwrap();
    let started = Instant::now();
    let resp = conn.start(client::request(Method::GET, &host, "/").body(client::no_body()).unwrap()).await.unwrap();
    let mut body = resp.into_body();
    assert_eq!(body.frame().await.unwrap().unwrap().into_data().unwrap(), "first");
    let end = tokio::time::timeout(STEP, body.frame()).await.expect("the stalled response stayed open");
    assert!(matches!(end, Some(Err(_))), "a stalled body must not look complete");
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(1500) && elapsed < Duration::from_secs(20), "{elapsed:?}");
}

/// An upload refused before it is read (its declared length is over the service's limit) is thrown
/// away by h2, which gives its window back only later: a connection with no stream open holds no
/// share of the request budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uploads_answered_early_hold_no_budget_on_connections_kept_open() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(handler(|_| async { upstream::text(200, "never asked") })).await;
    let host = app_host("refuses");
    stack
        .update(|r| {
            let mut service =
                ServiceSpec::new("refuses", "env-a", "refuses").upstream(UpstreamSpec::running("refuses-1", app.addr));
            service.max_body_bytes = Some(64 << 10);
            r.service(service);
            r.host(&host, "refuses", Some("wild"));
        })
        .await;
    let mut conns = Vec::new();
    for _ in 0..100 {
        let mut conn = stack.h2(&host).await;
        let req = H2::request(Method::POST, &host, "/up").body(RepeatBody::new(1 << 20).boxed()).unwrap();
        let resp = tokio::time::timeout(STEP, conn.start(req)).await.expect("an answer").unwrap();
        assert_eq!(resp.status(), 413);
        let _ = resp.into_body().collect().await;
        conns.push(conn);
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    while stack.router.requests.used() > 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(stack.router.requests.used(), 0, "shares held by {} connections kept open", conns.len());
}

/// What h2 threw away of uploads that were refused does not stand in the way of a later one on the
/// same connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_goes_through_after_many_that_were_refused() {
    // One address gets half of it: 1 MiB.
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_REQUEST_BUDGET_BYTES", "2097152")]).await;
    let app = Upstream::start(echo("app")).await;
    let host = app_host("refuses");
    stack
        .update(|r| {
            let mut service =
                ServiceSpec::new("refuses", "env-a", "refuses").upstream(UpstreamSpec::running("refuses-1", app.addr));
            service.max_body_bytes = Some(3 << 20);
            r.service(service);
            r.host(&host, "refuses", Some("wild"));
        })
        .await;
    let mut conn = stack.h2(&host).await;
    let upload = |len: u64| H2::request(Method::POST, &host, "/up").body(RepeatBody::new(len).boxed()).unwrap();
    for _ in 0..100 {
        let resp = tokio::time::timeout(STEP, conn.start(upload(4 << 20))).await.expect("an answer").unwrap();
        assert_eq!(resp.status(), 413);
        let _ = resp.into_body().collect().await;
    }
    let len = 5 << 19;
    let resp = tokio::time::timeout(STEP, conn.send(upload(len))).await.expect("the upload stood still").unwrap();
    assert_eq!((resp.status, resp.json()["body_len"].as_u64()), (200, Some(len)));
}

/// An answer that its client does not take is kept for it: its request has its place among those in flight until it
/// is taken, also when the answer is one of the router's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_that_is_not_taken_keeps_its_place() {
    const STREAMS: u32 = 40;
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(handler(|_| async { upstream::text(200, "a small answer") })).await;
    let host = app_host("small");
    stack
        .update(|r| {
            r.service(ServiceSpec::new("small", "env-a", "small").upstream(UpstreamSpec::running("small-1", app.addr)));
            r.host(&host, "small", Some("wild"));
        })
        .await;
    let used = || stack.router.requests.used();
    let least = STREAMS as usize * oxarium_http_router::config::REQUEST_HEAD_COST;
    for authority in [host.as_str(), "misdirected.example.test"] {
        // SETTINGS_INITIAL_WINDOW_SIZE: of each answer's body one byte may come.
        let mut conn = stack.h2_raw(&host, &[(0x4, 1)]).await;
        let mut out = Vec::new();
        for n in 0..STREAMS {
            h2_request(&mut out, 2 * n + 1, H2_END_STREAM, "GET", "/", authority);
        }
        conn.write_all(&out).await.unwrap();
        tokio::time::timeout(STEP, h2_await(&mut conn, H2_HEADERS, STREAMS as usize))
            .await
            .expect("the answers' heads");
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(used() >= least, "{authority}: {} of {least} bytes", used());

        let mut out = Vec::new();
        for n in 0..STREAMS {
            h2_frame(&mut out, H2_WINDOW_UPDATE, 0, 2 * n + 1, &60_000u32.to_be_bytes());
        }
        conn.write_all(&out).await.unwrap();
        eventually("the places to be given back", STEP, || async { used() == 0 }).await;
        drop(conn);
    }
}

/// A request's head counts while it comes, in however many frames, and as a request for each of its many fields.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_head_counts_while_it_comes_and_for_its_fields() {
    let stack = Stack::start(&[]).await;
    // An app that takes connections and never answers.
    let app = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let host = app_host("holds");
    stack
        .update(|r| {
            let addr = app.local_addr().unwrap();
            r.service(ServiceSpec::new("holds", "env-a", "holds").upstream(UpstreamSpec::running("holds-1", addr)));
            r.host(&host, "holds", Some("wild"));
        })
        .await;
    let used = || stack.router.requests.used();
    let mut conn = stack.h2_raw(&host, &[]).await;
    let mut out = Vec::new();
    // A field whose value is longer than what comes of it.
    h2_frame(&mut out, H2_HEADERS, 0, 1, &[&[0, 1, b'x', 0x7f, 0xff, 0xff, 0x7f][..], &[b'v'; 16_000]].concat());
    for _ in 0..4 {
        h2_frame(&mut out, H2_CONTINUATION, 0, 1, &[b'v'; 16_000]);
    }
    conn.write_all(&out).await.unwrap();
    eventually("a share for the head", STEP, || async { used() >= 64 << 10 }).await;
    drop(conn);
    eventually("the share to be given back", STEP, || async { used() == 0 }).await;

    const FIELDS: usize = 900;
    let mut conn = stack.h2_raw(&host, &[]).await;
    let mut out = Vec::new();
    h2_request(&mut out, 1, H2_END_STREAM, "GET", "/", &host);
    let names = (0..FIELDS).map(|i| format!("x{i:03}"));
    let fields: Vec<u8> = names.flat_map(|name| [&[0, 4][..], name.as_bytes(), &[0]].concat()).collect();
    // They belong to the same head: its length, and that it does not end with the first frame.
    let head = u32::from_be_bytes([0, out[0], out[1], out[2]]) as usize + fields.len();
    out.extend_from_slice(&fields);
    out[..3].copy_from_slice(&u32::try_from(head).unwrap().to_be_bytes()[1..]);
    conn.write_all(&out).await.unwrap();
    let least = oxarium_http_router::config::request_head_cost(FIELDS);
    assert!(least > 4 * oxarium_http_router::config::REQUEST_HEAD_COST);
    eventually("the request with its fields", STEP, || async { used() >= least }).await;
    drop(conn);
    eventually("its place to be given back", STEP, || async { used() == 0 }).await;
}

/// The host of an app that answers an upload once it has its head and never reads the rest; its connections stay open
/// until the task ends.
async fn app_that_answers_first(stack: &Stack) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = tokio::spawn(async move {
        let mut conns = tokio::task::JoinSet::new();
        while let Ok((mut conn, _)) = listener.accept().await {
            conns.spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(conn.read_u8().await.unwrap());
                }
                conn.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await.unwrap();
                std::future::pending::<()>().await;
                drop(conn);
            });
        }
    });
    let host = app_host("early");
    stack
        .update(|r| {
            r.service(ServiceSpec::new("early", "env-a", "early").upstream(UpstreamSpec::running("early-1", addr)));
            r.host(&host, "early", Some("wild"));
        })
        .await;
    (host, app)
}

/// An app that answers at once and leaves the upload unread makes the router keep it: that counts, although the stream
/// is long closed, and when the client is gone too, until the app's connection ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_upload_that_its_app_leaves_unread_counts_after_the_answer() {
    let stack = Stack::start(&[]).await;
    let (host, app) = app_that_answers_first(&stack).await;
    let used = || stack.router.requests.used();
    let mut conn = stack.h2_post(&host).await;
    let sent = tokio::time::timeout(3 * STEP, h2_fill(&mut conn)).await.expect("the upload's end");
    // All but what the sockets on the way to the app took: a window of 4 MiB.
    let least = 3 << 20;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(used() >= least, "its client is there: {} bytes of {sent} sent", used());
    drop(conn);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(used() >= least, "its client is gone: {} bytes of {sent} sent", used());
    app.abort();
    eventually("the shares to be given back", STEP, || async { used() == 0 }).await;
}

/// A request that was answered before its upload has ended has a connection to its app until then, and its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_has_its_place_until_its_upload_has_ended() {
    let stack = Stack::start(&[]).await;
    let (host, _app) = app_that_answers_first(&stack).await;
    let used = || stack.router.requests.used();
    let mut conn = stack.h2_post(&host).await;
    h2_await(&mut conn, H2_DATA, 1).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(used() > 0, "the upload may still go on");
    let mut end = Vec::new();
    h2_frame(&mut end, H2_DATA, H2_END_STREAM, 1, &[]);
    conn.write_all(&end).await.unwrap();
    eventually("the place to be given back", STEP, || async { used() == 0 }).await;
}

/// Over HTTP/1.1 what the app has not read of an upload waits in its connection, also when the client is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_has_its_place_until_its_app_has_taken_the_upload() {
    let stack = Stack::start(&[]).await;
    let (host, app) = app_that_answers_first(&stack).await;
    let used = || stack.router.requests.used();
    let mut conn = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    let head = format!("POST /up HTTP/1.1\r\nhost: {host}\r\ncontent-length: {}\r\n\r\n", 64 << 20);
    conn.write_all(head.as_bytes()).await.unwrap();
    // Until nothing more is taken.
    let data = [0u8; 16 << 10];
    let mut sent = 0;
    while tokio::time::timeout(Duration::from_millis(500), conn.write_all(&data)).await.is_ok_and(|w| w.is_ok()) {
        sent += data.len();
    }
    assert!(sent > 0 && used() > 0, "its client is there: {} of {sent} bytes", used());
    drop(conn);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(used() > 0, "its client is gone after {sent} bytes");
    app.abort();
    eventually("the place to be given back", STEP, || async { used() == 0 }).await;
}

/// The console's host with the registry mounted at `/v2` (self-host.md), its limits as the
/// control plane sends them, and `head_timeout_s`.
async fn console_with_registry(stack: &Stack, registry: &Upstream, head_timeout_s: u64) -> String {
    let host = format!("console.{}.example.test", registry.addr.port());
    let cert = stack.sites.site(&[&host]);
    stack
        .update(|r| {
            r.certificate(CertSpec::new("console", &[&host], &cert));
            r.service(
                ServiceSpec::platform("console", "console").upstream(UpstreamSpec::running("cp-1", registry.addr)),
            );
            let mut service =
                ServiceSpec::platform("registry", "registry").upstream(UpstreamSpec::running("reg-1", registry.addr));
            service.max_body_bytes = Some(1 << 40);
            service.response_head_timeout_s = Some(head_timeout_s);
            r.service(service);
            r.host(&host, "console", Some("console"));
            r.path(&host, "/v2", "registry");
        })
        .await;
    host
}

/// A layer pushed to the registry of a self-hosted server: 300 MiB in one chunked `PATCH`,
/// under a body limit of 1 TiB, passes whole and is never kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registry_push_passes_whole_and_is_never_kept() {
    const SIZE: u64 = 300 << 20;
    let stack = Stack::start(&[]).await;
    let registry = Upstream::start(handler(|req| async move {
        let mut body = req.into_body();
        let mut total = 0u64;
        while let Some(Ok(frame)) = body.frame().await {
            total += frame.data_ref().map_or(0, |d| d.len() as u64);
        }
        upstream::text(202, &total.to_string())
    }))
    .await;
    let host = console_with_registry(&stack, &registry, 60).await;

    let before = rss_without_logs();
    let (peak, sampler) = watch_rss();
    let mut conn = stack.h1(&host).await;
    let (tx, body) = ChannelBody::new(2);
    let feeder = tokio::spawn(async move {
        let chunk = Bytes::from(vec![7u8; 64 * 1024]);
        for _ in 0..(SIZE / (64 * 1024)) {
            tx.send(chunk.clone()).await.unwrap();
        }
    });
    let req = client::request(Method::PATCH, &host, "/v2/acme/web/blobs/uploads/0193").body(body.boxed()).unwrap();
    let r = conn.send(req).await.unwrap();
    feeder.await.unwrap();
    sampler.abort();
    assert_eq!(r.status, 202);
    assert_eq!(r.text(), SIZE.to_string());
    let grown = peak.load(Ordering::Relaxed).saturating_sub(before);
    // 900 MiB went through this process (client, router and registry together).
    assert!(grown < 96 << 20, "memory grew by {} MiB during the push", grown >> 20);
}

/// The clock for the response head starts when the upload has been passed on, not when it
/// started: a push that takes longer than the timeout is answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_response_head_timeout_counts_from_the_end_of_the_upload() {
    let stack = Stack::start(&[]).await;
    let registry = Upstream::start(handler(|req| async move {
        let slow = req.uri().path().ends_with("/slow");
        let mut body = req.into_body();
        let mut total = 0u64;
        while let Some(Ok(frame)) = body.frame().await {
            total += frame.data_ref().map_or(0, |d| d.len() as u64);
        }
        if slow {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        upstream::text(201, &total.to_string())
    }))
    .await;
    let host = console_with_registry(&stack, &registry, 1).await;
    let mut conn = stack.h1(&host).await;
    // Three seconds of upload, three times the head timeout.
    let upload = |path: &'static str| {
        let (tx, body) = ChannelBody::new(1);
        let feeder = tokio::spawn(async move {
            let chunk = Bytes::from(vec![7u8; 64 * 1024]);
            for _ in 0..30 {
                tx.send(chunk.clone()).await.unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            Instant::now()
        });
        (client::request(Method::PATCH, &host, path).body(body.boxed()).unwrap(), feeder)
    };
    let started = Instant::now();
    let (req, feeder) = upload("/v2/acme/web/blobs/uploads/a");
    let r = conn.send(req).await.unwrap();
    feeder.await.unwrap();
    assert_eq!(r.status, 201, "{}", r.text());
    assert_eq!(r.text(), (30 * 64 * 1024).to_string());
    assert!(started.elapsed() >= Duration::from_millis(2900));
    // An answer that does not come after the upload still times out, a second after its end.
    let (req, feeder) = upload("/v2/acme/web/blobs/uploads/slow");
    let r = conn.send(req).await.unwrap();
    let answered = Instant::now();
    let ended = feeder.await.unwrap();
    assert_eq!(r.status, 504);
    assert_eq!(r.header("x-oxarium-error"), Some("upstream_timeout"));
    let after = answered.duration_since(ended);
    assert!(after >= Duration::from_millis(900) && after < Duration::from_secs(10), "{after:?}");
}
