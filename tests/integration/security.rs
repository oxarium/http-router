//! Hostile clients: ambiguous framing, oversized and slow request heads,
//! and the rule that private keys never reach a log line.

use std::time::{Duration, Instant};

use http::Method;
use oxarium_http_router_testkit::client::{self, H1, H2, raw_exchange};
use oxarium_http_router_testkit::routes::CertSpec;
use oxarium_http_router_testkit::upstream::{Upstream, echo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::harness::{APPS_DOMAIN, Stack, logs};

const WAIT: Duration = Duration::from_millis(700);

/// Sends raw bytes on a new TLS connection and returns everything that
/// comes back.
async fn raw(stack: &Stack, host: &str, bytes: &[u8]) -> String {
    let mut tls = client::tls_connect(stack.https, host, &stack.tls()).await.unwrap();
    String::from_utf8_lossy(&raw_exchange(&mut tls, bytes, WAIT).await).into_owned()
}

fn statuses(output: &str) -> Vec<&str> {
    output.lines().filter(|l| l.starts_with("HTTP/1.1 ")).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ambiguous_request_framing_cannot_smuggle_a_request() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", a.addr).await;

    // Content-Length and Transfer-Encoding together (CL.TE / TE.CL): the
    // body is the chunked one, the upstream gets one unambiguous request,
    // and the connection is closed so that nothing after it is read as a
    // second request.
    for order in
        ["content-length: 4\r\ntransfer-encoding: chunked\r\n", "transfer-encoding: chunked\r\ncontent-length: 4\r\n"]
    {
        let before = a.requests();
        let smuggled = format!("GET /smuggled HTTP/1.1\r\nhost: {host}\r\n\r\n");
        let request = format!("POST /first HTTP/1.1\r\nhost: {host}\r\n{order}\r\n5\r\nhello\r\n0\r\n\r\n{smuggled}");
        let out = raw(&stack, &host, request.as_bytes()).await;
        assert_eq!(statuses(&out).len(), 1, "{out}");
        assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
        assert!(out.to_ascii_lowercase().contains("connection: close"), "{out}");
        assert_eq!(a.requests(), before + 1, "the smuggled request reached the upstream");
        let body: serde_json::Value =
            serde_json::from_str(&out[out.find('{').unwrap()..=out.rfind('}').unwrap()]).unwrap();
        assert_eq!(body["path"], "/first");
        assert_eq!(body["body_len"], 5);
        // The upstream saw exactly one framing.
        let headers = &body["headers"];
        assert!(headers.get("content-length").is_none() != headers.get("transfer-encoding").is_none(), "{headers}");
    }

    // Everything else that is ambiguous is refused outright.
    let before = a.requests();
    let cases: [(&str, String); 7] = [
        (
            "two different lengths",
            format!("POST / HTTP/1.1\r\nhost: {host}\r\ncontent-length: 4\r\ncontent-length: 5\r\n\r\nhello"),
        ),
        (
            "a coding before chunked",
            format!("POST / HTTP/1.1\r\nhost: {host}\r\ntransfer-encoding: gzip, chunked\r\n\r\n0\r\n\r\n"),
        ),
        (
            "chunked not last",
            format!("POST / HTTP/1.1\r\nhost: {host}\r\ntransfer-encoding: chunked, identity\r\n\r\n0\r\n\r\n"),
        ),
        (
            "chunked twice",
            format!(
                "POST / HTTP/1.1\r\nhost: {host}\r\ntransfer-encoding: chunked\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n"
            ),
        ),
        ("two hosts", format!("GET / HTTP/1.1\r\nhost: {host}\r\nhost: other.{APPS_DOMAIN}\r\n\r\n")),
        ("space before the colon", format!("GET / HTTP/1.1\r\nhost: {host}\r\ncontent-length : 0\r\n\r\n")),
        ("a folded header", format!("GET / HTTP/1.1\r\nhost: {host}\r\nx-a: 1\r\n folded\r\n\r\n")),
    ];
    for (what, request) in &cases {
        let out = raw(&stack, &host, request.as_bytes()).await;
        assert!(out.starts_with("HTTP/1.1 400 "), "{what}: {out}");
    }
    // No host at all, and a target for another host than `Host`.
    let out = raw(&stack, &host, b"GET / HTTP/1.1\r\n\r\n").await;
    assert!(out.starts_with("HTTP/1.1 400 "), "{out}");
    let out =
        raw(&stack, &host, format!("GET http://other.{APPS_DOMAIN}/ HTTP/1.1\r\nhost: {host}\r\n\r\n").as_bytes())
            .await;
    assert!(out.starts_with("HTTP/1.1 400 "), "{out}");
    let out = raw(&stack, &host, format!("CONNECT {host}:443 HTTP/1.1\r\nhost: {host}\r\n\r\n").as_bytes()).await;
    assert!(out.starts_with("HTTP/1.1 400 "), "{out}");
    assert_eq!(a.requests(), before, "a refused request reached the upstream");

    // A body the router does not read (the request is refused) is still a
    // body: what it holds is never read as a request.
    let hidden = format!("GET /smuggled HTTP/1.1\r\nhost: {host}\r\n\r\n");
    let request =
        format!("POST / HTTP/1.1\r\nhost: ghost.{APPS_DOMAIN}\r\ncontent-length: {}\r\n\r\n{hidden}", hidden.len());
    let out = raw(&stack, &format!("ghost.{APPS_DOMAIN}"), request.as_bytes()).await;
    assert_eq!(statuses(&out), ["HTTP/1.1 404 Not Found"], "{out}");
    assert_eq!(a.requests(), before);
}

/// An app's response head may be 64 KiB (compute.md): a session in chunked cookies is more
/// than 20 KiB of `Set-Cookie`. Reads from apps take 16 KiB at a time; a head collects over
/// several, and the body after it arrives whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn app_response_heads_up_to_64_kib_pass() {
    use oxarium_http_router_testkit::upstream::{full, handler};
    let stack = Stack::start(&[]).await;
    let body: bytes::Bytes = (0..(1u32 << 20)).map(|i| (i % 251) as u8).collect::<Vec<u8>>().into();
    let a = {
        let body = body.clone();
        Upstream::start(handler(move |req| {
            let body = body.clone();
            async move {
                // compute.md "Limits": up to 64 KiB always passes, over 128 KiB never.
                let cookies = if req.uri().path() == "/huge" { 34 } else { 10 };
                let mut r = http::Response::builder().status(200);
                for i in 0..cookies {
                    r = r.header("set-cookie", format!("session.{i}={}; Path=/", "c".repeat(4000)));
                }
                r.body(full(body)).unwrap()
            }
        }))
        .await
    };
    let host = stack.app("alpha", a.addr).await;
    let mut conn = stack.h1(&host).await;
    let r = conn.get(&host, "/").await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.headers.get_all("set-cookie").iter().count(), 10, "40 KiB of cookies");
    assert_eq!(r.body, body, "the body after a head of several reads");
    // Over 128 KiB (34 cookies of 4 KiB): the app's answer is refused.
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get(&host, "/huge").await.unwrap().status, 502);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_heads_are_limited_in_size() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", a.addr).await;

    // 20 KiB of headers pass, 40 KiB do not (the limit is 32 KiB).
    let mut conn = stack.h1(&host).await;
    let req = client::request(Method::GET, &host, "/")
        .header("x-big", "a".repeat(20 * 1024))
        .body(client::no_body())
        .unwrap();
    assert_eq!(conn.send(req).await.unwrap().status, 200);
    let out = raw(
        &stack,
        &host,
        format!("GET / HTTP/1.1\r\nhost: {host}\r\nx-big: {}\r\n\r\n", "a".repeat(40 * 1024)).as_bytes(),
    )
    .await;
    assert!(out.starts_with("HTTP/1.1 431 "), "{}", &out[..out.len().min(200)]);
    // Many small headers hit the same limit.
    let many: String = (0..4000).map(|i| format!("x-h{i}: 0123456789\r\n")).collect();
    let out = raw(&stack, &host, format!("GET / HTTP/1.1\r\nhost: {host}\r\n{many}\r\n").as_bytes()).await;
    assert!(out.starts_with("HTTP/1.1 431 "), "{}", &out[..out.len().min(200)]);
    // A request line that never ends.
    let out =
        raw(&stack, &host, format!("GET /{} HTTP/1.1\r\nhost: {host}\r\n\r\n", "a".repeat(40 * 1024)).as_bytes()).await;
    assert!(out.starts_with("HTTP/1.1 414 ") || out.starts_with("HTTP/1.1 431 "), "{}", &out[..out.len().min(200)]);

    // HTTP/2: the header list is limited too.
    let mut h2 = stack.h2(&host).await;
    assert_eq!(h2.get(&host, "/").await.unwrap().status, 200);
    let req =
        H2::request(Method::GET, &host, "/").header("x-big", "a".repeat(40 * 1024)).body(client::no_body()).unwrap();
    // Refused with 431, or the stream is reset.
    if let Ok(r) = h2.send(req).await {
        assert_eq!(r.status, 431);
    }
    assert_eq!(a.requests(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_request_heads_and_handshakes_time_out() {
    let stack = Stack::start(&[
        ("OXARIUM_HTTP_ROUTER_HEADER_TIMEOUT_MS", "1500"),
        ("OXARIUM_HTTP_ROUTER_TLS_HANDSHAKE_TIMEOUT_MS", "1500"),
    ])
    .await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", a.addr).await;

    // A head that trickles in is cut off (slowloris), however regularly
    // its bytes arrive.
    let tls = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    let (mut reader, mut writer) = tokio::io::split(tls);
    let started = Instant::now();
    writer.write_all(format!("GET / HTTP/1.1\r\nhost: {host}\r\n").as_bytes()).await.unwrap();
    let feeder = tokio::spawn(async move {
        for _ in 0..300 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            if writer.write_all(b"x-slow: 1\r\n").await.is_err() {
                break;
            }
        }
    });
    let mut out = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(20), reader.read_to_end(&mut out)).await;
    feeder.abort();
    assert!(closed.is_ok(), "the connection stayed open");
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(1200) && elapsed < Duration::from_secs(20), "{elapsed:?}");
    let out = String::from_utf8_lossy(&out);
    assert!(out.is_empty() || out.starts_with("HTTP/1.1 408 "), "{out}");

    // The same on the plain listeners.
    for addr in [stack.http, stack.internal] {
        let mut tcp = client::tcp_connect(addr, None).await.unwrap();
        tcp.write_all(b"GET / HTTP/1.1\r\nhost: x").await.unwrap();
        let started = Instant::now();
        let mut out = Vec::new();
        let closed = tokio::time::timeout(Duration::from_secs(20), tcp.read_to_end(&mut out)).await;
        assert!(closed.is_ok(), "the connection stayed open");
        assert!(started.elapsed() >= Duration::from_millis(1200), "{:?}", started.elapsed());
    }

    // A connection that never starts the TLS handshake is closed.
    let mut tcp = client::tcp_connect(stack.https, None).await.unwrap();
    let started = Instant::now();
    let mut out = Vec::new();
    let closed = tokio::time::timeout(Duration::from_secs(20), tcp.read_to_end(&mut out)).await;
    assert!(closed.is_ok(), "the connection stayed open");
    assert!(started.elapsed() >= Duration::from_millis(1200));
    assert!(out.is_empty());

    // An idle keep-alive connection is closed after the same time; a busy
    // one is not.
    let mut conn = stack.h1(&host).await;
    for _ in 0..4 {
        assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
        tokio::time::sleep(Duration::from_millis(400)).await;
    }
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(conn.get(&host, "/").await.is_err());
    assert_eq!(a.requests(), 4);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn private_keys_appear_in_no_log_line() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", a.addr).await;
    let mut keys = vec![stack.wildcard.key_pem.clone()];

    // More certificates: a new one, a renewed one, a broken one.
    let custom = "shop.example.test";
    let exact = stack.sites.site(&[custom]);
    let renewed = stack.sites.site(&[&format!("*.{APPS_DOMAIN}")]);
    let mismatched = stack.sites.site(&[custom]);
    keys.extend([exact.key_pem.clone(), renewed.key_pem.clone(), mismatched.key_pem.clone()]);
    stack
        .update(|r| {
            r.certificate(CertSpec::new("exact", &[custom], &exact));
            r.certificate(CertSpec::new("wild", &[&format!("*.{APPS_DOMAIN}")], &renewed));
            let mut broken = CertSpec::new("broken", &["broken.example.test"], &exact);
            broken.key_pem = mismatched.key_pem.clone();
            r.certificate(broken);
            let mut garbage = CertSpec::new("garbage", &["garbage.example.test"], &exact);
            garbage.chain_pem = "not a certificate".into();
            r.certificate(garbage);
            r.host(custom, "alpha", Some("exact"));
        })
        .await;

    // A snapshot the router cannot parse, with a key where it does not
    // belong (the parser's own message would quote it).
    let mut malformed = stack.cp.snapshot();
    malformed["generation"] = serde_json::json!(stack.cp.generation() + 1);
    malformed["certificates"][0]["names"] = serde_json::json!(exact.key_pem);
    malformed["hosts"] = serde_json::json!(exact.key_pem);
    stack.cp.set_raw_body(Some(malformed.to_string()));
    tokio::time::sleep(Duration::from_millis(1500)).await;
    stack.cp.set_raw_body(None);
    stack.sync().await;

    // Traffic, successful and not.
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    let mut conn = stack.h1(custom).await;
    assert_eq!(conn.get(custom, "/").await.unwrap().status, 200);
    assert!(H1::tls(stack.https, "broken.example.test", &stack.tls()).await.is_err());
    assert!(H1::tls(stack.https, "nothing.example.test", &stack.tls()).await.is_err());

    let logs = logs();
    // The capture works: the router's own lines are there, including the
    // complaints about the malformed snapshot and the broken certificates.
    assert!(logs.contains("routes updated"), "no router logs were captured");
    assert!(logs.contains("invalid snapshot JSON"));
    assert!(logs.contains("certificate broken"));
    assert!(logs.contains("certificate garbage"));
    // No PEM armour of a key, and no line of any key's base64 body.
    assert!(!logs.contains("PRIVATE KEY"), "a private key was logged");
    for key in &keys {
        for line in key.lines().filter(|l| !l.starts_with("-----") && l.len() >= 16) {
            assert!(!logs.contains(line), "part of a private key was logged");
        }
    }
    // Debug output of the route store does not hold them either.
    let debug = format!("{:?}", stack.router.routes);
    assert!(!debug.contains("PRIVATE KEY"));
    // And nothing was written next to the identity files.
    let written: Vec<_> = std::fs::read_dir(&stack.router.config.identity_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(written.len(), 3, "{written:?}");
}
