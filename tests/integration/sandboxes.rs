//! Ports of sandboxes at names of their own: who gets in, what the program there sees, and what it may do.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use http::{Method, Response};
use oxarium_http_router_testkit::client::{self, H2, Resp};
use oxarium_http_router_testkit::routes::SandboxSpec;
use oxarium_http_router_testkit::upstream::{self, Reserved, Resetting, Upstream, echo, handler, ws_echo};
use serde_json::json;
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;

use crate::harness::{Stack, app_host, eventually};
use crate::streaming::ws_roundtrip;

const NAME: &str = "sbx-k3v9x2m7qa4p8w1z";
const KEY: &str = "Zm9yIHRlc3RzLCAzMiBieXRlcyBvZiBhIGtleSEhISE";
const COOKIE: &str = "__Host-oxa_sandbox=Zm9yIHRlc3RzLCAzMiBieXRlcyBvZiBhIGtleSEhISE";
/// What a program sends that has the key.
const SAYS_KEY: [(&str, &str); 1] = [("x-oxarium-sandbox-key", KEY)];

/// Leads the name of a port to `addr`.
async fn opened(stack: &Stack, addr: SocketAddr) -> String {
    let host = app_host(NAME);
    stack
        .update(|r| {
            r.sandbox(SandboxSpec::new(&host, addr, KEY));
        })
        .await;
    host
}

/// A request without a body on a connection of its own.
async fn asks(stack: &Stack, method: Method, host: &str, path: &str, fields: &[(&str, &str)]) -> Resp {
    let request = fields.iter().fold(client::request(method, host, path), |r, (name, value)| r.header(*name, *value));
    stack.h1(host).await.send(request.body(client::no_body()).unwrap()).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_its_key_a_port_is_like_a_name_that_nobody_has() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(echo("sandbox")).await;
    let host = opened(&stack, app.addr).await;
    let answer = async |method: Method, host: &str, path: &str, fields: &[(&str, &str)]| {
        let mut r = asks(&stack, method, host, path, fields).await;
        assert!(r.headers.remove("x-request-id").is_some());
        r.headers.remove("date");
        (r.status, format!("{:?}", r.headers), r.text())
    };
    let nobodys = answer(Method::GET, &app_host("sbx-0000000000000000"), "/", &[]).await;
    assert_eq!(nobodys.0, 404);
    let wrong = KEY.replace('Z', "Y");
    let (path, cookie) = (format!("/?key={wrong}"), format!("__Host-oxa_sandbox={wrong}"));
    for (path, fields) in [
        ("/", vec![]),
        (&*path, vec![]),
        ("/", vec![("x-oxarium-sandbox-key", &*wrong)]),
        ("/", vec![("cookie", &*cookie)]),
    ] {
        assert_eq!(answer(Method::GET, &host, path, &fields).await, nobodys, "{path} {fields:?}");
    }
    // In an address the key opens a page, and sends nothing.
    assert_eq!(answer(Method::POST, &host, &format!("/?key={KEY}"), &[]).await, nobodys);
    assert_eq!((app.requests(), app.connections()), (0, 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_key_in_an_address_becomes_a_cookie() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(echo("sandbox")).await;
    let host = opened(&stack, app.addr).await;
    let r = asks(&stack, Method::GET, &host, &format!("/a/b?x=1&key={KEY}&y=2"), &[("cookie", "a=1")]).await;
    assert_eq!((r.status, r.header("location")), (303, Some(&*format!("https://{host}/a/b?x=1&y=2"))));
    assert_eq!(r.header("set-cookie"), Some(&*format!("{COOKIE}; Path=/; Secure; HttpOnly; SameSite=Lax")));
    assert_eq!((r.header("referrer-policy"), r.header("cache-control")), (Some("no-referrer"), Some("no-store")));
    assert_eq!(app.requests(), 0);

    // The browser goes on with it, and the page there asks for more.
    let mut h2 = stack.h2(&host).await;
    for (method, site) in [(Method::GET, "none"), (Method::POST, "same-origin")] {
        let next = H2::request(method, &host, "/a/b?x=1&y=2").header("cookie", "a=1").header("cookie", COOKIE);
        let r = h2.send(next.header("sec-fetch-site", site).body(client::no_body()).unwrap()).await.unwrap();
        assert_eq!((r.status, &r.json()["path"]), (200, &json!("/a/b?x=1&y=2")));
        assert_eq!(r.json()["headers"]["cookie"], json!(["a=1"]));
        assert_eq!(r.json()["headers"]["x-forwarded-host"], json!([host]));
        assert!(!r.text().contains(KEY), "{}", r.text());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_says_the_key_in_a_header() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(echo("sandbox")).await;
    let host = opened(&stack, app.addr).await;
    let request = client::request(Method::PUT, &host, "/api?key=mine").header("x-oxarium-sandbox-key", KEY);
    let r = stack.h1(&host).await.send(request.body(client::body("x=1")).unwrap()).await.unwrap();
    let seen = r.json();
    assert_eq!((r.status, &seen["path"], &seen["body_len"]), (200, &json!("/api?key=mine"), &json!(3)));
    assert!(!r.text().contains(KEY) && seen["headers"].get("x-oxarium-sandbox-key").is_none(), "{seen}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_page_of_another_sandbox_cannot_use_the_cookie() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(ws_echo("sandbox")).await;
    let host = opened(&stack, app.addr).await;
    let (own, other) = (format!("https://{host}"), format!("https://{}", app_host("sbx-anothersandboxes")));
    let sends = async |fields: &[(&str, &str)]| {
        asks(&stack, Method::POST, &host, "/", &[fields, &[("cookie", COOKIE)]].concat()).await.status
    };
    assert_eq!(sends(&[("origin", &other), ("sec-fetch-site", "same-site"), ("sec-fetch-mode", "cors")]).await, 404);
    assert_eq!(sends(&[("origin", &other)]).await, 404);
    assert_eq!(app.requests(), 0);
    assert_eq!(sends(&[("origin", &own), ("sec-fetch-site", "same-origin")]).await, 200);

    for (origin, answer) in [(&other, "HTTP/1.1 404 "), (&own, "HTTP/1.1 101 ")] {
        let mut stream = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
        let asked = format!(
            "GET /socket HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: {origin}\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\nCookie: {COOKIE}\r\n\r\n"
        );
        stream.write_all(asked.as_bytes()).await.unwrap();
        let head = client::read_head(&mut stream).await.unwrap();
        assert!(head.starts_with(answer), "{origin}: {head}");
        if answer.contains("101") {
            ws_roundtrip(&mut stream, b"hello").await;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_can_be_asked_as_localhost() {
    let stack = Stack::start(&[]).await;
    let describes = echo("sandbox");
    let app = Upstream::start(handler(move |request| {
        let describes = describes.clone();
        async move {
            // `/go?<url>` leads there.
            match request.uri().query().map(str::to_owned) {
                Some(url) => Response::builder().status(302).header("location", url).body(upstream::empty()).unwrap(),
                None => describes(request).await,
            }
        }
    }))
    .await;
    let host = opened(&stack, app.addr).await;
    let (real, local) = (format!("https://{host}"), format!("localhost:{}", app.addr.port()));
    let page = format!("{real}/page?a=1");
    let from_its_page = [SAYS_KEY[0], ("origin", &*real), ("referer", &*page)];
    let asked = async |fields: &[(&str, &str)]| {
        let seen = asks(&stack, Method::POST, &host, "/", fields).await.json();
        let field = |name: &str| seen["headers"][name][0].as_str().map(str::to_owned);
        ["host", "origin", "referer", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-for"].map(field)
    };
    let said = |fields: [Option<&str>; 6]| fields.map(|f| f.map(str::to_owned));
    let usual = [Some(&*host), Some(&*real), Some(&*page), Some(&*host), Some("https"), Some("127.0.0.1")];
    assert_eq!(asked(&from_its_page).await, said(usual));

    let mut port = SandboxSpec::new(&host, app.addr, KEY);
    port.as_localhost = true;
    stack
        .update(|r| {
            r.sandbox(port);
        })
        .await;
    let (origin, page) = (format!("http://{local}"), format!("http://{local}/page?a=1"));
    let as_local = [Some(&*local), Some(&*origin), Some(&*page), None, None, Some("127.0.0.1")];
    assert_eq!(asked(&from_its_page).await, said(as_local));
    // Who asks from elsewhere is not hidden from it.
    let elsewhere = [SAYS_KEY[0], ("origin", "https://shop.example.com")];
    assert_eq!(asked(&elsewhere).await[1].as_deref(), Some("https://shop.example.com"));

    for (to, leads) in [
        (format!("http://{local}/login?next=/"), format!("{real}/login?next=/")),
        ("/login".to_owned(), "/login".to_owned()),
        ("http://localhost:1/".to_owned(), "http://localhost:1/".to_owned()),
    ] {
        let r = asks(&stack, Method::GET, &host, &format!("/go?{to}"), &SAYS_KEY).await;
        assert_eq!((r.status, r.header("location")), (302, Some(&*leads)));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_there_cannot_take_the_cookie_away() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(handler(|_| async {
        Response::builder()
            .header("set-cookie", "__Host-oxa_sandbox=x; Path=/; Secure")
            .header("set-cookie", "everywhere=1; Domain=apps.oxarium.test")
            .header("set-cookie", "mine=2")
            .body(upstream::empty())
            .unwrap()
    }))
    .await;
    let host = opened(&stack, app.addr).await;
    let r = asks(&stack, Method::GET, &host, "/", &SAYS_KEY).await;
    assert_eq!(r.headers.get_all("set-cookie").iter().collect::<Vec<_>>(), ["mine=2"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_port_where_nothing_listens_says_so_at_once() {
    let stack = Stack::start(&[]).await;
    let nothing = Reserved::new();
    let host = opened(&stack, nothing.addr).await;
    for method in [Method::GET, Method::POST] {
        let begun = Instant::now();
        let r = asks(&stack, method, &host, "/", &SAYS_KEY).await;
        assert_eq!((r.status, r.header("x-oxarium-error")), (502, Some("nothing_listens")));
        assert!(r.text().contains("listen on 0.0.0.0, not on 127.0.0.1"), "{}", r.text());
        assert!(begun.elapsed() < Duration::from_secs(5), "{:?}", begun.elapsed());
    }
    let app = nothing.start(echo("sandbox"));
    assert_eq!(asks(&stack, Method::GET, &host, "/", &SAYS_KEY).await.status, 200);
    assert_eq!(app.requests(), 1);

    let hangs_up = Resetting::start().await;
    let host = opened(&stack, hangs_up.addr).await;
    let r = asks(&stack, Method::GET, &host, "/", &SAYS_KEY).await;
    assert_eq!((r.status, r.header("x-oxarium-error")), (502, Some("upstream_failed")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_port_has_limits_of_its_own() {
    let stack = Stack::start(&[]).await;
    let gate = Arc::new(Semaphore::new(0));
    let app = {
        let gate = gate.clone();
        Upstream::start(handler(move |_| {
            let gate = gate.clone();
            async move {
                let _permit = gate.acquire().await;
                upstream::text(200, "done")
            }
        }))
        .await
    };
    let host = app_host(NAME);
    let mut port = SandboxSpec::new(&host, app.addr, KEY);
    (port.max_requests, port.max_body_bytes) = (Some(1), Some(10));
    stack
        .update(|r| {
            r.sandbox(port.clone());
        })
        .await;
    let sends = |body: &'static str| {
        client::request(Method::POST, &host, "/").header(SAYS_KEY[0].0, KEY).body(client::body(body)).unwrap()
    };
    let r = stack.h1(&host).await.send(sends("eleven byte")).await.unwrap();
    assert_eq!((r.status, r.header("x-oxarium-error")), (413, Some("body_too_large")));

    let mut first = stack.h1(&host).await;
    let waits = first.send(sends("ten  bytes"));
    let others = async {
        eventually("the first to be there", Duration::from_secs(20), || async { app.requests() == 1 }).await;
        let r = asks(&stack, Method::GET, &host, "/", &SAYS_KEY).await;
        assert_eq!((r.status, r.header("x-oxarium-error")), (503, Some("too_many_requests")));
        // New routes do not count from the beginning.
        stack
            .update(|r| {
                r.sandbox(port.clone());
            })
            .await;
        assert_eq!(asks(&stack, Method::GET, &host, "/", &SAYS_KEY).await.status, 503);
        gate.add_permits(10);
    };
    let (r, ()) = tokio::join!(waits, others);
    assert_eq!((r.unwrap().status, app.requests()), (200, 1));
    assert_eq!(asks(&stack, Method::GET, &host, "/", &SAYS_KEY).await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_port_goes_with_its_sandbox_and_is_in_no_report() {
    let stack = Stack::start(&[]).await;
    let (app, sandbox) = (Upstream::start(echo("app")).await, Upstream::start(echo("sandbox")).await);
    let other = stack.app("alpha", app.addr).await;
    let host = opened(&stack, sandbox.addr).await;
    assert_eq!(asks(&stack, Method::GET, &host, "/", &SAYS_KEY).await.status, 200);
    assert_eq!(asks(&stack, Method::GET, &other, "/", &[]).await.status, 200);
    eventually("a report", Duration::from_secs(20), || async { !stack.reports_for("alpha").is_empty() }).await;
    let all = serde_json::to_string(&stack.cp.reports()).unwrap();
    assert!(!all.contains(NAME), "{all}");

    stack.update(|r| r.sandboxes.clear()).await;
    let r = asks(&stack, Method::GET, &host, "/", &SAYS_KEY).await;
    assert_eq!((r.status, r.header("x-oxarium-error")), (404, Some("unknown_host")));
    assert_eq!(sandbox.requests(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_app_that_has_the_name_has_it_alone() {
    let stack = Stack::start(&[]).await;
    let (app, sandbox) = (Upstream::start(echo("app")).await, Upstream::start(echo("sandbox")).await);
    let host = stack.app(NAME, app.addr).await;
    assert_eq!(opened(&stack, sandbox.addr).await, host);
    assert_eq!(asks(&stack, Method::GET, &host, "/", &[]).await.json()["name"], "app");
    let r = asks(&stack, Method::GET, &host, "/", &SAYS_KEY).await;
    assert_eq!((r.json()["name"].as_str(), sandbox.requests()), (Some("app"), 0));
}
