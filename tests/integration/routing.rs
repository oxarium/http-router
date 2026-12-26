//! Host routing on the `https` listener, the `http` listener and the
//! health endpoint.

use std::time::Duration;

use http::Method;
use oxarium_http_router_testkit::client::{self, H1, H2, no_body};
use oxarium_http_router_testkit::routes::{HostSpec, ServiceSpec, UpstreamSpec};
use oxarium_http_router_testkit::upstream::{Upstream, echo};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::harness::{APPS_DOMAIN, Stack, app_host, eventually};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn routes_by_host_over_http1_and_http2() {
    let stack = Stack::start(&[]).await;
    let (a, b) = (Upstream::start(echo("a")).await, Upstream::start(echo("b")).await);
    let host_a = stack.app("alpha", a.addr).await;
    let host_b = stack.app("beta", b.addr).await;

    let mut conn = stack.h1(&host_a).await;
    let r = conn.get(&host_a, "/hello?x=1").await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["name"], "a");
    assert_eq!(r.json()["path"], "/hello?x=1");
    assert_eq!(r.json()["version"], "HTTP/1.1");
    // The same connection serves more requests.
    assert_eq!(conn.get(&host_a, "/again").await.unwrap().json()["path"], "/again");

    let mut conn = stack.h1(&host_b).await;
    assert_eq!(conn.get(&host_b, "/").await.unwrap().json()["name"], "b");

    // HTTP/2 to the client, HTTP/1.1 to the upstream.
    let mut h2 = stack.h2(&host_a).await;
    let r = h2.get(&host_a, "/over-h2").await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["name"], "a");
    assert_eq!(r.json()["path"], "/over-h2");
    assert_eq!(r.json()["version"], "HTTP/1.1");
    assert_eq!(r.json()["headers"]["host"][0], host_a);
    // Several streams at once.
    let mut streams = Vec::new();
    for i in 0..10 {
        let mut handle = h2.handle();
        let host = host_a.clone();
        streams.push(tokio::spawn(async move {
            let req = H2::request(Method::POST, &host, &format!("/s/{i}"))
                .body(client::body(vec![b'x'; 1000 * (i + 1)]))
                .unwrap();
            let resp = handle.send_request(req).await.unwrap();
            let body = http_body_util::BodyExt::collect(resp.into_body()).await.unwrap().to_bytes();
            serde_json::from_slice::<serde_json::Value>(&body).unwrap()
        }));
    }
    for (i, s) in streams.into_iter().enumerate() {
        let v = s.await.unwrap();
        assert_eq!(v["path"], format!("/s/{i}"));
        assert_eq!(v["body_len"], 1000 * (i + 1));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_hosts_and_mismatched_names() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", a.addr).await;

    // Covered by the wildcard certificate, but no such host: 404.
    let ghost = app_host("ghost");
    let mut conn = stack.h1(&ghost).await;
    let r = conn.get(&ghost, "/").await.unwrap();
    assert_eq!(r.status, 404);
    assert_eq!(r.header("x-oxarium-error"), Some("unknown_host"));
    assert!(r.header("x-request-id").is_some_and(|id| id.len() == 32));
    assert!(r.text().contains("404"));

    // No certificate for the name: the handshake is refused.
    assert!(H1::tls(stack.https, "www.elsewhere.test", &stack.tls()).await.is_err());
    // Two labels below the wildcard are not covered either.
    assert!(H1::tls(stack.https, &format!("a.b.{APPS_DOMAIN}"), &stack.tls()).await.is_err());
    // SNI is required (no host here is an address: tls.rs).
    assert!(client::tls_connect(stack.https, &host, &stack.tls().without_sni()).await.is_err());

    // `Host` must match the server name of the connection.
    let mut conn = stack.h1(&ghost).await;
    let r = conn.get(&host, "/").await.unwrap();
    assert_eq!(r.status, 421);
    assert_eq!(r.header("x-oxarium-error"), Some("misdirected_request"));
    let mut h2 = stack.h2(&ghost).await;
    assert_eq!(h2.get(&host, "/").await.unwrap().status, 421);
    assert_eq!(a.requests(), 0);

    // Host matching ignores case and the port.
    let mut conn = stack.h1(&host).await;
    let r = conn.get(&format!("{}:443", host.to_uppercase()), "/").await.unwrap();
    assert_eq!(r.status, 200);

    // TLS 1.2 clients are served too.
    let mut conn = H1::tls(stack.https, &host, &stack.tls().tls12_only()).await.unwrap();
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn round_robin_over_running_replicas_only() {
    let stack = Stack::start(&[]).await;
    let (a, b, c) =
        (Upstream::start(echo("a")).await, Upstream::start(echo("b")).await, Upstream::start(echo("c")).await);
    let host = app_host("web");
    stack
        .update(|r| {
            r.service(
                ServiceSpec::new("web", "env-a", "web")
                    .upstream(UpstreamSpec::running("web-1", a.addr))
                    .upstream(UpstreamSpec::running("web-2", b.addr))
                    .upstream(UpstreamSpec::running("web-3", c.addr).state("draining")),
            );
            r.host(&host, "web", Some("wild"));
        })
        .await;
    let mut conn = stack.h1(&host).await;
    let mut names = Vec::new();
    for _ in 0..6 {
        names.push(conn.get(&host, "/").await.unwrap().json()["name"].as_str().unwrap().to_owned());
    }
    assert_eq!(names.iter().filter(|n| *n == "a").count(), 3, "{names:?}");
    assert_eq!(names.iter().filter(|n| *n == "b").count(), 3, "{names:?}");
    assert_ne!(names[0], names[1]);
    assert_eq!(c.requests(), 0, "a draining upstream got a request");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_connections_are_reused_and_closed_when_idle() {
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_UPSTREAM_IDLE_TIMEOUT_MS", "2000")]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", a.addr).await;
    let mut conn = stack.h1(&host).await;
    for _ in 0..5 {
        assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    }
    // Bodies in both directions do not prevent reuse.
    let req = client::request(Method::POST, &host, "/upload").body(client::body(vec![b'x'; 70_000])).unwrap();
    assert_eq!(conn.send(req).await.unwrap().json()["body_len"], 70_000);
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    assert_eq!(a.requests(), 7);
    assert_eq!(a.connections(), 1, "the upstream connection was not reused");
    assert_eq!(stack.router.pool.idle_count(), 1);

    // After the idle timeout the pooled connection is closed, so it cannot
    // keep an app awake.
    let router = stack.router.clone();
    eventually("the idle upstream connection to close", Duration::from_secs(20), || {
        let router = router.clone();
        async move { router.pool.idle_count() == 0 }
    })
    .await;
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    assert_eq!(a.connections(), 2);
}

/// Over HTTP/1.1, to the app and to the router's own answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_sent_ahead_are_answered_in_their_order() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("ahead", a.addr).await;
    let requests: String = (1..=30)
        .map(|n| {
            let last = if n == 30 { "connection: close\r\n" } else { "" };
            let (method, body) = match n % 3 {
                0 => ("GET", "\r\n"),
                1 => ("POST", "content-length: 4\r\n\r\nbody"),
                _ => ("POST", "transfer-encoding: chunked\r\n\r\n4\r\nbody\r\n0\r\n\r\n"),
            };
            format!("{method} /{n} HTTP/1.1\r\nhost: {host}\r\n{last}{body}")
        })
        .collect();
    // The numbers that follow `before` in the answers.
    let numbers = |answers: &[u8], before: &str| -> Vec<u32> {
        let answers = String::from_utf8_lossy(answers).into_owned();
        let after = answers.split(before).skip(1);
        after.map(|rest| rest.split(|c: char| !c.is_ascii_digit()).next().unwrap().parse().unwrap()).collect()
    };
    let all: Vec<u32> = (1..=30).collect();
    let mut stream = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    let answers = client::raw_exchange(&mut stream, requests.as_bytes(), Duration::from_secs(10)).await;
    assert_eq!(numbers(&answers, "\"path\":\"/"), all, "{}", String::from_utf8_lossy(&answers));
    assert_eq!(a.requests(), 30);
    let mut stream = client::tcp_connect(stack.http, None).await.unwrap();
    let answers = client::raw_exchange(&mut stream, requests.as_bytes(), Duration::from_secs(10)).await;
    assert_eq!(numbers(&answers, &format!("location: https://{host}/")), all, "{}", String::from_utf8_lossy(&answers));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirect_to_another_domain_of_the_service() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let apex = app_host("apex");
    let www = app_host("www");
    stack
        .update(|r| {
            r.service(ServiceSpec::new("web", "env-a", "web").upstream(UpstreamSpec::running("web-1", a.addr)));
            r.host(&apex, "web", Some("wild"));
            r.hosts.push(HostSpec {
                hostname: www.clone(),
                service_id: "web".into(),
                certificate_id: Some("wild".into()),
                redirect_to: Some(apex.clone()),
                moved_to: None,
                paths: Vec::new(),
            });
        })
        .await;
    let mut conn = stack.h1(&www).await;
    let r = conn.get(&www, "/docs?page=2").await.unwrap();
    assert_eq!(r.status, 308);
    assert_eq!(r.header("location"), Some(format!("https://{apex}/docs?page=2").as_str()));
    assert_eq!(a.requests(), 0);
}

/// The server has other names now: who opens a page at an old one is sent on, programs are served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_at_a_former_name_has_its_new_address() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let (was, now) = (app_host("was"), "https://web-p4k9.apps.example.com:8443");
    stack
        .update(|r| {
            r.service(ServiceSpec::new("web", "env-a", "web").upstream(UpstreamSpec::running("web-1", a.addr)));
            r.host(&was, "web", Some("wild"));
            r.hosts.last_mut().unwrap().moved_to = Some(now.to_owned());
        })
        .await;
    let mut conn = stack.h1(&was).await;
    let request = |method: Method, mode: &str| {
        client::request(method, &was, "/docs?page=2")
            .header("accept", "text/html")
            .header("sec-fetch-mode", mode)
            .body(client::no_body())
            .unwrap()
    };
    let r = conn.send(request(Method::GET, "navigate")).await.unwrap();
    assert_eq!(r.status, 307);
    assert_eq!(r.header("location"), Some(format!("{now}/docs?page=2").as_str()));
    assert_eq!(r.header("cache-control"), Some("no-store"));
    assert_eq!(a.requests(), 0);
    for request in [request(Method::GET, "cors"), request(Method::POST, "navigate")] {
        assert_eq!(conn.send(request).await.unwrap().status, 200);
    }
    assert_eq!(conn.get(&was, "/hooks").await.unwrap().status, 200, "a program that accepts anything");
    assert_eq!(a.requests(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_listener_answers_acme_and_redirects() {
    let stack = Stack::start(&[]).await;
    stack
        .update(|r| {
            r.acme_challenges.push(("shop.example.test".into(), "tok-1_A".into(), "tok-1_A.thumbprint".into()));
        })
        .await;
    let mut conn = H1::plain(stack.http, None).await.unwrap();

    let r = conn.get("shop.example.test", "/.well-known/acme-challenge/tok-1_A").await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.text(), "tok-1_A.thumbprint");
    // Only for the hostname the challenge belongs to, and only known tokens.
    assert_eq!(conn.get("other.example.test", "/.well-known/acme-challenge/tok-1_A").await.unwrap().status, 404);
    assert_eq!(conn.get("shop.example.test", "/.well-known/acme-challenge/unknown").await.unwrap().status, 404);

    // Everything else goes to https with the same host, path and query.
    let r = conn.get("Shop.Example.test:80", "/cart?id=7").await.unwrap();
    assert_eq!(r.status, 308);
    assert_eq!(r.header("location"), Some("https://shop.example.test/cart?id=7"));
    let req = client::request(Method::POST, "shop.example.test", "/submit").body(client::body("a=1")).unwrap();
    let r = conn.send(req).await.unwrap();
    assert_eq!(r.status, 308);
    assert_eq!(r.header("location"), Some("https://shop.example.test/submit"));

    // A challenge that is withdrawn is no longer answered.
    stack.update(|r| r.acme_challenges.clear()).await;
    let mut conn = H1::plain(stack.http, None).await.unwrap();
    assert_eq!(conn.get("shop.example.test", "/.well-known/acme-challenge/tok-1_A").await.unwrap().status, 404);

    // Requests without a usable Host are refused.
    let req = http::Request::builder().uri("/").body(no_body()).unwrap();
    assert_eq!(conn.send(req).await.unwrap().status, 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirects_name_a_non_default_https_port() {
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_PUBLIC_HTTPS_PORT", "8443")]).await;
    let mut conn = H1::plain(stack.http, None).await.unwrap();
    let r = conn.get("shop.example.test", "/x").await.unwrap();
    assert_eq!(r.header("location"), Some("https://shop.example.test:8443/x"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_endpoint() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    stack.app("alpha", a.addr).await;
    let mut s = tokio::net::TcpStream::connect(stack.health).await.unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n").await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 200 OK"), "{out}");
    let body: serde_json::Value = serde_json::from_str(out.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(body["status"], "ok");
    assert_eq!(body["routes_loaded"], true);
    assert_eq!(body["hosts"], 1);
    assert_eq!(body["services"], 1);
    assert_eq!(body["certificates"], 1);
    assert!(oxarium_http_router::listener::healthcheck(stack.health).await);

    stack.router.begin_shutdown();
    let mut s = tokio::net::TcpStream::connect(stack.health).await.unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n").await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    assert!(out.starts_with("HTTP/1.1 503"), "{out}");
}

/// 300 clients at once against one app that answers in 2-5 ms: the connections to the app that
/// come back together stay pooled, so the router never opens more than there are clients, also
/// past what it keeps for idle ones alone (256 here). Each one closed and opened again would
/// cost a connect, an accept, a task on both sides and a port in TIME_WAIT for a minute (about
/// 470 a second to one address and `connect` fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_busy_app_keeps_its_connections() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    use oxarium_http_router_testkit::upstream::{handler, text};

    const CLIENTS: usize = 300;
    // Room for 300 requests at once from one address.
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_MEMORY_BYTES", "268435456")]).await;
    let n = Arc::new(AtomicU64::new(0));
    let app = Upstream::start(handler(move |_req| {
        let n = n.clone();
        async move {
            let ms = 2 + n.fetch_add(1, Ordering::Relaxed) % 4;
            tokio::time::sleep(Duration::from_millis(ms)).await;
            text(200, "ok")
        }
    }))
    .await;
    let host = app_host("busy");
    stack
        .update(|r| {
            let mut s = ServiceSpec::new("busy", "env-a", "busy").upstream(UpstreamSpec::running("busy-1", app.addr));
            s.max_requests = None;
            r.service(s);
            r.host(&host, "busy", Some("wild"));
        })
        .await;
    let mut conns = Vec::with_capacity(CLIENTS);
    for _ in 0..CLIENTS {
        conns.push(stack.h1(&host).await);
    }
    let stop = Arc::new(AtomicBool::new(false));
    let failed = Arc::new(AtomicU64::new(0));
    let mut tasks = Vec::new();
    for mut c in conns {
        let (stop, failed, host) = (stop.clone(), failed.clone(), host.clone());
        tasks.push(tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                if !c.get(&host, "/").await.is_ok_and(|r| r.status == 200) {
                    failed.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }
    tokio::time::sleep(Duration::from_secs(4)).await;
    stop.store(true, Ordering::Relaxed);
    for t in tasks {
        t.await.unwrap();
    }
    let (opened, asked) = (app.connections(), app.requests());
    eprintln!(
        "{CLIENTS} clients, 4 s: {asked} requests, {opened} connections opened to the app, {:.1} per 1 000 requests",
        opened as f64 * 1000.0 / asked.max(1) as f64
    );
    assert_eq!(failed.load(Ordering::Relaxed), 0, "every request answered");
    assert!(asked > 3_000, "the app was busy ({asked} requests)");
    // Never more open at once than the clients and a tenth, and few opened per request (what a
    // slow runner cannot change).
    let most = app.most_open();
    assert!(most <= CLIENTS + CLIENTS / 10, "{most} connections open at once to the app for {CLIENTS} clients");
    assert!(opened * 1000 <= asked * 10, "{opened} connections opened to the app for {asked} requests");
}
