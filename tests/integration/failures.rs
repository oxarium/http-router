//! The failure mapping and the limits of `compute.md`.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use http::Method;
use http_body_util::BodyExt;
use oxarium_http_router_testkit::client::{self, H1, Resp};
use oxarium_http_router_testkit::fakeagent::{FakeAgent, WakeFn, WakeReply};
use oxarium_http_router_testkit::routes::{ServiceSpec, UpstreamSpec};
use oxarium_http_router_testkit::upstream::{self, ChannelBody, Reserved, Resetting, Upstream, echo, handler, ws_echo};

use crate::harness::{Stack, app_host, eventually, logs};
use crate::streaming::{ws_handshake, ws_roundtrip};

async fn post(conn: &mut H1, host: &str, path: &str) -> Resp {
    let req = client::request(Method::POST, host, path).body(client::body("x=1")).unwrap();
    conn.send(req).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_is_retried_once_on_another_replica() {
    let stack = Stack::start(&[]).await;
    let good = Upstream::start(echo("good")).await;
    let resetting = Resetting::start().await;
    let host = app_host("web");
    stack
        .update(|r| {
            r.service(
                ServiceSpec::new("web", "env-a", "web")
                    .upstream(UpstreamSpec::running("web-bad", resetting.addr))
                    .upstream(UpstreamSpec::running("web-good", good.addr)),
            );
            r.host(&host, "web", Some("wild"));
        })
        .await;
    let mut conn = stack.h1(&host).await;

    // Whichever replica is tried first, GET and HEAD succeed.
    for i in 0..6 {
        let r = conn.get(&host, &format!("/{i}")).await.unwrap();
        assert_eq!(r.status, 200, "GET {i}: {:?}", r.header("x-oxarium-error"));
        assert_eq!(r.json()["name"], "good");
    }
    let head = client::request(Method::HEAD, &host, "/").body(client::no_body()).unwrap();
    assert_eq!(conn.send(head).await.unwrap().status, 200);
    assert!(resetting.connections() >= 1, "the failing replica was never tried");

    // Other methods are not retried: the request may have been acted on.
    let before = resetting.connections();
    let statuses: Vec<u16> =
        [post(&mut conn, &host, "/a").await, post(&mut conn, &host, "/b").await].iter().map(|r| r.status).collect();
    assert!(statuses.contains(&502) && statuses.contains(&200), "{statuses:?}");
    assert_eq!(resetting.connections(), before + 1);
    let mut failed = None;
    for _ in 0..2 {
        let r = post(&mut conn, &host, "/c").await;
        if r.status == 502 {
            failed = Some(r);
        }
    }
    let failed = failed.expect("one of two POSTs goes to the failing replica");
    assert_eq!(failed.header("x-oxarium-error"), Some("upstream_failed"));
    assert!(failed.text().contains("502 Bad Gateway"));

    // A GET with a body is not retried either.
    let mut statuses = Vec::new();
    for _ in 0..2 {
        let req = client::request(Method::GET, &host, "/").body(client::body("q")).unwrap();
        statuses.push(conn.send(req).await.unwrap().status);
    }
    assert!(statuses.contains(&502), "{statuses:?}");
}

/// A refused connection sent nothing: the request goes to another replica,
/// whatever its method.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_connection_goes_to_another_replica_for_any_method() {
    let stack = Stack::start(&[]).await;
    let good = Upstream::start(echo("good")).await;
    let refused = Reserved::new();
    let host = app_host("web");
    stack
        .update(|r| {
            r.service(
                ServiceSpec::new("web", "env-a", "web")
                    .upstream(UpstreamSpec::running("web-bad", refused.addr))
                    .upstream(UpstreamSpec::running("web-good", good.addr)),
            );
            r.host(&host, "web", Some("wild"));
        })
        .await;
    let mut conn = stack.h1(&host).await;
    for _ in 0..4 {
        assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    }
    for path in ["/a", "/b", "/c"] {
        let r = post(&mut conn, &host, path).await;
        assert_eq!(r.status, 200, "{path}");
        assert_eq!(r.json()["body_len"], 3);
    }
    assert_eq!(good.requests(), 7, "every request reached the good replica, once");
}

/// Every upstream refuses (a platform service restarting, as compose does
/// on an upgrade): requests of any method wait for it, up to
/// `REFUSED_HOLD_MS`, then `502`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_wait_while_every_upstream_refuses() {
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_REFUSED_HOLD_MS", "3000")]).await;
    let reserved = Reserved::new();
    let addr = reserved.addr;
    let host = stack.app("console", addr).await;
    let started = Instant::now();
    let mut conns = Vec::new();
    for _ in 0..4 {
        conns.push(stack.h1(&host).await);
    }
    let pending: Vec<_> = conns
        .into_iter()
        .enumerate()
        .map(|(i, mut conn)| {
            let host = host.clone();
            tokio::spawn(async move {
                if i % 2 == 0 {
                    post(&mut conn, &host, &format!("/{i}")).await
                } else {
                    conn.get(&host, &format!("/{i}")).await.unwrap()
                }
            })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(800)).await;
    // The new process listens on the same address.
    let up = reserved.start(echo("console"));
    for task in pending {
        let r = task.await.unwrap();
        assert_eq!(r.status, 200, "{}", r.text());
        assert_eq!(r.json()["name"], "console");
    }
    assert!(started.elapsed() >= Duration::from_millis(800));
    assert_eq!(up.requests(), 4, "each sent once");

    // A new address in new routes (a recreated container) is used at once.
    drop(up);
    let moved = Upstream::start(echo("moved")).await;
    let mut conn = stack.h1(&host).await;
    let waiting = tokio::spawn(async move { post(&mut conn, &app_host("console"), "/x").await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    stack
        .update(|r| {
            r.service_mut("console").upstreams = vec![UpstreamSpec::running("console-2", moved.addr)];
        })
        .await;
    let r = waiting.await.unwrap();
    assert_eq!((r.status, r.json()["name"].as_str()), (200, Some("moved")));

    // Nobody comes back within the hold: 502, after it.
    let gone = Reserved::new();
    let host = stack.app("gone", gone.addr).await;
    let mut conn = stack.h1(&host).await;
    let started = Instant::now();
    let r = post(&mut conn, &host, "/").await;
    assert_eq!(r.status, 502);
    assert_eq!(r.header("x-oxarium-error"), Some("upstream_failed"));
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(3000) && elapsed < Duration::from_secs(10), "{elapsed:?}");
}

/// An app that ends with the request it has just got, and is not back yet: the one retry of a GET is refused. Then it
/// waits as every request does that finds nobody, and does not ask without a pause until the app is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retry_that_is_refused_waits_like_any_other_request() {
    let holds = [("OXARIUM_HTTP_ROUTER_REFUSED_HOLD_MS", "1500"), ("OXARIUM_HTTP_ROUTER_WAKE_HOLD_MS", "1500")];
    let stack = Stack::start(&holds).await;
    let ends_with_its_first_request = async || {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            drop(listener);
            let _ = tokio::io::AsyncReadExt::read(&mut stream, &mut [0u8; 1024]).await;
        });
        addr
    };
    // Its agent cannot wake it either: it has not taken it back yet.
    let too_slow: WakeFn = Arc::new(|_| Box::pin(async { WakeReply::Error(503, "wake_timeout") }));
    let agent = FakeAgent::start(&stack.fleet, "node-7", too_slow).await;
    let (alone, asked) = (ends_with_its_first_request().await, ends_with_its_first_request().await);
    let never = Reserved::new();
    let wakes = |name: &str, addr| UpstreamSpec::running(name, addr).wake(&agent.node_id, agent.wake_url(name));
    let mut seen = Vec::new();
    for (label, upstream) in [
        ("ends-alone", UpstreamSpec::running("ends-alone-1", alone)),
        ("ends-asked", wakes("ends-asked-1", asked)),
        ("never-there", wakes("never-there-1", never.addr)),
    ] {
        let host = app_host(label);
        stack
            .update(|r| {
                r.service(ServiceSpec::new(label, "env-a", label).upstream(upstream));
                r.host(&host, label, Some("wild"));
            })
            .await;
        let mut conn = stack.h1(&host).await;
        let started = Instant::now();
        let answer = tokio::time::timeout(Duration::from_secs(8), conn.get(&host, "/")).await;
        let tried = format!("service={label} ");
        let tried = logs().lines().filter(|l| l.contains("upstream connect failed") && l.contains(&tried)).count();
        let status = answer.map(|r| r.unwrap().status).ok();
        let good = matches!(status, Some(502 | 503)) && started.elapsed() >= Duration::from_millis(1_500) && tried < 20;
        seen.push((good, format!("{label}: {status:?} after {:?}, {tried} connections refused", started.elapsed())));
    }
    assert!(seen.iter().all(|(good, _)| *good), "{seen:#?}");
    seen.iter().for_each(|(_, what)| eprintln!("{what}"));
}

/// `REFUSED_HOLD_MS=0`: a refusing service answers `502` at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_refused_hold_answers_at_once() {
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_REFUSED_HOLD_MS", "0")]).await;
    let gone = Reserved::new();
    let host = stack.app("gone", gone.addr).await;
    let mut conn = stack.h1(&host).await;
    let started = Instant::now();
    assert_eq!(post(&mut conn, &host, "/").await.status, 502);
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_single_failing_replica_gives_502_after_one_retry() {
    let stack = Stack::start(&[]).await;
    let resetting = Resetting::start().await;
    let host = stack.app("alone", resetting.addr).await;
    let mut conn = stack.h1(&host).await;
    let r = conn.get(&host, "/").await.unwrap();
    assert_eq!(r.status, 502);
    assert_eq!(r.header("x-oxarium-error"), Some("upstream_failed"));
    assert_eq!(resetting.connections(), 2, "one attempt and one retry");
    let r = post(&mut conn, &host, "/").await;
    assert_eq!(r.status, 502);
    assert_eq!(resetting.connections(), 3, "a POST is sent once");

    // An upstream that answers something that is not HTTP is a failed
    // upstream too.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let garbage = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else { continue };
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(b"SSH-2.0-OpenSSH_9.9\r\n\r\n").await;
            });
        }
    });
    let host = stack.app("garbage", garbage).await;
    let mut conn = stack.h1(&host).await;
    let r = post(&mut conn, &host, "/").await;
    assert_eq!(r.status, 502);
    assert_eq!(r.header("x-oxarium-error"), Some("upstream_failed"));
}

/// An instance with three connections from the router, idle since they gave their answers.
struct Restarts {
    host: String,
    clients: [H1; 3],
    restarted: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
}

impl Restarts {
    async fn start(stack: &Stack) -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (restarted, connections) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
        let (state, count) = (restarted.clone(), connections.clone());
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else { continue };
                count.fetch_add(1, Ordering::SeqCst);
                let state = state.clone();
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let old = !state.load(Ordering::SeqCst);
                    let mut seen = Vec::new();
                    while stream.read_buf(&mut seen).await.is_ok_and(|n| n > 0) {
                        if old && state.load(Ordering::SeqCst) {
                            return; // closed without an answer
                        }
                        let whole = |(head, body): (&str, &str)| head.starts_with("GET ") || body == "x=1";
                        if !String::from_utf8_lossy(&seen).split_once("\r\n\r\n").is_some_and(whole) {
                            continue;
                        }
                        seen.clear();
                        // Long enough for three requests to be under way at the same time.
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok").await;
                    }
                });
            }
        });
        let host = stack.app("restarts", addr).await;
        let (mut a, mut b, mut c) = (stack.h1(&host).await, stack.h1(&host).await, stack.h1(&host).await);
        let (x, y, z) = tokio::join!(a.get(&host, "/"), b.get(&host, "/"), c.get(&host, "/"));
        assert_eq!([x.unwrap().status, y.unwrap().status, z.unwrap().status], [200; 3]);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(connections.load(Ordering::SeqCst), 3);
        Self { host, clients: [a, b, c], restarted, connections }
    }

    /// Its old connections end with the next bytes that they get, and until then the router sees nothing of it.
    fn restart(&self) {
        self.restarted.store(true, Ordering::SeqCst);
    }
}

/// An instance that restarts closes all its connections at once, one of them with a request on its
/// way. The retry of a GET takes none of the others, which end as well: it opens a new connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_retry_of_a_get_takes_no_other_old_connection() {
    let stack = Stack::start(&[]).await;
    let mut app = Restarts::start(&stack).await;
    app.restart();
    let r = app.clients[0].get(&app.host, "/").await.unwrap();
    assert_eq!(r.status, 200, "{:?}", r.header("x-oxarium-error"));
}

/// An instance that was ended from outside, out of memory for example, has closed none of its connections. A form is sent
/// only once, so it takes none that may be one of those.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_form_takes_no_connection_of_an_instance_that_was_ended() {
    let stack = Stack::start(&[]).await;
    let mut app = Restarts::start(&stack).await;
    app.restart();
    // None is back in less than a second.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (host, [a, b, c]) = (&app.host, &mut app.clients);
    let (x, y, z) = tokio::join!(post(a, host, "/1"), post(b, host, "/2"), post(c, host, "/3"));
    assert_eq!([x.status, y.status, z.status], [200; 3], "{:?}", x.header("x-oxarium-error"));
    // The connections that they opened are as good as new for the next ones.
    let (x, y) = tokio::join!(post(a, host, "/4"), post(b, host, "/5"));
    assert_eq!([x.status, y.status], [200; 2]);
    assert_eq!(app.connections.load(Ordering::SeqCst), 6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_deployment_and_suspended_answer_503() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let (pending, empty, suspended) = (app_host("pending"), app_host("empty"), app_host("suspended"));
    stack
        .update(|r| {
            // A host whose service is not in the snapshot yet.
            r.host(&pending, "svc-not-deployed", Some("wild"));
            // A service without instances.
            r.service(ServiceSpec::new("empty", "env-a", "empty"));
            r.host(&empty, "empty", Some("wild"));
            // A suspended environment: 503 even with a running instance.
            r.service(
                ServiceSpec::new("suspended", "env-a", "suspended")
                    .status("suspended")
                    .upstream(UpstreamSpec::running("s-1", a.addr)),
            );
            r.host(&suspended, "suspended", Some("wild"));
        })
        .await;
    for (host, reason, retry) in
        [(&pending, "no_upstream", true), (&empty, "no_upstream", true), (&suspended, "suspended", false)]
    {
        let mut conn = stack.h1(host).await;
        let started = Instant::now();
        let r = conn.get(host, "/").await.unwrap();
        assert_eq!(r.status, 503, "{host}");
        assert_eq!(r.header("x-oxarium-error"), Some(reason), "{host}");
        assert_eq!(r.header("retry-after").is_some(), retry, "{host}");
        assert!(r.header("content-type").unwrap().starts_with("text/html"));
        assert!(r.text().contains("503 Service Unavailable"));
        assert_eq!(r.header("cache-control"), Some("no-store"));
        assert!(started.elapsed() < Duration::from_secs(5), "the request was held");
    }
    assert_eq!(a.requests(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_bodies_over_the_limit_get_413() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let host = app_host("upload");
    stack
        .update(|r| {
            let mut service =
                ServiceSpec::new("upload", "env-a", "upload").upstream(UpstreamSpec::running("u-1", a.addr));
            service.max_body_bytes = Some(10_000);
            r.service(service);
            r.host(&host, "upload", Some("wild"));
        })
        .await;

    // At the limit: accepted.
    let mut conn = stack.h1(&host).await;
    let req = client::request(Method::POST, &host, "/").body(client::body(vec![0u8; 10_000])).unwrap();
    assert_eq!(conn.send(req).await.unwrap().json()["body_len"], 10_000);
    assert_eq!(a.requests(), 1);

    // A declared length over the limit is refused before the upstream is
    // contacted.
    let req = client::request(Method::POST, &host, "/").body(client::body(vec![0u8; 10_001])).unwrap();
    let r = conn.send(req).await.unwrap();
    assert_eq!(r.status, 413);
    assert_eq!(r.header("x-oxarium-error"), Some("body_too_large"));
    assert_eq!(a.requests(), 1);

    // A chunked body is cut off when it passes the limit.
    let mut conn = stack.h1(&host).await;
    let (tx, body) = ChannelBody::new(4);
    let req = client::request(Method::POST, &host, "/").body(body.boxed()).unwrap();
    let feeder = tokio::spawn(async move {
        for _ in 0..8 {
            if tx.send(bytes::Bytes::from(vec![0u8; 4_000])).await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    let r = conn.send(req).await.unwrap();
    assert_eq!(r.status, 413);
    assert_eq!(r.header("x-oxarium-error"), Some("body_too_large"));
    feeder.abort();

    // The same over HTTP/2.
    let mut h2 = stack.h2(&host).await;
    let req = client::H2::request(Method::POST, &host, "/").body(client::body(vec![0u8; 20_000])).unwrap();
    assert_eq!(h2.send(req).await.unwrap().status, 413);

    // The default limit applies when the routes give none.
    assert_eq!(stack.router.config.max_body_bytes, 100 << 20);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_slow_response_head_gets_504() {
    let stack = Stack::start(&[]).await;
    let slow = Upstream::start(handler(|req| async move {
        if req.uri().path() == "/slow" {
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
        upstream::text(200, "done")
    }))
    .await;
    let host = app_host("slow");
    stack
        .update(|r| {
            let mut service =
                ServiceSpec::new("slow", "env-a", "slow").upstream(UpstreamSpec::running("s-1", slow.addr));
            service.response_head_timeout_s = Some(1);
            r.service(service);
            r.host(&host, "slow", Some("wild"));
        })
        .await;
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get(&host, "/fast").await.unwrap().status, 200);
    let started = Instant::now();
    let r = conn.get(&host, "/slow").await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(r.status, 504);
    assert_eq!(r.header("x-oxarium-error"), Some("upstream_timeout"));
    assert!(elapsed >= Duration::from_secs(1) && elapsed < Duration::from_secs(20), "{elapsed:?}");
    // A timed-out GET is not sent again.
    assert_eq!(slow.requests(), 2);
    // The client connection is still good.
    assert_eq!(conn.get(&host, "/fast").await.unwrap().status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_requests_over_the_service_limit_get_503() {
    let stack = Stack::start(&[]).await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let blocked = {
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
    let host = app_host("limited");
    stack
        .update(|r| {
            let mut service =
                ServiceSpec::new("limited", "env-a", "limited").upstream(UpstreamSpec::running("l-1", blocked.addr));
            service.max_requests = Some(2);
            r.service(service);
            r.host(&host, "limited", Some("wild"));
        })
        .await;

    let mut waiting = Vec::new();
    for _ in 0..2 {
        let mut conn = stack.h1(&host).await;
        let host = host.clone();
        waiting.push(tokio::spawn(async move { conn.get(&host, "/").await.unwrap() }));
    }
    eventually("two requests to reach the upstream", Duration::from_secs(20), || async { blocked.requests() == 2 })
        .await;

    // The third concurrent request is shed.
    let mut conn = stack.h1(&host).await;
    let r = conn.get(&host, "/").await.unwrap();
    assert_eq!(r.status, 503);
    assert_eq!(r.header("x-oxarium-error"), Some("too_many_requests"));
    assert_eq!(r.header("retry-after"), Some("2"));
    assert_eq!(blocked.requests(), 2);

    gate.add_permits(10);
    for w in waiting {
        assert_eq!(w.await.unwrap().status, 200);
    }
    // With the two finished there is room again.
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
}

fn local(last: u8) -> std::net::IpAddr {
    std::net::IpAddr::from([127, 0, 0, last])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_connections_are_capped_per_address_and_in_all() {
    // 30 in all: an address gets two thirds alone, then each a quarter of what is still free: 2, 1, 1
    // (fleet-protocol.md "The routers bound themselves").
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_MAX_CLIENT_CONNECTIONS", "30")]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", a.addr).await;
    let mut open = Vec::new();
    for _ in 0..20 {
        let mut conn = H1::tls_from(local(1), stack.https, &host, &stack.tls()).await.unwrap();
        assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
        open.push(conn);
    }
    // One more of the same address: closed at once, on any listener.
    assert!(H1::tls_from(local(1), stack.https, &host, &stack.tls()).await.is_err());
    let mut plain = H1::plain(stack.http, Some(local(1))).await.unwrap();
    assert!(plain.get(&host, "/").await.is_err());
    drop(plain);
    // Greedy addresses after it get less and less, and leave room for the next one.
    let mut others = Vec::new();
    for (last, fits) in [(2, 2), (3, 1), (4, 1)] {
        for _ in 0..fits {
            let mut conn = H1::tls_from(local(last), stack.https, &host, &stack.tls()).await.unwrap();
            assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
            others.push(conn);
        }
        assert!(H1::tls_from(local(last), stack.https, &host, &stack.tls()).await.is_err(), "address {last}");
    }
    let mut fifth = H1::tls_from(local(5), stack.https, &host, &stack.tls()).await.unwrap();
    assert_eq!(fifth.get(&host, "/").await.unwrap().status, 200);
    // A closed connection makes room for its address.
    drop((others, fifth));
    open.pop();
    eventually("a connection slot to free up", Duration::from_secs(20), || async {
        match H1::tls_from(local(1), stack.https, &host, &stack.tls()).await {
            Ok(mut conn) => conn.get(&host, "/").await.is_ok_and(|r| r.status == 200),
            Err(_) => false,
        }
    })
    .await;
}

/// A WebSocket is a client's connection like any other, until it ends. Three quarters of the connections may be
/// WebSockets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websockets_have_their_place_among_the_connections() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_MAX_CLIENT_CONNECTIONS", "30")]).await;
    let (chat, site) = (Upstream::start(ws_echo("ws")).await, Upstream::start(echo("a")).await);
    let (chat, site) = (stack.app("chat", chat.addr).await, stack.app("alpha", site.addr).await);
    let connect = async |last: u8| client::tls_connect_from(Some(local(last)), stack.https, &chat, &stack.tls()).await;
    let mut websockets = Vec::new();
    // Two thirds of the connections for an address alone, then a quarter of what is free.
    for (last, fits) in [(1, 20), (2, 2)] {
        for _ in 0..fits {
            let mut tls = connect(last).await.unwrap();
            ws_handshake(&mut tls, &chat).await;
            websockets.push(tls);
        }
        // One more of the same address is closed at once, whatever it is to become.
        assert!(connect(last).await.is_err(), "address {last}");
    }
    assert_eq!(stack.router.connections.used(), 22);
    ws_roundtrip(&mut websockets[0], b"hello").await;

    // Another address has its connection, but the router no room for one more WebSocket: a whole answer that says when to
    // try again, and the connection goes on.
    let mut third = connect(3).await.unwrap();
    let handshake = format!(
        "GET /socket HTTP/1.1\r\nHost: {chat}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    third.write_all(handshake.as_bytes()).await.unwrap();
    let head = client::read_head(&mut third).await.unwrap().to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 503 ") && head.contains("\r\nx-oxarium-error: overloaded\r\n"), "{head}");
    assert!(head.contains("\r\nretry-after: 2\r\n") && !head.contains("\r\nconnection: close"), "{head}");
    let length = head.lines().find_map(|line| line.strip_prefix("content-length: ")).expect("a length");
    let mut page = vec![0; length.parse().unwrap()];
    third.read_exact(&mut page).await.unwrap();
    assert!(page.ends_with(b"</html>\n"), "{}", String::from_utf8_lossy(&page));
    // The other site goes on.
    let mut visitor = H1::tls_from(local(4), stack.https, &site, &stack.tls()).await.unwrap();
    assert_eq!(visitor.get(&site, "/").await.unwrap().status, 200);
    drop(visitor);

    // One that ends gives both of its places back, and who was refused gets in on the same connection.
    drop(websockets.pop());
    eventually("the places of a WebSocket that ended", Duration::from_secs(20), || async {
        (stack.router.connections.used(), stack.router.websockets.used()) == (22, 21)
    })
    .await;
    ws_handshake(&mut third, &chat).await;
    ws_roundtrip(&mut third, b"hello").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn requests_in_flight_are_capped_per_address() {
    // Room for 8 requests without a body: an address gets 4 alone, another then a quarter of
    // what is still free (1).
    let budget = (8 * oxarium_http_router::config::REQUEST_HEAD_COST).to_string();
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_REQUEST_BUDGET_BYTES", &budget)]).await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let blocked = {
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
    let host = stack.app("busy", blocked.addr).await;
    let mut waiting = Vec::new();
    for _ in 0..4 {
        let mut conn = H1::tls_from(local(1), stack.https, &host, &stack.tls()).await.unwrap();
        let host = host.clone();
        waiting.push(tokio::spawn(async move { conn.get(&host, "/").await.unwrap() }));
    }
    eventually("four requests to reach the upstream", Duration::from_secs(20), || async { blocked.requests() == 4 })
        .await;
    let mut conn = H1::tls_from(local(1), stack.https, &host, &stack.tls()).await.unwrap();
    let r = conn.get(&host, "/").await.unwrap();
    assert_eq!(r.status, 503);
    assert_eq!(r.header("x-oxarium-error"), Some("overloaded"));
    assert_eq!(r.header("retry-after"), Some("2"));
    // Another client is served meanwhile.
    let mut other = H1::tls_from(local(2), stack.https, &host, &stack.tls()).await.unwrap();
    let served = tokio::spawn(async move { other.get(&host, "/").await.unwrap() });
    eventually("the other client's request", Duration::from_secs(20), || async { blocked.requests() == 5 }).await;
    gate.add_permits(10);
    for w in waiting {
        assert_eq!(w.await.unwrap().status, 200);
    }
    assert_eq!(served.await.unwrap().status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_over_its_share_waits_in_line_and_is_served_when_one_ends() {
    // Room for 8 requests without a body: an address gets 4 alone.
    let budget = (8 * oxarium_http_router::config::REQUEST_HEAD_COST).to_string();
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_REQUEST_BUDGET_BYTES", &budget)]).await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    let blocked = {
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
    let host = stack.app("busy", blocked.addr).await;
    let mut waiting = Vec::new();
    for _ in 0..4 {
        let mut conn = H1::tls_from(local(1), stack.https, &host, &stack.tls()).await.unwrap();
        let host = host.clone();
        waiting.push(tokio::spawn(async move { conn.get(&host, "/").await.unwrap() }));
    }
    eventually("four requests to reach the upstream", Duration::from_secs(20), || async { blocked.requests() == 4 })
        .await;
    // The fifth waits in line; one of the four ends within its 2 s, and it is served.
    let mut conn = H1::tls_from(local(1), stack.https, &host, &stack.tls()).await.unwrap();
    let fifth = {
        let host = host.clone();
        tokio::spawn(async move { conn.get(&host, "/").await.unwrap() })
    };
    // Over HTTP/2 a small body of known length waits too; a longer one is refused at once.
    let mut h2 = client::H2::tls_from(local(1), stack.https, &host, &stack.tls()).await.unwrap();
    let post = |len: usize| {
        client::H2::request(Method::POST, &host, "/")
            .header("content-length", len)
            .body(client::body(vec![b'j'; len]))
            .unwrap()
    };
    let small = {
        let mut sender = h2.handle();
        let request = post(100);
        tokio::spawn(async move {
            sender.ready().await.unwrap();
            sender.send_request(request).await.unwrap().status().as_u16()
        })
    };
    let started = Instant::now();
    assert_eq!(h2.send(post(16 << 10)).await.unwrap().status, 503);
    assert!(started.elapsed() < Duration::from_secs(1), "refused, not lined up");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(blocked.requests(), 4, "the fifth waits, it does not reach the app yet");
    gate.add_permits(10);
    assert_eq!(fifth.await.unwrap().status, 200);
    assert_eq!(small.await.unwrap(), 200);
    for w in waiting {
        assert_eq!(w.await.unwrap().status, 200);
    }
}
