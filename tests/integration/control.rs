//! The router and the control plane: routes long-poll, reports, outages
//! and the service identity.

use std::time::Duration;

use http::Method;
use oxarium_http_router_testkit::client::{self, H1};
use oxarium_http_router_testkit::routes::{ServiceSpec, UpstreamSpec};
use oxarium_http_router_testkit::upstream::{self, Upstream, echo, handler};

use crate::harness::{Stack, app_host, eventually};

fn sum(reports: &[serde_json::Value], field: &str) -> u64 {
    reports.iter().map(|s| s[field].as_u64().unwrap()).sum()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reports_carry_per_service_counters() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(handler(|req| async move {
        let path = req.uri().path().to_owned();
        let _ = http_body_util::BodyExt::collect(req.into_body()).await;
        match path.as_str() {
            "/missing" => upstream::text(404, "no"),
            "/moved" => http::Response::builder().status(302).header("location", "/").body(upstream::empty()).unwrap(),
            "/broken" => upstream::text(500, "oops"),
            "/slow" => {
                tokio::time::sleep(Duration::from_millis(300)).await;
                upstream::text(200, "slow")
            }
            _ => upstream::text(200, &"r".repeat(10_000)),
        }
    }))
    .await;
    let other = Upstream::start(echo("other")).await;
    let host = stack.app("shop", app.addr).await;
    let other_host = stack.app("other", other.addr).await;
    let idle_host = stack.app("idle", other.addr).await;
    let _ = idle_host;

    let mut conn = stack.h1(&host).await;
    for _ in 0..16 {
        assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    }
    assert_eq!(conn.get(&host, "/slow").await.unwrap().status, 200);
    assert_eq!(conn.get(&host, "/missing").await.unwrap().status, 404);
    assert_eq!(conn.get(&host, "/moved").await.unwrap().status, 302);
    assert_eq!(conn.get(&host, "/broken").await.unwrap().status, 500);
    let req = client::request(Method::POST, &host, "/upload").body(client::body(vec![b'u'; 50_000])).unwrap();
    assert_eq!(conn.send(req).await.unwrap().status, 200);
    // Through the internal listener: the same service, the same counters.
    stack
        .update(|r| {
            r.environment("env-a", &["127.0.0.2"]);
        })
        .await;
    let mut internal = H1::plain(stack.internal, Some("127.0.0.2".parse().unwrap())).await.unwrap();
    assert_eq!(internal.get("shop.internal", "/").await.unwrap().status, 200);
    let mut conn = stack.h1(&other_host).await;
    assert_eq!(conn.get(&other_host, "/").await.unwrap().status, 200);

    eventually("the requests to be reported", Duration::from_secs(20), || async {
        sum(&stack.reports_for("shop"), "requests") == 22 && sum(&stack.reports_for("other"), "requests") == 1
    })
    .await;
    let reports = stack.reports_for("shop");
    assert_eq!(sum(&reports, "status_2xx"), 19);
    assert_eq!(sum(&reports, "status_3xx"), 1);
    assert_eq!(sum(&reports, "status_4xx"), 1);
    assert_eq!(sum(&reports, "status_5xx"), 1);
    assert_eq!(sum(&reports, "held"), 0);
    assert_eq!(sum(&reports, "shed"), 0);
    // 50 kB went in, 18 × 10 kB came out (plus the heads).
    let (bytes_in, bytes_out) = (sum(&reports, "bytes_in"), sum(&reports, "bytes_out"));
    assert!((50_000..60_000).contains(&bytes_in), "bytes_in = {bytes_in}");
    assert!((180_000..190_000).contains(&bytes_out), "bytes_out = {bytes_out}");
    // The slow request shows in p95 of the interval it fell in, not in p50.
    let slow = reports.iter().map(|s| s["latency_p95_ms"].as_u64().unwrap()).max().unwrap();
    assert!((250..30_000).contains(&slow), "latency_p95_ms = {slow}");
    let busiest = reports.iter().max_by_key(|s| s["requests"].as_u64().unwrap()).unwrap();
    assert!(busiest["latency_p50_ms"].as_u64().unwrap() < 250, "{busiest}");
    for s in &reports {
        assert_eq!(s["wakes"], serde_json::json!({ "count": 0, "p50_ms": 0, "p95_ms": 0, "max_ms": 0 }));
    }

    // Shape of a report, and who sent it.
    let report = stack.cp.reports().into_iter().next().unwrap();
    assert_eq!(report["router_version"], env!("CARGO_PKG_VERSION"));
    assert!(report["services"].is_array());
    let fields: Vec<&str> = reports[0].as_object().unwrap().keys().map(String::as_str).collect();
    for field in [
        "id",
        "requests",
        "status_2xx",
        "status_3xx",
        "status_4xx",
        "status_5xx",
        "bytes_in",
        "bytes_out",
        "latency_p50_ms",
        "latency_p95_ms",
        "wakes",
        "held",
        "shed",
    ] {
        assert!(fields.contains(&field), "{field} is missing from {fields:?}");
    }
    assert_eq!(fields.len(), 13, "{fields:?}");
    assert_eq!(stack.cp.client_uris(), [format!("urn:oxarium:service:http-router:{}", stack.instance_id)]);

    // Counters are deltas: an idle interval reports nothing for a service.
    stack.cp.clear_reports();
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert!(!stack.cp.reports().is_empty(), "reports stopped");
    assert_eq!(sum(&stack.reports_for("shop"), "requests"), 0);
    assert!(stack.reports_for("idle").is_empty(), "a service without traffic was reported");

    // Router-made answers count too: errors for a known service are its
    // 5xx, requests for unknown hosts belong to no service.
    let down = app_host("down");
    stack
        .update(|r| {
            r.service(ServiceSpec::new("down", "env-a", "down"));
            r.host(&down, "down", Some("wild"));
        })
        .await;
    let mut conn = stack.h1(&down).await;
    assert_eq!(conn.get(&down, "/").await.unwrap().status, 503);
    let ghost = app_host("ghost");
    let mut conn = stack.h1(&ghost).await;
    assert_eq!(conn.get(&ghost, "/").await.unwrap().status, 404);
    eventually("the 503 to be reported", Duration::from_secs(20), || async {
        let reports = stack.reports_for("down");
        sum(&reports, "requests") == 1 && sum(&reports, "status_5xx") == 1
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counters_survive_a_failed_report() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", a.addr).await;
    let mut conn = stack.h1(&host).await;

    stack.cp.set_down(true);
    for _ in 0..7 {
        assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    }
    // Several report intervals pass while the control plane refuses them.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert!(stack.reports_for("alpha").is_empty());
    stack.cp.set_down(false);
    eventually("the counters to arrive after the outage", Duration::from_secs(20), || async {
        sum(&stack.reports_for("alpha"), "requests") == 7
    })
    .await;
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(sum(&stack.reports_for("alpha"), "requests"), 7, "requests were counted twice");
    assert_eq!(sum(&stack.reports_for("alpha"), "status_2xx"), 7);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_snapshot_is_served_through_a_control_plane_outage() {
    let stack = Stack::start(&[]).await;
    let (a, b) = (Upstream::start(echo("a")).await, Upstream::start(echo("b")).await);
    let host = stack.app("alpha", a.addr).await;
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get(&host, "/").await.unwrap().json()["name"], "a");
    let generation = stack.router.routes.snapshot().generation;

    // The control plane goes away; a change made meanwhile is not seen.
    stack.cp.set_down(true);
    stack.cp.update(|r| r.service_mut("alpha").upstreams = vec![UpstreamSpec::running("alpha-2", b.addr)]);
    let polls = stack.cp.route_requests();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert_eq!(stack.router.routes.snapshot().generation, generation);

    // Old and new connections are served from the last snapshot: routing,
    // certificates, the redirect listener and the health endpoint.
    assert_eq!(conn.get(&host, "/").await.unwrap().json()["name"], "a");
    let mut fresh = stack.h1(&host).await;
    assert_eq!(fresh.get(&host, "/").await.unwrap().json()["name"], "a");
    let mut h2 = stack.h2(&host).await;
    assert_eq!(h2.get(&host, "/").await.unwrap().json()["name"], "a");
    let mut plain = H1::plain(stack.http, None).await.unwrap();
    assert_eq!(plain.get(&host, "/").await.unwrap().status, 308);
    assert!(oxarium_http_router::listener::healthcheck(stack.health).await);
    // The router keeps asking, with backoff rather than in a loop.
    let retries = stack.cp.route_requests() - polls;
    assert!(retries <= 4, "{retries} polls in 2.5 s of outage");

    // Back again: the change arrives.
    stack.cp.set_down(false);
    stack.sync().await;
    assert_eq!(conn.get(&host, "/").await.unwrap().json()["name"], "b");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_a_first_snapshot_nothing_is_routed() {
    // The router starts during an outage: listeners are up, there is
    // nothing to serve yet, and nothing is invented.
    let stack = Stack::launch(&[], |_| {}, true, "http-router").await;
    let a = Upstream::start(echo("a")).await;
    stack.cp.update(|r| {
        r.service(ServiceSpec::new("alpha", "env-a", "alpha").upstream(UpstreamSpec::running("alpha-1", a.addr)));
        r.host(&app_host("alpha"), "alpha", Some("wild"));
        r.environment("env-a", &["127.0.0.1"]);
    });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!stack.router.routes.has_snapshot());
    let host = app_host("alpha");
    // No certificate yet: the handshake is refused.
    assert!(H1::tls(stack.https, &host, &stack.tls()).await.is_err());
    // The plain listeners answer what needs no routes.
    let mut plain = H1::plain(stack.http, None).await.unwrap();
    assert_eq!(plain.get(&host, "/").await.unwrap().status, 308);
    let mut internal = H1::plain(stack.internal, None).await.unwrap();
    assert_eq!(internal.get("alpha.internal", "/").await.unwrap().status, 403);
    // Health says so: the process is alive but has no routes.
    let body = health(&stack).await;
    assert_eq!(body["routes_loaded"], false);

    stack.cp.set_down(false);
    stack.sync().await;
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    assert_eq!(health(&stack).await["routes_loaded"], true);
    let mut internal = H1::plain(stack.internal, None).await.unwrap();
    assert_eq!(internal.get("alpha.internal", "/").await.unwrap().status, 200);
}

async fn health(stack: &Stack) -> serde_json::Value {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(stack.health).await.unwrap();
    s.write_all(b"GET /healthz HTTP/1.1\r\nhost: localhost\r\n\r\n").await.unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).await.unwrap();
    serde_json::from_str(out.split("\r\n\r\n").nth(1).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_long_poll_waits_instead_of_spinning() {
    let stack = Stack::start(&[]).await;
    let polls = stack.cp.route_requests();
    tokio::time::sleep(Duration::from_millis(1500)).await;
    // One request is parked at the control plane.
    assert!(stack.cp.route_requests() - polls <= 1, "the router polls in a loop");
    // A change is picked up at once, not at the next interval.
    let a = Upstream::start(echo("a")).await;
    let started = std::time::Instant::now();
    stack.app("alpha", a.addr).await;
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_service_identity_gets_no_routes() {
    // A certificate of another system service (the Postgres router) is
    // refused by the control plane; the router has nothing to serve.
    let stack = Stack::launch(&[], |_| {}, false, "router").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!stack.router.routes.has_snapshot());
    assert!(stack.cp.client_uris().iter().all(|u| u.starts_with("urn:oxarium:service:router:")));
    assert_eq!(stack.cp.route_requests(), 0);
    assert!(H1::tls(stack.https, &app_host("alpha"), &stack.tls()).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewed_service_certificate_is_picked_up() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", a.addr).await;
    // The agent renews the service certificate in place.
    let dir = stack.router.config.identity_dir.clone();
    stack.fleet.write_identity(&dir, &stack.fleet.service(&format!("{}-renewed", stack.instance_id)));
    eventually("the renewed certificate to be used", Duration::from_secs(10), || async {
        stack.cp.client_uris().iter().any(|u| u.ends_with("-renewed"))
    })
    .await;
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
}
