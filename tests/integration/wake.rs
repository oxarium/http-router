//! Sleeping instances: wake through the agent, hold, coalescing, the limits
//! on held requests, and holding for new routes during a release.

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use http::Method;
use oxarium_http_router_testkit::client::{self, Resp};
use oxarium_http_router_testkit::fakeagent::{FakeAgent, WakeFn, WakeReply};
use oxarium_http_router_testkit::pki::TestPki;
use oxarium_http_router_testkit::routes::{ServiceSpec, UpstreamSpec};
use oxarium_http_router_testkit::upstream::{Reserved, Upstream, echo};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::harness::{H2_DATA, H2_END_STREAM, Stack, app_host, eventually, h2_frame};

/// An app instance that is asleep: its address refuses connections until
/// the agent "starts the container".
struct SleepingApp {
    addr: std::net::SocketAddr,
    reserved: Arc<Mutex<Option<Reserved>>>,
    running: Arc<Mutex<Option<Upstream>>>,
}

impl SleepingApp {
    fn new() -> Self {
        let reserved = Reserved::new();
        Self {
            addr: reserved.addr,
            reserved: Arc::new(Mutex::new(Some(reserved))),
            running: Arc::new(Mutex::new(None)),
        }
    }

    /// A wake function that starts the app after `delay` and answers like
    /// the agent does.
    fn waker(&self, delay: Duration) -> WakeFn {
        let (addr, reserved, running) = (self.addr, self.reserved.clone(), self.running.clone());
        Arc::new(move |_instance| {
            let (reserved, running) = (reserved.clone(), running.clone());
            Box::pin(async move {
                tokio::time::sleep(delay).await;
                let woke = match reserved.lock().unwrap().take() {
                    Some(r) => {
                        *running.lock().unwrap() = Some(r.start(echo("app")));
                        true
                    }
                    None => false,
                };
                WakeReply::Ready { addr, woke }
            })
        })
    }

    fn requests(&self) -> usize {
        self.running.lock().unwrap().as_ref().map_or(0, Upstream::requests)
    }
}

/// Routes `<label>.apps…` to a service with one sleeping instance on
/// `agent`'s node.
async fn sleeping_service(stack: &Stack, label: &str, app: &SleepingApp, agent: &FakeAgent) -> String {
    let host = app_host(label);
    let instance = format!("{label}-1");
    stack
        .update(|r| {
            r.service(ServiceSpec::new(label, "env-a", label).upstream(UpstreamSpec::sleeping(
                &instance,
                &agent.node_id,
                app.addr,
                agent.wake_url(&instance),
            )));
            r.host(&host, label, Some("wild"));
        })
        .await;
    host
}

/// `n` concurrent GETs, each on its own connection. The connections are
/// opened first so that the requests start together.
async fn concurrent_gets(stack: &Stack, host: &str, n: usize) -> Vec<Resp> {
    let mut conns = Vec::new();
    for _ in 0..n {
        conns.push(stack.h1(host).await);
    }
    let mut tasks = Vec::new();
    for (i, mut conn) in conns.into_iter().enumerate() {
        let host = host.to_owned();
        tasks.push(tokio::spawn(async move { conn.get(&host, &format!("/{i}")).await.unwrap() }));
    }
    let mut out = Vec::new();
    for t in tasks {
        out.push(t.await.unwrap());
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wake_holds_requests_and_coalesces_into_one_call() {
    let stack = Stack::start(&[]).await;
    let app = SleepingApp::new();
    let agent = FakeAgent::start(&stack.fleet, "node-7", app.waker(Duration::from_millis(1000))).await;
    let host = sleeping_service(&stack, "napper", &app, &agent).await;

    let started = Instant::now();
    let responses = concurrent_gets(&stack, &host, 20).await;
    let elapsed = started.elapsed();
    for r in &responses {
        assert_eq!(r.status, 200, "{:?}", r.header("x-oxarium-error"));
        assert_eq!(r.json()["name"], "app");
    }
    assert!(elapsed >= Duration::from_millis(1000), "answered before the wake finished: {elapsed:?}");
    assert_eq!(agent.calls(), 1, "concurrent requests must share one wake call");
    assert_eq!(app.requests(), 20);
    // The wake API was called with the router's service certificate.
    assert!(agent.caller_uris().iter().all(|u| *u == format!("urn:oxarium:service:http-router:{}", stack.instance_id)));

    // The routes still say `sleeping`; the router remembers the wake.
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get(&host, "/after").await.unwrap().status, 200);
    let req = client::request(Method::POST, &host, "/post").body(client::body("x")).unwrap();
    assert_eq!(conn.send(req).await.unwrap().status, 200);
    assert_eq!(agent.calls(), 1);

    // The report counts one wake and the held requests.
    eventually("the wake to be reported", Duration::from_secs(20), || async {
        stack.reports_for("napper").iter().any(|s| s["wakes"]["count"] == 1)
    })
    .await;
    let reports = stack.reports_for("napper");
    let held: u64 = reports.iter().map(|s| s["held"].as_u64().unwrap()).sum();
    assert_eq!(held, 20);
    let wake = reports.iter().find(|s| s["wakes"]["count"] == 1).unwrap()["wakes"].clone();
    for field in ["p50_ms", "p95_ms", "max_ms"] {
        let ms = wake[field].as_u64().unwrap();
        assert!((1_000..30_000).contains(&ms), "{field} = {ms}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remembered_wake_expires() {
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_WAKE_CACHE_MS", "1500")]).await;
    let app = SleepingApp::new();
    let agent = FakeAgent::start(&stack.fleet, "node-7", app.waker(Duration::from_millis(10))).await;
    let host = sleeping_service(&stack, "napper", &app, &agent).await;
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    assert_eq!(agent.calls(), 1);
    // The routes keep saying `sleeping`: the agent is asked again.
    tokio::time::sleep(Duration::from_millis(1700)).await;
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    assert_eq!(agent.calls(), 2);
    // Once the routes say `running`, nobody asks the agent.
    stack.update(|r| r.service_mut("napper").upstreams[0].state = "running").await;
    tokio::time::sleep(Duration::from_millis(1700)).await;
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    assert_eq!(agent.calls(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waking_timeout_answers_503_with_retry_after() {
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_WAKE_HOLD_MS", "500")]).await;
    let app = SleepingApp::new();
    let agent = FakeAgent::start(&stack.fleet, "node-7", app.waker(Duration::from_secs(30))).await;
    let host = sleeping_service(&stack, "slow", &app, &agent).await;

    let started = Instant::now();
    let responses = concurrent_gets(&stack, &host, 3).await;
    let elapsed = started.elapsed();
    for r in &responses {
        assert_eq!(r.status, 503);
        assert_eq!(r.header("x-oxarium-error"), Some("waking_timeout"));
        assert_eq!(r.header("retry-after"), Some("2"));
        assert!(r.header("content-type").unwrap().starts_with("text/html"));
    }
    assert!(elapsed >= Duration::from_millis(500) && elapsed < Duration::from_secs(20), "{elapsed:?}");
    assert_eq!(agent.calls(), 1);
    assert_eq!(app.requests(), 0);

    // The requests arrived in one report interval and were answered in a
    // later one: both halves are reported.
    eventually("the timeouts to be reported", Duration::from_secs(20), || async {
        let reports = stack.reports_for("slow");
        let sum = |field: &str| reports.iter().map(|s| s[field].as_u64().unwrap()).sum::<u64>();
        sum("requests") == 3 && sum("status_5xx") == 3 && sum("held") == 3
    })
    .await;
    assert!(stack.reports_for("slow").iter().all(|s| s["wakes"]["count"] == 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn at_most_max_held_requests_wait_for_a_wake() {
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_MAX_HELD", "3")]).await;
    let app = SleepingApp::new();
    let agent = FakeAgent::start(&stack.fleet, "node-7", app.waker(Duration::from_millis(1500))).await;
    let host = sleeping_service(&stack, "busy", &app, &agent).await;

    let started = Instant::now();
    let responses = concurrent_gets(&stack, &host, 8).await;
    let ok = responses.iter().filter(|r| r.status == 200).count();
    let shed: Vec<&Resp> = responses.iter().filter(|r| r.status == 503).collect();
    assert_eq!(ok, 3, "{:?}", responses.iter().map(|r| r.status).collect::<Vec<_>>());
    assert_eq!(shed.len(), 5);
    for r in shed {
        assert_eq!(r.header("x-oxarium-error"), Some("too_many_requests"));
        assert_eq!(r.header("retry-after"), Some("2"));
    }
    assert!(started.elapsed() >= Duration::from_millis(1500));
    assert_eq!(agent.calls(), 1);

    eventually("held and shed requests to be reported", Duration::from_secs(20), || async {
        let reports = stack.reports_for("busy");
        let sum = |field: &str| reports.iter().map(|s| s[field].as_u64().unwrap()).sum::<u64>();
        sum("held") == 3 && sum("shed") == 5 && sum("status_5xx") == 5 && sum("requests") == 8
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wake_errors_are_retried_or_wait_for_routes() {
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_WAKE_HOLD_MS", "4000")]).await;

    // `503 wake_timeout` once, then success: the router asks again.
    let app = SleepingApp::new();
    let ready = app.waker(Duration::from_millis(10));
    let failures = Arc::new(Mutex::new(1u32));
    let flaky: WakeFn = {
        let failures = failures.clone();
        Arc::new(move |id| {
            let (failures, ready) = (failures.clone(), ready.clone());
            Box::pin(async move {
                let fail = {
                    let mut left = failures.lock().unwrap();
                    let fail = *left > 0;
                    *left = left.saturating_sub(1);
                    fail
                };
                if fail { WakeReply::Error(503, "wake_timeout") } else { ready(id).await }
            })
        })
    };
    let agent = FakeAgent::start(&stack.fleet, "node-7", flaky).await;
    let host = sleeping_service(&stack, "flaky", &app, &agent).await;
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);
    assert_eq!(agent.calls(), 2);

    // `409 instance_not_wakeable`: the routes are stale. New routes within
    // the hold are used ...
    let replacement = Upstream::start(echo("replacement")).await;
    let refusing: WakeFn = Arc::new(|_| Box::pin(async { WakeReply::Error(409, "instance_not_wakeable") }));
    let agent = FakeAgent::start(&stack.fleet, "node-8", refusing).await;
    let gone = SleepingApp::new();
    let host = sleeping_service(&stack, "moved", &gone, &agent).await;
    let mut conn = stack.h1(&host).await;
    let pending = {
        let host = host.clone();
        tokio::spawn(async move { conn.get(&host, "/").await.unwrap() })
    };
    tokio::time::sleep(Duration::from_millis(300)).await;
    stack.update(|r| r.service_mut("moved").upstreams = vec![UpstreamSpec::running("moved-2", replacement.addr)]).await;
    let r = pending.await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["name"], "replacement");

    // ... and without new routes the answer is `no_upstream`.
    let host = sleeping_service(&stack, "stuck", &gone, &agent).await;
    let mut conn = stack.h1(&host).await;
    let started = Instant::now();
    let r = conn.get(&host, "/").await.unwrap();
    assert_eq!(r.status, 503);
    assert_eq!(r.header("x-oxarium-error"), Some("no_upstream"));
    assert_eq!(r.header("retry-after"), Some("2"));
    assert!(started.elapsed() >= Duration::from_millis(3900), "{:?}", started.elapsed());
}

/// A cold request that arrives while the control plane and the node agent
/// restart (demo.11): the router holds it and asks the agent again until it
/// is back and has taken the instance back, instead of answering 503.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_wake_outlasts_an_agent_and_control_plane_restart() {
    let stack = Stack::start(&[]).await;
    let app = SleepingApp::new();
    let agent = FakeAgent::start(&stack.fleet, "node-7", app.waker(Duration::from_millis(10))).await;
    let host = sleeping_service(&stack, "restart", &app, &agent).await;
    let agent_addr = agent.addr;

    // Both restart: no routes, and the agent's port refuses.
    stack.cp.set_down(true);
    drop(agent);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut conn = stack.h1(&host).await;
    let started = Instant::now();
    let pending = {
        let host = host.clone();
        tokio::spawn(async move { conn.get(&host, "/").await.unwrap() })
    };

    // The agent is back after 11 s, longer than the old 10 s hold. It
    // answers `404 instance_not_found` until it has taken the instance back.
    tokio::time::sleep(Duration::from_secs(11)).await;
    let unknown = Arc::new(Mutex::new(2u32));
    let ready = app.waker(Duration::from_millis(10));
    let restarted: WakeFn = {
        let unknown = unknown.clone();
        Arc::new(move |id| {
            let (unknown, ready) = (unknown.clone(), ready.clone());
            Box::pin(async move {
                let fresh = {
                    let mut left = unknown.lock().unwrap();
                    let fresh = *left > 0;
                    *left = left.saturating_sub(1);
                    fresh
                };
                if fresh { WakeReply::Error(404, "instance_not_found") } else { ready(id).await }
            })
        })
    };
    let agent = FakeAgent::start_on(&stack.fleet, "node-7", agent_addr, restarted).await;
    let r = pending.await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(r.status, 200, "{:?}", r.header("x-oxarium-error"));
    assert!(elapsed >= Duration::from_secs(11) && elapsed < Duration::from_secs(25), "{elapsed:?}");
    assert_eq!(agent.calls(), 3);
    assert_eq!(app.requests(), 1);
    stack.cp.set_down(false);
}

/// demo.12's eve (05:12Z): a cold start took about 18.5 s on a busy 1 GiB node. The agent
/// gives up after its 10 s `APP_WAKE_TIMEOUT` (`503 wake_timeout`) while the start goes on;
/// the request is asked again within the 30 s hold and served (the old 10 s hold answered
/// `503 waking_timeout` after 10.2 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cold_start_slower_than_the_agents_wake_timeout_is_served() {
    let stack = Stack::start(&[]).await;
    let app = SleepingApp::new();
    let ready = app.waker(Duration::from_millis(8_300));
    let calls = Arc::new(Mutex::new(0u32));
    let slow: WakeFn = {
        let calls = calls.clone();
        Arc::new(move |id| {
            let (calls, ready) = (calls.clone(), ready.clone());
            Box::pin(async move {
                let first = {
                    let mut n = calls.lock().unwrap();
                    *n += 1;
                    *n == 1
                };
                if first {
                    tokio::time::sleep(Duration::from_secs(10)).await;
                    WakeReply::Error(503, "wake_timeout")
                } else {
                    ready(id).await
                }
            })
        })
    };
    let agent = FakeAgent::start(&stack.fleet, "node-7", slow).await;
    let host = sleeping_service(&stack, "slow-start", &app, &agent).await;
    let started = Instant::now();
    let r = stack.h1(&host).await.get(&host, "/").await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(r.status, 200, "{:?}", r.header("x-oxarium-error"));
    assert!(elapsed >= Duration::from_secs(18) && elapsed < Duration::from_secs(25), "{elapsed:?}");
    assert_eq!(agent.calls(), 2);
    assert_eq!(app.requests(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wake_requires_the_node_certificate_of_the_route() {
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_WAKE_HOLD_MS", "700")]).await;

    // The agent presents the certificate of another node than the routes
    // name: the router does not talk to it.
    let app = SleepingApp::new();
    let agent = FakeAgent::start(&stack.fleet, "node-7", app.waker(Duration::from_millis(10))).await;
    let host = app_host("spoofed");
    stack
        .update(|r| {
            r.service(ServiceSpec::new("spoofed", "env-a", "spoofed").upstream(UpstreamSpec::sleeping(
                "spoofed-1",
                "node-other",
                app.addr,
                agent.wake_url("spoofed-1"),
            )));
            r.host(&host, "spoofed", Some("wild"));
        })
        .await;
    let mut conn = stack.h1(&host).await;
    let r = conn.get(&host, "/").await.unwrap();
    assert_eq!(r.status, 503);
    assert_eq!(r.header("x-oxarium-error"), Some("waking_timeout"));
    assert_eq!(agent.calls(), 0);

    // An agent whose certificate comes from another CA is refused too.
    let rogue_ca = TestPki::with_name("Rogue CA");
    let app = SleepingApp::new();
    let rogue = FakeAgent::start(&rogue_ca, "node-7", app.waker(Duration::from_millis(10))).await;
    let host = sleeping_service(&stack, "rogue", &app, &rogue).await;
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 503);
    assert_eq!(rogue.calls(), 0);
    assert_eq!(app.requests(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_instance_that_fell_asleep_after_the_routes_is_woken() {
    let stack = Stack::start(&[]).await;
    let app = SleepingApp::new();
    let agent = FakeAgent::start(&stack.fleet, "node-7", app.waker(Duration::from_millis(100))).await;
    let host = app_host("dozed");
    stack
        .update(|r| {
            // The routes still say `running`.
            r.service(
                ServiceSpec::new("dozed", "env-a", "dozed").upstream(
                    UpstreamSpec::running("dozed-1", app.addr).wake(&agent.node_id, agent.wake_url("dozed-1")),
                ),
            );
            r.host(&host, "dozed", Some("wild"));
        })
        .await;
    let mut conn = stack.h1(&host).await;
    // Nothing was sent before the refusal, so even a POST is safe to send
    // after the wake.
    let req = client::request(Method::POST, &host, "/order").body(client::body("x=1")).unwrap();
    let r = conn.send(req).await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["body_len"], 3);
    assert_eq!(agent.calls(), 1);
    assert_eq!(app.requests(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn releasing_holds_requests_for_new_routes() {
    let stack = Stack::start(&[("OXARIUM_HTTP_ROUTER_RELEASE_HOLD_MS", "4000")]).await;
    let old = Upstream::start(echo("old")).await;
    let new = Upstream::start(echo("new")).await;
    let host = app_host("web");
    stack
        .update(|r| {
            // A `recreate` release: the old instance is draining, the new
            // one is not up yet.
            r.service(
                ServiceSpec::new("web", "env-a", "web")
                    .status("releasing")
                    .upstream(UpstreamSpec::running("web-1", old.addr).state("draining")),
            );
            r.host(&host, "web", Some("wild"));
        })
        .await;

    let started = Instant::now();
    let pending: Vec<_> = {
        let mut tasks = Vec::new();
        for i in 0..5 {
            let mut conn = stack.h1(&host).await;
            let host = host.clone();
            tasks.push(tokio::spawn(async move {
                let req = client::request(Method::POST, &host, &format!("/{i}")).body(client::body("payload")).unwrap();
                conn.send(req).await.unwrap()
            }));
        }
        tasks
    };
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(old.requests() + new.requests(), 0, "requests were not held");
    stack
        .update(|r| {
            let service = r.service_mut("web");
            service.status = "active";
            service.upstreams = vec![UpstreamSpec::running("web-2", new.addr)];
        })
        .await;
    for task in pending {
        let r = task.await.unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.json()["name"], "new");
        assert_eq!(r.json()["body_len"], 7);
    }
    assert!(started.elapsed() >= Duration::from_millis(400));
    assert_eq!(old.requests(), 0);

    // No new routes within the hold: 503.
    stack
        .update(|r| {
            let service = r.service_mut("web");
            service.status = "releasing";
            service.upstreams.clear();
        })
        .await;
    let mut conn = stack.h1(&host).await;
    let started = Instant::now();
    let r = conn.get(&host, "/").await.unwrap();
    assert_eq!(r.status, 503);
    assert_eq!(r.header("x-oxarium-error"), Some("no_upstream"));
    assert_eq!(r.header("retry-after"), Some("2"));
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(4000) && elapsed < Duration::from_secs(20), "{elapsed:?}");

    // An `active` service without upstreams does not hold.
    stack.update(|r| r.service_mut("web").status = "active").await;
    let state = stack.router.services.get("web");
    let held = state.counters.held.load(Ordering::Relaxed);
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 503);
    assert_eq!(state.counters.held.load(Ordering::Relaxed), held, "the request was held");
}

/// While an instance wakes nobody reads what is uploaded. It counts for what it makes the router
/// hold, however short its frames are and whatever comes between them, and reaches the app whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_uploaded_while_an_instance_wakes_counts_for_what_it_keeps() {
    const WAIT: Duration = Duration::from_secs(20);
    let stack = Stack::start(&[]).await;
    let app = SleepingApp::new();
    let agent = FakeAgent::start(&stack.fleet, "node-7", app.waker(Duration::from_secs(8))).await;
    let host = sleeping_service(&stack, "napper", &app, &agent).await;
    let used = || stack.router.requests.used() as u64;
    let head = oxarium_http_router::config::REQUEST_HEAD_COST as u64;
    let free = oxarium_http_router::h2gate::FREE;

    // 4 000 frames of one byte: a few buffers of 8 KiB, and a line of 256 bytes for each frame.
    let mut short = stack.h2_post(&host).await;
    let mut out = Vec::new();
    for _ in 0..4_000 {
        h2_frame(&mut out, H2_DATA, 0, 1, b"x");
    }
    short.write_all(&out).await.unwrap();
    let least = head + 4_000 * 256 - free;
    eventually("4 000 frames to count", WAIT, || async { used() >= least }).await;

    // 100 more, each with 8 KiB of a kind of frame nobody knows after it: a buffer for each.
    let before = used();
    let mut sparse = stack.h2_post(&host).await;
    let mut out = Vec::new();
    for _ in 0..100 {
        h2_frame(&mut out, H2_DATA, 0, 1, b"x");
        h2_frame(&mut out, 0xfa, 0, 0, &[0; 8 << 10]);
    }
    sparse.write_all(&out).await.unwrap();
    let least = before + head + 100 * (8 << 10) - free;
    eventually("100 buffers to count", WAIT, || async { used() >= least }).await;
    assert_eq!(app.requests(), 0, "the instance was not to wake before");

    // The app gets every byte.
    for (stream, len) in [(&mut short, 4_000), (&mut sparse, 100)] {
        let mut end = Vec::new();
        h2_frame(&mut end, H2_DATA, H2_END_STREAM, 1, &[]);
        stream.write_all(&end).await.unwrap();
        let expected = format!("\"body_len\":{len},");
        let mut answer = Vec::new();
        tokio::time::timeout(WAIT, async {
            while !String::from_utf8_lossy(&answer).contains(&expected) {
                assert!(stream.read_buf(&mut answer).await.unwrap() > 0, "{}", String::from_utf8_lossy(&answer));
            }
        })
        .await
        .expect("the app's answer");
    }
    // h2's list of the 4 000 frames stays until the connection ends.
    drop((short, sparse));
    eventually("everything to be given back", WAIT, || async { used() == 0 }).await;
}
