//! Iteration 5: path routes (`hosts[].paths`), the auth runtime as a
//! platform service (`services[].platform`) and the `Set-Cookie` rule of
//! the apps domain.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{Method, Response};
use http_body_util::BodyExt;
use oxarium_http_router_testkit::client::{self, H1, H2};
use oxarium_http_router_testkit::fakeagent::{FakeAgent, WakeReply};
use oxarium_http_router_testkit::routes::{CertSpec, ServiceSpec, UpstreamSpec};
use oxarium_http_router_testkit::upstream::{ChannelBody, Reserved, Upstream, echo, full, handler};
use tokio::sync::mpsc;

use crate::harness::{APPS_DOMAIN, Stack, app_host, eventually};

/// `web` on `<web>.apps…` with `api` mounted at `/api`.
async fn web_with_api(stack: &Stack, web: &Upstream, api: &Upstream) -> String {
    let host = app_host("web");
    stack
        .update(|r| {
            r.service(ServiceSpec::new("web", "env-a", "web").upstream(UpstreamSpec::running("web-1", web.addr)));
            r.service(ServiceSpec::new("api", "env-a", "api").upstream(UpstreamSpec::running("api-1", api.addr)));
            r.host(&host, "web", Some("wild"));
            r.path(&host, "/api", "api");
        })
        .await;
    host
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_routes_go_to_the_mounted_service() {
    let stack = Stack::start(&[]).await;
    let (web, api) = (Upstream::start(echo("web")).await, Upstream::start(echo("api")).await);
    let host = web_with_api(&stack, &web, &api).await;

    let mut conn = stack.h1(&host).await;
    for (path, name, prefix) in [
        ("/api", "api", Some("/api")),
        ("/api/users?id=1", "api", Some("/api")),
        ("/apix", "web", None),
        ("/", "web", None),
        ("/other/api", "web", None),
    ] {
        let req =
            client::request(Method::GET, &host, path).header("x-forwarded-prefix", "/spoofed").body(client::no_body());
        let r = conn.send(req.unwrap()).await.unwrap();
        assert_eq!(r.status, 200, "{path}");
        let v = r.json();
        assert_eq!(v["name"], name, "{path}");
        // The path is passed through unchanged.
        assert_eq!(v["path"], path);
        let got: Vec<String> = v["headers"]["x-forwarded-prefix"]
            .as_array()
            .map(|a| a.iter().map(|s| s.as_str().unwrap_or("").to_owned()).collect())
            .unwrap_or_default();
        assert_eq!(got, prefix.map(|p| vec![p.to_owned()]).unwrap_or_default(), "{path}");
    }
    // HTTP/2 routes the same way.
    let mut h2 = stack.h2(&host).await;
    assert_eq!(h2.get(&host, "/api/x").await.unwrap().json()["name"], "api");

    // The mounted service's report counts the mounted requests.
    eventually("the mounted requests to be reported", Duration::from_secs(20), || async {
        stack.reports_for("api").iter().map(|s| s["requests"].as_u64().unwrap_or(0)).sum::<u64>() == 3
            && stack.reports_for("web").iter().map(|s| s["requests"].as_u64().unwrap_or(0)).sum::<u64>() == 3
    })
    .await;

    // Without the field (an older control plane): everything to `web`.
    stack.update(|r| r.hosts.iter_mut().for_each(|h| h.paths.clear())).await;
    let mut conn = stack.h1(&host).await;
    let r = conn.get(&host, "/api/users").await.unwrap();
    assert_eq!(r.json()["name"], "web");
    assert!(r.json()["headers"]["x-forwarded-prefix"].is_null());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limits_and_status_are_the_mounted_services() {
    let stack = Stack::start(&[]).await;
    let (web, api) = (Upstream::start(echo("web")).await, Upstream::start(echo("api")).await);
    let host = web_with_api(&stack, &web, &api).await;
    stack
        .update(|r| {
            let s = r.service_mut("api");
            s.max_body_bytes = Some(10);
        })
        .await;
    let mut conn = stack.h1(&host).await;
    let post = |path: &str| client::request(Method::POST, &host, path).body(client::body(vec![b'x'; 100])).unwrap();
    assert_eq!(conn.send(post("/upload")).await.unwrap().status, 200);
    let mut conn = stack.h1(&host).await;
    let r = conn.send(post("/api/upload")).await.unwrap();
    assert_eq!(r.status, 413);

    stack.update(|r| r.service_mut("api").status = "suspended").await;
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get(&host, "/api").await.unwrap().header("x-oxarium-error"), Some("suspended"));
    assert_eq!(conn.get(&host, "/").await.unwrap().status, 200);

    // A mount whose service has no deployment: 503, never the host's service.
    stack
        .update(|r| {
            r.services.retain(|s| s.id != "api");
        })
        .await;
    let mut conn = stack.h1(&host).await;
    let r = conn.get(&host, "/api/x").await.unwrap();
    assert_eq!(r.status, 503);
    assert_eq!(r.header("x-oxarium-error"), Some("no_upstream"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_mounted_service_is_woken_by_its_own_wake_url() {
    let stack = Stack::start(&[]).await;
    let web = Upstream::start(echo("web")).await;
    let reserved = Reserved::new();
    let api_addr = reserved.addr;
    let slot = Arc::new(Mutex::new(Some(reserved)));
    let running: Arc<Mutex<Option<Upstream>>> = Arc::new(Mutex::new(None));
    let (slot2, running2) = (slot.clone(), running.clone());
    let agent = FakeAgent::start(
        &stack.fleet,
        "node-7",
        Arc::new(move |_| {
            let (slot, running) = (slot2.clone(), running2.clone());
            Box::pin(async move {
                let woke = match slot.lock().unwrap().take() {
                    Some(r) => {
                        *running.lock().unwrap() = Some(r.start(echo("api")));
                        true
                    }
                    None => false,
                };
                WakeReply::Ready { addr: api_addr, woke }
            })
        }),
    )
    .await;
    let host = app_host("web");
    stack
        .update(|r| {
            r.service(ServiceSpec::new("web", "env-a", "web").upstream(UpstreamSpec::running("web-1", web.addr)));
            r.service(ServiceSpec::new("api", "env-a", "api").upstream(UpstreamSpec::sleeping(
                "api-1",
                &agent.node_id,
                api_addr,
                agent.wake_url("api-1"),
            )));
            r.host(&host, "web", Some("wild"));
            r.path(&host, "/api", "api");
        })
        .await;
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get(&host, "/").await.unwrap().json()["name"], "web");
    assert_eq!(agent.calls(), 0, "the host's own service is running");
    let r = conn.get(&host, "/api/hello").await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["name"], "api");
    assert_eq!(agent.calls(), 1);
    eventually("the mounted service's wake to be reported", Duration::from_secs(20), || async {
        stack.reports_for("api").iter().any(|s| s["wakes"]["count"] == 1)
    })
    .await;
    assert!(stack.reports_for("web").iter().all(|s| s["wakes"]["count"] == 0));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_auth_runtime_is_a_platform_service() {
    let auth_domain = "auth.oxarium.test";
    let stack = Stack::start(&[]).await;
    let runtime = Upstream::start(echo("auth")).await;
    let cert = stack.sites.site(&[&format!("*.{auth_domain}")]);
    let signin = format!("acme.{auth_domain}");
    let agent = FakeAgent::start(
        &stack.fleet,
        "node-9",
        Arc::new(|_| Box::pin(async { WakeReply::Error(409, "instance_not_wakeable") })),
    )
    .await;
    stack
        .update(|r| {
            r.certificate(CertSpec::new("auth-wild", &[&format!("*.{auth_domain}")], &cert));
            r.service(
                ServiceSpec::platform("auth-runtime", "auth").upstream(UpstreamSpec::running("cp-1", runtime.addr)),
            );
            r.host(&signin, "auth-runtime", Some("auth-wild"));
        })
        .await;
    let mut conn = stack.h1(&signin).await;
    let r = conn.get(&signin, "/.well-known/jwks.json").await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["name"], "auth");
    assert_eq!(r.json()["headers"]["x-forwarded-host"][0], signin);
    assert_eq!(r.json()["headers"]["x-forwarded-proto"][0], "https");

    // Never woken, whatever the routes say about an upstream.
    stack
        .update(|r| {
            let s = r.service_mut("auth-runtime");
            s.upstreams = vec![UpstreamSpec::sleeping("cp-1", &agent.node_id, runtime.addr, agent.wake_url("cp-1"))];
        })
        .await;
    let mut conn = stack.h1(&signin).await;
    let r = conn.get(&signin, "/").await.unwrap();
    assert_eq!(r.status, 503);
    assert_eq!(agent.calls(), 0);

    // Not a tenant service: absent from the reports.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(!stack.cp.reports().is_empty());
    assert!(stack.reports_for("auth-runtime").is_empty());

    // An unknown platform is not routed.
    stack.update(|r| r.service_mut("auth-runtime").platform = Some("billing")).await;
    let mut conn = stack.h1(&signin).await;
    assert_eq!(conn.get(&signin, "/").await.unwrap().header("x-oxarium-error"), Some("no_upstream"));
}

fn cookie_setter() -> oxarium_http_router_testkit::upstream::Handler {
    handler(|_req| async move {
        http::Response::builder()
            .header("set-cookie", "keep=1; Path=/; HttpOnly")
            .header("set-cookie", format!("wide=1; Domain={APPS_DOMAIN}; Path=/"))
            .header("set-cookie", format!("wide2=1; domain=.{}", APPS_DOMAIN.to_ascii_uppercase()))
            .header("set-cookie", format!("own=1; Domain=web.{APPS_DOMAIN}"))
            .body(full("ok"))
            .unwrap()
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cookies_for_the_apps_domain_are_dropped() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(cookie_setter()).await;
    let host = stack.app("web", app.addr).await;
    let custom = "shop.example.test";
    let cert = stack.sites.site(&[custom]);
    stack
        .update(|r| {
            r.certificate(CertSpec::new("shop", &[custom], &cert));
            r.host(custom, "web", Some("shop"));
        })
        .await;

    let mut conn = stack.h1(&host).await;
    let r = conn.get(&host, "/").await.unwrap();
    assert_eq!(r.status, 200);
    let cookies: Vec<&str> = r.headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap()).collect();
    assert_eq!(cookies, ["keep=1; Path=/; HttpOnly", "own=1; Domain=web.apps.oxarium.test"]);

    // A custom domain is the customer's: untouched.
    let mut conn = stack.h1(custom).await;
    let r = conn.get(custom, "/").await.unwrap();
    assert_eq!(r.headers.get_all("set-cookie").iter().count(), 4);

    eventually("the dropped cookies to be reported", Duration::from_secs(20), || async {
        stack.reports_for("web").iter().map(|s| s["cookies_dropped"].as_u64().unwrap_or(0)).sum::<u64>() == 2
    })
    .await;
    // Nothing of the cookies in the router's log.
    assert!(!crate::harness::logs().contains("wide=1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_registry_is_served_under_the_consoles_host_only() {
    let stack = Stack::start(&[]).await;
    let (console, registry, web) = (
        Upstream::start(echo("console")).await,
        Upstream::start(echo("registry")).await,
        Upstream::start(echo("web")).await,
    );
    let host = "console.registry-test.example.test";
    let cert = stack.sites.site(&[host]);
    let app = app_host("pusher");
    stack
        .update(|r| {
            r.certificate(CertSpec::new("console", &[host], &cert));
            r.service(
                ServiceSpec::platform("console", "console").upstream(UpstreamSpec::running("cp-1", console.addr)),
            );
            r.service(
                ServiceSpec::platform("registry", "registry").upstream(UpstreamSpec::running("reg-1", registry.addr)),
            );
            r.service(ServiceSpec::new("web", "env-a", "web").upstream(UpstreamSpec::running("web-1", web.addr)));
            r.host(host, "console", Some("console"));
            r.path(host, "/v2", "registry");
            r.host(&app, "web", Some("wild"));
            r.path(&app, "/v2", "registry");
        })
        .await;

    let mut conn = stack.h1(host).await;
    for (path, name) in [("/v2/", "registry"), ("/v2/acme/web/manifests/latest", "registry"), ("/v1/me", "console")] {
        let v = conn.get(host, path).await.unwrap().json();
        assert_eq!(v["name"], name, "{path}");
        assert_eq!(v["path"], path);
    }
    let v = conn.get(host, "/v2/").await.unwrap().json();
    assert_eq!(v["headers"]["x-forwarded-prefix"][0], "/v2");
    // An app's host cannot put the registry under its name: its own service answers.
    let mut conn = stack.h1(&app).await;
    assert_eq!(conn.get(&app, "/v2/").await.unwrap().json()["name"], "web");
    assert!(
        crate::harness::logs().contains(&format!("host {app}: path route to a platform service on a tenant host")),
        "the skipped entry is logged"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_registrys_places_are_shared_out() {
    let stack = Stack::start(&[]).await;
    // Its answers begin at once and end when the test lets go of them.
    let answers: Arc<Mutex<Vec<mpsc::Sender<Bytes>>>> = Arc::default();
    let registry = {
        let answers = answers.clone();
        Upstream::start(handler(move |_| {
            let (end, body) = ChannelBody::new(1);
            answers.lock().unwrap().push(end);
            async move { Response::new(body.boxed()) }
        }))
        .await
    };
    let console = Upstream::start(echo("console")).await;
    let host = "console.registry-share.example.test";
    let cert = stack.sites.site(&[host]);
    let routes = |wait_s: u64| {
        let mut service =
            ServiceSpec::platform("registry", "registry").upstream(UpstreamSpec::running("reg-1", registry.addr));
        service.response_head_timeout_s = Some(wait_s);
        service
    };
    stack
        .update(|r| {
            r.certificate(CertSpec::new("console", &[host], &cert));
            r.service(
                ServiceSpec::platform("console", "console").upstream(UpstreamSpec::running("cp-1", console.addr)),
            );
            r.service(routes(60));
            r.host(host, "console", Some("console"));
            r.path(host, "/v2", "registry");
        })
        .await;
    let local = |last: u8| std::net::IpAddr::from([127, 0, 0, last]);
    let blob = || client::request(Method::GET, host, "/v2/acme/web/blobs/x").body(client::no_body()).unwrap();
    let wait = Duration::from_secs(20);
    let taken = || stack.router.registry.used();

    // One address has 32 at once.
    let mut open = Vec::new();
    for _ in 0..32 {
        let mut conn = H1::tls_from(local(1), stack.https, host, &stack.tls()).await.unwrap();
        let answer = conn.start(blob()).await.unwrap();
        open.push((conn, answer));
    }
    // Its next one waits. Others are served meanwhile, and so is it by the console.
    let mut next = H1::tls_from(local(1), stack.https, host, &stack.tls()).await.unwrap();
    let (request, in_flight) = (blob(), stack.router.requests.used());
    let next = tokio::spawn(async move { next.send(request).await.unwrap() });
    eventually("the next one to come", wait, || async { stack.router.requests.used() > in_flight }).await;
    let mut other = H1::tls_from(local(2), stack.https, host, &stack.tls()).await.unwrap();
    let from_other = other.start(blob()).await.unwrap();
    assert_eq!(from_other.status(), 200);
    let mut same = H1::tls_from(local(1), stack.https, host, &stack.tls()).await.unwrap();
    assert_eq!(same.get(host, "/v1/me").await.unwrap().json()["name"], "console");
    assert_eq!((registry.requests(), taken()), (33, 33));
    assert!(!next.is_finished());
    // It comes when one of its own has ended.
    drop(answers.lock().unwrap().remove(0));
    eventually("its turn", wait, || async { answers.lock().unwrap().len() == 33 }).await;
    answers.lock().unwrap().clear();
    assert_eq!(next.await.unwrap().status, 200);
    eventually("the places to be back", wait, || async { taken() == 0 }).await;

    // The same over one HTTP/2 connection, and who waits too long is told so.
    stack.update(|r| _ = r.service(routes(2))).await;
    let conn = H2::tls_from(local(1), stack.https, host, &stack.tls()).await.unwrap();
    let mut open = Vec::new();
    for _ in 0..32 {
        let request = H2::request(Method::GET, host, "/v2/acme/web/blobs/x").body(client::no_body()).unwrap();
        open.push(conn.handle().send_request(request).await.unwrap());
    }
    assert_eq!((registry.requests(), taken()), (66, 32));
    let mut late = H1::tls_from(local(1), stack.https, host, &stack.tls()).await.unwrap();
    let refused = late.send(blob()).await.unwrap();
    assert_eq!((refused.status, refused.header("x-oxarium-error")), (503, Some("too_many_requests")));
    assert_eq!(refused.header("retry-after"), Some("2"));
    answers.lock().unwrap().clear();
    eventually("the places to be back", wait, || async { taken() == 0 }).await;
    assert_eq!(registry.requests(), 66);
}
