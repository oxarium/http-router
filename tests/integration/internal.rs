//! The `internal` listener: `<service>.internal` by source address.

use std::net::IpAddr;

use http::Method;
use oxarium_http_router_testkit::client::{self, H1};
use oxarium_http_router_testkit::routes::{ServiceSpec, UpstreamSpec};
use oxarium_http_router_testkit::upstream::{Upstream, echo};

use crate::harness::{Stack, app_host};

fn ip(s: &str) -> Option<IpAddr> {
    Some(s.parse().unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn internal_names_never_cross_environments() {
    let stack = Stack::start(&[]).await;
    let (api_a, api_b, db_b) = (
        Upstream::start(echo("api-a")).await,
        Upstream::start(echo("api-b")).await,
        Upstream::start(echo("admin-b")).await,
    );
    stack
        .update(|r| {
            // Two environments with a service of the same name, and one
            // service that exists only in B.
            r.service(
                ServiceSpec::new("svc-api-a", "env-a", "api").upstream(UpstreamSpec::running("api-a-1", api_a.addr)),
            );
            r.service(
                ServiceSpec::new("svc-api-b", "env-b", "api").upstream(UpstreamSpec::running("api-b-1", api_b.addr)),
            );
            r.service(
                ServiceSpec::new("svc-admin-b", "env-b", "admin")
                    .upstream(UpstreamSpec::running("admin-b-1", db_b.addr)),
            );
            r.host(&app_host("admin"), "svc-admin-b", Some("wild"));
            r.environment("env-a", &["127.0.0.2", "127.0.0.3"]);
            r.environment("env-b", &["127.0.0.4"]);
        })
        .await;

    // An instance of environment A reaches A's `api`.
    let mut from_a = H1::plain(stack.internal, ip("127.0.0.2")).await.unwrap();
    let r = from_a.get("api.internal", "/v1/items").await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.json()["name"], "api-a");
    assert_eq!(r.json()["headers"]["x-forwarded-for"][0], "127.0.0.2");
    assert_eq!(r.json()["headers"]["x-forwarded-proto"][0], "http");
    assert_eq!(r.json()["headers"]["host"][0], "api.internal");
    // The port in `Host` and its case do not matter.
    assert_eq!(from_a.get("API.internal:80", "/").await.unwrap().json()["name"], "api-a");
    let mut from_a2 = H1::plain(stack.internal, ip("127.0.0.3")).await.unwrap();
    assert_eq!(from_a2.get("api.internal", "/").await.unwrap().json()["name"], "api-a");

    // The same name from environment B reaches B's `api`.
    let mut from_b = H1::plain(stack.internal, ip("127.0.0.4")).await.unwrap();
    assert_eq!(from_b.get("api.internal", "/").await.unwrap().json()["name"], "api-b");
    assert_eq!(from_b.get("admin.internal", "/").await.unwrap().json()["name"], "admin-b");

    // A cannot reach a service of B: not by its internal name, not by its
    // public hostname, not by its service id.
    for name in ["admin.internal", &app_host("admin"), "svc-admin-b", "svc-admin-b.internal"] {
        let r = from_a.get(name, "/").await.unwrap();
        assert_eq!(r.status, 404, "{name}");
        assert_eq!(r.header("x-oxarium-error"), Some("unknown_host"));
    }
    assert_eq!(db_b.requests(), 1, "a request from environment A reached B's service");

    // A source outside every environment gets 403, whatever it asks for.
    let mut stranger = H1::plain(stack.internal, None).await.unwrap();
    for name in ["api.internal", "admin.internal", "nothing.internal"] {
        let r = stranger.get(name, "/").await.unwrap();
        assert_eq!(r.status, 403, "{name}");
        assert_eq!(r.header("x-oxarium-error"), Some("unknown_source"));
    }
    assert_eq!(api_a.requests() + api_b.requests(), 4);

    // Bodies work as on the public listener.
    let req = client::request(Method::POST, "api.internal", "/upload").body(client::body(vec![b'x'; 50_000])).unwrap();
    assert_eq!(from_a.send(req).await.unwrap().json()["body_len"], 50_000);

    // An instance that leaves the environment loses access at once.
    stack
        .update(|r| {
            r.environment("env-a", &["127.0.0.3"]);
        })
        .await;
    assert_eq!(from_a.get("api.internal", "/").await.unwrap().status, 403);
    assert_eq!(from_a2.get("api.internal", "/").await.unwrap().status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_listener_does_not_serve_internal_names() {
    let stack = Stack::start(&[]).await;
    let api = Upstream::start(echo("api")).await;
    let host = stack.app("api", api.addr).await;
    stack
        .update(|r| {
            r.environment("env-a", &["127.0.0.1"]);
        })
        .await;
    // The TLS listener has no certificate for `api.internal` ...
    assert!(H1::tls(stack.https, "api.internal", &stack.tls()).await.is_err());
    // ... and a connection for a public name cannot ask for it.
    let mut conn = stack.h1(&host).await;
    assert_eq!(conn.get("api.internal", "/").await.unwrap().status, 421);
    // The http listener only redirects.
    let mut conn = H1::plain(stack.http, None).await.unwrap();
    assert_eq!(conn.get("api.internal", "/").await.unwrap().status, 308);
    assert_eq!(api.requests(), 0);
}
