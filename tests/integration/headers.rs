//! What the router adds to, removes from and passes through requests and
//! responses.

use std::time::Duration;

use http::{Method, Response};
use oxarium_http_router_testkit::client::{self, H1, H2};
use oxarium_http_router_testkit::upstream::{self, Upstream, echo, handler};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::harness::Stack;

fn spoofing_request(host: &str) -> http::Request<client::ReqBody> {
    client::request(Method::GET, host, "/who")
        .header("x-forwarded-for", "198.51.100.7")
        .header("x-forwarded-proto", "http")
        .header("x-forwarded-host", "evil.example")
        .header("x-request-id", "chosen-by-the-client")
        .header("cf-connecting-ip", "198.51.100.7")
        .header("forwarded", "for=198.51.100.7")
        .header("x-real-ip", "198.51.100.7")
        .header("connection", "keep-alive, x-hop")
        .header("x-hop", "secret")
        .header("keep-alive", "timeout=5")
        .header("te", "trailers")
        .header("proxy-authorization", "Basic abc")
        .header("user-agent", "test/1.0")
        .header("authorization", "Bearer token")
        .header("x-custom", "kept")
        .body(client::no_body())
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_headers_are_set_by_the_router() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", a.addr).await;
    let mut conn = stack.h1(&host).await;

    let r = conn.send(spoofing_request(&host)).await.unwrap();
    assert_eq!(r.status, 200);
    let h = &r.json()["headers"];
    // Replaced, whatever the client sent.
    assert_eq!(h["x-forwarded-for"], serde_json::json!(["127.0.0.1"]));
    assert_eq!(h["x-forwarded-proto"], serde_json::json!(["https"]));
    assert_eq!(h["x-forwarded-host"], serde_json::json!([host]));
    assert_eq!(h["host"], serde_json::json!([host]));
    let id = h["x-request-id"][0].as_str().unwrap();
    assert!(id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()), "{id}");
    // Client-address headers of an untrusted peer are dropped.
    for gone in ["cf-connecting-ip", "forwarded", "x-real-ip"] {
        assert!(h.get(gone).is_none(), "{gone} was forwarded: {h}");
    }
    // Hop-by-hop headers, and those named in `Connection`, do not cross.
    for gone in ["connection", "x-hop", "keep-alive", "te", "proxy-authorization", "transfer-encoding", "upgrade"] {
        assert!(h.get(gone).is_none(), "{gone} was forwarded: {h}");
    }
    // End-to-end headers pass.
    assert_eq!(h["user-agent"][0], "test/1.0");
    assert_eq!(h["authorization"][0], "Bearer token");
    assert_eq!(h["x-custom"][0], "kept");

    // Every request gets its own id.
    let other = conn.get(&host, "/").await.unwrap();
    assert_ne!(other.json()["headers"]["x-request-id"][0], id);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_proxies_extend_the_forwarded_chain() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", a.addr).await;
    let mut conn = stack.h1(&host).await;

    // The control plane lists the peer (Cloudflare in production).
    stack.update(|r| r.trusted_proxies = vec!["127.0.0.0/8".into()]).await;
    let r = conn.send(spoofing_request(&host)).await.unwrap();
    let h = &r.json()["headers"];
    assert_eq!(h["x-forwarded-for"], serde_json::json!(["198.51.100.7, 127.0.0.1"]));
    assert_eq!(h["cf-connecting-ip"], serde_json::json!(["198.51.100.7"]));
    // Still the router's own values.
    assert_eq!(h["x-forwarded-proto"], serde_json::json!(["https"]));
    assert_eq!(h["x-forwarded-host"], serde_json::json!([host]));
    assert_ne!(h["x-request-id"][0], "chosen-by-the-client");

    // Trust follows the routes, also for an open connection.
    stack.update(|r| r.trusted_proxies = vec!["173.245.48.0/20".into()]).await;
    let r = conn.send(spoofing_request(&host)).await.unwrap();
    let h = &r.json()["headers"];
    assert_eq!(h["x-forwarded-for"], serde_json::json!(["127.0.0.1"]));
    assert!(h.get("cf-connecting-ip").is_none());

    // `TRUSTED_PROXIES` in the router's environment works the same way.
    let stack = Stack::start(&[("TRUSTED_PROXIES", "10.0.0.0/8, 127.0.0.1")]).await;
    let host = stack.app("alpha", a.addr).await;
    let mut conn = stack.h1(&host).await;
    let r = conn.send(spoofing_request(&host)).await.unwrap();
    assert_eq!(r.json()["headers"]["x-forwarded-for"], serde_json::json!(["198.51.100.7, 127.0.0.1"]));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_headers_and_statuses_pass_through() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(handler(|req| async move {
        match req.uri().path() {
            "/cookies" => Response::builder()
                .status(201)
                .header("set-cookie", "a=1; Path=/")
                .header("set-cookie", "b=2; Path=/")
                .header("x-app", "yes")
                .header("connection", "x-internal")
                .header("x-internal", "hop")
                .header("keep-alive", "timeout=5")
                .header("server", "app/1.0")
                .body(upstream::full("created"))
                .unwrap(),
            "/empty" => Response::builder().status(204).body(upstream::empty()).unwrap(),
            "/moved" => Response::builder().status(302).header("location", "/cookies").body(upstream::empty()).unwrap(),
            _ => Response::builder().header("content-length", "5").body(upstream::full("hello")).unwrap(),
        }
    }))
    .await;
    let host = stack.app("alpha", app.addr).await;
    let mut conn = stack.h1(&host).await;

    let r = conn.get(&host, "/cookies").await.unwrap();
    assert_eq!(r.status, 201);
    assert_eq!(r.text(), "created");
    let cookies: Vec<_> = r.headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap().to_owned()).collect();
    assert_eq!(cookies, ["a=1; Path=/", "b=2; Path=/"]);
    assert_eq!(r.header("x-app"), Some("yes"));
    assert_eq!(r.header("server"), Some("app/1.0"));
    assert!(r.header("x-internal").is_none());
    assert!(r.header("keep-alive").is_none());
    assert!(r.header("x-oxarium-error").is_none());

    assert_eq!(conn.get(&host, "/empty").await.unwrap().status, 204);
    let r = conn.get(&host, "/moved").await.unwrap();
    assert_eq!((r.status, r.header("location")), (302, Some("/cookies")));

    // HEAD: the length of the body that is not sent.
    let head = client::request(Method::HEAD, &host, "/").body(client::no_body()).unwrap();
    let r = conn.send(head).await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-length"), Some("5"));
    assert!(r.body.is_empty());
    assert_eq!(conn.get(&host, "/").await.unwrap().text(), "hello");
    // All of that over one upstream connection.
    assert_eq!(app.connections(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_requests_become_proper_http1_requests() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", a.addr).await;
    let mut h2 = stack.h2(&host).await;
    let req = H2::request(Method::POST, &host, "/form")
        .header("cookie", "a=1")
        .header("cookie", "b=2")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(client::body("k=v"))
        .unwrap();
    let r = h2.send(req).await.unwrap();
    assert_eq!(r.status, 200);
    let v = r.json();
    assert_eq!(v["headers"]["host"], serde_json::json!([host]));
    assert_eq!(v["headers"]["cookie"], serde_json::json!(["a=1; b=2"]));
    assert_eq!(v["headers"]["x-forwarded-proto"], serde_json::json!(["https"]));
    assert_eq!(v["headers"]["content-length"], serde_json::json!(["3"]));
    assert_eq!(v["body_len"], 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expect_100_continue_is_answered_by_the_router() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("alpha", a.addr).await;
    let mut tls = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    let head = format!("POST /upload HTTP/1.1\r\nhost: {host}\r\ncontent-length: 5\r\nexpect: 100-continue\r\n\r\n");
    tls.write_all(head.as_bytes()).await.unwrap();
    let interim = tokio::time::timeout(Duration::from_secs(20), client::read_head(&mut tls)).await.unwrap().unwrap();
    assert!(interim.starts_with("HTTP/1.1 100 Continue"), "{interim}");
    tls.write_all(b"hello").await.unwrap();
    let head = tokio::time::timeout(Duration::from_secs(20), client::read_head(&mut tls)).await.unwrap().unwrap();
    assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
    let length: usize = head
        .lines()
        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
        .expect("a content-length");
    let mut body = vec![0u8; length];
    tls.read_exact(&mut body).await.unwrap();
    let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(v["body_len"], 5);
    // The upstream is not asked to confirm again.
    assert!(v["headers"].get("expect").is_none());
    let _ = H1::over(tls).await;
}
