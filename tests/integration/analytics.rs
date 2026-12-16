//! Analytics collection (`contract/insights.md`, "Collection"): the script
//! and the event path of a collecting service, what is dropped, and the
//! events in the reports.

use std::time::Duration;

use http::Method;
use oxarium_http_router::analytics::{PER_ADDRESS_PER_MINUTE, SCRIPT};
use oxarium_http_router_testkit::client::{self, H1};
use oxarium_http_router_testkit::routes::{ServiceSpec, UpstreamSpec};
use oxarium_http_router_testkit::upstream::{Upstream, echo};

use crate::harness::{Stack, app_host, eventually};

const BROWSER: &str =
    "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36";
const SALT: &str = "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq80=";

/// A collecting service `label` (project `proj-<label>`) on its own host.
async fn collecting(stack: &Stack, label: &str, app: &Upstream, excluded: Option<&[&str]>) -> String {
    let host = app_host(label);
    stack
        .update(|r| {
            r.analytics = Some(("2026-12-13".into(), SALT.into()));
            r.service(
                ServiceSpec::new(label, "env-a", label)
                    .analytics(&format!("proj-{label}"), excluded)
                    .upstream(UpstreamSpec::running(&format!("{label}-1"), app.addr)),
            );
            r.host(&host, label, Some("wild"));
        })
        .await;
    host
}

async fn post_event(conn: &mut H1, host: &str, body: &str, user_agent: Option<&str>, origin: Option<&str>) -> u16 {
    let mut req = client::request(Method::POST, host, "/_oxarium/e").header("content-type", "text/plain;charset=UTF-8");
    if let Some(ua) = user_agent {
        req = req.header("user-agent", ua);
    }
    if let Some(origin) = origin {
        req = req.header("origin", origin);
    }
    conn.send(req.body(client::body(body.to_owned())).unwrap()).await.unwrap().status
}

async fn pageview(conn: &mut H1, host: &str, path: &str, user_agent: &str) -> u16 {
    let body = format!(r#"{{"name":"pageview","path":"{path}"}}"#);
    post_event(conn, host, &body, Some(user_agent), Some(&format!("https://{host}"))).await
}

/// Every analytics event reported for service `id`, oldest first.
fn events(stack: &Stack, id: &str) -> Vec<serde_json::Value> {
    stack.reports_for(id).iter().flat_map(|s| s["analytics"].as_array().cloned().unwrap_or_default()).collect()
}

fn weight(events: &[serde_json::Value]) -> u64 {
    events.iter().map(|e| e["weight"].as_u64().unwrap_or(1)).sum()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn script_and_events_are_answered_by_the_router() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(echo("app")).await;
    let host = collecting(&stack, "shop", &app, None).await;
    let mut conn = stack.h1(&host).await;

    let script = conn.get(&host, "/_oxarium/a.js").await.unwrap();
    assert_eq!(script.status, 200);
    assert_eq!(&script.body[..], SCRIPT);
    assert_eq!(script.header("content-type"), Some("text/javascript; charset=utf-8"));
    assert_eq!(script.header("cache-control"), Some("public, max-age=86400"));

    assert_eq!(pageview(&mut conn, &host, "/pricing?plan=pro#top", BROWSER).await, 202);
    let custom = r#"{"name":"signup","path":"/ignored","referrer":"t.co","utm_campaign":"december"}"#;
    assert_eq!(post_event(&mut conn, &host, custom, Some(BROWSER), Some(&format!("https://{host}"))).await, 202);
    assert_eq!(app.requests(), 0, "the reserved paths reached the app");

    eventually("both events in a report", Duration::from_secs(10), || async { events(&stack, "shop").len() == 2 })
        .await;
    let sent = events(&stack, "shop");
    assert_eq!(sent[0]["path"], "/pricing");
    assert!(sent[0].get("name").is_none(), "a page view is sent without a name: {}", sent[0]);
    assert_eq!(sent[1]["name"], "signup");
    assert!(sent[1].get("path").is_none());
    assert_eq!(sent[1]["referrer"], "x");
    assert_eq!(sent[1]["utm_campaign"], "december");
    let visitor = sent[0]["visitor"].as_str().unwrap();
    assert_eq!(visitor.len(), 16);
    assert!(visitor.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(sent[1]["visitor"], visitor, "one browser is one visitor");
    let at = sent[0]["at"].as_str().unwrap();
    assert!(at.len() == 20 && at.ends_with('Z'), "at = {at}");
    // No request counters for the router's own answers.
    assert_eq!(stack.reports_for("shop").iter().map(|s| s["requests"].as_u64().unwrap()).sum::<u64>(), 0);

    // A service that does not collect: both paths are the app's.
    let other = Upstream::start(echo("other")).await;
    let plain = stack.app("plain", other.addr).await;
    let mut conn = stack.h1(&plain).await;
    let answer = conn.get(&plain, "/_oxarium/a.js").await.unwrap().json();
    assert_eq!((answer["name"].as_str(), answer["path"].as_str()), (Some("other"), Some("/_oxarium/a.js")));
    assert_eq!(other.requests(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn visitors_differ_by_browser_and_go_without_a_salt() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(echo("app")).await;
    let host = collecting(&stack, "shop", &app, None).await;
    let mut conn = stack.h1(&host).await;
    assert_eq!(pageview(&mut conn, &host, "/", BROWSER).await, 202);
    assert_eq!(pageview(&mut conn, &host, "/", "Mozilla/5.0 (Windows NT 10.0) Firefox/133.0").await, 202);
    eventually("two events", Duration::from_secs(10), || async { events(&stack, "shop").len() == 2 }).await;
    let sent = events(&stack, "shop");
    assert_ne!(sent[0]["visitor"], sent[1]["visitor"]);

    // A snapshot without the day's salt: events go without a visitor.
    stack.update(|r| r.analytics = None).await;
    assert_eq!(pageview(&mut conn, &host, "/later", BROWSER).await, 202);
    eventually("the third event", Duration::from_secs(10), || async { events(&stack, "shop").len() == 3 }).await;
    let third = &events(&stack, "shop")[2];
    assert_eq!(third["path"], "/later");
    assert!(third.get("visitor").is_none(), "{third}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn events_that_do_not_count_are_answered_and_not_sent() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(echo("app")).await;
    let host = collecting(&stack, "shop", &app, Some(&["/admin*"])).await;
    let origin = format!("https://{host}");
    let mut conn = stack.h1(&host).await;
    let view = r#"{"name":"pageview","path":"/"}"#;

    // Answered 202, dropped.
    assert_eq!(post_event(&mut conn, &host, view, Some("Googlebot/2.1"), Some(&origin)).await, 202);
    assert_eq!(post_event(&mut conn, &host, view, None, Some(&origin)).await, 202);
    assert_eq!(post_event(&mut conn, &host, view, Some(BROWSER), None).await, 202);
    assert_eq!(post_event(&mut conn, &host, view, Some(BROWSER), Some("https://evil.example")).await, 202);
    assert_eq!(pageview(&mut conn, &host, "/admin/users", BROWSER).await, 202);
    assert_eq!(post_event(&mut conn, &host, r#"{"name":"Sign Up"}"#, Some(BROWSER), Some(&origin)).await, 202);
    assert_eq!(post_event(&mut conn, &host, "not json", Some(BROWSER), Some(&origin)).await, 202);
    // Refused.
    assert_eq!(conn.get(&host, "/_oxarium/e").await.unwrap().status, 400);
    let big = format!(r#"{{"name":"pageview","path":"/{}"}}"#, "a".repeat(5000));
    assert_eq!(post_event(&mut conn, &host, &big, Some(BROWSER), Some(&origin)).await, 400);
    let mut conn = stack.h1(&host).await;
    let put = client::request(Method::PUT, &host, "/_oxarium/a.js").body(client::no_body()).unwrap();
    assert_eq!(conn.send(put).await.unwrap().status, 400);
    assert_eq!(app.requests(), 0);

    // The one that counts.
    assert_eq!(pageview(&mut conn, &host, "/docs", BROWSER).await, 202);
    eventually("the valid event", Duration::from_secs(10), || async { !events(&stack, "shop").is_empty() }).await;
    let reports = stack.cp.reports().len();
    eventually("two more reports", Duration::from_secs(10), || async { stack.cp.reports().len() >= reports + 2 }).await;
    let sent = events(&stack, "shop");
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(sent[0]["path"], "/docs");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_report_is_kept_and_sent_with_the_next() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(echo("app")).await;
    let host = collecting(&stack, "shop", &app, None).await;
    stack.cp.set_reports_refused(true);
    let mut conn = stack.h1(&host).await;
    for path in ["/a", "/b", "/c"] {
        assert_eq!(pageview(&mut conn, &host, path, BROWSER).await, 202);
    }
    eventually("two refused reports", Duration::from_secs(10), || async { stack.cp.refused_reports() >= 2 }).await;
    assert!(events(&stack, "shop").is_empty());
    stack.cp.set_reports_refused(false);
    eventually("the kept events", Duration::from_secs(10), || async { events(&stack, "shop").len() == 3 }).await;
    let reports = stack.cp.reports().len();
    eventually("two more reports", Duration::from_secs(10), || async { stack.cp.reports().len() >= reports + 2 }).await;
    let paths: Vec<String> = events(&stack, "shop").iter().map(|e| e["path"].as_str().unwrap().to_owned()).collect();
    assert_eq!(paths, ["/a", "/b", "/c"], "each event exactly once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_address_counts_sixty_events_a_minute() {
    let stack = Stack::start(&[]).await;
    let app = Upstream::start(echo("app")).await;
    let host = collecting(&stack, "shop", &app, None).await;
    let mut conn = stack.h1(&host).await;
    let minute = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 60;
    let started = minute();
    let sent = u64::from(PER_ADDRESS_PER_MINUTE) + 5;
    for i in 0..sent {
        assert_eq!(pageview(&mut conn, &host, &format!("/{i}"), BROWSER).await, 202);
    }
    let same_minute = minute() == started;
    eventually("the events", Duration::from_secs(10), || async {
        weight(&events(&stack, "shop")) >= u64::from(PER_ADDRESS_PER_MINUTE)
    })
    .await;
    let reports = stack.cp.reports().len();
    eventually("two more reports", Duration::from_secs(10), || async { stack.cp.reports().len() >= reports + 2 }).await;
    let counted = weight(&events(&stack, "shop"));
    if same_minute {
        assert_eq!(counted, u64::from(PER_ADDRESS_PER_MINUTE));
    } else {
        // The minute turned while sending: the limit started over once.
        assert!((u64::from(PER_ADDRESS_PER_MINUTE)..=sent).contains(&counted), "counted {counted}");
    }
}
