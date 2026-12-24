//! Certificates from the routes snapshot: selection by SNI and replacement.

use oxarium_http_router_testkit::client::{self, H1, peer_certificate};
use oxarium_http_router_testkit::pki::Eku;
use oxarium_http_router_testkit::routes::CertSpec;
use oxarium_http_router_testkit::upstream::{Upstream, echo};

use crate::harness::{APPS_DOMAIN, Stack, app_host};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wildcard_and_exact_certificates_by_sni() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let default_host = stack.app("shop", a.addr).await;
    let custom = "shop.example.test";
    let exact = stack.sites.site(&[custom, "www.shop.example.test"]);
    // A name that the wildcard also covers, with its own certificate.
    let special_host = app_host("special");
    let special = stack.sites.site(&[&special_host]);
    stack
        .update(|r| {
            r.certificate(CertSpec::new("exact", &[custom, "www.shop.example.test"], &exact));
            r.certificate(CertSpec::new("special", &[&special_host], &special));
            r.host(custom, "shop", Some("exact"));
            r.host(&special_host, "shop", Some("special"));
        })
        .await;

    let tls = client::tls_connect(stack.https, &default_host, &stack.tls()).await.unwrap();
    assert_eq!(peer_certificate(&tls), stack.wildcard.cert_der.as_ref());
    let tls = client::tls_connect(stack.https, custom, &stack.tls()).await.unwrap();
    assert_eq!(peer_certificate(&tls), exact.cert_der.as_ref());
    // A name of a certificate without a host entry still gets its
    // certificate (and then 404).
    let tls = client::tls_connect(stack.https, "www.shop.example.test", &stack.tls()).await.unwrap();
    assert_eq!(peer_certificate(&tls), exact.cert_der.as_ref());
    let mut conn = H1::over(tls).await;
    assert_eq!(conn.get("www.shop.example.test", "/").await.unwrap().status, 404);
    // The host's own certificate wins over the wildcard.
    let tls = client::tls_connect(stack.https, &special_host, &stack.tls()).await.unwrap();
    assert_eq!(peer_certificate(&tls), special.cert_der.as_ref());
    // Any other name under the apps domain gets the wildcard.
    let tls = client::tls_connect(stack.https, &format!("anything.{APPS_DOMAIN}"), &stack.tls()).await.unwrap();
    assert_eq!(peer_certificate(&tls), stack.wildcard.cert_der.as_ref());
    // Case does not matter.
    let tls = client::tls_connect(stack.https, "SHOP.Example.Test", &stack.tls()).await.unwrap();
    assert_eq!(peer_certificate(&tls), exact.cert_der.as_ref());

    let mut conn = stack.h1(custom).await;
    assert_eq!(conn.get(custom, "/").await.unwrap().json()["name"], "a");
}

/// The console of a server without a domain: asked for by address, which no client names in its
/// handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_host_that_is_an_address_answers_handshakes_without_a_name() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let app = stack.app("shop", a.addr).await;
    let address = "203.0.113.5";
    assert!(client::tls_connect(stack.https, address, &stack.tls()).await.is_err());

    let site = stack.sites.leaf(address, &[], &[], &[address.parse().unwrap()], &[Eku::Server]);
    stack
        .update(|r| {
            r.certificate(CertSpec::new("address", &[address], &site));
            r.host(address, "shop", Some("address"));
        })
        .await;
    let tls = client::tls_connect(stack.https, address, &stack.tls()).await.unwrap();
    assert_eq!(peer_certificate(&tls), site.cert_der.as_ref());
    let mut h1 = H1::over(tls).await;
    assert_eq!(h1.get(address, "/").await.unwrap().json()["name"], "a");
    let mut h2 = stack.h2(address).await;
    assert_eq!(h2.get(address, "/").await.unwrap().json()["name"], "a");
    // The connection is the address's: no other host over it.
    assert_eq!(h1.get(&app, "/").await.unwrap().status, 421);
    assert_eq!(h2.get(&app, "/").await.unwrap().status, 421);
    // Names keep their own certificates, and one without any is still refused.
    let tls = client::tls_connect(stack.https, &app, &stack.tls()).await.unwrap();
    assert_eq!(peer_certificate(&tls), stack.wildcard.cert_der.as_ref());
    assert!(client::tls_connect(stack.https, "www.elsewhere.test", &stack.tls()).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn certificates_are_replaced_without_dropping_connections() {
    let stack = Stack::start(&[]).await;
    let a = Upstream::start(echo("a")).await;
    let host = stack.app("shop", a.addr).await;

    // Connections opened with the first certificate, HTTP/1.1 and HTTP/2.
    let mut old_h1 = stack.h1(&host).await;
    let mut old_h2 = stack.h2(&host).await;
    assert_eq!(old_h1.get(&host, "/1").await.unwrap().status, 200);
    assert_eq!(old_h2.get(&host, "/1").await.unwrap().status, 200);

    // The control plane renews the wildcard certificate (same id).
    let renewed = stack.sites.site(&[&format!("*.{APPS_DOMAIN}")]);
    assert_ne!(renewed.cert_der, stack.wildcard.cert_der);
    stack
        .update(|r| {
            r.certificate(CertSpec::new("wild", &[&format!("*.{APPS_DOMAIN}")], &renewed));
        })
        .await;

    // New handshakes get the new certificate ...
    let tls = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    assert_eq!(peer_certificate(&tls), renewed.cert_der.as_ref());
    // ... and the old connections keep working.
    assert!(!old_h1.is_closed());
    assert_eq!(old_h1.get(&host, "/2").await.unwrap().json()["path"], "/2");
    assert_eq!(old_h2.get(&host, "/2").await.unwrap().json()["path"], "/2");

    // A certificate that is withdrawn stops being served; a broken one is
    // skipped without disturbing the others.
    let custom = "shop.example.test";
    let exact = stack.sites.site(&[custom]);
    let other_key = stack.sites.site(&[custom]);
    stack
        .update(|r| {
            r.certificate(CertSpec::new("exact", &[custom], &exact));
            r.host(custom, "shop", Some("exact"));
        })
        .await;
    assert!(client::tls_connect(stack.https, custom, &stack.tls()).await.is_ok());
    stack
        .update(|r| {
            // The key of another certificate: refused.
            let mut broken = CertSpec::new("exact", &[custom], &exact);
            broken.key_pem = other_key.key_pem.clone();
            r.certificate(broken);
        })
        .await;
    assert!(client::tls_connect(stack.https, custom, &stack.tls()).await.is_err());
    let tls = client::tls_connect(stack.https, &host, &stack.tls()).await.unwrap();
    assert_eq!(peer_certificate(&tls), renewed.cert_der.as_ref());
    assert_eq!(old_h1.get(&host, "/3").await.unwrap().status, 200);
}
