//! Header rules of `compute.md` ("The HTTP router", Routing): the host a
//! request is for, what is forwarded to the upstream, what the router sets
//! itself and what never crosses it (hop-by-hop headers).

use std::net::IpAddr;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Version, request};

use crate::routes::normalize_hostname;

pub const X_FORWARDED_FOR: HeaderName = HeaderName::from_static("x-forwarded-for");
pub const X_FORWARDED_PROTO: HeaderName = HeaderName::from_static("x-forwarded-proto");
pub const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");
pub const X_FORWARDED_PREFIX: HeaderName = HeaderName::from_static("x-forwarded-prefix");
pub const X_REQUEST_ID: HeaderName = HeaderName::from_static("x-request-id");
/// The control plane's signed environment (internal listener); never forwarded.
pub const X_OXARIUM_SOURCE: HeaderName = HeaderName::from_static("x-oxarium-source");
pub const CF_CONNECTING_IP: HeaderName = HeaderName::from_static("cf-connecting-ip");
const X_REAL_IP: HeaderName = HeaderName::from_static("x-real-ip");
pub const SEC_FETCH_MODE: HeaderName = HeaderName::from_static("sec-fetch-mode");
const KEEP_ALIVE: HeaderName = HeaderName::from_static("keep-alive");
const PROXY_CONNECTION: HeaderName = HeaderName::from_static("proxy-connection");

/// Headers that describe one connection and are never forwarded
/// (RFC 9110 §7.6.1, plus the obsolete `Proxy-Connection`).
fn is_hop_by_hop(name: &HeaderName) -> bool {
    *name == header::CONNECTION
        || *name == KEEP_ALIVE
        || *name == header::PROXY_AUTHENTICATE
        || *name == header::PROXY_AUTHORIZATION
        || *name == header::TE
        || *name == header::TRAILER
        || *name == header::TRANSFER_ENCODING
        || *name == header::UPGRADE
        || *name == PROXY_CONNECTION
}

/// Request headers the router always writes itself, whatever the client
/// sent.
fn is_router_set(name: &HeaderName) -> bool {
    *name == header::HOST
        || *name == X_FORWARDED_FOR
        || *name == X_FORWARDED_PROTO
        || *name == X_FORWARDED_HOST
        // Set for a path route only, so an app behind one can trust it.
        || *name == X_FORWARDED_PREFIX
        || *name == X_REQUEST_ID
        || *name == X_OXARIUM_SOURCE
        // hyper answers `100 Continue` to the client itself.
        || *name == header::EXPECT
}

/// Other headers that name the client address: believed only from a
/// trusted proxy, otherwise an app could be told any address.
fn names_client_address(name: &HeaderName) -> bool {
    *name == CF_CONNECTING_IP || *name == header::FORWARDED || *name == X_REAL_IP
}

/// Header names listed in `Connection` (they are hop-by-hop too).
fn connection_listed(headers: &HeaderMap) -> Vec<HeaderName> {
    let mut names = Vec::new();
    for value in headers.get_all(header::CONNECTION) {
        let Ok(value) = value.to_str() else { continue };
        for token in value.split(',') {
            if let Ok(name) = HeaderName::from_bytes(token.trim().as_bytes()) {
                names.push(name);
            }
        }
    }
    names
}

fn connection_has(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
}

/// Whether an app's answer ends its connection: `Connection: close`, or HTTP/1.0 without
/// `keep-alive` (RFC 9112 §9.3).
pub fn app_closes(version: Version, headers: &HeaderMap) -> bool {
    connection_has(headers, "close") || (version == Version::HTTP_10 && !connection_has(headers, "keep-alive"))
}

/// Whether the request asks for a WebSocket upgrade (HTTP/1.1 only; over
/// HTTP/2 clients fall back to HTTP/1.1 because extended CONNECT is not
/// offered).
pub fn wants_websocket(parts: &request::Parts) -> bool {
    parts.version == Version::HTTP_11
        && parts.method == Method::GET
        && connection_has(&parts.headers, "upgrade")
        && parts.headers.get(header::UPGRADE).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
}

/// The host a request is for.
pub struct RequestHost {
    /// Lowercase, without port: the routing key.
    pub name: String,
    /// As the client sent it (with port, if any): forwarded as `Host` and
    /// `X-Forwarded-Host`.
    pub raw: HeaderValue,
}

/// `host[:port]` → `host`. `None` for anything that is not a DNS name or
/// IPv4 address with an optional numeric port.
fn strip_port(authority: &str) -> Option<&str> {
    match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) && port.len() <= 5 => Some(host),
        Some(_) => None,
        None => Some(authority),
    }
}

/// Finds the request's host. Refused: no host, several `Host` headers, a
/// `Host` that disagrees with the request target, and anything that is not
/// a hostname.
pub fn request_host(parts: &request::Parts) -> Option<RequestHost> {
    let mut hosts = parts.headers.get_all(header::HOST).iter();
    let header = hosts.next();
    if hosts.next().is_some() {
        return None;
    }
    let from_header = match header {
        Some(value) => {
            let text = value.to_str().ok()?;
            Some((normalize_hostname(strip_port(text)?, false)?, value.clone()))
        }
        None => None,
    };
    // HTTP/2 `:authority`, or an absolute-form HTTP/1.1 target.
    let from_target = match parts.uri.authority() {
        Some(authority) => {
            if authority.as_str().contains('@') {
                return None;
            }
            let name = normalize_hostname(strip_port(authority.as_str())?, false)?;
            Some((name, HeaderValue::from_str(authority.as_str()).ok()?))
        }
        None => None,
    };
    let (name, raw) = match (from_target, from_header) {
        (Some(target), Some(header)) => {
            if target.0 != header.0 {
                return None;
            }
            target
        }
        (Some(only), None) | (None, Some(only)) => only,
        (None, None) => return None,
    };
    Some(RequestHost { name, raw })
}

/// A request's `Transfer-Encoding` is acceptable only as a single
/// `chunked`. (hyper already refuses a final coding other than `chunked`
/// and several different `Content-Length`s; a body coded with anything
/// else could not be forwarded faithfully.)
pub fn transfer_encoding_ok(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(header::TRANSFER_ENCODING).iter();
    match (values.next(), values.next()) {
        (None, _) => true,
        (Some(only), None) => only.as_bytes().trim_ascii().eq_ignore_ascii_case(b"chunked"),
        _ => false,
    }
}

/// What the router knows about where a request came from.
pub struct Forwarding<'a> {
    /// The peer of the connection.
    pub peer: IpAddr,
    /// The peer is a trusted proxy (Cloudflare).
    pub trusted: bool,
    /// `https` on the public listener, `http` on the internal one.
    pub proto: &'static str,
    pub host: &'a HeaderValue,
    pub request_id: &'a HeaderValue,
    /// The matched path route's prefix (`X-Forwarded-Prefix`).
    pub prefix: Option<&'a HeaderValue>,
    /// The program is asked as `localhost` at this port (crate::sandbox).
    pub local: Option<u16>,
}

/// The headers sent to the upstream for a request with headers `src`.
pub fn upstream_headers(src: &HeaderMap, fwd: &Forwarding<'_>, websocket: bool) -> HeaderMap {
    let listed = connection_listed(src);
    let mut out = HeaderMap::with_capacity(src.len() + 6);
    let mut cookies: Option<Vec<u8>> = None;
    for (name, value) in src {
        if is_hop_by_hop(name) || is_router_set(name) || listed.contains(name) {
            continue;
        }
        if !fwd.trusted && names_client_address(name) {
            continue;
        }
        if *name == header::COOKIE {
            // HTTP/2 clients may split cookies over several fields; an
            // HTTP/1.1 upstream expects one (RFC 9113 §8.2.3).
            let joined = cookies.get_or_insert_with(Vec::new);
            if !joined.is_empty() {
                joined.extend_from_slice(b"; ");
            }
            joined.extend_from_slice(value.as_bytes());
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    if let Some(cookies) = cookies
        && let Ok(value) = HeaderValue::from_bytes(&cookies)
    {
        out.insert(header::COOKIE, value);
    }

    out.insert(header::HOST, fwd.host.clone());
    out.insert(X_FORWARDED_HOST, fwd.host.clone());
    out.insert(X_FORWARDED_PROTO, HeaderValue::from_static(fwd.proto));
    out.insert(X_REQUEST_ID, fwd.request_id.clone());
    if let Some(prefix) = fwd.prefix {
        out.insert(X_FORWARDED_PREFIX, prefix.clone());
    }

    let peer = fwd.peer.to_canonical().to_string();
    let mut chain = Vec::with_capacity(64);
    if fwd.trusted {
        // The proxy's own list (Cloudflare appends the client it saw), or
        // at least the client address it names.
        for value in src.get_all(X_FORWARDED_FOR) {
            if !chain.is_empty() {
                chain.extend_from_slice(b", ");
            }
            chain.extend_from_slice(value.as_bytes());
        }
        if chain.is_empty()
            && let Some(client) = src.get(CF_CONNECTING_IP)
        {
            chain.extend_from_slice(client.as_bytes());
        }
        if !chain.is_empty() {
            chain.extend_from_slice(b", ");
        }
    }
    chain.extend_from_slice(peer.as_bytes());
    if let Ok(value) = HeaderValue::from_bytes(&chain) {
        out.insert(X_FORWARDED_FOR, value);
    }

    if websocket {
        out.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        out.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
    }
    if let Some(port) = fwd.local {
        crate::sandbox::ask_as_localhost(&mut out, fwd.host, port);
    }
    out
}

/// The value of the `Domain` attribute of a `Set-Cookie` value (the last
/// one counts, RFC 6265 §5.3), without a leading dot.
fn cookie_domain(value: &[u8]) -> Option<&[u8]> {
    let mut domain = None;
    for attribute in value.split(|&b| b == b';').skip(1) {
        let attribute = attribute.trim_ascii();
        let (name, v) = match attribute.iter().position(|&b| b == b'=') {
            Some(i) => (&attribute[..i], &attribute[i + 1..]),
            None => (attribute, &b""[..]),
        };
        if name.trim_ascii().eq_ignore_ascii_case(b"domain") {
            let v = v.trim_ascii();
            domain = Some(v.strip_prefix(b".").unwrap_or(v));
        }
    }
    domain
}

/// Whether a browser opens a page with this request (a link, a typed address, a redirect), and it
/// is nothing that a page or a program fetches. A browser without `Sec-Fetch-Mode` is known by
/// what it accepts.
pub fn opens_page(parts: &request::Parts) -> bool {
    if parts.method != Method::GET && parts.method != Method::HEAD {
        return false;
    }
    match parts.headers.get(SEC_FETCH_MODE) {
        Some(mode) => mode == "navigate",
        None => parts.headers.get(header::ACCEPT).is_some_and(|v| v.as_bytes().starts_with(b"text/html")),
    }
}

/// Whether `domain` is `apps_domain` or one of its parent domains
/// (case-insensitive): `example.com` and `com` for `apps.example.com`.
fn covers_apps_domain(domain: &[u8], apps_domain: &[u8]) -> bool {
    if domain.is_empty() || domain.len() > apps_domain.len() {
        return false;
    }
    let start = apps_domain.len() - domain.len();
    apps_domain[start..].eq_ignore_ascii_case(domain) && (start == 0 || apps_domain[start - 1] == b'.')
}

/// Drops every `Set-Cookie` whose `Domain` is `apps_domain` itself or one of
/// its parent domains (case-insensitive, leading dot ignored): such a cookie
/// would reach every app of every owner. Returns how many were dropped.
pub fn drop_apps_domain_cookies(headers: &mut HeaderMap, apps_domain: &str) -> u64 {
    drop_set_cookies(headers, |v| {
        cookie_domain(v.as_bytes()).is_some_and(|d| covers_apps_domain(d, apps_domain.as_bytes()))
    })
}

/// Drops every `Set-Cookie` that is `unwanted`, and says how many were. No allocation unless one is.
pub fn drop_set_cookies(headers: &mut HeaderMap, unwanted: impl Fn(&HeaderValue) -> bool) -> u64 {
    if !headers.get_all(header::SET_COOKIE).iter().any(&unwanted) {
        return 0;
    }
    let mut dropped = 0;
    let kept: Vec<HeaderValue> = match headers.entry(header::SET_COOKIE) {
        header::Entry::Occupied(entry) => entry
            .remove_entry_mult()
            .1
            .filter(|v| {
                let drop = unwanted(v);
                dropped += u64::from(drop);
                !drop
            })
            .collect(),
        header::Entry::Vacant(_) => Vec::new(),
    };
    for v in kept {
        headers.append(header::SET_COOKIE, v);
    }
    dropped
}

/// Removes hop-by-hop headers from an upstream response. A `101` answer to
/// a WebSocket upgrade keeps `Connection: upgrade` and `Upgrade`.
pub fn strip_response_headers(headers: &mut HeaderMap, switching_protocols: bool) {
    let upgrade = if switching_protocols { headers.get(header::UPGRADE).cloned() } else { None };
    for name in connection_listed(headers) {
        headers.remove(name);
    }
    for name in [
        header::CONNECTION,
        KEEP_ALIVE,
        header::PROXY_AUTHENTICATE,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        header::UPGRADE,
        PROXY_CONNECTION,
    ] {
        headers.remove(name);
    }
    if let Some(upgrade) = upgrade {
        headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
        headers.insert(header::UPGRADE, upgrade);
    }
}

/// Approximate size of a request head on the wire.
pub fn request_head_len(parts: &request::Parts) -> u64 {
    let target = parts.uri.path_and_query().map_or(1, |p| p.as_str().len());
    head_len(parts.method.as_str().len() + target + 12, &parts.headers)
}

/// Approximate size of a message head on the wire, for byte accounting.
pub fn head_len(start_line: usize, headers: &HeaderMap) -> u64 {
    let fields: usize = headers.iter().map(|(n, v)| n.as_str().len() + v.len() + 4).sum();
    (start_line + fields + 2) as u64
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Request;

    fn parts(build: impl FnOnce(request::Builder) -> request::Builder) -> request::Parts {
        build(Request::builder()).body(()).unwrap().into_parts().0
    }

    #[test]
    fn host_from_header_and_target() {
        let p = parts(|b| b.uri("/x").header("host", "Web.Example.com:8443"));
        let h = request_host(&p).unwrap();
        assert_eq!(h.name, "web.example.com");
        assert_eq!(h.raw, "Web.Example.com:8443");

        // HTTP/2: `:authority` only.
        let p = parts(|b| b.uri("https://web.example.com/x").version(Version::HTTP_2));
        assert_eq!(request_host(&p).unwrap().name, "web.example.com");

        // Both must agree.
        let p = parts(|b| b.uri("http://a.example.com/x").header("host", "a.example.com"));
        assert_eq!(request_host(&p).unwrap().name, "a.example.com");
        let p = parts(|b| b.uri("http://a.example.com/x").header("host", "b.example.com"));
        assert!(request_host(&p).is_none());
    }

    #[test]
    fn refused_hosts() {
        assert!(request_host(&parts(|b| b.uri("/"))).is_none());
        assert!(
            request_host(&parts(|b| b.uri("/").header("host", "a.example.com").header("host", "b.example.com")))
                .is_none()
        );
        assert!(
            request_host(&parts(|b| b.uri("/").header("host", "a.example.com").header("host", "a.example.com")))
                .is_none()
        );
        for bad in ["", "a b", "a.example.com:port", "[::1]:443", "a.example.com:443:443", "a/b", "user@a.example.com"]
        {
            assert!(request_host(&parts(|b| b.uri("/").header("host", bad))).is_none(), "{bad:?}");
        }
    }

    fn fwd<'a>(peer: &str, trusted: bool, host: &'a HeaderValue, id: &'a HeaderValue) -> Forwarding<'a> {
        Forwarding {
            peer: peer.parse().unwrap(),
            trusted,
            proto: "https",
            host,
            request_id: id,
            prefix: None,
            local: None,
        }
    }

    #[test]
    fn forwarded_prefix_is_the_routers_own() {
        let p = parts(|b| b.uri("/api/x").header("host", "a.example.com").header("x-forwarded-prefix", "/evil"));
        let host = HeaderValue::from_static("a.example.com");
        let id = HeaderValue::from_static("rid");
        let out = upstream_headers(&p.headers, &fwd("203.0.113.9", false, &host, &id), false);
        assert!(out.get("x-forwarded-prefix").is_none());
        // Not even from a trusted proxy.
        let out = upstream_headers(&p.headers, &fwd("203.0.113.9", true, &host, &id), false);
        assert!(out.get("x-forwarded-prefix").is_none());
        let prefix = HeaderValue::from_static("/api");
        let routed = Forwarding { prefix: Some(&prefix), ..fwd("203.0.113.9", false, &host, &id) };
        let out = upstream_headers(&p.headers, &routed, false);
        assert_eq!(out.get_all("x-forwarded-prefix").iter().collect::<Vec<_>>(), [&prefix]);
    }

    #[test]
    fn cookie_domains() {
        assert_eq!(cookie_domain(b"a=b; Domain=apps.example.com; Path=/"), Some(&b"apps.example.com"[..]));
        assert_eq!(cookie_domain(b"a=b;domain=.Apps.Example.com"), Some(&b"Apps.Example.com"[..]));
        assert_eq!(cookie_domain(b"a=b; Domain = apps.example.com "), Some(&b"apps.example.com"[..]));
        assert_eq!(cookie_domain(b"a=b; Domain=x.com; Domain=y.com"), Some(&b"y.com"[..]));
        assert_eq!(cookie_domain(b"a=b; Path=/"), None);
        // The cookie's own value is not an attribute.
        assert_eq!(cookie_domain(b"Domain=apps.example.com"), None);
    }

    #[test]
    fn pages_that_a_browser_opens() {
        let opens = |method: Method, headers: &[(&'static str, &'static str)]| {
            opens_page(&parts(|b| headers.iter().fold(b.method(method), |b, (name, value)| b.header(*name, *value))))
        };
        const HTML: (&str, &str) = ("accept", "text/html,application/xhtml+xml,*/*;q=0.8");
        assert!(opens(Method::GET, &[HTML, ("sec-fetch-mode", "navigate")]));
        assert!(opens(Method::GET, &[HTML]), "a browser without Sec-Fetch-Mode");
        for (method, headers) in [
            (Method::GET, vec![HTML, ("sec-fetch-mode", "cors")]),
            (Method::GET, vec![("sec-fetch-mode", "websocket")]),
            (Method::GET, vec![("accept", "*/*")]),
            (Method::GET, vec![("accept", "application/json, text/html")]),
            (Method::GET, vec![]),
            (Method::POST, vec![HTML, ("sec-fetch-mode", "navigate")]),
        ] {
            assert!(!opens(method.clone(), &headers), "{method} {headers:?}");
        }
    }

    #[test]
    fn apps_domain_cookies_are_dropped() {
        let mut h = HeaderMap::new();
        for v in [
            "keep=1; Path=/",
            "drop1=1; Domain=apps.example.com",
            "drop2=1; domain=.APPS.example.com; Secure",
            "keep2=1; Domain=web-x.apps.example.com",
            "drop3=1; Domain=example.com",
            "drop4=1; Domain=.COM",
            "keep4=1; Domain=evilapps.example.com",
            "keep5=1; Domain=ample.com",
            "keep6=1; Domain=",
        ] {
            h.append(header::SET_COOKIE, HeaderValue::from_static(v));
        }
        h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        assert_eq!(drop_apps_domain_cookies(&mut h, "apps.example.com"), 4);
        let left: Vec<&str> = h.get_all(header::SET_COOKIE).iter().map(|v| v.to_str().unwrap()).collect();
        assert_eq!(
            left,
            [
                "keep=1; Path=/",
                "keep2=1; Domain=web-x.apps.example.com",
                "keep4=1; Domain=evilapps.example.com",
                "keep5=1; Domain=ample.com",
                "keep6=1; Domain="
            ]
        );
        assert_eq!(h[header::CONTENT_TYPE], "text/html");
        assert_eq!(drop_apps_domain_cookies(&mut h, "apps.example.com"), 0);
        let mut none = HeaderMap::new();
        assert_eq!(drop_apps_domain_cookies(&mut none, "apps.example.com"), 0);
    }

    #[test]
    fn untrusted_clients_cannot_set_forwarding_headers() {
        let p = parts(|b| {
            b.uri("/")
                .header("host", "a.example.com")
                .header("x-forwarded-for", "1.1.1.1")
                .header("x-forwarded-proto", "http")
                .header("x-forwarded-host", "evil.example")
                .header("x-request-id", "client-id")
                .header("cf-connecting-ip", "2.2.2.2")
                .header("forwarded", "for=3.3.3.3")
                .header("x-real-ip", "4.4.4.4")
                .header("accept", "text/html")
        });
        let host = HeaderValue::from_static("a.example.com");
        let id = HeaderValue::from_static("0123");
        let out = upstream_headers(&p.headers, &fwd("203.0.113.9", false, &host, &id), false);
        assert_eq!(out["x-forwarded-for"], "203.0.113.9");
        assert_eq!(out["x-forwarded-proto"], "https");
        assert_eq!(out["x-forwarded-host"], "a.example.com");
        assert_eq!(out["x-request-id"], "0123");
        assert_eq!(out["host"], "a.example.com");
        assert_eq!(out["accept"], "text/html");
        assert!(!out.contains_key("cf-connecting-ip"));
        assert!(!out.contains_key("forwarded"));
        assert!(!out.contains_key("x-real-ip"));
        assert_eq!(out.get_all("x-forwarded-for").iter().count(), 1);
    }

    #[test]
    fn trusted_proxy_chain_is_extended() {
        let host = HeaderValue::from_static("a.example.com");
        let id = HeaderValue::from_static("0123");
        let p = parts(|b| {
            b.uri("/")
                .header("x-forwarded-for", "198.51.100.7")
                .header("x-forwarded-for", "198.51.100.8")
                .header("cf-connecting-ip", "198.51.100.8")
        });
        let out = upstream_headers(&p.headers, &fwd("::ffff:173.245.48.5", true, &host, &id), false);
        assert_eq!(out["x-forwarded-for"], "198.51.100.7, 198.51.100.8, 173.245.48.5");
        assert_eq!(out["cf-connecting-ip"], "198.51.100.8");

        let p = parts(|b| b.uri("/").header("cf-connecting-ip", "198.51.100.8"));
        let out = upstream_headers(&p.headers, &fwd("173.245.48.5", true, &host, &id), false);
        assert_eq!(out["x-forwarded-for"], "198.51.100.8, 173.245.48.5");

        let out = upstream_headers(&HeaderMap::new(), &fwd("173.245.48.5", true, &host, &id), false);
        assert_eq!(out["x-forwarded-for"], "173.245.48.5");
    }

    #[test]
    fn hop_by_hop_headers_do_not_cross() {
        let host = HeaderValue::from_static("a.example.com");
        let id = HeaderValue::from_static("0123");
        let p = parts(|b| {
            b.uri("/")
                .header("connection", "keep-alive, X-Secret-Hop")
                .header("keep-alive", "timeout=5")
                .header("x-secret-hop", "1")
                .header("te", "trailers")
                .header("trailer", "x-checksum")
                .header("transfer-encoding", "chunked")
                .header("upgrade", "h2c")
                .header("proxy-authorization", "Basic x")
                .header("proxy-connection", "keep-alive")
                .header("expect", "100-continue")
                .header("cookie", "a=1")
                .header("cookie", "b=2")
                .header("content-type", "text/plain")
        });
        let out = upstream_headers(&p.headers, &fwd("203.0.113.9", false, &host, &id), false);
        for gone in [
            "connection",
            "keep-alive",
            "x-secret-hop",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "proxy-authorization",
            "proxy-connection",
            "expect",
        ] {
            assert!(!out.contains_key(gone), "{gone} was forwarded");
        }
        assert_eq!(out["cookie"], "a=1; b=2");
        assert_eq!(out["content-type"], "text/plain");

        let out = upstream_headers(&p.headers, &fwd("203.0.113.9", false, &host, &id), true);
        assert_eq!(out["connection"], "upgrade");
        assert_eq!(out["upgrade"], "websocket");
    }

    #[test]
    fn websocket_detection() {
        let ws = parts(|b| b.uri("/ws").header("connection", "keep-alive, Upgrade").header("upgrade", "WebSocket"));
        assert!(wants_websocket(&ws));
        assert!(!wants_websocket(&parts(|b| b.uri("/ws").header("upgrade", "websocket"))));
        assert!(!wants_websocket(&parts(|b| b.uri("/ws").header("connection", "upgrade").header("upgrade", "h2c"))));
        let h2 = parts(|b| {
            b.uri("/ws").version(Version::HTTP_2).header("connection", "upgrade").header("upgrade", "websocket")
        });
        assert!(!wants_websocket(&h2));
    }

    #[test]
    fn transfer_encodings() {
        let h = |values: &[&str]| {
            let mut m = HeaderMap::new();
            for v in values {
                m.append(header::TRANSFER_ENCODING, HeaderValue::from_str(v).unwrap());
            }
            m
        };
        assert!(transfer_encoding_ok(&h(&[])));
        assert!(transfer_encoding_ok(&h(&["chunked"])));
        assert!(transfer_encoding_ok(&h(&[" Chunked "])));
        assert!(!transfer_encoding_ok(&h(&["gzip, chunked"])));
        assert!(!transfer_encoding_ok(&h(&["chunked", "chunked"])));
        assert!(!transfer_encoding_ok(&h(&["chunked, chunked"])));
    }

    #[test]
    fn response_headers() {
        let mut h = HeaderMap::new();
        h.insert("connection", HeaderValue::from_static("close, x-hop"));
        h.insert("x-hop", HeaderValue::from_static("1"));
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        h.insert("content-type", HeaderValue::from_static("text/plain"));
        strip_response_headers(&mut h, false);
        assert_eq!(h.len(), 1);
        assert_eq!(h["content-type"], "text/plain");

        let mut h = HeaderMap::new();
        h.insert("connection", HeaderValue::from_static("Upgrade"));
        h.insert("upgrade", HeaderValue::from_static("websocket"));
        h.insert("sec-websocket-accept", HeaderValue::from_static("abc"));
        strip_response_headers(&mut h, true);
        assert_eq!(h["connection"], "upgrade");
        assert_eq!(h["upgrade"], "websocket");
        assert_eq!(h["sec-websocket-accept"], "abc");
    }
}
