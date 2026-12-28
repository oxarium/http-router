//! A port of a sandbox at a name of its own (contract `sandboxes.md`, "An address for a port"). The name stands in DNS
//! questions and in the first bytes of every TLS connection, so it opens nothing: whoever comes without the key reads
//! what is read at a name that nobody has.

use std::ops::RangeInclusive;

use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, request};

use crate::analytics::{base64_decode, same_origin};
use crate::headers::{SEC_FETCH_MODE, X_FORWARDED_HOST, X_FORWARDED_PROTO, drop_set_cookies};

/// A program says the key here.
pub const X_OXARIUM_SANDBOX_KEY: HeaderName = HeaderName::from_static("x-oxarium-sandbox-key");
/// A person's browser says it here, once it has come with `?key=`.
const COOKIE: &str = "__Host-oxa_sandbox";
const SEC_FETCH_SITE: HeaderName = HeaderName::from_static("sec-fetch-site");
const SEC_FETCH_DEST: HeaderName = HeaderName::from_static("sec-fetch-dest");
/// A key is 32 bytes, 43 characters. What is far from that is not worth a hash.
const KEY_LEN: RangeInclusive<usize> = 32..=128;

/// What opens a port's address: the SHA-256 of its key is all that the router knows.
pub struct Port {
    key_sha256: [u8; 32],
    /// The port, when the program there is asked as `localhost`: some development servers answer for no other name.
    pub local: Option<u16>,
}

/// Who comes with a request.
#[derive(Debug, PartialEq, Eq)]
pub enum Visit {
    /// Somebody without the key.
    Stranger,
    /// Somebody who opens the address with the key in it: where to go on without it, and the cookie that says it from
    /// then on. So it stands in no address that somebody copies, and in none that a page there passes on.
    First {
        path: String,
        cookie: HeaderValue,
    },
    Guest,
}

impl Port {
    /// `key_sha256` is standard base64 of 32 bytes.
    pub fn parse(key_sha256: &str, local: Option<u16>) -> Option<Self> {
        let mut bytes = [0u8; 32];
        (base64_decode(key_sha256.as_bytes(), &mut bytes)? == 32).then_some(Self { key_sha256: bytes, local })
    }

    /// How long the comparison takes tells something of the hash at most, and nobody finds a key by that.
    fn is_key(&self, given: &[u8]) -> bool {
        KEY_LEN.contains(&given.len())
            && ring::digest::digest(&ring::digest::SHA256, given).as_ref() == self.key_sha256.as_slice()
    }

    /// Who comes with a request to this port, whose name is `host`.
    pub fn visit(&self, parts: &request::Parts, host: &str) -> Visit {
        if let Some(first) = self.first(parts) {
            return first;
        }
        let headers = &parts.headers;
        let said = headers.get_all(X_OXARIUM_SANDBOX_KEY).iter().any(|key| self.is_key(key.as_bytes()));
        let kept = || {
            headers.get_all(header::COOKIE).iter().flat_map(pairs).any(|p| ours(p).is_some_and(|key| self.is_key(key)))
        };
        if said || cookie_counts(parts, host) && kept() { Visit::Guest } else { Visit::Stranger }
    }

    /// The key in the address. Another `key` there is the program's own.
    fn first(&self, parts: &request::Parts) -> Option<Visit> {
        if parts.method != Method::GET && parts.method != Method::HEAD {
            return None;
        }
        let (mut key, mut rest) = (None, String::new());
        for pair in parts.uri.query()?.split('&') {
            match pair.strip_prefix("key=").filter(|given| self.is_key(given.as_bytes())) {
                Some(given) => key = Some(given),
                None => {
                    rest.push(if rest.is_empty() { '?' } else { '&' });
                    rest.push_str(pair);
                }
            }
        }
        // A page in a frame of another site gets a cookie that is good in the frames of that site only.
        let framed = parts.headers.get(&SEC_FETCH_DEST).is_some_and(|dest| dest == "iframe");
        let good_for = if framed { "SameSite=None; Partitioned" } else { "SameSite=Lax" };
        let cookie = HeaderValue::from_str(&format!("{COOKIE}={}; Path=/; Secure; HttpOnly; {good_for}", key?)).ok()?;
        Some(Visit::First { path: format!("{}{rest}", parts.uri.path()), cookie })
    }
}

/// Whether the cookie says that a page of this address asks, or that somebody opens one. The pages of other sandboxes
/// are of the same site, so a browser sends it along with whatever one of them asks for here: that is not let in.
fn cookie_counts(parts: &request::Parts, host: &str) -> bool {
    match parts.headers.get(&SEC_FETCH_SITE) {
        Some(site) if site == "same-origin" || site == "none" => true,
        Some(_) => parts.method == Method::GET && parts.headers.get(&SEC_FETCH_MODE).is_some_and(|m| m == "navigate"),
        // Some browsers do not say it, for WebSockets more of them. All say who asks for one, or sends something.
        None => !parts.headers.contains_key(header::ORIGIN) || same_origin(&parts.headers, host),
    }
}

/// The `name=value` pairs of a `Cookie` field.
fn pairs(field: &HeaderValue) -> impl Iterator<Item = &[u8]> {
    field.as_bytes().split(|&b| b == b';').map(<[u8]>::trim_ascii)
}

/// The value of the router's own cookie, `None` for any other pair.
fn ours(pair: &[u8]) -> Option<&[u8]> {
    pair.strip_prefix(COOKIE.as_bytes())?.strip_prefix(b"=")
}

/// Takes out of a request what has let it in: the program there has no use for it, and may write down what it gets.
pub fn take_key(headers: &mut HeaderMap) {
    headers.remove(X_OXARIUM_SANDBOX_KEY);
    if !headers.get_all(header::COOKIE).iter().flat_map(pairs).any(|pair| ours(pair).is_some()) {
        return;
    }
    let others = headers.get_all(header::COOKIE).iter().flat_map(pairs).filter(|pair| ours(pair).is_none());
    let others = others.collect::<Vec<_>>().join(&b"; "[..]);
    headers.remove(header::COOKIE);
    if !others.is_empty()
        && let Ok(others) = HeaderValue::from_bytes(&others)
    {
        headers.insert(header::COOKIE, others);
    }
}

/// Drops the `Set-Cookie`s of the router's name from an answer: a program that sent one would lock people out.
pub fn keep_cookie(headers: &mut HeaderMap) {
    drop_set_cookies(headers, |cookie| {
        let name = cookie.as_bytes().split(|&b| b == b'=' || b == b';').next().unwrap_or_default();
        name.trim_ascii().eq_ignore_ascii_case(COOKIE.as_bytes())
    });
}

/// What a program is asked for that listens at `port` of the machine of whoever writes it.
fn local_name(port: u16) -> String {
    if port == 80 { "localhost".to_owned() } else { format!("localhost:{port}") }
}

/// Makes a request for `host` one for `localhost`. Nothing says the real name any more: Rails looks at
/// `X-Forwarded-Host` too for the names it answers for, and Next.js compares it with `Origin`.
pub fn ask_as_localhost(headers: &mut HeaderMap, host: &HeaderValue, port: u16) {
    let local = local_name(port);
    headers.remove(X_FORWARDED_HOST);
    headers.remove(X_FORWARDED_PROTO);
    if let Ok(host) = host.to_str() {
        let (real, local) = (format!("https://{host}"), format!("http://{local}"));
        rename(headers, &header::ORIGIN, &real, &local);
        rename(headers, &header::REFERER, &real, &local);
    }
    if let Ok(local) = HeaderValue::from_str(&local) {
        headers.insert(header::HOST, local);
    }
}

/// Where the answer of a program that was asked as `localhost` leads there, it leads to `host`.
pub fn lead_back(headers: &mut HeaderMap, host: &HeaderValue, port: u16) {
    let Ok(host) = host.to_str() else { return };
    let (real, local) = (format!("https://{host}"), local_name(port));
    for scheme in ["http", "https"] {
        rename(headers, &header::LOCATION, &format!("{scheme}://{local}"), &real);
    }
}

/// Puts the origin `to` in the place of `from` in a field whose value is a URL of that one.
fn rename(headers: &mut HeaderMap, field: &HeaderName, from: &str, to: &str) {
    let Some(url) = headers.get_mut(field) else { return };
    let renamed = url.to_str().ok().and_then(|url| {
        let (origin, rest) = url.split_at_checked(from.len())?;
        let whole = rest.is_empty() || rest.starts_with(['/', '?', '#']);
        (whole && origin.eq_ignore_ascii_case(from)).then(|| HeaderValue::from_str(&format!("{to}{rest}")).ok())?
    });
    if let Some(renamed) = renamed {
        *url = renamed;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::Request;

    const HOST: &str = "sbx-k3v9x2m7qa4p8w1z.apps.example.com";
    const KEY: &str = "Zm9yIHRlc3RzLCAzMiBieXRlcyBvZiBhIGtleSEhISE";
    /// Of `KEY`.
    const SHA256: &str = "u2Iu6quo1D5MfLsbt2T2SMsJWpi0qkh5iP8iiIJb8+o=";

    fn port() -> Port {
        Port::parse(SHA256, None).unwrap()
    }

    fn asks(method: Method, path: &str, headers: &[(&str, &str)]) -> request::Parts {
        let request = headers.iter().fold(Request::builder().method(method).uri(path), |r, (n, v)| r.header(*n, *v));
        request.body(()).unwrap().into_parts().0
    }

    fn visit(method: Method, path: &str, headers: &[(&str, &str)]) -> Visit {
        port().visit(&asks(method, path, headers), HOST)
    }

    fn cookie() -> String {
        format!("{COOKIE}={KEY}")
    }

    #[test]
    fn the_key_in_an_address_is_swapped_for_a_cookie() {
        let first = |path: &str, headers: &[(&str, &str)]| match visit(Method::GET, path, headers) {
            Visit::First { path, cookie } => (path, cookie.to_str().unwrap().to_owned()),
            other => panic!("{path}: {other:?}"),
        };
        let lax = format!("{COOKIE}={KEY}; Path=/; Secure; HttpOnly; SameSite=Lax");
        for (asked, goes_on) in [
            (format!("/?key={KEY}"), "/"),
            (format!("/a/b?key={KEY}"), "/a/b"),
            (format!("/a?x=1&key={KEY}&y=%20&z"), "/a?x=1&y=%20&z"),
            (format!("/a?key=mine&key={KEY}"), "/a?key=mine"),
            (format!("/a?key={KEY}&key={KEY}"), "/a"),
            (format!("//elsewhere.example/?key={KEY}"), "//elsewhere.example/"),
        ] {
            assert_eq!(first(&asked, &[]), (goes_on.to_owned(), lax.clone()), "{asked}");
        }
        // Whoever has come before, too, and whatever page has led here.
        let known = [("cookie", &*cookie()), ("sec-fetch-site", "cross-site"), ("sec-fetch-dest", "document")];
        assert_eq!(first(&format!("/?key={KEY}"), &known).1, lax);
        let framed = first(&format!("/?key={KEY}"), &[("sec-fetch-dest", "iframe")]).1;
        assert_eq!(framed, format!("{COOKIE}={KEY}; Path=/; Secure; HttpOnly; SameSite=None; Partitioned"));
        assert!(matches!(visit(Method::HEAD, &format!("/?key={KEY}"), &[]), Visit::First { .. }));
        // Nothing is sent this way.
        assert_eq!(visit(Method::POST, &format!("/?key={KEY}"), &[]), Visit::Stranger);
    }

    #[test]
    fn whoever_has_not_the_key_is_a_stranger() {
        let wrong = KEY.replace('Z', "Y");
        let (short, long) = (&KEY[..42], format!("{KEY}A"));
        for key in ["", "x", &wrong, short, &long, &KEY.to_lowercase(), SHA256] {
            assert_eq!(visit(Method::GET, &format!("/?key={key}"), &[]), Visit::Stranger, "{key}");
            assert_eq!(visit(Method::GET, "/", &[("x-oxarium-sandbox-key", key)]), Visit::Stranger, "{key}");
            assert_eq!(visit(Method::GET, "/", &[("cookie", &format!("{COOKIE}={key}"))]), Visit::Stranger, "{key}");
        }
        for path in ["/", "/?", "/?key", "/?Key=1", &format!("/{KEY}"), &format!("/?k={KEY}"), &format!("/?xkey={KEY}")]
        {
            assert_eq!(visit(Method::GET, path, &[]), Visit::Stranger, "{path}");
        }
        for (name, value) in [
            ("cookie", format!("{COOKIE}2={KEY}")),
            ("cookie", format!("x{COOKIE}={KEY}")),
            ("cookie", format!("oxa_sandbox={KEY}")),
            ("authorization", format!("Bearer {KEY}")),
            ("referer", format!("https://{HOST}/?key={KEY}")),
        ] {
            assert_eq!(visit(Method::GET, "/", &[(name, &value)]), Visit::Stranger, "{name}: {value}");
        }
    }

    #[test]
    fn whoever_has_the_key_is_a_guest() {
        assert_eq!(visit(Method::POST, "/", &[("x-oxarium-sandbox-key", KEY)]), Visit::Guest);
        // A program anywhere may use it, also in somebody's browser.
        let elsewhere =
            [("x-oxarium-sandbox-key", KEY), ("sec-fetch-site", "cross-site"), ("origin", "https://x.example")];
        assert_eq!(visit(Method::POST, "/", &elsewhere), Visit::Guest);
        for cookies in [cookie(), format!("a=1; {}; b=2", cookie()), format!("a=1;{}", cookie())] {
            assert_eq!(visit(Method::POST, "/", &[("cookie", &cookies)]), Visit::Guest, "{cookies}");
        }
        // HTTP/2 has a field for each.
        assert_eq!(visit(Method::GET, "/", &[("cookie", "a=1"), ("cookie", &cookie())]), Visit::Guest);
        assert_eq!(visit(Method::GET, "/?key=mine", &[("cookie", &cookie())]), Visit::Guest);
    }

    #[test]
    fn the_cookie_is_for_its_own_pages() {
        let here = format!("https://{HOST}");
        let visit = |method: Method, headers: &[(&str, &str)]| {
            let ours = cookie();
            let all = [headers, &[("cookie", &*ours)]].concat();
            port().visit(&asks(method, "/", &all), HOST)
        };
        for (method, headers, who) in [
            (Method::POST, vec![("sec-fetch-site", "same-origin"), ("sec-fetch-mode", "cors")], Visit::Guest),
            (Method::GET, vec![("sec-fetch-site", "same-origin"), ("sec-fetch-mode", "websocket")], Visit::Guest),
            (Method::GET, vec![("sec-fetch-site", "none"), ("sec-fetch-mode", "navigate")], Visit::Guest),
            // A link from anywhere, and a frame.
            (Method::GET, vec![("sec-fetch-site", "same-site"), ("sec-fetch-mode", "navigate")], Visit::Guest),
            (Method::GET, vec![("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "navigate")], Visit::Guest),
            // A form, a call, a picture and a WebSocket of the page of another sandbox.
            (Method::POST, vec![("sec-fetch-site", "same-site"), ("sec-fetch-mode", "navigate")], Visit::Stranger),
            (Method::GET, vec![("sec-fetch-site", "same-site"), ("sec-fetch-mode", "cors")], Visit::Stranger),
            (Method::GET, vec![("sec-fetch-site", "same-site"), ("sec-fetch-mode", "no-cors")], Visit::Stranger),
            (Method::GET, vec![("sec-fetch-site", "cross-site"), ("sec-fetch-mode", "websocket")], Visit::Stranger),
            (Method::GET, vec![("sec-fetch-site", "same-site")], Visit::Stranger),
            (Method::GET, vec![("sec-fetch-site", "anything"), ("origin", &*here)], Visit::Stranger),
            // From browsers that do not say it.
            (Method::POST, vec![("origin", &*here)], Visit::Guest),
            (Method::GET, vec![], Visit::Guest),
            (Method::POST, vec![("origin", "https://sbx-another.apps.example.com")], Visit::Stranger),
            (Method::POST, vec![("origin", "null")], Visit::Stranger),
        ] {
            assert_eq!(visit(method.clone(), &headers), who, "{method} {headers:?}");
        }
    }

    #[test]
    fn a_program_never_sees_what_has_let_somebody_in() {
        let taken = |headers: &[(&str, &str)]| {
            let mut headers = asks(Method::GET, "/", headers).headers;
            take_key(&mut headers);
            let all = headers.iter().map(|(n, v)| format!("{n}: {}", v.to_str().unwrap()));
            all.collect::<Vec<_>>()
        };
        let ours = cookie();
        assert_eq!(
            taken(&[("x-oxarium-sandbox-key", KEY), ("x-oxarium-sandbox-key", "x"), ("accept", "*/*")]),
            ["accept: */*"]
        );
        assert_eq!(taken(&[("cookie", &ours)]), Vec::<String>::new());
        assert_eq!(taken(&[("cookie", &format!("a=1; {ours}; b=\"2\"; {COOKIE}=x"))]), ["cookie: a=1; b=\"2\""]);
        assert_eq!(taken(&[("cookie", "a=1"), ("cookie", &ours), ("cookie", "b=2")]), ["cookie: a=1; b=2"]);
        // Nothing of ours: as it came.
        assert_eq!(taken(&[("cookie", "a=1;b=2"), ("cookie", "c")]), ["cookie: a=1;b=2", "cookie: c"]);
    }

    #[test]
    fn a_program_cannot_give_a_cookie_of_that_name() {
        let mut headers = HeaderMap::new();
        for cookie in
            ["a=1", "__Host-oxa_sandbox=x; Path=/", "__host-OXA_sandbox = x", "__Host-oxa_sandbox", "__Host-oxa=2"]
        {
            headers.append(header::SET_COOKIE, HeaderValue::from_static(cookie));
        }
        keep_cookie(&mut headers);
        let left: Vec<_> = headers.get_all(header::SET_COOKIE).iter().map(|v| v.to_str().unwrap()).collect();
        assert_eq!(left, ["a=1", "__Host-oxa=2"]);
    }

    #[test]
    fn only_urls_of_the_address_get_another_name() {
        let renamed = |url: &str| {
            let mut headers = HeaderMap::from_iter([(header::LOCATION, HeaderValue::from_str(url).unwrap())]);
            lead_back(&mut headers, &HeaderValue::from_static("x.example.com:8443"), 5173);
            headers[header::LOCATION].to_str().unwrap().to_owned()
        };
        for (url, there) in [
            ("http://localhost:5173", ""),
            ("http://localhost:5173/", "/"),
            ("https://localhost:5173/a?b=http://localhost:5173/", "/a?b=http://localhost:5173/"),
            ("HTTP://LocalHost:5173?a", "?a"),
            ("http://localhost:5173#a", "#a"),
        ] {
            assert_eq!(renamed(url), format!("https://x.example.com:8443{there}"), "{url}");
        }
        for url in [
            "/a",
            "a",
            "http://localhost/",
            "http://localhost:51730/",
            "http://localhost:5173.example.com/",
            "http://localhost:5173@example.com/",
            "http://127.0.0.1:5173/",
            "//localhost:5173/",
            "http://localhost:517",
        ] {
            assert_eq!(renamed(url), url);
        }
        // Without its port as browsers leave it out.
        assert_eq!((local_name(80), local_name(8080)), ("localhost".to_owned(), "localhost:8080".to_owned()));
    }

    #[test]
    fn a_hash_is_32_bytes() {
        for wrong in ["", "x", "c2hvcnQ=", KEY, &SHA256[..40], &format!("{SHA256}AAAA")] {
            assert!(Port::parse(wrong, None).is_none(), "{wrong}");
        }
    }
}
