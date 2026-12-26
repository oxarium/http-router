//! Web analytics collection (`contract/insights.md`, "Collection";
//! `fleet-protocol.md`, the routes' `analytics` and the report's
//! `services[].analytics[]`).
//!
//! For a service whose snapshot entry has `analytics`, the router answers
//! two reserved paths on its hostnames itself: `GET /_oxarium/a.js` (the
//! script, compiled in) and `POST /_oxarium/e` (one event). An event is
//! checked, gets the visitor hash and its arrival time, and waits in the
//! service's [`Buffer`] for the next report.
//!
//! Costs: a request to any other path pays one length-and-prefix check.
//! An event costs its body (≤ 4 KiB) and the event itself, and has its place
//! among the requests in flight (`router.requests`) before its body is read.
//! Memory is bounded: a buffer holds at most [`MAX_EVENTS`] events, and all of them together what
//! [`Room`] has (beyond either every n-th event is kept with a weight), and the per-address limit
//! table holds at most [`LIMIT_TABLE_CAP`] entries.

use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Response, StatusCode};
use http_body::Body;
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize, Serializer};
use zeroize::Zeroizing;

use crate::body::RespBody;

/// The script, as built by the sdk repository (`assets/a.js.pin` says from
/// which commit; `scripts/sync-analytics-script.sh` updates it).
pub const SCRIPT: &[u8] = include_bytes!("../assets/a.js");
const SCRIPT_PIN: &str = include_str!("../assets/a.js.pin");

pub const SCRIPT_PATH: &str = "/_oxarium/a.js";
pub const EVENT_PATH: &str = "/_oxarium/e";

/// Largest event body (4 KiB: a v2 event may carry properties and an
/// identity token).
pub const MAX_EVENT_BYTES: usize = 4096;
/// Events per service per report (`fleet-protocol.md`).
pub const MAX_EVENTS: usize = 2000;
/// Largest weight of one event in a report.
pub const MAX_WEIGHT: u32 = 10_000;
/// Events per minute per client address per service (insights.md: a school or an office
/// shares one address).
pub const PER_ADDRESS_PER_MINUTE: u16 = 600;
/// Entries of the per-address limit table (one per address and service
/// seen in the current minute).
pub const LIMIT_TABLE_CAP: usize = 50_000;
/// How long the client may take to send an event body.
const BODY_TIMEOUT: Duration = Duration::from_secs(10);

/// One of the two reserved paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reserved {
    Script,
    Event,
}

/// The reserved path `path` names, if any. Cheap: most paths fail the
/// first comparison.
pub fn reserved(path: &str) -> Option<Reserved> {
    if !path.starts_with("/_oxarium/") {
        return None;
    }
    match path {
        SCRIPT_PATH => Some(Reserved::Script),
        EVENT_PATH => Some(Reserved::Event),
        _ => None,
    }
}

// ---- the snapshot's parts -----------------------------------------------------

/// The day's salt of visitor hashes (the routes' `analytics`). A secret:
/// wiped on drop, never logged.
pub struct Salt {
    pub day: Box<str>,
    bytes: Zeroizing<[u8; 32]>,
}

impl std::fmt::Debug for Salt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Salt").field("day", &self.day).finish_non_exhaustive()
    }
}

impl Salt {
    /// `salt` is base64 (standard alphabet, padded) of 32 bytes.
    pub fn parse(day: &str, salt: &str) -> Option<Self> {
        let mut bytes = Zeroizing::new([0u8; 32]);
        if base64_decode(salt.as_bytes(), &mut bytes[..])? != 32 {
            return None;
        }
        let day_ok = day.len() == 10
            && day.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() });
        day_ok.then(|| Self { day: day.into(), bytes })
    }
}

/// Decodes standard, padded base64 into `out`; returns the decoded length.
/// `None` for anything malformed or too long for `out`.
pub(crate) fn base64_decode(input: &[u8], out: &mut [u8]) -> Option<usize> {
    fn value(c: u8) -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        }))
    }
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return None;
    }
    let mut n = 0;
    let chunks = input.len() / 4;
    for (i, chunk) in input.as_chunks::<4>().0.iter().enumerate() {
        let last = i + 1 == chunks;
        let pad = match (chunk[2], chunk[3]) {
            (b'=', b'=') if last => 2,
            (_, b'=') if last => 1,
            _ => 0,
        };
        let mut acc = 0u32;
        for &c in &chunk[..4 - pad] {
            acc = (acc << 6) | value(c)?;
        }
        acc <<= 6 * pad as u32;
        let bytes = [(acc >> 16) as u8, (acc >> 8) as u8, acc as u8];
        let take = 3 - pad;
        out.get_mut(n..n + take)?.copy_from_slice(&bytes[..take]);
        n += take;
    }
    Some(n)
}

/// An `excluded_paths` rule: an exact path, or a prefix when it ends in `*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exclusion {
    Exact(Box<str>),
    Prefix(Box<str>),
}

impl Exclusion {
    /// The settings' rules: starts with `/`, ≤ 200 characters, no control
    /// characters, `*` only last.
    pub fn parse(rule: &str) -> Option<Self> {
        if !rule.starts_with('/') || rule.chars().count() > 200 || rule.chars().any(char::is_control) {
            return None;
        }
        match rule.strip_suffix('*') {
            Some(prefix) if !prefix.contains('*') => Some(Self::Prefix(prefix.into())),
            Some(_) => None,
            None if rule.contains('*') => None,
            None => Some(Self::Exact(rule.into())),
        }
    }

    fn matches(&self, path: &str) -> bool {
        match self {
            Self::Exact(p) => **p == *path,
            Self::Prefix(p) => path.starts_with(&**p),
        }
    }
}

/// What a service's snapshot entry says about collection
/// (`services[].analytics`).
#[derive(Debug)]
pub struct Collect {
    /// Goes into the visitor hash.
    pub project_id: Box<str>,
    /// Page views on these paths are not sent (the control plane drops them
    /// too; a control plane that does not send the rules loses nothing).
    pub excluded: Box<[Exclusion]>,
    /// Analytics v2 (`services[].analytics.v2`): events also carry the
    /// request's host, `User-Agent`, truncated address and the script's v2
    /// fields ([`V2`]).
    pub v2: bool,
}

impl Collect {
    pub fn excludes(&self, path: &str) -> bool {
        self.excluded.iter().any(|rule| rule.matches(path))
    }
}

// ---- events -------------------------------------------------------------------

/// The 64 bits of a visitor hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Visitor(pub u64);

impl Serialize for Visitor {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut hex = [0u8; 16];
        let digits = b"0123456789abcdef";
        for (i, out) in hex.iter_mut().enumerate() {
            *out = digits[((self.0 >> (60 - 4 * i)) & 0xf) as usize];
        }
        s.serialize_str(std::str::from_utf8(&hex).unwrap_or_default())
    }
}

/// Seconds since the epoch, sent as RFC 3339 (UTC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct At(pub u64);

impl Serialize for At {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&rfc3339(self.0))
    }
}

/// `2026-12-13T08:15:00Z` for seconds since the epoch.
pub fn rfc3339(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    // Civil from days (Howard Hinnant's algorithm), for dates after 1970.
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z", rem / 3600, rem % 3600 / 60, rem % 60)
}

/// One event of a report (`services[].analytics[]`). A page view leaves
/// `name` out.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Event {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub referrer: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utm_source: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utm_medium: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utm_campaign: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visitor: Option<Visitor>,
    pub at: At,
    #[serde(skip_serializing_if = "is_one")]
    pub weight: u32,
    #[serde(flatten)]
    pub v2: Option<Box<V2>>,
}

/// The bytes of an optional text.
fn len(text: &Option<Box<str>>) -> usize {
    text.as_ref().map_or(0, |t| t.len())
}

impl Event {
    /// About what it holds while it waits for its report.
    fn size(&self) -> usize {
        let texts = [&self.name, &self.path, &self.referrer, &self.utm_source, &self.utm_medium, &self.utm_campaign];
        size_of::<Self>() + texts.into_iter().map(len).sum::<usize>() + self.v2.as_ref().map_or(0, |v| v.size())
    }
}

/// What an event of an analytics v2 service carries besides v1's fields
/// (insights.md "Ingest"). The control plane parses the `User-Agent` and
/// looks the address up, then drops both; it keeps only the identity
/// token's `sub`.
#[derive(Debug, Default, Clone, PartialEq, Serialize)]
pub struct V2 {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ua: Option<Box<str>>,
    /// The client address with its last 8 bits (IPv4) or 80 bits (IPv6) zeroed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub net: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub screen: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub language: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utm_term: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub utm_content: Option<Box<str>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub props: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engaged_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lcp_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub inp_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cls: Option<f32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ttfb_ms: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<Box<str>>,
}

impl V2 {
    fn size(&self) -> usize {
        let texts = [
            &self.host,
            &self.ua,
            &self.net,
            &self.language,
            &self.title,
            &self.utm_term,
            &self.utm_content,
            &self.identity,
        ];
        // A property: its place in the map, its name and its text.
        let props = self.props.iter().flatten().map(|(k, v)| 128 + k.len() + v.as_str().map_or(0, str::len));
        size_of::<Self>() + texts.into_iter().map(len).sum::<usize>() + props.sum::<usize>()
    }
}

/// The request an event came in (v2 only).
#[derive(Debug, Default)]
pub struct Context<'a> {
    pub host: &'a str,
    pub user_agent: &'a [u8],
    pub address: Option<IpAddr>,
}

/// The address with the host part cut: /24 for IPv4, /48 for IPv6.
pub fn truncated(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(a) => {
            let [x, y, z, _] = a.octets();
            IpAddr::V4(std::net::Ipv4Addr::new(x, y, z, 0))
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => truncated(IpAddr::V4(v4)),
            None => {
                let s = a.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], 0, 0, 0, 0, 0))
            }
        },
    }
}

fn is_one(n: &u32) -> bool {
    *n == 1
}

/// What the script sends.
#[derive(Deserialize)]
struct RawEvent {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    referrer: Option<String>,
    #[serde(default)]
    utm_source: Option<String>,
    #[serde(default)]
    utm_medium: Option<String>,
    #[serde(default)]
    utm_campaign: Option<String>,
    // ---- v2 (read only for v2 services).
    #[serde(default)]
    utm_term: Option<String>,
    #[serde(default)]
    utm_content: Option<String>,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    screen: Option<u32>,
    #[serde(default)]
    language: Option<String>,
    #[serde(default)]
    props: Option<serde_json::Map<String, serde_json::Value>>,
    #[serde(default)]
    engaged_ms: Option<u64>,
    #[serde(default)]
    lcp_ms: Option<u64>,
    #[serde(default)]
    inp_ms: Option<u64>,
    #[serde(default)]
    cls: Option<f64>,
    #[serde(default)]
    ttfb_ms: Option<u64>,
    #[serde(default)]
    identity: Option<String>,
}

/// Text of at most `max` characters without control characters, else none.
fn short(value: Option<String>, max: usize) -> Option<Box<str>> {
    value.filter(|v| !v.is_empty() && v.chars().count() <= max && !v.chars().any(char::is_control)).map(Into::into)
}

fn below(value: Option<u64>, max: u64) -> Option<u32> {
    value.filter(|v| *v <= max).and_then(|v| u32::try_from(v).ok())
}

/// Custom properties: at most 30, values a string (≤ 200 characters), a
/// number or a boolean, ≤ 1 KiB in all; otherwise none are kept.
fn props(
    map: Option<serde_json::Map<String, serde_json::Value>>,
) -> Option<serde_json::Map<String, serde_json::Value>> {
    use serde_json::Value;
    let map = map.filter(|m| !m.is_empty() && m.len() <= 30)?;
    let fine = map.iter().all(|(k, v)| {
        valid_name(k)
            && match v {
                Value::String(s) => s.chars().count() <= 200,
                Value::Number(_) | Value::Bool(_) => true,
                _ => false,
            }
    });
    (fine && serde_json::to_vec(&map).is_ok_and(|b| b.len() <= 1024)).then_some(map)
}

fn v2(raw: &mut RawEvent, ctx: &Context<'_>) -> V2 {
    let ua = std::str::from_utf8(ctx.user_agent).ok().filter(|u| u.len() <= 256);
    V2 {
        host: short(Some(ctx.host.to_ascii_lowercase()), 253),
        ua: ua.filter(|u| !u.is_empty()).map(Into::into),
        net: ctx.address.map(|a| truncated(a).to_string().into()),
        screen: raw.screen.filter(|s| (1..=20_000).contains(s)).and_then(|s| u16::try_from(s).ok()),
        language: short(raw.language.take(), 35),
        title: short(raw.title.take(), 200),
        utm_term: utm(raw.utm_term.take()),
        utm_content: utm(raw.utm_content.take()),
        props: props(raw.props.take()),
        engaged_ms: below(raw.engaged_ms, 86_400_000),
        lcp_ms: below(raw.lcp_ms, 600_000),
        inp_ms: below(raw.inp_ms, 600_000),
        #[allow(clippy::cast_possible_truncation)]
        cls: raw.cls.filter(|c| c.is_finite() && (0.0..=100.0).contains(c)).map(|c| c as f32),
        ttfb_ms: below(raw.ttfb_ms, 600_000),
        // A JWT: base64url and dots, at most 4 KiB (the body's cap is lower).
        identity: raw
            .identity
            .take()
            .filter(|t| t.len() <= 4096 && t.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)))
            .map(Into::into),
    }
}

/// Why an event was not kept (debug logs only; the client always gets
/// `202`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Dropped {
    Bot,
    Origin,
    Limit,
    Invalid,
    Excluded,
    Full,
}

/// A custom event name: `^[a-z][a-z0-9_]{0,39}$`.
fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 40
        && b[0].is_ascii_lowercase()
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// A UTM value: ≤ 60 characters, otherwise left out.
fn utm(value: Option<String>) -> Option<Box<str>> {
    value.filter(|v| !v.is_empty() && v.chars().count() <= 60 && !v.chars().any(char::is_control)).map(Into::into)
}

/// Checks a script event and makes the report's event of it.
pub fn event(body: &[u8], collect: &Collect, visitor: Option<Visitor>, at: u64) -> Result<Event, Dropped> {
    event_in(body, collect, visitor, at, &Context::default())
}

/// [`event`], with the request it came in (what v2 services also send).
pub fn event_in(
    body: &[u8],
    collect: &Collect,
    visitor: Option<Visitor>,
    at: u64,
    ctx: &Context<'_>,
) -> Result<Event, Dropped> {
    let mut raw: RawEvent = serde_json::from_slice(body).map_err(|_| Dropped::Invalid)?;
    let v2 = collect.v2.then(|| Box::new(v2(&mut raw, ctx)));
    let name = match raw.name.as_deref() {
        None | Some("pageview") => None,
        Some(n) if valid_name(n) => Some(Box::<str>::from(n)),
        Some(_) => return Err(Dropped::Invalid),
    };
    let path = match name {
        // Path only: query and fragment removed.
        None => {
            let full = raw.path.ok_or(Dropped::Invalid)?;
            let path = full.split(['?', '#']).next().unwrap_or_default();
            if !path.starts_with('/') || path.chars().count() > 200 || path.chars().any(char::is_control) {
                return Err(Dropped::Invalid);
            }
            if collect.excludes(path) {
                return Err(Dropped::Excluded);
            }
            Some(Box::<str>::from(path))
        }
        Some(_) => None,
    };
    let referrer = raw.referrer.as_deref().and_then(source).filter(|r| r.chars().count() <= 200).map(Into::into);
    Ok(Event {
        name,
        path,
        referrer,
        utm_source: utm(raw.utm_source),
        utm_medium: utm(raw.utm_medium),
        utm_campaign: utm(raw.utm_campaign),
        visitor,
        at: At(at),
        weight: 1,
        v2,
    })
}

/// Referrer hosts and the source each counts as. A host matches an entry
/// when it is the entry or ends in `.<entry>`; `google.` entries match any
/// Google country domain.
const SOURCES: &[(&str, &str)] = &[
    ("t.co", "x"),
    ("twitter.com", "x"),
    ("x.com", "x"),
    ("facebook.com", "facebook"),
    ("fb.com", "facebook"),
    ("fb.me", "facebook"),
    ("instagram.com", "instagram"),
    ("threads.net", "threads"),
    ("threads.com", "threads"),
    ("linkedin.com", "linkedin"),
    ("lnkd.in", "linkedin"),
    ("youtube.com", "youtube"),
    ("youtu.be", "youtube"),
    ("tiktok.com", "tiktok"),
    ("reddit.com", "reddit"),
    ("pinterest.com", "pinterest"),
    ("wa.me", "whatsapp"),
    ("whatsapp.com", "whatsapp"),
    ("t.me", "telegram"),
    ("telegram.org", "telegram"),
    ("line.me", "line"),
    ("github.com", "github"),
    ("news.ycombinator.com", "hacker news"),
    ("bing.com", "bing"),
    ("duckduckgo.com", "duckduckgo"),
    ("yahoo.com", "yahoo"),
    ("yandex.ru", "yandex"),
    ("yandex.com", "yandex"),
    ("baidu.com", "baidu"),
    ("ecosia.org", "ecosia"),
    ("chatgpt.com", "chatgpt"),
    ("chat.openai.com", "chatgpt"),
    ("perplexity.ai", "perplexity"),
    ("tokopedia.com", "tokopedia"),
    ("shopee.co.id", "shopee"),
];

/// The source a referrer host counts as: a listed name, otherwise the host
/// (lowercase, without `www.` and port). `None` for an empty or malformed
/// host.
pub fn source(referrer: &str) -> Option<String> {
    let host = referrer.trim();
    let host =
        host.rsplit_once(':').filter(|(_, port)| port.bytes().all(|b| b.is_ascii_digit())).map_or(host, |(h, _)| h);
    if host.is_empty() || host.len() > 253 || !host.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return None;
    }
    let host = host.to_ascii_lowercase();
    let host = host.strip_prefix("www.").map(str::to_owned).unwrap_or(host);
    let under = |entry: &str| host == entry || host.ends_with(&format!(".{entry}"));
    // `google.com`, `google.co.id`, `www.google.de`: any label `google` followed by a public suffix.
    if host.split('.').next() == Some("google") || host.contains(".google.") {
        return Some("google".to_owned());
    }
    for (entry, name) in SOURCES {
        if under(entry) {
            return Some((*name).to_owned());
        }
    }
    Some(host)
}

/// Substrings of `User-Agent` values (lowercase) that mark a bot, crawler,
/// preview fetcher or HTTP library.
const BOTS: &[&str] = &[
    "bot",
    "crawl",
    "spider",
    "slurp",
    "scrape",
    "headless",
    "lighthouse",
    "pagespeed",
    "pingdom",
    "uptime",
    "monitor",
    "statuscake",
    "site24x7",
    "newrelic",
    "datadog",
    "curl/",
    "wget/",
    "python-requests",
    "python-urllib",
    "aiohttp",
    "httpx",
    "go-http-client",
    "okhttp",
    "java/",
    "apache-httpclient",
    "libwww",
    "node-fetch",
    "axios/",
    "undici",
    "postman",
    "insomnia",
    "httpie",
    "phantomjs",
    "selenium",
    "puppeteer",
    "playwright",
    "cypress",
    "facebookexternalhit",
    "facebot",
    "embedly",
    "quora link preview",
    "whatsapp",
    "telegram",
    "skypeuripreview",
    "bitlybot",
    "vkshare",
    "w3c_validator",
    "feedfetcher",
    "feedburner",
    "mediapartners",
    "adsbot",
    "apis-google",
    "google-read-aloud",
    "chrome-lighthouse",
    "gtmetrix",
    "screaming frog",
    "ahrefs",
    "semrush",
    "mj12",
    "dotbot",
    "petalbot",
    "bytespider",
    "gptbot",
    "claudebot",
    "ccbot",
    "preview",
];

/// An empty `User-Agent`, or one that contains a [`BOTS`] entry
/// (ASCII case-insensitive).
pub fn is_bot(user_agent: &[u8]) -> bool {
    if user_agent.iter().all(u8::is_ascii_whitespace) {
        return true;
    }
    BOTS.iter().any(|needle| contains_ignore_case(user_agent, needle.as_bytes()))
}

fn contains_ignore_case(haystack: &[u8], needle: &[u8]) -> bool {
    needle.len() <= haystack.len() && haystack.windows(needle.len()).any(|w| w.eq_ignore_ascii_case(needle))
}

/// The `Origin` names the host the event was sent to (any scheme and port).
pub fn same_origin(headers: &HeaderMap, host: &str) -> bool {
    let Some(origin) = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let Some((_, rest)) = origin.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or_default();
    let name =
        authority.rsplit_once(':').filter(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())).map_or(authority, |(h, _)| h);
    name.eq_ignore_ascii_case(host)
}

/// The client's address: the connection's peer, or from a trusted proxy the
/// address it names (`CF-Connecting-IP`, otherwise the last
/// `X-Forwarded-For` entry).
pub fn client_address(headers: &HeaderMap, peer: IpAddr, trusted: bool) -> IpAddr {
    if !trusted {
        return peer;
    }
    let named = headers
        .get("cf-connecting-ip")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.trim().parse::<IpAddr>().ok())
        .or_else(|| {
            let last = headers.get_all("x-forwarded-for").iter().next_back()?;
            last.to_str().ok()?.rsplit(',').next()?.trim().parse::<IpAddr>().ok()
        });
    named.unwrap_or(peer).to_canonical()
}

/// The visitor hash: the first 64 bits of SHA-256 over the salt (32 bytes),
/// the project id, a zero byte, the client address (4 bytes for IPv4, 16
/// for IPv6), a zero byte and the `User-Agent`.
pub fn visitor(salt: &Salt, project_id: &str, address: IpAddr, user_agent: &[u8]) -> Visitor {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    ctx.update(&salt.bytes[..]);
    ctx.update(project_id.as_bytes());
    ctx.update(&[0]);
    match address.to_canonical() {
        IpAddr::V4(v4) => ctx.update(&v4.octets()),
        IpAddr::V6(v6) => ctx.update(&v6.octets()),
    }
    ctx.update(&[0]);
    ctx.update(user_agent);
    let digest = ctx.finish();
    let mut first = [0u8; 8];
    first.copy_from_slice(&digest.as_ref()[..8]);
    Visitor(u64::from_be_bytes(first))
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

// ---- the per-service buffer ---------------------------------------------------

/// What the events of all services hold while they wait for their reports. Any service may use it until it is full.
/// From then on each keeps to an equal part of it, and one that has less may still fill its own: so no service takes
/// another's room, and all of them together hold twice as much at the very most.
#[derive(Debug)]
pub struct Room {
    bytes: usize,
    used: AtomicUsize,
    part: AtomicUsize,
}

impl Default for Room {
    fn default() -> Self {
        Self::new(usize::MAX)
    }
}

impl Room {
    pub fn new(bytes: usize) -> Self {
        Self { bytes, used: AtomicUsize::new(0), part: AtomicUsize::new(bytes) }
    }

    /// Parts for `services` that collect.
    pub fn divide(&self, services: usize) {
        self.part.store(self.bytes / services.max(1), Ordering::Relaxed);
    }

    pub fn part(&self) -> usize {
        self.part.load(Ordering::Relaxed)
    }

    pub fn used(&self) -> usize {
        self.used.load(Ordering::Relaxed)
    }
}

/// A service's events since the last report: at most [`MAX_EVENTS`], and no
/// more than its [`Room`] lets it have. When it is full, neighbouring events
/// are merged (one kept, weights added) and from then on every n-th event is
/// kept, the ones between adding to its weight: totals stay exact, the mix of
/// pages and sources is sampled.
#[derive(Debug, Default)]
pub struct Buffer {
    events: Vec<Event>,
    /// What `events` hold ([`Event::size`]), counted in `room`.
    bytes: usize,
    room: Arc<Room>,
    /// Keep one event in `stride` (0 and 1: every event).
    stride: u32,
    /// Events added to the last kept one since it was kept.
    since_kept: u32,
    /// Events dropped because even the weights were full.
    pub dropped: u64,
}

/// A service that is no longer routed may still get an event: what it holds goes back with it.
impl Drop for Buffer {
    fn drop(&mut self) {
        self.hold(0);
    }
}

impl Buffer {
    pub fn new(room: Arc<Room>) -> Self {
        Self { events: Vec::new(), bytes: 0, room, stride: 0, since_kept: 0, dropped: 0 }
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Its events hold `bytes` now.
    fn hold(&mut self, bytes: usize) {
        self.room.used.fetch_add(bytes, Ordering::Relaxed);
        self.room.used.fetch_sub(self.bytes, Ordering::Relaxed);
        self.bytes = bytes;
    }

    /// Whether `more` bytes are too many: nothing is left for all, and it has its part.
    fn full(&self, more: usize) -> bool {
        self.room.used().saturating_add(more) > self.room.bytes && self.bytes + more > self.room.part()
    }

    pub fn push(&mut self, event: Event) -> Result<(), Dropped> {
        let stride = self.stride.max(1);
        if self.since_kept + 1 < stride
            && let Some(last) = self.events.last_mut()
            && last.weight < MAX_WEIGHT
        {
            last.weight += 1;
            self.since_kept += 1;
            return Ok(());
        }
        self.keep(event)
    }

    /// Stores `event` (with its weight) as an entry of its own. Where there is room for one entry only, that one
    /// gets its weight.
    fn keep(&mut self, event: Event) -> Result<(), Dropped> {
        let size = event.size();
        while self.events.len() >= MAX_EVENTS || (self.events.len() > 1 && self.full(size)) {
            if !self.compact() {
                self.dropped += u64::from(event.weight);
                return Err(Dropped::Full);
            }
        }
        if self.full(size)
            && let Some(last) = self.events.last_mut()
        {
            if last.weight + event.weight > MAX_WEIGHT {
                self.dropped += u64::from(event.weight);
                return Err(Dropped::Full);
            }
            last.weight += event.weight;
            return Ok(());
        }
        if self.events.capacity() == 0 {
            // Most services see a few events per report: grow from a small
            // allocation, not straight to the cap.
            self.events.reserve(16);
        }
        self.hold(self.bytes + size);
        self.events.push(event);
        self.since_kept = 0;
        Ok(())
    }

    /// Merges neighbouring pairs and doubles the stride. `false` when the
    /// weights cannot grow any more.
    fn compact(&mut self) -> bool {
        let stride = self.stride.max(1);
        if stride.saturating_mul(2) > MAX_WEIGHT {
            return false;
        }
        let n = self.events.len();
        for i in 0..n / 2 {
            let add = self.events[2 * i + 1].weight;
            self.events.swap(i, 2 * i);
            let kept = &mut self.events[i];
            kept.weight = kept.weight.saturating_add(add).min(MAX_WEIGHT);
        }
        let mut len = n / 2;
        if n % 2 == 1 {
            self.events.swap(len, n - 1);
            len += 1;
        }
        self.events.truncate(len);
        self.hold(self.events.iter().map(Event::size).sum());
        self.stride = stride * 2;
        true
    }

    /// Takes the events for a report and starts over.
    pub fn take(&mut self) -> Vec<Event> {
        self.stride = 1;
        self.since_kept = 0;
        self.hold(0);
        std::mem::take(&mut self.events)
    }

    /// Puts back the events of a report that was not delivered.
    pub fn restore(&mut self, events: Vec<Event>) {
        if self.events.is_empty() {
            // They were in it, so they are not more than it takes; but others may have filled the room since.
            self.hold(events.iter().map(Event::size).sum());
            self.events = events;
            while self.events.len() > 1 && self.full(0) && self.compact() {}
            return;
        }
        for event in events {
            let _ = self.keep(event);
        }
    }
}

// ---- the per-address limit ----------------------------------------------------

/// Events per client address and service in the current minute.
#[repr(align(64))]
pub struct Limiter {
    inner: Mutex<LimiterState>,
    hasher: RandomState,
}

struct LimiterState {
    minute: u64,
    counts: HashMap<u64, u16>,
}

impl Default for Limiter {
    fn default() -> Self {
        Self { inner: Mutex::new(LimiterState { minute: 0, counts: HashMap::new() }), hasher: RandomState::new() }
    }
}

impl Limiter {
    /// Counts an event; `false` when the address is over the limit (or the
    /// table is full this minute).
    pub fn allow(&self, service_id: &str, address: IpAddr, now: u64) -> bool {
        let key = self.hasher.hash_one((service_id, address));
        let minute = now / 60;
        let mut state = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
        if state.minute != minute {
            state.minute = minute;
            state.counts.clear();
            if state.counts.capacity() > 4096 {
                state.counts.shrink_to(4096);
            }
        }
        let full = state.counts.len() >= LIMIT_TABLE_CAP;
        match state.counts.get_mut(&key) {
            Some(count) => {
                *count = count.saturating_add(1);
                *count <= PER_ADDRESS_PER_MINUTE
            }
            None if full => false,
            None => {
                state.counts.insert(key, 1);
                true
            }
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner).counts.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ---- answers ------------------------------------------------------------------

fn answer(status: StatusCode) -> Response<RespBody> {
    let mut response = Response::new(RespBody::Empty);
    *response.status_mut() = status;
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `GET /_oxarium/a.js`.
pub fn script(method: &Method) -> Response<RespBody> {
    if method != Method::GET && method != Method::HEAD {
        return answer(StatusCode::BAD_REQUEST);
    }
    let mut response = Response::new(RespBody::full(Bytes::from_static(SCRIPT)));
    let h = response.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/javascript; charset=utf-8"));
    h.insert(header::CACHE_CONTROL, HeaderValue::from_static("public, max-age=86400"));
    h.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(SCRIPT.len()));
    response
}

/// How long the body of `POST /_oxarium/e` may be: its declared length, or [`MAX_EVENT_BYTES`]
/// when it declares none. `None` (answer `400`) for another method and for a longer one.
pub fn event_length(method: &Method, headers: &HeaderMap) -> Option<usize> {
    if method != Method::POST {
        return None;
    }
    let declared = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
    declared.or(Some(MAX_EVENT_BYTES)).filter(|n| *n <= MAX_EVENT_BYTES)
}

/// The body of an event, whole and in one buffer of `length` bytes: a piece of it, however small,
/// keeps the whole buffer that the connection read it into, so each is copied and dropped before
/// the next one is waited for (`copied` hears of it). `None` (answer `400`) for a longer body and
/// for one that does not arrive in time.
pub async fn read_event<B>(mut body: B, length: usize, copied: impl Fn()) -> Option<Vec<u8>>
where
    B: Body<Data = Bytes> + Unpin,
{
    let whole = async {
        let mut event = Vec::with_capacity(length);
        while let Some(frame) = body.frame().await {
            // Trailers say nothing here.
            let Ok(piece) = frame.ok()?.into_data() else { continue };
            if event.len() + piece.len() > length {
                return None;
            }
            if !piece.is_empty() {
                event.extend_from_slice(&piece);
                drop(piece);
                copied();
            }
        }
        Some(event)
    };
    tokio::time::timeout(BODY_TIMEOUT, whole).await.ok().flatten()
}

/// The answer to an event, whether it was kept or dropped.
pub fn accepted() -> Response<RespBody> {
    answer(StatusCode::ACCEPTED)
}

pub fn bad_request() -> Response<RespBody> {
    answer(StatusCode::BAD_REQUEST)
}

/// The commit and SHA-256 of the compiled-in script, as pinned.
pub fn script_pin() -> (&'static str, &'static str) {
    let field = |key: &str| SCRIPT_PIN.lines().find_map(|l| l.strip_prefix(key).map(str::trim)).unwrap_or_default();
    (field("sdk "), field("sha256 "))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(excluded: &[&str]) -> Collect {
        Collect {
            project_id: "p".into(),
            excluded: excluded.iter().map(|r| Exclusion::parse(r).unwrap()).collect(),
            v2: false,
        }
    }

    fn pageview(path: &str) -> Event {
        event(format!(r#"{{"name":"pageview","path":"{path}"}}"#).as_bytes(), &collect(&[]), None, 0).unwrap()
    }

    #[test]
    fn the_script_is_the_pinned_one_and_small() {
        let (commit, sum) = script_pin();
        assert_eq!(commit.len(), 40, "assets/a.js.pin names no sdk commit");
        let digest = ring::digest::digest(&ring::digest::SHA256, SCRIPT);
        let hex: String = digest.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, sum, "assets/a.js differs from its pin: run scripts/sync-analytics-script.sh");
        assert!(SCRIPT.len() <= 3072, "the script is {} bytes; the contract allows 3 KiB", SCRIPT.len());
        let text = std::str::from_utf8(SCRIPT).unwrap();
        assert!(text.contains(EVENT_PATH));
    }

    /// A body of single bytes, each a piece that knows whether it is still kept.
    struct ByteByByte {
        left: usize,
        kept: std::sync::Arc<()>,
        most: usize,
    }

    struct Piece(#[allow(dead_code)] std::sync::Arc<()>);

    impl AsRef<[u8]> for Piece {
        fn as_ref(&self) -> &[u8] {
            b"x"
        }
    }

    impl Body for ByteByByte {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            self.most = self.most.max(std::sync::Arc::strong_count(&self.kept) - 1);
            if self.left == 0 {
                return std::task::Poll::Ready(None);
            }
            self.left -= 1;
            let piece = Bytes::from_owner(Piece(self.kept.clone()));
            std::task::Poll::Ready(Some(Ok(http_body::Frame::data(piece))))
        }
    }

    #[tokio::test]
    async fn no_piece_of_an_event_is_kept_while_the_next_is_waited_for() {
        let mut body = ByteByByte { left: MAX_EVENT_BYTES, kept: Default::default(), most: 0 };
        let copied = std::cell::Cell::new(0);
        let event = read_event(&mut body, MAX_EVENT_BYTES, || copied.set(copied.get() + 1)).await.unwrap();
        assert_eq!((event.len(), event.capacity(), copied.get()), (MAX_EVENT_BYTES, MAX_EVENT_BYTES, MAX_EVENT_BYTES));
        assert_eq!(body.most, 0, "pieces kept while the body goes on");
        let mut longer = ByteByByte { left: MAX_EVENT_BYTES + 1, ..body };
        assert!(read_event(&mut longer, MAX_EVENT_BYTES, || {}).await.is_none());
    }

    #[test]
    fn an_events_length_is_known_before_it_is_read() {
        let with =
            |length: &'static str| HeaderMap::from_iter([(header::CONTENT_LENGTH, HeaderValue::from_static(length))]);
        assert_eq!(event_length(&Method::POST, &with("200")), Some(200));
        assert_eq!(event_length(&Method::POST, &with("4096")), Some(MAX_EVENT_BYTES));
        assert_eq!(event_length(&Method::POST, &with("4097")), None);
        assert_eq!(event_length(&Method::POST, &HeaderMap::new()), Some(MAX_EVENT_BYTES));
        assert_eq!(event_length(&Method::PUT, &with("200")), None);
    }

    #[test]
    fn reserved_paths() {
        assert_eq!(reserved("/_oxarium/a.js"), Some(Reserved::Script));
        assert_eq!(reserved("/_oxarium/e"), Some(Reserved::Event));
        assert_eq!(reserved("/_oxarium/other"), None);
        assert_eq!(reserved("/"), None);
        assert_eq!(reserved("/_oxarium/e/"), None);
    }

    #[test]
    fn salts() {
        let salt = Salt::parse("2026-12-13", "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq80=").unwrap();
        assert_eq!(&*salt.day, "2026-12-13");
        assert_eq!(salt.bytes[0], 0xab);
        assert!(!format!("{salt:?}").contains("q83v"));
        assert!(Salt::parse("2026-12-13", "q83v").is_none());
        assert!(Salt::parse("2026-12-13", "not base64 at all!!!").is_none());
        assert!(Salt::parse("13-12-2026", "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq80=").is_none());
        let mut out = [0u8; 8];
        assert_eq!(base64_decode(b"aGk=", &mut out), Some(2));
        assert_eq!(&out[..2], b"hi");
        assert_eq!(base64_decode(b"aGVsbG8=", &mut out), Some(5));
        assert_eq!(&out[..5], b"hello");
        assert_eq!(base64_decode(b"a=Gk", &mut out), None);
    }

    #[test]
    fn exclusions() {
        let c = collect(&["/admin*", "/exact", "/docs/*"]);
        assert!(c.excludes("/admin"));
        assert!(c.excludes("/admin/users"));
        assert!(c.excludes("/administrator"));
        assert!(c.excludes("/exact"));
        assert!(!c.excludes("/exact/more"));
        assert!(!c.excludes("/docs"));
        assert!(c.excludes("/docs/a"));
        assert!(Exclusion::parse("admin").is_none());
        assert!(Exclusion::parse("/a*b").is_none());
        assert!(Exclusion::parse("/a*b*").is_none());
        assert!(Exclusion::parse(&format!("/{}", "a".repeat(200))).is_none());
    }

    #[test]
    fn events_are_checked() {
        let c = collect(&["/admin*"]);
        let v = Some(Visitor(1));
        let e = event(
            br#"{"name":"pageview","path":"/pricing?x=1#top","referrer":"www.Google.co.id","utm_source":"news","utm_campaign":"december"}"#,
            &c,
            v,
            1_797_165_647,
        )
        .unwrap();
        assert_eq!(e.name, None);
        assert_eq!(e.path.as_deref(), Some("/pricing"));
        assert_eq!(e.referrer.as_deref(), Some("google"));
        assert_eq!(e.utm_source.as_deref(), Some("news"));
        assert_eq!(e.utm_campaign.as_deref(), Some("december"));
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "path": "/pricing", "referrer": "google", "utm_source": "news",
                                 "utm_campaign": "december", "visitor": "0000000000000001",
                                 "at": "2026-12-13T12:40:47Z" })
        );
        // A custom event keeps its name and no path.
        let e = event(br#"{"name":"signup","path":"/x"}"#, &c, v, 0).unwrap();
        assert_eq!((e.name.as_deref(), e.path), (Some("signup"), None));
        // Dropped.
        assert_eq!(event(br#"{"name":"pageview","path":"/admin/x"}"#, &c, v, 0), Err(Dropped::Excluded));
        assert_eq!(event(br#"{"name":"Sign Up"}"#, &c, v, 0), Err(Dropped::Invalid));
        assert_eq!(event(br#"{"name":"pageview"}"#, &c, v, 0), Err(Dropped::Invalid));
        assert_eq!(event(br#"{"name":"pageview","path":"relative"}"#, &c, v, 0), Err(Dropped::Invalid));
        assert_eq!(event(b"not json", &c, v, 0), Err(Dropped::Invalid));
        let long = format!(r#"{{"name":"pageview","path":"/{}"}}"#, "a".repeat(200));
        assert_eq!(event(long.as_bytes(), &c, v, 0), Err(Dropped::Invalid));
        // Long UTM values are left out, the event stays.
        let e = event(format!(r#"{{"path":"/","utm_source":"{}"}}"#, "s".repeat(61)).as_bytes(), &c, v, 0).unwrap();
        assert_eq!(e.utm_source, None);
        assert!(event(br#"{"path":"/","title":"Home","identity":"a.b.c"}"#, &c, v, 0).unwrap().v2.is_none(), "v1");
    }

    #[test]
    fn v2_events_carry_the_request_and_the_script_fields() {
        let mut c = collect(&[]);
        c.v2 = true;
        let ctx = Context {
            host: "Shop.Example",
            user_agent: b"Mozilla/5.0",
            address: Some("203.0.113.77".parse().unwrap()),
        };
        let body = br#"{"name":"signup","title":"Pricing","screen":390,"language":"id-ID","utm_term":"shoes",
            "props":{"plan":"pro","seats":3},"identity":"eyJh.eyJz.c2ln"}"#;
        let e = event_in(body, &c, Some(Visitor(1)), 1_797_165_647, &ctx).unwrap();
        let json = serde_json::to_value(&e).unwrap();
        assert_eq!(
            json,
            serde_json::json!({ "name": "signup", "visitor": "0000000000000001", "at": "2026-12-13T12:40:47Z",
                                 "host": "shop.example", "ua": "Mozilla/5.0", "net": "203.0.113.0", "screen": 390,
                                 "language": "id-ID", "title": "Pricing", "utm_term": "shoes",
                                 "props": { "plan": "pro", "seats": 3 }, "identity": "eyJh.eyJz.c2ln" })
        );
        let vitals = br#"{"name":"vitals","path":"/","lcp_ms":1800,"inp_ms":900000,"cls":0.12,"ttfb_ms":200}"#;
        let e = event_in(vitals, &c, None, 0, &ctx).unwrap();
        let v2 = e.v2.unwrap();
        assert_eq!((v2.lcp_ms, v2.inp_ms, v2.ttfb_ms), (Some(1800), None, Some(200)), "out of bounds: left out");
        assert!((v2.cls.unwrap() - 0.12).abs() < 1e-6);
        // Bad properties go, bad tokens go; the event stays.
        let odd = br#"{"name":"track","props":{"Bad Key":1},"identity":"<script>"}"#;
        let v2 = event_in(odd, &c, None, 0, &ctx).unwrap().v2.unwrap();
        assert_eq!((v2.props, v2.identity), (None, None));
        assert_eq!(truncated("2001:db8:1:2:3:4:5:6".parse().unwrap()).to_string(), "2001:db8:1::");
        assert_eq!(truncated("::ffff:198.51.100.9".parse().unwrap()).to_string(), "198.51.100.0");
    }

    #[test]
    fn sources() {
        assert_eq!(source("www.google.com").as_deref(), Some("google"));
        assert_eq!(source("google.co.id").as_deref(), Some("google"));
        assert_eq!(source("t.co").as_deref(), Some("x"));
        assert_eq!(source("l.instagram.com").as_deref(), Some("instagram"));
        assert_eq!(source("m.facebook.com").as_deref(), Some("facebook"));
        assert_eq!(source("Blog.Example.com:8443").as_deref(), Some("blog.example.com"));
        assert_eq!(source("www.example.com").as_deref(), Some("example.com"));
        assert_eq!(source("notgoogle.com").as_deref(), Some("notgoogle.com"));
        assert_eq!(source("evilt.co").as_deref(), Some("evilt.co"));
        assert_eq!(source(""), None);
        assert_eq!(source("bad host/"), None);
    }

    #[test]
    fn bots() {
        assert!(is_bot(b""));
        assert!(is_bot(b"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"));
        assert!(is_bot(b"curl/8.5.0"));
        assert!(is_bot(b"Mozilla/5.0 HeadlessChrome/120.0"));
        assert!(!is_bot(
            b"Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36"
        ));
        assert!(!is_bot(
            b"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Safari/604.1"
        ));
        assert!((55..=80).contains(&BOTS.len()));
    }

    #[test]
    fn origins_and_addresses() {
        let mut h = HeaderMap::new();
        assert!(!same_origin(&h, "shop.example.com"));
        h.insert(header::ORIGIN, HeaderValue::from_static("https://Shop.example.com"));
        assert!(same_origin(&h, "shop.example.com"));
        h.insert(header::ORIGIN, HeaderValue::from_static("https://shop.example.com:8443"));
        assert!(same_origin(&h, "shop.example.com"));
        h.insert(header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(!same_origin(&h, "shop.example.com"));
        h.insert(header::ORIGIN, HeaderValue::from_static("null"));
        assert!(!same_origin(&h, "shop.example.com"));

        let peer: IpAddr = "173.245.48.5".parse().unwrap();
        let mut h = HeaderMap::new();
        h.insert("cf-connecting-ip", HeaderValue::from_static("203.0.113.9"));
        assert_eq!(client_address(&h, peer, false), peer);
        assert_eq!(client_address(&h, peer, true), "203.0.113.9".parse::<IpAddr>().unwrap());
        let mut h = HeaderMap::new();
        h.insert("x-forwarded-for", HeaderValue::from_static("10.0.0.1, 198.51.100.7"));
        assert_eq!(client_address(&h, peer, true), "198.51.100.7".parse::<IpAddr>().unwrap());
        assert_eq!(client_address(&HeaderMap::new(), peer, true), peer);
    }

    #[test]
    fn visitors_depend_on_every_input() {
        let salt = Salt::parse("2026-12-13", "q83vEjRWeJq83vEjRWeJq83vEjRWeJq83vEjRWeJq80=").unwrap();
        let other = Salt::parse("2026-12-14", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=").unwrap();
        let a: IpAddr = "203.0.113.9".parse().unwrap();
        let b: IpAddr = "203.0.113.10".parse().unwrap();
        let base = visitor(&salt, "p", a, b"UA");
        assert_eq!(base, visitor(&salt, "p", a, b"UA"));
        assert_eq!(base, visitor(&salt, "p", "::ffff:203.0.113.9".parse().unwrap(), b"UA"));
        assert_ne!(base, visitor(&other, "p", a, b"UA"));
        assert_ne!(base, visitor(&salt, "q", a, b"UA"));
        assert_ne!(base, visitor(&salt, "p", b, b"UA"));
        assert_ne!(base, visitor(&salt, "p", a, b"UA2"));
        let hex = serde_json::to_value(base).unwrap();
        assert_eq!(hex.as_str().unwrap().len(), 16);
    }

    #[test]
    fn times() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_797_165_647), "2026-12-13T12:40:47Z");
        assert_eq!(rfc3339(4_102_444_799), "2099-12-31T23:59:59Z");
    }

    fn weights(b: &Buffer) -> u64 {
        b.events.iter().map(|e| u64::from(e.weight)).sum()
    }

    #[test]
    fn a_full_buffer_samples_and_keeps_totals() {
        let mut b = Buffer::default();
        for i in 0..MAX_EVENTS {
            b.push(pageview(&format!("/{i}"))).unwrap();
        }
        assert_eq!(b.len(), MAX_EVENTS);
        assert!(b.events.iter().all(|e| e.weight == 1));
        for i in 0..10_000 {
            b.push(pageview(&format!("/more/{i}"))).unwrap();
        }
        assert!(b.len() <= MAX_EVENTS);
        assert_eq!(weights(&b), (MAX_EVENTS + 10_000) as u64);
        assert!(b.events.iter().all(|e| (1..=MAX_WEIGHT).contains(&e.weight)));
        // Later events are in the sample too.
        assert!(b.events.iter().any(|e| e.path.as_deref().is_some_and(|p| p.starts_with("/more/"))));
        let taken = b.take();
        assert!(b.is_empty());
        // Delivered nowhere: back in, still bounded, nothing lost.
        b.push(pageview("/new")).unwrap();
        b.restore(taken);
        assert!(b.len() <= MAX_EVENTS);
        assert_eq!(weights(&b), (MAX_EVENTS + 10_000 + 1) as u64);
    }

    /// A page view as long as one may be, in characters of four bytes.
    fn longest(i: usize) -> Event {
        let wide = |n: usize| "\u{1F600}".repeat(n);
        let body = serde_json::json!({
            "path": format!("/{i:05}{}", wide(194)),
            "referrer": format!("{}.example", "r".repeat(192)),
            "utm_source": wide(60),
            "utm_medium": wide(60),
            "utm_campaign": wide(60),
        });
        event(body.to_string().as_bytes(), &collect(&[]), Some(Visitor(1)), 0).unwrap()
    }

    /// What its events hold, counted again.
    fn held(b: &Buffer) -> usize {
        b.events.iter().map(Event::size).sum()
    }

    #[test]
    fn a_full_room_is_shared_in_equal_parts() {
        const ALL: usize = 400 << 10;
        let room = Arc::new(Room::new(ALL));
        room.divide(4);
        let size = longest(0).size();
        assert!((1_800..2_000).contains(&size), "{size} bytes");
        // Alone it may have all of it, one event for one.
        let mut first = Buffer::new(room.clone());
        for i in 0..ALL / size {
            first.push(longest(i)).unwrap();
        }
        assert_eq!((first.len(), room.used()), (ALL / size, held(&first)));
        // The others still fill their parts, and it makes room with its next event.
        let mut others: Vec<Buffer> = (0..3).map(|_| Buffer::new(room.clone())).collect();
        for i in 0..5_000 {
            for b in &mut others {
                b.push(longest(i)).unwrap();
                assert!(b.bytes <= room.part());
            }
            assert!(room.used() <= 2 * ALL);
        }
        for i in ALL / size..5_000 {
            first.push(longest(i)).unwrap();
        }
        assert!(room.used() <= ALL);
        others.push(first);
        assert_eq!(others.iter().map(held).sum::<usize>(), room.used());
        let path = |e: &Event| e.path.as_deref().unwrap()[1..6].parse::<usize>().unwrap();
        for b in &mut others {
            // From the first to the last, and nothing is lost in the totals.
            assert!(b.len() * size > room.part() / 4, "{} events", b.len());
            assert!(path(&b.events[0]) == 0 && path(b.events.last().unwrap()) > 4_500);
            assert_eq!(weights(b), 5_000);
            // Back after a failed report, beside a new one.
            let taken = b.take();
            assert_eq!((b.bytes, b.len()), (0, 0));
            b.push(longest(7)).unwrap();
            b.restore(taken);
            assert_eq!((held(b), weights(b)), (b.bytes, 5_001));
        }
        assert!(room.used() <= 2 * ALL);
        // Into a part that is smaller by now.
        room.divide(40);
        room.used.fetch_add(ALL, Ordering::Relaxed);
        let taken = others[0].take();
        others[0].restore(taken);
        assert!(others[0].bytes <= room.part());
        assert_eq!(weights(&others[0]), 5_001);
    }

    #[test]
    fn one_event_always_has_room() {
        let room = Arc::new(Room::new(1));
        let mut b = Buffer::new(room.clone());
        for i in 0..MAX_WEIGHT as usize {
            b.push(pageview(&format!("/{i}"))).unwrap();
        }
        assert_eq!((b.len(), weights(&b)), (1, u64::from(MAX_WEIGHT)));
        assert_eq!(b.push(pageview("/more")), Err(Dropped::Full));
        assert_eq!(b.dropped, 1);
        assert_eq!(b.take().len(), 1);
        assert_eq!(room.used(), 0);
        // What it holds when its service is gone goes back too.
        b.push(pageview("/last")).unwrap();
        assert!(room.used() > 0);
        drop(b);
        assert_eq!(room.used(), 0);
    }

    #[test]
    fn an_events_properties_count() {
        let v2 = Collect { v2: true, ..collect(&[]) };
        let props: serde_json::Map<String, serde_json::Value> =
            (0..30).map(|i| (format!("p{i}"), serde_json::json!("x".repeat(20)))).collect();
        let body = serde_json::json!({ "path": "/", "props": props }).to_string();
        let plain = event(br#"{"path":"/"}"#, &v2, None, 0).unwrap().size();
        assert!(event(body.as_bytes(), &v2, None, 0).unwrap().size() >= plain + 30 * (56 + 2 + 20));
    }

    #[test]
    fn a_buffer_whose_weights_are_full_drops_and_counts() {
        let mut heavy = pageview("/");
        heavy.weight = MAX_WEIGHT;
        let mut b = Buffer::new(Arc::default());
        b.events = vec![heavy; MAX_EVENTS];
        b.stride = 8192;
        assert_eq!(b.push(pageview("/x")), Err(Dropped::Full));
        assert_eq!(b.dropped, 1);
        assert_eq!(b.len(), MAX_EVENTS);
    }

    #[test]
    fn the_limit_counts_per_address_and_service() {
        let l = Limiter::default();
        let a: IpAddr = "203.0.113.9".parse().unwrap();
        let b: IpAddr = "203.0.113.10".parse().unwrap();
        let now = 1_797_165_600;
        for _ in 0..PER_ADDRESS_PER_MINUTE {
            assert!(l.allow("s", a, now));
        }
        assert!(!l.allow("s", a, now + 59));
        assert!(l.allow("s", b, now));
        assert!(l.allow("t", a, now));
        // A new minute starts over.
        assert!(l.allow("s", a, now + 60));
        assert_eq!(l.len(), 1);
    }

    #[test]
    fn the_limit_table_is_bounded() {
        let l = Limiter::default();
        let now = 1_797_165_600;
        let mut refused = 0;
        for i in 0..(LIMIT_TABLE_CAP as u32 + 100) {
            let addr = IpAddr::from(std::net::Ipv4Addr::from(0x0a00_0000 + i));
            if !l.allow("s", addr, now) {
                refused += 1;
            }
        }
        assert_eq!(l.len(), LIMIT_TABLE_CAP);
        assert_eq!(refused, 100);
    }
}
