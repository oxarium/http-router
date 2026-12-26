//! Per-service state that outlives a routes snapshot: the round-robin
//! cursor, the limits' gauges, the wake cache and the counters of
//! `POST /agent/v1/http-router/report`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::analytics::{Buffer, Event, Room};

/// Latency histogram in milliseconds: one bucket per millisecond below 16,
/// then four buckets per power of two (at most 25 % wide) up to ~18 minutes.
/// Fixed size, lock-free, 320 bytes per service.
pub struct Histogram {
    buckets: [AtomicU32; Self::BUCKETS],
}

impl Default for Histogram {
    fn default() -> Self {
        Self { buckets: std::array::from_fn(|_| AtomicU32::new(0)) }
    }
}

impl Histogram {
    const BUCKETS: usize = 80;

    fn index(ms: u64) -> usize {
        if ms < 16 {
            return ms as usize;
        }
        // 2^e <= ms < 2^(e+1), e >= 4; two bits below the top one pick the
        // quarter.
        let e = 63 - ms.leading_zeros() as usize;
        let quarter = ((ms >> (e - 2)) & 0b11) as usize;
        (16 + (e - 4) * 4 + quarter).min(Self::BUCKETS - 1)
    }

    /// The largest value of bucket `i` (what a percentile reports).
    fn upper(i: usize) -> u64 {
        if i < 16 {
            return i as u64;
        }
        let e = 4 + (i - 16) / 4;
        let quarter = ((i - 16) % 4) as u64;
        (1u64 << e) + (quarter + 1) * (1u64 << (e - 2)) - 1
    }

    pub fn record(&self, elapsed: Duration) {
        let ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        self.buckets[Self::index(ms)].fetch_add(1, Ordering::Relaxed);
    }

    /// Takes the counts and resets the histogram.
    pub fn take(&self) -> Vec<u32> {
        self.buckets.iter().map(|b| b.swap(0, Ordering::Relaxed)).collect()
    }

    /// Adds counts back (a report that could not be delivered).
    pub fn restore(&self, counts: &[u32]) {
        for (b, c) in self.buckets.iter().zip(counts) {
            b.fetch_add(*c, Ordering::Relaxed);
        }
    }

    /// Nearest-rank percentile of taken counts, in milliseconds.
    pub fn percentile(counts: &[u32], p: f64) -> u32 {
        let total: u64 = counts.iter().map(|c| u64::from(*c)).sum();
        if total == 0 {
            return 0;
        }
        let rank = ((p * total as f64).ceil() as u64).clamp(1, total);
        let mut seen = 0u64;
        for (i, c) in counts.iter().enumerate() {
            seen += u64::from(*c);
            if seen >= rank {
                return u32::try_from(Self::upper(i)).unwrap_or(u32::MAX);
            }
        }
        0
    }
}

#[derive(Default)]
pub struct Counters {
    pub requests: AtomicU64,
    pub status_2xx: AtomicU64,
    pub status_3xx: AtomicU64,
    pub status_4xx: AtomicU64,
    pub status_5xx: AtomicU64,
    pub bytes_in: AtomicU64,
    pub bytes_out: AtomicU64,
    /// Requests that were held (for a wake or for new routes).
    pub held: AtomicU64,
    /// Requests refused because a limit was reached.
    pub shed: AtomicU64,
    /// Upstream `Set-Cookie` fields dropped for naming the apps domain.
    pub cookies_dropped: AtomicU64,
    pub latency: Histogram,
    /// Wake latencies in milliseconds: request received → first upstream
    /// byte, for the request that started each wake.
    wakes: Mutex<Vec<u32>>,
}

/// Wake samples kept between two reports.
const MAX_WAKE_SAMPLES: usize = 1024;

impl Counters {
    pub fn record_status(&self, status: u16) {
        let counter = match status {
            // `101 Switching Protocols` is a successful WebSocket upgrade.
            100..=299 => &self.status_2xx,
            300..=399 => &self.status_3xx,
            400..=499 => &self.status_4xx,
            _ => &self.status_5xx,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_wake(&self, elapsed: Duration) {
        let mut wakes = self.wakes.lock().unwrap_or_else(PoisonError::into_inner);
        if wakes.len() < MAX_WAKE_SAMPLES {
            wakes.push(u32::try_from(elapsed.as_millis()).unwrap_or(u32::MAX));
        }
    }

    /// Nothing was counted since the last [`Counters::take`]. Cheap, so a
    /// report does not touch the histograms of idle services.
    fn untouched(&self) -> bool {
        [
            &self.requests,
            &self.status_2xx,
            &self.status_3xx,
            &self.status_4xx,
            &self.status_5xx,
            &self.bytes_in,
            &self.bytes_out,
            &self.held,
            &self.shed,
            &self.cookies_dropped,
        ]
        .iter()
        .all(|c| c.load(Ordering::Relaxed) == 0)
    }

    fn take(&self) -> Taken {
        let take = |c: &AtomicU64| c.swap(0, Ordering::Relaxed);
        Taken {
            requests: take(&self.requests),
            status_2xx: take(&self.status_2xx),
            status_3xx: take(&self.status_3xx),
            status_4xx: take(&self.status_4xx),
            status_5xx: take(&self.status_5xx),
            bytes_in: take(&self.bytes_in),
            bytes_out: take(&self.bytes_out),
            held: take(&self.held),
            shed: take(&self.shed),
            cookies_dropped: take(&self.cookies_dropped),
            latency: self.latency.take(),
            wakes: std::mem::take(&mut *self.wakes.lock().unwrap_or_else(PoisonError::into_inner)),
        }
    }

    fn restore(&self, t: &Taken) {
        let add = |c: &AtomicU64, v: u64| {
            c.fetch_add(v, Ordering::Relaxed);
        };
        add(&self.requests, t.requests);
        add(&self.status_2xx, t.status_2xx);
        add(&self.status_3xx, t.status_3xx);
        add(&self.status_4xx, t.status_4xx);
        add(&self.status_5xx, t.status_5xx);
        add(&self.bytes_in, t.bytes_in);
        add(&self.bytes_out, t.bytes_out);
        add(&self.held, t.held);
        add(&self.shed, t.shed);
        add(&self.cookies_dropped, t.cookies_dropped);
        self.latency.restore(&t.latency);
        let mut wakes = self.wakes.lock().unwrap_or_else(PoisonError::into_inner);
        let room = MAX_WAKE_SAMPLES.saturating_sub(wakes.len());
        wakes.extend(t.wakes.iter().take(room));
    }
}

/// Counters taken for one report.
pub struct Taken {
    requests: u64,
    status_2xx: u64,
    status_3xx: u64,
    status_4xx: u64,
    status_5xx: u64,
    bytes_in: u64,
    bytes_out: u64,
    held: u64,
    shed: u64,
    cookies_dropped: u64,
    latency: Vec<u32>,
    wakes: Vec<u32>,
}

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct WakeStats {
    pub count: usize,
    pub p50_ms: u32,
    pub p95_ms: u32,
    pub max_ms: u32,
}

/// Nearest-rank percentiles of wake latencies.
pub fn wake_stats(samples: &[u32]) -> WakeStats {
    if samples.is_empty() {
        return WakeStats { count: 0, p50_ms: 0, p95_ms: 0, max_ms: 0 };
    }
    let mut s = samples.to_vec();
    s.sort_unstable();
    let rank = |p: f64| {
        let i = ((p * s.len() as f64).ceil() as usize).clamp(1, s.len()) - 1;
        s[i]
    };
    WakeStats { count: s.len(), p50_ms: rank(0.50), p95_ms: rank(0.95), max_ms: s[s.len() - 1] }
}

/// One entry of the report's `services`.
#[derive(Serialize, Debug)]
pub struct ServiceReport {
    pub id: String,
    pub requests: u64,
    pub status_2xx: u64,
    pub status_3xx: u64,
    pub status_4xx: u64,
    pub status_5xx: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub latency_p50_ms: u32,
    pub latency_p95_ms: u32,
    pub wakes: WakeStats,
    pub held: u64,
    pub shed: u64,
    /// Not in the contract's report shape: sent only when non-zero, so a
    /// control plane that does not know it sees what it always saw.
    #[serde(skip_serializing_if = "is_zero")]
    pub cookies_dropped: u64,
    /// Iteration 7: analytics events since the last report (at most
    /// 2 000); left out when there are none.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub analytics: Vec<Event>,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

/// On cache lines of its own: what one processor writes here takes nothing beside it from the others.
#[repr(align(64))]
pub struct Apart<T>(T);

impl<T> std::ops::Deref for Apart<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.0
    }
}

/// An instance the agent woke while the routes still call it `sleeping`.
struct Awake {
    instance_id: Box<str>,
    addr: SocketAddr,
    at: Instant,
}

pub struct ServiceState {
    pub id: Box<str>,
    /// Round-robin cursor over the `running` upstreams.
    pub cursor: AtomicUsize,
    /// Requests in flight (for `limits.max_requests`).
    pub in_flight: AtomicUsize,
    /// Requests held right now (for the cap on held requests).
    pub holding: AtomicUsize,
    pub counters: Counters,
    /// Analytics events waiting for the next report.
    pub analytics: Apart<Mutex<Buffer>>,
    awake: Mutex<Vec<Awake>>,
    /// A platform service (`services[].platform`): counted, never reported
    /// as a tenant service.
    platform: AtomicBool,
}

impl ServiceState {
    fn new(id: &str, events: Arc<Room>) -> Self {
        Self {
            id: id.into(),
            cursor: AtomicUsize::new(0),
            in_flight: AtomicUsize::new(0),
            holding: AtomicUsize::new(0),
            counters: Counters::default(),
            analytics: Apart(Mutex::new(Buffer::new(events))),
            awake: Mutex::new(Vec::new()),
            platform: AtomicBool::new(false),
        }
    }

    pub fn set_platform(&self, platform: bool) {
        self.platform.store(platform, Ordering::Relaxed);
    }

    pub fn is_platform(&self) -> bool {
        self.platform.load(Ordering::Relaxed)
    }

    /// The address a recent wake returned for `instance_id`, if still
    /// trusted.
    pub fn awake_addr(&self, instance_id: &str, max_age: Duration) -> Option<SocketAddr> {
        let awake = self.awake.lock().unwrap_or_else(PoisonError::into_inner);
        awake.iter().find(|a| &*a.instance_id == instance_id && a.at.elapsed() < max_age).map(|a| a.addr)
    }

    pub fn set_awake(&self, instance_id: &str, addr: SocketAddr) {
        let mut awake = self.awake.lock().unwrap_or_else(PoisonError::into_inner);
        awake.retain(|a| &*a.instance_id != instance_id);
        awake.push(Awake { instance_id: instance_id.into(), addr, at: Instant::now() });
    }

    pub fn forget_awake(&self, instance_id: &str) {
        self.awake.lock().unwrap_or_else(PoisonError::into_inner).retain(|a| &*a.instance_id != instance_id);
    }

    fn has_events(&self) -> bool {
        !self.analytics.lock().unwrap_or_else(PoisonError::into_inner).is_empty()
    }

    fn idle(&self) -> bool {
        self.in_flight.load(Ordering::Relaxed) == 0 && self.holding.load(Ordering::Relaxed) == 0
    }
}

/// All service states by service id.
#[derive(Default)]
pub struct ServiceRegistry {
    states: Mutex<HashMap<Box<str>, Arc<ServiceState>>>,
    /// What their analytics events may hold together.
    pub events: Arc<Room>,
}

/// One service's entry of a report, with what it took from the service so
/// it can be put back if the report is not delivered.
pub struct Collected {
    pub report: ServiceReport,
    state: Arc<ServiceState>,
    taken: Taken,
}

impl Collected {
    /// Puts the counters and events back so the next report carries them.
    pub fn restore(self) {
        self.state.counters.restore(&self.taken);
        self.state.analytics.lock().unwrap_or_else(PoisonError::into_inner).restore(self.report.analytics);
    }
}

impl ServiceRegistry {
    pub fn new(events: Room) -> Self {
        Self { states: Mutex::default(), events: Arc::new(events) }
    }

    /// The state of service `id`, created on first use.
    pub fn get(&self, id: &str) -> Arc<ServiceState> {
        let mut states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(s) = states.get(id) {
            return s.clone();
        }
        let state = Arc::new(ServiceState::new(id, self.events.clone()));
        states.insert(id.into(), state.clone());
        state
    }

    pub fn len(&self) -> usize {
        self.states.lock().unwrap_or_else(PoisonError::into_inner).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Takes every service's counters and events since the last call, one service when the iterator comes to it:
    /// what is not asked for stays where it is. Services that are no longer routed (`live` says which are), idle
    /// and fully reported are forgotten.
    pub fn collect(&self, live: impl Fn(&str) -> bool) -> impl Iterator<Item = Collected> {
        let all: Vec<Arc<ServiceState>> =
            self.states.lock().unwrap_or_else(PoisonError::into_inner).values().cloned().collect();
        all.into_iter().filter_map(move |state| self.collect_one(state, &live))
    }

    fn collect_one(&self, state: Arc<ServiceState>, live: &impl Fn(&str) -> bool) -> Option<Collected> {
        // A request that arrived before the last report and is answered
        // after it has no `requests` count in this one, only a status
        // (or bytes): that still makes a report entry.
        if state.counters.untouched() && !state.has_events() {
            if state.idle() && !live(&state.id) {
                self.forget(state);
            }
            return None;
        }
        let taken = state.counters.take();
        let analytics = state.analytics.lock().unwrap_or_else(PoisonError::into_inner).take();
        // Platform services are not tenants': their counters are reset
        // and go nowhere.
        if state.is_platform() {
            return None;
        }
        let report = ServiceReport {
            id: state.id.to_string(),
            requests: taken.requests,
            status_2xx: taken.status_2xx,
            status_3xx: taken.status_3xx,
            status_4xx: taken.status_4xx,
            status_5xx: taken.status_5xx,
            bytes_in: taken.bytes_in,
            bytes_out: taken.bytes_out,
            latency_p50_ms: Histogram::percentile(&taken.latency, 0.50),
            latency_p95_ms: Histogram::percentile(&taken.latency, 0.95),
            wakes: wake_stats(&taken.wakes),
            held: taken.held,
            shed: taken.shed,
            cookies_dropped: taken.cookies_dropped,
            analytics,
        };
        Some(Collected { report, state, taken })
    }

    /// Takes `state` out, unless something else has a reference to it by now (a new snapshot or a request).
    fn forget(&self, state: Arc<ServiceState>) {
        let mut states = self.states.lock().unwrap_or_else(PoisonError::into_inner);
        let id = state.id.clone();
        drop(state);
        if states.get(&id).is_some_and(|s| Arc::strong_count(s) == 1) {
            states.remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect_all(registry: &ServiceRegistry) -> Vec<Collected> {
        registry.collect(|_| true).collect()
    }

    #[test]
    fn histogram_buckets_are_monotonic_and_tight() {
        let mut last = 0;
        for ms in 0..200_000u64 {
            let i = Histogram::index(ms);
            assert!(i >= last, "bucket index decreased at {ms}");
            last = i;
            let upper = Histogram::upper(i);
            assert!(upper >= ms, "upper bound {upper} below {ms}");
            // At most 25 % above the value (exact below 16 ms).
            assert!(upper as f64 <= (ms as f64 * 1.25).max(ms as f64 + 0.5) + 1.0, "bucket too wide at {ms}: {upper}");
        }
        assert_eq!(Histogram::index(u64::MAX), Histogram::BUCKETS - 1);
    }

    #[test]
    fn percentiles() {
        let h = Histogram::default();
        for ms in 1..=100u64 {
            h.record(Duration::from_millis(ms));
        }
        let counts = h.take();
        let p50 = Histogram::percentile(&counts, 0.50);
        let p95 = Histogram::percentile(&counts, 0.95);
        assert!((50..=63).contains(&p50), "p50 = {p50}");
        assert!((95..=111).contains(&p95), "p95 = {p95}");
        assert_eq!(Histogram::percentile(&h.take(), 0.5), 0);
        h.record(Duration::from_millis(3));
        assert_eq!(Histogram::percentile(&h.take(), 0.95), 3);
    }

    #[test]
    fn wake_percentiles() {
        assert_eq!(wake_stats(&[]), WakeStats { count: 0, p50_ms: 0, p95_ms: 0, max_ms: 0 });
        let samples: Vec<u32> = (1..=100).collect();
        assert_eq!(wake_stats(&samples), WakeStats { count: 100, p50_ms: 50, p95_ms: 95, max_ms: 100 });
    }

    #[test]
    fn collect_takes_restores_and_forgets() {
        let reg = ServiceRegistry::default();
        let a = reg.get("a");
        a.counters.requests.fetch_add(3, Ordering::Relaxed);
        a.counters.record_status(200);
        a.counters.record_status(101);
        a.counters.record_status(503);
        a.counters.record_wake(Duration::from_millis(400));
        drop(a);
        let collected = collect_all(&reg);
        assert_eq!(collected.len(), 1);
        let report = &collected[0].report;
        assert_eq!(report.requests, 3);
        assert_eq!(report.status_2xx, 2);
        assert_eq!(report.status_5xx, 1);
        assert_eq!(report.wakes.count, 1);
        // A failed report: the counters come back.
        collected.into_iter().for_each(Collected::restore);
        let collected = collect_all(&reg);
        assert_eq!(collected[0].report.requests, 3);
        assert_eq!(collected[0].report.wakes.max_ms, 400);
        drop(collected);
        // Nothing new: no entry; a service that is gone is forgotten.
        assert!(collect_all(&reg).is_empty());
        assert_eq!(reg.len(), 1);
        assert_eq!(reg.collect(|_| false).count(), 0);
        assert_eq!(reg.len(), 0);
    }

    #[test]
    fn a_service_is_collected_when_its_turn_comes() {
        let reg = ServiceRegistry::default();
        for id in ["a", "b", "c"] {
            reg.get(id).counters.requests.fetch_add(1, Ordering::Relaxed);
        }
        let waiting =
            || ["a", "b", "c"].iter().filter(|id| reg.get(id).counters.requests.load(Ordering::Relaxed) == 1).count();
        let mut turns = reg.collect(|_| true);
        assert_eq!(waiting(), 3);
        let first = turns.next().unwrap();
        assert_eq!(waiting(), 2);
        // The others are left alone when a report fails.
        first.restore();
        drop(turns);
        assert_eq!(waiting(), 3);
        assert_eq!(collect_all(&reg).len(), 3);
    }

    #[test]
    fn platform_services_are_not_reported() {
        let reg = ServiceRegistry::default();
        let auth = reg.get("auth");
        auth.set_platform(true);
        auth.counters.requests.fetch_add(5, Ordering::Relaxed);
        let web = reg.get("web");
        web.counters.requests.fetch_add(1, Ordering::Relaxed);
        let collected = collect_all(&reg);
        assert_eq!(collected.iter().map(|c| c.report.id.as_str()).collect::<Vec<_>>(), ["web"]);
        // Taken all the same: nothing piles up.
        assert_eq!(auth.counters.requests.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn analytics_events_make_an_entry_and_come_back_after_a_failure() {
        let reg = ServiceRegistry::default();
        let web = reg.get("web");
        let event = crate::analytics::Event {
            name: None,
            path: Some("/".into()),
            referrer: None,
            utm_source: None,
            utm_medium: None,
            utm_campaign: None,
            visitor: None,
            at: crate::analytics::At(0),
            weight: 1,
            v2: None,
        };
        web.analytics.lock().unwrap().push(event.clone()).unwrap();
        web.analytics.lock().unwrap().push(event).unwrap();
        let collected = collect_all(&reg);
        assert_eq!(collected.len(), 1);
        assert_eq!(collected[0].report.requests, 0);
        assert_eq!(collected[0].report.analytics.len(), 2);
        let json = serde_json::to_value(&collected[0].report).unwrap();
        assert_eq!(json["analytics"].as_array().unwrap().len(), 2);
        collected.into_iter().for_each(Collected::restore);
        let collected = collect_all(&reg);
        assert_eq!(collected[0].report.analytics.len(), 2);
        // Nothing left: no entry, and no `analytics` key in an entry without events.
        assert!(collect_all(&reg).is_empty());
        web.counters.requests.fetch_add(1, Ordering::Relaxed);
        let json = serde_json::to_value(&collect_all(&reg)[0].report).unwrap();
        assert!(json.get("analytics").is_none());
    }

    #[test]
    fn wake_cache_expires() {
        let reg = ServiceRegistry::default();
        let s = reg.get("a");
        let addr: SocketAddr = "10.96.0.4:8080".parse().unwrap();
        s.set_awake("i1", addr);
        assert_eq!(s.awake_addr("i1", Duration::from_secs(5)), Some(addr));
        assert_eq!(s.awake_addr("i2", Duration::from_secs(5)), None);
        assert_eq!(s.awake_addr("i1", Duration::ZERO), None);
        s.forget_awake("i1");
        assert_eq!(s.awake_addr("i1", Duration::from_secs(5)), None);
    }
}
