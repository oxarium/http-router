//! Caps on what clients make the router hold, from its memory limit (fleet-protocol.md "The
//! routers bound themselves"): connections and requests in flight, all together and per client
//! address.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

/// A client address as the caps count it: an IPv4 address, or the /64 of an IPv6 one (what one
/// subscriber usually has).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Source(u128);

impl Source {
    pub fn of(ip: IpAddr) -> Self {
        match ip.to_canonical() {
            IpAddr::V4(v4) => Self(u128::from(v4.to_ipv6_mapped())),
            IpAddr::V6(v6) => Self(u128::from(v6) & !((1u128 << 64) - 1)),
        }
    }
}

/// An amount (connections, or bytes requests may hold) counted all together (`total`) and per
/// [`Source`]: one gets up to half while less than half is in use, `per_source` (a quarter)
/// after that, so that a lone office or proxy is not cut short.
pub struct Limit {
    total: usize,
    per_source: usize,
    used: Mutex<Used>,
}

#[derive(Default)]
struct Used {
    all: usize,
    by_source: HashMap<Source, usize>,
}

impl Limit {
    pub fn new(total: usize, per_source: usize) -> Arc<Self> {
        Arc::new(Self { total, per_source, used: Mutex::new(Used::default()) })
    }

    /// `amount` more, or `None` over a cap. `source: None` (a trusted proxy, whose clients are
    /// counted by their own address where it is known) counts only towards the total.
    pub fn take(self: &Arc<Self>, source: Option<Source>, amount: usize) -> Option<Slot> {
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        let all = used.all + amount;
        if all > self.total {
            return None;
        }
        if let Some(source) = source {
            let allowed = if all <= self.total / 2 { self.total / 2 } else { self.per_source };
            let n = used.by_source.entry(source).or_insert(0);
            if *n + amount > allowed {
                if *n == 0 {
                    used.by_source.remove(&source);
                }
                return None;
            }
            *n += amount;
        }
        used.all = all;
        Some(Slot { limit: self.clone(), source, amount })
    }

    pub fn used(&self) -> usize {
        self.used.lock().unwrap_or_else(PoisonError::into_inner).all
    }
}

/// One counted thing; given back on drop.
pub struct Slot {
    limit: Arc<Limit>,
    source: Option<Source>,
    amount: usize,
}

impl Slot {
    /// The source it is counted for (`None`: only in the total).
    pub fn source(&self) -> Option<Source> {
        self.source
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut used = self.limit.used.lock().unwrap_or_else(PoisonError::into_inner);
        used.all -= self.amount;
        if let Some(source) = self.source
            && let Some(n) = used.by_source.get_mut(&source)
        {
            *n -= self.amount;
            if *n == 0 {
                used.by_source.remove(&source);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn an_address_gets_half_alone_a_quarter_after_and_the_total_holds() {
        let limit = Limit::new(8, 2);
        let a = Some(Source::of(ip("203.0.113.1")));
        let b = Some(Source::of(ip("203.0.113.2")));
        // Alone: half.
        let held: Vec<Slot> = (0..4).map(|_| limit.take(a, 1).unwrap()).collect();
        // With half in use, a quarter, which it has already.
        assert!(limit.take(a, 1).is_none(), "a fifth of one address");
        let _b = (limit.take(b, 1).unwrap(), limit.take(b, 1).unwrap());
        assert!(limit.take(b, 1).is_none(), "a third of the second address");
        let _proxy = (limit.take(None, 1).unwrap(), limit.take(None, 1).unwrap());
        assert!(limit.take(None, 1).is_none(), "the total");
        assert_eq!(limit.used(), 8);
        drop(held);
        assert_eq!(limit.used(), 4);
        let _again = limit.take(a, 2).unwrap();
        assert_eq!(limit.used(), 6);
        // Alone, more than a quarter at once fits in half.
        let big = Limit::new(100, 25);
        assert!(big.take(a, 40).is_some());
    }

    #[test]
    fn an_ipv6_client_is_counted_by_its_64() {
        let a = Source::of(ip("2001:db8:1:2:aaaa::1"));
        assert_eq!(a, Source::of(ip("2001:db8:1:2:bbbb::9")));
        assert_ne!(a, Source::of(ip("2001:db8:1:3::1")));
        // A v4-mapped address is its v4 one.
        assert_eq!(Source::of(ip("::ffff:192.0.2.1")), Source::of(ip("192.0.2.1")));
    }
}
