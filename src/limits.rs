//! Caps on what clients make the router hold, from its memory limit (fleet-protocol.md "The
//! routers bound themselves"): connections and requests in flight, all together and per client
//! address.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Waker;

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

/// Whether one client address that holds `mine` of a cap may take `cost` more while `used` of
/// it is in use (fleet-protocol.md "The routers bound themselves"): up to `alone` while less than
/// that is in use, and above that at most a quarter of what is still free. Where `alone` is half,
/// the first comer gets half, the next ones 10, 8, 6.4 %: four addresses that take all they can
/// get leave a quarter of the cap to everybody else. The cap itself is checked apart.
pub fn source_may_take(cap: usize, alone: usize, used: usize, mine: usize, cost: usize) -> bool {
    let allowed = if used < alone { alone } else { (cap - used.min(cap)) / 4 };
    mine + cost <= allowed
}

/// An amount (connections, or bytes requests may hold) counted all together (`total`) and per
/// [`Source`] ([`source_may_take`]).
pub struct Limit {
    total: usize,
    /// What one address may have while less than that is in use.
    alone: usize,
    used: Mutex<Used>,
    tight: Tight,
}

/// Whether more than three quarters are in use. On a cache line of its own: every HTTP/2 connection reads it, and it is
/// written when it changes.
#[derive(Default)]
#[repr(align(64))]
struct Tight(AtomicBool);

#[derive(Default)]
struct Used {
    all: usize,
    by_source: HashMap<Source, usize>,
    /// Who waits for a share ([`Limit::take_or_wait`]), in order: what is given back wakes the
    /// first that fit, and only those.
    waiting: VecDeque<Arc<Waiting>>,
}

/// One that waits for a share: a task's waker and what it asks for.
#[derive(Default)]
pub struct Waiting {
    waker: Mutex<Option<Waker>>,
    /// Whether there is a waker.
    parked: AtomicBool,
    ask: Mutex<(Option<Source>, usize)>,
    queued: AtomicBool,
}

impl Waiting {
    /// `waker` is woken at the next [`Self::wake`] (also when it is not queued for a share).
    pub fn park(&self, waker: &Waker) {
        let mut w = self.waker.lock().unwrap_or_else(PoisonError::into_inner);
        if !w.as_ref().is_some_and(|w| w.will_wake(waker)) {
            *w = Some(waker.clone());
        }
        self.parked.store(true, Ordering::SeqCst);
    }

    /// Wakes the task, if it waits.
    pub fn wake(&self) {
        let waker = {
            let mut waker = self.waker.lock().unwrap_or_else(PoisonError::into_inner);
            self.parked.store(false, Ordering::Relaxed);
            waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// [`Self::wake`] after something changed that the task looks at once it is parked, both with `SeqCst`: no lock
    /// while nobody waits.
    pub fn wake_if_parked(&self) {
        if self.parked.load(Ordering::SeqCst) {
            self.wake();
        }
    }
}

impl Limit {
    /// One address alone gets half of it.
    pub fn new(total: usize) -> Arc<Self> {
        Self::with_alone(total, total.div_ceil(2))
    }

    /// One address alone gets `alone` of it.
    pub fn with_alone(total: usize, alone: usize) -> Arc<Self> {
        Arc::new(Self { total, alone, used: Mutex::new(Used::default()), tight: Tight::default() })
    }

    /// Whether `amount` more fits for `source` while `all` is in use.
    fn fits(&self, used: &Used, all: usize, source: Option<Source>, amount: usize) -> bool {
        let mine = |s: Source| used.by_source.get(&s).copied().unwrap_or(0);
        all + amount <= self.total
            && source.is_none_or(|s| source_may_take(self.total, self.alone, all, mine(s), amount))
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
            let may_take = |mine| source_may_take(self.total, self.alone, all - amount, mine, amount);
            match used.by_source.entry(source) {
                Entry::Occupied(mut mine) if may_take(*mine.get()) => *mine.get_mut() += amount,
                Entry::Vacant(none) if may_take(0) => _ = none.insert(amount),
                _ => return None,
            }
        }
        used.all = all;
        self.note(all);
        Some(Slot { limit: self.clone(), source, amount, with: None })
    }

    /// [`Self::take`], or `None` with `waiting` queued: `waker` is woken once the share may
    /// fit.
    pub fn take_or_wait(
        self: &Arc<Self>,
        source: Option<Source>,
        amount: usize,
        waiting: &Arc<Waiting>,
        waker: &Waker,
    ) -> Option<Slot> {
        if let Some(slot) = self.take(source, amount) {
            return Some(slot);
        }
        let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
        waiting.park(waker);
        *waiting.ask.lock().unwrap_or_else(PoisonError::into_inner) = (source, amount);
        if !waiting.queued.swap(true, Ordering::AcqRel) {
            used.waiting.push_back(waiting.clone());
        }
        // Given back between the try and the queue: look again.
        let fits_now = self.fits(&used, used.all, source, amount);
        drop(used);
        if fits_now {
            waiting.wake();
        }
        None
    }

    /// [`Self::take`], waiting in the queue (in the order they came, the first that fit) until
    /// it fits.
    pub async fn take_in_turn(self: &Arc<Self>, source: Option<Source>, amount: usize) -> Slot {
        let waiting = Arc::new(Waiting::default());
        // Given up (a timeout dropped this future): out of the queue now, not at the next share
        // given back.
        let leave = Leave { limit: self, waiting: &waiting };
        let slot = std::future::poll_fn(|cx| match self.take_or_wait(source, amount, &waiting, cx.waker()) {
            Some(slot) => std::task::Poll::Ready(slot),
            None => std::task::Poll::Pending,
        })
        .await;
        std::mem::forget(leave);
        slot
    }

    /// `all` is in use now (under the lock).
    fn note(&self, all: usize) {
        let tight = all > self.total / 4 * 3;
        if tight != self.tight.0.load(Ordering::Relaxed) {
            self.tight.0.store(tight, Ordering::Relaxed);
        }
    }

    /// Whether more than three quarters are in use.
    pub fn tight(&self) -> bool {
        self.tight.0.load(Ordering::Relaxed)
    }

    pub fn used(&self) -> usize {
        self.used.lock().unwrap_or_else(PoisonError::into_inner).all
    }

    /// `amount` is free again; who then fits is woken.
    fn give_back(&self, source: Option<Source>, amount: usize) {
        let wake = {
            let mut used = self.used.lock().unwrap_or_else(PoisonError::into_inner);
            used.all -= amount;
            self.note(used.all);
            if let Some(source) = source
                && let Entry::Occupied(mut mine) = used.by_source.entry(source)
            {
                *mine.get_mut() -= amount;
                if *mine.get() == 0 {
                    mine.remove();
                }
            }
            next_in_line(self, &mut used)
        };
        for w in wake {
            w.wake();
        }
    }
}

/// Takes a waiter that gave up out of the queue.
struct Leave<'a> {
    limit: &'a Limit,
    waiting: &'a Arc<Waiting>,
}

impl Drop for Leave<'_> {
    fn drop(&mut self) {
        let wake = {
            let mut used = self.limit.used.lock().unwrap_or_else(PoisonError::into_inner);
            if self.waiting.queued.load(Ordering::Acquire) {
                used.waiting.retain(|w| !Arc::ptr_eq(w, self.waiting));
                Vec::new()
            } else {
                // Chosen by a share given back, and gone before it took it: the next in line.
                next_in_line(self.limit, &mut used)
            }
        };
        for w in wake {
            w.wake();
        }
    }
}

/// Out of the queue, the first that fit now, as if each took its share in turn; those that
/// left go too. They are to be woken once the lock is let go.
fn next_in_line(limit: &Limit, used: &mut Used) -> Vec<Arc<Waiting>> {
    let mut wake = Vec::new();
    let mut all = used.all;
    let mut i = 0;
    while i < used.waiting.len() && all < limit.total {
        let w = used.waiting[i].clone();
        if Arc::strong_count(&w) <= 2 {
            used.waiting.remove(i);
            w.queued.store(false, Ordering::Release);
            continue;
        }
        let (source, amount) = *w.ask.lock().unwrap_or_else(PoisonError::into_inner);
        if limit.fits(used, all, source, amount) {
            used.waiting.remove(i);
            w.queued.store(false, Ordering::Release);
            all += amount;
            wake.push(w);
        } else {
            i += 1;
        }
    }
    wake
}

/// One counted thing; given back on drop.
pub struct Slot {
    limit: Arc<Limit>,
    source: Option<Source>,
    amount: usize,
    /// What goes back with it ([`Self::with`]).
    with: Option<Box<Self>>,
}

impl Slot {
    /// The source it is counted for (`None`: only in the total).
    pub fn source(&self) -> Option<Source> {
        self.source
    }

    pub fn amount(&self) -> usize {
        self.amount
    }

    /// `other`, which another limit counts, goes back when this one does.
    pub fn with(&mut self, other: Self) {
        self.with = Some(Box::new(other));
    }

    /// Counts `to` from now on, no more than now; what it gave back wakes who then fits.
    pub fn shrink(&mut self, to: usize) {
        if to >= self.amount {
            return;
        }
        let less = self.amount - to;
        self.amount = to;
        self.limit.give_back(self.source, less);
    }

    /// Takes `other` over, so that both go back at once; or returns it, if it is counted for somebody else.
    pub fn join(&mut self, mut other: Self) -> Option<Self> {
        if self.source != other.source || !Arc::ptr_eq(&self.limit, &other.limit) {
            return Some(other);
        }
        self.amount += std::mem::take(&mut other.amount);
        None
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        // Nothing is left of one that was joined to another.
        if self.amount > 0 {
            self.limit.give_back(self.source, self.amount);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{REGISTRY_REQUESTS, REGISTRY_REQUESTS_OF_ONE};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn an_address_gets_half_alone_then_a_quarter_of_what_is_free() {
        let limit = Limit::new(100);
        let addr = |i: u8| Some(Source::of(IpAddr::from([203, 0, 113, i])));
        // A lone one gets half, not more.
        let first: Vec<Slot> = (0..50).map(|_| limit.take(addr(1), 1).unwrap()).collect();
        assert!(limit.take(addr(1), 1).is_none(), "more than half");
        // Then 10, 8, 6 (6.4) of 100: each a quarter of what is still free.
        let mut held = Vec::new();
        for (i, expect) in [(2, 10), (3, 8), (4, 6)] {
            let mut n = 0;
            while let Some(s) = limit.take(addr(i), 1) {
                held.push(s);
                n += 1;
            }
            assert_eq!(n, expect, "address {i}");
        }
        // Four greedy addresses leave room: the fifth gets in.
        assert_eq!(limit.used(), 74);
        let fifth = limit.take(addr(5), 1);
        assert!(fifth.is_some(), "a fifth address");
        // A trusted proxy counts only towards the total.
        let proxied: Vec<Slot> = std::iter::from_fn(|| limit.take(None, 1)).collect();
        assert_eq!(limit.used(), 100);
        assert_eq!(proxied.len(), 25);
        drop((first, held, proxied));
        drop(fifth);
        assert_eq!(limit.used(), 0);
        // Alone, more than a quarter at once fits in half.
        assert!(Limit::new(100).take(addr(1), 40).is_some());
    }

    #[test]
    fn a_limit_may_give_more_than_half_to_an_address_alone() {
        let limit = Limit::with_alone(90, 60);
        let addr = |i: u8| Some(Source::of(IpAddr::from([203, 0, 113, i])));
        let alone = limit.take(addr(1), 60).unwrap();
        assert!(limit.take(addr(1), 1).is_none(), "more than its share");
        // Others then get a quarter of what is still free.
        assert!(limit.take(addr(2), 8).is_none());
        let second = limit.take(addr(2), 7).unwrap();
        drop((alone, second));
        // Several addresses together get as much as one alone, and only then less.
        let four: Vec<Slot> = (1..=4).map(|i| limit.take(addr(i), 15).unwrap()).collect();
        assert!(limit.take(addr(1), 1).is_none());
        assert!(limit.take(addr(5), 7).is_some(), "one that has nothing yet");
        drop(four);
    }

    struct Count(std::sync::atomic::AtomicUsize);

    impl std::task::Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::AcqRel);
        }
    }

    /// Chosen by a share given back and gone before it took it: the next in line is told.
    #[tokio::test]
    async fn one_that_gives_up_when_chosen_passes_the_turn_on() {
        use std::task::Context;
        let limit = Limit::new(100);
        let held = limit.take(None, 100).unwrap();
        let first = Box::pin(limit.take_in_turn(None, 100));
        let mut first = Some(first);
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(first.as_mut().unwrap().as_mut().poll(cx).is_pending());
        let second = tokio::spawn({
            let limit = limit.clone();
            async move { limit.take_in_turn(None, 100).await.amount() }
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        // The first is chosen and woken, and gives up before it takes the share.
        drop(held);
        drop(first.take());
        let amount = tokio::time::timeout(std::time::Duration::from_secs(1), second).await.unwrap().unwrap();
        assert_eq!(amount, 100);
    }

    #[test]
    fn joined_slots_go_back_together() {
        let limit = Limit::new(100);
        let (one, other) = (Some(Source::of(ip("192.0.2.1"))), Some(Source::of(ip("192.0.2.2"))));
        let mut slot = limit.take(one, 10).unwrap();
        assert!(slot.join(limit.take(one, 20).unwrap()).is_none());
        assert_eq!((slot.amount(), limit.used()), (30, 30));
        let others = slot.join(limit.take(other, 5).unwrap()).unwrap();
        assert!(slot.join(Limit::new(100).take(one, 5).unwrap()).is_some(), "of another limit");
        assert_eq!((slot.amount(), limit.used()), (30, 35));
        drop(slot);
        assert_eq!(limit.used(), 5);
        drop(others);
        assert_eq!(limit.used(), 0);
        assert!(limit.take(one, 50).is_some(), "nothing is left for the address");
    }

    #[test]
    fn a_slot_goes_back_with_the_one_that_has_it() {
        let (requests, registry) = (Limit::new(100), Limit::new(10));
        let mut slot = requests.take(None, 5).unwrap();
        slot.with(registry.take(None, 1).unwrap());
        // Its upload has it too.
        let slot = Arc::new(slot);
        let upload = slot.clone();
        drop(slot);
        assert_eq!((requests.used(), registry.used()), (5, 1));
        drop(upload);
        assert_eq!((requests.used(), registry.used()), (0, 0));
        // Joined to another.
        let (mut one, mut other) = (requests.take(None, 5).unwrap(), requests.take(None, 5).unwrap());
        other.with(registry.take(None, 1).unwrap());
        assert!(one.join(other).is_none());
        drop(one);
        assert_eq!((requests.used(), registry.used()), (0, 0));
    }

    #[test]
    fn the_registrys_places_leave_some_for_the_next_address() {
        let limit = Limit::with_alone(REGISTRY_REQUESTS, REGISTRY_REQUESTS_OF_ONE);
        let mut held = Vec::new();
        let most = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10].map(|last| {
            let (source, before) = (Some(Source::of(IpAddr::from([192, 0, 2, last]))), held.len());
            held.extend(std::iter::from_fn(|| limit.take(source, 1)));
            held.len() - before
        });
        assert_eq!(most, [32, 25, 20, 16, 13, 11, 8, 7, 5, 4]);
    }

    #[test]
    fn a_shrunk_slot_gives_back_the_rest_at_once_and_its_own_at_its_end() {
        let limit = Limit::new(100);
        let mut slot = limit.take(Some(Source::of(ip("192.0.2.1"))), 50).unwrap();
        slot.shrink(20);
        assert_eq!(limit.used(), 20);
        slot.shrink(30);
        assert_eq!(limit.used(), 20, "never larger");
        drop(slot);
        assert_eq!(limit.used(), 0);
        assert!(limit.used.lock().unwrap().by_source.is_empty());
    }

    #[test]
    fn it_is_tight_over_three_quarters() {
        let limit = Limit::new(100);
        let most = limit.take(None, 75).unwrap();
        assert!(!limit.tight());
        let mut more = limit.take(None, 25).unwrap();
        assert!(limit.tight());
        more.shrink(1);
        assert!(limit.tight());
        drop(more);
        assert!(!limit.tight());
        drop(most);
    }

    #[tokio::test]
    async fn one_that_gives_up_waiting_leaves_the_queue_at_once() {
        let limit = Limit::new(100);
        let _held = limit.take(None, 100).unwrap();
        let gave_up = tokio::time::timeout(std::time::Duration::from_millis(20), limit.take_in_turn(None, 10)).await;
        assert!(gave_up.is_err());
        assert_eq!(limit.used.lock().unwrap().waiting.len(), 0);
    }

    #[test]
    fn what_is_given_back_wakes_the_first_that_fit_and_only_them() {
        let limit = Limit::new(100);
        let held = limit.take(None, 100).unwrap();
        let wait = |amount| {
            let count = Arc::new(Count(std::sync::atomic::AtomicUsize::new(0)));
            let waiting = Arc::new(Waiting::default());
            assert!(limit.take_or_wait(None, amount, &waiting, &Waker::from(count.clone())).is_none());
            (count, waiting)
        };
        // One that left is passed over.
        drop(wait(10));
        let (a, _wa) = wait(70);
        let (b, _wb) = wait(40);
        let (c, _wc) = wait(30);
        drop(held);
        // 70 fit, then 40 do not, then 30 do.
        let woken = |c: &Arc<Count>| c.0.load(Ordering::Acquire);
        assert_eq!((woken(&a), woken(&b), woken(&c)), (1, 0, 1));
        assert_eq!(limit.used.lock().unwrap().waiting.len(), 1, "the 40 still wait, the one that left is gone");
    }

    #[test]
    fn the_rule_in_numbers() {
        assert!(source_may_take(100, 50, 0, 0, 50));
        assert!(!source_may_take(100, 50, 0, 0, 51));
        assert!(source_may_take(100, 50, 49, 49, 1));
        assert!(!source_may_take(100, 50, 50, 50, 1));
        // Above half: a quarter of what is free.
        assert!(source_may_take(100, 50, 60, 0, 10));
        assert!(!source_may_take(100, 50, 60, 0, 11));
        assert!(!source_may_take(100, 50, 100, 0, 1));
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
