//! What a response's bytes hold of the request budget while they wait to be written
//! (fleet-protocol.md "The routers bound themselves").
//!
//! Each piece of a body the app sends carries its share: it is counted from the moment the
//! router has read it from the app until hyper (HTTP/1.1) or h2 (HTTP/2) has written it to the
//! client's TLS session and dropped it. So a send buffer costs what it holds, not what it might
//! hold: a fast client holds a few KiB, one that does not read at most its stream's send buffer
//! (crate::config::H2_SEND_BUFFER) or hyper's write buffer, and all of them together at most the
//! budget (by address, crate::limits). With no share, the body waits (its app is not read) until
//! a piece is written or a share is free.
//!
//! A response with nothing waiting to be written may always send one piece: so it is never
//! stopped by others, at worst it goes one piece at a time (at most one read of the app beyond
//! the shares). Beyond that, shares are taken in steps of [`STEP`] and counted in an atomic
//! beside them, so a piece costs no lock while the client keeps up; [`PIECE`] more than needed
//! stays, and the shares stay until the last piece of the response is dropped, also after its
//! body ended.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::Context;

use bytes::Bytes;

use crate::limits::{Limit, Slot, Source, Waiting};

/// Shares are taken in steps of this size.
pub const STEP: usize = 16 << 10;
/// Kept beyond what is needed.
pub const PIECE: usize = 64 << 10;

/// What a response's pieces not yet written hold, and the shares that cover it.
#[derive(Default)]
struct Outstanding {
    bytes: AtomicUsize,
    /// The body waits for a piece to be dropped.
    parked: AtomicBool,
    wait: Arc<Waiting>,
    slots: Mutex<Vec<Slot>>,
}

/// One piece of a body on its way to the client.
struct Piece {
    data: Bytes,
    out: Arc<Outstanding>,
}

impl AsRef<[u8]> for Piece {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for Piece {
    fn drop(&mut self) {
        self.out.bytes.fetch_sub(self.data.len(), Ordering::AcqRel);
        if self.out.parked.swap(false, Ordering::AcqRel) {
            self.out.wait.wake();
        }
    }
}

/// The shares of one response.
pub struct Shares {
    limit: Arc<Limit>,
    source: Option<Source>,
    /// Made at the first piece that is counted: an answer of one piece allocates nothing.
    out: Option<Arc<Outstanding>>,
    taken: usize,
}

impl Shares {
    pub fn new(limit: Arc<Limit>, source: Option<Source>) -> Self {
        Self { limit, source, out: None, taken: 0 }
    }

    /// Nothing of this answer waits to be written: its last piece needs no share and no count.
    pub fn idle(&self) -> bool {
        self.out.as_ref().is_none_or(|o| o.bytes.load(Ordering::Acquire) == 0)
    }

    /// Whether a piece of `len` bytes may go now; `false`: the task is woken when it may.
    pub fn ready(&mut self, len: usize, cx: &Context<'_>) -> bool {
        let Some(outstanding) = self.out.clone() else {
            // Nothing counted yet: the first piece goes.
            return true;
        };
        for _ in 0..2 {
            let out = outstanding.bytes.load(Ordering::Acquire);
            let need = out + len;
            // Nothing to take and nothing to give back: no lock.
            if (out == 0 || need <= self.taken) && self.taken < need + PIECE {
                return true;
            }
            let mut slots = outstanding.slots.lock().unwrap_or_else(PoisonError::into_inner);
            while let Some(last) = slots.last() {
                let amount = last.amount();
                if self.taken - amount < need + PIECE {
                    break;
                }
                self.taken -= amount;
                slots.pop();
            }
            if out == 0 || need <= self.taken {
                return true;
            }
            let ask = (need - self.taken).next_multiple_of(STEP);
            if let Some(slot) = self.limit.take_or_wait(self.source, ask, &outstanding.wait, cx.waker()) {
                slots.push(slot);
                self.taken += ask;
                return true;
            }
            drop(slots);
            // Or a piece written meanwhile: woken by its drop too, then look again. A swap, not a
            // store: `Piece::drop` subtracts and then swaps `parked` too, and two read-modify-writes
            // of one word are ordered, so either the drop sees `true` and wakes, or the look
            // again below sees the smaller count. (A plain store could still sit in this core's
            // store buffer while the old count is read, and the drop would wake nobody.)
            outstanding.wait.park(cx.waker());
            outstanding.parked.swap(true, Ordering::AcqRel);
        }
        false
    }

    /// `data`, carrying its share until it is dropped (after [`Self::ready`] said yes).
    pub fn carry(&mut self, data: Bytes) -> Bytes {
        if data.is_empty() {
            return data;
        }
        let out = self.out.get_or_insert_with(Arc::default).clone();
        out.bytes.fetch_add(data.len(), Ordering::AcqRel);
        Bytes::from_owner(Piece { data, out })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_piece_holds_its_share_until_it_is_dropped_also_after_the_body() {
        let limit = Limit::new(1 << 20);
        let cx = Context::from_waker(std::task::Waker::noop());
        let mut shares = Shares::new(limit.clone(), None);
        assert!(shares.ready(10_000, &cx));
        let a = shares.carry(Bytes::from(vec![1u8; 10_000]));
        assert_eq!(limit.used(), 0, "the first piece of nothing waiting goes without");
        assert!(shares.ready(PIECE, &cx));
        let b = shares.carry(Bytes::from(vec![2u8; PIECE]));
        assert_eq!(limit.used(), (10_000 + PIECE).next_multiple_of(STEP));
        assert_eq!(&a[..3], &[1, 1, 1]);
        drop(shares);
        assert_eq!(limit.used(), (10_000 + PIECE).next_multiple_of(STEP), "pieces not yet written keep their share");
        drop(a);
        drop(b);
        assert_eq!(limit.used(), 0);
    }

    #[test]
    fn a_client_that_keeps_up_holds_one_piece_and_one_that_does_not_waits() {
        let limit = Limit::new(4 * PIECE);
        let cx = Context::from_waker(std::task::Waker::noop());
        let mut shares = Shares::new(limit.clone(), None);
        for _ in 0..100 {
            assert!(shares.ready(16 << 10, &cx));
            drop(shares.carry(Bytes::from(vec![0u8; 16 << 10])));
        }
        assert_eq!(limit.used(), 0, "nothing waits: nothing is taken");
        let mut kept = Vec::new();
        while shares.ready(16 << 10, &cx) {
            kept.push(shares.carry(Bytes::from(vec![0u8; 16 << 10])));
        }
        assert_eq!(kept.len(), 16, "the whole budget, then it waits");
        kept.truncate(15);
        assert!(shares.ready(16 << 10, &cx), "a piece written makes room");
        kept.clear();
        assert!(shares.ready(1 << 20, &cx), "with nothing waiting one piece goes, however large");
    }
}
