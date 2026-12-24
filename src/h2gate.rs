//! What an HTTP/2 client may make the router hold of its uploads (fleet-protocol.md "The routers
//! bound themselves").
//!
//! The flow-control windows are `main`'s (or larger): credit once granted stays granted, so no
//! window bounds memory, only the number of connections times the window would. The bound is
//! one layer below, where hyper cannot be asked but can be made to wait: between the TLS stream
//! and hyper, [`H2Gate`] follows the frames in the plaintext both ways.
//!
//! * The payload of every DATA frame the client sends is *received*, and taken from the budget
//!   of what requests hold (crate::limits, by the client's address) beyond [`FREE`] a
//!   connection: with no share left, the next `poll_read` answers `Pending` and is woken when a
//!   share is free or when the router has taken bytes out of the connection. What the router
//!   does not read stays with the client.
//! * It is given back when the router's service has polled it out of `Incoming` (*delivered*,
//!   [`H2Shared::delivered`]), or, for data h2 throws away (a stream the client or the app
//!   ended early), when h2 gives the connection's credit back: the WINDOW_UPDATE frames of
//!   stream 0 that the router writes, less the one that raises the window from 65 535 to its
//!   size at the start. Whichever of the two says more counts; both say at most what was really
//!   given back, so what is counted as held is never less than what h2 holds.
//!
//! A gated connection does not get its own WINDOW_UPDATE frames read either, so its downloads
//! may pause too: only while the budget is full, and only for a connection that is itself
//! sending a body.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll, ready};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::limits::{Limit, Slot, Source, Waiting};

/// What one connection may hold of uploads without a share: small forms never wait for anybody
/// (inside the 40 KiB a connection costs, crate::config::CONNECTION_COST).
pub const FREE: u64 = 16 << 10;
/// Shares are taken in pieces of this size.
pub const CHUNK: u64 = 64 << 10;
/// What a client sends before its first frame.
const PREFACE: usize = 24;
/// The connection window every HTTP/2 connection starts with (RFC 9113 6.9.2).
const INITIAL_WINDOW: u64 = 65_535;

/// What a connection's service tells its gate.
#[derive(Default)]
pub struct H2Shared {
    delivered: AtomicU64,
    wait: Arc<Waiting>,
}

impl H2Shared {
    /// `n` bytes of a request body were polled out of `Incoming`.
    pub fn delivered(&self, n: usize) {
        self.delivered.fetch_add(n as u64, Ordering::AcqRel);
        self.wait.wake();
    }
}

/// What a stretch of frames carried.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Counted {
    /// Payload bytes of DATA frames (padding included).
    pub data: u64,
    /// The increments of WINDOW_UPDATE frames for the connection (stream 0).
    pub window: u64,
}

/// Follows HTTP/2 frames through a byte stream cut anywhere.
#[derive(Debug)]
pub struct Frames {
    skip: usize,
    head: [u8; 9],
    have: usize,
    /// Payload bytes of the current frame still to come.
    left: usize,
    kind: Kind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Data,
    ConnectionWindow { value: u32, have: u8 },
    Other,
}

impl Frames {
    /// After `skip` bytes that are not frames (the client's preface).
    pub fn new(skip: usize) -> Self {
        Self { skip, head: [0; 9], have: 0, left: 0, kind: Kind::Other }
    }

    pub fn feed(&mut self, mut bytes: &[u8]) -> Counted {
        let mut out = Counted::default();
        while !bytes.is_empty() {
            if self.skip > 0 {
                let n = self.skip.min(bytes.len());
                self.skip -= n;
                bytes = &bytes[n..];
            } else if self.left > 0 {
                let n = self.left.min(bytes.len());
                match &mut self.kind {
                    Kind::Data => out.data += n as u64,
                    Kind::ConnectionWindow { value, have } => {
                        for &b in &bytes[..n] {
                            if *have < 4 {
                                *value = (*value << 8) | u32::from(b);
                                *have += 1;
                                if *have == 4 {
                                    out.window += u64::from(*value & 0x7fff_ffff);
                                }
                            }
                        }
                    }
                    Kind::Other => {}
                }
                self.left -= n;
                bytes = &bytes[n..];
            } else {
                let n = (9 - self.have).min(bytes.len());
                self.head[self.have..self.have + n].copy_from_slice(&bytes[..n]);
                self.have += n;
                bytes = &bytes[n..];
                if self.have == 9 {
                    self.have = 0;
                    let h = &self.head;
                    self.left = (usize::from(h[0]) << 16) | (usize::from(h[1]) << 8) | usize::from(h[2]);
                    let stream = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
                    self.kind = match h[3] {
                        0x0 => Kind::Data,
                        0x8 if stream == 0 => Kind::ConnectionWindow { value: 0, have: 0 },
                        _ => Kind::Other,
                    };
                }
            }
        }
        out
    }
}

/// A client's HTTP/2 stream with what it sends counted and bounded.
pub struct H2Gate<S> {
    inner: S,
    reads: Frames,
    writes: Frames,
    received: u64,
    window_given: u64,
    /// The first connection WINDOW_UPDATE raises the window to its size; it gives nothing back.
    window_raise: u64,
    shared: Arc<H2Shared>,
    limit: Arc<Limit>,
    source: Option<Source>,
    slots: Vec<Slot>,
    taken: u64,
}

impl<S> H2Gate<S> {
    /// `connection_window`: the window the router announces for the connection.
    pub fn new(
        inner: S,
        shared: Arc<H2Shared>,
        limit: Arc<Limit>,
        source: Option<Source>,
        connection_window: u32,
    ) -> Self {
        Self {
            inner,
            reads: Frames::new(PREFACE),
            writes: Frames::new(0),
            received: 0,
            window_given: 0,
            window_raise: u64::from(connection_window).saturating_sub(INITIAL_WINDOW),
            shared,
            limit,
            source,
            slots: Vec::new(),
            taken: 0,
        }
    }

    /// What the connection holds beyond [`FREE`] now.
    fn needed(&self) -> u64 {
        let delivered = self.shared.delivered.load(Ordering::Acquire);
        let given_back = delivered.max(self.window_given.saturating_sub(self.window_raise));
        self.received.saturating_sub(given_back).saturating_sub(FREE)
    }

    /// Gives back shares no longer needed; `false` if more is needed than can be had now (the
    /// task is woken when it may be).
    fn settle(&mut self, cx: &Context<'_>) -> bool {
        for _ in 0..2 {
            let needed = self.needed();
            while let Some(last) = self.slots.last() {
                let amount = last.amount() as u64;
                if self.taken - amount < needed {
                    break;
                }
                self.taken -= amount;
                self.slots.pop();
            }
            // One piece at a time, so that what is no longer needed goes back piece by piece.
            while needed > self.taken {
                match self.limit.take_or_wait(self.source, CHUNK as usize, &self.shared.wait, cx.waker()) {
                    Some(slot) => {
                        self.taken += CHUNK;
                        self.slots.push(slot);
                    }
                    None => break,
                }
            }
            if needed <= self.taken {
                return true;
            }
            // Delivered meanwhile? The waker is in place now: look once more.
        }
        false
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for H2Gate<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.settle(cx) {
            return Poll::Pending;
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        this.received += this.reads.feed(&buf.filled()[before..]).data;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for H2Gate<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let n = ready!(Pin::new(&mut this.inner).poll_write(cx, buf))?;
        this.window_given += this.writes.feed(&buf[..n]).window;
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let n = ready!(Pin::new(&mut this.inner).poll_write_vectored(cx, bufs))?;
        let mut left = n;
        for b in bufs {
            if left == 0 {
                break;
            }
            let k = left.min(b.len());
            this.window_given += this.writes.feed(&b[..k]).window;
            left -= k;
        }
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut f = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, 0];
        f.extend_from_slice(&stream.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn data_and_connection_credit_are_counted_however_the_bytes_are_cut() {
        let mut stream = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        stream.extend(frame(0x4, 0, &[0; 6])); // SETTINGS
        stream.extend(frame(0x1, 1, &[0; 20])); // HEADERS
        stream.extend(frame(0x0, 1, &[7; 1000])); // DATA
        stream.extend(frame(0x8, 1, &500u32.to_be_bytes())); // a stream's WINDOW_UPDATE
        stream.extend(frame(0x8, 0, &(0x8000_0000u32 | 70_000).to_be_bytes())); // reserved bit set
        stream.extend(frame(0x0, 3, &[])); // empty DATA
        stream.extend(frame(0x0, 3, &[1; 300]));
        for cut in [1, 2, 7, 9, 10, 100, stream.len()] {
            let mut frames = Frames::new(PREFACE);
            let mut total = Counted::default();
            for piece in stream.chunks(cut) {
                let c = frames.feed(piece);
                total.data += c.data;
                total.window += c.window;
            }
            assert_eq!(total, Counted { data: 1300, window: 70_000 }, "in pieces of {cut}");
        }
    }

    #[test]
    fn what_is_held_is_taken_from_the_budget_beyond_the_free_part() {
        let limit = Limit::new(1 << 20);
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new((), shared.clone(), limit.clone(), None, 1 << 20);
        let waker = std::task::Waker::noop();
        let cx = Context::from_waker(waker);
        gate.received = FREE;
        assert!(gate.settle(&cx) && limit.used() == 0, "the free part");
        gate.received = FREE + 1;
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), CHUNK as usize, "one piece");
        // Delivered: given back.
        shared.delivered(10);
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), 0);
        // The credit h2 gives back counts, less the raise to the window's size.
        gate.received = FREE + 3 * CHUNK;
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), 3 * CHUNK as usize);
        gate.window_given = (1 << 20) - INITIAL_WINDOW + 2 * CHUNK;
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), CHUNK as usize);
    }

    #[test]
    fn a_full_budget_stops_the_reading_until_a_share_is_free() {
        let limit = Limit::new(CHUNK as usize);
        let other = limit.take(None, CHUNK as usize).unwrap();
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new((), shared.clone(), limit.clone(), None, 1 << 20);
        let waker = std::task::Waker::noop();
        let cx = Context::from_waker(waker);
        gate.received = FREE + 1;
        assert!(!gate.settle(&cx), "nothing free");
        drop(other);
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), CHUNK as usize);
        drop(gate);
        assert_eq!(limit.used(), 0, "given back with the connection");
    }
}
