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
//! * It is given back when the app's connection has written it and dropped it (*delivered*,
//!   [`until_written`]; hyper keeps up to 16 pieces queued for an upstream, which stay counted).
//! * What h2 throws away (a stream the client or the app ended early) is given back when the
//!   connection has no stream open, followed on the wire (opened by the client's HEADERS with a
//!   new id, closed when both sides have ended them or either has reset one): with none open, h2
//!   holds nothing of the client's and everything is given back at once. A stream is on the wire
//!   before its first DATA byte, so no data can be held while none is open; a connection with a
//!   second upload open stays counted too high until that one ends.
//!
//! A gated connection does not get its own WINDOW_UPDATE frames read either, so its downloads
//! may pause too: only while the budget is full, and only for a connection that is itself
//! sending a body. An app that sends its answer while it reads the upload (an echo) can stand
//! still that way; while memory is over three quarters, connections that moved nothing for a
//! second and hold at least 32 KiB are ended, the largest first (crate::pressure).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::task::{Context, Poll};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::limits::{Limit, Slot, Source, Waiting};

/// What one connection may hold of uploads without a share: small forms never wait for anybody
/// (inside the 40 KiB a connection costs, crate::config::CONNECTION_COST).
pub const FREE: u64 = 16 << 10;
/// Shares are taken in pieces of this size.
pub const CHUNK: u64 = 64 << 10;
/// What a client sends before its first frame.
const PREFACE: usize = 24;

/// What a connection's service and the pressure watcher share with its gate.
#[derive(Default)]
pub struct H2Shared {
    delivered: AtomicU64,
    wait: Arc<Waiting>,
    /// The shares the gate holds now.
    held: AtomicU64,
    /// Bytes moved either way since the watcher last looked (a flag, not a clock: nothing on
    /// the path of a read or a write reads the time).
    moved: AtomicBool,
    /// Set when the watcher ends the connection (memory over three quarters); the gate then
    /// fails its reads and writes.
    ending: AtomicBool,
    /// The gate's task while it holds shares and waits to read (only such a gate is ended).
    end_waker: std::sync::Mutex<Option<std::task::Waker>>,
}

impl H2Shared {
    /// `n` bytes of a request body were polled out of `Incoming`.
    pub fn delivered(&self, n: usize) {
        self.delivered.fetch_add(n as u64, Ordering::AcqRel);
        self.wait.wake();
    }

    fn moved(&self) {
        if !self.moved.load(Ordering::Relaxed) {
            self.moved.store(true, Ordering::Relaxed);
        }
    }

    /// The shares the connection's uploads hold.
    pub fn held(&self) -> u64 {
        self.held.load(Ordering::Acquire)
    }

    /// Whether nothing moved since the last look (the watcher looks at most once per
    /// crate::pressure::STILL_FOR), and starts the next stretch.
    pub fn still(&self) -> bool {
        !self.moved.swap(false, Ordering::Relaxed)
    }

    /// Ends the connection: its gate's next read or write fails.
    pub fn end(&self) {
        self.ending.store(true, Ordering::Release);
        let waker = self.end_waker.lock().unwrap_or_else(std::sync::PoisonError::into_inner).take();
        if let Some(waker) = waker {
            waker.wake();
        }
        // A gate that waits for a share has its waker there.
        self.wait.wake();
    }

    fn ending(&self) -> bool {
        self.ending.load(Ordering::Acquire)
    }
}

fn ended() -> io::Error {
    io::Error::other("ended: memory over, uploads held without moving")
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

    /// Counts what `bytes` carry; `on_head` gets each frame's type, flags and stream.
    pub fn feed(&mut self, mut bytes: &[u8], on_head: &mut impl FnMut(u8, u8, u32)) -> Counted {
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
                    on_head(h[3], h[4], stream);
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

const DATA: u8 = 0x0;
const HEADERS: u8 = 0x1;
const RST_STREAM: u8 = 0x3;
const END_STREAM: u8 = 0x1;

/// The streams of a connection that are open, from the frames on the wire: opened by the
/// client's HEADERS with a new id, closed once both sides have sent END_STREAM or either has
/// reset it. A stream is seen before its first DATA byte, and its data stays counted while the
/// client may still send for it (an app that answered early may still read slowly). With none
/// open h2 holds nothing of the client's, however late its WINDOW_UPDATE comes.
#[derive(Debug, Default)]
struct Streams {
    /// Id, the client's side ended, the router's side ended. At most the concurrent streams:
    /// h2 resets one more at once.
    open: Vec<(u32, bool, bool)>,
    highest: u32,
}

impl Streams {
    fn client_sent(&mut self, kind: u8, flags: u8, id: u32) {
        let end = flags & END_STREAM != 0;
        match kind {
            HEADERS if id > self.highest => {
                self.highest = id;
                self.open.push((id, end, false));
            }
            HEADERS | DATA if end => self.ended(id, true),
            RST_STREAM => self.close(id),
            _ => {}
        }
    }

    fn router_sent(&mut self, kind: u8, flags: u8, id: u32) {
        match kind {
            HEADERS | DATA if flags & END_STREAM != 0 => self.ended(id, false),
            RST_STREAM => self.close(id),
            _ => {}
        }
    }

    fn ended(&mut self, id: u32, client: bool) {
        if let Some(i) = self.open.iter().position(|s| s.0 == id) {
            let s = &mut self.open[i];
            if client {
                s.1 = true;
            } else {
                s.2 = true;
            }
            if s.1 && s.2 {
                self.open.swap_remove(i);
            }
        }
    }

    fn close(&mut self, id: u32) {
        if let Some(i) = self.open.iter().position(|s| s.0 == id) {
            self.open.swap_remove(i);
        }
    }
}

/// A piece of an upload that counts as delivered when it is dropped: once the app's connection
/// has written it (hyper keeps up to 16 pieces queued for it), not when it left `Incoming`.
struct Held {
    data: Bytes,
    shared: Arc<H2Shared>,
}

impl AsRef<[u8]> for Held {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.shared.delivered(self.data.len());
    }
}

/// `data`, counted as delivered when it is dropped.
pub fn until_written(data: Bytes, shared: Arc<H2Shared>) -> Bytes {
    if data.is_empty() {
        return data;
    }
    Bytes::from_owner(Held { data, shared })
}

/// A client's HTTP/2 stream with what it sends counted and bounded.
pub struct H2Gate<S> {
    inner: S,
    reads: Frames,
    writes: Frames,
    streams: Streams,
    /// What was received when no stream was open: given back, h2 holds none of it.
    idle_mark: u64,
    received: u64,
    shared: Arc<H2Shared>,
    limit: Arc<Limit>,
    source: Option<Source>,
    slots: Vec<Slot>,
    taken: u64,
    /// The waker last left in `H2Shared::end_waker` (it is taken only when the connection ends).
    end_parked: Option<std::task::Waker>,
    /// More streams open than this ends the connection (see [`H2Gate::new`]).
    most_open: usize,
}

impl<S> H2Gate<S> {
    /// `max_streams`: the concurrent streams h2 allows. h2 resets the ones over it, but after
    /// our GOAWAY (a replacement's drain) it ignores new HEADERS without a reset, so their ids
    /// would stay in the list: more than twice `max_streams` open ends the connection.
    pub fn new(inner: S, shared: Arc<H2Shared>, limit: Arc<Limit>, source: Option<Source>, max_streams: u32) -> Self {
        Self {
            inner,
            reads: Frames::new(PREFACE),
            writes: Frames::new(0),
            streams: Streams::default(),
            idle_mark: 0,
            received: 0,
            shared,
            limit,
            source,
            slots: Vec::new(),
            taken: 0,
            end_parked: None,
            most_open: 2 * max_streams as usize,
        }
    }

    /// What the connection holds beyond [`FREE`] now.
    fn needed(&mut self) -> u64 {
        if self.streams.open.is_empty() {
            self.idle_mark = self.received;
        }
        let delivered = self.shared.delivered.load(Ordering::Acquire);
        let given_back = delivered.max(self.idle_mark);
        self.received.saturating_sub(given_back).saturating_sub(FREE)
    }

    /// Gives back the pieces beyond `needed`.
    fn give_back(&mut self, needed: u64) {
        let before = self.taken;
        while let Some(last) = self.slots.last() {
            let amount = last.amount() as u64;
            if self.taken - amount < needed {
                break;
            }
            self.taken -= amount;
            self.slots.pop();
        }
        if self.taken != before {
            self.shared.held.store(self.taken, Ordering::Release);
        }
    }

    /// After the router wrote: what it gave back (a WINDOW_UPDATE, the end of the last open
    /// stream) goes back now, as the client may send nothing more that would wake the reading.
    fn wrote(&mut self) {
        if !self.slots.is_empty() {
            let needed = self.needed();
            self.give_back(needed);
        }
        self.shared.moved();
    }

    /// Gives back shares no longer needed; `false` if more is needed than can be had now (the
    /// task is woken when it may be).
    fn settle(&mut self, cx: &Context<'_>) -> bool {
        // Nothing held and no more received than is free, whatever was delivered: nothing to
        // take or give back (every request without a body).
        if self.taken == 0 {
            if self.streams.open.is_empty() {
                self.idle_mark = self.received;
            }
            if self.received.saturating_sub(self.idle_mark) <= FREE {
                return true;
            }
        }
        let before = self.taken;
        for _ in 0..2 {
            let needed = self.needed();
            self.give_back(needed);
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
                if self.taken != before {
                    self.shared.held.store(self.taken, Ordering::Release);
                }
                return true;
            }
            // Delivered meanwhile? The waker is in place now: look once more.
        }
        if self.taken != before {
            self.shared.held.store(self.taken, Ordering::Release);
        }
        false
    }
}

impl<S> H2Gate<S> {
    /// `Pending`, with the task's waker left for [`H2Shared::end`] (only a gate that holds
    /// shares can be ended; once per task), or the end if it came meanwhile.
    fn pending<T>(&mut self, cx: &Context<'_>) -> Poll<io::Result<T>> {
        if self.taken > 0 && !self.end_parked.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            let mut slot = self.shared.end_waker.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            *slot = Some(cx.waker().clone());
            drop(slot);
            self.end_parked = Some(cx.waker().clone());
        }
        // Ended before the waker was in place: it was not woken.
        if self.shared.ending() { Poll::Ready(Err(ended())) } else { Poll::Pending }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for H2Gate<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.shared.ending() {
            return Poll::Ready(Err(ended()));
        }
        if !this.settle(cx) {
            return this.pending(cx);
        }
        let before = buf.filled().len();
        let Poll::Ready(read) = Pin::new(&mut this.inner).poll_read(cx, buf) else {
            return this.pending(cx);
        };
        read?;
        let streams = &mut this.streams;
        let read = &buf.filled()[before..];
        this.received += this.reads.feed(read, &mut |k, f, id| streams.client_sent(k, f, id)).data;
        if this.streams.open.len() > this.most_open {
            return Poll::Ready(Err(io::Error::other("more HTTP/2 streams open than allowed")));
        }
        if !read.is_empty() {
            this.shared.moved();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for H2Gate<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.shared.ending() {
            return Poll::Ready(Err(ended()));
        }
        let Poll::Ready(n) = Pin::new(&mut this.inner).poll_write(cx, buf)? else {
            return this.pending(cx);
        };
        let streams = &mut this.streams;
        this.writes.feed(&buf[..n], &mut |k, f, id| streams.router_sent(k, f, id));
        if n > 0 {
            this.wrote();
        }
        Poll::Ready(Ok(n))
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.shared.ending() {
            return Poll::Ready(Err(ended()));
        }
        let Poll::Ready(n) = Pin::new(&mut this.inner).poll_write_vectored(cx, bufs)? else {
            return this.pending(cx);
        };
        let mut left = n;
        for b in bufs {
            if left == 0 {
                break;
            }
            let k = left.min(b.len());
            let streams = &mut this.streams;
            this.writes.feed(&b[..k], &mut |k, f, id| streams.router_sent(k, f, id));
            left -= k;
        }
        if n > 0 {
            this.wrote();
        }
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.shared.ending() {
            return Poll::Ready(Err(ended()));
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => this.pending(cx),
            ready => ready,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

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
                let c = frames.feed(piece, &mut |_, _, _| {});
                total.data += c.data;
                total.window += c.window;
            }
            assert_eq!(total, Counted { data: 1300, window: 70_000 }, "in pieces of {cut}");
        }
    }

    /// A gate that holds shares and waits to read is woken when the watcher ends it, and fails.
    #[tokio::test]
    async fn an_ended_gate_is_woken_and_fails() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let limit = Limit::new(1 << 20);
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new(server, shared.clone(), limit.clone(), None, 100);
        let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        bytes.extend(frame(HEADERS, 1, &[0; 20]));
        bytes.extend(frame(0x0, 1, &vec![7; 2 * FREE as usize]));
        client.write_all(&bytes).await.unwrap();
        let mut buf = vec![0u8; bytes.len()];
        gate.read_exact(&mut buf).await.unwrap();
        let reader = tokio::spawn(async move {
            let mut more = [0u8; 16];
            let read = gate.read(&mut more).await;
            (read, gate.taken)
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(limit.used() > 0, "holds shares");
        shared.end();
        let (read, taken) = tokio::time::timeout(Duration::from_secs(1), reader).await.unwrap().unwrap();
        assert!(read.is_err(), "the read fails");
        assert!(taken > 0);
        drop(client);
    }

    /// A client that sends without a pause: the gate stalls waiting for a share, not in a read.
    #[tokio::test]
    async fn an_ended_gate_that_waits_for_a_share_is_woken_and_fails() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let limit = Limit::new(CHUNK as usize);
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new(server, shared.clone(), limit.clone(), None, 100);
        let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        bytes.extend(frame(HEADERS, 1, &[0; 20]));
        bytes.extend(frame(0x0, 1, &vec![7; (FREE + CHUNK + 1) as usize]));
        client.write_all(&bytes).await.unwrap();
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; 1 << 20];
            loop {
                if let Err(e) = gate.read(&mut buf).await {
                    return e;
                }
            }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(limit.used(), CHUNK as usize, "one share, waiting for the second");
        shared.end();
        tokio::time::timeout(Duration::from_secs(1), reader).await.unwrap().unwrap();
        drop(client);
    }

    /// Stalled in a flush (a client that reads nothing), with uploads held.
    #[tokio::test]
    async fn an_ended_gate_stalled_in_a_flush_is_woken_and_fails() {
        struct Stuck;
        impl AsyncRead for Stuck {
            fn poll_read(self: Pin<&mut Self>, _: &mut Context<'_>, _: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        impl AsyncWrite for Stuck {
            fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, _: &[u8]) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
            fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }
        let limit = Limit::new(1 << 20);
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new(Stuck, shared.clone(), limit.clone(), None, 100);
        gate.streams.client_sent(HEADERS, 0, 1);
        gate.received = FREE + 1;
        assert!(gate.settle(&Context::from_waker(std::task::Waker::noop())));
        let flushing =
            tokio::spawn(async move { std::future::poll_fn(|cx| Pin::new(&mut gate).poll_flush(cx)).await.is_err() });
        tokio::time::sleep(Duration::from_millis(50)).await;
        shared.end();
        assert!(tokio::time::timeout(Duration::from_secs(1), flushing).await.unwrap().unwrap());
    }

    #[test]
    fn what_is_held_is_taken_from_the_budget_beyond_the_free_part() {
        let limit = Limit::new(1 << 20);
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new((), shared.clone(), limit.clone(), None, 100);
        let waker = std::task::Waker::noop();
        let cx = Context::from_waker(waker);
        gate.streams.client_sent(HEADERS, 0, 1);
        gate.received = FREE;
        assert!(gate.settle(&cx) && limit.used() == 0, "the free part");
        gate.received = FREE + 1;
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), CHUNK as usize, "one piece");
        // Delivered: given back.
        shared.delivered(10);
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), 0);
        // Delivered is what the app's connection has written: what hyper keeps queued for it
        // stays counted.
        gate.received = FREE + 3 * CHUNK;
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), 3 * CHUNK as usize);
        let piece = until_written(Bytes::from(vec![0u8; 2 * CHUNK as usize]), shared.clone());
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), 3 * CHUNK as usize, "queued, not yet written");
        drop(piece);
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), CHUNK as usize);
    }

    #[test]
    fn streams_close_once_both_sides_ended_or_one_reset() {
        let mut s = Streams::default();
        s.client_sent(HEADERS, 0, 1); // an upload
        s.client_sent(HEADERS, END_STREAM, 3); // a GET
        s.router_sent(HEADERS, END_STREAM, 1); // answered early: the client may still send
        assert_eq!(s.open.len(), 2);
        s.router_sent(DATA, END_STREAM, 3);
        assert_eq!(s.open.iter().map(|x| x.0).collect::<Vec<_>>(), [1]);
        s.client_sent(HEADERS, END_STREAM, 1); // trailers of an old stream do not open one
        assert!(s.open.is_empty());
        s.client_sent(HEADERS, 0, 5);
        s.router_sent(RST_STREAM, 0, 5);
        assert!(s.open.is_empty(), "reset by the router");
        s.client_sent(HEADERS, 0, 7);
        s.client_sent(RST_STREAM, 0, 7);
        assert!(s.open.is_empty(), "reset by the client");
        s.client_sent(HEADERS, 0, 5);
        assert!(s.open.is_empty(), "an old id opens nothing");
    }

    #[test]
    fn a_connection_without_open_streams_holds_nothing() {
        let limit = Limit::new(1 << 20);
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new((), shared, limit.clone(), None, 100);
        let cx = Context::from_waker(std::task::Waker::noop());
        gate.streams.client_sent(HEADERS, 0, 1);
        gate.received = FREE + (512 << 10);
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), 512 << 10);
        // Answered 413 early and reset: h2 throws the data away and gives no credit back yet.
        gate.streams.router_sent(HEADERS, END_STREAM, 1);
        gate.streams.router_sent(RST_STREAM, 0, 1);
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), 0);
        // What arrives for no open stream is not counted either.
        gate.received += 100 << 10;
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), 0);
    }

    /// A client that goes on opening streams h2 no longer answers (after our GOAWAY).
    #[test]
    fn a_client_that_opens_streams_nobody_answers_is_ended() {
        let mut bytes = vec![0u8; PREFACE];
        for id in (1..=401u32).step_by(2) {
            // HEADERS, no END_STREAM, an empty block (h2 would not parse it; the gate counts).
            bytes.extend_from_slice(&[0, 0, 0, HEADERS, 0x4]);
            bytes.extend_from_slice(&id.to_be_bytes());
        }
        let inner = std::io::Cursor::new(bytes);
        let mut gate = H2Gate::new(inner, Arc::default(), Limit::new(1 << 20), None, 100);
        let cx = &mut Context::from_waker(std::task::Waker::noop());
        let mut buf = [0u8; 64];
        let mut ended = None;
        for _ in 0..1000 {
            let mut read = ReadBuf::new(&mut buf);
            match Pin::new(&mut gate).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) if read.filled().is_empty() => break,
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    ended = Some(e);
                    break;
                }
                Poll::Pending => panic!("nothing to wait for"),
            }
        }
        assert!(ended.is_some(), "201 streams open with 100 allowed end the connection");
        assert_eq!(gate.streams.open.len(), 201);
    }

    #[test]
    fn a_full_budget_stops_the_reading_until_a_share_is_free() {
        let limit = Limit::new(CHUNK as usize);
        let other = limit.take(None, CHUNK as usize).unwrap();
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new((), shared.clone(), limit.clone(), None, 100);
        let waker = std::task::Waker::noop();
        let cx = Context::from_waker(waker);
        gate.streams.client_sent(HEADERS, 0, 1);
        gate.received = FREE + 1;
        assert!(!gate.settle(&cx), "nothing free");
        drop(other);
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), CHUNK as usize);
        drop(gate);
        assert_eq!(limit.used(), 0, "given back with the connection");
    }
}
