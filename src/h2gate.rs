//! What an HTTP/2 client may make the router hold of its uploads, and of answers that it does not
//! take (fleet-protocol.md "The routers bound themselves").
//!
//! The flow-control windows are `main`'s (or larger): credit once granted stays granted, so no
//! window bounds memory, only the number of connections times the window would. The bound is
//! one layer below, where hyper cannot be asked but can be made to wait: between the TLS stream
//! and hyper, [`H2Gate`] follows the frames in the plaintext both ways.
//!
//! * What h2 keeps of a DATA frame until somebody takes it is the whole buffer that the frame was
//!   read into (8 KiB, or a longer frame's length; frames that came into the same one share it)
//!   and a line in a list, whatever the frame's own length. [`Kept`] counts the frames and those
//!   buffers, and what they can come to is taken from the budget of what requests hold
//!   (crate::limits, by the client's address) beyond [`FREE`] a connection. It is taken before
//!   it is read: a read brings no more frames than there is room for, and with no share left for
//!   the frame that has begun, the next `poll_read` answers `Pending` and is woken when a share
//!   is free or when the router has let go of a frame. What the router does not read stays with
//!   the client.
//! * A frame is given back when the app's connection has written it and dropped it
//!   ([`Reader`]; hyper keeps up to 16 pieces queued for an upstream, which stay counted).
//!   The list stays as long as it ever was, so that part is given back with the connection.
//! * What h2 throws away (a stream the client or the app ended early) is given back when the
//!   connection has no stream open that data came for, followed on the wire (opened by the
//!   client's HEADERS with a new id, closed when both sides have ended them or either has reset
//!   one), and h2 has handed over what it has (the reading paused): then it holds nothing of
//!   the client's. A stream is on the wire before its first DATA byte, so no data can be held
//!   while none is open; a connection with a second upload open stays counted too high until
//!   that one ends.
//! * An app may answer before it has read the upload, and read on or never again: what h2 has for
//!   it stays counted as long as its body lives ([`Reader`]), also when the stream is closed and
//!   when the client's connection has ended.
//!
//! An answer is taken from the router at once too, its last piece or a head without a body, and
//! kept by h2 until the client takes it. So a request has its place among those in flight until
//! the end of its answer is on the wire ([`Place`]), not until the router is done with it; and
//! until its upload is over, which may be later.
//!
//! What h2 needed for the most streams that were open at once it keeps as long as the connection
//! lives. That is in no budget, as a browser that has loaded a page rightly has it: while memory
//! is over three quarters, connections with much of it are ended (crate::pressure).
//!
//! A gated connection does not get its own WINDOW_UPDATE frames read either, so its downloads
//! may pause too: only while the budget is full, and only for a connection that is itself
//! sending a body. An app that sends its answer while it reads the upload (an echo) can stand
//! still that way; while memory is over three quarters, connections that moved nothing for a
//! second and hold at least 32 KiB are ended, the largest first (crate::pressure).

use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf, Take};

use crate::limits::{Limit, Slot, Source, Waiting};

/// What one connection may hold of uploads without a share: a frame of the largest size, with its
/// buffer and its lines, so that small forms never wait for anybody.
pub const FREE: u64 = 17 << 10;
/// Shares are taken in pieces of this size.
pub const CHUNK: u64 = 64 << 10;
/// A frame's line in h2's list of what was not taken yet (the list never gets shorter).
const LINE: u64 = 256;
/// The head of a frame, and with it the shortest frame that h2 keeps: one byte of content.
const HEAD: usize = 9;
const SHORTEST: u64 = HEAD as u64 + 1;
/// What a client sends before its first frame.
const PREFACE: usize = 24;
/// What h2 keeps for each of the most streams that were open at once (measured with 100: 1.02 KiB).
const TABLES: u64 = 1 << 10;
/// What h2 may have of a request's head that comes in several frames, before the last of them: the fields that it
/// could read (183 KiB), and the bytes that it could not (96 KiB).
const IN_PIECES: usize = 256 << 10;
/// How many requests h2 may read ahead of what it has handed over, with those that one more read brings
/// ([`H2Gate::ahead`]).
const AHEAD: u64 = 16;
/// The longest trailers of a request on the wire, in one frame. They are not forwarded, and h2 keeps them for as long as
/// the app does not read the body; each byte may stand for a whole field of 100.
const TRAILERS: usize = 96;
/// A list of places longer than this (1.5 KiB) is not kept once it is empty.
const SHORT: usize = 32;

/// What a connection's service and the pressure watcher share with its gate.
#[derive(Default)]
pub struct H2Shared {
    /// Pieces of request bodies (the content of one DATA frame each) that were taken out of h2,
    /// and those of them that nobody holds any more.
    out: AtomicU64,
    let_go: AtomicU64,
    /// Request bodies on their way to an app ([`Reader`]).
    readers: AtomicUsize,
    wait: Arc<Waiting>,
    /// The shares the gate holds now.
    held: AtomicU64,
    /// Its shares when it ended: they go with the last piece or body that is still held.
    left: Mutex<Vec<Slot>>,
    /// Streams that wait for the end of their answer on the wire, and how many requests h2 has handed over in all:
    /// written in the connection's own task alone.
    open: AtomicUsize,
    entered: AtomicU64,
    /// Those requests that the router is done with: written under the lock of `places`.
    over: AtomicU64,
    /// Requests that were refused and whose answers h2 does not have yet ([`Refused`]).
    refused: AtomicUsize,
    /// The places of requests that were served while h2 still has their answers ([`Place`]), and
    /// how many they are.
    places: Mutex<Vec<Taken>>,
    kept: AtomicUsize,
    /// What h2 keeps for the most streams that were open at once.
    tables: AtomicU64,
    /// Bytes moved either way since the watcher last looked (a flag, not a clock: nothing on
    /// the path of a read or a write reads the time).
    moved: AtomicBool,
    /// Set when the watcher ends the connection (memory over three quarters); the gate then
    /// fails its reads and writes.
    ending: AtomicBool,
    /// The gate's task.
    waker: Mutex<Option<Waker>>,
}

fn lock<T>(what: &Mutex<T>) -> MutexGuard<'_, T> {
    what.lock().unwrap_or_else(PoisonError::into_inner)
}

impl H2Shared {
    /// A piece of a request body that was polled out of `Incoming` is dropped.
    fn let_go(&self) {
        let let_go = self.let_go.fetch_add(1, Ordering::SeqCst) + 1;
        self.wait.wake_if_parked();
        // The last one, after the whole body was taken.
        if self.holds_for_nobody() && let_go == self.out.load(Ordering::SeqCst) {
            self.look_again();
        }
    }

    /// Whether the gate has shares while no body is on its way and no answer is to come: then
    /// nothing else may make it give them back.
    fn holds_for_nobody(&self) -> bool {
        self.held() > 0 && self.open.load(Ordering::SeqCst) == 0 && self.readers.load(Ordering::SeqCst) == 0
    }

    /// Wakes the gate's task.
    fn look_again(&self) {
        let waker = lock(&self.waker).clone();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// A piece of a request body was polled out of `Incoming`, copied and dropped.
    pub fn copied(&self) {
        self.out.fetch_add(1, Ordering::SeqCst);
        self.let_go();
    }

    /// `open` streams wait for the end of their answer on the wire. In the connection's own task alone.
    fn waiting(&self, open: usize) {
        let before = self.open.load(Ordering::Relaxed);
        // While there are shares, others ask for it after what they let go ([`Self::holds_for_nobody`]).
        let order = if self.held.load(Ordering::Relaxed) > 0 { Ordering::SeqCst } else { Ordering::Release };
        self.open.store(open, order);
        if open < before {
            self.keep_places(lock(&self.places));
        }
    }

    /// A request was served; its answer is h2's now, with the place that it had.
    fn handed_over(&self, place: Option<Taken>) {
        let mut places = lock(&self.places);
        self.over.store(self.over.load(Ordering::Relaxed) + 1, Ordering::Release);
        places.extend(place);
        self.keep_places(places);
    }

    /// Answers that h2 has: one for each stream that is open and not served. Asked in this order it is never one too
    /// few for a request that comes meanwhile.
    fn answers(&self) -> usize {
        let entered = self.entered.load(Ordering::Acquire);
        let served = entered.saturating_sub(self.over.load(Ordering::Acquire));
        self.open.load(Ordering::SeqCst).saturating_sub(served as usize)
    }

    /// Keeps as many places as h2 has answers: the others go back, after the lock.
    fn keep_places(&self, mut places: MutexGuard<'_, Vec<Taken>>) {
        let answers = self.answers();
        let (mut back, mut others) = (None::<Slot>, Vec::new());
        while places.len() > answers
            && let Some(place) = places.pop()
        {
            let Some(slot) = place.last() else { continue };
            // All of one client go back at once.
            if let Some(back) = &mut back {
                others.extend(back.join(slot));
            } else {
                back = Some(slot);
            }
        }
        if places.is_empty() && places.capacity() > SHORT {
            *places = Vec::new();
        }
        self.kept.store(places.len(), Ordering::Relaxed);
        drop(places);
    }

    /// What h2 keeps for the most streams that were open at once.
    pub fn tables(&self) -> u64 {
        self.tables.load(Ordering::Relaxed)
    }

    /// What the connection holds in all: its uploads, the answers that its client has not taken, the tables.
    pub fn holds(&self) -> u64 {
        let answers = self.kept.load(Ordering::Relaxed) * crate::config::REQUEST_HEAD_COST;
        self.held() + answers as u64 + self.tables()
    }

    /// Whether no stream waits for its answer.
    pub fn idle(&self) -> bool {
        self.open.load(Ordering::Relaxed) == 0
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
        self.look_again();
        // A gate that waits for a share has its waker there.
        self.wait.wake();
    }

    pub fn ending(&self) -> bool {
        self.ending.load(Ordering::Acquire)
    }
}

fn ended() -> io::Error {
    io::Error::other("ended: memory over, and the connection holds much of it")
}

/// A request body on its way to an app. What h2 has for it counts as long as this lives, also when
/// the stream has ended on the wire: an app may answer first and read on, or never again.
pub struct Reader(Arc<H2Shared>);

impl Reader {
    pub fn new(shared: Arc<H2Shared>) -> Self {
        shared.readers.fetch_add(1, Ordering::SeqCst);
        Self(shared)
    }

    /// `data`, a piece of the body that was polled out of `Incoming`: counted as held until it is
    /// dropped.
    pub fn until_written(&self, data: Bytes) -> Bytes {
        if data.is_empty() {
            return data;
        }
        self.0.out.fetch_add(1, Ordering::SeqCst);
        Bytes::from_owner(Held { data, shared: self.0.clone() })
    }
}

/// To be dropped after the body itself.
impl Drop for Reader {
    fn drop(&mut self) {
        // What was not read of it is thrown away.
        if self.0.readers.fetch_sub(1, Ordering::SeqCst) == 1 && self.0.holds_for_nobody() {
            self.0.look_again();
        }
        self.0.wait.wake_if_parked();
    }
}

/// A request's share, or what it has of it with its upload.
enum Taken {
    Own(Slot),
    Shared(Arc<Slot>),
}

impl Taken {
    fn slot(&self) -> &Slot {
        match self {
            Self::Own(slot) => slot,
            Self::Shared(slot) => slot,
        }
    }

    /// The share itself, unless the upload still has it.
    fn last(self) -> Option<Slot> {
        match self {
            Self::Own(slot) => Some(slot),
            Self::Shared(slot) => Arc::into_inner(slot),
        }
    }

    fn shared(self) -> Arc<Slot> {
        match self {
            Self::Own(slot) => Arc::new(slot),
            Self::Shared(slot) => slot,
        }
    }
}

/// A request's place among those in flight (crate::limits). Over HTTP/2 it stays taken when the
/// request was served, until the end of its answer is on the wire. Its upload has it too
/// ([`Self::shared`]): an app may answer before that has ended.
#[derive(Default)]
pub struct Place {
    slot: Option<Taken>,
    h2: Option<Arc<H2Shared>>,
}

impl Place {
    /// For a request of the HTTP/2 connection with `h2`, which begins to be served. In that connection's own task.
    pub fn of(h2: Option<Arc<H2Shared>>) -> Self {
        if let Some(h2) = &h2 {
            h2.entered.store(h2.entered.load(Ordering::Relaxed) + 1, Ordering::Release);
            // Its stream was open before: until now it looked like one more answer that waits.
            if h2.kept.load(Ordering::Relaxed) > h2.answers() {
                h2.keep_places(lock(&h2.places));
            }
        }
        Self { slot: None, h2 }
    }

    pub fn keep(&mut self, slot: Slot) {
        self.slot = Some(Taken::Own(slot));
    }

    /// `slot`, which another limit counts, goes back with the place. Before its upload has it too.
    pub fn with(&mut self, slot: Slot) {
        if let Some(Taken::Own(own)) = &mut self.slot {
            own.with(slot);
        }
    }

    /// The place for something else of the request: it is given back when both are over.
    pub fn shared(&mut self) -> Option<Arc<Slot>> {
        let slot = self.slot.take()?.shared();
        self.slot = Some(Taken::Shared(slot.clone()));
        Some(slot)
    }

    pub fn is_taken(&self) -> bool {
        self.slot.is_some()
    }

    /// The address that it is counted for.
    pub fn source(&self) -> Option<Source> {
        self.slot.as_ref()?.slot().source()
    }

    /// The place itself, for a request that becomes something else.
    pub fn release(&mut self) -> Option<Arc<Slot>> {
        self.slot.take().map(Taken::shared)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        if let Some(h2) = &self.h2 {
            h2.handed_over(self.slot.take());
        }
    }
}

/// A refused request until h2 has its answer. It is a task until then, and those of all connections that wait for a
/// thread are in no budget: its connection reads on when it is over ([`H2Gate::ahead`]).
pub struct Refused(Option<Arc<H2Shared>>);

impl Refused {
    pub fn of(h2: Option<Arc<H2Shared>>) -> Self {
        if let Some(h2) = &h2 {
            h2.refused.fetch_add(1, Ordering::SeqCst);
        }
        Self(h2)
    }
}

impl Drop for Refused {
    fn drop(&mut self) {
        if let Some(h2) = &self.0
            && h2.refused.fetch_sub(1, Ordering::SeqCst) == 1
        {
            h2.look_again();
        }
    }
}

/// What a stretch of frames carried.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Counted {
    /// Payload bytes of DATA frames (padding included).
    pub data: u64,
    /// DATA frames that h2 keeps and that ended here: those with content, for an open stream.
    pub frames: u64,
    /// The increments of WINDOW_UPDATE frames for the connection (stream 0).
    pub window: u64,
}

/// Follows HTTP/2 frames through a byte stream cut anywhere.
#[derive(Debug)]
pub struct Frames {
    skip: usize,
    head: [u8; HEAD],
    have: usize,
    /// Payload bytes of the current frame, and those still to come.
    payload: usize,
    left: usize,
    kind: Kind,
    /// What h2 may have of a header block that has begun and not ended.
    block: usize,
    /// The longest of the blocks that began no stream.
    trailers: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    /// HEADERS or CONTINUATION; `last`: the block ends with it.
    Block {
        last: bool,
    },
    /// `content`: what h2 keeps of it, its payload without the padding (0 for a stream that is
    /// not open); `padded`: the byte that says how long that is is still to come.
    Data {
        content: usize,
        padded: bool,
    },
    ConnectionWindow {
        value: u32,
        have: u8,
    },
    Other,
}

impl Frames {
    /// After `skip` bytes that are not frames (the client's preface).
    pub fn new(skip: usize) -> Self {
        Self { skip, head: [0; HEAD], have: 0, payload: 0, left: 0, kind: Kind::Other, block: 0, trailers: 0 }
    }

    /// Bytes of a frame that has begun and not ended.
    fn unfinished(&self) -> usize {
        if self.left > 0 { HEAD + self.payload - self.left } else { self.have }
    }

    /// Whether the frame that has begun is one that h2 will keep.
    fn data_coming(&self) -> bool {
        self.left > 0 && matches!(self.kind, Kind::Data { content, .. } if content > 0)
    }

    /// Bytes until the next frame's head is whole (in a frame: that of the frame after it).
    fn next_head(&self) -> usize {
        self.skip + self.left + HEAD - self.have
    }

    /// The kind of a frame of a header block; `begins`: it is the first, and whether it opens a stream.
    fn block(&mut self, flags: u8, begins: Option<bool>) -> Kind {
        let last = flags & END_HEADERS != 0;
        if let Some(opens) = begins {
            // h2 reads the fields of each frame once it is there; of a single one the request has them at once.
            self.block = if last { self.payload } else { IN_PIECES };
            if !opens {
                self.trailers = self.trailers.max(if last { self.payload } else { usize::MAX });
            }
        }
        if last && self.payload == 0 {
            self.block = 0;
        }
        Kind::Block { last }
    }

    /// Whether a head has begun that comes in several frames.
    fn in_pieces(&self) -> bool {
        self.block == IN_PIECES
    }

    /// Counts what `bytes` carry; `on_head` gets each frame's type, flags and stream, and says
    /// whether the stream is open (for HEADERS: whether they open it).
    pub fn feed(&mut self, mut bytes: &[u8], on_head: &mut impl FnMut(u8, u8, u32) -> bool) -> Counted {
        let mut out = Counted::default();
        while !bytes.is_empty() {
            if self.skip > 0 {
                let n = self.skip.min(bytes.len());
                self.skip -= n;
                bytes = &bytes[n..];
            } else if self.left > 0 {
                let n = self.left.min(bytes.len());
                match &mut self.kind {
                    Kind::Block { last } => {
                        if *last && n == self.left {
                            self.block = 0;
                        }
                    }
                    Kind::Data { content, padded } => {
                        out.data += n as u64;
                        if std::mem::take(padded) {
                            *content = content.saturating_sub(1 + usize::from(bytes[0]));
                        }
                        if n == self.left && *content > 0 {
                            out.frames += 1;
                        }
                    }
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
                let n = (HEAD - self.have).min(bytes.len());
                self.head[self.have..self.have + n].copy_from_slice(&bytes[..n]);
                self.have += n;
                bytes = &bytes[n..];
                if self.have == HEAD {
                    self.have = 0;
                    let h = &self.head;
                    self.payload = (usize::from(h[0]) << 16) | (usize::from(h[1]) << 8) | usize::from(h[2]);
                    self.left = self.payload;
                    let stream = u32::from_be_bytes([h[5], h[6], h[7], h[8]]) & 0x7fff_ffff;
                    let open = on_head(h[3], h[4], stream);
                    let (kind, flags) = (h[3], h[4]);
                    self.kind = match kind {
                        DATA if open => Kind::Data { content: self.payload, padded: flags & PADDED != 0 },
                        DATA => Kind::Data { content: 0, padded: false },
                        0x8 if stream == 0 => Kind::ConnectionWindow { value: 0, have: 0 },
                        HEADERS => self.block(flags, Some(open)),
                        CONTINUATION => self.block(flags, None),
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
const CONTINUATION: u8 = 0x9;
const END_STREAM: u8 = 0x1;
const END_HEADERS: u8 = 0x4;
const PADDED: u8 = 0x8;

/// The streams of a connection that are open, from the frames on the wire: opened by the
/// client's HEADERS with a new id, closed once both sides have sent END_STREAM or either has
/// reset it. A stream is seen before its first DATA byte, and its data stays counted while the
/// client may still send for it (an app that answered early may still read slowly). With none
/// open that data came for h2 holds nothing of the client's, however late its WINDOW_UPDATE comes.
#[derive(Debug, Default)]
struct Streams {
    /// At most the concurrent streams: h2 resets one more at once.
    open: Vec<Open>,
    /// Those of them that wait for the end of their answer.
    waiting: usize,
    highest: u32,
    /// How many were opened.
    came: u64,
}

#[derive(Debug)]
struct Open {
    id: u32,
    client_ended: bool,
    router_ended: bool,
    /// Whether a DATA frame came for it.
    data: bool,
}

impl Streams {
    /// `false` for a DATA frame whose stream is not open: h2 throws it away; and for HEADERS that open none (trailers).
    fn client_sent(&mut self, kind: u8, flags: u8, id: u32) -> bool {
        let end = flags & END_STREAM != 0;
        match kind {
            HEADERS if id > self.highest => {
                self.highest = id;
                self.came += 1;
                self.waiting += 1;
                self.open.push(Open { id, client_ended: end, router_ended: false, data: false });
            }
            HEADERS => {
                if end {
                    self.ended(id, true);
                }
                return false;
            }
            DATA => {
                let Some(stream) = self.open.iter_mut().find(|s| s.id == id) else { return false };
                stream.data = true;
                if end {
                    self.ended(id, true);
                }
            }
            RST_STREAM => self.close(id),
            _ => {}
        }
        true
    }

    fn router_sent(&mut self, kind: u8, flags: u8, id: u32) -> bool {
        match kind {
            HEADERS | DATA if flags & END_STREAM != 0 => self.ended(id, false),
            RST_STREAM => self.close(id),
            _ => {}
        }
        true
    }

    fn ended(&mut self, id: u32, client: bool) {
        if let Some(i) = self.open.iter().position(|s| s.id == id) {
            let s = &mut self.open[i];
            if client {
                s.client_ended = true;
            } else if !s.router_ended {
                s.router_ended = true;
                self.waiting -= 1;
            }
            if s.client_ended && s.router_ended {
                self.open.swap_remove(i);
            }
        }
    }

    fn close(&mut self, id: u32) {
        if let Some(i) = self.open.iter().position(|s| s.id == id)
            && !self.open.swap_remove(i).router_ended
        {
            self.waiting -= 1;
        }
    }

    fn with_data(&self) -> bool {
        self.open.iter().any(|s| s.data)
    }
}

/// What h2 keeps of a connection's uploads, from the DATA frames that came and the buffers it
/// reads into. A frame keeps the buffer that it ended in until it is let go, together with the
/// others that came into it. Which buffers are kept cannot be seen from here, so this is the most
/// that it can be: all buffers since nothing was kept, or the largest of them for each frame.
#[derive(Debug, Default)]
struct Kept {
    /// DATA frames that h2 was given to keep.
    came: u64,
    /// Those of them that it threw away.
    gone: u64,
    /// Those of them that were taken out of it, and those that nobody holds any more
    /// ([`H2Shared`]), as they were at the last look.
    out: u64,
    let_go: u64,
    /// The longest that h2's list of frames has been.
    longest: u64,
    /// The buffer that is being filled: where it ends, and its size.
    end: usize,
    size: u64,
    /// Since nothing was kept: the size of the largest buffer, and of all together.
    largest: u64,
    all: u64,
}

impl Kept {
    /// h2 reads into a buffer of `size` bytes that ends at `end`.
    fn reads_into(&mut self, end: usize, size: u64) {
        if end != self.end || size > self.size {
            (self.end, self.size) = (end, size);
            self.largest = self.largest.max(size);
            self.all += size;
            self.start_anew();
        }
    }

    /// With nothing kept only the buffer that is being filled can be.
    fn start_anew(&mut self) {
        if self.held() == 0 {
            (self.largest, self.all) = (self.size, self.size);
        }
    }

    /// `out` frames were taken out of h2 until now and `let_go` of them dropped; `none_open`: it
    /// has thrown away all others.
    fn seen(&mut self, out: u64, let_go: u64, none_open: bool) {
        (self.out, self.let_go) = (out, let_go);
        let not_out = self.came.saturating_sub(out);
        self.gone = if none_open { not_out } else { self.gone.min(not_out) };
        self.longest = self.longest.max(self.listed());
        self.start_anew();
    }

    /// Frames in h2's list.
    fn listed(&self) -> u64 {
        self.came.saturating_sub(self.gone + self.out)
    }

    /// Frames that somebody holds: h2, or a connection to an app that has not written them.
    fn held(&self) -> u64 {
        self.came.saturating_sub(self.gone + self.let_go)
    }

    /// The buffers that are kept once `more` frames have come into the one that is being filled.
    fn buffers(&self, more: u64) -> u64 {
        ((self.held() + more) * self.largest).min(self.all)
    }

    /// What is kept once `more` frames have come into the buffer that is being filled.
    fn bytes(&self, more: u64) -> u64 {
        self.buffers(more) + self.longest.max(self.listed() + more) * LINE
    }

    /// How many more frames may come into the buffer that is being filled until `bytes` are kept.
    fn room(&self, bytes: u64) -> u64 {
        if self.bytes(1) > bytes { 0 } else { (bytes - self.buffers(1)) / LINE - self.listed() }
    }
}

/// A piece of an upload that counts as held until it is dropped: once the app's connection has
/// written it (hyper keeps up to 16 pieces queued for it), not when it left `Incoming`.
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
        self.shared.let_go();
    }
}

/// A client's HTTP/2 stream with what it sends counted and bounded.
pub struct H2Gate<S> {
    /// Its limit is set before each read ([`H2Gate::may_read`]).
    inner: Take<S>,
    reads: Frames,
    writes: Frames,
    streams: Streams,
    kept: Kept,
    shared: Arc<H2Shared>,
    limit: Arc<Limit>,
    source: Option<Source>,
    slots: Vec<Slot>,
    taken: u64,
    /// The reading paused after the last bytes came: h2 has handed over what it has.
    paused: bool,
    /// The waker last left in `H2Shared::waker`.
    parked: Option<Waker>,
    /// More streams open than this ends the connection (see [`H2Gate::new`]).
    most_open: usize,
    /// The most streams that were open at once.
    most: usize,
    /// How many wait for the end of their answer, as `shared` was told.
    told: usize,
    /// How many requests h2 had handed over when the reading last waited for that ([`H2Gate::ahead`]).
    waited_at: Option<u64>,
}

impl<S: AsyncRead> H2Gate<S> {
    /// `max_streams`: the concurrent streams h2 allows. h2 resets the ones over it, but after
    /// our GOAWAY (a replacement's drain) it ignores new HEADERS without a reset, so their ids
    /// would stay in the list: more than twice `max_streams` open ends the connection.
    pub fn new(inner: S, shared: Arc<H2Shared>, limit: Arc<Limit>, source: Option<Source>, max_streams: u32) -> Self {
        Self {
            inner: inner.take(0),
            reads: Frames::new(PREFACE),
            writes: Frames::new(0),
            streams: Streams::default(),
            kept: Kept::default(),
            shared,
            limit,
            source,
            slots: Vec::new(),
            taken: 0,
            paused: false,
            parked: None,
            most_open: 2 * max_streams as usize,
            most: 0,
            told: 0,
            waited_at: None,
        }
    }
}

impl<S> Drop for H2Gate<S> {
    fn drop(&mut self) {
        // The answers go with the connection. Of the uploads what apps have not read or their
        // connections have not written is still there, and those have `shared` too.
        self.shared.waiting(0);
        lock(&self.shared.left).append(&mut self.slots);
        self.shared.held.store(0, Ordering::Release);
        self.shared.tables.store(0, Ordering::Relaxed);
        lock(&self.shared.waker).take();
    }
}

impl<S> H2Gate<S> {
    /// Asks what was taken out of h2 and let go since.
    fn look(&mut self) {
        // In this order: what was let go had been taken out before, and what a body has not taken
        // out when it is dropped is thrown away.
        let read = self.shared.readers.load(Ordering::SeqCst) > 0;
        let let_go = self.shared.let_go.load(Ordering::SeqCst);
        let out = self.shared.out.load(Ordering::SeqCst);
        self.kept.seen(out, let_go, self.paused && !read && !self.streams.with_data());
    }

    /// Tells the service how many streams wait for the end of their answer.
    fn tell(&mut self) {
        if self.streams.waiting != self.told {
            self.told = self.streams.waiting;
            self.shared.waiting(self.told);
        }
    }

    /// What the connection holds beyond [`FREE`] as of the last look, with the frame that is coming: of uploads, and of
    /// a request's head that has not ended (afterwards the request has its place).
    fn needed(&self) -> u64 {
        (self.kept.bytes(self.reads.data_coming().into()) + self.reads.block as u64).saturating_sub(FREE)
    }

    /// Whether h2 is to hand over requests before it reads on. It reads all that has come before it hands over the
    /// first, and only then do they have their places (crate::proxy): a hundred with many fields would be in memory
    /// uncounted. While little is left it is one at a time, and those that were refused are to be over.
    fn ahead(&mut self) -> bool {
        if self.shared.refused.load(Ordering::SeqCst) > 0 {
            return true;
        }
        let entered = self.shared.entered.load(Ordering::Relaxed);
        if self.streams.came <= entered {
            return false;
        }
        if self.streams.came < entered + if self.limit.tight() { 1 } else { AHEAD } {
            return false;
        }
        if self.waited_at.replace(entered) == Some(entered) {
            // None since: h2 has refused them itself.
            self.streams.came = entered;
            self.waited_at = None;
            return false;
        }
        true
    }

    /// How much the next read may bring, so that the shares cover it whatever it is: the rest of
    /// the frame that has begun, as many of the shortest frames as there is room for, and the head
    /// of one more (never nothing, which would be the end of the stream). While little is left of all shares, one frame.
    fn may_read(&self) -> u64 {
        if self.limit.tight() {
            return self.reads.next_head() as u64;
        }
        let coming = self.reads.data_coming().into();
        let more = self.kept.room((FREE + self.taken).saturating_sub(self.reads.block as u64)).saturating_sub(coming);
        self.reads.next_head() as u64 + more * SHORTEST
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
            self.look();
            self.give_back(self.needed());
        }
        self.shared.moved();
    }

    /// Gives back shares no longer needed; `false` if more is needed than can be had now (the
    /// task is woken when it may be).
    fn settle(&mut self, cx: &Context<'_>) -> bool {
        // No share taken and no more kept than is free, whatever was let go since: nothing to
        // take or give back (every request without a body).
        if self.taken == 0 && self.needed() == 0 {
            return true;
        }
        let before = self.taken;
        for _ in 0..2 {
            self.look();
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
            // Let go meanwhile? The waker is in place now: look once more.
        }
        if self.taken != before {
            self.shared.held.store(self.taken, Ordering::Release);
        }
        false
    }
}

impl<S> H2Gate<S> {
    /// `Pending`, with the task's waker left for [`H2Shared::look_again`] (once per task), or the end
    /// if it came meanwhile.
    fn pending<T>(&mut self, cx: &Context<'_>) -> Poll<io::Result<T>> {
        if !self.paused {
            self.paused = true;
            // Nobody will tell when h2 has thrown away the rest of a stream that is closed: look
            // again once it has handed over what it has.
            if self.kept.listed() > 0 && !self.streams.with_data() {
                cx.waker().wake_by_ref();
            }
        }
        if !self.parked.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
            *lock(&self.shared.waker) = Some(cx.waker().clone());
            self.parked = Some(cx.waker().clone());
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
        // h2 cuts whole frames out of its buffer before it reads on: what is in it is the frame
        // that has begun, and the rest of it is room.
        let (before, room) = (buf.filled().len(), buf.remaining());
        let end = buf.filled().as_ptr() as usize + before + room;
        this.kept.reads_into(end, (this.reads.unfinished() + room) as u64);
        if this.ahead() {
            let waits = this.pending(cx);
            // The last one that was refused wakes it, unless it was over before the waker was in place.
            if this.shared.refused.load(Ordering::SeqCst) == 0 {
                cx.waker().wake_by_ref();
            }
            return waits;
        }
        if !this.settle(cx) {
            if this.reads.in_pieces() {
                // It would wait with what h2 has read of it.
                return Poll::Ready(Err(io::Error::other("no room for a request's head in several frames")));
            }
            return this.pending(cx);
        }
        this.inner.set_limit(this.may_read());
        let Poll::Ready(read) = Pin::new(&mut this.inner).poll_read(cx, buf) else {
            return this.pending(cx);
        };
        read?;
        let streams = &mut this.streams;
        let read = &buf.filled()[before..];
        let frames = this.reads.feed(read, &mut |k, f, id| streams.client_sent(k, f, id)).frames;
        if !read.is_empty() {
            this.paused = false;
        }
        if frames > 0 {
            this.kept.came += frames;
            this.look();
        }
        this.tell();
        if this.streams.open.len() > this.most {
            this.most = this.streams.open.len();
            this.shared.tables.store(this.most as u64 * TABLES, Ordering::Relaxed);
        }
        if this.streams.open.len() > this.most_open {
            return Poll::Ready(Err(io::Error::other("more HTTP/2 streams open than allowed")));
        }
        if this.reads.trailers > TRAILERS {
            return Poll::Ready(Err(io::Error::other("HTTP/2 trailers longer than allowed")));
        }
        if !read.is_empty() {
            this.shared.moved();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for H2Gate<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.shared.ending() {
            return Poll::Ready(Err(ended()));
        }
        let Poll::Ready(n) = Pin::new(this.inner.get_mut()).poll_write(cx, buf)? else {
            return this.pending(cx);
        };
        let streams = &mut this.streams;
        this.writes.feed(&buf[..n], &mut |k, f, id| streams.router_sent(k, f, id));
        this.tell();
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
        let Poll::Ready(n) = Pin::new(this.inner.get_mut()).poll_write_vectored(cx, bufs)? else {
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
        this.tell();
        if n > 0 {
            this.wrote();
        }
        Poll::Ready(Ok(n))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.get_ref().is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.shared.ending() {
            return Poll::Ready(Err(ended()));
        }
        match Pin::new(this.inner.get_mut()).poll_flush(cx) {
            Poll::Pending => this.pending(cx),
            ready => ready,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(self.inner.get_mut()).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::Empty;

    fn frame(kind: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        frame_with(kind, 0, stream, payload)
    }

    fn frame_with(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len();
        let mut f = vec![(len >> 16) as u8, (len >> 8) as u8, len as u8, kind, flags];
        f.extend_from_slice(&stream.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    /// A frame of the largest size, and the buffer that h2 makes for it.
    const LARGEST: u64 = (16 << 10) + 9;

    /// `frames` DATA frames of an open stream that came, each into a buffer of `size` bytes of its own.
    fn upload(gate: &mut H2Gate<Empty>, frames: u64, size: u64) {
        for _ in 0..frames {
            gate.kept.reads_into(gate.kept.end + 1, size);
            gate.kept.came += 1;
            gate.look();
        }
    }

    /// Shares taken from `limit`.
    fn shares(limit: &Limit) -> u64 {
        limit.used() as u64 / CHUNK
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
        stream.extend(frame_with(DATA, PADDED, 3, &[5, 1, 1, 1, 0, 0, 0, 0, 0])); // 3 bytes, 5 of padding
        stream.extend(frame_with(DATA, PADDED, 3, &[4, 0, 0, 0, 0])); // nothing but padding
        for cut in [1, 2, 7, 9, 10, 100, stream.len()] {
            let mut frames = Frames::new(PREFACE);
            let mut total = Counted::default();
            for piece in stream.chunks(cut) {
                let c = frames.feed(piece, &mut |_, _, _| true);
                total.data += c.data;
                total.frames += c.frames;
                total.window += c.window;
            }
            assert_eq!(total, Counted { data: 1314, frames: 3, window: 70_000 }, "in pieces of {cut}");
            assert_eq!((frames.unfinished(), frames.data_coming(), frames.next_head()), (0, false, HEAD));
        }
    }

    #[test]
    fn a_frame_that_has_begun_is_known_by_its_head() {
        let mut frames = Frames::new(0);
        let data = frame(DATA, 1, &[7; 100]);
        frames.feed(&data[..5], &mut |_, _, _| true);
        assert_eq!((frames.unfinished(), frames.data_coming(), frames.next_head()), (5, false, 4));
        frames.feed(&data[5..60], &mut |_, _, _| true);
        assert_eq!((frames.unfinished(), frames.data_coming(), frames.next_head()), (60, true, 49 + HEAD));
        assert_eq!(frames.feed(&data[60..], &mut |_, _, _| true).frames, 1);
        // h2 keeps nothing of what comes for a stream that is not open, or of other frames.
        for (kind, open) in [(DATA, false), (HEADERS, true)] {
            let other = frame(kind, 1, &[7; 100]);
            assert_eq!(frames.feed(&other[..60], &mut |_, _, _| open).frames, 0);
            assert!(!frames.data_coming());
            assert_eq!(frames.feed(&other[60..], &mut |_, _, _| open).frames, 0);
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
        bytes.extend(frame_with(HEADERS, END_HEADERS, 1, &[0; 20]));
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
        bytes.extend(frame_with(HEADERS, END_HEADERS, 1, &[0; 20]));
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
        gate.kept.reads_into(1, FREE);
        gate.kept.came += 1;
        gate.look();
        assert!(gate.settle(&Context::from_waker(std::task::Waker::noop())));
        let flushing =
            tokio::spawn(async move { std::future::poll_fn(|cx| Pin::new(&mut gate).poll_flush(cx)).await.is_err() });
        tokio::time::sleep(Duration::from_millis(50)).await;
        shared.end();
        assert!(tokio::time::timeout(Duration::from_secs(1), flushing).await.unwrap().unwrap());
    }

    #[test]
    fn what_is_held_is_taken_from_the_budget_beyond_the_free_part() {
        let limit = Limit::new(4 << 20);
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new(tokio::io::empty(), shared.clone(), limit.clone(), None, 100);
        let cx = Context::from_waker(std::task::Waker::noop());
        gate.streams.client_sent(HEADERS, 0, 1);
        upload(&mut gate, 1, LARGEST);
        assert!(gate.settle(&cx) && limit.used() == 0, "the free part");
        upload(&mut gate, 1, LARGEST);
        assert!(gate.settle(&cx));
        assert_eq!(shares(&limit), 1);
        // One is written: given back.
        let reader = Reader::new(shared.clone());
        let piece = || reader.until_written(Bytes::from_static(b"piece"));
        drop(piece());
        assert!(gate.settle(&cx));
        assert_eq!(shares(&limit), 0);
        // What hyper keeps queued for the app stays counted until it is written.
        upload(&mut gate, 31, LARGEST);
        assert!(gate.settle(&cx));
        assert_eq!(shares(&limit), 8, "32 frames");
        let queued: Vec<_> = (0..16).map(|_| piece()).collect();
        assert!(gate.settle(&cx));
        assert_eq!(shares(&limit), 8, "queued, not yet written");
        drop(queued);
        assert!(gate.settle(&cx));
        assert_eq!(shares(&limit), 4, "16 frames");
        // The app takes the rest, and nothing is kept.
        (0..16).for_each(|_| shared.copied());
        assert!(gate.settle(&cx));
        assert_eq!(shares(&limit), 0);
    }

    /// Whatever the length of a frame, what counts is the buffer it keeps, once for all that share it.
    #[test]
    fn frames_count_for_the_buffers_they_keep() {
        let mut kept = Kept::default();
        let came = |kept: &mut Kept, frames: u64, out: u64, let_go: u64| {
            kept.came += frames;
            kept.seen(out, let_go, false);
        };
        kept.reads_into(1, 8 << 10);
        came(&mut kept, 500, 0, 0);
        assert_eq!(kept.bytes(0), (8 << 10) + 500 * LINE, "500 frames in one buffer");
        kept.reads_into(1, 100);
        came(&mut kept, 1, 0, 0);
        assert_eq!(kept.bytes(0), (8 << 10) + 501 * LINE, "the rest of the same buffer");
        for end in 2..100 {
            kept.reads_into(end, 8 << 10);
        }
        assert_eq!(kept.bytes(0), 99 * (8 << 10) + 501 * LINE, "buffers that other frames came in");
        // One frame is left: one buffer, and that of the next one. The list keeps its length.
        came(&mut kept, 0, 500, 500);
        assert_eq!(kept.bytes(0), (8 << 10) + 501 * LINE);
        assert_eq!(kept.bytes(1), (16 << 10) + 501 * LINE);
        // Out of the list and not written yet: its buffer is kept.
        came(&mut kept, 0, 501, 500);
        assert_eq!((kept.listed(), kept.held()), (0, 1));
        assert_eq!(kept.bytes(0), (8 << 10) + 501 * LINE);
        // Nothing is left: the next frame counts for its own buffer, however many there were.
        came(&mut kept, 0, 501, 501);
        assert_eq!(kept.bytes(0), 501 * LINE);
        kept.reads_into(100, LARGEST);
        assert_eq!(kept.bytes(1), LARGEST + 501 * LINE);
        assert_eq!(kept.room(LARGEST + 510 * LINE), 510, "the lines that are there are used again");
        assert_eq!(kept.room(LARGEST + 500 * LINE), 0, "and count when they are not used");
    }

    /// An h2 that keeps every frame: reads into one buffer for as long as it lasts, then into the
    /// next, and counts the DATA frames.
    struct Keeps {
        buffer: bytes::BytesMut,
        kept: Vec<Bytes>,
        frames: Frames,
        data: u64,
    }

    impl Keeps {
        fn new() -> Self {
            let buffer = bytes::BytesMut::with_capacity(8 << 10);
            Self { buffer, kept: Vec::new(), frames: Frames::new(PREFACE), data: 0 }
        }

        /// Reads until the gate waits.
        async fn read<S: AsyncRead + Unpin>(&mut self, gate: &mut H2Gate<S>) {
            loop {
                let left = self.frames.unfinished();
                self.buffer.reserve(1);
                let n = match tokio::time::timeout(Duration::from_millis(50), gate.read_buf(&mut self.buffer)).await {
                    Ok(n) => n.unwrap(),
                    Err(_) => return,
                };
                assert!(n > 0, "a read of nothing is the end of the stream");
                self.data += self.frames.feed(&self.buffer[left..], &mut |_, _, _| true).frames;
                let whole = self.buffer.len() - self.frames.unfinished();
                self.kept.push(self.buffer.split_to(whole).freeze());
            }
        }
    }

    /// With no share free a connection may bring what is free and not a frame more, however
    /// many a read could take; when they are taken out it goes on.
    #[tokio::test]
    async fn a_read_brings_no_more_frames_than_there_is_room_for() {
        use tokio::io::AsyncWriteExt;
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let limit = Limit::new(CHUNK as usize);
        let all = limit.take(None, CHUNK as usize).unwrap();
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new(server, shared.clone(), limit.clone(), None, 100);
        let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        bytes.extend(frame_with(HEADERS, END_HEADERS, 1, &[0; 20]));
        for _ in 0..2_000 {
            bytes.extend(frame(DATA, 1, &[7]));
        }
        client.write_all(&bytes).await.unwrap();
        let mut h2 = Keeps::new();
        h2.read(&mut gate).await;
        assert_eq!(h2.data, (FREE - (8 << 10)) / LINE);
        for _ in 0..h2.data {
            shared.copied();
        }
        h2.kept.clear();
        let before = h2.data;
        h2.read(&mut gate).await;
        assert!(h2.data > before, "goes on once they are let go");
        // With shares free it takes them, and brings the rest.
        drop(all);
        let limit = Limit::new(4 << 20);
        gate.limit = limit.clone();
        h2.read(&mut gate).await;
        assert_eq!(h2.data, 2_000);
        assert!(limit.used() as u64 + FREE >= (2_000 - before) * LINE, "{} bytes", limit.used());
        drop(client);
    }

    /// One frame of the largest size is free, also on a connection that asks for nothing else.
    #[tokio::test]
    async fn a_small_form_needs_no_share() {
        use tokio::io::AsyncWriteExt;
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let limit = Limit::new(CHUNK as usize);
        let _all = limit.take(None, CHUNK as usize).unwrap();
        let mut gate = H2Gate::new(server, Arc::default(), limit.clone(), None, 100);
        let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        bytes.extend(frame_with(HEADERS, END_HEADERS, 1, &[0; 200]));
        client.write_all(&bytes).await.unwrap();
        let mut h2 = Keeps::new();
        h2.read(&mut gate).await;
        h2.kept.clear();
        let form = frame(DATA, 1, &[7; 16 << 10]);
        client.write_all(&form).await.unwrap();
        // As h2 does: the buffer is made as long as the frame once its head is there.
        h2.buffer = bytes::BytesMut::with_capacity(form.len());
        h2.read(&mut gate).await;
        assert_eq!(h2.data, 1);
        drop(client);
    }

    /// h2 has the fields of a head in several frames before the last of them: it has its shares from the first one's
    /// head on, or the connection ends.
    #[tokio::test]
    async fn a_head_in_several_frames_counts_until_it_ends() {
        use tokio::io::AsyncWriteExt;
        let read = async |gate: &mut H2Gate<tokio::io::DuplexStream>| {
            let (mut n, mut buf) = (0, vec![0u8; 8 << 10]);
            loop {
                match tokio::time::timeout(Duration::from_millis(50), gate.read(&mut buf)).await {
                    Ok(Ok(more)) => n += more,
                    Ok(Err(_)) => return Err(n),
                    Err(_) => return Ok(n),
                }
            }
        };
        let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        bytes.extend(frame(HEADERS, 1, &[0; 5_000]));
        for shares_free in [3, 4] {
            let (mut client, server) = tokio::io::duplex(1 << 20);
            let limit = Limit::new(shares_free * CHUNK as usize);
            let mut gate = H2Gate::new(server, Arc::default(), limit.clone(), None, 100);
            client.write_all(&bytes).await.unwrap();
            let n = read(&mut gate).await;
            if shares_free == 3 {
                assert!(n.is_err_and(|n| n < 5_000), "it ends before its first frame has come: {n:?}");
                continue;
            }
            assert_eq!(n, Ok(bytes.len()));
            assert_eq!(shares(&limit), 4);
            client.write_all(&frame(CONTINUATION, 1, &[0; 100])).await.unwrap();
            read(&mut gate).await.unwrap();
            assert_eq!(shares(&limit), 4);
            client.write_all(&frame_with(CONTINUATION, END_HEADERS, 1, &[])).await.unwrap();
            read(&mut gate).await.unwrap();
            assert_eq!(limit.used(), 0, "it is a request now");
        }
    }

    /// One that was refused is a task until its answer is h2's: its connection waits for that.
    #[tokio::test]
    async fn refused_requests_are_over_before_more_are_read() {
        use tokio::io::AsyncWriteExt;
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new(server, shared.clone(), Limit::new(1 << 20), None, 100);
        client.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await.unwrap();
        let (first, second) = (Refused::of(Some(shared.clone())), Refused::of(Some(shared.clone())));
        let mut buf = [0u8; 100];
        assert!(tokio::time::timeout(Duration::from_millis(50), gate.read(&mut buf)).await.is_err());
        drop(first);
        let waits = tokio::spawn(async move { gate.read(&mut buf).await.map(|n| (n, gate)) });
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(!waits.is_finished());
        drop(second);
        let (n, _gate) = tokio::time::timeout(Duration::from_secs(10), waits).await.unwrap().unwrap().unwrap();
        assert_eq!(n, PREFACE);
    }

    /// While little is left of all shares, h2 has one request at a time.
    #[tokio::test]
    async fn one_request_is_read_at_a_time_while_shares_are_short() {
        use tokio::io::AsyncWriteExt;
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let limit = Limit::new(1 << 20);
        let _most = limit.take(None, 1_000_000).unwrap();
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new(server, shared.clone(), limit, None, 100);
        client.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await.unwrap();
        for i in 0..20 {
            client.write_all(&frame_with(HEADERS, END_HEADERS | END_STREAM, 2 * i + 1, &[0; 9])).await.unwrap();
        }
        let mut cx = Context::from_waker(std::task::Waker::noop());
        let mut buf = [0u8; 1000];
        let (mut bytes, mut most, mut entered) = (0, 0, 0);
        while bytes < PREFACE + 20 * (HEAD + 9) {
            // h2's round: it reads until nothing comes, then hands over one request, and again.
            loop {
                let mut buf = ReadBuf::new(&mut buf);
                match Pin::new(&mut gate).poll_read(&mut cx, &mut buf) {
                    Poll::Ready(read) => read.unwrap(),
                    Poll::Pending => break,
                }
                bytes += buf.filled().len();
                if buf.filled().is_empty() {
                    break;
                }
            }
            let whole = bytes.saturating_sub(PREFACE) / (HEAD + 9);
            most = most.max(whole - entered);
            if whole > entered {
                entered += 1;
                drop(Place::of(Some(shared.clone())));
            }
        }
        assert!((1..=2).contains(&most), "{most} at once");
        drop(client);
    }

    /// Requests are handed over, and counted, before many more of them are read.
    #[tokio::test]
    async fn few_requests_are_read_ahead() {
        use tokio::io::AsyncWriteExt;
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new(server, shared.clone(), Limit::new(1 << 20), None, 100);
        client.write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n").await.unwrap();
        for i in 0..60 {
            client.write_all(&frame_with(HEADERS, END_HEADERS | END_STREAM, 2 * i + 1, &[0; 91])).await.unwrap();
        }
        let mut cx = Context::from_waker(std::task::Waker::noop());
        // As h2 does: until nothing comes. How many requests came in all.
        let mut read = |gate: &mut H2Gate<tokio::io::DuplexStream>| {
            let mut buf = [0u8; 1000];
            loop {
                match Pin::new(&mut *gate).poll_read(&mut cx, &mut ReadBuf::new(&mut buf)) {
                    Poll::Ready(read) => read.unwrap(),
                    Poll::Pending => return u64::from(gate.streams.highest).div_ceil(2),
                }
            }
        };
        let first = read(&mut gate);
        assert!((AHEAD..2 * AHEAD).contains(&first), "{first} at first");
        let served: Vec<_> = (0..10).map(|_| Place::of(Some(shared.clone()))).collect();
        let then = read(&mut gate);
        assert!(then > first && then < 10 + 2 * AHEAD, "{then} when ten are handed over");
        // The others h2 has refused itself, which nobody is told: it goes on.
        assert_eq!((0..10).map(|_| read(&mut gate)).last(), Some(60));
        drop(served);
    }

    #[tokio::test]
    async fn long_trailers_end_the_connection() {
        use tokio::io::AsyncWriteExt;
        for (len, last, ends) in [(TRAILERS, true, false), (TRAILERS + 1, true, true), (1, false, true)] {
            let (mut client, server) = tokio::io::duplex(1 << 20);
            let mut gate = H2Gate::new(server, Arc::default(), Limit::new(1 << 20), None, 100);
            let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
            bytes.extend(frame_with(HEADERS, END_HEADERS, 1, &[0; 3000]));
            bytes.extend(frame_with(HEADERS, END_STREAM | if last { END_HEADERS } else { 0 }, 1, &vec![0; len]));
            client.write_all(&bytes).await.unwrap();
            drop(client);
            let mut buf = [0u8; 1000];
            let ended = loop {
                match gate.read(&mut buf).await {
                    Ok(0) => break false,
                    Ok(_) => {}
                    Err(_) => break true,
                }
            };
            assert_eq!(ended, ends, "{len} bytes, all in one frame: {last}");
        }
    }

    #[test]
    fn streams_close_once_both_sides_ended_or_one_reset() {
        let mut s = Streams::default();
        s.client_sent(HEADERS, 0, 1); // an upload
        s.client_sent(HEADERS, END_STREAM, 3); // a GET
        s.router_sent(HEADERS, END_STREAM, 1); // answered early: the client may still send
        assert_eq!(s.open.len(), 2);
        s.router_sent(DATA, END_STREAM, 3);
        assert_eq!(s.open.iter().map(|x| x.id).collect::<Vec<_>>(), [1]);
        assert!(!s.with_data());
        assert!(s.client_sent(DATA, 0, 1) && s.with_data());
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
        assert!(!s.client_sent(DATA, 0, 7), "h2 throws away what comes for it");
    }

    #[test]
    fn a_connection_without_open_streams_holds_nothing() {
        let limit = Limit::new(1 << 20);
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new(tokio::io::empty(), shared.clone(), limit.clone(), None, 100);
        let cx = Context::from_waker(std::task::Waker::noop());
        gate.streams.client_sent(HEADERS, 0, 1);
        gate.streams.client_sent(DATA, 0, 1);
        upload(&mut gate, 32, LARGEST);
        assert!(gate.settle(&cx));
        assert_eq!(shares(&limit), 8);
        // Answered 413 early and reset: h2 throws the data away and gives no credit back yet.
        gate.streams.router_sent(HEADERS, END_STREAM, 1);
        gate.streams.router_sent(RST_STREAM, 0, 1);
        assert!(gate.settle(&cx));
        assert_eq!(shares(&limit), 8, "until it has had the time to");
        assert!(gate.pending::<()>(&cx).is_pending());
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), 0);
        // The next upload counts for itself, also beside a stream that stays open and sends
        // nothing: what was thrown away before does not hide what is written of this one.
        gate.streams.client_sent(HEADERS, END_STREAM, 3);
        gate.streams.client_sent(HEADERS, 0, 5);
        gate.streams.client_sent(DATA, 0, 5);
        for _ in 0..100 {
            upload(&mut gate, 1, LARGEST);
            shared.copied();
            assert!(gate.settle(&cx));
            assert_eq!(limit.used(), 0);
        }
        upload(&mut gate, 32, LARGEST);
        assert!(gate.settle(&cx));
        assert_eq!(shares(&limit), 8);
        gate.streams.client_sent(RST_STREAM, 0, 5);
        assert!(gate.pending::<()>(&cx).is_pending());
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), 0, "beside an open stream that sends nothing");
    }

    /// An app may answer first and read on, or never again; its client may be gone by then.
    #[test]
    fn an_upload_that_is_still_read_counts_when_its_stream_is_closed() {
        let limit = Limit::new(1 << 20);
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new(tokio::io::empty(), shared.clone(), limit.clone(), None, 100);
        let cx = Context::from_waker(std::task::Waker::noop());
        gate.streams.client_sent(HEADERS, 0, 1);
        gate.streams.client_sent(DATA, 0, 1);
        upload(&mut gate, 32, LARGEST);
        assert!(gate.settle(&cx));
        let reader = Reader::new(shared.clone());
        gate.streams.router_sent(HEADERS, END_STREAM, 1);
        gate.streams.client_sent(DATA, END_STREAM, 1);
        assert!(gate.streams.open.is_empty());
        assert!(gate.pending::<()>(&cx).is_pending());
        assert!(gate.settle(&cx));
        assert_eq!(shares(&limit), 8, "the app may still read it");
        drop((gate, shared));
        assert_eq!(shares(&limit), 8, "without its client too");
        let piece = reader.until_written(Bytes::from_static(b"piece"));
        drop(reader);
        assert_eq!(shares(&limit), 8, "a piece is not written yet");
        drop(piece);
        assert_eq!(limit.used(), 0);
    }

    #[test]
    fn a_place_stays_taken_until_the_end_of_its_answer_is_on_the_wire() {
        let limit = Limit::new(1 << 20);
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new(tokio::io::empty(), shared.clone(), limit.clone(), None, 100);
        let serve = || {
            let mut place = Place::of(Some(shared.clone()));
            place.keep(limit.take(None, 100).unwrap());
            place
        };
        for id in [1, 3, 5] {
            gate.streams.client_sent(HEADERS, END_STREAM, id);
        }
        gate.tell();
        let (first, second, third) = (serve(), serve(), serve());
        drop((first, second));
        assert_eq!(limit.used(), 300, "h2 has two answers");
        gate.streams.router_sent(DATA, END_STREAM, 1);
        gate.tell();
        assert_eq!(limit.used(), 200, "one is written");
        gate.streams.client_sent(RST_STREAM, 0, 3);
        gate.tell();
        assert_eq!(limit.used(), 100, "one is not wanted any more");
        // It may be written before the router is done with the request.
        gate.streams.router_sent(HEADERS, END_STREAM, 5);
        gate.tell();
        assert_eq!(limit.used(), 100);
        drop(third);
        assert_eq!(limit.used(), 0);
        // A stream that has only come holds nobody else's place once it is served.
        gate.streams.client_sent(HEADERS, END_STREAM, 7);
        gate.tell();
        let seventh = serve();
        gate.streams.client_sent(HEADERS, END_STREAM, 9);
        gate.streams.router_sent(HEADERS, END_STREAM, 7);
        gate.tell();
        drop(seventh);
        let ninth = serve();
        assert_eq!(limit.used(), 100);
        // The answers go with the connection.
        drop(ninth);
        assert_eq!(limit.used(), 100);
        drop(gate);
        assert_eq!(limit.used(), 0);
        drop(serve());
        assert_eq!(limit.used(), 0);
    }

    /// Many answers may end in one write: their places go back together, each to whom it is counted for.
    #[test]
    fn places_go_back_to_whom_they_are_counted_for() {
        let limit = Limit::new(1 << 20);
        let shared = Arc::new(H2Shared::default());
        let mut gate = H2Gate::new(tokio::io::empty(), shared.clone(), limit.clone(), None, 100);
        let source = |i: u8| Some(Source::of(std::net::IpAddr::from([192, 0, 2, i])));
        let ids: Vec<u32> = (0..60).map(|n| 2 * n + 1).collect();
        for id in &ids {
            gate.streams.client_sent(HEADERS, END_STREAM, *id);
        }
        gate.tell();
        let mut uploads = Vec::new();
        for n in 0..60 {
            let mut place = Place::of(Some(shared.clone()));
            place.keep(limit.take(source(n % 3), 100 + usize::from(n)).unwrap());
            assert_eq!(place.source(), source(n % 3));
            // Every tenth has an upload that goes on.
            if n % 10 == 0 {
                uploads.extend(place.shared());
            }
        }
        let all: usize = (100..160).sum();
        assert_eq!((limit.used(), shared.kept.load(Ordering::Relaxed)), (all, 60));
        for id in &ids {
            gate.streams.router_sent(DATA, END_STREAM, *id);
        }
        gate.tell();
        let left: usize = uploads.iter().map(|slot| slot.amount()).sum();
        assert_eq!((limit.used(), shared.kept.load(Ordering::Relaxed)), (left, 0));
        assert_eq!(lock(&shared.places).capacity(), 0, "a long list is not kept");
        drop(uploads);
        assert_eq!(limit.used(), 0);
        for n in 0..3 {
            assert!(limit.take(source(n), 1 << 19).is_some(), "nothing is left for address {n}");
        }
    }

    /// The end of a stream may be the last that the client sends: the gate looks again by itself.
    #[tokio::test]
    async fn what_a_reset_stream_held_is_given_back_though_nothing_more_comes() {
        use tokio::io::AsyncWriteExt;
        let (mut client, server) = tokio::io::duplex(1 << 20);
        let limit = Limit::new(4 << 20);
        let mut gate = H2Gate::new(server, Arc::default(), limit.clone(), None, 100);
        let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
        bytes.extend(frame_with(HEADERS, END_HEADERS, 1, &[0; 20]));
        for _ in 0..40 {
            bytes.extend(frame(DATA, 1, &[7; 16 << 10]));
        }
        client.write_all(&bytes).await.unwrap();
        let used = limit.clone();
        let reading = tokio::spawn(async move {
            let mut buf = vec![0u8; 16 << 10];
            while gate.read(&mut buf).await.is_ok_and(|n| n > 0) {}
        });
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(used.used() > 0);
        client.write_all(&frame(RST_STREAM, 1, &[0; 4])).await.unwrap();
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(used.used(), 0);
        drop(client);
        reading.await.unwrap();
    }

    /// h2's list of frames never gets shorter: what it takes stays counted.
    #[test]
    fn a_long_list_of_frames_counts_for_as_long_as_the_connection_lives() {
        let limit = Limit::new(4 << 20);
        let mut gate = H2Gate::new(tokio::io::empty(), Arc::default(), limit.clone(), None, 100);
        let cx = Context::from_waker(std::task::Waker::noop());
        gate.streams.client_sent(HEADERS, 0, 1);
        gate.streams.client_sent(DATA, 0, 1);
        gate.kept.reads_into(1, 8 << 10);
        gate.kept.came += 4_000;
        gate.look();
        assert!(gate.settle(&cx));
        assert_eq!(shares(&limit), 16);
        gate.streams.client_sent(RST_STREAM, 0, 1);
        assert!(gate.pending::<()>(&cx).is_pending());
        assert!(gate.settle(&cx));
        assert_eq!((gate.kept.held(), shares(&limit)), (0, 16), "4,000 lines");
        drop(gate);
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
                // For h2 to hand over what it has: none of them.
                Poll::Pending => {}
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
        let mut gate = H2Gate::new(tokio::io::empty(), shared.clone(), limit.clone(), None, 100);
        let waker = std::task::Waker::noop();
        let cx = Context::from_waker(waker);
        gate.streams.client_sent(HEADERS, 0, 1);
        upload(&mut gate, 2, LARGEST);
        assert!(!gate.settle(&cx), "nothing free");
        drop(other);
        assert!(gate.settle(&cx));
        assert_eq!(limit.used(), CHUNK as usize);
        drop((gate, shared));
        assert_eq!(limit.used(), 0, "given back with the connection");
    }
}
