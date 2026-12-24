//! What memory is really used, and one level everything else reads (fleet-protocol.md "The
//! routers bound themselves").
//!
//! Normal traffic pays nothing for the protection against clients that make the router or the
//! kernel hold memory: while the router's container and the machine's TCP memory are under
//! half, the router is what it was before any of it, and the kernel sizes every buffer as it
//! likes. A watcher reads both every [`TICK`] while there are client connections (nothing when
//! there are none) and sets the level:
//!
//! * [`Level::Calm`], both under half: no restriction at all.
//! * [`Level::Tight`], from half of either on: new connections to apps ask for a small receive
//!   buffer before `connect`, reads from apps take at most 16 KiB, and new client connections get
//!   a low `TCP_NOTSENT_LOWAT`.
//! * [`Level::Over`], from three quarters on: as tight, and at most once a second the HTTP/2
//!   connections that have moved nothing for [`STILL_FOR`] and hold at least [`MIN_HOLD`] of
//!   uploads are ended, the largest first, until it would be under half (one that waits for a
//!   share with an app that echoes stands still too; crate::h2gate).
//!
//! The level goes down only after [`DOWN_AFTER`] under the lower mark, so that it does not
//! flap.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU8, Ordering};
use std::time::{Duration, Instant};

/// How often the watcher looks while there are client connections.
pub const TICK: Duration = Duration::from_millis(50);
/// A level goes down only after this long under its lower mark.
pub const DOWN_AFTER: Duration = Duration::from_secs(2);
/// From this share of the container's limit or of the machine's TCP memory on: [`Level::Tight`].
pub const TIGHT_AT: f64 = 0.5;
/// From this share on: [`Level::Over`].
pub const OVER_AT: f64 = 0.75;
/// A connection that moved nothing for this long may be ended at [`Level::Over`].
pub const STILL_FOR: Duration = Duration::from_secs(1);
/// A connection that holds less is never ended for pressure.
pub const MIN_HOLD: u64 = 32 << 10;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Level {
    #[default]
    Calm = 0,
    Tight = 1,
    Over = 2,
}

impl Level {
    pub fn from_u8(v: u8) -> Self {
        match v {
            2 => Self::Over,
            1 => Self::Tight,
            _ => Self::Calm,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Calm => "calm",
            Self::Tight => "tight",
            Self::Over => "over",
        }
    }
}

/// Milliseconds since the process started: the clock connections note their progress by
/// (crate::h2gate).
pub fn now_ms() -> u64 {
    static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    u64::try_from(EPOCH.get_or_init(Instant::now).elapsed().as_millis()).unwrap_or(u64::MAX)
}

/// The level of this moment.
#[derive(Debug, Default)]
pub struct Pressure {
    level: AtomicU8,
    active: tokio::sync::Notify,
}

impl Pressure {
    pub fn level(&self) -> Level {
        Level::from_u8(self.level.load(Ordering::Acquire))
    }

    /// At [`Level::Tight`] or above.
    pub fn tight(&self) -> bool {
        self.level() >= Level::Tight
    }

    pub fn set(&self, level: Level) {
        self.level.store(level as u8, Ordering::Release);
    }

    /// The first client connection after none: the watcher looks again.
    pub fn wake(&self) {
        self.active.notify_one();
    }

    /// Until [`Self::wake`].
    pub async fn woken(&self) {
        self.active.notified().await;
    }
}

/// The level a share of a limit asks for.
pub fn wanted(ratio: f64) -> Level {
    if ratio >= OVER_AT {
        Level::Over
    } else if ratio >= TIGHT_AT {
        Level::Tight
    } else {
        Level::Calm
    }
}

/// Up at once, down only after [`DOWN_AFTER`] below the current level.
#[derive(Debug, Default)]
pub struct Hysteresis {
    level: Level,
    lower_since: Option<Instant>,
}

impl Hysteresis {
    pub fn level(&self) -> Level {
        self.level
    }

    pub fn step(&mut self, wanted: Level, now: Instant) -> Level {
        if wanted >= self.level {
            self.level = wanted;
            self.lower_since = None;
        } else {
            let since = *self.lower_since.get_or_insert(now);
            if now.saturating_duration_since(since) >= DOWN_AFTER {
                self.level = wanted;
                self.lower_since = None;
            }
        }
        self.level
    }
}

/// One look at what is used.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Reading {
    /// The container's memory, sockets included (`memory.current`), and its limit.
    pub container: Option<(u64, u64)>,
    /// The machine's TCP memory in pages (`/proc/net/sockstat`) and where the kernel starts to
    /// press (the middle value of `net.ipv4.tcp_mem`).
    pub tcp: Option<(u64, u64)>,
    pub page: u64,
}

impl Reading {
    pub fn ratio(&self) -> f64 {
        self.ratio_without(0)
    }

    /// The share it would be with `bytes` given back (by the kernel and the router).
    pub fn ratio_without(&self, bytes: u64) -> f64 {
        let share = |used: u64, limit: u64| if limit == 0 { 0.0 } else { used as f64 / limit as f64 };
        let container = self.container.map_or(0.0, |(used, limit)| share(used.saturating_sub(bytes), limit));
        let tcp = self.tcp.map_or(0.0, |(pages, middle)| share(pages.saturating_sub(bytes / self.page.max(1)), middle));
        container.max(tcp)
    }
}

/// Where the watcher reads.
#[derive(Debug, Clone)]
pub struct Sources {
    cgroup: Option<PathBuf>,
    limit: Option<u64>,
    tcp_middle: Option<u64>,
    page: u64,
}

impl Sources {
    /// The router's own cgroup (inside its container that is the container's) and its limit;
    /// the machine's `tcp_mem` (the router is on the host network). What cannot be read is left
    /// out, and so is a cgroup without a limit (`max`: a process outside a container shares its
    /// cgroup with others, whose memory is not the router's).
    pub fn discover() -> Self {
        let cgroup = std::fs::read_to_string("/proc/self/cgroup")
            .ok()
            .and_then(|text| {
                cgroup_path(&text).map(|path| PathBuf::from("/sys/fs/cgroup").join(path.trim_start_matches('/')))
            })
            .filter(|dir| dir.join("memory.current").exists());
        let limit = cgroup
            .as_ref()
            .and_then(|dir| std::fs::read_to_string(dir.join("memory.max")).ok())
            .and_then(|text| text.trim().parse::<u64>().ok());
        let tcp_middle = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_mem")
            .ok()
            .and_then(|text| text.split_whitespace().nth(1)?.parse().ok());
        Self { cgroup, limit, tcp_middle, page: rustix::param::page_size() as u64 }
    }

    pub fn read(&self) -> Reading {
        let container = self.cgroup.as_ref().zip(self.limit).and_then(|(dir, limit)| {
            let used = std::fs::read_to_string(dir.join("memory.current")).ok()?.trim().parse().ok()?;
            Some((used, limit))
        });
        let tcp = self.tcp_middle.and_then(|middle| {
            let pages = sockstat_tcp_pages(&std::fs::read_to_string("/proc/net/sockstat").ok()?)?;
            Some((pages, middle))
        });
        Reading { container, tcp, page: self.page }
    }
}

/// The path of the unified hierarchy in `/proc/self/cgroup` (`0::/path`).
pub fn cgroup_path(text: &str) -> Option<&str> {
    text.lines().find_map(|line| line.strip_prefix("0::"))
}

/// The `mem` of the `TCP:` line of `/proc/net/sockstat`, in pages.
pub fn sockstat_tcp_pages(text: &str) -> Option<u64> {
    let line = text.lines().find(|l| l.starts_with("TCP:"))?;
    let mut words = line.split_whitespace();
    while let Some(w) = words.next() {
        if w == "mem" {
            return words.next()?.parse().ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_from_half_and_three_quarters() {
        assert_eq!(wanted(0.49), Level::Calm);
        assert_eq!(wanted(0.5), Level::Tight);
        assert_eq!(wanted(0.74), Level::Tight);
        assert_eq!(wanted(0.75), Level::Over);
    }

    #[test]
    fn up_at_once_down_after_two_seconds_below() {
        let t = Instant::now();
        let mut h = Hysteresis::default();
        assert_eq!(h.step(Level::Over, t), Level::Over);
        assert_eq!(h.step(Level::Calm, t + Duration::from_millis(100)), Level::Over);
        // Up again in between: the two seconds start anew.
        assert_eq!(h.step(Level::Over, t + Duration::from_millis(1500)), Level::Over);
        assert_eq!(h.step(Level::Calm, t + Duration::from_millis(1600)), Level::Over);
        assert_eq!(h.step(Level::Tight, t + Duration::from_millis(3500)), Level::Over);
        assert_eq!(h.step(Level::Calm, t + Duration::from_millis(3600)), Level::Calm);
    }

    #[test]
    fn the_larger_share_counts() {
        let r = Reading { container: Some((60, 100)), tcp: Some((10, 100)), page: 1 };
        assert!((r.ratio() - 0.6).abs() < 1e-9);
        let r = Reading { container: Some((10, 100)), tcp: Some((80, 100)), page: 4096 };
        assert!((r.ratio() - 0.8).abs() < 1e-9);
        assert!((r.ratio_without(40 * 4096) - 0.4).abs() < 1e-9);
        assert_eq!(Reading::default().ratio(), 0.0, "nothing readable: calm");
    }

    #[test]
    fn proc_files_are_read() {
        let stat = "sockets: used 290\nTCP: inuse 18 orphan 0 tw 4 alloc 22 mem 1708\nUDP: inuse 3 mem 2\n";
        assert_eq!(sockstat_tcp_pages(stat), Some(1708));
        assert_eq!(cgroup_path("0::/system.slice/x.scope\n"), Some("/system.slice/x.scope"));
    }
}
