//! Test fixtures for `oxarium-http-router`: throwaway CAs, a fake control
//! plane (routes long-poll and reports), a fake agent wake endpoint, routes
//! snapshots, upstream servers and HTTP clients.

pub mod client;
pub mod fakeagent;
pub mod fakecp;
pub mod httpsrv;
pub mod pki;
pub mod routes;
pub mod upstream;

/// Installs the *ring* provider as the process default (rustls needs one
/// when several are compiled in).
pub fn init_crypto() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Resident set size of this process in bytes (Linux).
pub fn rss_bytes() -> u64 {
    rss_of("self")
}

/// Resident set size of process `pid` in bytes (Linux); 0 if unknown.
pub fn rss_of(pid: &str) -> u64 {
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else { return 0 };
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|v| v.trim().trim_end_matches("kB").trim().parse::<u64>().ok())
        .map_or(0, |kb| kb * 1024)
}
