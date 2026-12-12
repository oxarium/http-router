//! Randomness from the operating system (via ring's `SystemRandom`).

use std::cell::RefCell;

use ring::rand::{SecureRandom, SystemRandom};

/// Fills `buf` with random bytes. If the system generator fails the process
/// aborts: there is no safe fallback.
pub fn fill(buf: &mut [u8]) {
    if SystemRandom::new().fill(buf).is_err() {
        tracing::error!("the system random number generator failed; aborting");
        std::process::abort();
    }
}

pub fn u64() -> u64 {
    let mut b = [0u8; 8];
    fill(&mut b);
    u64::from_be_bytes(b)
}

/// A uniformly random duration in `[0, max_ms]` milliseconds (for jitter).
pub fn jitter_ms(max_ms: u64) -> u64 {
    if max_ms == 0 { 0 } else { u64() % (max_ms + 1) }
}

/// Random bytes drawn 512 at a time per thread, so a request id does not
/// cost a system call.
struct Reservoir {
    bytes: [u8; 512],
    used: usize,
}

thread_local! {
    static RESERVOIR: RefCell<Reservoir> = const { RefCell::new(Reservoir { bytes: [0; 512], used: 512 }) };
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// A new request id: 128 random bits as 32 lowercase hex characters.
pub fn request_id() -> [u8; 32] {
    let mut raw = [0u8; 16];
    RESERVOIR.with(|r| {
        let mut r = r.borrow_mut();
        if r.used + raw.len() > r.bytes.len() {
            fill(&mut r.bytes);
            r.used = 0;
        }
        let start = r.used;
        raw.copy_from_slice(&r.bytes[start..start + 16]);
        r.used += 16;
    });
    let mut out = [0u8; 32];
    for (i, b) in raw.iter().enumerate() {
        out[2 * i] = HEX[usize::from(b >> 4)];
        out[2 * i + 1] = HEX[usize::from(b & 0x0f)];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_ids_are_hex_and_distinct() {
        let ids: Vec<[u8; 32]> = (0..200).map(|_| request_id()).collect();
        for id in &ids {
            assert!(id.iter().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        }
        let unique: std::collections::HashSet<_> = ids.iter().collect();
        assert_eq!(unique.len(), ids.len());
    }

    #[test]
    fn jitter_is_bounded() {
        assert_eq!(jitter_ms(0), 0);
        for _ in 0..100 {
            assert!(jitter_ms(10) <= 10);
        }
    }
}
