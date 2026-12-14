//! `X-Oxarium-Source` (compute.md "The HTTP router", Routing): how the
//! control plane, which is no instance, names the environment of a request on
//! the internal listener (webhooks to `http://<service>.internal`).
//! `<environment_id>;<unix_seconds>;<base64url HMAC-SHA256 over the first two>`
//! under the snapshot's `control_plane.key`.

use ring::hmac;

/// How far the header's time may be from the router's clock.
pub const MAX_SKEW_S: u64 = 300;

/// The snapshot's `control_plane.key`. No `Debug`: a secret.
pub struct SourceKey(hmac::Key);

impl SourceKey {
    /// From standard base64 of 32 bytes.
    pub fn parse(base64: &str) -> Option<Self> {
        let mut bytes = zeroize::Zeroizing::new([0u8; 32]);
        if crate::analytics::base64_decode(base64.as_bytes(), &mut bytes[..])? != 32 {
            return None;
        }
        Some(Self(hmac::Key::new(hmac::HMAC_SHA256, &bytes[..])))
    }

    /// The environment the header names, when it is well formed, recent and
    /// signed with this key.
    pub fn verify<'a>(&self, header: &'a [u8], now: u64) -> Option<&'a str> {
        let text = std::str::from_utf8(header).ok()?;
        let (message, signature) = text.rsplit_once(';')?;
        let (environment, seconds) = message.split_once(';')?;
        if environment.is_empty()
            || environment.len() > 64
            || !environment.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        let seconds: u64 = seconds.parse().ok()?;
        if seconds.abs_diff(now) > MAX_SKEW_S {
            return None;
        }
        let mut tag = [0u8; 32];
        if base64url_decode(signature.as_bytes(), &mut tag)? != 32 {
            return None;
        }
        hmac::verify(&self.0, message.as_bytes(), &tag).ok()?;
        Some(environment)
    }
}

/// base64url without padding, through the standard decoder.
fn base64url_decode(input: &[u8], out: &mut [u8]) -> Option<usize> {
    if input.len() > 64 || input.contains(&b'=') {
        return None;
    }
    let mut standard: Vec<u8> = input
        .iter()
        .map(|&b| match b {
            b'-' => b'+',
            b'_' => b'/',
            b'+' | b'/' => b'!',
            other => other,
        })
        .collect();
    while !standard.len().is_multiple_of(4) {
        standard.push(b'=');
    }
    crate::analytics::base64_decode(&standard, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    fn sign(message: &str) -> String {
        let bytes: Vec<u8> = (0u8..32).collect();
        let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &bytes), message.as_bytes());
        format!("{message};{}", base64url(tag.as_ref()))
    }

    fn base64url(bytes: &[u8]) -> String {
        const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let n = chunk.iter().enumerate().fold(0u32, |n, (i, b)| n | u32::from(*b) << (16 - 8 * i));
            for i in 0..=chunk.len() {
                out.push(ABC[(n >> (18 - 6 * i) & 63) as usize] as char);
            }
        }
        out
    }

    #[test]
    fn a_signed_recent_header_names_its_environment() {
        let key = SourceKey::parse(KEY).unwrap();
        let env = "0193b5e0-7c1a-7d2e-9f00-00000000000e";
        let header = sign(&format!("{env};1765000000"));
        assert_eq!(key.verify(header.as_bytes(), 1_765_000_100), Some(env));
        assert_eq!(key.verify(header.as_bytes(), 1_765_000_301), None, "too old");
        let other = header.replacen("000e", "000f", 1);
        assert_eq!(key.verify(other.as_bytes(), 1_765_000_000), None, "the environment is signed");
        assert_eq!(key.verify(b"x;1;y", 1), None);
        assert!(SourceKey::parse("c2hvcnQ=").is_none(), "32 bytes or nothing");
    }
}
