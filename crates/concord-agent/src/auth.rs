//! Bearer-token check. The agent stores only the token's SHA-256: the token
//! is 32 random bytes, so a fast hash is enough, and a stolen hash file does
//! not let anyone call the agent.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Failures from one address before it is refused outright for `WINDOW`.
pub const MAX_FAILURES: u32 = 5;
pub const WINDOW: Duration = Duration::from_secs(60);
/// Bound on remembered addresses, so a flood cannot grow the map unbounded.
const MAX_TRACKED: usize = 4096;

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Denied,
    /// Too many failures from this address; the token was not even checked.
    Throttled,
}

pub struct Auth {
    hash: [u8; 32],
    failures: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

pub fn hash_token(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A new token: 32 random bytes as hex.
pub fn new_token() -> anyhow::Result<String> {
    let mut b = [0u8; 32];
    getrandom::getrandom(&mut b).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    Ok(hex(&b))
}

impl Auth {
    pub fn new(hash: [u8; 32]) -> Self {
        Auth {
            hash,
            failures: Mutex::new(HashMap::new()),
        }
    }

    /// Reads the hex hash `init` wrote.
    pub fn from_hex(text: &str) -> anyhow::Result<Self> {
        let t = text.trim();
        if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
            anyhow::bail!("the token hash is not 64 hex digits");
        }
        let mut h = [0u8; 32];
        for (i, c) in t.as_bytes().chunks(2).enumerate() {
            h[i] = u8::from_str_radix(std::str::from_utf8(c)?, 16)?;
        }
        Ok(Auth::new(h))
    }

    /// Checks an `Authorization` header value.
    pub fn check(&self, peer: IpAddr, header: Option<&str>) -> Verdict {
        self.check_at(peer, header, Instant::now())
    }

    fn check_at(&self, peer: IpAddr, header: Option<&str>, now: Instant) -> Verdict {
        let mut f = self
            .failures
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((n, since)) = f.get(&peer) {
            if now.duration_since(*since) >= WINDOW {
                f.remove(&peer);
            } else if *n >= MAX_FAILURES {
                return Verdict::Throttled;
            }
        }
        let presented = header.and_then(|h| h.strip_prefix("Bearer ")).unwrap_or("");
        // Hashing first makes the compare fixed-length whatever was sent.
        if bool::from(hash_token(presented).ct_eq(&self.hash)) && !presented.is_empty() {
            return Verdict::Allowed;
        }
        if f.len() >= MAX_TRACKED && !f.contains_key(&peer) {
            f.retain(|_, (_, since)| now.duration_since(*since) < WINDOW);
            // Still full: the oldest window goes, so a flood of new
            // addresses cannot reset the count of the one being throttled
            // now unless it is also the oldest.
            if f.len() >= MAX_TRACKED {
                if let Some(oldest) = f
                    .iter()
                    .min_by_key(|(_, (_, since))| *since)
                    .map(|(p, _)| *p)
                {
                    f.remove(&oldest);
                }
            }
        }
        let e = f.entry(peer).or_insert((0, now));
        e.0 += 1;
        Verdict::Denied
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_table_evicts_the_oldest_not_everyone() {
        let a = Auth::from_hex(&hex(&hash_token("s3cret"))).unwrap();
        let t0 = Instant::now();
        for i in 0..MAX_TRACKED - 1 {
            let ip = IpAddr::from([10, 0, (i >> 8) as u8, i as u8]);
            a.check_at(ip, None, t0);
        }
        let bad: IpAddr = "192.0.2.9".parse().unwrap();
        let later = t0 + Duration::from_secs(1);
        for _ in 0..MAX_FAILURES {
            a.check_at(bad, None, later);
        }
        assert_eq!(a.check_at(bad, None, later), Verdict::Throttled);
        // The table is full; new addresses keep arriving.
        for i in 0..10u8 {
            a.check_at(IpAddr::from([198, 51, 100, i]), None, later);
        }
        assert_eq!(a.check_at(bad, None, later), Verdict::Throttled);
    }

    #[test]
    fn token_and_throttle() {
        let a = Auth::from_hex(&hex(&hash_token("s3cret"))).unwrap();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        let t0 = Instant::now();
        assert_eq!(a.check_at(ip, Some("Bearer s3cret"), t0), Verdict::Allowed);
        for bad in [None, Some("s3cret"), Some("Bearer s3cre"), Some("Bearer ")] {
            assert_eq!(a.check_at(other, bad, t0), Verdict::Denied, "{bad:?}");
        }
        assert_eq!(a.check_at(ip, Some("Bearer no"), t0), Verdict::Denied);
        assert_eq!(a.check_at(other, Some("Bearer no"), t0), Verdict::Denied);
        assert_eq!(a.check_at(other, Some("Bearer no"), t0), Verdict::Throttled);
        // Throttled means even the right token is not looked at.
        assert_eq!(
            a.check_at(other, Some("Bearer s3cret"), t0),
            Verdict::Throttled
        );
        assert_eq!(a.check_at(ip, Some("Bearer s3cret"), t0), Verdict::Allowed);
        let later = t0 + WINDOW;
        assert_eq!(
            a.check_at(other, Some("Bearer s3cret"), later),
            Verdict::Allowed
        );
    }

    #[test]
    fn an_empty_token_never_matches() {
        let a = Auth::new(hash_token(""));
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(a.check(ip, Some("Bearer ")), Verdict::Denied);
        assert!(Auth::from_hex("abc").is_err());
        assert_eq!(new_token().unwrap().len(), 64);
    }
}
