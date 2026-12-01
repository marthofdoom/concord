//! Bearer-token check. The agent stores only the token's SHA-256: the token
//! is 32 random bytes, so a fast hash is enough, and a stolen hash file does
//! not let anyone call the agent.
//!
//! The hash file may hold more than one hash, one per line: while a new token
//! is handed to its caller (the Concord server), the old one keeps working,
//! and it is retired only once the caller has the new one. The file is read
//! again whenever it changes, so adding or retiring a token needs no restart,
//! which would cut off an update the agent is serving.

use std::collections::HashMap;
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// Failures from one address before it is refused outright for `WINDOW`.
pub const MAX_FAILURES: u32 = 5;
pub const WINDOW: Duration = Duration::from_secs(60);
/// Bound on remembered addresses, so a flood cannot grow the map unbounded.
const MAX_TRACKED: usize = 4096;
/// Hashes one file may hold: the token in use, one being handed over, and
/// slack for a handover that was cut off.
pub const MAX_TOKENS: usize = 4;

#[derive(Debug, PartialEq, Eq)]
pub enum Verdict {
    Allowed,
    Denied,
    /// Too many failures from this address; the token was not even checked.
    Throttled,
}

/// What identifies a version of the hash file: a rename, as `init` writes
/// it, changes the inode.
type Stamp = (u64, u64, i64, i64, u64);

struct Hashes {
    stamp: Option<Stamp>,
    hashes: Vec<[u8; 32]>,
}

pub struct Auth {
    file: Option<PathBuf>,
    hashes: Mutex<Hashes>,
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

/// The hashes of a hash file's text: one or more lines of 64 hex digits.
pub fn parse_hashes(text: &str) -> anyhow::Result<Vec<[u8; 32]>> {
    let mut out = Vec::new();
    for t in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
            anyhow::bail!("a token hash is not 64 hex digits");
        }
        let mut h = [0u8; 32];
        for (i, c) in t.as_bytes().chunks(2).enumerate() {
            h[i] = u8::from_str_radix(std::str::from_utf8(c)?, 16)?;
        }
        if !out.contains(&h) {
            out.push(h);
        }
    }
    if out.is_empty() {
        anyhow::bail!("the token hash file holds no hash");
    }
    if out.len() > MAX_TOKENS {
        anyhow::bail!("the token hash file holds more than {MAX_TOKENS} hashes");
    }
    Ok(out)
}

fn stamp(path: &Path) -> std::io::Result<Stamp> {
    let m = std::fs::metadata(path)?;
    Ok((m.dev(), m.ino(), m.mtime(), m.mtime_nsec(), m.size()))
}

impl Auth {
    pub fn new(hash: [u8; 32]) -> Self {
        Auth {
            file: None,
            hashes: Mutex::new(Hashes {
                stamp: None,
                hashes: vec![hash],
            }),
            failures: Mutex::new(HashMap::new()),
        }
    }

    /// Reads the hex hash(es) `init` wrote.
    pub fn from_hex(text: &str) -> anyhow::Result<Self> {
        let hashes = parse_hashes(text)?;
        Ok(Auth {
            file: None,
            hashes: Mutex::new(Hashes {
                stamp: None,
                hashes,
            }),
            failures: Mutex::new(HashMap::new()),
        })
    }

    /// The hash file `init` writes, read now and again whenever it changes.
    pub fn from_file(path: &Path) -> anyhow::Result<Self> {
        let st = stamp(path).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let text = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let hashes = parse_hashes(&text).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        Ok(Auth {
            file: Some(path.to_path_buf()),
            hashes: Mutex::new(Hashes {
                stamp: Some(st),
                hashes,
            }),
            failures: Mutex::new(HashMap::new()),
        })
    }

    /// The hashes as the file holds them now. A file that cannot be read or
    /// holds no valid hash accepts no token: it is written by renaming a
    /// complete one over it, so that is never a moment of a change.
    fn current(&self) -> Vec<[u8; 32]> {
        let mut h = self
            .hashes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(path) = &self.file {
            let now = stamp(path).ok();
            if now.is_none() || now != h.stamp {
                let read = std::fs::read_to_string(path)
                    .map_err(anyhow::Error::from)
                    .and_then(|t| parse_hashes(&t));
                h.hashes = match read {
                    Ok(v) => {
                        tracing::info!(tokens = v.len(), "the token hash file changed; reloaded");
                        v
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, file = %path.display(),
                            "the token hash file cannot be read; every token is refused");
                        Vec::new()
                    }
                };
                h.stamp = now;
            }
        }
        h.hashes.clone()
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
        // Hashing first makes the compare fixed-length whatever was sent;
        // every hash is compared, so which one matched does not show.
        let got = hash_token(presented);
        let matched = self
            .current()
            .iter()
            .fold(0u8, |acc, h| acc | got.ct_eq(h).unwrap_u8());
        if matched == 1 && !presented.is_empty() {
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
    fn every_hash_in_the_file_is_accepted_and_a_change_is_picked_up() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("token.sha256");
        let write = |text: String| {
            let tmp = dir.path().join("token.new");
            std::fs::write(&tmp, text).unwrap();
            std::fs::rename(&tmp, &p).unwrap();
        };
        write(format!("{}\n", hex(&hash_token("old"))));
        let a = Auth::from_file(&p).unwrap();
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(a.check(ip, Some("Bearer old")), Verdict::Allowed);
        assert_eq!(a.check(ip, Some("Bearer new")), Verdict::Denied);
        // A new token handed over: both work, without a restart.
        write(format!(
            "{}\n{}\n",
            hex(&hash_token("old")),
            hex(&hash_token("new"))
        ));
        assert_eq!(a.check(ip, Some("Bearer new")), Verdict::Allowed);
        assert_eq!(a.check(ip, Some("Bearer old")), Verdict::Allowed);
        // The old one retired.
        write(format!("{}\n", hex(&hash_token("new"))));
        assert_eq!(a.check(ip, Some("Bearer old")), Verdict::Denied);
        assert_eq!(a.check(ip, Some("Bearer new")), Verdict::Allowed);
        // A broken or missing file lets nobody in.
        write("not a hash\n".into());
        assert_eq!(a.check(ip, Some("Bearer new")), Verdict::Denied);
        std::fs::remove_file(&p).unwrap();
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        assert_eq!(a.check(other, Some("Bearer new")), Verdict::Denied);
        assert!(parse_hashes("").is_err());
        let five: String = (0..5)
            .map(|i| format!("{}\n", hex(&hash_token(&i.to_string()))))
            .collect();
        assert!(parse_hashes(&five).is_err());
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
