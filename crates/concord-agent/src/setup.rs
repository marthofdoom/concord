//! What `init` writes for either role: files that are complete or absent, the certificate, and
//! the hash files.

use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

use anyhow::{bail, Context};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use sha2::{Digest, Sha256};

use crate::auth::hex;

/// Creates `path` with `mode`; fails when it exists.
pub fn write_new(path: &Path, data: &[u8], mode: u32) -> anyhow::Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .with_context(|| path.display().to_string())?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

/// Replaces `path` by renaming a complete file over it.
pub fn replace(path: &Path, data: &[u8], mode: u32) -> anyhow::Result<()> {
    let tmp = path.with_extension("new");
    let _ = std::fs::remove_file(&tmp);
    write_new(&tmp, data, mode)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// The SHA-256 of the first certificate of a PEM file.
pub fn cert_sha256(cert: &Path) -> anyhow::Result<[u8; 32]> {
    let der = CertificateDer::pem_file_iter(cert)
        .with_context(|| cert.display().to_string())?
        .next()
        .context("no certificate in the PEM file")??;
    Ok(Sha256::digest(der.as_ref()).into())
}

/// A digest as callers pin it: upper-case hex pairs joined by colons.
pub fn colon_hex(d: &[u8]) -> String {
    d.iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

pub fn fingerprint(cert: &Path) -> anyhow::Result<String> {
    Ok(colon_hex(&cert_sha256(cert)?))
}

/// Replaces the hash file by renaming a complete one over it: the running
/// agent reads it again on its next request.
pub fn write_hashes(path: &Path, hashes: &[[u8; 32]]) -> anyhow::Result<()> {
    let text: String = hashes.iter().map(|h| format!("{}\n", hex(h))).collect();
    replace(path, text.as_bytes(), 0o600)
}

/// Makes the key and the self-signed certificate when neither exists. rcgen's default is an
/// ECDSA P-256 key and a certificate valid from 1975 to 4096 (rcgen 0.13.2, `KeyPair::generate`
/// and `CertificateParams::default`), so it does not expire and a board whose clock is wrong
/// before NTP still presents a certificate in its validity period.
pub fn ensure_certificate(cert: &Path, key: &Path, names: Vec<String>) -> anyhow::Result<()> {
    if cert.exists() && key.exists() {
        return Ok(());
    }
    if cert.exists() != key.exists() {
        bail!("only one of the certificate and key exists; remove it and run init again");
    }
    let names = if names.is_empty() {
        vec!["concord-agent".to_string()]
    } else {
        names
    };
    let made = rcgen::generate_simple_self_signed(names)?;
    write_new(key, made.key_pair.serialize_pem().as_bytes(), 0o600)?;
    write_new(cert, made.cert.pem().as_bytes(), 0o644)?;
    Ok(())
}
