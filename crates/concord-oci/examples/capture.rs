//! Records real anonymous registry responses as fixtures.
//!
//! ```text
//! cargo run -p concord-oci --features capture --example capture -- \
//!     --out crates/concord-oci/tests/fixtures/registry
//! ```
//!
//! Reads only: manifests and config blobs of a few public Docker Hub images.
//! Bearer tokens are replaced before anything is written.

use std::path::PathBuf;

use concord_oci::{
    ImageRef, ImageResolver, Platform, RecordingFetch, RegistryClient, ReqwestFetch,
};

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    let out = args
        .iter()
        .position(|a| a == "--out")
        .and_then(|i| args.get(i + 1))
        .map(PathBuf::from)
        .ok_or("missing --out")?;
    let rec = std::sync::Arc::new(RecordingFetch::new(ReqwestFetch::new()?));
    // A fresh client per resolve: a cached token would hide the 401 exchange
    // that a replaying client starts with.
    let fresh = || RegistryClient::new(Box::new(rec.clone()));
    let amd64 = Platform::linux_amd64();
    let arm64: Platform = "linux/arm64/v8".parse()?;
    for (r, p) in [
        ("nginx:latest", &amd64),
        ("nginx:stable", &amd64),
        ("alpine:latest", &amd64),
        ("alpine:latest", &arm64),
    ] {
        fresh().resolve(&r.parse::<ImageRef>()?, p).await?;
    }
    // A single-platform manifest, reached by its digest.
    let a = fresh()
        .resolve(&"alpine:latest".parse::<ImageRef>()?, &amd64)
        .await?;
    let mut by_digest = a.reference.clone();
    by_digest.tag = None;
    by_digest.digest = Some(a.platform_digest);
    fresh().resolve(&by_digest, &amd64).await?;
    rec.snapshot().write(&out)?;
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    if let Err(e) = run().await {
        eprintln!("capture: {e}");
        std::process::exit(1);
    }
}
