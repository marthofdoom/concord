//! Pulling an OCI image into a PVE storage as a container template.
//!
//! Relies on PVE 9.2 (verified in pve-manager 9.2.21's API2/Storage/Status.pm
//! and Content.pm; the live behaviour was measured on 9.2.28):
//! `POST /nodes/{node}/storage/{storage}/oci-registry-pull` with `reference`
//! (`registry/name:tag`, no `@digest`) and `filename` (a `.tar` is appended;
//! an existing file is refused), `GET .../content?content=vztmpl`, and
//! `DELETE .../content/{volid}`. This module never touches a guest.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use concord_pve::{api_path, wait_for_task, Method, PveApi, PveError, TaskOutcome};
use serde_json::Value;

use crate::reference::{Digest, ImageRef, Platform};
use crate::registry::{ImageResolver, OciError, Resolved};

#[derive(Clone, Copy, Debug)]
pub struct PullOptions {
    pub poll_interval: Duration,
    /// How long to wait for the pull task. A timeout leaves the task running.
    pub timeout: Duration,
}

impl Default for PullOptions {
    fn default() -> Self {
        PullOptions {
            poll_interval: Duration::from_secs(2),
            timeout: Duration::from_secs(30 * 60),
        }
    }
}

#[derive(Debug)]
pub struct PulledTemplate {
    pub volid: String,
    /// What the registry said the tag meant, before and after the pull alike.
    pub resolved: Resolved,
}

#[derive(Debug, thiserror::Error)]
pub enum PullError {
    #[error("PVE cannot pull by digest; give a tag, and Concord pins the digest it resolves")]
    DigestReference,
    #[error(
        "the node reports the architecture {0:?}, which Concord does not map to an OCI platform"
    )]
    UnknownArchitecture(String),
    #[error("could not list the storage content after the pull ({reason}); {cleanup}")]
    ListingFailed { reason: PveError, cleanup: String },
    #[error("registry: {0}")]
    Registry(#[from] OciError),
    #[error("PVE: {0}")]
    Pve(#[from] PveError),
    #[error("the pull task failed on PVE: {0}")]
    TaskFailed(String),
    #[error("the pull task is still running after {0:?}; it was left running")]
    TaskTimeout(Duration),
    #[error("PVE reported the pull done but {0} is not in the storage")]
    TemplateMissing(String),
    #[error("the tag moved during the pull: {before} became {after}; {cleanup}")]
    TagMoved {
        before: Digest,
        after: Digest,
        /// What happened to the template that was pulled.
        cleanup: String,
    },
    #[error("could not confirm the tag during the pull ({reason}); {cleanup}")]
    Unverified { reason: OciError, cleanup: String },
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis())
}

/// `concord-<name>-<12 hex of the platform digest>-<ms>`: unique per call, as
/// PVE refuses an existing name, and only characters PVE keeps as they are.
pub(crate) fn template_name(prefix: &str, image: &ImageRef, digest: &Digest) -> String {
    let leaf: String = image
        .repository
        .rsplit('/')
        .next()
        .unwrap_or("image")
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .take(40)
        .collect();
    format!("{prefix}{leaf}-{}-{}", &digest.hex()[..12], now_ms())
}

async fn await_task(
    api: &dyn PveApi,
    node: &str,
    done: Value,
    opts: PullOptions,
) -> Result<(), PullError> {
    // Delete may answer with a task or with nothing.
    let Some(upid) = done.as_str().filter(|s| s.starts_with("UPID:")) else {
        return Ok(());
    };
    match wait_for_task(api, node, upid, opts.poll_interval, opts.timeout).await? {
        TaskOutcome::Ok | TaskOutcome::Warnings(_) => Ok(()),
        TaskOutcome::Failed(why) => Err(PullError::TaskFailed(why)),
        TaskOutcome::TimedOut => Err(PullError::TaskTimeout(opts.timeout)),
    }
}

async fn delete_template(
    api: &dyn PveApi,
    node: &str,
    storage: &str,
    volid: &str,
    opts: PullOptions,
) -> String {
    let result = async {
        let path = api_path(&["nodes", node, "storage", storage, "content", volid])?;
        let done = api.request(Method::Delete, &path, &[]).await?;
        await_task(api, node, done, opts).await
    }
    .await;
    match result {
        Ok(()) => format!("the new template {volid} was deleted"),
        Err(e) => format!("deleting the new template {volid} failed ({e}); remove it by hand"),
    }
}

/// The OCI platform of a node, from `current-kernel.machine` of
/// `GET /nodes/{node}/status` (the uname machine). PVE's skopeo takes no
/// platform override, so the pulled template is always the node's own.
pub(crate) async fn node_platform(api: &dyn PveApi, node: &str) -> Result<Platform, PullError> {
    let path = api_path(&["nodes", node, "status"])?;
    let status = api.request(Method::Get, &path, &[]).await?;
    let machine = status["current-kernel"]["machine"]
        .as_str()
        .unwrap_or_default();
    let architecture = match machine {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => return Err(PullError::UnknownArchitecture(other.to_string())),
    };
    Ok(Platform {
        os: "linux".into(),
        architecture: architecture.into(),
        variant: None,
    })
}

/// The platform the caller configured, else the node's own from its status.
/// Configuring it spares the update token Sys.Audit on the node, which would
/// also open the node's report, every user's task logs and its network, disk
/// and apt state, all for one field.
pub(crate) async fn platform_or_node(
    api: &dyn PveApi,
    node: &str,
    configured: Option<&Platform>,
) -> Result<Platform, PullError> {
    match configured {
        Some(p) => Ok(p.clone()),
        None => node_platform(api, node).await,
    }
}

/// Resolves the node's own platform, pulls, re-resolves and checks the
/// template exists. The caller gets a template that is verified to hold the
/// digest in `resolved`, or an error and no new template.
pub async fn pull_template(
    api: &dyn PveApi,
    resolver: &dyn ImageResolver,
    node: &str,
    storage: &str,
    image: &ImageRef,
    opts: PullOptions,
) -> Result<PulledTemplate, PullError> {
    if image.pve_reference().is_none() || image.digest.is_some() {
        return Err(PullError::DigestReference);
    }
    let platform = node_platform(api, node).await?;
    let before = resolver.resolve(image, &platform).await?;
    let name = template_name("concord-", image, &before.platform_digest);
    pull_resolved(
        api, resolver, node, storage, image, &platform, before, name, opts,
    )
    .await
}

/// [`pull_template`] under a name the caller chose (and journaled) before the
/// pull, so a crash mid-pull leaves a name to clean up. `name` gets `.tar`.
pub async fn pull_template_named(
    api: &dyn PveApi,
    resolver: &dyn ImageResolver,
    node: &str,
    storage: &str,
    image: &ImageRef,
    name: &str,
    opts: PullOptions,
) -> Result<PulledTemplate, PullError> {
    pull_template_named_for(api, resolver, node, storage, image, None, name, opts).await
}

/// [`pull_template_named`] for a configured platform (None reads the node's).
/// skopeo still pulls the node's own platform, so a wrong configured one
/// resolves a digest the template does not hold; the guest's `arch` check in
/// the update preflight is what catches that.
#[allow(clippy::too_many_arguments)]
pub async fn pull_template_named_for(
    api: &dyn PveApi,
    resolver: &dyn ImageResolver,
    node: &str,
    storage: &str,
    image: &ImageRef,
    platform: Option<&Platform>,
    name: &str,
    opts: PullOptions,
) -> Result<PulledTemplate, PullError> {
    if image.pve_reference().is_none() || image.digest.is_some() {
        return Err(PullError::DigestReference);
    }
    let platform = platform_or_node(api, node, platform).await?;
    let before = resolver.resolve(image, &platform).await?;
    pull_resolved(
        api,
        resolver,
        node,
        storage,
        image,
        &platform,
        before,
        name.to_string(),
        opts,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn pull_resolved(
    api: &dyn PveApi,
    resolver: &dyn ImageResolver,
    node: &str,
    storage: &str,
    image: &ImageRef,
    platform: &Platform,
    before: Resolved,
    name: String,
    opts: PullOptions,
) -> Result<PulledTemplate, PullError> {
    let Some(reference) = image.pve_reference() else {
        return Err(PullError::DigestReference);
    };
    let volid = format!("{storage}:vztmpl/{name}.tar");

    let pull_path = api_path(&["nodes", node, "storage", storage, "oci-registry-pull"])?;
    let upid = api
        .request(
            Method::Post,
            &pull_path,
            &[("reference", reference), ("filename", name)],
        )
        .await?;
    await_task(api, node, upid, opts).await?;

    let list_path = api_path(&["nodes", node, "storage", storage, "content"])?;
    let listing = match api
        .request(Method::Get, &list_path, &[("content", "vztmpl".into())])
        .await
    {
        Ok(l) => l,
        // The pull may well have worked; do not leave the template behind.
        Err(reason) => {
            return Err(PullError::ListingFailed {
                reason,
                cleanup: delete_template(api, node, storage, &volid, opts).await,
            })
        }
    };
    let present = listing.as_array().is_some_and(|a| {
        a.iter()
            .any(|e| e["volid"].as_str() == Some(volid.as_str()))
    });
    if !present {
        return Err(PullError::TemplateMissing(volid));
    }

    // The pull took whatever the tag meant at that moment; confirm it is what
    // was resolved. A tag that went A, B, A in between cannot be seen.
    match resolver.resolve(image, platform).await {
        Ok(after) if after.platform_digest == before.platform_digest => Ok(PulledTemplate {
            volid,
            resolved: before,
        }),
        Ok(after) => Err(PullError::TagMoved {
            before: before.platform_digest,
            after: after.platform_digest,
            cleanup: delete_template(api, node, storage, &volid, opts).await,
        }),
        Err(reason) => Err(PullError::Unverified {
            reason,
            cleanup: delete_template(api, node, storage, &volid, opts).await,
        }),
    }
}
