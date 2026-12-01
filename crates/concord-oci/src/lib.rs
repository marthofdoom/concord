//! What of a container must survive replacing its OCI image, and which image
//! that is: resolving a reference to digests at a registry, recording what a
//! guest was made from, and pulling the template through PVE.
//!
//! `layout` is pure: it reads the JSON of PVE's `lxc/{vmid}/config` and `/pending`, and
//! yields a [`Layout`] or every reason it will not. Whatever it fails to carry
//! is user data lost without a trace, so it never skips: a key, option or shape
//! it does not know is a [`Refusal`].
//!
//! Key names and grammar are those of pve-container 6.1.14
//! (`PVE::LXC::Config`).

#![cfg_attr(test, recursion_limit = "256")]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

#[cfg(any(test, feature = "capture"))]
mod fixtures;
mod http;
mod keys;
mod layout;
mod property;
mod pull;
mod record;
mod reference;
mod refusal;
mod registry;
mod secret;
pub mod update;

pub use keys::{NotCarried, NotCarriedKey, NOT_CARRIED};
pub use layout::{
    ConfigSource, EnvVisibility, ImageCandidate, Layout, MountPoint, MountSlot, MountSource,
    Parameter, RawLxc, Setting, VolumeId,
};
pub use property::{Opt, Property};
pub use refusal::{Refusal, Refusals};
pub use secret::Secret;

#[cfg(any(test, feature = "capture"))]
pub use fixtures::{Exchange, FixtureSet, RecordingFetch, ReplayFetch, PLACEHOLDER_TOKEN};
pub use http::{HttpFetch, HttpResponse, ReqwestFetch};
pub use pull::{pull_template, pull_template_named, PullError, PullOptions, PulledTemplate};
pub use record::{
    update_available, DeployedImage, FileRecords, ImageRecords, RecordError, RecordStore,
    UpdateStatus,
};
pub use reference::{Digest, ImageRef, Platform, ReferenceError, DEFAULT_REGISTRY};
pub use registry::{
    ImageConfig, ImageResolver, OciError, RegistryClient, Resolved, MAX_CONFIG, MAX_MANIFEST,
};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_registry;
