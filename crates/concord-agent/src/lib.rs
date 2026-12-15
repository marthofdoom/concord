//! The host agent. It runs on the PVE node, outside every guest, and does
//! only what Concord's API client structurally cannot: read and write host
//! paths. Today that is one capability, copying a guest's configuration bind
//! mounts so an OCI update can put them back on rollback
//! (`docs/ARCHITECTURE.md`, "Why the agent is nearly empty").
//!
//! Nothing a caller sends is used as a path. The agent reads the guest's
//! config itself, takes the bind mounts the caller names by index, and
//! refuses unless the guest is stopped, the source is a real directory
//! reached without symlinks, and the store has room for a full copy.

pub mod appliance;
pub mod auth;
pub mod config;
pub mod config_view;
pub mod fsops;
pub mod guest;
pub mod hostfacts;
pub mod http;
pub mod migration;
pub mod runner;
pub mod setup;
pub mod store;
