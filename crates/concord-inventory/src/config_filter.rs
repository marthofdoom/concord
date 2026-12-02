//! The config allowlist lives in `concord_core::guest_config`, because the host
//! agent applies the same one to the config file it reads host-side.

pub use concord_core::guest_config::{filter, lxc_keys};
