//! The appliance role, read side (`docs/APPLIANCE-API.md`): what `concord-agent` serves on an
//! island appliance, where there is no Proxmox to ask.
//!
//! Everything the board is asked about comes through three backends, each a trait with a fake:
//! [`guests::GuestBackend`] (LXC), [`zfs::Zfs`] and [`bootctl::Bootctl`]. The real ones run host
//! tools only through [`crate::runner::CommandRunner`], with a deadline and an output bound, and
//! read `/proc` and `/sys` through [`sys::SysRoot`]. Nothing a caller sends becomes a path or an
//! argument: a vmid is a number, a node name is compared with the board's own, and that is all a
//! read takes.
//!
//! This module only reads. No route here starts, stops, imports, exports or writes anything on
//! the board except the health file ([`health`]).

pub mod board;
pub mod bootctl;
pub mod card;
pub mod fake;
pub mod guests;
pub mod health;
pub mod http;
pub mod init;
pub mod node;
pub mod status;
pub mod sys;
pub mod zfs;

use std::time::Duration;

/// How long a host tool may take before it is killed. A `zpool` command on a pool whose USB
/// disks are gone can block for good; the API must answer anyway.
pub const TOOL_TIMEOUT: Duration = Duration::from_secs(20);
/// The most output a host tool may produce.
pub const TOOL_OUTPUT_MAX: usize = 256 * 1024;

#[cfg(test)]
mod status_tests;
#[cfg(test)]
mod tests;
