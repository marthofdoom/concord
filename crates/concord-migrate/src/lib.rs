//! Moving a guest between standalone hosts: the read-only preflight (CON-11)
//! and the engine that runs the move and journals it (CON-12, [`Engine`]).
//!
//! [`preflight`] answers one question for one guest and one target: could
//! PVE's remote migration move it there, how, and if not, why not and what
//! would fix it. It only reads. Every refusal is a named [`Check`] with a
//! reason; a check that could not be made is a failed check, never skipped.
//!
//! What each check rests on was read from PVE 9.2's own code
//! (`PVE::API2::Qemu`/`LXC` `remote_migrate_vm` and `mtunnel`,
//! `PVE::QemuMigrate`, `PVE::LXC::Migrate`); the privileges and refusals are
//! listed against it in `docs/DEPLOY.md`.
//!
//! This crate does not decide *whether* to move a guest, only whether it can
//! be. Memory is a headroom test: the capacity model that balancing needs
//! (committed memory, ARC, ballooning) is not applied here.

#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]

mod checks;
mod engine;
mod gather;
mod perms;
mod placement;
mod preflight;
mod route;
mod storage;
mod types;
mod verify;
mod volumes;

pub use checks::MIN_PVE;
pub use engine::{
    Engine, EngineError, GuestLeases, Held, Move, Outcome, Progress, Remote, Tuning, SOURCE_LOCKED,
    SOURCE_RETIRED,
};
pub use gather::{AgentFault, Endpoint, HostAgent, Read};
pub use placement::PlacementInput;
pub use preflight::{preflight, Request};
pub use types::{
    human, AddressPlan, BridgePair, Check, GuestRef, Mode, Plan, Report, Status, StoragePair,
    VolumePlan,
};
pub use volumes::parse_size;

#[cfg(test)]
mod tests;
