//! The node card as the controller presents it: what the API serves, the console draws and
//! `concordctl appliance` prints. Built from a card by one pure function, so the three surfaces
//! show the same facts in the same words; the only difference is how each draws them.
//!
//! It is a reading of the card, not the card: nothing here is kept beyond what an operator
//! looks at (guests, tokens, certificate detail and the bootctl keys the card holds stay out).

use serde::{Deserialize, Serialize};

use super::{
    alerts, pool_link_mbps, AlertKind, AlertLevel, ApplianceView, Fenced, Resources, Scan, SlotId,
    Vdev,
};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NodeCard {
    pub node: String,
    /// The daemon's version.
    pub version: String,
    pub board: BoardLine,
    pub image: Image,
    pub health: HealthSummary,
    pub memory: Resources,
    pub pools: Vec<PoolSummary>,
    /// Most severe first.
    pub alerts: Vec<AlertView>,
    /// The board is fenced (the emergency fallback's record); shown, not an alert.
    pub fenced: Option<Fenced>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct BoardLine {
    pub model: String,
    pub soc: Option<String>,
    pub arch: String,
    pub cpus: u32,
    pub ram_bytes: u64,
}

/// The A/B image: which slot runs, which is confirmed, whether a trial is pending or running.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Image {
    pub booted_slot: Option<SlotId>,
    /// This boot is an unconfirmed trial.
    pub booted_trial: bool,
    /// `valid`, `invalid` or what a newer bootctl says; `None` when the card has none.
    pub state: Option<String>,
    /// The confirmed slot.
    pub active: Option<SlotId>,
    /// The slot set to be tried on the next boot.
    pub trial: Option<SlotId>,
    pub trial_tries_left: Option<u32>,
    pub last_trial_failed: Option<SlotId>,
    pub auto_switched: bool,
    pub slots: Vec<SlotLine>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SlotLine {
    pub slot: SlotId,
    pub version: Option<String>,
    pub installed_at: Option<u64>,
    /// The system running now came from this slot.
    pub booted: bool,
    /// The confirmed slot.
    pub active: bool,
    /// Set to be tried on the next boot.
    pub trial: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HealthSummary {
    pub healthy: bool,
    pub failing: Vec<FailingCheck>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FailingCheck {
    pub name: String,
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PoolSummary {
    /// What identifies the pool: the name can be reused.
    pub guid: String,
    pub name: String,
    pub state: String,
    pub size: u64,
    pub alloc: u64,
    pub free: u64,
    /// The slowest known link among the pool's USB disks.
    pub link_mbps: Option<u32>,
    pub scan: Option<Scan>,
    /// The disks (the leaves of the vdev tree), with their own state.
    pub devices: Vec<DeviceLine>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DeviceLine {
    pub name: String,
    pub state: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AlertView {
    /// Names the alert for as long as it lasts: the kind word, and what it is about when a board
    /// can have several (`trial_failed:A`, `pool_unhealthy:<pool guid>`, `health_check:<name>`).
    pub id: String,
    pub kind: String,
    pub level: AlertLevel,
    pub message: String,
    /// The Ack action clears it.
    pub ackable: bool,
}

fn leaves(v: &Vdev, out: &mut Vec<DeviceLine>) {
    if v.children.is_empty() {
        out.push(DeviceLine {
            name: v.label().to_string(),
            state: v.state.clone(),
        });
    } else {
        for c in &v.children {
            leaves(c, out);
        }
    }
}

/// What an alert is about, when a board can have several of its kind.
fn subject(view: &ApplianceView, kind: &AlertKind) -> Option<String> {
    let pool = |name: &str| {
        view.pools
            .iter()
            .find(|p| p.name == name)
            .map_or_else(|| name.to_string(), |p| p.guid.clone())
    };
    match kind {
        AlertKind::TrialFailed { slot } => Some(slot.to_string()),
        AlertKind::PoolUnhealthy { pool: n, .. } | AlertKind::PoolSlowLink { pool: n, .. } => {
            Some(pool(n))
        }
        AlertKind::HealthCheck { name } => Some(name.clone()),
        AlertKind::BootScriptFallback { .. }
        | AlertKind::ScriptCheck { .. }
        | AlertKind::AutoSwitched
        | AlertKind::UnconfirmedBoots { .. }
        | AlertKind::StateInvalid => None,
    }
}

impl NodeCard {
    pub fn from_view(view: &ApplianceView) -> NodeCard {
        let b = &view.bootctl_status;
        // The slots the board has: the ones its bootctl lists, any it has an image record for,
        // and any its boot state names.
        let mut names: Vec<SlotId> = view
            .board
            .bootctl
            .iter()
            .flat_map(|c| c.slots.iter())
            .chain(view.slots.keys())
            .filter_map(|s| SlotId::parse(s))
            .chain(
                [b.booted_slot(), b.active(), b.trial()]
                    .into_iter()
                    .flatten(),
            )
            .collect();
        names.sort();
        names.dedup();
        let slots = names
            .into_iter()
            .map(|slot| {
                let info = view.slots.get(&slot.to_string());
                SlotLine {
                    slot,
                    version: info.and_then(|i| i.version.clone()),
                    installed_at: info.and_then(|i| i.installed_at),
                    booted: b.booted_slot() == Some(slot),
                    active: b.active() == Some(slot),
                    trial: b.trial() == Some(slot),
                }
            })
            .collect();
        let pools = view
            .pools
            .iter()
            .map(|p| {
                let mut devices = Vec::new();
                for v in &p.vdevs {
                    leaves(v, &mut devices);
                }
                PoolSummary {
                    guid: p.guid.clone(),
                    name: p.name.clone(),
                    state: p.state.clone(),
                    size: p.size,
                    alloc: p.alloc,
                    free: p.free,
                    link_mbps: pool_link_mbps(view, &p.name),
                    scan: p.scan.clone(),
                    devices,
                }
            })
            .collect();
        NodeCard {
            node: view.node.clone(),
            version: view.version.clone(),
            board: BoardLine {
                model: view.board.model.clone(),
                soc: view.board.soc.clone(),
                arch: view.board.arch.clone(),
                cpus: view.board.cpus,
                ram_bytes: view.board.ram_bytes,
            },
            image: Image {
                booted_slot: b.booted_slot(),
                booted_trial: b.booted_trial(),
                state: b.get("state").map(str::to_string),
                active: b.active(),
                trial: b.trial(),
                trial_tries_left: b.trial_tries_left(),
                last_trial_failed: b.last_trial_failed(),
                auto_switched: b.auto_switched(),
                slots,
            },
            health: HealthSummary {
                healthy: view.health.healthy,
                failing: view
                    .health
                    .checks
                    .iter()
                    .filter(|c| !c.ok)
                    .map(|c| FailingCheck {
                        name: c.name.clone(),
                        detail: c.detail.clone(),
                    })
                    .collect(),
            },
            memory: view.resources.clone(),
            pools,
            alerts: alerts(view)
                .into_iter()
                .map(|a| {
                    let word = a.kind.word();
                    AlertView {
                        id: match subject(view, &a.kind) {
                            Some(s) => format!("{word}:{s}"),
                            None => word.to_string(),
                        },
                        kind: word.to_string(),
                        level: a.level,
                        message: a.message,
                        ackable: a.ackable,
                    }
                })
                .collect(),
            fenced: view.fenced.clone(),
        }
    }

    pub fn alert(&self, id: &str) -> Option<&AlertView> {
        self.alerts.iter().find(|a| a.id == id)
    }
}
