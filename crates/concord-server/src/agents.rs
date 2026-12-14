//! Where each host's agent is, for every server path that reads it (the pressure
//! sampler, the migration preflight, and the config of containers PVE refuses to the
//! read-only token).
//!
//! A host's agent is the one its `[hosts.updates]` names; with no such section it is
//! the one the host enrolled with (`deploy.sh --enroll --server`), read from the state
//! store at each lookup so an enrolment made or removed while the server runs is seen
//! at once. The configuration wins over an enrolment, as it does for OCI updates
//! (`Oci::load_enrolments`), so the two never talk to different agents.
//!
//! OCI updates keep their own `Updater`, which carries the same agent for the same
//! reasons and a much longer timeout; they do not go through here.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use concord_config::{Config, Secrets};
use concord_core::agent::GuestConfigView;
use concord_core::{GuestKind, HostKind};
use concord_inventory::{ConfigFallback, Guest};
use concord_oci::update::HttpAgent;
use concord_pve::Fingerprint;
use concord_store::Store;
use zeroize::Zeroizing;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What it takes to call one host's agent.
#[derive(Clone)]
struct Target {
    url: String,
    fingerprint: Fingerprint,
    token: Zeroizing<String>,
}

impl PartialEq for Target {
    fn eq(&self, o: &Self) -> bool {
        self.url == o.url && self.fingerprint == o.fingerprint && *self.token == *o.token
    }
}

/// By host and timeout in milliseconds.
type Built = HashMap<(String, u128), (Target, Arc<HttpAgent>)>;

pub struct AgentDirectory {
    /// Hosts with `[hosts.updates]`: the agent it names, or why there is none.
    configured: HashMap<String, Result<Target, String>>,
    /// Appliances: the board is its own agent and is read through its API, so there is
    /// no host agent to look up, configured or enrolled.
    appliances: HashSet<String>,
    store: Arc<Store>,
    /// Built clients, by host and timeout, kept while the target they were built for
    /// is the one in force.
    built: Mutex<Built>,
}

impl AgentDirectory {
    /// The state store the enrolments are read from.
    pub(crate) fn store(&self) -> &Arc<Store> {
        &self.store
    }

    pub fn new(config: &Config, secrets: &Secrets, store: Arc<Store>) -> Self {
        let configured = config
            .hosts
            .iter()
            .filter_map(|h| {
                let u = h.updates.as_ref()?;
                let Some((url, fp)) = u.agent_url.as_ref().zip(u.agent_fingerprint.as_ref()) else {
                    return Some((
                        h.name.clone(),
                        Err("no host agent is configured for this host (agent_url in [hosts.updates])"
                            .to_string()),
                    ));
                };
                let target = match secrets.agent(&h.name) {
                    Some(t) => Ok(Target {
                        url: url.to_string(),
                        fingerprint: *fp,
                        token: Zeroizing::new(t.expose().to_string()),
                    }),
                    None => Err(format!(
                        "no host agent token: add \"{}/agent\" to the secrets file or set {}",
                        h.name,
                        concord_config::agent_env_var(&h.name)
                    )),
                };
                Some((h.name.clone(), target))
            })
            .collect();
        let appliances = config
            .hosts
            .iter()
            .filter(|h| h.kind == HostKind::Appliance)
            .map(|h| h.name.clone())
            .collect();
        AgentDirectory {
            configured,
            appliances,
            store,
            built: Mutex::new(HashMap::new()),
        }
    }

    fn target(&self, host: &str) -> Result<Target, String> {
        // Before the store: an enrolment made under this name, by a host agent, is not
        // this board's.
        if self.appliances.contains(host) {
            return Err(
                "this host is an appliance: it is read through its own API, not a host agent"
                    .into(),
            );
        }
        if let Some(t) = self.configured.get(host) {
            return t.clone();
        }
        match self.store.enrolment(host) {
            Ok(Some(e)) => Ok(Target {
                url: e.agent_url.clone(),
                fingerprint: e
                    .agent_fingerprint
                    .parse()
                    .map_err(|_| "the enrolled agent's fingerprint is not a SHA-256 fingerprint")?,
                token: Zeroizing::new(e.agent_token.to_string()),
            }),
            Ok(None) => Err(
                "no host agent is configured for this host (agent_url in [hosts.updates], or enrol the host)"
                    .into(),
            ),
            Err(e) => Err(format!("the host's enrolment could not be read: {e}")),
        }
    }

    /// The agent of `host`, whose calls give up after `timeout`, or why there is
    /// none.
    pub fn agent(&self, host: &str, timeout: Duration) -> Result<Arc<HttpAgent>, String> {
        let target = self.target(host)?;
        let key = (host.to_string(), timeout.as_millis());
        let mut built = lock(&self.built);
        if let Some((t, a)) = built.get(&key) {
            if *t == target {
                return Ok(a.clone());
            }
        }
        let agent = HttpAgent::new(
            &target.url,
            target.fingerprint,
            target.token.to_string(),
            timeout,
        )
        .map(Arc::new)
        .map_err(|e| e.to_string())?;
        built.insert(key, (target, agent.clone()));
        Ok(agent)
    }
}

/// Per call to an agent for a config. A dark host must not hold the poll.
const READ_TIMEOUT: Duration = Duration::from_secs(3);
/// Most configs held; the oldest go first.
const MAX_HELD: usize = 512;

/// How long a read is reused, how long a failure keeps the agent from being asked
/// again, and how long the last good answer stands in for a failed read.
#[derive(Clone, Copy)]
pub struct Lifetimes {
    pub fresh: Duration,
    pub failure: Duration,
    pub stale: Duration,
}

impl Default for Lifetimes {
    fn default() -> Self {
        // Shorter than the inventory's poll interval, so each cycle reads again; a
        // stand-in no older than a few cycles is not evidence the config changed.
        Lifetimes {
            fresh: Duration::from_secs(10),
            failure: Duration::from_secs(60),
            stale: Duration::from_secs(300),
        }
    }
}

/// What the inventory last listed of a guest. PVE's guest list has no creation time
/// or other id that outlives a vmid (`PVE::LXC::vmstatus`, LXC.pm:261-415; for VMs
/// `PVE::QemuServer::vmstatus`, QemuServer.pm:2534), so these are what tell another
/// guest under the same vmid apart:
/// its kind, its name, and an uptime that went down (a guest that was stopped or
/// restarted, and a new one, start again from 0).
struct Seen {
    kind: GuestKind,
    name: Option<String>,
    uptime: Option<u64>,
}

impl Seen {
    fn of(g: &Guest) -> Self {
        Seen {
            kind: g.kind,
            name: g.name.clone(),
            uptime: g.uptime,
        }
    }

    fn same_guest_as(&self, before: &Seen) -> bool {
        self.kind == before.kind
            && self.name == before.name
            && !matches!((self.uptime, before.uptime), (Some(now), Some(then)) if now < then)
    }
}

#[derive(Default)]
struct Held {
    good: HashMap<(String, u32), (Instant, GuestConfigView)>,
    /// A guest the agent answered an error for (it is not on that node, or the agent
    /// is older than the route).
    guest_failed: HashMap<(String, u32), (Instant, String)>,
    /// A host whose agent could not be reached or refused us: every guest of it.
    host_failed: HashMap<String, (Instant, String)>,
    /// Each host's guests as its last read listed them; as large as that list.
    seen: HashMap<String, HashMap<u32, Seen>>,
}

/// The configs of containers PVE refuses to the read-only token, read through the
/// host's agent: bounded in time per call and in size, and a failure is remembered
/// so a dark agent costs one timeout a minute, not one per cycle.
pub struct AgentConfigs {
    agents: Arc<AgentDirectory>,
    held: Mutex<Held>,
    life: Lifetimes,
}

impl AgentConfigs {
    pub fn new(agents: Arc<AgentDirectory>) -> Self {
        Self::with_lifetimes(agents, Lifetimes::default())
    }

    pub fn with_lifetimes(agents: Arc<AgentDirectory>, life: Lifetimes) -> Self {
        AgentConfigs {
            agents,
            held: Mutex::new(Held::default()),
            life,
        }
    }

    fn held_within(&self, key: &(String, u32), within: Duration) -> Option<GuestConfigView> {
        lock(&self.held)
            .good
            .get(key)
            .filter(|(at, _)| at.elapsed() < within)
            .map(|(_, v)| v.clone())
    }

    fn remember_good(&self, key: (String, u32), v: &GuestConfigView) {
        let mut h = lock(&self.held);
        h.guest_failed.remove(&key);
        h.host_failed.remove(&key.0);
        if h.good.len() >= MAX_HELD && !h.good.contains_key(&key) {
            let stale = self.life.stale;
            h.good.retain(|_, (at, _)| at.elapsed() < stale);
            if h.good.len() >= MAX_HELD {
                let oldest = h
                    .good
                    .iter()
                    .min_by_key(|(_, (at, _))| *at)
                    .map(|(k, _)| k.clone());
                if let Some(k) = oldest {
                    h.good.remove(&k);
                }
            }
        }
        h.good.insert(key, (Instant::now(), v.clone()));
    }

    fn remember_failure(&self, key: (String, u32), host_wide: bool, why: &str) {
        let mut h = lock(&self.held);
        let now = Instant::now();
        if host_wide {
            h.host_failed.insert(key.0, (now, why.to_string()));
        } else {
            // The agent said this host has no such guest (or refused the id): that is
            // an answer, and the config it once had is not a stand-in for it.
            h.good.remove(&key);
            if h.guest_failed.len() >= MAX_HELD {
                let failure = self.life.failure;
                h.guest_failed.retain(|_, (at, _)| at.elapsed() < failure);
                if h.guest_failed.len() >= MAX_HELD {
                    h.guest_failed.clear();
                }
            }
            h.guest_failed.insert(key, (now, why.to_string()));
        }
    }

    /// Why the agent is not to be asked now, when a recent failure says so.
    fn recent_failure(&self, key: &(String, u32)) -> Option<String> {
        let h = lock(&self.held);
        let within = self.life.failure;
        h.host_failed
            .get(&key.0)
            .or_else(|| h.guest_failed.get(key))
            .filter(|(at, _)| at.elapsed() < within)
            .map(|(_, why)| why.clone())
    }
}

#[async_trait]
impl ConfigFallback for AgentConfigs {
    fn listed(&self, host: &str, guests: &[Guest]) {
        let now: HashMap<u32, Seen> = guests.iter().map(|g| (g.vmid, Seen::of(g))).collect();
        let mut h = lock(&self.held);
        let before = h.seen.remove(host).unwrap_or_default();
        // A guest gone from the list, or not the one listed under its vmid before,
        // has no config here: what was read for the old one must not stand in for
        // the new one when the agent fails, nor be served as fresh. A guest listed
        // for the first time has nothing held from before this list.
        let keep = |vmid: &u32| match (now.get(vmid), before.get(vmid)) {
            (Some(n), Some(b)) => n.same_guest_as(b),
            (Some(_), None) => true,
            (None, _) => false,
        };
        h.good.retain(|(hh, v), _| hh != host || keep(v));
        h.guest_failed.retain(|(hh, v), _| hh != host || keep(v));
        h.seen.insert(host.to_string(), now);
    }

    async fn restricted_config(&self, host: &str, vmid: u32) -> Result<GuestConfigView, String> {
        let key = (host.to_string(), vmid);
        if let Some(v) = self.held_within(&key, self.life.fresh) {
            return Ok(v);
        }
        // A failed read is not evidence the config is gone (the inventory keeps a
        // config across a failed call for the same reason): the last good one stands
        // in for a while, so a hiccup does not flap the guest's ties.
        let fail = |why: String| self.held_within(&key, self.life.stale).ok_or(why);
        if let Some(why) = self.recent_failure(&key) {
            return fail(why);
        }
        let agent = self.agents.agent(host, READ_TIMEOUT)?;
        match agent.guest_config(vmid).await {
            Ok(v) => {
                self.remember_good(key.clone(), &v);
                Ok(v)
            }
            Err(e) => {
                // 404 is this guest (or an agent without the route); anything that is
                // not an answer about the guest (no answer, 401, 429, 5xx) is the host.
                let guest = e.status == Some(404) || e.status == Some(400);
                let why = if e.status == Some(404) && e.message == "HTTP 404" {
                    "the host agent has no such route: upgrade it".to_string()
                } else {
                    e.to_string()
                };
                self.remember_failure(key.clone(), !guest, &why);
                fail(why)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    const FP: &str = "10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F";

    /// pve1 has no `[hosts.updates]`; pve2 has one, with an agent when `agent` and
    /// a token for it when `token`.
    fn directory(
        updates: bool,
        agent: bool,
        token: bool,
    ) -> (AgentDirectory, Arc<Store>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tmp");
        let secrets = dir.path().join("secrets.toml");
        let mut text = "pve1 = \"a\"\npve2 = \"b\"\n".to_string();
        if token {
            text.push_str("\"pve2/agent\" = \"configured-agent-token\"\n");
        }
        std::fs::write(&secrets, text).expect("write");
        std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let mut section = String::new();
        if updates {
            section.push_str("[hosts.updates]\ntoken_id = \"user2@pve!token-2\"\npool = \"pool1\"\nscratch_vmid_first = 9180\nscratch_vmid_last = 9189\ntemplate_storage = \"local\"\nbackup_storage = \"bk1\"\nplatform = \"linux/amd64\"\n");
            if agent {
                section.push_str(&format!(
                    "agent_url = \"https://192.0.2.12:8017\"\nagent_fingerprint = \"{FP}\"\n"
                ));
            }
            section.push('\n');
        }
        let example = include_str!("../../../concord.example.toml")
            .replace(
                "secrets_file = \"concord-secrets.toml\"",
                &format!("secrets_file = {:?}", secrets.display().to_string()),
            )
            .replace(
                "# Backup and sync traffic",
                &format!("{section}# Backup and sync traffic"),
            );
        let config = Config::parse(&example).expect("config");
        let secrets = Secrets::load(&config).expect("secrets");
        let store = Arc::new(Store::in_memory().expect("store"));
        (
            AgentDirectory::new(&config, &secrets, store.clone()),
            store,
            dir,
        )
    }

    fn enrol(store: &Store, host: &str, url: &str) {
        store
            .put_enrolment(&concord_store::Enrolment {
                host: host.into(),
                node: "node1".into(),
                token_id: "user2@pve!token-2".into(),
                update_secret: "u".to_string().into(),
                pool: "pool1".into(),
                scratch_vmid_first: 9180,
                scratch_vmid_last: 9183,
                template_storage: "local".into(),
                backup_storage: "local".into(),
                platform: "linux/amd64".into(),
                agent_url: url.into(),
                agent_fingerprint: FP.into(),
                agent_token: "enrolled-agent-token".to_string().into(),
                key_sha256: "00".repeat(32),
                enrolled_at: 1,
                enrolled_by: "admin".into(),
            })
            .expect("put");
    }

    const T: Duration = Duration::from_secs(5);

    fn base(a: &Result<Arc<HttpAgent>, String>) -> String {
        format!("{:?}", a.as_ref().expect("an agent"))
    }

    #[test]
    fn a_host_that_is_only_enrolled_has_its_agent() {
        let (d, store, _t) = directory(false, false, false);
        let none = d.agent("pve1", T).expect_err("no agent yet");
        assert!(
            none.contains("no host agent is configured") && none.contains("enrol the host"),
            "{none}"
        );
        enrol(&store, "pve1", "https://192.0.2.11:8017");
        assert!(base(&d.agent("pve1", T)).contains("192.0.2.11:8017"));
        // Seen while the server runs, both ways.
        enrol(&store, "pve1", "https://192.0.2.11:9000");
        assert!(base(&d.agent("pve1", T)).contains("192.0.2.11:9000"));
        store.remove_enrolment("pve1").expect("remove");
        assert!(d.agent("pve1", T).is_err());
    }

    #[test]
    fn an_appliance_has_no_host_agent_even_if_something_is_enrolled_under_its_name() {
        let dir = tempfile::tempdir().expect("tmp");
        let secrets = dir.path().join("secrets.toml");
        std::fs::write(&secrets, "pve1 = \"a\"\npve2 = \"b\"\nsg1100 = \"c\"\n").expect("write");
        std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o600)).expect("mode");
        let text = include_str!("../../../concord.example.toml")
            .replace(
                "secrets_file = \"concord-secrets.toml\"",
                &format!("secrets_file = {:?}", secrets.display().to_string()),
            )
            .replace(
                "# Backup and sync traffic",
                &format!("[[hosts]]\nname = \"sg1100\"\nkind = \"appliance\"\napi_url = \"https://192.0.2.25:8017\"\nfingerprint = \"{FP}\"\n\n# Backup and sync traffic"),
            );
        let config = Config::parse(&text).expect("config");
        let secrets = Secrets::load(&config).expect("secrets");
        let store = Arc::new(Store::in_memory().expect("store"));
        enrol(&store, "sg1100", "https://192.0.2.25:8017");
        enrol(&store, "pve1", "https://192.0.2.11:8017");
        let d = AgentDirectory::new(&config, &secrets, store);
        let why = d.agent("sg1100", T).expect_err("no host agent for a board");
        assert!(why.contains("appliance"), "{why}");
        // A PVE host's enrolment is unaffected.
        assert!(base(&d.agent("pve1", T)).contains("192.0.2.11:8017"));
    }

    #[test]
    fn the_configuration_wins_over_an_enrolment_as_it_does_for_updates() {
        let (d, store, _t) = directory(true, true, true);
        enrol(&store, "pve2", "https://192.0.2.99:8017");
        let b = base(&d.agent("pve2", T));
        assert!(
            b.contains("192.0.2.12:8017") && !b.contains("192.0.2.99"),
            "{b}"
        );
    }

    #[test]
    fn a_configured_host_with_no_usable_agent_says_why_and_ignores_the_enrolment() {
        let (d, store, _t) = directory(true, true, false);
        enrol(&store, "pve2", "https://192.0.2.99:8017");
        let e = d.agent("pve2", T).expect_err("no token");
        assert!(
            e.contains("no host agent token") && e.contains("pve2/agent"),
            "{e}"
        );
        let (d, store, _t) = directory(true, false, false);
        enrol(&store, "pve2", "https://192.0.2.99:8017");
        let e = d.agent("pve2", T).expect_err("no url");
        assert!(e.contains("agent_url"), "{e}");
    }

    #[test]
    fn a_client_is_reused_until_the_target_changes() {
        let (d, store, _t) = directory(false, false, false);
        enrol(&store, "pve1", "https://192.0.2.11:8017");
        let (a, b) = (
            d.agent("pve1", T).expect("a"),
            d.agent("pve1", T).expect("b"),
        );
        assert!(Arc::ptr_eq(&a, &b));
        enrol(&store, "pve1", "https://192.0.2.11:9000");
        assert!(!Arc::ptr_eq(&a, &d.agent("pve1", T).expect("c")));
        // Another timeout is another client; the table stays as small as the hosts.
        assert!(!Arc::ptr_eq(
            &a,
            &d.agent("pve1", Duration::from_secs(3)).expect("d")
        ));
    }

    #[test]
    fn an_unusable_enrolled_fingerprint_is_an_error_not_a_pin_of_nothing() {
        let (d, store, _t) = directory(false, false, false);
        enrol(&store, "pve1", "https://192.0.2.11:8017");
        let mut e = store.enrolment("pve1").expect("read").expect("some");
        e.agent_fingerprint = "AA".into();
        store.put_enrolment(&e).expect("put");
        assert!(d
            .agent("pve1", T)
            .expect_err("refused")
            .contains("fingerprint"));
    }

    fn guest(vmid: u32, kind: &str, name: &str, uptime: u64) -> Guest {
        serde_json::from_value(serde_json::json!({
            "vmid": vmid, "kind": kind, "node": "node1", "name": name, "status": "running",
            "cpus": null, "maxmem": null, "mem": null, "uptime": uptime,
            "template": false, "tags": [], "stale": false
        }))
        .expect("guest")
    }

    #[test]
    fn what_is_held_for_a_vmid_goes_when_the_guest_under_it_changes() {
        let (d, _store, _t) = directory(false, false, false);
        let c = AgentConfigs::new(Arc::new(d));
        let held = |vmid: u32| c.held_within(&("pve1".to_string(), vmid), Duration::MAX);
        let fill = |list: &[Guest]| {
            c.listed("pve1", list);
            for vmid in [301, 302, 303, 304] {
                c.remember_good(("pve1".into(), vmid), &GuestConfigView::default());
                c.remember_failure(("pve1".into(), vmid + 100), false, "no such guest");
            }
            c.remember_good(("pve2".into(), 301), &GuestConfigView::default());
        };
        let first = [
            guest(301, "lxc", "a", 50),
            guest(302, "lxc", "b", 50),
            guest(303, "lxc", "c", 50),
            guest(304, "lxc", "d", 50),
            guest(401, "lxc", "e", 50),
        ];
        fill(&first);
        // The same guests, a cycle on.
        let later: Vec<Guest> = first
            .iter()
            .map(|g| guest(g.vmid, "lxc", g.name.as_deref().unwrap(), 60))
            .collect();
        c.listed("pve1", &later);
        assert!([301, 302, 303, 304].iter().all(|v| held(*v).is_some()));
        assert!(c.recent_failure(&("pve1".into(), 401)).is_some());

        // 301 destroyed; 302 another guest's name; 303 restarted or recreated
        // (uptime went down); 304 now a VM; 401 gone, so its 404 is forgotten.
        c.listed(
            "pve1",
            &[
                guest(302, "lxc", "other", 70),
                guest(303, "lxc", "c", 5),
                guest(304, "qemu", "d", 70),
            ],
        );
        for v in [301, 302, 303, 304] {
            assert!(held(v).is_none(), "{v} still held");
        }
        assert!(c.recent_failure(&("pve1".into(), 401)).is_none());
        // Another host's are its own.
        assert!(c
            .held_within(&("pve2".to_string(), 301), Duration::MAX)
            .is_some());
    }
}
