//! A container's config as the agent serves it to the controller: only what the
//! inventory's allowlist (`concord_core::guest_config`) already shows to every API
//! user, for the guests PVE refuses to the controller's read-only token (those that
//! set `env`).
//!
//! The file is read as PVE reads it (`PVE::LXC::Config::parse_pct_config`,
//! Config.pm:1128-1224) and merged as PVE's `GET .../config` merges it
//! (`load_current_config` without `current`, AbstractConfig.pm:230-253: pending
//! values over the main section, then pending deletes), so the controller judges an
//! env container on the same config it judges every other container on. The result
//! has the shape of PVE's own answer before it goes through the same filter. The
//! values of keys that can hold secrets are dropped at the line they are read on:
//! they are never kept in a map, logged, or put in an error.

use std::collections::HashSet;

use concord_core::agent::GuestConfigView;
use concord_core::guest_config::{filter, is_served, lxc_keys};
use serde_json::{Map, Value};

/// What `filter` reports for a key it does not know; also what a pending section
/// Concord cannot read exactly is reported as, so the guest is Unknown rather than
/// judged on a guess.
const UNRECOGNISED: &str = "(unrecognised)";

/// PVE's pending header (Config.pm:1162).
fn is_pending(line: &str) -> bool {
    line.trim_end().eq_ignore_ascii_case("[pve:pending]")
}

/// A snapshot's `[name]` header (Config.pm:1168).
fn is_snapshot(line: &str) -> bool {
    let l = line.trim_end();
    let Some(name) = l.strip_prefix('[').and_then(|r| r.strip_suffix(']')) else {
        return false;
    };
    let mut b = name.bytes();
    b.next().is_some_and(|c| c.is_ascii_alphabetic())
        && name.len() >= 2
        && b.all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

/// A raw LXC line's key (Config.pm:1181: `lxc.` and `[a-z0-9_\-\.]+`, then `:` or `=`).
fn lxc_key(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("lxc.")?;
    let n = rest
        .bytes()
        .take_while(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_-.".contains(b))
        .count();
    let after = rest[n..].trim_start();
    (n > 0 && (after.starts_with(':') || after.starts_with('='))).then(|| &line[..4 + n])
}

/// PVE's plain key name (Config.pm:1208: `[a-z][a-z_]*\d*`).
fn is_key(k: &str) -> bool {
    let letters = k
        .bytes()
        .take_while(|b| b.is_ascii_lowercase() || *b == b'_')
        .count();
    let digits = k[letters..].bytes().take_while(u8::is_ascii_digit).count();
    letters > 0 && k.as_bytes()[0].is_ascii_lowercase() && letters + digits == k.len()
}

/// A plain key (Config.pm:1208: `[a-z][a-z_]*\d*:\s*(.+?)\s*`) and its value.
fn plain(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once(':')?;
    let v = v.trim();
    (is_key(k) && !v.is_empty()).then_some((k, v))
}

/// Whether Perl would read the value as false once `check_type` has typed it
/// (Config.pm:1422-1428: a boolean `0`/`off`/`no`/`false` and an integer of zeros
/// become 0). `load_current_config` deletes a key only `if $conf->{$opt}`
/// (AbstractConfig.pm:245), so such a key survives its pending delete. This errs
/// toward "false" for keys of other types: keeping a key never removes a tie.
fn perl_false(v: &str) -> bool {
    (!v.is_empty() && v.bytes().all(|b| b == b'0'))
        || ["off", "no", "false"]
            .iter()
            .any(|f| v.eq_ignore_ascii_case(f))
}

/// One section of the file, in PVE's shape, with the value of every key the
/// allowlist does not serve blanked as it is read: `filter` then names it as
/// withheld and nothing else about it survives.
#[derive(Default)]
struct Section {
    api: Map<String, Value>,
    /// Keys whose value reads as false (see [`perl_false`]). Only the fact is kept.
    falsy: HashSet<String>,
    raw: Vec<Value>,
    env: bool,
    described: bool,
    /// Keys of a pending `delete:` line (AbstractConfig.pm:75-92), the `!` (force)
    /// dropped as PVE drops it.
    delete: Vec<String>,
    /// A line of the pending section PVE's parser would not take, or a delete entry
    /// that is not a key: what PVE makes of it is not certain.
    malformed: bool,
}

impl Section {
    fn read(&mut self, line: &str, pending: bool) {
        if line.starts_with('#') {
            // The description PVE keeps as comment lines at the top of a section
            // (Config.pm:1176, :1250); free text, never served.
            self.described = true;
        } else if let Some(k) = lxc_key(line) {
            if k == "lxc.environment.runtime" {
                // Config.pm:1184: these lines are what the API calls `env`.
                self.env = true;
            } else {
                self.raw.push(Value::Array(vec![
                    Value::String(k.to_string()),
                    Value::String(String::new()),
                ]));
            }
        } else if line.starts_with("description:") {
            self.described = true;
        } else if let Some(rest) = line.strip_prefix("delete:").filter(|_| pending) {
            // Config.pm:1201-1204: a later `delete:` line replaces an earlier one.
            // AbstractConfig.pm:80-85: `,` and `;` separate like blanks, and a
            // leading `!` asks for a forced delete of the same key.
            self.delete.clear();
            let rest = rest.replace([',', ';'], " ");
            let mut any = false;
            for entry in rest.split_whitespace() {
                any = true;
                let key = entry.strip_prefix('!').unwrap_or(entry);
                if is_key(key) {
                    self.delete.push(key.to_string());
                } else {
                    self.malformed = true;
                }
            }
            if !any {
                self.malformed = true;
            }
        } else if let Some((k, v)) = plain(line) {
            // Decided by name before the value is touched.
            self.api.insert(
                k.to_string(),
                if is_served(k) {
                    Value::String(v.to_string())
                } else {
                    Value::Null
                },
            );
            if perl_false(v) {
                self.falsy.insert(k.to_string());
            } else {
                self.falsy.remove(k);
            }
        } else if pending {
            self.malformed = true;
        }
    }

    /// PVE's `load_current_config($vmid, 0)` (AbstractConfig.pm:230-253), which is
    /// what `GET /nodes/{node}/lxc/{vmid}/config` serves without `current`
    /// (API2/LXC/Config.pm:94).
    fn merge(&mut self, p: Section) {
        // :237-242: every pending value replaces the main one, except a structure
        // (`next if ref($value)`), which in a container's file is only the raw `lxc`
        // list.
        for (k, v) in p.api {
            if p.falsy.contains(&k) {
                self.falsy.insert(k.clone());
            } else {
                self.falsy.remove(&k);
            }
            self.api.insert(k, v);
        }
        self.env |= p.env;
        self.described |= p.described;
        // :243-246: then each pending delete removes the key, if its value is true.
        for k in &p.delete {
            match k.as_str() {
                "env" => self.env = false,
                "description" => self.described = false,
                "lxc" => self.raw.clear(),
                _ if self.falsy.contains(k) => {}
                _ => {
                    self.api.remove(k);
                }
            }
        }
        // PVE's GET leaves pending raw `lxc.*` lines out (they are a structure), but
        // the next start installs them (`vmconfig_apply_pending`, LXC/Config.pm:1885),
        // so their names are kept: a tie the GET does not show is still a tie.
        self.raw.extend(p.raw);
        self.malformed |= p.malformed;
    }
}

/// The config of `text` (a `/etc/pve/lxc/<vmid>.conf`) as PVE's `GET .../config`
/// gives it, pending changes in, as the controller may be told of it.
pub fn view(text: &str) -> GuestConfigView {
    enum In {
        Main,
        Pending,
        Snapshot,
    }
    let mut main = Section::default();
    let mut pending: Option<Section> = None;
    let mut doubled = false;
    let mut at = In::Main;
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if is_pending(line) {
            // A second pending header makes PVE start the pending section afresh
            // (Config.pm:1166); its writer never puts two (:1294-1297), so such a
            // file is not one Concord reads as certain.
            doubled |= pending.is_some();
            pending.get_or_insert_with(Section::default);
            at = In::Pending;
            continue;
        }
        if is_snapshot(line) {
            // Snapshots are not what the guest runs with, and the GET drops them
            // (AbstractConfig.pm:249).
            at = In::Snapshot;
            continue;
        }
        match at {
            In::Main => main.read(line, false),
            In::Pending => {
                if let Some(p) = pending.as_mut() {
                    p.read(line, true);
                }
            }
            In::Snapshot => {}
        }
    }
    if let Some(p) = pending {
        main.merge(p);
    }
    let Section {
        mut api,
        raw,
        env,
        described,
        malformed,
        ..
    } = main;
    if env {
        api.insert("env".into(), Value::Null);
    }
    if described {
        api.insert("description".into(), Value::Null);
    }
    if !raw.is_empty() {
        api.insert("lxc".into(), Value::Array(raw));
    }
    let lxc = lxc_keys(&api);
    let (config, mut omitted) = filter(api);
    if malformed || doubled {
        omitted.push(UNRECOGNISED.to_string());
        omitted.sort();
        omitted.dedup();
    }
    GuestConfigView {
        config,
        omitted,
        lxc_keys: lxc,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use concord_core::guest_config::clean_view;
    use concord_core::GuestKind;
    use concord_placement::{profile, GuestFacts, Profile};

    const CONF: &str = "#a note with a secret\n\
        arch: amd64\n\
        cores: 2\n\
        dev0: /dev/dri/card0,gid=44\n\
        entrypoint: /init --token=hunter2\n\
        features: nesting=1\n\
        hookscript: local:snippets/hook.pl\n\
        hostname: media\n\
        lxc.cgroup2.devices.allow: c 226:* rwm\n\
        lxc.environment.runtime: APP_CLAIM=claim-hunter2\n\
        lxc.environment.runtime: OTHER=hunter2\n\
        lxc.mount.entry: /dev/dri dev/dri none bind,create=dir 0 0\n\
        memory: 2048\n\
        mp0: /srv/media,mp=/media,ro=1\n\
        net0: name=eth0,bridge=vmbr0,hwaddr=02:00:00:00:00:01,ip=dhcp\n\
        ostype: debian\n\
        rootfs: local-zfs:subvol-190-disk-0,size=8G\n\
        unprivileged: 1\n\
        \n\
        [pve:pending]\n\
        hookscript: local:snippets/pending.pl\n\
        mp1: /pending/host,mp=/p\n\
        \n\
        [snap1]\n\
        mp2: /snapshot/path,mp=/s\n";

    #[test]
    fn serves_the_allowlisted_keys_with_pending_changes_in_and_no_snapshot() {
        let v = view(CONF);
        let keys: Vec<&str> = v.config.keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "arch",
                "cores",
                "dev0",
                "features",
                "hostname",
                "memory",
                "mp0",
                "mp1",
                "net0",
                "ostype",
                "rootfs",
                "unprivileged"
            ]
        );
        assert_eq!(v.config["mp0"], "/srv/media,mp=/media,ro=1");
        assert_eq!(v.config["dev0"], "/dev/dri/card0,gid=44");
        // The pending change is in, as in PVE's GET; the snapshot is not.
        assert_eq!(v.config["mp1"], "/pending/host,mp=/p");
        assert!(!v.config.contains_key("mp2"));
    }

    #[test]
    fn names_what_it_withholds_and_the_raw_lxc_settings() {
        let v = view(CONF);
        assert_eq!(
            v.omitted,
            ["description", "entrypoint", "env", "hookscript", "lxc"]
        );
        // `lxc.environment.runtime` is `env`, as in PVE's own answer.
        assert_eq!(v.lxc_keys, ["lxc.cgroup2.devices.allow", "lxc.mount.entry"]);
    }

    #[test]
    fn no_secret_value_is_in_the_answer_whatever_the_key() {
        let v = serde_json::to_string(&view(CONF)).expect("serialises");
        for secret in [
            "hunter2",
            "claim-",
            "APP_CLAIM",
            "OTHER=",
            "a note",
            "pending.pl",
            "hook.pl",
        ] {
            assert!(!v.contains(secret), "{secret} is in {v}");
        }
    }

    #[test]
    fn env_is_never_served_when_it_is_set_as_a_plain_key_either() {
        // PVE never writes `env:` to the file (Config.pm:1263), but a hand-edited
        // file could, and a key named env must not reach the answer by that road.
        let v = view("env: A=hunter2\nlxc.environment: B=hunter2\nlxc.environment.hooks: C=hunter2\ncores: 1\n");
        let s = serde_json::to_string(&v).expect("serialises");
        assert!(!s.contains("hunter2"), "{s}");
        assert!(!v.config.contains_key("env"));
        assert!(v.omitted.contains(&"env".to_string()));
        // These two are raw settings in PVE's answer: named, never valued.
        assert!(v.lxc_keys.contains(&"lxc.environment".to_string()));
    }

    #[test]
    fn an_unknown_key_is_unrecognised_and_valueless() {
        let v = view("secret_thing: hunter2\ncores: 1\n");
        assert_eq!(v.omitted, ["(unrecognised)"]);
        assert!(!serde_json::to_string(&v)
            .expect("serialises")
            .contains("hunter2"));
    }

    #[test]
    fn a_later_line_for_a_key_replaces_an_earlier_one_as_in_pve() {
        let v = view("memory: 512\nmemory: 1024\n");
        assert_eq!(v.config["memory"], "1024");
    }

    #[test]
    fn lines_pve_does_not_parse_are_skipped_not_served() {
        let v = view("Memory: 512\nnot a line\n: x\nmp0:\ncores 2\n=:\n");
        assert!(v.config.is_empty() && v.omitted.is_empty(), "{v:?}");
    }

    #[test]
    fn raw_lxc_lines_take_an_equals_sign_as_pve_does() {
        let v = view("lxc.mount.entry = /a b none bind 0 0\n");
        assert_eq!(v.lxc_keys, ["lxc.mount.entry"]);
    }

    fn tied_keys(v: &GuestConfigView) -> Vec<&str> {
        v.config.keys().map(String::as_str).collect()
    }

    /// The profile the controller gives the guest: the view filtered again as the
    /// poller does (`clean_view`), then judged.
    fn judged(text: &str) -> Profile {
        let v = view(text);
        let c = clean_view(v.config, &v.omitted, &v.lxc_keys);
        profile(&GuestFacts {
            kind: GuestKind::Lxc,
            config: Some(&c.config),
            lxc_keys: &c.lxc_keys,
            omitted: &c.omitted,
            ha: false,
            replicated: false,
            config_restricted: true,
        })
    }

    const RUNNING: &str = "arch: amd64\n\
        hostname: app\n\
        lxc.environment.runtime: TOKEN=hunter2\n\
        mp0: local-zfs:subvol-7-disk-1,mp=/data\n\
        rootfs: local-zfs:subvol-7-disk-0,size=8G\n";

    #[test]
    fn a_pending_bind_mount_ties_the_guest() {
        assert_eq!(judged(RUNNING), Profile::Floating);
        // `pct set 7 -mp0 /srv/data,mp=/data` on a running guest: the change waits in
        // `[pve:pending]` (LXC/Config.pm:1748-1750), and PVE's GET shows it.
        let text = format!("{RUNNING}\n[pve:pending]\nmp0: /srv/data,mp=/data\n");
        assert_eq!(view(&text).config["mp0"], "/srv/data,mp=/data");
        assert!(judged(&text).is_tied(), "{:?}", judged(&text));
    }

    #[test]
    fn a_pending_device_ties_the_guest() {
        // LXC/Config.pm:1756-1758: a device changed on a running guest waits too.
        let text = format!("{RUNNING}\n[pve:pending]\ndev0: /dev/dri/renderD128\n");
        assert_eq!(view(&text).config["dev0"], "/dev/dri/renderD128");
        assert!(judged(&text).is_tied(), "{:?}", judged(&text));
    }

    #[test]
    fn a_pending_hookscript_makes_the_guest_unknown() {
        let text = format!("{RUNNING}\n[pve:pending]\nhookscript: local:snippets/hunter2.pl\n");
        let v = view(&text);
        assert!(v.omitted.contains(&"hookscript".to_string()), "{v:?}");
        assert!(!serde_json::to_string(&v)
            .expect("serialises")
            .contains("hunter2"));
        assert!(judged(&text).is_unknown(), "{:?}", judged(&text));
    }

    #[test]
    fn a_pending_delete_removes_the_key_as_pve_does() {
        // AbstractConfig.pm:243-246; `!` (forced) and `;` as PVE parses them (:80-85).
        let text = "hostname: app\nmp0: /srv/data,mp=/data\nmp1: /srv/b,mp=/b\n\
            hookscript: local:snippets/h.pl\nonboot: 0\n\
            [pve:pending]\ndelete: mp0;!hookscript,onboot\n";
        let v = view(text);
        assert!(!v.config.contains_key("mp0"), "{v:?}");
        assert_eq!(v.config["mp1"], "/srv/b,mp=/b");
        assert!(!v.omitted.contains(&"hookscript".to_string()), "{v:?}");
        // `delete $conf->{$opt} if $conf->{$opt}`: a false value stays.
        assert_eq!(v.config["onboot"], "0");
        assert_eq!(tied_keys(&v), ["hostname", "mp1", "onboot"]);
        // Without its bind mount, a guest is floating as PVE's merge has it.
        let text = format!("{RUNNING}mp1: /srv/b,mp=/b\n[pve:pending]\ndelete: mp1\n");
        assert!(judged(&format!("{RUNNING}mp1: /srv/b,mp=/b\n")).is_tied());
        assert_eq!(judged(&text), Profile::Floating);
    }

    #[test]
    fn a_pending_value_then_its_delete_leaves_nothing() {
        // Values first, then deletes (AbstractConfig.pm:237-246).
        let v = view("hostname: a\n[pve:pending]\nmp0: /x,mp=/x\ndelete: mp0\n");
        assert!(!v.config.contains_key("mp0"), "{v:?}");
    }

    #[test]
    fn a_pending_env_never_appears() {
        let v = view(&format!(
            "{RUNNING}\n[pve:pending]\n#pending note hunter2\n\
             lxc.environment.runtime: NEW_TOKEN=hunter2\nentrypoint: /init hunter2\n\
             lxc.mount.entry: /srv/x srv/x none bind 0 0\n"
        ));
        let s = serde_json::to_string(&v).expect("serialises");
        for secret in ["hunter2", "NEW_TOKEN", "pending note", "/srv/x"] {
            assert!(!s.contains(secret), "{secret} is in {s}");
        }
        assert_eq!(v.omitted, ["description", "entrypoint", "env", "lxc"]);
        // Not in PVE's GET, but installed at the next start: kept as a name.
        assert_eq!(v.lxc_keys, ["lxc.mount.entry"]);
    }

    #[test]
    fn a_pending_delete_of_env_and_description_drops_their_names() {
        let v = view("#d\nhostname: a\nlxc.environment.runtime: A=b\n[pve:pending]\ndelete: env,description\n");
        assert!(v.omitted.is_empty(), "{v:?}");
    }

    #[test]
    fn a_snapshot_section_is_ignored_wherever_it_is() {
        let v = view(&format!(
            "{RUNNING}\n[before]\nmp1: /snap/a,mp=/a\ndev0: /dev/kvm\nhookscript: local:snippets/s.pl\n\
             [pve:pending]\nmemory: 1024\n[after]\nmp2: /snap/b,mp=/b\ndelete: mp0\n"
        ));
        assert_eq!(
            tied_keys(&v),
            ["arch", "hostname", "memory", "mp0", "rootfs"]
        );
        assert_eq!(v.omitted, ["env"]);
    }

    #[test]
    fn a_pending_section_it_cannot_read_makes_the_guest_unknown() {
        for pending in [
            "mp1 /srv/x\n",
            "mp1:\n",
            "delete: lxc.mount.entry\n",
            "delete:\n",
            "delete: !\n",
            "Mp1: /srv/x,mp=/x\n",
        ] {
            let v = view(&format!("{RUNNING}\n[pve:pending]\n{pending}"));
            assert!(
                v.omitted.contains(&UNRECOGNISED.to_string()),
                "{pending:?}: {v:?}"
            );
            // Nothing is taken out on a guess.
            assert!(v.config.contains_key("mp0"), "{pending:?}: {v:?}");
            assert!(
                judged(&format!("{RUNNING}\n[pve:pending]\n{pending}")).is_unknown(),
                "{pending:?}"
            );
        }
        let v = view(&format!(
            "{RUNNING}\n[pve:pending]\nmemory: 1\n[pve:pending]\nmemory: 2\n"
        ));
        assert!(v.omitted.contains(&UNRECOGNISED.to_string()), "{v:?}");
    }

    #[test]
    fn without_a_pending_section_nothing_is_unrecognised() {
        let v = view(RUNNING);
        assert_eq!(v.omitted, ["env"]);
    }
}
