//! A container's config as the agent serves it to the controller: only what the
//! inventory's allowlist (`concord_core::guest_config`) already shows to every API
//! user, for the guests PVE refuses to the controller's read-only token (those that
//! set `env`).
//!
//! The file is read as PVE reads it (`PVE::LXC::Config::parse_pct_config`,
//! Config.pm:1128-1224), and the result has the shape of PVE's own `/config` answer
//! before it goes through the same filter, so the controller's profile of a guest is
//! the same whichever way its config reached it. The values of keys that can hold
//! secrets are dropped at the line they are read on: they are never kept in a map,
//! logged, or put in an error.

use concord_core::agent::GuestConfigView;
use concord_core::guest_config::{filter, is_served, lxc_keys};
use serde_json::{Map, Value};

/// PVE's section headers (Config.pm:1162, :1168): `[pve:pending]` and a snapshot's
/// `[name]`. Everything from the first one is not what the guest runs with.
fn is_section(line: &str) -> bool {
    let l = line.trim_end();
    if l.eq_ignore_ascii_case("[pve:pending]") {
        return true;
    }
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

/// A plain key (Config.pm:1208: `[a-z][a-z_]*\d*:\s*(.+?)\s*`) and its value.
fn plain(line: &str) -> Option<(&str, &str)> {
    let (k, v) = line.split_once(':')?;
    let letters = k
        .bytes()
        .take_while(|b| b.is_ascii_lowercase() || *b == b'_')
        .count();
    let digits = k[letters..].bytes().take_while(u8::is_ascii_digit).count();
    let v = v.trim();
    (letters > 0
        && k.as_bytes()[0].is_ascii_lowercase()
        && letters + digits == k.len()
        && !v.is_empty())
    .then_some((k, v))
}

/// The config in force in `text` (a `/etc/pve/lxc/<vmid>.conf`), as the controller
/// may be told of it.
pub fn view(text: &str) -> GuestConfigView {
    // In PVE's shape, but with the value of every key the allowlist does not serve
    // blanked at once: `filter` then names it as withheld and nothing else about it
    // survives.
    let mut api = Map::new();
    let mut raw: Vec<Value> = Vec::new();
    let mut env = false;
    let mut described = false;
    for line in text.lines() {
        if is_section(line) {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        if line.starts_with('#') {
            // The description PVE keeps as comment lines at the top (Config.pm:1176,
            // :1250); free text, never served.
            described = true;
        } else if let Some(k) = lxc_key(line) {
            if k == "lxc.environment.runtime" {
                // Config.pm:1184: these lines are what the API calls `env`.
                env = true;
            } else {
                raw.push(Value::Array(vec![
                    Value::String(k.to_string()),
                    Value::String(String::new()),
                ]));
            }
        } else if line.starts_with("description:") {
            described = true;
        } else if let Some((k, v)) = plain(line) {
            // Decided by name before the value is touched.
            api.insert(
                k.to_string(),
                if is_served(k) {
                    Value::String(v.to_string())
                } else {
                    Value::Null
                },
            );
        }
    }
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
    let (config, omitted) = filter(api);
    GuestConfigView {
        config,
        omitted,
        lxc_keys: lxc,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn serves_the_allowlisted_keys_of_the_current_section_only() {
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
                "net0",
                "ostype",
                "rootfs",
                "unprivileged"
            ]
        );
        assert_eq!(v.config["mp0"], "/srv/media,mp=/media,ro=1");
        assert_eq!(v.config["dev0"], "/dev/dri/card0,gid=44");
        // Pending and snapshot sections are not what the guest runs with.
        assert!(!v.config.contains_key("mp1") && !v.config.contains_key("mp2"));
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
}
