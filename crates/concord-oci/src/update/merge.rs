//! The pure half of an update: how PVE renders an image config into a
//! container's `entrypoint` and `env`, and the three-way merge that carries the
//! user's own changes onto the new image.
//!
//! Rendering follows pve-container 6.1 (`PVE::LXC::Create`, OCI config): the
//! entrypoint is `PVE::Cmd::to_string(Entrypoint ++ Cmd)` unless empty or
//! starting with `/sbin/init`, and `env` is the `Env` list joined with NUL. The
//! quoting is String::ShellQuote's, applied to one argument at a time. Concord
//! never trusts its own rendering blindly: the scratch container shows what PVE
//! actually wrote for the new image, and a mismatch refuses the update.

use crate::registry::ImageConfig;

/// `String::ShellQuote::shell_quote` of a single argument, as PVE calls it.
pub(crate) fn shell_quote(arg: &str) -> String {
    // The Perl strips NULs (and complains); there is no way to quote them.
    let s: String = arg.chars().filter(|c| *c != '\0').collect();
    if s.is_empty() {
        return "''".into();
    }
    let plain = |c: char| c.is_ascii_alphanumeric() || "_!%+,-./:@^".contains(c);
    // Called per argument, every argument is "first": one with '=' is quoted
    // so a shell would not read it as an assignment.
    if s.chars().all(plain) {
        return s;
    }
    let escaped = s.replace('\'', "'\\''");
    let unit = "'\\''";
    let mut collapsed = String::new();
    let mut rest = escaped.as_str();
    while !rest.is_empty() {
        let mut n = 0;
        while rest[n * unit.len()..].starts_with(unit) {
            n += 1;
        }
        if n >= 2 {
            collapsed.push_str("'\"");
            collapsed.push_str(&"'".repeat(n));
            collapsed.push_str("\"'");
            rest = &rest[n * unit.len()..];
        } else {
            let c = rest.chars().next().unwrap_or_default();
            collapsed.push(c);
            rest = &rest[c.len_utf8()..];
        }
    }
    let quoted = format!("'{collapsed}'");
    let quoted = quoted.strip_prefix("''").unwrap_or(&quoted);
    quoted.strip_suffix("''").unwrap_or(quoted).to_string()
}

/// The `entrypoint` PVE writes for an image, or `None` when it writes none.
pub(crate) fn render_entrypoint(c: &ImageConfig) -> Option<String> {
    let init: Vec<&String> = c
        .entrypoint
        .iter()
        .flatten()
        .chain(c.cmd.iter().flatten())
        .collect();
    match init.first() {
        None => None,
        Some(first) if first.as_str() == "/sbin/init" => None,
        Some(_) => Some(
            init.iter()
                .map(|a| shell_quote(a))
                .collect::<Vec<_>>()
                .join(" "),
        ),
    }
}

/// The `env` PVE writes for an image.
pub(crate) fn render_env(c: &ImageConfig) -> Option<String> {
    c.env
        .as_ref()
        .filter(|e| !e.is_empty())
        .map(|e| e.join("\0"))
}

fn env_key(entry: &str) -> &str {
    entry.split_once('=').map_or(entry, |(k, _)| k)
}

fn entries(env: Option<&str>) -> Vec<&str> {
    env.map(|e| e.split('\0').filter(|s| !s.is_empty()).collect())
        .unwrap_or_default()
}

/// What the guest should carry on the new image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Merged {
    pub entrypoint: Option<String>,
    pub env: Option<String>,
    /// The user had replaced the image's entrypoint; theirs is kept.
    pub entrypoint_kept: bool,
    /// Names of variables the user set or changed, carried onto the new image.
    pub env_carried: Vec<String>,
    /// Names the user had removed from the image's environment, removed again.
    pub env_removed: Vec<String>,
}

/// Three-way merge. `old_image` is what PVE wrote for the old image, `current`
/// what the guest has now, `new_image` what PVE wrote for the new image. The
/// user's delta is `current - old_image`; the result is `new_image + delta`.
pub(crate) fn merge(
    old_image: (Option<&str>, Option<&str>),
    current: (Option<&str>, Option<&str>),
    new_image: (Option<&str>, Option<&str>),
) -> Merged {
    let (old_ep, old_env) = old_image;
    let (cur_ep, cur_env) = current;
    let (new_ep, new_env) = new_image;

    let entrypoint_kept = cur_ep != old_ep;
    let entrypoint = if entrypoint_kept { cur_ep } else { new_ep }.map(str::to_string);

    let old = entries(old_env);
    let cur = entries(cur_env);
    let set: Vec<&str> = cur.iter().copied().filter(|e| !old.contains(e)).collect();
    let removed: Vec<&str> = old
        .iter()
        .map(|e| env_key(e))
        .filter(|k| !cur.iter().any(|c| env_key(c) == *k))
        .collect();
    let mut out: Vec<&str> = entries(new_env)
        .into_iter()
        .filter(|e| {
            let k = env_key(e);
            !removed.contains(&k) && !set.iter().any(|s| env_key(s) == k)
        })
        .collect();
    out.extend(set.iter().copied());
    Merged {
        entrypoint,
        env: (!out.is_empty()).then(|| out.join("\0")),
        entrypoint_kept,
        env_carried: set.iter().map(|e| env_key(e).to_string()).collect(),
        env_removed: removed.iter().map(|k| k.to_string()).collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting_matches_string_shellquote() {
        assert_eq!(shell_quote("nginx"), "nginx");
        assert_eq!(
            shell_quote("/docker-entrypoint.sh"),
            "/docker-entrypoint.sh"
        );
        assert_eq!(shell_quote("-g"), "-g");
        assert_eq!(shell_quote("daemon off;"), "'daemon off;'");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("a=b"), "'a=b'");
        assert_eq!(shell_quote("'"), "\\'");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote("a''b"), "'a'\"''\"'b'");
    }

    #[test]
    fn nginx_entrypoint_renders_as_pve_does() {
        let c = ImageConfig {
            entrypoint: Some(vec!["/docker-entrypoint.sh".into()]),
            cmd: Some(vec!["nginx".into(), "-g".into(), "daemon off;".into()]),
            ..ImageConfig::default()
        };
        assert_eq!(
            render_entrypoint(&c).as_deref(),
            Some("/docker-entrypoint.sh nginx -g 'daemon off;'")
        );
        let init = ImageConfig {
            cmd: Some(vec!["/sbin/init".into()]),
            ..ImageConfig::default()
        };
        assert_eq!(render_entrypoint(&init), None);
        assert_eq!(render_entrypoint(&ImageConfig::default()), None);
    }

    #[test]
    fn merge_carries_user_delta_onto_new_image() {
        let m = merge(
            (Some("run old"), Some("PATH=/bin\0V=1\0DROP=x")),
            (Some("run old"), Some("PATH=/bin\0V=1\0MINE=y")),
            (Some("run new"), Some("PATH=/bin\0V=2\0DROP=x")),
        );
        assert_eq!(m.entrypoint.as_deref(), Some("run new"));
        assert!(!m.entrypoint_kept);
        assert_eq!(m.env.as_deref(), Some("PATH=/bin\0V=2\0MINE=y"));
        assert_eq!(m.env_carried, vec!["MINE"]);
        assert_eq!(m.env_removed, vec!["DROP"]);
    }

    #[test]
    fn merge_keeps_user_overrides() {
        let m = merge(
            (Some("run old"), Some("V=1")),
            (Some("custom"), Some("V=mine")),
            (Some("run new"), Some("V=2\0NEW=1")),
        );
        assert_eq!(m.entrypoint.as_deref(), Some("custom"));
        assert!(m.entrypoint_kept);
        assert_eq!(m.env.as_deref(), Some("NEW=1\0V=mine"));
    }
}
