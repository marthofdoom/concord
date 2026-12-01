//! `concord-agent init --role appliance`: enrolment on the board.
//!
//! The board makes its own TLS key and certificate. It makes no token: the controller generates
//! both and hands over only their SHA-256 hashes, so nothing secret crosses a serial relay or an
//! SSH log, and nothing secret is ever on this command line. The hashes land in two files, one
//! per role. The board's ZFS hostid is made here too, in the state directory, because the image
//! is the same on every board and a pool remembers the hostid that imported it.
//!
//! Running it again with the same arguments changes nothing. A token is replaced only by
//! `--rotate`, never by a second plain `init` with another hash.

use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::DirBuilderExt;
use std::path::Path;

use anyhow::{bail, Context};

use super::board::{identity, BoardProfile};
use super::sys::SysRoot;
use super::{TOOL_OUTPUT_MAX, TOOL_TIMEOUT};
use crate::auth::parse_hashes;
use crate::config::{Config, Role};
use crate::runner::CommandRunner;
use crate::setup::{ensure_certificate, fingerprint, replace, write_hashes, write_new};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenKind {
    Inventory,
    Action,
}

impl TokenKind {
    fn name(self) -> &'static str {
        match self {
            TokenKind::Inventory => "inventory",
            TokenKind::Action => "action",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ApplianceInit {
    /// Hex SHA-256 of the inventory token; required at the first run.
    pub inventory_hash: Option<String>,
    /// Hex SHA-256 of the action token; required at the first run.
    pub action_hash: Option<String>,
    /// Replace one role's token hash.
    pub rotate: Option<(TokenKind, String)>,
    /// The controllers' addresses; replaces the list when not empty.
    pub allow: Vec<IpAddr>,
    pub listen: Option<SocketAddr>,
    /// Names for the certificate, for people reading it.
    pub names: Vec<String>,
}

fn one_hash(what: &str, s: &str) -> anyhow::Result<[u8; 32]> {
    match parse_hashes(s)
        .with_context(|| what.to_string())?
        .as_slice()
    {
        [h] => Ok(*h),
        _ => bail!("{what}: give one token hash"),
    }
}

/// The hashes a file holds; `None` when there is no file.
fn stored(path: &Path) -> anyhow::Result<Option<Vec<[u8; 32]>>> {
    if !path.exists() {
        return Ok(None);
    }
    let text = std::fs::read_to_string(path).with_context(|| path.display().to_string())?;
    Ok(Some(parse_hashes(&text).with_context(|| {
        format!(
            "{} cannot be read as a token hash; --rotate replaces it",
            path.display()
        )
    })?))
}

/// What to write to one hash file, decided before anything is written.
fn plan(
    kind: TokenKind,
    file: &Path,
    given: Option<[u8; 32]>,
    rotate: bool,
) -> anyhow::Result<Option<[u8; 32]>> {
    let name = kind.name();
    if rotate {
        // A rotation never reads the old file: it is the repair for one that cannot be read.
        return Ok(given);
    }
    match (given, stored(file)?) {
        (Some(g), None) => Ok(Some(g)),
        (Some(g), Some(have)) if have == [g] => Ok(None),
        (Some(_), Some(_)) => bail!(
            "this board already has another {name} token hash; replace it with --rotate {name} --hash SHA256"
        ),
        (None, Some(_)) => Ok(None),
        (None, None) => bail!(
            "--{name}-hash is required: the controller makes the tokens and the board stores only their hashes"
        ),
    }
}

/// Runs the enrolment and returns what to print. Nothing it prints is secret.
pub fn init(path: &Path, req: ApplianceInit, runner: &dyn CommandRunner) -> anyhow::Result<String> {
    let dir = path.parent().context("the config path has no directory")?;
    let fresh = !path.exists();
    let mut c = if fresh {
        Config::appliance_defaults(dir)
    } else {
        let c = Config::load(path)?;
        if c.role != Role::Appliance {
            bail!(
                "{} is a pve agent's config, not an appliance's",
                path.display()
            );
        }
        c
    };
    let before = c.clone();
    if !req.allow.is_empty() {
        c.allow = req.allow.clone();
    }
    if let Some(l) = req.listen {
        c.listen = l;
    }
    let a = c.appliance()?.clone();

    // Decide everything about the tokens first, so a refusal leaves the board as it was.
    let (inv, act) = match &req.rotate {
        Some((kind, hash)) => {
            if req.inventory_hash.is_some() || req.action_hash.is_some() {
                bail!("--rotate takes --hash, not --inventory-hash or --action-hash");
            }
            let h = Some(one_hash("--hash", hash)?);
            match kind {
                TokenKind::Inventory => (h, None),
                TokenKind::Action => (None, h),
            }
        }
        None => (
            req.inventory_hash
                .as_deref()
                .map(|h| one_hash("--inventory-hash", h))
                .transpose()?,
            req.action_hash
                .as_deref()
                .map(|h| one_hash("--action-hash", h))
                .transpose()?,
        ),
    };
    let rotating = req.rotate.as_ref().map(|(k, _)| *k);
    let write_inv = plan(
        TokenKind::Inventory,
        &a.inventory_hash,
        inv,
        rotating == Some(TokenKind::Inventory),
    )?;
    let write_act = plan(
        TokenKind::Action,
        &a.action_hash,
        act,
        rotating == Some(TokenKind::Action),
    )?;
    // What each role will hold after this run. One hash for both roles would make the read
    // token a write token, so it is refused here as it is ignored by the gate.
    let after = |write: Option<[u8; 32]>, file: &Path| -> Vec<[u8; 32]> {
        match write {
            Some(h) => vec![h],
            // An unreadable other file holds nothing the new hash could collide with.
            None => stored(file).ok().flatten().unwrap_or_default(),
        }
    };
    let (inv_after, act_after) = (
        after(write_inv, &a.inventory_hash),
        after(write_act, &a.action_hash),
    );
    if inv_after.iter().any(|h| act_after.contains(h)) {
        bail!("the inventory and the action token must differ: one hash was given for both");
    }

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    if fresh {
        write_new(path, c.to_toml()?.as_bytes(), 0o600)?;
    } else if c != before {
        replace(path, c.to_toml()?.as_bytes(), 0o600)?;
    }
    for (write, file) in [(write_inv, &a.inventory_hash), (write_act, &a.action_hash)] {
        if let Some(h) = write {
            let tokens = file.parent().context("the hash file has no directory")?;
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(tokens)?;
            write_hashes(file, &[h])?;
        }
    }
    ensure_certificate(&c.cert, &c.key, req.names)?;

    // The hostid, made by ZFS's own tool so its file format is ZFS's (zgenhostid(8): with no
    // value it generates a random one; `-o` names the file).
    let hostid = a.state_dir.join("hostid");
    if !hostid.exists() {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&a.state_dir)?;
        let target = hostid.to_string_lossy();
        let o = runner
            .run(
                &a.zgenhostid,
                &["-o", &target],
                TOOL_TIMEOUT,
                TOOL_OUTPUT_MAX,
            )
            .map_err(|e| anyhow::anyhow!("the hostid was not made: {e}"))?;
        let made = std::fs::metadata(&hostid).is_ok_and(|m| m.len() > 0);
        if !o.ok() || !made {
            bail!(
                "the hostid was not made: {} exited {} and left {}",
                a.zgenhostid.display(),
                o.code.map_or("on a signal".to_string(), |c| c.to_string()),
                if made { "a file" } else { "no file" }
            );
        }
    }

    let mut out = format!("fingerprint {}\n", fingerprint(&c.cert)?);
    // The base MAC is the other half of the board's identity; shown when the image's profile
    // and the interface can be read here, and always on the node card.
    if let Ok(id) =
        BoardProfile::load(&a.board_profile).and_then(|p| identity(&p, &SysRoot::host(), ""))
    {
        out.push_str(&format!("base_mac {}\n", id.base_mac));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appliance::fake::FnRunner;
    use crate::auth::{hash_token, hex, RoleAuth, RoleVerdict, TokenRole};
    use crate::runner::{Output, RunError};
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;

    /// Stands in for zgenhostid: writes four bytes where `-o` says.
    fn genhostid(p: &Path, args: &[&str]) -> Result<Output, RunError> {
        assert_eq!(p, Path::new("/usr/sbin/zgenhostid"));
        assert_eq!(args[0], "-o");
        std::fs::write(args[1], [1u8, 2, 3, 4]).unwrap();
        Ok(Output {
            code: Some(0),
            stdout: String::new(),
            stderr: String::new(),
        })
    }

    fn mode(p: &Path) -> u32 {
        std::fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    /// A config whose state directory is inside the test's own.
    fn prepared(d: &Path) -> PathBuf {
        let dir = d.join("agent");
        std::fs::create_dir_all(&dir).unwrap();
        let mut c = Config::appliance_defaults(&dir);
        c.appliance.as_mut().unwrap().state_dir = d.join("state");
        let p = dir.join("agent.toml");
        std::fs::write(&p, c.to_toml().unwrap()).unwrap();
        p
    }

    fn req(inv: Option<&str>, act: Option<&str>) -> ApplianceInit {
        ApplianceInit {
            inventory_hash: inv.map(|t| hex(&hash_token(t))),
            action_hash: act.map(|t| hex(&hash_token(t))),
            ..ApplianceInit::default()
        }
    }

    #[test]
    fn enrolment_writes_the_identity_and_only_hashes_and_is_repeatable() {
        let d = tempfile::tempdir().unwrap();
        let cfg = prepared(d.path());
        let dir = cfg.parent().unwrap();
        let run = FnRunner(genhostid);
        let mut r = req(Some("read"), Some("write"));
        r.allow = vec!["192.0.2.20".parse().unwrap()];
        let out = init(&cfg, r.clone(), &run).unwrap();

        // The output is the fingerprint, and nothing derived from a token.
        assert!(out.starts_with("fingerprint "), "{out}");
        for secret in [
            "read",
            "write",
            &hex(&hash_token("read")),
            &hex(&hash_token("write")),
            "token",
        ] {
            assert!(!out.contains(secret), "{out}");
        }
        let c = Config::load(&cfg).unwrap();
        assert_eq!(c.role, Role::Appliance);
        assert_eq!(c.allow.len(), 1);
        let a = c.appliance().unwrap();
        // Nothing that guards the API is readable by anyone but root.
        assert_eq!(mode(&c.key), 0o600);
        assert_eq!(mode(&a.inventory_hash), 0o600);
        assert_eq!(mode(&a.action_hash), 0o600);
        assert_eq!(mode(&dir.join("tokens")), 0o700);
        assert_eq!(mode(&c.cert), 0o644);
        assert_eq!(
            std::fs::read(d.path().join("state/hostid")).unwrap(),
            [1, 2, 3, 4]
        );
        // The files hold hashes, and the gate gives each token its own role.
        let auth = RoleAuth::from_files(&a.inventory_hash, &a.action_hash);
        assert_eq!(auth.loaded(), Ok(()));
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(
            auth.check(ip, Some("Bearer read")),
            RoleVerdict::Allowed(TokenRole::Inventory)
        );
        assert_eq!(
            auth.check(ip, Some("Bearer write")),
            RoleVerdict::Allowed(TokenRole::Action)
        );

        // Again: the same certificate, the same hashes, the hostid not made twice.
        let fp = fingerprint(&c.cert).unwrap();
        let never = FnRunner(|_: &Path, _: &[&str]| -> Result<Output, RunError> {
            panic!("hostid made twice")
        });
        let again = init(&cfg, r, &never).unwrap();
        assert_eq!(again, out);
        assert_eq!(fingerprint(&c.cert).unwrap(), fp);
        // And with no hashes at all, now that the board has both.
        init(&cfg, ApplianceInit::default(), &never).unwrap();
    }

    #[test]
    fn a_first_run_without_both_hashes_writes_no_token_and_no_certificate() {
        let d = tempfile::tempdir().unwrap();
        let run = FnRunner(genhostid);
        for r in [
            req(None, None),
            req(Some("read"), None),
            req(None, Some("write")),
        ] {
            let cfg = prepared(d.path());
            let e = init(&cfg, r, &run).unwrap_err().to_string();
            assert!(e.contains("is required"), "{e}");
            let dir = cfg.parent().unwrap();
            assert!(!dir.join("tokens").exists() && !dir.join("tls.key").exists());
        }
        // One hash for both roles, a malformed one, two in one argument.
        let cfg = prepared(d.path());
        let same = req(Some("x"), Some("x"));
        assert!(init(&cfg, same, &run)
            .unwrap_err()
            .to_string()
            .contains("must differ"));
        let mut bad = req(Some("read"), Some("write"));
        bad.action_hash = Some("abc".into());
        assert!(init(&cfg, bad, &run).is_err());
        assert!(!cfg.parent().unwrap().join("tokens").exists());
    }

    #[test]
    fn a_token_changes_only_by_rotation_and_never_to_the_other_roles() {
        let d = tempfile::tempdir().unwrap();
        let cfg = prepared(d.path());
        let run = FnRunner(genhostid);
        init(&cfg, req(Some("read"), Some("write")), &run).unwrap();
        let a = Config::load(&cfg).unwrap().appliance().unwrap().clone();
        let read = |p: &Path| std::fs::read_to_string(p).unwrap();
        let (inv0, act0) = (read(&a.inventory_hash), read(&a.action_hash));

        // A plain init with another hash is refused and changes nothing.
        let e = init(&cfg, req(Some("other"), None), &run)
            .unwrap_err()
            .to_string();
        assert!(e.contains("--rotate inventory"), "{e}");
        assert_eq!(
            (read(&a.inventory_hash), read(&a.action_hash)),
            (inv0.clone(), act0.clone())
        );

        let rotate = |kind, tok: &str| ApplianceInit {
            rotate: Some((kind, hex(&hash_token(tok)))),
            ..ApplianceInit::default()
        };
        init(&cfg, rotate(TokenKind::Action, "write2"), &run).unwrap();
        assert_eq!(read(&a.inventory_hash), inv0);
        assert_eq!(read(&a.action_hash).trim(), hex(&hash_token("write2")));
        // The inventory token cannot be rotated to the action token's hash, nor the reverse.
        for (kind, tok) in [
            (TokenKind::Inventory, "write2"),
            (TokenKind::Action, "read"),
        ] {
            let e = init(&cfg, rotate(kind, tok), &run).unwrap_err().to_string();
            assert!(e.contains("must differ"), "{e}");
        }
        assert_eq!(read(&a.inventory_hash), inv0);
        // A hash file that cannot be read is repaired by rotating it, and by nothing else.
        std::fs::write(&a.action_hash, "garbage").unwrap();
        assert!(init(&cfg, ApplianceInit::default(), &run).is_err());
        init(&cfg, rotate(TokenKind::Action, "write3"), &run).unwrap();
        assert_eq!(read(&a.action_hash).trim(), hex(&hash_token("write3")));
        let mut both = rotate(TokenKind::Action, "w");
        both.inventory_hash = Some(hex(&hash_token("r")));
        assert!(init(&cfg, both, &run).is_err());
    }

    #[test]
    fn a_pve_config_is_not_turned_into_an_appliance_and_a_missing_hostid_tool_is_said() {
        let d = tempfile::tempdir().unwrap();
        let pve = d.path().join("agent.toml");
        std::fs::write(&pve, toml::to_string(&Config::defaults(d.path())).unwrap()).unwrap();
        let run = FnRunner(genhostid);
        let e = init(&pve, req(Some("read"), Some("write")), &run)
            .unwrap_err()
            .to_string();
        assert!(e.contains("pve"), "{e}");

        let cfg = prepared(&d.path().join("b"));
        let none = FnRunner(|p: &Path, _: &[&str]| -> Result<Output, RunError> {
            Err(RunError::Spawn(
                p.display().to_string(),
                "No such file or directory".into(),
            ))
        });
        let e = init(&cfg, req(Some("read"), Some("write")), &none)
            .unwrap_err()
            .to_string();
        assert!(e.contains("hostid"), "{e}");
        // The tool ran but left nothing: not taken for a hostid.
        let silent = FnRunner(|_: &Path, _: &[&str]| -> Result<Output, RunError> {
            Ok(Output {
                code: Some(0),
                stdout: String::new(),
                stderr: String::new(),
            })
        });
        assert!(init(&cfg, req(Some("read"), Some("write")), &silent).is_err());
        // Once the tool is there, the same command completes the enrolment.
        init(&cfg, req(Some("read"), Some("write")), &run).unwrap();
    }
}
