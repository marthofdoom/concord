//! The board's boot control, read side. Its output is parsed by `concord_core::appliance`
//! (`BootctlStatus::from_text`, `ScriptCheck::from_text`), the same strict parser the controller
//! uses, so the two sides cannot read it differently. Nothing here writes: `status` and
//! `script-check` are the read-only commands of `concord-bootctl`.

use std::path::PathBuf;
use std::sync::Arc;

use concord_core::appliance::{BootctlStatus, ScriptCheck};
use sha2::{Digest, Sha256};

use super::sys::read_capped;
use super::{TOOL_OUTPUT_MAX, TOOL_TIMEOUT};
use crate::runner::CommandRunner;

pub trait Bootctl: Send + Sync {
    /// `concord-bootctl status`, parsed.
    fn status(&self) -> Result<BootctlStatus, String>;
    /// `concord-bootctl script-check`, parsed. It exits non-zero when a copy is bad; that is a
    /// result, not a failure.
    fn script_check(&self) -> Result<ScriptCheck, String>;
    /// The boot-confirm unit has run and exited. `script-check` can false-alarm before that.
    fn boot_confirm_done(&self) -> Result<bool, String>;
    /// What identifies this build of the boot control, when it can be told.
    fn version(&self) -> Option<String>;
}

/// `ActiveState` and `ExecMainExitTimestampMonotonic` of `systemctl show -p ... <unit>`: one
/// `Key=value` line each (checked on systemd 257; a unit that never ran, or does not exist,
/// reads `inactive` and `0`). Done means the unit's main process has exited and the unit is not
/// running again: the timestamp is set and the state is `inactive` or `failed`.
pub fn confirm_done(show: &str) -> Result<bool, String> {
    let get = |k: &str| {
        show.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
            .ok_or_else(|| format!("systemctl show: no {k} line"))
    };
    let state = get("ActiveState")?;
    let exited: u64 = get("ExecMainExitTimestampMonotonic")?
        .parse()
        .map_err(|_| {
            "systemctl show: ExecMainExitTimestampMonotonic is not a number".to_string()
        })?;
    Ok(exited != 0 && matches!(state, "inactive" | "failed"))
}

pub struct BootctlCli {
    pub runner: Arc<dyn CommandRunner>,
    pub bootctl: PathBuf,
    pub systemctl: PathBuf,
    /// Validated as a unit name by `Config::load`.
    pub confirm_unit: String,
}

impl BootctlCli {
    fn stdout(&self, cmd: &str, need_success: bool) -> Result<String, String> {
        let o = self
            .runner
            .run(&self.bootctl, &[cmd], TOOL_TIMEOUT, TOOL_OUTPUT_MAX)
            .map_err(|e| e.to_string())?;
        if need_success && !o.ok() {
            return Err(format!(
                "{} {cmd}: exit {}: {}",
                self.bootctl.display(),
                o.code.map_or("signal".to_string(), |c| c.to_string()),
                o.stderr.lines().next().unwrap_or("").trim()
            ));
        }
        Ok(o.stdout)
    }
}

impl Bootctl for BootctlCli {
    fn status(&self) -> Result<BootctlStatus, String> {
        let text = self.stdout("status", true)?;
        BootctlStatus::from_text(&text).map_err(|e| format!("concord-bootctl status: {e}"))
    }

    fn script_check(&self) -> Result<ScriptCheck, String> {
        // Exit 1 with the three lines is "a copy is bad"; exit 1 without them (it died first)
        // fails the parse, which names the missing line.
        let text = self.stdout("script-check", false)?;
        ScriptCheck::from_text(&text).map_err(|e| format!("concord-bootctl script-check: {e}"))
    }

    fn boot_confirm_done(&self) -> Result<bool, String> {
        let o = self
            .runner
            .run(
                &self.systemctl,
                &[
                    "show",
                    "-p",
                    "ActiveState",
                    "-p",
                    "ExecMainExitTimestampMonotonic",
                    "--",
                    &self.confirm_unit,
                ],
                TOOL_TIMEOUT,
                TOOL_OUTPUT_MAX,
            )
            .map_err(|e| e.to_string())?;
        if !o.ok() {
            return Err(format!(
                "systemctl show {}: exit {}",
                self.confirm_unit,
                o.code.map_or("signal".to_string(), |c| c.to_string())
            ));
        }
        confirm_done(&o.stdout)
    }

    /// `concord-bootctl` is a script with no version command; the first 8 hex digits of its
    /// SHA-256 name the build.
    fn version(&self) -> Option<String> {
        let text = read_capped(&self.bootctl).ok()?;
        let d = Sha256::digest(text.as_bytes());
        Some(d.iter().take(4).map(|b| format!("{b:02x}")).collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appliance::fake::FnRunner;
    use crate::runner::Output;

    // The output of `systemctl show -p ActiveState -p ExecMainExitTimestampMonotonic` on
    // systemd 257: a unit that ran and exited, one still running, and one that never ran.
    #[test]
    fn boot_confirm_is_done_only_once_its_process_has_exited() {
        let show = |state: &str, t: u64| {
            format!("ExecMainExitTimestampMonotonic={t}\nActiveState={state}\n")
        };
        assert_eq!(confirm_done(&show("inactive", 7457343)), Ok(true));
        assert_eq!(confirm_done(&show("failed", 7457343)), Ok(true));
        // Never ran (or the unit does not exist): not done.
        assert_eq!(confirm_done(&show("inactive", 0)), Ok(false));
        // Still polling for the health file, or restarted after an earlier exit.
        assert_eq!(confirm_done(&show("active", 0)), Ok(false));
        assert_eq!(confirm_done(&show("active", 7457343)), Ok(false));
        assert_eq!(confirm_done(&show("activating", 7457343)), Ok(false));
        assert!(confirm_done("ActiveState=inactive\n").is_err());
        assert!(confirm_done("ExecMainExitTimestampMonotonic=x\nActiveState=inactive\n").is_err());
    }

    /// A backend whose tools answer from `bootctl(cmd)` instead of being run.
    fn cli(
        dir: &std::path::Path,
        bootctl: impl Fn(&str) -> (i32, String) + Send + Sync + 'static,
    ) -> BootctlCli {
        let script = dir.join("concord-bootctl");
        std::fs::write(&script, "#!/bin/sh\n").unwrap();
        let path = script.clone();
        BootctlCli {
            runner: Arc::new(FnRunner(move |p: &std::path::Path, args: &[&str]| {
                let (code, stdout) = if p == path {
                    assert_eq!(args.len(), 1);
                    bootctl(args[0])
                } else {
                    assert_eq!(p, std::path::Path::new("/usr/bin/systemctl"));
                    assert_eq!(
                        args,
                        [
                            "show",
                            "-p",
                            "ActiveState",
                            "-p",
                            "ExecMainExitTimestampMonotonic",
                            "--",
                            "concord-boot-confirm.service"
                        ]
                    );
                    (
                        0,
                        "ExecMainExitTimestampMonotonic=5\nActiveState=inactive\n".into(),
                    )
                };
                Ok(Output {
                    code: Some(code),
                    stdout,
                    stderr: String::new(),
                })
            })),
            bootctl: script,
            systemctl: "/usr/bin/systemctl".into(),
            confirm_unit: "concord-boot-confirm.service".into(),
        }
    }

    #[test]
    fn the_real_backend_parses_what_the_tools_print_and_refuses_what_it_cannot_read() {
        let d = tempfile::tempdir().unwrap();
        // Captured from a board (the fixtures of `concord_core::appliance`).
        const STATUS: &str =
            include_str!("../../../concord-core/src/appliance/fixtures/status_1_normal.txt");
        const CHECK: &str =
            include_str!("../../../concord-core/src/appliance/fixtures/script_check_1_ok.txt");
        let b = cli(d.path(), |cmd| match cmd {
            "status" => (0, STATUS.into()),
            "script-check" => (0, CHECK.into()),
            other => panic!("{other}"),
        });
        let s = b.status().unwrap();
        assert_eq!(s.get("booted_slot"), Some("A"));
        assert_eq!(s.get("state"), Some("valid"));
        assert!(b.script_check().unwrap().ok);
        assert_eq!(b.boot_confirm_done(), Ok(true));
        // The version names the script's content: 8 hex digits, and another script another name.
        let v = b.version().unwrap();
        assert!(
            v.len() == 8 && v.bytes().all(|c| c.is_ascii_hexdigit()),
            "{v}"
        );
        std::fs::write(&b.bootctl, "#!/bin/sh\n# changed\n").unwrap();
        assert_ne!(b.version().unwrap(), v);

        // A bad copy: bootctl exits 1 and the answer is still read.
        let b = cli(d.path(), |cmd| match cmd {
            "script-check" => (1, CHECK.replace("raw=ok", "raw=bad")),
            _ => (1, String::new()),
        });
        let c = b.script_check().unwrap();
        assert!(!c.ok);
        assert_eq!(c.bad_copies(), ["raw"]);
        // `status` failing, or printing something that is not key=value, is an error: the
        // board's state is never guessed at.
        assert!(b.status().is_err());
        assert!(cli(d.path(), |_| (0, "state valid\n".into()))
            .status()
            .is_err());
        assert!(cli(d.path(), |_| (1, String::new()))
            .script_check()
            .is_err());
    }
}
