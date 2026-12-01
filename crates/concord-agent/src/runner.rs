//! The one way the appliance role runs a host tool (`zpool`, `zfs`, `lxc-info`, `concord-bootctl`,
//! `systemctl`, `modprobe`). Every call has a deadline and an output bound, so a tool that hangs
//! on a dead USB disk or floods its output cannot hang or grow a daemon that has 40 MiB to live in.
//!
//! Arguments are an argv, never a shell line, and the environment is replaced: nothing a caller
//! sent can reach a shell, and the tools print in the C locale the parsers were written against.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

/// What a finished command left behind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Output {
    /// `None` when a signal ended it.
    pub code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
}

impl Output {
    pub fn ok(&self) -> bool {
        self.code == Some(0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RunError {
    #[error("{0}: {1}")]
    Spawn(String, String),
    #[error("{0}: no answer within {1} s; killed")]
    Timeout(String, u64),
    #[error("{0}: more than {1} bytes of output; killed")]
    TooMuchOutput(String, usize),
    #[error("{0}: not started: {1} earlier commands were killed and have still not exited")]
    Stuck(String, usize),
}

/// A trait so the backends can be driven by canned output in tests.
pub trait CommandRunner: Send + Sync {
    fn run(
        &self,
        program: &Path,
        args: &[&str],
        timeout: Duration,
        max_output: usize,
    ) -> Result<Output, RunError>;
}

/// Runs the real program.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemRunner;

/// Killed commands that have not exited yet. A process blocked inside the kernel (a `zpool`
/// command on a pool whose disks are gone) does not die when killed, and every poll would add
/// another: past this many, nothing new is started until one of them is gone.
pub const MAX_STUCK: usize = 4;
static STUCK: AtomicUsize = AtomicUsize::new(0);

/// Reads at most `max + 1` bytes: one more than allowed is how the caller sees the bound was hit.
fn read_bounded(mut r: impl Read, max: usize) -> Vec<u8> {
    let mut buf = Vec::new();
    let _ = r.by_ref().take(max as u64 + 1).read_to_end(&mut buf);
    buf
}

/// Kills the command and everything it started (it runs in a process group of its own), and
/// never waits for a process that will not die: that one is left to a thread of its own and
/// counted in [`STUCK`] until it is gone.
fn kill(mut child: Child) {
    // SAFETY: kill takes two integers. The group id is the child's pid, set at spawn; the
    // child has not been waited for, so the pid cannot have been reused.
    unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
    let _ = child.kill();
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        if !matches!(child.try_wait(), Ok(None)) {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    STUCK.fetch_add(1, Ordering::SeqCst);
    std::thread::spawn(move || {
        let _ = child.wait();
        STUCK.fetch_sub(1, Ordering::SeqCst);
    });
}

impl CommandRunner for SystemRunner {
    fn run(
        &self,
        program: &Path,
        args: &[&str],
        timeout: Duration,
        max_output: usize,
    ) -> Result<Output, RunError> {
        let name = program.display().to_string();
        let stuck = STUCK.load(Ordering::SeqCst);
        if stuck >= MAX_STUCK {
            return Err(RunError::Stuck(name, stuck));
        }
        let mut child = Command::new(program)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            // A group of its own, so a kill reaches whatever the tool itself started.
            .process_group(0)
            .spawn()
            .map_err(|e| RunError::Spawn(name.clone(), e.to_string()))?;
        // Each pipe is drained on its own thread, so a tool that fills one while the other is
        // being read cannot block. A reader stops at the bound and reports what it has; nothing
        // here ever waits on a reader that has not reported.
        let (tx, rx) = mpsc::channel::<(bool, Vec<u8>)>();
        for (is_stdout, pipe) in [
            (
                true,
                child
                    .stdout
                    .take()
                    .map(|p| Box::new(p) as Box<dyn Read + Send>),
            ),
            (
                false,
                child
                    .stderr
                    .take()
                    .map(|p| Box::new(p) as Box<dyn Read + Send>),
            ),
        ] {
            let tx = tx.clone();
            std::thread::spawn(move || {
                let buf = pipe
                    .map(|p| read_bounded(p, max_output))
                    .unwrap_or_default();
                let _ = tx.send((is_stdout, buf));
            });
        }
        drop(tx);
        let deadline = Instant::now() + timeout;
        let (mut stdout, mut stderr) = (None, None);
        let mut status = None;
        loop {
            // Both streams are needed, and they end only when every holder of the pipes has
            // exited or closed them; the exit status alone is not the end.
            while let Ok((is_stdout, buf)) = rx.try_recv() {
                if buf.len() > max_output {
                    kill(child);
                    return Err(RunError::TooMuchOutput(name, max_output));
                }
                if is_stdout {
                    stdout = Some(buf);
                } else {
                    stderr = Some(buf);
                }
            }
            if status.is_none() {
                status = child.try_wait().ok().flatten();
            }
            if status.is_some() && stdout.is_some() && stderr.is_some() {
                break;
            }
            if Instant::now() >= deadline {
                kill(child);
                return Err(RunError::Timeout(name, timeout.as_secs()));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        Ok(Output {
            code: status.and_then(|s| s.code()),
            stdout: String::from_utf8_lossy(&stdout.unwrap_or_default()).into_owned(),
            stderr: String::from_utf8_lossy(&stderr.unwrap_or_default()).into_owned(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sh(script: &str, timeout_ms: u64, max: usize) -> Result<Output, RunError> {
        SystemRunner.run(
            Path::new("/bin/sh"),
            &["-c", script],
            Duration::from_millis(timeout_ms),
            max,
        )
    }

    #[test]
    fn returns_both_streams_and_the_exit_code() {
        let o = sh("echo out; echo err >&2; exit 3", 5000, 1024).unwrap();
        assert_eq!(
            (o.code, o.stdout.as_str(), o.stderr.as_str()),
            (Some(3), "out\n", "err\n")
        );
        assert!(!o.ok());
        assert!(sh("true", 5000, 16).unwrap().ok());
    }

    #[test]
    fn a_command_past_its_deadline_is_killed_with_what_it_started() {
        let d = tempfile::tempdir().unwrap();
        let mark = d.path().join("survived");
        // The shell starts a child that holds the pipes and would write the file later: the
        // kill must reach it too, and the call must not wait for it.
        let script = format!("(sleep 2; echo x > {}) & sleep 30", mark.display());
        let t = Instant::now();
        let e = sh(&script, 200, 1024).unwrap_err();
        assert!(matches!(e, RunError::Timeout(..)), "{e}");
        assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
        std::thread::sleep(Duration::from_secs(3));
        assert!(!mark.exists(), "the tool's child outlived the kill");
    }

    #[test]
    fn a_child_that_keeps_the_pipes_open_does_not_outlast_the_deadline() {
        // The command itself exits at once; what it left behind still holds stdout.
        let t = Instant::now();
        let e = sh("sleep 30 & exit 0", 300, 1024).unwrap_err();
        assert!(matches!(e, RunError::Timeout(..)), "{e}");
        assert!(t.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn output_over_the_bound_is_an_error_not_a_bigger_buffer() {
        // `yes` never ends by itself: the bound, not the deadline, must stop it.
        let t = Instant::now();
        let e = sh("yes", 20_000, 4096).unwrap_err();
        assert_eq!(e, RunError::TooMuchOutput("/bin/sh".into(), 4096));
        assert!(t.elapsed() < Duration::from_secs(10));
        // Exactly at the bound is still fine.
        assert_eq!(sh("printf 1234", 5000, 4).unwrap().stdout, "1234");
        assert!(sh("printf 12345", 5000, 4).is_err());
    }

    #[test]
    fn the_environment_is_not_inherited_and_a_missing_program_is_an_error() {
        std::env::set_var("CONCORD_RUNNER_TEST_LEAK", "x");
        let o = sh(
            "echo \"${CONCORD_RUNNER_TEST_LEAK:-unset} $LC_ALL\"",
            5000,
            64,
        )
        .unwrap();
        assert_eq!(o.stdout, "unset C\n");
        let e = SystemRunner
            .run(
                Path::new("/nonexistent/tool"),
                &[],
                Duration::from_secs(1),
                16,
            )
            .unwrap_err();
        assert!(matches!(e, RunError::Spawn(..)));
    }
}
