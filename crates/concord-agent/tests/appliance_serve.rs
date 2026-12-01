//! The `concord-agent` binary in the appliance role, as a process: what `serve` wires together
//! is what the unit tests cannot see. Who is let in before TLS, that a board without token
//! hashes opens nothing and reports no healthy boot, and that a board on which every check
//! passes writes the health file.

use std::io::Read;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use concord_agent::appliance::health::loopback_health;
use concord_agent::setup::cert_sha256;

const BIN: &str = env!("CARGO_BIN_EXE_concord-agent");

struct Daemon {
    child: Child,
    dir: tempfile::TempDir,
    addr: SocketAddr,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Daemon {
    fn healthy_file(&self) -> PathBuf {
        self.dir.path().join("run/healthy")
    }
    /// What the daemon logged, for a failing assertion to show.
    fn log(&self) -> String {
        std::fs::read_to_string(self.dir.path().join("log")).unwrap_or_default()
    }
    fn pin(&self) -> [u8; 32] {
        cert_sha256(&self.dir.path().join("agent/tls.pem")).unwrap()
    }
}

fn sha256_hex(s: &str) -> String {
    use std::fmt::Write;
    let d = <sha2::Sha256 as sha2::Digest>::digest(s.as_bytes());
    d.iter().fold(String::new(), |mut o, b| {
        let _ = write!(o, "{b:02x}");
        o
    })
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Enrols (unless `tokens` is false) and starts an appliance whose every path is in a temporary
/// directory and whose tools are stand-ins, so the health gate can pass on any machine.
fn start(allow: &[&str], tokens: bool) -> Daemon {
    // One at a time: a script written here while another test forks a process could still be
    // open for writing in that fork when it is run ("text file busy").
    static SETUP: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _one = SETUP
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let w = |rel: &str, text: &str, mode: u32| {
        let p = d.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, text).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
        p
    };
    w(
        "board.toml",
        "profile = \"test\"\nmodel = \"Test Board\"\nbase_mac_ifname = \"lo\"\n",
        0o644,
    );
    w(
        "cg/cgroup.controllers",
        "cpuset cpu io memory pids\n",
        0o644,
    );
    for tool in ["lxc-start", "lxc-info", "lxc-stop"] {
        w(&format!("bin/{tool}"), "#!/bin/sh\nexit 0\n", 0o755);
    }
    // Stands in for zgenhostid at enrolment: writes four bytes where `-o` says.
    let genhostid = w(
        "bin/zgenhostid",
        "#!/bin/sh\nprintf 'abcd' > \"$2\"\n",
        0o755,
    );
    let port = free_port();
    let allow: Vec<String> = allow.iter().map(|a| format!("\"{a}\"")).collect();
    let p = |rel: &str| d.join(rel).display().to_string();
    let cfg = w(
        "agent/agent.toml",
        &format!(
            "role = \"appliance\"\nlisten = \"127.0.0.1:{port}\"\nallow = [{}]\n\
             cert = \"{}\"\nkey = \"{}\"\n[appliance]\n\
             inventory_hash = \"{}\"\naction_hash = \"{}\"\nstate_dir = \"{}\"\n\
             state_mount = \"/\"\nhealthy_file = \"{}\"\nboard_profile = \"{}\"\n\
             cgroup_root = \"{}\"\nlxc_bin_dir = \"{}\"\nbootctl = \"/nonexistent/bootctl\"\n\
             zpool = \"/nonexistent/zpool\"\nzfs = \"/nonexistent/zfs\"\n\
             modprobe = \"/bin/true\"\nzgenhostid = \"{}\"\n",
            allow.join(", "),
            p("agent/tls.pem"),
            p("agent/tls.key"),
            p("agent/tokens/inventory.sha256"),
            p("agent/tokens/action.sha256"),
            p("state/concord"),
            p("run/healthy"),
            p("board.toml"),
            p("cg"),
            p("bin"),
            genhostid.display(),
        ),
        0o600,
    );
    if tokens {
        let out = Command::new(BIN)
            .arg("--config")
            .arg(&cfg)
            .args([
                "init",
                "--inventory-hash",
                &sha256_hex("read"),
                "--action-hash",
                &sha256_hex("write"),
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).starts_with("fingerprint "));
    } else {
        // A certificate, so the daemon can start at all; no token hash is ever written.
        let made = rcgen::generate_simple_self_signed(vec!["t".to_string()]).unwrap();
        w("agent/tls.key", &made.key_pair.serialize_pem(), 0o600);
        w("agent/tls.pem", &made.cert.pem(), 0o644);
    }
    // The daemon logs to stdout, as journald expects of it.
    let log = std::fs::File::create(d.join("log")).unwrap();
    let child = Command::new(BIN)
        .arg("--config")
        .arg(&cfg)
        .arg("serve")
        .stdout(log.try_clone().unwrap())
        .stderr(log)
        .spawn()
        .unwrap();
    let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let t = Instant::now();
    while TcpStream::connect(addr).is_err() {
        assert!(
            t.elapsed() < Duration::from_secs(20),
            "the daemon did not start listening"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    Daemon { child, dir, addr }
}

/// Whether a connection from `source` is kept after accept. A refused one is closed before the
/// handshake, so a read ends at once; an admitted one is left waiting for a ClientHello.
fn admitted(addr: SocketAddr, source: &str) -> bool {
    let sock = socket_from(source, addr);
    sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut buf = [0u8; 1];
    match (&sock).read(&mut buf) {
        Ok(0) => false,
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => false,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            true
        }
        other => panic!("{other:?}"),
    }
}

/// Connects to `addr` from a chosen loopback address (all of 127/8 is local on Linux).
fn socket_from(source: &str, addr: SocketAddr) -> TcpStream {
    use std::os::fd::FromRawFd;
    // std has no bind-then-connect for a stream socket, so the three calls are made directly.
    // SAFETY: plain socket calls on a descriptor this function owns until it is wrapped.
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
        assert!(fd >= 0);
        let ip: std::net::Ipv4Addr = source.parse().unwrap();
        let sa = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0,
            sin_addr: libc::in_addr {
                s_addr: u32::from(ip).to_be(),
            },
            sin_zero: [0; 8],
        };
        let len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        assert_eq!(
            libc::bind(fd, (&sa as *const libc::sockaddr_in).cast(), len),
            0
        );
        let SocketAddr::V4(v4) = addr else {
            panic!("ipv4 only")
        };
        let to = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: v4.port().to_be(),
            sin_addr: libc::in_addr {
                s_addr: u32::from(*v4.ip()).to_be(),
            },
            sin_zero: [0; 8],
        };
        assert_eq!(
            libc::connect(fd, (&to as *const libc::sockaddr_in).cast(), len),
            0
        );
        TcpStream::from_raw_fd(fd)
    }
}

fn wait_for(file: &Path, secs: u64) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(secs) {
        if file.exists() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn an_empty_allow_list_lets_in_only_the_board_itself_and_the_gate_still_passes() {
    let d = start(&[], true);
    // Another address, even a local one, is not on the (empty) list.
    assert!(!admitted(d.addr, "127.0.0.2"));
    // The board itself (source and destination the same address) gets through: that is how
    // the health gate reaches the API, and here it is what lets the file be written.
    assert!(admitted(d.addr, "127.0.0.1"));
    assert_eq!(loopback_health(d.addr, d.pin()).await, Ok(()));
    assert!(
        wait_for(&d.healthy_file(), 20),
        "every check passes and no health file appeared:\n{}",
        d.log()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_listed_address_is_let_in_and_an_unlisted_one_is_not() {
    let d = start(&["127.0.0.2"], true);
    assert!(admitted(d.addr, "127.0.0.2"));
    assert!(!admitted(d.addr, "127.0.0.3"));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_board_without_token_hashes_serves_health_only_and_never_reports_healthy() {
    let d = start(&[], false);
    // The API is up: health answers over TLS with the board's certificate.
    assert_eq!(loopback_health(d.addr, d.pin()).await, Ok(()));
    // The gate has run by now (it runs before the first sleep), and "both token hashes load"
    // failed: no file, however long the trial waits.
    assert!(
        !wait_for(&d.healthy_file(), 4),
        "a board with no token reported a healthy boot:\n{}",
        d.log()
    );
    assert!(d.log().contains("check=config"), "{}", d.log());
}
