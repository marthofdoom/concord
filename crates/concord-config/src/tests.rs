use std::env::VarError;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use concord_core::{restore_delay, FENCE_DEADLINE};

use crate::*;

const EXAMPLE: &str = include_str!("../../../concord.example.toml");
/// Shaped like a PVE token secret, so that leaking it would be visible.
const SECRET: &str = "00000000-0000-4000-8000-000000000001";
const OTHER: &str = "00000000-0000-4000-8000-000000000002";

fn no_env(_: &str) -> Result<String, VarError> {
    Err(VarError::NotPresent)
}

fn err(text: &str) -> String {
    let e = Config::parse(text).unwrap_err();
    assert!(!format!("{e:?}").contains(SECRET), "{e:?}");
    e.to_string()
}

fn swap(from: &str, to: &str) -> String {
    assert!(EXAMPLE.contains(from), "{from}");
    EXAMPLE.replacen(from, to, 1)
}

/// Replaces text in the second host only.
fn swap_second(from: &str, to: &str) -> String {
    let (a, b) = EXAMPLE.rsplit_once("[[hosts]]").unwrap();
    assert!(b.contains(from), "{from}");
    format!("{a}[[hosts]]{}", b.replacen(from, to, 1))
}

#[cfg(unix)]
fn secrets_file(dir: &Path, mode: u32, text: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let p = dir.join("s.toml");
    let mut f = std::fs::File::create(&p).unwrap();
    f.write_all(text.as_bytes()).unwrap();
    f.set_permissions(std::fs::Permissions::from_mode(mode))
        .unwrap();
    p
}

fn cfg_with(path: &Path) -> Config {
    let mut c = Config::parse(EXAMPLE).unwrap();
    c.secrets_file = Some(path.to_path_buf());
    c
}

fn both() -> String {
    format!("pve1 = \"{SECRET}\"\npve2 = \"{OTHER}\"\n")
}

#[test]
fn example_round_trips() {
    let c = Config::parse(EXAMPLE).unwrap();
    assert_eq!(c.hosts.len(), 2);
    let text = toml::to_string(&c).unwrap();
    assert_eq!(Config::parse(&text).unwrap(), c);
    // With the optional fields set as well.
    let full = swap("# fence_deadline_secs = 60", "fence_deadline_secs = 90")
        .replace("# network_mb_per_sec", "network_mb_per_sec");
    let c = Config::parse(&full).unwrap();
    assert_eq!(c.fence_deadline(), Duration::from_secs(90));
    assert_eq!(Config::parse(&toml::to_string(&c).unwrap()).unwrap(), c);
}

#[test]
fn defaults() {
    let host = EXAMPLE.split("[[hosts]]").nth(1).unwrap();
    let c = Config::parse(&format!("[[hosts]]{host}")).unwrap();
    assert!(c.listen.ip().is_loopback());
    assert_eq!(c.listen.port(), 8010);
    assert_eq!(c.poll_interval(), Duration::from_secs(10));
    assert_eq!(c.fence_deadline(), FENCE_DEADLINE);
    assert_eq!(c.budget, Budget::default());
    assert_eq!(c.secrets_file, None);
}

#[test]
fn the_malformed_field_is_named() {
    let fp = "10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F";
    let long = format!("user1@pve!token-1={SECRET}");
    let user_url = format!("https://root:{SECRET}@192.0.2.12");
    for (text, field) in [
        (swap_second(fp, "00:11"), "hosts[1].fingerprint: "),
        (
            swap_second("fingerprint", "# "),
            "hosts[1].fingerprint: missing",
        ),
        (
            swap_second("user1@pve!token-1", "concord"),
            "hosts[1].token_id: ",
        ),
        (
            swap_second("user1@pve!token-1", &long),
            "hosts[1].token_id: ",
        ),
        (swap_second("https", "http"), "hosts[1].api_url: "),
        (swap_second(":8006", ":8006/x"), "hosts[1].api_url: "),
        (
            swap_second("https://192.0.2.12", &user_url),
            "hosts[1].api_url: ",
        ),
        (
            swap_second("\"https://192.0.2.12:8006\"", "5"),
            "hosts[1].api_url: wrong type",
        ),
        (
            swap_second("\"pve2\"", "\"pve1\""),
            "hosts[1].name: same name as hosts[0]",
        ),
        (swap_second("\"pve2\"", "\"PVE1\""), "hosts[1].name: shares"),
        (swap_second("\"pve2\"", "\"a b\""), "hosts[1].name: "),
        (
            swap_second("name =", "nmae ="),
            "hosts[1]: unknown field `nmae`",
        ),
        (
            swap("poll_interval_secs = 10", "poll_interval_secs = 0"),
            "poll_interval_secs: ",
        ),
        (
            swap("poll_interval_secs = 10", "poll_interval_secs = -1"),
            "poll_interval_secs: ",
        ),
        (
            swap(
                "poll_interval_secs = 10",
                &format!("poll_interval_secs = \"{SECRET}\""),
            ),
            "poll_interval_secs: wrong type",
        ),
        (
            swap("# fence_deadline_secs = 60", "fence_deadline_secs = 0"),
            "fence_deadline_secs: ",
        ),
        (swap("127.0.0.1:8010", "localhost"), "listen: "),
        (
            swap("io_weight = 10", "io_weight = 0"),
            "budget.io_weight: ",
        ),
        (
            swap("io_weight = 10", "io_weight = \"x\""),
            "budget.io_weight: wrong type",
        ),
        (
            swap("link_mbps = 1000", "link_mbps = 0"),
            "budget.link_mbps: ",
        ),
        (swap("link_mbps", "lnk"), "budget: unknown field `lnk`"),
        (
            swap("# fence_deadline_secs", "extra"),
            "configuration: unknown field `extra`",
        ),
        ("poll_interval_secs = 10".into(), "hosts: "),
        (
            format!("a = 1\ntoken = {SECRET}"),
            "configuration: syntax error on line 2",
        ),
    ] {
        let e = err(&text);
        assert!(e.starts_with(field), "wanted {field}, got {e}");
    }
}

#[test]
fn an_implausible_unknown_key_is_not_repeated() {
    for key in [
        format!("user1@pve!token-1={SECRET}"),
        SECRET.to_string(),
        format!("a`, expected {SECRET}"),
        "a".repeat(40),
    ] {
        for text in [
            format!("\"{key}\" = 'x'\n{EXAMPLE}"),
            swap("[budget]", &format!("[budget]\n\"{key}\" = 1")),
            swap_second("name =", &format!("\"{key}\" = 1\nname =")),
            swap("[budget]", &format!("[\"{key}\"]\nx = 1\n[budget]")),
        ] {
            let e = err(&text);
            assert!(e.contains("name withheld") && !e.contains(&key), "{e}");
        }
    }
}

#[cfg(unix)]
#[test]
fn only_this_user_or_root_may_own_the_secrets_file() {
    use crate::private::trusted_owner;
    assert!(trusted_owner(1000, 1000) && trusted_owner(0, 1000) && trusted_owner(0, 0));
    assert!(!trusted_owner(1001, 1000) && !trusted_owner(1000, 0));
}

#[test]
fn colliding_override_variables_are_refused() {
    let text = swap("\"pve1\"", "\"pve-a\"").replace("\"pve2\"", "\"pve.a\"");
    assert!(err(&text).contains("CONCORD_TOKEN_PVE_A"));
}

#[test]
fn fence_override_keeps_the_restore_margin() {
    let c = Config::parse(&swap(
        "# fence_deadline_secs = 60",
        "fence_deadline_secs = 3600",
    ))
    .unwrap();
    assert!(restore_delay(c.fence_deadline()) > c.fence_deadline());
}

#[test]
fn network_cap() {
    let cap = |link_mbps| {
        Budget {
            link_mbps,
            ..Budget::default()
        }
        .network_cap_mb_per_sec()
    };
    assert_eq!((cap(100), cap(1000), cap(10_000)), (30, 50, 300));
    let caps: Vec<u64> = (1..100).map(|n| cap(n * 500)).collect();
    assert!(caps.windows(2).all(|w| w[0] <= w[1]), "{caps:?}");
    let b = Budget {
        network_mb_per_sec: Some(5),
        ..Budget::default()
    };
    assert_eq!(b.network_cap_mb_per_sec(), 5);
}

#[test]
fn a_relative_secrets_file_is_beside_the_config() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path().join("concord.toml");
    std::fs::write(&p, EXAMPLE).unwrap();
    let c = Config::load(&p).unwrap();
    assert_eq!(
        c.secrets_file,
        Some(dir.path().join("concord-secrets.toml"))
    );
}

#[cfg(unix)]
#[test]
fn any_group_or_other_permission_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    for bit in [0o040, 0o020, 0o010, 0o004, 0o002, 0o001] {
        let p = secrets_file(dir.path(), 0o600 | bit, &both());
        let e = Secrets::load_with(&cfg_with(&p), &no_env).unwrap_err();
        assert!(matches!(e, ConfigError::SecretsFile { .. }), "{e}");
        assert!(e.to_string().contains("mode 06"), "{e}");
    }
    for mode in [0o600, 0o400] {
        let p = dir.path().join("s.toml");
        std::fs::remove_file(&p).unwrap();
        let p = secrets_file(p.parent().unwrap(), mode, &both());
        Secrets::load_with(&cfg_with(&p), &no_env).unwrap();
    }
}

#[cfg(unix)]
#[test]
fn only_a_regular_file_is_accepted() {
    use std::os::unix::ffi::OsStrExt;
    let dir = tempfile::tempdir().unwrap();
    let fifo = dir.path().join("fifo");
    let c = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c` is a valid NUL-terminated path for the length of the call.
    assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
    for p in [fifo.as_path(), dir.path(), Path::new("/dev/null")] {
        let e = Secrets::load_with(&cfg_with(p), &no_env).unwrap_err();
        assert!(e.to_string().contains("not a regular file"), "{e}");
    }
}

#[cfg(unix)]
#[test]
fn nothing_prints_a_secret() {
    let dir = tempfile::tempdir().unwrap();
    let p = secrets_file(dir.path(), 0o600, &both());
    let c = cfg_with(&p);
    let s = Secrets::load_with(&c, &no_env).unwrap();
    let clients = c.build_clients(&s, Duration::from_secs(5)).unwrap();
    assert_eq!(clients[0].0, "pve1");
    assert_eq!(clients[1].0, "pve2");
    for out in [
        format!("{s:?} {:?} {}", s.get("pve1"), s.get("pve1").unwrap()),
        format!("{c:?}"),
        toml::to_string(&c).unwrap(),
    ] {
        assert!(!out.contains(SECRET), "{out}");
    }
    assert!(format!("{s:?}").contains("pve1"));
}

#[cfg(unix)]
#[test]
fn secrets_file_errors_quote_nothing() {
    let dir = tempfile::tempdir().unwrap();
    for text in [
        format!("pve1 = {SECRET}\n"),
        format!("pve1 = \"{SECRET}\n"),
        format!("pve1 = [\"{SECRET}\"]\n"),
        format!("pve1 = \"{SECRET}\"\npve1 = \"{SECRET}\"\n"),
        format!("\"{SECRET}\"\n"),
        format!("[pve1]\n\"{SECRET}\" = 1\n"),
        format!("\"{SECRET}\" = 1\n"),
    ] {
        let p = secrets_file(dir.path(), 0o600, &text);
        let e = Secrets::load_with(&cfg_with(&p), &no_env).unwrap_err();
        let shown = format!("{e} {e:?} {e:#?}");
        assert!(matches!(e, ConfigError::SecretsFile { .. }), "{e}");
        assert!(!shown.contains(&SECRET[..13]), "{shown}");
    }
    // A well-formed file whose secret the client refuses.
    let bad = format!("{SECRET}x");
    let p = secrets_file(
        dir.path(),
        0o600,
        &format!("pve1 = \"{bad}\"\npve2 = \"{OTHER}\""),
    );
    let c = cfg_with(&p);
    let s = Secrets::load_with(&c, &no_env).unwrap();
    let e = c.build_clients(&s, Duration::from_secs(5)).err().unwrap();
    let shown = format!("{e} {e:?}");
    assert!(shown.contains("pve1") && !shown.contains(SECRET), "{shown}");
}

#[cfg(unix)]
#[test]
fn a_missing_secret_names_the_host() {
    let dir = tempfile::tempdir().unwrap();
    let p = secrets_file(dir.path(), 0o600, &format!("pve1 = \"{SECRET}\""));
    let e = Secrets::load_with(&cfg_with(&p), &no_env).unwrap_err();
    assert!(e.to_string().contains("\"pve2\""), "{e}");
    assert!(e.to_string().contains("CONCORD_TOKEN_PVE2"), "{e}");
}

#[cfg(unix)]
#[test]
fn the_environment_overrides() {
    use std::os::unix::ffi::OsStringExt;
    let dir = tempfile::tempdir().unwrap();
    let p = secrets_file(dir.path(), 0o600, &both());
    // Config points nowhere; the variable points at the file. The host override
    // is malformed so that building a client shows which value was used.
    let c = cfg_with(Path::new("/nonexistent"));
    let file_var = p.to_str().unwrap().to_string();
    let env = |k: &str| match k {
        SECRETS_FILE_ENV => Ok(file_var.clone()),
        "CONCORD_TOKEN_PVE2" => Ok("not-a-uuid".into()),
        _ => Err(VarError::NotPresent),
    };
    let s = Secrets::load_with(&c, &env).unwrap();
    let e = c.build_clients(&s, Duration::from_secs(5)).err().unwrap();
    assert!(matches!(e, ConfigError::Client { host, .. } if host == "pve2"));

    let mut c = c;
    c.secrets_file = None;
    Secrets::load_with(&c, &|k| match k {
        SECRETS_FILE_ENV => Err(VarError::NotPresent),
        _ => Ok(SECRET.into()),
    })
    .unwrap();

    let mut bytes = SECRET.as_bytes().to_vec();
    bytes.push(0xff);
    let e = Secrets::load_with(&c, &|k| match k {
        "CONCORD_TOKEN_PVE1" => Err(VarError::NotUnicode(std::ffi::OsString::from_vec(
            bytes.clone(),
        ))),
        _ => Err(VarError::NotPresent),
    })
    .unwrap_err();
    assert!(!format!("{e} {e:?}").contains(SECRET), "{e:?}");
    assert!(e.to_string().starts_with("CONCORD_TOKEN_PVE1"), "{e}");
}

#[test]
fn access_settings_default_and_resolve_beside_the_config() {
    let base = include_str!("../../../concord.example.toml");
    let cfg = Config::parse(base).unwrap();
    assert_eq!(cfg.users_path(), Path::new("/var/lib/concord/users.toml"));
    for only in ["tls_cert = \"c\"\n", "tls_key = \"k\"\n"] {
        assert!(Config::parse(&format!("{only}{base}")).is_err());
    }
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("c.toml");
    let text = format!("tls_cert = \"c\"\ntls_key = \"k\"\nstate_dir = \"s\"\n{base}");
    std::fs::write(&f, text).unwrap();
    let cfg = Config::load(&f).unwrap();
    assert_eq!(cfg.tls_key, Some(dir.path().join("k")));
    assert_eq!(cfg.users_path(), dir.path().join("s/users.toml"));
}

#[cfg(unix)]
#[test]
fn root_does_not_write_where_others_decide_what_a_path_means() {
    use crate::private::unsafe_dir;
    use std::os::unix::fs::{symlink, PermissionsExt};
    // As root in CI the directory is root's, and shared is what makes it unsafe.
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o1777)).unwrap();
    let why = unsafe_dir(d.path()).unwrap();
    assert!(why.contains("su -s"), "{why}");
    // Reached from below, and through a link, it is the same directory.
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o777)).unwrap();
    std::fs::create_dir(d.path().join("sub")).unwrap();
    assert!(unsafe_dir(&d.path().join("sub")).is_some());
    let d2 = tempfile::tempdir().unwrap();
    symlink(d.path(), d2.path().join("link")).unwrap();
    assert!(unsafe_dir(&d2.path().join("link")).is_some());
    assert!(unsafe_dir(&d.path().join("absent")).is_some());
    assert_eq!(unsafe_dir(Path::new("/")), None);
}

const UPDATES: &str = "\n[hosts.updates]\ntoken_id = \"user2@pve!token-2\"\npool = \"pool1\"\nscratch_vmid_first = 9180\nscratch_vmid_last = 9189\ntemplate_storage = \"local\"\nbackup_storage = \"bk1\"\nplatform = \"linux/amd64\"\nagent_url = \"https://192.0.2.11:8017\"\nagent_fingerprint = \"10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F\"\n";

/// The example with updates on its second host.
fn with_updates(updates: &str) -> String {
    let (a, b) = EXAMPLE.split_once("# Backup and sync traffic").unwrap();
    format!("{a}{updates}\n# Backup and sync traffic{b}")
}

#[test]
fn updates_are_per_host_and_checked() {
    let c = Config::parse(&with_updates(UPDATES)).unwrap();
    assert!(c.hosts[0].updates.is_none());
    let u = c.hosts[1].updates.as_ref().unwrap();
    assert_eq!(
        (
            u.pool.as_str(),
            u.scratch_vmid_first,
            u.backup_storage.as_str()
        ),
        ("pool1", 9180, "bk1")
    );
    assert_eq!(
        u.agent_url.as_ref().unwrap().as_str(),
        "https://192.0.2.11:8017/"
    );
    assert_eq!(c.oci_check_interval_secs, 6 * 3600);
    for (from, to, field) in [
        (
            "platform = \"linux/amd64\"",
            "platform = \"linux/s390x\"",
            "hosts[1].updates.platform",
        ),
        (
            "scratch_vmid_last = 9189",
            "scratch_vmid_last = 9999",
            "hosts[1].updates.scratch_vmid_first",
        ),
        (
            "pool = \"pool1\"",
            "pool = \"a b\"",
            "hosts[1].updates.pool",
        ),
        (
            "agent_url = \"https://192.0.2.11:8017\"\n",
            "",
            "hosts[1].updates.agent_url",
        ),
        (
            "https://192.0.2.11:8017",
            "http://192.0.2.11:8017",
            "hosts[1].updates.agent_url",
        ),
        (
            "backup_storage = \"bk1\"\n",
            "",
            "hosts[1].updates.backup_storage: missing",
        ),
        (
            "token_id = \"user2@pve!token-2\"",
            "token_id = \"x\"",
            "hosts[1].updates.token_id",
        ),
        (
            "pool = \"pool1\"",
            "secret = \"x\"",
            "hosts[1].updates: unknown field `secret`",
        ),
    ] {
        let e = err(&with_updates(&UPDATES.replace(from, to)));
        assert!(e.starts_with(field), "{from}: {e}");
    }
    let e = err(&format!("oci_check_interval_secs = 10\n{EXAMPLE}"));
    assert!(e.starts_with("oci_check_interval_secs"), "{e}");
}

#[cfg(unix)]
#[test]
fn update_and_agent_secrets_are_optional_keyed_and_overridable() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Config::parse(&with_updates(UPDATES)).unwrap();
    // Without them updates are off on that host; the rest still loads.
    let p = secrets_file(dir.path(), 0o600, &both());
    c.secrets_file = Some(p);
    let s = Secrets::load_with(&c, &no_env).unwrap();
    assert!(s.update("pve2").is_none() && s.agent("pve2").is_none());
    let p = secrets_file(
        dir.path(),
        0o600,
        &format!("{}\"pve2/update\" = \"{SECRET}\"\n\"pve2/agent\" = \"{OTHER}\"\n\"pve1/update\" = \"x\"\n", both()),
    );
    c.secrets_file = Some(p);
    let s = Secrets::load_with(&c, &no_env).unwrap();
    assert!(s.update("pve2").is_some());
    assert_eq!(s.agent("pve2").unwrap().expose(), OTHER);
    // pve1 has no updates configured, so its update secret is not kept.
    assert!(s.update("pve1").is_none());
    let shown = format!("{s:?} {:?}", s.agent("pve2"));
    assert!(!shown.contains(SECRET) && !shown.contains(OTHER), "{shown}");
    let s = Secrets::load_with(&c, &|k| match k {
        "CONCORD_AGENT_TOKEN_PVE2" => Ok("from-env".into()),
        _ => Err(VarError::NotPresent),
    })
    .unwrap();
    assert_eq!(s.agent("pve2").unwrap().expose(), "from-env");
    assert_eq!(update_env_var("pve-2"), "CONCORD_UPDATE_TOKEN_PVE_2");
    assert_eq!(agent_env_var("pve-2"), "CONCORD_AGENT_TOKEN_PVE_2");
}

#[test]
fn the_sampler_interval_defaults_and_is_bounded() {
    let c = Config::parse(EXAMPLE).unwrap();
    assert_eq!(c.sampler_interval_secs, 15);
    let c = Config::parse(&format!("sampler_interval_secs = 30\n{EXAMPLE}")).unwrap();
    assert_eq!(c.sampler_interval_secs, 30);
    for bad in [0, 4, 61, 301] {
        let e = err(&format!("sampler_interval_secs = {bad}\n{EXAMPLE}"));
        assert!(e.starts_with("sampler_interval_secs"), "{bad}: {e}");
    }
}

#[test]
fn the_samples_budget_and_floor_default_and_are_bounded() {
    let c = Config::parse(EXAMPLE).unwrap();
    assert_eq!((c.samples_max_mb, c.samples_min_free_mb), (128, 100));
    let c = Config::parse(&format!(
        "samples_max_mb = 64\nsamples_min_free_mb = 500\n{EXAMPLE}"
    ))
    .unwrap();
    assert_eq!((c.samples_max_mb, c.samples_min_free_mb), (64, 500));
    for (key, bad) in [
        ("samples_max_mb", 0),
        ("samples_max_mb", 15),
        ("samples_max_mb", 8193),
        ("samples_min_free_mb", 0),
        ("samples_min_free_mb", 15),
        ("samples_min_free_mb", 102_401),
    ] {
        let e = err(&format!("{key} = {bad}\n{EXAMPLE}"));
        assert!(e.starts_with(key), "{key} {bad}: {e}");
    }
}

const MIGRATE: &str = "\n[hosts.migrate]\ntoken_id = \"user3@pve!token-3\"\n";

#[test]
fn migrate_tokens_are_per_host_checked_and_optional() {
    let c = Config::parse(&with_updates(MIGRATE)).unwrap();
    assert!(c.hosts[0].migrate.is_none());
    assert_eq!(
        c.hosts[1].migrate.as_ref().unwrap().token_id,
        "user3@pve!token-3"
    );
    let e = err(&with_updates("\n[hosts.migrate]\n"));
    assert!(e.contains("hosts[1].migrate.token_id: missing"), "{e}");
    let e = err(&with_updates("\n[hosts.migrate]\ntoken_id = \"nope\"\n"));
    assert!(e.contains("hosts[1].migrate.token_id"), "{e}");
    let e = err(&with_updates(
        "\n[hosts.migrate]\ntoken_id = \"user3@pve!token-3\"\nsecret = \"x\"\n",
    ));
    assert!(e.contains("unknown field"), "{e}");
}

#[cfg(unix)]
#[test]
fn migrate_secrets_are_keyed_overridable_and_never_shown() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Config::parse(&with_updates(MIGRATE)).unwrap();
    c.secrets_file = Some(secrets_file(dir.path(), 0o600, &both()));
    let s = Secrets::load_with(&c, &no_env).unwrap();
    assert!(
        s.migrate("pve2").is_none(),
        "optional: the preflight says it is missing"
    );
    c.secrets_file = Some(secrets_file(
        dir.path(),
        0o600,
        &format!(
            "{}\"pve2/migrate\" = \"{SECRET}\"\n\"pve1/migrate\" = \"x\"\n",
            both()
        ),
    ));
    let s = Secrets::load_with(&c, &no_env).unwrap();
    assert!(s.migrate("pve2").is_some());
    // pve1 has no [hosts.migrate], so its secret is not kept.
    assert!(s.migrate("pve1").is_none());
    assert!(!format!("{s:?}").contains(SECRET));
    let s = Secrets::load_with(&c, &|k| match k {
        "CONCORD_MIGRATE_TOKEN_PVE2" => Ok("from-env".into()),
        _ => Err(VarError::NotPresent),
    })
    .unwrap();
    assert!(s.migrate("pve2").is_some());
    assert_eq!(migrate_env_var("pve-2"), "CONCORD_MIGRATE_TOKEN_PVE_2");
}

// ---- appliances ----

const FP: &str = "10:11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F";

fn with_appliance(extra: &str) -> String {
    format!(
        "{EXAMPLE}\n[[hosts]]\nname = \"sg1100\"\nkind = \"appliance\"\napi_url = \"https://192.0.2.25:8017\"\nfingerprint = \"{FP}\"\n{extra}"
    )
}

#[test]
fn the_example_appliance_block_is_valid_when_uncommented() {
    // The documented block, so a change to it cannot leave the example wrong.
    let block: Vec<&str> = EXAMPLE
        .lines()
        .skip_while(|l| *l != "# name = \"sg1100\"")
        .take_while(|l| l.starts_with("# "))
        .map(|l| &l[2..])
        .collect();
    assert_eq!(block.len(), 4, "{block:?}");
    let c = Config::parse(&format!("{EXAMPLE}\n[[hosts]]\n{}\n", block.join("\n"))).unwrap();
    let h = c.hosts.last().unwrap();
    assert_eq!(h.kind, concord_core::HostKind::Appliance);
    assert_eq!(h.token_id, None);
    assert!(c.hosts[..2]
        .iter()
        .all(|h| h.kind == concord_core::HostKind::Pve && h.token_id.is_some()));
}

#[test]
fn an_appliance_host_parses_round_trips_and_a_pve_host_is_unchanged() {
    let c = Config::parse(&with_appliance("")).unwrap();
    assert_eq!(c.hosts.len(), 3);
    let a = &c.hosts[2];
    assert_eq!(
        (a.kind, a.token_id.as_deref()),
        (concord_core::HostKind::Appliance, None)
    );
    assert!(a.updates.is_none() && a.migrate.is_none());
    assert_eq!(Config::parse(&toml::to_string(&c).unwrap()).unwrap(), c);
    // `kind` is "pve" when absent or spelled, and a PVE host still needs its token id.
    let spelled = swap("name = \"pve1\"\n", "name = \"pve1\"\nkind = \"pve\"\n");
    assert_eq!(
        Config::parse(&spelled).unwrap(),
        Config::parse(EXAMPLE).unwrap()
    );
    assert!(err(&swap("token_id = \"user1@pve!token-1\"\n", "")).contains("hosts[0].token_id"));
    // A PVE host's serialised form has no `kind`, so it reads as an older Concord's.
    assert!(!toml::to_string(&Config::parse(EXAMPLE).unwrap())
        .unwrap()
        .contains("kind"));
}

#[test]
fn what_an_appliance_does_not_take_is_refused_by_name() {
    for (extra, field) in [
        ("token_id = \"user1@pve!token-1\"\n", "hosts[2].token_id"),
        (
            "[hosts.updates]\ntoken_id = \"user2@pve!token-2\"\npool = \"p\"\nscratch_vmid_first = 99990\nscratch_vmid_last = 99999\ntemplate_storage = \"local\"\nbackup_storage = \"b\"\nplatform = \"linux/arm64\"\n",
            "hosts[2].updates",
        ),
        ("[hosts.migrate]\ntoken_id = \"user3@pve!token-3\"\n", "hosts[2].migrate"),
    ] {
        let e = err(&with_appliance(extra));
        assert!(e.starts_with(field), "{e}");
    }
}

#[test]
fn an_unknown_kind_is_refused_without_being_repeated() {
    let text = swap(
        "name = \"pve1\"\n",
        &format!("name = \"pve1\"\nkind = \"{SECRET}\"\n"),
    );
    let e = err(&text);
    assert!(e.starts_with("hosts[0].kind") && !e.contains(SECRET), "{e}");
    assert!(err(&swap("name = \"pve1\"\n", "name = \"pve1\"\nkind = 3\n")).contains("kind"));
}

#[test]
fn appliance_secrets_are_keyed_overridable_optional_and_never_shown() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Config::parse(&with_appliance("")).unwrap();
    let base = format!("{}sg1100 = \"{SECRET}\"\n", both());
    // No action token: the appliance is read-only, and the rest loads.
    c.secrets_file = Some(secrets_file(dir.path(), 0o600, &base));
    let s = Secrets::load_with(&c, &no_env).unwrap();
    assert!(s.get("sg1100").is_some() && s.action("sg1100").is_none());
    // The action token is its own key; a PVE host's is not kept.
    c.secrets_file = Some(secrets_file(
        dir.path(),
        0o600,
        &format!("{base}\"sg1100/action\" = \"{OTHER}\"\n\"pve1/action\" = \"x\"\n"),
    ));
    let s = Secrets::load_with(&c, &no_env).unwrap();
    assert!(s.action("sg1100").is_some() && s.action("pve1").is_none());
    let shown = format!("{s:?}");
    assert!(!shown.contains(SECRET) && !shown.contains(OTHER), "{shown}");
    // The environment wins, for both.
    let s = Secrets::load_with(&c, &|k| match k {
        "CONCORD_TOKEN_SG1100" => Ok("inv-env".into()),
        "CONCORD_ACTION_TOKEN_SG1100" => Ok("act-env".into()),
        _ => Err(VarError::NotPresent),
    })
    .unwrap();
    assert_eq!(
        s.action("sg1100").map(|a| format!("{a:?}")),
        Some("<redacted>".into())
    );
    assert_eq!(action_env_var("sg-1100"), "CONCORD_ACTION_TOKEN_SG_1100");
    // An action variable that is set and empty is an error, not "no action token".
    let e = Secrets::load_with(&c, &|k| match k {
        "CONCORD_ACTION_TOKEN_SG1100" => Ok(String::new()),
        _ => Err(VarError::NotPresent),
    })
    .unwrap_err();
    assert!(e.to_string().contains("set but empty"), "{e}");
}

#[test]
fn an_appliance_with_no_inventory_secret_is_closed() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Config::parse(&with_appliance("")).unwrap();
    // Only its action token: that is not a way to read it.
    c.secrets_file = Some(secrets_file(
        dir.path(),
        0o600,
        &format!("{}\"sg1100/action\" = \"{OTHER}\"\n", both()),
    ));
    let e = Secrets::load_with(&c, &no_env).unwrap_err();
    assert!(
        matches!(e, ConfigError::MissingSecret { ref host, .. } if host == "sg1100"),
        "{e}"
    );
    assert!(!e.to_string().contains(OTHER));
    // A secrets file others can read is refused as for any host.
    c.secrets_file = Some(secrets_file(
        dir.path(),
        0o644,
        &format!("{}sg1100 = \"{SECRET}\"\n", both()),
    ));
    let e = Secrets::load_with(&c, &no_env).unwrap_err();
    assert!(matches!(e, ConfigError::SecretsFile { .. }), "{e}");
    assert!(!e.to_string().contains(SECRET));
}

#[test]
fn build_clients_makes_an_appliance_client_and_names_the_host_that_fails() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = Config::parse(&with_appliance("")).unwrap();
    let write = |extra: &str| secrets_file(dir.path(), 0o600, &format!("{}{extra}", both()));
    c.secrets_file = Some(write(&format!(
        "sg1100 = \"{SECRET}\"\n\"sg1100/action\" = \"{OTHER}\"\n"
    )));
    let secrets = Secrets::load_with(&c, &no_env).unwrap();
    let clients = c.build_clients(&secrets, Duration::from_secs(1)).unwrap();
    assert_eq!(
        clients.iter().map(|(n, _)| n.as_str()).collect::<Vec<_>>(),
        ["pve1", "pve2", "sg1100"]
    );
    // One value for both roles is refused, naming the host and not the value.
    c.secrets_file = Some(write(&format!(
        "sg1100 = \"{SECRET}\"\n\"sg1100/action\" = \"{SECRET}\"\n"
    )));
    let secrets = Secrets::load_with(&c, &no_env).unwrap();
    let e = c
        .build_clients(&secrets, Duration::from_secs(1))
        .err()
        .unwrap();
    assert!(
        e.to_string().contains("sg1100") && !e.to_string().contains(SECRET),
        "{e}"
    );
}

#[test]
fn root_login_is_never_offered_to_an_appliance() {
    let c = Config::parse(&with_appliance("")).unwrap();
    let names: Vec<String> = c
        .build_root_logins(Duration::from_secs(1))
        .unwrap()
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert_eq!(names, ["pve1", "pve2"]);
}
