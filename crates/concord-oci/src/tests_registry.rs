use std::path::Path;

use async_trait::async_trait;
use concord_pve::{Method, MockPve, PveError};
use serde_json::json;

use crate::*;

fn fixtures() -> FixtureSet {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/registry");
    FixtureSet::load(&dir).expect("fixtures load")
}

fn client() -> RegistryClient {
    RegistryClient::new(Box::new(ReplayFetch(fixtures())))
}

fn r(s: &str) -> ImageRef {
    s.parse().expect("reference")
}

#[test]
fn references_normalise() {
    for (input, shown) in [
        ("nginx", "docker.io/library/nginx:latest"),
        ("nginx:1.27", "docker.io/library/nginx:1.27"),
        ("library/nginx", "docker.io/library/nginx:latest"),
        (
            "docker.io/library/nginx:stable",
            "docker.io/library/nginx:stable",
        ),
        (
            "index.docker.io/linuxserver/plex",
            "docker.io/linuxserver/plex:latest",
        ),
        (
            "ghcr.io/home-assistant/home-assistant:2025.1",
            "ghcr.io/home-assistant/home-assistant:2025.1",
        ),
        (
            "quay.io/prometheus/node-exporter",
            "quay.io/prometheus/node-exporter:latest",
        ),
        ("localhost:5000/team/app:dev", "localhost:5000/team/app:dev"),
        (
            "registry.example.com:8443/a/b/c:v1_2",
            "registry.example.com:8443/a/b/c:v1_2",
        ),
        ("MyReg.Example.com/app", "myreg.example.com/app:latest"),
    ] {
        assert_eq!(r(input).to_string(), shown, "{input}");
    }
    let d = format!("sha256:{}", "ab".repeat(32));
    let with = r(&format!("alpine:3.20@{d}"));
    assert_eq!(with.tag.as_deref(), Some("3.20"));
    assert_eq!(
        with.to_string(),
        format!("docker.io/library/alpine:3.20@{d}")
    );
    let only = r(&format!("alpine@{d}"));
    assert_eq!(only.tag, None);
    assert_eq!(only.pve_reference(), None);
}

#[test]
fn bad_references_are_refused() {
    let short = "sha256:abcd";
    let upper = format!("sha256:{}", "AB".repeat(32));
    for bad in [
        "",
        "Nginx",
        "nginx:",
        "nginx::1",
        "a b",
        "nginx@md5:00",
        "-x/y",
        "nginx/../etc",
        "docker.io//nginx",
        "nginx:tag/with/slash",
        "x@sha256:",
        "ghcr.io:99999999/a",
        "nginx\n",
        "a/b/C",
    ] {
        assert!(bad.parse::<ImageRef>().is_err(), "{bad:?}");
    }
    assert!(format!("nginx@{short}").parse::<ImageRef>().is_err());
    assert!(format!("nginx@{upper}").parse::<ImageRef>().is_err());
}

#[test]
fn platforms_parse() {
    assert_eq!(
        "linux/arm64/v8".parse::<Platform>().unwrap().to_string(),
        "linux/arm64/v8"
    );
    assert!("linux".parse::<Platform>().is_err());
    assert!("linux/amd64/v1/x".parse::<Platform>().is_err());
}

#[tokio::test]
async fn tags_resolve_to_verified_digests() {
    let c = client();
    let a = c
        .resolve(&r("nginx:latest"), &Platform::linux_amd64())
        .await
        .unwrap();
    let b = c
        .resolve(&r("nginx:stable"), &Platform::linux_amd64())
        .await
        .unwrap();
    assert!(a.index_digest.is_some() && b.index_digest.is_some());
    assert_ne!(a.platform_digest, a.index_digest.clone().unwrap());
    assert_ne!(a.platform_digest, b.platform_digest);
    assert!(a.config.entrypoint.is_some());
    assert!(a
        .config
        .env
        .as_ref()
        .is_some_and(|e| e.iter().any(|v| v.starts_with("NGINX_VERSION="))));
    assert_eq!(a.platform.to_string(), "linux/amd64");
}

#[tokio::test]
async fn arm64_resolves_to_another_build() {
    let c = client();
    let amd = c
        .resolve(&r("alpine"), &Platform::linux_amd64())
        .await
        .unwrap();
    let arm = c
        .resolve(&r("alpine"), &"linux/arm64/v8".parse().unwrap())
        .await
        .unwrap();
    assert_eq!(amd.index_digest, arm.index_digest);
    assert_ne!(amd.platform_digest, arm.platform_digest);
    assert_eq!(arm.platform.architecture, "arm64");
}

#[tokio::test]
async fn single_platform_manifest_by_digest() {
    let c = client();
    let amd = c
        .resolve(&r("alpine"), &Platform::linux_amd64())
        .await
        .unwrap();
    let mut by = r("alpine");
    by.tag = None;
    by.digest = Some(amd.platform_digest.clone());
    let one = c.resolve(&by, &Platform::linux_amd64()).await.unwrap();
    assert_eq!(one.index_digest, None);
    assert_eq!(one.platform_digest, amd.platform_digest);
    assert_eq!(one.config_digest, amd.config_digest);
}

#[tokio::test]
async fn unknown_platform_is_refused() {
    let err = client()
        .resolve(&r("alpine"), &"windows/amd64".parse().unwrap())
        .await
        .unwrap_err();
    assert!(matches!(err, OciError::NoPlatform(_)), "{err}");
}

/// Flips one byte of every body that is not a token: whatever is fetched must
/// then fail its digest check.
struct Tamper(ReplayFetch, fn(&str) -> bool);

#[async_trait]
impl HttpFetch for Tamper {
    async fn get(
        &self,
        url: &str,
        h: &[(&str, &str)],
        max: usize,
    ) -> Result<HttpResponse, OciError> {
        let mut resp = self.0.get(url, h, max).await?;
        if self.1(url) {
            if let Some(b) = resp.body.last_mut() {
                *b ^= 1;
            }
            // The registry's own header must not be what rescues it.
            resp.headers.retain(|(k, _)| k != "docker-content-digest");
        }
        Ok(resp)
    }
}

#[tokio::test]
async fn tampered_bodies_are_refused() {
    for what in ["config", "platform", "pinned"] {
        let sel: fn(&str) -> bool = match what {
            "config" => |u| u.contains("/blobs/"),
            _ => |u| u.contains("/manifests/sha256:"),
        };
        let c = RegistryClient::new(Box::new(Tamper(ReplayFetch(fixtures()), sel)));
        let err = c
            .resolve(&r("alpine"), &Platform::linux_amd64())
            .await
            .unwrap_err();
        assert!(
            matches!(err, OciError::DigestMismatch { .. }),
            "{what}: {err}"
        );
    }
}

#[tokio::test]
async fn wrong_pinned_digest_is_refused() {
    let c = client();
    let amd = c
        .resolve(&r("alpine"), &Platform::linux_amd64())
        .await
        .unwrap();
    // Ask for the platform manifest while naming the index digest.
    let mut by = r("alpine");
    by.tag = None;
    by.digest = amd.index_digest.clone();
    // The fixture for that exact URL exists; make the bytes differ from it.
    let mut wrong = by.clone();
    wrong.digest = Some(amd.platform_digest.clone());
    let err = RegistryClient::new(Box::new(Tamper(ReplayFetch(fixtures()), |u| {
        u.contains("/manifests/sha256:")
    })))
    .resolve(&wrong, &Platform::linux_amd64())
    .await
    .unwrap_err();
    assert!(matches!(err, OciError::DigestMismatch { .. }));
}

#[tokio::test]
async fn size_limits_apply() {
    struct Small(ReplayFetch);
    #[async_trait]
    impl HttpFetch for Small {
        async fn get(
            &self,
            u: &str,
            h: &[(&str, &str)],
            _max: usize,
        ) -> Result<HttpResponse, OciError> {
            self.0.get(u, h, 16).await
        }
    }
    let c = RegistryClient::new(Box::new(Small(ReplayFetch(fixtures()))));
    let err = c
        .resolve(&r("alpine"), &Platform::linux_amd64())
        .await
        .unwrap_err();
    assert!(matches!(err, OciError::TooLarge { .. }), "{err}");
}

#[test]
fn the_fixtures_hold_no_token() {
    let f = fixtures();
    for (name, body) in &f.bodies {
        let text = String::from_utf8_lossy(body);
        if text.contains("\"token\"") {
            assert!(text.contains(PLACEHOLDER_TOKEN), "{name}");
            assert!(!text.contains("eyJ"), "{name}");
        }
    }
    assert!(f.exchanges.iter().all(|e| !e.url.contains("eyJ")));
}

// ---- records ----

async fn sample() -> Resolved {
    client()
        .resolve(&r("alpine"), &Platform::linux_amd64())
        .await
        .unwrap()
}

#[tokio::test]
async fn records_round_trip_and_compare() {
    let res = sample().await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("images.json");
    let mut store = RecordStore::open(&path).unwrap();
    assert_eq!(
        update_available(store.get("n1", 100), &res),
        UpdateStatus::NotAdopted
    );

    let rec = DeployedImage::from_resolved(&res, "local:vztmpl/x.tar", 1_700_000_000);
    store.put("n1", 100, rec.clone()).unwrap();
    let again = RecordStore::open(&path).unwrap();
    assert_eq!(again.get("n1", 100), Some(&rec));
    assert_eq!(again.get("n1", 101), None);
    assert_eq!(
        update_available(again.get("n1", 100), &res),
        UpdateStatus::UpToDate
    );

    let mut older = rec.clone();
    older.platform_digest = Digest::of(b"older");
    assert_eq!(
        update_available(Some(&older), &res),
        UpdateStatus::Available {
            from: older.platform_digest.clone(),
            to: res.platform_digest.clone()
        }
    );
    let mut other = rec;
    other.reference = "docker.io/library/busybox:latest".into();
    assert_eq!(
        update_available(Some(&other), &res),
        UpdateStatus::DifferentReference
    );
    // No leftovers beside the file.
    // The file and its lock file.
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
}

#[test]
fn a_foreign_file_is_not_overwritten() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notes.txt");
    std::fs::write(&path, "hello").unwrap();
    assert!(matches!(
        RecordStore::open(&path),
        Err(RecordError::Format(_))
    ));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "hello");
}

// ---- pull ----

/// Answers each resolve from a queue; the last answer repeats.
struct Stub(
    std::sync::Mutex<Vec<Resolved>>,
    std::sync::Mutex<Vec<Platform>>,
);

impl Stub {
    fn new(v: Vec<Resolved>) -> Self {
        Stub(std::sync::Mutex::new(v), Default::default())
    }
}

#[async_trait]
impl ImageResolver for Stub {
    async fn resolve(&self, _: &ImageRef, p: &Platform) -> Result<Resolved, OciError> {
        self.1.lock().unwrap().push(p.clone());
        let mut v = self.0.lock().unwrap();
        Ok(if v.len() > 1 {
            v.remove(0)
        } else {
            v[0].clone()
        })
    }
}

const UPID: &str = "UPID:n1:0000ABCD:0000ABCD:65000000:ociregistrypull:x:root@pam:";

/// A PVE double: the pull's filename is generated, so the listing is built from
/// the name it was sent. Every call is also recorded in a `MockPve`.
struct FakePve {
    log: MockPve,
    name: std::sync::Mutex<String>,
    exit: &'static str,
    listed: bool,
    machine: &'static str,
    list_fails: bool,
}

impl FakePve {
    fn new(exit: &'static str, listed: bool) -> Self {
        FakePve {
            log: MockPve::new(),
            name: Default::default(),
            exit,
            listed,
            machine: "x86_64",
            list_fails: false,
        }
    }
}

#[async_trait]
impl concord_pve::PveApi for FakePve {
    async fn request(
        &self,
        m: Method,
        p: &str,
        params: &[(&str, String)],
    ) -> Result<serde_json::Value, PveError> {
        let _ = self.log.request(m, p, params).await;
        if p == "/nodes/n1/status" {
            Ok(json!({"current-kernel": {"machine": self.machine}}))
        } else if p.ends_with("/oci-registry-pull") {
            *self.name.lock().unwrap() = params
                .iter()
                .find(|(k, _)| *k == "filename")
                .unwrap()
                .1
                .clone();
            Ok(json!(UPID))
        } else if p.ends_with("/status") {
            Ok(json!({"status": "stopped", "exitstatus": self.exit}))
        } else if p.ends_with("/content") && m == Method::Get && self.list_fails {
            Err(PveError::Mock("listing refused".into()))
        } else if p.ends_with("/content") && m == Method::Get {
            let name = self.name.lock().unwrap().clone();
            Ok(if self.listed {
                json!([{"volid": format!("s:vztmpl/{name}.tar")}])
            } else {
                json!([])
            })
        } else if m == Method::Delete {
            Ok(json!(null))
        } else {
            Err(PveError::Mock(format!("unexpected {p}")))
        }
    }
}

async fn pull(pve: &FakePve, stub: &Stub, image: &ImageRef) -> Result<PulledTemplate, PullError> {
    pull_template(pve, stub, "n1", "s", image, PullOptions::default()).await
}

fn no_guest_calls(pve: &FakePve) {
    for c in pve.log.calls() {
        assert!(
            !c.path.contains("/lxc") && !c.path.contains("/qemu"),
            "{}",
            c.path
        );
    }
}

fn deletes(pve: &FakePve) -> Vec<String> {
    pve.log
        .calls()
        .into_iter()
        .filter(|c| c.method == Method::Delete)
        .map(|c| c.path)
        .collect()
}

#[tokio::test]
async fn pull_succeeds_and_confirms_the_template() {
    let base = sample().await;
    let pve = FakePve::new("OK", true);
    let got = pull(&pve, &Stub::new(vec![base.clone()]), &r("alpine"))
        .await
        .unwrap();
    assert!(got.volid.starts_with("s:vztmpl/concord-alpine-") && got.volid.ends_with(".tar"));
    assert_eq!(got.resolved, base);
    let first = &pve.log.calls()[1]; // [0] is the node status read
    assert_eq!(first.path, "/nodes/n1/storage/s/oci-registry-pull");
    assert!(first
        .params
        .contains(&("reference".into(), "docker.io/library/alpine:latest".into())));
    assert!(deletes(&pve).is_empty());
    no_guest_calls(&pve);
}

#[tokio::test]
async fn tag_moved_during_the_pull_deletes_the_template() {
    let base = sample().await;
    let mut other = base.clone();
    other.platform_digest = Digest::of(b"moved");
    let pve = FakePve::new("OK", true);
    let res = pull(
        &pve,
        &Stub::new(vec![base.clone(), other.clone()]),
        &r("alpine"),
    )
    .await;
    let Err(PullError::TagMoved {
        before,
        after,
        cleanup,
    }) = res
    else {
        panic!("{res:?}")
    };
    assert_eq!(
        (before, after),
        (base.platform_digest, other.platform_digest)
    );
    assert!(cleanup.contains("was deleted"), "{cleanup}");
    let d = deletes(&pve);
    assert_eq!(d.len(), 1);
    assert!(
        d[0].starts_with("/nodes/n1/storage/s/content/s%3Avztmpl%2Fconcord-alpine-"),
        "{}",
        d[0]
    );
    no_guest_calls(&pve);
}

#[tokio::test]
async fn failed_task_aborts() {
    let pve = FakePve::new("command 'skopeo' failed: exit code 1", true);
    let res = pull(&pve, &Stub::new(vec![sample().await]), &r("alpine")).await;
    assert!(matches!(res, Err(PullError::TaskFailed(_))), "{res:?}");
    assert!(deletes(&pve).is_empty());
    no_guest_calls(&pve);
}

#[tokio::test]
async fn missing_template_aborts() {
    let pve = FakePve::new("OK", false);
    let res = pull(&pve, &Stub::new(vec![sample().await]), &r("alpine")).await;
    assert!(matches!(res, Err(PullError::TemplateMissing(_))), "{res:?}");
    no_guest_calls(&pve);
}

#[tokio::test]
async fn digest_reference_is_refused_before_any_call() {
    let base = sample().await;
    let mut image = r("alpine");
    image.digest = Some(base.platform_digest.clone());
    let pve = FakePve::new("OK", true);
    let res = pull(&pve, &Stub::new(vec![base]), &image).await;
    assert!(matches!(res, Err(PullError::DigestReference)));
    assert!(pve.log.calls().is_empty());
}

#[tokio::test]
async fn pull_resolves_the_nodes_own_platform() {
    let mut pve = FakePve::new("OK", true);
    pve.machine = "aarch64";
    let stub = Stub::new(vec![sample().await]);
    pull(&pve, &stub, &r("alpine")).await.unwrap();
    let asked = stub.1.lock().unwrap().clone();
    assert!(!asked.is_empty());
    assert!(asked
        .iter()
        .all(|p| p.os == "linux" && p.architecture == "arm64"));
}

#[tokio::test]
async fn unknown_node_architecture_is_refused_before_pulling() {
    let mut pve = FakePve::new("OK", true);
    pve.machine = "riscv64";
    let res = pull(&pve, &Stub::new(vec![sample().await]), &r("alpine")).await;
    assert!(
        matches!(&res, Err(PullError::UnknownArchitecture(m)) if m == "riscv64"),
        "{res:?}"
    );
    assert!(!pve.log.calls().iter().any(|c| c.method == Method::Post));
}

#[tokio::test]
async fn listing_failure_after_a_pull_deletes_the_template() {
    let mut pve = FakePve::new("OK", true);
    pve.list_fails = true;
    let res = pull(&pve, &Stub::new(vec![sample().await]), &r("alpine")).await;
    assert!(
        matches!(res, Err(PullError::ListingFailed { .. })),
        "{res:?}"
    );
    assert_eq!(deletes(&pve).len(), 1);
}

#[test]
fn concurrent_writers_both_survive() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let res = rt.block_on(sample());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("images.json");
    // Both stores are opened before either writes: the second must not
    // overwrite the first's entry with its stale view.
    let mut a = RecordStore::open(&path).unwrap();
    let mut b = RecordStore::open(&path).unwrap();
    let rec = DeployedImage::from_resolved(&res, "local:vztmpl/x.tar", 1);
    let (ra, rb) = (rec.clone(), rec);
    let ta = std::thread::spawn(move || {
        for i in 0..20 {
            a.put("n1", 100 + i, ra.clone()).unwrap();
        }
    });
    let tb = std::thread::spawn(move || {
        for i in 0..20 {
            b.put("n2", 200 + i, rb.clone()).unwrap();
        }
    });
    ta.join().unwrap();
    tb.join().unwrap();
    let all = RecordStore::open(&path).unwrap();
    for i in 0..20 {
        assert!(all.get("n1", 100 + i).is_some() && all.get("n2", 200 + i).is_some());
    }
}

#[test]
fn registry_host_case_is_folded_before_alias_mapping() {
    let got: ImageRef = "INDEX.DOCKER.IO/nginx:1".parse().unwrap();
    assert_eq!(got.registry, "docker.io");
    assert_eq!(got.repository, "library/nginx");
}

#[test]
fn variant_may_be_omitted_by_the_config_only_where_the_spec_defaults_it() {
    let want = |arch: &str, v: &str| Platform {
        os: "linux".into(),
        architecture: arch.into(),
        variant: Some(v.into()),
    };
    assert!(crate::registry::variant_ok(&want("arm64", "v8"), None));
    assert!(!crate::registry::variant_ok(&want("arm64", "v7"), None));
    assert!(!crate::registry::variant_ok(&want("arm", "v8"), None));
    assert!(!crate::registry::variant_ok(
        &want("arm64", "v8"),
        Some("v7")
    ));
    assert!(crate::registry::variant_ok(&want("arm", "v7"), Some("v7")));
}

#[test]
fn token_realms_on_local_or_literal_hosts_are_refused() {
    let ok = |u: &str| crate::registry::realm_host_is_public_name(&u.parse().unwrap());
    assert!(ok("https://auth.docker.io/token"));
    for bad in [
        "https://192.0.2.1/token",
        "https://[2001:db8::1]/token",
        "https://localhost/token",
        "https://nas.local/token",
        "https://registry/token",
    ] {
        assert!(!ok(bad), "{bad}");
    }
}
