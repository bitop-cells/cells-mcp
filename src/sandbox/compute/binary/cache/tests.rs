use super::*;
use std::os::unix::fs::PermissionsExt;

const RUNNER: &str = "compute-one";
const TOOLS: [&str; 4] = [
    "list_dependencies",
    "cache_dependency",
    "restore_dependency",
    "remove_cached_dependency",
];

struct Lab(PathBuf);

impl Lab {
    fn new() -> Self {
        let path = env::temp_dir().join(format!("cells-dependencies-{}", job::key().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let dir = Self(path);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(dir.cache())
            .unwrap();
        for key in ["ca.der", "cert.der"] {
            dir.write(&dir.0.join(key), key.as_bytes());
        }
        dir
    }

    fn write(&self, path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn cache(&self) -> PathBuf {
        self.0.join("cache")
    }

    fn install(&self, at: u64) -> String {
        let doc = json!({"version":1,"scope":"1".repeat(32),"runner":RUNNER,
            "ca_sha256":digest(b"ca.der"),"identity_sha256":digest(b"cert.der"),
            "issued_at":at,"expires_at":at+120,
            "dependencies":[{"name":"library","size":3,"sha256":digest(b"abc")}]});
        let data = serde_json::to_vec(&doc).unwrap();
        self.write(&self.cache().join("dependencies.json"), &data);
        digest(&data)
    }

    fn source(&self) -> Source {
        let hash = self.install(wall().unwrap().as_secs() - 1);
        Source::open(RUNNER, true, &self.0, Some(self.cache()), Some(hash))
            .unwrap()
            .unwrap()
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

#[test]
fn require_both_settings_and_the_original_account() {
    let dir = Lab::new();
    let pin = dir.install(wall().unwrap().as_secs() - 1);
    assert!(
        Source::open(RUNNER, true, &dir.0, None, None)
            .unwrap()
            .is_none()
    );
    for (runner, multi, path, sha) in [
        (RUNNER, true, None, Some(pin.clone())),
        (RUNNER, true, Some(dir.cache()), None),
        (RUNNER, false, Some(dir.cache()), Some(pin.clone())),
        ("compute-two", true, Some(dir.cache()), Some(pin.clone())),
        (RUNNER, true, Some(dir.cache()), Some("a".repeat(64))),
    ] {
        assert!(Source::open(runner, multi, &dir.0, path, sha).is_err());
    }
    let source = dir.source();
    let approval = source.check().unwrap();
    assert!(approval.select("library", &digest(b"abc")).is_ok());
    assert!(approval.select("library", &digest(b"xyz")).is_err());
    assert!(approval.select("other", &digest(b"abc")).is_err());
    for file in ["cert.der", "ca.der"] {
        dir.write(&dir.0.join(file), b"replaced");
        assert!(source.policy().is_err());
        dir.write(&dir.0.join(file), file.as_bytes());
        source.check().unwrap();
    }
    dir.write(&dir.cache().join("dependencies.json"), b"{}");
    assert!(source.check().is_err());
    assert!(source.policy().is_err());
}

#[test]
fn expired_policy_permits_only_cleanup_and_never_extends_a_running_session() {
    let dir = Lab::new();
    let now = wall().unwrap().as_secs();
    let open = |at| {
        Source::open(
            RUNNER,
            true,
            &dir.0,
            Some(dir.cache()),
            Some(dir.install(at)),
        )
    };
    assert!(open(now + 60).is_err());
    let expired = open(now - 121).unwrap().unwrap();
    assert_eq!(expired.check().unwrap_err(), EXPIRED);
    assert!(expired.policy().is_ok());
    let mut source = dir.source();
    source.until = Instant::now();
    assert_eq!(source.check().unwrap_err(), EXPIRED);
    assert!(source.policy().unwrap().active(now + 1));
}

#[test]
fn discover_only_on_the_matching_compute_session() {
    let dir = Lab::new();
    let tools = |scope, runner: &str, enabled: bool| Tools {
        sandbox: Some(Session {
            dir: dir.0.clone(),
            runner: runner.into(),
            scope,
        }),
        cache: enabled.then(|| dir.source()),
        ..Default::default()
    };
    let bound = Scope::Cell {
        id: format!("c-{}", "1".repeat(32)),
        name: "sandbox-111111111111".into(),
        network: RunnerNetwork::None,
    };
    for t in [
        tools(Scope::Single, RUNNER, true),
        tools(Scope::Runner, RUNNER, false),
        tools(Scope::Runner, "compute-two", true),
        tools(bound, RUNNER, true),
    ] {
        assert!(
            t.router()
                .list_all()
                .iter()
                .all(|t| !TOOLS.contains(&t.name.as_ref()))
        );
    }
    let all = tools(Scope::Runner, RUNNER, true).router().list_all();
    assert_eq!(all.len(), COMPUTE_TOOL_COUNT + 4);
    for name in TOOLS {
        let tool = all.iter().find(|t| t.name == name).unwrap();
        let a = tool.annotations.as_ref().unwrap();
        assert_eq!(a.read_only_hint, Some(name == "list_dependencies"));
        assert_eq!(
            a.idempotent_hint,
            Some(matches!(
                name,
                "list_dependencies" | "remove_cached_dependency"
            ))
        );
        assert_eq!(tool.input_schema["additionalProperties"], false);
    }
}

#[test]
fn no_paths_or_inline_bytes_in_approved_transfers() {
    let target = json!({"dependency":"library","sha256":digest(b"abc"),"filename":"data","cell_id":format!("c-{}","1".repeat(32)),"generation":1});
    let mut restore = json!({"target":target,"command_id":"restore"});
    assert!(serde_json::from_value::<Restore>(restore.clone()).is_ok());
    for key in [
        "data",
        "bytes",
        "path",
        "host",
        "runner",
        "size",
        "expires_at",
    ] {
        let mut forged = restore.clone();
        forged["target"][key] = json!("override");
        assert!(serde_json::from_value::<Restore>(forged).is_err());
    }
    restore["target"] = json!(["library", digest(b"abc"), "c-foo", 1, "data"]);
    assert!(serde_json::from_value::<Restore>(restore).is_err());
}
