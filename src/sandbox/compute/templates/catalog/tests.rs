use super::*;
#[cfg(target_os = "linux")]
use rustix::fs::Mode;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    path::PathBuf,
    sync::atomic::{AtomicUsize, Ordering},
};

const RUNNER: &str = "compute-one";
const ROW: &str = concat!(
    r#"{"name":"small-dev","class":"nano","image":"ubuntu","#,
    r#""arch":"arm64","ttl":300,"network":"isolated"}"#,
);

fn catalog(rows: &str) -> String {
    format!(r#"{{"version":1,"runner":"{RUNNER}","templates":[{rows}]}}"#)
}

#[test]
fn require_both_settings_and_check_the_file_again_before_launch() {
    use super::super::Source;
    let dir = PrivateDir::new();
    let original = catalog(ROW);
    let pin = dir.write(&original);
    let path = dir.path();
    assert!(Source::open(RUNNER, true, None, None).unwrap().is_none());
    assert!(Source::open(RUNNER, true, Some(path.clone()), None).is_err());
    assert!(Source::open(RUNNER, true, None, Some(pin.clone())).is_err());
    let configured =
        |runner, multi| Source::open(runner, multi, Some(path.clone()), Some(pin.clone()));
    assert!(configured(RUNNER, false).is_err());
    assert!(configured("other", true).is_err());
    let source = configured(RUNNER, true).unwrap().unwrap();
    let mut approved = source.select("small-dev", &pin).unwrap();
    source.recheck(&approved).unwrap();
    assert!(source.select("other", &pin).is_err());
    assert!(source.select("small-dev", &"0".repeat(64)).is_err());
    approved.ttl += 1;
    assert!(source.recheck(&approved).is_err());
    approved.ttl -= 1;
    dir.write(&format!("{original}\n"));
    assert!(source.recheck(&approved).is_err());
    dir.write(&original.replace("300", "301"));
    assert!(source.recheck(&approved).is_err());
    fs::remove_file(path).unwrap();
    assert!(source.recheck(&approved).is_err());
}

struct PrivateDir(PathBuf);

impl PrivateDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cells-catalog-{}-{id}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> PathBuf {
        self.0.join("catalog.json")
    }

    fn write(&self, text: &str) -> String {
        fs::write(self.path(), text).unwrap();
        fs::set_permissions(self.path(), fs::Permissions::from_mode(0o600)).unwrap();
        sha256(text.as_bytes())
    }

    fn check(&self, text: &str) -> Result<Vec<Template>, String> {
        load(&self.path(), &self.write(text), RUNNER)
    }
}

impl Drop for PrivateDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn returns_exact_rows_with_one_catalog_digest() {
    let dir = PrivateDir::new();
    let other = concat!(
        r#"{"name":"worker","class":"micro","image":"busybox","#,
        r#""arch":"amd64","ttl":3600,"network":"isolated"}"#,
    );
    let text = catalog(&format!("{},{other}", ROW.replace("300", "15")));
    let digest = "982da6d4884c0bfbc36ea3109bd2661ccde754e1d72cac057fc5c568463954ef";
    dir.write(&text);
    let rows = load(&dir.path(), digest, RUNNER).unwrap();
    let mut expected: serde_json::Value = serde_json::from_str(&text).unwrap();
    for row in expected["templates"].as_array_mut().unwrap() {
        row["sha256"] = serde_json::json!(digest);
    }
    assert_eq!(serde_json::to_value(rows).unwrap(), expected["templates"]);
}

#[test]
fn verifies_full_lowercase_digest_before_decoding() {
    let dir = PrivateDir::new();
    let text = catalog(ROW);
    let digest = dir.write(&text);
    for wrong in ["", &digest[..63], &digest.to_uppercase()] {
        assert_eq!(load(&dir.path(), wrong, RUNNER).unwrap_err(), DIGEST_ERROR);
    }
    for changed in [format!("{text}\n"), "secret invalid JSON".into()] {
        dir.write(&changed);
        assert_eq!(
            load(&dir.path(), &digest, RUNNER).unwrap_err(),
            DIGEST_ERROR
        );
    }
}

#[test]
fn requires_named_objects_and_only_the_declared_fields() {
    let dir = PrivateDir::new();
    let text = catalog(ROW);
    for bad in [
        format!(r#"[1,"{RUNNER}",[{ROW}]]"#),
        catalog(r#"["small-dev","nano","ubuntu","arm64",300,"isolated"]"#),
        text.replace(r#""version":1"#, r#""version":1,"version":1"#),
        text.replace(r#""ttl":300"#, r#""ttl":300,"t\u0074l":300"#),
        text.replace(r#""version":1"#, r#""version":1,"extra":true"#),
        text.replace(r#""ttl":300,"#, ""),
        text.replace("300", "null"),
        text.replace("300", r#"300,"command":"secret""#),
        text.replace("300", r#"300,"vcpu":1"#),
        text.replace("300", r#"300,"sha256":"override""#),
        format!("{text} {{}}"),
    ] {
        assert_eq!(dir.check(&bad).unwrap_err(), INVALID);
    }
}

#[test]
fn enforces_runner_and_isolated_template_limits() {
    let dir = PrivateDir::new();
    let text = catalog(ROW);
    for runner in ["operator", "Invalid", "2bad"] {
        let digest = dir.write(&text.replace(RUNNER, runner));
        assert_eq!(load(&dir.path(), &digest, runner).unwrap_err(), INVALID);
    }
    for (from, to) in [
        (RUNNER, "another-runner"),
        (r#""version":1"#, r#""version":2"#),
        ("small-dev", "../secret"),
        ("nano", "small"),
        ("ubuntu", "ubuntu:24.04"),
        ("arm64", "x86_64"),
        ("isolated", "none"),
        ("isolated", "internet"),
        ("isolated", "project"),
        ("300", "14"),
        ("300", "3601"),
        ("300", "300.0"),
        ("300", "3e2"),
        ("300", r#""300""#),
    ] {
        assert_eq!(dir.check(&text.replace(from, to)).unwrap_err(), INVALID);
    }
}

#[test]
fn requires_one_to_sixteen_strictly_sorted_names() {
    let dir = PrivateDir::new();
    let rows: Vec<_> = (0..17)
        .map(|i| ROW.replace("small-dev", &format!("dev-{i:02}")))
        .collect();
    let full = catalog(&rows[..16].join(","));
    assert_eq!(dir.check(&full).unwrap().len(), 16);
    for bad in [
        String::new(),
        rows.join(","),
        format!("{ROW},{ROW}"),
        format!("{ROW},{}", rows[0]),
    ] {
        assert_eq!(dir.check(&catalog(&bad)).unwrap_err(), INVALID);
    }
}

#[test]
fn bounds_size_and_checks_file_trust() {
    let dir = PrivateDir::new();
    let exact = format!("{:width$}", catalog(ROW), width = MAX_BYTES as usize);
    assert!(dir.check(&exact).is_ok());
    assert_eq!(dir.check(&format!("{exact} ")).unwrap_err(), FILE_ERROR);

    let digest = dir.write(&catalog(ROW));
    let reject = |path: &Path| assert_eq!(load(path, &digest, RUNNER).unwrap_err(), FILE_ERROR);
    reject(Path::new("catalog.json"));
    reject(&dir.0);
    let link = dir.0.join("link");
    symlink(dir.path(), &link).unwrap();
    reject(&link);
    fs::remove_file(&link).unwrap();
    fs::hard_link(dir.path(), &link).unwrap();
    reject(&dir.path());
    fs::remove_file(&link).unwrap();
    for mode in [0o620, 0o602] {
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
        reject(&dir.path());
    }
    #[cfg(target_os = "linux")]
    {
        rustix::fs::mkfifoat(rustix::fs::CWD, &link, Mode::RUSR | Mode::WUSR).unwrap();
        reject(&link);
    }
}
