use super::*;
use std::os::unix::fs::DirBuilderExt;

fn account() -> Value {
    json!({"principal":"builder","role":"runner","kind":"service","max_cells":1,"file_transfer":"chunks-v1"})
}

#[test]
fn only_dedicated_runner() {
    assert!(Session::allowed(&account(), "builder"));
    assert!(!Session::allowed(&account(), "other"));
    for (field, value) in [
        ("task_worker", json!(true)),
        ("max_cells", json!(2)),
        ("kind", json!("user")),
        ("role", json!("submitter")),
        ("file_transfer", Value::Null),
    ] {
        let mut me = account();
        me[field] = value;
        assert!(!Session::allowed(&me, "builder"));
    }
}

fn fixture() -> Value {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    json!({"id":format!("c-{}", "a".repeat(32)),"name":"sandbox-a","image":"ubuntu:24.04","vcpu":1,"memory_mib":1024,"disk_mib":4096,"network":"none","generation":1,"state":"running","max_run_seconds":300,"expires_at":now+290})
}

#[test]
fn exact_cell_and_lease() {
    let v = fixture();
    assert!(verified(&v, "sandbox-a", 300).is_ok());
    for (field, value) in [
        ("id", json!("c-../x")),
        ("generation", json!(0)),
        ("network", json!("private")),
        ("network", json!("internet")),
        ("network", json!("project")),
        ("network", json!("isolated")),
        ("network", Value::Null),
        ("name", json!("other")),
        ("image", json!("busybox")),
        ("vcpu", json!(2)),
        ("memory_mib", json!(512)),
        ("disk_mib", json!(4095)),
        ("state", json!("unknown")),
        ("expires_at", json!(1)),
        ("expires_at", json!(u64::MAX)),
        ("max_run_seconds", json!(301)),
    ] {
        let mut bad = v.clone();
        bad[field] = value;
        assert!(verified(&bad, "sandbox-a", 300).is_err(), "{field}");
    }
}

#[test]
fn journal_serializes_and_rejects_other_runners_and_stale_boots() {
    let dir = env::temp_dir().join(format!("sandbox-{}", job::key().unwrap()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let open = || Session::open(dir.clone(), &account()).unwrap();
    let a = open();
    let b = open();
    let lock = a.lock().unwrap();
    assert!(b.lock().is_err());
    drop(lock);
    let _guard = b.lock().unwrap();
    let v = fixture();
    let receipt = || Receipt {
        runner: "builder".to_owned(),
        name: "sandbox-a".into(),
        cell: verified(&v, "sandbox-a", 300).unwrap(),
    };
    a.record("launch.json", &json!({})).unwrap();
    assert!(a.record("launch.json", &json!({})).is_err());
    assert_eq!(a.load().err().unwrap(), UNCERTAIN);
    a.record("cell.json", &receipt()).unwrap();
    assert!(b.check_boot(b.load().unwrap(), receipt().cell).is_ok());
    let mut other = open();
    other.runner = "other".into();
    assert!(other.load().is_err());
    let reboot = || Cell {
        generation: 2,
        ..receipt().cell
    };
    assert!(b.check_boot(receipt(), reboot()).is_err());
    a.record("boot-2.json", &reboot()).unwrap();
    assert!(b.check_boot(receipt(), receipt().cell).is_err());
    assert!(b.check_boot(receipt(), reboot()).is_ok());
    let changed = Cell {
        expires_at: reboot().expires_at + 1,
        ..reboot()
    };
    assert!(b.check_boot(receipt(), changed).is_err());
    a.record("delete.json", &json!({})).unwrap();
    assert_eq!(b.load().err().unwrap(), UNCERTAIN);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn command_bounds_and_single_target() {
    let cmd = |id: &str, s: &str| Command {
        command_id: id.into(),
        command: s.into(),
        generation: 1,
    };
    assert!(valid_command(&cmd("example", &"a".repeat(1024))));
    for value in [
        cmd("../a", "true"),
        cmd("a", "\0"),
        cmd("a", " "),
        cmd("a", &"é".repeat(513)),
    ] {
        assert!(!valid_command(&value))
    }
    assert!(
        serde_json::from_value::<Command>(
            json!({"command":"true","generation":1,"command_id":"run","cell_id":"other"})
        )
        .is_err()
    );
    assert!(serde_json::from_value::<Create>(json!({"ttl":300,"network":"internet"})).is_err());
    assert!(serde_json::from_value::<Create>(json!({"ttl":300,"network":"project"})).is_err());
    assert!(serde_json::from_value::<Create>(json!({"ttl":300,"network":"isolated"})).is_err());
}
