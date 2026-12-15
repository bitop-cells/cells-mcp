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

#[tokio::test]
async fn journal_serializes_and_rejects_other_runners_and_stale_boots() {
    let dir = env::temp_dir().join(format!("sandbox-{}", job::key().unwrap()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let open = || Session::open(dir.clone(), &account()).unwrap();
    let a = open();
    let b = open();
    let lock = a.lock_with_wait(Duration::from_millis(50)).await.unwrap();
    let busy_err = b
        .lock_with_wait(Duration::from_millis(40))
        .await
        .unwrap_err();
    let busy: Value = serde_json::from_str(&busy_err).unwrap();
    assert_eq!(busy["code"], "cell_busy");
    assert!(busy["retry_after_ms"].as_u64().is_some_and(|v| v >= 100));
    drop(lock);
    let _guard = b.lock_with_wait(Duration::from_millis(50)).await.unwrap();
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
    let stale_unbooted = b.check_boot(receipt(), reboot()).unwrap_err();
    let stale_json: Value = serde_json::from_str(&stale_unbooted).unwrap();
    assert_eq!(stale_json["code"], "stale_generation");
    assert_eq!(stale_json["expected_generation"], 1);
    assert_eq!(stale_json["actual_generation"], 2);
    a.record("boot-2.json", &reboot()).unwrap();
    let stale_old = b.check_boot(receipt(), receipt().cell).unwrap_err();
    let stale_old_json: Value = serde_json::from_str(&stale_old).unwrap();
    assert_eq!(stale_old_json["code"], "stale_generation");
    assert_eq!(stale_old_json["expected_generation"], 2);
    assert_eq!(stale_old_json["actual_generation"], 1);
    assert!(b.check_boot(receipt(), reboot()).is_ok());
    let changed = Cell {
        expires_at: reboot().expires_at + 1,
        ..reboot()
    };
    let drift_err = b.check_boot(receipt(), changed).unwrap_err();
    let drift_json: Value = serde_json::from_str(&drift_err).unwrap();
    assert_eq!(drift_json["code"], "configuration_changed");
    a.record("delete.json", &json!({})).unwrap();
    assert_eq!(b.load().err().unwrap(), UNCERTAIN);
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn concurrent_lock_callers_serialize_within_wait_budget() {
    let dir = env::temp_dir().join(format!("sandbox-queue-{}", job::key().unwrap()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let a = Session::open(dir.clone(), &account()).unwrap();
    let b = Session::open(dir.clone(), &account()).unwrap();

    let order = std::sync::Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
    let guard_a = a.lock_with_wait(Duration::from_millis(200)).await.unwrap();
    order.lock().unwrap().push("a_acquired");

    let order_b = order.clone();
    let task_b = tokio::spawn(async move {
        let _guard_b = b.lock_with_wait(Duration::from_millis(600)).await.unwrap();
        order_b.lock().unwrap().push("b_acquired");
    });

    tokio::time::sleep(Duration::from_millis(60)).await;
    order.lock().unwrap().push("a_releasing");
    drop(guard_a);

    task_b.await.unwrap();
    assert_eq!(
        *order.lock().unwrap(),
        vec!["a_acquired", "a_releasing", "b_acquired"]
    );
    fs::remove_dir_all(dir).unwrap();
}

#[tokio::test]
async fn lock_timeout_returns_structured_cell_busy_error() {
    let dir = env::temp_dir().join(format!("sandbox-busy-{}", job::key().unwrap()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let a = Session::open(dir.clone(), &account()).unwrap();
    let b = Session::open(dir.clone(), &account()).unwrap();

    let _guard_a = a.lock_with_wait(Duration::from_millis(200)).await.unwrap();
    let err = b
        .lock_with_wait(Duration::from_millis(60))
        .await
        .unwrap_err();
    let parsed: Value = serde_json::from_str(&err).unwrap();
    assert_eq!(parsed["code"], "cell_busy");
    assert!(parsed["retry_after_ms"].as_u64().is_some_and(|ms| ms > 0));
    let msg = parsed["message"].as_str().unwrap();
    assert!(msg.contains("Retry") || msg.contains("sequentially"));

    assert_eq!(
        lock_wait_budget_from(None),
        Duration::from_millis(DEFAULT_LOCK_WAIT_MS)
    );
    assert_eq!(
        lock_wait_budget_from(Some("250")),
        Duration::from_millis(250)
    );
    assert_eq!(
        lock_wait_budget_from(Some("999999")),
        Duration::from_millis(MAX_LOCK_WAIT_MS)
    );
    assert_eq!(
        lock_wait_budget_from(Some("not-a-number")),
        Duration::from_millis(DEFAULT_LOCK_WAIT_MS)
    );

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn distinct_error_states_are_returned_for_each_failure_mode() {
    let v = fixture();
    let cell = verified(&v, "sandbox-a", 300).unwrap();

    // 1. cell_not_found: deleted state on controller
    let mut deleted = v.clone();
    deleted["state"] = json!("deleted");
    let err: Value =
        serde_json::from_str(&verified(&deleted, "sandbox-a", 300).unwrap_err()).unwrap();
    assert_eq!(err["code"], "cell_not_found");

    // 2. cell_stopped: stopped and suspended states with matching generation
    for state in ["stopped", "suspended"] {
        let mut s = v.clone();
        s["state"] = json!(state);
        let parsed = verified(&s, "sandbox-a", 300).unwrap();
        assert_eq!(parsed.state, state);
        let err: Value = serde_json::from_str(&check_running(&parsed, 1).unwrap_err()).unwrap();
        assert_eq!(err["code"], "cell_stopped");
        assert_eq!(err["state"], state);
        assert!(err["message"].as_str().unwrap().contains("start_cell"));
    }

    // 3. stale_generation: generation drifted
    let err: Value = serde_json::from_str(&check_running(&cell, 2).unwrap_err()).unwrap();
    assert_eq!(err["code"], "stale_generation");
    assert_eq!(err["expected_generation"], 2);
    assert_eq!(err["actual_generation"], 1);

    // 4. lease_expired: past expires_at and explicit expired state
    let mut past = v.clone();
    past["expires_at"] = json!(1);
    let err: Value = serde_json::from_str(&verified(&past, "sandbox-a", 300).unwrap_err()).unwrap();
    assert_eq!(err["code"], "lease_expired");

    let mut expired = v.clone();
    expired["state"] = json!("expired");
    let err: Value =
        serde_json::from_str(&verified(&expired, "sandbox-a", 300).unwrap_err()).unwrap();
    assert_eq!(err["code"], "lease_expired");

    // 5. configuration_changed: image, network, or resources drifted unexpectedly
    for (field, bad) in [
        ("image", json!("busybox")),
        ("network", json!("internet")),
        ("vcpu", json!(2)),
        ("memory_mib", json!(512)),
    ] {
        let mut drifted = v.clone();
        drifted[field] = bad;
        let err: Value =
            serde_json::from_str(&verified(&drifted, "sandbox-a", 300).unwrap_err()).unwrap();
        assert_eq!(err["code"], "configuration_changed", "{field}");
    }
}

#[test]
fn valid_cell_name_enforces_strict_label_rules() {
    for good in ["a", "0", "api-server", "worker_01.prod", &"a".repeat(63)] {
        assert!(valid_cell_name(good), "expected valid: {good:?}");
    }
    for bad in [
        "",
        &"a".repeat(64),
        "-leading-dash",
        ".leading-dot",
        "_leading-under",
        "UpperCase",
        "has space",
        "has/slash",
        "ctrl\nchar",
        "nul\0byte",
        "tab\there",
    ] {
        assert!(!valid_cell_name(bad), "expected invalid: {bad:?}");
    }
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
