use super::*;
use std::os::unix::{ffi::OsStringExt, fs::DirBuilderExt};

const ID: &str = "s-0123456789abcdef0123456789abcdef";
const CELL: &str = "c-0123456789abcdef0123456789abcdef";
const OTHER: &str = "c-fedcba9876543210fedcba9876543210";
const KEY: &str = "abcd0123456789efabcd0123456789ef";
const PRIOR: &str = "00000000000000000000000000000001";

fn session(scope: Scope) -> Session {
    Session {
        dir: "/unused".into(),
        runner: "builder".into(),
        scope,
    }
}

fn bound(id: &str) -> Session {
    session(Scope::Cell {
        id: id.into(),
        name: "sandbox-0123456789ab".into(),
        network: RunnerNetwork::None,
    })
}

struct Journal(PathBuf);

impl Journal {
    fn new() -> Self {
        let path = env::temp_dir().join(format!("snapshot-test-{}", job::key().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        Self(path)
    }

    fn open(&self) -> Session {
        Session {
            dir: self.0.clone(),
            ..session(Scope::Runner)
        }
    }

    fn read(&self, name: &str) -> Value {
        serde_json::from_slice(&fs::read(self.0.join(name)).unwrap()).unwrap()
    }
}

impl Drop for Journal {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn save_args() -> Value {
    json!({
        "snapshot_id": ID, "revision": 3, "cell_id": CELL,
        "generation": 2, "request_id": KEY
    })
}

fn select_args() -> Value {
    json!({"snapshot_id": ID, "revision": 4, "request_id": KEY})
}

fn select_input() -> SelectInput {
    serde_json::from_value::<Args<SelectInput>>(select_args())
        .unwrap()
        .0
}

fn cell() -> Cell {
    Cell {
        id: CELL.into(),
        name: None,
        generation: 2,
        state: "stopped".into(),
        image: "ubuntu:24.04".into(),
        network: "none".into(),
        expires_at: now().unwrap() + 300,
        max_run_seconds: 300,
        resources: Some(NANO),
        #[cfg(feature = "containers")]
        isolation: None,
        #[cfg(feature = "containers")]
        limits: None,
    }
}

fn save() -> Save {
    let Args(input) = serde_json::from_value::<Args<SaveInput>>(save_args()).unwrap();
    input.save(&bound(CELL), &cell()).unwrap()
}

fn empty() -> Slot {
    Slot {
        snapshot_id: ID.into(),
        revision: 3,
        source: None,
        last_request_id: Some(PRIOR.into()),
    }
}

fn occupied() -> Slot {
    let created_at = now().unwrap() - 10;
    Slot {
        revision: 4,
        source: Some(Image {
            cell_id: CELL.into(),
            generation: 2,
            sha256: "a".repeat(64),
            size_mib: snapshot::MIB,
            created_at,
            expires_at: created_at + snapshot::RETENTION,
        }),
        ..empty()
    }
}

#[test]
fn only_an_exact_opt_in_for_a_named_compute_runner_enables_snapshots() {
    for multi in [false, true] {
        assert!(Source::parse("builder", multi, None).unwrap().is_none());
    }
    for (runner, multi) in [
        ("builder", false),
        ("operator", true),
        ("", true),
        ("X", true),
    ] {
        assert!(Source::parse(runner, multi, Some(ID.into())).is_err());
    }
    for id in [
        OsString::new(),
        CELL.into(),
        OsString::from(&ID[..33]),
        format!("{ID} ").into(),
        format!("s-{}", "A".repeat(32)).into(),
        OsString::from_vec(vec![0xff]),
    ] {
        assert!(Source::parse("builder", true, Some(id)).is_err());
    }
    let source = || Source::parse("builder", true, Some(ID.into())).unwrap();
    let routes = |sandbox, snapshot| {
        Tools {
            sandbox,
            snapshot,
            ..Default::default()
        }
        .router()
        .list_all()
    };
    let mut other = session(Scope::Runner);
    other.runner = "other".into();
    for hidden in [
        routes(None, source()),
        routes(Some(session(Scope::Runner)), None),
        routes(Some(other), source()),
        routes(Some(session(Scope::Single)), source()),
        routes(Some(bound(CELL)), source()),
    ] {
        assert!(hidden.iter().all(|t| !t.name.contains("snapshot")));
    }
    let tools = routes(Some(session(Scope::Runner)), source());
    assert_eq!(
        tools.iter().filter(|t| t.name.contains("snapshot")).count(),
        4
    );
    for (name, args) in [
        ("cell_snapshot", json!({})),
        ("save_cell_snapshot", save_args()),
        ("delete_cell_snapshot", select_args()),
        ("launch_cell_snapshot", select_args()),
    ] {
        let tool = tools.iter().find(|t| t.name == name).unwrap();
        let read = name == "cell_snapshot";
        let launch = name == "launch_cell_snapshot";
        let hints = tool.annotations.as_ref().unwrap();
        assert_eq!(hints.read_only_hint, Some(read));
        assert_eq!(hints.idempotent_hint, Some(read));
        assert_eq!(hints.destructive_hint, Some(!read && !launch));
        assert_eq!(hints.open_world_hint, Some(false));
        let schema = json!(tool.input_schema);
        assert_eq!(schema["additionalProperties"], false);
        let fields = args.as_object().unwrap();
        assert_eq!(
            schema["properties"].as_object().map_or(0, |p| p.len()),
            fields.len()
        );
        for field in fields.keys() {
            assert!(
                schema["required"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(field))
            );
            assert!(schema["properties"].get(field).is_some());
        }
        let output = json!(tool.output_schema);
        assert_eq!(output["additionalProperties"], false);
        if launch {
            assert!(output["properties"].get("resources").is_some());
            assert!(output["properties"].get("snapshot_id").is_none());
        } else {
            assert_eq!(output["properties"].as_object().unwrap().len(), 4);
            for field in ["snapshot_id", "revision", "source", "last_request_id"] {
                assert!(output["properties"].get(field).is_some());
            }
        }
        let advice = tool.description.as_deref().unwrap();
        assert!(advice.to_lowercase().contains("never replay"));
        if read {
            for field in [
                "revision + 1",
                "last_request_id",
                "cell_id",
                "generation",
                "null",
            ] {
                assert!(advice.contains(field) && RECOVER.contains(field), "{field}");
            }
        } else if launch {
            for field in [
                "list_cells",
                "original user-provided launch request_id",
                "sandbox_status",
            ] {
                assert!(
                    advice.contains(field) && LAUNCH_RECOVER.contains(field),
                    "{field}"
                );
            }
        }
    }
}

#[test]
fn only_named_inputs_with_exact_fields_and_safe_numbers_are_accepted() {
    let read = serde_json::from_value::<Args<Empty>>;
    let save = serde_json::from_value::<Args<SaveInput>>;
    let select = serde_json::from_value::<Args<SelectInput>>;
    assert!(read(json!({})).is_ok());
    assert!(read(json!([])).is_err());
    assert_eq!(
        read(json!({"snapshot_id": ID})).err().unwrap().to_string(),
        "cell_snapshot takes no arguments."
    );
    assert!(save(save_args()).is_ok());
    assert!(select(select_args()).is_ok());
    assert!(save(json!([ID, 3, CELL, 2, KEY])).is_err());
    assert!(select(json!([ID, 4, KEY])).is_err());
    for (args, is_save) in [(save_args(), true), (select_args(), false)] {
        let reject = |bad| {
            let error = if is_save {
                save(bad).err()
            } else {
                select(bad).err()
            };
            assert_eq!(error.unwrap().to_string(), INVALID);
        };
        for field in args.as_object().unwrap().keys() {
            let mut missing = args.clone();
            missing.as_object_mut().unwrap().remove(field);
            reject(missing);
        }
        for (field, value) in [
            ("snapshot_id", json!(CELL)),
            ("snapshot_id", json!(ID.to_uppercase())),
            ("revision", json!(0)),
            ("revision", json!(snapshot::MAX)),
            ("revision", json!(if is_save { 2 } else { 3 })),
            ("revision", json!(if is_save { 3.0 } else { 4.0 })),
            ("request_id", json!(KEY.to_uppercase())),
            ("request_id", json!("../bad")),
            ("host", json!("private")),
            ("owner", json!("other")),
            ("sha256", json!("a".repeat(64))),
            ("expires_at", json!(123)),
            ("ttl", json!(300)),
            ("arch", json!("arm64")),
            ("network", json!("isolated")),
            ("volume_id", Value::Null),
        ] {
            let mut bad = args.clone();
            bad[field] = value;
            reject(bad);
        }
    }
    for (field, value) in [
        ("cell_id", json!(ID)),
        ("generation", json!(0)),
        ("generation", json!(snapshot::MAX)),
        ("generation", json!(2.0)),
    ] {
        let mut bad = save_args();
        bad[field] = value;
        assert!(save(bad).is_err());
    }
    let mut last = save_args();
    last["revision"] = json!(snapshot::MAX - 2);
    last["generation"] = json!(snapshot::MAX - 1);
    assert!(save(last).is_ok());
    let mut last = select_args();
    last["revision"] = json!(snapshot::MAX - 1);
    assert!(select(last.clone()).is_ok());
    last["cell_id"] = json!(CELL);
    assert!(select(last).is_err());
}

#[test]
fn save_binds_the_exact_stopped_nano_boot_and_uses_only_the_observed_lease() {
    let Args(input) = serde_json::from_value::<Args<SaveInput>>(save_args()).unwrap();
    let status = cell();
    let owner = bound(CELL);
    let body = input.save(&owner, &status).unwrap();
    assert_eq!(
        json!(Change::Save(body)),
        json!({
            "snapshot_id": ID, "revision": 3, "cell_id": CELL,
            "generation": 2, "expires_at": status.expires_at
        })
    );
    for wrong in [session(Scope::Single), session(Scope::Runner), bound(OTHER)] {
        assert!(input.save(&wrong, &status).is_err());
    }
    for (field, wrong) in [
        ("id", json!(OTHER)),
        ("generation", json!(3)),
        ("state", json!("running")),
        ("image", json!("busybox")),
        ("network", json!("project")),
        ("network", json!("internet")),
        ("resources", Value::Null),
        (
            "resources",
            json!({"vcpu":1,"memory_mib":1024,"disk_gib":1}),
        ),
        ("resources", json!({"vcpu":1,"memory_mib":512,"disk_gib":4})),
        ("resources", json!({"vcpu":2,"memory_mib":512,"disk_gib":1})),
    ] {
        let mut bad = json!(status);
        bad[field] = wrong;
        let changed = serde_json::from_value(bad).unwrap();
        assert!(input.save(&owner, &changed).is_err(), "{field}");
    }
}

#[test]
fn only_current_changes_claim_each_key_once_across_actions_and_restarts() {
    let journal = Journal::new();
    let runner = journal.open();
    let body = save();
    let change = Change::Save(body.clone());
    let delete = Change::Delete(select_input().selection());
    assert_eq!(json!(delete), json!({"snapshot_id": ID, "revision": 4}));
    let mut expired = body.clone();
    expired.expires_at = now().unwrap();
    let stale = Slot {
        revision: 1,
        last_request_id: None,
        ..empty()
    };
    let other = Slot {
        snapshot_id: format!("s-{PRIOR}"),
        ..empty()
    };
    assert!(
        Change::Save(expired)
            .record_intent(&runner, &empty(), KEY)
            .is_err()
    );
    assert!(change.record_intent(&runner, &stale, KEY).is_err());
    assert!(change.record_intent(&runner, &other, KEY).is_err());
    assert!(change.record_intent(&runner, &occupied(), KEY).is_err());
    assert!(change.record_intent(&runner, &empty(), PRIOR).is_err());
    assert!(change.record_intent(&runner, &empty(), "../bad").is_err());
    assert!(delete.record_intent(&runner, &empty(), KEY).is_err());
    assert!(delete.record_intent(&runner, &occupied(), PRIOR).is_err());
    assert_eq!(fs::read_dir(&journal.0).unwrap().count(), 0);

    change.record_intent(&runner, &empty(), KEY).unwrap();
    assert_eq!(
        delete
            .record_intent(&journal.open(), &occupied(), KEY)
            .unwrap_err(),
        RECOVER
    );
    assert_eq!(fs::read_dir(&journal.0).unwrap().count(), 1);
    assert_eq!(
        journal.read(&format!("snapshot-{KEY}.json")),
        json!({"runner":"builder", "action":"save", "request_id":KEY, "change":body})
    );
}

#[test]
fn only_the_exact_next_slot_and_matching_envelope_confirm_a_change() {
    let save = save();
    let mut saved = occupied();
    saved.last_request_id = Some(KEY.into());
    let deleted = Slot {
        revision: 5,
        last_request_id: Some(KEY.into()),
        ..empty()
    };
    for (action, next) in [
        (Change::Save(save.clone()), saved),
        (Change::Delete(select_input().selection()), deleted),
    ] {
        let receipt = json!({"request_id": KEY, "snapshot": next});
        let verify = |value| action.confirmed(value, KEY);
        assert_eq!(verify(receipt.clone()).unwrap(), next);
        assert_eq!(verify(json!(next)).unwrap_err(), RECOVER);
        for (field, wrong) in [
            ("request_id", json!(PRIOR)),
            ("host", json!("private")),
            ("snapshot", json!([ID, next.revision, next.source, KEY])),
        ] {
            let mut bad = receipt.clone();
            bad[field] = wrong;
            assert_eq!(verify(bad).unwrap_err(), RECOVER, "{field}");
        }
        for (field, wrong) in [
            ("snapshot_id", json!(format!("s-{PRIOR}"))),
            ("revision", json!(next.revision - 2)),
            ("revision", json!(next.revision + 2)),
            ("last_request_id", json!(PRIOR)),
            ("owner", json!("private")),
        ] {
            let mut bad = receipt.clone();
            bad["snapshot"][field] = wrong;
            assert_eq!(verify(bad).unwrap_err(), RECOVER, "{field}");
        }
        let mut missing = receipt.clone();
        missing["snapshot"]
            .as_object_mut()
            .unwrap()
            .remove("source");
        assert_eq!(verify(missing).unwrap_err(), RECOVER);
        if next.source.is_none() {
            let mut retained = receipt.clone();
            retained["snapshot"]["source"] = json!(occupied().source);
            assert_eq!(verify(retained).unwrap_err(), RECOVER);
            continue;
        }
        for (field, wrong) in [
            ("cell_id", json!(OTHER)),
            ("generation", json!(3)),
            ("sha256", json!("A".repeat(64))),
            ("sha256", json!("a".repeat(63))),
            ("size_mib", json!(512)),
            ("expires_at", json!(1)),
            ("path", json!("/private")),
        ] {
            let mut bad = receipt.clone();
            bad["snapshot"]["source"][field] = wrong;
            assert_eq!(verify(bad).unwrap_err(), RECOVER, "{field}");
        }
        let mut late = receipt;
        late["snapshot"]["source"]["created_at"] = json!(save.expires_at);
        late["snapshot"]["source"]["expires_at"] = json!(save.expires_at + snapshot::RETENTION);
        assert_eq!(verify(late).unwrap_err(), RECOVER);
    }
}

fn claim<'a>(runner: &'a Session, slot: &'a Slot) -> Result<Launch<'a>, String> {
    Launch::claim(
        runner,
        RunnerNetwork::Internet,
        &Inventory { cells: Vec::new() },
        select_input(),
        slot,
    )
}

#[test]
fn launch_requires_the_reviewed_live_image_but_expiry_allows_explicit_delete() {
    let journal = Journal::new();
    let runner = journal.open();
    let mut expired = occupied();
    let image = expired.source.as_mut().unwrap();
    image.expires_at = now().unwrap();
    image.created_at = image.expires_at - snapshot::RETENTION;
    assert_eq!(Slot::checked(&json!(expired), ID), Some(expired.clone()));
    assert_eq!(claim(&runner, &expired).err().unwrap(), EXPIRED);
    let mut future = occupied();
    let image = future.source.as_mut().unwrap();
    image.created_at = now().unwrap() + 60;
    image.expires_at = image.created_at + snapshot::RETENTION;
    assert_eq!(claim(&runner, &future).err().unwrap(), EXPIRED);

    let mut bad_ttl = occupied();
    bad_ttl.source.as_mut().unwrap().expires_at += 1;
    let mut bad_digest = occupied();
    bad_digest.source.as_mut().unwrap().sha256 = "A".repeat(64);
    for invalid in [
        empty(),
        Slot {
            revision: 6,
            ..occupied()
        },
        Slot {
            snapshot_id: format!("s-{PRIOR}"),
            ..occupied()
        },
        Slot {
            last_request_id: Some(KEY.into()),
            ..occupied()
        },
        Slot {
            last_request_id: Some(op_key(&runner.runner, "launch", KEY)),
            ..occupied()
        },
        bad_ttl,
        bad_digest,
    ] {
        assert!(claim(&runner, &invalid).is_err());
    }
    assert_eq!(fs::read_dir(&journal.0).unwrap().count(), 0);
    let delete = Change::Delete(select_input().selection());
    delete.record_intent(&runner, &expired, KEY).unwrap();
    assert_eq!(
        journal.read(&format!("snapshot-{KEY}.json")),
        json!({"runner":"builder","action":"delete","request_id":KEY,"change":delete})
    );
}

#[test]
fn launch_uses_the_shared_derived_key_and_fresh_inventory_even_after_restart() {
    let journal = Journal::new();
    let runner = journal.open();
    let slot = occupied();
    let key = op_key(&runner.runner, "launch", KEY);
    let name = format!("sandbox-{}", &key[..12]);
    let assigned = Inventory {
        cells: vec![Item {
            id: OTHER.into(),
            name: name.clone(),
            request_id: key.clone(),
        }],
    };
    let conflict = Launch::claim(
        &runner,
        RunnerNetwork::None,
        &assigned,
        select_input(),
        &slot,
    )
    .err()
    .unwrap();
    assert!(conflict.contains(OTHER) && conflict.contains("sandbox_status"));
    let matches = assigned
        .filter(
            &runner.runner,
            Filter {
                request_id: Some(KEY.into()),
            },
        )
        .unwrap();
    assert_eq!(matches.cells.len(), 1);
    assert_eq!(matches.cells[0].id, OTHER);
    assert_eq!(fs::read_dir(&journal.0).unwrap().count(), 0);

    let launch = claim(&runner, &slot).unwrap();
    assert_ne!(launch.key, KEY);
    assert_eq!(launch.key, key);
    assert_eq!(launch.name, name);
    assert_eq!(launch.resources, NANO);
    assert_eq!(
        json!(launch.select),
        json!({"snapshot_id": ID, "revision": 4})
    );
    assert_eq!(
        launch.spec,
        json!({
            "name":name, "class":"nano", "image":"ubuntu:24.04", "ttl":300,
            "network":"none", "start":true, "trust":"private", "arch":"arm64"
        })
    );
    let intent = format!("launch-{key}.json");
    assert_eq!(
        journal.read(&intent),
        json!({
            "runner":"builder", "key":key, "spec":launch.spec,
            "snapshot":{"snapshot_id":ID, "revision":4, "sha256":"a".repeat(64)}
        })
    );
    assert_eq!(claim(&journal.open(), &slot).err().unwrap(), LAUNCH_RECOVER);
    assert!(journal.open().record(&intent, &json!({})).is_err());
    assert_eq!(fs::read_dir(&journal.0).unwrap().count(), 1);
}

#[test]
fn launch_lease_allows_call_latency_and_five_seconds_of_clock_skew() {
    let started = 1_000;
    let received = started + 12;
    assert!(fresh_lease(started, received, started + 295));
    assert!(fresh_lease(started, received, received + 305));
    assert!(!fresh_lease(started, received, started + 294));
    assert!(!fresh_lease(started, received, received + 306));
    assert!(!fresh_lease(started, started - 1, started + 300));
    assert!(!fresh_lease(started, started + 300, started + 300));
    let late = u64::MAX - 300;
    assert!(!fresh_lease(late, late, u64::MAX));
}

#[test]
fn launch_receipt_must_match_the_reviewed_image_and_fixed_running_cell() {
    let journal = Journal::new();
    let runner = journal.open();
    let mut slot = occupied();
    let image = slot.source.as_mut().unwrap();
    image.expires_at = now().unwrap() + 120;
    image.created_at = image.expires_at - snapshot::RETENTION;
    let launch = claim(&runner, &slot).unwrap();
    let received = now().unwrap();
    let started = received - 10;
    let receipt = |reply: &Value| launch.receipt(reply, started, received);
    let reply = json!({
        "request_id":launch.key, "snapshot_id":ID, "revision":4, "sha256":"a".repeat(64),
        "id":OTHER, "name":launch.name, "generation":1, "state":"running",
        "arch":"arm64", "trust":"private", "network":"none", "image":"ubuntu:24.04",
        "runtime":"firecracker", "disk_allocated_bytes":1_u64 << 30,
        "vcpu":1, "memory_mib":512, "disk_mib":1024,
        "max_run_seconds":300, "expires_at":started + 300
    });
    for field in reply.as_object().unwrap().keys() {
        let mut missing = reply.clone();
        missing.as_object_mut().unwrap().remove(field);
        assert_eq!(receipt(&missing).unwrap_err(), LAUNCH_RECOVER, "{field}");
    }
    for (field, wrong) in [
        ("request_id", json!(KEY)),
        ("snapshot_id", json!(format!("s-{PRIOR}"))),
        ("revision", json!(6)),
        ("revision", json!(4.0)),
        ("sha256", json!("b".repeat(64))),
        ("error", Value::Null),
        ("id", json!(CELL)),
        ("name", json!("sandbox-000000000000")),
        ("generation", json!(2)),
        ("state", json!("stopped")),
        ("image", json!("busybox")),
        ("arch", json!("amd64")),
        ("trust", json!("public")),
        ("runtime", json!("other")),
        ("disk_allocated_bytes", json!((1_u64 << 30) - 1)),
        ("disk_allocated_bytes", json!("1073741824")),
        ("network", json!("internet")),
        ("vcpu", json!(2)),
        ("memory_mib", json!(1024)),
        ("disk_mib", json!(4096)),
        ("max_run_seconds", json!(301)),
        ("expires_at", json!(started)),
        ("expires_at", json!(launch.image.expires_at)),
        ("expires_at", json!(started + 3600)),
    ] {
        let mut bad = reply.clone();
        bad[field] = wrong;
        assert_eq!(receipt(&bad).unwrap_err(), LAUNCH_RECOVER, "{field}");
    }
    // A lease with 290 seconds left is stale for an immediate reply, but valid
    // when the call itself took ten seconds.
    assert_eq!(
        launch.receipt(&reply, received, received).unwrap_err(),
        LAUNCH_RECOVER
    );
    assert_eq!(fs::read_dir(&journal.0).unwrap().count(), 1);
    let created = receipt(&reply).unwrap();
    assert_eq!(created.id, OTHER);
    assert_eq!(created.resources, Some(NANO));
    assert_eq!(created.max_run_seconds, 300);
    assert_eq!(created.expires_at, started + 300);
    assert!(created.expires_at > launch.image.expires_at);
    assert_eq!(
        journal.read(&format!("receipt-{}.json", launch.key)),
        json!(created)
    );
    assert_eq!(receipt(&reply).unwrap_err(), LAUNCH_RECOVER);
    assert_eq!(fs::read_dir(&journal.0).unwrap().count(), 2);
}
