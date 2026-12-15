use super::*;
use cells_core::schedule::Run;
use http_body_util::BodyExt;
use std::os::unix::{ffi::OsStringExt, fs::DirBuilderExt};

const ID: &str = "0123456789abcdef0123456789abcdef";
const START: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const CANCEL: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OTHER: &str = "cccccccccccccccccccccccccccccccc";
const CELL: &str = "c-dddddddddddddddddddddddddddddddd";

fn source() -> Source {
    Source::parse("builder", true, Some(ID.into()))
        .unwrap()
        .unwrap()
}

fn session(scope: Scope) -> Session {
    Session {
        dir: "/unused".into(),
        runner: "builder".into(),
        scope,
    }
}

fn bound() -> Session {
    session(Scope::Cell {
        id: CELL.into(),
        name: "sandbox-0123456789ab".into(),
        network: RunnerNetwork::None,
    })
}

// Synthetic metadata for testing the launcher's checks independently of
// the core workload allowlist and schedule clock.
fn plan() -> Plan {
    Plan {
        schedule_id: ID.into(),
        cell_id: CELL.into(),
        generation: 1,
        expires_at: 200,
        workload: "check-v1".into(),
        command_sha256: "e".repeat(64),
        interval_seconds: 10,
        count: 2,
    }
}

fn start() -> Change {
    Change::Start(Start {
        plan: plan(),
        request_id: START.into(),
    })
}

fn cancel() -> Change {
    Change::Cancel(Cancel {
        schedule_id: ID.into(),
        start_request_id: START.into(),
        request_id: CANCEL.into(),
    })
}

fn approved() -> Status {
    Status {
        plan: plan(),
        state: State::Approved,
        start_request_id: None,
        cancel_request_id: None,
        started_at: None,
        runs: vec![],
    }
}

fn active() -> Status {
    Status {
        state: State::Active,
        start_request_id: Some(START.into()),
        started_at: Some(100),
        runs: (1..=2)
            .map(|number| Run {
                number,
                due_at: 100 + number * 10,
                state: RunState::Pending,
                operation_id: None,
                admitted_at: None,
                exit_code: None,
            })
            .collect(),
        ..approved()
    }
}

#[test]
fn configuration_and_dispatch_require_the_same_named_runner() {
    for multi in [false, true] {
        assert!(Source::parse("builder", multi, None).unwrap().is_none());
    }
    for (name, multi) in [("builder", false), ("operator", true), ("bad/name", true)] {
        assert!(Source::parse(name, multi, Some(ID.into())).is_err());
    }
    for id in [
        OsString::new(),
        ID.to_uppercase().into(),
        format!("{ID} ").into(),
        OsString::from(&ID[..31]),
        OsString::from_vec(vec![0xff]),
    ] {
        assert!(Source::parse("builder", true, Some(id)).is_err());
    }
    let mut other = session(Scope::Runner);
    other.runner = "other".into();
    for (sandbox, schedules) in [
        (None, Some(source())),
        (Some(session(Scope::Runner)), None),
        (Some(other), Some(source())),
        (Some(session(Scope::Single)), Some(source())),
        (Some(bound()), Some(source())),
    ] {
        let tools = Tools {
            sandbox,
            schedules,
            ..Default::default()
        };
        assert_eq!(Source::from_tools(&tools).err().as_deref(), Some(DISABLED));
        assert!(
            tools
                .router()
                .list_all()
                .iter()
                .all(|t| !t.name.contains("schedule"))
        );
    }
}

#[test]
fn advertises_three_closed_tools_with_only_the_required_arguments() {
    let tools = Tools {
        sandbox: Some(session(Scope::Runner)),
        schedules: Some(source()),
        ..Default::default()
    };
    assert!(Source::from_tools(&tools).is_ok());
    assert_eq!(Cells::schedule_tools().list_all().len(), 3);
    let routes = tools.router().list_all();
    for (name, fields) in [
        ("cell_schedule", &[][..]),
        ("start_cell_schedule", &["plan", "request_id"][..]),
        (
            "cancel_cell_schedule",
            &["schedule_id", "start_request_id", "request_id"][..],
        ),
    ] {
        let tool = routes.iter().find(|t| t.name == name).unwrap();
        let read = fields.is_empty();
        let hints = tool.annotations.as_ref().unwrap();
        assert_eq!(hints.read_only_hint, Some(read));
        assert_eq!(hints.idempotent_hint, Some(read));
        assert_eq!(hints.destructive_hint, Some(!read));
        assert_eq!(hints.open_world_hint, Some(false));
        let schema = json!(tool.input_schema);
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(
            schema["properties"].as_object().map_or(0, |p| p.len()),
            fields.len()
        );
        for &field in fields {
            assert!(schema["properties"].get(field).is_some());
            assert!(
                schema["required"]
                    .as_array()
                    .unwrap()
                    .contains(&json!(field))
            );
        }
        let output = json!(tool.output_schema);
        assert_eq!(output["properties"].as_object().unwrap().len(), 6);
        assert!(output["properties"].get("runs").is_some());
    }
}

#[test]
fn only_named_inputs_and_an_exact_nested_plan_are_accepted_without_echo() {
    let read = serde_json::from_value::<Args<Empty>>;
    assert!(read(json!({})).is_ok());
    for value in [json!([]), Value::Null, json!({"schedule_id": ID})] {
        assert_eq!(read(value).err().unwrap().to_string(), INVALID);
    }
    let parse = serde_json::from_value::<Args<Start>>;
    let args = json!({"plan": plan(), "request_id": START});
    assert_eq!(parse(args.clone()).unwrap().0.plan, plan());
    let mut positional = args.clone();
    positional["plan"] = json!([ID, CELL, 1, 200, "check-v1", "e".repeat(64), 10, 2]);
    for value in [
        positional,
        json!([plan(), START]),
        json!({"plan": plan()}),
        json!({"request_id": START}),
    ] {
        assert_eq!(parse(value).err().unwrap().to_string(), INVALID);
    }
    for field in [
        "command",
        "runner",
        "interval_seconds",
        "count",
        "started_at",
    ] {
        let mut bad = args.clone();
        bad[field] = json!("private");
        assert_eq!(parse(bad).err().unwrap().to_string(), INVALID);
    }
    let mut extra = args.clone();
    extra["plan"]["command"] = json!("private");
    assert_eq!(parse(extra).err().unwrap().to_string(), INVALID);
    let duplicate = args
        .to_string()
        .replace(r#""count":2"#, r#""count":2,"count":3"#);
    assert!(serde_json::from_str::<Args<Start>>(&duplicate).is_err());
    let duplicate = format!(
        r#"{{"plan":{},"request_id":"{START}","request_id":"{OTHER}"}}"#,
        json!(plan())
    );
    assert!(serde_json::from_str::<Args<Start>>(&duplicate).is_err());
    let parse = serde_json::from_value::<Args<Cancel>>;
    for value in [
        json!([ID, START, CANCEL]),
        json!({"schedule_id": ID, "request_id": CANCEL}),
        json!({
            "schedule_id": ID, "start_request_id": START, "request_id": CANCEL, "cell_id": CELL
        }),
    ] {
        assert_eq!(parse(value).err().unwrap().to_string(), INVALID);
    }
}

#[test]
fn only_the_exact_approved_plan_can_be_started() {
    assert!(start().reviewed(&approved()));
    assert!(!start().reviewed(&active()));
    for (field, value) in [
        ("schedule_id", json!(OTHER)),
        ("cell_id", json!(format!("c-{OTHER}"))),
        ("generation", json!(2)),
        ("expires_at", json!(201)),
        ("workload", json!("other")),
        ("command_sha256", json!("a".repeat(64))),
        ("interval_seconds", json!(11)),
        ("count", json!(3)),
    ] {
        let mut changed = json!(plan());
        changed[field] = value;
        let mut current = approved();
        current.plan = serde_json::from_value(changed).unwrap();
        assert!(!start().reviewed(&current), "{field}");
    }
    for id in [ID, "../private", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"] {
        let change = Change::Start(Start {
            plan: plan(),
            request_id: id.into(),
        });
        assert!(!change.valid_for(&source()));
    }
}

#[test]
fn cancellation_requires_the_configured_schedule_and_three_distinct_keys() {
    let source = source();
    let args = json!({"schedule_id": ID, "start_request_id": START, "request_id": CANCEL});
    let valid = |value| {
        let Args(input) = serde_json::from_value::<Args<Cancel>>(value).unwrap();
        Change::Cancel(input).valid_for(&source)
    };
    assert!(valid(args.clone()));
    for (field, value) in [
        ("schedule_id", OTHER),
        ("start_request_id", ID),
        ("start_request_id", "bad"),
        ("request_id", START),
        ("request_id", ID),
        ("request_id", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        ("request_id", "../private"),
    ] {
        let mut bad = args.clone();
        bad[field] = json!(value);
        assert!(!valid(bad));
    }
    assert!(cancel().reviewed(&active()));
    assert!(!cancel().reviewed(&approved()));
    let mut other = active();
    other.start_request_id = Some(OTHER.into());
    assert!(!cancel().reviewed(&other));
    other = active();
    other.cancel_request_id = Some(CANCEL.into());
    assert!(!cancel().reviewed(&other));
}

#[tokio::test]
async fn fixed_routes_send_only_the_reviewed_fields_and_put_the_key_in_the_header() {
    let req = Source::request().unwrap();
    assert_eq!(req.method(), "GET");
    assert_eq!(req.uri().to_string(), "/v1/compute/schedule");
    assert_eq!(req.headers().len(), 1);
    assert_eq!(req.headers()["host"], NAME);
    assert!(
        req.into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty()
    );
    for (change, suffix, key, expected) in [
        (start(), "start", START, json!({"plan": plan()})),
        (
            cancel(),
            "cancel",
            CANCEL,
            json!({"schedule_id": ID, "start_request_id": START}),
        ),
    ] {
        let req = change.request().unwrap();
        assert_eq!(req.method(), "POST");
        assert_eq!(
            req.uri().to_string(),
            format!("/v1/compute/schedule/{suffix}")
        );
        assert_eq!(req.headers().len(), 3);
        assert_eq!(req.headers()["host"], NAME);
        assert_eq!(req.headers()["content-type"], "application/json");
        assert_eq!(req.headers()["idempotency-key"], key);
        let bytes = req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);
    }
}

#[test]
fn start_requires_the_same_running_cell_generation_lease_and_authority() {
    let cell = Cell {
        id: CELL.into(),
        name: None,
        generation: 1,
        expires_at: 200,
        state: "running".into(),
        image: "ubuntu:24.04".into(),
        network: "none".into(),
        max_run_seconds: 120,
        resources: None,
        #[cfg(feature = "containers")]
        isolation: None,
        #[cfg(feature = "containers")]
        limits: None,
    };
    let check = |s: &Session, c: &Cell| matches_cell(&source(), &plan(), s, c);
    assert!(check(&bound(), &cell));
    let mut wrong_runner = bound();
    wrong_runner.runner = "other".into();
    assert!(!check(&wrong_runner, &cell));
    assert!(!check(&session(Scope::Runner), &cell));
    for (field, value) in [
        ("id", json!(format!("c-{OTHER}"))),
        ("generation", json!(2)),
        ("expires_at", json!(201)),
        ("state", json!("stopped")),
        ("image", json!("busybox")),
        ("network", json!("internet")),
    ] {
        let mut bad = json!(cell);
        bad[field] = value;
        assert!(!check(&bound(), &serde_json::from_value(bad).unwrap()));
    }
}

#[test]
fn start_receipt_binds_the_key_state_and_first_due_time_to_the_post_window() {
    let check =
        |after: &Status, sent, received| start().confirms(&approved(), after, sent, received);
    assert!(check(&active(), 100, 100));
    assert!(check(&active(), 99, 101));
    for (sent, received) in [(0, 100), (101, 102), (98, 99), (100, 99)] {
        assert!(!check(&active(), sent, received));
    }
    let mut bad = active();
    bad.runs[0].state = RunState::Missed;
    assert!(!check(&bad, 100, 101));
    bad = active();
    bad.state = State::Completed;
    assert!(!check(&bad, 100, 101));
    bad = active();
    bad.start_request_id = Some(OTHER.into());
    assert!(!check(&bad, 100, 101));
    bad = active();
    bad.cancel_request_id = Some(CANCEL.into());
    assert!(!check(&bad, 100, 101));
    bad = active();
    bad.runs[0].due_at += 1;
    assert!(!check(&bad, 100, 101));
    bad.runs.clear();
    assert!(!check(&bad, 100, 101));
    bad = active();
    bad.started_at = Some(u64::MAX);
    assert!(!check(&bad, u64::MAX, u64::MAX));
}

#[test]
fn cancellation_receipt_must_echo_both_keys_and_preserve_the_start_time() {
    let mut after = active();
    after.state = State::Cancelled;
    after.cancel_request_id = Some(CANCEL.into());
    for run in &mut after.runs {
        run.state = RunState::Cancelled;
    }
    let check = |status: &Status| cancel().confirms(&active(), status, 0, 0);
    assert!(check(&after));
    for (field, value) in [
        ("state", json!("active")),
        ("start_request_id", json!(OTHER)),
        ("cancel_request_id", json!(OTHER)),
        ("started_at", json!(101)),
    ] {
        let mut bad = json!(after);
        bad[field] = value;
        assert!(!check(&serde_json::from_value(bad).unwrap()));
    }
}

#[test]
fn cancellation_preserves_settled_and_concurrently_finishing_runs() {
    let mut before = active();
    let r = &mut before.runs[0];
    r.state = RunState::Running;
    r.operation_id = Some(OTHER.into());
    r.admitted_at = Some(r.due_at);
    let reused = Change::Cancel(Cancel {
        schedule_id: ID.into(),
        start_request_id: START.into(),
        request_id: OTHER.into(),
    });
    assert!(!reused.reviewed(&before));
    assert!(cancel().reviewed(&before));
    let mut after = before.clone();
    after.state = State::Cancelled;
    after.cancel_request_id = Some(CANCEL.into());
    after.runs[1].state = RunState::Cancelled;
    assert!(cancel().confirms(&before, &after, 0, 0));
    after.runs[0].state = RunState::Passed;
    after.runs[0].exit_code = Some(0);
    assert!(cancel().confirms(&before, &after, 0, 0));
    before.runs[0] = after.runs[0].clone();
    let mut erased = active().runs[0].clone();
    erased.state = RunState::Cancelled;
    after.runs[0] = erased;
    assert!(!cancel().confirms(&before, &after, 0, 0));
}

#[test]
fn durable_claims_block_reused_keys_and_replays_with_fresh_keys() {
    let dir = env::temp_dir().join(format!("schedule-test-{}", job::key().unwrap()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let record = |change: Change, current: &Status| {
        let runner = Session {
            dir: dir.clone(),
            ..session(Scope::Runner)
        };
        let _lock = runner.try_lock_now().unwrap();
        change.record(&runner, current)
    };
    record(start(), &approved()).unwrap();
    assert_eq!(record(start(), &approved()).unwrap_err(), RECOVER);
    let mut other = approved();
    other.plan.schedule_id = OTHER.into();
    let reused = Change::Start(Start {
        plan: other.plan.clone(),
        request_id: START.into(),
    });
    assert_eq!(record(reused, &other).unwrap_err(), RECOVER);
    let replay = Change::Start(Start {
        plan: plan(),
        request_id: OTHER.into(),
    });
    assert_eq!(record(replay, &approved()).unwrap_err(), RECOVER);
    let mut another_start = active();
    another_start.start_request_id = Some(OTHER.into());
    let reused = Change::Cancel(Cancel {
        schedule_id: ID.into(),
        start_request_id: OTHER.into(),
        request_id: START.into(),
    });
    assert_eq!(record(reused, &another_start).unwrap_err(), RECOVER);
    record(cancel(), &active()).unwrap();
    assert_eq!(record(cancel(), &active()).unwrap_err(), RECOVER);
    let replay = Change::Cancel(Cancel {
        schedule_id: ID.into(),
        start_request_id: START.into(),
        request_id: OTHER.into(),
    });
    assert_eq!(record(replay, &active()).unwrap_err(), RECOVER);
    for (action, id) in [("start", START), ("cancel", CANCEL)] {
        let raw = fs::read(dir.join(format!("schedule-{id}.json"))).unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&raw).unwrap(),
            json!({
                "runner": "builder", "action": action, "plan": plan(),
                "start_request_id": START, "request_id": id
            })
        );
    }
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 4);
    fs::remove_dir_all(dir).unwrap();
}
