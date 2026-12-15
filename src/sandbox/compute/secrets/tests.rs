use super::*;
use std::os::unix::{ffi::OsStringExt, fs::DirBuilderExt};

const ID: &str = "0123456789abcdef0123456789abcdef";
const KEY: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const OTHER: &str = "cccccccccccccccccccccccccccccccc";
const CELL: &str = "c-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn source() -> Source {
    Source::parse("builder", true, Some(WORKLOAD.into()))
        .unwrap()
        .unwrap()
}

fn session(scope: Scope) -> Session {
    Session {
        runner: "builder".into(),
        dir: "/unused".into(),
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

fn args() -> Value {
    json!({
        "approval_id": ID, "cell_id": CELL, "generation": 1,
        "expires_at": 170, "valid_until": 160, "request_id": KEY
    })
}

fn approval() -> Value {
    json!({
        "approval_id": ID, "runner": "builder", "workload": "verify-synthetic-v1",
        "cell_id": CELL, "generation": 1, "expires_at": 170, "valid_until": 160
    })
}

fn parse(value: Value, at: u64) -> Result<Intent, String> {
    let Args(input) = serde_json::from_value(value).map_err(|e| e.to_string())?;
    Intent::new(&source(), input, at)
}

fn intent() -> Intent {
    parse(args(), 100).unwrap()
}

#[test]
fn configuration_is_explicit_and_policy_is_exact() {
    for multi in [false, true] {
        assert!(Source::parse("builder", multi, None).unwrap().is_none());
    }
    for (runner, multi) in [
        ("builder", false),
        ("operator", true),
        ("", true),
        ("bad/name", true),
    ] {
        assert!(Source::parse(runner, multi, Some(WORKLOAD.into())).is_err());
    }
    for value in [
        OsString::new(),
        "true".into(),
        format!("{WORKLOAD} ").into(),
        OsString::from_vec(vec![0xff]),
    ] {
        assert!(Source::parse("builder", true, Some(value)).is_err());
    }
    let policy = json!({"runner": "builder", "workload": WORKLOAD});
    source().check_policy(&policy).unwrap();
    for bad in [
        json!(["builder", WORKLOAD]),
        json!({"runner": "builder"}),
        json!({"runner": "other", "workload": WORKLOAD}),
        json!({"runner": "builder", "workload": "unknown"}),
        json!({"runner": "builder", "workload": WORKLOAD, "detail": "private"}),
    ] {
        assert_eq!(source().check_policy(&bad).unwrap_err(), POLICY);
    }
}

#[test]
fn only_the_configured_runner_discovers_two_closed_tools() {
    let routes = |sandbox, secrets| {
        Tools {
            sandbox,
            secrets,
            ..Default::default()
        }
        .router()
        .list_all()
    };
    let mut other = session(Scope::Runner);
    other.runner = "other".into();
    for tools in [
        routes(None, Some(source())),
        routes(Some(session(Scope::Runner)), None),
        routes(Some(other), Some(source())),
        routes(Some(session(Scope::Single)), Some(source())),
        routes(Some(bound(CELL)), Some(source())),
    ] {
        assert!(tools.iter().all(|t| !t.name.contains("secret")));
    }
    let tools = routes(Some(session(Scope::Runner)), Some(source()));
    assert_eq!(
        tools.iter().filter(|t| t.name.contains("secret")).count(),
        2
    );
    for (name, fields, read) in [
        ("verify_cell_secret", args(), false),
        ("cell_secret_result", json!({"approval_id": ID}), true),
    ] {
        let tool = tools.iter().find(|t| t.name == name).unwrap();
        let hints = tool.annotations.as_ref().unwrap();
        assert_eq!(hints.read_only_hint, Some(read));
        assert_eq!(hints.destructive_hint, Some(!read));
        assert_eq!(hints.idempotent_hint, Some(read));
        assert_eq!(hints.open_world_hint, Some(false));
        let schema = json!(tool.input_schema);
        let expected = fields.as_object().unwrap();
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(
            schema["properties"].as_object().unwrap().len(),
            expected.len()
        );
        for key in expected.keys() {
            assert!(schema["properties"].get(key).is_some());
            assert!(schema["required"].as_array().unwrap().contains(&json!(key)));
        }
        let output = json!(tool.output_schema);
        assert_eq!(output["additionalProperties"], false);
        assert_eq!(output["properties"].as_object().unwrap().len(), 3);
        assert_eq!(output["required"].as_array().unwrap().len(), 3);
        let metadata = &output["properties"]["approval"];
        assert_eq!(metadata["additionalProperties"], false);
        assert_eq!(metadata["required"].as_array().unwrap().len(), 7);
        assert_eq!(metadata["properties"]["workload"]["const"], WORKLOAD);
    }
}

#[test]
fn verify_requires_exact_flat_metadata_distinct_keys_and_an_active_window() {
    assert_eq!(json!(intent().approval), approval());
    assert!(parse(args(), 159).is_ok());
    for at in [0, 99, 160, 170] {
        assert!(parse(args(), at).is_err());
    }
    assert!(parse(json!([ID, CELL, 1, 170, 160, KEY]), 100).is_err());
    for field in args().as_object().unwrap().keys() {
        let mut bad = args();
        bad.as_object_mut().unwrap().remove(field);
        assert!(parse(bad, 100).is_err(), "{field}");
    }
    for (field, value) in [
        ("runner", json!("builder")),
        ("workload", json!(WORKLOAD)),
        ("approval", approval()),
        ("command", json!("private")),
        ("private", json!(true)),
        ("approval_id", json!(ID.to_uppercase())),
        ("cell_id", json!("../private")),
        ("generation", json!(1.0)),
        ("generation", json!(2)),
        ("expires_at", json!(169)),
        ("valid_until", json!(u64::MAX)),
        ("request_id", json!(ID)),
        ("request_id", json!("../private")),
    ] {
        let mut bad = args();
        bad[field] = value;
        assert_eq!(parse(bad, 100).err().unwrap(), INVALID, "{field}");
    }
}

#[test]
fn result_input_rejects_positional_duplicate_and_extra_arguments_without_echo() {
    let parse = serde_json::from_value::<Args<ResultInput>>;
    assert_eq!(parse(json!({"approval_id": ID})).unwrap().0.approval_id, ID);
    for value in [
        json!([ID]),
        json!({}),
        json!({"approval_id": 1}),
        json!({"approval_id": "../private"}),
        json!({"approval_id": ID.to_uppercase()}),
        json!({"approval_id": ID, "request_id": KEY}),
        json!({"approval_id": ID, "private": "private"}),
    ] {
        assert_eq!(parse(value).err().unwrap().to_string(), INVALID);
    }
    let duplicate = format!(r#"{{"approval_id":"{ID}","approval_id":"{OTHER}"}}"#);
    assert!(serde_json::from_str::<Args<ResultInput>>(&duplicate).is_err());
}

#[test]
fn only_the_owned_running_isolated_boot_with_the_exact_lease_matches() {
    let cell = Cell {
        id: CELL.into(),
        name: None,
        generation: 1,
        state: "running".into(),
        image: "ubuntu:24.04".into(),
        network: "none".into(),
        expires_at: 170,
        max_run_seconds: 120,
        resources: None,
        #[cfg(feature = "containers")]
        isolation: None,
        #[cfg(feature = "containers")]
        limits: None,
    };
    let request = intent();
    let owner = bound(CELL);
    request.check_cell(&owner, &cell).unwrap();
    let mut other = bound(CELL);
    other.runner = "other".into();
    for wrong in [
        other,
        session(Scope::Single),
        session(Scope::Runner),
        bound(&format!("c-{OTHER}")),
    ] {
        assert_eq!(request.check_cell(&wrong, &cell).unwrap_err(), TARGET);
    }
    for (field, value) in [
        ("id", json!(format!("c-{OTHER}"))),
        ("generation", json!(2)),
        ("expires_at", json!(171)),
        ("state", json!("stopped")),
        ("image", json!("busybox")),
        ("network", json!("internet")),
        ("network", json!("project")),
    ] {
        let mut bad = json!(cell);
        bad[field] = value;
        let changed = serde_json::from_value(bad).unwrap();
        assert_eq!(request.check_cell(&owner, &changed).unwrap_err(), TARGET);
    }
}

#[test]
fn durable_claims_fence_both_the_request_and_approval_after_restart() {
    let dir = env::temp_dir().join(format!("secret-test-{}", job::key().unwrap()));
    fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let open = || Session {
        dir: dir.clone(),
        ..session(Scope::Runner)
    };
    let request = intent();
    let approved = |request: &Intent| Report {
        approval: request.approval.clone(),
        state: State::Approved,
        request_id: None,
    };
    let runner = open();
    let mut report = approved(&request);
    assert!(request.record(&runner, &report, 160).is_err());
    for state in [
        State::Revoked,
        State::Expired,
        State::Unconfirmed,
        State::Verified,
    ] {
        report.state = state;
        report.request_id =
            matches!(state, State::Unconfirmed | State::Verified).then(|| KEY.to_owned());
        assert!(request.record(&runner, &report, 100).is_err());
    }
    report = approved(&request);
    report.approval.expires_at += 1;
    assert!(request.record(&runner, &report, 100).is_err());
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);

    request.record(&runner, &approved(&request), 159).unwrap();
    // Crossing the deadline during sync leaves both claims in place.
    assert_eq!(request.post_body(160).unwrap_err(), RECOVER);
    let stored = |file: &str| {
        let raw = fs::read(dir.join(file)).unwrap();
        serde_json::from_slice::<Value>(&raw).unwrap()
    };
    let by_key = format!("secret-{KEY}.json");
    assert_eq!(
        stored(&by_key),
        json!({"request_id": KEY, "approval": approval()})
    );
    assert_eq!(
        stored(&format!("secret-approval-{ID}.json")),
        json!({"request_id": KEY})
    );
    assert_eq!(
        request
            .record(&open(), &approved(&request), 100)
            .unwrap_err(),
        RECOVER
    );
    for field in ["request_id", "approval_id"] {
        let mut retry = args();
        retry[field] = json!(OTHER);
        let retry = parse(retry, 100).unwrap();
        assert_eq!(
            retry.record(&open(), &approved(&retry), 100).unwrap_err(),
            RECOVER
        );
    }
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
    assert_eq!(stored(&by_key), json!(request));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn post_body_contains_only_the_still_active_approval() {
    let request = intent();
    assert_eq!(request.post_body(159).unwrap(), approval());
    for sent in [0, 99, 160, 170] {
        assert_eq!(request.post_body(sent).unwrap_err(), RECOVER);
    }
}

#[test]
fn success_requires_a_timely_exact_receipt_and_never_echoes_diagnostics() {
    let reply = json!({"approval": approval(), "request_id": KEY, "outcome": "verified"});
    assert_eq!(json!(intent().confirmed(&reply, 100, 159).unwrap()), reply);
    for received in [0, 99, 160, 170] {
        assert_eq!(
            intent().confirmed(&reply, 100, received).unwrap_err(),
            RECOVER
        );
    }
    for (field, value) in [
        ("request_id", json!(OTHER)),
        ("outcome", json!("private")),
        ("diagnostic", json!("private")),
        ("error", Value::Null),
    ] {
        let mut bad = reply.clone();
        bad[field] = value;
        assert_eq!(intent().confirmed(&bad, 100, 101).unwrap_err(), RECOVER);
    }
    let mut bad = reply;
    bad["approval"]["expires_at"] = json!(171);
    assert_eq!(intent().confirmed(&bad, 100, 101).unwrap_err(), RECOVER);
}

#[test]
fn historical_reports_require_exact_metadata_and_a_state_specific_key() {
    let source = source();
    let read = |value: &Value| source.check_report(ID, value);
    for state in ["approved", "revoked", "expired", "unconfirmed", "verified"] {
        let used = matches!(state, "unconfirmed" | "verified");
        let mut value = json!({
            "approval": approval(), "state": state, "request_id": used.then_some(KEY)
        });
        assert_eq!(json!(read(&value).unwrap()), value);
        for wrong in [json!((!used).then_some(KEY)), json!(ID), json!("private")] {
            value["request_id"] = wrong;
            assert_eq!(read(&value).unwrap_err(), UNAVAILABLE);
        }
        value.as_object_mut().unwrap().remove("request_id");
        assert_eq!(read(&value).unwrap_err(), UNAVAILABLE);
    }
    let report = json!({"approval": approval(), "state": "verified", "request_id": KEY});
    assert_eq!(
        source.check_report(OTHER, &report).unwrap_err(),
        UNAVAILABLE
    );
    for (field, wrong) in [
        ("runner", json!("other")),
        ("workload", json!("other")),
        ("approval_id", json!(OTHER)),
        ("generation", json!(2)),
        ("valid_until", json!(161)),
        ("diagnostic", json!("private")),
    ] {
        let mut bad = report.clone();
        bad["approval"][field] = wrong;
        assert_eq!(read(&bad).unwrap_err(), UNAVAILABLE, "{field}");
    }
    for (field, wrong) in [
        ("state", json!("private")),
        ("state", json!({"verified": null})),
        ("detail", json!("private")),
        (
            "approval",
            json!([ID, "builder", WORKLOAD, CELL, 1, 170, 160]),
        ),
    ] {
        let mut bad = report.clone();
        bad[field] = wrong;
        assert_eq!(read(&bad).unwrap_err(), UNAVAILABLE, "{field}");
    }
    assert!(read(&json!([approval(), "verified", KEY])).is_err());
}
