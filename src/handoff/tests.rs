use super::*;
use cells_core::handoff::State;
use http_body_util::BodyExt;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
};

const AT: u64 = 1_900_000_000;
const BIND: &str = "11111111111111111111111111111111";
const ID: &str = "22222222222222222222222222222222";
const OFFER: &str = "33333333333333333333333333333333";
const HASH: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

fn sender() -> Status {
    Status {
        binding_id: BIND.into(),
        cell_id: format!("c-{}", "a".repeat(32)),
        generation: 1,
        expires_at: AT + 180,
        revision: 1,
        role: Role::Sender,
        state: State::Sender,
        offer_id: None,
        offer_until: None,
        blocked: false,
    }
}

fn offered(role: Role) -> Status {
    Status {
        role,
        state: State::Offered,
        revision: 2,
        offer_id: Some(OFFER.into()),
        offer_until: Some(AT + 30),
        ..sender()
    }
}

#[test]
fn dispatch_and_discovery_expose_only_participant_tools() {
    let common = [
        "cell_handoff_status",
        "cell_handoff_result",
        "exec_handoff_cell",
    ];
    for (role, extra) in [
        (
            Role::Sender,
            &["offer_cell_handoff", "cancel_cell_handoff"][..],
        ),
        (Role::Recipient, &["accept_cell_handoff"][..]),
    ] {
        let tools = Handoff::router(role).list_all();
        assert_eq!(tools.len(), common.len() + extra.len());
        for name in common.iter().chain(extra) {
            let tool = tools.iter().find(|t| t.name == *name).unwrap();
            let read = common[..2].contains(name);
            let hints = tool.annotations.as_ref().unwrap();
            assert_eq!(hints.read_only_hint, Some(read));
            assert_eq!(hints.idempotent_hint, Some(read));
            assert_eq!(hints.destructive_hint, Some(!read));
            let schema = json!(tool.input_schema);
            assert_eq!(schema["type"], "object");
            assert_eq!(schema["additionalProperties"], false);
        }
    }
}

#[test]
fn input_objects_reject_positional_extra_and_mistyped_fields() {
    assert!(serde_json::from_value::<Object<Empty>>(json!({})).is_ok());
    assert!(serde_json::from_value::<Object<Empty>>(json!([])).is_err());
    assert!(serde_json::from_value::<Object<Lookup>>(json!([ID])).is_err());
    assert!(
        serde_json::from_str::<Object<Lookup>>(r#"{"request_id":"a","request_id":"b"}"#).is_err()
    );
    let args = json!({"request_id":ID, "revision":1, "command":"abc"});
    let parse = |v| serde_json::from_value::<Object<Exec>>(v).is_ok();
    assert!(parse(args.clone()));
    assert!(!parse(json!([ID, 1, "abc"])));
    for name in [
        "role",
        "binding_id",
        "cell_id",
        "generation",
        "host",
        "url",
        "offer_id",
    ] {
        let mut bad = args.clone();
        bad[name] = json!("extra");
        assert!(!parse(bad));
    }
    for rev in [json!("1"), json!(1.0), json!(-1), Value::Null] {
        let mut bad = args.clone();
        bad["revision"] = rev;
        assert!(!parse(bad));
    }
}

#[tokio::test]
async fn only_fixed_routes_and_exact_json_bodies() {
    assert!(get_request(Some("../escape")).is_err());
    for (id, path) in [
        (None, "/v1/handoff".to_owned()),
        (Some(ID), format!("/v1/handoff/results/{ID}")),
    ] {
        let req = get_request(id).unwrap();
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri().path(), path);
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
    }
    for (s, change, path, mut expected) in [
        (
            sender(),
            Change::Exec("abc"),
            "/v1/handoff/exec",
            json!({"command":"abc"}),
        ),
        (
            sender(),
            Change::Offer(AT + 1),
            "/v1/handoff/offer",
            json!({"offer_until":AT + 1}),
        ),
        (
            offered(Role::Sender),
            Change::Cancel(OFFER),
            "/v1/handoff/cancel",
            json!({"offer_id":OFFER}),
        ),
        (
            offered(Role::Recipient),
            Change::Accept(OFFER),
            "/v1/handoff/accept",
            json!({"offer_id":OFFER}),
        ),
    ] {
        let rev = s.revision;
        let (_, req) = prepare(s, HASH, ID, rev, change, AT).unwrap();
        assert_eq!(req.method(), "POST");
        assert_eq!(req.uri(), path);
        assert_eq!(req.headers().len(), 3);
        assert_eq!(req.headers()["host"], NAME);
        assert_eq!(req.headers()["content-type"], "application/json");
        assert_eq!(req.headers()["idempotency-key"], ID);
        expected["binding_id"] = json!(BIND);
        expected["revision"] = json!(rev);
        let raw = req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(serde_json::from_slice::<Value>(&raw).unwrap(), expected);
    }
}

#[test]
fn status_may_change_state_but_never_identity_or_lease() {
    let original = sender();
    let check = |v: Value| {
        status(
            v.to_string().as_bytes(),
            BIND,
            Role::Sender,
            Some(&original),
        )
    };
    let next = offered(Role::Sender);
    assert_eq!(check(json!(next)), Ok(next));
    for (field, value) in [
        ("binding_id", json!(OFFER)),
        ("role", json!("recipient")),
        ("cell_id", json!(format!("c-{BIND}"))),
        ("generation", json!(2)),
        ("expires_at", json!(AT + 179)),
        ("expires_at", json!(AT + 181)),
    ] {
        let mut bad = json!(original);
        bad[field] = value;
        assert_eq!(check(bad), Err(INVALID), "{field}");
    }
}

#[test]
fn require_current_revision_role_offer_and_deadlines() {
    let ok = |s: Status, c: Change<'_>| prepare(s.clone(), HASH, ID, s.revision, c, AT).is_ok();
    for (delta, valid) in [(0, false), (1, true), (120, true), (121, false)] {
        assert_eq!(ok(sender(), Change::Offer(AT + delta)), valid);
    }
    let short = Status {
        expires_at: AT + 10,
        ..sender()
    };
    assert!(ok(short.clone(), Change::Offer(AT + 10)));
    assert!(!ok(short, Change::Offer(AT + 11)));
    assert!(!ok(
        Status {
            blocked: true,
            ..sender()
        },
        Change::Exec("abc")
    ));
    assert!(!ok(offered(Role::Sender), Change::Accept(OFFER)));
    assert!(!ok(offered(Role::Recipient), Change::Cancel(OFFER)));
    assert!(!ok(offered(Role::Recipient), Change::Accept(BIND)));
    assert!(!ok(sender(), Change::Exec(&"a".repeat(1025))));
    assert!(
        prepare(
            offered(Role::Recipient),
            HASH,
            ID,
            2,
            Change::Accept(OFFER),
            AT + 30
        )
        .is_err()
    );
    assert!(prepare(sender(), HASH, ID, 2, Change::Exec("abc"), AT).is_err());
    assert!(prepare(sender(), HASH, "bad", 1, Change::Exec("abc"), AT).is_err());
    assert!(prepare(sender(), HASH, BIND, 1, Change::Exec("true"), AT).is_err());
    assert!(
        prepare(
            offered(Role::Recipient),
            HASH,
            OFFER,
            2,
            Change::Accept(OFFER),
            AT
        )
        .is_err()
    );
}

fn receipt() -> Receipt {
    Receipt {
        binding_id: BIND.into(),
        cell_id: sender().cell_id,
        generation: 1,
        expires_at: AT + 180,
        revision: 1,
        role: Role::Sender,
        request_id: ID.into(),
        action: Action::Exec,
        outcome: Outcome::Confirmed,
        offer_id: None,
        offer_until: None,
        command_sha256: Some(HASH.into()),
        exit_code: Some(0),
    }
}

#[test]
fn require_full_correlated_exec_reply_but_allow_historical_receipts_after_revocation() {
    let (intent, _) = prepare(sender(), HASH, ID, 1, Change::Exec("abc"), AT).unwrap();
    let reply = json!(ExecReply {
        receipt: receipt(),
        untrusted_output: "untrusted".into()
    });
    let verify = |v: &Value| {
        intent
            .confirmed(v.to_string().as_bytes())
            .map(|(reply, _)| reply)
    };
    assert_eq!(verify(&reply), Some(reply.clone()));
    assert!(verify(&reply["receipt"]).is_none());
    for (field, value) in [
        ("request_id", json!(OFFER)),
        ("binding_id", json!(OFFER)),
        ("action", json!("accept")),
        ("role", json!("recipient")),
        ("cell_id", json!(format!("c-{OFFER}"))),
        ("generation", json!(2)),
        ("expires_at", json!(AT + 181)),
        ("revision", json!(2)),
        ("outcome", json!("unconfirmed")),
        ("command_sha256", json!("f".repeat(64))),
        ("offer_id", json!(OFFER)),
        ("unexpected", json!(true)),
    ] {
        let mut bad = reply.clone();
        bad["receipt"][field] = value;
        assert!(verify(&bad).is_none(), "{field}");
    }
    let revoked = Status {
        state: State::Revoked,
        revision: 4,
        ..sender()
    };
    assert!(own_receipt(&revoked, ID, &receipt()));
    assert!(!own_receipt(&revoked, OFFER, &receipt()));
    assert!(prepare(revoked, HASH, OFFER, 4, Change::Exec("abc"), AT).is_err());
}

#[test]
fn transitions_advance_once_and_bind_the_specific_offer() {
    for (s, op, action, offer) in [
        (sender(), Change::Offer(AT + 30), Action::Offer, ID),
        (
            offered(Role::Recipient),
            Change::Accept(OFFER),
            Action::Accept,
            OFFER,
        ),
        (
            offered(Role::Sender),
            Change::Cancel(OFFER),
            Action::Cancel,
            OFFER,
        ),
    ] {
        let (intent, _) = prepare(s.clone(), HASH, ID, s.revision, op, AT).unwrap();
        let mut r = Receipt {
            action,
            role: s.role,
            revision: s.revision + 1,
            offer_id: Some(offer.into()),
            offer_until: Some(AT + 30),
            command_sha256: None,
            exit_code: None,
            ..receipt()
        };
        assert_eq!(
            intent.confirmed(&serde_json::to_vec(&r).unwrap()),
            Some((json!(r), r.clone()))
        );
        r.revision = s.revision;
        assert!(!intent.matches(&r));
        r.revision += 1;
        r.offer_until = Some(AT + 31);
        assert!(!intent.matches(&r));
        r.offer_until = Some(AT + 30);
        r.offer_id = Some(BIND.into());
        assert!(!intent.matches(&r));
    }
}

#[test]
fn journal_pins_private_directory_and_fences_both_old_and_fresh_keys_after_restart() {
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = env::temp_dir().join(format!("handoff-{}-{nonce}", std::process::id()));
    let private = |p: &Path| fs::DirBuilder::new().mode(0o700).create(p).unwrap();
    private(&root);
    let _scratch = Scratch(root.clone());
    let path = root.join("journal");
    let other = root.join("other");
    private(&other);
    assert!(Journal::open(Path::new("relative"), &other).is_err());
    assert!(Journal::open(&path, &other).is_err());
    assert!(Journal::open(&other.join("."), &other).is_err());
    private(&path);
    let alias = root.join("alias");
    symlink(&path, &alias).unwrap();
    assert!(Journal::open(&alias.join("."), &other).is_err());
    let journal = Journal::open(&path, &other).unwrap();
    let make = |id: &str| {
        prepare(sender(), HASH, id, 1, Change::Exec("never store this"), AT)
            .unwrap()
            .0
    };
    let intent = make(ID);
    {
        let _lock = journal.begin(ID).unwrap();
        assert!(journal.lock().is_err());
        journal.claim(&intent).unwrap();
    }
    let stored = fs::read_to_string(path.join(format!("{ID}.json"))).unwrap();
    assert!(!stored.contains("never store this"));
    let saved: Intent = serde_json::from_str(&stored).unwrap();
    assert_eq!(saved.command_sha256, intent.command_sha256);
    let reopened = Journal::open(&path, &other).unwrap();
    assert_eq!(reopened.begin(OFFER).unwrap_err(), reconcile(ID));
    assert_eq!(reopened.begin(ID).unwrap_err(), reconcile(ID));
    assert!(reopened.verify_result(HASH, &receipt()).is_err());
    let mut r = Receipt {
        command_sha256: intent.command_sha256.clone(),
        outcome: Outcome::Unconfirmed,
        exit_code: None,
        ..receipt()
    };
    reopened.verify_result(HASH, &r).unwrap();
    assert_eq!(reopened.begin(OFFER).unwrap_err(), reconcile(ID));
    r.outcome = Outcome::Confirmed;
    r.exit_code = Some(0);
    assert!(reopened.verify_result(&"f".repeat(64), &r).is_err());
    assert_eq!(reopened.begin(OFFER).unwrap_err(), reconcile(ID));
    reopened.verify_result(HASH, &r).unwrap();
    assert_eq!(reopened.begin(ID).unwrap_err(), reconcile(ID));
    let again = Journal::open(&path, &other).unwrap();
    again.verify_result(HASH, &r).unwrap();
    let mut changed = r.clone();
    changed.exit_code = Some(1);
    assert!(again.verify_result(HASH, &changed).is_err());
    changed.exit_code = None;
    changed.outcome = Outcome::Unconfirmed;
    assert!(again.verify_result(HASH, &changed).is_err());
    let historical = Journal::open(&other, &path).unwrap();
    historical.verify_result(HASH, &r).unwrap();
    assert_eq!(historical.begin(ID).unwrap_err(), reconcile(ID));
    let _lock = reopened.begin(OFFER).unwrap();
    assert_eq!(reopened.claim(&intent), Err(reconcile(ID)));
    reopened.claim(&make(OFFER)).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(journal.check().is_err());
    fs::rename(&path, root.join("old")).unwrap();
    private(&path);
    assert!(journal.check().is_err());
}
