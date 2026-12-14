use super::*;
use crate::project::tests::{Fixture, request};

#[test]
fn worker_is_exclusive_and_does_not_restart_a_claim() {
    let f = Fixture::new();
    let project = f.project();
    let lock = acquire(&project).unwrap();
    assert!(acquire(&project).is_err());
    drop(lock);
    let _lock = acquire(&project).unwrap();
    let input = request(&project);
    let pending = Pending {
        task_id: input.task_id.clone(),
        plan_sha256: input.plan_sha256.clone(),
        claim_id: "2".repeat(32),
    };
    assert!(Pending::restore(&project).unwrap().is_none());
    job::persist(
        &project.dir,
        PENDING,
        &serde_json::to_vec(&pending).unwrap(),
    )
    .unwrap();
    let mut restored = Pending::restore(&project).unwrap().unwrap();
    let dir = project.task(&input.task_id).unwrap();
    assert!(restored.report(&project, &dir).unwrap().is_none());
    assert!(!dir.exists());
    let plan = project
        .plan(&input, dir.clone(), Some(&pending.claim_id))
        .unwrap();
    let intent: Value =
        serde_json::from_slice(&read(&dir.join("intent.json"), 65536).unwrap()).unwrap();
    assert_eq!(intent["run"], plan.keys.run);
    assert_eq!(intent["delete"], plan.keys.delete);
    assert_eq!(intent["claim_id"], pending.claim_id);
    assert!(restored.report(&project, &dir).unwrap().is_none());
    let body = json!({"task_id":input.task_id,"plan_sha256":project.digest(),"revision":project.manifest.revision,
           "sha256":project.manifest.sha256,"cell_id":format!("c-{}","3".repeat(32)),"generation":1,
           "steps":[],"artifacts":[],"missing":[],"cleanup_verified":true});
    job::persist(&dir, "report.json", body.to_string().as_bytes()).unwrap();
    assert!(
        !restored
            .report(&project, &dir)
            .unwrap()
            .unwrap()
            .cleanup_verified
    );
    restored.claim_id = "4".repeat(32);
    assert!(restored.report(&project, &dir).is_err());
    let mut changed = project.clone();
    changed.manifest.steps.reverse();
    assert!(Pending::restore(&changed).is_err());
}

const IMMEDIATE: [Duration; 3] = [Duration::ZERO; 3];

fn ready(project: &Project) -> (Pending, PathBuf) {
    let input = request(project);
    let pending = Pending {
        task_id: input.task_id.clone(),
        plan_sha256: input.plan_sha256.clone(),
        claim_id: "2".repeat(32),
    };
    job::persist(
        &project.dir,
        PENDING,
        &serde_json::to_vec(&pending).unwrap(),
    )
    .unwrap();
    let dir = project.task(&input.task_id).unwrap();
    project
        .plan(&input, dir.clone(), Some(&pending.claim_id))
        .unwrap();
    let body = json!({"task_id":input.task_id,"plan_sha256":project.digest(),
        "revision":project.manifest.revision,"sha256":project.manifest.sha256,
        "cell_id":format!("c-{}","3".repeat(32)), "generation":1,"steps":[],
        "artifacts":[],"missing":[],"cleanup_verified":false});
    job::persist(&dir, "report.json", body.to_string().as_bytes()).unwrap();
    (pending, dir)
}

async fn blocked(project: &Project) {
    let restart = Pending::restore(project).unwrap().unwrap();
    let delivered = restart
        .deliver(
            project,
            async |_: &Value| panic!("Must not send a finish"),
            IMMEDIATE,
        )
        .await;
    assert!(delivered.is_err());
    assert!(Pending::restore(project).unwrap().is_some());
}

#[tokio::test]
async fn restart_retains_claim_until_journals_are_readable() {
    let f = Fixture::new();
    let project = f.project();
    let (pending, dir) = ready(&project);
    let report = dir.join("report.json");
    let bytes = fs::read(&report).unwrap();
    fs::write(&report, b"{").unwrap();
    blocked(&project).await;
    fs::remove_file(&report).unwrap();
    fs::create_dir(&report).unwrap();
    blocked(&project).await;
    fs::remove_dir(&report).unwrap();
    fs::write(&report, &bytes).unwrap();
    for name in ["cleanup.json", "failure.json"] {
        fs::write(dir.join(name), b"{}").unwrap();
        blocked(&project).await;
        fs::remove_file(dir.join(name)).unwrap();
    }
    assert!(!dir.join("delivery.json").exists());
    let restart = Pending::restore(&project).unwrap().unwrap();
    restart
        .deliver(
            &project,
            async |body: &Value| {
                assert_eq!(body["claim_id"], pending.claim_id);
                assert_eq!(body["report"]["task_id"], pending.task_id);
                Ok(json!({"ok":true}))
            },
            IMMEDIATE,
        )
        .await
        .unwrap();
    assert!(Pending::restore(&project).unwrap().is_none());
}

#[tokio::test]
async fn only_a_definitive_rejection_allows_one_fallback() {
    for (status, success) in [
        (StatusCode::BAD_REQUEST, true),
        (StatusCode::CONFLICT, false),
    ] {
        let f = Fixture::new();
        let project = f.project();
        let (pending, dir) = ready(&project);
        let report = fs::read(dir.join("report.json")).unwrap();
        let mut bodies = vec![];
        let result = pending
            .deliver(
                &project,
                async |body: &Value| {
                    bodies.push(body.clone());
                    match bodies.len() {
                        1 => Err(status),
                        2 if success => Ok(json!({"ok":true})),
                        2 => Err(StatusCode::BAD_GATEWAY),
                        _ => panic!("Fallback retried"),
                    }
                },
                IMMEDIATE,
            )
            .await;
        assert_eq!(result.is_ok(), success);
        assert_eq!(bodies.len(), 2);
        assert!(bodies[0]["report"].is_object());
        assert_eq!(
            bodies[1],
            json!({"claim_id":pending.claim_id,"report":null})
        );
        assert_eq!(report, fs::read(dir.join("report.json")).unwrap());
        assert!(dir.join("rejection.json").is_file());
        if success {
            assert!(Pending::restore(&project).unwrap().is_none());
        } else {
            blocked(&project).await;
        }
    }
}

#[tokio::test]
async fn ambiguous_delivery_only_retries_the_identical_result_across_restarts() {
    let f = Fixture::new();
    let project = f.project();
    let (pending, dir) = ready(&project);
    let mut bodies = Vec::new();
    let result = pending
        .deliver(
            &project,
            async |body: &Value| {
                bodies.push(body.clone());
                Err(StatusCode::SERVICE_UNAVAILABLE)
            },
            IMMEDIATE,
        )
        .await;
    assert!(result.is_err());
    assert_eq!(bodies.len(), 3);
    assert!(
        bodies
            .iter()
            .all(|b| b == &bodies[0] && b["report"].is_object())
    );
    let restart = Pending::restore(&project).unwrap().unwrap();
    let result = restart
        .deliver(
            &project,
            async |body: &Value| {
                assert_eq!(&bodies[0], body);
                Err(StatusCode::CONFLICT)
            },
            IMMEDIATE,
        )
        .await;
    assert!(result.is_err());
    assert!(!dir.join("rejection.json").exists());
    let path = dir.join("report.json");
    let original = fs::read(&path).unwrap();
    fs::remove_file(&path).unwrap();
    blocked(&project).await;
    fs::write(&path, original).unwrap();
    let restart = Pending::restore(&project).unwrap().unwrap();
    restart
        .deliver(
            &project,
            async |body: &Value| {
                assert_eq!(&bodies[0], body);
                Ok(json!({"ok":true}))
            },
            IMMEDIATE,
        )
        .await
        .unwrap();
    assert!(Pending::restore(&project).unwrap().is_none());
}

#[test]
fn grant_denial_and_outage_never_turn_into_a_busy_loop() {
    let denied = Err(StatusCode::FORBIDDEN);
    let unavailable = Err(StatusCode::SERVICE_UNAVAILABLE);
    let empty = Ok(json!({"task":null}));
    assert_eq!(next_poll(0, &denied, false), None);
    assert_eq!(next_poll(0, &denied, true), Some(300));
    assert_eq!(next_poll(300, &unavailable, true), Some(30));
    assert_eq!(next_poll(0, &unavailable, true), Some(2));
    assert_eq!(next_poll(2, &unavailable, true), Some(4));
    assert_eq!(next_poll(30, &empty, true), Some(10));
    assert_eq!(next_poll(10, &Ok(json!({"task":{}})), true), Some(2));
    assert_eq!(next_poll(10, &empty, false), Some(2));
    assert_eq!(next_poll(10, &Err(StatusCode::BAD_REQUEST), true), None);
}

#[test]
fn invalid_or_conflicting_claim_never_replaces_a_pending_receipt() {
    let f = Fixture::new();
    let project = f.project();
    let id = "4".repeat(32);
    let mut claim = json!({"task_id":id,"claim_id":"5".repeat(32),"plan_sha256":"0".repeat(64),"resources":{"class":"nano","image":"busybox","ttl":120}});
    assert!(record_claim(&project, claim.clone()).is_err());
    assert!(Pending::restore(&project).unwrap().is_none());
    claim["plan_sha256"] = json!(project.digest());
    record_claim(&project, claim.clone()).unwrap();
    claim["claim_id"] = json!("6".repeat(32));
    assert!(record_claim(&project, claim).is_err());
    assert_eq!(
        Pending::restore(&project).unwrap().unwrap().claim_id,
        "5".repeat(32)
    );
    assert!(!project.task(&id).unwrap().exists());
}

#[test]
fn extended_claims_need_the_plan_and_both_controller_grants() {
    let f = Fixture::new();
    let mut project = f.project();
    let digest = project.digest();
    // Ordinary workers keep the exact legacy claim body.
    assert_eq!(claim_body(&project, false), json!({"plan_sha256":digest}));
    assert_eq!(
        claim_body(&project, true),
        json!({"plan_sha256":digest,"cooperative":true})
    );
    project.manifest.max_lease_seconds = Some(7200);
    let digest = project.digest();
    assert_eq!(
        claim_body(&project, true),
        json!({"plan_sha256":digest,"cooperative":true,"extended_lease":true})
    );
    assert!(claim_body(&project, false).get("extended_lease").is_none());

    let mut me = json!({"max_lease_seconds":7200,"cooperative_cancel":true});
    assert!(extended_lease(&me));
    for (field, value) in [
        ("max_lease_seconds", json!(3600)),
        ("max_lease_seconds", json!(7201)),
        ("max_lease_seconds", json!("7200")),
        ("max_lease_seconds", Value::Null),
        ("cooperative_cancel", json!(false)),
        ("cooperative_cancel", Value::Null),
    ] {
        let old = me[field].take();
        me[field] = value;
        assert!(!extended_lease(&me), "{field}");
        me[field] = old;
    }
}

#[tokio::test]
async fn expired_extended_grant_can_settle_a_saved_claim_but_cannot_claim_again() {
    let f = Fixture::new();
    let mut project = f.project();
    project.manifest.max_lease_seconds = Some(7200);
    let input = request(&project);
    let pending = Pending {
        task_id: input.task_id,
        plan_sha256: project.digest(),
        claim_id: "2".repeat(32),
    };
    job::persist(
        &project.dir,
        PENDING,
        &serde_json::to_vec(&pending).unwrap(),
    )
    .unwrap();
    let me = json!({"task_worker":true, "cooperative_cancel":true});
    let result = recover_and_prepare(&project, &me, |saved| {
        assert_eq!(saved.claim_id, pending.claim_id);
        std::future::ready(acknowledge(&project))
    })
    .await;
    assert!(result.is_err());
    assert!(Pending::restore(&project).unwrap().is_none());
    assert!(
        recover_and_prepare(&project, &me, |_| async { panic!("no replay") })
            .await
            .is_err()
    );
}

#[tokio::test]
async fn service_claims_require_cooperative_cancel_and_keep_claim_format() {
    let f = Fixture::new();
    for port in [1024, 3000, 8080, 65535] {
        let mut project = f.project();
        project.manifest.service_port = Some(port);
        let digest = project.digest();
        let cooperative = json!({"task_worker":true,"cooperative_cancel":true});
        let body = recover_and_prepare(&project, &cooperative, |_| async { panic!("no pending") })
            .await
            .unwrap();
        assert_eq!(body, json!({"plan_sha256":digest,"cooperative":true}));
        for me in [
            json!({"task_worker":true}),
            json!({"task_worker":true,"cooperative_cancel":false}),
        ] {
            assert!(
                recover_and_prepare(&project, &me, |_| async { panic!("no pending") })
                    .await
                    .is_err()
            );
        }
    }
}
