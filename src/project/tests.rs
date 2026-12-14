use super::*;

pub(super) struct Fixture(PathBuf);
impl Fixture {
    pub(super) fn new() -> Self {
        // Darwin's per-user TMPDIR can exceed the Unix socket path limit.
        let dir = Path::new("/tmp").join(format!("cells-{}", job::key().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        job::persist(&dir, "source.tar.gz", b"source").unwrap();
        job::persist(
            &dir,
            "project.json",
            json!({"revision":"1".repeat(40),
            "sha256":hash(b"source"), "runner":"builder", "steps":["first.sh","second.sh"],
            "artifacts":["result.txt"]})
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        Self(dir)
    }
    pub(super) fn project(&self) -> Project {
        Project::load(self.0.clone(), "builder").unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

pub(super) fn request(project: &Project) -> Run {
    serde_json::from_value(
        json!({"task_id":"a".repeat(32),"plan_sha256":project.digest(),
        "resources":{"class":"micro","image":"ubuntu","ttl":300}}),
    )
    .unwrap()
}

#[test]
fn launcher_binds_source_runner_and_discovery() {
    let f = Fixture::new();
    assert!(Project::load(f.0.clone(), "another").is_err());
    let tools = Tools {
        project: Some(f.project()),
        ..Default::default()
    }
    .router()
    .list_all();
    assert_eq!(tools.len(), 4);
    for name in [
        "preview_cell",
        "cell_project_info",
        "run_cell_project",
        "cell_project_status",
    ] {
        assert!(tools.iter().any(|t| t.name == name));
    }
    fs::write(f.0.join("source.tar.gz"), b"changed").unwrap();
    assert!(Project::load(f.0.clone(), "builder").is_err());
    fs::remove_file(f.0.join("source.tar.gz")).unwrap();
    std::os::unix::fs::symlink("project.json", f.0.join("source.tar.gz")).unwrap();
    assert!(Project::load(f.0.clone(), "builder").is_err());
}

#[test]
fn reject_unapproved_inputs_before_journaling() {
    let f = Fixture::new();
    let project = f.project();
    let mut input = request(&project);
    let dir = project.validate(&input, false).unwrap();
    for bad in ["../a", "", &"A".repeat(32)] {
        assert!(project.task(bad).is_err());
    }
    input.resources.ttl = 3601;
    assert!(project.validate(&input, false).is_err());
    // A controller claim alone never raises the limit of an ordinary plan.
    assert!(project.validate(&input, true).is_err());
    input.resources.ttl = 300;
    input.resources.class = cells_core::preview::Class::Small;
    assert!(project.validate(&input, false).is_err());
    input = request(&project);
    input.plan_sha256 = hash(b"wrong");
    assert!(project.validate(&input, false).is_err());
    assert!(!dir.exists());
}

#[test]
fn extended_lease_is_an_exact_opt_in_for_managed_tasks() {
    let f = Fixture::new();
    let legacy = f.project();
    // Pinned bytes: an absent field must keep every previously approved digest.
    let fixed = format!(
        r#"{{"revision":"{}","sha256":"{}","runner":"builder","steps":["first.sh","second.sh"],"artifacts":["result.txt"]}}"#,
        "1".repeat(40),
        hash(b"source")
    );
    assert_eq!(serde_json::to_string(&legacy.manifest).unwrap(), fixed);
    assert_eq!(legacy.digest(), hash(fixed.as_bytes()));
    assert!(!legacy.manifest.extended());

    let mut long = legacy.manifest.clone();
    long.max_lease_seconds = Some(7200);
    assert!(long.valid());
    // The new field is appended last, after service_port.
    let text = serde_json::to_string(&long).unwrap();
    assert_eq!(
        text,
        format!("{},\"max_lease_seconds\":7200}}", &fixed[..fixed.len() - 1])
    );
    assert_ne!(long.digest(), legacy.digest());
    for port in [1024, 3000, 8080, 65535] {
        let mut both = long.clone();
        both.service_port = Some(port);
        assert!(!both.valid(), "{port}");
        let both = serde_json::to_string(&both).unwrap();
        assert!(both.find("service_port").unwrap() < both.find("max_lease_seconds").unwrap());
    }
    for bad in [0, 3600, 3601, 7199, 7201, 86400] {
        long.max_lease_seconds = Some(bad);
        assert!(!long.valid(), "{bad}");
    }
    assert!(serde_json::from_str::<Manifest>(&text.replace("7200", "\"7200\"")).is_err());

    // Loading enforces the same rule on the launcher's project.json.
    let write = |value: Value| {
        fs::remove_file(f.0.join("project.json")).unwrap();
        let mut plan: Value = serde_json::from_str(&fixed).unwrap();
        plan["max_lease_seconds"] = value;
        job::persist(&f.0, "project.json", plan.to_string().as_bytes()).unwrap();
        Project::load(f.0.clone(), "builder")
    };
    assert!(write(json!(3600)).is_err());
    let project = write(json!(7200)).unwrap();
    assert_eq!(json!(project.info())["max_lease_seconds"], 7200);
    let mut input = request(&project);
    for (ttl, ok) in [
        (15, true),
        (3600, true),
        (3601, true),
        (7200, true),
        (7201, false),
    ] {
        input.resources.ttl = ttl;
        assert_eq!(project.validate(&input, true).is_ok(), ok, "{ttl}");
        // The local tool refuses the plan whatever lease is requested.
        assert!(project.validate(&input, false).is_err());
    }
    input.plan_sha256 = legacy.digest();
    input.resources.ttl = 300;
    assert!(project.validate(&input, true).is_err());
}

#[test]
fn private_service_port_is_an_exact_nonprivileged_opt_in() {
    let f = Fixture::new();
    let legacy = f.project();
    let fixed = format!(
        r#"{{"revision":"{}","sha256":"{}","runner":"builder","steps":["first.sh","second.sh"],"artifacts":["result.txt"]}}"#,
        "1".repeat(40),
        hash(b"source")
    );
    assert_eq!(serde_json::to_string(&legacy.manifest).unwrap(), fixed);
    assert_eq!(legacy.manifest.service_port(), None);
    assert_eq!(legacy.private_service(false), Ok(false));
    assert_eq!(legacy.private_service(true), Ok(false));

    let write = |value: Value| {
        fs::remove_file(f.0.join("project.json")).unwrap();
        let mut plan: Value = serde_json::from_str(&fixed).unwrap();
        plan["service_port"] = value;
        job::persist(&f.0, "project.json", plan.to_string().as_bytes()).unwrap();
        Project::load(f.0.clone(), "builder")
    };

    for bad in [
        json!(0),
        json!(1),
        json!(80),
        json!(443),
        json!(1023),
        json!(65536),
        json!(-1),
        json!("8080"),
        json!(8080.0),
        json!([8080]),
    ] {
        assert!(write(bad.clone()).is_err(), "{bad}");
    }

    let mut digests = BTreeSet::from([legacy.digest()]);
    for port in [1024u16, 3000, 8080, 65535] {
        let project = write(json!(port)).unwrap();
        let expected_json = format!("{},\"service_port\":{port}}}", &fixed[..fixed.len() - 1]);
        assert_eq!(
            serde_json::to_string(&project.manifest).unwrap(),
            expected_json
        );
        assert_eq!(project.digest(), hash(expected_json.as_bytes()));
        assert!(digests.insert(project.digest()), "duplicate digest {port}");
        assert_eq!(project.manifest.service_port(), Some(port));
        assert_eq!(json!(project.info())["service_port"], port);

        // Only controller-managed cooperative tasks can launch a private service.
        assert!(project.private_service(false).is_err());
        assert_eq!(project.private_service(true), Ok(true));

        let mut input = request(&project);
        assert!(project.validate(&input, false).is_err());
        assert!(project.validate(&input, true).is_ok());
        input.resources.ttl = 3600;
        assert!(project.validate(&input, true).is_ok());
        input.resources.ttl = 3601;
        assert!(project.validate(&input, true).is_err());

        // A tampered privileged or mutually-exclusive manifest never opens private networking.
        let mut tampered = project.clone();
        tampered.manifest.service_port = Some(80);
        assert_eq!(tampered.manifest.service_port(), None);
        assert!(tampered.private_service(true).is_err());
        tampered.manifest.service_port = Some(port);
        tampered.manifest.max_lease_seconds = Some(7200);
        assert!(tampered.private_service(true).is_err());
    }

    let schema = json!(schemars::schema_for!(Info));
    assert_eq!(schema["properties"]["service_port"]["minimum"], 1024);
    assert_eq!(schema["properties"]["service_port"]["maximum"], 65535);
}

#[test]
fn concurrent_claim_is_unique_and_receipt_is_bound_to_the_plan() {
    let f = Fixture::new();
    let mut project = f.project();
    let input = request(&project);
    let dir = project.validate(&input, false).unwrap();
    let plan = std::thread::scope(|s| {
        let run = || project.plan(&input, dir.clone(), None).ok();
        let a = s.spawn(run);
        let b = s.spawn(run);
        let mut plans = [a.join().unwrap(), b.join().unwrap()].into_iter().flatten();
        let result = plans.next().unwrap();
        assert!(plans.next().is_none());
        result
    });
    let id = &input.task_id;
    let cell = format!("c-{}", "1".repeat(32));
    let result = json!({"task_id":id,"plan_sha256":project.digest(),"revision":project.manifest.revision,
        "sha256":project.manifest.sha256,"cell_id":cell,"generation":1,"steps":[],
        "missing":[],"artifacts":[],"cleanup_verified":true});
    job::persist(&dir, "report.json", result.to_string().as_bytes()).unwrap();
    assert!(!project.recover(id, &dir).unwrap().cleanup_verified);
    job::persist(
        &dir,
        "cleanup.json",
        json!({"cell_id":cell,"generation":1,
        "delete":plan.keys.delete})
        .to_string()
        .as_bytes(),
    )
    .unwrap();
    assert!(project.recover(id, &dir).unwrap().cleanup_verified);
    project.manifest.steps.reverse();
    assert!(project.recover(id, &dir).is_err());
    project.manifest.steps.reverse();
    project.manifest.runner = "other".into();
    assert!(project.recover(id, &dir).is_err());
}

#[test]
fn a_stop_during_collection_preserves_prior_failures() {
    let step = Step {
        script: "check.sh".into(),
        exit_code: Some(1),
        log: String::new(),
    };
    let missing = ArtifactIssue {
        name: "log.txt".into(),
        reason: "missing".into(),
    };
    assert!(!can_cancel(&[step], &[]));
    assert!(!can_cancel(&[], &[missing]));
    assert!(can_cancel(&[], &[]));
}
