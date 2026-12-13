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
    let dir = project.validate(&input).unwrap();
    for bad in ["../a", "", &"A".repeat(32)] {
        assert!(project.task(bad).is_err());
    }
    input.resources.ttl = 3601;
    assert!(project.validate(&input).is_err());
    input.resources.ttl = 300;
    input.resources.class = cells_core::preview::Class::Small;
    assert!(project.validate(&input).is_err());
    input = request(&project);
    input.plan_sha256 = hash(b"wrong");
    assert!(project.validate(&input).is_err());
    assert!(!dir.exists());
}

#[test]
fn concurrent_claim_is_unique_and_receipt_is_bound_to_the_plan() {
    let f = Fixture::new();
    let mut project = f.project();
    let input = request(&project);
    let dir = project.validate(&input).unwrap();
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
