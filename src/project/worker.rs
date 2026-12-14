//! Independent executor. One locked launcher directory holds one pending
//! claim. On restart only the report is delivered, never the guest commands.
use super::*;
use hyper::StatusCode;
use tasks::post;
use tokio::time::sleep;
mod service;
pub(crate) use service::{Shutdown, ready};

const PENDING: &str = ".task-worker.json";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claim {
    task_id: String,
    plan_sha256: String,
    resources: Preview,
    claim_id: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pending {
    task_id: String,
    plan_sha256: String,
    claim_id: String,
}

pub(super) const CANCELLED: &str = "Stopped at a verified cancellation checkpoint";

pub(super) struct Active {
    cooperative: bool,
    next_check: std::sync::Mutex<tokio::time::Instant>,
    stopped: std::sync::atomic::AtomicBool,
    pub(super) claim_id: String,
    controller: Arc<Remote>,
}

impl Active {
    pub(super) fn cooperative(&self) -> bool {
        self.cooperative
    }

    pub(super) fn stopped(&self) -> bool {
        self.stopped.load(std::sync::atomic::Ordering::Acquire)
    }

    // Bound checks across fast transfer chunks. Only a positive, authenticated
    // reply can stop the script. A lost read is not evidence of cancellation.
    pub(super) async fn checkpoint(&self, id: &str, boundary: bool) -> Result<(), &'static str> {
        use std::sync::atomic::Ordering;
        if !self.cooperative {
            return Ok(());
        }
        if self.stopped() {
            return Err(CANCELLED);
        }
        {
            let now = tokio::time::Instant::now();
            let mut next = self.next_check.lock().expect("checkpoint clock");
            if !boundary && now < *next {
                return Ok(());
            }
            *next = now + Duration::from_secs(2);
        }
        let req = post(
            &format!("/v1/tasks/{id}/checkpoint"),
            &json!({"claim_id":self.claim_id}),
            None,
        );
        if self
            .controller
            .send(req, 2)
            .await
            .is_ok_and(|v| v["cancel_requested"] == true)
        {
            self.stopped.store(true, Ordering::Release);
            return Err(CANCELLED);
        }
        Ok(())
    }

    pub(super) async fn journal(&self, id: &str, keys: &Keys) -> Result<(), String> {
        let body = json!({"claim_id":self.claim_id,"run":keys.run,"delete":keys.delete});
        let req = post(&format!("/v1/tasks/{id}/journal"), &body, None);
        if !self
            .controller
            .send(req, 15)
            .await
            .is_ok_and(|r| r["ok"] == true)
        {
            return Err("Controller journal unconfirmed. Launch withheld.".into());
        }
        Ok(())
    }

    pub(super) async fn progress(
        &self,
        id: &str,
        step: &str,
        index: usize,
        probe: u32,
        log: &str,
    ) -> bool {
        let body = json!({"claim_id":self.claim_id,"step":step,"sample":{"index":index,"probe":probe,"log":log}});
        let req = post(&format!("/v1/tasks/{id}/progress"), &body, None);
        // Best effort only. A lost progress event cannot repeat a step.
        if let Ok(reply) = self.controller.send(req, 2).await
            && reply["ok"] == true
        {
            if self.cooperative && reply["cancel_requested"] == true {
                self.stopped
                    .store(true, std::sync::atomic::Ordering::Release);
            }
            return true;
        }
        if probe == 0 {
            eprintln!("Progress not confirmed for task {id}");
        }
        false
    }
}

impl Pending {
    fn valid(&self, project: &Project) -> bool {
        hex(&self.task_id, 32) && hex(&self.claim_id, 32) && self.plan_sha256 == project.digest()
    }

    fn restore(project: &Project) -> io::Result<Option<Self>> {
        private(&project.dir)?;
        let Some(data) = optional_json(&project.dir.join(PENDING), 2048)? else {
            return Ok(None);
        };
        let pending: Self = serde_json::from_value(data)?;
        if !pending.valid(project) {
            return Err(io::Error::other(
                "Unresolved claim belongs to another plan or is invalid",
            ));
        }
        Ok(Some(pending))
    }

    fn report(&self, project: &Project, dir: &Path) -> io::Result<Option<Report>> {
        // A crash can occur between persisting the claim and creating the task.
        match private(dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            other => other?,
        }
        let intent: Value = serde_json::from_slice(&read(&dir.join("intent.json"), 65536)?)?;
        if intent["claim_id"] != self.claim_id
            || intent["task_id"] != self.task_id
            || intent["project"] != json!(project.manifest)
            || !["run", "delete"]
                .iter()
                .all(|k| intent[*k].as_str().is_some_and(|s| hex(s, 32)))
            || intent["run"] == intent["delete"]
        {
            return Err(io::Error::other("Claim and intent mismatch"));
        }
        match dir.join("report.json").symlink_metadata() {
            Ok(_) => project.recover(&self.task_id, dir).map(Some),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if optional_json(&dir.join("cleanup.json"), 1024)?.is_some() {
                    return Err(io::Error::other("Cleanup receipt without report"));
                }
                project.failure(&self.task_id, dir)?;
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    async fn finish(&self, project: &Project, controller: &Remote) -> io::Result<()> {
        let path = format!("/v1/tasks/{}/finish", self.task_id);
        let backoff = [
            Duration::ZERO,
            Duration::from_secs(1),
            Duration::from_secs(3),
        ];
        let send = async |body: &Value| controller.send(post(&path, body, None), 15).await;
        self.deliver(project, send, backoff).await.map_err(|e| {
            io::Error::other(format!(
                "Cannot confirm task {}. Preserve the pending claim and journal. \
                 Verify the controller's recorded result, operation keys and cleanup before restarting. {e}",
                self.task_id
            ))
        })
    }

    async fn deliver(
        &self,
        project: &Project,
        mut send: impl AsyncFnMut(&Value) -> Result<Value, StatusCode>,
        backoff: [Duration; 3],
    ) -> io::Result<()> {
        let dir = project.task(&self.task_id).map_err(io::Error::other)?;
        let report = self.report(project, &dir)?;
        let body = json!({"claim_id":self.claim_id,"report":report});
        // Remember an attempted report *before* network I/O. After an ambiguous
        // reply or restart we may only resend those exact bytes, never null.
        let mut can_fallback = false;
        if optional_json(&dir.join("rejection.json"), 1024)?.is_some() {
            return Err(io::Error::other(
                "The unconfirmed-result fallback already ran. Reconcile it manually.",
            ));
        }
        let fingerprint =
            json!({"claim_id":self.claim_id,"sha256":hash(body.to_string().as_bytes())});
        match optional_json(&dir.join("delivery.json"), 1024)? {
            Some(saved) if saved != fingerprint => {
                return Err(io::Error::other("Journal changed after delivery attempt"));
            }
            None if report.is_some() => {
                job::persist(&dir, "delivery.json", fingerprint.to_string().as_bytes())?;
                can_fallback = true;
            }
            _ => {}
        }
        for (attempt, delay) in backoff.into_iter().enumerate() {
            if !delay.is_zero() {
                sleep(delay).await;
            }
            match send(&body).await {
                Ok(reply) if reply["ok"] == true => return acknowledge(project),
                Err(s) if s.is_server_error() => continue,
                // The controller binds the claim and never replaces a stored
                // result. Only an immediate, definite rejection allows this.
                Err(s @ (StatusCode::BAD_REQUEST | StatusCode::CONFLICT))
                    if attempt == 0 && can_fallback =>
                {
                    let rejected = json!({"claim_id":self.claim_id,"status":s.as_u16()});
                    job::persist(&dir, "rejection.json", rejected.to_string().as_bytes())?;
                    eprintln!(
                        "Controller rejected the report for task {}. Retaining the original journal.",
                        self.task_id
                    );
                    if send(&json!({"claim_id":self.claim_id,"report":null}))
                        .await
                        .is_ok_and(|reply| reply["ok"] == true)
                    {
                        return acknowledge(project);
                    }
                    return Err(io::Error::other(
                        "Unconfirmed-result fallback failed. Check the task ledger and reconcile manually.",
                    ));
                }
                _ => break,
            }
        }
        Err(io::Error::other(
            "Finish unconfirmed. Do not resubmit the task.",
        ))
    }
}

// Both grants must come from the authenticated account. A missing or
// different limit never falls back to the ordinary lease.
fn extended_lease(me: &Value) -> bool {
    me["max_lease_seconds"] == EXTENDED_LEASE && me["cooperative_cancel"] == true
}

fn claim_body(project: &Project, cooperative: bool) -> Value {
    let mut body = json!({"plan_sha256":project.digest()});
    if cooperative {
        body["cooperative"] = json!(true);
    }
    if cooperative && project.manifest.extended() {
        body["extended_lease"] = json!(true);
    }
    body
}

fn acknowledge(project: &Project) -> io::Result<()> {
    fs::remove_file(project.dir.join(PENDING))?;
    fs::File::open(&project.dir)?.sync_all()
}

fn acquire(project: &Project) -> io::Result<fs::File> {
    private(&project.dir)?;
    let lock = fs::File::open(&project.dir)?;
    lock.try_lock()
        .map_err(|_| io::Error::other("Project executor directory already locked"))?;
    Ok(lock)
}

// Poll promptly after a job, then reduce idle TLS/ledger traffic. A denial
// never authorizes work, regardless of the previous poll's outcome.
fn next_poll(previous: u64, response: &Result<Value, StatusCode>, supervised: bool) -> Option<u64> {
    match response {
        Ok(v) if supervised && v.get("task") == Some(&Value::Null) => {
            Some((previous * 2).clamp(2, 10))
        }
        Ok(_) => Some(2),
        Err(s) if s.is_server_error() => Some((previous * 2).clamp(2, 30)),
        Err(StatusCode::FORBIDDEN) if supervised => Some(300),
        Err(_) => None,
    }
}

fn record_claim(project: &Project, task: Value) -> io::Result<(Claim, Pending)> {
    let claim: Claim = serde_json::from_value(task)?;
    let pending = Pending {
        task_id: claim.task_id.clone(),
        claim_id: claim.claim_id.clone(),
        plan_sha256: claim.plan_sha256.clone(),
    };
    if !pending.valid(project) {
        return Err(io::Error::other("Invalid task claim or plan mismatch"));
    }
    job::persist(&project.dir, PENDING, &serde_json::to_vec(&pending)?)?;
    Ok((claim, pending))
}

// Expiry withholds the extended capability on /me. Finish an existing
// claim under its saved identity before checking eligibility for new work.
async fn recover_and_prepare<F: Future<Output = io::Result<()>>>(
    project: &Project,
    me: &Value,
    finish: impl FnOnce(Pending) -> F,
) -> io::Result<Value> {
    if let Some(pending) = Pending::restore(project)? {
        finish(pending).await?;
    }
    if project.manifest.service_port.is_some() && me["cooperative_cancel"] != true {
        return Err(io::Error::other(
            "Service plans require cooperative cancellation",
        ));
    }
    if project.manifest.extended() && !extended_lease(me) {
        return Err(io::Error::other(
            "Extended-lease plans require a controller granting a 7200 second lease and cooperative cancellation",
        ));
    }
    Ok(claim_body(project, me["cooperative_cancel"] == true))
}

pub(crate) async fn run(
    remote: Remote,
    mut project: Project,
    mut shutdown: Shutdown,
    me: &Value,
) -> Result<(), Box<dyn std::error::Error>> {
    let cooperative = me["cooperative_cancel"] == true;
    project.step_limit = steps::configured(
        env::var_os("CELLS_TASK_STEP_SECONDS"),
        project.manifest.lease_limit(),
    )?;
    let state = service::state_dir();
    if let Some(dir) = &state {
        service::prepare(dir, &project.dir)?;
        project.dir = dir.clone();
    }
    let _lock = acquire(&project)?;
    let health = state.as_deref().map(service::Health::start).transpose()?;
    let controller = Arc::new(remote);
    let body = recover_and_prepare(&project, me, |pending| {
        let (project, controller) = (&project, &controller);
        async move { pending.finish(project, controller).await }
    })
    .await?;
    let mut interval = 0;
    loop {
        // Never cancel a claim request or an active job. Drain it through
        // delivery before observing shutdown, even if the signal arrived in flight.
        tokio::select! {
            biased;
            _ = shutdown.wait() => return Ok(()),
            _ = sleep(Duration::from_secs(interval)) => {}
        }
        if let Some(health) = &health
            && !service::available(&project.dir)
        {
            health.set(false);
            if interval != 60 {
                eprintln!("Task storage unavailable or low on space. Claims paused.");
            }
            interval = 60;
            continue;
        }
        let response = controller
            .send(post("/v1/tasks/claim", &body, None), 15)
            .await;
        let previous = interval;
        interval = next_poll(previous, &response, health.is_some())
            .ok_or("Task worker claim denied. Verify the runner and project grant.")?;
        if response.is_err()
            && let Some(health) = &health
        {
            health.set(false);
        }
        match response {
            Ok(v) if v.get("task") == Some(&Value::Null) => {
                if let Some(health) = &health {
                    health.set(true);
                }
            }
            Ok(mut v) => {
                let (claim, pending) = match record_claim(&project, v["task"].take()) {
                    Ok(saved) => saved,
                    Err(e) => {
                        let Some(health) = &health else {
                            return Err(e.into());
                        };
                        health.set(false);
                        eprintln!(
                            "Cannot validate or persist controller claim ({:?}). No launch attempted. Reconcile before restarting.",
                            e.kind()
                        );
                        shutdown.wait().await;
                        return Ok(());
                    }
                };
                if let Some(health) = &health {
                    health.set(true);
                }
                let active = Active {
                    cooperative,
                    next_check: std::sync::Mutex::new(tokio::time::Instant::now()),
                    stopped: std::sync::atomic::AtomicBool::new(false),
                    claim_id: claim.claim_id,
                    controller: controller.clone(),
                };
                let input = Run {
                    task_id: claim.task_id,
                    plan_sha256: claim.plan_sha256,
                    resources: claim.resources,
                };
                if project
                    .clone()
                    .execute(controller.clone(), input, Some(&active))
                    .await
                    .is_err()
                {
                    eprintln!(
                        "Task {} did not complete normally. Check its final controller state and cleanup.",
                        pending.task_id
                    );
                }
                pending.finish(&project, &controller).await?;
            }
            Err(StatusCode::FORBIDDEN) => {
                if previous != interval {
                    eprintln!("Task grant denied or expired. Executor parked.");
                }
            }
            Err(_) => eprintln!(
                "Task claim unavailable. No execution attempted. Retrying in {interval}s."
            ),
        }
    }
}

#[cfg(test)]
mod tests;
