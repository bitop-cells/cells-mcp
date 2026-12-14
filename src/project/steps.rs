//! Longer approved scripts run inside the existing disposable guest. A lost
//! acknowledgement is never permission to start one again.
use super::*;
use tokio::time::Instant;

const CLEANUP_MARGIN: Duration = Duration::from_secs(30);
const PROBE_MARGIN: Duration = Duration::from_millis(750);

#[derive(Clone, Copy)]
pub(super) struct Budget {
    stop: Instant,
    step: Duration,
}

impl Budget {
    pub(super) fn new(ttl: u32, step: Duration) -> Self {
        let usable = Duration::from_secs(ttl.into()).saturating_sub(CLEANUP_MARGIN);
        Self {
            stop: Instant::now() + usable,
            step,
        }
    }

    pub(super) fn recovery_deadline(budget: Option<Self>) -> Instant {
        let limit = Instant::now() + Duration::from_secs(10);
        budget.map_or(limit, |b| limit.min(b.stop))
    }

    pub(super) async fn checkpoint(
        budget: Option<Self>,
        check: impl Future<Output = Result<(), &'static str>>,
    ) -> Result<(), String> {
        Self::ensure_time(budget)?;
        if let Some(b) = budget {
            tokio::time::timeout_at(b.stop, check)
                .await
                .map_err(|_| "Lease budget exhausted before cleanup")??;
        } else {
            check.await?;
        }
        Self::ensure_time(budget)
    }

    pub(super) fn ensure_time(budget: Option<Self>) -> Result<(), String> {
        if budget.is_some_and(|b| Instant::now() >= b.stop) {
            return Err("Lease budget exhausted before cleanup".into());
        }
        Ok(())
    }
}

// Reserve time for the start RPC even when the announcement stalls.
pub(super) async fn announce(
    budget: Option<Budget>,
    send: impl Future<Output = bool>,
) -> Result<bool, String> {
    let Some(budget) = budget else {
        return Ok(send.await);
    };
    let until = budget
        .stop
        .checked_sub(PROBE_MARGIN)
        .filter(|t| *t > Instant::now())
        .ok_or_else(|| EXPIRED.to_owned())?;
    Ok(tokio::time::timeout_at(until, send).await.unwrap_or(false))
}

async fn publish(
    published: &mut Option<String>,
    retry: bool,
    log: &str,
    next: Instant,
    send: impl Future<Output = bool>,
) {
    if !retry
        && published.as_deref() != Some(log)
        && tokio::time::timeout_at(next, send).await.unwrap_or(false)
    {
        *published = Some(log.to_owned());
    }
}

// Even when a four-second interval would overshoot, leave time to observe
// a script that finished just before the deadline. Never spin at the cutoff.
fn next_probe(now: Instant, deadline: Instant, poll: u32) -> Option<Instant> {
    let last = deadline.checked_sub(PROBE_MARGIN)?;
    let interval = match poll {
        1..=2 => 1,
        3..=10 => 4,
        _ => 10,
    };
    (now < last).then(|| (now + Duration::from_secs(interval)).min(last))
}
const FAILED: &str = "Unconfirmed script result";
const EXPIRED: &str = "Step deadline reached. Stopped polling and requested Cell cleanup.";

// The ceiling is the plan's lease limit, so only the long-plan worker
// accepts a step longer than an hour. The lease still bounds every step.
pub(super) fn configured(
    value: Option<std::ffi::OsString>,
    lease_limit: u32,
) -> io::Result<Option<Duration>> {
    value
        .map(|v| {
            v.to_str()
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|s| (11..=u64::from(lease_limit)).contains(s))
                .map(Duration::from_secs)
                .ok_or_else(|| {
                    io::Error::other(format!(
                        "Expected CELLS_TASK_STEP_SECONDS from 11 to {lease_limit}"
                    ))
                })
        })
        .transpose()
}

// The intent records each independent, random start key. Derive the ordered
// probe keys from that seed so a large lease needs no extra journal files.
fn probe_key(start: &str, index: u32) -> String {
    hash(format!("cells/step-probe/v1/{start}/{index}").as_bytes())[..32].to_owned()
}

fn command(index: usize, script: &str, start: bool) -> String {
    // Manifest validation restricts script to an ASCII basename. Each step
    // gets its own directory outside the extracted tree. Publish exit status
    // by renaming a complete file. No background descriptor reaches serial.
    let mut cmd = format!("d=.cells-step-{index}\n");
    if start {
        cmd.push_str(&format!(
            r#"mkdir "$d" || exit 1
: > "$d/log" || exit 1
( (cd project && sh -e ./{script}); rc=$?
  printf '%s\n' "$rc" > "$d/tmp" && mv "$d/tmp" "$d/exit"
) </dev/null > "$d/log" 2>&1 &
sleep 0.1
"#
        ));
    }
    cmd.push_str(
        r#"if test -f "$d/exit"; then
  read -r code < "$d/exit" || exit 1
  printf 'exit %s\n' "$code"
else
  printf 'pending\n'
fi
tail -c 1024 "$d/log""#,
    );
    cmd
}

fn parse(reply: &Value) -> Option<(Option<u8>, &str)> {
    if reply["exit_code"] != 0 {
        return None;
    }
    let (header, tail) = reply["output"].as_str()?.split_once('\n')?;
    let code = match header {
        "pending" => None,
        value => Some(value.strip_prefix("exit ")?.parse::<u8>().ok()?),
    };
    Some((code, tail))
}

fn log(text: &str) -> String {
    text.replace('\0', "�").chars().take(1024).collect()
}

pub(super) async fn run(
    guest: &Guest<'_>,
    index: usize,
    script: &str,
    key: &str,
    budget: Option<Budget>,
    progress: Option<(&worker::Active, &str, bool)>,
) -> (Step, Option<&'static str>) {
    let mut step = Step {
        script: script.into(),
        exit_code: None,
        log: String::new(),
    };
    let Some(budget) = budget else {
        let cmd = format!(
            "cd project || exit 1; sh -e ./{script} > ../.step-log 2>&1; rc=$?; tail -c 1024 ../.step-log; exit \"$rc\""
        );
        if let Ok(reply) = guest.exec(key, &cmd).await
            && let Some(output) = reply["output"].as_str()
            && let Some(code) = reply["exit_code"]
                .as_u64()
                .and_then(|n| u8::try_from(n).ok())
        {
            step.exit_code = Some(code);
            step.log = log(output);
            return (step, None);
        }
        return (step, Some(FAILED));
    };
    let error = observe(
        &mut step,
        index,
        key,
        budget,
        progress,
        |id, cmd| async move { guest.operation(&id, "exec", json!({"command":cmd})).await },
    )
    .await
    .err();
    (step, error)
}

async fn observe<F: Future<Output = Result<Value, job::OperationError>> + Send>(
    step: &mut Step,
    index: usize,
    key: &str,
    budget: Budget,
    progress: Option<(&worker::Active, &str, bool)>,
    mut execute: impl FnMut(String, String) -> F,
) -> Result<(), &'static str> {
    let deadline = (Instant::now() + budget.step).min(budget.stop);
    let mut request = key.to_owned();
    let mut poll = 0;
    let mut retry = false;
    // Retry a lost step announcement on the first sample, even for a silent
    // script. An older step's log must not be presented as current output.
    let mut published = progress
        .filter(|(_, _, announced)| *announced)
        .map(|_| String::new());
    loop {
        let now = Instant::now();
        if now >= deadline || (poll == 0 && deadline.saturating_duration_since(now) < PROBE_MARGIN)
        {
            return Err(EXPIRED);
        }
        let cmd = command(index, &step.script, poll == 0);
        // Never drop an in-flight request at the local deadline. The host
        // serializes exec and deletion. Drain the bounded RPC first.
        let result = execute(request, cmd).await;
        if Instant::now() >= deadline {
            return Err(EXPIRED);
        }
        match result {
            Ok(reply) => {
                let (code, tail) = parse(&reply).ok_or(FAILED)?;
                step.log = log(tail);
                if code.is_some() {
                    step.exit_code = code;
                    return Ok(());
                }
                retry = false;
            }
            // Only the read-only status command can be repeated. Never
            // retry the start, an identity failure or a malformed reply.
            Err(job::OperationError::Unavailable) if poll > 0 && !retry => retry = true,
            Err(_) => return Err(FAILED),
        }
        poll += 1;
        request = probe_key(key, poll);
        let Some(next) = next_probe(Instant::now(), deadline, if retry { 1 } else { poll }) else {
            tokio::time::sleep_until(deadline).await;
            return Err(EXPIRED);
        };
        // Publish only changed output using the existing space between probes.
        // Progress is a replaceable controller sample, never a guest command.
        if let Some((active, task, _)) = progress {
            publish(
                &mut published,
                retry,
                &step.log,
                next,
                active.progress(task, &step.script, index, poll, &step.log),
            )
            .await;
            // Only use idle time between probes. No in-flight guest call
            // is dropped and a slow controller cannot consume the last probe.
            if active.stopped() {
                return Err(worker::CANCELLED);
            }
            check_between_probes(next, || active.checkpoint(task, false)).await?;
        }
        tokio::time::sleep_until(next).await;
    }
}

async fn check_between_probes<F: Future<Output = Result<(), &'static str>>>(
    next: Instant,
    check: impl Fn() -> F,
) -> Result<(), &'static str> {
    while Instant::now() < next {
        match tokio::time::timeout_at(next, check()).await {
            Ok(result) => result?,
            Err(_) => break,
        }
        tokio::time::sleep_until(next.min(Instant::now() + Duration::from_secs(2))).await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn exhausted_lease_never_announces_another_step() {
        let budget = Budget {
            stop: Instant::now() + PROBE_MARGIN,
            step: Duration::from_secs(12),
        };
        assert!(
            announce(Some(budget), async { panic!("sent progress") })
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn publish_heals_silence_and_skips_duplicates_and_retries() {
        let next = Instant::now() + Duration::from_secs(1);
        let mut sent = None;
        publish(&mut sent, false, "", next, async { true }).await;
        assert_eq!(sent.as_deref(), Some(""));
        publish(&mut sent, false, "", next, async { panic!("duplicate") }).await;
        publish(&mut sent, true, "new", next, async { panic!("retry") }).await;
        publish(
            &mut sent,
            false,
            "new",
            Instant::now(),
            std::future::pending(),
        )
        .await;
        assert_eq!(sent.as_deref(), Some(""));
        publish(&mut sent, false, "new", next, async { true }).await;
        assert_eq!(sent.as_deref(), Some("new"));
    }

    #[tokio::test]
    async fn checkpoints_never_delay_the_final_probe() {
        let until = Instant::now() + Duration::from_millis(15);
        tokio::time::timeout(
            Duration::from_secs(1),
            check_between_probes(until, std::future::pending),
        )
        .await
        .unwrap()
        .unwrap();
        check_between_probes(until, || async { panic!("late check") })
            .await
            .unwrap();
        assert_eq!(
            check_between_probes(Instant::now() + PROBE_MARGIN, || async {
                Err(worker::CANCELLED)
            })
            .await,
            Err(worker::CANCELLED)
        );
    }

    fn sample() -> Step {
        Step {
            script: "test.sh".into(),
            exit_code: None,
            log: String::new(),
        }
    }

    #[tokio::test]
    async fn lost_start_is_never_retried_and_late_replies_drain() {
        let mut count = 0;
        let budget = Budget::new(120, Duration::from_secs(1));
        let result = observe(&mut sample(), 0, "key", budget, None, |_, _| {
            count += 1;
            std::future::ready(Err(job::OperationError::Unavailable))
        })
        .await;
        assert_eq!((count, result), (1, Err(FAILED)));
        let completed = std::sync::atomic::AtomicBool::new(false);
        let mut step = sample();
        let result = observe(&mut step, 0, "key", budget, None, |_, _| async {
            tokio::time::sleep(Duration::from_millis(1050)).await;
            completed.store(true, std::sync::atomic::Ordering::Relaxed);
            Ok(json!({"exit_code":0,"output":"exit 0\n"}))
        })
        .await;
        assert!(completed.load(std::sync::atomic::Ordering::Relaxed));
        assert_eq!(result, Err(EXPIRED));
        assert_eq!(step.exit_code, None);
    }

    #[tokio::test]
    async fn only_a_transient_probe_can_retry_with_a_new_key() {
        let mut keys = BTreeSet::new();
        let mut step = sample();
        let result = observe(
            &mut step,
            0,
            "key",
            Budget::new(120, Duration::from_secs(10)),
            None,
            |key, cmd| {
                assert!(keys.insert(key));
                assert_eq!(cmd.contains("sh -e"), keys.len() == 1);
                std::future::ready(match keys.len() {
                    1 => Ok(json!({"exit_code":0,"output":"pending\nhello"})),
                    2 => Err(job::OperationError::Unavailable),
                    3 => Ok(json!({"exit_code":0,"output":"exit 23\nlast"})),
                    _ => unreachable!(),
                })
            },
        )
        .await;
        assert_eq!(result, Ok(()));
        assert_eq!(step.exit_code, Some(23));
        assert_eq!(step.log, "last");
    }

    #[tokio::test(start_paused = true)]
    async fn long_observation_survives_one_lost_probe_and_preserves_cleanup_time() {
        for completes in [true, false] {
            let mut keys = BTreeSet::new();
            let mut step = sample();
            let mut lost = false;
            let start = Instant::now();
            let budget = Budget::new(7200, Duration::from_secs(7200));
            // Startup, upload and unpack share the script's original budget.
            tokio::time::advance(Duration::from_secs(60)).await;
            let result = observe(&mut step, 0, "start", budget, None, |key, cmd| {
                assert!(keys.insert(key));
                assert_eq!(cmd.contains("sh -e"), keys.len() == 1);
                let seconds = start.elapsed().as_secs();
                assert!(seconds < 7170);
                std::future::ready(if !lost && seconds >= 3600 {
                    lost = true;
                    Err(job::OperationError::Unavailable)
                } else if completes && seconds >= 5400 {
                    Ok(json!({"exit_code":0,"output":"exit 0\ndone"}))
                } else {
                    Ok(json!({"exit_code":0,"output":"pending\nchecking"}))
                })
            })
            .await;
            assert!(lost && keys.len() > 500);
            if completes {
                assert_eq!(result, Ok(()));
                assert_eq!(step.exit_code, Some(0));
                assert!((5400..5411).contains(&start.elapsed().as_secs()));
            } else {
                assert_eq!(result, Err(EXPIRED));
                assert_eq!(step.exit_code, None);
                assert_eq!(start.elapsed().as_secs(), 7170);
            }
        }
    }

    #[test]
    fn one_final_probe_with_time_for_a_response() {
        let deadline = Instant::now() + Duration::from_secs(13);
        let last = deadline - PROBE_MARGIN;
        assert_eq!(
            next_probe(deadline - Duration::from_secs(3), deadline, 4),
            Some(last)
        );
        assert_eq!(next_probe(last, deadline, 5), None);
        assert_eq!(next_probe(deadline, deadline, 6), None);
        assert!(Budget::ensure_time(Some(Budget::new(5, Duration::from_secs(20)))).is_err());
    }

    #[test]
    fn separate_keys_and_commands() {
        let start = "1".repeat(32);
        assert_ne!(probe_key(&start, 1), start);
        assert_ne!(probe_key(&start, 1), probe_key(&start, 2));
        assert_ne!(probe_key(&start, 1), probe_key(&"2".repeat(32), 1));
        assert!(hex(&probe_key(&start, 1), 32));
        let script = "a".repeat(97) + ".sh";
        assert!(command(7, &script, true).len() < 1024);
        assert!(!command(7, &script, false).contains(&script));
        assert!(!command(7, &script, false).contains("sh -e"));
    }

    #[test]
    fn only_a_complete_reply_has_an_exit_code() {
        for output in ["", "exit 0", "exit 256\n", "0\n", "exit -1\n"] {
            assert!(parse(&json!({"exit_code":0,"output":output})).is_none());
        }
        assert!(parse(&json!({"exit_code":1,"output":"exit 0\n"})).is_none());
        assert_eq!(
            parse(&json!({"exit_code":0,"output":"pending\nexit 0\n"})),
            Some((None, "exit 0\n"))
        );
        assert_eq!(
            parse(&json!({"exit_code":0,"output":"exit 23\nlast"})),
            Some((Some(23), "last"))
        );
        assert!(configured(None, 3600).unwrap().is_none());
        for s in ["", "10", "3601", "7200", "1h"] {
            assert!(configured(Some(s.into()), 3600).is_err());
        }
        assert_eq!(
            configured(Some("300".into()), 3600).unwrap(),
            Some(Duration::from_secs(300))
        );
        // Only the long-plan worker passes the larger ceiling.
        assert_eq!(
            configured(Some("7200".into()), 7200).unwrap(),
            Some(Duration::from_secs(7200))
        );
        for s in ["10", "7201", "86400"] {
            assert!(configured(Some(s.into()), 7200).is_err());
        }
    }
}
