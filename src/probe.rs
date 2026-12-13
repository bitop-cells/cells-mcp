//! One opt-in integration probe per launcher-provided directory. The caller
//! chooses only an integer, never a command, resource, identity or target.
use super::*;
use serde_json::json;
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

#[derive(serde::Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Challenge {
    #[schemars(range(min = 1, max = 1000))]
    n: u16,
}

#[derive(serde::Serialize, schemars::JsonSchema, Debug)]
struct Receipt {
    cell_id: String,
    n: u16,
    sum_of_squares: u32,
    exit_code: u8,
    disk_removed: bool,
    unit_removed: bool,
}

struct Keys {
    run: String,
    exec: String,
    delete: String,
}

fn reserve(dir: &Path, n: u16) -> io::Result<Keys> {
    let meta = dir.symlink_metadata()?;
    if !dir.is_absolute() || !meta.is_dir() || meta.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let key = || {
        let mut bytes = [0u8; 16];
        getrandom::fill(&mut bytes)
            .map(|_| format!("{:032x}", u128::from_be_bytes(bytes)))
            .map_err(|_| io::Error::other("randomness unavailable"))
    };
    let keys = Keys {
        run: key()?,
        exec: key()?,
        delete: key()?,
    };
    // create_new also fences a second MCP process or a restart after a lost reply.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join("intent.json"))?;
    writeln!(
        file,
        "{}",
        json!({"n":n,"run":keys.run,"exec":keys.exec,"delete":keys.delete})
    )?;
    file.sync_all()?;
    File::open(dir)?.sync_all()?;
    Ok(keys)
}

async fn mutate(
    remote: &Remote,
    builder: hyper::http::request::Builder,
    key: &str,
    body: Value,
) -> Option<Value> {
    let req = builder
        .header("host", NAME)
        .header("idempotency-key", key)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .ok()?;
    let reply = remote.send(req, 115).await.ok()?;
    (reply["request_id"] == key && reply.get("error").is_none()).then_some(reply)
}

fn target<'a>(reply: &'a Value, name: &str) -> Option<(&'a str, u64)> {
    let id = reply["id"].as_str()?;
    let hex = id.strip_prefix("c-")?;
    let generation = reply["generation"].as_u64()?;
    (reply["name"] == name
        && generation > 0
        && hex.len() == 32
        && hex
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
    .then_some((id, generation))
}

fn output(reply: &Value, id: &str) -> Option<u32> {
    if reply["id"] != id || reply["exit_code"] != 0 {
        return None;
    }
    reply["output"].as_str()?.trim().parse().ok()
}

async fn run(remote: &Remote, keys: Keys, n: u16) -> Result<Json<Receipt>, String> {
    let name = format!("probe-{}", &keys.run[..12]);
    let spec = json!({
        "name": name, "class": "nano", "network": "none", "image": "busybox",
        "ttl": 180, "trust": "private", "start": true
    });
    let created = mutate(remote, Request::post("/v1/cells"), &keys.run, spec).await;
    let (id, generation) = created
        .as_ref()
        .and_then(|r| target(r, &name))
        .ok_or("Launch unconfirmed. Reconcile the recorded run key before any further work.")?;
    let path = format!("/v1/cells/{id}");
    // From here every result, including a timeout or malformed output, goes through deletion.
    let result = if created.as_ref().is_some_and(|r| {
        r["state"] == "running" && r["network"] == "none" && r["image"] == "busybox"
    }) {
        let command =
            format!("i=1; s=0; while [ $i -le {n} ]; do s=$((s+i*i)); i=$((i+1)); done; echo $s");
        mutate(
            remote,
            Request::post(format!("{path}/exec")),
            &keys.exec,
            json!({"generation":generation,"command":command}),
        )
        .await
        .and_then(|r| output(&r, id))
    } else {
        None
    };
    let removed = mutate(
        remote,
        Request::delete(path),
        &keys.delete,
        json!({"generation":generation}),
    )
    .await;
    if !removed.is_some_and(|r| {
        r["id"] == id
            && r["state"] == "deleted"
            && r["disk_removed"] == true
            && r["unit_removed"] == true
    }) {
        return Err(format!(
            "Cleanup unconfirmed for {id}. Reconcile the recorded operations."
        ));
    }
    let sum_of_squares = result.ok_or("Guest result unavailable or invalid. Cell deleted.")?;
    Ok(Json(Receipt {
        cell_id: id.to_owned(),
        n,
        sum_of_squares,
        exit_code: 0,
        disk_removed: true,
        unit_removed: true,
    }))
}

#[tool_router(router = probe_router, vis = "pub(super)")]
impl Cells {
    #[tool(
        description = "One-use live integration test. Launch a private nano BusyBox Cell with networking off and a 180-second lease, sum the squares from 1 through n inside it, then delete it. Use only after a matching placement preview fits. Never retry a failed call.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn run_cell_probe(
        &self,
        Parameters(Challenge { n }): Parameters<Challenge>,
    ) -> Result<Json<Receipt>, String> {
        if !(1..=1000).contains(&n) {
            return Err("Use n from 1 through 1000".into());
        }
        let dir = self.probe_dir.clone().ok_or("Probe disabled")?;
        let remote = self.controller.clone();
        // Keep cleanup running if the client cancels the individual tool call.
        tokio::spawn(async move {
            let keys = tokio::task::spawn_blocking(move || reserve(&dir, n))
                .await
                .map_err(|_| "Probe journal unavailable")?
                .map_err(|_| "Probe already consumed or journal unavailable. Do not retry.")?;
            run(&remote, keys, n).await
        })
        .await
        .map_err(|_| "Probe interrupted. Reconcile the journal.")?
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn one_intent_even_after_restart() {
        let dir = env::temp_dir().join(format!("probe-test-{:x}", getrandom::u64().unwrap()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let keys = reserve(&dir, 23).unwrap();
        assert!(reserve(&dir, 42).is_err());
        let stored: Value =
            serde_json::from_slice(&std::fs::read(dir.join("intent.json")).unwrap()).unwrap();
        assert_eq!(
            stored,
            json!({"n":23,"run":keys.run,"exec":keys.exec,"delete":keys.delete})
        );
        assert_ne!(keys.run, keys.exec);
        assert_ne!(keys.delete, keys.exec);
        assert_ne!(keys.run, keys.delete);
        std::fs::remove_file(dir.join("intent.json")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn challenge_is_numeric_and_has_no_command_or_target() {
        assert!(serde_json::from_value::<Challenge>(json!({"n": "1; echo bad"})).is_err());
        for key in ["id", "command", "host", "ttl", "network", "generation"] {
            assert!(serde_json::from_value::<Challenge>(json!({"n": 2,key: "bad"})).is_err());
        }
        let tools = (Cells::tool_router() + Cells::probe_router()).list_all();
        assert_eq!(tools.len(), 2);
        let probe = tools.iter().find(|t| t.name == "run_cell_probe").unwrap();
        assert_eq!(
            probe.annotations.as_ref().unwrap().read_only_hint,
            Some(false)
        );
    }

    #[test]
    fn require_the_exact_launch_and_successful_guest() {
        let id = "c-0123456789abcdef0123456789abcdef";
        let mut r = json!({"id":id,"name":"probe-a","generation":1});
        assert_eq!(target(&r, "probe-a"), Some((id, 1)));
        assert_eq!(target(&r, "probe-b"), None);
        r["id"] = json!("c-../escape");
        assert_eq!(target(&r, "probe-a"), None);
        let mut r = json!({"id":id,"exit_code":0,"output":"14\n"});
        assert_eq!(output(&r, id), Some(14));
        assert_eq!(output(&r, "other"), None);
        r["exit_code"] = json!(1);
        assert_eq!(output(&r, id), None);
        r["exit_code"] = json!(0);
        r["output"] = json!("14\nother content");
        assert_eq!(output(&r, id), None);
    }
}
