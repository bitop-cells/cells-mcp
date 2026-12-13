use super::*;
use serde_json::json;
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub(super) struct Keys {
    run: String,
    pub exec: String,
    delete: String,
}

pub(super) fn key() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("randomness unavailable"))?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

pub(super) fn persist(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.join(name))?;
    file.write_all(data)?;
    file.sync_all()?;
    File::open(dir)?.sync_all()
}

pub(super) fn reserve(dir: &Path, mut journal: Value) -> io::Result<Keys> {
    let meta = dir.symlink_metadata()?;
    if !dir.is_absolute() || !meta.is_dir() || meta.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let keys = Keys {
        run: key()?,
        exec: key()?,
        delete: key()?,
    };
    // create_new also fences a second MCP process or a restart after a lost reply.
    journal["run"] = json!(keys.run);
    journal["exec"] = json!(keys.exec);
    journal["delete"] = json!(keys.delete);
    persist(dir, "intent.json", &serde_json::to_vec(&journal)?)?;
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

pub(super) struct Guest<'a> {
    remote: &'a Remote,
    pub id: &'a str,
    generation: u64,
}

impl Guest<'_> {
    pub async fn exec(&self, key: &str, command: &str) -> Result<Value, String> {
        let reply = mutate(
            self.remote,
            Request::post(format!("/v1/cells/{}/exec", self.id)),
            key,
            json!({"generation":self.generation,"command":command}),
        )
        .await
        .filter(|r| r["id"] == self.id);
        reply.ok_or_else(|| "Guest command unconfirmed".into())
    }
}

pub(super) async fn with_cell<T>(
    remote: &Remote,
    keys: &Keys,
    task: impl AsyncFnOnce(Guest<'_>) -> Result<T, String>,
) -> Result<T, String> {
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
        task(Guest {
            remote,
            id,
            generation,
        })
        .await
    } else {
        Err("Unexpected Cell configuration".into())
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
    result.map_err(|e| format!("{e}. Cell deleted."))
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    #[test]
    fn one_intent_even_after_restart() {
        let dir = env::temp_dir().join(format!("probe-test-{:x}", getrandom::u64().unwrap()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let keys = reserve(&dir, json!({"n":23})).unwrap();
        assert!(reserve(&dir, json!({"n":42})).is_err());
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
    fn require_the_exact_launch() {
        let id = "c-0123456789abcdef0123456789abcdef";
        let mut r = json!({"id":id,"name":"probe-a","generation":1});
        assert_eq!(target(&r, "probe-a"), Some((id, 1)));
        assert_eq!(target(&r, "probe-b"), None);
        r["id"] = json!("c-../escape");
        assert_eq!(target(&r, "probe-a"), None);
    }
}
