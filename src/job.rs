use super::*;
use serde_json::json;
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub(super) struct Keys {
    pub run: String,
    pub exec: String,
    pub delete: String,
}

pub(super) fn key() -> io::Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| io::Error::other("randomness unavailable"))?;
    Ok(format!("{:032x}", u128::from_be_bytes(bytes)))
}

pub(super) fn persist(dir: &Path, name: &str, data: &[u8]) -> io::Result<()> {
    // Publish fully synced bytes without replacing an existing claim or report.
    let tmp = dir.join(format!(".pending-{}", key()?));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = file
        .write_all(data)
        .and_then(|_| file.sync_all())
        .and_then(|_| std::fs::hard_link(&tmp, dir.join(name)));
    let removed = std::fs::remove_file(tmp);
    result?;
    removed?;
    File::open(dir)?.sync_all()
}

pub(super) fn private(dir: &Path) -> io::Result<()> {
    let meta = dir.symlink_metadata()?;
    if !dir.is_absolute() || !meta.is_dir() || meta.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}

pub(super) fn reserve(dir: &Path, mut journal: Value) -> io::Result<Keys> {
    private(dir)?;
    let keys = Keys {
        run: key()?,
        exec: key()?,
        delete: key()?,
    };
    // The exclusive hard link fences a second MCP process or a restart after a lost reply.
    journal["run"] = json!(keys.run);
    journal["exec"] = json!(keys.exec);
    journal["delete"] = json!(keys.delete);
    persist(dir, "intent.json", &serde_json::to_vec(&journal)?)?;
    Ok(keys)
}

#[derive(Debug)]
pub(super) enum OperationError {
    Unavailable,
    Rejected(&'static str),
}

impl From<OperationError> for String {
    fn from(error: OperationError) -> String {
        match error {
            OperationError::Unavailable => {
                "Controller unavailable. Reconcile the recorded request key before retrying"
            }
            OperationError::Rejected(reason) => reason,
        }
        .into()
    }
}

pub(super) async fn mutate(
    remote: &Remote,
    builder: hyper::http::request::Builder,
    key: &str,
    body: Value,
) -> Result<Value, OperationError> {
    let req = builder
        .header("host", NAME)
        .header("idempotency-key", key)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .map_err(|_| OperationError::Rejected("Invalid request"))?;
    let reply = remote.send(req, 120).await.map_err(|status| {
        if status.is_server_error() {
            return OperationError::Unavailable;
        }
        OperationError::Rejected(match status.as_u16() {
            400 | 422 => "Controller rejected request input",
            401 | 403 => "Controller denied access",
            429 => "Allocation quota reached",
            _ => "Outcome unconfirmed. Reconcile the recorded request key before retrying",
        })
    })?;
    (reply["request_id"] == key && reply.get("error").is_none())
        .then_some(reply)
        .ok_or(OperationError::Rejected(
            "Unconfirmed request ID. Reconcile before retrying",
        ))
}

pub(super) fn target<'a>(reply: &'a Value, name: &str) -> Option<(&'a str, u64)> {
    let id = reply["id"].as_str()?;

    let generation = reply["generation"].as_u64()?;
    (reply["name"] == name && generation > 0 && valid_id(id)).then_some((id, generation))
}

pub(super) fn valid_id(id: &str) -> bool {
    id.strip_prefix("c-").is_some_and(|hex| {
        hex.len() == 32
            && hex
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    })
}

pub(super) struct Guest<'a> {
    pub(super) remote: &'a Remote,
    pub id: &'a str,
    pub generation: u64,
}

impl Guest<'_> {
    pub async fn exec(&self, key: &str, command: &str) -> Result<Value, String> {
        self.operation(key, "exec", json!({"command":command}))
            .await
            .map_err(String::from)
    }

    pub async fn operation(
        &self,
        key: &str,
        verb: &str,
        mut body: Value,
    ) -> Result<Value, OperationError> {
        body["generation"] = json!(self.generation);
        let reply = mutate(
            self.remote,
            Request::post(format!("/v1/cells/{}/{verb}", self.id)),
            key,
            body,
        )
        .await?;
        (reply["id"] == self.id)
            .then_some(reply)
            .ok_or(OperationError::Rejected("Guest command unconfirmed"))
    }
}

pub(super) async fn with_cell<T>(
    remote: &Remote,
    keys: &Keys,
    task: impl AsyncFnOnce(Guest<'_>) -> Result<T, String>,
) -> Result<T, String> {
    with_spec(
        remote,
        keys,
        &Preview {
            class: cells_core::preview::Class::Nano,
            image: cells_core::preview::Image::Busybox,
            ttl: 180,
        },
        false,
        task,
    )
    .await
}

pub(super) async fn with_spec<T>(
    remote: &Remote,
    keys: &Keys,
    request: &Preview,
    service: bool,
    task: impl AsyncFnOnce(Guest<'_>) -> Result<T, String>,
) -> Result<T, String> {
    let launch = request.launch().map_err(str::to_owned)?;
    let name = format!("job-{}", &keys.run[..12]);
    let network = if service { "private" } else { "none" };
    let spec = json!({
        "name":name,"class":request.class,"network":network,"image":launch.image,
        "ttl":request.ttl,"trust":"private","start":true
    });
    let r = mutate(remote, Request::post("/v1/cells"), &keys.run, spec).await?;
    let (id, generation) = target(&r, &name)
        .ok_or("Launch unconfirmed. Reconcile the recorded run key before any further work.")?;
    let path = format!("/v1/cells/{id}");
    // From here every result, including a timeout or malformed output, goes through deletion.
    let result = if r["state"] == "running"
        && r["network"] == network
        && (!service || generation == 1)
        && r["image"] == launch.image
        && r["vcpu"] == launch.resources.vcpu
        && r["memory_mib"] == launch.resources.memory_mib
        && r["disk_mib"] == launch.resources.scratch_gib * 1024
        && r["max_run_seconds"] == request.ttl
    {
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
    if !removed.is_ok_and(|r| {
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
