//! Single-chunk transfers. Local paths and file contents stay out of the journal.
use super::*;
use crate::project::hash as digest;
use base64::{Engine, engine::general_purpose::STANDARD};

const LIMIT: usize = 16384;

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct WriteFile {
    pub(super) generation: u64,
    pub(super) command_id: String,
    pub(super) name: String,
    pub(super) data: String,
}
#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct ReadFile {
    pub(super) generation: u64,
    pub(super) name: String,
}
#[derive(Serialize, schemars::JsonSchema)]
pub(super) struct Uploaded {
    bytes: usize,
    sha256: String,
}
#[derive(Serialize, schemars::JsonSchema)]
pub(super) struct Contents {
    untrusted_text: String,
    sha256: String,
}

impl Session {
    pub(super) async fn write_file(
        &self,
        remote: &Remote,
        input: WriteFile,
    ) -> Result<Json<Uploaded>, String> {
        if !project::basename(&input.name)
            || !label(&input.command_id)
            || input.data.len() > LIMIT
            || input.data.contains('\0')
        {
            return Err("Invalid file name, command label or UTF-8 data (maximum 16 KiB)".into());
        }
        let _lock = self.lock().await?;
        let cell = self.running(remote, input.generation).await?;
        let guest = job::Guest {
            remote,
            id: &cell.id,
            generation: cell.generation,
        };
        let key = self.command_key(&cell.id, &input.command_id)?;
        let bytes = input.data.len();
        let sha256 = digest(input.data.as_bytes());
        self.record(
            &format!("exec-{}.json", input.command_id),
            &json!({"key":key,"cell_id":cell.id,"generation":cell.generation,"verb":"put"}),
        )?;
        let r=guest.operation(&key,"put",json!({"name":input.name,"offset":0,"size":bytes,"sha256":sha256,"data":STANDARD.encode(input.data.as_bytes())})).await.map_err(String::from)?;
        if r["complete"] != true || r["offset"] != bytes {
            return Err(UNCERTAIN.into());
        }
        Ok(Json(Uploaded { bytes, sha256 }))
    }
    pub(super) async fn read_file(
        &self,
        remote: &Remote,
        input: ReadFile,
    ) -> Result<Json<Contents>, String> {
        if !project::basename(&input.name) {
            return Err("Provide a plain filename".into());
        }
        let _lock = self.lock().await?;
        let cell = self.running(remote, input.generation).await?;
        let guest = job::Guest {
            remote,
            id: &cell.id,
            generation: cell.generation,
        };
        let key = job::key().map_err(|_| JOURNAL)?;
        self.record(
            &format!("get-{key}.json"),
            &json!({"key":key,"cell_id":cell.id,"generation":cell.generation}),
        )?;
        let r = guest
            .operation(&key, "get", json!({"name":input.name,"offset":0}))
            .await
            .map_err(String::from)?;
        decode(&r).map(Json)
    }
}
fn decode(r: &Value) -> Result<Contents, String> {
    let error = "Invalid or oversized file response";
    let data = STANDARD
        .decode(r["data"].as_str().ok_or(error)?)
        .map_err(|_| error)?;
    let sha256 = digest(&data);
    if data.len() > LIMIT || data.contains(&0) || r["size"] != data.len() || r["sha256"] != sha256 {
        return Err(error.into());
    }
    Ok(Contents {
        untrusted_text: String::from_utf8(data).map_err(|_| error)?,
        sha256,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn verify_data_size_encoding_and_digest() {
        let response = |bytes: &[u8]| json!({"data":STANDARD.encode(bytes),"size":bytes.len(),"sha256":digest(bytes)});
        assert!(decode(&response(&vec![b'a'; LIMIT])).is_ok());
        for bytes in [&[0xff][..], b"a\0b", &vec![1; LIMIT + 1]] {
            assert!(decode(&response(bytes)).is_err())
        }
        for field in ["size", "data", "sha256"] {
            let mut bad = response(b"ok");
            bad[field] = Value::Null;
            assert!(decode(&bad).is_err());
        }
        let mut bad = response(b"ok");
        bad["sha256"] = json!(digest(b"no"));
        assert!(decode(&bad).is_err());
    }
}
