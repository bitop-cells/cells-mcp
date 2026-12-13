//! One opt-in integration probe per launcher-provided directory. The caller
//! chooses only an integer, never a command, resource, identity or target.
use super::*;
use crate::job::{Keys, reserve, with_cell};
use serde_json::json;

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

fn output(reply: &Value, id: &str) -> Option<u32> {
    if reply["id"] != id || reply["exit_code"] != 0 {
        return None;
    }
    reply["output"].as_str()?.trim().parse().ok()
}

async fn run(remote: &Remote, keys: Keys, n: u16) -> Result<Json<Receipt>, String> {
    with_cell(remote, &keys, async |guest| {
        let command =
            format!("i=1; s=0; while [ $i -le {n} ]; do s=$((s+i*i)); i=$((i+1)); done; echo $s");
        let reply = guest.exec(&keys.exec, &command).await?;
        let sum_of_squares =
            output(&reply, guest.id).ok_or("Guest result unavailable or invalid")?;
        Ok(Json(Receipt {
            cell_id: guest.id.to_owned(),
            n,
            sum_of_squares,
            exit_code: 0,
            disk_removed: true,
            unit_removed: true,
        }))
    })
    .await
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
        let dir = self.tools.probe_dir.clone().ok_or("Probe disabled")?;
        let remote = self.controller.clone();
        // Keep cleanup running if the client cancels the individual tool call.
        tokio::spawn(async move {
            let keys = tokio::task::spawn_blocking(move || reserve(&dir, json!({"n":n})))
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
    fn require_successful_guest() {
        let id = "c-0123456789abcdef0123456789abcdef";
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
