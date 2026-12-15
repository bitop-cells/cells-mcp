//! Guest observations only. No caller-supplied address, program or PID.
use super::process::internal;
use super::*;

const INVALID: &str = "Invalid guest inspection response";
const INSPECT: &str = r#"set -eu
grep -c '^processor' /proc/cpuinfo
awk '/^MemTotal:/ {print $2} /^MemAvailable:/ {print $2}' /proc/meminfo
df -Pk /work | awk 'END {print $2; print $4}'
for p in /proc/[0-9]*/comm; do
    [ "${p%/comm}/root" -ef / ] || continue
    read -r name 2>/dev/null < "$p" || continue
    pid=${p%/comm}
    printf '%s %.32s\n' "${pid##*/}" "$name"
done | head -24"#;

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Inspect {
    cell_id: String,
    generation: u64,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Probe {
    cell_id: String,
    generation: u64,
    #[schemars(range(min = 1, max = 65535))]
    port: u16,
}

#[derive(Serialize, schemars::JsonSchema, Debug)]
struct Resources {
    /// Optional human-friendly label stored locally for this Cell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    cpus: u32,
    memory_kib: u64,
    available_memory_kib: u64,
    disk_kib: u64,
    available_disk_kib: u64,
    untrusted_processes: String,
}

fn parse(value: &str) -> Result<Resources, String> {
    let mut lines = value.splitn(6, '\n');
    let mut number = || {
        lines
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .ok_or(INVALID)
    };
    let result = Resources {
        name: None,
        cpus: number()?.try_into().map_err(|_| INVALID)?,
        memory_kib: number()?,
        available_memory_kib: number()?,
        disk_kib: number()?,
        available_disk_kib: number()?,
        untrusted_processes: lines.next().ok_or(INVALID)?.to_owned(),
    };
    if result.cpus == 0
        || result.memory_kib == 0
        || result.available_memory_kib > result.memory_kib
        || result.disk_kib == 0
        || result.available_disk_kib > result.disk_kib
        || result.untrusted_processes.len() > 2048
        || result.untrusted_processes.lines().count() > 24
    {
        return Err(INVALID.into());
    }
    Ok(result)
}

#[derive(Serialize, schemars::JsonSchema)]
struct PortState {
    port: u16,
    state: String,
}

fn probe(port: u16) -> Result<String, String> {
    if port == 0 {
        return Err("Use a TCP port from 1 through 65535".into());
    }
    Ok(format!(
        r#"if ! command -v bash >/dev/null; then echo unavailable; exit 0; fi
if timeout 2 bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}' >/dev/null 2>&1; then
    echo open
else
    case $? in 1) echo closed;; 124|137) echo timed_out;; *) echo unavailable;; esac
fi"#
    ))
}

#[tool_router(router=inspect_tools,vis="pub(crate)")]
impl Cells {
    #[tool(
        description = "Read guest CPU count, memory, /work disk space and up to 24 untrusted process names and PIDs. Guest observations are advisory.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn inspect_cell(
        &self,
        Parameters(i): Parameters<Inspect>,
    ) -> Result<Json<Resources>, String> {
        let data = self
            .process_command(&i.cell_id, i.generation, internal()?, INSPECT.into())
            .await?;
        let mut resources = parse(&data)?;
        resources.name = self.sandbox()?.local_name(&i.cell_id);
        Ok(Json(resources))
    }

    #[tool(
        description = "Check TCP readiness on the guest's own 127.0.0.1 with a two second timeout. Opens and closes one connection without sending data. Requires guest Bash.",
        annotations(read_only_hint = true, open_world_hint = false)
    )]
    async fn check_port(
        &self,
        Parameters(i): Parameters<Probe>,
    ) -> Result<Json<PortState>, String> {
        let data = self
            .process_command(&i.cell_id, i.generation, internal()?, probe(i.port)?)
            .await?;
        if !matches!(
            data.as_str(),
            "open\n" | "closed\n" | "timed_out\n" | "unavailable\n"
        ) {
            return Err(INVALID.into());
        }
        Ok(Json(PortState {
            port: i.port,
            state: data.trim_end().into(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_fixed_guest_probes() {
        assert!(probe(0).is_err());
        assert!(probe(65535).unwrap().contains("/dev/tcp/127.0.0.1/65535"));
        for cmd in [INSPECT, &probe(65535).unwrap()] {
            assert!(cmd.len() <= 1024 && !cmd.contains('\0'));
        }
        assert!(
            serde_json::from_value::<Probe>(
                json!({"cell_id":"x","generation":1,"port":5432,"host":"example"})
            )
            .is_err()
        );
    }
    #[test]
    fn bounded_resource_report() {
        let header = "1\n123\n20\n40\n30\n";
        assert_eq!(
            parse(&format!("{header}1 init\n"))
                .unwrap()
                .available_disk_kib,
            30
        );
        let mut r = parse(&format!("{header}1 init\n")).unwrap();
        assert!(json!(r).get("name").is_none());
        r.name = Some("web-dev".into());
        assert_eq!(json!(r)["name"], "web-dev");
        for bad in ["1\n2\n3\n4\n3\n", "1\n2\n2\n2\n3\n", "1\n2\n2\n2\n3", "x"] {
            assert!(parse(bad).is_err());
        }
        assert!(parse(&format!("{header}{}", "x\n".repeat(25))).is_err());
    }
}
