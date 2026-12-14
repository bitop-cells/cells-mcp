//! Temporary directed private TCP and DNS connections between same-worker
//! members of an existing compute project. No external access or auto-renewal.
use super::*;
use cells_core::project::{
    Project, Projects,
    network::{ConnectionAction, ConnectionRequest, MAX_SECONDS, MIN_SECONDS, Rule, valid_rules},
};
use hyper::StatusCode;
use std::collections::BTreeSet;

const CONNECTIONS_PATH: &str = "/v1/compute/connections";
const MAX_CONNECTIONS: usize = 8;
const MAX_OBSERVED_AGE: u64 = 5;
const MAX_OBSERVED_SKEW: u64 = 5;

const CONNECTIONS_DISABLED: &str =
    "Project connections require compute_network: project and compute_projects for this runner";
const LIST_CONNECTIONS_DISABLED: &str =
    "Listing project connections requires compute_projects for this runner";
const CONNECTION_INPUT: &str = "Expected a 32-character lowercase hex request_id, valid project label, positive revision, 5-300 seconds and 1-32 unique directed TCP rules between distinct members on nonprivileged ports >= 1024 excluding 3128";
const DISCONNECT_INPUT: &str =
    "Expected a 32-character lowercase hex request_id, valid project label and positive revision";
const PROJECT_REVISION: &str = "Project name or revision does not match current verified projects, or a project member is missing from verified inventory. Reconcile with list_projects and list_cells.";
const CONNECTION_RULES: &str = "Rules must contain 1-32 unique directed pairs between distinct members of this project on nonprivileged TCP ports >= 1024 excluding 3128";
const CONNECTION_JOURNAL: &str = "Connection journal unavailable or request_id already recorded. Never replay an uncertain request; call disconnect_project with a fresh request_id or wait at most 300 seconds after the attempt for expiry.";
const CONNECTION_UNCERTAIN: &str = "Outcome unconfirmed. Never retry after loss; call disconnect_project with a fresh request_id to withdraw any active grant or wait at most 300 seconds after the attempt for expiry.";

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ConnectProject {
    /// Fresh random 32-character lowercase hex ID for this connection grant. Never reuse or retry after loss.
    #[schemars(length(equal = 32))]
    request_id: String,
    /// Existing project label from list_projects (lowercase ASCII letter first, then lowercase letters, digits or hyphens, max 31 chars, no trailing hyphen).
    #[schemars(length(min = 1, max = 31))]
    name: String,
    /// Exact positive project revision observed from list_projects.
    #[schemars(range(min = 1))]
    revision: u64,
    /// Temporary grant duration in seconds (5-300). No automatic renewal.
    #[schemars(range(min = 5, max = 300))]
    seconds: u64,
    /// 1-32 unique directed private TCP rules between distinct same-worker members of this project (nonprivileged port >= 1024, excluding 3128). Enables private DNS <member>.<project>.cells.internal for permitted destinations only.
    #[schemars(length(min = 1, max = 32))]
    rules: Vec<Rule>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct DisconnectProject {
    /// Fresh random 32-character lowercase hex ID for this withdrawal. Never reuse or retry after loss.
    #[schemars(length(equal = 32))]
    request_id: String,
    /// Existing project label from list_projects (lowercase ASCII letter first, then lowercase letters, digits or hyphens, max 31 chars, no trailing hyphen).
    #[schemars(length(min = 1, max = 31))]
    name: String,
    /// Exact positive project revision observed from list_projects.
    #[schemars(range(min = 1))]
    revision: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ConnectionState {
    name: String,
    revision: u64,
    /// Absolute Unix timestamp in seconds when this temporary grant expires, or 0 when disconnected. No automatic renewal.
    expires_at: u64,
    /// Active directed private TCP rules for this same-worker project grant (empty when disconnected).
    rules: Vec<Rule>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
enum OpenReceiptState {
    // Open receipt states only; neither proves live worker or guest process status.
    Confirmed,
    Unconfirmed,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ActiveConnection {
    /// Existing project label for this unclosed, unexpired grant.
    name: String,
    /// Exact positive project revision recorded for this grant.
    revision: u64,
    /// 1-32 unique directed private TCP rules between distinct member labels on nonprivileged ports >= 1024 excluding 3128.
    rules: Vec<Rule>,
    /// Absolute Unix timestamp in seconds when this temporary grant expires (strictly greater than observed_at, at most 300 seconds remaining). No automatic renewal.
    expires_at: u64,
    /// Open receipt state only ("confirmed" or "unconfirmed"); not live worker enforcement or guest process status.
    state: OpenReceiptState,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProjectConnections {
    /// Controller database observation timestamp in Unix seconds.
    observed_at: u64,
    /// Unclosed, unexpired project connection grants sorted by project name.
    connections: Vec<ActiveConnection>,
}

impl ConnectProject {
    fn validate(self) -> Result<(String, ConnectionRequest), String> {
        let wire = ConnectionRequest {
            name: self.name,
            revision: self.revision,
            seconds: self.seconds,
            rules: self.rules,
        };
        if !key_valid(&self.request_id) || wire.action() != Some(ConnectionAction::Open) {
            return Err(CONNECTION_INPUT.into());
        }
        Ok((self.request_id, wire))
    }
}

impl DisconnectProject {
    fn validate(self) -> Result<(String, ConnectionRequest), String> {
        let wire = ConnectionRequest {
            name: self.name,
            revision: self.revision,
            seconds: 0,
            rules: Vec::new(),
        };
        if !key_valid(&self.request_id) || wire.action() != Some(ConnectionAction::Withdraw) {
            return Err(DISCONNECT_INPUT.into());
        }
        Ok((self.request_id, wire))
    }
}

fn connection_key(runner: &str, request_id: &str) -> String {
    op_key(runner, "connections", request_id)
}

fn find_verified_project<'a>(
    projects: &'a Projects,
    inventory: &Inventory,
    name: &str,
    revision: u64,
) -> Result<&'a Project, String> {
    let project = projects
        .projects
        .iter()
        .find(|p| p.name == name)
        .ok_or_else(|| PROJECT_REVISION.to_owned())?;
    if !project.valid()
        || project.revision != revision
        || !projects::members_in_inventory(&project.members, inventory)
    {
        return Err(PROJECT_REVISION.into());
    }
    Ok(project)
}

fn get_connections_request() -> Result<Request<Full<Bytes>>, String> {
    Request::get(CONNECTIONS_PATH)
        .header("host", NAME)
        .body(Full::new(Bytes::new()))
        .map_err(|_| MISMATCH.into())
}

fn get_error(status: StatusCode) -> String {
    match status.as_u16() {
        400 | 422 => "Controller rejected project connections request.",
        401 | 403 => "Project connections access denied. Check runner permissions.",
        404 | 405 => "Controller does not support listing project connections.",
        503 => "Project connections unavailable. Try again later.",
        504 => "Timed out reading project connections.",
        _ => "Cannot read project connections.",
    }
    .into()
}

fn post_connections_request(
    key: &str,
    wire: &ConnectionRequest,
) -> Result<Request<Full<Bytes>>, String> {
    if !key_valid(key) || wire.action().is_none() {
        return Err(CONNECTION_INPUT.into());
    }
    let body = serde_json::to_vec(wire).map_err(|_| CONNECTION_INPUT)?;
    Request::post(CONNECTIONS_PATH)
        .header("host", NAME)
        .header("idempotency-key", key)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| "Invalid request".into())
}

fn post_error(status: StatusCode) -> String {
    if status.is_server_error() {
        return CONNECTION_UNCERTAIN.into();
    }
    match status.as_u16() {
        400 | 422 => "Controller rejected project connection input.",
        401 | 403 => {
            "Controller denied project connections. Check runner permissions and Cell ownership."
        }
        404 | 405 => "Controller does not support project connections.",
        409 => "Project connection conflict. Check list_projects for a changed revision, confirm participating Cells are running on the same worker with project networking and sufficient lease, and if uncertain call disconnect_project with a fresh request_id or wait at most 300 seconds.",
        _ => CONNECTION_UNCERTAIN,
    }
    .into()
}

fn now_secs() -> Result<u64, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| CONNECTION_UNCERTAIN)?
        .as_secs();
    if now == 0 {
        return Err(CONNECTION_UNCERTAIN.into());
    }
    Ok(now)
}

fn verify_connection_reply(
    value: Value,
    expected: &ConnectionRequest,
    project: &Project,
    now: u64,
) -> Result<ConnectionState, String> {
    let state: ConnectionState = serde_json::from_value(value).map_err(|_| CONNECTION_UNCERTAIN)?;
    if state.name != expected.name || state.revision != expected.revision {
        return Err(CONNECTION_UNCERTAIN.into());
    }
    if expected.seconds == 0 {
        if state.expires_at != 0 || !state.rules.is_empty() {
            return Err(CONNECTION_UNCERTAIN.into());
        }
        return Ok(state);
    }
    let max_expires_at = now
        .checked_add(expected.seconds)
        .and_then(|t| t.checked_add(5))
        .ok_or(CONNECTION_UNCERTAIN)?;
    if state.expires_at == 0
        || state.expires_at <= now
        || state.expires_at > max_expires_at
        || !valid_rules(project, &state.rules)
        || state.rules.len() != expected.rules.len()
    {
        return Err(CONNECTION_UNCERTAIN.into());
    }
    let expected_rules: BTreeSet<&Rule> = expected.rules.iter().collect();
    let actual_rules: BTreeSet<&Rule> = state.rules.iter().collect();
    if actual_rules != expected_rules {
        return Err(CONNECTION_UNCERTAIN.into());
    }
    Ok(state)
}

fn verify_connections_reply(value: Value, now: u64) -> Result<ProjectConnections, String> {
    if now == 0 {
        return Err(MISMATCH.into());
    }
    let list: ProjectConnections = serde_json::from_value(value).map_err(|_| MISMATCH)?;
    if list.observed_at == 0
        || list.observed_at > now.saturating_add(MAX_OBSERVED_SKEW)
        || now > list.observed_at.saturating_add(MAX_OBSERVED_AGE)
        || list.connections.len() > MAX_CONNECTIONS
    {
        return Err(MISMATCH.into());
    }
    let mut prev_name: Option<&str> = None;
    for conn in &list.connections {
        if prev_name.is_some_and(|prev| prev >= conn.name.as_str()) {
            return Err(MISMATCH.into());
        }
        prev_name = Some(conn.name.as_str());
        let wire = ConnectionRequest {
            name: conn.name.clone(),
            revision: conn.revision,
            seconds: MIN_SECONDS,
            rules: conn.rules.clone(),
        };
        if wire.action() != Some(ConnectionAction::Open) {
            return Err(MISMATCH.into());
        }
        let mut members = BTreeSet::new();
        for r in &conn.rules {
            members.insert(r.from.as_str());
            members.insert(r.to.as_str());
        }
        if members.len() > MAX_CONNECTIONS {
            return Err(MISMATCH.into());
        }
        let Some(remaining) = conn.expires_at.checked_sub(list.observed_at) else {
            return Err(MISMATCH.into());
        };
        if remaining == 0 || remaining > MAX_SECONDS {
            return Err(MISMATCH.into());
        }
    }
    Ok(list)
}

impl Session {
    async fn authorize_connection_list(&self, remote: &Remote) -> Result<(), String> {
        if !self.multi() {
            return Err(MISMATCH.into());
        }
        let me = self.authorize(remote).await?;
        if !self.allows_projects(&me) {
            return Err(LIST_CONNECTIONS_DISABLED.into());
        }
        Ok(())
    }

    async fn authorize_connections(
        &self,
        remote: &Remote,
        action: ConnectionAction,
    ) -> Result<(Inventory, Projects), String> {
        if !self.multi() {
            return Err(MISMATCH.into());
        }
        let me = self.authorize(remote).await?;
        if !self.allows_projects(&me)
            || (action == ConnectionAction::Open && !self.allows_project_network(&me))
        {
            return Err(CONNECTIONS_DISABLED.into());
        }
        let inventory = Inventory::parse(read(remote, "/v1/sandboxes").await?)?;
        let reply = remote
            .send(projects::get_projects_request()?, 15)
            .await
            .map_err(projects::get_error)?;
        let projects = projects::verify_projects(reply, &inventory)?;
        Ok((inventory, projects))
    }

    fn record_connection_intent(
        &self,
        key: &str,
        request: &ConnectionRequest,
    ) -> Result<(), String> {
        self.record(
            &format!("connections-{key}.json"),
            &json!({"runner": self.runner, "key": key, "request": request}),
        )
        .map_err(|_| CONNECTION_JOURNAL.into())
    }
}

#[tool_router(router = connection_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        name = "list_project_connections",
        description = "List this dedicated runner's unclosed, unexpired same-worker project connection grants (without any 5-second margin), sorted by project name, with the controller database timestamp observed_at. Requires fresh /v1/me compute_projects: true identity (remains available even after compute_network: \"project\" approval is withdrawn, or after member release or status changes, so active grants can be discovered and withdrawn with disconnect_project). State (\"confirmed\" or \"unconfirmed\") reflects the open receipt only, not live worker or guest process status or open stream counts (use list_project_streams for point-in-time live established stream counts). Read-only; no automatic writes or retries.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_project_connections(
        &self,
        Parameters(_): Parameters<Empty>,
    ) -> Result<Json<ProjectConnections>, String> {
        let session = self.sandbox()?;
        session.authorize_connection_list(&self.controller).await?;
        let reply = self
            .controller
            .send(get_connections_request()?, 15)
            .await
            .map_err(get_error)?;
        let now = now_secs().map_err(|_| MISMATCH.to_owned())?;
        verify_connections_reply(reply, now).map(Json)
    }

    #[tool(
        name = "connect_project",
        description = "Grant temporary directed private TCP and DNS (<member>.<project>.cells.internal) between members of an existing compute project on the same worker for 5-300 seconds. Requires fresh /v1/me compute_network: \"project\" and compute_projects: true, a verified project revision with every member in current inventory, and 1-32 unique rules (distinct members, nonprivileged TCP port >= 1024 excluding 3128). Same-worker only; no external access or automatic renewal. Supply a fresh 32-character lowercase hex request_id. Never retry after loss; call disconnect_project with a fresh request_id or wait at most 300 seconds after the attempt.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn connect_project(
        &self,
        Parameters(input): Parameters<ConnectProject>,
    ) -> Result<Json<ConnectionState>, String> {
        let (request_id, wire) = input.validate()?;
        self.change_connection(request_id, wire).await
    }

    #[tool(
        name = "disconnect_project",
        description = "Withdraw active same-worker private TCP and DNS (<member>.<project>.cells.internal) connections for an existing compute project revision. Requires current project membership authority even if launch approval was withdrawn, and a verified project revision with every member in current inventory. Same-worker only; no external access or automatic renewal. Supply a fresh 32-character lowercase hex request_id. Never retry after loss; call disconnect_project again with a fresh request_id or wait at most 300 seconds after the attempt.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn disconnect_project(
        &self,
        Parameters(input): Parameters<DisconnectProject>,
    ) -> Result<Json<ConnectionState>, String> {
        let (request_id, wire) = input.validate()?;
        self.change_connection(request_id, wire).await
    }
}

impl Cells {
    async fn change_connection(
        &self,
        request_id: String,
        wire: ConnectionRequest,
    ) -> Result<Json<ConnectionState>, String> {
        let session = self.sandbox()?;
        let action = wire.action().ok_or(CONNECTION_INPUT)?;
        let _lock = session.lock()?;
        let (inventory, projects) = session
            .authorize_connections(&self.controller, action)
            .await?;
        let project = find_verified_project(&projects, &inventory, &wire.name, wire.revision)?;
        if action == ConnectionAction::Open && !valid_rules(project, &wire.rules) {
            return Err(CONNECTION_RULES.into());
        }
        let key = connection_key(&session.runner, &request_id);
        session.record_connection_intent(&key, &wire)?;
        let req = post_connections_request(&key, &wire)?;
        let reply = self.controller.send(req, 15).await.map_err(post_error)?;
        let now = now_secs()?;
        verify_connection_reply(reply, &wire, project, now).map(Json)
    }
}

#[cfg(test)]
mod tests {
    const MAX_REVISION: u64 = (1 << 53) - 1;
    use super::*;
    use cells_core::project::Member;
    use http_body_util::BodyExt;

    fn runner_session(dir: PathBuf) -> Session {
        Session {
            dir,
            runner: "builder".into(),
            scope: Scope::Runner,
        }
    }

    fn cell_id(ch: char) -> String {
        format!("c-{}", ch.to_string().repeat(32))
    }

    fn inventory_for(chars: &[char]) -> Inventory {
        let cells: Vec<Value> = chars
            .iter()
            .map(|&ch| {
                let req = ch.to_string().repeat(32);
                json!({
                    "id": cell_id(ch),
                    "name": format!("sandbox-{}", &req[..12]),
                    "request_id": req,
                })
            })
            .collect();
        Inventory::parse(json!({"cells": cells})).unwrap()
    }

    fn sample_project() -> Project {
        Project {
            name: "app".into(),
            revision: 3,
            members: vec![
                Member {
                    name: "web".into(),
                    cell_id: cell_id('1'),
                },
                Member {
                    name: "api".into(),
                    cell_id: cell_id('2'),
                },
                Member {
                    name: "db".into(),
                    cell_id: cell_id('3'),
                },
            ],
        }
    }

    fn rule(from: &str, to: &str, port: u16) -> Rule {
        Rule {
            from: from.into(),
            to: to.into(),
            port,
        }
    }

    #[test]
    fn connections_authority_requires_project_network_and_compute_projects() {
        let base = json!({
            "principal": "builder",
            "role": "runner",
            "kind": "service",
            "max_cells": 4,
            "file_transfer": "chunks-v1"
        });
        let session = runner_session(PathBuf::from("/unused"));
        assert!(!session.allows_project_network(&base));

        let mut granted = base.clone();
        granted["compute_network"] = json!("project");
        granted["compute_projects"] = json!(true);
        assert!(session.allows_project_network(&granted));
        assert!(!session.allows_internet(&granted));

        // Mutually exclusive with internet even when compute_projects is true.
        let mut internet = granted.clone();
        internet["compute_network"] = json!("internet");
        assert!(session.allows_internet(&internet));
        assert!(!session.allows_project_network(&internet));

        // Missing or non-true compute_projects denies project connections.
        let mut no_projects = base.clone();
        no_projects["compute_network"] = json!("project");
        assert!(!session.allows_project_network(&no_projects));
        for bad in [Value::Null, json!(false), json!("true"), json!(1)] {
            let mut v = no_projects.clone();
            v["compute_projects"] = bad;
            assert!(!session.allows_project_network(&v));
        }

        // Missing or wrong compute_network denies project connections even when compute_projects is true.
        for bad_net in [
            Value::Null,
            json!("none"),
            json!("isolated"),
            json!("internet"),
            json!("PROJECT"),
            json!("project "),
            json!(true),
        ] {
            let mut v = base.clone();
            v["compute_projects"] = json!(true);
            v["compute_network"] = bad_net;
            assert!(!session.allows_project_network(&v));
        }

        // Single-cell sandbox and disqualified runners never receive project connection authority.
        let single = Session {
            dir: PathBuf::from("/unused"),
            runner: "builder".into(),
            scope: Scope::Single,
        };
        let mut single_me = granted.clone();
        single_me["max_cells"] = json!(1);
        assert!(!single.allows_project_network(&single_me));

        for (field, bad) in [
            ("principal", json!("other")),
            ("kind", json!("user")),
            ("role", json!("operator")),
            ("role", json!("viewer")),
            ("max_cells", json!(0)),
            ("max_cells", json!(9)),
            ("task_worker", json!(true)),
            ("file_transfer", Value::Null),
        ] {
            let mut v = granted.clone();
            v[field] = bad;
            assert!(!session.allows_project_network(&v), "{field}");
        }
    }

    #[test]
    fn strict_connect_and_disconnect_input_validation_and_limits() {
        let req_id = "a".repeat(32);
        let parse_connect = |v: Value| {
            serde_json::from_value::<ConnectProject>(v)
                .ok()
                .and_then(|c| c.validate().ok())
        };
        let parse_disconnect = |v: Value| {
            serde_json::from_value::<DisconnectProject>(v)
                .ok()
                .and_then(|d| d.validate().ok())
        };

        // Valid boundaries: seconds 5 and 300, revision 1 and MAX_REVISION, ports 1024/3127/3129/65535.
        for (seconds, revision, port) in [
            (5, 1, 1024),
            (300, MAX_REVISION, 65535),
            (60, 2, 3127),
            (60, 2, 3129),
        ] {
            let (rid, wire) = parse_connect(json!({
                "request_id": req_id,
                "name": "app-1",
                "revision": revision,
                "seconds": seconds,
                "rules": [{"from": "web", "to": "db", "port": port}]
            }))
            .unwrap();
            assert_eq!(rid, req_id);
            assert_eq!(wire.seconds, seconds);
            assert_eq!(wire.revision, revision);
            assert_eq!(wire.rules, vec![rule("web", "db", port)]);
        }

        // Max 32 unique rules accepted (including reverse direction & different ports); 33 rejected.
        let mut thirty_two: Vec<Value> = (0..32u16)
            .map(|i| json!({"from": "web", "to": "api", "port": 2000 + i}))
            .collect();
        assert!(
            parse_connect(json!({
                "request_id": req_id,
                "name": "app",
                "revision": 1,
                "seconds": 30,
                "rules": thirty_two
            }))
            .is_some()
        );
        thirty_two.push(json!({"from": "api", "to": "web", "port": 2032}));
        assert!(
            parse_connect(json!({
                "request_id": req_id,
                "name": "app",
                "revision": 1,
                "seconds": 30,
                "rules": thirty_two
            }))
            .is_none()
        );
        // Reverse direction and same pair on distinct ports are distinct rules.
        assert!(
            parse_connect(json!({
                "request_id": req_id,
                "name": "app",
                "revision": 1,
                "seconds": 30,
                "rules": [
                    {"from": "web", "to": "api", "port": 8000},
                    {"from": "api", "to": "web", "port": 8000},
                    {"from": "web", "to": "api", "port": 8001}
                ]
            }))
            .is_some()
        );

        let base_connect = json!({
            "request_id": req_id,
            "name": "app",
            "revision": 1,
            "seconds": 60,
            "rules": [{"from": "web", "to": "db", "port": 5432}]
        });

        // Seconds bounds: reject 0, 4, 301, u64::MAX.
        for bad_seconds in [0u64, 4, 301, u64::MAX] {
            let mut v = base_connect.clone();
            v["seconds"] = json!(bad_seconds);
            assert!(parse_connect(v).is_none(), "seconds {bad_seconds}");
        }

        // Revision bounds: reject 0 and > MAX_REVISION.
        for bad_rev in [0u64, MAX_REVISION + 1, u64::MAX] {
            let mut v = base_connect.clone();
            v["revision"] = json!(bad_rev);
            assert!(parse_connect(v).is_none(), "connect rev {bad_rev}");

            assert!(
                parse_disconnect(json!({
                    "request_id": req_id,
                    "name": "app",
                    "revision": bad_rev
                }))
                .is_none(),
                "disconnect rev {bad_rev}"
            );
        }

        // Empty rules, self rule, duplicate rule, bad ports (0, 80, 443, 1023, 3128).
        for bad_rules in [
            json!([]),
            json!([{"from": "web", "to": "web", "port": 5432}]),
            json!([
                {"from": "web", "to": "db", "port": 5432},
                {"from": "web", "to": "db", "port": 5432}
            ]),
            json!([{"from": "web", "to": "db", "port": 0}]),
            json!([{"from": "web", "to": "db", "port": 80}]),
            json!([{"from": "web", "to": "db", "port": 443}]),
            json!([{"from": "web", "to": "db", "port": 1023}]),
            json!([{"from": "web", "to": "db", "port": 3128}]),
            json!([{"from": "web", "to": "db", "port": 65536}]),
        ] {
            let mut v = base_connect.clone();
            v["rules"] = bad_rules.clone();
            assert!(parse_connect(v).is_none(), "rules {bad_rules}");
        }

        // Invalid labels on project name, rule from, rule to.
        for bad_label in [
            String::new(),
            "1app".into(),
            "-app".into(),
            "app-".into(),
            "App".into(),
            "a_b".into(),
            "a.b".into(),
            "a".repeat(32),
        ] {
            let mut v = base_connect.clone();
            v["name"] = json!(bad_label);
            assert!(parse_connect(v).is_none(), "name {bad_label}");
            let mut f = base_connect.clone();
            f["rules"] = json!([{"from": bad_label, "to": "db", "port": 5432}]);
            assert!(parse_connect(f).is_none(), "from {bad_label}");
            let mut t = base_connect.clone();
            t["rules"] = json!([{"from": "web", "to": bad_label, "port": 5432}]);
            assert!(parse_connect(t).is_none(), "to {bad_label}");
            assert!(
                parse_disconnect(json!({
                    "request_id": req_id,
                    "name": bad_label,
                    "revision": 1
                }))
                .is_none(),
                "disconnect name {bad_label}"
            );
        }

        // Invalid request_id.
        for bad_req in [
            "A".repeat(32),
            "a".repeat(31),
            "a".repeat(33),
            format!("z{}", "a".repeat(31)),
            String::new(),
        ] {
            let mut v = base_connect.clone();
            v["request_id"] = json!(bad_req);
            assert!(parse_connect(v).is_none(), "connect req {bad_req}");
            assert!(
                parse_disconnect(json!({
                    "request_id": bad_req,
                    "name": "app",
                    "revision": 1
                }))
                .is_none(),
                "disconnect req {bad_req}"
            );
        }

        // Strict unknown-field rejection on connect_project, rules, and disconnect_project.
        for extra in [
            "owner",
            "runner",
            "host",
            "endpoints",
            "expires_at",
            "delete",
        ] {
            let mut v = base_connect.clone();
            v[extra] = json!("x");
            assert!(
                serde_json::from_value::<ConnectProject>(v).is_err(),
                "{extra}"
            );
        }
        assert!(
            serde_json::from_value::<ConnectProject>(json!({
                "request_id": req_id,
                "name": "app",
                "revision": 1,
                "seconds": 60,
                "rules": [{"from": "web", "to": "db", "port": 5432, "protocol": "tcp"}]
            }))
            .is_err()
        );
        for missing in ["request_id", "name", "revision", "seconds", "rules"] {
            let mut v = base_connect.clone();
            v.as_object_mut().unwrap().remove(missing);
            assert!(
                serde_json::from_value::<ConnectProject>(v).is_err(),
                "missing {missing}"
            );
        }

        // disconnect_project accepts {request_id, name, revision} ONLY.
        let (drid, dwire) = parse_disconnect(json!({
            "request_id": req_id,
            "name": "app",
            "revision": 3
        }))
        .unwrap();
        assert_eq!(drid, req_id);
        assert_eq!(
            dwire,
            ConnectionRequest {
                name: "app".into(),
                revision: 3,
                seconds: 0,
                rules: Vec::new(),
            }
        );
        for extra in ["seconds", "rules", "owner", "delete", "expires_at"] {
            let mut v = json!({"request_id": req_id, "name": "app", "revision": 3});
            v[extra] = json!(0);
            assert!(
                serde_json::from_value::<DisconnectProject>(v).is_err(),
                "disconnect extra {extra}"
            );
        }
        for missing in ["request_id", "name", "revision"] {
            let mut v = json!({"request_id": req_id, "name": "app", "revision": 3});
            v.as_object_mut().unwrap().remove(missing);
            assert!(
                serde_json::from_value::<DisconnectProject>(v).is_err(),
                "disconnect missing {missing}"
            );
        }
    }

    #[test]
    fn verifies_existing_project_revision_inventory_and_core_rules() {
        let project = sample_project();
        let projects = Projects {
            projects: vec![project.clone()],
        };
        let full_inv = inventory_for(&['1', '2', '3']);
        let missing_member_inv = inventory_for(&['1', '2']);

        let found = find_verified_project(&projects, &full_inv, "app", 3).unwrap();
        assert_eq!(found, &project);

        // Unknown project name or mismatched revision rejected.
        assert!(find_verified_project(&projects, &full_inv, "other", 3).is_err());
        assert!(find_verified_project(&projects, &full_inv, "app", 2).is_err());
        assert!(find_verified_project(&projects, &full_inv, "app", 4).is_err());

        // Missing ANY member from verified inventory is rejected even if not referenced in rules.
        assert!(find_verified_project(&projects, &missing_member_inv, "app", 3).is_err());

        // cells_core::project::network::valid_rules verifies rules against the project's members.
        assert!(valid_rules(found, &[rule("web", "db", 5432)]));
        assert!(!valid_rules(found, &[rule("web", "ghost", 5432)]));
        assert!(!valid_rules(found, &[rule("ghost", "db", 5432)]));
        assert!(!valid_rules(found, &[rule("web", "web", 5432)]));
        assert!(!valid_rules(found, &[rule("web", "db", 3128)]));
        assert!(!valid_rules(found, &[rule("web", "db", 1023)]));
        assert!(!valid_rules(found, &[]));

        // Single-member or empty project can be located for disconnect, never valid for connect rules.
        let solo = Project {
            name: "solo".into(),
            revision: 1,
            members: vec![Member {
                name: "web".into(),
                cell_id: cell_id('1'),
            }],
        };
        let solo_list = Projects {
            projects: vec![solo.clone()],
        };
        assert!(find_verified_project(&solo_list, &full_inv, "solo", 1).is_ok());
        assert!(!valid_rules(&solo, &[rule("web", "web", 8080)]));
        assert!(!valid_rules(&solo, &[rule("web", "api", 8080)]));
    }

    #[tokio::test]
    async fn wire_requests_match_controller_contract() {
        let key = connection_key("builder", &"f".repeat(32));
        let connect_wire = ConnectionRequest {
            name: "app".into(),
            revision: 3,
            seconds: 120,
            rules: vec![rule("web", "api", 8000), rule("api", "db", 5432)],
        };
        let req = post_connections_request(&key, &connect_wire).unwrap();
        assert_eq!(req.method(), "POST");
        assert_eq!(req.uri(), "/v1/compute/connections");
        assert_eq!(req.headers().len(), 3);
        assert_eq!(req.headers()["host"], NAME);
        assert_eq!(req.headers()["idempotency-key"], key.as_str());
        assert_eq!(req.headers()["content-type"], "application/json");
        let body: Value =
            serde_json::from_slice(&req.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(
            body,
            json!({
                "name": "app",
                "revision": 3,
                "seconds": 120,
                "rules": [
                    {"from": "web", "to": "api", "port": 8000},
                    {"from": "api", "to": "db", "port": 5432}
                ]
            })
        );
        assert!(body.get("request_id").is_none());
        assert!(body.get("owner").is_none());

        // Disconnect sends strict body with seconds: 0 and rules: [].
        let disconnect_wire = ConnectionRequest {
            name: "app".into(),
            revision: 3,
            seconds: 0,
            rules: Vec::new(),
        };
        let dreq = post_connections_request(&key, &disconnect_wire).unwrap();
        assert_eq!(dreq.method(), "POST");
        assert_eq!(dreq.uri(), "/v1/compute/connections");
        assert_eq!(dreq.headers().len(), 3);
        assert_eq!(dreq.headers()["host"], NAME);
        assert_eq!(dreq.headers()["idempotency-key"], key.as_str());
        assert_eq!(dreq.headers()["content-type"], "application/json");
        let dbody: Value =
            serde_json::from_slice(&dreq.into_body().collect().await.unwrap().to_bytes()).unwrap();
        assert_eq!(
            dbody,
            json!({
                "name": "app",
                "revision": 3,
                "seconds": 0,
                "rules": []
            })
        );

        // Wire builder rejects malformed combinations.
        for bad in [
            ConnectionRequest {
                seconds: 0,
                rules: vec![rule("web", "db", 5432)],
                ..connect_wire.clone()
            },
            ConnectionRequest {
                seconds: 60,
                rules: Vec::new(),
                ..connect_wire.clone()
            },
            ConnectionRequest {
                seconds: 4,
                ..connect_wire.clone()
            },
            ConnectionRequest {
                seconds: 301,
                ..connect_wire.clone()
            },
            ConnectionRequest {
                revision: 0,
                ..connect_wire.clone()
            },
        ] {
            assert!(post_connections_request(&key, &bad).is_err(), "{bad:?}");
        }
        assert!(post_connections_request("bad", &connect_wire).is_err());
    }

    #[test]
    fn verifies_strict_connection_and_disconnection_replies() {
        let project = sample_project();
        let now = 1_765_650_000u64;
        let connect_wire = ConnectionRequest {
            name: "app".into(),
            revision: 3,
            seconds: 60,
            rules: vec![rule("web", "api", 8000), rule("api", "db", 5432)],
        };

        // Exact match (and order-independent rule set, and shorter lease-capped expiry) accepted.
        let ok = json!({
            "name": "app",
            "revision": 3,
            "expires_at": now + 60,
            "rules": [
                {"from": "web", "to": "api", "port": 8000},
                {"from": "api", "to": "db", "port": 5432}
            ]
        });
        let verified = verify_connection_reply(ok.clone(), &connect_wire, &project, now).unwrap();
        assert_eq!(verified.expires_at, now + 60);
        assert_eq!(verified.rules.len(), 2);

        let reordered_and_capped = json!({
            "name": "app",
            "revision": 3,
            "expires_at": now + 10,
            "rules": [
                {"from": "api", "to": "db", "port": 5432},
                {"from": "web", "to": "api", "port": 8000}
            ]
        });
        assert!(
            verify_connection_reply(reordered_and_capped, &connect_wire, &project, now).is_ok()
        );

        // Reject mismatched name, revision, expires_at, rules, or extra/missing fields on connect.
        for bad in [
            json!({"name": "other", "revision": 3, "expires_at": now + 60, "rules": connect_wire.rules}),
            json!({"name": "app", "revision": 2, "expires_at": now + 60, "rules": connect_wire.rules}),
            json!({"name": "app", "revision": 4, "expires_at": now + 60, "rules": connect_wire.rules}),
            json!({"name": "app", "revision": 3, "expires_at": 0, "rules": connect_wire.rules}),
            json!({"name": "app", "revision": 3, "expires_at": 60, "rules": connect_wire.rules}),
            json!({"name": "app", "revision": 3, "expires_at": now, "rules": connect_wire.rules}),
            json!({"name": "app", "revision": 3, "expires_at": now + 66, "rules": connect_wire.rules}),
            json!({"name": "app", "revision": 3, "expires_at": u64::MAX, "rules": connect_wire.rules}),
            json!({"name": "app", "revision": 3, "expires_at": -1, "rules": connect_wire.rules}),
            json!({"name": "app", "revision": 3, "expires_at": "1765650060", "rules": connect_wire.rules}),
            json!({"name": "app", "revision": 3, "expires_at": now + 60, "rules": []}),
            json!({"name": "app", "revision": 3, "expires_at": now + 60, "rules": [{"from": "web", "to": "api", "port": 8000}]}),
            json!({"name": "app", "revision": 3, "expires_at": now + 60, "rules": [
                {"from": "web", "to": "api", "port": 8000},
                {"from": "web", "to": "api", "port": 8000}
            ]}),
            json!({"name": "app", "revision": 3, "expires_at": now + 60, "rules": [
                {"from": "web", "to": "api", "port": 8000},
                {"from": "api", "to": "db", "port": 5433}
            ]}),
            json!({"name": "app", "revision": 3, "expires_at": now + 60, "rules": [
                {"from": "api", "to": "web", "port": 8000},
                {"from": "api", "to": "db", "port": 5432}
            ]}),
            json!({"name": "app", "revision": 3, "expires_at": now + 60, "rules": [
                {"from": "web", "to": "api", "port": 8000},
                {"from": "api", "to": "db", "port": 5432},
                {"from": "web", "to": "db", "port": 5432}
            ]}),
            json!({"name": "app", "revision": 3, "expires_at": now + 60, "rules": connect_wire.rules, "owner": "alice"}),
            json!({"name": "app", "revision": 3, "expires_at": now + 60, "rules": connect_wire.rules, "seconds": 60}),
            json!({"name": "app", "revision": 3, "expires_at": now + 60, "rules": connect_wire.rules, "endpoints": []}),
            json!({"name": "app", "revision": 3, "expires_at": now + 60}),
            json!({"name": "app", "revision": 3, "rules": connect_wire.rules}),
        ] {
            assert!(
                verify_connection_reply(bad.clone(), &connect_wire, &project, now).is_err(),
                "connect bad: {bad}"
            );
        }

        // Disconnect requires exact expires_at: 0 and rules: [].
        let disconnect_wire = ConnectionRequest {
            name: "app".into(),
            revision: 3,
            seconds: 0,
            rules: Vec::new(),
        };
        let disc_ok = json!({
            "name": "app",
            "revision": 3,
            "expires_at": 0,
            "rules": []
        });
        let disc = verify_connection_reply(disc_ok, &disconnect_wire, &project, now).unwrap();
        assert_eq!(disc.expires_at, 0);
        assert!(disc.rules.is_empty());

        for bad in [
            json!({"name": "app", "revision": 3, "expires_at": 1, "rules": []}),
            json!({"name": "app", "revision": 3, "expires_at": now + 60, "rules": []}),
            json!({"name": "app", "revision": 3, "expires_at": 0, "rules": [{"from": "web", "to": "db", "port": 5432}]}),
            json!({"name": "other", "revision": 3, "expires_at": 0, "rules": []}),
            json!({"name": "app", "revision": 2, "expires_at": 0, "rules": []}),
            json!({"name": "app", "revision": 3, "expires_at": 0, "rules": [], "seconds": 0}),
            json!({"name": "app", "revision": 3, "expires_at": 0, "rules": [], "owner": "alice"}),
            json!({"name": "app", "revision": 3, "rules": []}),
        ] {
            assert!(
                verify_connection_reply(bad.clone(), &disconnect_wire, &project, now).is_err(),
                "disconnect bad: {bad}"
            );
        }
    }

    #[test]
    fn ledger_key_domain_separation_and_create_only_journal() {
        let req = "0123456789abcdef0123456789abcdef";
        let key = connection_key("builder", req);
        assert!(key_valid(&key));
        assert_eq!(key, connection_key("builder", req));
        assert_ne!(key, op_key("builder", "project", req));
        assert_ne!(key, op_key("builder", "launch", req));
        assert_ne!(key, op_key("builder", &cell_id('1'), req));
        assert_ne!(key, connection_key("other", req));
        assert_ne!(key, connection_key("builder", &"f".repeat(32)));

        let dir = env::temp_dir().join(format!("conn-journal-{}", job::key().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let session = runner_session(dir.clone());
        let wire = ConnectionRequest {
            name: "app".into(),
            revision: 1,
            seconds: 60,
            rules: vec![rule("web", "db", 5432)],
        };
        session.record_connection_intent(&key, &wire).unwrap();
        // Reusing the same request_id is refused locally (no overwrite, no replay).
        let err = session.record_connection_intent(&key, &wire).unwrap_err();
        assert!(err.contains("disconnect_project"));
        assert!(err.contains("300"));
        let stored: Value =
            serde_json::from_slice(&fs::read(dir.join(format!("connections-{key}.json"))).unwrap())
                .unwrap();
        assert_eq!(
            stored,
            json!({"runner": "builder", "key": key, "request": wire})
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn http_error_mapping_instructs_disconnect_or_wait_300s() {
        for uncertain in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            let msg = post_error(uncertain);
            assert!(msg.contains("Never retry"), "{uncertain}: {msg}");
            assert!(msg.contains("disconnect_project"), "{uncertain}: {msg}");
            assert!(msg.contains("request_id"), "{uncertain}: {msg}");
            assert!(msg.contains("300"), "{uncertain}: {msg}");
        }
        let conflict = post_error(StatusCode::CONFLICT);
        assert!(conflict.contains("list_projects"));
        assert!(conflict.contains("same worker"));
        assert!(conflict.contains("disconnect_project"));
        assert!(conflict.contains("300"));
        assert!(post_error(StatusCode::BAD_REQUEST).contains("rejected"));
        assert!(post_error(StatusCode::FORBIDDEN).contains("denied"));
        assert!(post_error(StatusCode::NOT_FOUND).contains("does not support"));
        assert!(get_error(StatusCode::BAD_REQUEST).contains("rejected"));
        assert!(get_error(StatusCode::FORBIDDEN).contains("denied"));
        assert!(get_error(StatusCode::NOT_FOUND).contains("does not support"));
        assert!(get_error(StatusCode::SERVICE_UNAVAILABLE).contains("unavailable"));
        assert!(get_error(StatusCode::GATEWAY_TIMEOUT).contains("Timed out"));
    }

    #[test]
    fn list_connections_authority_persists_after_network_withdrawal() {
        let base = json!({
            "principal": "builder",
            "role": "runner",
            "kind": "service",
            "max_cells": 4,
            "file_transfer": "chunks-v1",
            "compute_projects": true
        });
        let session = runner_session(PathBuf::from("/unused"));
        // Allowed even when compute_network is absent, none, internet, or project.
        assert!(session.allows_projects(&base));
        assert!(!session.allows_project_network(&base));
        for net in ["none", "internet", "project"] {
            let mut v = base.clone();
            v["compute_network"] = json!(net);
            assert!(session.allows_projects(&v), "{net}");
        }
        // Denied when compute_projects is removed or non-true, or on single-cell/disqualified accounts.
        for bad in [Value::Null, json!(false), json!("true"), json!(1)] {
            let mut v = base.clone();
            v["compute_projects"] = bad.clone();
            assert!(!session.allows_projects(&v), "{bad}");
        }
        let mut removed = base.clone();
        removed.as_object_mut().unwrap().remove("compute_projects");
        assert!(!session.allows_projects(&removed));

        let single = Session {
            dir: PathBuf::from("/unused"),
            runner: "builder".into(),
            scope: Scope::Single,
        };
        let mut single_me = base.clone();
        single_me["max_cells"] = json!(1);
        assert!(!single.allows_projects(&single_me));
    }

    #[tokio::test]
    async fn list_connections_wire_request_has_no_key_or_body() {
        let req = get_connections_request().unwrap();
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri(), "/v1/compute/connections");
        assert_eq!(req.headers().len(), 1);
        assert_eq!(req.headers()["host"], NAME);
        assert!(req.headers().get("idempotency-key").is_none());
        assert!(req.headers().get("content-type").is_none());
        assert!(
            req.into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );
        // Empty input strictly rejects any extra fields.
        assert!(serde_json::from_value::<Empty>(json!({})).is_ok());
        for key in [
            "name",
            "project",
            "revision",
            "request_id",
            "owner",
            "state",
        ] {
            assert!(
                serde_json::from_value::<Empty>(json!({key: "app"})).is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn verifies_strict_list_connections_replies() {
        let now = 1_765_650_000u64;
        let rules = json!([
            {"from": "web", "to": "api", "port": 8000},
            {"from": "api", "to": "web", "port": 8000},
            {"from": "api", "to": "db", "port": 5432}
        ]);

        // Empty listing and boundary observed_at (now - 5..=now + 5) accepted.
        for obs in [now - 5, now, now + 5] {
            let empty =
                verify_connections_reply(json!({"observed_at": obs, "connections": []}), now)
                    .unwrap();
            assert_eq!(empty.observed_at, obs);
            assert!(empty.connections.is_empty());
        }

        // Valid sorted listing with confirmed/unconfirmed, boundary revisions, expiries, ports, and 8 entries.
        let valid = json!({
            "observed_at": now,
            "connections": [
                {
                    "name": "alpha",
                    "revision": 1,
                    "rules": [{"from": "web", "to": "db", "port": 1024}],
                    "expires_at": now + 1,
                    "state": "confirmed"
                },
                {
                    "name": "beta",
                    "revision": MAX_REVISION,
                    "rules": rules,
                    "expires_at": now + 300,
                    "state": "unconfirmed"
                }
            ]
        });
        let parsed = verify_connections_reply(valid, now).unwrap();
        assert_eq!(parsed.observed_at, now);
        assert_eq!(parsed.connections.len(), 2);
        assert_eq!(parsed.connections[0].state, OpenReceiptState::Confirmed);
        assert_eq!(parsed.connections[1].state, OpenReceiptState::Unconfirmed);

        // Max 8 sorted connections accepted; 9 rejected.
        let mut eight: Vec<Value> = (0..8)
            .map(|i| {
                json!({
                    "name": format!("p{i}"),
                    "revision": 1,
                    "rules": [{"from": "web", "to": "api", "port": 3129}],
                    "expires_at": now + 60,
                    "state": "confirmed"
                })
            })
            .collect();
        assert!(
            verify_connections_reply(json!({"observed_at": now, "connections": eight}), now)
                .is_ok()
        );
        eight.push(json!({
            "name": "p8",
            "revision": 1,
            "rules": [{"from": "web", "to": "api", "port": 3129}],
            "expires_at": now + 60,
            "state": "confirmed"
        }));
        assert!(
            verify_connections_reply(json!({"observed_at": now, "connections": eight}), now)
                .is_err()
        );

        // Max 32 unique rules and 8 distinct members accepted; 33 rules or 9 distinct members rejected.
        let mut thirty_two: Vec<Value> = (0..32u16)
            .map(|i| json!({"from": "web", "to": "api", "port": 2000 + i}))
            .collect();
        assert!(
            verify_connections_reply(
                json!({
                    "observed_at": now,
                    "connections": [{
                        "name": "app",
                        "revision": 1,
                        "rules": thirty_two,
                        "expires_at": now + 60,
                        "state": "confirmed"
                    }]
                }),
                now
            )
            .is_ok()
        );
        thirty_two.push(json!({"from": "api", "to": "web", "port": 2032}));
        assert!(
            verify_connections_reply(
                json!({
                    "observed_at": now,
                    "connections": [{
                        "name": "app",
                        "revision": 1,
                        "rules": thirty_two,
                        "expires_at": now + 60,
                        "state": "confirmed"
                    }]
                }),
                now
            )
            .is_err()
        );

        let eight_members = json!([
            {"from": "m0", "to": "m1", "port": 8000},
            {"from": "m2", "to": "m3", "port": 8000},
            {"from": "m4", "to": "m5", "port": 8000},
            {"from": "m6", "to": "m7", "port": 8000}
        ]);
        assert!(
            verify_connections_reply(
                json!({
                    "observed_at": now,
                    "connections": [{
                        "name": "app",
                        "revision": 1,
                        "rules": eight_members,
                        "expires_at": now + 60,
                        "state": "confirmed"
                    }]
                }),
                now
            )
            .is_ok()
        );
        let nine_members = json!([
            {"from": "m0", "to": "m1", "port": 8000},
            {"from": "m2", "to": "m3", "port": 8000},
            {"from": "m4", "to": "m5", "port": 8000},
            {"from": "m6", "to": "m7", "port": 8000},
            {"from": "m8", "to": "m0", "port": 8000}
        ]);
        assert!(
            verify_connections_reply(
                json!({
                    "observed_at": now,
                    "connections": [{
                        "name": "app",
                        "revision": 1,
                        "rules": nine_members,
                        "expires_at": now + 60,
                        "state": "confirmed"
                    }]
                }),
                now
            )
            .is_err()
        );

        // Zero local clock rejected.
        assert!(
            verify_connections_reply(json!({"observed_at": now, "connections": []}), 0).is_err()
        );

        // Reject bad observed_at (0, stale, future, non-integer, overflow), bad top-level shape/extras.
        for bad_top in [
            json!({"observed_at": 0, "connections": []}),
            json!({"observed_at": now - 6, "connections": []}),
            json!({"observed_at": now + 6, "connections": []}),
            json!({"observed_at": u64::MAX, "connections": []}),
            json!({"observed_at": -1, "connections": []}),
            json!({"observed_at": now as f64 + 0.5, "connections": []}),
            json!({"observed_at": now.to_string(), "connections": []}),
            json!({"observed_at": now}),
            json!({"connections": []}),
            json!({"observed_at": now, "connections": {}}),
            json!({"observed_at": now, "connections": [], "owner": "alice"}),
            json!({"observed_at": now, "connections": [], "runner": "builder"}),
        ] {
            assert!(
                verify_connections_reply(bad_top.clone(), now).is_err(),
                "top bad: {bad_top}"
            );
        }

        // Reject unsorted or duplicate names.
        let item = |name: &str| {
            json!({
                "name": name,
                "revision": 1,
                "rules": [{"from": "web", "to": "db", "port": 5432}],
                "expires_at": now + 60,
                "state": "confirmed"
            })
        };
        for pair in [
            vec![item("beta"), item("alpha")],
            vec![item("app"), item("app")],
            vec![item("app-2"), item("app")],
        ] {
            assert!(
                verify_connections_reply(json!({"observed_at": now, "connections": pair}), now)
                    .is_err()
            );
        }

        // Reject bad entries: expired / 5s margin / >300s, bad state, bad revision, bad name/rules/ports, extras/missing.
        let base_entry = item("app");
        for bad_entry in [
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now, "state": "confirmed"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now - 1, "state": "confirmed"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now - 4, "state": "confirmed"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": 0, "state": "confirmed"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now + 301, "state": "confirmed"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now + 305, "state": "confirmed"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": u64::MAX, "state": "confirmed"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now + 60, "state": "CONFIRMED"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now + 60, "state": "ok"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now + 60, "state": "dispatched"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now + 60, "state": "active"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now + 60, "state": true}),
            json!({"name": "app", "revision": 0, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now + 60, "state": "confirmed"}),
            json!({"name": "app", "revision": MAX_REVISION + 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now + 60, "state": "confirmed"}),
            json!({"name": "App", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now + 60, "state": "confirmed"}),
            json!({"name": "app-", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432}], "expires_at": now + 60, "state": "confirmed"}),
            json!({"name": "app", "revision": 1, "rules": [], "expires_at": now + 60, "state": "confirmed"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "web", "port": 5432}], "expires_at": now + 60, "state": "confirmed"}),
            json!({"name": "app", "revision": 1, "rules": [
                {"from": "web", "to": "db", "port": 5432},
                {"from": "web", "to": "db", "port": 5432}
            ], "expires_at": now + 60, "state": "confirmed"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 1023}], "expires_at": now + 60, "state": "confirmed"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 3128}], "expires_at": now + 60, "state": "confirmed"}),
            json!({"name": "app", "revision": 1, "rules": [{"from": "web", "to": "db", "port": 5432, "protocol": "tcp"}], "expires_at": now + 60, "state": "confirmed"}),
        ] {
            assert!(
                verify_connections_reply(
                    json!({"observed_at": now, "connections": [bad_entry]}),
                    now
                )
                .is_err(),
                "entry bad: {bad_entry}"
            );
        }
        for extra in [
            "owner",
            "runner",
            "host",
            "endpoints",
            "request_id",
            "closed_by",
            "issued_at",
            "active",
            "live",
        ] {
            let mut e = base_entry.clone();
            e[extra] = json!("x");
            assert!(
                verify_connections_reply(json!({"observed_at": now, "connections": [e]}), now)
                    .is_err(),
                "extra {extra}"
            );
        }
        for missing in ["name", "revision", "rules", "expires_at", "state"] {
            let mut e = base_entry.clone();
            e.as_object_mut().unwrap().remove(missing);
            assert!(
                verify_connections_reply(json!({"observed_at": now, "connections": [e]}), now)
                    .is_err(),
                "missing {missing}"
            );
        }
    }

    #[test]
    fn connection_tools_only_in_multi_cell_mode_and_schemas_match() {
        let compute_tools = Tools {
            sandbox: Some(runner_session(PathBuf::from("/unused"))),
            ..Default::default()
        }
        .router()
        .list_all();
        assert_eq!(
            compute_tools.len(),
            if cfg!(feature = "terminal") { 25 } else { 24 }
        );

        let list = compute_tools
            .iter()
            .find(|t| t.name == "list_project_connections")
            .unwrap();
        let list_ann = list.annotations.as_ref().unwrap();
        assert_eq!(list_ann.read_only_hint, Some(true));
        assert_eq!(list_ann.destructive_hint, Some(false));
        assert_eq!(list_ann.idempotent_hint, Some(true));
        assert_eq!(list_ann.open_world_hint, Some(false));
        assert!(list.output_schema.is_some());
        let list_in = json!(list.input_schema);
        assert!(list_in["properties"].get("owner").is_none());
        assert!(list_in["properties"].get("name").is_none());
        let list_out = json!(list.output_schema);
        let mut list_out_keys: Vec<&str> = list_out["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        list_out_keys.sort();
        assert_eq!(list_out_keys, vec!["connections", "observed_at"]);
        let item_props = list_out["$defs"]["ActiveConnection"]["properties"]
            .as_object()
            .unwrap();
        let mut item_keys: Vec<&str> = item_props.keys().map(String::as_str).collect();
        item_keys.sort();
        assert_eq!(
            item_keys,
            vec!["expires_at", "name", "revision", "rules", "state"]
        );
        assert_eq!(
            list_out["$defs"]["OpenReceiptState"]["enum"],
            json!(["confirmed", "unconfirmed"])
        );
        let list_desc = list.description.as_deref().unwrap();
        for phrase in [
            "unclosed, unexpired",
            "5-second margin",
            "sorted by project name",
            "observed_at",
            "compute_projects",
            "withdrawn",
            "disconnect_project",
            "open receipt only",
            "not live worker or guest process status",
            "no automatic writes or retries",
        ] {
            assert!(
                list_desc.contains(phrase),
                "missing '{phrase}' in {list_desc}"
            );
        }

        let connect = compute_tools
            .iter()
            .find(|t| t.name == "connect_project")
            .unwrap();
        let conn_ann = connect.annotations.as_ref().unwrap();
        assert_eq!(conn_ann.read_only_hint, Some(false));
        assert_eq!(conn_ann.destructive_hint, Some(true));
        assert_eq!(conn_ann.idempotent_hint, Some(false));
        assert_eq!(conn_ann.open_world_hint, Some(false));
        assert!(connect.output_schema.is_some());
        let conn_in = json!(connect.input_schema);
        let conn_req = conn_in["required"].as_array().unwrap();
        for field in ["request_id", "name", "revision", "seconds", "rules"] {
            assert!(conn_req.contains(&json!(field)), "missing {field}");
        }
        assert!(conn_in["properties"].get("owner").is_none());
        assert_eq!(conn_in["properties"]["seconds"]["minimum"], json!(5));
        assert_eq!(conn_in["properties"]["seconds"]["maximum"], json!(300));
        assert_eq!(conn_in["properties"]["rules"]["minItems"], json!(1));
        assert_eq!(conn_in["properties"]["rules"]["maxItems"], json!(32));
        let conn_desc = connect.description.as_deref().unwrap();
        for phrase in [
            "same worker",
            "private TCP",
            "<member>.<project>.cells.internal",
            "no external access",
            "automatic renewal",
            "5-300",
            "Never retry after loss",
            "disconnect_project",
            "fresh request_id",
            "300 seconds",
        ] {
            assert!(
                conn_desc.contains(phrase),
                "missing '{phrase}' in {conn_desc}"
            );
        }

        let disconnect = compute_tools
            .iter()
            .find(|t| t.name == "disconnect_project")
            .unwrap();
        let disc_ann = disconnect.annotations.as_ref().unwrap();
        assert_eq!(disc_ann.read_only_hint, Some(false));
        assert_eq!(disc_ann.destructive_hint, Some(true));
        assert_eq!(disc_ann.idempotent_hint, Some(false));
        assert_eq!(disc_ann.open_world_hint, Some(false));
        assert!(disconnect.output_schema.is_some());
        let disc_in = json!(disconnect.input_schema);
        let disc_props = disc_in["properties"].as_object().unwrap();
        let mut disc_keys: Vec<&str> = disc_props.keys().map(String::as_str).collect();
        disc_keys.sort();
        assert_eq!(disc_keys, vec!["name", "request_id", "revision"]);
        let disc_req = disc_in["required"].as_array().unwrap();
        for field in ["request_id", "name", "revision"] {
            assert!(disc_req.contains(&json!(field)), "missing {field}");
        }
        let disc_desc = disconnect.description.as_deref().unwrap();
        for phrase in [
            "same-worker",
            "private TCP",
            "<member>.<project>.cells.internal",
            "no external access",
            "automatic renewal",
            "Never retry after loss",
            "disconnect_project",
            "fresh request_id",
            "300 seconds",
        ] {
            assert!(
                disc_desc.contains(phrase),
                "missing '{phrase}' in {disc_desc}"
            );
        }

        let out_props = json!(connect.output_schema)["properties"]
            .as_object()
            .unwrap()
            .clone();
        let mut out_keys: Vec<&str> = out_props.keys().map(String::as_str).collect();
        out_keys.sort();
        assert_eq!(out_keys, vec!["expires_at", "name", "revision", "rules"]);

        // Single-Cell sandbox and default modes do not expose connection tools.
        let single_tools = Tools {
            sandbox: Some(Session {
                dir: PathBuf::from("/unused"),
                runner: "builder".into(),
                scope: Scope::Single,
            }),
            ..Default::default()
        }
        .router()
        .list_all();
        assert!(!single_tools.iter().any(|t| {
            matches!(
                t.name.as_ref(),
                "list_project_connections" | "connect_project" | "disconnect_project"
            )
        }));

        let default_tools = Tools::default().router().list_all();
        assert!(!default_tools.iter().any(|t| {
            matches!(
                t.name.as_ref(),
                "list_project_connections" | "connect_project" | "disconnect_project"
            )
        }));
    }
}
