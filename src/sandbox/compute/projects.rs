//! Compute project membership for a dedicated service runner.
//! Projects only group confirmed Cells of this runner: no guest, network or DNS effects.
use super::*;
use cells_core::project::{Member, ProjectChange, Projects};
use hyper::StatusCode;
use std::collections::BTreeSet;

const PROJECTS_PATH: &str = "/v1/compute/projects";
const PROJECTS_DISABLED: &str = "Compute projects are not enabled for this runner";
const PROJECT_INPUT: &str = "Expected a 32-character lowercase hex request_id, lowercase labels (a-z first, then a-z, 0-9 or hyphens, max 31 chars, no trailing hyphen), valid revision, 0-8 unique member names and confirmed Cell IDs, and empty members with a positive revision when deleting";
const PROJECT_JOURNAL: &str = "Project journal unavailable or request_id already recorded. Reconcile with list_projects and use a fresh request_id before retrying.";
const PROJECT_UNCERTAIN: &str =
    "Outcome unconfirmed. Never replay or auto-retry; reconcile with list_projects before acting.";
const PROJECT_INVENTORY: &str =
    "Every member cell_id must belong to this runner's current verified inventory";

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SetProject {
    /// Fresh random 32-character lowercase hex ID for this change. Never reuse or retry under a new key on uncertainty.
    #[schemars(length(equal = 32))]
    request_id: String,
    /// Project label: lowercase ASCII letter first, then lowercase letters, digits or hyphens, max 31 characters, no trailing hyphen.
    #[schemars(length(min = 1, max = 31))]
    name: String,
    /// Zero creates a new project. Otherwise supply the exact positive revision from list_projects.
    revision: u64,
    /// Complete replacement member list (0-8 of this runner's confirmed Cells; each Cell belongs to at most one project). Must be empty when deleting.
    #[schemars(length(max = 8))]
    members: Vec<Member>,
    /// Delete this grouping without affecting any Cell. Requires a positive revision and empty members.
    delete: bool,
}

impl SetProject {
    fn validate(self) -> Result<(String, ProjectChange), String> {
        let change = ProjectChange {
            name: self.name,
            revision: self.revision,
            members: self.members,
            delete: self.delete,
        };
        if !key_valid(&self.request_id) || !change.valid() {
            return Err(PROJECT_INPUT.into());
        }
        Ok((self.request_id, change))
    }
}

fn project_key(runner: &str, request_id: &str) -> String {
    op_key(runner, "project", request_id)
}

pub(super) fn members_in_inventory(members: &[Member], inventory: &Inventory) -> bool {
    let owned: HashSet<&str> = inventory.cells.iter().map(|c| c.id.as_str()).collect();
    members.iter().all(|m| owned.contains(m.cell_id.as_str()))
}

pub(super) fn get_projects_request() -> Result<Request<Full<Bytes>>, String> {
    Request::get(PROJECTS_PATH)
        .header("host", NAME)
        .body(Full::new(Bytes::new()))
        .map_err(|_| MISMATCH.into())
}

fn post_project_request(key: &str, change: &ProjectChange) -> Result<Request<Full<Bytes>>, String> {
    if !key_valid(key) || !change.valid() {
        return Err(PROJECT_INPUT.into());
    }
    let body = serde_json::to_vec(change).map_err(|_| PROJECT_INPUT)?;
    Request::post(PROJECTS_PATH)
        .header("host", NAME)
        .header("idempotency-key", key)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| "Invalid request".into())
}

pub(super) fn get_error(status: StatusCode) -> String {
    match status.as_u16() {
        400 | 422 => "Controller rejected projects request.",
        401 | 403 => "Compute projects access denied. Check runner permissions.",
        404 | 405 => "Controller does not support compute projects.",
        503 => "Compute projects unavailable. Try again later.",
        504 => "Timed out reading compute projects.",
        _ => "Cannot read compute projects.",
    }
    .into()
}

fn post_error(status: StatusCode) -> String {
    if status.is_server_error() {
        return PROJECT_UNCERTAIN.into();
    }
    match status.as_u16() {
        400 | 422 => "Controller rejected project change input.",
        401 | 403 => "Controller denied project change. Check runner permissions and Cell ownership.",
        409 => "Project conflict. Check list_projects for a changed revision, eight active projects or a Cell already in another group. If the request ID was used, reconcile the original edit before acting.",
        _ => PROJECT_UNCERTAIN,
    }
    .into()
}

pub(super) fn verify_projects(value: Value, inventory: &Inventory) -> Result<Projects, String> {
    let projects: Projects = serde_json::from_value(value).map_err(|_| MISMATCH)?;
    if !projects.valid() {
        return Err(MISMATCH.into());
    }
    let owned: HashSet<&str> = inventory.cells.iter().map(|c| c.id.as_str()).collect();
    if projects.projects.iter().any(|p| {
        p.members
            .iter()
            .any(|m| !owned.contains(m.cell_id.as_str()))
    }) {
        return Err(MISMATCH.into());
    }
    Ok(projects)
}

fn verify_project_change(
    value: Value,
    inventory: &Inventory,
    change: &ProjectChange,
) -> Result<Projects, String> {
    let projects = verify_projects(value, inventory).map_err(|_| PROJECT_UNCERTAIN)?;
    let found = projects.projects.iter().find(|p| p.name == change.name);
    if change.delete {
        if found.is_some() {
            return Err(PROJECT_UNCERTAIN.into());
        }
    } else {
        let Some(project) = found else {
            return Err(PROJECT_UNCERTAIN.into());
        };
        // Creation can reuse a deleted name with its continued revision.
        // The response schema already requires a positive revision.
        let wrong_revision =
            change.revision != 0 && change.revision.checked_add(1) != Some(project.revision);
        let expected_members: BTreeSet<(&str, &str)> = change
            .members
            .iter()
            .map(|m| (m.name.as_str(), m.cell_id.as_str()))
            .collect();
        let actual_members: BTreeSet<(&str, &str)> = project
            .members
            .iter()
            .map(|m| (m.name.as_str(), m.cell_id.as_str()))
            .collect();
        if wrong_revision || actual_members != expected_members {
            return Err(PROJECT_UNCERTAIN.into());
        }
    }
    Ok(projects)
}

impl Session {
    pub(super) fn allows_projects(&self, me: &Value) -> bool {
        self.multi()
            && self.matches_account(me)
            && me.get("compute_projects").and_then(Value::as_bool) == Some(true)
    }

    async fn authorize_projects(&self, remote: &Remote) -> Result<Inventory, String> {
        if !self.multi() {
            return Err(MISMATCH.into());
        }
        let me = self.authorize(remote).await?;
        if !self.allows_projects(&me) {
            return Err(PROJECTS_DISABLED.into());
        }
        Inventory::parse(read(remote, "/v1/sandboxes").await?)
    }

    fn record_project_intent(&self, key: &str, change: &ProjectChange) -> Result<(), String> {
        self.record(
            &format!("project-{key}.json"),
            &json!({"runner": self.runner, "key": key, "change": change}),
        )
        .map_err(|_| PROJECT_JOURNAL.into())
    }
}

#[tool_router(router = project_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        name = "list_projects",
        description = "List this dedicated runner's active compute projects and member Cells. Requires fresh /v1/me compute_projects authority. Projects only group this runner's confirmed Cells and have no guest, connectivity or DNS effects. Use list_projects to reconcile after any uncertain set_project call.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_projects(
        &self,
        Parameters(_): Parameters<Empty>,
    ) -> Result<Json<Projects>, String> {
        let session = self.sandbox()?;
        let inventory = session.authorize_projects(&self.controller).await?;
        let reply = self
            .controller
            .send(get_projects_request()?, 15)
            .await
            .map_err(get_error)?;
        verify_projects(reply, &inventory).map(Json)
    }

    #[tool(
        name = "set_project",
        description = "Create (revision 0), atomically replace membership (exact positive revision, 0-8 of this runner's confirmed Cells), or delete (delete: true with positive revision and empty members) a compute project. Supply a fresh 32-character lowercase hex request_id. Labels start with a-z, use a-z, 0-9 or hyphens (max 31 chars, no trailing hyphen). At most 8 active projects. A recreated name gets a higher revision. Each Cell belongs to at most one project. Requires fresh /v1/me compute_projects authority. No guest, connectivity or DNS effects. Never replay or retry on uncertainty; reconcile with list_projects first.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn set_project(
        &self,
        Parameters(input): Parameters<SetProject>,
    ) -> Result<Json<Projects>, String> {
        let session = self.sandbox()?;
        let (request_id, change) = input.validate()?;
        let _lock = session.lock()?;
        let inventory = session.authorize_projects(&self.controller).await?;
        if !members_in_inventory(&change.members, &inventory) {
            return Err(PROJECT_INVENTORY.into());
        }
        let key = project_key(&session.runner, &request_id);
        session.record_project_intent(&key, &change)?;
        let req = post_project_request(&key, &change)?;
        let reply = self.controller.send(req, 15).await.map_err(post_error)?;
        verify_project_change(reply, &inventory, &change).map(Json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    #[test]
    fn projects_authority_requires_fresh_dedicated_runner_claim() {
        let base = json!({
            "principal": "builder",
            "role": "runner",
            "kind": "service",
            "max_cells": 3,
            "file_transfer": "chunks-v1"
        });
        let session = runner_session(PathBuf::from("/unused"));
        assert!(session.matches_account(&base));
        assert!(!session.allows_projects(&base));

        let mut granted = base.clone();
        granted["compute_projects"] = json!(true);
        assert!(session.matches_account(&granted));
        assert!(session.allows_projects(&granted));

        // Single-sandbox session never receives compute projects authority.
        let single = Session {
            dir: PathBuf::from("/unused"),
            runner: "builder".into(),
            scope: Scope::Single,
        };
        let mut single_me = granted.clone();
        single_me["max_cells"] = json!(1);
        assert!(single.matches_account(&single_me));
        assert!(!single.allows_projects(&single_me));

        // Any value other than exact boolean true denies projects while keeping compute usable.
        for other in [
            Value::Null,
            json!(false),
            json!("true"),
            json!(1),
            json!([true]),
            json!({"enabled": true}),
        ] {
            let mut v = base.clone();
            v["compute_projects"] = other.clone();
            assert!(session.matches_account(&v), "{other}");
            assert!(!session.allows_projects(&v), "{other}");
        }

        // Disqualified runner identities never gain project authority even with compute_projects.
        for (field, bad) in [
            ("principal", json!("other")),
            ("kind", json!("user")),
            ("role", json!("operator")),
            ("role", json!("viewer")),
            ("role", json!("manager")),
            ("role", json!("submitter")),
            ("max_cells", json!(0)),
            ("max_cells", json!(9)),
            ("task_worker", json!(true)),
            ("task_worker", json!(false)),
            ("file_transfer", Value::Null),
        ] {
            let mut v = granted.clone();
            v[field] = bad;
            assert!(!session.allows_projects(&v), "{field}");
        }
    }

    #[test]
    fn strict_input_validation_and_labels() {
        let valid_req = "a".repeat(32);
        let c1 = cell_id('1');
        let c2 = cell_id('2');

        // Empty input for list_projects rejects any extra field, including owner.
        assert!(serde_json::from_value::<Empty>(json!({})).is_ok());
        for key in ["owner", "project", "name", "request_id"] {
            assert!(
                serde_json::from_value::<Empty>(json!({key: "alice"})).is_err(),
                "{key}"
            );
        }

        let parse = |v: Value| {
            serde_json::from_value::<SetProject>(v)
                .ok()
                .and_then(|s| s.validate().ok())
        };

        // Valid create (rev 0), update (positive rev), delete (positive rev, empty members).
        let (rid, create) = parse(json!({
            "request_id": valid_req,
            "name": "a1-app",
            "revision": 0,
            "members": [{"name": "web-1", "cell_id": c1}],
            "delete": false
        }))
        .unwrap();
        assert_eq!(rid, valid_req);
        assert_eq!(create.revision, 0);
        assert!(!create.delete);
        assert_eq!(create.members.len(), 1);

        assert!(
            parse(json!({
                "request_id": valid_req,
                "name": "a",
                "revision": 0,
                "members": [],
                "delete": false
            }))
            .is_some()
        );
        assert!(
            parse(json!({
                "request_id": valid_req,
                "name": "a".repeat(31),
                "revision": 7,
                "members": [
                    {"name": "db", "cell_id": c1},
                    {"name": "web", "cell_id": c2}
                ],
                "delete": false
            }))
            .is_some()
        );
        assert!(
            parse(json!({
                "request_id": valid_req,
                "name": "app",
                "revision": 1,
                "members": [],
                "delete": true
            }))
            .is_some()
        );

        // Max 8 members accepted; 9 rejected.
        let eight: Vec<Value> = ['1', '2', '3', '4', '5', '6', '7', '8']
            .iter()
            .enumerate()
            .map(|(i, &ch)| json!({"name": format!("m{i}"), "cell_id": cell_id(ch)}))
            .collect();
        assert!(
            parse(json!({
                "request_id": valid_req,
                "name": "full",
                "revision": 0,
                "members": eight,
                "delete": false
            }))
            .is_some()
        );
        let mut nine = eight;
        nine.push(json!({"name": "m8", "cell_id": cell_id('9')}));
        assert!(
            parse(json!({
                "request_id": valid_req,
                "name": "too-many",
                "revision": 0,
                "members": nine,
                "delete": false
            }))
            .is_none()
        );

        // Strict unknown-field rejection (no owner control).
        let base = json!({
            "request_id": valid_req,
            "name": "app",
            "revision": 0,
            "members": [],
            "delete": false
        });
        for extra in ["owner", "compute_owner", "actor", "host", "network", "dns"] {
            let mut v = base.clone();
            v[extra] = json!("alice");
            assert!(serde_json::from_value::<SetProject>(v).is_err(), "{extra}");
        }
        assert!(
            serde_json::from_value::<SetProject>(json!({
                "request_id": valid_req,
                "name": "app",
                "revision": 0,
                "members": [{"name": "web", "cell_id": c1, "owner": "alice"}],
                "delete": false
            }))
            .is_err()
        );

        // Missing required fields rejected.
        for missing in ["request_id", "name", "revision", "members", "delete"] {
            let mut v = base.clone();
            v.as_object_mut().unwrap().remove(missing);
            assert!(
                serde_json::from_value::<SetProject>(v).is_err(),
                "missing {missing}"
            );
        }

        // Invalid request_id rejected.
        for bad_req in [
            "A".repeat(32),
            "a".repeat(31),
            "a".repeat(33),
            format!("g{}", "a".repeat(31)),
            String::new(),
        ] {
            let mut v = base.clone();
            v["request_id"] = json!(bad_req);
            assert!(parse(v).is_none(), "req {bad_req}");
        }

        // Invalid labels rejected (project name and member name).
        for bad_label in [
            String::new(),
            "1abc".into(),
            "-abc".into(),
            "abc-".into(),
            "App".into(),
            "a_b".into(),
            "a.b".into(),
            "a/b".into(),
            "a".repeat(32),
        ] {
            let mut v = base.clone();
            v["name"] = json!(bad_label);
            assert!(parse(v).is_none(), "name {bad_label}");

            let mut m = base.clone();
            m["members"] = json!([{"name": bad_label, "cell_id": c1}]);
            assert!(parse(m).is_none(), "member {bad_label}");
        }

        // Delete requires positive revision and empty members.
        assert!(
            parse(json!({
                "request_id": valid_req,
                "name": "app",
                "revision": 0,
                "members": [],
                "delete": true
            }))
            .is_none()
        );
        assert!(
            parse(json!({
                "request_id": valid_req,
                "name": "app",
                "revision": 1,
                "members": [{"name": "web", "cell_id": c1}],
                "delete": true
            }))
            .is_none()
        );

        // Revision ceiling, duplicate member names, duplicate cell IDs, invalid cell ID.
        assert!(
            parse(json!({
                "request_id": valid_req,
                "name": "app",
                "revision": (1u64 << 53) - 1,
                "members": [],
                "delete": false
            }))
            .is_none()
        );
        assert!(
            parse(json!({
                "request_id": valid_req,
                "name": "app",
                "revision": 0,
                "members": [
                    {"name": "web", "cell_id": c1},
                    {"name": "web", "cell_id": c2}
                ],
                "delete": false
            }))
            .is_none()
        );
        assert!(
            parse(json!({
                "request_id": valid_req,
                "name": "app",
                "revision": 0,
                "members": [
                    {"name": "web", "cell_id": c1},
                    {"name": "api", "cell_id": c1}
                ],
                "delete": false
            }))
            .is_none()
        );
        assert!(
            parse(json!({
                "request_id": valid_req,
                "name": "app",
                "revision": 0,
                "members": [{"name": "web", "cell_id": "c-BAD"}],
                "delete": false
            }))
            .is_none()
        );
    }

    #[tokio::test]
    async fn wire_requests_match_controller_contract() {
        let get_req = get_projects_request().unwrap();
        assert_eq!(get_req.method(), "GET");
        assert_eq!(get_req.uri(), "/v1/compute/projects");
        assert_eq!(get_req.headers().len(), 1);
        assert_eq!(get_req.headers()["host"], NAME);
        assert!(get_req.headers().get("idempotency-key").is_none());
        assert!(
            get_req
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty()
        );

        let change = ProjectChange {
            name: "app".into(),
            revision: 0,
            members: vec![Member {
                name: "web".into(),
                cell_id: cell_id('a'),
            }],
            delete: false,
        };
        let key = project_key("builder", &"f".repeat(32));
        let post_req = post_project_request(&key, &change).unwrap();
        assert_eq!(post_req.method(), "POST");
        assert_eq!(post_req.uri(), "/v1/compute/projects");
        assert_eq!(post_req.headers().len(), 3);
        assert_eq!(post_req.headers()["host"], NAME);
        assert_eq!(post_req.headers()["idempotency-key"], key.as_str());
        assert_eq!(post_req.headers()["content-type"], "application/json");
        let body: Value =
            serde_json::from_slice(&post_req.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(
            body,
            json!({
                "name": "app",
                "revision": 0,
                "members": [{"name": "web", "cell_id": cell_id('a')}],
                "delete": false
            })
        );
        assert!(body.get("request_id").is_none());
        assert!(body.get("owner").is_none());
    }

    #[test]
    fn verifies_inventory_membership_and_responses() {
        let inv = inventory_for(&['1', '2']);
        let c1 = cell_id('1');
        let c2 = cell_id('2');
        let foreign = cell_id('9');

        assert!(members_in_inventory(
            &[
                Member {
                    name: "a".into(),
                    cell_id: c1.clone()
                },
                Member {
                    name: "b".into(),
                    cell_id: c2.clone()
                }
            ],
            &inv
        ));
        assert!(!members_in_inventory(
            &[Member {
                name: "a".into(),
                cell_id: foreign.clone()
            }],
            &inv
        ));

        let listed = json!({
            "projects": [{
                "name": "app",
                "revision": 1,
                "members": [
                    {"name": "api", "cell_id": c2},
                    {"name": "web", "cell_id": c1}
                ]
            }]
        });
        assert!(
            verify_projects(json!({"projects": []}), &inventory_for(&[]))
                .unwrap()
                .projects
                .is_empty()
        );
        assert_eq!(
            verify_projects(listed.clone(), &inv)
                .unwrap()
                .projects
                .len(),
            1
        );

        let nine_projects: Vec<Value> = (0..9)
            .map(|i| json!({"name": format!("p{i}"), "revision": 1, "members": []}))
            .collect();
        assert!(verify_projects(json!({"projects": nine_projects}), &inv).is_err());

        // Reject foreign cell IDs, unknown fields, duplicate cell across projects, rev 0.
        for bad in [
            json!({
                "projects": [{
                    "name": "app",
                    "revision": 1,
                    "members": [{"name": "web", "cell_id": foreign}]
                }]
            }),
            json!({
                "projects": [],
                "owner": "alice"
            }),
            json!({
                "projects": [],
                "request_id": "a".repeat(32)
            }),
            json!({
                "projects": [{
                    "name": "app",
                    "revision": 0,
                    "members": []
                }]
            }),
            json!({
                "projects": [{
                    "name": "app",
                    "revision": 1,
                    "members": [],
                    "extra": true
                }]
            }),
            json!({
                "projects": [
                    {"name": "a", "revision": 1, "members": [{"name": "m", "cell_id": c1}]},
                    {"name": "b", "revision": 1, "members": [{"name": "m", "cell_id": c1}]}
                ]
            }),
        ] {
            assert!(verify_projects(bad.clone(), &inv).is_err(), "{bad}");
        }

        // Order-independent member verification on create/update; absence verified on delete.
        let change = ProjectChange {
            name: "app".into(),
            revision: 0,
            members: vec![
                Member {
                    name: "web".into(),
                    cell_id: c1.clone(),
                },
                Member {
                    name: "api".into(),
                    cell_id: c2.clone(),
                },
            ],
            delete: false,
        };
        assert!(verify_project_change(listed.clone(), &inv, &change).is_ok());

        // Wrong returned revision or missing member fails as uncertain.
        let wrong_rev = json!({
            "projects": [{
                "name": "app",
                "revision": 2,
                "members": [
                    {"name": "api", "cell_id": c2},
                    {"name": "web", "cell_id": c1}
                ]
            }]
        });
        assert!(verify_project_change(wrong_rev.clone(), &inv, &change).is_ok());
        let stale = ProjectChange {
            revision: 2,
            ..change.clone()
        };
        assert!(verify_project_change(wrong_rev, &inv, &stale).is_err());

        let missing_member = json!({
            "projects": [{
                "name": "app",
                "revision": 1,
                "members": [{"name": "web", "cell_id": c1}]
            }]
        });
        assert!(verify_project_change(missing_member, &inv, &change).is_err());

        let update_empty = ProjectChange {
            name: "app".into(),
            revision: 1,
            members: Vec::new(),
            delete: false,
        };
        assert!(
            verify_project_change(
                json!({
                    "projects": [
                        {"name": "app", "revision": 2, "members": []},
                        {"name": "other", "revision": 1, "members": [{"name": "db", "cell_id": c1}]}
                    ]
                }),
                &inv,
                &update_empty,
            )
            .is_ok()
        );

        let delete_change = ProjectChange {
            name: "app".into(),
            revision: 1,
            members: Vec::new(),
            delete: true,
        };
        assert!(verify_project_change(json!({"projects": []}), &inv, &delete_change).is_ok());
        assert!(verify_project_change(listed, &inv, &delete_change).is_err());
    }

    #[test]
    fn ledger_key_domain_separation_and_create_only_journal() {
        let req = "0123456789abcdef0123456789abcdef";
        let key = project_key("builder", req);
        assert!(key_valid(&key));
        assert_eq!(key, project_key("builder", req));
        assert_ne!(key, op_key("builder", "launch", req));
        assert_ne!(key, op_key("builder", &cell_id('1'), req));
        assert_ne!(key, project_key("other", req));
        assert_ne!(key, project_key("builder", &"f".repeat(32)));

        let dir = env::temp_dir().join(format!("project-journal-{}", job::key().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let session = runner_session(dir.clone());
        let change = ProjectChange {
            name: "app".into(),
            revision: 0,
            members: Vec::new(),
            delete: false,
        };
        session.record_project_intent(&key, &change).unwrap();
        // Second attempt with the same request_id is refused locally (no overwrite, no replay).
        let err = session.record_project_intent(&key, &change).unwrap_err();
        assert!(err.contains("list_projects"));
        let stored: Value =
            serde_json::from_slice(&fs::read(dir.join(format!("project-{key}.json"))).unwrap())
                .unwrap();
        assert_eq!(
            stored,
            json!({"runner": "builder", "key": key, "change": change})
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn http_error_mapping_preserves_uncertainty_contract() {
        assert!(post_error(StatusCode::CONFLICT).contains("list_projects"));
        for uncertain in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            let msg = post_error(uncertain);
            assert!(msg.contains("Never replay"), "{uncertain}: {msg}");
            assert!(msg.contains("list_projects"), "{uncertain}: {msg}");
        }
        assert!(post_error(StatusCode::BAD_REQUEST).contains("rejected"));
        assert!(post_error(StatusCode::FORBIDDEN).contains("denied"));
        assert!(get_error(StatusCode::FORBIDDEN).contains("denied"));
        assert!(get_error(StatusCode::NOT_FOUND).contains("does not support"));
    }

    #[test]
    fn project_tools_only_in_multi_cell_compute_mode_and_schemas_match() {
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
            .find(|t| t.name == "list_projects")
            .unwrap();
        let list_ann = list.annotations.as_ref().unwrap();
        assert_eq!(list_ann.read_only_hint, Some(true));
        assert_eq!(list_ann.destructive_hint, Some(false));
        assert_eq!(list_ann.idempotent_hint, Some(true));
        assert_eq!(list_ann.open_world_hint, Some(false));
        assert!(list.output_schema.is_some());
        let list_in = json!(list.input_schema);
        assert!(list_in["properties"].get("owner").is_none());

        let set = compute_tools
            .iter()
            .find(|t| t.name == "set_project")
            .unwrap();
        let set_ann = set.annotations.as_ref().unwrap();
        assert_eq!(set_ann.read_only_hint, Some(false));
        assert_eq!(set_ann.destructive_hint, Some(true));
        assert_eq!(set_ann.idempotent_hint, Some(false));
        assert_eq!(set_ann.open_world_hint, Some(false));
        assert!(set.output_schema.is_some());
        let set_in = json!(set.input_schema);
        let required = set_in["required"].as_array().unwrap();
        for field in ["request_id", "name", "revision", "members", "delete"] {
            assert!(required.contains(&json!(field)), "missing {field}");
        }
        assert!(set_in["properties"].get("owner").is_none());
        let set_desc = set.description.as_deref().unwrap();
        for phrase in [
            "revision 0",
            "delete: true",
            "request_id",
            "compute_projects",
            "No guest, connectivity or DNS effects",
            "list_projects",
        ] {
            assert!(
                set_desc.contains(phrase),
                "missing '{phrase}' in {set_desc}"
            );
        }

        // Single-Cell sandbox and default modes do not expose project tools.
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
        assert!(
            !single_tools
                .iter()
                .any(|t| t.name == "list_projects" || t.name == "set_project")
        );

        let default_tools = Tools::default().router().list_all();
        assert!(
            !default_tools
                .iter()
                .any(|t| t.name == "list_projects" || t.name == "set_project")
        );
    }
}
