//! Read-only visibility into point-in-time live established TCP stream counts
//! for this runner's active project connection grants.
use super::*;
use cells_core::project::network::{
    ConnectionAction, ConnectionRequest, MAX_SECONDS, MIN_SECONDS, Rule,
};
use hyper::StatusCode;
use std::collections::{BTreeMap, BTreeSet};

const STREAMS_PATH: &str = "/v1/compute/streams";
const MAX_PROJECTS: usize = 8;
const MAX_MEMBERS: usize = 8;
const MAX_OBSERVED_AGE: u64 = 5;
const MAX_OBSERVED_SKEW: u64 = 5;
const MAX_OPEN_PER_RULE: u8 = 10;
const MAX_OPEN_PER_SOURCE: u16 = 10;
const MAX_OPEN_PER_PROJECT: u16 = 16;

const LIST_STREAMS_DISABLED: &str =
    "Listing project streams requires compute_projects for this runner";

// Avoid serde's implicit Option default so a missing "open" field is rejected
// while an explicit JSON null still decodes as None (unknown).
fn required_open<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<u8>, D::Error> {
    Option::<u8>::deserialize(d)
}

fn open_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": ["integer", "null"],
        "minimum": 0,
        "maximum": 10
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct StreamRule {
    /// Source member label.
    from: String,
    /// Destination member label.
    to: String,
    /// Destination nonprivileged TCP port (>= 1024, excluding 3128).
    port: u16,
    /// Point-in-time established TCP stream count (0-10; sum <= 10 per source and <= 16 per project), or explicit null when unknown (unsupported, missing or stale worker, approval withdrawn, unconfirmed grant or incomplete data). Excludes pending handshakes and DNS.
    #[serde(deserialize_with = "required_open")]
    #[schemars(required, schema_with = "open_schema")]
    open: Option<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProjectStream {
    /// Existing project label for this active project connection grant.
    name: String,
    /// Exact positive project revision recorded for this grant.
    revision: u64,
    /// Absolute Unix timestamp in seconds when this temporary grant expires (1-300 seconds after observed_at, without any 5-second margin). No automatic renewal.
    expires_at: u64,
    /// 1-32 unique directed private TCP rules with point-in-time established stream counts (within a project, all counts are known integers 0-10 or all are null).
    rules: Vec<StreamRule>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ProjectStreams {
    /// Controller observation timestamp in Unix seconds.
    observed_at: u64,
    /// Active project connection grants sorted by project name, with per-rule established stream counts or explicit null when unknown.
    projects: Vec<ProjectStream>,
}

fn get_streams_request() -> Result<Request<Full<Bytes>>, String> {
    Request::get(STREAMS_PATH)
        .header("host", NAME)
        .body(Full::new(Bytes::new()))
        .map_err(|_| MISMATCH.into())
}

fn get_error(status: StatusCode) -> String {
    match status.as_u16() {
        400 | 422 => "Controller rejected project streams request.",
        401 | 403 => "Project streams access denied. Check runner permissions.",
        404 | 405 => "Controller does not support listing project streams.",
        503 => "Project streams unavailable. Try again later.",
        504 => "Timed out reading project streams.",
        _ => "Cannot read project streams.",
    }
    .into()
}

fn now_secs() -> Result<u64, String> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| MISMATCH)?
        .as_secs();
    if now == 0 {
        return Err(MISMATCH.into());
    }
    Ok(now)
}

fn verify_streams_reply(value: Value, now: u64) -> Result<ProjectStreams, String> {
    if now == 0 {
        return Err(MISMATCH.into());
    }
    let list: ProjectStreams = serde_json::from_value(value).map_err(|_| MISMATCH)?;
    if list.observed_at == 0
        || list.observed_at > now.saturating_add(MAX_OBSERVED_SKEW)
        || now > list.observed_at.saturating_add(MAX_OBSERVED_AGE)
        || list.projects.len() > MAX_PROJECTS
    {
        return Err(MISMATCH.into());
    }
    let mut prev_name: Option<&str> = None;
    for project in &list.projects {
        if prev_name.is_some_and(|prev| prev >= project.name.as_str()) {
            return Err(MISMATCH.into());
        }
        prev_name = Some(project.name.as_str());
        let plain_rules: Vec<Rule> = project
            .rules
            .iter()
            .map(|r| Rule {
                from: r.from.clone(),
                to: r.to.clone(),
                port: r.port,
            })
            .collect();
        let wire = ConnectionRequest {
            name: project.name.clone(),
            revision: project.revision,
            seconds: MIN_SECONDS,
            rules: plain_rules,
        };
        if wire.action() != Some(ConnectionAction::Open) {
            return Err(MISMATCH.into());
        }
        let mut members = BTreeSet::new();
        for r in &project.rules {
            members.insert(r.from.as_str());
            members.insert(r.to.as_str());
        }
        if members.len() > MAX_MEMBERS {
            return Err(MISMATCH.into());
        }
        let Some(remaining) = project.expires_at.checked_sub(list.observed_at) else {
            return Err(MISMATCH.into());
        };
        if remaining == 0 || remaining > MAX_SECONDS {
            return Err(MISMATCH.into());
        }
        let all_known = project.rules.iter().all(|r| r.open.is_some());
        let all_null = project.rules.iter().all(|r| r.open.is_none());
        if !all_known && !all_null {
            return Err(MISMATCH.into());
        }
        if all_known {
            let mut per_source: BTreeMap<&str, u16> = BTreeMap::new();
            let mut project_total: u16 = 0;
            for r in &project.rules {
                let Some(count) = r.open else {
                    return Err(MISMATCH.into());
                };
                if count > MAX_OPEN_PER_RULE {
                    return Err(MISMATCH.into());
                }
                let src = per_source.entry(r.from.as_str()).or_insert(0);
                *src = src.saturating_add(u16::from(count));
                if *src > MAX_OPEN_PER_SOURCE {
                    return Err(MISMATCH.into());
                }
                project_total = project_total.saturating_add(u16::from(count));
                if project_total > MAX_OPEN_PER_PROJECT {
                    return Err(MISMATCH.into());
                }
            }
        }
    }
    Ok(list)
}

impl Session {
    async fn authorize_stream_list(&self, remote: &Remote) -> Result<(), String> {
        if !self.multi() {
            return Err(MISMATCH.into());
        }
        let me = self.authorize(remote).await?;
        if !self.allows_projects(&me) {
            return Err(LIST_STREAMS_DISABLED.into());
        }
        Ok(())
    }
}

#[tool_router(router = stream_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        name = "list_project_streams",
        description = "List point-in-time counts of live established TCP streams per rule for this dedicated runner's active project connection grants, sorted by project name, with observation timestamp observed_at. Requires fresh /v1/me compute_projects: true identity (no compute_network: \"project\" required). Each rule reports open as either an integer 0-10 (established streams only, excluding pending handshakes and DNS; sum at most 10 per source and 16 per project) or explicit null when unknown (unsupported, missing or stale worker, withdrawn approval, unconfirmed grant or incomplete data). Within one project all open counts are either known or all null. Unlike list_project_connections (which reports open controller connection receipts only), this reports live stream counts when available. Read-only; no automatic writes or retries.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_project_streams(
        &self,
        Parameters(_): Parameters<Empty>,
    ) -> Result<Json<ProjectStreams>, String> {
        let session = self.sandbox()?;
        session.authorize_stream_list(&self.controller).await?;
        let reply = self
            .controller
            .send(get_streams_request()?, 15)
            .await
            .map_err(get_error)?;
        let now = now_secs()?;
        verify_streams_reply(reply, now).map(Json)
    }
}

#[cfg(test)]
mod tests {
    const MAX_REVISION: u64 = (1 << 53) - 1;
    use super::*;
    use http_body_util::BodyExt;

    fn runner_session() -> Session {
        Session {
            dir: PathBuf::from("/unused"),
            runner: "builder".into(),
            scope: Scope::Runner,
        }
    }

    #[test]
    fn list_streams_authority_requires_compute_projects_not_compute_network() {
        let base = json!({
            "principal": "builder",
            "role": "runner",
            "kind": "service",
            "max_cells": 4,
            "file_transfer": "chunks-v1",
            "compute_projects": true
        });
        let session = runner_session();
        assert!(session.allows_projects(&base));
        assert!(!session.allows_project_network(&base));
        for net in ["none", "internet", "project"] {
            let mut v = base.clone();
            v["compute_network"] = json!(net);
            assert!(session.allows_projects(&v), "{net}");
        }
        for bad in [Value::Null, json!(false), json!("true"), json!(1)] {
            let mut v = base.clone();
            v["compute_projects"] = bad.clone();
            assert!(!session.allows_projects(&v), "{bad}");
        }
        let mut removed = base.clone();
        removed.as_object_mut().unwrap().remove("compute_projects");
        assert!(!session.allows_projects(&removed));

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
            let mut v = base.clone();
            v[field] = bad;
            assert!(!session.allows_projects(&v), "{field}");
        }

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
    async fn list_streams_wire_request_has_no_query_key_or_body() {
        let req = get_streams_request().unwrap();
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri(), "/v1/compute/streams");
        assert!(req.uri().query().is_none());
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

        // Input strictly accepts only {} with no optional or unknown fields.
        assert!(serde_json::from_value::<Empty>(json!({})).is_ok());
        for key in [
            "name",
            "project",
            "revision",
            "request_id",
            "owner",
            "open",
            "include_unknown",
        ] {
            assert!(
                serde_json::from_value::<Empty>(json!({key: "app"})).is_err(),
                "{key}"
            );
        }
    }

    #[test]
    fn http_error_mapping_covers_read_only_failures() {
        assert!(get_error(StatusCode::BAD_REQUEST).contains("rejected"));
        assert!(get_error(StatusCode::UNPROCESSABLE_ENTITY).contains("rejected"));
        assert!(get_error(StatusCode::UNAUTHORIZED).contains("denied"));
        assert!(get_error(StatusCode::FORBIDDEN).contains("denied"));
        assert!(get_error(StatusCode::NOT_FOUND).contains("does not support"));
        assert!(get_error(StatusCode::METHOD_NOT_ALLOWED).contains("does not support"));
        assert!(get_error(StatusCode::SERVICE_UNAVAILABLE).contains("unavailable"));
        assert!(get_error(StatusCode::GATEWAY_TIMEOUT).contains("Timed out"));
        assert!(get_error(StatusCode::INTERNAL_SERVER_ERROR).contains("Cannot read"));
    }

    #[test]
    fn verifies_strict_list_streams_replies_and_caps() {
        let now = 1_765_650_000u64;

        // Empty listing and observed_at +/- 5s boundaries accepted.
        for obs in [now - 5, now, now + 5] {
            let empty =
                verify_streams_reply(json!({"observed_at": obs, "projects": []}), now).unwrap();
            assert_eq!(empty.observed_at, obs);
            assert!(empty.projects.is_empty());
        }

        // Valid sorted listing: one project with known counts (including 0 and exact caps)
        // and another project with all null (unknown). Serialization preserves explicit null.
        let valid = json!({
            "observed_at": now,
            "projects": [
                {
                    "name": "alpha",
                    "revision": 1,
                    "expires_at": now + 1,
                    "rules": [
                        {"from": "web", "to": "api", "port": 1024, "open": 6},
                        {"from": "web", "to": "db", "port": 5432, "open": 4},
                        {"from": "api", "to": "db", "port": 5432, "open": 6},
                        {"from": "db", "to": "api", "port": 8080, "open": 0}
                    ]
                },
                {
                    "name": "beta",
                    "revision": MAX_REVISION,
                    "expires_at": now + 300,
                    "rules": [
                        {"from": "web", "to": "api", "port": 8000, "open": null},
                        {"from": "api", "to": "web", "port": 8000, "open": null}
                    ]
                }
            ]
        });
        let parsed = verify_streams_reply(valid.clone(), now).unwrap();
        assert_eq!(parsed.observed_at, now);
        assert_eq!(parsed.projects.len(), 2);
        assert_eq!(parsed.projects[0].rules[0].open, Some(6));
        assert_eq!(parsed.projects[0].rules[3].open, Some(0));
        assert_eq!(parsed.projects[1].rules[0].open, None);
        assert_eq!(serde_json::to_value(&parsed).unwrap(), valid);

        // Two projects can each independently reach the 16-stream project cap.
        let two_at_cap = json!({
            "observed_at": now,
            "projects": [
                {
                    "name": "alpha",
                    "revision": 1,
                    "expires_at": now + 60,
                    "rules": [
                        {"from": "a", "to": "b", "port": 8000, "open": 10},
                        {"from": "b", "to": "a", "port": 8000, "open": 6}
                    ]
                },
                {
                    "name": "beta",
                    "revision": 2,
                    "expires_at": now + 60,
                    "rules": [
                        {"from": "a", "to": "c", "port": 8000, "open": 8},
                        {"from": "b", "to": "c", "port": 8000, "open": 8}
                    ]
                }
            ]
        });
        assert!(verify_streams_reply(two_at_cap, now).is_ok());

        // Max 8 sorted projects accepted; 9 rejected.
        let mut eight: Vec<Value> = (0..8)
            .map(|i| {
                json!({
                    "name": format!("p{i}"),
                    "revision": 1,
                    "expires_at": now + 60,
                    "rules": [{"from": "web", "to": "api", "port": 3129, "open": 0}]
                })
            })
            .collect();
        assert!(verify_streams_reply(json!({"observed_at": now, "projects": eight}), now).is_ok());
        eight.push(json!({
            "name": "p8",
            "revision": 1,
            "expires_at": now + 60,
            "rules": [{"from": "web", "to": "api", "port": 3129, "open": 0}]
        }));
        assert!(verify_streams_reply(json!({"observed_at": now, "projects": eight}), now).is_err());

        // Max 32 unique rules and 8 distinct members accepted; 33 rules or 9 distinct members rejected.
        let mut thirty_two: Vec<Value> = (0..32u16)
            .map(|i| json!({"from": "web", "to": "api", "port": 2000 + i, "open": 0}))
            .collect();
        assert!(
            verify_streams_reply(
                json!({
                    "observed_at": now,
                    "projects": [{
                        "name": "app",
                        "revision": 1,
                        "expires_at": now + 60,
                        "rules": thirty_two
                    }]
                }),
                now
            )
            .is_ok()
        );
        thirty_two.push(json!({"from": "api", "to": "web", "port": 2032, "open": 0}));
        assert!(
            verify_streams_reply(
                json!({
                    "observed_at": now,
                    "projects": [{
                        "name": "app",
                        "revision": 1,
                        "expires_at": now + 60,
                        "rules": thirty_two
                    }]
                }),
                now
            )
            .is_err()
        );

        let eight_members = json!([
            {"from": "m0", "to": "m1", "port": 8000, "open": null},
            {"from": "m2", "to": "m3", "port": 8000, "open": null},
            {"from": "m4", "to": "m5", "port": 8000, "open": null},
            {"from": "m6", "to": "m7", "port": 8000, "open": null}
        ]);
        assert!(
            verify_streams_reply(
                json!({
                    "observed_at": now,
                    "projects": [{
                        "name": "app",
                        "revision": 1,
                        "expires_at": now + 60,
                        "rules": eight_members
                    }]
                }),
                now
            )
            .is_ok()
        );
        let nine_members = json!([
            {"from": "m0", "to": "m1", "port": 8000, "open": null},
            {"from": "m2", "to": "m3", "port": 8000, "open": null},
            {"from": "m4", "to": "m5", "port": 8000, "open": null},
            {"from": "m6", "to": "m7", "port": 8000, "open": null},
            {"from": "m8", "to": "m0", "port": 8000, "open": null}
        ]);
        assert!(
            verify_streams_reply(
                json!({
                    "observed_at": now,
                    "projects": [{
                        "name": "app",
                        "revision": 1,
                        "expires_at": now + 60,
                        "rules": nine_members
                    }]
                }),
                now
            )
            .is_err()
        );

        // Missing "open" must fail on raw JSON text as well as serde_json::Value.
        assert!(
            serde_json::from_str::<ProjectStreams>(&format!(
                r#"{{"observed_at":{now},"projects":[{{"name":"app","revision":1,"expires_at":{},"rules":[{{"from":"web","to":"db","port":5432}}]}}]}}"#,
                now + 60
            ))
            .is_err()
        );
        // Zero local clock rejected.
        assert!(verify_streams_reply(json!({"observed_at": now, "projects": []}), 0).is_err());

        // Reject bad observed_at, missing/extra top-level fields.
        for bad_top in [
            json!({"observed_at": 0, "projects": []}),
            json!({"observed_at": now - 6, "projects": []}),
            json!({"observed_at": now + 6, "projects": []}),
            json!({"observed_at": u64::MAX, "projects": []}),
            json!({"observed_at": -1, "projects": []}),
            json!({"observed_at": now as f64 + 0.5, "projects": []}),
            json!({"observed_at": now.to_string(), "projects": []}),
            json!({"observed_at": now}),
            json!({"projects": []}),
            json!({"observed_at": now, "projects": {}}),
            json!({"observed_at": now, "connections": []}),
            json!({"observed_at": now, "projects": [], "owner": "alice"}),
            json!({"observed_at": now, "projects": [], "runner": "builder"}),
        ] {
            assert!(
                verify_streams_reply(bad_top.clone(), now).is_err(),
                "top bad: {bad_top}"
            );
        }

        // Reject unsorted or duplicate project names.
        let item = |name: &str| {
            json!({
                "name": name,
                "revision": 1,
                "expires_at": now + 60,
                "rules": [{"from": "web", "to": "db", "port": 5432, "open": 1}]
            })
        };
        for pair in [
            vec![item("beta"), item("alpha")],
            vec![item("app"), item("app")],
            vec![item("app-2"), item("app")],
        ] {
            assert!(
                verify_streams_reply(json!({"observed_at": now, "projects": pair}), now).is_err()
            );
        }

        // Reject bad open counts: missing open (serde Option pitfall), mixed known/null,
        // per-rule > 10, per-source > 10, per-project > 16, negative, float, string, bool, overflow.
        for bad_rules in [
            // Missing open field MUST be rejected (serde Option pitfall).
            json!([{"from": "web", "to": "db", "port": 5432}]),
            json!([
                {"from": "web", "to": "api", "port": 8000, "open": 0},
                {"from": "api", "to": "db", "port": 5432}
            ]),
            // Mixed known and null within one project.
            json!([
                {"from": "web", "to": "api", "port": 8000, "open": 0},
                {"from": "api", "to": "db", "port": 5432, "open": null}
            ]),
            json!([
                {"from": "web", "to": "api", "port": 8000, "open": null},
                {"from": "api", "to": "db", "port": 5432, "open": 1}
            ]),
            // Per-rule > 10.
            json!([{"from": "web", "to": "db", "port": 5432, "open": 11}]),
            json!([{"from": "web", "to": "db", "port": 5432, "open": 255}]),
            json!([{"from": "web", "to": "db", "port": 5432, "open": 256}]),
            // Per-source > 10 (6 + 5 = 11 for source "web", even though total <= 16).
            json!([
                {"from": "web", "to": "api", "port": 8000, "open": 6},
                {"from": "web", "to": "db", "port": 5432, "open": 5}
            ]),
            // Per-project > 16 (10 + 7 = 17 across two sources, each source <= 10).
            json!([
                {"from": "web", "to": "api", "port": 8000, "open": 10},
                {"from": "api", "to": "db", "port": 5432, "open": 7}
            ]),
            // Per-project > 16 across three sources (6 + 6 + 5 = 17).
            json!([
                {"from": "a", "to": "d", "port": 8000, "open": 6},
                {"from": "b", "to": "d", "port": 8000, "open": 6},
                {"from": "c", "to": "d", "port": 8000, "open": 5}
            ]),
            // Wrong JSON types for open.
            json!([{"from": "web", "to": "db", "port": 5432, "open": -1}]),
            json!([{"from": "web", "to": "db", "port": 5432, "open": 1.0}]),
            json!([{"from": "web", "to": "db", "port": 5432, "open": 1.5}]),
            json!([{"from": "web", "to": "db", "port": 5432, "open": "0"}]),
            json!([{"from": "web", "to": "db", "port": 5432, "open": "unknown"}]),
            json!([{"from": "web", "to": "db", "port": 5432, "open": true}]),
            json!([{"from": "web", "to": "db", "port": 5432, "open": false}]),
            json!([{"from": "web", "to": "db", "port": 5432, "open": []}]),
            json!([{"from": "web", "to": "db", "port": 5432, "open": {}}]),
            // Extra field on rule.
            json!([{"from": "web", "to": "db", "port": 5432, "open": 0, "pending": 0}]),
            json!([{"from": "web", "to": "db", "port": 5432, "open": 0, "protocol": "tcp"}]),
            // Rule invariants: empty, self, duplicate, privileged/proxy ports, bad labels.
            json!([]),
            json!([{"from": "web", "to": "web", "port": 5432, "open": 0}]),
            json!([
                {"from": "web", "to": "db", "port": 5432, "open": 0},
                {"from": "web", "to": "db", "port": 5432, "open": 1}
            ]),
            json!([{"from": "web", "to": "db", "port": 1023, "open": 0}]),
            json!([{"from": "web", "to": "db", "port": 3128, "open": 0}]),
            json!([{"from": "Web", "to": "db", "port": 5432, "open": 0}]),
            json!([{"from": "web", "to": "db-", "port": 5432, "open": 0}]),
        ] {
            assert!(
                verify_streams_reply(
                    json!({
                        "observed_at": now,
                        "projects": [{
                            "name": "app",
                            "revision": 1,
                            "expires_at": now + 60,
                            "rules": bad_rules
                        }]
                    }),
                    now
                )
                .is_err(),
                "rules bad: {bad_rules}"
            );
        }

        // Reject bad project entries: expiry boundaries, revision, name, extra/missing fields.
        let base_entry = item("app");
        for bad_entry in [
            json!({"name": "app", "revision": 1, "expires_at": now, "rules": [{"from": "web", "to": "db", "port": 5432, "open": 0}]}),
            json!({"name": "app", "revision": 1, "expires_at": now - 1, "rules": [{"from": "web", "to": "db", "port": 5432, "open": 0}]}),
            json!({"name": "app", "revision": 1, "expires_at": now - 4, "rules": [{"from": "web", "to": "db", "port": 5432, "open": 0}]}),
            json!({"name": "app", "revision": 1, "expires_at": 0, "rules": [{"from": "web", "to": "db", "port": 5432, "open": 0}]}),
            json!({"name": "app", "revision": 1, "expires_at": now + 301, "rules": [{"from": "web", "to": "db", "port": 5432, "open": 0}]}),
            json!({"name": "app", "revision": 1, "expires_at": now + 305, "rules": [{"from": "web", "to": "db", "port": 5432, "open": 0}]}),
            json!({"name": "app", "revision": 1, "expires_at": u64::MAX, "rules": [{"from": "web", "to": "db", "port": 5432, "open": 0}]}),
            json!({"name": "app", "revision": 0, "expires_at": now + 60, "rules": [{"from": "web", "to": "db", "port": 5432, "open": 0}]}),
            json!({"name": "app", "revision": MAX_REVISION + 1, "expires_at": now + 60, "rules": [{"from": "web", "to": "db", "port": 5432, "open": 0}]}),
            json!({"name": "App", "revision": 1, "expires_at": now + 60, "rules": [{"from": "web", "to": "db", "port": 5432, "open": 0}]}),
            json!({"name": "app-", "revision": 1, "expires_at": now + 60, "rules": [{"from": "web", "to": "db", "port": 5432, "open": 0}]}),
        ] {
            assert!(
                verify_streams_reply(json!({"observed_at": now, "projects": [bad_entry]}), now)
                    .is_err(),
                "entry bad: {bad_entry}"
            );
        }
        for extra in [
            "state",
            "owner",
            "runner",
            "host",
            "endpoints",
            "request_id",
            "issued_at",
            "active",
            "total",
        ] {
            let mut e = base_entry.clone();
            e[extra] = json!("x");
            assert!(
                verify_streams_reply(json!({"observed_at": now, "projects": [e]}), now).is_err(),
                "extra {extra}"
            );
        }
        for missing in ["name", "revision", "expires_at", "rules"] {
            let mut e = base_entry.clone();
            e.as_object_mut().unwrap().remove(missing);
            assert!(
                verify_streams_reply(json!({"observed_at": now, "projects": [e]}), now).is_err(),
                "missing {missing}"
            );
        }
    }

    #[test]
    fn stream_tool_only_in_multi_cell_mode_and_schema_matches() {
        let compute_tools = Tools {
            sandbox: Some(runner_session()),
            ..Default::default()
        }
        .router()
        .list_all();
        assert_eq!(
            compute_tools.len(),
            if cfg!(feature = "terminal") { 25 } else { 24 }
        );

        let streams = compute_tools
            .iter()
            .find(|t| t.name == "list_project_streams")
            .unwrap();
        let ann = streams.annotations.as_ref().unwrap();
        assert_eq!(ann.read_only_hint, Some(true));
        assert_eq!(ann.destructive_hint, Some(false));
        assert_eq!(ann.idempotent_hint, Some(true));
        assert_eq!(ann.open_world_hint, Some(false));

        // Input schema accepts only empty object and denies unknown fields.
        let in_schema = json!(streams.input_schema);
        assert_eq!(in_schema["additionalProperties"], json!(false));
        assert!(
            in_schema
                .get("properties")
                .and_then(Value::as_object)
                .is_none_or(serde_json::Map::is_empty)
        );
        assert!(in_schema.get("required").is_none());

        // Output schema matches exact wire shape and requires open (integer 0..=10 or null).
        let out_schema = json!(streams.output_schema);
        let mut top_keys: Vec<&str> = out_schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        top_keys.sort();
        assert_eq!(top_keys, vec!["observed_at", "projects"]);

        let proj = &out_schema["$defs"]["ProjectStream"];
        let mut proj_keys: Vec<&str> = proj["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        proj_keys.sort();
        assert_eq!(proj_keys, vec!["expires_at", "name", "revision", "rules"]);

        let rule = &out_schema["$defs"]["StreamRule"];
        let mut rule_keys: Vec<&str> = rule["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        rule_keys.sort();
        assert_eq!(rule_keys, vec!["from", "open", "port", "to"]);
        let rule_req: Vec<&str> = rule["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        for field in ["from", "to", "port", "open"] {
            assert!(rule_req.contains(&field), "missing required {field}");
        }
        assert_eq!(out_schema["additionalProperties"], json!(false));
        assert_eq!(proj["additionalProperties"], json!(false));
        assert_eq!(rule["additionalProperties"], json!(false));
        assert_eq!(
            rule["properties"]["open"]["type"],
            json!(["integer", "null"])
        );
        assert_eq!(rule["properties"]["open"]["minimum"], json!(0));
        assert_eq!(rule["properties"]["open"]["maximum"], json!(10));
        assert!(
            rule["properties"]["open"]["description"]
                .as_str()
                .is_some_and(|d| d.contains("pending handshakes and DNS"))
        );

        // Description covers live established counts vs receipts, caps, exclusions, and unknown semantics.
        let desc = streams.description.as_deref().unwrap();
        for phrase in [
            "point-in-time",
            "established",
            "observed_at",
            "compute_projects",
            "0-10",
            "pending handshakes and DNS",
            "10 per source",
            "16 per project",
            "null",
            "stale worker",
            "withdrawn",
            "unconfirmed grant",
            "incomplete data",
            "list_project_connections",
            "open controller connection receipts",
            "no automatic writes or retries",
        ] {
            assert!(desc.contains(phrase), "missing '{phrase}' in {desc}");
        }

        // Single-Cell sandbox and default modes must NOT expose list_project_streams.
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
                .any(|t| t.name == "list_project_streams")
        );

        let default_tools = Tools::default().router().list_all();
        assert!(
            !default_tools
                .iter()
                .any(|t| t.name == "list_project_streams")
        );
    }
}
