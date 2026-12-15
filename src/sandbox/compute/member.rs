//! Temporary member Cell access grants for a linked member. The controller binds
//! the recipient via sign-in. Both mutations use the caller's request_id as the
//! idempotency key unchanged, so even a lost share reply leaves the caller with
//! the access_id needed to revoke it.
use super::grant::{
    MAX_SAFE_INT, ObjectArgs, decode_object, expiry_valid, now_secs,
    post_error as grant_post_error, post_request, revoked_schema,
};
use super::*;
use hyper::StatusCode;

const SHARE_INPUT: &str = "Expected a valid cell_id, positive generation, access \"files\" or \"terminal\", ttl_seconds 15-120 and a fresh 32-character lowercase hex request_id.";
const REVOKE_INPUT: &str = "Expected the original access_id and a distinct fresh request_id, both 32-character lowercase hex.";
const ACCESS_ISOLATED: &str =
    "Cell access requires an isolated Ubuntu 24.04 Cell with network none.";
const ACCESS_JOURNAL: &str = "Cell access journal unavailable or request_id already recorded. Never replay a request. If a share reply is missing, call revoke_cell_access with the original share request_id as access_id and a fresh request_id.";
const SHARE_UNCERTAIN: &str = "Cell access share unconfirmed. Never retry the share. Call revoke_cell_access with the original share request_id as access_id and a fresh request_id.";
const REVOKE_UNCERTAIN: &str = "Cell access revocation unconfirmed. Never replay the request. Treat the access grant as active until expiry.";

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(inline)]
enum AccessMode {
    Files,
    Terminal,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ShareCellAccess {
    /// Owned, running Ubuntu 24.04 Cell with network "none".
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
    /// Exact current boot generation from sandbox_status.
    #[schemars(range(min = 1, max = 9007199254740991_u64))]
    generation: u64,
    /// "files" for read-only browsing under /work, or "terminal" which permits shell writes and includes browsing under /work (obtain explicit human agreement before offering a terminal).
    access: AccessMode,
    /// Temporary access lifetime in seconds (15-120), bounded by the Cell lease.
    #[schemars(range(min = 15, max = 120))]
    ttl_seconds: u64,
    /// Fresh random 32-character lowercase hex ID. Save it as access_id before sharing.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct RevokeCellAccess {
    /// Original share_cell_access request_id, even if its reply was lost.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    access_id: String,
    /// Fresh random 32-character lowercase hex ID distinct from access_id.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SharedCellAccess {
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
    /// Identical to the original share request_id.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    access_id: String,
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
    #[schemars(range(min = 1, max = 9007199254740991_u64))]
    generation: u64,
    /// Granted temporary access mode ("files" or "terminal").
    access: AccessMode,
    /// Absolute Unix expiry in seconds, no later than the Cell lease.
    #[schemars(range(min = 1))]
    expires_at: u64,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct RevokedCellAccess {
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    access_id: String,
    #[schemars(schema_with = "revoked_schema")]
    revoked: bool,
}

fn post_error(status: StatusCode, uncertain: &'static str) -> String {
    grant_post_error("cell access", "Cell access", status, uncertain)
}

impl ShareCellAccess {
    fn request(&self) -> Result<Request<Full<Bytes>>, String> {
        if !job::valid_id(&self.cell_id)
            || !(1..=MAX_SAFE_INT).contains(&self.generation)
            || !(15..=120).contains(&self.ttl_seconds)
            || !key_valid(&self.request_id)
        {
            return Err(SHARE_INPUT.into());
        }
        post_request(
            "/v1/compute/access",
            &self.request_id,
            json!({
                "cell_id": self.cell_id,
                "generation": self.generation,
                "access": self.access,
                "ttl_seconds": self.ttl_seconds,
            }),
            "Invalid cell access request",
        )
    }

    fn verify_reply(
        &self,
        value: Value,
        lease_expiry: u64,
        now: u64,
    ) -> Result<SharedCellAccess, String> {
        let reply: SharedCellAccess = decode_object(value).ok_or(SHARE_UNCERTAIN)?;
        if reply.request_id != self.request_id
            || reply.access_id != self.request_id
            || reply.cell_id != self.cell_id
            || reply.generation != self.generation
            || reply.access != self.access
            || !expiry_valid(reply.expires_at, self.ttl_seconds, lease_expiry, now)
        {
            return Err(SHARE_UNCERTAIN.into());
        }
        Ok(reply)
    }
}

impl RevokeCellAccess {
    fn request(&self) -> Result<Request<Full<Bytes>>, String> {
        if !key_valid(&self.access_id)
            || !key_valid(&self.request_id)
            || self.request_id == self.access_id
        {
            return Err(REVOKE_INPUT.into());
        }
        post_request(
            "/v1/compute/access/revoke",
            &self.request_id,
            json!({"access_id": self.access_id}),
            "Invalid cell access request",
        )
    }

    fn verify_reply(&self, value: Value) -> Result<RevokedCellAccess, String> {
        let reply: RevokedCellAccess = decode_object(value).ok_or(REVOKE_UNCERTAIN)?;
        if reply.request_id != self.request_id
            || reply.access_id != self.access_id
            || !reply.revoked
        {
            return Err(REVOKE_UNCERTAIN.into());
        }
        Ok(reply)
    }
}

impl Session {
    fn verify_access_cell(
        &self,
        cell: &Cell,
        input: &ShareCellAccess,
        now: u64,
    ) -> Result<(), String> {
        self.verify_isolated_ubuntu_cell(
            cell,
            &input.cell_id,
            input.generation,
            now,
            ACCESS_ISOLATED,
        )
    }

    fn record_access_intent(&self, access_id: &str, request_id: &str) -> Result<(), String> {
        self.record_grant_intent("access", "access_id", access_id, request_id, ACCESS_JOURNAL)
    }
}

#[tool_router(router = member_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        name = "share_cell_access",
        description = "Authorize the linked signed-in member for temporary access to an owned, running Ubuntu 24.04 Cell with network none and the exact current generation for 15-120 seconds, limited by the Cell lease. Access \"files\" is read-only browsing under /work. Access \"terminal\" permits shell writes in the Cell and includes browsing under /work; obtain explicit human agreement before offering a terminal. Both modes are temporary, restricted to the linked member via sign-in, and return no shareable URL or login/session token. Save a fresh 32-character lowercase hex request_id as access_id before sharing. Never retry a share. If the reply is missing, call revoke_cell_access with the original share request_id as access_id and a fresh request_id.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn share_cell_access(
        &self,
        Parameters(args): Parameters<ObjectArgs<ShareCellAccess>>,
    ) -> Result<Json<SharedCellAccess>, String> {
        let input = args.0;
        let req = input.request()?;
        let runner = self.sandbox()?;
        let bound = runner.bind(&self.controller, &input.cell_id).await?;
        let _cell_lock = bound.lock().await?;
        let cell = bound.running(&self.controller, input.generation).await?;
        let _lock = runner.lock().await?;
        bound.verify_access_cell(&cell, &input, now_secs().ok_or(MISMATCH)?)?;
        runner.record_access_intent(&input.request_id, &input.request_id)?;
        let reply = self
            .controller
            .send(req, 15)
            .await
            .map_err(|status| post_error(status, SHARE_UNCERTAIN))?;
        input
            .verify_reply(reply, cell.expires_at, now_secs().ok_or(SHARE_UNCERTAIN)?)
            .map(Json)
    }

    #[tool(
        name = "revoke_cell_access",
        description = "Revoke temporary member access using the original share_cell_access request_id as access_id, even if the share reply is missing. Use the same authorized compute runner. No Cell arguments or inventory lookup are needed. Previously viewed file contents or completed terminal writes cannot be undone. Supply a fresh request_id distinct from access_id. Both IDs must be 32-character lowercase hex. Never replay a lost request.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn revoke_cell_access(
        &self,
        Parameters(args): Parameters<ObjectArgs<RevokeCellAccess>>,
    ) -> Result<Json<RevokedCellAccess>, String> {
        let input = args.0;
        let req = input.request()?;
        let runner = self.sandbox()?;
        if !runner.multi() {
            return Err(MISMATCH.into());
        }
        let _lock = runner.lock().await?;
        runner.authorize(&self.controller).await?;
        runner.record_access_intent(&input.access_id, &input.request_id)?;
        let reply = self
            .controller
            .send(req, 15)
            .await
            .map_err(|status| post_error(status, REVOKE_UNCERTAIN))?;
        input.verify_reply(reply).map(Json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use serde::de::DeserializeOwned;
    use std::os::unix::fs::DirBuilderExt;

    const CELL_ID: &str = "c-0123456789abcdef0123456789abcdef";
    const OTHER_CELL_ID: &str = "c-fedcba9876543210fedcba9876543210";
    const SHARE_ID: &str = "abcdef0123456789abcdef0123456789";
    const REVOKE_ID: &str = "0123456789abcdef0123456789abcdef";
    const NOW: u64 = 1_765_650_000;

    fn session(scope: Scope) -> Session {
        Session {
            dir: PathBuf::from("/unused"),
            runner: "builder".into(),
            scope,
        }
    }

    fn share_args(access: &str) -> Value {
        json!({
            "cell_id": CELL_ID,
            "generation": 2,
            "access": access,
            "ttl_seconds": 60,
            "request_id": SHARE_ID
        })
    }

    fn revoke_args() -> Value {
        json!({"access_id": SHARE_ID, "request_id": REVOKE_ID})
    }

    fn parse<T: DeserializeOwned>(value: Value) -> Result<T, String> {
        serde_json::from_value::<ObjectArgs<T>>(value)
            .map(|args| args.0)
            .map_err(|error| error.to_string())
    }

    fn share_request(value: Value) -> Result<Request<Full<Bytes>>, String> {
        parse::<ShareCellAccess>(value)?.request()
    }

    fn revoke_request(value: Value) -> Result<Request<Full<Bytes>>, String> {
        parse::<RevokeCellAccess>(value)?.request()
    }

    #[test]
    fn only_canonical_ids_access_enum_and_bounded_lifetimes() {
        for (access, generation, ttl) in [
            ("files", 1, 15),
            ("files", MAX_SAFE_INT, 120),
            ("terminal", 1, 15),
            ("terminal", 2, 16),
            ("terminal", MAX_SAFE_INT, 119),
            ("terminal", 3, 120),
        ] {
            let mut valid = share_args(access);
            valid["generation"] = json!(generation);
            valid["ttl_seconds"] = json!(ttl);
            assert!(share_request(valid).is_ok(), "{access}/{generation}/{ttl}");
        }
        for (field, bad) in [
            ("cell_id", json!("../cells")),
            ("cell_id", json!(SHARE_ID)),
            ("cell_id", json!(CELL_ID.to_uppercase())),
            ("generation", json!(0)),
            ("generation", json!(1_u64 << 53)),
            ("generation", json!(-1)),
            ("generation", json!(2.0)),
            ("generation", json!("2")),
            ("access", json!("")),
            ("access", json!("file")),
            ("access", json!("FILES")),
            ("access", json!("Files")),
            ("access", json!("TERMINAL")),
            ("access", json!("Terminal")),
            ("access", json!("files ")),
            ("access", json!(" terminal")),
            ("access", json!("shell")),
            ("access", json!("exec")),
            ("access", json!("both")),
            ("access", json!(1)),
            ("access", json!(true)),
            ("ttl_seconds", json!(-1)),
            ("ttl_seconds", json!(0)),
            ("ttl_seconds", json!(14)),
            ("ttl_seconds", json!(121)),
            ("ttl_seconds", json!(60.0)),
            ("ttl_seconds", json!(60.5)),
            ("ttl_seconds", json!("60")),
            ("ttl_seconds", json!(true)),
        ] {
            let mut args = share_args("files");
            args[field] = bad;
            assert!(share_request(args).is_err(), "{field}");
        }
        for key in [
            json!(""),
            json!("a".repeat(31)),
            json!("a".repeat(33)),
            json!("F".repeat(32)),
            json!("g".repeat(32)),
            json!(format!("{}\n", "a".repeat(31))),
            json!("é".repeat(16)),
            json!(123),
        ] {
            let mut args = share_args("terminal");
            args["request_id"] = key.clone();
            assert!(share_request(args).is_err());
            for field in ["request_id", "access_id"] {
                let mut args = revoke_args();
                args[field] = key.clone();
                assert!(revoke_request(args).is_err());
            }
        }
        assert!(revoke_request(json!({"access_id": SHARE_ID, "request_id": SHARE_ID})).is_err());
    }

    #[test]
    fn exact_argument_objects_and_redacted_errors() {
        type BuildRequest = fn(Value) -> Result<Request<Full<Bytes>>, String>;
        let marker = "untrusted-value-must-not-appear";
        for (args, request) in [
            (share_args("files"), share_request as BuildRequest),
            (revoke_args(), revoke_request),
        ] {
            for field in args.as_object().unwrap().keys() {
                let mut missing = args.clone();
                missing.as_object_mut().unwrap().remove(field);
                assert!(request(missing).is_err(), "{field}");
                for bad in [Value::Null, json!([marker]), json!(marker)] {
                    let mut input = args.clone();
                    input[field] = bad;
                    let error = request(input).unwrap_err();
                    assert!(!error.contains(marker));
                }
            }
            for field in [
                "member",
                "recipient",
                "user",
                "email",
                "principal",
                "url",
                "host",
                "path",
                "method",
                "headers",
                "body",
                "token",
                "session",
                "cookie",
                "port",
                marker,
            ] {
                let mut extra = args.clone();
                extra[field] = json!(marker);
                assert!(!request(extra).unwrap_err().contains(marker));
            }
        }
        let mut share = share_args("files");
        share["access_id"] = json!(SHARE_ID);
        assert!(share_request(share).is_err());
        for field in ["cell_id", "generation", "access", "ttl_seconds"] {
            let mut revoke = revoke_args();
            revoke[field] = share_args("files")[field].clone();
            assert!(revoke_request(revoke).is_err());
        }
        assert!(share_request(json!([CELL_ID, 2, "files", 60, SHARE_ID])).is_err());
        assert!(revoke_request(json!([SHARE_ID, REVOKE_ID])).is_err());
    }

    #[tokio::test]
    async fn exact_json_posts_use_unmodified_request_ids_only_in_headers() {
        let mut terminal_args = share_args("terminal");
        terminal_args["ttl_seconds"] = json!(120);
        for (req, path, key, expected) in [
            (
                share_request(share_args("files")).unwrap(),
                "/v1/compute/access",
                SHARE_ID,
                json!({
                    "cell_id": CELL_ID,
                    "generation": 2,
                    "access": "files",
                    "ttl_seconds": 60
                }),
            ),
            (
                share_request(terminal_args).unwrap(),
                "/v1/compute/access",
                SHARE_ID,
                json!({
                    "cell_id": CELL_ID,
                    "generation": 2,
                    "access": "terminal",
                    "ttl_seconds": 120
                }),
            ),
            (
                revoke_request(revoke_args()).unwrap(),
                "/v1/compute/access/revoke",
                REVOKE_ID,
                json!({"access_id": SHARE_ID}),
            ),
        ] {
            assert_eq!(req.method(), "POST");
            assert_eq!(req.uri(), path);
            assert!(req.uri().query().is_none());
            assert_eq!(req.headers().len(), 3);
            assert_eq!(req.headers()["host"], NAME);
            assert_eq!(req.headers()["content-type"], "application/json");
            assert_eq!(req.headers()["idempotency-key"], key);
            let body = req.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(serde_json::from_slice::<Value>(&body).unwrap(), expected);
        }
    }

    #[test]
    fn share_requires_the_bound_running_isolated_ubuntu_boot_and_current_lease() {
        let input = parse::<ShareCellAccess>(share_args("terminal")).unwrap();
        let bound = |id: &str, network| {
            session(Scope::Cell {
                id: id.into(),
                name: "sandbox-0123456789ab".into(),
                network,
            })
        };
        let cell = Cell {
            id: CELL_ID.into(),
            name: None,
            generation: 2,
            state: "running".into(),
            image: "ubuntu:24.04".into(),
            network: "none".into(),
            expires_at: NOW + 120,
            max_run_seconds: 300,
            resources: None,
            #[cfg(feature = "containers")]
            isolation: None,
            #[cfg(feature = "containers")]
            limits: None,
        };
        for scope in [
            session(Scope::Single),
            session(Scope::Runner),
            bound(OTHER_CELL_ID, RunnerNetwork::None),
        ] {
            assert!(scope.verify_access_cell(&cell, &input, NOW).is_err());
        }
        for policy in [
            RunnerNetwork::None,
            RunnerNetwork::Internet,
            RunnerNetwork::Project,
        ] {
            let owner = bound(CELL_ID, policy);
            assert!(owner.verify_access_cell(&cell, &input, NOW).is_ok());
            for network in ["internet", "project", "isolated", "private"] {
                let mut changed = cell.clone();
                changed.network = network.into();
                assert!(owner.verify_access_cell(&changed, &input, NOW).is_err());
            }
        }
        let owner = bound(CELL_ID, RunnerNetwork::None);
        for now in [0, cell.expires_at, cell.expires_at + 1] {
            assert!(owner.verify_access_cell(&cell, &input, now).is_err());
        }
        for (field, value) in [
            ("id", json!(OTHER_CELL_ID)),
            ("generation", json!(1)),
            ("generation", json!(3)),
            ("state", json!("stopped")),
            ("image", json!("busybox")),
            ("image", json!("ubuntu")),
        ] {
            let mut changed = json!(cell);
            changed[field] = value;
            let changed = serde_json::from_value(changed).unwrap();
            assert!(owner.verify_access_cell(&changed, &input, NOW).is_err());
        }
    }

    #[test]
    fn share_reply_matches_ids_target_access_clock_skew_and_lease() {
        for (mode, other_mode) in [("files", "terminal"), ("terminal", "files")] {
            let input = parse::<ShareCellAccess>(share_args(mode)).unwrap();
            let reply = |expires_at: u64| {
                json!({
                    "request_id": SHARE_ID,
                    "access_id": SHARE_ID,
                    "cell_id": CELL_ID,
                    "generation": 2,
                    "access": mode,
                    "expires_at": expires_at
                })
            };
            // A short remaining lease can clamp the grant. Skew never extends the lease.
            for expiry in [NOW + 1, NOW + 30, NOW + 60, NOW + 65] {
                let valid = input.verify_reply(reply(expiry), expiry, NOW).unwrap();
                assert_eq!(json!(valid), reply(expiry));
            }
            for (expiry, lease, now) in [
                (NOW - 1, NOW + 120, NOW),
                (NOW, NOW + 120, NOW),
                (NOW + 66, NOW + 120, NOW),
                (NOW + 60, NOW + 59, NOW),
                (1, 120, 0),
                (u64::MAX, u64::MAX, u64::MAX - 61),
            ] {
                assert_eq!(
                    input.verify_reply(reply(expiry), lease, now).unwrap_err(),
                    SHARE_UNCERTAIN
                );
            }
            let ok = reply(NOW + 60);
            let reject = |value| {
                assert_eq!(
                    input.verify_reply(value, NOW + 120, NOW).unwrap_err(),
                    SHARE_UNCERTAIN
                );
            };
            for (field, value) in [
                ("request_id", json!(REVOKE_ID)),
                ("access_id", json!(REVOKE_ID)),
                ("cell_id", json!(OTHER_CELL_ID)),
                ("generation", json!(3)),
                ("generation", json!(2.0)),
                ("access", json!(other_mode)),
                ("access", json!("shell")),
                ("expires_at", json!("1765650060")),
                ("ttl_seconds", json!(60)),
                ("url", json!("untrusted")),
                ("token", json!("secret")),
                ("session_token", json!("secret")),
                ("cookie", json!("secret")),
                ("member", json!("alice")),
                ("error", Value::Null),
            ] {
                let mut wrong = ok.clone();
                wrong[field] = value;
                reject(wrong);
            }
            for field in ok.as_object().unwrap().keys() {
                let mut missing = ok.clone();
                missing.as_object_mut().unwrap().remove(field);
                reject(missing);
            }
            reject(json!([SHARE_ID, SHARE_ID, CELL_ID, 2, mode, NOW + 60]));
        }
    }

    #[test]
    fn revoke_requires_both_echoed_ids_and_explicit_true() {
        let input = parse::<RevokeCellAccess>(revoke_args()).unwrap();
        let ok = json!({"request_id": REVOKE_ID, "access_id": SHARE_ID, "revoked": true});
        let valid = input.verify_reply(ok.clone()).unwrap();
        assert_eq!(json!(valid), ok);
        for (field, value) in [
            ("access_id", json!(REVOKE_ID)),
            ("request_id", json!(SHARE_ID)),
            ("revoked", json!(false)),
            ("revoked", json!("true")),
            ("revoked", json!(1)),
            ("revoked", Value::Null),
            ("cell_id", json!(CELL_ID)),
            ("token", json!("secret")),
            ("error", json!("untrusted")),
        ] {
            let mut wrong = ok.clone();
            wrong[field] = value;
            assert_eq!(input.verify_reply(wrong).unwrap_err(), REVOKE_UNCERTAIN);
        }
        for field in ok.as_object().unwrap().keys() {
            let mut missing = ok.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert_eq!(input.verify_reply(missing).unwrap_err(), REVOKE_UNCERTAIN);
        }
        assert!(
            input
                .verify_reply(json!([REVOKE_ID, SHARE_ID, true]))
                .is_err()
        );
    }

    #[test]
    fn uncertain_errors_give_recovery_guidance_without_replaying() {
        for status in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            assert_eq!(post_error(status, SHARE_UNCERTAIN), SHARE_UNCERTAIN);
            assert_eq!(post_error(status, REVOKE_UNCERTAIN), REVOKE_UNCERTAIN);
        }
        assert!(SHARE_UNCERTAIN.contains("revoke_cell_access"));
        assert!(SHARE_UNCERTAIN.contains("original share request_id as access_id"));
        assert!(REVOKE_UNCERTAIN.contains("active until expiry"));
        assert!(post_error(StatusCode::CONFLICT, SHARE_UNCERTAIN).contains("Never replay"));
        assert!(post_error(StatusCode::FORBIDDEN, REVOKE_UNCERTAIN).contains("denied"));
    }

    #[test]
    fn runner_journal_is_create_only_and_revoke_needs_no_cell_or_share_receipt() {
        let dir = env::temp_dir().join(format!("member-test-{}", job::key().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let runner = Session {
            dir: dir.clone(),
            ..session(Scope::Runner)
        };
        let single = Session {
            dir: dir.clone(),
            ..session(Scope::Single)
        };
        let me = json!({
            "principal": "builder", "role": "runner", "kind": "service",
            "max_cells": 3, "file_transfer": "chunks-v1", "compute_projects": false
        });
        assert!(runner.multi() && runner.matches_account(&me));
        assert!(!runner.allows_projects(&me));
        assert!(!single.multi());
        assert!(single.record_access_intent(SHARE_ID, SHARE_ID).is_err());
        assert!(
            runner
                .bind_owned(CELL_ID, Inventory { cells: vec![] }, &me)
                .is_err()
        );
        // Simulate revoking from a new journal with no inventory or share receipt.
        for (action, key) in [("revoke", REVOKE_ID), ("share", SHARE_ID)] {
            runner.record_access_intent(SHARE_ID, key).unwrap();
            assert_eq!(
                runner.record_access_intent(SHARE_ID, key).unwrap_err(),
                ACCESS_JOURNAL
            );
            let raw = fs::read(dir.join(format!("access-{key}.json"))).unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&raw).unwrap(),
                json!({
                    "runner": "builder",
                    "action": action,
                    "access_id": SHARE_ID,
                    "request_id": key
                })
            );
        }
        assert!(runner.record_access_intent(REVOKE_ID, REVOKE_ID).is_err());
        assert!(runner.record_access_intent(SHARE_ID, "../bad").is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(dir).unwrap();
    }

    fn assert_fields(schema: &Value, expected: &[&str]) {
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], false);
        let required = schema["required"].as_array().unwrap();
        let properties = schema["properties"].as_object().unwrap();
        assert_eq!(required.len(), expected.len());
        assert_eq!(properties.len(), expected.len());
        for &name in expected {
            assert!(required.contains(&json!(name)), "{name}");
            assert!(properties.contains_key(name), "{name}");
        }
        for name in ["access_id", "request_id"] {
            if let Some(id) = properties.get(name) {
                assert_eq!(id["pattern"], "^[a-f0-9]{32}$");
            }
        }
    }

    #[test]
    fn member_tools_only_in_multi_cell_mode_with_exact_schemas() {
        let names = ["share_cell_access", "revoke_cell_access"];
        for launcher in [
            Tools::default(),
            Tools {
                sandbox: Some(session(Scope::Single)),
                ..Default::default()
            },
            Tools {
                workspace_dir: Some("/unused".into()),
                ..Default::default()
            },
        ] {
            let tools = launcher.router().list_all();
            assert!(!tools.iter().any(|t| names.contains(&t.name.as_ref())));
        }
        let tools = Tools {
            sandbox: Some(session(Scope::Runner)),
            ..Default::default()
        }
        .router()
        .list_all();
        assert_eq!(tools.len(), COMPUTE_TOOL_COUNT);
        for name in names {
            let tool = tools.iter().find(|t| t.name == name).unwrap();
            let ann = tool.annotations.as_ref().unwrap();
            assert_eq!(ann.read_only_hint, Some(false));
            assert_eq!(ann.destructive_hint, Some(true));
            assert_eq!(ann.idempotent_hint, Some(false));
            assert_eq!(ann.open_world_hint, Some(false));
            let input = json!(tool.input_schema);
            let output = json!(tool.output_schema);
            let desc = tool.description.as_deref().unwrap();
            assert!(!desc.to_ascii_lowercase().contains("deploy"), "{desc}");
            if name == "share_cell_access" {
                assert_fields(
                    &input,
                    &[
                        "cell_id",
                        "generation",
                        "access",
                        "ttl_seconds",
                        "request_id",
                    ],
                );
                assert_fields(
                    &output,
                    &[
                        "request_id",
                        "access_id",
                        "cell_id",
                        "generation",
                        "access",
                        "expires_at",
                    ],
                );
                for schema in [&input, &output] {
                    let fields = &schema["properties"];
                    assert_eq!(fields["cell_id"]["pattern"], "^c-[a-f0-9]{32}$");
                    assert_eq!(fields["generation"]["minimum"], 1);
                    assert_eq!(fields["generation"]["maximum"], MAX_SAFE_INT);
                    assert_eq!(fields["access"]["type"], "string");
                    assert_eq!(fields["access"]["enum"], json!(["files", "terminal"]));
                }
                let ttl = &input["properties"]["ttl_seconds"];
                assert_eq!(ttl["type"], "integer");
                assert_eq!(ttl["minimum"], 15);
                assert_eq!(ttl["maximum"], 120);
                for phrase in [
                    "linked signed-in member",
                    "linked member via sign-in",
                    "temporary",
                    "read-only",
                    "/work",
                    "shell writes",
                    "explicit human agreement",
                    "no shareable URL",
                    "login/session token",
                    "revoke_cell_access",
                    "original share request_id as access_id",
                ] {
                    assert!(desc.contains(phrase), "{phrase}");
                }
            } else {
                assert_fields(&input, &["access_id", "request_id"]);
                assert_fields(&output, &["request_id", "access_id", "revoked"]);
                assert_eq!(output["properties"]["revoked"]["const"], true);
                assert!(desc.contains("original share_cell_access request_id as access_id"));
                assert!(desc.contains("share reply is missing"));
                assert!(desc.contains("distinct from access_id"));
            }
        }
    }
}
