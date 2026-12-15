//! One-use app previews for a linked member. The controller binds the recipient.
//! Both mutations use the caller's key unchanged, so even a lost share reply
//! leaves the caller with the ID needed to revoke it.
use super::*;
use hyper::StatusCode;
use serde::de::DeserializeOwned;

const SHARE_INPUT: &str = "Expected a valid cell_id, positive generation, port 1024-65535 excluding 3128, ttl_seconds 5-60 and a fresh 32-character lowercase hex request_id.";
const REVOKE_INPUT: &str = "Expected the original preview_id and a distinct fresh request_id, both 32-character lowercase hex.";
const PREVIEW_JOURNAL: &str = "App preview journal unavailable or request_id already recorded. Never replay a request. If a share reply is missing, call revoke_app_preview with the original share request_id as preview_id and a fresh request_id.";
const SHARE_UNCERTAIN: &str = "App preview share unconfirmed. Never retry the share. Call revoke_app_preview with the original share request_id as preview_id and a fresh request_id.";
const REVOKE_UNCERTAIN: &str = "App preview revocation unconfirmed. Never replay the request. Treat the preview as active until expiry.";

fn port_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "integer",
        "minimum": 1024,
        "maximum": 65535,
        "not": {"const": 3128}
    })
}

fn revoked_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "boolean", "const": true})
}

// Serde can also decode a struct from a positional array. Require named fields
// and discard decoder diagnostics, which can contain untrusted field values.
fn decode_object<T: DeserializeOwned>(value: Value) -> Option<T> {
    if !value.is_object() {
        return None;
    }
    serde_json::from_value(value).ok()
}

#[derive(schemars::JsonSchema)]
#[schemars(transparent)]
struct PreviewArgs<T>(T);

impl<'de, T: DeserializeOwned> Deserialize<'de> for PreviewArgs<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Value::deserialize(d)
            .ok()
            .and_then(decode_object)
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom("Invalid app preview fields or types"))
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct ShareAppPreview {
    /// Owned, running Ubuntu Cell with network "none".
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
    /// Exact current boot generation from sandbox_status.
    #[schemars(range(min = 1, max = 9007199254740991_u64))]
    generation: u64,
    /// Guest loopback HTTP port (1024-65535 excluding 3128).
    #[schemars(schema_with = "port_schema")]
    port: u16,
    /// One-use authorization lifetime in seconds, bounded by the Cell lease.
    #[schemars(range(min = 5, max = 60))]
    ttl_seconds: u64,
    /// Fresh random 32-character lowercase hex ID. Save it as preview_id before sharing.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct RevokeAppPreview {
    /// Original share_app_preview request_id, even if its reply was lost.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    preview_id: String,
    /// Fresh random 32-character lowercase hex ID distinct from preview_id.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct SharedPreview {
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
    /// Identical to the original share request_id.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    preview_id: String,
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
    #[schemars(range(min = 1, max = 9007199254740991_u64))]
    generation: u64,
    #[schemars(schema_with = "port_schema")]
    port: u16,
    /// Absolute Unix expiry in seconds, no later than the Cell lease.
    #[schemars(range(min = 1))]
    expires_at: u64,
}

#[derive(Debug, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct RevokedPreview {
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    preview_id: String,
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
    #[schemars(schema_with = "revoked_schema")]
    revoked: bool,
}

fn post_request(
    path: &'static str,
    request_id: &str,
    body: Value,
) -> Result<Request<Full<Bytes>>, String> {
    let body = serde_json::to_vec(&body).map_err(|_| "Invalid app preview request")?;
    Request::post(path)
        .header("host", NAME)
        .header("idempotency-key", request_id)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| "Invalid app preview request".into())
}

fn post_error(status: StatusCode, uncertain: &'static str) -> String {
    match status.as_u16() {
        400 | 422 => "Controller rejected app preview input.",
        401 | 403 => "Controller denied this app preview request.",
        404 | 405 => "App preview or endpoint unavailable.",
        409 => "App preview state or request_id conflict. Never replay the request.",
        429 => "App preview rate limit exceeded. Do not replay the request.",
        _ => uncertain,
    }
    .into()
}

fn now_secs() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
        .filter(|&now| now > 0)
}

impl ShareAppPreview {
    fn request(&self) -> Result<Request<Full<Bytes>>, String> {
        if !job::valid_id(&self.cell_id)
            || !(1..=9_007_199_254_740_991).contains(&self.generation)
            || self.port < 1024
            || self.port == 3128
            || !(5..=60).contains(&self.ttl_seconds)
            || !key_valid(&self.request_id)
        {
            return Err(SHARE_INPUT.into());
        }
        post_request(
            "/v1/compute/previews",
            &self.request_id,
            json!({
                "cell_id": self.cell_id,
                "generation": self.generation,
                "port": self.port,
                "ttl_seconds": self.ttl_seconds,
            }),
        )
    }

    fn verify_reply(
        &self,
        value: Value,
        lease_expiry: u64,
        now: u64,
    ) -> Result<SharedPreview, String> {
        let reply: SharedPreview = decode_object(value).ok_or(SHARE_UNCERTAIN)?;
        let latest = now
            .checked_add(self.ttl_seconds)
            .and_then(|expiry| expiry.checked_add(5))
            .ok_or(SHARE_UNCERTAIN)?;
        if reply.request_id != self.request_id
            || reply.preview_id != self.request_id
            || reply.cell_id != self.cell_id
            || reply.generation != self.generation
            || reply.port != self.port
            || now == 0
            || reply.expires_at <= now
            || reply.expires_at > latest
            || reply.expires_at > lease_expiry
        {
            return Err(SHARE_UNCERTAIN.into());
        }
        Ok(reply)
    }
}

impl RevokeAppPreview {
    fn request(&self) -> Result<Request<Full<Bytes>>, String> {
        if !key_valid(&self.preview_id)
            || !key_valid(&self.request_id)
            || self.request_id == self.preview_id
        {
            return Err(REVOKE_INPUT.into());
        }
        post_request(
            "/v1/compute/previews/revoke",
            &self.request_id,
            json!({"preview_id": self.preview_id}),
        )
    }

    fn verify_reply(&self, value: Value) -> Result<RevokedPreview, String> {
        let reply: RevokedPreview = decode_object(value).ok_or(REVOKE_UNCERTAIN)?;
        if reply.preview_id != self.preview_id
            || reply.request_id != self.request_id
            || !reply.revoked
        {
            return Err(REVOKE_UNCERTAIN.into());
        }
        Ok(reply)
    }
}

impl Session {
    fn verify_preview_cell(
        &self,
        cell: &Cell,
        input: &ShareAppPreview,
        now: u64,
    ) -> Result<(), String> {
        if !matches!(&self.scope, Scope::Cell { id, .. } if id == &input.cell_id)
            || cell.id != input.cell_id
            || input.generation == 0
            || cell.generation != input.generation
            || cell.state != "running"
            || now == 0
            || cell.expires_at <= now
        {
            return Err(MISMATCH.into());
        }
        if cell.image != "ubuntu:24.04" || cell.network != "none" {
            return Err(
                "App previews require an isolated Ubuntu 24.04 Cell with network none.".into(),
            );
        }
        Ok(())
    }

    // One create-only namespace at runner scope. Revocation needs neither a
    // local share receipt nor access to the original Cell's journal.
    fn record_preview_intent(&self, preview_id: &str, request_id: &str) -> Result<(), String> {
        if !key_valid(preview_id) || !key_valid(request_id) {
            return Err(PREVIEW_JOURNAL.into());
        }
        let action = if preview_id == request_id {
            "share"
        } else {
            "revoke"
        };
        self.record(
            &format!("preview-{request_id}.json"),
            &json!({
                "runner": self.runner,
                "action": action,
                "preview_id": preview_id,
                "request_id": request_id,
            }),
        )
        .map_err(|_| PREVIEW_JOURNAL.into())
    }
}

#[tool_router(router = preview_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        name = "share_app_preview",
        description = "As the agent, authorize the linked signed-in member to view one static image from a guest loopback GET / on the specified port. This grants one use for 5-60 seconds, limited by the Cell lease, with no script execution and no shareable URL. Requires an owned, running Ubuntu 24.04 Cell with network none and the exact current generation. Save a fresh 32-character lowercase hex request_id as the preview_id before sharing. Never retry a share. If the reply is missing, call revoke_app_preview with the original share request_id as preview_id and a fresh request_id.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn share_app_preview(
        &self,
        Parameters(args): Parameters<PreviewArgs<ShareAppPreview>>,
    ) -> Result<Json<SharedPreview>, String> {
        let input = args.0;
        let req = input.request()?;
        let runner = self.sandbox()?;
        let bound = runner.bind(&self.controller, &input.cell_id).await?;
        let _cell_lock = bound.lock()?;
        let cell = bound.running(&self.controller, input.generation).await?;
        let _lock = runner.lock()?;
        bound.verify_preview_cell(&cell, &input, now_secs().ok_or(MISMATCH)?)?;
        runner.record_preview_intent(&input.request_id, &input.request_id)?;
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
        name = "revoke_app_preview",
        description = "Revoke a one-use app preview using the original share_app_preview request_id as preview_id, even if the share reply is missing. Use the same authorized compute runner. No Cell arguments are needed. An already dispatched read may finish. A delivered image cannot be recalled. Supply a fresh request_id distinct from preview_id. Both IDs must be 32-character lowercase hex. Never replay a lost request.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn revoke_app_preview(
        &self,
        Parameters(args): Parameters<PreviewArgs<RevokeAppPreview>>,
    ) -> Result<Json<RevokedPreview>, String> {
        let input = args.0;
        let req = input.request()?;
        let runner = self.sandbox()?;
        if !runner.multi() {
            return Err(MISMATCH.into());
        }
        let _lock = runner.lock()?;
        runner.authorize(&self.controller).await?;
        runner.record_preview_intent(&input.preview_id, &input.request_id)?;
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

    fn share_args() -> Value {
        json!({
            "cell_id": CELL_ID,
            "generation": 2,
            "port": 8080,
            "ttl_seconds": 30,
            "request_id": SHARE_ID
        })
    }

    fn revoke_args() -> Value {
        json!({"preview_id": SHARE_ID, "request_id": REVOKE_ID})
    }

    fn parse<T: DeserializeOwned>(value: Value) -> Result<T, String> {
        serde_json::from_value::<PreviewArgs<T>>(value)
            .map(|args| args.0)
            .map_err(|error| error.to_string())
    }

    fn share_request(value: Value) -> Result<Request<Full<Bytes>>, String> {
        parse::<ShareAppPreview>(value)?.request()
    }

    fn revoke_request(value: Value) -> Result<Request<Full<Bytes>>, String> {
        parse::<RevokeAppPreview>(value)?.request()
    }

    #[test]
    fn only_canonical_ids_integer_ports_and_bounded_lifetimes() {
        for (port, ttl) in [(1024, 5), (3127, 6), (3129, 59), (65535, 60)] {
            let mut valid = share_args();
            valid["generation"] = json!(1);
            valid["port"] = json!(port);
            valid["ttl_seconds"] = json!(ttl);
            assert!(share_request(valid).is_ok());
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
            ("port", json!(-1)),
            ("port", json!(0)),
            ("port", json!(1023)),
            ("port", json!(3128)),
            ("port", json!(65536)),
            ("port", json!(8080.0)),
            ("port", json!("08080")),
            ("port", json!("8080")),
            ("ttl_seconds", json!(-1)),
            ("ttl_seconds", json!(4)),
            ("ttl_seconds", json!(61)),
            ("ttl_seconds", json!(30.0)),
            ("ttl_seconds", json!(30.5)),
            ("ttl_seconds", json!("30")),
            ("ttl_seconds", json!(true)),
        ] {
            let mut args = share_args();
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
            let mut args = share_args();
            args["request_id"] = key.clone();
            assert!(share_request(args).is_err());
            for field in ["request_id", "preview_id"] {
                let mut args = revoke_args();
                args[field] = key.clone();
                assert!(revoke_request(args).is_err());
            }
        }
        assert!(revoke_request(json!({"preview_id": SHARE_ID, "request_id": SHARE_ID})).is_err());
    }

    #[test]
    fn exact_argument_objects_and_redacted_errors() {
        type BuildRequest = fn(Value) -> Result<Request<Full<Bytes>>, String>;
        let marker = "untrusted-value-must-not-appear";
        for (args, request) in [
            (share_args(), share_request as BuildRequest),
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
                "member", "url", "host", "path", "method", "headers", "body", "token", marker,
            ] {
                let mut extra = args.clone();
                extra[field] = json!(marker);
                assert!(!request(extra).unwrap_err().contains(marker));
            }
        }
        let mut share = share_args();
        share["preview_id"] = json!(SHARE_ID);
        assert!(share_request(share).is_err());
        for field in ["cell_id", "generation", "port", "ttl_seconds"] {
            let mut revoke = revoke_args();
            revoke[field] = share_args()[field].clone();
            assert!(revoke_request(revoke).is_err());
        }
        assert!(share_request(json!([CELL_ID, 2, 8080, 30, SHARE_ID])).is_err());
        assert!(revoke_request(json!([SHARE_ID, REVOKE_ID])).is_err());
    }

    #[tokio::test]
    async fn exact_json_posts_use_unmodified_request_ids_only_in_headers() {
        for (req, path, key, expected) in [
            (
                share_request(share_args()).unwrap(),
                "/v1/compute/previews",
                SHARE_ID,
                json!({"cell_id": CELL_ID, "generation": 2, "port": 8080, "ttl_seconds": 30}),
            ),
            (
                revoke_request(revoke_args()).unwrap(),
                "/v1/compute/previews/revoke",
                REVOKE_ID,
                json!({"preview_id": SHARE_ID}),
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
        let input = parse::<ShareAppPreview>(share_args()).unwrap();
        let bound = |id: &str, network| {
            session(Scope::Cell {
                id: id.into(),
                name: "sandbox-0123456789ab".into(),
                network,
            })
        };
        let cell = Cell {
            id: CELL_ID.into(),
            generation: 2,
            state: "running".into(),
            image: "ubuntu:24.04".into(),
            network: "none".into(),
            expires_at: NOW + 60,
            max_run_seconds: 300,
            resources: None,
        };
        for scope in [
            session(Scope::Single),
            session(Scope::Runner),
            bound(OTHER_CELL_ID, RunnerNetwork::None),
        ] {
            assert!(scope.verify_preview_cell(&cell, &input, NOW).is_err());
        }
        for policy in [
            RunnerNetwork::None,
            RunnerNetwork::Internet,
            RunnerNetwork::Project,
        ] {
            let owner = bound(CELL_ID, policy);
            assert!(owner.verify_preview_cell(&cell, &input, NOW).is_ok());
            for network in ["internet", "project", "isolated", "private"] {
                let mut changed = cell.clone();
                changed.network = network.into();
                assert!(owner.verify_preview_cell(&changed, &input, NOW).is_err());
            }
        }
        let owner = bound(CELL_ID, RunnerNetwork::None);
        for now in [0, cell.expires_at, cell.expires_at + 1] {
            assert!(owner.verify_preview_cell(&cell, &input, now).is_err());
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
            assert!(owner.verify_preview_cell(&changed, &input, NOW).is_err());
        }
    }

    #[test]
    fn share_reply_matches_ids_target_clock_skew_and_lease() {
        let input = parse::<ShareAppPreview>(share_args()).unwrap();
        let reply = |expires_at: u64| {
            json!({
                "request_id": SHARE_ID,
                "preview_id": SHARE_ID,
                "cell_id": CELL_ID,
                "generation": 2,
                "port": 8080,
                "expires_at": expires_at
            })
        };
        // A short remaining lease can clamp the grant. Skew never extends the lease.
        for expiry in [NOW + 1, NOW + 30, NOW + 35] {
            let valid = input.verify_reply(reply(expiry), expiry, NOW).unwrap();
            assert_eq!(json!(valid), reply(expiry));
        }
        for (expiry, lease, now) in [
            (NOW - 1, NOW + 60, NOW),
            (NOW, NOW + 60, NOW),
            (NOW + 36, NOW + 60, NOW),
            (NOW + 30, NOW + 29, NOW),
            (1, 60, 0),
            (u64::MAX, u64::MAX, u64::MAX - 31),
        ] {
            assert_eq!(
                input.verify_reply(reply(expiry), lease, now).unwrap_err(),
                SHARE_UNCERTAIN
            );
        }
        let ok = reply(NOW + 30);
        let reject = |value| {
            assert_eq!(
                input.verify_reply(value, NOW + 60, NOW).unwrap_err(),
                SHARE_UNCERTAIN
            );
        };
        for (field, value) in [
            ("request_id", json!(REVOKE_ID)),
            ("preview_id", json!(REVOKE_ID)),
            ("cell_id", json!(OTHER_CELL_ID)),
            ("generation", json!(3)),
            ("port", json!(3128)),
            ("port", json!(8080.0)),
            ("expires_at", json!("1765650030")),
            ("ttl_seconds", json!(30)),
            ("url", json!("untrusted")),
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
        reject(json!([SHARE_ID, SHARE_ID, CELL_ID, 2, 8080, NOW + 30]));
    }

    #[test]
    fn revoke_requires_both_echoed_ids_and_explicit_true() {
        let input = parse::<RevokeAppPreview>(revoke_args()).unwrap();
        let ok = json!({"preview_id": SHARE_ID, "request_id": REVOKE_ID, "revoked": true});
        let valid = input.verify_reply(ok.clone()).unwrap();
        assert_eq!(json!(valid), ok);
        for (field, value) in [
            ("preview_id", json!(REVOKE_ID)),
            ("request_id", json!(SHARE_ID)),
            ("revoked", json!(false)),
            ("revoked", json!("true")),
            ("revoked", json!(1)),
            ("revoked", Value::Null),
            ("cell_id", json!(CELL_ID)),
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
                .verify_reply(json!([SHARE_ID, REVOKE_ID, true]))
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
        assert!(SHARE_UNCERTAIN.contains("revoke_app_preview"));
        assert!(SHARE_UNCERTAIN.contains("original share request_id as preview_id"));
        assert!(REVOKE_UNCERTAIN.contains("active until expiry"));
        assert!(post_error(StatusCode::CONFLICT, SHARE_UNCERTAIN).contains("Never replay"));
        assert!(post_error(StatusCode::FORBIDDEN, REVOKE_UNCERTAIN).contains("denied"));
    }

    #[test]
    fn runner_journal_is_create_only_and_revoke_needs_no_cell_or_share_receipt() {
        let dir = env::temp_dir().join(format!("preview-test-{}", job::key().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let runner = Session {
            dir: dir.clone(),
            ..session(Scope::Runner)
        };
        let me = json!({
            "principal": "builder", "role": "runner", "kind": "service",
            "max_cells": 3, "file_transfer": "chunks-v1", "compute_projects": false
        });
        assert!(runner.multi() && runner.matches_account(&me));
        assert!(!runner.allows_projects(&me));
        assert!(
            runner
                .bind_owned(CELL_ID, Inventory { cells: vec![] }, &me)
                .is_err()
        );
        // Simulate revoking from a new journal after a missing share response.
        for (action, key) in [("revoke", REVOKE_ID), ("share", SHARE_ID)] {
            runner.record_preview_intent(SHARE_ID, key).unwrap();
            assert_eq!(
                runner.record_preview_intent(SHARE_ID, key).unwrap_err(),
                PREVIEW_JOURNAL
            );
            let raw = fs::read(dir.join(format!("preview-{key}.json"))).unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&raw).unwrap(),
                json!({
                    "runner": "builder",
                    "action": action,
                    "preview_id": SHARE_ID,
                    "request_id": key
                })
            );
        }
        assert!(runner.record_preview_intent(REVOKE_ID, REVOKE_ID).is_err());
        assert!(runner.record_preview_intent(SHARE_ID, "../bad").is_err());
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
        for name in ["preview_id", "request_id"] {
            if let Some(id) = properties.get(name) {
                assert_eq!(id["pattern"], "^[a-f0-9]{32}$");
            }
        }
    }

    #[test]
    fn preview_tools_only_in_multi_cell_mode_with_exact_schemas() {
        let names = ["share_app_preview", "revoke_app_preview"];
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
            if name == "share_app_preview" {
                assert_fields(
                    &input,
                    &["cell_id", "generation", "port", "ttl_seconds", "request_id"],
                );
                assert_fields(
                    &output,
                    &[
                        "request_id",
                        "preview_id",
                        "cell_id",
                        "generation",
                        "port",
                        "expires_at",
                    ],
                );
                for schema in [&input, &output] {
                    let fields = &schema["properties"];
                    assert_eq!(fields["cell_id"]["pattern"], "^c-[a-f0-9]{32}$");
                    assert_eq!(fields["generation"]["minimum"], 1);
                    assert_eq!(fields["generation"]["maximum"], (1_u64 << 53) - 1);
                    assert_eq!(fields["port"]["type"], "integer");
                    assert_eq!(fields["port"]["minimum"], 1024);
                    assert_eq!(fields["port"]["maximum"], 65535);
                    assert_eq!(fields["port"]["not"]["const"], 3128);
                }
                let ttl = &input["properties"]["ttl_seconds"];
                assert_eq!(ttl["type"], "integer");
                assert_eq!(ttl["minimum"], 5);
                assert_eq!(ttl["maximum"], 60);
                for phrase in [
                    "linked signed-in member",
                    "one static image",
                    "guest loopback GET /",
                    "one use",
                    "no script execution",
                    "no shareable URL",
                    "revoke_app_preview",
                    "original share request_id as preview_id",
                ] {
                    assert!(desc.contains(phrase), "{phrase}");
                }
            } else {
                assert_fields(&input, &["preview_id", "request_id"]);
                assert_fields(&output, &["preview_id", "request_id", "revoked"]);
                assert_eq!(output["properties"]["revoked"]["const"], true);
                assert!(desc.contains("original share_app_preview request_id as preview_id"));
                assert!(desc.contains("share reply is missing"));
                assert!(desc.contains("distinct from preview_id"));
            }
        }
    }
}
