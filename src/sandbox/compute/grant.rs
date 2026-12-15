//! Shared helpers for runner-scoped grants and lifecycle approvals.
use super::*;
use hyper::StatusCode;
use serde::de::DeserializeOwned;

pub(super) const MAX_SAFE_INT: u64 = 9_007_199_254_740_991;

pub(super) fn revoked_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "boolean", "const": true})
}

// Serde can also decode a struct from a positional array. Require named fields
// and discard decoder diagnostics, which can contain untrusted field values.
pub(super) fn decode_object<T: DeserializeOwned>(value: Value) -> Option<T> {
    if !value.is_object() {
        return None;
    }
    serde_json::from_value(value).ok()
}

#[derive(schemars::JsonSchema)]
#[schemars(transparent)]
pub(super) struct ObjectArgs<T>(pub(super) T);

impl<'de, T: DeserializeOwned> Deserialize<'de> for ObjectArgs<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Value::deserialize(d)
            .ok()
            .and_then(decode_object)
            .map(Self)
            .ok_or_else(|| serde::de::Error::custom("Invalid request fields or types"))
    }
}

pub(super) fn post_request(
    path: &'static str,
    request_id: &str,
    body: Value,
    invalid: &'static str,
) -> Result<Request<Full<Bytes>>, String> {
    let body = serde_json::to_vec(&body).map_err(|_| invalid)?;
    Request::post(path)
        .header("host", NAME)
        .header("idempotency-key", request_id)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| invalid.into())
}

pub(super) fn post_error(
    label: &'static str,
    title: &'static str,
    status: StatusCode,
    uncertain: &'static str,
) -> String {
    match status.as_u16() {
        400 | 422 => format!("Controller rejected {label} input."),
        401 | 403 => format!("Controller denied this {label} request."),
        404 | 405 => format!("{title} or endpoint unavailable."),
        409 => format!("{title} state or request_id conflict. Never replay the request."),
        429 => format!("{title} rate limit exceeded. Do not replay the request."),
        _ => uncertain.into(),
    }
}

pub(super) fn now_secs() -> Option<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
        .filter(|&now| now > 0)
}

pub(super) fn expiry_valid(expires_at: u64, ttl_seconds: u64, lease_expiry: u64, now: u64) -> bool {
    let Some(latest) = now
        .checked_add(ttl_seconds)
        .and_then(|expiry| expiry.checked_add(5))
    else {
        return false;
    };
    now > 0 && expires_at > now && expires_at <= latest && expires_at <= lease_expiry
}

// Member access and app previews always require a running Cell.
#[cfg(any(feature = "member", feature = "previews"))]
impl Session {
    pub(super) fn verify_isolated_ubuntu_cell(
        &self,
        cell: &Cell,
        cell_id: &str,
        generation: u64,
        now: u64,
        isolated_error: &'static str,
    ) -> Result<(), String> {
        if cell.state != "running" {
            return Err(MISMATCH.into());
        }
        self.verify_isolated_ubuntu_lease(cell, cell_id, generation, now, isolated_error)
    }

    pub(super) fn record_grant_intent(
        &self,
        prefix: &'static str,
        id_field: &'static str,
        grant_id: &str,
        request_id: &str,
        journal_error: &'static str,
    ) -> Result<(), String> {
        self.record_grant_operation(
            prefix,
            id_field,
            "share",
            grant_id,
            request_id,
            journal_error,
        )
    }
}

impl Session {
    pub(super) fn verify_isolated_ubuntu_lease(
        &self,
        cell: &Cell,
        cell_id: &str,
        generation: u64,
        now: u64,
        isolated_error: &'static str,
    ) -> Result<(), String> {
        if !matches!(&self.scope, Scope::Cell { id, .. } if id == cell_id)
            || cell.id != cell_id
            || !(1..=MAX_SAFE_INT).contains(&generation)
            || cell.generation != generation
            || now == 0
            || cell.expires_at <= now
        {
            return Err(MISMATCH.into());
        }
        if cell.image != "ubuntu:24.04" || cell.network != "none" {
            return Err(isolated_error.into());
        }
        Ok(())
    }

    // One create-only namespace at runner scope. Revocation needs neither a
    // local grant receipt nor access to the original Cell's journal.
    pub(super) fn record_grant_operation(
        &self,
        prefix: &'static str,
        id_field: &'static str,
        issue_action: &'static str,
        grant_id: &str,
        request_id: &str,
        journal_error: &'static str,
    ) -> Result<(), String> {
        if !self.multi() || !key_valid(grant_id) || !key_valid(request_id) {
            return Err(journal_error.into());
        }
        let action = if grant_id == request_id {
            issue_action
        } else {
            "revoke"
        };
        let mut entry = json!({
            "runner": self.runner,
            "action": action,
            "request_id": request_id,
        });
        entry[id_field] = json!(grant_id);
        self.record(&format!("{prefix}-{request_id}.json"), &entry)
            .map_err(|_| journal_error.into())
    }
}
