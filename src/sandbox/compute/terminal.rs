//! Multi-Cell-only interactive Ubuntu terminal tool.
//! Authority comes from fresh runner identity, owned inventory and live Cell
//! status before every call. The create-only journal records request labels
//! and keys only, never terminal bytes, and never retries automatically.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::StatusCode;

const MIN_ROWS: u16 = 2;
const MAX_ROWS: u16 = 200;
const MIN_COLS: u16 = 10;
const MAX_COLS: u16 = 400;
const MAX_SAFE_INT: u64 = (1u64 << 53) - 1;
const MIN_INPUT_BYTES: usize = 1;
const MAX_INPUT_BYTES: usize = 4096;
const MAX_INPUT_BASE64: usize = 5464;
const MAX_READ_BYTES: usize = 16384;
const MAX_READ_BASE64: usize = 21848;
const TERMINAL_TIMEOUT_SECS: u64 = 30;

const TERMINAL_INPUT: &str = "Expected valid cell_id, positive generation, 32-character lowercase hex terminal_id and request_id (equal for open, distinct otherwise), and exact fields for action (open: rows 2-200 and cols 10-400; read: cursor 0..=2^53-1; input: sequence 1..=2^53-1 and canonical standard base64 data of 1-4096 bytes; resize: sequence 1..=2^53-1, rows 2-200 and cols 10-400; close: sequence 1..=2^53-1)";
const TERMINAL_UBUNTU: &str = "Terminal requires a running Ubuntu Cell";
const TERMINAL_JOURNAL: &str = "Terminal journal unavailable or request_id already recorded. Use a fresh request_id; after loss call read with the same cursor and never replay input.";
const TERMINAL_UNCERTAIN: &str = "Terminal outcome unconfirmed. After loss use a fresh read with the same cursor and a new request_id; never replay input.";

fn present_opt<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn rows_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "integer",
        "minimum": 2,
        "maximum": 200
    })
}

fn cols_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "integer",
        "minimum": 10,
        "maximum": 400
    })
}

fn cursor_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "integer",
        "minimum": 0,
        "maximum": 9007199254740991u64
    })
}

fn sequence_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "integer",
        "minimum": 1,
        "maximum": 9007199254740991u64
    })
}

fn input_data_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "string",
        "minLength": 4,
        "maxLength": 5464
    })
}

fn output_data_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "string",
        "maxLength": 21848
    })
}

fn bool_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "boolean"
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "lowercase")]
#[schemars(inline)]
enum TerminalAction {
    Open,
    Read,
    Input,
    Resize,
    Close,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TerminalInput {
    /// Target Cell ID from list_cells or sandbox_status.
    #[schemars(regex(pattern = "^c-[a-f0-9]{32}$"))]
    cell_id: String,
    /// Exact positive boot generation observed from sandbox_status.
    #[schemars(range(min = 1))]
    generation: u64,
    /// Caller-supplied 32-character lowercase hex terminal ID.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    terminal_id: String,
    /// Caller-supplied 32-character lowercase hex request ID. Must equal terminal_id for open; must be a fresh value != terminal_id for read, input, resize and close.
    #[schemars(regex(pattern = "^[a-f0-9]{32}$"))]
    request_id: String,
    /// Terminal operation: open (rows, cols), read (cursor), input (sequence, data), resize (sequence, rows, cols), or close (sequence).
    action: TerminalAction,
    /// Terminal height in rows (2-200). Required for open and resize; forbidden for other actions.
    #[serde(default, deserialize_with = "present_opt")]
    #[schemars(schema_with = "rows_schema")]
    rows: Option<u16>,
    /// Terminal width in columns (10-400). Required for open and resize; forbidden for other actions.
    #[serde(default, deserialize_with = "present_opt")]
    #[schemars(schema_with = "cols_schema")]
    cols: Option<u16>,
    /// Byte offset cursor (0..=2^53-1). Required for read; forbidden for other actions.
    #[serde(default, deserialize_with = "present_opt")]
    #[schemars(schema_with = "cursor_schema")]
    cursor: Option<u64>,
    /// Strict next mutation sequence number (1..=2^53-1). Required for input, resize and close; forbidden for other actions.
    #[serde(default, deserialize_with = "present_opt")]
    #[schemars(schema_with = "sequence_schema")]
    sequence: Option<u64>,
    /// Canonical standard padded base64 of 1-4096 decoded bytes. Required for input; forbidden for other actions.
    #[serde(default, deserialize_with = "present_opt")]
    #[schemars(schema_with = "input_data_schema")]
    data: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum ValidatedAction {
    Open { rows: u16, cols: u16 },
    Read { cursor: u64 },
    Input { sequence: u64, data: String },
    Resize { sequence: u64, rows: u16, cols: u16 },
    Close { sequence: u64 },
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ValidatedRequest {
    cell_id: String,
    generation: u64,
    terminal_id: String,
    request_id: String,
    action: ValidatedAction,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckWire {
    id: String,
    request_id: String,
    sequence: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadWire {
    id: String,
    request_id: String,
    sequence: u64,
    cursor: u64,
    next_cursor: u64,
    data: String,
    done: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct TerminalReply {
    /// Verified Cell ID.
    id: String,
    /// Verified request ID echoed from idempotency-key.
    request_id: String,
    /// Sequence number: 0 for open, exact submitted sequence for input/resize/close, or last applied sequence (possibly 0) for read.
    #[schemars(schema_with = "cursor_schema")]
    sequence: u64,
    /// Byte offset requested for read; omitted for non-read actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "cursor_schema")]
    cursor: Option<u64>,
    /// Next byte offset (cursor + decoded data byte length) for read; omitted for non-read actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "cursor_schema")]
    next_cursor: Option<u64>,
    /// Untrusted terminal output bytes as canonical standard base64 only (0-16384 decoded bytes; empty when done is true) for read; omitted for non-read actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "output_data_schema")]
    data: Option<String>,
    /// Whether the terminal has closed and reached EOF for read; omitted for non-read actions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(schema_with = "bool_schema")]
    done: Option<bool>,
}

fn decode_canonical_base64(
    encoded: &str,
    min_bytes: usize,
    max_bytes: usize,
    max_encoded: usize,
) -> Option<Vec<u8>> {
    if encoded.len() > max_encoded {
        return None;
    }
    let decoded = STANDARD.decode(encoded).ok()?;
    if decoded.len() < min_bytes || decoded.len() > max_bytes {
        return None;
    }
    if STANDARD.encode(&decoded) != encoded {
        return None;
    }
    Some(decoded)
}

impl TerminalInput {
    fn validate(self) -> Result<ValidatedRequest, String> {
        if !job::valid_id(&self.cell_id)
            || self.generation == 0
            || !key_valid(&self.terminal_id)
            || !key_valid(&self.request_id)
        {
            return Err(TERMINAL_INPUT.into());
        }
        let action = match self.action {
            TerminalAction::Open => {
                if self.request_id != self.terminal_id
                    || self.cursor.is_some()
                    || self.sequence.is_some()
                    || self.data.is_some()
                {
                    return Err(TERMINAL_INPUT.into());
                }
                let (Some(rows), Some(cols)) = (self.rows, self.cols) else {
                    return Err(TERMINAL_INPUT.into());
                };
                if !(MIN_ROWS..=MAX_ROWS).contains(&rows) || !(MIN_COLS..=MAX_COLS).contains(&cols)
                {
                    return Err(TERMINAL_INPUT.into());
                }
                ValidatedAction::Open { rows, cols }
            }
            TerminalAction::Read => {
                if self.request_id == self.terminal_id
                    || self.rows.is_some()
                    || self.cols.is_some()
                    || self.sequence.is_some()
                    || self.data.is_some()
                {
                    return Err(TERMINAL_INPUT.into());
                }
                let Some(cursor) = self.cursor else {
                    return Err(TERMINAL_INPUT.into());
                };
                if cursor > MAX_SAFE_INT {
                    return Err(TERMINAL_INPUT.into());
                }
                ValidatedAction::Read { cursor }
            }
            TerminalAction::Input => {
                if self.request_id == self.terminal_id
                    || self.rows.is_some()
                    || self.cols.is_some()
                    || self.cursor.is_some()
                {
                    return Err(TERMINAL_INPUT.into());
                }
                let (Some(sequence), Some(data)) = (self.sequence, self.data) else {
                    return Err(TERMINAL_INPUT.into());
                };
                if sequence == 0
                    || sequence > MAX_SAFE_INT
                    || decode_canonical_base64(
                        &data,
                        MIN_INPUT_BYTES,
                        MAX_INPUT_BYTES,
                        MAX_INPUT_BASE64,
                    )
                    .is_none()
                {
                    return Err(TERMINAL_INPUT.into());
                }
                ValidatedAction::Input { sequence, data }
            }
            TerminalAction::Resize => {
                if self.request_id == self.terminal_id
                    || self.cursor.is_some()
                    || self.data.is_some()
                {
                    return Err(TERMINAL_INPUT.into());
                }
                let (Some(sequence), Some(rows), Some(cols)) =
                    (self.sequence, self.rows, self.cols)
                else {
                    return Err(TERMINAL_INPUT.into());
                };
                if sequence == 0
                    || sequence > MAX_SAFE_INT
                    || !(MIN_ROWS..=MAX_ROWS).contains(&rows)
                    || !(MIN_COLS..=MAX_COLS).contains(&cols)
                {
                    return Err(TERMINAL_INPUT.into());
                }
                ValidatedAction::Resize {
                    sequence,
                    rows,
                    cols,
                }
            }
            TerminalAction::Close => {
                if self.request_id == self.terminal_id
                    || self.rows.is_some()
                    || self.cols.is_some()
                    || self.cursor.is_some()
                    || self.data.is_some()
                {
                    return Err(TERMINAL_INPUT.into());
                }
                let Some(sequence) = self.sequence else {
                    return Err(TERMINAL_INPUT.into());
                };
                if sequence == 0 || sequence > MAX_SAFE_INT {
                    return Err(TERMINAL_INPUT.into());
                }
                ValidatedAction::Close { sequence }
            }
        };
        Ok(ValidatedRequest {
            cell_id: self.cell_id,
            generation: self.generation,
            terminal_id: self.terminal_id,
            request_id: self.request_id,
            action,
        })
    }
}

impl ValidatedRequest {
    fn action_name(&self) -> &'static str {
        match &self.action {
            ValidatedAction::Open { .. } => "open",
            ValidatedAction::Read { .. } => "read",
            ValidatedAction::Input { .. } => "input",
            ValidatedAction::Resize { .. } => "resize",
            ValidatedAction::Close { .. } => "close",
        }
    }

    fn wire_body(&self) -> Value {
        match &self.action {
            ValidatedAction::Open { rows, cols } => json!({
                "generation": self.generation,
                "terminal_id": self.terminal_id,
                "action": "open",
                "rows": rows,
                "cols": cols,
            }),
            ValidatedAction::Read { cursor } => json!({
                "generation": self.generation,
                "terminal_id": self.terminal_id,
                "action": "read",
                "cursor": cursor,
            }),
            ValidatedAction::Input { sequence, data } => json!({
                "generation": self.generation,
                "terminal_id": self.terminal_id,
                "action": "input",
                "sequence": sequence,
                "data": data,
            }),
            ValidatedAction::Resize {
                sequence,
                rows,
                cols,
            } => json!({
                "generation": self.generation,
                "terminal_id": self.terminal_id,
                "action": "resize",
                "sequence": sequence,
                "rows": rows,
                "cols": cols,
            }),
            ValidatedAction::Close { sequence } => json!({
                "generation": self.generation,
                "terminal_id": self.terminal_id,
                "action": "close",
                "sequence": sequence,
            }),
        }
    }
}

fn post_terminal_request(req: &ValidatedRequest) -> Result<Request<Full<Bytes>>, String> {
    if !job::valid_id(&req.cell_id) || !key_valid(&req.terminal_id) || !key_valid(&req.request_id) {
        return Err(TERMINAL_INPUT.into());
    }
    let body = serde_json::to_vec(&req.wire_body()).map_err(|_| TERMINAL_INPUT)?;
    Request::post(format!("/v1/cells/{}/terminal", req.cell_id))
        .header("host", NAME)
        .header("idempotency-key", req.request_id.as_str())
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| "Invalid request".into())
}

fn post_error(status: StatusCode) -> String {
    if status.is_server_error() {
        return TERMINAL_UNCERTAIN.into();
    }
    match status.as_u16() {
        400 | 422 => "Controller rejected terminal request input.",
        401 | 403 => {
            "Controller denied terminal request. Check runner permissions and Cell ownership."
        }
        404 | 405 => "Terminal endpoint or terminal session not found on this Cell.",
        409 => "Terminal sequence, state, generation or request_id conflict. After loss use a fresh read with the same cursor and a new request_id; never replay input.",
        429 => "Terminal request rate limit exceeded. Wait one second and reconcile with a fresh read.",
        _ => TERMINAL_UNCERTAIN,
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

fn verify_terminal_reply(value: Value, req: &ValidatedRequest) -> Result<TerminalReply, String> {
    match &req.action {
        ValidatedAction::Open { .. }
        | ValidatedAction::Input { .. }
        | ValidatedAction::Resize { .. }
        | ValidatedAction::Close { .. } => {
            let expected_seq = match &req.action {
                ValidatedAction::Open { .. } => 0,
                ValidatedAction::Input { sequence, .. }
                | ValidatedAction::Resize { sequence, .. }
                | ValidatedAction::Close { sequence } => *sequence,
                ValidatedAction::Read { .. } => unreachable!(),
            };
            let ack: AckWire = serde_json::from_value(value).map_err(|_| TERMINAL_UNCERTAIN)?;
            if ack.id != req.cell_id
                || ack.request_id != req.request_id
                || ack.sequence != expected_seq
            {
                return Err(TERMINAL_UNCERTAIN.into());
            }
            Ok(TerminalReply {
                id: ack.id,
                request_id: ack.request_id,
                sequence: ack.sequence,
                cursor: None,
                next_cursor: None,
                data: None,
                done: None,
            })
        }
        ValidatedAction::Read {
            cursor: expected_cursor,
        } => {
            let read: ReadWire = serde_json::from_value(value).map_err(|_| TERMINAL_UNCERTAIN)?;
            if read.id != req.cell_id
                || read.request_id != req.request_id
                || read.sequence > MAX_SAFE_INT
                || read.cursor != *expected_cursor
            {
                return Err(TERMINAL_UNCERTAIN.into());
            }
            let decoded = decode_canonical_base64(&read.data, 0, MAX_READ_BYTES, MAX_READ_BASE64)
                .ok_or(TERMINAL_UNCERTAIN)?;
            if read.done && !decoded.is_empty() {
                return Err(TERMINAL_UNCERTAIN.into());
            }
            let expected_next = read
                .cursor
                .checked_add(decoded.len() as u64)
                .filter(|&next| next <= MAX_SAFE_INT)
                .ok_or(TERMINAL_UNCERTAIN)?;
            if read.next_cursor != expected_next {
                return Err(TERMINAL_UNCERTAIN.into());
            }
            Ok(TerminalReply {
                id: read.id,
                request_id: read.request_id,
                sequence: read.sequence,
                cursor: Some(read.cursor),
                next_cursor: Some(read.next_cursor),
                data: Some(read.data),
                done: Some(read.done),
            })
        }
    }
}

impl Session {
    fn verify_terminal_cell(
        &self,
        cell: &Cell,
        cell_id: &str,
        generation: u64,
        now: u64,
    ) -> Result<(), String> {
        let linked = matches!(&self.scope, Scope::Cell { id, .. } if id == cell_id);
        if !self.multi()
            || !linked
            || generation == 0
            || now == 0
            || cell.id != cell_id
            || cell.generation != generation
            || cell.state != "running"
            || cell.expires_at <= now
        {
            return Err(MISMATCH.into());
        }
        if cell.image != "ubuntu:24.04" {
            return Err(TERMINAL_UBUNTU.into());
        }
        if !self.network_authorized(&cell.network) {
            return Err(match cell.network.as_str() {
                "internet" => "Internet egress is not enabled for this runner",
                "project" => "Project networking is not enabled for this runner",
                _ => MISMATCH,
            }
            .into());
        }
        Ok(())
    }

    fn record_terminal_intent(&self, cell: &Cell, req: &ValidatedRequest) -> Result<(), String> {
        self.record(
            &format!("terminal-{}.json", req.request_id),
            &json!({
                "runner": self.runner,
                "cell_id": cell.id,
                "generation": cell.generation,
                "terminal_id": req.terminal_id,
                "request_id": req.request_id,
                "action": req.action_name(),
            }),
        )
        .map_err(|_| TERMINAL_JOURNAL.into())
    }

    async fn terminal_cell(
        &self,
        remote: &Remote,
        req: ValidatedRequest,
    ) -> Result<Json<TerminalReply>, String> {
        if !self.multi() {
            return Err(MISMATCH.into());
        }
        let _lock = self.lock().await?;
        let cell = self.running(remote, req.generation).await?;
        let now = now_secs()?;
        self.verify_terminal_cell(&cell, &req.cell_id, req.generation, now)?;
        self.record_terminal_intent(&cell, &req)?;
        let http_req = post_terminal_request(&req)?;
        let reply = remote
            .send(http_req, TERMINAL_TIMEOUT_SECS)
            .await
            .map_err(post_error)?;
        verify_terminal_reply(reply, &req).map(Json)
    }
}

#[tool_router(router = terminal_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        name = "terminal_cell",
        description = "Control an interactive PTY terminal on one running, unexpired Ubuntu Cell owned by this linked dedicated multi-Cell runner with current network approval and exact generation. Supply lowercase 32-hex terminal_id and request_id: open (rows 2-200, cols 10-400) requires request_id == terminal_id; read (cursor 0..=2^53-1), input (strict next sequence 1..=2^53-1 and canonical standard base64 data of 1-4096 decoded bytes), resize (strict next sequence, rows, cols) and close (strict next sequence) require a fresh request_id != terminal_id. Returns the verified wire object with read data as canonical standard base64 only (untrusted guest bytes). No automatic retries: after loss use a fresh read with the same cursor and a new request_id to reconcile, and never replay input.",
        annotations(
            read_only_hint = false,
            destructive_hint = true,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn terminal_cell(
        &self,
        Parameters(input): Parameters<TerminalInput>,
    ) -> Result<Json<TerminalReply>, String> {
        let req = input.validate()?;
        let sandbox = self.sandbox()?;
        if !sandbox.multi() {
            return Err(MISMATCH.into());
        }
        let (inventory, me) = sandbox.inventory_with_account(&self.controller).await?;
        if !sandbox.allows_projects(&me) {
            return Err("Terminal access requires a linked compute runner.".into());
        }
        sandbox
            .bind_owned(&req.cell_id, inventory, &me)?
            .terminal_cell(&self.controller, req)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use std::os::unix::fs::DirBuilderExt;

    const CELL_ID: &str = "c-0123456789abcdef0123456789abcdef";
    const OTHER_CELL_ID: &str = "c-fedcba9876543210fedcba9876543210";
    const TID: &str = "11111111111111111111111111111111";
    const RID: &str = "22222222222222222222222222222222";

    fn parse_input(v: Value) -> Result<ValidatedRequest, String> {
        serde_json::from_value::<TerminalInput>(v)
            .map_err(|_| TERMINAL_INPUT.to_owned())?
            .validate()
    }

    fn bound_session(dir: PathBuf, id: &str, network: RunnerNetwork) -> Session {
        Session {
            dir,
            runner: "builder".into(),
            scope: Scope::Cell {
                id: id.into(),
                name: "sandbox-111111111111".into(),
                network,
            },
        }
    }

    fn running_cell(
        image: &str,
        network: &str,
        state: &str,
        generation: u64,
        expires_at: u64,
    ) -> Cell {
        Cell {
            id: CELL_ID.into(),
            name: None,
            generation,
            state: state.into(),
            image: image.into(),
            network: network.into(),
            expires_at,
            max_run_seconds: 300,
            resources: None,
            #[cfg(feature = "containers")]
            isolation: None,
            #[cfg(feature = "containers")]
            limits: None,
        }
    }

    #[test]
    fn validates_all_actions_bounds_ids_base64_and_exact_shapes() {
        // Valid boundary inputs for all five actions.
        let open_min = parse_input(json!({
            "cell_id": CELL_ID,
            "generation": 1,
            "terminal_id": TID,
            "request_id": TID,
            "action": "open",
            "rows": 2,
            "cols": 10
        }))
        .unwrap();
        assert_eq!(open_min.action, ValidatedAction::Open { rows: 2, cols: 10 });

        let open_max = parse_input(json!({
            "cell_id": CELL_ID,
            "generation": 5,
            "terminal_id": TID,
            "request_id": TID,
            "action": "open",
            "rows": 200,
            "cols": 400
        }))
        .unwrap();
        assert_eq!(
            open_max.action,
            ValidatedAction::Open {
                rows: 200,
                cols: 400
            }
        );

        for cursor in [0u64, 1, MAX_SAFE_INT] {
            let read = parse_input(json!({
                "cell_id": CELL_ID,
                "generation": 1,
                "terminal_id": TID,
                "request_id": RID,
                "action": "read",
                "cursor": cursor
            }))
            .unwrap();
            assert_eq!(read.action, ValidatedAction::Read { cursor });
        }

        let one_byte = STANDARD.encode([0x00u8]);
        let max_bytes = STANDARD.encode(vec![0xffu8; MAX_INPUT_BYTES]);
        assert_eq!(max_bytes.len(), MAX_INPUT_BASE64);
        for (seq, data) in [(1u64, one_byte.clone()), (MAX_SAFE_INT, max_bytes.clone())] {
            let input = parse_input(json!({
                "cell_id": CELL_ID,
                "generation": 1,
                "terminal_id": TID,
                "request_id": RID,
                "action": "input",
                "sequence": seq,
                "data": data
            }))
            .unwrap();
            assert_eq!(
                input.action,
                ValidatedAction::Input {
                    sequence: seq,
                    data
                }
            );
        }

        let resize = parse_input(json!({
            "cell_id": CELL_ID,
            "generation": 1,
            "terminal_id": TID,
            "request_id": RID,
            "action": "resize",
            "sequence": 2,
            "rows": 24,
            "cols": 80
        }))
        .unwrap();
        assert_eq!(
            resize.action,
            ValidatedAction::Resize {
                sequence: 2,
                rows: 24,
                cols: 80
            }
        );

        let close = parse_input(json!({
            "cell_id": CELL_ID,
            "generation": 1,
            "terminal_id": TID,
            "request_id": RID,
            "action": "close",
            "sequence": MAX_SAFE_INT
        }))
        .unwrap();
        assert_eq!(
            close.action,
            ValidatedAction::Close {
                sequence: MAX_SAFE_INT
            }
        );

        // Reject bad IDs, request_id/terminal_id mismatch rules, bounds, extra/null/missing fields, and non-canonical base64.
        let too_large_b64 = STANDARD.encode(vec![0x41u8; MAX_INPUT_BYTES + 1]);
        let non_canonical_pad = "AR=="; // non-zero trailing pad bits for [0x01]
        let unpadded = "YQ";
        let url_safe = "-_8=";
        let with_newline = "YQ==\n";
        let invalid_cases = [
            // Bad cell_id / generation / hex IDs
            json!({"cell_id": "bad", "generation": 1, "terminal_id": TID, "request_id": TID, "action": "open", "rows": 24, "cols": 80}),
            json!({"cell_id": CELL_ID, "generation": 0, "terminal_id": TID, "request_id": TID, "action": "open", "rows": 24, "cols": 80}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": "A".repeat(32), "request_id": "A".repeat(32), "action": "open", "rows": 24, "cols": 80}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": "1".repeat(31), "request_id": "1".repeat(31), "action": "open", "rows": 24, "cols": 80}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": "G".repeat(32), "action": "read", "cursor": 0}),
            // open requires request_id == terminal_id; others require request_id != terminal_id
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "open", "rows": 24, "cols": 80}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": TID, "action": "read", "cursor": 0}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": TID, "action": "input", "sequence": 1, "data": "YQ=="}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": TID, "action": "resize", "sequence": 1, "rows": 24, "cols": 80}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": TID, "action": "close", "sequence": 1}),
            // Bounds: rows 2..=200, cols 10..=400, sequence 1..=2^53-1, cursor 0..=2^53-1
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": TID, "action": "open", "rows": 1, "cols": 80}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": TID, "action": "open", "rows": 201, "cols": 80}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": TID, "action": "open", "rows": 24, "cols": 9}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": TID, "action": "open", "rows": 24, "cols": 401}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "read", "cursor": MAX_SAFE_INT + 1}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "read", "cursor": -1}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "input", "sequence": 0, "data": "YQ=="}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "input", "sequence": MAX_SAFE_INT + 1, "data": "YQ=="}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "resize", "sequence": 0, "rows": 24, "cols": 80}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "resize", "sequence": 1, "rows": 1, "cols": 80}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "resize", "sequence": 1, "rows": 24, "cols": 401}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "close", "sequence": 0}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "close", "sequence": MAX_SAFE_INT + 1}),
            // Input base64 rules: 1..=4096 decoded bytes, canonical standard base64
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "input", "sequence": 1, "data": ""}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "input", "sequence": 1, "data": too_large_b64}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "input", "sequence": 1, "data": non_canonical_pad}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "input", "sequence": 1, "data": unpadded}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "input", "sequence": 1, "data": url_safe}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "input", "sequence": 1, "data": with_newline}),
            // Missing required per-action fields
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": TID, "action": "open", "rows": 24}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "read"}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "input", "sequence": 1}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "resize", "sequence": 1, "rows": 24}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "close"}),
            // Cross-action extra fields, explicit nulls, and unknown fields
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": TID, "action": "open", "rows": 24, "cols": 80, "sequence": 0}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": TID, "action": "open", "rows": 24, "cols": 80, "cursor": null}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "read", "cursor": 0, "sequence": 1}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "read", "cursor": 0, "rows": null}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "input", "sequence": 1, "data": "YQ==", "cursor": 0}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "resize", "sequence": 1, "rows": 24, "cols": 80, "data": "YQ=="}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "close", "sequence": 1, "cols": 80}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "close", "sequence": 1, "extra": true}),
            json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": TID, "action": "OPEN", "rows": 24, "cols": 80}),
        ];
        for bad in invalid_cases {
            assert!(parse_input(bad.clone()).is_err(), "expected err for {bad}");
        }
    }

    #[tokio::test]
    async fn wire_request_matches_endpoint_headers_and_body_minus_cell_and_request_id() {
        let cases = [
            (
                json!({"cell_id": CELL_ID, "generation": 2, "terminal_id": TID, "request_id": TID, "action": "open", "rows": 24, "cols": 80}),
                TID,
                json!({"generation": 2, "terminal_id": TID, "action": "open", "rows": 24, "cols": 80}),
            ),
            (
                json!({"cell_id": CELL_ID, "generation": 2, "terminal_id": TID, "request_id": RID, "action": "read", "cursor": 128}),
                RID,
                json!({"generation": 2, "terminal_id": TID, "action": "read", "cursor": 128}),
            ),
            (
                json!({"cell_id": CELL_ID, "generation": 2, "terminal_id": TID, "request_id": RID, "action": "input", "sequence": 1, "data": "bHMK"}),
                RID,
                json!({"generation": 2, "terminal_id": TID, "action": "input", "sequence": 1, "data": "bHMK"}),
            ),
            (
                json!({"cell_id": CELL_ID, "generation": 2, "terminal_id": TID, "request_id": RID, "action": "resize", "sequence": 2, "rows": 40, "cols": 120}),
                RID,
                json!({"generation": 2, "terminal_id": TID, "action": "resize", "sequence": 2, "rows": 40, "cols": 120}),
            ),
            (
                json!({"cell_id": CELL_ID, "generation": 2, "terminal_id": TID, "request_id": RID, "action": "close", "sequence": 3}),
                RID,
                json!({"generation": 2, "terminal_id": TID, "action": "close", "sequence": 3}),
            ),
        ];
        for (input, expected_key, expected_body) in cases {
            let validated = parse_input(input).unwrap();
            let req = post_terminal_request(&validated).unwrap();
            assert_eq!(req.method(), "POST");
            assert_eq!(
                req.uri().to_string(),
                format!("/v1/cells/{CELL_ID}/terminal")
            );
            assert!(req.uri().query().is_none());
            assert_eq!(req.headers().len(), 3);
            assert_eq!(req.headers()["host"], NAME);
            assert_eq!(req.headers()["idempotency-key"], expected_key);
            assert_eq!(req.headers()["content-type"], "application/json");
            let body: Value =
                serde_json::from_slice(&req.into_body().collect().await.unwrap().to_bytes())
                    .unwrap();
            assert_eq!(body, expected_body);
            assert!(body.get("cell_id").is_none());
            assert!(body.get("request_id").is_none());
        }
    }

    #[test]
    fn enforces_linked_multi_runner_ubuntu_running_generation_expiry_and_network() {
        let now = 1_765_650_000u64;
        let isolated_runner = bound_session(PathBuf::from("/unused"), CELL_ID, RunnerNetwork::None);
        let internet_runner =
            bound_session(PathBuf::from("/unused"), CELL_ID, RunnerNetwork::Internet);
        let project_runner =
            bound_session(PathBuf::from("/unused"), CELL_ID, RunnerNetwork::Project);

        let iso_cell = running_cell("ubuntu:24.04", "none", "running", 2, now + 60);
        let inet_cell = running_cell("ubuntu:24.04", "internet", "running", 2, now + 60);
        let proj_cell = running_cell("ubuntu:24.04", "project", "running", 2, now + 60);

        // Authorized network combinations pass.
        assert!(
            isolated_runner
                .verify_terminal_cell(&iso_cell, CELL_ID, 2, now)
                .is_ok()
        );
        assert!(
            internet_runner
                .verify_terminal_cell(&iso_cell, CELL_ID, 2, now)
                .is_ok()
        );
        assert!(
            project_runner
                .verify_terminal_cell(&iso_cell, CELL_ID, 2, now)
                .is_ok()
        );
        assert!(
            internet_runner
                .verify_terminal_cell(&inet_cell, CELL_ID, 2, now)
                .is_ok()
        );
        assert!(
            project_runner
                .verify_terminal_cell(&proj_cell, CELL_ID, 2, now)
                .is_ok()
        );

        // Withdrawn or mismatched network approval is rejected.
        assert!(
            isolated_runner
                .verify_terminal_cell(&inet_cell, CELL_ID, 2, now)
                .is_err()
        );
        assert!(
            project_runner
                .verify_terminal_cell(&inet_cell, CELL_ID, 2, now)
                .is_err()
        );
        assert!(
            isolated_runner
                .verify_terminal_cell(&proj_cell, CELL_ID, 2, now)
                .is_err()
        );
        assert!(
            internet_runner
                .verify_terminal_cell(&proj_cell, CELL_ID, 2, now)
                .is_err()
        );

        // Non-Ubuntu, stopped, wrong generation, expired, zero clock, wrong cell, unlinked runner, and single mode rejected.
        let busybox = running_cell("busybox", "none", "running", 2, now + 60);
        let stopped = running_cell("ubuntu:24.04", "none", "stopped", 2, now + 60);
        let expired_eq = running_cell("ubuntu:24.04", "none", "running", 2, now);
        let expired_past = running_cell("ubuntu:24.04", "none", "running", 2, now - 1);
        let other_cell = Cell {
            id: OTHER_CELL_ID.into(),
            ..iso_cell.clone()
        };
        assert_eq!(
            isolated_runner
                .verify_terminal_cell(&busybox, CELL_ID, 2, now)
                .unwrap_err(),
            TERMINAL_UBUNTU
        );
        assert!(
            isolated_runner
                .verify_terminal_cell(&stopped, CELL_ID, 2, now)
                .is_err()
        );
        assert!(
            isolated_runner
                .verify_terminal_cell(&iso_cell, CELL_ID, 1, now)
                .is_err()
        );
        assert!(
            isolated_runner
                .verify_terminal_cell(&iso_cell, CELL_ID, 0, now)
                .is_err()
        );
        assert!(
            isolated_runner
                .verify_terminal_cell(&expired_eq, CELL_ID, 2, now)
                .is_err()
        );
        assert!(
            isolated_runner
                .verify_terminal_cell(&expired_past, CELL_ID, 2, now)
                .is_err()
        );
        assert!(
            isolated_runner
                .verify_terminal_cell(&iso_cell, CELL_ID, 2, 0)
                .is_err()
        );
        assert!(
            isolated_runner
                .verify_terminal_cell(&other_cell, CELL_ID, 2, now)
                .is_err()
        );

        let wrong_link =
            bound_session(PathBuf::from("/unused"), OTHER_CELL_ID, RunnerNetwork::None);
        assert!(
            wrong_link
                .verify_terminal_cell(&iso_cell, CELL_ID, 2, now)
                .is_err()
        );

        for unlinked in [
            Session {
                dir: PathBuf::from("/unused"),
                runner: "builder".into(),
                scope: Scope::Runner,
            },
            Session {
                dir: PathBuf::from("/unused"),
                runner: "builder".into(),
                scope: Scope::Single,
            },
        ] {
            assert!(
                unlinked
                    .verify_terminal_cell(&iso_cell, CELL_ID, 2, now)
                    .is_err()
            );
        }
    }

    #[test]
    fn create_only_journal_records_keys_only_without_terminal_bytes() {
        let dir = env::temp_dir().join(format!("terminal-test-{:x}", getrandom::u64().unwrap()));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let session = bound_session(dir.clone(), CELL_ID, RunnerNetwork::None);
        let cell = running_cell("ubuntu:24.04", "none", "running", 3, 2_000_000_000);
        let secret_payload = "TOP_SECRET_STDIN_BYTES";
        let encoded = STANDARD.encode(secret_payload);
        let req = parse_input(json!({
            "cell_id": CELL_ID,
            "generation": 3,
            "terminal_id": TID,
            "request_id": RID,
            "action": "input",
            "sequence": 1,
            "data": encoded
        }))
        .unwrap();

        session.record_terminal_intent(&cell, &req).unwrap();
        // Create-only: reusing the same request_id is rejected locally (no retries).
        let dup_err = session.record_terminal_intent(&cell, &req).unwrap_err();
        assert!(dup_err.contains("never replay input"));
        assert!(!dup_err.contains(secret_payload));
        assert!(!dup_err.contains(&encoded));

        let raw = fs::read_to_string(dir.join(format!("terminal-{RID}.json"))).unwrap();
        assert!(!raw.contains(secret_payload));
        assert!(!raw.contains(&encoded));
        let stored: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            stored,
            json!({
                "runner": "builder",
                "cell_id": CELL_ID,
                "generation": 3,
                "terminal_id": TID,
                "request_id": RID,
                "action": "input"
            })
        );
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn verifies_strict_wire_replies_and_returns_exact_structured_content() {
        let open_req = parse_input(json!({
            "cell_id": CELL_ID,
            "generation": 1,
            "terminal_id": TID,
            "request_id": TID,
            "action": "open",
            "rows": 24,
            "cols": 80
        }))
        .unwrap();
        let open_wire = json!({"id": CELL_ID, "request_id": TID, "sequence": 0});
        let open_reply = verify_terminal_reply(open_wire.clone(), &open_req).unwrap();
        assert_eq!(serde_json::to_value(&open_reply).unwrap(), open_wire);

        // open rejects non-zero sequence, wrong id/request_id, and extra read fields.
        for bad in [
            json!({"id": CELL_ID, "request_id": TID, "sequence": 1}),
            json!({"id": OTHER_CELL_ID, "request_id": TID, "sequence": 0}),
            json!({"id": CELL_ID, "request_id": RID, "sequence": 0}),
            json!({"id": CELL_ID, "request_id": TID, "sequence": 0, "cursor": 0}),
            json!({"id": CELL_ID, "request_id": TID, "sequence": 0, "data": ""}),
            json!({"id": CELL_ID, "request_id": TID, "sequence": 0, "done": false}),
            json!({"id": CELL_ID, "request_id": TID, "sequence": 0, "error": null}),
            json!({"id": CELL_ID, "request_id": TID}),
        ] {
            assert!(
                verify_terminal_reply(bad.clone(), &open_req).is_err(),
                "open bad: {bad}"
            );
        }

        // input, resize, close require exact {id, request_id, sequence} with matching sequence.
        for (req_json, seq) in [
            (
                json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "input", "sequence": 4, "data": "YQ=="}),
                4u64,
            ),
            (
                json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "resize", "sequence": 5, "rows": 30, "cols": 100}),
                5u64,
            ),
            (
                json!({"cell_id": CELL_ID, "generation": 1, "terminal_id": TID, "request_id": RID, "action": "close", "sequence": 6}),
                6u64,
            ),
        ] {
            let req = parse_input(req_json).unwrap();
            let ok = json!({"id": CELL_ID, "request_id": RID, "sequence": seq});
            let reply = verify_terminal_reply(ok.clone(), &req).unwrap();
            assert_eq!(serde_json::to_value(&reply).unwrap(), ok);
            for bad in [
                json!({"id": CELL_ID, "request_id": RID, "sequence": seq - 1}),
                json!({"id": CELL_ID, "request_id": RID, "sequence": seq + 1}),
                json!({"id": CELL_ID, "request_id": RID, "sequence": 0}),
                json!({"id": CELL_ID, "request_id": RID, "sequence": seq, "extra": 1}),
            ] {
                assert!(verify_terminal_reply(bad, &req).is_err());
            }
        }

        // read accepts 0..=16384 canonical base64 bytes, sequence possibly 0, next_cursor == cursor + len, and done => data empty.
        let read_req = parse_input(json!({
            "cell_id": CELL_ID,
            "generation": 1,
            "terminal_id": TID,
            "request_id": RID,
            "action": "read",
            "cursor": 100
        }))
        .unwrap();
        let max_out = STANDARD.encode(vec![0xab; MAX_READ_BYTES]);
        assert_eq!(max_out.len(), MAX_READ_BASE64);
        for ok in [
            json!({"id": CELL_ID, "request_id": RID, "sequence": 0, "cursor": 100, "next_cursor": 100, "data": "", "done": false}),
            json!({"id": CELL_ID, "request_id": RID, "sequence": 7, "cursor": 100, "next_cursor": 100, "data": "", "done": true}),
            json!({"id": CELL_ID, "request_id": RID, "sequence": MAX_SAFE_INT, "cursor": 100, "next_cursor": 100 + MAX_READ_BYTES as u64, "data": max_out, "done": false}),
        ] {
            let reply = verify_terminal_reply(ok.clone(), &read_req).unwrap();
            assert_eq!(serde_json::to_value(&reply).unwrap(), ok);
        }

        // read rejects done with non-empty data, wrong next_cursor, > 16384 bytes, non-canonical base64, overflow, missing/extra fields.
        let too_big_out = STANDARD.encode(vec![0xab; MAX_READ_BYTES + 1]);
        for bad in [
            json!({"id": CELL_ID, "request_id": RID, "sequence": 1, "cursor": 100, "next_cursor": 101, "data": "YQ==", "done": true}),
            json!({"id": CELL_ID, "request_id": RID, "sequence": 1, "cursor": 100, "next_cursor": 102, "data": "YQ==", "done": false}),
            json!({"id": CELL_ID, "request_id": RID, "sequence": 1, "cursor": 99, "next_cursor": 100, "data": "YQ==", "done": false}),
            json!({"id": CELL_ID, "request_id": RID, "sequence": MAX_SAFE_INT + 1, "cursor": 100, "next_cursor": 100, "data": "", "done": false}),
            json!({"id": CELL_ID, "request_id": RID, "sequence": 1, "cursor": 100, "next_cursor": 100 + MAX_READ_BYTES as u64 + 1, "data": too_big_out, "done": false}),
            json!({"id": CELL_ID, "request_id": RID, "sequence": 1, "cursor": 100, "next_cursor": 101, "data": "AR==", "done": false}),
            json!({"id": CELL_ID, "request_id": RID, "sequence": 1, "cursor": 100, "next_cursor": 101, "data": "YQ", "done": false}),
            json!({"id": CELL_ID, "request_id": RID, "sequence": 1, "cursor": 100, "next_cursor": 101, "data": "YQ==\n", "done": false}),
            json!({"id": CELL_ID, "request_id": RID, "sequence": 1, "cursor": 100, "next_cursor": 100, "data": ""}),
            json!({"id": CELL_ID, "request_id": RID, "sequence": 1, "cursor": 100, "next_cursor": 100, "data": "", "done": false, "extra": 1}),
            json!({"id": OTHER_CELL_ID, "request_id": RID, "sequence": 1, "cursor": 100, "next_cursor": 100, "data": "", "done": false}),
            json!({"id": CELL_ID, "request_id": TID, "sequence": 1, "cursor": 100, "next_cursor": 100, "data": "", "done": false}),
        ] {
            let err = verify_terminal_reply(bad.clone(), &read_req).unwrap_err();
            assert_eq!(err, TERMINAL_UNCERTAIN, "read bad: {bad}");
        }

        // next_cursor exceeding MAX_SAFE_INT is rejected even if cursor == MAX_SAFE_INT.
        let max_cursor_req = parse_input(json!({
            "cell_id": CELL_ID,
            "generation": 1,
            "terminal_id": TID,
            "request_id": RID,
            "action": "read",
            "cursor": MAX_SAFE_INT
        }))
        .unwrap();
        assert!(
            verify_terminal_reply(
                json!({"id": CELL_ID, "request_id": RID, "sequence": 0, "cursor": MAX_SAFE_INT, "next_cursor": MAX_SAFE_INT, "data": "", "done": false}),
                &max_cursor_req
            )
            .is_ok()
        );
        assert!(
            verify_terminal_reply(
                json!({"id": CELL_ID, "request_id": RID, "sequence": 0, "cursor": MAX_SAFE_INT, "next_cursor": MAX_SAFE_INT + 1, "data": "YQ==", "done": false}),
                &max_cursor_req
            )
            .is_err()
        );
    }

    #[test]
    fn http_error_mapping_is_static_and_guides_recovery() {
        assert!(post_error(StatusCode::BAD_REQUEST).contains("rejected"));
        assert!(post_error(StatusCode::UNPROCESSABLE_ENTITY).contains("rejected"));
        assert!(post_error(StatusCode::UNAUTHORIZED).contains("denied"));
        assert!(post_error(StatusCode::FORBIDDEN).contains("denied"));
        assert!(post_error(StatusCode::NOT_FOUND).contains("not found"));
        assert!(post_error(StatusCode::METHOD_NOT_ALLOWED).contains("not found"));
        let conflict = post_error(StatusCode::CONFLICT);
        assert!(conflict.contains("fresh read with the same cursor"));
        assert!(conflict.contains("never replay input"));
        assert!(post_error(StatusCode::TOO_MANY_REQUESTS).contains("limit"));
        for status in [
            StatusCode::INTERNAL_SERVER_ERROR,
            StatusCode::BAD_GATEWAY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::GATEWAY_TIMEOUT,
        ] {
            let msg = post_error(status);
            assert_eq!(msg, TERMINAL_UNCERTAIN);
            assert!(msg.contains("fresh read with the same cursor"));
            assert!(msg.contains("never replay input"));
        }
    }

    #[test]
    fn terminal_tool_only_in_multi_cell_mode_and_schemas_match() {
        let compute_tools = Tools {
            sandbox: Some(Session {
                dir: PathBuf::from("/unused"),
                runner: "builder".into(),
                scope: Scope::Runner,
            }),
            ..Default::default()
        }
        .router()
        .list_all();
        assert_eq!(compute_tools.len(), COMPUTE_TOOL_COUNT);

        let term = compute_tools
            .iter()
            .find(|t| t.name == "terminal_cell")
            .unwrap();
        let ann = term.annotations.as_ref().unwrap();
        assert_eq!(ann.read_only_hint, Some(false));
        assert_eq!(ann.destructive_hint, Some(true));
        assert_eq!(ann.idempotent_hint, Some(false));
        assert_eq!(ann.open_world_hint, Some(false));

        let in_schema = json!(term.input_schema);
        assert_eq!(in_schema["additionalProperties"], json!(false));
        let mut req: Vec<&str> = in_schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        req.sort();
        assert_eq!(
            req,
            vec![
                "action",
                "cell_id",
                "generation",
                "request_id",
                "terminal_id"
            ]
        );
        assert_eq!(
            in_schema["properties"]["action"]["enum"],
            json!(["open", "read", "input", "resize", "close"])
        );
        assert_eq!(in_schema["properties"]["rows"]["minimum"], json!(2));
        assert_eq!(in_schema["properties"]["rows"]["maximum"], json!(200));
        assert_eq!(in_schema["properties"]["cols"]["minimum"], json!(10));
        assert_eq!(in_schema["properties"]["cols"]["maximum"], json!(400));
        assert_eq!(in_schema["properties"]["cursor"]["minimum"], json!(0));
        assert_eq!(
            in_schema["properties"]["cursor"]["maximum"],
            json!(MAX_SAFE_INT)
        );
        assert_eq!(in_schema["properties"]["sequence"]["minimum"], json!(1));
        assert_eq!(
            in_schema["properties"]["sequence"]["maximum"],
            json!(MAX_SAFE_INT)
        );
        assert_eq!(in_schema["properties"]["data"]["minLength"], json!(4));
        assert_eq!(
            in_schema["properties"]["data"]["maxLength"],
            json!(MAX_INPUT_BASE64)
        );

        let out_schema = json!(term.output_schema);
        assert_eq!(out_schema["additionalProperties"], json!(false));
        let mut out_req: Vec<&str> = out_schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap())
            .collect();
        out_req.sort();
        assert_eq!(out_req, vec!["id", "request_id", "sequence"]);
        let mut out_keys: Vec<&str> = out_schema["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        out_keys.sort();
        assert_eq!(
            out_keys,
            vec![
                "cursor",
                "data",
                "done",
                "id",
                "next_cursor",
                "request_id",
                "sequence"
            ]
        );

        let desc = term.description.as_deref().unwrap();
        for phrase in [
            "Ubuntu",
            "request_id == terminal_id",
            "request_id != terminal_id",
            "canonical standard base64",
            "base64 only",
            "fresh read with the same cursor",
            "never replay input",
        ] {
            assert!(desc.contains(phrase), "missing '{phrase}' in {desc}");
        }

        // Single-Cell sandbox and default modes must NOT expose terminal_cell.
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
        assert!(!single_tools.iter().any(|t| t.name == "terminal_cell"));

        let default_tools = Tools::default().router().list_all();
        assert!(!default_tools.iter().any(|t| t.name == "terminal_cell"));
    }
}
