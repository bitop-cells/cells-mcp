//! A separate, read-only MCP server for one certificate and one project revision.
use crate::credentials::{Credentials, DIRECTORY, now};
use cells_core::{
    api_client::{NAME, Remote},
    project::{
        self,
        reader::{Grant, PATH},
    },
};
use http_body_util::Full;
use hyper::{Request, StatusCode, body::Bytes};
use rmcp::{
    Json, ServerHandler, ServiceExt,
    handler::server::{router::tool::ToolRouter, wrapper::Parameters},
    model::{ServerCapabilities, ServerConfig},
    tool, tool_handler, tool_router,
    transport::{async_rw::AsyncRwTransport, stdio_pipes},
};
use serde::Deserialize;
use serde_json::Value;
use std::{env, path::Path};
const PROJECT: &str = "Set CELLS_READER_PROJECT to a valid project label.";
const REVISION: &str =
    "Set CELLS_READER_REVISION to an integer from 1 to 9007199254740991 without leading zeros.";
const INVALID: &str = "The controller returned an invalid project reader grant.";
const TIMEOUT: u64 = 15;

fn revision(raw: &str) -> Result<u64, &'static str> {
    raw.parse::<u64>()
        .ok()
        .filter(|n| (1..(1_u64 << 53)).contains(n) && n.to_string() == raw)
        .ok_or(REVISION)
}

impl Credentials {
    async fn read(&self, remote: &Remote, expected: Expected<'_>) -> Result<Grant, &'static str> {
        // Remote pins the private key at load but reopens public files by path.
        self.check()?;
        let reply = remote
            .get_exact(request()?, TIMEOUT, 4096)
            .await
            .map_err(read_error)?;
        self.check()?;
        verify(&reply, &self.credential_id, expected, now()?)
    }
}

fn request() -> Result<Request<Full<Bytes>>, &'static str> {
    Request::get(PATH)
        .header("host", NAME)
        .body(Full::new(Bytes::new()))
        .map_err(|_| "Cannot prepare the project reader request.")
}

fn read_error(status: StatusCode) -> &'static str {
    match status.as_u16() {
        400 | 422 => "The controller rejected the project reader request.",
        401 | 403 => "Project reader access denied. Check the reader grant.",
        404 | 410 => "The project reader grant is unavailable or has expired.",
        405 => "The controller does not support project readers.",
        409 => "The project revision changed. Check the reader grant.",
        503 => "The project reader service is unavailable.",
        504 => "Timed out reading the project assignments.",
        _ => "Cannot read project assignments. Check the private API connection.",
    }
}

enum Expected<'a> {
    Launch(&'a str, u64),
    Pinned(&'a Grant),
}

fn verify(
    reply: &[u8],
    credential_id: &str,
    expected: Expected<'_>,
    at: u64,
) -> Result<Grant, &'static str> {
    let grant = Grant::parse(reply).ok_or(INVALID)?;
    if grant.credential_id != credential_id {
        return Err("The project reader grant does not match cert.der.");
    }
    if !grant.active(at) {
        return Err("The project reader grant is no longer active.");
    }
    match expected {
        Expected::Launch(name, revision)
            if grant.project.name != name || grant.project.revision != revision =>
        {
            Err("The reader grant does not match the configured project and revision.")
        }
        Expected::Pinned(original) if original != &grant => {
            Err("The project reader grant changed. Restart with the intended grant.")
        }
        _ => Ok(grant),
    }
}

// Serde's derived struct decoder would also accept an empty positional array.
#[derive(schemars::JsonSchema)]
#[schemars(deny_unknown_fields)]
struct Empty {}

impl<'de> Deserialize<'de> for Empty {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::Object(fields) if fields.is_empty() => Ok(Self {}),
            _ => Err(serde::de::Error::custom(
                "Pass an empty object to list_project_cells.",
            )),
        }
    }
}

struct Reader {
    tool_router: ToolRouter<Self>,
    remote: Remote,
    credentials: Credentials,
    pinned: Grant,
}

#[tool_router]
impl Reader {
    #[tool(
        description = "List recorded assignments only for the configured project revision. The records do not show live Cell status or grant access to Cells.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn list_project_cells(
        &self,
        Parameters(_): Parameters<Empty>,
    ) -> Result<Json<Grant>, String> {
        self.credentials
            .read(&self.remote, Expected::Pinned(&self.pinned))
            .await
            .map(Json)
            .map_err(String::from)
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for Reader {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("Read recorded assignments only for one project revision.")
    }
}

pub(super) async fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let project = env::var("CELLS_READER_PROJECT").map_err(|_| PROJECT)?;
    if !project::label(&project) {
        return Err(PROJECT.into());
    }
    let revision = revision(&env::var("CELLS_READER_REVISION").map_err(|_| REVISION)?)?;
    let dir = env::var_os("CELLS_READER_DIR").ok_or(DIRECTORY)?;
    let credentials = Credentials::open(Path::new(&dir))?;
    // Remote::load also captures CELLS_API_ADDRESS once for this launch.
    let remote = Remote::load(credentials.path.clone()).map_err(
        |_| "Cannot load the reader key or CELLS_API_ADDRESS. Use an IP address and port.",
    )?;
    let pinned = credentials
        .read(&remote, Expected::Launch(&project, revision))
        .await?;
    let server = Reader {
        tool_router: Reader::tool_router(),
        remote,
        credentials,
        pinned,
    };
    let (rx, tx) = stdio_pipes();
    let transport = AsyncRwTransport::new(rx, tx).with_max_line_length(64 * 1024);
    server
        .serve(transport)
        .await
        .map_err(|_| "Cannot start the project reader on standard input and output.")?
        .waiting()
        .await
        .map_err(|_| "The project reader connection ended unexpectedly.")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use serde_json::json;
    const ID: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const AT: u64 = 1_900_000_000;

    fn verify_value(
        v: Value,
        id: &str,
        expected: Expected<'_>,
        at: u64,
    ) -> Result<Grant, &'static str> {
        verify(&serde_json::to_vec(&v).unwrap(), id, expected, at)
    }

    #[test]
    fn exact_grant_rejects_duplicate_fields_and_large_whitespace_prefixes() {
        let body = reply().to_string();
        let valid = |raw: &str| verify(raw.as_bytes(), ID, Expected::Launch("app", 7), AT);
        assert!(valid(&body).is_ok());
        let duplicate = body.replacen('{', r#"{"expires_at":1,"#, 1);
        assert_eq!(serde_json::from_str::<Value>(&duplicate).unwrap(), reply());
        assert_eq!(valid(&duplicate), Err(INVALID));
        assert_eq!(valid(&(" ".repeat(4096) + &body)), Err(INVALID));
    }

    fn reply() -> Value {
        json!({
            "credential_id": ID,
            "project": {
                "name": "app",
                "revision": 7,
                "members": [
                    {"name": "db", "cell_id": format!("c-{:032x}", 1)},
                    {"name": "web", "cell_id": format!("c-{:032x}", 2)}
                ]
            },
            "expires_at": AT + 60
        })
    }

    #[test]
    fn one_typed_read_only_tool_accepts_only_an_empty_object() {
        let tools = Reader::tool_router().list_all();
        assert_eq!(tools.len(), 1);
        let tool = &tools[0];
        assert_eq!(tool.name, "list_project_cells");
        let hints = tool.annotations.as_ref().unwrap();
        assert_eq!(hints.read_only_hint, Some(true));
        assert_eq!(hints.destructive_hint, Some(false));
        assert_eq!(hints.idempotent_hint, Some(true));
        assert_eq!(hints.open_world_hint, Some(false));
        assert!(tool.output_schema.is_some());
        let schema = json!(tool.input_schema);
        assert_eq!(schema["type"], "object");
        assert_eq!(schema["additionalProperties"], false);
        assert!(serde_json::from_value::<Empty>(json!({})).is_ok());
        for bad in [
            json!([]),
            Value::Null,
            json!(""),
            json!(0),
            json!(false),
            json!({"project": "app"}),
            json!({"revision": 7}),
            json!({"credential_id": ID}),
            json!({"url": "/v1/me"}),
        ] {
            assert!(serde_json::from_value::<Empty>(bad).is_err());
        }
    }

    #[tokio::test]
    async fn only_the_fixed_get_with_no_body() {
        let req = request().unwrap();
        assert_eq!(req.method(), "GET");
        assert_eq!(req.uri(), PATH);
        assert_eq!(req.headers().len(), 1);
        assert_eq!(req.headers()["host"], NAME);
        let bytes = req.into_body().collect().await.unwrap().to_bytes();
        assert!(bytes.is_empty());
    }

    #[test]
    fn revision_is_a_canonical_positive_project_revision() {
        assert_eq!(revision("1"), Ok(1));
        assert_eq!(revision("9007199254740991"), Ok((1_u64 << 53) - 1));
        for raw in [
            "",
            "0",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1.0",
            "1e1",
            "0x1",
            "１",
            "9007199254740992",
            "18446744073709551616",
        ] {
            assert_eq!(revision(raw), Err(REVISION), "{raw}");
        }
    }

    #[test]
    fn startup_binds_the_certificate_project_revision_and_expiry() {
        let start = |name, rev| verify_value(reply(), ID, Expected::Launch(name, rev), AT);
        assert!(start("app", 7).is_ok());
        assert!(start("other", 7).is_err());
        assert!(start("app", 8).is_err());
        let expected = || Expected::Launch("app", 7);
        assert!(verify_value(reply(), &"0".repeat(64), expected(), AT).is_err());
        assert!(verify_value(reply(), ID, expected(), AT + 60).is_err());
        let mut malformed = reply();
        malformed["project"]["members"] = json!([]);
        assert_eq!(verify_value(malformed, ID, expected(), AT), Err(INVALID));
        let mut unsorted = reply();
        unsorted["project"]["members"]
            .as_array_mut()
            .unwrap()
            .reverse();
        assert_eq!(verify_value(unsorted, ID, expected(), AT), Err(INVALID));
        let mut positional = reply();
        positional["project"]["members"][0] = json!(["db", format!("c-{:032x}", 1)]);
        assert_eq!(verify_value(positional, ID, expected(), AT), Err(INVALID));
        let mut unexpected = reply();
        unexpected["private"] = json!("never include upstream data in errors");
        assert_eq!(verify_value(unexpected, ID, expected(), AT), Err(INVALID));
    }

    #[test]
    fn every_read_requires_the_entire_original_grant_and_checks_expiry_again() {
        let pinned = verify_value(reply(), ID, Expected::Launch("app", 7), AT).unwrap();
        let read = |value, at| verify_value(value, ID, Expected::Pinned(&pinned), at);
        assert_eq!(read(reply(), AT + 1).unwrap(), pinned);
        assert!(read(reply(), pinned.expires_at).is_err());
        for (field, other) in [
            ("/credential_id", json!("b".repeat(64))),
            ("/project/name", json!("other")),
            ("/project/revision", json!(8)),
            ("/project/members/0/name", json!("api")),
            ("/project/members/0/cell_id", json!(format!("c-{:032x}", 3))),
            ("/expires_at", json!(AT + 59)),
            ("/expires_at", json!(AT + 61)),
        ] {
            let mut changed = reply();
            *changed.pointer_mut(field).unwrap() = other;
            assert!(read(changed, AT + 1).is_err(), "{field}");
        }
    }
}
