//! A separate, read-only MCP server for one certificate and one project revision.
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
use rustix::fs::{Mode, OFlags, open, openat};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env,
    fs::{File, Metadata},
    io::Read,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const DIRECTORY: &str =
    "Set CELLS_READER_DIR to an absolute path to a directory you own with mode 0700.";
const KEY: &str = "Reader key.der must be a regular, unshared file you own with mode 0600.";
const PUBLIC: &str = "Check the reader certificates and rotation.json in CELLS_READER_DIR.";
const CHANGED: &str = "Reader credentials changed. Restart with the intended reader credentials.";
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

fn now() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
        .filter(|&t| t > 0)
        .ok_or("Cannot verify the grant expiry. Check the system clock.")
}

fn fingerprint(cert: &[u8]) -> String {
    Sha256::digest(cert)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

// Remote reads the active client leaf from the calendar even when cert.der
// has not changed. Do not cross a client rotation during its slot wait or GET.
fn check_calendar(bytes: &[u8], cert: &[u8], at: u64) -> Result<(), &'static str> {
    type Schedule = BTreeMap<String, Vec<(u64, Vec<u8>)>>;
    let calendar: Schedule = serde_json::from_slice(bytes).map_err(|_| PUBLIC)?;
    let entries = calendar
        .get("cert")
        .filter(|v| !v.is_empty())
        .ok_or(PUBLIC)?;
    let current = entries
        .iter()
        .rposition(|(start, _)| *start <= at)
        .unwrap_or(0);
    if entries[current..]
        .iter()
        .any(|(start, der)| *start <= at.saturating_add(TIMEOUT + 2) && der.as_slice() != cert)
    {
        return Err("The active or upcoming reader certificate differs from cert.der.");
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    changed: (i64, i64),
    size: u64,
}

impl From<&Metadata> for Stamp {
    fn from(m: &Metadata) -> Self {
        Self {
            device: m.dev(),
            inode: m.ino(),
            changed: (m.ctime(), m.ctime_nsec()),
            size: m.len(),
        }
    }
}

struct Credentials {
    path: PathBuf,
    // Keep the original directory alive so a replacement cannot reuse its inode.
    _directory: File,
    stamps: [Stamp; 6],
    credential_id: String,
    trust: [[u8; 32]; 3],
}

impl Credentials {
    fn open(path: &Path) -> Result<Self, &'static str> {
        if !path.is_absolute() {
            return Err(DIRECTORY);
        }
        // The parent is trusted. Strip trailing slashes and /. so NOFOLLOW
        // checks the directory itself, then inspect its children relative to it.
        let path: PathBuf = path.components().collect();
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        let dir = File::from(
            open(path.as_path(), flags | OFlags::DIRECTORY, Mode::empty())
                .map_err(|_| DIRECTORY)?,
        );
        let meta = dir.metadata().map_err(|_| DIRECTORY)?;
        let uid = rustix::process::geteuid().as_raw();
        if meta.uid() != uid || meta.mode() & 0o7777 != 0o700 {
            return Err(DIRECTORY);
        }
        let regular = |name: &str, error: &'static str| {
            let file = File::from(openat(&dir, name, flags, Mode::empty()).map_err(|_| error)?);
            let m = file.metadata().map_err(|_| error)?;
            if !m.is_file() || !(1..=65536).contains(&m.len()) {
                return Err(error);
            }
            Ok((file, m))
        };
        let (_, key) = regular("key.der", KEY)?;
        if key.uid() != uid || key.mode() & 0o7777 != 0o600 || key.nlink() != 1 {
            return Err(KEY);
        }
        let public = |name: &str| -> Result<(Vec<u8>, Metadata), &'static str> {
            let (file, m) = regular(name, PUBLIC)?;
            let mut bytes = Vec::new();
            file.take(65537)
                .read_to_end(&mut bytes)
                .map_err(|_| PUBLIC)?;
            if bytes.len() as u64 != m.len() {
                return Err(PUBLIC);
            }
            Ok((bytes, m))
        };
        let (leaf, cert) = public("cert.der")?;
        let (root, ca) = public("ca.der")?;
        let (peer, server) = public("server.der")?;
        let (schedule, rotation) = public("rotation.json")?;
        check_calendar(&schedule, &leaf, now()?)?;
        Ok(Self {
            path,
            _directory: dir,
            stamps: [&meta, &key, &cert, &ca, &server, &rotation].map(Stamp::from),
            credential_id: fingerprint(&leaf),
            trust: [&root, &peer, &schedule].map(|bytes| Sha256::digest(bytes).into()),
        })
    }

    fn check(&self) -> Result<(), &'static str> {
        let current = Self::open(&self.path)?;
        if current.stamps != self.stamps
            || current.credential_id != self.credential_id
            || current.trust != self.trust
        {
            return Err(CHANGED);
        }
        Ok(())
    }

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
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt, symlink},
    };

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
        assert_eq!(fingerprint(b"abc"), ID);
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

    #[test]
    fn scheduled_client_leaf_must_stay_bound_to_cert_der() {
        let future = br#"{"cert":[[100,[2]]]}"#;
        assert!(check_calendar(future, &[1], 20).is_ok());
        assert!(check_calendar(future, &[1], 99).is_err());
        let schedule = br#"{"cert":[[10,[1]],[100,[2]],[200,[3]]]}"#;
        assert!(check_calendar(schedule, &[1], 20).is_ok());
        assert!(check_calendar(schedule, &[1], 99).is_err());
        assert!(check_calendar(schedule, &[1], 100).is_err());
        assert!(check_calendar(schedule, &[2], 100).is_ok());
        assert!(check_calendar(b"{}", &[1], 20).is_err());
        assert!(check_calendar(b"invalid", &[1], 20).is_err());
    }

    // Only synthetic bytes are needed to exercise local file checks.
    struct Scratch(PathBuf);

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn private_dir(path: &Path) {
        fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    }

    fn populate(dir: &Path) {
        private_dir(dir);
        fs::write(dir.join("key.der"), b"synthetic").unwrap();
        fs::set_permissions(dir.join("key.der"), fs::Permissions::from_mode(0o600)).unwrap();
        for name in ["cert.der", "ca.der", "server.der"] {
            fs::write(dir.join(name), b"abc").unwrap();
        }
        fs::write(dir.join("rotation.json"), br#"{"cert":[[1,[97,98,99]]]}"#).unwrap();
    }

    #[test]
    fn private_files_and_directory_identity_are_checked_throughout_the_session() {
        assert!(Credentials::open(Path::new("relative")).is_err());
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = env::temp_dir().join(format!("cells-reader-{}-{nonce}", std::process::id()));
        private_dir(&root);
        let scratch = Scratch(root);
        let dir = scratch.0.join("reader");
        let key = dir.join("key.der");
        populate(&dir);
        let original = Credentials::open(&dir).unwrap();
        assert_eq!(original.credential_id, ID);
        assert_eq!(original.check(), Ok(()));
        fs::rename(&dir, scratch.0.join("old")).unwrap();
        populate(&dir);
        assert_eq!(original.check(), Err(CHANGED));

        let current = Credentials::open(&dir).unwrap();
        fs::write(dir.join("server.der"), b"xyz").unwrap();
        assert_eq!(current.check(), Err(CHANGED));
        let current = Credentials::open(&dir).unwrap();
        fs::rename(&key, scratch.0.join("old-key")).unwrap();
        fs::write(&key, b"synthetic").unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(current.check(), Err(CHANGED));
        let current = Credentials::open(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(current.check(), Err(DIRECTORY));
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&key, fs::Permissions::from_mode(0o640)).unwrap();
        assert_eq!(current.check(), Err(KEY));
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let alias = scratch.0.join("alias");
        symlink(&dir, &alias).unwrap();
        assert!(Credentials::open(&alias.join(".")).is_err());
        let other = scratch.0.join("other");
        fs::hard_link(&key, &other).unwrap();
        assert_eq!(current.check(), Err(KEY));
        fs::remove_file(&key).unwrap();
        symlink(&other, &key).unwrap();
        assert_eq!(current.check(), Err(KEY));
        fs::remove_file(&key).unwrap();
        private_dir(&key);
        assert_eq!(current.check(), Err(KEY));
    }
}
