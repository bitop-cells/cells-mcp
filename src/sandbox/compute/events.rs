//! One feed per named compute runner. Checkpoints belong to the caller.
//! Both the startup probe and each page read recheck runner authority.
use super::*;
use cells_core::events::{self, Page};
use std::ffi::OsString;

const DISABLED: &str =
    "CELLS_EVENT_FEED_ID requires a named compute runner and a valid event feed ID.";
const INVALID: &str =
    "Expected an after cursor for the configured feed and an integer limit from 1 to 32.";
const UNAVAILABLE: &str = "Cannot verify the requested runner event page.";

pub(crate) struct Source {
    runner: String,
    feed: String,
}

impl Source {
    pub(crate) fn configured(runner: &str, multi: bool) -> Result<Option<Self>, String> {
        Self::parse(runner, multi, env::var_os("CELLS_EVENT_FEED_ID"))
    }

    fn parse(runner: &str, multi: bool, id: Option<OsString>) -> Result<Option<Self>, String> {
        let Some(id) = id else {
            return Ok(None);
        };
        let feed = id.into_string().map_err(|_| DISABLED)?;
        if !multi || !label(runner) || runner == "operator" || !events::key(&feed) {
            return Err(DISABLED.into());
        }
        Ok(Some(Self {
            runner: runner.into(),
            feed,
        }))
    }

    pub(crate) fn allowed(&self, session: &Session) -> bool {
        matches!(session.scope, Scope::Runner) && session.runner == self.runner
    }

    pub(crate) async fn current(&self, session: &Session, remote: &Remote) -> Result<Page, String> {
        Query::probe(self, session)?.get(remote).await
    }
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Input {
    /// Use the supplied feed ID followed by .0 initially, then the previous page's exact cursor.
    #[schemars(regex(pattern = "^[a-f0-9]{32}[.](0|[1-9][0-9]{0,15})$"))]
    after: String,
    /// Maximum number of events to return.
    #[schemars(range(min = 1, max = 32))]
    limit: usize,
}

// Require a map, preserving duplicate-field checks without echoing untrusted input.
#[derive(schemars::JsonSchema)]
#[schemars(transparent)]
struct Args(Input);

impl<'de> Deserialize<'de> for Args {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Named;

        impl<'de> serde::de::Visitor<'de> for Named {
            type Value = Input;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("named fields")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<Input, A::Error> {
                Input::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }

        d.deserialize_map(Named)
            .map(Self)
            .map_err(|_| serde::de::Error::custom(INVALID))
    }
}

// Bind the request and response to the same configured feed and checked position.
struct Query<'a> {
    session: &'a Session,
    feed: &'a str,
    after: u64,
    limit: usize,
}

impl<'a> Query<'a> {
    fn probe(source: &'a Source, session: &'a Session) -> Result<Self, String> {
        Self::new(
            source,
            session,
            Input {
                after: format!("{}.0", source.feed),
                limit: 1,
            },
        )
    }

    fn from_tools(tools: &'a Tools, input: Input) -> Result<Self, String> {
        let source = tools.events.as_ref().ok_or(DISABLED)?;
        let session = tools.sandbox.as_ref().ok_or(DISABLED)?;
        Self::new(source, session, input)
    }

    fn new(source: &'a Source, session: &'a Session, input: Input) -> Result<Self, String> {
        if !source.allowed(session) {
            return Err(DISABLED.into());
        }
        let after = events::position(&input.after, &source.feed).ok_or(INVALID)?;
        if !(1..=events::LIMIT).contains(&input.limit) {
            return Err(INVALID.into());
        }
        Ok(Self {
            session,
            feed: &source.feed,
            after,
            limit: input.limit,
        })
    }

    fn request(&self) -> Result<Request<Full<Bytes>>, String> {
        Request::get(format!(
            "/v1/compute/events/{}.{}/{}",
            self.feed, self.after, self.limit
        ))
        .header("host", NAME)
        .body(Full::new(Bytes::new()))
        .map_err(|_| INVALID.into())
    }

    async fn get(self, remote: &Remote) -> Result<Page, String> {
        let req = self.request()?;
        self.session.authorize(remote).await?;
        let bytes = remote
            .get_exact(req, 15, events::BYTES)
            .await
            .map_err(|_| UNAVAILABLE)?;
        Page::parse(&bytes, self.feed, self.after, self.limit).ok_or_else(|| UNAVAILABLE.into())
    }
}

#[tool_router(router = event_tools, vis = "pub(crate)")]
impl Cells {
    #[tool(
        description = "Read one page of this runner's events after a checkpoint. Start with the supplied feed ID followed by .0. Save the returned cursor after processing the page and use it as after for the next read. An empty page keeps the checkpoint unchanged. If more is true, another page is available.",
        annotations(
            read_only_hint = true,
            destructive_hint = false,
            idempotent_hint = true,
            open_world_hint = false
        )
    )]
    async fn read_runner_events(
        &self,
        Parameters(args): Parameters<Args>,
    ) -> Result<Json<Page>, String> {
        Query::from_tools(&self.tools, args.0)?
            .get(&self.controller)
            .await
            .map(Json)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::body::Body;
    use std::os::unix::ffi::OsStringExt;

    const FEED: &str = "0123456789abcdef0123456789abcdef";
    const OTHER: &str = "fedcba9876543210fedcba9876543210";
    const TOOL: &str = "read_runner_events";

    fn session(scope: Scope) -> Session {
        Session {
            dir: "/unused".into(),
            runner: "builder".into(),
            scope,
        }
    }

    fn configured() -> Tools {
        Tools {
            sandbox: Some(session(Scope::Runner)),
            events: Source::parse("builder", true, Some(FEED.into())).unwrap(),
            ..Default::default()
        }
    }

    fn query(tools: &Tools, value: Value) -> Result<Query<'_>, String> {
        let Args(input) = serde_json::from_value(value).map_err(|e| e.to_string())?;
        Query::from_tools(tools, input)
    }

    #[test]
    fn absent_disables_and_invalid_configuration_fails_closed() {
        for multi in [false, true] {
            assert!(Source::parse("builder", multi, None).unwrap().is_none());
        }
        for (runner, multi) in [
            ("builder", false),
            ("operator", true),
            ("", true),
            ("a/b", true),
        ] {
            assert!(Source::parse(runner, multi, Some(FEED.into())).is_err());
        }
        for feed in [
            OsString::new(),
            OsString::from(&FEED[..31]),
            FEED.to_uppercase().into(),
            format!("{FEED} ").into(),
            format!("{FEED}.0").into(),
            OsString::from_vec(vec![0xff]),
        ] {
            assert!(Source::parse("builder", true, Some(feed)).is_err());
        }
    }

    #[test]
    fn discovery_and_dispatch_both_require_the_configured_runner() {
        let cell = Scope::Cell {
            id: format!("c-{OTHER}"),
            name: "sandbox-0123456789ab".into(),
            network: RunnerNetwork::None,
        };
        let mut other = session(Scope::Runner);
        other.runner = "another".into();
        for tools in [
            Tools {
                events: None,
                ..configured()
            },
            Tools {
                sandbox: None,
                ..configured()
            },
            Tools {
                sandbox: Some(other),
                ..configured()
            },
            Tools {
                sandbox: Some(session(Scope::Single)),
                ..configured()
            },
            Tools {
                sandbox: Some(session(cell)),
                ..configured()
            },
        ] {
            assert!(tools.router().list_all().iter().all(|t| t.name != TOOL));
            let result = query(&tools, json!({"after": format!("{FEED}.0"), "limit": 1}));
            assert_eq!(result.err().as_deref(), Some(DISABLED));
            if let (Some(source), Some(session)) = (&tools.events, &tools.sandbox) {
                assert!(Query::probe(source, session).is_err());
            }
        }
    }

    #[test]
    fn advertises_one_read_only_tool_with_two_required_fields() {
        let routes = configured().router().list_all();
        let tool = routes.iter().find(|t| t.name == TOOL).unwrap();
        assert_eq!(Cells::event_tools().list_all().len(), 1);
        let hints = tool.annotations.as_ref().unwrap();
        assert_eq!(hints.read_only_hint, Some(true));
        assert_eq!(hints.idempotent_hint, Some(true));
        assert_eq!(hints.destructive_hint, Some(false));
        assert_eq!(hints.open_world_hint, Some(false));

        let schema = json!(tool.input_schema);
        assert_eq!(schema["additionalProperties"], false);
        let properties = &schema["properties"];
        assert_eq!(properties.as_object().unwrap().len(), 2);
        let required = schema["required"].as_array().unwrap();
        for field in ["after", "limit"] {
            assert!(required.contains(&json!(field)));
            assert!(properties[field].get("default").is_none());
        }
        assert_eq!(properties["after"]["type"], "string");
        let limit = &properties["limit"];
        assert_eq!(limit["type"], "integer");
        assert_eq!(limit["minimum"].as_f64(), Some(1.0));
        assert_eq!(limit["maximum"].as_f64(), Some(events::LIMIT as f64));
        let output = json!(tool.output_schema);
        let fields = output["properties"].as_object().unwrap();
        assert_eq!(fields.len(), 3);
        for field in ["cursor", "events", "more"] {
            assert!(fields.contains_key(field));
        }
    }

    #[test]
    fn probe_and_reads_use_only_the_private_get_route() {
        let tools = configured();
        let source = tools.events.as_ref().unwrap();
        let probe = Query::probe(source, tools.sandbox.as_ref().unwrap()).unwrap();
        let page = query(
            &tools,
            json!({"after": format!("{FEED}.42"), "limit": events::LIMIT}),
        )
        .unwrap();
        for (query, suffix) in [(probe, ".0/1"), (page, ".42/32")] {
            let req = query.request().unwrap();
            assert_eq!(req.method(), "GET");
            assert_eq!(
                req.uri().to_string(),
                format!("/v1/compute/events/{FEED}{suffix}")
            );
            assert_eq!(req.headers().len(), 1);
            assert_eq!(req.headers()["host"], NAME);
            assert_eq!(req.body().size_hint().exact(), Some(0));
        }
    }

    #[test]
    fn only_named_arguments_without_defaults_or_overrides_are_accepted() {
        let tools = configured();
        let cursor = format!("{FEED}.0");
        let args = json!({"after": cursor, "limit": 1});
        assert!(query(&tools, args.clone()).is_ok());
        for bad in [
            json!(null),
            json!([cursor, 1]),
            json!({}),
            json!({"after": cursor}),
            json!({"limit": 1}),
            json!({"after": 0, "limit": 1}),
            json!({"after": null, "limit": 1}),
        ] {
            assert_eq!(query(&tools, bad).err().as_deref(), Some(INVALID));
        }
        for field in [
            "feed", "feed_id", "runner", "cell_id", "host", "url", "cursor",
        ] {
            let mut bad = args.clone();
            bad[field] = json!(OTHER);
            assert_eq!(query(&tools, bad).err().as_deref(), Some(INVALID));
        }
        let duplicate = format!(r#"{{"after":"{cursor}","limit":1,"limit":2}}"#);
        assert!(serde_json::from_str::<Args>(&duplicate).is_err());
    }

    #[test]
    fn cursor_and_limit_are_checked_before_any_controller_read() {
        let tools = configured();
        for after in [
            String::new(),
            "0".into(),
            FEED.into(),
            format!("{OTHER}.0"),
            format!("{}.1", FEED.to_uppercase()),
            format!("{FEED}."),
            format!("{FEED}.01"),
            format!("{FEED}.+1"),
            format!("{FEED}.-1"),
            format!("{FEED}.1.0"),
            format!("{FEED}.1 "),
            format!("{FEED}.18446744073709551616"),
            format!("{FEED}.1/2"),
            format!("{FEED}.1?limit=2"),
        ] {
            let result = query(&tools, json!({"after": after, "limit": 1}));
            assert_eq!(result.err().as_deref(), Some(INVALID), "{after}");
        }
        for limit in [
            json!(0),
            json!(events::LIMIT + 1),
            json!(-1),
            json!(1.0),
            json!("1"),
            json!(true),
            json!(null),
        ] {
            let result = query(
                &tools,
                json!({"after": format!("{FEED}.0"), "limit": limit}),
            );
            assert_eq!(result.err().as_deref(), Some(INVALID), "{limit}");
        }
    }
}
