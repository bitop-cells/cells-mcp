use super::*;
use http_body_util::BodyExt;

fn tools(scope: Scope, runner: &str, enabled: bool) -> Tools {
    Tools {
        templates: enabled.then(|| Source {
            file: "/unused".into(),
            hash: "f".repeat(64),
            runner: "compute-one".into(),
        }),
        sandbox: Some(Session {
            runner: runner.into(),
            dir: "/unused".into(),
            scope,
        }),
        ..Default::default()
    }
}

#[test]
fn only_the_configured_multi_cell_runner_discovers_templates() {
    let bound = Scope::Cell {
        id: format!("c-{}", "0".repeat(32)),
        name: "sandbox-000000000000".into(),
        network: RunnerNetwork::None,
    };
    for t in [
        tools(Scope::Runner, "compute-one", false),
        tools(Scope::Runner, "compute-two", true),
        tools(Scope::Single, "compute-one", true),
        tools(bound, "compute-one", true),
    ] {
        assert!(
            t.router()
                .list_all()
                .iter()
                .all(|t| !t.name.contains("template"))
        );
    }
    let all = tools(Scope::Runner, "compute-one", true)
        .router()
        .list_all();
    assert_eq!(all.len(), COMPUTE_TOOL_COUNT + 3);
    for (name, fields, read) in [
        ("list_cell_templates", vec![], true),
        ("preview_cell_template", vec!["name", "sha256"], true),
        (
            "launch_cell_template",
            vec!["name", "sha256", "request_id"],
            false,
        ),
    ] {
        let tool = all.iter().find(|t| t.name == name).unwrap();
        let a = tool.annotations.as_ref().unwrap();
        assert_eq!(a.read_only_hint, Some(read));
        assert_eq!(a.idempotent_hint, Some(read));
        assert_eq!(tool.input_schema["additionalProperties"], false);
        let schema = &tool.input_schema;
        let required = schema
            .get("required")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice);
        assert_eq!(required.len(), fields.len());
        for field in fields {
            assert!(required.contains(&json!(field)));
        }
    }
}

#[test]
fn selection_cannot_add_an_override() {
    let choice = json!({"name":"small-dev","sha256":"a".repeat(64)});
    assert!(serde_json::from_value::<Choice>(choice.clone()).is_ok());
    assert!(serde_json::from_value::<LaunchChoice>(choice.clone()).is_err());
    for field in [
        "runner",
        "ttl",
        "memory_mib",
        "arch",
        "network",
        "image",
        "trust",
        "command",
        "path",
    ] {
        let mut v = choice.clone();
        v[field] = json!("override");
        assert!(serde_json::from_value::<Choice>(v.clone()).is_err());
        v["request_id"] = json!("1".repeat(32));
        assert!(serde_json::from_value::<LaunchChoice>(v).is_err());
    }
}

#[tokio::test]
async fn preview_and_launch_agree_including_for_network_enabled_runners() {
    for arch in ["arm64", "amd64"] {
        for image in ["ubuntu", "busybox"] {
            for (class, mem, disk) in [("nano", 512, 1), ("micro", 1024, 4)] {
                let t = Template {
                    name: "demo".into(),
                    class: class.into(),
                    image: image.into(),
                    arch: arch.into(),
                    ttl: 300,
                    network: "isolated".into(),
                    sha256: "d".repeat(64),
                };
                let (request, resources) = t.preview().unwrap();
                assert_eq!(request.method(), "POST");
                assert_eq!(request.uri(), "/v1/placements/preview");
                assert!(request.headers().get("idempotency-key").is_none());
                let body = request.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(
                    serde_json::from_slice::<Value>(&body).unwrap(),
                    json!({"class":class, "image":image, "arch":arch, "ttl":300})
                );
                assert_eq!(
                    resources,
                    Resources {
                        vcpu: 1,
                        memory_mib: mem,
                        disk_gib: disk
                    }
                );
                let request_id = "4".repeat(32);
                for policy in [
                    RunnerNetwork::Internet,
                    RunnerNetwork::Project,
                    RunnerNetwork::None,
                ] {
                    let (key, name, actual, limits) = t
                        .provision(request_id.clone())
                        .launch("compute-one", policy)
                        .unwrap();
                    assert_eq!(key, op_key("compute-one", "launch", &request_id));
                    let canonical = if image == "ubuntu" {
                        "ubuntu:24.04"
                    } else {
                        image
                    };
                    assert_eq!(
                        actual,
                        json!({"name":name,"class":class,"image":canonical,"ttl":300,
                        "network":"none","trust":"private","arch":arch,"start":true})
                    );
                    assert_eq!(limits, resources);
                }
            }
        }
    }
}

#[test]
fn assessment_must_be_consistent_and_have_no_private_fields() {
    for v in [
        json!({"decision":"fits","reasons":[]}),
        json!({"decision":"blocked","reasons":["quota_exceeded"]}),
        json!({"decision":"unknown","reasons":["inventory_unavailable"]}),
    ] {
        assert!(checked(v).is_ok());
    }
    for v in [
        json!(["fits", []]),
        json!({"decision":"fits","reasons":[],"host":"worker"}),
        json!({"decision":"fits","reasons":["quota_exceeded"]}),
        json!({"decision":"blocked","reasons":[]}),
        json!({"decision":"unknown","reasons":["inventory_unavailable","inventory_unavailable"]}),
        json!({"decision":"blocked","reasons":["insufficient_cpu","not_accepting"]}),
        json!({"decision":"blocked","reasons":["other"]}),
    ] {
        assert!(checked(v).is_err());
    }
}
