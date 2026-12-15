//! A reviewed catalog is a set of immutable launch settings. It neither
//! grants a permission nor contains host paths, guest instructions or secrets.
mod catalog;

use super::*;
use catalog::Template;
use cells_core::preview::Decision;

const DISABLED: &str = "Templates require a dedicated compute runner and a pinned catalog";
const CHANGED: &str = "Unknown or changed template. List and review the approved templates again.";
const INVALID: &str = "Invalid template placement assessment";

pub(crate) struct Source {
    file: PathBuf,
    hash: String,
    runner: String,
}

impl Source {
    pub(crate) fn configured(runner: &str, multi: bool) -> Result<Option<Self>, String> {
        Self::open(
            runner,
            multi,
            env::var_os("CELLS_TEMPLATES_FILE").map(PathBuf::from),
            env::var_os("CELLS_TEMPLATES_SHA256")
                .map(|v| v.into_string().map_err(|_| DISABLED))
                .transpose()?,
        )
    }

    fn open(
        runner: &str,
        multi: bool,
        path: Option<PathBuf>,
        pin: Option<String>,
    ) -> Result<Option<Self>, String> {
        match (path, pin) {
            (None, None) => Ok(None),
            (Some(file), Some(hash)) if multi => {
                let source = Self {
                    file,
                    hash,
                    runner: runner.into(),
                };
                source.entries()?;
                Ok(Some(source))
            }
            _ => Err(DISABLED.into()),
        }
    }

    pub(crate) fn allowed(&self, session: &Session) -> bool {
        matches!(session.scope, Scope::Runner) && session.runner == self.runner
    }

    fn entries(&self) -> Result<Vec<Template>, String> {
        catalog::load(&self.file, &self.hash, &self.runner)
    }

    fn select(&self, name: &str, sha256: &str) -> Result<Template, String> {
        if !label(name) || sha256 != self.hash {
            return Err(CHANGED.into());
        }
        self.entries()?
            .into_iter()
            .find(|t| t.name == name)
            .ok_or_else(|| CHANGED.into())
    }

    fn recheck(&self, reviewed: &Template) -> Result<(), String> {
        if self.select(&reviewed.name, &reviewed.sha256)? != *reviewed {
            return Err(CHANGED.into());
        }
        Ok(())
    }
}

#[derive(Serialize, schemars::JsonSchema)]
struct Listing {
    templates: Vec<Template>,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct Choice {
    /// Approved name from list_cell_templates.
    #[schemars(length(min = 1, max = 32))]
    name: String,
    /// Exact catalog revision from list_cell_templates.
    #[schemars(length(equal = 64))]
    sha256: String,
}

#[derive(Deserialize, schemars::JsonSchema)]
#[serde(deny_unknown_fields)]
struct LaunchChoice {
    #[schemars(length(min = 1, max = 32))]
    name: String,
    /// Exact catalog SHA-256 that you reviewed.
    #[schemars(length(equal = 64))]
    sha256: String,
    /// Fresh random lowercase hex ID. Keep it to recover the Cell after a lost reply.
    #[schemars(length(equal = 32))]
    request_id: String,
}

#[derive(Serialize, schemars::JsonSchema)]
struct Review {
    template: Template,
    resources: Resources,
    placement: Assessment,
}

impl Template {
    fn provision(&self, request_id: String) -> Provision {
        Provision {
            request_id,
            class: Some(self.class.clone()),
            image: Some(self.image.clone()),
            ttl: self.ttl,
            arch: Some(self.arch.clone()),
            network: Some(Network::Isolated),
            vcpu: None,
            memory_mib: None,
            disk_gib: None,
            name: None,
            #[cfg(feature = "containers")]
            isolation: None,
        }
    }

    fn preview(&self) -> Result<(Request<Full<Bytes>>, Resources), String> {
        let mut spec = json!({"class":self.class,"image":self.image,"ttl":self.ttl});
        let request: Preview = serde_json::from_value(spec.clone()).map_err(|_| CHANGED)?;
        let capacity = request.launch()?.resources;
        let resources = Resources {
            vcpu: capacity.vcpu,
            memory_mib: capacity.memory_mib,
            disk_gib: capacity.scratch_gib,
        };
        resources.validate()?;
        spec["arch"] = json!(self.arch);
        let request = Request::post("/v1/placements/preview")
            .header("host", NAME)
            .header("content-type", "application/json")
            .body(Full::new(Bytes::from(spec.to_string())))
            .map_err(|_| INVALID)?;
        Ok((request, resources))
    }
}

fn checked(value: Value) -> Result<Assessment, String> {
    if !value["decision"].is_string()
        || !value["reasons"]
            .as_array()
            .is_some_and(|r| r.iter().all(Value::is_string))
    {
        return Err(INVALID.into());
    }
    let assessment: Assessment = serde_json::from_value(value).map_err(|_| INVALID)?;
    if (assessment.decision == Decision::Fits) != assessment.reasons.is_empty()
        || (assessment.decision == Decision::Fits && assessment.policy_reason.is_some())
        || !assessment.reasons.windows(2).all(|w| w[0] < w[1])
    {
        return Err(INVALID.into());
    }
    Ok(assessment)
}

impl Cells {
    async fn catalog(&self) -> Result<&Source, String> {
        let session = self.sandbox()?;
        let source = self
            .tools
            .templates
            .as_ref()
            .filter(|s| s.allowed(session))
            .ok_or(DISABLED)?;
        session.inventory(&self.controller).await?;
        Ok(source)
    }

    async fn review_template(&self, name: &str, pin: &str) -> Result<(&Source, Review), String> {
        let source = self.catalog().await?;
        let template = source.select(name, pin)?;
        let (request, resources) = template.preview()?;
        let placement = checked(self.assess_placement(request).await?)?;
        source.recheck(&template)?;
        Ok((
            source,
            Review {
                template,
                resources,
                placement,
            },
        ))
    }
}

#[tool_router(router = template_tools, vis="pub(crate)")]
impl Cells {
    #[tool(
        description = "List the isolated launch configurations pinned by your runner. Each name and sha256 pair selects one exact configuration. No Cell or quota is reserved.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn list_cell_templates(
        &self,
        Parameters(_): Parameters<Empty>,
    ) -> Result<Json<Listing>, String> {
        Ok(Json(Listing {
            templates: self.catalog().await?.entries()?,
        }))
    }

    #[tool(
        description = "Review an isolated Cell template's image, architecture, resource limits and lease. Placement is advisory. A fit reserves nothing.",
        annotations(read_only_hint = true, idempotent_hint = true, open_world_hint = false)
    )]
    async fn preview_cell_template(
        &self,
        Parameters(input): Parameters<Choice>,
    ) -> Result<Json<Review>, String> {
        let (_, review) = self.review_template(&input.name, &input.sha256).await?;
        Ok(Json(review))
    }

    #[tool(
        description = "Launch one new isolated Cell from the named catalog revision. Supply the reviewed sha256 and a fresh request_id. Quota and placement are checked again. On a lost reply call list_cells with that request_id and check sandbox_status. Never replay an uncertain launch.",
        annotations(
            read_only_hint = false,
            destructive_hint = false,
            idempotent_hint = false,
            open_world_hint = false
        )
    )]
    async fn launch_cell_template(
        &self,
        Parameters(input): Parameters<LaunchChoice>,
    ) -> Result<Json<Cell>, String> {
        if !key_valid(&input.request_id) {
            return Err("Use a fresh 32-character lowercase hex request_id".into());
        }
        let (source, review) = self.review_template(&input.name, &input.sha256).await?;
        let spec = review.template.provision(input.request_id);
        self.submit_launch(spec, || {
            // First let submit_launch report the original assignment, even if
            // it filled the last slot and the new placement check is blocked.
            if review.placement.decision != Decision::Fits {
                return Err(
                    "This template does not currently fit. Check preview_cell_template.".into(),
                );
            }
            source.recheck(&review.template)?;
            Ok(Some(json!({"name":input.name,"sha256":input.sha256})))
        })
        .await
    }
}

#[cfg(test)]
mod tests;
