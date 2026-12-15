//! Load a runner's pinned, local template catalog.
use crate::project::hash as sha256;
use crate::sandbox::compute::pinned::{Object, read_file};
use cells_core::compute::label;
use serde::Deserialize;
use std::path::Path;

const MAX_BYTES: u64 = 16 * 1024;
const FILE_ERROR: &str = "Cannot read a trusted template catalog";
const DIGEST_ERROR: &str = "Template catalog SHA-256 mismatch";
const INVALID: &str = "Invalid template catalog for this runner";

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, schemars::JsonSchema)]
pub(super) struct Template {
    pub(super) name: String,
    pub(super) class: String,
    pub(super) image: String,
    pub(super) arch: String,
    pub(super) ttl: u32,
    pub(super) network: String,
    pub(super) sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Catalog {
    version: u8,
    runner: String,
    templates: Vec<Object<Entry>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    name: String,
    class: String,
    image: String,
    arch: String,
    ttl: u32,
    network: String,
}

pub(super) fn load(
    path: &Path,
    expected_sha256: &str,
    runner: &str,
) -> Result<Vec<Template>, String> {
    let bytes = read_file(path, MAX_BYTES).map_err(|_| FILE_ERROR)?;
    let digest = sha256(&bytes);
    if digest != expected_sha256 {
        return Err(DIGEST_ERROR.into());
    }
    let Object(catalog): Object<Catalog> = serde_json::from_slice(&bytes).map_err(|_| INVALID)?;
    if catalog.version != 1
        || !label(runner)
        || runner == "operator"
        || catalog.runner != runner
        || !(1..=16).contains(&catalog.templates.len())
    {
        return Err(INVALID.into());
    }
    let mut rows = Vec::<Template>::with_capacity(catalog.templates.len());
    for Object(entry) in catalog.templates {
        if !label(&entry.name)
            || rows.last().is_some_and(|prev| prev.name >= entry.name)
            || !matches!(entry.class.as_str(), "nano" | "micro")
            || !matches!(entry.image.as_str(), "ubuntu" | "busybox")
            || !matches!(entry.arch.as_str(), "amd64" | "arm64")
            || !(15..=3600).contains(&entry.ttl)
            || entry.network != "isolated"
        {
            return Err(INVALID.into());
        }
        rows.push(Template {
            name: entry.name,
            class: entry.class,
            image: entry.image,
            arch: entry.arch,
            ttl: entry.ttl,
            network: entry.network,
            sha256: digest.clone(),
        });
    }
    Ok(rows)
}

#[cfg(test)]
mod tests;
