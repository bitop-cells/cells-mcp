//! Load a runner's pinned, local template catalog.
use crate::project::hash as sha256;
use cells_core::compute::label;
use rustix::fs::{Mode, OFlags, open};
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};
use std::{fmt, fs::File, io::Read, marker::PhantomData, os::unix::fs::MetadataExt, path::Path};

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

// Derived structs accept positional arrays. Forward only maps, directly to
// the derived decoder so duplicate keys aren't lost in a JSON Value.
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for ObjectVisitor<T> {
            type Value = Object<T>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        d.deserialize_map(ObjectVisitor(PhantomData))
    }
}

fn read_catalog(path: &Path) -> Result<Vec<u8>, &'static str> {
    if !path.is_absolute() {
        return Err(FILE_ERROR);
    }
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = File::from(open(path, flags, Mode::empty()).map_err(|_| FILE_ERROR)?);
    let meta = file.metadata().map_err(|_| FILE_ERROR)?;
    if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o022 != 0 || meta.len() > MAX_BYTES {
        return Err(FILE_ERROR);
    }
    // Bound the read even if the file grows after the descriptor check.
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| FILE_ERROR)?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err(FILE_ERROR);
    }
    Ok(bytes)
}

pub(super) fn load(
    path: &Path,
    expected_sha256: &str,
    runner: &str,
) -> Result<Vec<Template>, String> {
    let bytes = read_catalog(path)?;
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
