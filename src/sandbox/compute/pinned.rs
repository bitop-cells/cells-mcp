//! Only local configuration and public certificates use this reader.
use rustix::fs::{Mode, OFlags, open};
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};
use std::{fmt, fs::File, io::Read, marker::PhantomData, os::unix::fs::MetadataExt, path::Path};

const FILE_ERROR: &str = "Cannot read a trusted launcher input";

// Derived structs accept positional arrays. Forward only maps, directly to
// the derived decoder so duplicate keys aren't lost in a JSON Value.
pub(super) struct Object<T>(pub(super) T);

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

pub(super) fn read_file(path: &Path, limit: u64) -> Result<Vec<u8>, &'static str> {
    if !path.is_absolute() {
        return Err(FILE_ERROR);
    }
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    let file = File::from(open(path, flags, Mode::empty()).map_err(|_| FILE_ERROR)?);
    let meta = file.metadata().map_err(|_| FILE_ERROR)?;
    if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o022 != 0 || meta.len() > limit {
        return Err(FILE_ERROR);
    }
    // Bound the read even if the file grows after the descriptor check.
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| FILE_ERROR)?;
    if bytes.len() as u64 > limit {
        return Err(FILE_ERROR);
    }
    Ok(bytes)
}
