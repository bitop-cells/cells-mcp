use crate::sandbox::compute::pinned::Object;
use cells_core::compute::label;
use serde::Deserialize;

const MIB: u64 = 1 << 20;
const MAX_TIME: u64 = (1 << 53) - 1;

#[derive(Clone, PartialEq, Eq, Debug)]
pub(super) struct Policy {
    pin: String,
    pub(super) dependencies: Vec<Entry>,
    pub(super) issued_at: u64,
    pub(super) expires_at: u64,
}

#[derive(Clone, PartialEq, Eq, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Entry {
    pub(super) name: String,
    pub(super) sha256: String,
    pub(super) size: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    version: u8,
    runner: String,
    ca_sha256: String,
    identity_sha256: String,
    scope: String,
    issued_at: u64,
    expires_at: u64,
    dependencies: Vec<Object<Entry>>,
}

fn lower_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn parse(
    bytes: &[u8],
    pin: &str,
    runner: &str,
    ca: &str,
    identity: &str,
) -> Result<Policy, String> {
    if !(1..=16 * 1024).contains(&bytes.len()) {
        return Err("invalid cache policy length".into());
    }
    let hash = crate::project::hash(bytes);
    if hash != pin {
        return Err("cache policy pin mismatch".into());
    }
    let Object(doc): Object<Document> =
        serde_json::from_slice(bytes).map_err(|_| "invalid cache policy JSON")?;
    if doc.version != 1 || !lower_hex(&doc.scope, 32) {
        return Err("invalid cache policy version or scope".into());
    }
    if !label(runner)
        || runner == "operator"
        || doc.runner != runner
        || !lower_hex(ca, 64)
        || doc.ca_sha256 != ca
        || !lower_hex(identity, 64)
        || doc.identity_sha256 != identity
    {
        return Err("invalid cache policy identity".into());
    }
    if doc.issued_at == 0
        || doc.issued_at >= doc.expires_at
        || doc.expires_at > MAX_TIME
        || doc.expires_at - doc.issued_at > 86_400
    {
        return Err("invalid cache policy lifetime".into());
    }
    let dependencies: Vec<_> = doc.dependencies.into_iter().map(|Object(e)| e).collect();
    if !(1..=8).contains(&dependencies.len())
        || dependencies
            .iter()
            .any(|e| !label(&e.name) || !lower_hex(&e.sha256, 64) || !(1..=MIB).contains(&e.size))
        || dependencies.windows(2).any(|w| w[0].name >= w[1].name)
        || dependencies.iter().map(|e| e.size).sum::<u64>() > 4 * MIB
    {
        return Err("invalid cache policy dependencies".into());
    }
    Ok(Policy {
        pin: hash,
        dependencies,
        issued_at: doc.issued_at,
        expires_at: doc.expires_at,
    })
}

impl Policy {
    pub(super) fn active(&self, now: u64) -> bool {
        self.issued_at <= now && now < self.expires_at
    }

    pub(super) fn key(&self, entry: &Entry) -> String {
        let data = format!(
            "cells.compute.cache.key.v1\0{}\0{}\0{}\0{}",
            self.pin, entry.name, entry.sha256, entry.size
        );
        crate::project::hash(data.as_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn document() -> Value {
        json!({
            "version": 1, "runner": "worker", "ca_sha256": "a".repeat(64),
            "identity_sha256": "b".repeat(64), "scope": "c".repeat(32),
            "issued_at": 10, "expires_at": 86_410,
            "dependencies": [{"name": "lib", "sha256": "d".repeat(64), "size": 1}]
        })
    }

    fn read(s: &str) -> Result<Policy, String> {
        let pin = crate::project::hash(s.as_bytes());
        parse(
            s.as_bytes(),
            &pin,
            "worker",
            &"a".repeat(64),
            &"b".repeat(64),
        )
    }

    // Exercise validation even when all three expected values match.
    fn matching(d: &Value) -> Result<Policy, String> {
        let bytes = serde_json::to_vec(d).unwrap();
        parse(
            &bytes,
            &crate::project::hash(&bytes),
            d["runner"].as_str().unwrap(),
            d["ca_sha256"].as_str().unwrap(),
            d["identity_sha256"].as_str().unwrap(),
        )
    }

    #[test]
    fn pin_length_and_activity_boundaries() {
        let mut s = document().to_string();
        let p = read(&s).unwrap();
        assert!(!p.active(9) && p.active(10) && p.active(86_409) && !p.active(86_410));
        s.push_str(&" ".repeat(16 * 1024 - s.len()));
        assert!(
            parse(
                s.as_bytes(),
                &p.pin,
                "worker",
                &"a".repeat(64),
                &"b".repeat(64)
            )
            .is_err()
        );
        assert!(read(&s).is_ok());
        s.push(' ');
        assert!(read(&s).is_err());
    }

    #[test]
    fn requires_exact_objects_at_both_levels() {
        let mut d = document();
        let s = d.to_string();
        for (field, extra) in [
            ("version", r#""version":1"#),
            ("version", r#""extra":1"#),
            ("size", r#""size":1"#),
            ("size", r#""extra":1"#),
        ] {
            let key = format!(r#""{field}":"#);
            assert!(read(&s.replace(&key, &format!("{extra},{key}"))).is_err());
        }
        let tuple = json!([
            1,
            "worker",
            d["ca_sha256"],
            d["identity_sha256"],
            d["scope"],
            10,
            86_410,
            d["dependencies"]
        ]);
        assert!(read(&tuple.to_string()).is_err());
        d["dependencies"][0] = json!(["lib", "d".repeat(64), 1]);
        assert!(read(&d.to_string()).is_err());
    }

    #[test]
    fn checks_bindings_scope_and_safe_times() {
        for (field, value) in [
            ("runner", json!("operator")),
            ("runner", json!("bad/name")),
            ("ca_sha256", json!("A".repeat(64))),
            ("identity_sha256", json!("b".repeat(63))),
        ] {
            let mut d = document();
            d[field] = value;
            assert!(matching(&d).is_err(), "{field}");
        }
        for (field, value) in [
            ("version", json!(2)),
            ("runner", json!("other")),
            ("ca_sha256", json!("0".repeat(64))),
            ("identity_sha256", json!("0".repeat(64))),
            ("scope", json!("F".repeat(32))),
            ("scope", json!("c".repeat(31))),
            ("issued_at", json!(86_410)),
            ("issued_at", json!(10.0)),
            ("expires_at", json!(9)),
            ("expires_at", json!(86_411)),
        ] {
            let mut d = document();
            d[field] = value;
            assert!(read(&d.to_string()).is_err(), "{field}");
        }
        let mut d = document();
        d["issued_at"] = json!(0);
        d["expires_at"] = json!(1);
        assert!(read(&d.to_string()).is_err());
        d["issued_at"] = json!(MAX_TIME - 1);
        d["expires_at"] = json!(MAX_TIME);
        assert!(read(&d.to_string()).is_ok());
        d["expires_at"] = json!(MAX_TIME + 1);
        assert!(read(&d.to_string()).is_err());
    }

    #[test]
    fn dependency_limits_and_order() {
        let mut d = document();
        let entry = d["dependencies"][0].clone();
        d["dependencies"] = json!([]);
        assert!(read(&d.to_string()).is_err());
        for name in ["aa", "bb", "cc", "dd", "ee", "ff", "gg", "hh"] {
            let mut e = entry.clone();
            e["name"] = json!(name);
            e["size"] = json!(MIB / 2);
            d["dependencies"].as_array_mut().unwrap().push(e);
        }
        assert!(read(&d.to_string()).is_ok());
        for (field, value) in [
            ("name", json!("bb")),
            ("name", json!("zz")),
            ("name", json!("bad/name")),
            ("sha256", json!("A".repeat(64))),
            ("size", json!(0)),
            ("size", json!(MIB / 2 + 1)),
        ] {
            let mut bad = d.clone();
            bad["dependencies"][0][field] = value;
            assert!(read(&bad.to_string()).is_err(), "{field}");
        }
        d["dependencies"][0]["size"] = json!(1);
        d["dependencies"].as_array_mut().unwrap().push(entry);
        assert!(read(&d.to_string()).is_err());
        d = document();
        d["dependencies"][0]["size"] = json!(MIB);
        assert!(read(&d.to_string()).is_ok());
        d["dependencies"][0]["size"] = json!(MIB + 1);
        assert!(read(&d.to_string()).is_err());
    }

    #[test]
    fn keys_separate_tenants_and_policy_generations() {
        let p = matching(&document()).unwrap();
        let e = &p.dependencies[0];
        let key = p.key(e);
        assert!(lower_hex(&key, 64));
        assert_eq!(key, matching(&document()).unwrap().key(e));
        for (field, value) in [
            ("runner", json!("other")),
            ("ca_sha256", json!("e".repeat(64))),
            ("identity_sha256", json!("f".repeat(64))),
            ("scope", json!("0".repeat(32))),
            ("issued_at", json!(11)),
        ] {
            let mut d = document();
            d[field] = value;
            assert_ne!(key, matching(&d).unwrap().key(e), "{field}");
        }
        let mut other = e.clone();
        other.name.push('x');
        assert_ne!(key, p.key(&other));
        other = e.clone();
        other.sha256 = "0".repeat(64);
        assert_ne!(key, p.key(&other));
        other = e.clone();
        other.size += 1;
        assert_ne!(key, p.key(&other));
    }
}
