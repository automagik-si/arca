//! Wire types for arca.import/v1. The plan contains declarative references only.
pub mod discovery;
pub mod rpc;
pub mod staging;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read},
};

pub const PROTOCOL: &str = "arca.import/v1";
pub const METHODS: [&str; 5] = ["inspect", "plan", "extract", "verify", "rollback"];
pub const FRAME: usize = 2 << 20;
pub const CHUNK: usize = 1 << 20;
pub const MAX_BYTES: u64 = 512 << 30;

pub fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
pub fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
pub fn hash_reader(mut reader: impl Read) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut buf = vec![0; 128 << 10];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(hex::encode(hash.finalize()));
        }
        hash.update(&buf[..n]);
    }
}
pub fn digest_ok(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
pub fn id_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 40
        && s.as_bytes()[0].is_ascii_lowercase()
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    pub source_fingerprint: String,
    pub os: String,
    pub arch: String,
    pub vcpu: u32,
    pub mem_mib: u64,
    pub disks: Vec<Artifact>,
    pub mounts: Vec<String>,
    pub units: Vec<String>,
    pub services: Vec<String>,
    pub capabilities: Vec<String>,
    pub dependencies: Vec<Dependency>,
    pub warnings: Vec<Warning>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Ext4,
    Oci,
    PgDump,
    Volume,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub id: String,
    pub kind: Kind,
    pub expected_bytes: u64,
    pub expected_sha256: Option<String>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Resource {
    Vm {
        name: String,
        vcpu: u32,
        mem_mib: u64,
        disk_artifact: String,
    },
    Service {
        name: String,
        artifact: String,
    },
    Postgres {
        name: String,
        artifact: String,
    },
    Route {
        name: String,
        service: String,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub resource: String,
    pub requires: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    pub id: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub code: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Warning {
    pub code: String,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportPlan {
    pub source_fingerprint: String,
    pub artifacts: Vec<Artifact>,
    pub resources: Vec<Resource>,
    pub dependencies: Vec<Dependency>,
    pub secret_refs: Vec<SecretRef>,
    pub checks: Vec<Check>,
    pub warnings: Vec<Warning>,
}
impl ImportPlan {
    pub fn canonical(&self) -> io::Result<Vec<u8>> {
        // Object keys are sorted explicitly even when another workspace member enables preserve_order.
        let mut value = serde_json::to_value(self)?;
        value.sort_all_objects();
        Ok(serde_json::to_vec(&value)?)
    }
    pub fn digest(&self) -> io::Result<String> {
        Ok(sha(&self.canonical()?))
    }
    /// Validate the portable graph before deciding whether this host can execute it.
    pub fn validate(&self) -> io::Result<()> {
        if !digest_ok(&self.source_fingerprint) || self.resources.is_empty() {
            return Err(invalid("missing source fingerprint or resources"));
        }
        let mut graph = BTreeMap::<&str, BTreeSet<&str>>::new();
        let mut artifacts = BTreeMap::new();
        for a in &self.artifacts {
            if !id_ok(&a.id)
                || !(1..=MAX_BYTES).contains(&a.expected_bytes)
                || a.expected_sha256.as_ref().is_some_and(|h| !digest_ok(h))
                || artifacts.insert(a.id.as_str(), a.kind).is_some()
            {
                return Err(invalid("invalid or duplicate artifact"));
            }
            graph.insert(&a.id, BTreeSet::new());
        }
        let services: BTreeSet<_> = self
            .resources
            .iter()
            .filter_map(|r| match r {
                Resource::Service { name, .. } => Some(name.as_str()),
                _ => None,
            })
            .collect();
        for r in &self.resources {
            let (name, target, valid) = match r {
                Resource::Vm {
                    name,
                    vcpu,
                    mem_mib,
                    disk_artifact,
                } => (
                    name,
                    disk_artifact,
                    (1..=32).contains(vcpu)
                        && (512..=65536).contains(mem_mib)
                        && artifacts.get(disk_artifact.as_str()) == Some(&Kind::Ext4),
                ),
                Resource::Service { name, artifact } => (
                    name,
                    artifact,
                    artifacts.get(artifact.as_str()) == Some(&Kind::Oci),
                ),
                Resource::Postgres { name, artifact } => (
                    name,
                    artifact,
                    artifacts.get(artifact.as_str()) == Some(&Kind::PgDump),
                ),
                Resource::Route { name, service } => {
                    (name, service, services.contains(service.as_str()))
                }
            };
            if !valid || !id_ok(name) || graph.insert(name, [target.as_str()].into()).is_some() {
                return Err(invalid("invalid resource identity, capacity or reference"));
            }
        }
        for d in &self.dependencies {
            if artifacts.contains_key(d.resource.as_str())
                || !graph.contains_key(d.requires.as_str())
            {
                return Err(invalid("invalid dependency reference"));
            }
            graph
                .get_mut(d.resource.as_str())
                .ok_or_else(|| invalid("missing dependent resource"))?
                .insert(&d.requires);
        }
        // Kahn's algorithm, including implicit artifact and route references.
        let mut dependents = BTreeMap::<&str, Vec<&str>>::new();
        let mut ready = Vec::new();
        for (&name, needs) in &graph {
            if needs.is_empty() {
                ready.push(name);
            }
            for &target in needs {
                dependents.entry(target).or_default().push(name);
            }
        }
        let mut visited = 0;
        while let Some(name) = ready.pop() {
            visited += 1;
            for &dependent in dependents.get(name).into_iter().flatten() {
                let needs = graph.get_mut(dependent).expect("known dependent");
                needs.remove(name);
                if needs.is_empty() {
                    ready.push(dependent);
                }
            }
        }
        let mut secrets = BTreeSet::new();
        if visited != graph.len()
            || self
                .secret_refs
                .iter()
                .any(|s| !id_ok(&s.id) || !secrets.insert(&s.id))
            || self.checks.iter().any(|c| !id_ok(&c.code))
            || self.warnings.iter().any(|w| !id_ok(&w.code))
        {
            return Err(invalid(
                "cyclic plan or invalid secret, check or warning reference",
            ));
        }
        Ok(())
    }
    /// The only execution backend in v1 is the native raw VM import. Refuse an
    /// unsupported intent before fetching any bytes or performing remote actions.
    pub fn vm(&self) -> io::Result<(&Artifact, &str, u32, u64)> {
        let [
            Resource::Vm {
                name,
                vcpu,
                mem_mib,
                ..
            },
        ] = self.resources.as_slice()
        else {
            return Err(invalid("expected one VM resource"));
        };
        let [disk] = self.artifacts.as_slice() else {
            return Err(invalid("expected one root disk"));
        };
        self.validate()?;
        if disk.expected_bytes < 2048
            || !self.secret_refs.is_empty()
            || self.checks.iter().any(|c| c.code != "runtime-validate")
        {
            return Err(invalid("unsupported VM intent or invalid reference"));
        }
        Ok((disk, name, *vcpu, *mem_mib))
    }
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub rehearsal: bool,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedPlan {
    pub plugin: String,
    pub plugin_sha256: String,
    pub source_ref: String,
    pub options: Options,
    pub plan: ImportPlan,
    pub plan_digest: String,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Chunk {
    pub cursor: u64,
    pub next_cursor: u64,
    pub data: String,
    pub sha256: String,
    pub final_sha256: Option<String>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub plan_digest: String,
    pub artifact_id: String,
    pub bytes: u64,
    pub sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub ok: bool,
}
pub fn methods_ok(methods: &[String]) -> bool {
    methods.len() == METHODS.len()
        && methods.iter().map(String::as_str).collect::<BTreeSet<_>>()
            == METHODS.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    fn portable() -> Value {
        json!({"source_fingerprint":sha(b"source"),"artifacts":[{"id":"image","kind":"oci","expected_bytes":512,"expected_sha256":null}],
            "resources":[{"kind":"service","name":"app","artifact":"image"},{"kind":"route","name":"web","service":"app"}],
            "dependencies":[],"secret_refs":[{"id":"app-config"}],"warnings":[],"checks":[]})
    }
    #[test]
    fn portable_plans_validate_before_backend_selection() {
        let input = portable();
        let plan: ImportPlan = serde_json::from_value(input.clone()).unwrap();
        plan.validate().unwrap();
        assert!(plan.vm().is_err());
        let reordered: ImportPlan = serde_json::from_slice(&plan.canonical().unwrap()).unwrap();
        assert_eq!(plan.digest().unwrap(), reordered.digest().unwrap());
        for (field, value) in [
            ("dependencies", json!([{"resource":"app","requires":"web"}])),
            (
                "dependencies",
                json!([{"resource":"app","requires":"missing"}]),
            ),
            (
                "resources",
                json!([{"kind":"route","name":"app","service":"image"}]),
            ),
            ("secret_refs", json!([{"id":"path/to/credential"}])),
        ] {
            let mut invalid_plan = input.clone();
            invalid_plan[field] = value;
            assert!(
                serde_json::from_value::<ImportPlan>(invalid_plan)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        let mut unknown = input;
        unknown["resources"][0]["command"] = json!("unsupported");
        assert!(serde_json::from_value::<ImportPlan>(unknown).is_err());
    }
}
