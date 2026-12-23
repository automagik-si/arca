//! Wire types for arca.import/v1. The plan contains declarative references only.
pub mod discovery;
pub mod rpc;
pub mod staging;

use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    io,
};

pub const PROTOCOL: &str = "arca.import/v1";
pub const METHODS: [&str; 5] = ["inspect", "plan", "extract", "verify", "rollback"];
pub const FRAME: usize = 2 << 20;
pub const CHUNK: usize = 1 << 20;
pub const MAX_BYTES: u64 = 512 << 30;

pub use arca_plugin_host::{digest_ok, hash_reader, id_ok, invalid, sha};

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
    /// What the operator should know about the copy, from `verify`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<Warning>,
}
/// The only directory of a plugin that outlives a new copy. A plugin may keep files there that it
/// compares with the source again, never a finished artifact.
pub const KEPT: &str = "snapshot/tree";
/// A warning of `verify`: files disappeared on the source while a rehearsal copied it.
pub const VANISHED: &str = "source-files-vanished";

/// Optional `data` of a plugin's error: what the operator has to change or wait for.
#[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Refusal {
    /// The mounts whose data the import would miss.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub uncopied_mounts: Vec<String>,
    /// Files disappeared during a last copy.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub source_changed: bool,
    /// Processes of an earlier copy still hold its files.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub earlier_copy: bool,
}
impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const SHOWN: usize = 8;
        if self.source_changed {
            return f.write_str("files disappeared on the source during the last copy, so something there still writes. Find it, stop it, and run apply again. The files copied so far are kept");
        }
        if self.earlier_copy {
            return f.write_str("an earlier copy of this machine is still ending, so nothing was copied now. It can take about 5 minutes when its connection to the source is dead. Wait 5 minutes and run the same command again");
        }
        f.write_str("the source has filesystems that the import does not copy: ")?;
        for (n, mount) in self.uncopied_mounts.iter().take(SHOWN).enumerate() {
            // The source chose this text. Keep it short and free of terminal controls.
            let mount: String = mount.chars().take(256).collect();
            write!(
                f,
                "{}{}",
                if n > 0 { ", " } else { "" },
                mount.escape_debug()
            )?;
        }
        match self.uncopied_mounts.len().saturating_sub(SHOWN) {
            0 => Ok(()),
            more => write!(f, " and {more} more"),
        }
    }
}
impl std::error::Error for Refusal {}
impl From<Refusal> for io::Error {
    fn from(refusal: Refusal) -> Self {
        Self::new(io::ErrorKind::InvalidData, refusal)
    }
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
