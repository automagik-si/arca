//! How Arca 0.151.0 reads the files of the state directory that a start can write. This is a copy on purpose and never
//! changes: a version on trial writes these files only in this form, because the version before may start again. See
//! "On Arca OS 2" in `docs/OPERATING.md`.
#![allow(dead_code)]

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StateFile {
    current: Option<SignedDocument>,
    converged: Vec<Entry>,
    retained: Vec<Retained>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedDocument {
    document: Document,
    signer: String,
    signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    node: String,
    seq: u64,
    prev: Option<String>,
    issued_at: String,
    expires_at: String,
    entries: Vec<Entry>,
}

/// A plugin refuses a config it does not know for that entry alone, and Arca starts.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: String,
    plugin: String,
    version: String,
    digest: String,
    signer: String,
    config: Value,
    disabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retained {
    entry: String,
    plugin: String,
    plan: String,
}

#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum Line {
    Effect(Box<Effect>),
    Binding {
        kind: BindingKind,
        binding: Box<Binding>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Effect {
    id: u64,
    entry: String,
    class: Class,
    op_digest: String,
    target: Object,
    pre_image: Option<BTreeMap<String, Option<String>>>,
    #[serde(default)]
    acl_patch: Option<AclPatch>,
    #[serde(default)]
    intent: Option<Intent>,
    #[serde(default)]
    plugin: Option<String>,
    #[serde(default)]
    object: Option<Object>,
    inverse: Option<Inverse>,
    state: State,
    at_ms: u64,
}

#[derive(Deserialize)]
enum Class {
    A,
    B,
    C,
}

#[derive(Deserialize)]
enum Intent {
    Delete,
}

#[derive(Deserialize)]
enum State {
    Intent,
    Applied,
    Confirmed,
    Reverted,
    Failed,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Field {
    Ingress,
    Egress,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AclPatch {
    field: Field,
    previous: Vec<Value>,
    rules: Vec<Value>,
}

#[derive(Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
enum Inverse {
    IncusDelete {
        object: Object,
    },
    IncusRestoreConfig {
        object: Object,
        config: BTreeMap<String, Option<String>>,
    },
    IncusRestoreAclField {
        object: Object,
        field: Field,
        rules: Vec<Value>,
    },
    AclRuleRemove {
        project: String,
        acl: String,
        rule: String,
    },
    FileRemove {
        path: String,
        digest: String,
    },
    Emission {},
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Project,
    Instance,
    Network,
    Acl,
    Profile,
    Volume,
    Zone,
    Forward,
    Bucket,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Object {
    kind: Kind,
    project: String,
    #[serde(default)]
    parent: Option<String>,
    name: String,
    uuid: Option<String>,
}

#[derive(Deserialize)]
enum BindingKind {
    #[serde(rename = "binding")]
    Binding,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    entry: String,
    from: Bound,
    to: Bound,
    at_ms: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bound {
    instance: Object,
    root_pool: String,
    #[serde(default)]
    data_volume: Option<Object>,
}

#[derive(Deserialize)]
struct RouteBeforeChange {
    entry_id: String,
    service_id: String,
    route: Option<Route>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Route {
    port: u16,
    path_prefix: String,
    #[serde(default)]
    reach: Reach,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Reach {
    #[default]
    Private,
    Public,
    Tailnet,
    Lan,
}

fn read<T: serde::de::DeserializeOwned>(name: &str, bytes: &[u8]) {
    if let Err(error) = serde_json::from_slice::<T>(bytes) {
        panic!(
            "Arca 0.151.0 does not start with this {name}: {error}\n{}",
            String::from_utf8_lossy(bytes)
        );
    }
}

/// Panics when `desired.json` would stop the version before.
pub fn reads_desired(bytes: &[u8]) {
    read::<StateFile>("desired.json", bytes);
}

/// Panics when a whole line of the journal would stop the version before.
pub fn reads_journal(bytes: &[u8]) {
    assert!(
        bytes.is_empty() || bytes.ends_with(b"\n"),
        "the journal ends with a whole line"
    );
    for line in bytes.split(|b| *b == b'\n').filter(|line| !line.is_empty()) {
        read::<Line>("journal.jsonl", line);
    }
}

/// Panics when `route-intents.json` would stop the version before.
pub fn reads_route_intents(bytes: &[u8]) {
    read::<BTreeMap<String, Vec<RouteBeforeChange>>>("route-intents.json", bytes);
}
