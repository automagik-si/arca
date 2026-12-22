//! How Arca 0.151.0 reads the files of the state directory that a start can write. This is a copy on purpose and never
//! changes: a version on trial writes these files only in this form, because the version before may start again. See
//! "On Arca OS 2" in `docs/OPERATING.md`.
#![allow(dead_code)]

use std::collections::BTreeMap;

use serde::Deserialize;
use serde_json::Value;

fn hex(text: &str, length: usize) -> bool {
    text.len() == length && text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn name(text: &str, extra: &[u8]) -> bool {
    text.len() <= 63
        && text.starts_with(|c: char| c.is_ascii_lowercase())
        && text
            .bytes()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'z') || extra.contains(&c))
}

macro_rules! text_of {
    ($($type:ident: $form:expr;)*) => {$(
        #[derive(Deserialize)]
        #[serde(try_from = "String")]
        struct $type(String);

        impl TryFrom<String> for $type {
            type Error = String;
            fn try_from(text: String) -> Result<Self, String> {
                let form: fn(&str) -> bool = $form;
                if form(&text) {
                    Ok(Self(text))
                } else {
                    Err(format!("not the form of {}: {text}", stringify!($type)))
                }
            }
        }
    )*};
}
text_of! {
    EntryId: |text| name(text, b"-");
    PluginId: |text| name(text, b"-.");
    Digest: |text| hex(text, 64);
    Signature: |text| hex(text, 128);
}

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
    signer: Digest,
    signature: Signature,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    node: Digest,
    seq: u64,
    prev: Option<Digest>,
    issued_at: String,
    expires_at: String,
    entries: Vec<Entry>,
}

/// A plugin refuses a config it does not know for that entry alone, and Arca starts.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    id: EntryId,
    plugin: PluginId,
    version: String,
    digest: Digest,
    signer: String,
    config: Value,
    disabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Retained {
    entry: EntryId,
    plugin: PluginId,
    plan: Digest,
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
    entry: EntryId,
    class: Class,
    op_digest: Digest,
    target: Object,
    pre_image: Option<BTreeMap<String, Option<String>>>,
    #[serde(default)]
    acl_patch: Option<AclPatch>,
    #[serde(default)]
    intent: Option<Intent>,
    #[serde(default)]
    plugin: Option<PluginId>,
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
        rule: Digest,
    },
    FileRemove {
        path: String,
        digest: Digest,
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
    entry: EntryId,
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

/// 0.151.0 ignores a key it does not know here, and loses it with the next write: a limit on what a client may do would be
/// gone after a fallback. So a new key is refused as well.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Oauth {
    clients: Vec<Client>,
    grants: Vec<Grant>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Client {
    id: String,
    name: String,
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Vec<String>,
    registered_at: u64,
    #[serde(default)]
    revoked_at: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hashed {
    sha256: Digest,
    expires: u64,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Grant {
    id: String,
    client_id: String,
    scope: String,
    #[serde(default)]
    tools: Option<Vec<String>>,
    resource: String,
    approved_at: u64,
    key: String,
    refresh: Option<Hashed>,
    #[serde(default)]
    rotated: Vec<Digest>,
    #[serde(default)]
    access: Vec<Hashed>,
    #[serde(default)]
    revoked_at: Option<u64>,
    #[serde(default)]
    approved: Option<Approved>,
    #[serde(default)]
    approvals: bool,
    #[serde(default)]
    stepped_up_until: u64,
    #[serde(default)]
    step_key: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Approved {
    scope: String,
    #[serde(default)]
    tools: Option<Vec<String>>,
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

/// The whole lines of a file, of which there must be one, or nothing was checked.
fn lines<'a>(name: &str, bytes: &'a [u8]) -> impl Iterator<Item = &'a [u8]> {
    let whole = bytes.strip_suffix(b"\n");
    whole
        .unwrap_or_else(|| panic!("{name} has no whole last line"))
        .split(|b| *b == b'\n')
}

/// Panics when a line of the journal would stop the version before.
pub fn reads_journal(bytes: &[u8]) {
    for line in lines("journal.jsonl", bytes) {
        read::<Line>("journal.jsonl", line);
    }
}

/// Panics when `approval-nonces.jsonl` would stop the version before, which takes only the exact bytes it writes itself.
pub fn reads_nonces(bytes: &[u8]) {
    let mut spent = std::collections::BTreeSet::new();
    for line in lines("approval-nonces.jsonl", bytes) {
        let value: Value = serde_json::from_slice(line).expect("a line of approval-nonces.jsonl");
        let nonce = value["nonce"].as_str().unwrap_or_default().to_string();
        let known = (32..=64).contains(&nonce.len())
            && hex(&nonce, nonce.len())
            && value["at"].is_u64()
            && line == format!(r#"{{"at":{},"nonce":"{nonce}"}}"#, value["at"]).as_bytes();
        assert!(
            known && spent.insert(nonce),
            "Arca 0.151.0 does not start with this approval-nonces.jsonl: {value}"
        );
    }
}

/// Panics when `passkey-counts.jsonl` would stop the version before, which takes only the exact bytes it writes itself.
pub fn reads_counts(bytes: &[u8]) {
    let mut counts = BTreeMap::new();
    for line in lines("passkey-counts.jsonl", bytes) {
        let value: Value = serde_json::from_slice(line).expect("a line of passkey-counts.jsonl");
        let key = value["fingerprint"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        let count = value["count"].as_u64().unwrap_or_default();
        let known = u32::try_from(count).is_ok()
            && hex(&key, 64)
            && line == format!(r#"{{"count":{count},"fingerprint":"{key}"}}"#).as_bytes();
        assert!(
            known && counts.insert(key, count).unwrap_or_default() < count,
            "Arca 0.151.0 does not start with this passkey-counts.jsonl: {value}"
        );
    }
}

/// Panics when `runner-firecracker-helpers.json` would stop the version before.
pub fn reads_helpers(bytes: &[u8]) {
    read::<std::collections::BTreeSet<Vec<String>>>("runner-firecracker-helpers.json", bytes);
}

/// Panics when `mcp-oauth.json` would stop the version before, or lose something there.
pub fn reads_oauth(bytes: &[u8]) {
    read::<Oauth>("mcp-oauth.json", bytes);
}

/// Panics when `route-intents.json` would stop the version before.
pub fn reads_route_intents(bytes: &[u8]) {
    read::<BTreeMap<String, Vec<RouteBeforeChange>>>("route-intents.json", bytes);
}
