//! Inert action proposals: a viewer may ask the owner to approve one of a closed set of service, database, GPU, storage,
//! snapshot and instance start, stop and restart actions.
//!
//! A proposal changes nothing. It carries the action's own arguments, a digest over the canonical `{action, args}`, the
//! exact arguments the owner is shown as `details`, and a plain-language summary built here from the validated arguments.
//! The kernel keeps at most [`MAX_WAITING`] unexpired proposals; a ninth is refused with `TooManyProposals` rather than
//! silently retiring an older one. A repeated digest returns the record that already waits.
//!
//! The proposals live in an append-only journal next to the effect journal, `action-proposals.jsonl`. Every record is one
//! line with an `event` of `proposed`, `approved`, `declined` or `result`. Opening the kernel replays the file, re-checks
//! every proposed record against its action's own validation and the kernel's configured image, keeps only the waiting,
//! unexpired proposals and rewrites it atomically. A file that cannot be read, holds a line that fails validation, or is too
//! large is quarantined as `<name>.bad-<ts>` and the kernel starts with no proposals: this file can never stop a start. The
//! file holds no approval string or proof. It holds what a proposal binds, and one action binds a secret: an
//! `instance_import` keeps the source's cloud-init user data, which the run puts in the VM's seed. It stays in this file,
//! which is mode 0600, until the next compaction after the proposal is run, declined or lapses. No listing shows it.
//!
//! Appending keeps the journal bounded as well: once the file passes [`MAX_COMPACT_BYTES`] it is compacted to the waiting set
//! before the call returns. A stale temporary file from a compaction that a crash interrupted is removed when the kernel next
//! opens the directory, so a reused process id cannot stand in the way.

use std::collections::{HashMap, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use arca_api::{conforms, verb};
use arca_kernel::canon::{Digest, canonical_json};
use arca_reconcile::PLAN_TTL_MS;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

/// The proposals journal's file name in the state directory.
pub const ACTION_PROPOSALS_FILE: &str = "action-proposals.jsonl";
/// How many unexpired action proposals may wait at once. A ninth is refused.
pub const MAX_WAITING: usize = 8;

/// How long after it was made a proposal may be held open for the owner's signed-in session: a day. A held proposal lapses
/// a day after it was made at the latest, so undecided plans never keep the queue full for good.
pub const HOLD_MAX_MS: u64 = 24 * 60 * 60 * 1000;
/// How many accepted proposals one token may make in [`PROPOSAL_RATE_WINDOW_MS`].
pub const PROPOSAL_RATE_MAX: usize = 30;
/// The per-token proposal window: ten minutes.
pub const PROPOSAL_RATE_WINDOW_MS: u64 = 10 * 60 * 1000;
/// The largest proposals journal this build will read. A larger one is quarantined.
const MAX_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;
/// A journal past this size is compacted to its waiting set during an append, so a long-running kernel does not wait for a
/// restart to shed retired events.
const MAX_COMPACT_BYTES: u64 = 1024 * 1024;

/// One action an owner may be asked to approve. The names are the gated verbs themselves, so a statement and the action
/// it admits say the same word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    ServiceCreate,
    ServiceRemove,
    GroupCreate,
    GroupRemove,
    ServiceUpdate,
    ServiceReconfigure,
    ServiceImport,
    ServiceRebind,
    ServiceRelease,
    ServicePublish,
    ServiceUnpublish,
    ServiceConnect,
    ServiceDisconnect,
    PostgresCreate,
    GpuAttach,
    GpuDetach,
    StorageAdd,
    SnapshotCreate,
    SnapshotDelete,
    InstanceStart,
    InstanceStop,
    InstanceRestart,
    TenantCreate,
    TenantCapsSet,
    PoolSet,
    TenantRemove,
    TenantImageImport,
    DeployRemove,
    FunctionCreate,
    FunctionRemove,
    HostNetworkRestore,
    InstanceMove,
    InstanceMoveFinish,
    ReachConnect,
    ReachDisconnect,
    RouteAdd,
    RouteRemove,
    IngressSetup,
    InstanceImport,
    InstanceImportUndo,
    GithubLink,
    OsUpdateApply,
}

/// `text` as one line of a card: control characters become spaces, and past `max` characters it ends in an ellipsis.
fn shown(text: &str, max: usize) -> String {
    let clean: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    if clean.chars().count() <= max {
        return clean;
    }
    let mut cut: String = clean.chars().take(max).collect();
    cut.push('…');
    cut
}

/// The `Erase data` row of a `service_update` that states `eraseData`, in the owner's words.
pub const ERASE_DATA_WORDS: &str = "YES. This service keeps its data inside the container, so the update erases ALL of it: everything it stored is gone and cannot be brought back.";

/// The most characters one card row shows of a setting. A proposal whose setting would need more in one row is
/// refused when it is made ([`ActionKind::prepare`]), so a card never cuts what the owner approves.
pub const SETTING_ROW_MAX: usize = 160;

/// The card rows of one setting a create replaces: its name and its value in plain words. A list has one row for each
/// element, numbered from one, so a long list is shown whole; an element that is an object is shown as its fields.
pub fn setting_rows(key: &str, value: &Value) -> Vec<(String, String)> {
    let label = format!("Setting {}", shown(key, 64));
    match value {
        Value::Array(items) if items.is_empty() => vec![(label, "(an empty list)".to_string())],
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(index, item)| (format!("{label} {}", index + 1), setting_words(item)))
            .collect(),
        other => vec![(label, setting_words(other))],
    }
}

/// A setting's value in words: a string as it is, an object as `key: value; key: value`, a list as its elements with
/// commas between, and anything else as JSON writes it.
fn setting_words(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Array(items) => items
            .iter()
            .map(setting_words)
            .collect::<Vec<_>>()
            .join(", "),
        Value::Object(map) => map
            .iter()
            .map(|(key, item)| format!("{key}: {}", setting_words(item)))
            .collect::<Vec<_>>()
            .join("; "),
        other => other.to_string(),
    }
}

impl ActionKind {
    /// Every allowed action, in the order the table documents them.
    pub const ALL: [ActionKind; 42] = [
        Self::ServiceCreate,
        Self::ServiceRemove,
        Self::GroupCreate,
        Self::GroupRemove,
        Self::ServiceUpdate,
        Self::ServiceReconfigure,
        Self::ServiceImport,
        Self::ServiceRebind,
        Self::ServiceRelease,
        Self::ServicePublish,
        Self::ServiceUnpublish,
        Self::ServiceConnect,
        Self::ServiceDisconnect,
        Self::PostgresCreate,
        Self::GpuAttach,
        Self::GpuDetach,
        Self::StorageAdd,
        Self::SnapshotCreate,
        Self::SnapshotDelete,
        Self::InstanceStart,
        Self::InstanceStop,
        Self::InstanceRestart,
        Self::TenantCreate,
        Self::TenantCapsSet,
        Self::PoolSet,
        Self::TenantRemove,
        Self::TenantImageImport,
        Self::DeployRemove,
        Self::FunctionCreate,
        Self::FunctionRemove,
        Self::HostNetworkRestore,
        Self::InstanceMove,
        Self::InstanceMoveFinish,
        Self::ReachConnect,
        Self::ReachDisconnect,
        Self::RouteAdd,
        Self::RouteRemove,
        Self::IngressSetup,
        Self::InstanceImport,
        Self::InstanceImportUndo,
        Self::GithubLink,
        Self::OsUpdateApply,
    ];

    /// How the owner undoes this action once it has run, in the owner's words: the card says it beside what the action
    /// does. An action that deletes says that it cannot be undone.
    pub fn undo_words(self) -> &'static str {
        match self {
            Self::ServiceCreate => {
                "Ask your assistant to remove it. Removing it deletes the service with its data."
            }
            Self::PostgresCreate => {
                "Ask your assistant to remove it. Removing it deletes the database with its data."
            }
            Self::ServiceRemove => "It cannot be undone: the service is deleted with its data.",
            Self::GroupCreate => {
                "Propose removing this node's group record to undo the membership."
            }
            Self::GroupRemove => {
                "Propose recording this node's membership again with the same group id."
            }
            Self::ServiceUpdate => {
                "If the new version's port does not answer, Arca puts the old version back by itself. To go back after a good update, ask your assistant to update to the old digest."
            }
            Self::ServiceReconfigure => {
                "Change the template back and ask your assistant to reconfigure the service again: the card then shows the way back. If the node refuses the change or the restart fails, Arca puts the old settings back by itself."
            }
            Self::ServiceRebind => {
                "The old instance and volume stay unchanged. Swap back to a previous copy and propose another re-bind to follow it."
            }
            Self::ServiceImport => {
                "Ask your assistant to release it. The service itself is not changed either way."
            }
            Self::ServiceRelease => {
                "Ask your assistant to import it again. The service itself is not changed either way."
            }
            Self::ServicePublish => "Ask your assistant to unpublish it.",
            Self::ServiceUnpublish => "Ask your assistant to publish it again.",
            Self::ServiceConnect => "Ask your assistant to disconnect them.",
            Self::ServiceDisconnect => "Ask your assistant to connect them again.",
            Self::GpuAttach => "Ask your assistant to detach the card.",
            Self::GpuDetach => "Ask your assistant to attach the card again.",
            Self::StorageAdd => {
                "If a disk was erased for it, what was on that disk cannot be brought back. A folder added as storage keeps what it holds."
            }
            Self::SnapshotCreate => "Ask your assistant to delete the snapshot.",
            Self::SnapshotDelete => "It cannot be undone: the snapshot is deleted.",
            Self::InstanceStart => "Ask your assistant to stop it.",
            Self::InstanceStop => "Ask your assistant to start it again.",
            Self::InstanceRestart => "There is nothing to undo: it runs again once it is back.",
            Self::TenantCreate => "Ask your assistant to remove the tenant.",
            Self::PoolSet => "Propose another pool budget.",
            Self::TenantCapsSet => "Propose another change to the tenant’s caps.",
            Self::TenantImageImport => {
                "There is no automatic rollback: completed steps stay in the tenant's store. A new approved card can complete the import. Removing the tenant removes its images."
            }
            Self::TenantRemove => {
                "It cannot be undone: the tenant is deleted with every service in it and their data."
            }
            Self::DeployRemove => {
                "It cannot be undone: the deploy's services are deleted with their data."
            }
            Self::FunctionCreate => "Ask your assistant to remove the function.",
            Self::FunctionRemove => {
                "It cannot be undone: the function is deleted with its secrets."
            }
            Self::HostNetworkRestore => {
                "There is nothing to undo: it only puts the host back to what its declared file says, and the file is not changed."
            }
            Self::InstanceMove => {
                "A failure before the moved copy passes its checks is rolled back by itself. After a verified move the source stays on this host, stopped, until you finish the move; the card says how to go back."
            }
            Self::InstanceMoveFinish => {
                "It cannot be undone: the source instances and their custom volumes are deleted from this host; the moved copies on the target stay."
            }
            Self::ReachConnect => "Ask your assistant to disconnect and remove the connector.",
            Self::ReachDisconnect => {
                "It cannot be undone: the connector and its state volume are erased. Remove the machine's remaining entry in Tailscale's admin page yourself."
            }
            Self::RouteAdd => "Ask your assistant to stop serving the address.",
            Self::RouteRemove => "Ask your assistant to serve the address again.",
            Self::IngressSetup => {
                "Remove affected routes before clearing a listener. Remove any unused connector or edge separately."
            }
            Self::InstanceImport => {
                "Ask your assistant to undo the import: the VM is stopped and removed with its disks and rules. Then power the source on again in the outside hypervisor: it was never written."
            }
            Self::InstanceImportUndo => {
                "It cannot be undone: the imported VM's disks are deleted, with anything written to them since the import. The source in the outside hypervisor is untouched; power it on there to go back, or import it again."
            }
            Self::GithubLink => {
                "Nothing is made until you create the App on GitHub. Once it is, disconnect it on Arca's GitHub page, and delete the App in the organisation's settings on GitHub."
            }
            Self::OsUpdateApply => {
                "Depending on the step and this node's update policy, the OS may reboot immediately or during its configured restart window; if a new OS fails its health bake, the OS rolls back automatically."
            }
        }
    }

    /// [`Self::undo_words`] for these arguments: an update that states `eraseData` cannot be undone, since the data is
    /// gone.
    pub fn undo_words_for(self, args: &Value) -> &'static str {
        if self == Self::GithubLink && args["step"] == "disconnect" {
            return "It cannot be undone: this node deletes the connection's key and forgets its runners. To connect the organisation again, start again from Arca's GitHub page.";
        }
        if self == Self::OsUpdateApply {
            return crate::os_update::undo_words_for(args);
        }
        if self == Self::InstanceMoveFinish && args.get("keep").is_some() {
            return "It cannot be undone: what only the other copy has is lost.";
        }
        if self == Self::ServiceUpdate && args.get("settings").is_some() {
            return "Propose another settings update to restore previous values or choose a different supported value for a newly added setting.";
        }
        if self == Self::ServiceUpdate
            && args.get("eraseData").and_then(Value::as_bool) == Some(true)
        {
            return "It cannot be undone: the service's data is erased and cannot be brought back.";
        }
        if self == Self::ServiceUpdate
            && args.get("withTemplate").and_then(Value::as_bool) == Some(true)
        {
            return "If the new version's port does not answer, Arca puts the old image and the old settings back by itself. To go back after a good update, change the template back and ask your assistant to update the service to the old digest with its template.";
        }
        if self == Self::ServiceUpdate && args.get("noNewPrivileges").is_some() {
            return "If the service does not come back healthy, Arca puts the old setting back by itself. To go back after a good change, change the setting in the template and ask your assistant to update the service to the digest it already runs.";
        }
        if self == Self::ServiceReconfigure && args["changes"].get("dataSize").is_some() {
            if is_data_size_sync(&args["changes"]) {
                if is_hot_data_size_only(&args["changes"]) {
                    return "This only records the live data volume's already-grown size; the disk itself is unchanged (volumes can only grow, never shrink).";
                }
                return "The live data volume is unchanged (only its recorded size is synced). Change the template's other settings back and ask your assistant to reconfigure the service again to undo those; if the restart fails, Arca puts the old settings back by itself.";
            }
            if is_hot_data_size_only(&args["changes"]) {
                return "Growing a data volume cannot be undone: volumes can only grow, never shrink.";
            }
            return "Growing a data volume cannot be undone (volumes can only grow, never shrink). Change the template's other settings back and ask your assistant to reconfigure the service again to undo those; if the restart fails, Arca puts the old container settings back by itself while keeping the grown volume size.";
        }
        self.undo_words()
    }

    /// Whether the action deletes or erases something that cannot be brought back. Such a plan keeps the owner's passkey
    /// card: the owner's signed-in session lists it but never approves it.
    pub fn erases(self, args: &Value) -> bool {
        arca_approval::destructive_action(self.as_str())
            || match self {
                Self::ReachDisconnect | Self::InstanceImportUndo | Self::StorageAdd => true,
                Self::ServiceUpdate => args.get("eraseData").and_then(Value::as_bool) == Some(true),
                Self::GithubLink => args["step"] == "disconnect",
                Self::OsUpdateApply => true,
                _ => false,
            }
    }

    /// Whether the owner must use the passkey card, including for an admin token.
    pub fn passkey_only(self) -> bool {
        arca_approval::ArcaAction::from_name(self.as_str())
            .is_some_and(|action| action.passkey_only())
    }

    /// Whether the owner must use the passkey card for this proposal of the action with `args`, including for an admin
    /// token: every proposal of a passkey-only action, and a Firecracker app's move to another image, whose card binds the
    /// app (`workload`, which only `action_propose` fills in). The grant such an approval arms is consumed only as a
    /// passkey's.
    pub fn needs_passkey(self, args: &Value) -> bool {
        self.passkey_only()
            || (matches!(self, Self::ServiceUpdate | Self::ServiceReconfigure)
                && args.get("workload").is_some())
            // Which copy of a machine stays: the other node checks the passkey too.
            || (self == Self::InstanceMoveFinish && args.get("keep").is_some())
    }

    /// Whether the card says what the action takes of the node: a create from a template does.
    pub fn says_uses(self) -> bool {
        matches!(
            self,
            Self::ServiceCreate | Self::PostgresCreate | Self::ReachConnect
        )
    }

    /// The verb name this action runs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ServiceCreate => "service_create",
            Self::ServiceRemove => "service_remove",
            Self::GroupCreate => "group_create",
            Self::GroupRemove => "group_remove",
            Self::ServiceUpdate => "service_update",
            Self::ServiceReconfigure => "service_reconfigure",
            Self::ServiceImport => "service_import",
            Self::ServiceRebind => "service_rebind",
            Self::ServiceRelease => "service_release",
            Self::ServicePublish => "service_publish",
            Self::ServiceUnpublish => "service_unpublish",
            Self::ServiceConnect => "service_connect",
            Self::ServiceDisconnect => "service_disconnect",
            Self::PostgresCreate => "postgres_create",
            Self::GpuAttach => "gpu_attach",
            Self::GpuDetach => "gpu_detach",
            Self::StorageAdd => "storage_add",
            Self::SnapshotCreate => "snapshot_create",
            Self::SnapshotDelete => "snapshot_delete",
            Self::InstanceStart => "instance_start",
            Self::InstanceStop => "instance_stop",
            Self::InstanceRestart => "instance_restart",
            Self::TenantCreate => "tenant_create",
            Self::TenantCapsSet => "tenant_caps_set",
            Self::PoolSet => "pool_set",
            Self::TenantRemove => "tenant_remove",
            Self::TenantImageImport => "tenant_image_import",
            Self::DeployRemove => "deploy_remove",
            Self::FunctionCreate => "function_create",
            Self::FunctionRemove => "function_remove",
            Self::HostNetworkRestore => "host_network_restore",
            Self::InstanceMove => "instance_move",
            Self::InstanceMoveFinish => "instance_move_finish",
            Self::ReachConnect => "reach_connect",
            Self::ReachDisconnect => "reach_disconnect",
            Self::RouteAdd => "route_add",
            Self::RouteRemove => "route_remove",
            Self::IngressSetup => "ingress_setup",
            Self::InstanceImport => "instance_import",
            Self::InstanceImportUndo => "instance_import_undo",
            Self::GithubLink => "github_link",
            Self::OsUpdateApply => "os_update_apply",
        }
    }

    /// Whether the action starts, stops or restarts one instance.
    pub fn is_lifecycle(self) -> bool {
        matches!(
            self,
            Self::InstanceStart | Self::InstanceStop | Self::InstanceRestart
        )
    }

    /// Whether the action adds snapshot storage or makes or deletes a snapshot.
    pub fn is_storage(self) -> bool {
        matches!(
            self,
            Self::StorageAdd | Self::SnapshotCreate | Self::SnapshotDelete
        )
    }

    /// The action for a verb name, or `None` when it is not on the list.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }

    /// The verb's own params schema, with the inline `approval` field removed: the proposal is what replaces that field.
    /// The door's `confirm` and the direct workspace release check are also outside the proposal.
    pub fn params_schema(self) -> Value {
        let mut schema = arca_api::verbs::action_verb_params(
            verb(self.as_str()).expect("every allowed action is a verb in the table"),
        );
        if let Some(required) = schema.get_mut("required").and_then(Value::as_array_mut) {
            required.retain(|name| name.as_str() != Some("approval"));
        }
        if let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) {
            properties.remove("approval");
            properties.remove(arca_api::verbs::CONFIRM);
            if self == Self::ServiceUpdate {
                properties.remove("updateNow");
            }
        }
        schema
    }

    fn prepare_stored(
        self,
        mut args: Value,
        postgres_image: Option<&str>,
    ) -> Result<Value, String> {
        use crate::handlers::ingress::{EDGE_CREATE, EdgeCreate};

        // An ingress proposal binds these facts after validating the caller's settings.
        let edge_create = if self == Self::IngressSetup {
            args.as_object_mut()
                .and_then(|args| args.remove(EDGE_CREATE))
        } else {
            None
        };
        let mut args = self.prepare(&args, postgres_image)?;
        if let Some(edge_create) = edge_create {
            EdgeCreate::deserialize(&edge_create)
                .map_err(|error| format!("args/{EDGE_CREATE}: {error}"))?;
            args[EDGE_CREATE] = edge_create;
        }
        Ok(args)
    }

    /// The template of a create whose proposal names no fingerprint of the template's content: a `service_create`,
    /// or a `postgres_create` made from the node's template, recorded before the node bound it (or by a handler that
    /// was given no node). Such a proposal is never approved: what its card showed cannot be held to. `None` for
    /// every other action, and for a database of the old kind, which is made from no template.
    pub fn unbound_template(self, args: &Value) -> Option<&str> {
        if self == Self::ReachConnect {
            return args.get("templateDigest").is_none().then_some("tailscale");
        }
        let template = args.get("template")?.as_str()?;
        (matches!(
            self,
            Self::ServiceCreate | Self::PostgresCreate | Self::ReachConnect
        ) && args.get("templateDigest").is_none())
        .then_some(template)
    }

    /// Checks `args` against the verb's own schema (without `approval`) and the verb's semantic rules, and returns the
    /// normalized arguments the owner will approve.
    ///
    /// `postgres_create` may not choose a container image. When the kernel has a configured pinned default, that image is
    /// inserted and an explicitly different image is refused. Without one the proposal names the node's database
    /// template and the image it pins, both filled in by the kernel when the proposal is made; one that names neither
    /// is refused.
    /// `service_create`'s template is already constrained to the catalog's name grammar by its schema.
    pub fn prepare(self, args: &Value, postgres_image: Option<&str>) -> Result<Value, String> {
        let mut args = args.clone();
        // A destructive verb's `confirm: true` is dropped, so the proposal (and the approval the owner signs) binds the
        // call without it; `false` proposes nothing. Any other value stays, and the schema below refuses it.
        let destructive = verb(self.as_str()).is_some_and(|v| v.destructive);
        if destructive && let Some(object) = args.as_object_mut() {
            match object.get(arca_api::verbs::CONFIRM) {
                Some(Value::Bool(true)) => {
                    object.remove(arca_api::verbs::CONFIRM);
                }
                Some(Value::Bool(false)) => {
                    return Err("args/confirm: confirm is false: nothing was proposed".to_string());
                }
                _ => {}
            }
        }
        if self == Self::PostgresCreate {
            let Some(object) = args.as_object_mut() else {
                return Err("args: expected an object".to_string());
            };
            match postgres_image {
                // The node's config names the image: the old way, a database of its own kind from that image.
                Some(default) => {
                    if arca_postgres::fingerprint(default).is_err() {
                        return Err(
                            "kernel.postgresImage is not a digest-pinned image reference"
                                .to_string(),
                        );
                    }
                    if object.contains_key("template") {
                        return Err(
                            "args/template: this node's config names kernel.postgresImage, so a database is made from that image and from no template"
                                .to_string(),
                        );
                    }
                    if let Some(chosen) = object.get("image")
                        && chosen.as_str() != Some(default)
                    {
                        return Err(
                            "args/image: a proposal uses the kernel's configured pinned image; it cannot choose another"
                                .to_string(),
                        );
                    }
                    object.insert("image".to_string(), Value::String(default.to_string()));
                }
                // No image in the config: the database is the service the node's template makes. The kernel names
                // the template and the image it pins when the proposal is made, so the card shows the image and the
                // approval binds it; the create refuses when the template names another by then.
                None => {
                    let filled = object.get("template").and_then(Value::as_str)
                        == Some(crate::service::DATABASE_TEMPLATE)
                        && object
                            .get("image")
                            .and_then(Value::as_str)
                            .is_some_and(|image| arca_postgres::fingerprint(image).is_ok());
                    if !filled {
                        return Err(format!(
                            "args/template: the kernel names the template ({}) and the image it pins when the proposal is made; a caller names neither",
                            crate::service::DATABASE_TEMPLATE
                        ));
                    }
                }
            }
        }
        // The checker names a place inside the action's arguments; the caller passed them as `args`. A refusal about
        // the arguments themselves has no place, or calls them "the value"; one about a field starts with its pointer.
        conforms(&self.params_schema(), &args).map_err(|why| {
            match why.strip_prefix("the value") {
                Some(rest) => format!("args{rest}"),
                None if why.starts_with('/') => format!("args{why}"),
                None => format!("args: {why}"),
            }
        })?;
        match self {
            Self::TenantCreate
                if args["label"]
                    .as_str()
                    .is_some_and(|label| !arca_api::limits::tenant_label_ok(label)) =>
            {
                return Err(
                    "args/label: use one line without surrounding whitespace or control characters"
                        .into(),
                );
            }
            Self::ServiceRebind => {
                if args.get("binding").is_none() {
                    return Err(
                        "args/binding: the kernel resolves it when the proposal is made".into(),
                    );
                }
            }
            Self::ServiceCreate => {
                // The digest the owner approves covers the MAC in the one form the record keeps.
                if let Some(mac) = args.get("mac") {
                    let normalized = mac
                        .as_str()
                        .and_then(crate::service::normalize_mac)
                        .ok_or_else(|| {
                            "args/mac: expected six hex octets joined by \":\", not a group or all-zero address"
                                .to_string()
                        })?;
                    args["mac"] = Value::String(normalized);
                }
                // The owner approves what the card shows, so a setting the card could not show whole is refused
                // here, before a proposal exists. A list is shown one element to a row.
                for (key, value) in args["settings"].as_object().into_iter().flatten() {
                    for (label, words) in setting_rows(key, value) {
                        let length = words.chars().count();
                        if length > SETTING_ROW_MAX {
                            return Err(format!(
                                "args/settings: the owner's card shows a setting in rows of at most {SETTING_ROW_MAX} characters, and \"{label}\" needs {length}: shorten it, or give a list more and shorter elements"
                            ));
                        }
                    }
                }
            }
            Self::IngressSetup => crate::ingress::Setup::from_validated(&args)
                .map(|_| ())
                .map_err(|error| format!("args: {}", crate::ingress::argument_words(&error)))?,
            Self::RouteAdd => {
                crate::route::adopt_unmanaged_dns(&args)?;
                crate::route::certificate_arg(&args)?;
            }
            Self::ServicePublish => {
                if args["reach"].as_str() != Some("tailnet") {
                    return Err("args/reach: the only reach is the owner's tailnet".to_string());
                }
            }
            Self::PostgresCreate => {
                let name = args["name"].as_str().unwrap_or_default();
                if !arca_netproject::name_ok(name, "postgres", 31) {
                    return Err("args/name: expected a database name".to_string());
                }
            }
            Self::GpuAttach | Self::GpuDetach => {
                for key in ["project", "kind", "uuid"] {
                    if args.get(key).is_none() {
                        return Err(format!(
                            "args/{key}: the kernel resolves it when the proposal is made"
                        ));
                    }
                }
                let kind = args["kind"].as_str().unwrap_or_default();
                if !matches!(kind, "container" | "virtual-machine") {
                    return Err("args/kind: expected container or virtual-machine".to_string());
                }
                let pci = args["pci"].as_str().unwrap_or_default();
                let normalized = arca_metrics::normalize_pci(pci);
                let Some(object) = args.as_object_mut() else {
                    return Err("args: expected an object".to_string());
                };
                object.insert("pci".to_string(), Value::String(normalized));
            }
            Self::StorageAdd | Self::SnapshotCreate | Self::SnapshotDelete => {
                args = crate::storage::prepare(self, args)?;
            }
            // Every rule of a definition is checked here, and what the caller left out is written in, so the card
            // shows each limit and the approval binds it.
            Self::FunctionCreate => {
                args = crate::function::prepare(&args)?;
            }
            // The description is cut down to what the plan reads, so the proposal file, the propose answer and
            // plan_list never hold a context password or start script; the cut is the same on the stored args, so the
            // approved run binds the same text. The whole plan is made now, so a source Arca cannot move is refused
            // before the owner is asked, and the card shows what the run will do.
            Self::InstanceImport => {
                if let Some(source) = args.get("source").and_then(Value::as_str) {
                    let reduced = arca_vmimport::reduce(source)
                        .map_err(|error| format!("args/source: {error}"))?;
                    args["source"] = Value::String(reduced);
                }
                arca_vmimport::plan_of(&args)?;
            }
            Self::InstanceImportUndo => {
                let name = args["name"].as_str().unwrap_or_default();
                if !arca_vmimport::plan::instance_name_ok(name) {
                    return Err("args/name: expected an instance name".to_string());
                }
            }
            Self::GithubLink => args = crate::github_handlers::prepare_link(args)?,
            Self::OsUpdateApply => args = crate::os_update::prepare_args(args)?,
            _ => {}
        }
        Ok(args)
    }

    /// The arguments the owner is shown, in plain words. Every field of the verb's params schema has a row. A GPU action
    /// also names the card's product when the inventory knows it; [`Self::details`] leaves that out.
    pub fn details(self, args: &Value) -> Vec<ActionDetail> {
        self.details_with_gpu(args, None)
    }

    /// The same rows, with the card's product filled in for an attach or detach when the inventory knows it. For a
    /// `service_create` the same argument carries why its template is created stopped whatever the call says, when it
    /// is (`crate::service::template_stopped_reason`), for a deploy's removal the deploy's parts, and for a tenant's
    /// removal what the tenant holds ([`TenantHeld`]). The GPU row
    /// always carries the PCI address, so two identical cards are never confused, and the effect row never claims that a
    /// card shared by more than one container has isolated VRAM.
    pub fn details_with_gpu(self, args: &Value, gpu_product: Option<&str>) -> Vec<ActionDetail> {
        let text = |key: &str| args[key].as_str().unwrap_or_default();
        let row = |label: &str, value: &str| ActionDetail {
            label: label.to_string(),
            value: value.to_string(),
        };
        let rows = match self {
            Self::ServiceCreate => {
                let mut rows = vec![row("Name", text("name")), row("Template", text("template"))];
                if args.get("runtime").is_some() {
                    rows.push(row("Runtime", text("runtime")));
                }
                // A create at another build of the template's own image names its digest, as an update does.
                if args.get("digest").is_some() {
                    rows.push(row("Digest", text("digest")));
                }
                // Only a virtual machine on a host bridge names these.
                if args.get("bridge").is_some() {
                    rows.push(row("Host bridge", text("bridge")));
                }
                if args.get("mac").is_some() {
                    rows.push(row("MAC address", text("mac")));
                }
                rows.extend(service_access_rows(args));
                // The container's `raw.lxc`, whole (filled in from the template when the proposal is made), and a
                // plain-words row for each line that may loosen its isolation.
                if let Some(lines) = args.get("rawLxc") {
                    rows.push(row(RAW_LXC_LABEL, &list_words(lines)));
                    rows.extend(loosening_rows(lines));
                }
                if let Some(registry) = args["registry"].as_str() {
                    rows.push(row("Registry", &crate::registry::card_words(registry)));
                }
                // The row says what will happen, so the owner approves a stopped service knowingly: a create that
                // said `start: false`, and one whose template is created stopped whatever the call says (the reason
                // is read from the template when the proposal is made, and is not in its arguments).
                match (args.get("start").and_then(Value::as_bool), gpu_product) {
                    (Some(false), _) => rows.push(row("Start", start_words(false))),
                    (_, Some(reason)) => rows.push(row("Start", &stopped_words(reason))),
                    (Some(true), None) => rows.push(row("Start", start_words(true))),
                    (None, None) => {}
                }
                // One row for each setting the create replaces, with its value: a setting such as an address
                // decides where the new machine sends its credential, so the owner sees it before approving.
                for (key, value) in args["settings"].as_object().into_iter().flatten() {
                    for (label, words) in setting_rows(key, value) {
                        // A proposal never holds a longer value (`prepare` refuses one); the cut is for arguments
                        // that did not come through it.
                        rows.push(row(&label, &shown(&words, SETTING_ROW_MAX)));
                    }
                }
                rows
            }
            Self::GroupCreate => {
                let mut rows = vec![
                    row("Group", text("name")),
                    row("Group id", text("id")),
                    row("Mode", text("mode")),
                    row("Template", text("template")),
                    row("Coordinator", text("coordinator")),
                ];
                for member in args["members"].as_array().into_iter().flatten() {
                    let node = member["node"].as_str().unwrap_or_default();
                    let service = member["service"].as_str().unwrap_or_default();
                    let qualified = match member["tenant"].as_str() {
                        Some(tenant) => format!("{tenant}/{service}"),
                        None => service.to_string(),
                    };
                    rows.push(row("Member", &format!("{qualified} on {node}")));
                }
                if let Some(rollout) = args.get("rollout") {
                    rows.push(row("Rollout order", &setting_words(&rollout["order"])));
                    rows.push(row("Settle time", &format!("{} seconds", rollout["settleSeconds"])));
                }
                rows
            }
            Self::GroupRemove => vec![
                row("Group", text("name")),
                row("Group id", text("id")),
                row("Effect", "Only this node's group record is removed. Its service stays."),
            ],
            Self::ServiceRemove | Self::ServiceUnpublish | Self::ReachDisconnect => {
                vec![row("Name", text("name"))]
            }
            Self::ServiceUpdate if args.get("settings").is_some() => {
                let mut rows = vec![row("Name", text("name"))];
                for (key, change) in args["changes"]["settings"].as_object().into_iter().flatten() {
                    let old = change.get("old").map(Value::to_string).unwrap_or_else(|| "(unset)".into());
                    rows.push(row(&format!("Previous {key}"), &old));
                    rows.push(row(&format!("New {key}"), &change["new"].to_string()));
                }
                rows.push(row("Effect", "A running VM restarts after its settings change. A stopped VM stays stopped if it has never booted, or starts briefly for delivery and stops again."));
                rows
            }
            Self::ServiceUpdate => {
                let mut rows = vec![row("Name", text("name"))];
                // The app this approval is bound to, and the image it moves to: the grant is spent only on that app.
                if let Some(workload) = args.get("workload").and_then(Value::as_object) {
                    if let Some(id) = workload.get("id").and_then(Value::as_str).filter(|id| !id.is_empty()) {
                        rows.push(row("Workload", id));
                    }
                    if let Some(image) = workload
                        .get("image")
                        .and_then(Value::as_str)
                        .filter(|image| !image.is_empty())
                    {
                        rows.push(row("Image", image));
                    }
                }
                if let Some(follow) = args.get("follow").and_then(Value::as_bool) {
                    rows.push(row(
                        "Follow",
                        if follow {
                            "The node moves this service to Automagik's newest published server image by itself."
                        } else {
                            "The node leaves this service where it is."
                        },
                    ));
                }
                if let Some(on) = args.get("noNewPrivileges").and_then(Value::as_bool) {
                    rows.push(row(
                        "Effect",
                        &format!(
                            "Turns no-new-privileges {} for this service, as its template now says: a setuid or setcap binary inside it {} raise privileges. A running service is restarted, which interrupts it, and Arca puts the old setting back and restarts it again if it does not come back healthy; a stopped service takes the setting at its next start and is not restarted. Its image and its data are not touched, and nothing is erased.",
                            if on { "on" } else { "off" },
                            if on { "can no longer" } else { "can again" },
                        ),
                    ));
                }
                if args.get("digest").is_some() {
                    rows.push(row("Digest", text("digest")));
                }
                if let Some(seconds) = args.get("timeoutSeconds").and_then(Value::as_u64) {
                    rows.push(row("Health check", &format!("{seconds} seconds")));
                }
                if args.get("eraseData").and_then(Value::as_bool) == Some(true) {
                    rows.push(row("Erase data", ERASE_DATA_WORDS));
                }
                if args.get("withTemplate").and_then(Value::as_bool) == Some(true) {
                    rows.extend(template_rows("Template changes", &args["changes"]));
                    rows.push(row(
                        "Effect",
                        "Arca stops the service, rebuilds it from the new image, writes these settings into it and starts it once: one interruption for both. If its port does not answer, Arca puts back the old image and the old settings by itself. No secret value is shown here.",
                    ));
                }
                rows
            }
            Self::ServiceReconfigure if args.get("runtime").is_some() => {
                let mut rows = vec![
                    row("Service", text("name")),
                    row("Runtime", text("runtime")),
                    row("Effect", "The service stays stopped after switching. Each runtime retains its own data volume."),
                ];
                if let Some(changes) = args.get("changes") {
                    rows.extend(template_rows("Template changes", changes));
                }
                if args.get("runtimeTemplateDigest").is_some() {
                    rows.push(row("Template content", text("runtimeTemplateDigest")));
                }
                rows
            },
            Self::ServiceReconfigure => reconfigure_rows(args),
            Self::ServiceRebind => {
                let mut rows = vec![row("Name", text("name"))];
                for (label, key) in [("Old binding", "from"), ("Replacement", "to")] {
                    let state = &args["binding"][key];
                    rows.push(row(
                        label,
                        &format!(
                            "{}/{} UUID {}",
                            state["instance"]["project"].as_str().unwrap_or_default(),
                            state["instance"]["name"].as_str().unwrap_or_default(),
                            state["instance"]["uuid"].as_str().unwrap_or_default()
                        ),
                    ));
                    rows.push(row(
                        "Root pool",
                        state["root_pool"].as_str().unwrap_or_default(),
                    ));
                    let volume = &state["data_volume"];
                    rows.push(row(
                        "Data volume",
                        &if volume.is_null() {
                            "none".into()
                        } else {
                            format!(
                                "{}/{}/{}",
                                volume["project"].as_str().unwrap_or_default(),
                                volume["parent"].as_str().unwrap_or_default(),
                                volume["name"].as_str().unwrap_or_default()
                            )
                        },
                    ));
                }
                rows.push(row("Effect","Arca follows the replacement. No instance or volume is changed or deleted; the old backup stays unchanged."));
                rows
            }
            Self::TenantImageImport => vec![
                row("Fingerprint", text("fingerprint")),
                row("Project", text("project")),
                row("Tenant incarnation", text("tenantIncarnation")),
                row("Alias", text("alias")),
                row("Source properties", &args["properties"].to_string()),
                row("Destination image", &match args["destination"]["kind"].as_str() {
                    Some("absent") => "The tenant does not have this image yet. Copy it with the approved source properties.".into(),
                    Some("sameProperties") => "The tenant already has this image with the same properties. No image write; only add the alias if needed.".into(),
                    Some("differentProperties") => format!("The tenant already has this image with different properties; approving replaces them with: {}. Current properties: {}.", args["properties"], args["destination"]["properties"]),
                    _ => "The destination was not bound; make a new proposal.".into(),
                }),
                row("Destination alias", &args["destination"]["aliasTarget"].as_str().map_or_else(
                    || "The alias is absent.".into(), |target| format!("The alias already points at {target}; it is not replaced."))),
                row(
                    "Effect",
                    "Use this exact image from the node owner's image store in this tenant, with these source properties. Only the destination changes shown here are approved. No image or alias is deleted, even if a later step fails.",
                ),
            ],
            Self::ServiceImport => vec![
                row("Name", text("name")),
                row(
                    "Effect",
                    &format!(
                        "Arca takes over this service where it stands. It writes one key on the instance, user.arcakernel.entry = adopt-{}, and nothing else: the service is not stopped, moved or changed.",
                        text("name")
                    ),
                ),
            ],
            Self::ServiceRelease => vec![
                row("Name", text("name")),
                row(
                    "Effect",
                    "Arca gives this service back to the manager that created it. It clears the one key the import wrote and removes its own record: the service is not stopped, moved or changed.",
                ),
            ],
            Self::ServicePublish => vec![row("Name", text("name")), row("Reach", text("reach"))],
            Self::ServiceConnect | Self::ServiceDisconnect => {
                vec![row("Service", text("from")), row("To", text("to"))]
            }
            Self::PostgresCreate => {
                let mut rows = vec![row("Database", text("name")), row("Image", text("image"))];
                // A database made from the node's template is a service. The proposal names the template (the
                // kernel fills it in when the proposal is made), so the card says what the owner gets.
                if args.get("template").is_some() {
                    rows.push(row("Template", text("template")));
                    rows.extend(service_access_rows(args));
                    // What the node read from its template when the proposal was made: that it generates the
                    // password, or why the database is created stopped. The card claims neither without it.
                    let generated = gpu_product == Some(DATABASE_PASSWORD_GENERATED);
                    rows.push(row(
                        "Made as",
                        &database_service_words(text("template"), generated),
                    ));
                    if let Some(reason) = gpu_product.filter(|_| !generated) {
                        rows.push(row("Start", &stopped_words(reason)));
                    }
                } else {
                    let port_words = |value: &Value| {
                        let port = u16::try_from(value["port"].as_u64()?).ok()?;
                        (port != 0).then(|| format!("port {port}"))
                    };
                    let address_words = |value: &Value| {
                        let address = value["address"].as_str()?;
                        address.parse::<std::net::IpAddr>().ok()?;
                        Some(format!("{address} {}", port_words(value)?))
                    };
                    for (field, label) in [
                        ("destinations", "Private network"),
                        ("kernelAccess", "Kernel access"),
                        ("privatePort", "Private port"),
                    ] {
                        if let Some(value) = args.get(field) {
                            let asked = match field {
                                "destinations" => value.as_array().and_then(|values| {
                                    values
                                        .iter()
                                        .map(address_words)
                                        .collect::<Option<Vec<_>>>()
                                        .filter(|parts| !parts.is_empty())
                                        .map(|parts| parts.join(", "))
                                }),
                                "kernelAccess" => port_words(value),
                                _ if value.get("address").is_none() => port_words(value),
                                _ => address_words(value),
                            };
                            rows.push(row(label, &format!(
                                "Asked for: {}. Not used: this node makes its database from its configured image.",
                                asked.as_deref().unwrap_or("a value this card cannot show")
                            )));
                        }
                    }
                }
                rows
            }
            Self::GpuAttach | Self::GpuDetach => {
                let instance = text("instance");
                let project = text("project");
                let kind = text("kind");
                let pci = text("pci");
                let gpu = match gpu_product.filter(|product| !product.is_empty()) {
                    Some(product) => format!("{product} ({pci})"),
                    None => format!("GPU at {pci}"),
                };
                let shown_instance = if kind.is_empty() {
                    instance.to_string()
                } else {
                    format!("{instance} ({kind})")
                };
                let effect = match (self, kind) {
                    (Self::GpuAttach, "virtual-machine") => format!(
                        "{instance} takes the whole card while it runs; the host and every container lose it until {instance} stops."
                    ),
                    (Self::GpuAttach, _) => format!(
                        "Adds the card to {instance} as a physical GPU device. Its memory is shared with every other user of the card, not isolated."
                    ),
                    (_, "virtual-machine") => format!(
                        "Removes the card from {instance}; the VM no longer takes the whole card when it runs."
                    ),
                    _ => format!(
                        "Removes the card from {instance}; the container no longer sees it."
                    ),
                };
                vec![
                    row("Project", project),
                    row("Instance", &shown_instance),
                    row("GPU", &gpu),
                    row("Effect", &effect),
                ]
            }
            Self::StorageAdd | Self::SnapshotCreate | Self::SnapshotDelete => {
                crate::storage::details(self, args)
            }
            Self::InstanceStart | Self::InstanceStop | Self::InstanceRestart => {
                let instance = text("instance");
                let effect = match self {
                    Self::InstanceStart => {
                        format!("Starts {instance}. If it already runs, nothing changes.")
                    }
                    Self::InstanceStop => format!(
                        "Shuts {instance} down; everything it serves is unavailable until it is started again. If it is already stopped, nothing changes."
                    ),
                    _ => format!(
                        "Shuts {instance} down and starts it again; everything it serves is unavailable for a moment. If it is stopped, it is started."
                    ),
                };
                vec![
                    row("Project", text("project")),
                    row("Instance", instance),
                    row("Effect", &effect),
                ]
            }
            Self::TenantCreate => {
                let mut rows = Vec::new();
                if args.get("id").is_some() {
                    rows.push(row("Tenant", text("id")));
                }
                if let Some(label) = args["label"].as_str().filter(|label| arca_api::limits::tenant_label_ok(label)) {
                    rows.push(row("Label", label));
                }
                let caps = &args["caps"];
                if caps.is_object() {
                    let number = |key: &str| caps[key].as_u64().unwrap_or(0).to_string();
                    rows.push(row("Instances", &number("instances")));
                    rows.push(row("Containers", &number("containers")));
                    rows.push(row("Virtual machines", &number("virtualMachines")));
                    rows.push(row("CPUs", &number("cpu")));
                    rows.push(row("Memory", caps["memory"].as_str().unwrap_or_default()));
                    rows.push(row("Disk", caps["disk"].as_str().unwrap_or_default()));
                } else {
                    rows.push(row("Caps", "this node's defaults"));
                }
                rows
            }
            Self::PoolSet => arca_approval::pool_budget_rows(args).iter().map(|change| row(&change.label, &change.value)).collect(),
            Self::TenantCapsSet => {
                let mut rows = vec![row("Tenant", text("id"))];
                rows.extend(cap_change_rows(&args["changes"]));
                rows
            }
            // What the tenant holds as the removal is proposed: the owner sees what goes, and not only a random id.
            Self::TenantRemove => {
                let mut rows = vec![row("Tenant", text("id"))];
                match TenantHeld::read(gpu_product) {
                    Some(held) => {
                        rows.push(row("Address block", &held.block));
                        rows.push(row("Made", &made_words(held.made_ms)));
                        rows.push(row(
                            "Services",
                            &format!(
                                "As of {}, when this was proposed: {}",
                                made_words(held.read_ms),
                                held.services_words()
                            ),
                        ));
                    }
                    None => rows.push(row("Services", "read when the removal runs")),
                }
                rows.push(row("Effect", TENANT_REMOVE_EFFECT));
                rows
            }
            Self::FunctionCreate => crate::function::create_rows(args)
                .iter()
                .map(|(label, value)| row(label, &shown(value, 4096)))
                .collect(),
            Self::FunctionRemove => vec![
                row("Function", text("name")),
                row(
                    "Effect",
                    "Stops the run that is going, if one is, and deletes the function with its secrets. Its lines in the run log are kept.",
                ),
            ],
            // What the host drifted from, read when the proposal was made: the owner sees what is put back.
            Self::HostNetworkRestore => vec![
                row("Host", "this host's forwarding and firewall rules"),
                row("Now", gpu_product.unwrap_or("read when the restore runs")),
                row(
                    "Effect",
                    "Sets IP forwarding as the host's declared file says, adds the firewall rules that let the declared bridges' containers reach out, and sets the FORWARD policy the file records. No container and nothing in Arca's own state changes.",
                ),
            ],
            // What the frozen plan holds, read from its plan file when the proposal was made: a row per instance,
            // the transport, the credential and the rollback.
            Self::InstanceMove => {
                let mut rows = vec![row("Plan", text("plan")), row("Target", text("target"))];
                match crate::instance_move::fact_rows(gpu_product) {
                    Some(fact) => rows.extend(fact.iter().map(|(label, value)| row(label, value))),
                    None => {
                        for one in args["instances"].as_array().into_iter().flatten() {
                            rows.push(row(
                                &format!(
                                    "Move {}/{}",
                                    one["project"].as_str().unwrap_or_default(),
                                    one["name"].as_str().unwrap_or_default()
                                ),
                                "as the plan says",
                            ));
                        }
                    }
                }
                rows
            }
            Self::InstanceMoveFinish => {
                let mut rows = vec![row("Move", text("move"))];
                match crate::instance_move::fact_rows(gpu_product) {
                    Some(fact) => rows.extend(fact.iter().map(|(label, value)| row(label, value))),
                    None => rows.push(row(
                        "Delete",
                        "the move's verified source instances and their custom volumes on this host",
                    )),
                }
                rows
            }
            Self::ReachConnect => vec![
                row("Name", text("name")),
                row("Connector", "Tailscale"),
                row(
                    "Effect",
                    "Create the connector, link it to this node's edge and start it. Sign in as the owner after approving; the sign-in link is never shown to an assistant. The connector gives up after 10 minutes without sign-in; restart it to try again.",
                ),
            ],
            Self::IngressSetup => {
                let create = &args[crate::handlers::ingress::EDGE_CREATE];
                let mut rows = vec![row(
                    "Edge",
                    args["edge_name"].as_str().unwrap_or("Existing node edge"),
                )];
                rows.extend(service_access_rows(create));
                if let Some(registry) = create["registry"].as_str() {
                    rows.push(row("Registry", &crate::registry::card_words(registry)));
                }
                if let Some(host) = args["tailnet_hostname"].as_str().or(args["tailnet"]["hostname"].as_str()) {
                    rows.push(row("Embedded Tailscale hostname", host));
                }
                if let Some(account) = args["cloudflare"]["account_id"].as_str() {
                    rows.extend([
                        row("Cloudflare account", account),
                        row("Cloudflare tunnel", args["cloudflare"]["tunnel_id"].as_str().unwrap_or_default()),
                        row("Cloudflare connector", args["cloudflare"]["connector_name"].as_str().unwrap_or("Reuse the linked connector or create tunnel")),
                        row("Internal HTTP port", &args["cloudflare"]["internal_port"].as_u64().unwrap_or(8080).to_string()),
                    ]);
                }
                let effect = if create.is_object() {
                    "Create the edge stopped with its private HTTPS port and configure the requested listeners. The Cloudflare connector reaches the edge only. Set credentials separately."
                } else {
                    "Configure the requested listeners on the existing edge. The Cloudflare connector reaches the edge only. Set credentials separately."
                };
                rows.push(row("Effect", effect));
                rows
            }
            Self::RouteAdd => {
                let reach = args["reach"]
                    .as_str()
                    .and_then(crate::route::Reach::parse)
                    .unwrap_or(crate::route::Reach::Private);
                let project = match text("project") {
                    "" => arca_netproject::PROJECT,
                    project => project,
                };
                let (edge, switch_note) = match gpu_product {
                    Some(fact) => match fact.split_once('\n') {
                        Some((edge, note)) => (edge, Some(note)),
                        None => (fact, None),
                    },
                    None => ("read when the route is added", None),
                };
                let mut rows = vec![
                    row(
                        "Address",
                        &format!("https://{}", text("hostname").to_ascii_lowercase()),
                    ),
                    row("Instance", text("instance")),
                    row("Project", project),
                    row("Port", &args["port"].to_string()),
                    row("Reach", reach.words()),
                    row("Edge", edge),
                    row(
                        "Effect",
                        "The edge passes requests to the backend on this port. A Firecracker workspace opens that port to the edge's IPv4. Firecracker apps and functions use the node router directly for private reach or through the edge for public and tailnet HTTPS. Cloudflare serves HTTPS for a tunneled public route, Tailscale supplies certificates for embedded routes under .ts.net, and the edge obtains all other certificates through Cloudflare DNS-01 unless a certificate row says otherwise. Adding an address that already has a route moves it here, with the kind of certificate it has.",
                    ),
                ];
                if args.get("pathPrefix").is_some() {
                    rows.push(row("Path prefix", text("pathPrefix")));
                }
                match args["certificate"].as_str() {
                    Some(crate::route::TLS_ALPN) => {
                        rows.push(row(
                            "Certificate",
                            "From the public certificate authority Let's Encrypt, which connects to this address on port 443 (TLS-ALPN-01). The route is served there directly, also when a Cloudflare tunnel is configured. The domain's owner points one DNS record at this node; until it reaches this edge nothing is asked. Arca checks that the name leads here, not who owns the domain: a wildcard record of another tenant's domain leads here too. The name appears in the public certificate logs.",
                        ));
                        if let Some(note) = switch_note {
                            rows.push(row("Existing route", note));
                        }
                    }
                    Some(_) => rows.push(row(
                        "Certificate",
                        "Through Cloudflare or, under .ts.net, Tailscale.",
                    )),
                    None => {}
                }
                if args["adopt_unmanaged_dns"] == true {
                    rows.push(row(
                        "Cloudflare DNS",
                        "Adopt the existing unmanaged CNAME for this hostname if present, and point it to this node's tunnel.",
                    ));
                }
                rows
            }
            Self::RouteRemove => vec![
                row(
                    "Address",
                    &format!("https://{}", text("hostname").to_ascii_lowercase()),
                ),
                row(
                    "Edge",
                    gpu_product.unwrap_or("read when the route is removed"),
                ),
                row(
                    "Effect",
                    "The edge stops serving this address. For a Firecracker workspace, Arca removes the edge's grant for this port when its last route is removed.",
                ),
            ],
            // The plan's rows, with the node's fact (the `Ceph` row: the source's cluster and the target's) after the
            // last disk.
            Self::InstanceImport => match arca_vmimport::plan_of(args) {
                Ok(plan) => {
                    let mut rows = plan.card();
                    let at = rows
                        .iter()
                        .rposition(|(label, _)| label.starts_with("Disk"))
                        .map_or(rows.len(), |last| last + 1);
                    let fact = crate::instance_move::fact_rows(gpu_product).unwrap_or_default();
                    rows.splice(at..at, fact);
                    rows.into_iter()
                        .map(|(label, value)| row(&label, &shown(&value, 1200)))
                        .collect()
                }
                Err(why) => vec![row("Source", &shown(&why, 400))],
            },
            Self::GithubLink => crate::github_handlers::link_rows(args)
                .into_iter()
                .map(|(label, value)| row(label, &shown(&value, 400)))
                .collect(),
            Self::OsUpdateApply => crate::os_update::details(args)
                .into_iter()
                .map(|(label, value)| row(&label, &shown(&value, 400)))
                .collect(),
            Self::InstanceImportUndo => vec![
                row("Instance", text("name")),
                row("Project", text("project")),
                row(
                    "Effect",
                    "Stops the imported VM at once and deletes it, with the volumes and the network ACLs it names that an import made. Only a VM that carries the import mark is touched. The source in the outside hypervisor is not touched.",
                ),
            ],
            Self::DeployRemove => vec![
                row("Deploy", text("deploy")),
                // What the deploy holds as the proposal is made: the owner sees each part he approves the removal of.
                row("Parts", gpu_product.unwrap_or("read when the removal runs")),
                row(
                    "Effect",
                    "Deletes every service this deploy created in the tenant, with its data. Nothing else of the tenant is touched.",
                ),
            ],
        };
        // An action inside a tenant says so.
        let mut rows = rows;
        if !matches!(self, Self::TenantCreate | Self::TenantRemove)
            && let Some(tenant) = args.get("tenant").and_then(Value::as_str)
        {
            rows.push(row("Tenant", tenant));
        }
        // A create inside a deploy says so: the deploy is part of what the approval binds.
        if self != Self::DeployRemove
            && let Some(deploy) = args.get("deploy").and_then(Value::as_str)
        {
            rows.push(row("Deploy", deploy));
        }
        // What the node read from the template when a create was proposed, and filled in. They close the card: the
        // image, the row a person reads (a database's card has it second already), and last the fingerprint of the
        // template's content, which the create is held to.
        let template_args = if self == Self::IngressSetup {
            &args[crate::handlers::ingress::EDGE_CREATE]
        } else {
            args
        };
        if matches!(
            self,
            Self::ServiceCreate | Self::ReachConnect | Self::IngressSetup
        ) && let Some(image) = template_args["image"].as_str()
        {
            rows.push(row("Image", &image_words(image)));
        }
        if matches!(
            self,
            Self::ServiceCreate | Self::PostgresCreate | Self::ReachConnect | Self::IngressSetup
        ) && let Some(digest) = template_args["templateDigest"].as_str()
        {
            rows.push(row("Template content", &template_content_words(digest)));
        }
        rows
    }

    /// The same sentence, with what the node read when the proposal was made ([`Self::details_with_gpu`]'s second
    /// argument). Only a tenant's removal says more with it: the tenant's block, when it was made, and what it holds.
    pub fn summary_with(self, args: &Value, fact: Option<&str>) -> String {
        match (self, TenantHeld::read(fact)) {
            (Self::TenantRemove, Some(held)) => format!(
                "Remove the tenant {} ({}, made {}) and everything in it when the removal runs, services made after this proposal included; at {} it held {}",
                args["id"].as_str().unwrap_or_default(),
                held.block,
                made_words(held.made_ms),
                made_words(held.read_ms),
                held.count_words()
            ),
            _ => self.summary(args),
        }
    }

    /// A sentence in the owner's words, built only from fields the schema has already checked. It names the arguments
    /// that decide what the action does; the exact values are in [`ActionKind::details`].
    pub fn summary(self, args: &Value) -> String {
        let text = |key: &str| args[key].as_str().unwrap_or_default();
        let sentence = match self {
            // Only a virtual machine on a host bridge names a bridge, and a proposal for one always does: a bridge left out
            // on a bridged node is filled in when the proposal is made.
            Self::ServiceCreate if args.get("bridge").is_some() => format!(
                "Create the virtual machine {} from template {} on the host bridge {}",
                text("name"),
                text("template"),
                text("bridge")
            ),
            Self::ServiceCreate => format!(
                "Create the service {} from template {}",
                text("name"),
                text("template")
            ),
            Self::ServiceRemove => format!("Remove the service {}", text("name")),
            Self::GroupCreate => format!("Record this node's membership in group {}", text("name")),
            Self::GroupRemove => format!("Remove this node's record for group {}", text("name")),
            Self::ServiceUpdate if args.get("settings").is_some() => {
                format!("Update settings of the VM service {}", text("name"))
            }
            Self::ServiceUpdate if args.get("eraseData").and_then(Value::as_bool) == Some(true) => {
                format!(
                    "Update the service {} and ERASE ALL OF ITS DATA",
                    text("name")
                )
            }
            Self::ServiceUpdate if args.get("noNewPrivileges").is_some() => {
                format!(
                    "Turn no-new-privileges {} for the service {} (restarting it if it runs)",
                    if args["noNewPrivileges"].as_bool() == Some(true) {
                        "on"
                    } else {
                        "off"
                    },
                    text("name")
                )
            }
            Self::ServiceUpdate if args.get("follow").is_some() => {
                format!(
                    "Change whether the service {} follows Automagik's releases",
                    text("name")
                )
            }
            Self::ServiceUpdate
                if args.get("withTemplate").and_then(Value::as_bool) == Some(true) =>
            {
                format!(
                    "Update the service {} to a new image and make it what its template says now: {} (one restart)",
                    text("name"),
                    reconfigure_count(&args["changes"])
                )
            }
            Self::ServiceUpdate => format!("Update the service {} to a new image", text("name")),
            Self::ServiceReconfigure if args.get("runtime").is_some() => {
                format!(
                    "Switch service {} to the {} runtime",
                    text("name"),
                    text("runtime"),
                )
            }
            Self::ServiceReconfigure => {
                let changes = &args["changes"];
                if is_hot_data_size_only(changes) {
                    let how = if is_data_size_sync(changes) {
                        "updating the record without restarting it"
                    } else {
                        "online without restarting it"
                    };
                    format!(
                        "Reconfigure the service {} as its template says now: {} ({how})",
                        text("name"),
                        reconfigure_count(changes)
                    )
                } else {
                    format!(
                        "Reconfigure the service {} as its template says now: {} (restarting it once if it runs)",
                        text("name"),
                        reconfigure_count(changes)
                    )
                }
            }
            Self::ServiceRebind => format!(
                "Re-bind service {} to its observed replacement and storage",
                text("name")
            ),
            Self::ServiceImport => format!(
                "Import the service {}, which another manager created, where it stands",
                text("name")
            ),
            Self::ServiceRelease => format!(
                "Release the imported service {} back to the manager that created it",
                text("name")
            ),
            Self::ServicePublish => {
                format!(
                    "Publish the service {} on the owner's tailnet",
                    text("name")
                )
            }
            Self::ServiceUnpublish => format!("Unpublish the service {}", text("name")),
            Self::ServiceConnect => {
                format!("Connect the service {} to {}", text("from"), text("to"))
            }
            Self::ServiceDisconnect => format!(
                "Disconnect the service {} from {}",
                text("from"),
                text("to")
            ),
            // The image is in the card's Details; the sentence says what the owner gets.
            Self::PostgresCreate => format!("Create a Postgres database called {}", text("name")),
            Self::GpuAttach if !text("project").is_empty() => format!(
                "Attach the GPU at {} to instance {} in project {}",
                text("pci"),
                text("instance"),
                text("project")
            ),
            Self::GpuAttach => format!(
                "Attach the GPU at {} to instance {}",
                text("pci"),
                text("instance")
            ),
            Self::GpuDetach if !text("project").is_empty() => format!(
                "Detach the GPU at {} from instance {} in project {}",
                text("pci"),
                text("instance"),
                text("project")
            ),
            Self::GpuDetach => format!(
                "Detach the GPU at {} from instance {}",
                text("pci"),
                text("instance")
            ),
            Self::StorageAdd | Self::SnapshotCreate | Self::SnapshotDelete => {
                crate::storage::summary(self, args)
            }
            Self::InstanceStart | Self::InstanceStop | Self::InstanceRestart => {
                let word = match self {
                    Self::InstanceStart => "Start",
                    Self::InstanceStop => "Stop",
                    _ => "Restart",
                };
                format!(
                    "{word} the instance {} in project {}",
                    text("instance"),
                    text("project")
                )
            }
            Self::PoolSet => format!("Set CX pool {} budget", text("pool")),
            Self::TenantCapsSet => format!(
                "Change caps for tenant {}: {}",
                text("id"),
                change_words(cap_change_rows(&args["changes"]))
            ),
            Self::TenantCreate if args.get("caps").is_some() => {
                "Create a tenant with caps above this node's defaults".to_string()
            }
            Self::TenantCreate => "Create a tenant".to_string(),
            Self::TenantImageImport => {
                format!("Import image {} as {}", text("fingerprint"), text("alias"))
            }
            Self::TenantRemove => format!("Remove the tenant {} and everything in it", text("id")),
            Self::DeployRemove => {
                format!("Remove everything the deploy {} created", text("deploy"))
            }
            Self::FunctionCreate => crate::function::create_summary(args),
            Self::FunctionRemove => format!("Remove the function {}", text("name")),
            Self::HostNetworkRestore => {
                "Put this host's forwarding and firewall rules back as its declared file says"
                    .to_string()
            }
            Self::InstanceMove => {
                let count = args["instances"].as_array().map_or(0, Vec::len);
                if count == 1 {
                    format!(
                        "Move the instance {}/{} to {}",
                        args["instances"][0]["project"].as_str().unwrap_or_default(),
                        args["instances"][0]["name"].as_str().unwrap_or_default(),
                        text("target")
                    )
                } else {
                    format!("Move {count} instances to {}", text("target"))
                }
            }
            Self::InstanceMoveFinish if args.get("keep").is_some() => format!(
                "Keep the copy on the {} of what the move {} holds",
                text("keep"),
                text("move")
            ),
            Self::InstanceMoveFinish => format!(
                "Finish the move {}: delete its sources on this host",
                text("move")
            ),
            Self::ReachConnect => format!("Connect this node to Tailscale with {}", text("name")),
            Self::ReachDisconnect => format!(
                "Disconnect and erase the connector {}. Remove the machine's remaining entry in Tailscale's admin page yourself",
                text("name")
            ),
            Self::IngressSetup => "Configure this node’s ingress".into(),
            Self::RouteAdd => format!(
                "Serve https://{} from the instance {} on port {}",
                text("hostname").to_ascii_lowercase(),
                text("instance"),
                args["port"]
            ),
            Self::RouteRemove => format!(
                "Stop serving https://{}",
                text("hostname").to_ascii_lowercase()
            ),
            Self::InstanceImport => match arca_vmimport::plan_of(args) {
                Ok(plan) => plan.summary(),
                Err(_) => format!(
                    "Move a VM from an outside hypervisor into the instance {} in project {}",
                    text("name"),
                    text("project")
                ),
            },
            Self::InstanceImportUndo => format!(
                "Undo the import of the instance {} in project {}: stop and remove it",
                text("name"),
                text("project")
            ),
            Self::GithubLink => crate::github_handlers::link_summary(args),
            Self::OsUpdateApply => crate::os_update::summary(args),
        };
        let says_service_access = self == Self::ServiceCreate
            || (self == Self::PostgresCreate && args.get("template").is_some());
        // A service that can call the kernel is named as one.
        let sentence = if says_service_access && args.get("kernelAccess").is_some() {
            format!("{sentence} with access to this node's kernel")
        } else {
            sentence
        };
        // A service with a port on one host address is named as one.
        let sentence = if says_service_access && args.get("privatePort").is_some() {
            format!("{sentence}, with a port on one of this node's private addresses")
        } else {
            sentence
        };
        // A service that may reach a private address through the node is named as one.
        let sentence = if says_service_access && args.get("destinations").is_some() {
            format!("{sentence}, with a way through this node to a private address")
        } else {
            sentence
        };
        // A service created stopped is named as one: nothing of it runs until it is started.
        let sentence =
            if self == Self::ServiceCreate && args.get("start") == Some(&Value::Bool(false)) {
                format!("{sentence} and leave it stopped")
            } else {
                sentence
            };
        match args.get("tenant").and_then(Value::as_str) {
            Some(tenant) if !matches!(self, Self::TenantCreate | Self::TenantRemove) => {
                format!("{sentence}, in tenant {tenant}")
            }
            _ => sentence,
        }
    }
}

/// The `Effect` row of a tenant's removal.
/// The removal deletes what the tenant holds when it runs, not what the card listed: a service made after the proposal
/// goes too, and the row says so.
const TENANT_REMOVE_EFFECT: &str = "Deletes every service of this tenant as it stands when the removal runs, with its data, services made after this proposal included, and then the tenant's project.";

/// The most services a tenant's card names one by one: the most instances a tenant may hold. A record past it is
/// counted, not named.
pub const TENANT_SERVICES_NAMED: usize = 16;

/// What a tenant held when its removal was proposed, read from the node's records: its block, when it was made, its
/// services, and when they were read. The card says the list is as of that time: the removal deletes what the tenant
/// holds when it runs. It travels to the card as the text [`Self::fact`] writes, and a text that does not read back as one
/// gives the card that says it is read when the removal runs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TenantHeld {
    pub block: String,
    pub made_ms: u64,
    pub read_ms: u64,
    pub services: Vec<HeldService>,
}

/// One service of a tenant, as its removal's card names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HeldService {
    pub name: String,
    pub vm: bool,
    pub database: bool,
}

impl TenantHeld {
    /// The text the card is built from.
    pub fn fact(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    fn read(fact: Option<&str>) -> Option<Self> {
        serde_json::from_str(fact?).ok()
    }

    /// `3 services, 1 of them a database`, `1 service`, `no service`.
    fn count_words(&self) -> String {
        let services = match self.services.len() {
            0 => return "no service".to_string(),
            1 => "1 service".to_string(),
            n => format!("{n} services"),
        };
        match self.services.iter().filter(|one| one.database).count() {
            0 => services,
            1 if self.services.len() == 1 => format!("{services}, a database"),
            1 => format!("{services}, 1 of them a database"),
            n => format!("{services}, {n} of them databases"),
        }
    }

    /// The services by name, each with its kind, in name order: `orders (database), web (container)`. Past
    /// [`TENANT_SERVICES_NAMED`] the rest are counted.
    fn services_words(&self) -> String {
        if self.services.is_empty() {
            return "none".to_string();
        }
        let mut named: Vec<String> = self
            .services
            .iter()
            .map(|one| {
                let kind = if one.database {
                    "database"
                } else if one.vm {
                    "virtual machine"
                } else {
                    "container"
                };
                format!("{} ({kind})", shown(&one.name, 64))
            })
            .collect();
        named.sort();
        let more = named.len().saturating_sub(TENANT_SERVICES_NAMED);
        named.truncate(TENANT_SERVICES_NAMED);
        let mut words = named.join(", ");
        if more > 0 {
            words.push_str(&format!(", and {more} more"));
        }
        words
    }
}

/// An instant as a card says it: `2026-11-12 10:31 UTC`.
fn made_words(ms: u64) -> String {
    let iso = crate::handlers::iso_utc(ms);
    format!("{} {} UTC", &iso[..10], &iso[11..16])
}

/// The access rows shared by service and template-database cards. No facts means no extra row.
fn service_access_rows(args: &Value) -> Vec<ActionDetail> {
    let row = |label: &str, value: &str| ActionDetail {
        label: label.into(),
        value: value.into(),
    };
    let mut rows = Vec::new();
    // The template gives this service access to the kernel. The proposal names it (it is filled in from
    // the template when the proposal is made), so the approval binds it and the card says it in words.
    if let Some(port) = args["kernelAccess"]["port"].as_u64() {
        rows.push(row("Kernel access", &kernel_access_words(port)));
    }
    // The template asks for whole cards on the host's own kernel. The proposal names them the same way.
    if let Some(cards) = args.get("gpus") {
        rows.push(row("NVIDIA cards", &gpus_words(cards)));
    }
    // The template publishes a port on one host address of this node. The proposal names it (it is filled
    // in when the proposal is made), so the approval binds it and the card says it.
    if let (Some(address), Some(port)) = (
        args["privatePort"]["address"].as_str(),
        args["privatePort"]["port"].as_u64(),
    ) {
        rows.push(row("Private port", &private_port_words(address, port)));
    }
    // This node's config lets the service reach a private address. The proposal names it (it is filled
    // in from the config when the proposal is made), so the approval binds it and the card says it.
    if args.get("destinations").is_some() {
        rows.push(row(
            "Private network",
            &destinations_words(&args["destinations"]),
        ));
    }
    rows
}

/// The `Kernel access` row of a `service_create` whose template declares `kernelAccess`, in the owner's words.
pub fn kernel_access_words(port: u64) -> String {
    format!(
        "Yes: this service can call this node's kernel from inside, at http://127.0.0.1:{port}/mcp, with whatever token it is given. The token's scope and tool list decide what it may do, and a call without a token is refused."
    )
}

/// The `NVIDIA cards` row of a `service_create` for a GPU service, in the owner's words.
pub fn gpus_words(cards: &Value) -> String {
    let cards = match cards.as_u64() {
        Some(1) => "1 whole card".to_string(),
        Some(n) => format!("{n} whole cards"),
        None => "every card of this node".to_string(),
    };
    format!(
        "{cards}, held while the service runs. It is a container on this node's own kernel and NVIDIA driver, not a virtual machine: a flaw in either could let it reach the node. It starts cold: no snapshot, no move."
    )
}

/// The `Private port` row of a `service_create` whose template publishes a port on a host address, in the owner's
/// words.
pub fn private_port_words(address: &str, port: u64) -> String {
    format!(
        "Yes: tcp port {port} of this service listens on this node's address {address} only, and not on every address of this node. Any machine that can send packets to {address} can connect to it, a peer node over the private link and also a neighbour on another network of this node that routes to that address through the node; this node's firewall decides beyond that. The service's own network rules do not stand between that address and the port."
    )
}

/// The destinations of a `service_create`, as a list in words: `10.1.2.3 on tcp port 443 and 10.1.2.4 on tcp port 22`.
/// A value that is not a list of addresses and ports is said to be one, so a card never shows nothing for it.
pub fn destinations_list(destinations: &Value) -> String {
    let parts: Vec<String> = destinations
        .as_array()
        .into_iter()
        .flatten()
        .map(
            |one| match (one["address"].as_str(), one["port"].as_u64()) {
                (Some(address), Some(port)) => format!("{address} on tcp port {port}"),
                _ => "a destination that cannot be read".to_string(),
            },
        )
        .collect();
    match parts.as_slice() {
        [] => "no address".to_string(),
        [one] => one.clone(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

/// The card's `Image` row for the image a proposal names ([`crate::service::template_image`]): the image by its
/// digest, or its bare name with the words that say it has none, and after it the version a virtual machine runs.
pub fn image_words(image: &str) -> String {
    let (boots, version) = match image.split_once(crate::service::IMAGE_RUNNING) {
        Some((boots, version)) => (boots, Some(version)),
        None => (image, None),
    };
    let mut words = boots.to_string();
    if !boots.contains("@sha256:") {
        words.push_str(NO_DIGEST);
    }
    if let Some(version) = version {
        words.push_str(&format!(", running {version}"));
    }
    words
}

/// What an `Image` row says of an image a template names without a digest.
const NO_DIGEST: &str =
    " (no digest: Incus takes what that name gives when the service is created)";

/// The card's last row for a create from a template: the fingerprint of the template's content as the node held it
/// when the proposal was made, whole, and what it means.
pub fn template_content_words(digest: &str) -> String {
    format!(
        "{digest}. Arca creates this only if the template on the node is still exactly this one."
    )
}

/// The longest `uses` line a card shows.
const USES_MAX: usize = 512;

/// The card's `Uses` line for a create from `template`: what the new service takes of this node, read from the template
/// the proposal's fingerprint binds. A container runs at Arca's service profile's share of CPUs and memory where its
/// template sets no limit of its own, so the line names that share and says it is the default. A container's root disk
/// uses the template's root size when set. Otherwise it has the tenant profile's fixed size in a tenant (`in_tenant`),
/// or takes the disk its files need on the node.
pub fn uses_words(template: &crate::service::Template, in_tenant: bool) -> String {
    use arca_netproject::tenant::{CONTAINER_ROOT_SIZE, PROFILE_CPU, PROFILE_MEMORY};
    let limits = template.limits.as_ref();
    let cpu = limits.and_then(|limits| limits.cpu.as_deref());
    let memory = limits.and_then(|limits| limits.memory.as_deref());
    let cpus = |count: &str| {
        if count == "1" {
            "1 CPU".to_string()
        } else {
            format!("{count} CPUs")
        }
    };
    let data = template
        .data
        .as_ref()
        .map(|data| match data.size.as_deref() {
            Some(size) => format!("a {size} disk for its data"),
            None => "the disk its data takes".to_string(),
        });
    if template.is_vm() {
        let cpu = cpu.map_or_else(|| "what it needs of this node's CPUs".to_string(), cpus);
        let memory = memory.map_or_else(
            || "what it needs of this node's memory".to_string(),
            |memory| format!("{memory} of memory"),
        );
        let root = template.root_size.as_deref().map_or_else(
            || "the disk its files take".to_string(),
            |size| format!("a {size} disk"),
        );
        return format!("{cpu}, {memory} and {root}.");
    }
    // The service profile's share, which a container takes where its template states none: the node's own profile and
    // a tenant's state the same.
    let default_cpu = PROFILE_CPU.to_string();
    let note = match (cpu, memory) {
        (None, None) => " (Arca's default for a service)",
        (None, Some(_)) => " (the CPUs are Arca's default for a service)",
        (Some(_), None) => " (the memory is Arca's default for a service)",
        (Some(_), Some(_)) => "",
    };
    let share = format!(
        "Up to {} and {} of memory{note}",
        cpus(cpu.unwrap_or(&default_cpu)),
        memory.unwrap_or(PROFILE_MEMORY)
    );
    let root = if let Some(size) = template.root_size.as_deref() {
        format!("a {size} disk")
    } else if in_tenant {
        format!("a {CONTAINER_ROOT_SIZE} disk")
    } else {
        "the disk its files take".to_string()
    };
    match data {
        Some(data) => format!("{share}, {root}, and {data}."),
        None => format!("{share}, and {root}."),
    }
}

/// What the card of a template database is told, in place of a stopped reason, when the node's template generates
/// the database's password. No stopped reason reads so.
pub const DATABASE_PASSWORD_GENERATED: &str = "generated";

/// The card's words for a database made from the node's template `template`: what the owner gets, and what can be done
/// with it afterwards, in the owner's words. They say the password is generated only when `generated`: when the node read its template and
/// the template generates it.
pub fn database_service_words(template: &str, generated: bool) -> String {
    let password = if generated {
        ", with the password that template generates; Arca keeps it"
    } else {
        ""
    };
    format!(
        "A service from this node's {template} template{password}. Your assistant can connect it to your other services, and removing that service deletes the database with its data."
    )
}

/// The `Private network` row of a `service_create` whose service this node's config gives a destination, in the
/// owner's words. It names the address and the port, and that the node's NAT makes the service's packets the node's
/// own: an allowlist at the destination that admits the node admits every process of the service.
pub fn destinations_words(destinations: &Value) -> String {
    format!(
        "Yes: this service, and everything that runs in it, can reach {} through this node, and is seen there as this node itself: whatever trusts this node's address there trusts everything in this service. Every other private address stays closed.",
        destinations_list(destinations)
    )
}

/// What a `service_create` proposal's `start` means, in the owner's words.
pub fn start_words(start: bool) -> &'static str {
    if start {
        "Yes: it is started once it is created"
    } else {
        "No: it is created stopped, and can be started later"
    }
}

/// The `Start` row of a `service_create` whose template is created stopped whatever the call says: `reason` finishes
/// "it is created stopped because".
pub fn stopped_words(reason: &str) -> String {
    format!("{STOPPED_BECAUSE}{reason}{STOPPED_THEN}")
}

/// How every [`stopped_words`] row ends.
const STOPPED_THEN: &str = "; it can be started later";

/// How every [`stopped_words`] row begins.
const STOPPED_BECAUSE: &str = "No: it is created stopped because ";

/// The longest environment value a reconfigure card shows in one row. A longer one ends in an ellipsis; the approval
/// binds the whole value all the same.
pub const ENV_ROW_MAX: usize = 1024;

/// How many changes a reconfigure's `changes` holds, in words: `3 environment values added, 1 changed, 1 removed; 2
/// secrets; the ports; the low-level container settings`, or `no change`.
fn reconfigure_count(changes: &Value) -> String {
    let rows = |section: &str| changes[section].as_array().cloned().unwrap_or_default();
    let count =
        |rows: &[Value], change: &str| rows.iter().filter(|row| row["change"] == change).count();
    let mut parts = Vec::new();
    let environment = rows("environment");
    if !environment.is_empty() {
        let mut said = Vec::new();
        for change in ["added", "changed", "removed"] {
            let n = count(&environment, change);
            if n > 0 {
                said.push(format!("{n} {change}"));
            }
        }
        parts.push(format!(
            "environment value{} {}",
            if environment.len() == 1 { "" } else { "s" },
            said.join(", ")
        ));
    }
    let secrets = rows("secrets");
    if !secrets.is_empty() {
        parts.push(format!(
            "{} secret{}",
            secrets.len(),
            if secrets.len() == 1 { "" } else { "s" }
        ));
    }
    if changes.get("ports").is_some() {
        parts.push("its ports".to_string());
    }
    let limits = cap_change_rows(&changes["limits"]);
    if !limits.is_empty() {
        parts.push(change_words(limits));
    }
    if let Some(size) = changes.get("dataSize") {
        let from = size["from"].as_str().unwrap_or("default");
        let to = size["to"].as_str().unwrap_or_default();
        if is_data_size_sync(changes) {
            parts.push(format!("Data volume (record sync): {from} -> {to}"));
        } else {
            parts.push(format!("Data volume: {from} -> {to}"));
        }
    }
    if changes.get("rawLxc").is_some() || changes.get("noNewPrivileges").is_some() {
        parts.push("its low-level container settings".to_string());
    }
    if changes.get("entrypoint").is_some() {
        parts.push("its entrypoint".to_string());
    }
    if changes.get("ephemeralMounts").is_some() {
        parts.push("its ephemeral mounts".to_string());
    }
    if changes.get("runTmpfs").is_some() {
        parts.push("its /run".to_string());
    }
    if changes.get("inference").is_some() {
        parts.push("whether it is an inference engine".to_string());
    }
    if parts.is_empty() {
        "no change".to_string()
    } else {
        parts.join("; ")
    }
}

/// The label of the card row that says a container's `/run` changes.
pub const RUN_TMPFS_LABEL: &str = "/run";
/// What a reconfigure's card says when a container's `/run` becomes memory.
pub const RUN_TO_MEMORY: &str = "/run becomes memory, restart once: a secret staged there never touches the disk. What the image keeps in /run is read first and removed from the container's disk (a running service is stopped and started for it, a stopped one has it from its next start), unless an entry there is not root's: a non-root image keeps its own directory there and needs it, so /run is then left on the disk as it is, and the answer says run: disk. Other images may need their files in /run too: the template says runTmpfs: false for one. It holds what the service writes there, counted in the service's memory limit when the template sets one";
/// What a reconfigure's card says when a container's `/run` goes back to its disk.
pub const RUN_TO_DISK: &str = "Arca no longer keeps /run in memory (the template says runTmpfs: false), restart once. The files the image kept in /run come back with the next service_update to a new digest, which gives the container a new root (an update with withTemplate gives it in the same restart); until then Incus still mounts a memory /run, since the disk holds nothing there";

/// The label of the card row that says whether a service is an inference engine.
pub const INFERENCE_LABEL: &str = "Inference engine";

/// A change of the template's `inference` marker, `{from, to}`, in words: what the record will say, and what that does
/// to the KV-cache protection a scaling supervisor relies on.
fn inference_words(change: &Value) -> String {
    let was = match change["from"].as_bool() {
        Some(true) => "was: an inference engine",
        Some(false) => "was: not an inference engine",
        None => "was: not recorded, as for every service made before Arca kept it",
    };
    match change["to"].as_bool() {
        Some(true) => format!(
            "yes: its replica may hold a KV cache, so its KV-cache usage is reported missing and a scaling supervisor keeps it protected from shrinking ({was})"
        ),
        _ => format!(
            "no: the template says it holds no KV cache, so once the host verifies the replica has no accelerator its KV-cache usage is reported not applicable and the KV-cache protection against shrinking is lifted ({was})"
        ),
    }
}

/// The label of the card row that shows a container's `raw.lxc` lines.
pub const RAW_LXC_LABEL: &str = "Low-level container settings (raw.lxc)";

/// One `Isolation` row, in plain words and naming the line, for each `raw.lxc` line in `lines` that may loosen the
/// container's isolation: every line but the few Arca knows are harmless.
fn loosening_rows(lines: &Value) -> Vec<ActionDetail> {
    lines
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter(|line| crate::service::raw_lxc_may_loosen(line))
        .map(|line| ActionDetail {
            label: "Isolation".to_string(),
            value: format!("This line may loosen the container's isolation: {line}"),
        })
        .collect()
}

/// A list of names or numbers in words, or `none`.
fn list_words(list: &Value) -> String {
    let items: Vec<String> = list
        .as_array()
        .into_iter()
        .flatten()
        .map(|item| match item {
            Value::String(text) => text.clone(),
            other => other.to_string(),
        })
        .collect();
    if items.is_empty() {
        "none".to_string()
    } else {
        items.join(", ")
    }
}

/// Whether a `service_reconfigure` diff grows (or syncs) the custom data volume size and changes nothing the container
/// takes, so no container restart is needed. The card and the approved run both ask this, so what the card says is what
/// the run does. Besides `dataSize`, only a secret the template merely declares has no container effect: it has no value
/// yet, none is generated and none is removed, so the container's config stays as it is. Every other section keeps the one
/// restart a reconfigure makes for it: `environment`, `ports`, `limits`, `rawLxc`, `noNewPrivileges`, `runTmpfs`,
/// `entrypoint`, a generated or removed secret, `inference` (restarted for as it is without a data volume change) and any
/// section this does not know. A secret row counts as declared only when it also names its secret with non-empty text.
pub fn is_hot_data_size_only(changes: &Value) -> bool {
    changes.as_object().is_some_and(|map| {
        map.contains_key("dataSize")
            && map.iter().all(|(section, change)| match section.as_str() {
                "dataSize" => true,
                "secrets" => change.as_array().is_some_and(|rows| {
                    rows.iter().all(|row| {
                        row["change"].as_str() == Some("declared")
                            && row
                                .get("name")
                                .and_then(Value::as_str)
                                .is_some_and(|name| !name.is_empty())
                    })
                }),
                _ => false,
            })
    })
}

/// Whether `changes["dataSize"]` only syncs the desired record upward to an already-grown live volume (zero Incus
/// volume resize).
pub fn is_data_size_sync(changes: &Value) -> bool {
    changes["dataSize"]["sync"].as_bool() == Some(true)
}

/// The rows of a reconfigure's card: the service, how many changes, then one row for each environment key, each
/// secret, the ports, the limits, the data volume growth and the low-level container settings that change. A value
/// that holds a secret, or that a link gives, is never shown: its row names the secrets or the link. A secret is
/// named, never shown.
fn reconfigure_rows(args: &Value) -> Vec<ActionDetail> {
    let row = |label: String, value: String| ActionDetail { label, value };
    let mut rows = vec![row(
        "Name".into(),
        args["name"].as_str().unwrap_or_default().to_string(),
    )];
    let changes = &args["changes"];
    rows.extend(template_rows("Changes", changes));
    let effect = if is_hot_data_size_only(changes) {
        if is_data_size_sync(changes) {
            "Arca syncs the service's desired record to the live data volume's already-grown size without changing the disk or restarting the service, then reads the volume's size back. Its image and existing data are untouched."
        } else {
            "Arca grows the service's data volume online without restarting the service, then reads the volume's size back. Growing a data volume is one-way (volumes cannot be shrunk). Its image and existing data are untouched."
        }
    } else if changes.get("dataSize").is_some() {
        if is_data_size_sync(changes) {
            "Arca syncs the service's desired record to the live data volume's already-grown size, writes these settings into the service and restarts it once if it runs, which interrupts it; a stopped service takes them at its next start. Then it reads the service's settings and data volume size back. Its image and existing data are untouched, and no secret value is shown here."
        } else {
            "Arca grows the service's data volume online, writes these settings into the service and restarts it once if it runs, which interrupts it; a stopped service takes them at its next start. Then it reads the service's settings and data volume size back. Growing a data volume is one-way (volumes cannot be shrunk). Its image and existing data are untouched, and no secret value is shown here."
        }
    } else {
        "Arca writes these into the service and restarts it once if it runs, which interrupts it; a stopped service takes them at its next start. Then it reads the service's settings back. Its image and its data are not touched, and no secret value is shown here."
    };
    rows.push(row("Effect".into(), effect.to_string()));
    rows
}

/// The rows of a template's difference, as a reconfigure and an update with its template show it: a row counting the
/// changes under `label`, then one row for each environment key, each secret, the ports, the low-level container
/// settings and the entrypoint that change.
fn template_rows(label: &str, changes: &Value) -> Vec<ActionDetail> {
    let row = |label: String, value: String| ActionDetail { label, value };
    let mut rows = vec![row(label.into(), reconfigure_count(changes))];
    for item in changes["environment"].as_array().into_iter().flatten() {
        let key = shown(item["key"].as_str().unwrap_or_default(), 64);
        let change = item["change"].as_str().unwrap_or_default();
        let words = if change == "removed" {
            match item.get("needs") {
                Some(names) => format!(
                    "removed: it needs {}, not set yet; it comes back once the value is set",
                    list_words(names)
                ),
                None => "removed".to_string(),
            }
        } else if let Some(value) = item["value"].as_str() {
            match item["was"].as_str() {
                Some(was) => format!(
                    "{change}: {} (was: {})",
                    shown(value, ENV_ROW_MAX),
                    shown(was, ENV_ROW_MAX)
                ),
                None => format!("{change}: {}", shown(value, ENV_ROW_MAX)),
            }
        } else if let Some(names) = item.get("secrets") {
            format!(
                "{change}: holds the secret {} (value not shown)",
                list_words(names)
            )
        } else {
            format!(
                "{change}: from the link to {} (value not shown)",
                item["link"].as_str().unwrap_or_default()
            )
        };
        rows.push(row(format!("Env {key}"), words));
    }
    for item in changes["secrets"].as_array().into_iter().flatten() {
        let name = shown(item["name"].as_str().unwrap_or_default(), 64);
        let words = match item["change"].as_str().unwrap_or_default() {
            "generated" => "added: secret, Arca makes its value now (never shown)",
            "removed" => "removed: the template no longer declares it",
            "optional" => "changed: secret is now optional",
            "required" => "changed: secret is now required",
            _ => "added: secret, value set separately",
        };
        rows.push(row(format!("Secret {name}"), words.to_string()));
    }
    if let Some(mounts) = changes.get("ephemeralMounts") {
        for (label, field) in [
            ("Previous ephemeral mounts", "from"),
            ("New ephemeral mounts", "to"),
        ] {
            let entries = mounts[field]
                .as_array()
                .into_iter()
                .flatten()
                .map(|mount| {
                    format!(
                        "{} ({} MiB, mode {})",
                        mount["path"].as_str().unwrap_or_default(),
                        mount["sizeMib"],
                        mount["mode"].as_str().unwrap_or_default()
                    )
                })
                .collect::<Vec<_>>();
            rows.push(row(
                label.into(),
                if entries.is_empty() {
                    "none".into()
                } else {
                    entries.join(", ")
                },
            ));
        }
    }
    rows.extend(cap_change_rows(&changes["limits"]));
    if let Some(size) = changes.get("dataSize") {
        let from = size["from"].as_str().unwrap_or("default");
        let to = size["to"].as_str().unwrap_or_default();
        let value = if is_data_size_sync(changes) {
            format!("{from} -> {to} (record sync to live size)")
        } else {
            format!("{from} -> {to}")
        };
        rows.push(row("Data volume".into(), value));
    }
    if let Some(ports) = changes.get("ports") {
        rows.push(row(
            "Ports".into(),
            format!(
                "{} (was: {})",
                list_words(&ports["to"]),
                list_words(&ports["from"])
            ),
        ));
    }
    if let Some(raw) = changes.get("rawLxc") {
        rows.push(row(
            RAW_LXC_LABEL.into(),
            format!(
                "{} (was: {})",
                list_words(&raw["to"]),
                list_words(&raw["from"])
            ),
        ));
        rows.extend(loosening_rows(&raw["to"]));
    }
    if let Some(on) = changes["noNewPrivileges"]["to"].as_bool() {
        rows.push(row(
            "No-new-privileges".into(),
            format!(
                "turned {}: a setuid or setcap binary inside it {} raise privileges",
                if on { "on" } else { "off" },
                if on { "can no longer" } else { "can again" }
            ),
        ));
    }
    if let Some(on) = changes["runTmpfs"]["to"].as_bool() {
        rows.push(row(
            RUN_TMPFS_LABEL.into(),
            if on {
                RUN_TO_MEMORY.to_string()
            } else {
                RUN_TO_DISK.to_string()
            },
        ));
    }
    if let Some(inference) = changes.get("inference") {
        rows.push(row(INFERENCE_LABEL.into(), inference_words(inference)));
    }
    if let Some(entrypoint) = changes.get("entrypoint") {
        let scripts = match entrypoint.get("scripts") {
            Some(names) => format!(", with the template's script {}", list_words(names)),
            None => String::new(),
        };
        rows.push(row(
            "Entrypoint".into(),
            format!(
                "{}{scripts} (was: {})",
                shown(entrypoint["to"].as_str().unwrap_or_default(), 200),
                shown(entrypoint["from"].as_str().unwrap_or_default(), 200)
            ),
        ));
    }
    rows
}

fn cap_change_rows(changes: &Value) -> Vec<ActionDetail> {
    let value = |v: &Value| match v {
        Value::Null => "default".to_string(),
        Value::String(text) => text.clone(),
        other => other.to_string(),
    };
    [
        ("instances", "Instances"),
        ("containers", "Containers"),
        ("virtualMachines", "Virtual machines"),
        ("cpu", "CPUs"),
        ("memory", "Memory"),
        ("disk", "Disk"),
    ]
    .into_iter()
    .filter_map(|(key, label)| {
        let change = changes.get(key)?;
        Some(ActionDetail {
            label: label.into(),
            value: format!("{} -> {}", value(&change["from"]), value(&change["to"])),
        })
    })
    .collect()
}

fn change_words(rows: Vec<ActionDetail>) -> String {
    rows.into_iter()
        .map(|row| format!("{}: {}", row.label, row.value))
        .collect::<Vec<_>>()
        .join(", ")
}

/// One argument the owner is shown, as a label and its exact value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionDetail {
    pub label: String,
    pub value: String,
}

/// The digest an action proposal and its statement name: SHA-256 of the canonical `{ "action": ..., "args": ... }`.
pub fn action_args_digest(action: &str, args: &Value) -> Option<String> {
    let canonical = canonical_json(&json!({ "action": action, "args": args })).ok()?;
    Some(Digest::of(canonical.as_bytes()).to_hex())
}

/// The action id: `act-` and the first twelve hex digits of [`action_args_digest`].
pub fn action_id(digest: &str) -> String {
    let prefix = digest.get(..12).unwrap_or(digest);
    format!("act-{prefix}")
}

/// A waiting action proposal, exactly as a listing carries it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActionProposal {
    pub id: String,
    pub action: String,
    pub args: Value,
    pub args_digest: String,
    pub created_ms: u64,
    pub expires_at: u64,
    pub summary: String,
    #[serde(default)]
    pub details: Vec<ActionDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uses: Option<String>,
}

impl ActionProposal {
    /// The card shown to a client for this stored proposal.
    pub(crate) fn approval_card(&self, browser_url: Option<String>) -> arca_approval::ApprovalCard {
        use arca_approval::{ApprovalCard, ApprovalChange, ApprovalKind};

        let destructive = !self.for_session();
        let kind = if destructive && arca_approval::destructive_action(&self.action) {
            ApprovalKind::Removal
        } else {
            ApprovalKind::Plan
        };
        let mut card = ApprovalCard::new(kind, self.summary.clone(), Some(self.expires_at));
        card.changes = self
            .details
            .iter()
            .map(|detail| ApprovalChange {
                label: detail.label.clone(),
                value: detail.value.clone(),
            })
            .collect();
        if destructive {
            card.require_step_up(true, browser_url);
        }
        card
    }

    /// Whether the owner's signed-in session may approve it: an action that deletes or erases keeps the passkey card, so
    /// it is neither asked there nor held open for it.
    pub fn for_session(&self) -> bool {
        ActionKind::from_name(&self.action)
            .is_some_and(|kind| !kind.needs_passkey(&self.args) && !kind.erases(&self.args))
    }

    /// Whether the owner's signed-in session still holds it open at `now`: one it may approve, less than
    /// [`HOLD_MAX_MS`] old once another [`PLAN_TTL_MS`] is counted.
    pub fn held(&self, now: u64) -> bool {
        self.for_session()
            && now.saturating_add(PLAN_TTL_MS) < self.created_ms.saturating_add(HOLD_MAX_MS)
    }

    /// Whether the proposal's fifteen minutes have run (moved forward while the owner's signed-in session is connected).
    pub fn expired(&self, now: u64) -> bool {
        now > self.expires_at
    }
}

/// The summary and details to show for a proposal read from the journal. A GPU proposal's product is not in its arguments:
/// the inventory that named it at proposal time may be gone when the kernel next opens. The journal is the kernel's own
/// private file, so its words are kept for a GPU action when they still carry the proposal's instance and PCI address;
/// otherwise the rows are rebuilt without a product. A deploy's parts, what a tenant held, why a create is stopped, and
/// what the node read from its database template are kept the same way. Every other action is rebuilt from its
/// arguments.
fn loaded_words(
    action: ActionKind,
    args: &Value,
    stored_summary: &str,
    stored_details: &[ActionDetail],
) -> (String, Vec<ActionDetail>) {
    // The card's `Version` row closes it when the proposal named one: a label read from the registry when it was made,
    // kept when it is a row [`crate::image_version`] writes for this proposal's digest, and dropped otherwise.
    if let Some((last, rest)) = stored_details.split_last()
        && last.label == crate::image_version::ROW_LABEL
    {
        let (summary, mut details) = loaded_rows(action, args, stored_summary, rest);
        if version_row_fits(action, args, last) {
            details.push(last.clone());
        }
        return (summary, details);
    }
    loaded_rows(action, args, stored_summary, stored_details)
}

/// Whether `row` is a `Version` row for this proposal, with the words [`crate::image_version`] writes for its digest: a
/// create's is the one its image names (asked for, or its template's pin) or else the one it asks for, an update's the
/// one it names.
fn version_row_fits(action: ActionKind, args: &Value, row: &ActionDetail) -> bool {
    let digest = match action {
        ActionKind::ServiceCreate => args["image"]
            .as_str()
            .and_then(|image| image.split_once('@'))
            .map(|(_, digest)| digest)
            .or_else(|| args["digest"].as_str()),
        ActionKind::ServiceUpdate => args["digest"].as_str(),
        _ => None,
    };
    row.label == crate::image_version::ROW_LABEL
        && digest.is_some_and(|digest| crate::image_version::row_fits(&row.value, digest))
}

fn loaded_rows(
    action: ActionKind,
    args: &Value,
    stored_summary: &str,
    stored_details: &[ActionDetail],
) -> (String, Vec<ActionDetail>) {
    // The parts of a deploy's removal were read from the desired state when it was proposed, and are not in its
    // arguments either: the journal's own rows are kept when they are the rows this action writes for these arguments.
    // A move's rows were read from its frozen plan, and a finish's from the move journal: the journal's rows are kept
    // when they open with the rows this action writes for these arguments.
    if matches!(
        action,
        ActionKind::InstanceMove | ActionKind::InstanceMoveFinish
    ) {
        let rebuilt = action.details(args);
        let head = if action == ActionKind::InstanceMove {
            2
        } else {
            1
        };
        let fits = stored_details.len() > head && stored_details[..head] == rebuilt[..head];
        return (
            action.summary(args),
            if fits {
                stored_details.to_vec()
            } else {
                rebuilt
            },
        );
    }
    if action == ActionKind::DeployRemove {
        let rebuilt = action.details(args);
        let fits = stored_details.len() == rebuilt.len()
            && stored_details.iter().zip(&rebuilt).all(|(stored, built)| {
                stored.label == built.label
                    && (stored.label == "Parts" || stored.value == built.value)
            });
        return (
            action.summary(args),
            if fits {
                stored_details.to_vec()
            } else {
                rebuilt
            },
        );
    }
    // What a tenant held was read from the desired state when its removal was proposed, and is not in its arguments
    // either: the journal's words are kept when they are a card this action writes for this tenant.
    if action == ActionKind::TenantRemove {
        let id = args["id"].as_str().unwrap_or_default();
        let labels: Vec<&str> = stored_details
            .iter()
            .map(|row| row.label.as_str())
            .collect();
        let fits = labels == ["Tenant", "Address block", "Made", "Services", "Effect"]
            && stored_details[0].value == id
            && stored_details[4].value == TENANT_REMOVE_EFFECT
            && stored_summary.starts_with(&format!("Remove the tenant {id} ("));
        return if fits {
            (stored_summary.to_string(), stored_details.to_vec())
        } else {
            (action.summary(args), action.details(args))
        };
    }
    // Why a template is created stopped was read from the template when the create was proposed, and is not in its
    // arguments either: the journal's `Start` row is kept when it is such a row and every other row is the one this
    // action writes for these arguments.
    if action == ActionKind::ServiceCreate {
        let rebuilt = action.details(args);
        let without_start = |rows: &[ActionDetail]| -> Vec<ActionDetail> {
            rows.iter()
                .filter(|row| row.label != "Start")
                .cloned()
                .collect()
        };
        let stored_start = stored_details.iter().find(|row| row.label == "Start");
        let fits = args.get("start") != Some(&Value::Bool(false))
            && stored_start.is_some_and(|row| row.value.starts_with(STOPPED_BECAUSE))
            && without_start(stored_details) == without_start(&rebuilt);
        return (
            action.summary(args),
            if fits {
                stored_details.to_vec()
            } else {
                rebuilt
            },
        );
    }
    // An import's `Ceph` row was read from the node's config and from Incus when it was proposed, and is not in its
    // arguments either: the journal's rows are kept when they are, row for row, the card this action writes for these
    // arguments with one `Ceph` row of the shape the kernel writes, after the last disk. Anything else is rebuilt, which
    // drops the row rather than show one the kernel did not write.
    if action == ActionKind::InstanceImport {
        let ceph: Vec<&ActionDetail> = stored_details
            .iter()
            .filter(|row| row.label == "Ceph")
            .collect();
        let fits = match ceph.as_slice() {
            [row] if row.value.starts_with(crate::vm_import::CEPH_ROW_START) => {
                let fact = crate::vm_import::ceph_fact(&row.value);
                stored_details == action.details_with_gpu(args, Some(&fact)).as_slice()
            }
            _ => false,
        };
        return (
            action.summary(args),
            if fits {
                stored_details.to_vec()
            } else {
                action.details(args)
            },
        );
    }
    // What the node read from its database template when a database was proposed (that the template generates the
    // password, or why the database is created stopped) is not in the arguments either: the journal's rows are kept
    // when they are the rows this action writes for these arguments, with that claim or with such a `Start` row.
    if action == ActionKind::PostgresCreate && args.get("template").is_some() {
        let rebuilt = action.details(args);
        let generated = action.details_with_gpu(args, Some(DATABASE_PASSWORD_GENERATED));
        // A stopped card is kept when it is, row for row, the card this action writes for these arguments and the
        // reason its own `Start` row gives: the row stands where the card puts it, before the template's content.
        let stopped = stored_details
            .iter()
            .find(|row| row.label == "Start")
            .and_then(|start| {
                start
                    .value
                    .strip_prefix(STOPPED_BECAUSE)?
                    .strip_suffix(STOPPED_THEN)
            })
            .is_some_and(|reason| {
                reason != DATABASE_PASSWORD_GENERATED
                    && stored_details == action.details_with_gpu(args, Some(reason)).as_slice()
            });
        let fits = stopped || stored_details == generated.as_slice();
        return (
            action.summary(args),
            if fits {
                stored_details.to_vec()
            } else {
                rebuilt
            },
        );
    }
    if !matches!(action, ActionKind::GpuAttach | ActionKind::GpuDetach) {
        return (action.summary(args), action.details(args));
    }
    let instance = args["instance"].as_str().unwrap_or_default();
    let project = args["project"].as_str().unwrap_or_default();
    let pci = args["pci"].as_str().unwrap_or_default();
    let rows_fit = stored_details.len() == 4
        && stored_details[0].label == "Project"
        && stored_details[0].value == project
        && stored_details[1].label == "Instance"
        && stored_details[1].value.starts_with(instance)
        && stored_details[2].label == "GPU"
        && stored_details[2].value.contains(pci)
        && stored_details[3].label == "Effect";
    if rows_fit && stored_summary.contains(pci) && stored_summary.contains(instance) {
        (stored_summary.to_string(), stored_details.to_vec())
    } else {
        (action.summary(args), action.details(args))
    }
}

/// One line of the proposals journal.
#[derive(Debug, Serialize, Deserialize)]
struct ActionEvent {
    event: String,
    #[serde(default)]
    proposal: Option<ActionProposal>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    ok: Option<bool>,
    #[serde(default)]
    code: Option<String>,
    /// Why an approved action did not run, in the words its caller was given. Absent on every other event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message: Option<String>,
    /// Who approved, when it was not the owner's passkey: the admin token in the terminal. Absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    by: Option<String>,
}

/// The longest refusal message a result event keeps, in characters.
const RESULT_MESSAGE_MAX: usize = 1024;

/// The waiting proposals and the journal they are written to.
pub struct ActionProposalStore {
    path: PathBuf,
    waiting: Vec<ActionProposal>,
    compact_after: u64,
}

/// Why a proposal was not recorded. A refusal is not a kernel failure.
#[derive(Debug)]
pub enum ProposeError {
    /// Eight unexpired proposals already wait.
    TooMany,
    /// The first twelve digits of the digest already name another proposal.
    IdCollision,
    /// The journal could not be made durable.
    Store(io::Error),
}

impl ActionProposalStore {
    /// Opens the journal, quarantines an unreadable, unsafe or invalid one, keeps only waiting unexpired proposals and
    /// rewrites the file atomically. Every proposed record is re-checked against its action's validation and the kernel's
    /// configured `postgres_image`; the journal never supplies that image itself. No failure here stops the kernel: a file
    /// that cannot be read or rewritten is logged and the store starts empty or keeps what it read.
    pub fn open(state_dir: &Path, now: u64, postgres_image: Option<&str>) -> Self {
        let path = state_dir.join(ACTION_PROPOSALS_FILE);
        Self::remove_stale_temps(state_dir);
        let waiting = match Self::read(&path, postgres_image) {
            Ok(waiting) => waiting,
            Err(reason) => {
                Self::quarantine(&path, now, &reason);
                Vec::new()
            }
        };
        let mut store = Self {
            path,
            waiting,
            compact_after: MAX_COMPACT_BYTES,
        };
        store.waiting.retain(|proposal| !proposal.expired(now));
        store.compact();
        store
    }

    #[cfg(test)]
    fn with_compact_after(mut self, bytes: u64) -> Self {
        self.compact_after = bytes;
        self
    }

    /// Writes each waiting import's `Ceph` row again as `row_of` gives it for the import's arguments and the row it shows
    /// now (`None`: no row), and rewrites the journal when a card changed. The row was read from the node's config when
    /// the import was proposed; `serve` calls this with the config it runs with, so a card never names a source cluster
    /// the run would not read. The arguments, their digest and every other row stay as they are.
    pub fn reword_imports(&mut self, row_of: impl Fn(&Value, Option<&str>) -> Option<String>) {
        let action = ActionKind::InstanceImport;
        let mut changed = false;
        for proposal in &mut self.waiting {
            if proposal.action != action.as_str() {
                continue;
            }
            let stored = proposal
                .details
                .iter()
                .find(|row| row.label == "Ceph")
                .map(|row| row.value.as_str());
            let details = match row_of(&proposal.args, stored) {
                Some(row) => action
                    .details_with_gpu(&proposal.args, Some(&crate::vm_import::ceph_fact(&row))),
                None => action.details(&proposal.args),
            };
            if details != proposal.details {
                proposal.details = details;
                changed = true;
            }
        }
        if changed {
            self.compact();
        }
    }

    /// The waiting proposals, in the order they were made.
    pub fn waiting(&self) -> &[ActionProposal] {
        &self.waiting
    }

    /// The waiting proposal with `id`.
    pub fn get(&self, id: &str) -> Option<&ActionProposal> {
        self.waiting.iter().find(|proposal| proposal.id == id)
    }

    /// Records a new proposal unless its digest waits already, the same digest waits twice, or eight wait.
    pub fn propose(
        &mut self,
        action: ActionKind,
        args: Value,
        now: u64,
        gpu_product: Option<&str>,
    ) -> Result<ActionProposal, ProposeError> {
        self.propose_using(action, args, now, gpu_product, None)
    }

    /// The same, with what a create takes of the node ([`uses_words`]), read from the template the proposal binds: it is
    /// kept with the proposal, so the card says it after the kernel opens again.
    pub fn propose_using(
        &mut self,
        action: ActionKind,
        args: Value,
        now: u64,
        gpu_product: Option<&str>,
        uses: Option<String>,
    ) -> Result<ActionProposal, ProposeError> {
        self.propose_labelled(action, args, now, gpu_product, uses, None)
    }

    /// The same, with the card's `Version` row for a create or an update at a digest ([`crate::image_version`]): a label read when the proposal is made, kept with the proposal's rows and no part of
    /// its arguments, so the args digest the owner signs is the same with it or without it.
    pub fn propose_labelled(
        &mut self,
        action: ActionKind,
        args: Value,
        now: u64,
        gpu_product: Option<&str>,
        uses: Option<String>,
        version: Option<ActionDetail>,
    ) -> Result<ActionProposal, ProposeError> {
        self.waiting.retain(|proposal| !proposal.expired(now));
        let digest = action_args_digest(action.as_str(), &args).ok_or_else(|| {
            ProposeError::Store(io::Error::other("arguments do not canonicalize"))
        })?;
        if let Some(existing) = self
            .waiting
            .iter()
            .find(|proposal| proposal.args_digest == digest)
        {
            return Ok(existing.clone());
        }
        if self.waiting.len() >= MAX_WAITING {
            return Err(ProposeError::TooMany);
        }
        let id = action_id(&digest);
        if self.waiting.iter().any(|proposal| proposal.id == id) {
            return Err(ProposeError::IdCollision);
        }
        let proposal = ActionProposal {
            id,
            action: action.as_str().to_string(),
            summary: action.summary_with(&args, gpu_product),
            details: {
                let mut details = action.details_with_gpu(&args, gpu_product);
                details.extend(version.filter(|row| version_row_fits(action, &args, row)));
                details
            },
            uses: uses
                .filter(|_| action.says_uses())
                .map(|words| shown(&words, USES_MAX)),
            args,
            args_digest: digest,
            created_ms: now,
            expires_at: now.saturating_add(PLAN_TTL_MS),
        };
        self.append(ActionEvent {
            event: "proposed".to_string(),
            proposal: Some(proposal.clone()),
            id: None,
            ok: None,
            code: None,
            message: None,
            by: None,
        })
        .map_err(ProposeError::Store)?;
        self.waiting.push(proposal.clone());
        self.compact_if_large();
        Ok(proposal)
    }

    /// Keeps every waiting proposal the owner's signed-in session may approve ([`ActionProposal::for_session`]) open for
    /// another [`PLAN_TTL_MS`] from `now` once less than half of it is left, never past [`HOLD_MAX_MS`] after it was made:
    /// that session is connected and will be asked. The move is kept in memory alone: the journal is not rewritten, so
    /// its approved, declined and result lines stay until the journal is compacted at open or past [`MAX_COMPACT_BYTES`].
    /// After a restart, a held proposal counts from the expiry it was journalled with. Answers how many moved.
    pub fn hold(&mut self, now: u64) -> usize {
        let mut moved = 0;
        for proposal in &mut self.waiting {
            // Never past a day after it was made: then it lapses as any other.
            let until = now
                .saturating_add(PLAN_TTL_MS)
                .min(proposal.created_ms.saturating_add(HOLD_MAX_MS));
            if proposal.for_session()
                && !proposal.expired(now)
                && proposal.expires_at.saturating_sub(now) < PLAN_TTL_MS / 2
                && until > proposal.expires_at
            {
                proposal.expires_at = until;
                moved += 1;
            }
        }
        moved
    }

    /// Journals an approval and retires the proposal. The caller has already checked its proof.
    pub fn approve(&mut self, id: &str) -> io::Result<Option<ActionProposal>> {
        self.approve_noting(id, None)
    }

    /// [`ActionProposalStore::approve`], with `note` kept in the journal line: how the approval came, when it did not come
    /// as the owner's passkey.
    pub fn approve_noting(
        &mut self,
        id: &str,
        note: Option<&str>,
    ) -> io::Result<Option<ActionProposal>> {
        self.retire_noting(id, "approved", note)
    }

    /// Journals a decline and retires the proposal.
    pub fn decline(&mut self, id: &str) -> io::Result<Option<ActionProposal>> {
        self.retire(id, "declined")
    }

    /// [`ActionProposalStore::decline`], with `note` kept in the journal line: who declined it, when not on the page.
    pub fn decline_noting(&mut self, id: &str, note: &str) -> io::Result<Option<ActionProposal>> {
        self.retire_noting(id, "declined", Some(note))
    }

    fn retire(&mut self, id: &str, event: &str) -> io::Result<Option<ActionProposal>> {
        self.retire_noting(id, event, None)
    }

    fn retire_noting(
        &mut self,
        id: &str,
        event: &str,
        note: Option<&str>,
    ) -> io::Result<Option<ActionProposal>> {
        let Some(index) = self.waiting.iter().position(|proposal| proposal.id == id) else {
            return Ok(None);
        };
        self.append(ActionEvent {
            event: event.to_string(),
            proposal: None,
            id: Some(id.to_string()),
            ok: None,
            code: None,
            message: None,
            by: note.map(str::to_string),
        })?;
        let retired = self.waiting.remove(index);
        self.compact_if_large();
        Ok(Some(retired))
    }

    /// Journals the result of one approved action: whether it ran, and the refusal code and message when it did not.
    pub fn journal_result(
        &mut self,
        id: &str,
        ok: bool,
        code: Option<&str>,
        message: Option<&str>,
        terminal: Option<&str>,
    ) -> io::Result<()> {
        self.append(ActionEvent {
            event: "result".to_string(),
            proposal: None,
            id: Some(id.to_string()),
            ok: Some(ok),
            code: code.map(str::to_string),
            message: message.map(|message| message.chars().take(RESULT_MESSAGE_MAX).collect()),
            by: terminal.map(str::to_string),
        })?;
        self.compact_if_large();
        Ok(())
    }

    /// Reads the journal into the proposals that were waiting at its end. Every proposed record is validated again, now,
    /// with the kernel's configured pinned image: stored arguments are never trusted on their own. Any unsafe file,
    /// oversized file or malformed line is a reason to quarantine the whole file, except a malformed last line without its
    /// trailing newline, which a crash can leave torn; that line is dropped and the compaction writes the rest.
    fn read(path: &Path, postgres_image: Option<&str>) -> Result<Vec<ActionProposal>, String> {
        let meta = match fs::symlink_metadata(path) {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(error) => return Err(error.to_string()),
        };
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err("it is not a regular file".to_string());
        }
        if meta.permissions().mode() & 0o077 != 0 {
            return Err("it is not mode 0600".to_string());
        }
        if meta.len() > MAX_JOURNAL_BYTES {
            return Err("it is larger than 16 MiB".to_string());
        }
        let text = fs::read_to_string(path).map_err(|error| error.to_string())?;
        let lines: Vec<&str> = text.lines().collect();
        let last_line_is_torn = !text.ends_with('\n');
        let mut waiting: Vec<ActionProposal> = Vec::new();
        for (index, line) in lines.iter().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let event: ActionEvent = match serde_json::from_str(line) {
                Ok(event) => event,
                // A crash can leave the last write half-done. Only a line with no trailing newline is that torn tail; a
                // complete but malformed line, and a malformed line anywhere else, still quarantine the file.
                Err(_) if last_line_is_torn && index + 1 == lines.len() => break,
                Err(_) => return Err("it holds a line that is not an event".to_string()),
            };
            match event.event.as_str() {
                "proposed" => {
                    let proposal = event
                        .proposal
                        .ok_or_else(|| "a proposed event holds no proposal".to_string())?;
                    let action = ActionKind::from_name(&proposal.action).ok_or_else(|| {
                        "a proposed event names an action this build lacks".to_string()
                    })?;
                    let args = action
                        .prepare_stored(proposal.args, postgres_image)
                        .map_err(|why| format!("a proposed event fails its validation: {why}"))?;
                    let digest = action_args_digest(action.as_str(), &args).ok_or_else(|| {
                        "a proposed event's arguments do not canonicalize".to_string()
                    })?;
                    if proposal.id != action_id(&digest) || proposal.args_digest != digest {
                        return Err("a proposed event does not match its arguments".to_string());
                    }
                    let (summary, details) =
                        loaded_words(action, &args, &proposal.summary, &proposal.details);
                    waiting.push(ActionProposal {
                        id: proposal.id,
                        action: action.as_str().to_string(),
                        summary,
                        details,
                        // The kernel's own words from when it was proposed, as a card shows them.
                        uses: proposal
                            .uses
                            .filter(|_| action.says_uses())
                            .map(|words| shown(&words, USES_MAX)),
                        args,
                        args_digest: digest,
                        created_ms: proposal.created_ms,
                        expires_at: proposal.expires_at,
                    });
                }
                "approved" | "declined" | "result" => {
                    if let Some(id) = event.id {
                        waiting.retain(|proposal| proposal.id != id);
                    }
                }
                _ => return Err("it holds an unknown event".to_string()),
            }
        }
        Ok(waiting)
    }

    /// Rewrites the journal with only the waiting proposals, through a private temporary file and a rename.
    fn compact(&mut self) {
        if !self.path.exists() {
            return;
        }
        let temp = self.path.with_file_name(compaction_temp_name());
        let result = (|| -> io::Result<()> {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&temp)?;
            for proposal in &self.waiting {
                let mut bytes = serde_json::to_vec(&ActionEvent {
                    event: "proposed".to_string(),
                    proposal: Some(proposal.clone()),
                    id: None,
                    ok: None,
                    code: None,
                    message: None,
                    by: None,
                })
                .map_err(io::Error::other)?;
                bytes.push(b'\n');
                file.write_all(&bytes)?;
            }
            file.sync_all()?;
            fs::rename(&temp, &self.path)?;
            if let Some(dir) = self.path.parent()
                && let Ok(dir) = fs::File::open(dir)
            {
                let _ = dir.sync_all();
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
            eprintln!("arca: the action proposals journal could not be compacted");
        }
    }

    /// Compacts the journal in place once it has outgrown [`MAX_COMPACT_BYTES`]. A failed compaction is logged and the
    /// journal keeps its events, so the next append tries again.
    fn compact_if_large(&mut self) {
        let large = fs::metadata(&self.path).is_ok_and(|meta| meta.len() > self.compact_after);
        if large {
            self.compact();
        }
    }

    /// Removes temporary files this module's compaction left behind when a crash interrupted it. Only the exact private
    /// naming is touched, and only regular files: a directory entry or a link that merely looks similar is left alone. A
    /// reused process id must not make the next compaction collide with a stale temporary.
    fn remove_stale_temps(state_dir: &Path) {
        let Ok(entries) = fs::read_dir(state_dir) else {
            return;
        };
        let mut removed = 0usize;
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if file_type.is_file()
                && is_compaction_temp(name)
                && fs::remove_file(entry.path()).is_ok()
            {
                removed = removed.saturating_add(1);
            }
        }
        if removed > 0 {
            eprintln!("arca: removed {removed} stale action proposals journal temporary file(s)");
        }
    }

    /// Renames an untrusted journal aside and reports whether the path is clear for a new file.
    fn quarantine(path: &Path, now: u64, reason: &str) -> bool {
        let base = path.with_file_name(format!("{ACTION_PROPOSALS_FILE}.bad-{now}"));
        let mut target = base.clone();
        let mut index = 1u32;
        while target.exists() {
            target = base.with_file_name(format!("{ACTION_PROPOSALS_FILE}.bad-{now}-{index}"));
            index = index.saturating_add(1);
        }
        match fs::rename(path, &target) {
            Ok(()) => {
                eprintln!(
                    "arca: the action proposals journal was quarantined as {}: {reason}",
                    target.display()
                );
                true
            }
            Err(error) => {
                eprintln!("arca: the action proposals journal could not be quarantined: {error}");
                false
            }
        }
    }

    fn append(&mut self, event: ActionEvent) -> io::Result<()> {
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && (!meta.is_file()
                || meta.file_type().is_symlink()
                || meta.permissions().mode() & 0o077 != 0)
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the proposals journal is not a private regular file",
            ));
        }
        let mut bytes = serde_json::to_vec(&event).map_err(io::Error::other)?;
        bytes.push(b'\n');
        let mut file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .mode(0o600)
            .open(&self.path)?;
        // A crash can leave the last line torn without its newline. Start the new event on a fresh line, so the torn tail
        // cannot glue itself to it and the line stays readable.
        if journal_tail_needs_newline(&mut file)? {
            file.write_all(b"\n")?;
        }
        file.write_all(&bytes)?;
        file.sync_all()
    }
}

/// Whether the journal's last byte is not a newline, so the next event must start on a fresh line. An empty journal needs
/// no leading newline.
fn journal_tail_needs_newline(file: &mut fs::File) -> io::Result<bool> {
    use std::io::{Read as _, Seek as _, SeekFrom};

    if file.metadata()?.len() == 0 {
        return Ok(false);
    }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    Ok(last[0] != b'\n')
}

fn monotonic_nonce() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NONCE: AtomicU64 = AtomicU64::new(0);
    NONCE.fetch_add(1, Ordering::Relaxed)
}

/// The private temporary file one compaction writes before its rename. A crash can leave one behind.
fn compaction_temp_name() -> String {
    format!(
        ".{ACTION_PROPOSALS_FILE}.tmp-{}-{:x}",
        std::process::id(),
        monotonic_nonce()
    )
}

/// Whether `name` is exactly one of this module's compaction temporary files. The process id and the nonce are the only
/// variable parts, and the nonce is lower-case hex.
fn is_compaction_temp(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(&format!(".{ACTION_PROPOSALS_FILE}.tmp-")) else {
        return false;
    };
    let Some((pid, nonce)) = rest.split_once('-') else {
        return false;
    };
    !pid.is_empty()
        && pid.bytes().all(|byte| byte.is_ascii_digit())
        && !nonce.is_empty()
        && nonce
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A per-token sliding window over newly recorded proposals. The window is in memory; a restart forgets it.
#[derive(Default)]
pub struct ProposalRateLimiter {
    seen: Mutex<HashMap<String, VecDeque<u64>>>,
}

impl ProposalRateLimiter {
    /// Reserves one place in `token`'s window, or refuses when the token already made the window's maximum. The caller
    /// reserves only for a proposal that will be recorded as new; a deduplicated or refused proposal must refund or never
    /// reserve, so it counts nothing.
    pub fn allow(&self, token: &str, now: u64) -> bool {
        let Ok(mut seen) = self.seen.lock() else {
            return false;
        };
        let window = seen.entry(token.to_string()).or_default();
        while window
            .front()
            .is_some_and(|at| now.saturating_sub(*at) >= PROPOSAL_RATE_WINDOW_MS)
        {
            window.pop_front();
        }
        if window.len() >= PROPOSAL_RATE_MAX {
            return false;
        }
        window.push_back(now);
        true
    }

    /// How long until `token`'s window has a free place, in milliseconds: the time its oldest counted proposal still
    /// stays in the window. `None` when the window is not full.
    pub fn wait_ms(&self, token: &str, now: u64) -> Option<u64> {
        let seen = self.seen.lock().ok()?;
        let window = seen.get(token)?;
        if window.len() < PROPOSAL_RATE_MAX {
            return None;
        }
        let oldest = *window.front()?;
        Some(
            oldest
                .saturating_add(PROPOSAL_RATE_WINDOW_MS)
                .saturating_sub(now),
        )
    }

    /// Gives back the place [`Self::allow`] just reserved when the proposal was refused after all, so a refusal never
    /// counts toward the window. It removes only a place taken at `now`; an older one stays.
    pub fn refund(&self, token: &str, now: u64) {
        let Ok(mut seen) = self.seen.lock() else {
            return;
        };
        let Some(window) = seen.get_mut(token) else {
            return;
        };
        if window.back() == Some(&now) {
            window.pop_back();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    #[test]
    fn a_workload_binding_cannot_hide_a_runtime_switch() {
        let args = json!({
            "name":"workit", "runtime":"incus",
            "workload":{"id":"app","image":"workit"},
        });
        let action = ActionKind::ServiceReconfigure;
        assert_eq!(
            action.summary(&args),
            "Switch service workit to the incus runtime"
        );
        assert!(
            action
                .details(&args)
                .iter()
                .any(|row| row.label == "Runtime" && row.value == "incus")
        );
    }

    struct Temp(PathBuf);

    impl Temp {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("the clock is after the epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "arca-proposals-{}-{nanos}-{tag}",
                std::process::id()
            ));
            fs::create_dir(&path).expect("the temporary directory");
            fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("mode 0700");
            Self(path)
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn create_args(name: &str) -> Value {
        json!({ "name": name, "template": "nats" })
    }

    /// A proposed journal line whose id and digest match its arguments, as the store writes them.
    fn proposed_line(action: &str, args: &Value, now: u64) -> String {
        let kind = ActionKind::from_name(action).expect("a known action");
        let digest = action_args_digest(action, args).expect("canonical arguments");
        serde_json::to_string(&json!({
            "event": "proposed",
            "proposal": {
                "id": action_id(&digest),
                "action": action,
                "args": args,
                "argsDigest": digest,
                "createdMs": now,
                "expiresAt": now.saturating_add(PLAN_TTL_MS),
                "summary": kind.summary(args),
                "details": kind.details(args),
            }
        }))
        .expect("a journal line")
    }

    fn write_journal(dir: &Path, text: &str) -> PathBuf {
        let path = dir.join(ACTION_PROPOSALS_FILE);
        fs::write(&path, text).expect("the journal");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode 0600");
        path
    }

    fn quarantined(dir: &Path) -> bool {
        fs::read_dir(dir)
            .expect("the directory")
            .filter_map(Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(&format!("{ACTION_PROPOSALS_FILE}.bad-"))
            })
    }

    /// A digest-pinned image distinct from [`OTHER_IMAGE`].
    const PINNED_IMAGE: &str = "docker.io/library/postgres@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    /// Another pinned image, as a kernel configured differently would name.
    const OTHER_IMAGE: &str = "docker.io/library/postgres@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    #[test]
    fn the_image_row_says_what_boots_what_its_name_leaves_open_and_what_a_machine_runs() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let open = " (no digest: Incus takes what that name gives when the service is created)";
        // By its digest: the reference, and nothing more.
        let pinned = format!("docker.io/library/app@{digest}");
        assert_eq!(image_words(&pinned), pinned);
        let local = format!("local:built@{digest}");
        assert_eq!(image_words(&local), local);
        // No digest: the name, and the words that say what that leaves open.
        assert_eq!(
            image_words("images:debian/13"),
            format!("images:debian/13{open}")
        );
        assert_eq!(image_words("local:built"), format!("local:built{open}"));
        // A machine that names the version it runs: its own system image first, with those words when it has no
        // digest, then the version.
        let version = format!("registry.example/server@{digest}");
        assert_eq!(
            image_words(&format!("images:debian/13/cloud running {version}")),
            format!("images:debian/13/cloud{open}, running {version}")
        );
        assert_eq!(
            image_words(&format!("images:debian/13@{digest} running {version}")),
            format!("images:debian/13@{digest}, running {version}")
        );
        // The template's content: the whole value, and what it means.
        assert_eq!(
            template_content_words(&"ab".repeat(32)),
            format!(
                "{}. Arca creates this only if the template on the node is still exactly this one.",
                "ab".repeat(32)
            )
        );
    }

    #[test]
    fn a_proposed_database_names_the_configured_image_or_the_template_the_kernel_filled_in() {
        let create = ActionKind::PostgresCreate;
        // The config names the image: it is filled in, and neither another image nor a template is taken.
        assert_eq!(
            create.prepare(&json!({ "name": "orders" }), Some(PINNED_IMAGE)),
            Ok(json!({ "name": "orders", "image": PINNED_IMAGE }))
        );
        assert_eq!(
            create.prepare(
                &json!({ "name": "orders", "image": OTHER_IMAGE }),
                Some(PINNED_IMAGE)
            ),
            Err("args/image: a proposal uses the kernel's configured pinned image; it cannot choose another".to_string())
        );
        let filled = json!({
            "name": "orders",
            "template": crate::service::DATABASE_TEMPLATE,
            "image": PINNED_IMAGE
        });
        assert_eq!(
            create.prepare(&filled, Some(PINNED_IMAGE)),
            Err("args/template: this node's config names kernel.postgresImage, so a database is made from that image and from no template".to_string())
        );
        // No image in the config: the proposal is the one the kernel filled in, whole, or it is refused. A replayed
        // record is checked by the same rule, so one made under a config that has changed since does not wait on.
        assert_eq!(create.prepare(&filled, None), Ok(filled.clone()));
        let unfilled = "args/template: the kernel names the template (postgres-autopg) and the image it pins when the proposal is made; a caller names neither";
        for args in [
            json!({ "name": "orders" }),
            json!({ "name": "orders", "image": PINNED_IMAGE }),
            json!({ "name": "orders", "template": crate::service::DATABASE_TEMPLATE }),
            json!({ "name": "orders", "template": "app", "image": PINNED_IMAGE }),
            json!({ "name": "orders", "template": crate::service::DATABASE_TEMPLATE, "image": "postgres:18" }),
        ] {
            assert_eq!(
                create.prepare(&args, None),
                Err(unfilled.to_string()),
                "{args}"
            );
        }
        // The card of a template database says what the owner gets; the old kind's card is the one it was.
        let labels = |args: &Value| -> Vec<String> {
            create
                .details(args)
                .iter()
                .map(|row| row.label.clone())
                .collect()
        };
        assert_eq!(
            labels(&filled),
            ["Database", "Image", "Template", "Made as"]
        );
        // The card says the password is generated only when the node read that from its template, and carries the
        // stopped row a create's card has when the template would leave the database stopped.
        let rows = |fact: Option<&str>| -> Vec<(String, String)> {
            create
                .details_with_gpu(&filled, fact)
                .into_iter()
                .skip(3)
                .map(|row| (row.label, row.value))
                .collect()
        };
        let plain = "A service from this node's postgres-autopg template. Your assistant can connect it to your other services, and removing that service deletes the database with its data.";
        assert_eq!(rows(None), [("Made as".to_string(), plain.to_string())]);
        assert_eq!(
            rows(Some(DATABASE_PASSWORD_GENERATED)),
            [(
                "Made as".to_string(),
                "A service from this node's postgres-autopg template, with the password that template generates; Arca keeps it. Your assistant can connect it to your other services, and removing that service deletes the database with its data.".to_string()
            )]
        );
        assert_eq!(
            rows(Some("its template needs the secret POSTGRES_PASSWORD, which is not set yet")),
            [
                ("Made as".to_string(), plain.to_string()),
                (
                    "Start".to_string(),
                    "No: it is created stopped because its template needs the secret POSTGRES_PASSWORD, which is not set yet; it can be started later".to_string()
                )
            ]
        );
        assert_eq!(
            labels(&json!({ "name": "orders", "image": PINNED_IMAGE })),
            ["Database", "Image"]
        );
    }

    #[test]
    fn a_field_the_action_does_not_take_is_named_with_its_place_and_the_fields_it_takes() {
        let why = ActionKind::InstanceRestart
            .prepare(&json!({ "project": "default", "nmae-7": "x" }), None)
            .expect_err("an unknown field is refused");
        assert!(
            why.starts_with("args: unknown field 'nmae-7'; this verb takes: "),
            "the refusal names the place and the field: {why}"
        );
        assert!(
            why.contains("instance"),
            "it names the field the action takes: {why}"
        );
        // The case the issue gave: the field is `instance`, and `name` was sent.
        let why = ActionKind::InstanceRestart
            .prepare(&json!({ "project": "default", "name": "x" }), None)
            .expect_err("an unknown field is refused");
        assert!(
            why.starts_with("args: unknown field 'name'; this verb takes: "),
            "{why}"
        );
    }

    #[test]
    fn a_twenty_mib_journal_is_quarantined_and_the_store_starts_empty() {
        let dir = Temp::new("large");
        let path = dir.0.join(ACTION_PROPOSALS_FILE);
        let mut file = fs::File::create(&path).expect("the journal");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode 0600");
        let chunk = vec![b'x'; 64 * 1024];
        for _ in 0..(20 * 1024 * 1024 / chunk.len()) {
            file.write_all(&chunk).expect("the large journal");
        }
        file.sync_all().expect("sync");
        drop(file);

        let store = ActionProposalStore::open(&dir.0, 1_000, None);
        assert!(store.waiting().is_empty(), "the large file was not read");
        assert!(!path.exists(), "the large file was moved aside");
        let quarantined = fs::read_dir(&dir.0)
            .expect("the directory")
            .filter_map(Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with("action-proposals.jsonl.bad-")
            });
        assert!(quarantined, "the large file was quarantined");
    }

    #[test]
    fn a_decline_line_survives_a_hold_tick() {
        let dir = Temp::new("hold-keeps-lines");
        let mut store = ActionProposalStore::open(&dir.0, 1_000, None);
        let declined = store
            .propose(ActionKind::ServiceCreate, create_args("no"), 1_000, None)
            .expect("the declined proposal");
        let held = store
            .propose(ActionKind::ServiceCreate, create_args("held"), 1_000, None)
            .expect("the held proposal");
        store
            .decline_noting(&declined.id, "in the owner's signed-in session")
            .expect("the decline")
            .expect("it was waiting");
        // Less than half of the fifteen minutes is left: the session's hold moves the other one forward.
        let now = 1_000 + PLAN_TTL_MS / 2 + 1;
        assert_eq!(store.hold(now), 1);
        assert_eq!(store.waiting()[0].id, held.id);
        assert!(store.waiting()[0].expires_at > held.expires_at);
        let text = fs::read_to_string(dir.0.join(ACTION_PROPOSALS_FILE)).expect("the journal");
        assert!(
            text.lines()
                .any(|line| line.contains("\"declined\"") && line.contains(&declined.id)),
            "the decline is still journalled after the hold tick: {text}"
        );
    }

    #[test]
    fn opening_compacts_to_waiting_unexpired_proposals() {
        let dir = Temp::new("compact");
        let mut store = ActionProposalStore::open(&dir.0, 1_000, None);
        let first = store
            .propose(ActionKind::ServiceCreate, create_args("first"), 1_000, None)
            .expect("the first proposal");
        let second = store
            .propose(
                ActionKind::ServiceCreate,
                create_args("second"),
                1_000,
                None,
            )
            .expect("the second proposal");
        store.approve(&first.id).expect("the approval event");
        drop(store);

        let store = ActionProposalStore::open(&dir.0, 2_000, None);
        assert_eq!(store.waiting().len(), 1);
        assert_eq!(store.waiting()[0].id, second.id);
        let text =
            fs::read_to_string(dir.0.join(ACTION_PROPOSALS_FILE)).expect("the compacted journal");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "only the waiting proposal is kept");
        assert!(lines[0].contains(&second.id));
        assert!(!lines[0].contains(&first.id));
        assert!(!text.contains("approved"));
        drop(store);

        let store = ActionProposalStore::open(&dir.0, second.expires_at + 1, None);
        assert!(store.waiting().is_empty(), "the lapsed proposal is dropped");
        assert_eq!(
            fs::read_to_string(dir.0.join(ACTION_PROPOSALS_FILE)).expect("the compacted journal"),
            ""
        );
    }

    /// A tenant removal's card is kept across a restart only when it is a card this action writes for this tenant:
    /// another tenant's rows, another Effect, or another tenant's summary each give the card rebuilt from the arguments.
    #[test]
    fn a_tenant_removals_card_is_kept_across_a_restart_only_when_it_is_this_tenants() {
        let held = |id: &str| {
            let args = json!({ "id": id });
            let fact = TenantHeld {
                block: "192.0.2.16/29".to_string(),
                made_ms: 1_793_361_600_000,
                read_ms: 1_793_361_600_000,
                services: vec![HeldService {
                    name: "web".to_string(),
                    vm: false,
                    database: false,
                }],
            }
            .fact();
            (
                ActionKind::TenantRemove.summary_with(&args, Some(&fact)),
                ActionKind::TenantRemove.details_with_gpu(&args, Some(&fact)),
            )
        };
        let args = json!({ "id": "abcdefgh" });
        let rebuilt = (
            ActionKind::TenantRemove.summary(&args),
            ActionKind::TenantRemove.details(&args),
        );
        let (summary, details) = held("abcdefgh");
        assert_ne!((summary.clone(), details.clone()), rebuilt);
        // This tenant's card is kept whole.
        assert_eq!(
            loaded_words(ActionKind::TenantRemove, &args, &summary, &details),
            (summary.clone(), details.clone())
        );
        // Another tenant's rows under this tenant's summary.
        let (other_summary, other_details) = held("bbbbbbbb");
        assert_eq!(
            loaded_words(ActionKind::TenantRemove, &args, &summary, &other_details),
            rebuilt
        );
        // Another Effect.
        let mut changed = details.clone();
        changed[4].value = "Deletes nothing.".to_string();
        assert_eq!(
            loaded_words(ActionKind::TenantRemove, &args, &summary, &changed),
            rebuilt
        );
        // Another tenant's summary over this tenant's rows.
        assert_eq!(
            loaded_words(ActionKind::TenantRemove, &args, &other_summary, &details),
            rebuilt
        );
    }

    #[test]
    fn a_gpu_product_survives_a_restart_without_the_inventory() {
        let dir = Temp::new("gpu-product");
        let mut store = ActionProposalStore::open(&dir.0, 1_000, None);
        let proposed = store
            .propose(
                ActionKind::GpuAttach,
                json!({
                    "project": "arcak-gpu", "instance": "alpha", "kind": "container",
                    "uuid": "00000000-0000-4000-8000-0000000000a1", "pci": "0000:02:00.0"
                }),
                1_000,
                Some("NVIDIA GeForce RTX 4060 Ti"),
            )
            .expect("a GPU proposal");
        assert_eq!(
            proposed.details[2],
            ActionDetail {
                label: "GPU".to_string(),
                value: "NVIDIA GeForce RTX 4060 Ti (0000:02:00.0)".to_string(),
            }
        );
        drop(store);

        // A restart without an inventory still shows the product the owner approved; the journal is the kernel's own.
        let store = ActionProposalStore::open(&dir.0, 2_000, None);
        assert_eq!(store.waiting().len(), 1);
        assert_eq!(store.waiting()[0].details, proposed.details);
        assert_eq!(store.waiting()[0].summary, proposed.summary);
        assert!(store.waiting()[0].details[3].value.contains("shared"));
    }

    fn import_args() -> Value {
        ActionKind::InstanceImport
            .prepare(
                &json!({
                    "name": "web-1", "project": "people", "pool": "remote", "bridge": "br-lan",
                    "source": include_str!("../../arca-vmimport/tests/fixtures/uefi-two-disks-sg.xml"),
                }),
                None,
            )
            .expect("valid import arguments")
    }

    const IMPORT_CEPH_ROW: &str = "Arca reads the source pool src-pool on the Ceph cluster source-b as client.arca-import, set up to only read, and never writes it. It copies to the Ceph cluster ceph, writing only the images Incus made in the Incus pool remote";

    fn labels(details: &[ActionDetail]) -> Vec<&str> {
        details.iter().map(|row| row.label.as_str()).collect()
    }

    #[test]
    fn an_import_card_keeps_its_ceph_row_across_a_restart() {
        let dir = Temp::new("import-ceph");
        let mut store = ActionProposalStore::open(&dir.0, 1_000, None);
        let fact = crate::vm_import::ceph_fact(IMPORT_CEPH_ROW);
        let proposed = store
            .propose(
                ActionKind::InstanceImport,
                import_args(),
                1_000,
                Some(&fact),
            )
            .expect("an import proposal");
        let at = labels(&proposed.details)
            .iter()
            .position(|label| *label == "Ceph")
            .expect("a Ceph row");
        assert_eq!(proposed.details[at - 1].label, "Disk 2");
        assert_eq!(proposed.details[at].value, IMPORT_CEPH_ROW);
        drop(store);

        // A restart shows the card the owner was shown: the row is not in the arguments, the journal is the kernel's.
        let store = ActionProposalStore::open(&dir.0, 2_000, None);
        assert_eq!(store.waiting().len(), 1);
        assert_eq!(store.waiting()[0].details, proposed.details);
        assert_eq!(store.waiting()[0].summary, proposed.summary);
    }

    #[test]
    fn an_import_card_names_the_source_cluster_of_the_config_serve_starts_with() {
        let dir = Temp::new("import-reword");
        let mut store = ActionProposalStore::open(&dir.0, 1_000, None);
        let fact = crate::vm_import::ceph_fact(IMPORT_CEPH_ROW);
        let proposed = store
            .propose(
                ActionKind::InstanceImport,
                import_args(),
                1_000,
                Some(&fact),
            )
            .expect("an import proposal");
        drop(store);
        let config = |cluster: &str| -> crate::config::InstanceImportConfig {
            serde_json::from_value(json!({ "sourcePool": "src-pool", "cephCluster": cluster }))
                .expect("an import config")
        };
        let reopened = |import: Option<&crate::config::InstanceImportConfig>| {
            let mut store = ActionProposalStore::open(&dir.0, 2_000, None);
            store.reword_imports(|args, stored| {
                crate::vm_import::row_after_restart(import, args, stored)
            });
            let details = store.waiting()[0].details.clone();
            drop(store);
            // The journal holds the card as it was written again.
            assert_eq!(
                ActionProposalStore::open(&dir.0, 2_000, None).waiting()[0].details,
                details
            );
            details
        };
        let ceph = |details: &[ActionDetail]| -> Option<String> {
            details
                .iter()
                .find(|row| row.label == "Ceph")
                .map(|row| row.value.clone())
        };

        // The config the card was proposed under: the card stays as it was.
        assert_eq!(reopened(Some(&config("source-b"))), proposed.details);
        // Another source cluster: the row names it, and the target's cluster is left to Incus.
        let other = reopened(Some(&config("source-c")));
        assert_eq!(
            ceph(&other).as_deref(),
            Some(
                "Arca reads the source pool src-pool on the Ceph cluster source-c as client.arca-import, set up to only read, and never writes it. It writes only the images Incus makes in the Incus pool remote, on the cluster Incus names for it when the import runs"
            )
        );
        assert_eq!(labels(&other), labels(&proposed.details));
        // A source pool that does not hold the disks: the run refuses, and the card has no row.
        let elsewhere: crate::config::InstanceImportConfig =
            serde_json::from_value(json!({ "sourcePool": "one", "cephCluster": "source-c" }))
                .expect("an import config");
        assert_eq!(ceph(&reopened(Some(&elsewhere))), None);
        // No import config: no row, and every other row as it was.
        let none = reopened(None);
        assert_eq!(ceph(&none), None);
        assert_eq!(none, ActionKind::InstanceImport.details(&import_args()));
        assert_eq!(
            ActionProposalStore::open(&dir.0, 2_000, None).waiting()[0].args_digest,
            proposed.args_digest
        );
    }

    #[test]
    fn an_import_card_with_a_row_the_kernel_did_not_write_is_rebuilt() {
        let args = import_args();
        let line = |details: Vec<ActionDetail>| -> String {
            let mut line: Value =
                serde_json::from_str(&proposed_line("instance_import", &args, 1_000))
                    .expect("a journal line");
            line["proposal"]["details"] = serde_json::to_value(details).expect("rows");
            line.to_string()
        };
        let row = |value: &str| ActionDetail {
            label: "Ceph".to_string(),
            value: value.to_string(),
        };
        let plain = ActionKind::InstanceImport.details(&args);
        let at = labels(&plain)
            .iter()
            .rposition(|label| label.starts_with("Disk"))
            .expect("a disk row")
            + 1;
        let with = |rows: &[ActionDetail], at: usize| {
            let mut details = plain.clone();
            details.splice(at..at, rows.iter().cloned());
            details
        };
        for forged in [
            // Not a row the kernel writes.
            with(&[row("Writes nothing anywhere")], at),
            // Two rows.
            with(&[row(IMPORT_CEPH_ROW), row(IMPORT_CEPH_ROW)], at),
            // In the wrong place.
            with(&[row(IMPORT_CEPH_ROW)], 0),
        ] {
            let dir = Temp::new("import-forged");
            write_journal(&dir.0, &format!("{}\n", line(forged)));
            let store = ActionProposalStore::open(&dir.0, 2_000, None);
            assert_eq!(store.waiting().len(), 1);
            assert_eq!(store.waiting()[0].details, plain);
        }
        // Another row changed beside a good Ceph row is rebuilt too.
        let mut changed = with(&[row(IMPORT_CEPH_ROW)], at);
        changed[0].value = "a VM the owner did not see".to_string();
        let dir = Temp::new("import-changed");
        write_journal(&dir.0, &format!("{}\n", line(changed)));
        let store = ActionProposalStore::open(&dir.0, 2_000, None);
        assert_eq!(store.waiting()[0].details, plain);
        // A card without the row stays without it.
        let dir = Temp::new("import-plain");
        write_journal(&dir.0, &format!("{}\n", line(plain.clone())));
        let store = ActionProposalStore::open(&dir.0, 2_000, None);
        assert_eq!(store.waiting()[0].details, plain);
    }

    #[test]
    fn a_replayed_proposal_is_validated_again_and_a_failed_one_quarantines() {
        let dir = Temp::new("replay-invalid");
        // The id and digest match these arguments, so only the action's own validation can refuse them.
        let line = proposed_line(
            "service_create",
            &json!({ "name": "BAD NAME", "template": "nats" }),
            1_000,
        );
        let path = write_journal(&dir.0, &format!("{line}\n"));

        let store = ActionProposalStore::open(&dir.0, 1_000, None);
        assert!(
            store.waiting().is_empty(),
            "an invalid proposal is not accepted from the journal"
        );
        assert!(!path.exists(), "the journal was moved aside");
        assert!(quarantined(&dir.0), "the invalid journal was quarantined");
    }

    #[test]
    fn a_databases_card_keeps_what_the_node_read_from_its_template_on_replay() {
        let action = ActionKind::PostgresCreate;
        let args = json!({
            "name": "orders",
            "template": crate::service::DATABASE_TEMPLATE,
            "image": PINNED_IMAGE
        });
        let reason = "its template needs the secret POSTGRES_PASSWORD, which is not set yet";
        // Proposed from a template that generates no password: the journal's rows carry the Start row, and a replay
        // keeps it, so the owner still sees that the database is created stopped.
        let stopped = action.details_with_gpu(&args, Some(reason));
        assert_eq!(stopped.last().map(|row| row.label.as_str()), Some("Start"));
        assert_eq!(stopped.last().unwrap().value, stopped_words(reason));
        assert_eq!(loaded_words(action, &args, "", &stopped).1, stopped);
        // Proposed from a template that generates it: the claim is kept too.
        let generated = action.details_with_gpu(&args, Some(DATABASE_PASSWORD_GENERATED));
        assert_ne!(generated, action.details(&args));
        assert_eq!(loaded_words(action, &args, "", &generated).1, generated);
        // Rows with neither are the rows the arguments give, and stay.
        let plain = action.details(&args);
        assert_eq!(loaded_words(action, &args, "", &plain).1, plain);
        // Rows that do not fit the arguments, a Start row in other words, a second Start row, and a claim on a row
        // that also says stopped are rebuilt from the arguments alone: no claim, no row.
        let other = json!({
            "name": "other",
            "template": crate::service::DATABASE_TEMPLATE,
            "image": PINNED_IMAGE
        });
        assert_eq!(
            loaded_words(action, &other, "", &stopped).1,
            action.details(&other)
        );
        assert_eq!(
            loaded_words(action, &other, "", &generated).1,
            action.details(&other)
        );
        let mut forged = stopped.clone();
        forged.last_mut().unwrap().value = "Yes: anything".to_string();
        assert_eq!(loaded_words(action, &args, "", &forged).1, plain);
        let mut twice = stopped.clone();
        twice.push(stopped.last().unwrap().clone());
        assert_eq!(loaded_words(action, &args, "", &twice).1, plain);
        let mut both = generated.clone();
        both.push(stopped.last().unwrap().clone());
        assert_eq!(loaded_words(action, &args, "", &both).1, plain);
        // A proposal that binds its template's content has that row last, after the Start row: both are kept.
        let bound = json!({
            "name": "orders",
            "template": crate::service::DATABASE_TEMPLATE,
            "image": PINNED_IMAGE,
            "templateDigest": "ab".repeat(32)
        });
        let stopped_bound = action.details_with_gpu(&bound, Some(reason));
        let labels: Vec<&str> = stopped_bound.iter().map(|row| row.label.as_str()).collect();
        assert_eq!(
            labels,
            [
                "Database",
                "Image",
                "Template",
                "Made as",
                "Start",
                "Template content"
            ]
        );
        assert_eq!(
            loaded_words(action, &bound, "", &stopped_bound).1,
            stopped_bound
        );
        let generated_bound = action.details_with_gpu(&bound, Some(DATABASE_PASSWORD_GENERATED));
        assert_eq!(
            loaded_words(action, &bound, "", &generated_bound).1,
            generated_bound
        );
        // A Start row moved to the end, after the template's content, is not the card this action writes.
        let mut moved = stopped_bound.clone();
        let start = moved.remove(4);
        moved.push(start);
        assert_eq!(
            loaded_words(action, &bound, "", &moved).1,
            action.details(&bound)
        );
        // A database of the old kind has no such rows: its card is rebuilt from its arguments, as before.
        let old_kind = json!({ "name": "orders", "image": PINNED_IMAGE });
        assert_eq!(
            loaded_words(action, &old_kind, "", &stopped).1,
            action.details(&old_kind)
        );
    }

    #[test]
    fn a_creates_stopped_row_is_kept_on_replay_only_when_it_is_such_a_row_for_these_arguments() {
        let reason = "its template needs the secret TUNNEL_TOKEN, which is not set yet";
        let action = ActionKind::ServiceCreate;
        // Proposed with the template's reason: the journal's rows carry it, and a replay keeps them.
        let args = json!({ "name": "tunnel", "template": "tunnel" });
        let stored = action.details_with_gpu(&args, Some(reason));
        assert_eq!(stored.last().map(|row| row.label.as_str()), Some("Start"));
        assert_eq!(stored.last().unwrap().value, stopped_words(reason));
        assert_eq!(loaded_words(action, &args, "", &stored).1, stored);
        // The same with `start: true`: "Yes" is never shown for a template that is created stopped.
        let named = json!({ "name": "tunnel", "template": "tunnel", "start": true });
        let stored_named = action.details_with_gpu(&named, Some(reason));
        assert_eq!(stored_named.last().unwrap().value, stopped_words(reason));
        assert_eq!(
            loaded_words(action, &named, "", &stored_named).1,
            stored_named
        );
        // Rows that do not fit the arguments, or a Start row in other words, are rebuilt from the arguments alone.
        let other = json!({ "name": "other", "template": "tunnel" });
        assert_eq!(
            loaded_words(action, &other, "", &stored).1,
            action.details(&other)
        );
        let mut forged = stored.clone();
        forged.last_mut().unwrap().value = "Yes: anything".to_string();
        assert_eq!(
            loaded_words(action, &args, "", &forged).1,
            action.details(&args)
        );
        // The call's own `start: false` is in the arguments, and its row is always rebuilt from them.
        let asked = json!({ "name": "tunnel", "template": "tunnel", "start": false });
        let rebuilt = loaded_words(
            action,
            &asked,
            "",
            &action.details_with_gpu(&asked, Some(reason)),
        )
        .1;
        assert_eq!(rebuilt, action.details(&asked));
        assert_eq!(rebuilt.last().unwrap().value, start_words(false));
    }

    #[test]
    fn the_kernels_configured_image_is_the_authority_on_replay() {
        let dir = Temp::new("replay-image");
        let args = json!({ "name": "orders", "image": PINNED_IMAGE });
        let line = proposed_line("postgres_create", &args, 1_000);
        let path = write_journal(&dir.0, &format!("{line}\n"));

        // The configured image matches the journal's, so the proposal waits and carries the configured image.
        let store = ActionProposalStore::open(&dir.0, 1_000, Some(PINNED_IMAGE));
        assert_eq!(store.waiting().len(), 1);
        assert_eq!(store.waiting()[0].args["image"], json!(PINNED_IMAGE));
        drop(store);

        // A restart configured with another pinned image must not trust the copy the journal carries.
        let store = ActionProposalStore::open(&dir.0, 1_000, Some(OTHER_IMAGE));
        assert!(
            store.waiting().is_empty(),
            "a different configured image refuses the replayed proposal"
        );
        assert!(!path.exists());
        assert!(quarantined(&dir.0));

        // Nor does a kernel with no configured image read one out of the journal.
        let path = write_journal(&dir.0, &format!("{line}\n"));
        let store = ActionProposalStore::open(&dir.0, 1_000, None);
        assert!(
            store.waiting().is_empty(),
            "the journal's image is never the configured default"
        );
        assert!(!path.exists());
    }

    #[test]
    fn a_torn_last_line_without_its_newline_is_dropped_and_the_journal_compacted() {
        let dir = Temp::new("torn-tail");
        let valid = proposed_line("service_create", &create_args("nats"), 1_000);
        let path = write_journal(
            &dir.0,
            &format!("{valid}\n{{\"event\":\"proposed\",\"proposal\":{{"),
        );

        let store = ActionProposalStore::open(&dir.0, 1_000, None);
        assert_eq!(store.waiting().len(), 1, "the complete event survives");
        assert!(!quarantined(&dir.0), "a torn tail does not quarantine");
        let text = fs::read_to_string(&path).expect("the compacted journal");
        assert_eq!(text.lines().count(), 1, "the torn tail was dropped");
        assert!(text.ends_with('\n'), "the rewrite terminates every line");
    }

    #[test]
    fn a_malformed_line_before_the_last_still_quarantines() {
        let dir = Temp::new("malformed-middle");
        let valid = proposed_line("service_create", &create_args("nats"), 1_000);
        let path = write_journal(&dir.0, &format!("{valid}\nthis is not an event\n{valid}\n"));

        let store = ActionProposalStore::open(&dir.0, 1_000, None);
        assert!(store.waiting().is_empty());
        assert!(!path.exists());
        assert!(quarantined(&dir.0));
    }

    #[test]
    fn a_malformed_last_line_with_its_newline_quarantines() {
        let dir = Temp::new("malformed-last");
        let valid = proposed_line("service_create", &create_args("nats"), 1_000);
        let path = write_journal(&dir.0, &format!("{valid}\nthis is not an event\n"));

        let store = ActionProposalStore::open(&dir.0, 1_000, None);
        assert!(store.waiting().is_empty());
        assert!(!path.exists());
        assert!(quarantined(&dir.0));
    }

    #[test]
    fn opening_removes_only_its_own_stale_compaction_temps() {
        let dir = Temp::new("stale-temps");
        let stale = dir.0.join(format!(".{ACTION_PROPOSALS_FILE}.tmp-4242-0"));
        fs::write(&stale, b"half written").expect("a stale temp");
        let stale_hex = dir
            .0
            .join(format!(".{ACTION_PROPOSALS_FILE}.tmp-1-deadbeef"));
        fs::write(&stale_hex, b"half written").expect("a stale temp");
        let foreign = dir.0.join("notes.txt");
        fs::write(&foreign, b"keep").expect("a foreign file");
        let lookalike = dir
            .0
            .join(format!(".{ACTION_PROPOSALS_FILE}.tmp-not-a-pid-0"));
        fs::write(&lookalike, b"keep").expect("a lookalike file");
        let temp_dir = dir.0.join(format!(".{ACTION_PROPOSALS_FILE}.tmp-7-aa"));
        fs::create_dir(&temp_dir).expect("a directory with a similar name");

        let store = ActionProposalStore::open(&dir.0, 1_000, None);
        assert!(store.waiting().is_empty());
        assert!(!stale.exists(), "the exact temp naming is removed");
        assert!(
            !stale_hex.exists(),
            "another process id's temp is removed too"
        );
        assert!(foreign.exists(), "an unrelated file is never touched");
        assert!(
            lookalike.exists(),
            "a similar name that is not the exact naming stays"
        );
        assert!(temp_dir.exists(), "a directory is never removed");
    }

    #[test]
    fn the_journal_compacts_after_it_passes_its_size_threshold() {
        let dir = Temp::new("threshold");
        let path = dir.0.join(ACTION_PROPOSALS_FILE);
        let default_store = ActionProposalStore::open(&dir.0, 1_000, None);
        assert_eq!(
            default_store.compact_after, MAX_COMPACT_BYTES,
            "production store uses MAX_COMPACT_BYTES"
        );
        let threshold = 4 * 1024;
        let mut store = default_store.with_compact_after(threshold);
        let mut appended = 0u64;
        let mut compacted = false;
        for index in 0..6_000u32 {
            let before = fs::metadata(&path).map_or(0, |meta| meta.len());
            let proposal = store
                .propose(
                    ActionKind::ServiceCreate,
                    create_args(&format!("bulk{index}")),
                    1_000,
                    None,
                )
                .expect("a proposal");
            let after = fs::metadata(&path).expect("the journal").len();
            if after < before {
                compacted = true;
                break;
            }
            appended = appended.saturating_add(after.saturating_sub(before));

            store.approve(&proposal.id).expect("the approval");
            let approved = fs::metadata(&path).expect("the journal").len();
            if approved < after {
                compacted = true;
                break;
            }
            appended = appended.saturating_add(approved.saturating_sub(after));
        }
        assert!(
            appended > threshold / 2,
            "the journal grew through many appended events"
        );
        assert!(
            compacted,
            "an append compacted the journal once it passed its size threshold"
        );
        let text = fs::read_to_string(&path).expect("the compacted journal");
        assert_eq!(
            text.lines().count(),
            store.waiting().len(),
            "the journal holds exactly the waiting set"
        );
        for proposal in store.waiting() {
            assert!(text.contains(&proposal.id));
        }
        let reopened = ActionProposalStore::open(&dir.0, 1_000, None);
        assert_eq!(
            reopened.waiting().len(),
            store.waiting().len(),
            "reopening after compaction keeps the exact waiting set"
        );
        for proposal in store.waiting() {
            assert!(reopened.get(&proposal.id).is_some());
        }
    }

    #[test]
    fn an_append_after_a_torn_tail_starts_on_a_new_line() {
        let dir = Temp::new("torn-append");
        let first = proposed_line("service_create", &create_args("nats"), 1_000);
        // A complete last event whose terminating newline was never written.
        let path = write_journal(&dir.0, &first);
        let mut store = ActionProposalStore {
            path: path.clone(),
            waiting: Vec::new(),
            compact_after: MAX_COMPACT_BYTES,
        };
        let fresh = store
            .propose(ActionKind::ServiceCreate, create_args("fresh"), 2_000, None)
            .expect("the append");

        let text = fs::read_to_string(&path).expect("the journal");
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines.len(),
            2,
            "the new event is not glued to the torn line"
        );
        assert_eq!(lines[0], first, "the torn line keeps its own content");
        assert!(lines[1].contains(&fresh.id));
    }

    #[test]
    fn the_per_token_window_allows_thirty_and_then_waits() {
        let limiter = ProposalRateLimiter::default();
        for index in 0..PROPOSAL_RATE_MAX as u64 {
            assert!(limiter.allow("one", 1_000 + index));
        }
        assert!(!limiter.allow("one", 1_000 + PROPOSAL_RATE_MAX as u64));
        assert_eq!(
            limiter.wait_ms("one", 1_000 + PROPOSAL_RATE_MAX as u64),
            Some(PROPOSAL_RATE_WINDOW_MS - PROPOSAL_RATE_MAX as u64),
            "the wait ends when the oldest proposal leaves the window"
        );
        assert_eq!(limiter.wait_ms("two", 1_000), None, "no window, no wait");
        assert!(
            limiter.allow("two", 1_000),
            "another token has its own window"
        );
        assert!(
            limiter.allow("one", 1_000 + PROPOSAL_RATE_WINDOW_MS),
            "the first entry left the window"
        );
    }

    /// Issue 117: the card is read by the owner, so its words name no verb an assistant calls. Every action's sentence,
    /// rows (with each fact a card can carry) and undo line are checked against every gated verb name.
    #[test]
    fn no_card_word_is_a_verb_name() {
        let args = json!({
            "name": "blog", "template": crate::service::DATABASE_TEMPLATE, "image": PINNED_IMAGE,
            "templateDigest": "ab".repeat(32), "start": false, "from": "web", "to": "blog", "reach": "tailnet",
            "instance": "web", "project": "default", "pci": "0000:01:00.0", "kind": "container", "id": "t-1",
            "deploy": "d-1", "pool": "snapshots", "snapshot": "s-1"
        });
        let facts = [
            None,
            Some(DATABASE_PASSWORD_GENERATED),
            Some("its template needs the secret POSTGRES_PASSWORD, which is not set yet"),
        ];
        for kind in ActionKind::ALL {
            let mut words = vec![kind.summary(&args), kind.undo_words().to_string()];
            for fact in facts {
                words.extend(
                    kind.details_with_gpu(&args, fact)
                        .into_iter()
                        .map(|row| row.value),
                );
            }
            words.push(start_words(false).to_string());
            for word in &words {
                for verb in ActionKind::ALL {
                    assert!(
                        !word.contains(verb.as_str()),
                        "{}: {word:?} names {}",
                        kind.as_str(),
                        verb.as_str()
                    );
                }
            }
            assert!(!kind.undo_words().is_empty(), "{}", kind.as_str());
        }
    }

    /// Issue 117: a database's card leads with what the owner gets, not with the image it is made from.
    #[test]
    fn a_database_card_says_a_postgres_database_called_its_name() {
        let args = json!({ "name": "blog", "template": crate::service::DATABASE_TEMPLATE, "image": PINNED_IMAGE });
        assert_eq!(
            ActionKind::PostgresCreate.summary(&args),
            "Create a Postgres database called blog"
        );
        assert_eq!(
            ActionKind::PostgresCreate.undo_words(),
            "Ask your assistant to remove it. Removing it deletes the database with its data."
        );
    }

    /// Issue 117: what a create from a template takes of the node, read from the template its fingerprint is of. A
    /// container whose template sets no limit runs at the share of Arca's service profile, so the card names that share;
    /// a container with no root size in its template takes the tenant profile's root size in a tenant.
    #[test]
    fn a_create_says_what_it_uses_of_the_node() {
        let template = |extra: Value| -> crate::service::Template {
            let mut base = json!({ "name": "t", "kind": "oci", "image": "docker.io/library/nats" });
            for (key, value) in extra.as_object().expect("an object") {
                base[key] = value.clone();
            }
            serde_json::from_value(base).expect("a template")
        };
        let node = false;
        let tenant = true;
        assert_eq!(
            uses_words(&template(json!({})), node),
            "Up to 2 CPUs and 2GiB of memory (Arca's default for a service), and the disk its files take."
        );
        assert_eq!(
            uses_words(
                &template(json!({ "limits": { "cpu": "2", "memory": "4GiB" } })),
                node
            ),
            "Up to 2 CPUs and 4GiB of memory, and the disk its files take."
        );
        assert_eq!(
            uses_words(
                &template(
                    json!({ "limits": { "cpu": "1" }, "data": { "path": "/data", "size": "10GiB" } })
                ),
                node
            ),
            "Up to 1 CPU and 2GiB of memory (the memory is Arca's default for a service), the disk its files take, and a 10GiB disk for its data."
        );
        assert_eq!(
            uses_words(&template(json!({ "limits": { "memory": "1GiB" } })), node),
            "Up to 2 CPUs and 1GiB of memory (the CPUs are Arca's default for a service), and the disk its files take."
        );
        assert_eq!(
            uses_words(&template(json!({})), tenant),
            "Up to 2 CPUs and 2GiB of memory (Arca's default for a service), and a 16GiB disk."
        );
        assert_eq!(
            uses_words(
                &template(json!({ "data": { "path": "/data", "size": "10GiB" } })),
                tenant
            ),
            "Up to 2 CPUs and 2GiB of memory (Arca's default for a service), a 16GiB disk, and a 10GiB disk for its data."
        );
        assert_eq!(
            uses_words(
                &template(json!({
                    "kind": "virtual-machine", "limits": { "cpu": "4", "memory": "8GiB" }, "rootSize": "40GiB"
                })),
                node
            ),
            "4 CPUs, 8GiB of memory and a 40GiB disk."
        );
        // The default named is the service profile's own, the one a tenant's project is given.
        assert_eq!(arca_netproject::tenant::PROFILE_CPU, 2);
        assert_eq!(arca_netproject::tenant::PROFILE_MEMORY, "2GiB");
        assert_eq!(arca_netproject::tenant::CONTAINER_ROOT_SIZE, "16GiB");
    }

    #[test]
    fn container_options_card_names_the_root_size_on_the_node_and_in_a_tenant() {
        for kind in ["oci", "system"] {
            for root in ["30GiB", "500GiB"] {
                let template: crate::service::Template = serde_json::from_value(json!({
                    "name": "app", "kind": kind, "image": "local:app", "rootSize": root,
                    "data": { "path": "/data", "size": "10GiB" }
                }))
                .unwrap();
                for in_tenant in [false, true] {
                    assert_eq!(
                        uses_words(&template, in_tenant),
                        format!(
                            "Up to 2 CPUs and 2GiB of memory (Arca's default for a service), a {root} disk, and a 10GiB disk for its data."
                        ),
                        "{kind}, tenant={in_tenant}"
                    );
                }
            }
        }
    }

    /// Only a create says what it uses: a proposal of another action is given no `uses`, and a journal line that
    /// carries one for such an action loads without it.
    #[test]
    fn only_a_create_carries_what_it_uses() {
        let dir = Temp::new("uses-only-create");
        let mut store = ActionProposalStore::open(&dir.0, 1_000, None);
        let restart = json!({ "project": "default", "instance": "web" });
        let proposed = store
            .propose_using(
                ActionKind::InstanceRestart,
                restart.clone(),
                1_000,
                None,
                Some("Up to 2 CPUs".to_string()),
            )
            .expect("proposed");
        assert_eq!(proposed.uses, None);
        let other = Temp::new("uses-planted");
        let mut line: Value =
            serde_json::from_str(&proposed_line("instance_restart", &restart, 1_000))
                .expect("JSON");
        line["proposal"]["uses"] = json!("Planted words");
        write_journal(&other.0, &format!("{line}\n"));
        let reopened = ActionProposalStore::open(&other.0, 1_001, None);
        assert_eq!(reopened.waiting().len(), 1);
        assert_eq!(reopened.waiting()[0].uses, None);
    }

    /// Storage is added from a folder as well as from a disk: the undo line claims no erased disk for a folder.
    #[test]
    fn storage_add_undo_claims_no_erase_for_a_folder() {
        let undo = ActionKind::StorageAdd.undo_words();
        assert!(!undo.contains("A disk that was erased"), "{undo}");
        assert!(undo.starts_with("If a disk was erased for it"), "{undo}");
    }

    /// The card's `Version` row is a label kept with the proposal: it survives the journal when it is the row Arca writes
    /// for the proposal's digest, a planted one is dropped, and the args digest is the same with it or without it.
    #[test]
    fn a_version_row_is_kept_through_the_journal_and_a_planted_one_is_dropped() {
        let digest = format!("sha256:{}", "e".repeat(64));
        let mut args = create_args("omni");
        args["digest"] = json!(digest);
        let row = ActionDetail {
            label: crate::image_version::ROW_LABEL.to_string(),
            value: crate::image_version::version_words(
                crate::image_version::OMNI_IMAGE,
                &digest,
                Some("v2.261024.2"),
            )
            .expect("Omni's image is looked up"),
        };
        let dir = Temp::new("version-row");
        let mut store = ActionProposalStore::open(&dir.0, 1_000, None);
        let proposed = store
            .propose_labelled(
                ActionKind::ServiceCreate,
                args.clone(),
                1_000,
                None,
                None,
                Some(row.clone()),
            )
            .expect("proposed");
        assert_eq!(proposed.details.last(), Some(&row));
        assert_eq!(
            Some(proposed.args_digest.clone()),
            action_args_digest("service_create", &args)
        );
        let reopened = ActionProposalStore::open(&dir.0, 1_001, None);
        assert_eq!(reopened.waiting()[0].details.last(), Some(&row));

        for planted in [
            "Omni v9.9.9 (sha256:0000) planted words",
            "Omni latest (also planted)",
        ] {
            let other = Temp::new("version-row-planted");
            let mut line: Value =
                serde_json::from_str(&proposed_line("service_create", &args, 1_000)).expect("JSON");
            line["proposal"]["details"]
                .as_array_mut()
                .expect("details")
                .push(json!({ "label": crate::image_version::ROW_LABEL, "value": planted }));
            write_journal(&other.0, &format!("{line}\n"));
            let reopened = ActionProposalStore::open(&other.0, 1_001, None);
            assert_eq!(reopened.waiting().len(), 1);
            assert!(
                reopened.waiting()[0]
                    .details
                    .iter()
                    .all(|row| row.label != crate::image_version::ROW_LABEL),
                "{planted}"
            );
        }
        // A row given to a proposal that names no digest is not kept either.
        let plain = store
            .propose_labelled(
                ActionKind::ServiceCreate,
                create_args("plain"),
                1_000,
                None,
                None,
                Some(row.clone()),
            )
            .expect("proposed");
        assert!(
            plain
                .details
                .iter()
                .all(|row| row.label != crate::image_version::ROW_LABEL)
        );
        // A create that names no digest is made at its template's pin, which its image names: the row for that digest
        // is kept, through the journal too, and a row for any other digest is not.
        let at = |name: &str, digest: &str| {
            let mut args = create_args(name);
            args["image"] = json!(format!("{}@{digest}", crate::image_version::OMNI_IMAGE));
            args
        };
        let pinned = store
            .propose_labelled(
                ActionKind::ServiceCreate,
                at("pinned", &digest),
                1_000,
                None,
                None,
                Some(row.clone()),
            )
            .expect("proposed");
        assert_eq!(pinned.details.last(), Some(&row));
        let reopened = ActionProposalStore::open(&dir.0, 1_001, None);
        let kept = reopened
            .waiting()
            .iter()
            .find(|proposal| proposal.id == pinned.id)
            .expect("kept");
        assert_eq!(kept.details.last(), Some(&row));
        let other = store
            .propose_labelled(
                ActionKind::ServiceCreate,
                at("other", &format!("sha256:{}", "f".repeat(64))),
                1_000,
                None,
                None,
                Some(row.clone()),
            )
            .expect("proposed");
        assert!(
            other
                .details
                .iter()
                .all(|row| row.label != crate::image_version::ROW_LABEL)
        );
    }

    /// A proposal keeps what its create uses through the journal, so the card says it after the kernel opens again.
    #[test]
    fn what_a_create_uses_is_kept_with_its_proposal() {
        let dir = Temp::new("uses");
        let mut store = ActionProposalStore::open(&dir.0, 1_000, None);
        let proposed = store
            .propose_using(
                ActionKind::ServiceCreate,
                create_args("web"),
                1_000,
                None,
                Some("Up to 2 CPUs".to_string()),
            )
            .expect("proposed");
        assert_eq!(proposed.uses.as_deref(), Some("Up to 2 CPUs"));
        let reopened = ActionProposalStore::open(&dir.0, 1_001, None);
        assert_eq!(reopened.waiting()[0].uses.as_deref(), Some("Up to 2 CPUs"));
        let other = store
            .propose(ActionKind::ServiceCreate, create_args("db"), 1_000, None)
            .expect("proposed");
        assert_eq!(other.uses, None);
    }

    #[test]
    fn service_reconfigure_data_size_card_distinguishes_hot_only_and_combined() {
        let hot_changes = json!({ "dataSize": { "from": "10GiB", "to": "50GiB" } });
        let combined_changes = json!({
            "dataSize": { "from": "10GiB", "to": "50GiB" },
            "environment": [{ "key": "MODE", "change": "changed", "value": "two", "was": "one" }]
        });
        assert!(is_hot_data_size_only(&hot_changes));
        assert!(!is_hot_data_size_only(&combined_changes));
        assert!(!is_hot_data_size_only(&json!({})));

        let hot_args = json!({ "name": "app", "changes": hot_changes });
        let hot_summary = ActionKind::ServiceReconfigure.summary(&hot_args);
        assert!(
            hot_summary.contains("Data volume: 10GiB -> 50GiB"),
            "{hot_summary}"
        );
        assert!(
            hot_summary.contains("online without restarting it"),
            "{hot_summary}"
        );
        assert!(!hot_summary.contains("restarting it once"), "{hot_summary}");
        let hot_rows = ActionKind::ServiceReconfigure.details(&hot_args);
        assert!(
            hot_rows
                .iter()
                .any(|row| { row.label == "Data volume" && row.value == "10GiB -> 50GiB" })
        );
        let hot_effect = hot_rows
            .iter()
            .find(|row| row.label == "Effect")
            .expect("Effect row");
        assert!(
            hot_effect.value.contains("online without restarting"),
            "{}",
            hot_effect.value
        );
        assert!(
            hot_effect.value.contains("cannot be shrunk"),
            "{}",
            hot_effect.value
        );
        let hot_undo = ActionKind::ServiceReconfigure.undo_words_for(&hot_args);
        assert!(hot_undo.contains("cannot be undone"), "{hot_undo}");
        assert!(hot_undo.contains("never shrink"), "{hot_undo}");

        let combined_args = json!({ "name": "app", "changes": combined_changes });
        let combined_summary = ActionKind::ServiceReconfigure.summary(&combined_args);
        assert!(
            combined_summary.contains("Data volume: 10GiB -> 50GiB"),
            "{combined_summary}"
        );
        assert!(
            combined_summary.contains("restarting it once if it runs"),
            "{combined_summary}"
        );
        let combined_rows = ActionKind::ServiceReconfigure.details(&combined_args);
        let combined_effect = combined_rows
            .iter()
            .find(|row| row.label == "Effect")
            .expect("Effect row");
        assert!(
            combined_effect
                .value
                .contains("grows the service's data volume online")
                && combined_effect
                    .value
                    .contains("restarts it once if it runs"),
            "{}",
            combined_effect.value
        );
        let combined_undo = ActionKind::ServiceReconfigure.undo_words_for(&combined_args);
        assert!(
            combined_undo.contains("keeping the grown volume size"),
            "{combined_undo}"
        );

        let sync_changes = json!({ "dataSize": { "from": "50GiB", "to": "80GiB", "sync": true } });
        assert!(is_hot_data_size_only(&sync_changes));
        assert!(is_data_size_sync(&sync_changes));
        assert!(!is_data_size_sync(&hot_changes));
        let sync_args = json!({ "name": "app", "changes": sync_changes });
        let sync_summary = ActionKind::ServiceReconfigure.summary(&sync_args);
        assert!(
            sync_summary.contains("Data volume (record sync): 50GiB -> 80GiB"),
            "{sync_summary}"
        );
        assert!(
            sync_summary.contains("updating the record without restarting it"),
            "{sync_summary}"
        );
        assert!(!sync_summary.contains("grows"), "{sync_summary}");
        let sync_rows = ActionKind::ServiceReconfigure.details(&sync_args);
        assert!(sync_rows.iter().any(|row| {
            row.label == "Data volume" && row.value == "50GiB -> 80GiB (record sync to live size)"
        }));
        let sync_effect = sync_rows
            .iter()
            .find(|row| row.label == "Effect")
            .expect("Effect row");
        assert!(
            sync_effect
                .value
                .contains("syncs the service's desired record")
                && sync_effect.value.contains("without changing the disk"),
            "{}",
            sync_effect.value
        );
        assert!(
            !sync_effect
                .value
                .contains("grows the service's data volume"),
            "{}",
            sync_effect.value
        );
        let sync_undo = ActionKind::ServiceReconfigure.undo_words_for(&sync_args);
        assert!(
            sync_undo.contains("disk itself is unchanged"),
            "{sync_undo}"
        );
    }

    #[test]
    fn a_declared_secret_beside_a_data_volume_grow_keeps_the_card_online_and_any_container_change_restarts()
     {
        let grow = json!({ "from": "10GiB", "to": "50GiB" });
        let declared = json!({ "name": "NEW_TOKEN", "change": "declared" });
        let changes = json!({ "dataSize": grow, "secrets": [declared] });
        assert!(is_hot_data_size_only(&changes));
        let args = json!({ "name": "app", "changes": changes });
        let summary = ActionKind::ServiceReconfigure.summary(&args);
        assert!(
            summary.contains("online without restarting it"),
            "{summary}"
        );
        assert!(!summary.contains("restarting it once"), "{summary}");
        let effect = ActionKind::ServiceReconfigure
            .details(&args)
            .into_iter()
            .find(|row| row.label == "Effect")
            .expect("Effect row");
        assert!(
            effect.value.contains("online without restarting"),
            "{}",
            effect.value
        );
        let undo = ActionKind::ServiceReconfigure.undo_words_for(&args);
        assert!(!undo.contains("if the restart fails"), "{undo}");

        // A secret that is generated or removed, beside a declared one or alone, changes the container.
        for change in ["generated", "removed"] {
            let other = json!({ "name": "OTHER", "change": change });
            for rows in [json!([other]), json!([declared, other])] {
                let with = json!({ "dataSize": grow, "secrets": rows });
                assert!(!is_hot_data_size_only(&with), "{with}");
            }
        }
        // Every other section keeps the restart, and so does one this does not know.
        for section in [
            "environment",
            "ports",
            "limits",
            "rawLxc",
            "noNewPrivileges",
            "runTmpfs",
            "entrypoint",
            "inference",
            "somethingNew",
        ] {
            let mut with = json!({ "dataSize": grow, "secrets": [declared] });
            with[section] = json!({ "from": "a", "to": "b" });
            assert!(!is_hot_data_size_only(&with), "{section}");
        }
        // A declared secret alone is no data volume change, and malformed secret rows are not trusted.
        assert!(!is_hot_data_size_only(&json!({ "secrets": [declared] })));
        assert!(!is_hot_data_size_only(
            &json!({ "dataSize": grow, "secrets": { "name": "NEW_TOKEN" } })
        ));
        assert!(!is_hot_data_size_only(
            &json!({ "dataSize": grow, "secrets": [{ "name": "NEW_TOKEN" }] })
        ));
        // A declared row must name its secret with non-empty text: a missing, empty or non-text name is not trusted, alone
        // or beside a well-formed row.
        for malformed in [
            json!({ "change": "declared" }),
            json!({ "name": "", "change": "declared" }),
            json!({ "name": 123, "change": "declared" }),
            json!({ "name": null, "change": "declared" }),
        ] {
            for rows in [json!([malformed]), json!([declared, malformed])] {
                let with = json!({ "dataSize": grow, "secrets": rows });
                assert!(!is_hot_data_size_only(&with), "{with}");
            }
        }
    }
}
