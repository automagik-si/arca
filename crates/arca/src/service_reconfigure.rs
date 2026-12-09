//! `service_reconfigure`: a container service is made what its template says now, behind one owner card.
//!
//! The service's record is rendered again from its CURRENT template: its environment (every value the template gives,
//! then what each of its links provides, as `service_connect` gave it), the secrets the template declares, its ports,
//! its CPU and memory limits, grow-only `data.size`, its `rawLxc` lines, its no-new-privileges, its entrypoint and
//! whether its `/run` is memory (`runTmpfs`). The difference from the record is the `changes` of the proposal: the
//! node works it out when the proposal is made, the card shows it row by row, and the approval binds it. When the
//! approved call runs it works the difference out again and refuses, changing nothing, unless it is the one the owner
//! approved; so what is applied is exactly what the card showed.
//!
//! A secret is named, never shown: an environment value that holds a secret, or that a link provides, is shown by its
//! key and the names of the secrets it holds. A secret the template declares and the service does not hold is shown
//! as a secret whose value is set separately (or that Arca makes now, when the template says `generate`). Nothing a
//! secret holds reaches the card, the answer or the journal.
//!
//! Then, in that order and once each: the record is saved (the node writes the instance's config and/or grows the data
//! volume from it), the service is restarted when it runs and container settings changed (a data-volume-only growth is
//! applied online without restarting), and its config and/or volume size are read back and compared with what was
//! applied. A write the node refused, or a restart that failed, puts the old container settings back while preserving
//! any already-grown data volume size (a block/ext4 volume cannot be shrunk). The steps are journalled in the service
//! update journal with key and secret names only. The image and existing data are not touched.
use super::service_update::{self, Claim, Journal, SERVICE_UPDATES_FILE, state_changer_for};
use super::*;
use crate::service::{ServiceConfig, Template};
use arca_incus::IncusError;
use arca_incus::StateAction;
use arca_kernel::desired::Entry;
use serde_json::Map;

/// What stands for a secret the template makes and the service does not hold yet, while a proposal is worked out: it
/// is made only when the approved call runs. Nothing a template renders can hold this text.
const NOT_MADE_YET: &str = "\u{0}not made yet\u{0}";

/// How an environment value of the service is shown.
#[derive(Clone, PartialEq)]
enum Kind {
    /// From the template alone: the value is shown.
    Plain,
    /// From the template, holding these secrets: shown by their names.
    Secrets(Vec<String>),
    /// What the link to this provider gives: never shown, since it may hold the provider's secrets.
    Link(String),
}

/// The verb a template's difference is applied by, which its words name.
#[derive(Clone, Copy)]
pub(super) enum Doing {
    Reconfigure,
    /// `service_update` with `withTemplate`: the difference goes in with the new image, in the same restart.
    Update,
}

impl Doing {
    fn verb(self) -> &'static str {
        match self {
            Self::Reconfigure => "reconfigure",
            Self::Update => "update",
        }
    }

    fn done(self) -> &'static str {
        match self {
            Self::Reconfigure => "reconfigured",
            Self::Update => "updated",
        }
    }
}

/// The service as its template says now, and how that differs from its record.
pub(super) struct Plan {
    /// The record as it will be. Its environment holds each value as it is, not yet behind a reference.
    pub(super) next: ServiceConfig,
    /// The environment keys whose values are kept behind a reference: those that hold a secret or come from a link.
    hidden: BTreeSet<String>,
    /// The hidden keys whose template line is one secret and nothing else, with that secret's own reference. A new or
    /// changed value of such a key names the secret's file, as a create writes it, and never a copy of its content: two
    /// files with one content make the instance's value read back as either reference, and a reconcile then writes it
    /// again.
    own: BTreeMap<String, String>,
    /// The secrets the template makes that the service does not hold yet, with their prefixes.
    generate: Vec<(String, String)>,
    /// The difference, as the card shows it and the approval binds it.
    pub(super) changes: Value,
    /// Whether the record changes: false when the only difference is a secret whose value is set separately.
    pub(super) writes: bool,
}

/// The names of the secrets `pattern` holds, in order, each once.
fn secrets_in(pattern: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut rest = pattern;
    while let Some(at) = rest.find("{{secret:") {
        let after = &rest[at + "{{secret:".len()..];
        let Some(end) = after.find("}}") else { break };
        let name = after[..end].to_string();
        if !names.contains(&name) {
            names.push(name);
        }
        rest = &after[end + 2..];
    }
    names
}

/// The value of each secret `template` declares that the service `config` holds.
fn held_values(
    node: &NodeConfig,
    config: &ServiceConfig,
    template: &Template,
) -> BTreeMap<String, String> {
    template
        .secrets
        .iter()
        .filter_map(|key| {
            let reference = service_wiring::secret_reference_in(node, config, key)?;
            let value = service_wiring::read_reference_in(node, &reference).ok()?;
            Some((key.clone(), value))
        })
        .collect()
}

/// What the link of `config` to `provider` gives now, by the provider's template: each value it provides, rendered.
/// `None` when the provider cannot be read or one of its values cannot be rendered: the link's values stay as they are.
fn link_values(
    node: &NodeConfig,
    provider: &ServiceConfig,
    port: u16,
) -> Option<BTreeMap<String, String>> {
    if provider.adopted || provider.function.is_some() {
        return None;
    }
    let template =
        crate::service::load_template(&node.state_dir.join("templates"), &provider.template)
            .ok()?;
    let values = held_values(node, provider, &template);
    let mut env = BTreeMap::new();
    for (key, pattern) in template
        .provides
        .as_ref()
        .and_then(|provides| provides["env"].as_object())
        .into_iter()
        .flatten()
    {
        let rendered = crate::service::render(
            pattern.as_str()?,
            &provider.name,
            &provider.ipv4,
            &provider.gateway,
            Some(port),
            &values,
        )?;
        env.insert(key.clone(), rendered);
    }
    Some(env)
}

/// The record's value of each environment key, as it is: a reference is read. `None` for a value that cannot be read.
/// The second part is whether the record holds the value itself, which then never held a secret and may be shown.
fn current_values(
    node: &NodeConfig,
    config: &ServiceConfig,
) -> BTreeMap<String, (Option<String>, bool)> {
    config
        .environment
        .iter()
        .map(|(key, value)| {
            let current = if value.contains(arca_providers::incus::SECRET_PREFIX) {
                (
                    value
                        .starts_with(arca_providers::incus::SECRET_PREFIX)
                        .then(|| service_wiring::read_reference_in(node, value).ok())
                        .flatten(),
                    false,
                )
            } else {
                (Some(value.clone()), true)
            };
            (key.clone(), current)
        })
        .collect()
}

/// The service `config` as its template says now. Reads files and nothing else: no secret is made and nothing written.
/// `made` names the secrets this run has just generated: they are shown as generated, as the card showed them, and
/// rendered with the values now in their files.
pub(super) fn plan(
    doing: Doing,
    node: &NodeConfig,
    entries: &[Entry],
    config: &ServiceConfig,
    made: &BTreeSet<String>,
) -> Result<Plan, CallError> {
    let name = &config.name;
    let verb = doing.verb();
    let template =
        crate::service::load_template(&node.state_dir.join("templates"), &config.template)
            .map_err(service_template_error)?;
    if template.is_vm() {
        return Err(service_refused(format!(
            "{verb} service {name}: its template {} is now a virtual machine's, and a container is not made one by a reconfigure. Nothing was changed",
            config.template
        )));
    }
    // The secrets: the ones the service holds, and the ones the template makes that it does not hold yet.
    let mut values = held_values(node, config, &template);
    let mut generate = Vec::new();
    let mut secret_rows = Vec::new();
    for key in &template.secrets {
        if made.contains(key) && values.contains_key(key) {
            secret_rows.push(json!({ "name": key, "change": "generated" }));
            continue;
        }
        if values.contains_key(key) {
            continue;
        }
        if let Some(prefix) = template.generate.get(key) {
            generate.push((key.clone(), prefix.clone()));
            values.insert(key.clone(), NOT_MADE_YET.to_string());
            secret_rows.push(json!({ "name": key, "change": "generated" }));
        } else {
            secret_rows.push(json!({ "name": key, "change": "declared" }));
        }
    }
    let mut secret_refs = config.secret_refs.clone();
    for key in config.secret_refs.keys() {
        if !template.secrets.contains(key) {
            secret_rows.push(json!({ "name": key, "change": "removed" }));
            secret_refs.remove(key);
        }
    }
    // The environment: the template's values, then what each link gives, which wins over the template's.
    let mut next_env: BTreeMap<String, (String, Kind)> = BTreeMap::new();
    let mut waiting: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (key, pattern) in &template.env {
        let held = secrets_in(pattern);
        match crate::service::render(
            pattern,
            name,
            &config.ipv4,
            &config.gateway,
            template.ports.first().copied(),
            &values,
        ) {
            Some(value) => {
                let kind = if held.is_empty() {
                    Kind::Plain
                } else {
                    Kind::Secrets(held)
                };
                next_env.insert(key.clone(), (value, kind));
            }
            None => {
                waiting.insert(
                    key.clone(),
                    held.into_iter()
                        .filter(|secret| !values.contains_key(secret))
                        .collect(),
                );
            }
        }
    }
    let current = current_values(node, config);
    let mut links = config.links.clone();
    for link in &mut links {
        let provider = service_entries(entries)
            .into_iter()
            .map(|(_, provider)| provider)
            .find(|provider| provider.name == link.to);
        match provider.and_then(|provider| link_values(node, &provider, link.port)) {
            Some(env) => {
                link.env = env.keys().cloned().collect();
                for (key, value) in env {
                    waiting.remove(&key);
                    next_env.insert(key, (value, Kind::Link(link.to.clone())));
                }
            }
            // A provider that cannot be read keeps giving what it gave.
            None => {
                for key in &link.env {
                    if let Some((Some(value), _)) = current.get(key) {
                        waiting.remove(key);
                        next_env.insert(key.clone(), (value.clone(), Kind::Link(link.to.clone())));
                    }
                }
            }
        }
    }
    // The rows: removed, then changed, then added, each in key order.
    let mut removed = Vec::new();
    let mut changed = Vec::new();
    let mut added = Vec::new();
    for (key, (value, kind)) in &next_env {
        let mut row = json!({ "key": key });
        match kind {
            Kind::Plain => row["value"] = json!(value),
            Kind::Secrets(names) => row["secrets"] = json!(names),
            Kind::Link(provider) => row["link"] = json!(provider),
        }
        match current.get(key) {
            None => {
                row["change"] = json!("added");
                added.push(row);
            }
            Some((now, shown)) if now.as_deref() != Some(value.as_str()) => {
                row["change"] = json!("changed");
                if *shown && *kind == Kind::Plain {
                    row["was"] = json!(now);
                }
                changed.push(row);
            }
            Some(_) => {}
        }
    }
    for key in current.keys().filter(|key| !next_env.contains_key(*key)) {
        let mut row = json!({ "key": key, "change": "removed" });
        if let Some(names) = waiting.get(key).filter(|names| !names.is_empty()) {
            row["needs"] = json!(names);
        }
        removed.push(row);
    }
    let environment: Vec<Value> = removed.into_iter().chain(changed).chain(added).collect();
    let mut changes = Map::new();
    if !environment.is_empty() {
        changes.insert("environment".into(), json!(environment));
    }
    if !secret_rows.is_empty() {
        changes.insert("secrets".into(), json!(secret_rows));
    }
    if template.ports != config.ports {
        changes.insert(
            "ports".into(),
            json!({ "from": config.ports, "to": template.ports }),
        );
    }
    // Low-level LXC config is the node's own project's alone: a tenant's service keeps what it has.
    let (raw_lxc, no_new_privileges) = if config.tenant.is_none() {
        (template.raw_lxc.clone(), template.no_new_privileges)
    } else {
        (config.raw_lxc.clone(), config.no_new_privileges)
    };
    // The card shows `raw.lxc` whole, as the instance carries it: `lxc.no_new_privs=1` (when set) beside the
    // template's own lines.
    let lines = |record: &ServiceConfig| -> Vec<String> {
        crate::service::raw_lxc_value(record)
            .map(|value| value.split('\n').map(str::to_string).collect())
            .unwrap_or_default()
    };
    let mut wanted = config.clone();
    wanted.raw_lxc = raw_lxc.clone();
    wanted.no_new_privileges = no_new_privileges;
    if raw_lxc != config.raw_lxc {
        changes.insert(
            "rawLxc".into(),
            json!({ "from": lines(config), "to": lines(&wanted) }),
        );
    }
    if no_new_privileges != config.no_new_privileges {
        changes.insert(
            "noNewPrivileges".into(),
            json!({ "from": config.no_new_privileges, "to": no_new_privileges }),
        );
    }
    // A memory `/run`, in the node's own project and in a tenant's alike: it loosens nothing.
    if template.memory_run() != config.run_tmpfs {
        changes.insert(
            "runTmpfs".into(),
            json!({ "from": config.run_tmpfs, "to": template.memory_run() }),
        );
    }
    // The entrypoint, with the scripts it reads from the template directory as they are now. A template that names none
    // leaves the service's own: Arca never takes an entrypoint off an instance (the reconciler sets one only), so a
    // change to none would be a card row that is never applied.
    let entrypoint = crate::service::entrypoint(&template, &node.state_dir.join("templates"))
        .map_err(service_template_error)?
        .or_else(|| config.entrypoint.clone());
    if entrypoint != config.entrypoint {
        let mut change = json!({
            "from": entrypoint_words(config.entrypoint.as_deref()),
            "to": entrypoint_words(entrypoint.as_deref()),
        });
        let scripts: Vec<&str> = template
            .entrypoint
            .iter()
            .flatten()
            .filter_map(|part| part.get("file").and_then(Value::as_str))
            .collect();
        if !scripts.is_empty() {
            change["scripts"] = json!(scripts);
        }
        changes.insert("entrypoint".into(), change);
    }
    // Whether the replica may hold a KV cache, as the template says now. Every difference is a card row, a record that
    // says nothing yet (one made before the marker was kept, `from` null) included: the owner approves the marker the
    // record will hold, so a reconfigure may record it alone, and no other change writes it off the card.
    if config.inference != Some(template.inference) {
        changes.insert(
            "inference".into(),
            json!({ "from": config.inference, "to": template.inference }),
        );
    }
    let mut next = config.clone();
    next.inference = Some(template.inference);
    if matches!(doing, Doing::Reconfigure) {
        let mut limits = config.limits.clone().unwrap_or_default();
        let mut limit_changes = Map::new();
        let template_limits = template.limits.as_ref();
        for (key, held, wanted) in [
            (
                "cpu",
                &mut limits.cpu,
                template_limits.and_then(|limits| limits.cpu.as_ref()),
            ),
            (
                "memory",
                &mut limits.memory,
                template_limits.and_then(|limits| limits.memory.as_ref()),
            ),
        ] {
            if held.as_ref() != wanted {
                limit_changes.insert(key.into(), json!({ "from": held, "to": wanted }));
                *held = wanted.cloned();
            }
        }
        if !limit_changes.is_empty() {
            next.limits = (limits.cpu.is_some()
                || limits.memory.is_some()
                || limits.has_io_limits()
                || limits.memory_hotplug.is_some())
            .then_some(limits);
            changes.insert("limits".into(), Value::Object(limit_changes.clone()));
        }
        let mut data_changed = false;
        // Preserve base behavior for legacy services, structural data mismatches, and uncapped
        // records: leave `next.data` untouched with no refusal and no live volume GET so unrelated
        // reconfigures (env, limits, ports, secrets, etc.) keep working.
        if let (Some(held), Some(wanted)) = (&config.data, &template.data)
            && held.path == wanted.path
            && held.uid == wanted.uid
            && held.gid == wanted.gid
            && let Some(rec_str) = held.size.as_deref()
        {
            match wanted.size.as_deref() {
                None => {
                    return Err(service_refused(format!(
                        "{verb} service {name}: cannot clear data volume size. Nothing was changed"
                    )));
                }
                Some(target_str) => {
                    let target_bytes = crate::service::incus_size_bytes(target_str)
                        .filter(|bytes| *bytes > 0)
                        .ok_or_else(|| {
                            service_refused(format!(
                                "{verb} service {name}: invalid data volume size {target_str:?}. Nothing was changed"
                            ))
                        })?;
                    let rec_bytes = crate::service::incus_size_bytes(rec_str)
                        .filter(|bytes| *bytes > 0)
                        .ok_or_else(|| {
                            service_refused(format!(
                                "{verb} service {name}: current data volume size {rec_str:?} is unreadable. Nothing was changed"
                            ))
                        })?;
                    if target_bytes < rec_bytes {
                        return Err(service_refused(format!(
                            "{verb} service {name}: data volume can only grow, never shrink (current {rec_str}, requested {target_str}). Nothing was changed"
                        )));
                    }
                    // Only read the live Incus volume when the template strictly grows past the
                    // recorded size: equal-byte spellings and unchanged sizes are a no-op with
                    // zero live GET, so unrelated reconfigures after an out-of-band grow succeed.
                    if target_bytes > rec_bytes {
                        let live_str = read_live_volume_size(node, config, verb)?.ok_or_else(|| {
                            service_refused(format!(
                                "{verb} service {name}: live data volume has no explicit size, so Arca cannot safely verify it before growing. Nothing was changed"
                            ))
                        })?;
                        let live_bytes = crate::service::incus_size_bytes(&live_str)
                            .filter(|bytes| *bytes > 0)
                            .ok_or_else(|| {
                                service_refused(format!(
                                    "{verb} service {name}: live data volume size {live_str:?} is unreadable. Nothing was changed"
                                ))
                            })?;
                        if target_bytes < live_bytes {
                            return Err(service_refused(format!(
                                "{verb} service {name}: data volume can only grow, never shrink (current {live_str}, requested {target_str}). Nothing was changed"
                            )));
                        }
                        let mut next_data = held.clone();
                        next_data.size = Some(target_str.to_string());
                        next.data = Some(next_data);
                        let change = if target_bytes == live_bytes {
                            json!({ "from": rec_str, "to": target_str, "sync": true })
                        } else {
                            json!({ "from": rec_str, "to": target_str })
                        };
                        changes.insert("dataSize".into(), change);
                        data_changed = true;
                    }
                }
            }
        }
        if !limit_changes.is_empty() || data_changed {
            tenants::reconfigure_caps_refusal(node, entries, config, &next)?;
        }
    }
    let writes = changes.keys().any(|section| section != "secrets")
        || secret_refs.len() != config.secret_refs.len()
        || !generate.is_empty();
    let hidden = next_env
        .iter()
        .filter(|(_, (_, kind))| *kind != Kind::Plain)
        .map(|(key, _)| key.clone())
        .collect();
    let own = next_env
        .iter()
        .filter_map(|(key, (_, kind))| {
            let Kind::Secrets(names) = kind else {
                return None;
            };
            let [secret] = names.as_slice() else {
                return None;
            };
            (template.env.get(key)? == &format!("{{{{secret:{secret}}}}}"))
                .then(|| service_wiring::secret_reference_in(node, config, secret))
                .flatten()
                .map(|reference| (key.clone(), reference))
        })
        .collect();
    next.environment = next_env
        .into_iter()
        .map(|(key, (value, _))| (key, value))
        .collect();
    next.environment_patch = None;
    next.secret_refs = secret_refs;
    next.ports = template.ports.clone();
    next.links = links;
    next.raw_lxc = raw_lxc;
    next.no_new_privileges = no_new_privileges;
    next.run_tmpfs = template.memory_run();
    next.entrypoint = entrypoint;
    Ok(Plan {
        next,
        hidden,
        own,
        generate,
        changes: Value::Object(changes),
        writes,
    })
}

/// An entrypoint as the card shows it: whole when it is short, or else by its size and the start of its SHA-256 (a
/// script goes as one long base64 word), so the card stays readable and still tells two entrypoints apart. `None` is the
/// image's own.
fn entrypoint_words(entrypoint: Option<&str>) -> String {
    use sha2::{Digest as _, Sha256};
    match entrypoint {
        None => "the image's own".to_string(),
        Some(text) if text.len() <= ENTRYPOINT_SHOWN => text.to_string(),
        Some(text) => {
            let digest = Sha256::digest(text.as_bytes());
            let start: String = digest[..6].iter().map(|b| format!("{b:02x}")).collect();
            format!("{} bytes, sha256 {start}", text.len())
        }
    }
}

/// The longest entrypoint a card shows whole.
const ENTRYPOINT_SHOWN: usize = 160;

/// What a rollback found the live data volume's size to be, against the size the old record names. Only a read-back
/// proves anything about the disk, so a failed one is said as such and never as a volume left unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
enum RollbackDataSize {
    /// No grow was requested, or the live volume read back no larger than the old record: `old.data` is restored.
    Unchanged,
    /// The live volume read back at this size, larger than the old record: the record keeps it (a volume cannot be
    /// shrunk).
    Grown(String),
    /// The live volume's size could not be read back (no answer, no explicit size, or one Arca cannot read), so whether the
    /// grow landed before the failure is not known: `old.data` is restored, never a size nobody verified.
    Unknown,
}

/// What a rollback answer says when [`RollbackDataSize::Unknown`]: the disk is never called unchanged when it was not read.
const UNVERIFIED_DATA_SIZE: &str = "the data volume's live size could not be read back, so Arca could not verify whether the volume grew before the failure (a volume cannot be shrunk); the record keeps its old size.";

/// What a rollback answer says when the service's record could not be put back. What the rollback's read of the data
/// volume found is said too, on its own: a grow it saw, or a size it could not read. It never says which record was
/// finally saved, since the failed restore may have left either.
fn record_not_put_back(data_size: &RollbackDataSize) -> String {
    const NOT_PUT_BACK: &str =
        "The service's record could not be put back: service_status shows what it says.";
    match data_size {
        RollbackDataSize::Unchanged => NOT_PUT_BACK.to_string(),
        RollbackDataSize::Grown(size) => format!(
            "{NOT_PUT_BACK} The data volume read back at {size}, larger than before, and keeps that size (a volume cannot be shrunk)."
        ),
        RollbackDataSize::Unknown => format!(
            "{NOT_PUT_BACK} Separately, the data volume's live size could not be read back, so Arca could not verify whether the volume grew before the failure (a volume cannot be shrunk)."
        ),
    }
}

/// Reads the live custom data volume's `config.size` from Incus. Returns `Ok(None)` when the volume carries no `size`
/// cap (for example on an uncapped directory pool).
fn read_live_volume_size(
    node: &NodeConfig,
    config: &ServiceConfig,
    verb: &str,
) -> Result<Option<String>, CallError> {
    let locator = config.data_locator();
    let path = format!(
        "/1.0/storage-pools/{}/volumes/custom/{}?project={}",
        locator.pool, locator.name, locator.project
    );
    let volume = UnixIncus::new(crate::handlers::incus_socket(node, "service_reconfigure")?)
        .get(&path)
        .map_err(|_| {
            service_refused(format!(
                "{verb} service {}: its data volume could not be read. Nothing was changed",
                config.name
            ))
        })?;
    Ok(volume["config"]
        .get("size")
        .and_then(Value::as_str)
        .filter(|size| !size.is_empty())
        .map(str::to_string))
}

/// The names in `changes`, for the journal: each key and secret with what happens to it, and never a value.
pub(super) fn names_of(changes: &Value) -> Value {
    let rows = |section: &str, field: &str| -> Vec<String> {
        changes[section]
            .as_array()
            .into_iter()
            .flatten()
            .map(|row| {
                format!(
                    "{} {}",
                    row["change"].as_str().unwrap_or_default(),
                    row[field].as_str().unwrap_or_default()
                )
            })
            .collect()
    };
    json!({
        "environment": rows("environment", "key"),
        "secrets": rows("secrets", "name"),
        "ports": changes.get("ports").is_some(),
        "limits": changes.get("limits").is_some(),
        "dataSize": changes.get("dataSize").is_some(),
        "rawLxc": changes.get("rawLxc").is_some(),
        "noNewPrivileges": changes.get("noNewPrivileges").is_some(),
        "runTmpfs": changes.get("runTmpfs").is_some(),
        "entrypoint": changes.get("entrypoint").is_some(),
        "inference": changes.get("inference").is_some(),
    })
}

/// What a proposal of `service_reconfigure` is given when it is made: the difference the run would apply, so the card
/// shows it and the approval binds it. A service that cannot be found or is not a container Arca made is left to the
/// run, which says why.
pub(super) fn check_proposal(
    node: &NodeConfig,
    entries: &[Entry],
    payload: &Value,
) -> Result<Value, CallError> {
    let mut payload = payload.clone();
    if let Some(object) = payload.as_object_mut() {
        object.remove("changes");
    }
    let Some(name) = payload["name"].as_str() else {
        return Ok(payload);
    };
    let scope = tenants::tenant_arg(node, &payload, entries)?;
    let scoped = tenants::scoped_entries(entries, scope.as_ref());
    let Some((_, config)) = service_entries(&scoped)
        .into_iter()
        .find(|(_, config)| config.name == name)
    else {
        return Ok(payload);
    };
    if config.adopted || config.function.is_some() || config.vm.is_some() {
        return Ok(payload);
    }
    payload["changes"] =
        plan(Doing::Reconfigure, node, &scoped, &config, &BTreeSet::new())?.changes;
    Ok(payload)
}

/// A plan ready to be written: the record as it will be, each hidden value behind a reference.
pub(super) struct Ready {
    pub(super) next: ServiceConfig,
    /// The environment as applied, each value as it is: what the config read back is compared with, by key.
    pub(super) applied: BTreeMap<String, String>,
    /// The words a refusal from here on ends with: the secrets this run made stay for the next card.
    pub(super) kept: String,
}

/// What a write of the planned record came to.
pub(super) enum Written {
    Done,
    /// The record changed since the plan was made (a link or a secret set meanwhile): it was left as it is, and is
    /// never put back, since that would undo the change made meanwhile. `saved` is whether the node saved it.
    Stale {
        saved: bool,
    },
    /// The node refused it, in these words. The node saves the record before it writes the instance, so the new
    /// record may be saved: it has to be put back.
    Refused(String),
}

/// The fields a plan writes into a record, from `from`.
fn fields(record: &mut ServiceConfig, from: &ServiceConfig) {
    record.environment = from.environment.clone();
    record.environment_patch = from.environment_patch.clone();
    record.secret_refs = from.secret_refs.clone();
    record.ports = from.ports.clone();
    record.limits = from.limits.clone();
    record.data = from.data.clone();
    record.links = from.links.clone();
    record.raw_lxc = from.raw_lxc.clone();
    record.no_new_privileges = from.no_new_privileges;
    record.run_tmpfs = from.run_tmpfs;
    record.inference = from.inference;
    // An entrypoint is set, never taken off: putting back a record that named none leaves the one the
    // instance now carries in the record too, so the two stay alike.
    if from.entrypoint.is_some() {
        record.entrypoint = from.entrypoint.clone();
    }
}

/// What of a record a plan was made from: a record that differs here changed since.
fn planned(record: &ServiceConfig) -> Option<Value> {
    serde_json::to_value((
        &record.environment,
        &record.links,
        &record.secret_refs,
        &record.ports,
        &record.limits,
        &record.data,
        &record.raw_lxc,
        record.no_new_privileges,
        record.run_tmpfs,
        &record.entrypoint,
        record.inference,
    ))
    .ok()
}

/// The keys of the instance's config, read back as `state`, whose value is not what was applied: by key, never by
/// value. `applied` is the environment as applied, `old` the record before, `next` the record written.
pub(super) fn read_back_differs(
    state: &arca_incus::InstanceState,
    applied: &BTreeMap<String, String>,
    old: &ServiceConfig,
    next: &ServiceConfig,
) -> Vec<String> {
    let mut differs: Vec<String> = Vec::new();
    for (key, value) in applied {
        if state.own_config.get(&format!("environment.{key}")) != Some(value) {
            differs.push(key.clone());
        }
    }
    for key in old.environment.keys() {
        if !applied.contains_key(key)
            && state.own_config.contains_key(&format!("environment.{key}"))
        {
            differs.push(key.clone());
        }
    }
    if state.own_config.get("raw.lxc").cloned() != crate::service::raw_lxc_value(next) {
        differs.push("raw.lxc".to_string());
    }
    if next.entrypoint.is_some()
        && state.own_config.get("oci.entrypoint") != next.entrypoint.as_ref()
    {
        differs.push("oci.entrypoint".to_string());
    }
    let limits = |cfg: &ServiceConfig| {
        cfg.limits
            .as_ref()
            .map(|limits| (limits.cpu.clone(), limits.memory.clone()))
            .unwrap_or_default()
    };
    let (old_cpu, old_memory) = limits(old);
    let (next_cpu, next_memory) = limits(next);
    for (key, before, after) in [
        ("limits.cpu", old_cpu, next_cpu),
        ("limits.memory", old_memory, next_memory),
    ] {
        if before != after && state.own_config.get(key) != after.as_ref() {
            differs.push(key.to_string());
        }
    }
    differs
}

/// Why [`ServiceHandler::ready_plan`] stopped before anything was written.
pub(super) enum NotReady {
    /// The plan worked out again is not the card's.
    Moved(CallError),
    /// A secret, a stored value or the plan itself could not be made.
    Failed(CallError),
}

impl NotReady {
    fn moved_or_not_ready(&self) -> &'static str {
        match self {
            NotReady::Moved(_) => "the plan moved",
            NotReady::Failed(_) => "not ready",
        }
    }

    fn into_error(self) -> CallError {
        match self {
            NotReady::Moved(error) | NotReady::Failed(error) => error,
        }
    }
}

impl From<CallError> for NotReady {
    fn from(error: CallError) -> Self {
        NotReady::Failed(error)
    }
}

impl ServiceHandler {
    /// Makes the secrets the template generates, as a create makes them, works the plan out again with them, and puts
    /// each value that holds a secret or comes from a link behind a reference. A plan that moved since `first` is
    /// refused, ending the journal: by then the secrets made are files on the node, and the refusal names them.
    pub(super) fn ready_plan(
        &self,
        doing: Doing,
        entries: &[Entry],
        config: &ServiceConfig,
        first: &Plan,
        journal: &Journal,
    ) -> Result<Ready, CallError> {
        let ready = self.ready_plan_inner(doing, entries, config, first);
        // Nothing was written to the instance or the record yet: a refusal ends the journal's run, so the service is
        // never left looking as if an update were under way (`service_update::journal_unsettled`).
        if let Err(why) = &ready {
            journal.step(
                "end",
                false,
                json!({ "why": why.moved_or_not_ready(), "changedAnything": false }),
            );
        }
        ready.map_err(NotReady::into_error)
    }

    fn ready_plan_inner(
        &self,
        doing: Doing,
        entries: &[Entry],
        config: &ServiceConfig,
        first: &Plan,
    ) -> Result<Ready, NotReady> {
        let name = &config.name;
        let owner = config.entry_id();
        let secrets_dir = self.cfg.state_dir.join("secrets");
        for (key, prefix) in &first.generate {
            crate::service::generate_secret(&secrets_dir, &owner, key, prefix)
                .map_err(service_template_error)?;
        }
        let generated: BTreeSet<String> =
            first.generate.iter().map(|(key, _)| key.clone()).collect();
        // By now the secrets made above are files on the node, so a refusal from here on says the service was not
        // changed, and names those secrets, which stay for the next card.
        let kept = if generated.is_empty() {
            String::new()
        } else {
            format!(
                " The secrets Arca made for it ({}) are kept for the next card.",
                generated.iter().cloned().collect::<Vec<_>>().join(", ")
            )
        };
        let made = plan(doing, &self.cfg, entries, config, &generated)?;
        if made.changes != first.changes || !made.generate.is_empty() {
            return Err(NotReady::Moved(service_refused(format!(
                "{} service {name}: the service changed while it was {}: propose it again. The service was not changed.{kept}",
                doing.verb(),
                doing.done(),
            ))));
        }
        let applied = made.next.environment.clone();
        let mut next = made.next;
        // A key whose record already names a reference that holds its value keeps that reference: the record and the
        // secret files stay as they are, so a service a reconfigure left with an equal copy reads back as it did. A new
        // or changed value names its secret's own file when its line is that secret alone, and a stored copy otherwise.
        for key in &made.hidden {
            if let Some(value) = next.environment.get(key).cloned() {
                let held = config.environment.get(key).filter(|reference| {
                    service_wiring::read_reference_in(&self.cfg, reference)
                        .is_ok_and(|held| held == value)
                });
                let reference = match (held, made.own.get(key)) {
                    (Some(reference), _) | (None, Some(reference)) => reference.clone(),
                    (None, None) => self.store_value(&owner, &value)?,
                };
                next.environment.insert(key.clone(), reference);
            }
        }
        Ok(Ready {
            next,
            applied,
            kept,
        })
    }

    /// Writes `next`'s planned fields into the service's record, under the node's write gate, only while the record is
    /// still the one the plan was made from (`config`): a link, a secret or a port that changed since is never
    /// overwritten by a difference the card did not show.
    pub(super) fn write_plan(
        &self,
        entry_id: &str,
        config: &ServiceConfig,
        next: &ServiceConfig,
    ) -> Written {
        let mut stale = false;
        let written = self.amend_under_gate(entry_id, &config.name, |record| {
            if planned(record) == planned(config) {
                fields(record, next);
            } else {
                stale = true;
            }
        });
        if stale {
            return Written::Stale {
                saved: written.is_ok(),
            };
        }
        match written {
            Ok(_) => Written::Done,
            Err(CallError::Refused { message, .. } | CallError::Invalid(message)) => {
                Written::Refused(message)
            }
            Err(_) => Written::Refused("the node did not apply it".to_string()),
        }
    }

    /// Puts the planned fields of `old` back into the service's record; its environment applies whole. Whether that
    /// worked. A record that named no entrypoint keeps the one the plan set, unless `exactly`: then it names none
    /// again, and the node takes the entrypoint it wrote off the instance ([`crate::service::ENTRYPOINT_KEY`]).
    pub(super) fn put_plan_back(&self, entry_id: &str, old: &ServiceConfig, exactly: bool) -> bool {
        self.put_plan_back_with_data(entry_id, old, exactly, false)
            .0
    }

    /// Like [`Self::put_plan_back`], and when `preserve_grown_data` is true (this reconfigure actually requested a
    /// disk volume grow), reads the live volume back and says what it found ([`RollbackDataSize`]). Only a read-back
    /// that confirms `live_bytes > old_bytes` keeps the grown size on the desired record. On a read-back that shows no
    /// growth, or one that fails, `old.data` is restored as-is, so the record is never left ahead of a disk nobody
    /// verified; reconcile treats `wanted <= existing` as a safe no-op, so rollback never emits a shrink PATCH even if
    /// the live volume grew. Returns `(restored, data_size)`.
    fn put_plan_back_with_data(
        &self,
        entry_id: &str,
        old: &ServiceConfig,
        exactly: bool,
        preserve_grown_data: bool,
    ) -> (bool, RollbackDataSize) {
        let mut old = old.clone();
        old.environment_patch = None;
        let mut data_size = RollbackDataSize::Unchanged;
        if preserve_grown_data && old.data.is_some() {
            let live = read_live_volume_size(&self.cfg, &old, "reconfigure")
                .ok()
                .flatten()
                .and_then(|live| Some((crate::service::incus_size_bytes(&live)?, live)));
            data_size = match (live, old.data.as_mut()) {
                (Some((live_bytes, live)), Some(old_data)) => {
                    let old_bytes = old_data
                        .size
                        .as_deref()
                        .and_then(crate::service::incus_size_bytes)
                        .unwrap_or(0);
                    if live_bytes > old_bytes {
                        old_data.size = Some(live.clone());
                        RollbackDataSize::Grown(live)
                    } else {
                        RollbackDataSize::Unchanged
                    }
                }
                // No read, no explicit live size, or one Arca cannot read: whether the grow landed is not known.
                _ => RollbackDataSize::Unknown,
            };
        }
        let restored = self
            .amend_under_gate(entry_id, &old.name, |record| {
                fields(record, &old);
                if exactly {
                    record.entrypoint = old.entrypoint.clone();
                }
            })
            .is_ok();
        (restored, data_size)
    }

    /// `service_reconfigure`: makes the service `name` what its template says now, exactly as the approved card
    /// showed. Only an approved proposal runs it.
    pub(super) fn call_reconfigure(
        &self,
        args: &Value,
        approved: bool,
    ) -> Result<Value, CallError> {
        let name = service_name(args)?;
        let said = |why: &str| {
            service_refused(format!(
                "reconfigure service {name}: {why}. Nothing was changed"
            ))
        };
        if !approved {
            return Err(said(
                "it runs only from a card the owner approved: propose it with action_propose, and the card shows every change it makes",
            ));
        }
        // A failed restart can restore higher limits, so keep the write gate through the entire change.
        let _write = self.writes.lock().map_err(|_| internal())?;
        let entries = lock(&self.kernel)?.entries().to_vec();
        let scope = tenants::tenant_arg(&self.cfg, args, &entries)?;
        let entries = tenants::scoped_entries(&entries, scope.as_ref());
        let Some((entry, config)) = service_entries(&entries)
            .into_iter()
            .find(|(_, config)| config.name == name)
        else {
            return Err(service_not_found(format!("service {name}: not found")));
        };
        if config.adopted {
            return Err(service_wiring::adopted(&name));
        }
        if config.function.is_some() || config.vm.is_some() {
            return Err(said(
                "only a container service is reconfigured from its template",
            ));
        }
        let _claim = Claim::take(&format!("{}\n{}", self.cfg.state_dir.display(), entry.id.0))
            .ok_or_else(|| said("another update of this service is running"))?;
        let first = plan(
            Doing::Reconfigure,
            &self.cfg,
            &entries,
            &config,
            &BTreeSet::new(),
        )?;
        if args.get("changes") != Some(&first.changes) {
            return Err(said(
                "the service or its template changed since the owner's card was made, so the card no longer says what would be applied: propose it again",
            ));
        }
        if first.changes.as_object().is_some_and(Map::is_empty) {
            return Err(said("the service already is what its template says"));
        }
        if !first.writes {
            return Ok(json!({
                "reconfigured": false,
                "service": name,
                "changes": first.changes,
                "restarted": false,
                "message": "the only difference is a secret whose value is set separately (service_secret_set); nothing was changed and the service was not restarted",
            }));
        }
        let changer = state_changer_for(&self.cfg, &config)?;
        let seen = changer
            .read(&config.project, &config.instance)
            .map_err(|_| said("its instance was not read"))?;
        let journalled = lock(&self.kernel)?.service_uuid(&entry.id, &config.instance);
        if seen.kind != "container" || journalled.is_none() || journalled != seen.uuid {
            return Err(said("its instance is not the one Arca created for it"));
        }
        let journal = Journal {
            path: self.cfg.state_dir.join(SERVICE_UPDATES_FILE),
            id: format!("reconfigure-{}-{}", entry.id.0, (self.clock)()),
            service: name.clone(),
            entry: Some(entry.id.0.clone()),
            clock: self.clock.clone(),
        };
        journal
            .line("begin", true, names_of(&first.changes))
            .map_err(|_| said("the update journal could not be written"))?;
        let Ready {
            next,
            applied,
            kept,
        } = self.ready_plan(Doing::Reconfigure, &entries, &config, &first, &journal)?;
        // The node saves the record before it writes the instance, so a refused write leaves the new record saved:
        // it is put back, and the answer says whether that worked. The old record's environment applies whole.
        let data_sync = crate::action_proposal::is_data_size_sync(&first.changes);
        let grew_data = first.changes.get("dataSize").is_some() && !data_sync;
        let put_back = || self.put_plan_back_with_data(&entry.id.0, &config, false, grew_data);
        match self.write_plan(&entry.id.0, &config, &next) {
            Written::Done => {}
            // A stale record was left as it is, so it is never put back, even when the node refused to save it:
            // putting the old record back would undo the change made meanwhile.
            Written::Stale { saved } => {
                journal.step(
                    "end",
                    false,
                    json!({ "why": "the record changed since the plan", "saved": saved }),
                );
                return Err(service_refused(format!(
                    "reconfigure service {name}: its record changed since the card was made (a link or a secret was set meanwhile): propose it again. The service was not changed.{kept}"
                )));
            }
            Written::Refused(why) => {
                let (restored, data_size) = put_back();
                journal.step("apply", false, json!({ "restored": restored }));
                journal.step("end", false, json!({ "restored": restored }));
                return Err(service_refused(format!(
                    "reconfigure service {name}: the change was not applied: {why}. {}",
                    match (restored, &data_size) {
                        (false, _) => record_not_put_back(&data_size),
                        (true, RollbackDataSize::Grown(size)) => format!(
                            "The service's record and its instance's config are as they were, except the data volume, which keeps its new size of {size} (a volume cannot be shrunk).{kept}"
                        ),
                        (true, RollbackDataSize::Unknown) => format!(
                            "The service's record and its container settings are as they were, but {UNVERIFIED_DATA_SIZE}{kept}"
                        ),
                        (true, RollbackDataSize::Unchanged) => format!(
                            "The service's record is as it was, and the service was not changed.{kept}"
                        ),
                    }
                )));
            }
        }
        journal.step("apply", true, json!({}));
        let was_running = seen.is_running();
        let hot_only = crate::action_proposal::is_hot_data_size_only(&first.changes);
        let should_restart = was_running && !hot_only;
        // A `/run` that becomes memory: the image's files under it are removed from the root disk while the service is
        // stopped, so the start that follows mounts a memory `/run`. A running service is stopped and started for it, in
        // place of the restart; a stopped one has it from its next start. A removal Incus does not take leaves `/run`
        // on the disk, and the answer says so.
        let to_memory = next.run_tmpfs && !config.run_tmpfs;
        let restart = |seen: &arca_incus::InstanceState| -> Result<(), IncusError> {
            if !to_memory {
                return changer.change(seen, StateAction::Restart).map(|_| ());
            }
            let stopped = if seen.is_running() {
                changer.change(seen, StateAction::Stop)?
            } else {
                seen.clone()
            };
            let emptied = changer.empty_run(&stopped);
            journal.step(
                "empty /run",
                emptied.is_ok(),
                match &emptied {
                    Ok(removed) => json!({ "removed": removed }),
                    Err(error) => json!({ "why": error.to_string() }),
                },
            );
            if seen.is_running() {
                changer.change(&stopped, StateAction::Start)?;
            }
            Ok(())
        };
        if !was_running && to_memory {
            // Nothing to restart: only the removal, whose outcome the answer reads back.
            let _ = restart(&seen);
        }
        if should_restart && let Err(error) = restart(&seen) {
            let (restored, data_size) = put_back();
            let started = changer
                .read(&config.project, &config.instance)
                .is_ok_and(|state| {
                    state.is_running() || changer.change(&state, StateAction::Start).is_ok()
                });
            journal.step(
                "restart",
                false,
                json!({ "restored": restored, "running": started }),
            );
            journal.step("end", false, json!({ "restored": restored }));
            let kept_entrypoint =
                config.entrypoint.is_none() && first.changes.get("entrypoint").is_some();
            return Err(service_refused(format!(
                "reconfigure service {name}: the restart failed ({error}). {} {}",
                match (restored, kept_entrypoint, &data_size) {
                    (false, _, _) => record_not_put_back(&data_size),
                    (true, true, RollbackDataSize::Grown(size)) => format!(
                        "The service's record and its instance's config are as they were, except the template's entrypoint (Arca does not take an entrypoint off an instance) and the data volume size, which keeps its new size of {size} (a volume cannot be shrunk)."
                    ),
                    (true, true, RollbackDataSize::Unknown) => format!(
                        "The service's record and its container settings are as they were, except the template's entrypoint (Arca does not take an entrypoint off an instance), but {UNVERIFIED_DATA_SIZE}"
                    ),
                    (true, true, RollbackDataSize::Unchanged) => {
                        "The service's record and its instance's config are as they were, but for the template's entrypoint, which both keep: Arca does not take an entrypoint off an instance.".to_string()
                    }
                    (true, false, RollbackDataSize::Grown(size)) => format!(
                        "The service's record and its instance's config are as they were, except the data volume, which keeps its new size of {size} (a volume cannot be shrunk)."
                    ),
                    (true, false, RollbackDataSize::Unknown) => format!(
                        "The service's record and its container settings are as they were, but {UNVERIFIED_DATA_SIZE}"
                    ),
                    (true, false, RollbackDataSize::Unchanged) => {
                        "The service's record and its instance's config are as they were."
                            .to_string()
                    }
                },
                if started {
                    "The service is running."
                } else {
                    "The service is stopped: instance_start starts it."
                },
            )));
        }
        journal.step("restart", true, json!({ "restarted": should_restart }));
        // Restarted, or stopped and started for a memory `/run`, or found stopped: it runs nothing it ran before, so a
        // hung mark goes (Rule 82). A hot-only data volume grow does not restart a running service, so its mark stays.
        if should_restart || seen.is_stopped() {
            self.exec
                .clear_hung_seen_stopped(&seen.name, seen.uuid.as_deref());
        }
        // The config (and data volume size, when grown) read back against what was applied: by key, never by value.
        let read = changer.read(&config.project, &config.instance);
        let (running, mut differs) = match &read {
            Ok(state) => (
                state.is_running(),
                read_back_differs(state, &applied, &config, &next),
            ),
            Err(_) => (false, vec!["(the instance could not be read)".to_string()]),
        };
        if let Some(wanted_size) = next
            .data
            .as_ref()
            .and_then(|data| data.size.as_deref())
            .filter(|_| first.changes.get("dataSize").is_some())
        {
            match read_live_volume_size(&self.cfg, &next, "reconfigure") {
                Ok(Some(actual))
                    if crate::service::incus_size_bytes(&actual)
                        == crate::service::incus_size_bytes(wanted_size)
                        && crate::service::incus_size_bytes(wanted_size).is_some() => {}
                Ok(_) => differs.push("data.size".to_string()),
                Err(_) => differs.push("(the data volume could not be read)".to_string()),
            }
        }
        journal.step(
            "read back",
            differs.is_empty(),
            json!({ "differs": differs, "running": running }),
        );
        journal.step("end", differs.is_empty(), json!({}));
        let mut answer = json!({
            "reconfigured": true,
            "service": name,
            "changes": first.changes,
            "restarted": should_restart,
            "running": running,
            "readBack": { "matches": differs.is_empty(), "differs": differs },
            "message": format!(
                "service {name} is what its template says now{}; {}",
                if hot_only && data_sync {
                    ", with its desired record synced to the live data volume size and no restart"
                } else if hot_only {
                    ", with its data volume grown online and no restart"
                } else if should_restart {
                    ", and was restarted once for it"
                } else {
                    ", from its next start"
                },
                if differs.is_empty() {
                    if hot_only {
                        "its data volume size read back as applied".to_string()
                    } else {
                        "its config read back as applied".to_string()
                    }
                } else {
                    format!("its config read back differs at {}: service_status shows how it is", differs.join(", "))
                }
            ),
        });
        if next.run_tmpfs {
            service_update::say_run(&self.cfg, &next, &mut answer);
        }
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_record_that_could_not_be_put_back_is_said_beside_what_the_volume_read_found() {
        // Both rollback answers (a refused write and a failed restart) say this when the record's restore failed.
        let not_put_back =
            "The service's record could not be put back: service_status shows what it says.";
        assert_eq!(
            record_not_put_back(&RollbackDataSize::Unchanged),
            not_put_back
        );

        let unknown = record_not_put_back(&RollbackDataSize::Unknown);
        assert!(unknown.starts_with(not_put_back), "{unknown}");
        assert!(
            unknown.contains("live size could not be read back")
                && unknown.contains("could not verify whether the volume grew"),
            "{unknown}"
        );

        let grown = record_not_put_back(&RollbackDataSize::Grown("50GiB".to_string()));
        assert!(grown.starts_with(not_put_back), "{grown}");
        assert!(
            grown.contains("50GiB") && grown.contains("a volume cannot be shrunk"),
            "{grown}"
        );

        // Neither names the record that was finally saved, nor calls the service unchanged.
        for said in [&unknown, &grown] {
            for claim in [
                "record keeps",
                "was not changed",
                "are as they were",
                "is as it was",
            ] {
                assert!(!said.contains(claim), "{claim}: {said}");
            }
        }
    }
}
