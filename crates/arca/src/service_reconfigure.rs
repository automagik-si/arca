//! `service_reconfigure`: a container service is made what its template says now, behind one owner card.
//!
//! The service's record is rendered again from its CURRENT template: its environment (every value the template gives,
//! then what each of its links provides, as `service_connect` gave it), the secrets the template declares, its ports,
//! its CPU and memory limits, its `rawLxc` lines, its no-new-privileges, its entrypoint and whether its `/run` is memory
//! (`runTmpfs`). The difference from the record is the `changes` of the proposal: the
//! node works it out when the proposal is made, the card shows it row by row, and the approval binds it. When the
//! approved call runs it works the difference out again and refuses, changing nothing, unless it is the one the owner
//! approved; so what is applied is exactly what the card showed.
//!
//! A secret is named, never shown: an environment value that holds a secret, or that a link provides, is shown by its
//! key and the names of the secrets it holds. A secret the template declares and the service does not hold is shown
//! as a secret whose value is set separately (or that Arca makes now, when the template says `generate`). Nothing a
//! secret holds reaches the card, the answer or the journal.
//!
//! Then, in that order and once each: the record is saved (the node writes the instance's config from it), the
//! service is restarted when it runs, and its config is read back and compared with what was applied. A write the
//! node refused, or a restart that failed, puts the old record back. The steps are journalled in the service update
//! journal with key and secret names only. The image and the data volume are not touched.
use super::service_update::{self, Claim, Journal, SERVICE_UPDATES_FILE, state_changer_for};
use super::*;
use crate::boot_unsettled::Mark;
use crate::service::{ServiceConfig, Template};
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
            tenants::reconfigure_caps_refusal(node, entries, config, &next)?;
            changes.insert("limits".into(), Value::Object(limit_changes));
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
    /// record may be saved: it has to be put back. `targets` are the objects the write may still land on (an intent
    /// with no outcome, or a write whose inverse was kept because it may land later), none when it ended: while any
    /// is left, nothing read back after it proves it ended. `before` is the entry's effects that counted before the
    /// write ([`ServiceHandler::write_targets`]).
    Refused {
        why: String,
        targets: BTreeSet<String>,
        before: Option<BTreeSet<u64>>,
    },
}

/// The fields a plan writes into a record, from `from`.
fn fields(record: &mut ServiceConfig, from: &ServiceConfig) {
    record.environment = from.environment.clone();
    record.environment_patch = from.environment_patch.clone();
    record.secret_refs = from.secret_refs.clone();
    record.ports = from.ports.clone();
    record.limits = from.limits.clone();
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
    if raw_lxc_differs(state, next) {
        differs.push("raw.lxc".to_string());
    }
    if next.entrypoint.is_some()
        && state.own_config.get("oci.entrypoint") != next.entrypoint.as_ref()
    {
        differs.push("oci.entrypoint".to_string());
    }
    let (next_cpu, next_memory) = next
        .limits
        .as_ref()
        .map(|limits| (limits.cpu.clone(), limits.memory.clone()))
        .unwrap_or_default();
    for (key, after) in [("limits.cpu", next_cpu), ("limits.memory", next_memory)] {
        if state.own_config.get(key) != after.as_ref() {
            differs.push(key.to_string());
        }
    }
    differs
}

/// Whether `raw.lxc` read back as `state` is not what the service's writer leaves for the record `cfg`
/// ([`crate::service`]'s reconcile): the record's value while it names one; while it names none, a value Arca wrote
/// (`lxc.no_new_privs=1` alone, or the value its mark says it wrote) is one the writer takes off, and any other is the
/// operator's, which the writer leaves and which is not drift.
fn raw_lxc_differs(state: &arca_incus::InstanceState, cfg: &ServiceConfig) -> bool {
    let raw = state.own_config.get("raw.lxc");
    match crate::service::raw_lxc_value(cfg) {
        Some(wanted) => raw != Some(&wanted),
        None => raw.is_some_and(|raw| {
            raw == crate::service::NO_NEW_PRIVS_RAW_LXC
                || state.own_config.get(crate::service::RAW_LXC_KEY) == Some(raw)
        }),
    }
}

/// The keys of the managed config and managed devices Arca writes from the record `config` (each `environment.*` value
/// as its reference reads now, `raw.lxc`, `user.arca.rawlxc`, the entrypoint, `limits.cpu`, `limits.memory`,
/// `user.arca.runtmpfs`, Arca's service metadata keys, and every managed device `data`, `root`, `eth0`, `web`,
/// `private`, `kernel` and its properties) whose value read back as `state` is not the record's: by key, never by
/// value. A reference that cannot be read cannot be verified, and counts as one. What the writer would take off counts
/// too, by its own ownership rules: an `environment.*` key the instance's mark ([`crate::service::ENVKEYS_KEY`]) lists
/// as Arca's that the record no longer names, and an entrypoint the record does not name that is still the one the mark
/// ([`crate::service::ENTRYPOINT_KEY`]) says Arca wrote.
pub(super) fn boot_differs(
    node: &NodeConfig,
    state: &arca_incus::InstanceState,
    config: &ServiceConfig,
) -> Vec<String> {
    let mut applied = BTreeMap::new();
    let mut differs = Vec::new();
    for (key, value) in &config.environment {
        if !value.starts_with(arca_providers::incus::SECRET_PREFIX) {
            applied.insert(key.clone(), value.clone());
        } else if let Ok(read) = service_wiring::read_reference_in(node, value) {
            applied.insert(key.clone(), read);
        } else {
            differs.push(key.clone());
        }
    }
    differs.extend(read_back_differs(state, &applied, config, config));
    let marked = state
        .own_config
        .get(crate::service::ENVKEYS_KEY)
        .map(String::as_str)
        .unwrap_or_default();
    // Every surviving residue the mark lists counts, whatever the last partial edit (`environment_patch`) touched: a
    // removal a partial edit skipped is still the writer's to make, so a boot that holds it is not its record's.
    for key in marked.split(',').filter(|key| !key.is_empty()) {
        if !config.environment.contains_key(key)
            && state.own_config.contains_key(&format!("environment.{key}"))
        {
            differs.push(key.to_string());
        }
    }
    if config.entrypoint.is_none()
        && let Some(mark) = state.own_config.get(crate::service::ENTRYPOINT_KEY)
        && state.own_config.get("oci.entrypoint") == Some(mark)
    {
        differs.push("oci.entrypoint".to_string());
    }
    if config.vm.is_none() && !config.adopted && config.backend.is_none() {
        let desired = crate::service::create_body(config);
        // Every writer-owned non-environment config key from `Service::apply` / `create_body`.
        for key in [
            crate::service::RUN_TMPFS_KEY,
            crate::service::TEMPLATE_KEY,
            crate::service::ADDRESS_KEY,
            crate::service::PORTS_KEY,
            crate::service::PUBLISHED_KEY,
            crate::service::LINKS_KEY,
            crate::service::ENVKEYS_KEY,
            crate::service::RAW_LXC_KEY,
            "boot.autostart",
        ] {
            let expected = desired["config"].get(key).and_then(Value::as_str);
            let actual = state.own_config.get(key).map(String::as_str);
            if actual != expected {
                differs.push(key.to_string());
            }
        }
        if config.function.is_some() {
            for key in [crate::service::FUNCTION_KEY, "limits.memory.swap"] {
                let expected = desired["config"].get(key).and_then(Value::as_str);
                let actual = state.own_config.get(key).map(String::as_str);
                if actual != expected {
                    differs.push(key.to_string());
                }
            }
        }
        // Every managed device owned by the service writer (`data`, `root`, `eth0`, `web`, `private`, `kernel`).
        // Unmanaged operator/hardware devices (such as an attached GPU) are left untouched.
        for device in [
            "data",
            "root",
            "eth0",
            "web",
            crate::service::PRIVATE_DEVICE,
            crate::service::KERNEL_DEVICE,
        ] {
            let expected = desired["devices"].get(device).and_then(Value::as_object);
            let actual = state.own_device_configs.get(device);
            match (expected, actual) {
                (None, None) => {}
                (Some(_), None) | (None, Some(_)) => {
                    differs.push(format!("device.{device}"));
                }
                (Some(expected), Some(actual)) => {
                    for (prop, value) in expected {
                        if actual.get(prop).map(String::as_str) != value.as_str() {
                            differs.push(format!("device.{device}.{prop}"));
                        }
                    }
                    for prop in actual.keys() {
                        if !expected.contains_key(prop) {
                            differs.push(format!("device.{device}.{prop}"));
                        }
                    }
                }
            }
        }
    }
    differs.sort();
    differs.dedup();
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
        // Nothing was written to the instance or the record yet: a refusal ends the journal's run with nothing changed,
        // and the caller undoes the boot mark it took before this ([`crate::boot_unsettled`]).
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
        let before = self.effects_before(entry_id);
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
        let why = match written {
            Ok(_) => return Written::Done,
            Err(CallError::Refused { message, .. } | CallError::Invalid(message)) => message,
            Err(_) => "the node did not apply it".to_string(),
        };
        Written::Refused {
            why,
            targets: self.write_targets(entry_id, before.as_ref()),
            before,
        }
    }

    /// The service's effects that count now, before a write to it: `None` when the kernel cannot be read.
    pub(super) fn effects_before(&self, entry_id: &str) -> Option<BTreeSet<u64>> {
        lock(&self.kernel)
            .ok()
            .map(|kernel| kernel.effect_ids(&EntryId(entry_id.to_string())))
    }

    /// The objects a write to the service, made when its effects that counted were `before`, may still change
    /// ([`crate::kernel::Kernel::open_targets`]). Fail-closed: `before` not read, or the kernel not readable now, is
    /// every object ([`crate::boot_unsettled::ENTRY_WIDE`]).
    pub(super) fn write_targets(
        &self,
        entry_id: &str,
        before: Option<&BTreeSet<u64>>,
    ) -> BTreeSet<String> {
        let Some(before) = before else {
            return entry_wide();
        };
        lock(&self.kernel).map_or_else(
            |_| entry_wide(),
            |kernel| kernel.open_targets(&EntryId(entry_id.to_string()), Some(before)),
        )
    }

    /// Whether any write to the service may still change its objects, whichever call made it: the kernel's own
    /// account ([`crate::kernel::Kernel::has_open_effect`]) or a write an earlier call left open
    /// ([`crate::boot_unsettled::carried_open`]). Fail-closed: a kernel that cannot be read is open.
    pub(super) fn open_effect(&self, entry_id: &str) -> bool {
        self.kernel_open(entry_id)
            || crate::boot_unsettled::carried_open(&self.cfg, &EntryId(entry_id.to_string()))
    }

    /// Whether the kernel holds a write to the service open ([`crate::kernel::Kernel::has_open_effect`]), an earlier
    /// call's carried record aside. Fail-closed: a kernel that cannot be read is open.
    pub(super) fn kernel_open(&self, entry_id: &str) -> bool {
        lock(&self.kernel).map_or(true, |kernel| {
            kernel.has_open_effect(&EntryId(entry_id.to_string()))
        })
    }

    /// Carries the objects a write whose outcome is not known may still land on (`targets`) to later calls, added to
    /// those already carried. An error means the record was not written: the caller keeps the entry as it is (never
    /// puts back a record that would let the kernel take it for converged) and says so.
    pub(super) fn carry_open(
        &self,
        entry_id: &str,
        targets: &BTreeSet<String>,
    ) -> std::io::Result<()> {
        self.carry_open_through(entry_id, targets, None)
    }

    /// Carries `targets` into `service-write-open.json` and atomically advances `carriedThrough[entry_id]` to at least
    /// `through` in the same file replacement, so a subsequent `desired.json` save failure cannot resurrect them.
    pub(super) fn carry_open_through(
        &self,
        entry_id: &str,
        targets: &BTreeSet<String>,
        through: Option<u64>,
    ) -> std::io::Result<()> {
        if targets.is_empty() && through.is_none() {
            return Ok(());
        }
        crate::boot_unsettled::change_open_with_watermark(
            &self.cfg,
            &EntryId(entry_id.to_string()),
            through,
            |held| held.union(targets).cloned().collect(),
        )
        .map(|_| ())
    }

    /// Carries every object the kernel holds a write of the service open on (all of them when it cannot be read) to
    /// later calls. Whether the record was written.
    pub(super) fn carry_kernel_open(&self, entry_id: &str) -> bool {
        let targets = lock(&self.kernel).map_or_else(
            |_| entry_wide(),
            |kernel| kernel.open_targets(&EntryId(entry_id.to_string()), None),
        );
        self.carry_open(entry_id, &targets)
            .inspect_err(|error| {
                eprintln!(
                    "arca: the record of a service's open writes could not be written: {error}"
                );
            })
            .is_ok()
    }

    /// The account at a call's end, its own writes made when the service's effects that counted were `before`: an
    /// instance an earlier call left open is taken off only when this call's own write to that same instance landed
    /// and converged with nothing of the entry open in the kernel (Incus sends it under the instance's `If-Match`, so a
    /// write to another object supersedes nothing). An ACL, or any other kind, is never taken off
    /// ([`crate::boot_unsettled::supersedable`]: Incus does not order an ACL's database writes by its ETag).
    /// [`crate::boot_unsettled::ENTRY_WIDE`] goes only when every object of the entry was written anew and none of
    /// them is an ACL. Every object the kernel holds open is added. Whether anything is left open; a record that could
    /// not be written is open, and said on the log.
    pub(super) fn account_open(&self, entry_id: &str, before: Option<&BTreeSet<u64>>) -> bool {
        let entry = EntryId(entry_id.to_string());
        let (open_now, written, every) = match lock(&self.kernel) {
            Ok(kernel) => {
                let open_now = kernel.open_targets(&entry, None);
                let (written, every) = before.map_or_else(
                    || (BTreeSet::new(), false),
                    |before| kernel.superseded_targets(&entry, before),
                );
                (open_now, written, every)
            }
            Err(_) => (entry_wide(), BTreeSet::new(), false),
        };
        let left = crate::boot_unsettled::change_open(&self.cfg, &entry, |held| {
            crate::boot_unsettled::left_open(held, &written, every, &open_now)
        });
        match left {
            Ok(left) => !left.is_empty(),
            Err(error) => {
                eprintln!(
                    "arca: the record of a service's open writes could not be written: {error}"
                );
                true
            }
        }
    }

    /// Puts the planned fields of `old` back into the service's record; its environment applies whole. Whether that
    /// worked. A record that named no entrypoint keeps the one the plan set, unless `exactly`: then it names none
    /// again, and the node takes the entrypoint it wrote off the instance ([`crate::service::ENTRYPOINT_KEY`]).
    pub(super) fn put_plan_back(&self, entry_id: &str, old: &ServiceConfig, exactly: bool) -> bool {
        self.amend_under_gate(entry_id, &old.name, |record| {
            put_fields_back(record, old, exactly);
        })
        .is_ok()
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
        // Every power change of the reconfigure (its restart, or its stop, `/run` emptying and start, or a boot-only
        // retry's) is made under the service's power lock, held for the whole change and taken before the write gate (the
        // one order, [`service_update::power_lock`]): an owner's stop or start lands wholly before or after it.
        let early = {
            let entries = lock(&self.kernel)?.entries().to_vec();
            let scope = tenants::tenant_arg(&self.cfg, args, &entries)?;
            let entries = tenants::scoped_entries(&entries, scope.as_ref());
            service_entries(&entries)
                .into_iter()
                .find(|(_, config)| config.name == name)
                .map(|(entry, _)| entry.id.clone())
        };
        let Some(early) = early else {
            return Err(service_not_found(format!("service {name}: not found")));
        };
        let power = service_update::power_lock(&self.cfg, &early);
        let held_power = power.lock().unwrap_or_else(PoisonError::into_inner);
        // A failed restart can restore higher limits, so keep the write gate through the entire change (but for a
        // boot-only retry's health check, which writes nothing).
        let write = self.writes.lock().map_err(|_| internal())?;
        let entries = lock(&self.kernel)?.entries().to_vec();
        let scope = tenants::tenant_arg(&self.cfg, args, &entries)?;
        let entries = tenants::scoped_entries(&entries, scope.as_ref());
        let Some((entry, config)) = service_entries(&entries)
            .into_iter()
            .find(|(_, config)| config.name == name)
        else {
            return Err(service_not_found(format!("service {name}: not found")));
        };
        if entry.id != early {
            return Err(said(
                "the service changed while the call began: propose it again",
            ));
        }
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
            // Nothing is left to write, but its boot is in doubt (a restart whose end was not known): it is restarted and
            // its boot verified, never left as it is.
            if crate::boot_unsettled::unsettled(&self.cfg, &entry.id) {
                // A service it starts or restarts (a live one, or one a retry stopped and owes a start) is checked as its
                // record's health says before its boot settles, as an update's retry is: a start owed is never taken
                // off unverified.
                let seconds = service_update::health_seconds(args)?;
                // The instance the kernel holds for the service, read under the power lock and the write gate with the
                // record: the retry holds the service to both.
                let bound = lock(&self.kernel)?.service_uuid(&entry.id, &config.instance);
                let digest = config.source["digest"]
                    .as_str()
                    .or_else(|| config.source["fingerprint"].as_str())
                    .unwrap_or_default()
                    .to_string();
                // Nothing is written: the write gate is let go before the retry, whose health check may take long. The
                // retry reads the record again under the power lock, which is still held.
                drop(write);
                let (restarted, running, message) = self.restart_to_settle(
                    &_claim,
                    held_power,
                    &entry,
                    &config,
                    bound.as_deref(),
                    "reconfigure",
                    Some(service_update::Verify {
                        seconds,
                        digest: &digest,
                    }),
                )?;
                return Ok(json!({
                    "reconfigured": false,
                    "service": name,
                    "changes": first.changes,
                    "restarted": restarted,
                    "running": running,
                    "message": message,
                }));
            }
            return Err(said("the service already is what its template says"));
        }
        // How long a service the change restarts is given to answer: read before anything is written, as a bad value is
        // refused.
        let seconds = service_update::health_seconds(args)?;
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
        // Verify live Incus instance identity against the kernel BEFORE the pending gate so a mismatched instance
        // never triggers stale-marker clearing on the live incarnation's pending entry.
        let seen = changer
            .read(&config.project, &config.instance)
            .map_err(|_| said("its instance was not read"))?;
        let journalled = lock(&self.kernel)?.service_uuid(&entry.id, &config.instance);
        if seen.kind != "container" || journalled.is_none() || journalled != seen.uuid {
            return Err(said("its instance is not the one Arca created for it"));
        }
        // A start, stop, restart or rebuild an update or an earlier reconfigure sent may still be running in Incus: the
        // reconfigure's PATCH and restart are never sent over it ([`ServiceHandler::pending_gate_for`]), under the claim.
        self.pending_gate_for(&changer, &config, &entry.id, seen.uuid.as_deref(), &said)?;
        // Re-read the bound instance's power state AFTER establishing that the backend is idle so an owner stop that
        // finished before the idle listing is never overridden by a stale pre-idle `Running` reading.
        let seen = changer
            .read(&config.project, &config.instance)
            .map_err(|_| said("its instance was not read"))?;
        let journalled = lock(&self.kernel)?.service_uuid(&entry.id, &config.instance);
        if seen.kind != "container" || journalled.is_none() || journalled != seen.uuid {
            return Err(said("its instance is not the one Arca created for it"));
        }
        // A write an earlier call left open in the kernel is saved before this call proposes anything: a retry of the
        // settings the kernel last applied would let it take the entry for converged and list nothing open.
        self.open_saved_first(&entry.id.0, &said)?;
        // Only a positively stopped instance takes the change at its next start, and only a live one (`Running` or
        // `Ready`) is restarted for it: one that is starting, stopping, frozen or failed is neither, and gets nothing.
        if !seen.is_stopped() && !seen.is_live() {
            return Err(said(&format!(
                "its instance is {}, neither running nor stopped: reconfigure it once it is one or the other",
                seen.status.to_lowercase()
            )));
        }
        // A start an earlier retry or reconfigure left to make of this instance ([`crate::boot_unsettled::resume_live`]):
        // read before the mark, and a record that cannot be read is never taken for one with no obligation in it. A
        // live service that owes one is restarted and checked for its health before it settles; a stopped one keeps
        // the obligation and its mark, and a reconfigure proposed again (nothing left to write) starts it and checks it.
        let Ok(owed) = crate::boot_unsettled::resume_live(
            &self.cfg,
            &entry.id,
            seen.uuid.as_deref().unwrap_or_default(),
        ) else {
            return Err(service_refused(format!(
                "reconfigure service {name}: Arca could not record that its boot is changing (its boot record cannot be read or trusted, so whether a start is owed to it is not known), so nothing was written. The service was not changed."
            )));
        };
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
        // Whether its boot was already in doubt before this change marks it (an earlier change whose `/run` emptying
        // Incus refused, a restart whose end was not known): read before the mark, as that doubt is not this call's.
        let doubted_before = crate::boot_unsettled::unsettled(&self.cfg, &entry.id);
        // The service's boot may not be its config from the first write on: marked durably before it, and before the
        // secrets the plan makes, so nothing is written (not even a secret) when the mark cannot be kept.
        let Ok(mark) = Mark::take(&self.cfg, &entry.id) else {
            journal.step(
                "end",
                false,
                json!({ "why": "the boot record was not written", "changedAnything": false }),
            );
            return Err(service_refused(format!(
                "reconfigure service {name}: Arca could not record that its boot is changing, so nothing was written. The service was not changed."
            )));
        };
        // A plan refused before its first write leaves the boot as it was before the mark.
        let Ready {
            next,
            applied,
            kept,
        } = match self.ready_plan(Doing::Reconfigure, &entries, &config, &first, &journal) {
            Ok(ready) => ready,
            Err(error) => {
                mark.undo();
                return Err(error);
            }
        };
        // The node saves the record before it writes the instance, so a refused write leaves the new record saved:
        // it is put back, and the answer says whether that worked. The old record's environment applies whole.
        let put_back = || self.put_plan_back(&entry.id.0, &config, false);
        // The service's effects before the call's own write: one it adds, converged, supersedes an earlier open write.
        let before_write = self.effects_before(&entry.id.0);
        match self.write_plan(&entry.id.0, &config, &next) {
            Written::Done => {}
            // A stale record was left as it is, so it is never put back, even when the node refused to save it:
            // putting the old record back would undo the change made meanwhile.
            Written::Stale { saved } => {
                mark.undo();
                journal.step(
                    "end",
                    false,
                    json!({ "why": "the record changed since the plan", "saved": saved }),
                );
                return Err(service_refused(format!(
                    "reconfigure service {name}: its record changed since the card was made (a link or a secret was set meanwhile): propose it again. The service was not changed.{kept}"
                )));
            }
            Written::Refused {
                why,
                targets,
                before,
            } => {
                // The objects the refused write may still land on are carried to later calls before anything is put
                // back: a record put back to what the node last applied lets the kernel take the entry for converged,
                // so a crash after it, or a record of the open write that could not be saved, would leave nothing to
                // say the write is open. A record that cannot be saved puts nothing back: the entry stays unconverged,
                // so the kernel keeps the write open, and the mark stays.
                let targets = targets
                    .into_iter()
                    .chain(self.write_targets(&entry.id.0, before.as_ref()))
                    .collect();
                if let Err(error) = self.carry_open(&entry.id.0, &targets) {
                    journal.step(
                        "apply",
                        false,
                        json!({
                            "restored": false,
                            "bootAsBefore": false,
                            "intentOpen": true,
                            "configAsBefore": Value::Null,
                            "openRecordSaved": false,
                        }),
                    );
                    journal.step(
                        "end",
                        false,
                        json!({ "restored": false, "intentOpen": true }),
                    );
                    return Err(service_refused(format!(
                        "reconfigure service {name}: the change was not applied: {why}. Its write's outcome is still open, and Arca could not save the record of that open write ({error}), so the service's record was not put back: it keeps the change the node did not apply, and the service stays marked unsettled until a later change settles it, and service_status shows what it says.{kept}"
                    )));
                }
                // Put back exactly: a record that named no entrypoint names none again, and the node takes the one
                // this write put on the instance off it, so nothing of the change is left for its next start.
                let before_back = self.effects_before(&entry.id.0);
                let restored = self.put_plan_back(&entry.id.0, &config, true);
                // A write whose outcome is not known (its intent has no outcome, or it may land after the read below),
                // the put-back's own among them, or one an earlier call left open, is never told as ended, whatever
                // that read finds: the read can come before it lands.
                let back_targets = self.write_targets(&entry.id.0, before_back.as_ref());
                let saved = self.carry_open(&entry.id.0, &back_targets).is_ok();
                let open = !targets.is_empty()
                    || !back_targets.is_empty()
                    || !saved
                    || self.open_effect(&entry.id.0);
                // A write that reports an error may still have reached Incus (the node reconciles the instance before
                // its save can fail), a record put back to what the node last applied writes nothing to the instance,
                // and an instance started meanwhile booted what was there then. So the instance is read: only a record
                // put back on the same instance, found stopped before and positively `Stopped` after, with its whole
                // managed config (environment, limits, `raw.lxc`, the entrypoint and Arca's marks) read back as it
                // was before, left nothing in a boot. A live one, one not read, or one whose config differs keeps the
                // mark until a later change settles it, and the answer names the keys that differ.
                let back = service_update::Back::read(&changer, &seen);
                let undone = !open && restored && back == service_update::Back::AsBefore;
                if undone {
                    mark.undo();
                }
                let mut detail = back.detail();
                detail["restored"] = json!(restored);
                detail["bootAsBefore"] = json!(undone);
                detail["intentOpen"] = json!(open);
                if !saved {
                    detail["openRecordSaved"] = json!(false);
                }
                if open && back == service_update::Back::AsBefore {
                    detail["configAsBefore"] = Value::Null;
                }
                journal.step("apply", false, detail);
                journal.step(
                    "end",
                    false,
                    json!({ "restored": restored, "intentOpen": open }),
                );
                return Err(service_refused(format!(
                    "reconfigure service {name}: the change was not applied: {why}. {}",
                    if undone {
                        format!(
                            "The service's record is as it was, and the service was not changed.{kept}"
                        )
                    } else if let (true, service_update::Back::Differs(keys)) = (restored, &back) {
                        format!(
                            "The service's record is as it was, but its instance's config was not put back as it was (it differs at {}), so its next start may run part of the change that was not applied: it stays marked unsettled until a later change settles it.{kept}",
                            keys.join(", ")
                        )
                    } else if restored && open {
                        format!(
                            "The service's record is as it was, but the write's outcome is still open: Incus may still apply the change to its instance after it was read, so its next start may run part of it, and it stays marked unsettled until a later change settles it.{kept}"
                        )
                    } else if restored {
                        format!(
                            "The service's record is as it was, but its running boot may hold the change that was not applied: it stays marked unsettled until a later change settles it.{kept}"
                        )
                    } else {
                        "The service's record could not be put back, so the service may hold part of the change that was not applied: it stays marked unsettled until a later change settles it, and service_status shows what it says"
                            .to_string()
                    }
                )));
            }
        }
        journal.step("apply", true, json!({}));
        // `Ready` is running too: its process booted with the old config, and is restarted for the new one.
        let was_running = seen.is_live();
        // A `/run` that becomes memory: the image's files under it are removed from the root disk while the service is
        // stopped, so the start that follows mounts a memory `/run`. A running service is stopped and started for it, in
        // place of the restart; a stopped one has it from its next start. A removal Incus does not take leaves `/run`
        // on the disk, and the answer says so.
        // A `/run` already memory in the record is no proof of one: an earlier change that gave it one may have had its
        // emptying refused, and kept the boot in doubt. While that doubt stands, a memory `/run` not proven now (a
        // stopped instance's `/run` empty on its disk, a live one's emptied by this node since it began) is emptied
        // as a new one is, so the doubt goes only on evidence, never on the flag alone.
        let unproven = next.run_tmpfs
            && config.run_tmpfs
            && doubted_before
            && !changer.run_in_memory(&seen).unwrap_or(false);
        let to_memory = next.run_tmpfs && (!config.run_tmpfs || unproven);
        // Each state change is tracked, so a failure Incus may still be working on is known as such and gets no start,
        // and listed as in flight before it is sent and as its answer says after, so a later update or reconfigure
        // waits on one Incus may still run ([`ServiceHandler::change_listed`]).
        let change = |seen: &arca_incus::InstanceState, action| {
            self.change_listed(&entry.id, &changer, seen, action)
        };
        // Whether the `/run` emptying a memory `/run` needs was done: one refused or failed leaves the image's files on
        // the disk, and the boot never settles over it.
        let emptied = std::cell::Cell::new(!to_memory);
        // Whether an emptying was tried: `runEmptied` says true only when one was done, never for one skipped.
        let tried = std::cell::Cell::new(false);
        let restart = |seen: &arca_incus::InstanceState| -> Result<(), arca_incus::ChangeFailure> {
            if !to_memory {
                return change(seen, StateAction::Restart).map(|_| ());
            }
            let stopped = if seen.is_live() {
                // The start it owes is recorded durably before the stop, bound to this instance, as a boot-only retry's
                // is: a call that ends between the stop and a verified start (Arca stopped, the start failed) leaves the
                // next retry to start it and check its health, never to settle it stopped. Not recorded, nothing is sent.
                if crate::boot_unsettled::set_resume_live(
                    &self.cfg,
                    &entry.id,
                    seen.uuid.as_deref(),
                )
                .is_err()
                {
                    return Err(arca_incus::ChangeFailure {
                        error: arca_incus::IncusError::Refused(
                            "Arca could not record that it is to be started again after the stop that empties its /run, so it was not stopped".into(),
                        ),
                        unfinished: None,
                        sent: false,
                    });
                }
                change(seen, StateAction::Stop)?
            } else {
                seen.clone()
            };
            tried.set(true);
            let result = changer.empty_run(&stopped);
            journal.step(
                "empty /run",
                result.is_ok(),
                match &result {
                    Ok(removed) => json!({ "removed": removed }),
                    Err(error) => json!({ "why": error.to_string() }),
                },
            );
            emptied.set(result.is_ok());
            if seen.is_live() {
                change(&stopped, StateAction::Start)?;
            }
            Ok(())
        };
        if !was_running && to_memory {
            // Nothing to restart: only the removal, whose outcome the answer reads back.
            let _ = restart(&seen);
        }
        // A restart that failed may still have started the new config (Incus restarted it, and the read after did
        // not answer): whatever is put back, the mark stays until a later change settles it.
        if was_running && let Err(failure) = restart(&seen) {
            // A restart, stop or start Incus may still be running (its answer was lost, or the wait on its operation
            // stopped before its end) gets nothing over it: no put-back, whose write would reconcile the instance while
            // it may still boot the change, and no start. Its listing stays, the record keeps the change, the mark stays.
            if service_update::operation_may_run(&failure) {
                let pending = crate::boot_unsettled::op_pending(&self.cfg, &entry.id)
                    != crate::boot_unsettled::PendingOp::None;
                journal.step(
                    "restart",
                    false,
                    json!({
                        "restored": false,
                        "unfinished": true,
                        "opPending": pending,
                        "why": failure.error.to_string(),
                    }),
                );
                journal.step(
                    "end",
                    false,
                    json!({ "restored": false, "unsettled": true, "opPending": pending }),
                );
                return Err(CallError::Refused {
                    code: "update_unsettled".into(),
                    message: format!(
                        "reconfigure service {name}: Incus did not finish the restart in time, or its end is not known ({}), and it may still be going on. Nothing was put back over it, so as not to write the instance while it may still boot: the service's record keeps the change, it stays marked unsettled, and service_status shows what is there. Once Incus is idle, a reconfigure proposed again finds nothing left to write: it restarts the service and verifies its boot, without rebuilding its root disk.{kept}",
                        failure.error
                    ),
                });
            }
            // The put-back is a write of its own: one whose answer is lost may still land, so it is carried to later
            // calls, which never settle over it.
            let before_back = self.effects_before(&entry.id.0);
            let restored = put_back();
            let back_targets = self.write_targets(&entry.id.0, before_back.as_ref());
            let saved = self.carry_open(&entry.id.0, &back_targets).is_ok();
            let open = !back_targets.is_empty() || !saved || self.open_effect(&entry.id.0);
            // A change Incus may still be running gets nothing more: a start sent between a restart's halves would be
            // a second one. Otherwise one read decides: live is running, and only a positively `Stopped` instance is
            // started.
            // The recovery's start may itself lose its answer: then a start may still be running, and the answer says
            // so instead of advising one over it.
            let service_update::AfterFailed {
                power: after,
                unfinished,
            } = service_update::Power::after_failed(&changer, &seen, &failure, |now| {
                change(now, StateAction::Start)
            });
            let pending = crate::boot_unsettled::op_pending(&self.cfg, &entry.id)
                != crate::boot_unsettled::PendingOp::None;
            journal.step(
                "restart",
                false,
                json!({
                    "restored": restored,
                    "running": after == service_update::Power::Live,
                    "power": after.word(),
                    "unfinished": service_update::may_still_run(&failure) || unfinished,
                    "intentOpen": open,
                    "openRecordSaved": saved,
                    "opPending": pending,
                }),
            );
            journal.step(
                "end",
                false,
                if unfinished {
                    json!({ "restored": restored, "intentOpen": open, "unsettled": true, "unfinished": true, "opPending": pending })
                } else {
                    json!({ "restored": restored, "intentOpen": open })
                },
            );
            let error = failure.error;
            let refusal = |message: String| {
                if unfinished {
                    CallError::Refused {
                        code: "update_unsettled".into(),
                        message,
                    }
                } else {
                    service_refused(message)
                }
            };
            return Err(refusal(format!(
                "reconfigure service {name}: the restart failed ({error}). {} {}",
                if restored
                    && !open
                    && config.entrypoint.is_none()
                    && first.changes.get("entrypoint").is_some()
                {
                    "The service's record and its instance's config are as they were, but for the template's entrypoint, which both keep: Arca does not take an entrypoint off an instance."
                } else if restored && open {
                    "The service's record is as it was, but a write to its instance is still open (Incus may still apply it after this answer), so it stays marked unsettled until a later change settles it."
                } else if restored {
                    "The service's record and its instance's config are as they were."
                } else {
                    "The service's record could not be put back: service_status shows what it says."
                },
                if unfinished {
                    service_update::UNFINISHED_START
                } else {
                    after.sentence()
                },
            )));
        }
        journal.step("restart", true, json!({ "restarted": was_running }));
        // Restarted, or stopped and started for a memory `/run`, or found stopped: it runs nothing it ran before, so a
        // hung mark goes (Rule 82).
        if was_running || seen.is_stopped() {
            self.exec
                .clear_hung_seen_stopped(&seen.name, seen.uuid.as_deref());
        }
        // A start owed (this change stopped the live service for its `/run`, or an earlier one left one to make) or a
        // live boot already in doubt before this reconfigure (`doubted_before`, even when memory `/run` is already
        // proven) is discharged only after a successful health check: one that fails keeps its boot mark intact.
        let start_owed = was_running && (to_memory || owed);
        let check_health = start_owed || (was_running && doubted_before);
        let mut healthy = String::new();
        if check_health {
            let key = service_update::KeyUpdate::checking(next.health.as_ref(), seconds);
            match self.check_started(&changer, &entry, &next, &seen, &journal, key) {
                Ok(words) => healthy = format!(" and {words}"),
                Err(why) => {
                    journal.step(
                        "end",
                        false,
                        json!({ "unsettled": true, "runEmptied": tried.get() && emptied.get() }),
                    );
                    let obligation = if start_owed {
                        " and still owes a start checked for its health"
                    } else {
                        ""
                    };
                    return Err(service_refused(format!(
                        "reconfigure service {name}: its change was applied and it was restarted for it, but it did not come back healthy: {why}. It stays marked unsettled{obligation}: a reconfigure proposed again (nothing left to write) restarts it and checks it, and service_status and service_logs show how it is.{kept}"
                    )));
                }
            }
        }
        // Found stopped with a start owed: it is not started here, and keeps the obligation and its mark.
        let owed_stopped = !was_running && owed;
        // The config read back, against what was applied: by key, never by value. Only the instance the change was
        // made on tells it: another under the name (recreated meanwhile) tells no power and no config of the service.
        let read = changer.read(&config.project, &config.instance);
        let (running, stopped, differs) = match &read {
            Ok(state) if state.uuid != seen.uuid || state.kind != seen.kind => (
                false,
                false,
                vec!["(the instance under the name is another one)".to_string()],
            ),
            Ok(state) => {
                let mut differs = read_back_differs(state, &applied, &config, &next);
                differs.extend(boot_differs(&self.cfg, state, &next));
                differs.sort();
                differs.dedup();
                (state.is_live(), state.is_stopped(), differs)
            }
            Err(_) => (
                false,
                false,
                vec!["(the instance could not be read)".to_string()],
            ),
        };
        // Found stopped, it was never restarted: an ordinary start between the first read and the write would have
        // booted the config from before, so only an instance still positively stopped after the write boots this one
        // next. Started meanwhile (or read as anything else), it keeps the mark until a later change settles it.
        // A status that is neither live nor stopped, or a read that failed, keeps the mark too, but is told as not known,
        // never as a start.
        let started_meanwhile = !was_running && running;
        let unknown_meanwhile = !was_running && !running && !stopped;
        // Whatever it was before: a final read that failed, or a status neither live nor stopped, tells no power.
        let state_unknown = !running && !stopped;
        // Restarted and read back live, or positively stopped before and after the write, with its config read back as
        // applied: the boot is the config. A read back that failed or differs, another instance under the name, a start
        // meanwhile, or a final power that is not the one claimed (a restarted one read `Starting`, `Stopped` or
        // `Frozen`) keeps the mark. The journal says whether the settlement was written, not only whether it was due.
        let power_as_claimed = if was_running { running } else { stopped };
        // A write that may still land, this call's or an earlier one's, is never settled over: a read back made before
        // it lands proves nothing of the next boot. An earlier call's open write is taken off only when this call's own
        // write to that same object landed and converged after it, under that object's `If-Match`.
        let open = self.account_open(&entry.id.0, before_write.as_ref());
        let settles =
            differs.is_empty() && power_as_claimed && !open && emptied.get() && !owed_stopped;
        let settled = settles && mark.settle();
        journal.step(
            "read back",
            differs.is_empty(),
            json!({
                "differs": differs,
                "running": running,
                "startedMeanwhile": started_meanwhile,
                "stateUnknown": state_unknown,
                "intentOpen": open,
                "runEmptied": tried.get() && emptied.get(),
                "startOwed": owed_stopped,
                "settled": settled,
            }),
        );
        journal.step("end", differs.is_empty(), json!({}));
        let mut answer = json!({
            "reconfigured": true,
            "service": name,
            "changes": first.changes,
            "restarted": was_running,
            "running": running,
            "readBack": { "matches": differs.is_empty(), "differs": differs },
            "message": format!(
                "service {name} is what its template says now{}; {}{}",
                if was_running { format!(", and was restarted once for it{healthy}") } else { ", from its next start".to_string() },
                if differs.is_empty() {
                    "its config read back as applied".to_string()
                } else {
                    format!("its config read back differs at {}: service_status shows how it is", differs.join(", "))
                },
                if started_meanwhile {
                    "; it was started while it was changed, so it may run its config from before until it is restarted"
                } else if unknown_meanwhile && read.is_ok() {
                    "; its state after the change could not be told, so it may run its config from before if it was started meanwhile: service_status shows how it is"
                } else if was_running && !running && read.is_ok() {
                    "; it was not read back running after the restart, so its boot is not confirmed: service_status shows how it is"
                } else if open {
                    "; an earlier write's outcome is still open (Incus may still apply it to its instance after this read), so its boot stays marked unsettled until a later change settles it"
                } else if !emptied.get() {
                    "; its /run could not be emptied on its disk, so it is not known to boot the memory /run its record says, and its boot stays marked unsettled until a later change settles it"
                } else if owed_stopped {
                    "; an earlier retry stopped it to empty its /run and it was not started again since, so it still owes that start: a reconfigure proposed again (nothing left to write) starts it and checks its health, and its boot stays marked unsettled until then"
                } else {
                    ""
                }
            ),
        });
        if next.run_tmpfs {
            service_update::say_run(&self.cfg, &next, &mut answer);
        }
        Ok(answer)
    }
}

/// Puts the planned fields of `old` back into `record` ([`ServiceHandler::put_plan_back`]): its environment applies
/// whole, and with `exactly` a record that named no entrypoint names none again.
pub(super) fn put_fields_back(record: &mut ServiceConfig, old: &ServiceConfig, exactly: bool) {
    let mut old = old.clone();
    old.environment_patch = None;
    fields(record, &old);
    if exactly {
        record.entrypoint = old.entrypoint.clone();
    }
}

/// Every object of a service: the open targets of a write whose objects could not be told.
pub(super) fn entry_wide() -> BTreeSet<String> {
    BTreeSet::from([crate::boot_unsettled::ENTRY_WIDE.to_string()])
}
