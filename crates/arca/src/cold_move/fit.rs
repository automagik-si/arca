//! Whether a node can take a whole batch of moved machines, and what it would make for it.
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use arca_kernel::desired::Entry;
use arca_netproject::tenant::{self as block, Block, TenantCaps};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::super::{instance_name_taken, service_entries, service_used, tenants};
use crate::config::NodeConfig;
use crate::service::{ServiceBackend, ServiceConfig, size_bytes};

/// Room left on the target's disk beside each copy.
const HEADROOM: u64 = 1 << 30;

/// One machine as its source describes it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Moved {
    pub running: bool,
    pub used_bytes: u64,
    pub tenant: Tenant,
    /// Another tenant than its own that it goes into.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub into: Option<Into>,
    pub record: ServiceConfig,
}

impl Moved {
    pub(crate) fn id(&self) -> &str {
        self.record.id.as_deref().unwrap_or_default()
    }

    /// The tenant that it is in on the target.
    pub(crate) fn goal(&self) -> &str {
        self.into.as_ref().map_or(&self.tenant.id, |into| &into.id)
    }

    /// Whether a call means this machine. Its project is the one on the source.
    pub(crate) fn is_called(&self, project: &Value, name: &Value) -> bool {
        *project == self.record.project
            && (*name == self.record.name || *name == self.record.instance)
    }
}

/// The tenant that the owner chose for one machine alone.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Into {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub expect: Expect,
}

/// What must hold for that tenant on the target.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Expect {
    /// The owner named it by its ID, so it may be there or not.
    Any,
    /// It is made for this machine.
    New,
    /// The machine goes back to the tenant that it left there.
    Home,
}

/// A machine's tenant on its source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Tenant {
    pub id: String,
    pub label: Option<String>,
    pub caps: TenantCaps,
    pub block: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Batch {
    pub machines: Vec<Moved>,
    /// The owner asked for lower limits where a new tenant's own do not fit.
    pub lower_limits: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Step {
    Keep,
    Raise,
    Create,
}

/// What happens to one tenant on the target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct TenantStep {
    pub id: String,
    pub label: Option<String>,
    pub step: Step,
    /// The limits that the owner knows: of a tenant there its own, of a tenant that moves along the source's, and of
    /// one made for a single machine the target's default.
    pub before: TenantCaps,
    pub caps: TenantCaps,
    pub block: String,
    /// The services that are in it on the target already.
    pub there: Vec<String>,
}

/// The target's answer. It takes the batch only when `refusals` is empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Fit {
    /// Why it does not fit, by service ID, or under "" for the batch.
    pub refusals: BTreeMap<String, Vec<String>>,
    pub tenants: Vec<TenantStep>,
    /// The new address of each machine, by service ID.
    pub addresses: BTreeMap<String, String>,
    /// When the limits do not fit together: the new tenants that would fit as they are.
    pub fitting: Vec<String>,
}

/// The target as it is now.
pub(crate) struct Host<'a> {
    pub cfg: &'a NodeConfig,
    pub entries: &'a [Entry],
    pub free_disk: u64,
    pub free_memory: u64,
    /// The machines that this host gave away, by service ID. They may come home.
    pub gone: &'a BTreeSet<String>,
}

/// Why a machine cannot move in this version.
pub(crate) fn unmovable(record: &ServiceConfig) -> Vec<String> {
    let mut why = Vec::new();
    if !matches!(record.backend, Some(ServiceBackend::Imported { .. })) || record.id.is_none() {
        why.push("only an imported virtual machine with a local disk can move".to_string());
    }
    let names = |names: Vec<&String>| {
        let names: Vec<&str> = names.into_iter().map(String::as_str).collect();
        names.join(", ")
    };
    // One line for each thing that a later version may move along, so that the owner sees all of them at once.
    let secrets = names(record.secret_refs.keys().collect());
    let routes = names(record.workload_routes.keys().collect());
    let links = names(record.links.iter().map(|link| &link.to).collect());
    let users = names(
        record
            .incoming
            .iter()
            .map(|grant| &grant.consumer)
            .collect(),
    );
    for (holds, what) in [
        (
            !secrets.is_empty(),
            format!("it has secrets in Arca ({secrets})"),
        ),
        (record.published.is_some(), "it has a published port".into()),
        (!routes.is_empty(), format!("it has routes ({routes})")),
        (!links.is_empty(), format!("it is linked to {links}")),
        (!users.is_empty(), format!("{users} is linked to it")),
        (
            !record.destinations.is_empty(),
            "it has access to private addresses".into(),
        ),
        (
            record.private_port.is_some(),
            "it has a private port".into(),
        ),
        (
            record.kernel_access.is_some(),
            "it has access to Arca".into(),
        ),
        (
            record.data.is_some() || record.data_volume.is_some(),
            "it has another data volume".into(),
        ),
        (
            !record.ephemeral_mounts.is_empty(),
            "it has another mount".into(),
        ),
        (record.follow.is_some(), "it follows a release".into()),
        (record.creating, "it is still being created".into()),
        (record.removing, "it is being removed".into()),
    ] {
        if holds {
            why.push(format!("{what}, which does not move yet"));
        }
    }
    why
}

/// Amounts in the order instances, CPUs, bytes of memory and bytes of disk.
type Amounts = [u128; 4];

const NAMES: [&str; 4] = ["instances", "CPUs", "memory", "disk"];

fn size(text: &str) -> u128 {
    size_bytes(text).unwrap_or(u128::MAX)
}

fn amounts(caps: &TenantCaps) -> Amounts {
    [
        caps.instances.into(),
        caps.cpu.into(),
        size(&caps.memory),
        size(&caps.disk),
    ]
}

fn plus(a: Amounts, b: Amounts) -> Amounts {
    std::array::from_fn(|i| a[i].saturating_add(b[i]))
}

fn size_text(bytes: u128) -> String {
    let gib = 1 << 30;
    format!("{}GiB", bytes.div_ceil(gib))
}

/// An amount of `NAMES[dimension]` in words.
pub(crate) fn words(dimension: usize, amount: u128) -> String {
    match dimension {
        2 | 3 => format!("{:.1} GiB", amount as f64 / (1u64 << 30) as f64),
        _ => amount.to_string(),
    }
}

/// `caps` with the dimensions of `to` that `pick` chooses. A size is rounded up to whole GiB.
fn with_amounts(caps: &TenantCaps, to: Amounts, pick: impl Fn(usize) -> bool) -> TenantCaps {
    let mut caps = caps.clone();
    let count = |amount: u128| u32::try_from(amount).unwrap_or(u32::MAX);
    if pick(0) {
        caps.instances = count(to[0]);
        caps.containers = caps.containers.min(caps.instances);
        caps.virtual_machines = caps.virtual_machines.min(caps.instances);
    }
    if pick(1) {
        caps.cpu = count(to[1]);
    }
    if pick(2) {
        caps.memory = size_text(to[2]);
    }
    if pick(3) {
        caps.disk = size_text(to[3]);
    }
    caps
}

/// The changed limits, such as `memory 64.0 GiB to 24.0 GiB`.
pub(crate) fn changes(before: &TenantCaps, after: &TenantCaps) -> Vec<String> {
    let (old, new) = (amounts(before), amounts(after));
    let mut out: Vec<String> = (0..4)
        .filter(|i| old[*i] != new[*i])
        .map(|i| format!("{} {} to {}", NAMES[i], words(i, old[i]), words(i, new[i])))
        .collect();
    if before.virtual_machines != after.virtual_machines && before.instances == after.instances {
        out.push(format!(
            "virtual machines {} to {}",
            before.virtual_machines, after.virtual_machines
        ));
    }
    out
}

fn needs(record: &ServiceConfig) -> Amounts {
    match record.backend {
        Some(ServiceBackend::Imported {
            vcpu,
            mem_mib,
            bytes,
            ..
        }) => [1, vcpu.into(), u128::from(mem_mib) << 20, bytes.into()],
        _ => [1, 0, 0, 0],
    }
}

/// The bytes of disk and memory that a machine may still take here.
pub(super) fn room(one: &Moved) -> (u64, u64) {
    let memory = u64::try_from(needs(&one.record)[2]).unwrap_or(u64::MAX);
    (one.used_bytes.saturating_add(HEADROOM), memory)
}

/// One tenant of the batch while its limits are worked out.
struct Wanted<'a> {
    id: &'a str,
    label: Option<&'a String>,
    /// The limits and block of a tenant that moves along. One made for a single machine has none yet.
    tenant: Option<&'a Tenant>,
    here: Option<tenants::TenantScope>,
    /// What its machines use on the target after the move.
    needs: Amounts,
    before: TenantCaps,
    caps: TenantCaps,
}

/// What the node would make for the whole batch, or every reason why it cannot take it.
pub(crate) fn fit(host: &Host<'_>, batch: &Batch) -> Fit {
    let mut out = Fit::default();
    let mut refuse = |id: &str, why: String| {
        out.refusals.entry(id.to_string()).or_default().push(why);
    };
    let cfg = host.cfg;
    for one in &batch.machines {
        for why in unmovable(&one.record) {
            refuse(one.id(), why);
        }
    }
    let (Some(limits), Some(cidr), Some(spaces)) = (
        cfg.kernel.tenants.as_ref(),
        cfg.kernel.service_cidr.as_deref(),
        cfg.kernel.workspace_microvm.as_ref(),
    ) else {
        refuse(
            "",
            "the target has tenants or virtual machine workspaces switched off".into(),
        );
        return out;
    };
    if let Err(error) = crate::workspace::runner(cfg) {
        let why = error.refusal().map_or("no Firecracker", |(_, why)| why);
        refuse("", why.into());
    }
    // A machine that comes home replaces its own old record.
    let id_of = |entry: &Entry| entry.config["id"].as_str().map(str::to_string);
    let entries: Vec<Entry> = host
        .entries
        .iter()
        .filter(|entry| {
            let comes_home = entry.plugin.0 == "arca.service"
                && id_of(entry).is_some_and(|id| {
                    host.gone.contains(&id)
                        && batch
                            .machines
                            .iter()
                            .any(|one| one.record.id.as_ref() == Some(&id))
                });
            !comes_home
        })
        .cloned()
        .collect();

    let mut wanted: BTreeMap<&str, Wanted<'_>> = BTreeMap::new();
    for one in &batch.machines {
        let id = one.id();
        if needs(&one.record)[3] > u128::from(arca_fc_migrate::cold::MAX_DISK_BYTES) {
            refuse(id, "its disk is larger than 2 TiB".into());
        }
        let goal = one.goal();
        if spaces.tenant.as_ref().is_some_and(|only| only != goal) {
            refuse(
                id,
                "the target runs virtual machines of another tenant only".into(),
            );
        }
        let name = &one.record.name;
        let entry = crate::service::entry_id(Some(goal), name);
        if entries.iter().any(|held| {
            held.id.0 == entry || (!id.is_empty() && id_of(held).as_deref() == Some(id))
        }) || instance_name_taken(&entries, Some(goal), name)
        {
            refuse(
                id,
                format!("the target already has a service {name} of tenant {goal}"),
            );
        }
        let here = tenants::scope_of(cfg, goal, &entries).ok();
        match one.into.as_ref().map(|into| into.expect) {
            Some(Expect::New) if here.is_some() => refuse(
                id,
                format!("the target already has a tenant {goal}; name it by its ID to use it"),
            ),
            Some(Expect::Home) if here.is_none() => refuse(
                id,
                format!(
                    "the target no longer has tenant {goal}, which it came from; name the tenant that it goes into"
                ),
            ),
            _ => {}
        }
        let own = one.into.is_none().then_some(&one.tenant);
        let label = match &one.into {
            Some(into) => into.label.as_ref(),
            None => one.tenant.label.as_ref(),
        };
        let slot = wanted.entry(goal).or_insert_with(|| {
            let before = match (&here, own) {
                (Some(scope), _) => scope.config.caps.clone(),
                (None, Some(tenant)) => tenant.caps.clone(),
                (None, None) => limits.default_caps.clone(),
            };
            Wanted {
                needs: here.as_ref().map_or([0; 4], |scope| {
                    let held = tenants::used(scope, &entries, None);
                    [held.instances(), held.cpu, held.memory, held.disk]
                }),
                here,
                id: goal,
                label,
                tenant: own,
                caps: before.clone(),
                before,
            }
        });
        if slot.tenant != own || slot.label != label {
            refuse(id, format!("tenant {goal} is described twice"));
        }
        slot.needs = plus(slot.needs, needs(&one.record));
    }
    // Limits only ever go up here, to what the machines need.
    for one in wanted.values_mut() {
        let held = amounts(&one.caps);
        one.caps = with_amounts(&one.caps, one.needs, |i| one.needs[i] > held[i]);
        let machines = batch
            .machines
            .iter()
            .filter(|moved| moved.goal() == one.id)
            .count() as u32;
        let held = one.here.as_ref().map_or(0, |scope| {
            tenants::used(scope, &entries, None).virtual_machines
        });
        let machines = machines.saturating_add(u32::try_from(held).unwrap_or(u32::MAX));
        one.caps.virtual_machines = one.caps.virtual_machines.max(machines);
        if !block::caps_ok(&one.caps, |text| size_bytes(text).is_some()) {
            refuse(
                "",
                format!("tenant {} would need more than 16 instances", one.id),
            );
        }
    }

    let capacity: Amounts = [
        limits.capacity.instances.into(),
        limits.capacity.cpu.into(),
        size(&limits.capacity.memory),
        size(&limits.capacity.disk),
    ];
    let others = tenants::tenants(&entries)
        .iter()
        .filter(|(_, held)| !wanted.contains_key(held.id.as_str()))
        .fold([0; 4], |sum, (_, held)| plus(sum, amounts(&held.caps)));
    // The tenants that are there stay there. Only new ones can be left out or get less.
    let settled = wanted
        .values()
        .filter(|one| one.here.is_some())
        .fold(others, |sum, one| plus(sum, amounts(&one.caps)));
    let sum = |wanted: &BTreeMap<&str, Wanted<'_>>| {
        wanted
            .values()
            .filter(|one| one.here.is_none())
            .fold(settled, |sum, one| plus(sum, amounts(&one.caps)))
    };
    // The default of a tenant made for one machine gives way first, and the owner sees it on the card.
    let promised = sum(&wanted);
    let made = |one: &&mut Wanted<'_>| one.here.is_none() && one.tenant.is_none();
    for one in wanted.values_mut().filter(made) {
        one.caps = with_amounts(&one.caps, one.needs, |i| promised[i] > capacity[i]);
    }
    let promised = sum(&wanted);
    if batch.lower_limits {
        for one in wanted.values_mut().filter(|one| one.here.is_none()) {
            one.caps = with_amounts(&one.caps, one.needs, |i| promised[i] > capacity[i]);
        }
    }
    let promised = sum(&wanted);
    let mut short = false;
    for i in 0..4 {
        if promised[i] > capacity[i] {
            short = true;
            refuse(
                "",
                format!(
                    "{}: with this batch the tenants' limits add up to {}, and the target's capacity is {}{}",
                    NAMES[i],
                    words(i, promised[i]),
                    words(i, capacity[i]),
                    if batch.lower_limits {
                        ", even with new tenants at what their moved machines need"
                    } else {
                        ""
                    }
                ),
            );
        }
    }
    let there = tenants::tenants(&entries).len();
    let new = wanted.values().filter(|one| one.here.is_none()).count();
    if there + new > limits.max_tenants as usize {
        short = true;
        refuse(
            "",
            format!(
                "the target has {there} tenants, this batch adds {new}, and it allows {}",
                limits.max_tenants
            ),
        );
    }
    if short {
        // The most tenants that fit together: the ones that take the least of the capacity first.
        let share = |one: &Wanted<'_>| {
            let caps = amounts(&one.caps);
            (0..4)
                .map(|i| caps[i].saturating_mul(1_000_000) / capacity[i].max(1))
                .max()
        };
        let mut new: Vec<&Wanted<'_>> = wanted.values().filter(|one| one.here.is_none()).collect();
        new.sort_by_key(|one| share(one));
        let mut sum = settled;
        for one in new {
            let with = plus(sum, amounts(&one.caps));
            if (0..4).all(|i| with[i] <= capacity[i])
                && there + out.fitting.len() < limits.max_tenants as usize
            {
                sum = with;
                out.fitting.push(one.id.to_string());
            }
        }
    }

    let disk = batch
        .machines
        .iter()
        .fold(0u64, |sum, one| sum.saturating_add(room(one).0));
    if disk > host.free_disk {
        refuse(
            "",
            format!(
                "the copies need {} of disk with 1 GiB beside each, and {} is free",
                words(3, disk.into()),
                words(3, host.free_disk.into())
            ),
        );
    }
    let memory = batch
        .machines
        .iter()
        .fold(0u128, |sum, one| sum.saturating_add(needs(&one.record)[2]));
    if memory > u128::from(host.free_memory) {
        refuse(
            "",
            format!(
                "the machines have {} of memory, and {} is free",
                words(2, memory),
                words(2, host.free_memory.into())
            ),
        );
    }

    let mut held = tenants::held_blocks(cfg, &entries);
    let mut in_use = service_used(&[], &[], &entries);
    for one in wanted.values() {
        let found = match &one.here {
            Some(scope) => Some(scope.block),
            None => free_block(cidr, one, &held, &in_use),
        };
        let Some(found) = found.filter(|b| b.addresses().len() >= one.caps.instances as usize)
        else {
            refuse(
                "",
                format!(
                    "the target has no address block for the {} instances of tenant {}",
                    one.caps.instances, one.id
                ),
            );
            continue;
        };
        if one.here.is_none() {
            held.push(found);
        }
        let mine = || {
            batch
                .machines
                .iter()
                .filter(|moved| moved.goal() == one.id)
                .filter_map(|moved| Some((moved.record.id.as_ref()?, &moved.record.ipv4)))
        };
        // First those that keep their address, so that no other machine takes it.
        for (id, old) in mine() {
            if let Ok(old) = old.parse::<Ipv4Addr>()
                && found.addresses().contains(&old)
                && in_use.insert(old)
            {
                out.addresses.insert(id.clone(), old.to_string());
            }
        }
        for (id, _) in mine() {
            if out.addresses.contains_key(id) {
                continue;
            }
            let free = found.addresses().into_iter().find(|ip| in_use.insert(*ip));
            match free {
                Some(ip) => {
                    out.addresses.insert(id.clone(), ip.to_string());
                }
                None => refuse(
                    id,
                    "its tenant's address block on the target is full".into(),
                ),
            }
        }
        out.tenants.push(TenantStep {
            id: one.id.to_string(),
            label: match &one.here {
                Some(scope) => scope.config.label.clone(),
                None => one.label.cloned(),
            },
            there: one.here.as_ref().map_or_else(Vec::new, |scope| {
                service_entries(&entries)
                    .into_iter()
                    .filter(|(_, held)| held.project == scope.project)
                    .map(|(_, held)| held.name)
                    .collect()
            }),
            step: match &one.here {
                None => Step::Create,
                Some(_) if one.caps == one.before => Step::Keep,
                Some(_) => Step::Raise,
            },
            before: one.before.clone(),
            caps: one.caps.clone(),
            block: found.text(),
        });
    }
    out
}

/// The block that the tenant had on its source, else the highest free one, as a new tenant gets.
fn free_block(
    cidr: &str,
    one: &Wanted<'_>,
    held: &[Block],
    in_use: &BTreeSet<Ipv4Addr>,
) -> Option<Block> {
    let free = |candidate: &Block| {
        candidate.addresses().len() >= one.caps.instances as usize
            && !held.iter().any(|other| other.overlaps(*candidate))
            && !in_use.iter().any(|ip| candidate.holds(*ip))
    };
    one.tenant
        .and_then(|tenant| block::parse_block(&tenant.block, cidr))
        .filter(free)
        .or_else(|| {
            let prefix = block::block_prefix(&one.caps);
            block::blocks(cidr, prefix).ok()?.into_iter().find(free)
        })
}

#[cfg(test)]
#[path = "fit_tests.rs"]
pub(super) mod tests;
