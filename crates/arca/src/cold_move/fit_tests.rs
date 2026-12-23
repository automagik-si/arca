use super::*;
use serde_json::{Value, json};

pub(in super::super) fn node() -> NodeConfig {
    serde_json::from_value(json!({
        "stateDir": "/nonexistent", "listen": {"unix": "/nonexistent/arca.sock"},
        "tokens": {"hashDir": "/nonexistent/tokens"},
        "kernel": {
            "projects": [], "droiddProjects": [], "serviceCidr": "10.0.0.0/24",
            "workspaceMicrovm": {"rootfs": "workspace.ext4"},
            "tenants": {
                "capacity": {"instances": 40, "cpu": 100, "memory": "200GiB", "disk": "1000GiB"},
                "maxTenants": 5,
                "defaultCaps": caps(8, 32, 64, 300),
                "createRate": {"count": 5, "perSeconds": 3600}
            }
        },
        "runners": {"pools": [{
            "name": "jobs", "binding": "test", "launcher": "firecracker",
            "budget": {"cpu": 2, "memory": "2GiB"},
            "classes": [{"labels": ["test"], "cpu": 2, "memory": "2GiB", "max": 1}],
            "firecracker": {"kernel": "vmlinux", "rootfs": "runner.ext4",
                "subnet": "192.0.2.0/28", "helper": ["helper"]}
        }]}
    }))
    .unwrap()
}

pub(in super::super) fn caps(instances: u32, cpu: u32, memory: u32, disk: u32) -> Value {
    json!({"instances": instances, "containers": 0, "virtualMachines": instances, "cpu": cpu,
        "memory": format!("{memory}GiB"), "disk": format!("{disk}GiB")})
}

/// Machine number `n` with 4 CPUs.
pub(in super::super) fn machine(
    n: u32,
    tenant: &str,
    address: &str,
    memory: u64,
    disk: u64,
    limits: Value,
) -> Moved {
    let address: Ipv4Addr = address.parse().unwrap();
    let block = block::blocks("10.0.0.0/24", 29)
        .unwrap()
        .into_iter()
        .find(|block| block.holds(address));
    let record = json!({
        "id": format!("svc_{n:032x}"), "name": format!("vm{n}"), "template": "cloud-imported-vm",
        "instance": format!("vm{n}"), "project": arca_kernel::ownership::tenant_project(tenant, false), "ipv4": address,
        "gateway": "10.0.0.1", "ports": [], "created": 1, "source": {}, "pool": "", "bridge": "",
        "start": true, "autostart": true,
        "backend": {"type": "imported", "vcpu": 4, "memMib": memory << 10, "diskImage": "a.ext4",
            "bytes": disk << 30},
        "vm": {"rootSize": "1GiB"},
        "limits": {"cpu": "4", "memory": "1GiB"},
        "tenant": {"id": tenant, "block": "10.0.0.0/29"}
    });
    Moved {
        running: true,
        used_bytes: 1 << 30,
        tenant: Tenant {
            id: tenant.into(),
            label: Some(format!("Team {tenant}")),
            caps: serde_json::from_value(limits).unwrap(),
            block: block.expect("a block").text(),
        },
        into: None,
        record: serde_json::from_value(record).unwrap(),
    }
}

fn tenant_there(id: &str, block: &str, limits: Value) -> Entry {
    crate::handlers::service_entry(
        &arca_kernel::ownership::tenant_entry(id),
        "arca.tenant",
        json!({"id": id, "project": arca_kernel::ownership::tenant_project(id, false), "bridge": "", "cidr": "10.0.0.0/24",
            "block": block, "pool": "", "caps": limits, "created": 1}),
    )
}

fn machine_there(one: &Moved) -> Entry {
    crate::handlers::service_entry(
        &one.record.entry_id(),
        "arca.service",
        serde_json::to_value(&one.record).unwrap(),
    )
}

struct Try {
    entries: Vec<Entry>,
    gone: BTreeSet<String>,
    free_disk: u64,
    free_memory: u64,
}

impl Default for Try {
    fn default() -> Self {
        Self {
            entries: Vec::new(),
            gone: BTreeSet::new(),
            free_disk: 1 << 40,
            free_memory: 1 << 40,
        }
    }
}

impl Try {
    fn fit(&self, machines: Vec<Moved>, lower_limits: bool) -> Fit {
        let cfg = node();
        let host = Host {
            cfg: &cfg,
            entries: &self.entries,
            free_disk: self.free_disk,
            free_memory: self.free_memory,
            gone: &self.gone,
        };
        fit(
            &host,
            &Batch {
                machines,
                lower_limits,
            },
        )
    }
}

pub(in super::super) fn limits(value: Value) -> TenantCaps {
    serde_json::from_value(value).unwrap()
}

#[test]
fn a_batch_that_fits_keeps_its_limits_and_addresses() {
    let own = caps(4, 16, 32, 400);
    let answer = Try::default().fit(
        vec![
            machine(1, "aaaaaaaa", "10.0.0.18", 8, 353, own.clone()),
            machine(2, "aaaaaaaa", "10.0.0.19", 8, 20, own.clone()),
        ],
        true,
    );
    assert_eq!(answer.refusals, BTreeMap::new());
    let [tenant] = &answer.tenants[..] else {
        panic!("{answer:?}");
    };
    assert_eq!(
        (tenant.step, &tenant.caps, tenant.block.as_str()),
        (Step::Create, &limits(own), "10.0.0.16/29")
    );
    assert_eq!(
        answer.addresses.values().collect::<Vec<_>>(),
        ["10.0.0.18", "10.0.0.19"]
    );
}

#[test]
fn limits_that_do_not_fit_together_are_refused_with_the_numbers_and_the_tenants_that_would_fit() {
    let batch = || {
        vec![
            machine(1, "aaaaaaaa", "10.0.0.18", 8, 20, caps(4, 16, 120, 100)),
            machine(2, "bbbbbbbb", "10.0.0.26", 8, 20, caps(4, 16, 60, 100)),
            machine(3, "cccccccc", "10.0.0.34", 8, 20, caps(4, 16, 50, 100)),
        ]
    };
    let answer = Try::default().fit(batch(), false);
    let why = answer.refusals[""].join("\n");
    assert!(
        why.contains("memory") && why.contains("230.0 GiB") && why.contains("200.0 GiB"),
        "{why}"
    );
    assert!(!why.contains("disk") && !why.contains("CPUs"), "{why}");
    assert_eq!(answer.fitting, ["cccccccc", "bbbbbbbb"]);
    assert!(answer.tenants.iter().all(|one| one.caps == one.before));

    // The owner asked for lower limits: only the memory changes, and never below the need.
    let answer = Try::default().fit(batch(), true);
    assert_eq!(answer.refusals, BTreeMap::new());
    for one in &answer.tenants {
        assert_eq!(one.caps, limits(caps(4, 16, 8, 100)), "{one:?}");
        assert_eq!(changes(&one.before, &one.caps).len(), 1);
    }
}

#[test]
fn a_tenant_that_is_there_never_gets_less() {
    let target = Try {
        entries: vec![tenant_there(
            "aaaaaaaa",
            "10.0.0.16/29",
            caps(4, 16, 190, 300),
        )],
        ..Try::default()
    };
    let answer = target.fit(
        vec![
            machine(1, "aaaaaaaa", "10.0.0.18", 8, 353, caps(4, 16, 32, 400)),
            machine(2, "bbbbbbbb", "10.0.0.26", 8, 20, caps(4, 16, 60, 100)),
        ],
        true,
    );
    assert_eq!(answer.refusals, BTreeMap::new());
    assert_eq!(answer.tenants[0].step, Step::Raise);
    assert_eq!(answer.tenants[0].caps, limits(caps(4, 16, 190, 353)));
    assert_eq!(
        changes(&answer.tenants[0].before, &answer.tenants[0].caps),
        ["disk 300.0 GiB to 353.0 GiB"]
    );
    assert_eq!(answer.tenants[1].caps, limits(caps(4, 16, 8, 100)));
}

#[test]
fn the_limits_of_tenants_that_are_not_in_the_batch_count() {
    let target = Try {
        entries: vec![tenant_there(
            "cccccccc",
            "10.0.0.32/29",
            caps(4, 16, 170, 300),
        )],
        ..Try::default()
    };
    let one = machine(1, "aaaaaaaa", "10.0.0.18", 8, 20, caps(4, 16, 32, 100));
    let why = target.fit(vec![one], false).refusals[""].join("\n");
    assert!(why.contains("202.0 GiB"), "{why}");
}

#[test]
fn machines_that_need_more_than_the_node_has_are_refused_even_with_lower_limits() {
    let own = caps(4, 16, 120, 100);
    let answer = Try::default().fit(
        vec![
            machine(1, "aaaaaaaa", "10.0.0.18", 60, 20, own.clone()),
            machine(2, "bbbbbbbb", "10.0.0.26", 60, 20, own.clone()),
            machine(3, "cccccccc", "10.0.0.34", 60, 20, own.clone()),
            machine(4, "dddddddd", "10.0.0.42", 60, 20, own),
        ],
        true,
    );
    assert!(answer.refusals[""][0].contains("240.0 GiB"), "{answer:?}");
    assert_eq!(answer.fitting.len(), 3);
}

#[test]
fn free_disk_and_memory_are_for_the_whole_batch() {
    let batch = || {
        let own = caps(4, 16, 32, 400);
        vec![
            machine(1, "aaaaaaaa", "10.0.0.18", 8, 100, own.clone()),
            machine(2, "aaaaaaaa", "10.0.0.19", 8, 100, own),
        ]
    };
    // Each copy takes 1 GiB, and 1 GiB stays beside it.
    let room = |free_disk, free_memory| Try {
        free_disk,
        free_memory,
        ..Try::default()
    };
    assert_eq!(
        room(4 << 30, 16 << 30).fit(batch(), false).refusals,
        BTreeMap::new()
    );
    assert!(room((4 << 30) - 1, 16 << 30).fit(batch(), false).refusals[""][0].contains("disk"));
    assert!(room(4 << 30, (16 << 30) - 1).fit(batch(), false).refusals[""][0].contains("memory"));
}

#[test]
fn a_taken_block_or_address_gives_another_one() {
    let own = || caps(4, 16, 32, 100);
    let taken = Try {
        entries: vec![
            tenant_there("bbbbbbbb", "10.0.0.16/29", own()),
            tenant_there("cccccccc", "10.0.0.32/29", own()),
            machine_there(&machine(9, "cccccccc", "10.0.0.34", 1, 1, own())),
        ],
        ..Try::default()
    };
    let answer = taken.fit(
        vec![
            machine(1, "aaaaaaaa", "10.0.0.18", 8, 20, own()),
            machine(2, "cccccccc", "10.0.0.34", 8, 20, own()),
            machine(3, "cccccccc", "10.0.0.33", 8, 20, own()),
        ],
        false,
    );
    assert_eq!(answer.refusals, BTreeMap::new());
    let address = |n: u32| answer.addresses[&format!("svc_{n:032x}")].as_str();
    let new: Ipv4Addr = address(1).parse().unwrap();
    assert!(!["10.0.0.16/29", "10.0.0.32/29"].contains(&answer.tenants[0].block.as_str()));
    assert!(
        block::parse_block(&answer.tenants[0].block, "10.0.0.0/24")
            .unwrap()
            .holds(new)
    );
    // Number 3 keeps its address, although number 2 was asked first.
    assert_eq!((address(2), address(3)), ("10.0.0.32", "10.0.0.33"));
}

#[test]
fn only_a_machine_that_left_may_come_back_to_its_own_record() {
    let one = machine(1, "aaaaaaaa", "10.0.0.18", 8, 20, caps(1, 4, 8, 20));
    let mut target = Try {
        entries: vec![
            tenant_there("aaaaaaaa", "10.0.0.16/29", caps(1, 4, 8, 20)),
            machine_there(&one),
        ],
        ..Try::default()
    };
    let id = one.record.id.clone().unwrap();
    assert!(target.fit(vec![one.clone()], false).refusals[&id][0].contains("already has"));
    target.gone.insert(id.clone());
    let answer = target.fit(vec![one], false);
    assert_eq!(answer.refusals, BTreeMap::new());
    assert_eq!(answer.tenants[0].step, Step::Keep);
    assert_eq!(answer.addresses[&id], "10.0.0.18");
}

/// Machine number 1 of `aaaaaaaa`, on its way into tenant `bbbbbbbb`.
fn leaving(expect: Expect, label: &str) -> Moved {
    let mut one = machine(1, "aaaaaaaa", "10.0.0.18", 8, 20, caps(16, 90, 190, 900));
    one.into = Some(Into {
        id: "bbbbbbbb".into(),
        label: Some(label.into()),
        expect,
    });
    one
}

#[test]
fn a_machine_that_leaves_its_tenant_gets_the_targets_limits_and_not_its_old_ones() {
    let answer = Try::default().fit(vec![leaving(Expect::New, "Own")], false);
    assert_eq!(answer.refusals, BTreeMap::new());
    let [tenant] = &answer.tenants[..] else {
        panic!("{answer:?}");
    };
    assert_eq!(
        (&*tenant.id, tenant.label.as_deref()),
        ("bbbbbbbb", Some("Own"))
    );
    assert_eq!(
        (tenant.step, &tenant.caps),
        (Step::Create, &limits(caps(8, 32, 64, 300)))
    );

    // The default does not fit any more, so it gets what it needs, and the card can say so.
    let full = Try {
        entries: vec![tenant_there(
            "cccccccc",
            "10.0.0.32/29",
            caps(4, 16, 170, 300),
        )],
        ..Try::default()
    };
    let answer = full.fit(vec![leaving(Expect::New, "Own")], false);
    assert_eq!(answer.refusals, BTreeMap::new());
    let tenant = &answer.tenants[0];
    assert_eq!(tenant.caps, limits(caps(8, 32, 8, 300)));
    assert_eq!(
        changes(&tenant.before, &tenant.caps),
        ["memory 64.0 GiB to 8.0 GiB"]
    );
}

#[test]
fn a_tenant_on_the_target_is_used_only_if_it_was_named_and_says_who_is_in_it() {
    let there = Try {
        entries: vec![
            tenant_there("bbbbbbbb", "10.0.0.32/29", caps(4, 16, 32, 300)),
            machine_there(&machine(
                9,
                "bbbbbbbb",
                "10.0.0.34",
                8,
                20,
                caps(4, 16, 32, 300),
            )),
        ],
        ..Try::default()
    };
    let id = format!("svc_{:032x}", 1);
    let answer = there.fit(vec![leaving(Expect::New, "Own")], false);
    assert!(
        answer.refusals[&id][0].contains("already has a tenant"),
        "{answer:?}"
    );
    for expect in [Expect::Any, Expect::Home] {
        let answer = there.fit(vec![leaving(expect, "Own")], false);
        assert_eq!(answer.refusals, BTreeMap::new());
        assert_eq!(answer.tenants[0].there, ["vm9"]);
        assert_eq!(answer.tenants[0].step, Step::Keep);
    }
    let answer = Try::default().fit(vec![leaving(Expect::Home, "Own")], false);
    assert!(
        answer.refusals[&id][0].contains("no longer has tenant"),
        "{answer:?}"
    );
}

#[test]
fn what_does_not_move_yet_is_refused_by_name() {
    let mut one = machine(1, "aaaaaaaa", "10.0.0.18", 8, 20, caps(1, 4, 8, 20));
    one.record.secret_refs.insert("KEY".into(), "ref".into());
    let id = one.record.id.clone().unwrap();
    assert!(Try::default().fit(vec![one], false).refusals[&id][0].contains("secrets"));

    let mut cfg = node();
    cfg.kernel.workspace_microvm = None;
    let host = Host {
        cfg: &cfg,
        entries: &[],
        free_disk: 0,
        free_memory: 0,
        gone: &BTreeSet::new(),
    };
    // The machine's own reasons are told all the same.
    let mut one = machine(1, "aaaaaaaa", "10.0.0.18", 8, 20, caps(1, 4, 8, 20));
    one.record.secret_refs.insert("KEY".into(), "ref".into());
    let batch = Batch {
        machines: vec![one],
        lower_limits: false,
    };
    let refusals = fit(&host, &batch).refusals;
    assert!(refusals[""][0].contains("switched off"));
    assert!(refusals[&id][0].contains("secrets in Arca (KEY)"));
}
