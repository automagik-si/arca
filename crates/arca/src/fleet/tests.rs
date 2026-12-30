use super::*;
use heartbeat::{Gpu, GpuMode, Rejection, Vendor};
use iroh::{
    Endpoint, EndpointAddr, RelayMode,
    endpoint::{QuicTransportConfig, presets},
};
use iroh_tickets::endpoint::EndpointTicket;
use serde_json::{Value, json};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use view::{Liveness, Observed};

#[path = "../../../arca-link/tests/support/loopback.rs"]
mod loopback;

const CLUSTER: &str = "lab";

pub(super) fn heartbeat(key: &SecretKey) -> Heartbeat {
    Heartbeat {
        v: 1,
        cluster_id: CLUSTER.into(),
        node_id: key.public().to_string(),
        name: "node".into(),
        boot_id: "0000000000000001".into(),
        seq: 5,
        at_ms: 42,
        state: CapacityState::Admitting,
        os: Os {
            line: "arca-os-2".into(),
            version: "202612080000".into(),
            host_kernel: "6.18.65-arca1".into(),
            cpu_sig: "0000000000000001".into(),
        },
        vmm: Vmm {
            firecracker: Some("1.18.0".into()),
            ..Vmm::default()
        },
        caps: BTreeSet::from([Cap::Firecracker, Cap::Local, Cap::Fabric]),
        tags: BTreeMap::from([("zone".into(), "dc1".into()), ("sku".into(), "epyc".into())]),
        cpu: Cpu {
            logical: 10,
            free_milli: 7000,
            psi_some10: 18,
        },
        mem: Mem {
            total_mib: 1000,
            free_mib: 600,
            psi_some10: 40,
            psi_full10: 0,
        },
        engine: Engine {
            jail_free_mib: 1000,
            reflink: true,
            slots_free: 2,
            restore_p50_ms: 84,
            restores_per_sec: 12,
        },
        gpus: vec![Gpu {
            id: "gpu0".into(),
            vendor: Vendor::Nvidia,
            model: "RTX 5090".into(),
            mode: GpuMode::Oci,
            vram_mib: 64,
            vram_free_mib: 60,
            holders: 1,
        }],
        gpu_count: None,
        pools: vec![Pool {
            pool: "pool".into(),
            free_cpu_milli: 3000,
            free_mem_mib: 500,
            free_instances: 2,
            queue: 0,
        }],
        pool_count: None,
        classes_digest: class_digest(&[]),
    }
}

pub(super) fn class(index: u64, warm: Warm) -> Class {
    Class {
        key: format!("{index:016x}"),
        image: "sha256:012345678abc".into(),
        role: "cx".into(),
        runtime: Cap::Firecracker,
        cpu_milli: 1000,
        mib: 512,
        warm,
        running: 4,
    }
}

fn fixture() -> (SecretKey, Heartbeat, BTreeSet<EndpointId>) {
    let key = SecretKey::from_bytes(&[7; 32]);
    (key.clone(), heartbeat(&key), BTreeSet::from([key.public()]))
}

#[test]
fn heartbeat_schema_and_wire_budget() {
    let (key, mut hb, paired) = fixture();
    let gpus = (0..10).map(|index| Gpu {
        id: index.to_string(),
        vendor: Vendor::Amd,
        model: "GPU".into(),
        mode: GpuMode::Vfio,
        vram_mib: 8,
        vram_free_mib: 2,
        holders: index,
    });
    hb.gpus = gpus.collect();
    hb.bound_inventory();
    let bytes = hb.signed(&key).unwrap();
    assert!(bytes.len() < 2048, "heartbeat is {} bytes", bytes.len());
    assert_eq!(hb.gpu_count, Some(10));
    assert_eq!(hb.gpus.len(), 8);
    assert_eq!(hb.gpus[0].holders, 9);
    assert_eq!(hb.gpus[7].holders, 2);
    assert!(heartbeat::verify(&bytes, CLUSTER, &paired, key.public(), true, 4096).is_ok());
    let fields = serde_json::to_value(&hb).unwrap();
    assert_eq!(fields["engine"]["restoreP50Ms"], 84);
    assert_eq!(fields["mem"]["totalMib"], 1000);
    assert_eq!(fields["vmm"]["cloudHypervisor"], Value::Null);
    assert_eq!(
        fields["caps"],
        json!(["mvm.fc", "storage.local", "net.fabric"])
    );
    let mut unknown = fields;
    unknown["cpu"]["unknown"] = json!(1);
    assert!(serde_json::from_value::<Heartbeat>(unknown).is_err());
    hb.pools = (0..10)
        .map(|index| Pool {
            pool: format!("pool-capacity-{index}"),
            free_cpu_milli: 10_000,
            free_mem_mib: 1234,
            free_instances: 100,
            queue: index,
        })
        .collect();
    let wire = hb.fit(&key).unwrap();
    assert!(wire.len() < 2048);
    assert_eq!(hb.pool_count, Some(10));
    assert_eq!(hb.gpu_count, Some(10));
    assert_eq!(hb.pools[0].queue, 9);
    hb.name = "X".repeat(2048);
    assert_eq!(hb.signed(&key), Err(Rejection::Size));
}

fn alter_string(wire: &mut [u8], before: &str, after: &str) {
    assert_eq!(before.len(), after.len());
    let index = wire
        .windows(before.len())
        .position(|span| span == before.as_bytes())
        .unwrap();
    wire[index..index + before.len()].copy_from_slice(after.as_bytes());
}

#[test]
fn bad_signature_is_rejected() {
    let (key, hb, paired) = fixture();
    let mut wire = hb.signed(&key).unwrap();
    let signature = wire
        .windows(b"\"signature\":\"".len())
        .position(|part| part == b"\"signature\":\"")
        .unwrap()
        + b"\"signature\":\"".len();
    wire[signature] = if wire[signature] == b'0' { b'1' } else { b'0' };
    assert_eq!(
        heartbeat::verify(&wire, CLUSTER, &paired, key.public(), true, 4096),
        Err(Rejection::Signature),
    );
}

#[test]
fn signer_payload_transport_and_cluster_must_agree() {
    let (key, hb, mut paired) = fixture();
    let other = SecretKey::from_bytes(&[8; 32]).public();
    let wire = hb.signed(&key).unwrap();
    assert_eq!(
        heartbeat::verify(&wire, CLUSTER, &paired, other, false, 4096),
        Err(Rejection::Unpaired)
    );
    paired.insert(other);
    assert_eq!(
        heartbeat::verify(&wire, CLUSTER, &paired, other, true, 4096),
        Err(Rejection::Identity)
    );
    assert!(heartbeat::verify(&wire, CLUSTER, &paired, other, false, 4096).is_ok());
    paired.remove(&key.public());
    assert_eq!(
        heartbeat::verify(&wire, CLUSTER, &paired, other, false, 4096),
        Err(Rejection::Unpaired)
    );
    paired.insert(key.public());
    assert_eq!(
        heartbeat::verify(&wire, "other", &paired, key.public(), true, 4096),
        Err(Rejection::Cluster)
    );
    let mut forged = wire;
    alter_string(
        &mut forged,
        &format!("\"nodeId\":\"{}\"", key.public()),
        &format!("\"nodeId\":\"{other}\""),
    );
    assert_eq!(
        heartbeat::verify(&forged, CLUSTER, &paired, key.public(), true, 4096),
        Err(Rejection::Identity)
    );
}

#[test]
fn replayed_sequences_and_boots_do_not_refresh() {
    let (key, mut hb, paired) = fixture();
    let id = key.public();
    let mut directory = Directory::new(CLUSTER.into(), Thresholds::default());
    let now = Instant::now();
    assert!(
        directory
            .receive(&hb.signed(&key).unwrap(), &paired, id, true, 4096, now)
            .is_ok()
    );
    for seq in [5, 4] {
        hb.seq = seq;
        assert_eq!(
            directory.receive(
                &hb.signed(&key).unwrap(),
                &paired,
                id,
                true,
                4096,
                now + Duration::from_secs(10)
            ),
            Err(Rejection::Replay),
        );
    }
    assert_eq!(
        directory
            .observe(now + Duration::from_secs(7))
            .next()
            .unwrap()
            .liveness,
        Liveness::Suspect
    );
    for (age, expected) in [
        (Duration::from_secs(20), Liveness::Suspect),
        (Duration::from_millis(20_001), Liveness::Silent),
    ] {
        assert_eq!(
            directory.observe(now + age).next().unwrap().liveness,
            expected
        );
    }
    hb.boot_id = "0000000000000002".into();
    hb.seq = 1;
    assert!(
        directory
            .receive(&hb.signed(&key).unwrap(), &paired, id, true, 4096, now)
            .is_ok()
    );
    hb.boot_id = "0000000000000001".into();
    hb.seq = 99;
    assert_eq!(
        directory.receive(&hb.signed(&key).unwrap(), &paired, id, true, 4096, now),
        Err(Rejection::Replay)
    );
    directory.retain(&BTreeSet::new());
    assert_eq!(directory.observe(now).count(), 0);
    assert_eq!(
        directory.receive(&hb.signed(&key).unwrap(), &paired, id, true, 4096, now),
        Err(Rejection::Replay)
    );
}

#[test]
fn class_chunks_authenticate_and_commit_as_one_version() {
    let (key, mut hb, paired) = fixture();
    let id = key.public();
    let rows: Vec<_> = (0..90).map(|n| class(n, Warm::Ready)).collect();
    let classes = Classes {
        v: 1,
        node_id: hb.node_id.clone(),
        seq: 10,
        at_ms: 43,
        classes: rows.clone(),
        pools: Vec::new(),
        gpus: Vec::new(),
    };
    hb.classes_digest = class_digest(&rows);
    hb.pool_count = Some(8);
    let chunks = classes
        .signed_chunks(&key, CLUSTER, &hb.boot_id, 4000)
        .unwrap();
    assert!(chunks.len() > 1);
    assert!(chunks.iter().all(|chunk| chunk.len() <= 4000));
    let mut directory = Directory::new(CLUSTER.into(), Thresholds::default());
    let now = Instant::now();
    let receive = |directory: &mut Directory, wire: &[u8]| {
        directory.receive(wire, &paired, id, true, 4000, now)
    };
    assert!(receive(&mut directory, &hb.signed(&key).unwrap()).is_ok());
    let mut forged = chunks[0].clone();
    alter_string(&mut forged, "\"running\":4", "\"running\":3");
    assert_eq!(receive(&mut directory, &forged), Err(Rejection::Signature));
    for chunk in chunks[1..].iter().rev() {
        assert!(receive(&mut directory, chunk).is_ok());
        assert!(directory.observe(now).next().unwrap().classes.is_empty());
    }
    assert!(receive(&mut directory, &chunks[0]).is_ok());
    assert_eq!(directory.observe(now).next().unwrap().classes, rows);
    assert_eq!(receive(&mut directory, &chunks[0]), Err(Rejection::Replay));
}

#[test]
fn realistic_inventory_fits_heartbeat_and_places_on_eighth_pool() {
    let (key, mut hb, mut paired) = fixture();
    hb.gpus = (0..8)
        .map(|index| Gpu {
            id: format!("GPU-01234567-89ab-cdef-0123-456789abcd{index:02x}"),
            vendor: Vendor::Nvidia,
            model: "NVIDIA GeForce RTX 5090".into(),
            mode: GpuMode::Oci,
            vram_mib: 32_768,
            vram_free_mib: if index == 0 { 32_768 } else { 30_000 },
            holders: index,
        })
        .collect();
    hb.pools = (0..8)
        .map(|index| Pool {
            pool: format!("cx-tenant-{index:02}"),
            free_cpu_milli: 20_000,
            free_mem_mib: 48_000,
            free_instances: 10 + index,
            queue: 0,
        })
        .collect();
    hb.tags = (0..8)
        .map(|index| {
            (
                format!("placement-label-{index}"),
                format!("placement-value-{index}"),
            )
        })
        .collect();
    hb.caps.extend([
        Cap::CloudHypervisor,
        Cap::Nvidia,
        Cap::Amd,
        Cap::Qemu,
        Cap::Vfio,
        Cap::Rbd,
        Cap::Drbd,
        Cap::Incus,
    ]);
    assert_eq!(hb.caps.len(), 11);
    assert_eq!(hb.signed(&key), Err(Rejection::Size));
    let original_gpus = hb.gpus.clone();
    let original_pools = hb.pools.clone();
    let (wire, overflow) = Classes::prepare(&mut hb, Vec::new(), &key).unwrap();
    assert!(wire.len() < 2048);
    assert_eq!(hb.pool_count, Some(8));
    assert_eq!(hb.gpu_count, Some(8));

    let other = SecretKey::from_bytes(&[8; 32]);
    paired.insert(other.public());
    let mut contender = heartbeat(&other);
    contender.pools.push(Pool {
        free_instances: 2,
        ..original_pools[7].clone()
    });
    let request = place::Request {
        pool: original_pools[7].pool.clone(),
        instances: 3,
        gpu: Some(place::GpuRequest {
            vendor: Vendor::Nvidia,
            vram_mib: 32_768,
            first_party: true,
        }),
        ..place::Request::default()
    };
    let now = Instant::now();
    let mut directory = Directory::new(CLUSTER.into(), Thresholds::default());
    directory
        .receive(&wire, &paired, key.public(), true, 2048, now)
        .unwrap();
    directory
        .receive(
            &contender.signed(&other).unwrap(),
            &paired,
            other.public(),
            true,
            2048,
            now,
        )
        .unwrap();
    let local_view = |directory: &Directory| {
        let view: Vec<_> = directory
            .observe(now)
            .map(|observed| place::Node {
                observed,
                distance: place::Distance::Local,
            })
            .collect();
        place::explain(&request, &view)
    };
    assert_eq!(
        local_view(&directory).excluded[&hb.node_id],
        place::Filter::PoolUnknown
    );
    let chunks = overflow
        .signed_chunks(&key, CLUSTER, &hb.boot_id, 1024)
        .unwrap();
    assert!(chunks.len() > 1);
    for chunk in chunks.iter().rev() {
        directory
            .receive(chunk, &paired, key.public(), true, 1024, now)
            .unwrap();
    }
    let report = directory
        .observe(now)
        .find(|row| row.heartbeat.node_id == hb.node_id)
        .unwrap();
    assert_eq!(report.pools().count(), 8);
    assert_eq!(report.gpus().count(), 8);
    assert!(
        original_pools
            .iter()
            .all(|pool| report.pools().any(|row| row == pool))
    );
    assert!(
        original_gpus
            .iter()
            .all(|gpu| report.gpus().any(|row| row == gpu))
    );
    let ranked = place::rank(
        &request,
        &[
            place::Node {
                observed: report,
                distance: place::Distance::Local,
            },
            placement_node(&contender, &[], place::Distance::Local, Liveness::Fresh),
        ],
    );
    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0].node_id, hb.node_id);
    assert_eq!(ranked[0].score, 120);
}

#[test]
fn placement_golden_terms_scores_and_ties() {
    let (_, hb, _) = fixture();
    let mut heartbeats = [hb.clone(), hb.clone(), hb.clone(), hb];
    for (row, ch) in heartbeats.iter_mut().zip(["a", "b", "c", "d"]) {
        row.node_id = ch.repeat(64);
    }
    let classes = [class(1, Warm::Ready), class(1, Warm::Building)];
    let view = [
        placement_node(
            &heartbeats[3],
            &classes[..1],
            place::Distance::Fabric,
            Liveness::Fresh,
        ),
        placement_node(&heartbeats[1], &[], place::Distance::Local, Liveness::Fresh),
        placement_node(
            &heartbeats[2],
            &classes[1..],
            place::Distance::Relay,
            Liveness::Fresh,
        ),
        placement_node(&heartbeats[0], &[], place::Distance::Local, Liveness::Fresh),
    ];
    let request = place::Request {
        key: "request".into(),
        affinity_key: Some("session".into()),
        class: classes[0].key.clone(),
        pool: "pool".into(),
        soft_tags: heartbeats[0].tags.clone(),
        ..place::Request::default()
    };
    let ranked = place::rank(&request, &view);
    let golden: Vec<_> = ranked
        .iter()
        .map(|row| (&row.node_id[..1], row.score, row.terms))
        .collect();
    use place::Terms;
    assert_eq!(
        golden,
        [
            (
                "d",
                920,
                Terms {
                    w: 2,
                    a: 0,
                    h: 60,
                    p: 0,
                    d: 1,
                    t: 2
                }
            ),
            (
                "c",
                670,
                Terms {
                    w: 1,
                    a: 1,
                    h: 60,
                    p: 0,
                    d: 2,
                    t: 2
                }
            ),
            (
                "a",
                220,
                Terms {
                    w: 0,
                    a: 0,
                    h: 60,
                    p: 0,
                    d: 0,
                    t: 2
                }
            ),
            (
                "b",
                220,
                Terms {
                    w: 0,
                    a: 0,
                    h: 60,
                    p: 0,
                    d: 0,
                    t: 2
                }
            ),
        ]
    );
    let reversed = [view[3], view[2], view[1], view[0]];
    assert_eq!(
        serde_json::to_vec(&ranked).unwrap(),
        serde_json::to_vec(&place::rank(&request, &reversed)).unwrap()
    );
}

fn placement_node<'a>(
    hb: &'a Heartbeat,
    classes: &'a [Class],
    distance: place::Distance,
    liveness: Liveness,
) -> place::Node<'a> {
    place::Node {
        observed: Observed {
            heartbeat: hb,
            liveness,
            age: Duration::ZERO,
            classes,
            overflow: None,
        },
        distance,
    }
}

#[test]
fn placement_requires_all_hard_filters_and_oci_is_first_party_only() {
    use place::{Distance, Filter, GpuRequest, Request, Storage};
    let (_, good, _) = fixture();
    let mut request = Request {
        pool: "pool".into(),
        caps: BTreeSet::from([Cap::Firecracker]),
        required_tags: BTreeMap::from([("zone".into(), "dc1".into())]),
        cpu_milli: 1000,
        mib: 256,
        reserve_mib: 128,
        disk_mib: 50,
        gpu: Some(GpuRequest {
            vendor: Vendor::Nvidia,
            vram_mib: 50,
            first_party: false,
        }),
        single_writer: Some(Storage::Local),
        ..Request::default()
    };
    let classify = |request: &Request, hb: &Heartbeat, live| {
        place::explain(request, &[placement_node(hb, &[], Distance::Local, live)])
            .excluded
            .values()
            .next()
            .copied()
    };
    assert_eq!(
        classify(&request, &good, Liveness::Fresh),
        Some(Filter::Gpu)
    );
    request.gpu.as_mut().unwrap().first_party = true;
    assert_eq!(classify(&request, &good, Liveness::Fresh), None);
    assert_eq!(
        classify(&request, &good, Liveness::Suspect),
        Some(Filter::Unavailable)
    );
    type Degrade = fn(&mut Heartbeat);
    let cases: [(Filter, Degrade); 12] = [
        (Filter::Unavailable, |hb| hb.state = CapacityState::Draining),
        (Filter::Requirements, |hb| {
            hb.caps.remove(&Cap::Firecracker);
        }),
        (Filter::Requirements, |hb| hb.tags.clear()),
        (Filter::PoolRoom, |hb| hb.pools[0].free_cpu_milli = 999),
        (Filter::PoolRoom, |hb| hb.pools[0].free_mem_mib = 255),
        (Filter::PoolRoom, |hb| hb.pools[0].free_instances = 0),
        (Filter::HostRoom, |hb| hb.mem.free_mib = 380),
        (Filter::HostRoom, |hb| hb.engine.slots_free = 0),
        (Filter::HostRoom, |hb| hb.engine.jail_free_mib = 49),
        (Filter::Gpu, |hb| hb.gpus[0].vram_free_mib = 49),
        (Filter::Gpu, |hb| hb.gpus[0].vendor = Vendor::Amd),
        (Filter::Storage, |hb| {
            hb.caps.remove(&Cap::Local);
        }),
    ];
    for (reason, degrade) in cases {
        let mut hb = good.clone();
        degrade(&mut hb);
        assert_eq!(classify(&request, &hb, Liveness::Fresh), Some(reason));
    }
}

struct Temp(PathBuf);

impl Temp {
    fn new() -> Self {
        let mut random = [0; 16];
        getrandom::fill(&mut random).unwrap();
        let dir = std::env::temp_dir().join(format!("arca-fleet-{}", hex::encode(random)));
        fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct TestNode {
    wire: loopback::Wire,
    state: State,
    dir: Temp,
    id: EndpointId,
    name: String,
    fleet: Arc<Fleet>,
}

#[derive(Default)]
pub(super) struct GossipCounts {
    up: AtomicUsize,
    down: AtomicUsize,
    broadcasts: AtomicUsize,
    joins: AtomicUsize,
    neighbors: Mutex<BTreeSet<EndpointId>>,
}

impl GossipCounts {
    pub(super) fn up(&self, peer: EndpointId) {
        self.neighbors.lock().unwrap().insert(peer);
        self.up.fetch_add(1, Relaxed);
    }

    pub(super) fn down(&self, peer: EndpointId) {
        self.neighbors.lock().unwrap().remove(&peer);
        self.down.fetch_add(1, Relaxed);
    }

    pub(super) fn broadcast(&self) {
        self.broadcasts.fetch_add(1, Relaxed);
    }

    pub(super) fn join(&self) {
        self.joins.fetch_add(1, Relaxed);
    }

    fn totals(&self) -> [usize; 4] {
        [
            self.up.load(Relaxed),
            self.down.load(Relaxed),
            self.broadcasts.load(Relaxed),
            self.joins.load(Relaxed),
        ]
    }
}

/// The heartbeat a node with these GPU services sends.
pub(crate) fn heartbeat_of(gpu: Option<Arc<GpuServices>>) -> Heartbeat {
    let id = iroh::SecretKey::from_bytes(&[7; 32]).public();
    let config = Config {
        cluster_id: CLUSTER.into(),
        ..Config::default()
    };
    LocalSample::new(&config, "node".into(), id, "boot".into(), None, gpu).into_sample()(1, 1).0
}

impl TestNode {
    fn new(name: &str) -> Self {
        Self::with_thresholds(
            name,
            Thresholds {
                suspect: Duration::from_millis(2800),
                silent: Duration::from_millis(4300),
            },
        )
    }

    fn with_thresholds(name: &str, thresholds: Thresholds) -> Self {
        let dir = Temp::new();
        let state = State::new(&dir.0).unwrap();
        let id = state.secret().unwrap().public();
        Self {
            wire: loopback::Wire::new(),
            state,
            dir,
            id,
            name: name.into(),
            fleet: Self::test_fleet(thresholds),
        }
    }

    fn test_fleet(thresholds: Thresholds) -> Arc<Fleet> {
        Arc::new(Fleet::with_thresholds(
            Config {
                enabled: true,
                cluster_id: CLUSTER.into(),
                ..Config::default()
            },
            None,
            None,
            thresholds,
        ))
    }

    fn addr(&self) -> EndpointAddr {
        EndpointAddr::from_parts(self.id, [self.wire.address()])
    }

    fn pair(&self, others: &[&Self]) {
        let records: Vec<_> = others
            .iter()
            .map(|node| arca_link::Peer {
                id: node.id.to_string(),
                name: node.name.clone(),
                paired: 1,
                seen: 1,
                ticket: Some(EndpointTicket::new(node.addr()).to_string()),
            })
            .collect();
        let path = self.dir.0.join("peers.json");
        fs::write(&path, serde_json::to_vec(&records).unwrap()).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    async fn start(&self) -> (Link, Running) {
        let mut endpoint = Endpoint::builder(presets::Minimal)
            .clear_ip_transports()
            .relay_mode(RelayMode::Disabled)
            .add_custom_transport(self.wire.transport());
        if self.fleet.gossip_membership.is_some() {
            endpoint = endpoint.transport_config(
                QuicTransportConfig::builder()
                    .max_idle_timeout(Some(Duration::from_secs(2).try_into().unwrap()))
                    .keep_alive_interval(Duration::from_millis(500))
                    .build(),
            );
        }
        let network = Network::configured(endpoint);
        let config = arca_link::Config {
            name: Some(self.name.clone()),
            ..arca_link::Config::default()
        };
        self.fleet
            .start(self.state.clone(), config, network, &self.dir.0, Vec::new())
            .await
            .unwrap()
    }

    fn status(&self, other: &Self) -> Option<Liveness> {
        self.fleet
            .directory
            .lock()
            .unwrap()
            .liveness(other.id, clock())
    }

    fn has_classes(&self, other: &Self) -> bool {
        self.fleet
            .directory
            .lock()
            .unwrap()
            .observe(clock())
            .any(|row| row.heartbeat.node_id == other.id.to_string() && row.overflow.is_some())
    }
}

async fn eventually(timeout: Duration, predicate: impl Fn() -> bool) {
    tokio::time::timeout(timeout, async {
        while !predicate() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("fleet did not converge within the deadline");
}

fn ten_paired_nodes() -> Vec<TestNode> {
    let nodes: Vec<_> = (0..10)
        .map(|index| TestNode::new(&format!("node-{index}")))
        .collect();
    for node in &nodes {
        node.pair(
            &nodes
                .iter()
                .filter(|other| other.id != node.id)
                .collect::<Vec<_>>(),
        );
    }
    nodes
}

/// The clock is stopped: it moves on only when no machine has work left. All ten share one thread here, so on a busy
/// computer a heartbeat waits for its turn for longer than the short test limits, and that says nothing about a fleet.
#[tokio::test(start_paused = true)]
async fn ten_live_gossip_nodes_settle_without_join_or_broadcast_storms() {
    let nodes = ten_paired_nodes();
    let running = futures_util::future::join_all(nodes.iter().map(TestNode::start)).await;
    let converged = || {
        nodes.iter().all(|node| {
            node.fleet
                .directory
                .lock()
                .unwrap()
                .observe(clock())
                .filter(|row| row.liveness == Liveness::Fresh)
                .count()
                == nodes.len()
        })
    };
    eventually(Duration::from_secs(15), converged).await;
    eventually(Duration::from_secs(4), || {
        nodes
            .iter()
            .all(|node| nodes.iter().all(|peer| node.has_classes(peer)))
    })
    .await;
    // Let pending joins from the initial subscription and HyParView's first retry drain.
    tokio::time::sleep(Duration::from_secs(12)).await;
    let totals = || {
        nodes
            .iter()
            .map(|node| node.fleet.gossip_counts.totals())
            .fold([0; 4], |a, b| std::array::from_fn(|i| a[i] + b[i]))
    };
    let start = totals();
    assert!(converged());
    tokio::time::sleep(Duration::from_secs(10)).await;
    let end = totals();
    let [up, down, broadcasts, joins] = std::array::from_fn(|i| end[i] - start[i]);
    assert!(converged());
    assert!(
        up <= 4 && down <= 4 && joins == 0,
        "steady-state churn: {up} up, {down} down, {joins} joins"
    );
    assert!(
        (40..=70).contains(&broadcasts),
        "steady-state broadcasts: {broadcasts}"
    );
    futures_util::future::join_all(running.into_iter().map(|(link, task)| async move {
        drop(task);
        link.shutdown().await;
    }))
    .await;
}

#[tokio::test]
async fn a_restarted_peer_gets_classes_through_another_neighbor() {
    let thresholds = Thresholds::default();
    let (a, b, mut c) = (
        TestNode::with_thresholds("a", thresholds),
        TestNode::with_thresholds("b", thresholds),
        TestNode::with_thresholds("c", thresholds),
    );
    a.pair(&[&b, &c]);
    b.pair(&[&a, &c]);
    c.pair(&[&a, &b]);
    // A can observe C's new boot, but can never get a NeighborUp for C.
    a.wire.block_ports([c.wire.port()]);
    c.wire.block_ports([a.wire.port()]);
    let ((la, task_a), (lb, task_b), (lc, task_c)) = tokio::join!(a.start(), b.start(), c.start());
    eventually(Duration::from_secs(6), || {
        a.has_classes(&c) && c.has_classes(&a)
    })
    .await;
    // Drain any class refresh queued by the initial joins before restarting C.
    tokio::time::sleep(Duration::from_secs(4)).await;
    drop(task_c);
    lc.shutdown().await;
    assert!(matches!(
        a.status(&c),
        Some(Liveness::Fresh | Liveness::Suspect)
    ));
    c.fleet = TestNode::test_fleet(thresholds);
    let (lc, task_c) = c.start().await;
    eventually(Duration::from_secs(6), || c.has_classes(&a)).await;
    drop((task_a, task_b, task_c));
    tokio::join!(la.shutdown(), lb.shutdown(), lc.shutdown());
}

/// The clock is stopped, as in the test above that counts joins and broadcasts.
#[tokio::test(start_paused = true)]
async fn ten_live_gossip_nodes_heal_a_four_six_partition_after_teardown() {
    let mut nodes = ten_paired_nodes();
    let mut membership = iroh_gossip::MembershipConfig::default();
    membership.neighbor_request_timeout = Duration::from_millis(300);
    membership.shuffle_interval = Duration::from_secs(2);
    for node in &mut nodes {
        Arc::get_mut(&mut node.fleet).unwrap().gossip_membership = Some(membership.clone());
    }
    let running = futures_util::future::join_all(nodes.iter().map(TestNode::start)).await;
    let (left, right) = nodes.split_at(4);
    let sides = [(left, right), (right, left)];
    let cross_pairs = || {
        sides.into_iter().flat_map(|(local, remote)| {
            local
                .iter()
                .flat_map(move |node| remote.iter().map(move |peer| (node, peer)))
        })
    };
    let across = |status| cross_pairs().all(|(node, peer)| node.status(peer) == Some(status));
    eventually(Duration::from_secs(10), || across(Liveness::Fresh)).await;
    let is_neighbor = |node: &TestNode, peer: &TestNode| {
        node.fleet
            .gossip_counts
            .neighbors
            .lock()
            .unwrap()
            .contains(&peer.id)
    };
    assert!(cross_pairs().any(|(node, peer)| is_neighbor(node, peer)));

    let cut_at = tokio::time::Instant::now();
    for (local, remote) in sides {
        for node in local {
            node.wire
                .block_ports(remote.iter().map(|peer| peer.wire.port()));
        }
    }
    eventually(Duration::from_secs(10), || {
        across(Liveness::Silent) && cross_pairs().all(|(node, peer)| !is_neighbor(node, peer))
    })
    .await;
    let joins_before: Vec<_> = nodes
        .iter()
        .map(|node| node.fleet.gossip_counts.joins.load(Relaxed))
        .collect();
    // Let HyParView exhaust its dead passive peers and the publisher reach its retry cap.
    tokio::time::sleep_until(cut_at + Duration::from_secs(24)).await;
    assert!(across(Liveness::Silent));
    assert!(cross_pairs().all(|(node, peer)| !is_neighbor(node, peer)));
    for (local, _) in sides {
        for node in local {
            assert!(local.iter().any(|peer| is_neighbor(node, peer)));
            assert!(
                local
                    .iter()
                    .all(|peer| node.status(peer) == Some(Liveness::Fresh))
            );
        }
    }
    let retried_during_cut = nodes
        .iter()
        .zip(joins_before)
        .all(|(node, before)| node.fleet.gossip_counts.joins.load(Relaxed) > before);

    for node in &nodes {
        node.wire.block_ports([]);
    }
    let fresh_pairs = || {
        cross_pairs()
            .filter(|(node, peer)| node.status(peer) == Some(Liveness::Fresh))
            .count()
    };
    let healed = tokio::time::timeout(Duration::from_secs(10), async {
        while fresh_pairs() < 48 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    assert!(
        healed.is_ok(),
        "recovered {}/48 cross pairs in 10 s",
        fresh_pairs()
    );
    assert!(
        retried_during_cut,
        "each side must retry while its local overlay is still up"
    );
    futures_util::future::join_all(running.into_iter().map(|(link, task)| async move {
        drop(task);
        link.shutdown().await;
    }))
    .await;
}

#[tokio::test]
async fn three_live_gossip_nodes_converge_partition_and_heal_without_writes() {
    let (a, b, c) = (TestNode::new("a"), TestNode::new("b"), TestNode::new("c"));
    a.pair(&[&b, &c]);
    b.pair(&[&a, &c]);
    c.pair(&[&a, &b]);
    let (la, task_a) = a.start().await;
    let (lb, task_b) = b.start().await;
    eventually(Duration::from_secs(6), || {
        a.status(&b) == Some(Liveness::Fresh)
            && b.status(&a) == Some(Liveness::Fresh)
            && a.has_classes(&b)
            && b.has_classes(&a)
    })
    .await;
    let (lc, task_c) = c.start().await;
    let all = [&a, &b, &c];
    eventually(Duration::from_secs(6), || {
        all.iter().all(|node| {
            all.iter()
                .all(|peer| node.status(peer) == Some(Liveness::Fresh) && node.has_classes(peer))
        })
    })
    .await;
    for node in all {
        fs::write(
            node.dir.0.join("desired.json"),
            br#"{"services":{"existing":"running"}}"#,
        )
        .unwrap();
    }
    let authority = || {
        all.map(|node| {
            fs::read_dir(&node.dir.0)
                .unwrap()
                .filter_map(|entry| {
                    let entry = entry.unwrap();
                    let name = entry.file_name().into_string().unwrap();
                    if !entry.file_type().unwrap().is_file()
                        || matches!(name.as_str(), "paths.json" | "status.json")
                        || name.starts_with('.')
                    {
                        return None;
                    }
                    let contents = if name == "peers.json" {
                        // Link records the last handshake even when no authority changes.
                        let mut peers = node.state.peers().unwrap();
                        for peer in &mut peers {
                            peer.seen = 0;
                        }
                        serde_json::to_vec(&peers).unwrap()
                    } else {
                        fs::read(entry.path()).unwrap()
                    };
                    Some((name, contents))
                })
                .collect::<BTreeMap<_, _>>()
        })
    };
    let before = authority();
    let across = |liveness| {
        [&a, &b]
            .into_iter()
            .all(|node| node.status(&c) == Some(liveness) && c.status(node) == Some(liveness))
    };
    c.wire.set_cut(true);
    eventually(Duration::from_secs(5), || across(Liveness::Suspect)).await;
    eventually(Duration::from_secs(5), || across(Liveness::Silent)).await;
    assert_eq!(a.status(&b), Some(Liveness::Fresh));
    assert_eq!(authority(), before);
    c.wire.set_cut(false);
    eventually(Duration::from_secs(10), || across(Liveness::Fresh)).await;
    drop((task_a, task_b, task_c));
    tokio::join!(la.shutdown(), lb.shutdown(), lc.shutdown());
}

#[tokio::test]
async fn gossip_admission_refuses_unknown_endpoints_in_both_directions() {
    let target = TestNode::new("target");
    let wire = loopback::Wire::new();
    let outside = Endpoint::builder(presets::Minimal)
        .clear_ip_transports()
        .relay_mode(RelayMode::Disabled)
        .add_custom_transport(wire.transport())
        .alpns(vec![ALPN.to_vec()])
        .bind()
        .await
        .unwrap();
    let (link, task) = target.start().await;
    let address = EndpointAddr::from_parts(outside.id(), [wire.address()]);
    let dial = tokio::time::timeout(
        Duration::from_secs(2),
        link.endpoint().connect(address, ALPN),
    )
    .await
    .expect("outbound hooks must reject before dialing");
    assert!(
        matches!(
            dial,
            Err(iroh::endpoint::ConnectError::Connect {
                source: iroh::endpoint::ConnectWithOptsError::LocallyRejected { .. },
                ..
            })
        ),
        "{dial:?}"
    );
    let deadline = Duration::from_secs(3);
    let result = tokio::time::timeout(deadline, outside.connect(target.addr(), ALPN))
        .await
        .unwrap();
    if let Ok(connection) = result {
        let closed = tokio::time::timeout(deadline, connection.closed())
            .await
            .expect("unpaired connection must close");
        assert!(closed.to_string().contains("not paired"));
    }
    let outside_gossip = Gossip::builder().spawn(outside.clone());
    let lookup = MemoryLookup::new();
    lookup.set_endpoint_info(target.addr());
    outside.address_lookup().unwrap().add(lookup);
    let mut topic = outside_gossip
        .subscribe(topic(CLUSTER), vec![target.id])
        .await
        .unwrap();
    let mut hb = heartbeat(outside.secret_key());
    hb.name = "outside".into();
    topic
        .broadcast(hb.signed(outside.secret_key()).unwrap().into())
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), topic.joined())
            .await
            .is_err()
    );
    assert!(
        target
            .fleet
            .directory
            .lock()
            .unwrap()
            .observe(clock())
            .all(|row| row.heartbeat.node_id != hb.node_id)
    );
    drop(task);
    link.shutdown().await;
    outside.close().await;
}
