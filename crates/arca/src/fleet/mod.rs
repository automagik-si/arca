//! The fleet plane publishes host observations and has no authority over admission or workloads.

pub mod heartbeat;
pub mod place;
pub mod sse;
pub mod view;

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use arca_link::{ConnectionHandler, Handler, Link, Network, State};
use arca_metrics::{CpuTotals, read_cpu, read_memory, read_psi};
use futures_util::StreamExt as _;
use iroh::{EndpointId, SecretKey, address_lookup::memory::MemoryLookup};
use iroh_gossip::{ALPN, Event, Gossip, GossipReceiver, GossipSender, TopicId};
use serde::Deserialize;
use tokio::{
    sync::watch,
    task::JoinHandle,
    time::{MissedTickBehavior, interval},
};

use crate::handlers::now_ms;
use heartbeat::{
    Cap, CapacityState, Class, Classes, Cpu, Engine, Heartbeat, Mem, Os, Pool, Vmm, Warm,
};
use sse::Hub;
use view::{Directory, Thresholds, class_digest};

const HEARTBEAT_PERIOD: Duration = Duration::from_secs(2);
const CLASSES_PERIOD: Duration = Duration::from_secs(30);
const BOOT_FILE: &str = "fleet-boot";

#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub cluster_id: String,
    pub tags: BTreeMap<String, String>,
    pub jail_path: Option<PathBuf>,
}

impl Config {
    pub(crate) fn check(&self) -> Result<(), &'static str> {
        if self.enabled
            && (self.cluster_id.is_empty()
                || self.cluster_id.len() > 64
                || !self
                    .cluster_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')))
        {
            return Err("fleet.clusterId must name a cluster when fleet is enabled");
        }
        if self.tags.len() > 8
            || self.tags.iter().any(|(k, v)| {
                k.is_empty()
                    || k.len() > 24
                    || v.len() > 32
                    || !k
                        .bytes()
                        .chain(v.bytes())
                        .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
            })
        {
            return Err("fleet.tags must contain at most eight short labels");
        }
        if self
            .jail_path
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            return Err("fleet.jailPath must be an absolute path");
        }
        Ok(())
    }
}

type Sample = Box<dyn FnMut(u64, u64) -> (Heartbeat, Vec<Class>) + Send>;

pub(crate) struct Fleet {
    config: Config,
    directory: Mutex<Directory>,
    hub: Hub,
    cx: Option<Arc<arca_cx::Manager>>,
}

pub(crate) struct Running {
    task: JoinHandle<()>,
    _gossip: Gossip,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Fleet {
    pub(crate) fn new(config: Config, cx: Option<Arc<arca_cx::Manager>>) -> Self {
        Self::with_thresholds(config, cx, Thresholds::default())
    }

    fn with_thresholds(
        config: Config,
        cx: Option<Arc<arca_cx::Manager>>,
        thresholds: Thresholds,
    ) -> Self {
        Self {
            directory: Mutex::new(Directory::new(config.cluster_id.clone(), thresholds)),
            config,
            cx,
            hub: Hub::default(),
        }
    }

    pub(crate) fn hub(&self) -> Hub {
        self.hub.clone()
    }

    pub(crate) async fn start(
        self: &Arc<Self>,
        state: State,
        config: arca_link::Config,
        network: Network,
        state_dir: &Path,
    ) -> arca_link::Result<(Link, Running)> {
        let (ready, gossip) = watch::channel(None::<Gossip>);
        let handler: ConnectionHandler = Arc::new({
            move |connection| {
                let mut gossip = gossip.clone();
                Box::pin(async move {
                    let actor = gossip
                        .wait_for(Option::is_some)
                        .await
                        .map_err(|_| arca_link::Error::Runtime("fleet gossip stopped"))?
                        .as_ref()
                        .expect("ready gossip")
                        .clone();
                    actor
                        .handle_connection(connection)
                        .await
                        .map_err(|_| arca_link::Error::Runtime("fleet gossip stopped"))
                })
            }
        });
        let link = Link::start_with_protocols(
            state.clone(),
            config.clone(),
            network,
            [(ALPN, Handler::Connection(handler))],
        )
        .await?;
        let boot = next_boot(state_dir)
            .map_err(|_| arca_link::Error::Runtime("could not record fleet boot generation"))?;
        let key = link.endpoint().secret_key().clone();
        let publisher = LocalSample::new(
            &self.config,
            config
                .name
                .clone()
                .unwrap_or_else(|| key.public().fmt_short().to_string()),
            key.public(),
            boot,
            self.cx.clone(),
        );
        let gossip = Gossip::builder().spawn(link.endpoint().clone());
        ready.send_replace(Some(gossip.clone()));
        let running = self
            .start_topic(
                link.endpoint(),
                &gossip,
                state,
                config,
                publisher.boot.clone(),
                Box::new(publisher.into_sample()),
            )
            .await?;
        Ok((link, running))
    }

    async fn start_topic(
        self: &Arc<Self>,
        endpoint: &iroh::Endpoint,
        gossip: &Gossip,
        state: State,
        config: arca_link::Config,
        boot: String,
        sample: Sample,
    ) -> arca_link::Result<Running> {
        let lookup = MemoryLookup::new();
        endpoint
            .address_lookup()
            .map_err(|_| arca_link::Error::Runtime("link is closed"))?
            .add(lookup.clone());
        let peers = Peers {
            state,
            config,
            lookup,
        };
        let seeds = peers.read().into_iter().collect();
        let topic = gossip
            .subscribe(topic(&self.config.cluster_id), seeds)
            .await
            .map_err(|_| arca_link::Error::Runtime("could not subscribe to fleet gossip"))?;
        let (sender, receiver) = topic.split();
        let mut runner = Publisher {
            fleet: Arc::clone(self),
            key: endpoint.secret_key().clone(),
            boot,
            seq: 0,
            peers,
            sender,
            receiver,
            sample,
            last_class: None,
            paired: BTreeSet::new(),
        };
        let task = tokio::spawn(async move {
            runner.run().await;
        });
        Ok(Running {
            task,
            _gossip: gossip.clone(),
        })
    }

    fn update(&self, directory: &Directory, now: Instant, at_ms: u64) {
        self.hub.update(directory.observe(now), now, at_ms);
    }
}

fn topic(cluster: &str) -> TopicId {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"arca-fleet-v1");
    hasher.update(cluster.as_bytes());
    TopicId::from_bytes(*hasher.finalize().as_bytes())
}

struct Peers {
    state: State,
    config: arca_link::Config,
    lookup: MemoryLookup,
}

impl Peers {
    fn read(&self) -> BTreeSet<EndpointId> {
        self.state
            .peers()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|peer| {
                let id: EndpointId = peer.id.parse().ok()?;
                let mut addr = peer.addr().unwrap_or_else(|_| iroh::EndpointAddr::new(id));
                for ip in self.config.peers.get(&peer.name).into_iter().flatten() {
                    addr = addr.with_ip_addr(*ip);
                }
                self.lookup.set_endpoint_info(addr);
                Some(id)
            })
            .collect()
    }
}

struct Publisher {
    fleet: Arc<Fleet>,
    key: SecretKey,
    boot: String,
    seq: u64,
    peers: Peers,
    sender: GossipSender,
    receiver: GossipReceiver,
    sample: Sample,
    last_class: Option<(String, Instant)>,
    paired: BTreeSet<EndpointId>,
}

impl Publisher {
    async fn run(&mut self) {
        let mut tick = interval(HEARTBEAT_PERIOD);
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut expiry = interval(Duration::from_secs(1));
        expiry.set_missed_tick_behavior(MissedTickBehavior::Skip);
        loop {
            let result = tokio::select! {
                _ = tick.tick() => self.tick().await,
                _ = expiry.tick() => {
                    let now = Instant::now();
                    self.fleet.update(&self.fleet.directory.lock().expect("fleet directory"), now, now_ms());
                    Ok(())
                },
                event = self.receiver.next() => match event {
                    Some(Ok(Event::Received(message))) => {
                        // The delivering neighbor can differ from the author on a relayed broadcast.
                        self.receive(&message.content, message.delivered_from, message.scope.is_direct());
                        Ok(())
                    }
                    Some(Ok(Event::NeighborUp(_) | Event::Lagged)) => self.publish(true).await,
                    Some(Ok(_)) => Ok(()),
                    Some(Err(_)) | None => break,
                },
            };
            if result.is_err() {
                break;
            }
        }
    }

    async fn tick(&mut self) -> Result<(), iroh_gossip::Error> {
        let members = self.peers.read();
        for id in self.paired.difference(&members) {
            self.peers.lookup.remove_endpoint_info(*id);
        }
        self.paired = members;
        let own = self.key.public();
        self.paired.insert(own);
        self.fleet
            .directory
            .lock()
            .expect("fleet directory")
            .retain(&self.paired);
        let neighbors: BTreeSet<_> = self.receiver.neighbors().collect();
        let missing: Vec<_> = self
            .paired
            .difference(&neighbors)
            .copied()
            .filter(|id| *id != own)
            .collect();
        if !missing.is_empty() {
            self.sender.join_peers(missing).await?;
        }
        self.publish(false).await
    }

    fn receive(&self, wire: &[u8], delivered: EndpointId, direct: bool) {
        // Read current membership on delivery so a removal takes effect between refresh ticks.
        let mut paired: BTreeSet<_> = self
            .peers
            .state
            .peers()
            .unwrap_or_default()
            .into_iter()
            .filter_map(|peer| peer.id.parse().ok())
            .collect();
        paired.insert(self.key.public());
        let now = Instant::now();
        let mut directory = self.fleet.directory.lock().expect("fleet directory");
        directory.retain(&paired);
        if directory
            .receive(
                wire,
                &paired,
                delivered,
                direct,
                self.sender.max_content_size(),
                now,
            )
            .is_ok()
        {
            self.fleet.update(&directory, now, now_ms());
        }
    }

    async fn publish(&mut self, force_classes: bool) -> Result<(), iroh_gossip::Error> {
        self.seq += 1;
        let at = now_ms();
        let (mut hb, rows) = (self.sample)(self.seq, at);
        let Ok(wire) = hb.fit(&self.key) else {
            return Ok(());
        };
        self.receive(&wire, self.key.public(), true);
        self.sender.broadcast(wire.into()).await?;
        let now = Instant::now();
        if force_classes
            || self.last_class.as_ref().is_none_or(|(digest, sent)| {
                *digest != hb.classes_digest || now.duration_since(*sent) >= CLASSES_PERIOD
            })
        {
            let classes = Classes {
                v: 1,
                node_id: hb.node_id,
                seq: self.seq,
                at_ms: at,
                classes: rows,
            };
            if let Ok(chunks) = classes.signed_chunks(
                &self.key,
                &self.fleet.config.cluster_id,
                &self.boot,
                self.sender.max_content_size(),
            ) {
                for wire in chunks {
                    self.receive(&wire, self.key.public(), true);
                    self.sender.broadcast(wire.into()).await?;
                }
                self.last_class = Some((hb.classes_digest, now));
            }
        }
        Ok(())
    }
}

fn next_boot(dir: &Path) -> io::Result<String> {
    let previous = match fs::read_to_string(dir.join(BOOT_FILE)) {
        Ok(text) => u64::from_str_radix(&text, 16).map_err(io::Error::other)?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
        Err(error) => return Err(error),
    };
    let boot = format!(
        "{:016x}",
        now_ms().max(
            previous
                .checked_add(1)
                .ok_or_else(|| io::Error::other("fleet boot generation exhausted"))?
        )
    );
    crate::local_onboard::atomic_private(dir, BOOT_FILE, boot.as_bytes())?;
    Ok(boot)
}

struct LocalSample {
    template: Heartbeat,
    boot: String,
    jail_path: Option<PathBuf>,
    cx: Option<Arc<arca_cx::Manager>>,
    cpu: Option<CpuTotals>,
}

impl LocalSample {
    fn new(
        config: &Config,
        name: String,
        id: EndpointId,
        boot: String,
        cx: Option<Arc<arca_cx::Manager>>,
    ) -> Self {
        let read = |file: &str| {
            fs::read_to_string(file)
                .unwrap_or_default()
                .trim()
                .chars()
                .take(60)
                .collect::<String>()
        };
        let release = fs::read_to_string("/etc/os-release").unwrap_or_default();
        let release_field = |key: &str| {
            release
                .lines()
                .filter_map(|line| line.split_once('='))
                .find(|(name, _)| *name == key)
                .map_or_else(String::new, |(_, value)| {
                    value.trim_matches('"').chars().take(60).collect()
                })
        };
        let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let signature = cpuinfo
            .lines()
            .take_while(|line| !line.is_empty())
            .filter_map(|line| line.split_once(':'))
            .filter(|(key, _)| {
                matches!(
                    key.trim(),
                    "vendor_id"
                        | "cpu family"
                        | "model"
                        | "stepping"
                        | "microcode"
                        | "flags"
                        | "Features"
                        | "CPU implementer"
                        | "CPU architecture"
                        | "CPU variant"
                        | "CPU part"
                        | "CPU revision"
                )
            })
            .map(|(key, value)| format!("{}:{}", key.trim(), value.trim()))
            .collect::<Vec<_>>()
            .join(
                "
",
            );
        let os = Os {
            line: release_field("ID"),
            version: release_field("VERSION_ID"),
            host_kernel: read("/proc/sys/kernel/osrelease"),
            cpu_sig: heartbeat::digest(signature.as_bytes()),
        };
        let template = Heartbeat {
            v: 1,
            cluster_id: config.cluster_id.clone(),
            node_id: id.to_string(),
            name,
            boot_id: boot.clone(),
            seq: 0,
            at_ms: 0,
            state: CapacityState::Admitting,
            os,
            vmm: Vmm::default(),
            caps: cx.iter().map(|_| Cap::Firecracker).collect(),
            tags: config.tags.clone(),
            cpu: Cpu::default(),
            mem: Mem::default(),
            engine: Engine::default(),
            gpus: Vec::new(),
            gpu_count: None,
            pools: Vec::new(),
            pool_count: None,
            classes_digest: class_digest(&[]),
        };
        Self {
            template,
            boot,
            jail_path: config.jail_path.clone(),
            cx,
            cpu: read_cpu(Path::new("/proc")).totals,
        }
    }

    fn into_sample(mut self) -> impl FnMut(u64, u64) -> (Heartbeat, Vec<Class>) + Send {
        move |seq, at_ms| {
            let mut hb = self.template.clone();
            hb.seq = seq;
            hb.at_ms = at_ms;
            let proc = Path::new("/proc");
            let cpu = read_cpu(proc);
            let memory = read_memory(proc);
            let psi = read_psi(proc);
            let logical = u32::try_from(cpu.cores).unwrap_or(u32::MAX);
            let free_milli = cpu
                .totals
                .zip(self.cpu)
                .and_then(|(new, old)| {
                    let total = new.total.checked_sub(old.total)?;
                    let busy = new.busy.checked_sub(old.busy)?;
                    (u128::from(total.saturating_sub(busy)) * u128::from(logical) * 1000)
                        .checked_div(u128::from(total))
                        .map(|free| free as u64)
                })
                .unwrap_or(0);
            self.cpu = cpu.totals;
            let psi10 =
                |value: Option<f64>| value.map_or(0, |value| (value * 100.0).round() as u16);
            hb.cpu = Cpu {
                logical,
                free_milli,
                psi_some10: psi10(psi.cpu_some_avg10),
            };
            let total_mib = memory.total_bytes.unwrap_or(0) >> 20;
            hb.mem = Mem {
                total_mib,
                free_mib: (memory.available_bytes.unwrap_or(0) >> 20).min(total_mib),
                psi_some10: psi10(psi.memory_some_avg10),
                psi_full10: psi10(psi.memory_full_avg10),
            };
            let mut classes = BTreeMap::new();
            if let Some(manager) = &self.cx {
                for pool in manager.fleet_pools() {
                    let free_slots =
                        u64::from(pool.status.live_slots).saturating_sub(pool.status.slots as u64);
                    hb.engine.slots_free += free_slots;
                    hb.pools.push(Pool {
                        pool: pool.status.pool,
                        free_cpu_milli: (u64::from(pool.status.budget.max_cpu) * 1000)
                            .saturating_sub(pool.status.cpu_milli),
                        free_mem_mib: pool
                            .status
                            .budget
                            .max_memory_mib
                            .saturating_sub(pool.status.memory_mib),
                        free_instances: u64::from(pool.status.budget.max_instances)
                            .saturating_sub(pool.status.instances as u64)
                            .min(free_slots),
                        queue: 0,
                    });
                    for row in pool.classes {
                        let key = row.key.to_string()[..16].to_string();
                        classes
                            .entry(key.clone())
                            .and_modify(|class: &mut Class| class.running += row.running)
                            .or_insert_with(|| Class {
                                key,
                                image: format!("sha256:{}", row.image),
                                role: "cx".to_owned(),
                                runtime: Cap::Firecracker,
                                cpu_milli: u64::from(row.cpus) * 1000,
                                mib: u64::from(row.ram_mib),
                                warm: Warm::Ready,
                                running: row.running,
                            });
                    }
                }
                hb.engine.jail_free_mib = self
                    .jail_path
                    .as_ref()
                    .and_then(|path| rustix::fs::statvfs(path).ok())
                    .map_or(0, |stat| stat.f_bavail.saturating_mul(stat.f_frsize) >> 20);
            }
            let classes: Vec<_> = classes.into_values().take(heartbeat::MAX_CLASSES).collect();
            hb.classes_digest = class_digest(&classes);
            (hb, classes)
        }
    }
}

#[cfg(test)]
mod tests;
