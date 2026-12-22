//! The Firecracker launcher: a job machine restored from its class's memory snapshot, not booted.
//!
//! At the pool's start the launcher ends every jail the pool left, but for the ones it is told to keep
//! ([`Engine::with_kept`]), which go on running as jobs in their slots, and puts the pool's network rules in place,
//! then answers at once; each class whose snapshot is missing has it made in the background, retried after a failure: a
//! microVM of the class's size boots once from a copy of the root file, the guest agent says Docker is up, the microVM
//! is paused and fully snapshotted, then ended without ever resuming. Until then the class takes no machine. Per job:
//!
//! - `create`: the root helper makes a jail with a copy-on-write copy of the class's frozen root file, the snapshot's
//!   files and the job's tap, and starts Firecracker in it under the jailer; the launcher loads the snapshot with the
//!   job's tap and the clock moved to now, and resumes it.
//! - `ready`: once the agent answers, the launcher makes the machine unique (a seed from the host's random source, the
//!   clock, hostname, machine-id, address, gateway and DNS servers) before it says yes.
//! - `start_runner`: the agent writes the runner's configuration and `arca-job` and starts it.
//! - `runner_exited`, `collect_logs`: the agent's answers. A microVM whose Firecracker process is gone counts as a
//!   runner that exited [`MACHINE_ENDED`].
//! - `destroy`: the helper kills the jail and deletes it with its tap and the job's disk.
//!
//! Everything that needs root goes through [`helper::Helper`]; `docs/RUNNERS.md` lists its commands.

pub mod admission;
pub mod api;
pub mod class;
pub mod drain;
pub mod fake;
pub mod helper;
pub mod image;
pub mod journal;
pub mod pool;
pub mod reconcile;
pub mod workload;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, mpsc};
use std::time::{Duration, Instant};

use arca_fc_agent::{Identity, Request, Start};
use serde_json::{Value, json};

use class::ClassState;
use helper::{
    API_SOCKET, Command, FIRECRACKER_LOG, GUEST_MAC, Helper, KERNEL, ROOT_DISK, Subnet,
    VSOCK_SOCKET, tap_name,
};

/// Why a launcher call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LaunchError(pub String);

impl std::fmt::Display for LaunchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for LaunchError {}

/// Host settings for a Firecracker pool.
pub struct PoolSettings<'a> {
    pub uid_range: u32,
    pub kernel: &'a str,
    pub rootfs: &'a str,
    pub subnet: &'a str,
    pub dns: &'a [String],
}

/// The exit code of a runner whose microVM's Firecracker process ended under it (a crash, or the guest powered off).
pub const MACHINE_ENDED: i64 = -1;
/// How long a class's first boot may take until the agent says Docker is up.
pub const BOOT_WAIT: Duration = Duration::from_secs(300);
/// How long a class's full snapshot may take to write: the class's whole memory goes to disk.
pub const SNAPSHOT_WAIT: Duration = Duration::from_secs(900);
/// How long `ready` waits for the agent of a restored machine before it answers "not yet".
pub const READY_WAIT: Duration = Duration::from_secs(2);
/// The kernel's command line at the class's boot: the root file system on the one virtio disk, systemd as init.
/// No serial console and no serial port (`8250.nr_uarts=0`): a job could otherwise write to the host without end, and
/// Firecracker's guide advises against the serial device in production. Its output would go nowhere anyway.
pub const BOOT_ARGS: &str = "8250.nr_uarts=0 reboot=k panic=1 pci=off nomodule i8042.noaux i8042.nomux \
                             i8042.dumbkbd root=/dev/vda rw quiet";
/// The vsock device's guest context id: every restore keeps the snapshot's; each machine's socket is its own jail's.
pub const GUEST_CID: u32 = 3;

/// How long the launcher waits on a class's first boot, and how it retries a class whose snapshot failed.
#[derive(Debug, Clone, Copy)]
pub struct Waits {
    /// From a class's boot until the agent says Docker is up.
    pub boot: Duration,
    /// The first pause after a failed snapshot; it doubles up to `retry_max`.
    pub retry_first: Duration,
    pub retry_max: Duration,
}

impl Default for Waits {
    fn default() -> Self {
        Self {
            boot: BOOT_WAIT,
            retry_first: Duration::from_secs(60),
            retry_max: Duration::from_secs(15 * 60),
        }
    }
}

/// 16 hex digits of the launcher's own settings for a class's boot: what a class's snapshot remembers besides its
/// files and the host, so a change to any of them makes a new snapshot. Arca's release is not one of them: the agent a
/// snapshot holds came from the root file, whose whole content is in the key, so an update alone keeps the snapshot.
pub fn boot_digest(cpu: u32, mib: u64) -> String {
    use sha2::Digest as _;
    let settings = json!({
        "bootArgs": BOOT_ARGS,
        "mac": GUEST_MAC,
        "cid": GUEST_CID,
        "machine": machine_config(cpu, mib),
        "role": "runner",
        "protocol": arca_fc_agent::RUNNER_PROTOCOL,
    });
    hex(&sha2::Sha256::digest(settings.to_string().as_bytes())[..8])
}

fn machine_config(cpu: u32, mib: u64) -> Value {
    json!({ "vcpu_count": cpu, "mem_size_mib": mib, "smt": false })
}

#[derive(Debug, Clone)]
struct Job {
    slot: u32,
    root: PathBuf,
    identified: bool,
    /// False for a jail whose microVM was never made and whose end failed: it only holds its slot until a destroy
    /// ends it, and nothing dials it.
    made: bool,
}

/// A class size's snapshot: its key, and whether the store has it yet.
#[derive(Debug, Clone)]
struct Class {
    key: String,
    state: ClassState,
}

/// What the launcher and its snapshot maker share.
struct Shared {
    helper: Box<dyn Helper>,
    pool: String,
    /// The pool's reserved jail UID range number.
    users: u32,
    kernel: String,
    rootfs: String,
    subnet: Subnet,
    dns: Vec<String>,
    waits: Waits,
    /// Each class size's snapshot, `(vCPUs, MiB)`.
    classes: Mutex<BTreeMap<(u32, u64), Class>>,
    made: Condvar,
    jobs: Mutex<BTreeMap<String, Job>>,
    slots: Mutex<BTreeSet<u32>>,
    /// The folder of the helper's store, once the helper has named it ([`Engine::store_free_mib`]).
    store: std::sync::OnceLock<PathBuf>,
    /// The names whose jail and bookkeeping one party is changing: the snapshot maker for a whole try, or a destroy.
    /// Neither waits for the other: a name claimed already is left alone, and its caller tries again later.
    claimed: Mutex<Claims>,
    stopping: AtomicBool,
    /// For a test: the next log line goes to the sender, then waits for the receiver's word or its sender's drop
    /// before it is written, as a write that stalls.
    #[cfg(test)]
    log_pause: Mutex<Option<(mpsc::Sender<String>, mpsc::Receiver<()>)>>,
}

#[derive(Default)]
struct Claims {
    /// The names claimed now.
    now: BTreeSet<String>,
    /// How many jails each snapshot name was booted as: a listing during which a name's count moved may show an older
    /// jail of that name. One entry per snapshot name.
    boots: BTreeMap<String, u64>,
}

/// A name in [`Shared::claimed`], given back when dropped: an unwind too.
struct Claim<'a> {
    claimed: &'a Mutex<Claims>,
    name: &'a str,
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        locked(self.claimed).now.remove(self.name);
    }
}

/// The slot of a snapshot try, with the try's claim on its name. Dropped, an unwind too, the slot is held for the
/// name: only [`Taken::free`], after a confirmed end, frees it. Either way the claim is given back once the slot is
/// freed or held, and before anything is logged: a log write that stalls never hides the jail from the sweep.
struct Taken<'a> {
    shared: &'a Shared,
    name: &'a str,
    slot: u32,
    claim: Option<Claim<'a>>,
}

impl Taken<'_> {
    fn free(mut self) {
        self.shared.release_slot(self.slot);
        drop(self.claim.take());
        std::mem::forget(self);
    }
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        let recorded = self.shared.record_hold(self.name, self.slot);
        drop(self.claim.take());
        if !recorded {
            self.shared.say_held_already(self.name, self.slot);
        }
    }
}

/// Where a job's microVM is: what a later run of the daemon needs to find it again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub slot: u32,
    pub root: PathBuf,
}

/// The Firecracker launcher of one pool.
pub struct Engine {
    shared: Arc<Shared>,
    /// Dropped with the launcher: the snapshot maker's pause between two tries ends at once.
    _stop: Option<mpsc::Sender<()>>,
}

impl Drop for Engine {
    /// A class boot under way is cancelled and its jail ended by the snapshot maker; nothing here waits for it.
    fn drop(&mut self) {
        self.shared.stopping.store(true, Ordering::SeqCst);
    }
}

fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

pub fn root_of(answer: &str) -> Result<PathBuf, LaunchError> {
    serde_json::from_str::<Value>(answer)
        .ok()
        .and_then(|value| value.get("root").and_then(Value::as_str).map(PathBuf::from))
        .ok_or_else(|| LaunchError(format!("the root helper named no jail: {answer}")))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn random(count: usize) -> Result<Vec<u8>, LaunchError> {
    let mut bytes = vec![0u8; count];
    getrandom::fill(&mut bytes)
        .map_err(|error| LaunchError(format!("the host's random source: {error}")))?;
    Ok(bytes)
}

/// The sum of `RssAnon` over the processes in the jail's cgroup, in MiB, rounded up. `None` when the cgroup lists no
/// process, or any of them cannot be read. The PIDs are only read.
fn resident_mib(cgroups: &Path, proc_root: &Path, name: &str) -> Option<u64> {
    let group = cgroups.join(helper::PARENT_CGROUP).join(name);
    let procs = std::fs::read_to_string(group.join("cgroup.procs")).ok()?;
    let mut sum: Option<u64> = None;
    for pid in procs.split_whitespace() {
        let pid: u32 = pid.parse().ok()?;
        let status =
            std::fs::read_to_string(proc_root.join(pid.to_string()).join("status")).ok()?;
        let kib: u64 = status
            .lines()
            .find_map(|line| line.strip_prefix("RssAnon:"))?
            .trim()
            .strip_suffix("kB")?
            .trim()
            .parse()
            .ok()?;
        sum = Some(sum.unwrap_or_default().checked_add(kib)?);
    }
    sum.map(|kib| kib.div_ceil(1024))
}

impl Engine {
    /// The launcher of `pool`, whose classes are `classes` (`(vCPUs, MiB)`): it ends the pool's old jails, puts its
    /// network rules in place and deletes the pool's snapshots of other keys, then answers at once. A class whose
    /// snapshot the store lacks has it made in the background, retried after a failure; until it is made the class
    /// takes no machine ([`Self::class_ready`]).
    pub fn new(
        helper: Box<dyn Helper>,
        pool: &str,
        config: &PoolSettings<'_>,
        classes: &[(u32, u64)],
    ) -> Result<Self, LaunchError> {
        Self::with_waits(helper, pool, config, classes, Waits::default())
    }

    /// As [`Self::new`], with other waits: every jail the pool left is ended.
    pub fn with_waits(
        helper: Box<dyn Helper>,
        pool: &str,
        config: &PoolSettings<'_>,
        classes: &[(u32, u64)],
        waits: Waits,
    ) -> Result<Self, LaunchError> {
        Self::with_kept(helper, pool, config, classes, waits, &[])
    }

    /// As [`Self::with_waits`], but the jails in `kept` go on running, each in its slot. `with_waits` is this with none.
    ///
    /// An entry keeps its jail only when the pool has a jail of that name, the name is not a snapshot jail's, the slot
    /// is one of the subnet's that no earlier entry has, and the root is an absolute path in a folder of that name. Any
    /// other listed jail is ended; an entry whose name is not listed is ignored ([`Self::place`] then has none).
    pub fn with_kept(
        helper: Box<dyn Helper>,
        pool: &str,
        config: &PoolSettings<'_>,
        classes: &[(u32, u64)],
        waits: Waits,
        kept: &[(String, Place)],
    ) -> Result<Self, LaunchError> {
        let subnet = Subnet::parse(config.subnet).map_err(LaunchError)?;
        let mut launcher = Self {
            shared: Arc::new(Shared {
                helper,
                pool: pool.to_string(),
                users: config.uid_range,
                kernel: config.kernel.to_owned(),
                rootfs: config.rootfs.to_owned(),
                subnet,
                dns: config.dns.to_vec(),
                waits,
                classes: Mutex::new(BTreeMap::new()),
                made: Condvar::new(),
                jobs: Mutex::new(BTreeMap::new()),
                slots: Mutex::new(BTreeSet::new()),
                store: std::sync::OnceLock::new(),
                claimed: Mutex::new(Claims::default()),
                stopping: AtomicBool::new(false),
                #[cfg(test)]
                log_pause: Mutex::new(None),
            }),
            _stop: None,
        };
        // Every jail the pool has is left from an earlier run and holds a tap a slot names. The kept ones take their
        // slots first; every other one, snapshot jails too, is ended.
        let listed = launcher.shared.list()?;
        launcher.shared.keep(kept, &listed);
        for name in &listed {
            if !locked(&launcher.shared.jobs).contains_key(name) {
                launcher.shared.end(name)?;
            }
        }
        let answer = launcher.shared.helper.run(&Command::NetUp {
            pool: pool.to_string(),
            subnet,
            users: config.uid_range,
        })?;
        launcher.shared.say_forward(&answer);
        let mut keys = Vec::new();
        let mut missing = Vec::new();
        for &(cpu, mib) in classes {
            if locked(&launcher.shared.classes).contains_key(&(cpu, mib)) {
                continue;
            }
            let class = launcher.shared.class_key(cpu, mib)?;
            keys.push(class.key.clone());
            if class.state != ClassState::Ready {
                missing.push((cpu, mib, class.key.clone()));
            }
            locked(&launcher.shared.classes).insert((cpu, mib), class);
        }
        launcher.shared.helper.run(&Command::Prune {
            pool: pool.to_string(),
            keys,
        })?;
        if !missing.is_empty() {
            let (stop, stopped) = mpsc::channel();
            let shared = Arc::clone(&launcher.shared);
            std::thread::Builder::new()
                .name(format!("fc-snapshot-{pool}"))
                .spawn(move || shared.make_snapshots(missing, &stopped))
                .map_err(|error| LaunchError(format!("the snapshot maker: {error}")))?;
            launcher._stop = Some(stop);
        }
        Ok(launcher)
    }

    /// Whether every class has its snapshot, waiting up to `timeout` for the ones being made.
    pub fn wait_classes(&self, timeout: Duration) -> bool {
        let until = Instant::now() + timeout;
        let mut classes = locked(&self.shared.classes);
        loop {
            if classes
                .values()
                .all(|class| class.state == ClassState::Ready)
            {
                return true;
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            classes = self
                .shared
                .made
                .wait_timeout(classes, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        }
    }

    /// The vsock socket of a machine of this launcher: the guest agent answers there.
    pub fn agent_socket(&self, name: &str) -> Option<PathBuf> {
        locked(&self.shared.jobs)
            .get(name)
            .map(|job| job.root.join(VSOCK_SOCKET))
    }

    /// The place of a job's microVM; `None` for a name the engine does not run.
    pub fn place(&self, name: &str) -> Option<Place> {
        locked(&self.shared.jobs)
            .get(name)
            .filter(|job| job.made)
            .map(|job| Place {
                slot: job.slot,
                root: job.root.clone(),
            })
    }

    /// The host memory a job's microVM holds that cannot be reclaimed, in MiB, rounded up. `None` when it cannot be
    /// read.
    pub fn memory_used_mib(&self, name: &str) -> Option<u64> {
        self.place(name)?;
        resident_mib(Path::new(helper::CGROUPS), Path::new("/proc"), name)
    }

    /// The free space of the jails' store, in MiB. `None` when it cannot be read.
    pub fn store_free_mib(&self) -> Option<u64> {
        let store = match self.shared.store.get() {
            Some(store) => store,
            None => {
                let answer = self.shared.helper.run(&Command::Store).ok()?;
                let helper::HelperStore::Store(store) =
                    helper::HelperStore::parse(answer.as_bytes())?
                else {
                    return None;
                };
                self.shared.store.get_or_init(|| store)
            }
        };
        let disk = rustix::fs::statvfs(store).ok()?;
        Some(disk.f_bavail.saturating_mul(disk.f_frsize) / (1024 * 1024))
    }
}

impl Shared {
    /// One log line. A failed write is dropped: a panic here would unwind through a caller's bookkeeping.
    fn say(&self, text: &str) {
        use std::io::Write as _;
        #[cfg(test)]
        self.log_paused(text);
        let _ = writeln!(
            std::io::stderr().lock(),
            "arca: runners: pool {}: {text}",
            self.pool
        );
    }

    /// For a test: how many names the launcher keeps a record of for its claims; none while another holds them.
    #[cfg(test)]
    fn claim_records(&self) -> Option<usize> {
        self.claimed
            .try_lock()
            .ok()
            .map(|claims| claims.now.len() + claims.boots.len())
    }

    #[cfg(test)]
    fn log_paused(&self, text: &str) {
        let pause = locked(&self.log_pause).take();
        if let Some((reached, go)) = pause {
            let _ = reached.send(text.to_string());
            let _ = go.recv();
        }
    }

    /// One log line when the host would drop what the pool's taps forward: the nftables rules accept it, another
    /// firewall on the same hook may not.
    fn say_forward(&self, answer: &str) {
        let blockers: Vec<String> = serde_json::from_str::<Value>(answer)
            .ok()
            .and_then(|value| serde_json::from_value(value["forward"].clone()).ok())
            .unwrap_or_default();
        if !blockers.is_empty() {
            self.say(&format!(
                "this host may drop what the job machines send ({}): allow forwarding from the interfaces fc{}+ \
                 (firewalld: into the trusted zone; Docker: an ACCEPT in DOCKER-USER), see docs/RUNNERS.md",
                blockers.join("; "),
                helper::pool_tag(&self.pool)
            ));
        }
    }

    /// The key of a class size, and whether the store has its snapshot.
    fn class_key(&self, cpu: u32, mib: u64) -> Result<Class, LaunchError> {
        let answer = self.helper.run(&Command::Key {
            pool: self.pool.clone(),
            kernel: self.kernel.clone(),
            rootfs: self.rootfs.clone(),
            cpus: cpu,
            mib,
            boot: boot_digest(cpu, mib),
        })?;
        let value: Value = serde_json::from_str(&answer)
            .map_err(|_| LaunchError(format!("the root helper's key answer: {answer}")))?;
        let key = value
            .get("key")
            .and_then(Value::as_str)
            .ok_or_else(|| LaunchError(format!("the root helper's key answer: {answer}")))?
            .to_string();
        Ok(Class {
            key,
            state: if value.get("present").and_then(Value::as_bool) == Some(true) {
                ClassState::Ready
            } else {
                ClassState::Absent
            },
        })
    }

    /// The key of a class whose snapshot is made, or why there is none to restore.
    fn ready_key(&self, cpu: u32, mib: u64) -> Result<String, LaunchError> {
        match locked(&self.classes).get(&(cpu, mib)) {
            Some(class) if class.state == ClassState::Ready => Ok(class.key.clone()),
            Some(_) => Err(LaunchError(format!(
                "the snapshot of class {cpu} vCPUs, {mib} MiB is not made yet"
            ))),
            None => Err(LaunchError(format!(
                "{cpu} vCPUs, {mib} MiB is not a class of pool {}",
                self.pool
            ))),
        }
    }

    /// Makes each missing class snapshot, retrying the ones that fail: the first pause `retry_first`, doubling up to
    /// `retry_max`. Each failure is logged with its reason. Ends when all are made or the launcher is dropped.
    fn make_snapshots(&self, mut missing: Vec<(u32, u64, String)>, stopped: &mpsc::Receiver<()>) {
        let mut pause = self.waits.retry_first;
        loop {
            missing.retain(|(cpu, mib, key)| {
                if self.stopping.load(Ordering::SeqCst) {
                    return true;
                }
                let started = Instant::now();
                match self.build_class(*cpu, *mib, key) {
                    Ok(()) => {
                        self.made.notify_all();
                        self.say(&format!(
                            "the snapshot of class {cpu} vCPUs, {mib} MiB is made ({:.0} s)",
                            started.elapsed().as_secs_f64()
                        ));
                        false
                    }
                    Err(error) => {
                        if !self.stopping.load(Ordering::SeqCst) {
                            self.say(&format!(
                                "the snapshot of class {cpu} vCPUs, {mib} MiB failed, the class takes no job \
                                 until it is made (next try in {} s): {error}",
                                pause.as_secs()
                            ));
                        }
                        true
                    }
                }
            });
            if missing.is_empty() || self.stopping.load(Ordering::SeqCst) {
                return;
            }
            match stopped.recv_timeout(pause) {
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                _ => return,
            }
            pause = (pause * 2).min(self.waits.retry_max);
        }
    }

    fn build_class(&self, cpu: u32, mib: u64, key: &str) -> Result<(), LaunchError> {
        let size = (cpu, mib);
        let set_state = |state| {
            locked(&self.classes)
                .get_mut(&size)
                .ok_or_else(|| LaunchError("snapshot class disappeared".into()))?
                .state
                .transition(state)
        };
        set_state(ClassState::Building)?;
        let result = self.make_snapshot(cpu, mib, key);
        set_state(if result.is_ok() {
            ClassState::Ready
        } else {
            ClassState::Absent
        })?;
        result
    }

    /// `name`, claimed until the answer is dropped; none when another party has it.
    fn claim<'a>(&'a self, name: &'a str) -> Option<Claim<'a>> {
        if !locked(&self.claimed).now.insert(name.to_string()) {
            return None;
        }
        Some(Claim {
            claimed: &self.claimed,
            name,
        })
    }

    fn take_slot(&self) -> Result<u32, LaunchError> {
        let mut slots = locked(&self.slots);
        let slot = (0..self.subnet.slots())
            .find(|slot| !slots.contains(slot))
            .ok_or_else(|| LaunchError(format!("every /30 of {} is taken", self.subnet)))?;
        slots.insert(slot);
        Ok(slot)
    }

    fn release_slot(&self, slot: u32) {
        locked(&self.slots).remove(&slot);
    }

    /// Records each entry of `kept` that fits a jail of `listed` ([`Engine::with_kept`]) as a job in its slot.
    fn keep(&self, kept: &[(String, Place)], listed: &[String]) {
        let snapshot = format!("{}-s-", self.pool);
        let mut jobs = locked(&self.jobs);
        let mut slots = locked(&self.slots);
        for (name, place) in kept {
            let fits = listed.contains(name)
                && !name.starts_with(&snapshot)
                && !jobs.contains_key(name)
                && place.slot < self.subnet.slots()
                && place.root.is_absolute()
                && place.root.parent().and_then(Path::file_name)
                    == Some(std::ffi::OsStr::new(name));
            // Taken last: the insert refuses a slot an earlier entry has, and only an entry that fits takes one.
            if fits && slots.insert(place.slot) {
                jobs.insert(
                    name.clone(),
                    Job {
                        slot: place.slot,
                        root: place.root.clone(),
                        identified: true,
                        made: true,
                    },
                );
            }
        }
    }

    /// Every jail of the pool, the snapshot maker's included.
    fn list(&self) -> Result<Vec<String>, LaunchError> {
        let answer = self.helper.run(&Command::List {
            pool: self.pool.clone(),
        })?;
        serde_json::from_str(&answer)
            .map_err(|_| LaunchError(format!("the root helper's list: {answer}")))
    }

    /// A placeholder for a jail that could not be ended: its slot stays taken until a destroy of its name ends it
    /// (the pool's own, or its sweep's). A name held already keeps its older entry, and `slot` stays taken too: a slot
    /// lost until a restart is better than one used twice.
    fn hold(&self, name: &str, slot: u32) {
        if !self.record_hold(name, slot) {
            self.say_held_already(name, slot);
        }
    }

    /// [`Self::hold`]'s bookkeeping, with nothing logged: false when `name` is held already.
    fn record_hold(&self, name: &str, slot: u32) -> bool {
        let mut jobs = locked(&self.jobs);
        if jobs.contains_key(name) {
            return false;
        }
        jobs.insert(
            name.to_string(),
            Job {
                slot,
                root: PathBuf::new(),
                identified: false,
                made: false,
            },
        );
        true
    }

    fn say_held_already(&self, name: &str, slot: u32) {
        self.say(&format!(
            "{name} is held already: slot {slot} stays taken until a restart"
        ));
    }

    fn end(&self, name: &str) -> Result<(), LaunchError> {
        self.helper
            .run(&Command::End {
                pool: self.pool.clone(),
                name: name.to_string(),
            })
            .map(|_| ())
    }

    /// Boots a microVM of the class's size, waits for the agent to say Docker is up, pauses it and keeps its full
    /// snapshot with its root file. The microVM is never resumed after the snapshot.
    fn make_snapshot(&self, cpu: u32, mib: u64, key: &str) -> Result<(), LaunchError> {
        let name = format!("{}-s-{}", self.pool, &key[..8]);
        // Claimed for the whole try, its slot's bookkeeping included, and given back before anything is logged.
        let Some(claim) = self.claim(&name) else {
            return Err(LaunchError(format!(
                "the snapshot jail {name} is being ended"
            )));
        };
        // A jail an earlier try could not end goes first: no new jail is booted under its name while it may be there.
        if locked(&self.jobs).contains_key(&name) {
            self.end(&name).map_err(|error| {
                LaunchError(format!(
                    "the snapshot jail {name} an earlier try left could not be ended: {error}"
                ))
            })?;
            if let Some(held) = locked(&self.jobs).remove(&name) {
                self.release_slot(held.slot);
            }
        }
        let slot = self.take_slot()?;
        let taken = Taken {
            shared: self,
            name: &name,
            slot,
            claim: Some(claim),
        };
        // A new jail may be booted under the name: a listing under way leaves the name out.
        *locked(&self.claimed).boots.entry(name.clone()).or_default() += 1;
        let made = (|| {
            let root = root_of(&self.helper.run(&Command::JailBoot {
                pool: self.pool.clone(),
                name: name.clone(),
                key: key.to_string(),
                kernel: self.kernel.clone(),
                rootfs: self.rootfs.clone(),
                subnet: self.subnet,
                slot,
                users: self.users,
                // A job writes to its root file, which can be 100 GiB.
                require_reflinks: true,
            })?)?;
            self.boot_class(cpu, mib, slot, &root)
                .map_err(|error| with_log(&root, error))?;
            self.helper
                .run(&Command::Keep {
                    pool: self.pool.clone(),
                    name: name.clone(),
                    key: key.to_string(),
                })
                .map(|_| ())
        })();
        match self.end(&name) {
            Ok(()) => taken.free(),
            Err(error) => {
                // Held, and the claim given back, before anything is logged.
                drop(taken);
                self.say(&format!(
                    "the snapshot jail {name} could not be ended: {error}"
                ));
            }
        }
        // A kept snapshot is in the store whether or not its boot jail ended.
        made
    }
}

/// Configures the devices shared by a class boot and a workspace cold boot, then starts the VM.
pub fn cold_boot(
    root: &Path,
    cpu: u32,
    mib: u64,
    boot_args: &str,
    tap: &str,
    data_disk: Option<&str>,
) -> Result<(), LaunchError> {
    let socket = root.join(API_SOCKET);
    api::wait_socket(&socket, Duration::from_secs(10))?;
    cold_boot_with(cpu, mib, boot_args, tap, data_disk, |path, body| {
        api::call(&socket, "PUT", path, Some(&body)).map(|_| ())
    })
}

/// Sends the Firecracker boot configuration through the caller's API transport.
pub fn cold_boot_with(
    cpu: u32,
    mib: u64,
    boot_args: &str,
    tap: &str,
    data_disk: Option<&str>,
    mut put: impl FnMut(&str, Value) -> Result<(), LaunchError>,
) -> Result<(), LaunchError> {
    boot_with(
        cpu,
        mib,
        boot_args,
        tap,
        |put| {
            let mut rootfs = json!({ "drive_id": "rootfs", "path_on_host": ROOT_DISK, "is_root_device": true, "is_read_only": data_disk.is_some() });
            if data_disk.is_none() {
                rootfs["cache_type"] = json!("Writeback");
            }
            put("/drives/rootfs", rootfs)?;
            if let Some(disk) = data_disk {
                put(
                    "/drives/data",
                    json!({ "drive_id": "data", "path_on_host": disk,
                "is_root_device": false, "is_read_only": false, "cache_type": "Writeback" }),
                )?;
            }
            Ok(())
        },
        &mut put,
    )
}

fn boot_with(
    cpu: u32,
    mib: u64,
    boot_args: &str,
    tap: &str,
    devices: impl FnOnce(
        &mut dyn FnMut(&str, Value) -> Result<(), LaunchError>,
    ) -> Result<(), LaunchError>,
    put: &mut dyn FnMut(&str, Value) -> Result<(), LaunchError>,
) -> Result<(), LaunchError> {
    put("/machine-config", machine_config(cpu, mib))?;
    put(
        "/boot-source",
        json!({ "kernel_image_path": KERNEL, "boot_args": boot_args }),
    )?;
    devices(put)?;
    put(
        "/network-interfaces/eth0",
        json!({ "iface_id": "eth0", "host_dev_name": tap, "guest_mac": GUEST_MAC }),
    )?;
    put(
        "/vsock",
        json!({ "guest_cid": GUEST_CID, "uds_path": VSOCK_SOCKET }),
    )?;
    put("/entropy", json!({}))?;
    put("/actions", json!({ "action_type": "InstanceStart" }))
}

/// The most of Firecracker's log a failure quotes.
const LOG_QUOTED: u64 = 64 * 1024;

/// Firecracker's log in a jail: the tail of a regular log or the data buffered in its FIFO,
/// read without waiting for more and without following a link.
fn firecracker_log(root: &Path) -> String {
    use rustix::fs::{Mode, OFlags};
    use std::io::{Read as _, Seek as _, SeekFrom};
    use std::os::unix::fs::FileTypeExt as _;
    let Ok(fd) = rustix::fs::open(
        root.join(FIRECRACKER_LOG),
        OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    ) else {
        return String::new();
    };
    let mut file = std::fs::File::from(fd);
    let Ok(meta) = file.metadata() else {
        return String::new();
    };
    if meta.is_file() {
        if file
            .seek(SeekFrom::Start(meta.len().saturating_sub(LOG_QUOTED)))
            .is_err()
        {
            return String::new();
        }
    } else if !meta.file_type().is_fifo() {
        return String::new();
    }
    let mut kept = Vec::new();
    // An empty FIFO with its writer open answers "would block": the end of what it holds.
    let _ = file.take(LOG_QUOTED).read_to_end(&mut kept);
    String::from_utf8_lossy(&kept).trim().to_string()
}

/// Adds any available Firecracker diagnostics to an API error.
pub fn with_log(root: &Path, error: LaunchError) -> LaunchError {
    let log = firecracker_log(root);
    if log.is_empty() {
        error
    } else {
        LaunchError(format!("{error}; Firecracker logged: {log}"))
    }
}

impl Shared {
    /// Configures and starts a class's first boot in its jail, waits for Docker, pauses it and writes its snapshot.
    fn boot_class(&self, cpu: u32, mib: u64, slot: u32, root: &Path) -> Result<(), LaunchError> {
        cold_boot(root, cpu, mib, BOOT_ARGS, &tap_name(&self.pool, slot), None)?;
        class::snapshot_when_ready(root, self.waits.boot, || {
            self.stopping.load(Ordering::SeqCst)
        })
    }

    fn job(&self, name: &str) -> Result<Job, LaunchError> {
        let job = locked(&self.jobs)
            .get(name)
            .cloned()
            .ok_or_else(|| LaunchError(format!("no microVM {name} of this launcher")))?;
        if job.made {
            Ok(job)
        } else {
            Err(LaunchError(format!(
                "the microVM {name} was never made: its jail waits for its end"
            )))
        }
    }

    fn agent(
        &self,
        job: &Job,
        request: &Request,
        timeout: Duration,
    ) -> Result<(arca_fc_agent::Response, Option<Vec<u8>>), LaunchError> {
        api::agent(&job.root.join(VSOCK_SOCKET), request, timeout)
    }

    fn alive(&self, job: &Job) -> bool {
        api::alive(&job.root.join(API_SOCKET))
    }

    fn identity(&self, name: &str, job: &Job) -> Result<Identity, LaunchError> {
        new_identity(name, self.subnet, job.slot, &self.dns)
    }
}

/// Generate a fresh host-seeded identity for a pool slot.
pub fn new_identity(
    name: &str,
    subnet: Subnet,
    slot: u32,
    dns: &[String],
) -> Result<Identity, LaunchError> {
    let unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |time| {
            u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
        });
    Ok(Identity {
        hostname: name.to_string(),
        machine_id: hex(&random(16)?),
        seed: hex(&random(64)?),
        unix_ms,
        address: format!("{}/30", subnet.guest(slot)),
        gateway: subnet.gateway(slot).to_string(),
        dns: dns.to_vec(),
    })
}

impl Engine {
    /// Whether the class snapshot is ready to restore.
    pub fn class_ready(&self, cpu: u32, memory_mib: u64) -> bool {
        locked(&self.shared.classes)
            .get(&(cpu, memory_mib))
            .is_some_and(|class| class.state == ClassState::Ready)
    }

    /// Restores one machine from its class snapshot.
    pub fn create(&self, name: &str, cpu: u32, memory_mib: u64) -> Result<(), LaunchError> {
        let key = self.shared.ready_key(cpu, memory_mib)?;
        let slot = self.shared.take_slot()?;
        let restored = (|| {
            let root = root_of(&self.shared.helper.run(&Command::JailRestore {
                pool: self.shared.pool.clone(),
                name: name.to_owned(),
                key: key.clone(),
                subnet: self.shared.subnet,
                slot,
                users: self.shared.users,
                require_reflinks: true,
            })?)?;
            class::restore(&root, &tap_name(&self.shared.pool, slot))
                .map_err(|error| with_log(&root, error))?;
            Ok(root)
        })();
        match restored {
            Ok(root) => {
                locked(&self.shared.jobs).insert(
                    name.to_owned(),
                    Job {
                        slot,
                        root,
                        identified: false,
                        made: true,
                    },
                );
                Ok(())
            }
            Err(error) => {
                if self.shared.end(name).is_ok() {
                    self.shared.release_slot(slot);
                } else {
                    // Its jail may still hold the slot's tap: the slot stays taken until the pool's destroy ends it.
                    self.shared.hold(name, slot);
                }
                Err(error)
            }
        }
    }

    /// Checks guest readiness and installs a fresh identity.
    pub fn ready(&self, name: &str) -> Result<bool, LaunchError> {
        let job = self.shared.job(name)?;
        if job.identified {
            return Ok(true);
        }
        let until = Instant::now() + READY_WAIT;
        loop {
            match self.shared.agent(&job, &Request::Hello, READY_WAIT) {
                Ok((answer, _)) if answer.ready == Some(true) => break,
                Ok(_) => return Ok(false),
                Err(error) => {
                    if !self.shared.alive(&job) {
                        return Err(LaunchError(format!("the microVM {name} ended: {error}")));
                    }
                    if Instant::now() >= until {
                        return Ok(false);
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
            }
        }
        let identity = self.shared.identity(name, &job)?;
        self.shared
            .agent(&job, &Request::Identity(identity), api::CALL_TIMEOUT)?;
        if let Some(job) = locked(&self.shared.jobs).get_mut(name) {
            job.identified = true;
        }
        Ok(true)
    }

    /// Sends the start request once the guest has its own identity.
    pub fn start(&self, name: &str, start: Start) -> Result<(), LaunchError> {
        let job = self.shared.job(name)?;
        if !job.identified {
            return Err(LaunchError(format!(
                "the microVM {name} was not made unique yet"
            )));
        }
        self.shared
            .agent(&job, &Request::Start(start), api::CALL_TIMEOUT)
            .map(|_| ())
    }

    pub fn runner_exited(&self, name: &str, wait: Duration) -> Result<Option<i64>, LaunchError> {
        let job = self.shared.job(name)?;
        let ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
        match self
            .shared
            .agent(&job, &Request::Wait { ms }, wait + api::CALL_TIMEOUT)
        {
            Ok((answer, _)) => Ok(answer.exit),
            Err(error) => {
                if self.shared.alive(&job) {
                    Err(error)
                } else {
                    Ok(Some(MACHINE_ENDED))
                }
            }
        }
    }

    pub fn collect_logs(&self, name: &str) -> Result<Option<Vec<u8>>, LaunchError> {
        let job = self.shared.job(name)?;
        match self.shared.agent(&job, &Request::Logs, api::CALL_TIMEOUT) {
            Ok((_, logs)) => Ok(logs),
            Err(error) => {
                if self.shared.alive(&job) {
                    Err(error)
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// A name another party has claimed (the snapshot maker's try, another destroy) is left alone: the pool's sweep
    /// lists it again later.
    pub fn destroy(&self, name: &str) -> Result<(), LaunchError> {
        let Some(_claim) = self.shared.claim(name) else {
            return Ok(());
        };
        self.shared.end(name)?;
        if let Some(job) = locked(&self.shared.jobs).remove(name) {
            self.shared.release_slot(job.slot);
        }
        Ok(())
    }

    /// The pool's jails, less the names claimed once the list is back and the names a snapshot jail was booted as
    /// while it ran: the pool's sweep ends what this names, and a class boot is the launcher's own, not a leftover. A
    /// name left out is listed by a later sweep if its jail is still there; a claim that boots nothing hides nothing.
    pub fn existing(&self) -> Result<Vec<String>, LaunchError> {
        // No lock is held across the helper's list: a list that never returns stalls this sweep only, never a destroy
        // or a snapshot try.
        let boots = locked(&self.shared.claimed).boots.clone();
        let mut names = self.shared.list()?;
        let claims = locked(&self.shared.claimed);
        names
            .retain(|name| !claims.now.contains(name) && claims.boots.get(name) == boots.get(name));
        Ok(names)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fake::FakeHelper;

    /// The fake helper a test's launcher is given: it hangs up its sender once the launcher and its snapshot maker
    /// are done with it.
    struct Watched {
        helper: FakeHelper,
        _alive: mpsc::Sender<()>,
    }

    impl Helper for Watched {
        fn run(&self, command: &Command) -> Result<String, LaunchError> {
            self.helper.run(command)
        }
    }

    /// A test's fake helper and its launchers. Dropped, an unwind too, it waits until every launcher it made is
    /// dropped and that launcher's snapshot maker has finished, then ends every jail left: no fake microVM outlives
    /// its test. Made first, it drops after the test's launchers, gates and threads.
    struct Bench {
        helper: FakeHelper,
        alive: Option<mpsc::Sender<()>>,
        gone: mpsc::Receiver<()>,
    }

    impl Bench {
        fn new() -> Self {
            static SCRATCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            // A short folder: a jail's sockets live in it.
            let base = std::env::temp_dir();
            let base = if base.as_os_str().len() <= 24 {
                base
            } else {
                PathBuf::from("/tmp")
            };
            let dir = base.join(format!(
                "afcu-{}-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis(),
                SCRATCH.fetch_add(1, Ordering::SeqCst)
            ));
            let (alive, gone) = mpsc::channel();
            Self {
                helper: FakeHelper::new(&dir),
                alive: Some(alive),
                gone,
            }
        }

        /// A launcher of `classes`: its snapshot maker makes the missing ones in the background.
        fn launcher(&self, classes: &[(u32, u64)]) -> Engine {
            self.restarted(classes, &[])
        }

        /// A launcher of `classes` over the jails an earlier one left, told to keep `kept`.
        fn restarted(&self, classes: &[(u32, u64)], kept: &[(String, Place)]) -> Engine {
            let subnet = format!("{}/24", std::net::Ipv4Addr::new(10, 217, 0, 0));
            let config = PoolSettings {
                uid_range: 0,
                kernel: "vmlinux-6.18.65",
                rootfs: "rootfs-ubuntu24.ext4",
                subnet: &subnet,
                dns: &[std::net::Ipv4Addr::new(192, 0, 2, 53).to_string()],
            };
            let waits = Waits {
                boot: Duration::from_secs(10),
                retry_first: Duration::from_millis(50),
                retry_max: Duration::from_millis(200),
            };
            let alive = self.alive.clone().expect("the bench");
            let helper = Box::new(Watched {
                helper: self.helper.clone(),
                _alive: alive,
            });
            Engine::with_kept(helper, "acme", &config, classes, waits, kept).expect("launcher")
        }

        /// A launcher that made the jobs `names`, then was dropped with their jails still running, as at a daemon's
        /// restart: each job with its place.
        fn left(&self, names: &[&str]) -> Vec<(String, Place)> {
            let launcher = self.launcher(&[(2, 4096)]);
            assert!(launcher.wait_classes(Duration::from_secs(10)));
            names
                .iter()
                .map(|name| {
                    launcher.create(name, 2, 4096).expect("create");
                    (name.to_string(), launcher.place(name).expect("place"))
                })
                .collect()
        }
    }

    impl Drop for Bench {
        fn drop(&mut self) {
            drop(self.alive.take());
            let finished = self.gone.recv_timeout(Duration::from_secs(60))
                == Err(mpsc::RecvTimeoutError::Disconnected);
            self.helper.disarm();
            for name in self.helper.jails() {
                let _ = self.helper.run(&Command::End {
                    pool: "acme".to_string(),
                    name,
                });
            }
            if !std::thread::panicking() {
                assert!(finished, "every snapshot maker finished");
            }
        }
    }

    /// The jails the helper was told to end, from its command `from` on.
    fn ended(helper: &FakeHelper, from: usize) -> Vec<String> {
        helper.commands()[from..]
            .iter()
            .filter_map(|command| match command {
                Command::End { name, .. } => Some(name.clone()),
                _ => None,
            })
            .collect()
    }

    /// The command a gate of the fake helper holds the reply of.
    fn reached(gate: &mpsc::Receiver<Command>) -> Command {
        gate.recv_timeout(Duration::from_secs(10))
            .expect("the gated command")
    }

    #[test]
    fn class_snapshot_jail_receives_no_identity_or_runner_start() {
        let bench = Bench::new();
        let helper = &bench.helper;
        let launcher = bench.launcher(&[(2, 4096)]);
        assert!(launcher.wait_classes(Duration::from_secs(10)));
        assert_eq!(helper.snapshots().len(), 1);
        let snapshot_jails: Vec<_> = helper
            .commands()
            .into_iter()
            .filter_map(|command| {
                if let Command::JailBoot { name, .. } = command {
                    Some(name)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(snapshot_jails.len(), 1);
        let jail = &snapshot_jails[0];
        assert!(jail.starts_with("acme-s-"));
        assert!(helper.identities().iter().all(|(name, _)| name != jail));
        assert!(helper.starts().iter().all(|(name, _)| name != jail));
    }

    #[test]
    fn a_log_line_that_stalls_after_a_failed_end_hides_no_snapshot_jail() {
        let bench = Bench::new();
        let helper = &bench.helper;
        // The class's try boots and keeps its snapshot; its end fails, and its reply is paused.
        helper.fail_ends(1);
        let (end, go_end) = helper.gate("end");
        let launcher = bench.launcher(&[(2, 8192)]);
        let Command::End { name, .. } = reached(&end) else {
            panic!("the try's end")
        };
        // The maker's next log line stalls: the one saying the jail could not be ended.
        let (reached_log, logged) = mpsc::channel();
        let (go_log, on_go_log) = mpsc::channel();
        *locked(&launcher.shared.log_pause) = Some((reached_log, on_go_log));
        drop(go_end);
        let line = logged
            .recv_timeout(Duration::from_secs(10))
            .expect("the maker's log line");
        assert!(line.contains("could not be ended"), "{line}");
        assert!(
            launcher.existing().expect("existing").contains(&name),
            "the sweep sees {name} while the log line is stalled"
        );
        assert!(
            launcher.agent_socket(&name).is_some(),
            "a placeholder holds its slot"
        );
        assert_eq!(launcher.place(&name), None, "a placeholder is no job");
        launcher.destroy(&name).expect("the sweep's destroy");
        assert!(
            !helper.jails().contains(&name),
            "the sweep's destroy ends {name} while the log line is stalled"
        );
        assert!(launcher.agent_socket(&name).is_none(), "no placeholder");
        drop(go_log);
        assert!(launcher.wait_classes(Duration::from_secs(10)));
        launcher.create("acme-0-000000f0", 2, 8192).expect("create");
        assert_eq!(
            locked(&launcher.shared.jobs)["acme-0-000000f0"].slot,
            0,
            "its slot is free again"
        );
        launcher.destroy("acme-0-000000f0").expect("destroy");
        assert_eq!(helper.jails(), Vec::<String>::new(), "no jail is left");
    }

    #[test]
    fn a_stuck_list_keeps_nothing_per_job_and_hides_no_live_jail() {
        let bench = Bench::new();
        let helper = &bench.helper;
        let launcher = bench.launcher(&[(2, 4096)]);
        assert!(launcher.wait_classes(Duration::from_secs(10)));
        let live = "acme-0-0000a11e";
        launcher.create(live, 2, 4096).expect("create");
        let kept = launcher.shared.claim_records().expect("the claim records");
        std::thread::scope(|scope| {
            // The pool's sweep asks for the list, and the answer is paused.
            let (list, go_list) = helper.gate("list");
            let launcher = &launcher;
            let sweep = scope.spawn(move || launcher.existing());
            reached(&list);
            // A destroy of the live job fails, then 32 jobs come and go.
            helper.fail_ends(1);
            assert!(launcher.destroy(live).is_err(), "the end failed");
            for job in 0..32 {
                let name = format!("acme-0-{job:08x}");
                launcher.create(&name, 2, 4096).expect("create");
                launcher.destroy(&name).expect("destroy");
            }
            assert_eq!(
                launcher.shared.claim_records(),
                Some(kept),
                "nothing is kept per job, and the stuck list holds no record"
            );
            assert_eq!(locked(&launcher.shared.jobs).len(), 1, "one job");
            assert_eq!(locked(&launcher.shared.slots).len(), 1, "one slot");
            drop(go_list);
            sweep.join().expect("the sweep").expect("existing");
        });
        assert_eq!(
            launcher.existing().expect("existing"),
            [live],
            "a fresh listing names every live jail"
        );
        launcher.destroy(live).expect("destroy");
        assert_eq!(helper.jails(), Vec::<String>::new(), "no jail is left");
    }

    #[test]
    fn a_kept_jail_goes_on_in_its_slot() {
        let bench = Bench::new();
        let helper = &bench.helper;
        helper.exit_code(7);
        let (a, b) = ("acme-0-0000000a", "acme-0-0000000b");
        let first = bench.launcher(&[(2, 4096)]);
        assert!(first.wait_classes(Duration::from_secs(10)));
        first.create(a, 2, 4096).expect("create");
        first.create(b, 2, 4096).expect("create");
        assert!(first.ready(a).expect("ready"));
        first
            .start(
                a,
                Start {
                    script: "arca-job".into(),
                    jit: "one-time".into(),
                    runner_dir: "/runner".into(),
                    work_folder: "work".into(),
                },
            )
            .expect("start");
        let kept: Vec<_> = [a, b]
            .map(|name| (name.to_string(), first.place(name).expect("place")))
            .into();
        drop(first);
        let seen = helper.commands().len();
        let identities = helper.identities().len();

        let launcher = bench.restarted(&[(2, 4096)], &kept);
        assert_eq!(ended(helper, seen), Vec::<String>::new());
        for (name, place) in &kept {
            assert_eq!(launcher.place(name).as_ref(), Some(place));
        }
        let third = "acme-0-0000000c";
        launcher.create(third, 2, 4096).expect("create");
        let slot = launcher.place(third).expect("place").slot;
        assert!(
            kept.iter().all(|(_, place)| place.slot != slot),
            "slot {slot} is a kept job's"
        );
        assert_eq!(
            launcher.runner_exited(a, Duration::ZERO).expect("wait"),
            Some(7)
        );
        assert!(launcher.ready(b).expect("ready"));
        assert_eq!(
            helper.identities().len(),
            identities,
            "a kept machine is not made unique again"
        );
    }

    #[test]
    fn a_jail_that_is_not_kept_is_ended() {
        let bench = Bench::new();
        let helper = &bench.helper;
        let left = bench.left(&["acme-0-0000000a", "acme-0-0000000b"]);
        let seen = helper.commands().len();
        let launcher = bench.restarted(&[(2, 4096)], &left[..1]);
        assert_eq!(ended(helper, seen), ["acme-0-0000000b"]);
        assert_eq!(launcher.place("acme-0-0000000a").as_ref(), Some(&left[0].1));
        assert_eq!(launcher.place("acme-0-0000000b"), None);
        assert_eq!(helper.jails(), ["acme-0-0000000a"]);
    }

    #[test]
    fn a_kept_entry_that_does_not_fit_is_ended() {
        /// Makes the second entry one that does not fit, given the first one's place.
        type Spoil = fn(&Place, &mut Place);
        let cases: [(&str, &str, Spoil); 5] = [
            // A /24 holds 64 slots.
            ("slot out of range", "acme-0-0000000b", |_, place| {
                place.slot = 64;
            }),
            (
                "an earlier entry's slot",
                "acme-0-0000000b",
                |first, place| place.slot = first.slot,
            ),
            ("a relative root", "acme-0-0000000b", |_, place| {
                place.root = PathBuf::from("acme-0-0000000b/root");
            }),
            ("another jail's root", "acme-0-0000000b", |first, place| {
                place.root.clone_from(&first.root);
            }),
            ("a snapshot jail's name", "acme-s-0000000b", |_, _| {}),
        ];
        for (case, second, spoil) in cases {
            let bench = Bench::new();
            let helper = &bench.helper;
            let mut kept = bench.left(&["acme-0-0000000a", second]);
            let first = kept[0].1.clone();
            spoil(&first, &mut kept[1].1);
            let seen = helper.commands().len();
            let launcher = bench.restarted(&[(2, 4096)], &kept);
            assert_eq!(ended(helper, seen), [second], "{case}");
            assert_eq!(launcher.place(second), None, "{case}");
            assert_eq!(launcher.place(&kept[0].0).as_ref(), Some(&first), "{case}");
            assert_eq!(
                *locked(&launcher.shared.slots),
                BTreeSet::from([first.slot]),
                "{case}"
            );
        }
    }

    #[test]
    fn a_kept_name_without_a_jail_is_ignored() {
        let bench = Bench::new();
        let gone = "acme-0-0000000a";
        let place = Place {
            slot: 0,
            root: std::env::temp_dir().join(gone).join("root"),
        };
        let launcher = bench.restarted(&[(2, 4096)], &[(gone.to_string(), place)]);
        assert_eq!(launcher.place(gone), None);
        assert!(launcher.wait_classes(Duration::from_secs(10)));
        launcher.create("acme-0-0000000b", 2, 4096).expect("create");
        assert_eq!(
            launcher.place("acme-0-0000000b").expect("place").slot,
            0,
            "the slot is free"
        );
    }

    #[test]
    fn a_kept_microvm_that_died_reads_as_ended() {
        let bench = Bench::new();
        let name = "acme-0-0000000a";
        let kept = bench.left(&[name]);
        bench.helper.crash(name);
        let launcher = bench.restarted(&[(2, 4096)], &kept);
        assert_eq!(
            launcher.runner_exited(name, Duration::ZERO).expect("wait"),
            Some(MACHINE_ENDED)
        );
    }

    #[test]
    fn destroying_a_kept_job_frees_its_slot() {
        let bench = Bench::new();
        let name = "acme-0-0000000a";
        let kept = bench.left(&[name]);
        let launcher = bench.restarted(&[(2, 4096)], &kept);
        launcher.destroy(name).expect("destroy");
        assert_eq!(launcher.place(name), None);
        assert_eq!(bench.helper.jails(), Vec::<String>::new());
        launcher.create("acme-0-0000000b", 2, 4096).expect("create");
        assert_eq!(
            launcher.place("acme-0-0000000b").expect("place").slot,
            kept[0].1.slot
        );
    }

    #[test]
    fn resident_memory_is_the_sum_of_the_jails_processes() {
        let dir = std::env::temp_dir().join(format!("afcu-rss-{}", std::process::id()));
        let (cgroups, proc_root) = (dir.join("cgroup"), dir.join("proc"));
        let name = "acme-0-0000000a";
        let group = cgroups.join(helper::PARENT_CGROUP).join(name);
        std::fs::create_dir_all(&group).expect("the cgroup");
        std::fs::write(group.join("cgroup.procs"), "101\n102\n").expect("the processes");
        for (pid, kib) in [(101, 2048), (102, 1)] {
            let folder = proc_root.join(pid.to_string());
            std::fs::create_dir_all(&folder).expect("a process");
            std::fs::write(
                folder.join("status"),
                format!("Name:\tfirecracker\nRssAnon:\t{kib:>8} kB\nRssFile:\t    4096 kB\n"),
            )
            .expect("its status");
        }
        let read = || resident_mib(&cgroups, &proc_root, name);
        assert_eq!(read(), Some(3), "2049 kB, rounded up");
        std::fs::remove_file(proc_root.join("102/status")).expect("remove");
        assert_eq!(read(), None, "a missing status file");
        std::fs::write(group.join("cgroup.procs"), "").expect("no process");
        assert_eq!(read(), None, "an empty list");
        std::fs::remove_dir_all(&group).expect("remove");
        assert_eq!(read(), None, "a missing folder");
        std::fs::remove_dir_all(&dir).expect("remove");
    }

    #[test]
    fn the_store_is_asked_once() {
        let bench = Bench::new();
        let launcher = bench.launcher(&[(2, 4096)]);
        let asked = || {
            bench
                .helper
                .commands()
                .iter()
                .filter(|command| **command == Command::Store)
                .count()
        };
        assert_eq!(asked(), 0, "not at construction");
        assert!(launcher.store_free_mib().is_some());
        assert!(launcher.store_free_mib().is_some());
        assert_eq!(asked(), 1);
    }
}
