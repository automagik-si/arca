//! The fake host: a temp state folder, a fake kernel mapping list (the rbd bus and the block view, each mapping with its
//! option string), a fake `rbd`, scripted kernel events and a folder-sync seam that records and can fail ([`FakeRbd`]).
//! Every id, token and boot id here is made up and built at run time.

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::BorrowedFd;
use std::os::unix::fs::PermissionsExt as _;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError, mpsc};
use std::time::{Duration, Instant};

use arca_fc_helper::ws_claim::{
    Drained, ImageInfo, Pin, Refusal, Volumes, Watch, WsHost, ws_forget, ws_map, ws_release,
    ws_state, ws_sweep, ws_unmap,
};
use serde_json::Value;

/// A made-up 32-hex service id, `n` in its last digits.
pub fn svc_n(n: u32) -> String {
    format!("{:032x}", 0x5e00_0000_u128 + u128::from(n))
}

pub fn svc_id() -> String {
    svc_n(1)
}

pub fn other_id() -> String {
    svc_n(2)
}

/// A made-up fence token that no fence holds.
pub fn no_token() -> String {
    format!("{:032x}", 7_u128)
}

/// A made-up boot id.
pub fn boot_n(n: u32) -> String {
    format!("{:08x}-0000-4000-8000-{n:012x}", 0)
}

const BASE32: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// 16 bytes as 26 lowercase unpadded base32 characters: this test's own encoder.
pub fn base32(bytes: &[u8; 16]) -> String {
    let mut bits = String::new();
    for byte in bytes {
        bits.push_str(&format!("{byte:08b}"));
    }
    bits.push_str("00");
    bits.as_bytes()
        .chunks(5)
        .map(|chunk| {
            let value =
                u8::from_str_radix(std::str::from_utf8(chunk).expect("bits"), 2).expect("bits");
            char::from(BASE32[usize::from(value)])
        })
        .collect()
}

/// A made-up incarnation: 16 bytes of `n`, encoded.
pub fn incarnation(n: u8) -> String {
    base32(&[n; 16])
}

pub const TENANT: &str = "abcdefgh";

/// Workspace `svc`'s volume image, incarnation 1.
pub fn image(svc: &str) -> String {
    image_of(svc, 1)
}

/// Workspace `svc`'s volume image of incarnation `n`.
pub fn image_of(svc: &str, n: u8) -> String {
    format!("custom_arcak-t-{TENANT}_ws-{svc}-{}.block", incarnation(n))
}

/// An image of the pool that is no workspace's.
pub const UNRELATED: &str = "custom_arcak-t-abcdefgh_web-test-1.block";

static SCRATCH: AtomicU64 = AtomicU64::new(0);

/// A private folder under the temp folder, removed when dropped.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new() -> Self {
        let n = SCRATCH.fetch_add(1, Ordering::SeqCst);
        let path = std::env::temp_dir().join(format!("wsc-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir(&path).expect("scratch");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("mode");
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub type Hook = Box<dyn FnOnce(&FakeRbd) + Send>;

/// How the fake `rbd` map ends.
#[derive(Default, Clone, Copy, PartialEq, Eq, Debug)]
pub enum MapEnd {
    /// It maps the image with the token.
    #[default]
    Maps,
    /// It fails before the kernel makes anything.
    FailsBefore,
    /// It fails after the kernel made the mapping (a udev wait that failed).
    FailsAfter,
    /// It succeeds, but the mapping holds no token.
    Untagged,
    /// It makes two mappings holding the token.
    Twice,
    /// It makes the mapping read-only.
    ReadOnly,
}

#[derive(Default)]
pub struct World {
    /// The last disk sequence number the fake kernel gave.
    pub seq: u64,
    /// Image id and whether its exclusive lock is enabled, by image; any other is enabled, with its own id.
    pub images: BTreeMap<String, (String, bool)>,
    pub calls: Vec<String>,
    /// Each removal the helper asked for and the kernel did: the number and the disk sequence number.
    pub removed: Vec<(u32, u64)>,
    /// The kernel's `remove` events, in order.
    pub events: Vec<(u32, Option<u64>)>,
    /// Removals send no event.
    pub lose_events: bool,
    /// The event socket overflowed.
    pub overflow: bool,
    pub map_end: MapEnd,
    /// The helper dies right after `rbd` mapped.
    pub crash: bool,
    /// A child holding the host lock, as an `rbd` that outlives its helper: it waits on this FIFO.
    pub child_fifo: Option<PathBuf>,
    pub child: Option<Child>,
    /// The map waits here: it says it has begun, then waits to be let go.
    pub gate: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
    /// Runs at the start of the map, as another mapper would.
    pub before_map: Option<Hook>,
    /// Runs inside the pin, after the device is held.
    pub during_pin: Option<Hook>,
    /// The disk sequence number the held device answers, when not the listed one.
    pub pin_diskseq: Option<u64>,
    pub pin_fails: bool,
    /// The next removal's refusal.
    pub refuse: Option<Refusal>,
    /// A removal the kernel acknowledges but that leaves the mapping.
    pub stuck: bool,
    /// Runs right after a removal.
    pub after_remove: Option<Hook>,
    /// The helper dies inside the removal: before the kernel removes (false) or after (true).
    pub die_in_remove: Option<bool>,
    /// Every folder sync, in order: the path it named.
    pub syncs: Vec<PathBuf>,
    /// How many more syncs of the claims' folder succeed before one fails (then it is cleared).
    pub claims_sync_fails_after: Option<usize>,
    /// Every sync of any folder fails.
    pub every_sync_fails: bool,
}

/// An image's id: its own unless set; every image of a workspace's family has the id of its own name.
pub fn id_of(world: &World, image: &str) -> String {
    if let Some((id, _)) = world.images.get(image) {
        return id.clone();
    }
    let hash = image.bytes().fold(0xcbf2_9ce4_8422_2325_u64, |hash, byte| {
        (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3)
    });
    format!("{:012x}", hash & 0xffff_ffff_ffff)
}

/// The fake kernel's mapping list (sysfs), its events, and a fake `rbd`.
pub struct FakeRbd {
    pub devices: PathBuf,
    pub blocks: PathBuf,
    pub world: Mutex<World>,
}

impl FakeRbd {
    pub fn world(&self) -> MutexGuard<'_, World> {
        self.world.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A new mapping of `image` at the lowest free number, holding `token` if any.
    pub fn add(&self, image: &str, token: Option<&str>, ro: bool) -> (u32, u64) {
        let id = (0..)
            .find(|id: &u32| !self.devices.join(id.to_string()).exists())
            .expect("a free number");
        self.add_at(id, image, token, ro)
    }

    pub fn add_at(&self, id: u32, image: &str, token: Option<&str>, ro: bool) -> (u32, u64) {
        let mut world = self.world();
        world.seq += 1;
        let image_id = id_of(&world, image);
        let folder = self.devices.join(id.to_string());
        fs::create_dir_all(&folder).expect("mapping");
        let minor = (id * 16).to_string();
        let tag = token.map_or(String::new(), |token| {
            format!(",crush_location=arcaws:{token}")
        });
        let config = format!(
            "192.0.2.1:6789 name=incus,key=client.incus,lock_timeout=100{tag} incus {image} -"
        );
        for (file, text) in [
            ("pool", "incus"),
            ("pool_ns", ""),
            ("name", image),
            ("image_id", &image_id),
            ("current_snap", "-"),
            ("major", "251"),
            ("minor", &minor),
            ("config_info", &config),
        ] {
            fs::write(folder.join(file), format!("{text}\n")).expect("field");
        }
        let block = self.blocks.join(format!("rbd{id}"));
        fs::create_dir_all(&block).expect("block");
        fs::write(block.join("diskseq"), format!("{}\n", world.seq)).expect("diskseq");
        fs::write(block.join("ro"), if ro { "1\n" } else { "0\n" }).expect("ro");
        (id, world.seq)
    }

    /// Unmapped (by anyone): the kernel sends its `remove` event unless events are lost.
    pub fn drop_mapping(&self, id: u32) {
        let diskseq = self.diskseq(id);
        fs::remove_dir_all(self.devices.join(id.to_string())).expect("mapping");
        fs::remove_dir_all(self.blocks.join(format!("rbd{id}"))).expect("block");
        let mut world = self.world();
        if !world.lose_events {
            world.events.push((id, diskseq));
        }
    }

    /// Every mapping gone, as after a reboot: no events.
    pub fn drop_all(&self) {
        for entry in fs::read_dir(&self.devices).expect("devices") {
            let id: u32 = entry
                .expect("entry")
                .file_name()
                .to_str()
                .expect("name")
                .parse()
                .expect("number");
            fs::remove_dir_all(self.devices.join(id.to_string())).expect("mapping");
            fs::remove_dir_all(self.blocks.join(format!("rbd{id}"))).expect("block");
        }
    }

    pub fn diskseq(&self, id: u32) -> Option<u64> {
        let path = self.blocks.join(format!("rbd{id}")).join("diskseq");
        fs::read_to_string(path)
            .ok()
            .map(|text| text.trim().parse().expect("diskseq"))
    }

    pub fn image_at(&self, id: u32) -> Option<String> {
        let path = self.devices.join(id.to_string()).join("name");
        fs::read_to_string(path)
            .ok()
            .map(|text| text.trim().to_string())
    }

    pub fn removed(&self) -> Vec<(u32, u64)> {
        self.world().removed.clone()
    }

    pub fn calls(&self) -> Vec<String> {
        self.world().calls.clone()
    }

    pub fn syncs(&self) -> Vec<PathBuf> {
        self.world().syncs.clone()
    }
}

pub struct FakeWatch<'a> {
    rbd: &'a FakeRbd,
    from: usize,
}

impl Watch for FakeWatch<'_> {
    fn drain(&mut self) -> Result<Drained, String> {
        let world = self.rbd.world();
        let removes = world.events[self.from..].to_vec();
        self.from = world.events.len();
        Ok(Drained {
            removes,
            overflow: world.overflow,
        })
    }
}

impl Volumes for FakeRbd {
    fn info(&self, image: &str) -> Result<ImageInfo, String> {
        let mut world = self.world();
        world.calls.push(format!("info {image}"));
        let (id, locked) = world
            .images
            .get(image)
            .cloned()
            .unwrap_or((id_of(&world, image), true));
        let mut features = vec!["layering".to_string()];
        if locked {
            features.push("exclusive-lock".to_string());
        }
        Ok(ImageInfo { id, features })
    }

    fn enable_exclusive_lock(&self, image: &str) -> Result<(), String> {
        let mut world = self.world();
        world.calls.push(format!("enable {image}"));
        let id = id_of(&world, image);
        world
            .images
            .entry(image.to_string())
            .or_insert((id, false))
            .1 = true;
        Ok(())
    }

    fn map(&self, image: &str, token: &str, lock: BorrowedFd<'_>) -> Result<(), String> {
        let (gate, before, end, crash, fifo) = {
            let mut world = self.world();
            world.calls.push(format!("map {image}"));
            (
                world.gate.take(),
                world.before_map.take(),
                world.map_end,
                world.crash,
                world.child_fifo.take(),
            )
        };
        assert!(
            token.len() == 32 && token.bytes().all(|byte| byte.is_ascii_hexdigit()),
            "a 128-bit map token"
        );
        if let Some((begun, go)) = gate {
            begun.send(()).expect("begun");
            // Bounded, so a run that fails while a map waits here still ends.
            go.recv_timeout(Duration::from_secs(30)).expect("go");
        }
        if let Some(fifo) = fifo {
            // An `rbd` that keeps the host lock as its standard input and outlives the helper.
            let child = std::process::Command::new("sh")
                .args(["-c", "cat \"$1\" > /dev/null", "sh"])
                .arg(&fifo)
                .stdin(Stdio::from(lock.try_clone_to_owned().expect("lock")))
                .spawn()
                .expect("child");
            self.world().child = Some(child);
        }
        if let Some(before) = before {
            before(self);
        }
        match end {
            MapEnd::FailsBefore => return Err(format!("rbd: map failed: {token}")),
            MapEnd::FailsAfter => {
                self.add(image, Some(token), false);
                return Err("rbd: udev wait failed".to_string());
            }
            MapEnd::Maps => {
                self.add(image, Some(token), false);
            }
            MapEnd::Untagged => {
                self.add(image, None, false);
            }
            MapEnd::Twice => {
                self.add(image, Some(token), false);
                self.add(image, Some(token), false);
            }
            MapEnd::ReadOnly => {
                self.add(image, Some(token), true);
            }
        }
        assert!(!crash, "the helper died right after rbd mapped {image}");
        Ok(())
    }

    fn pin(&self, id: u32) -> Result<Pin, String> {
        self.world().calls.push(format!("pin {id}"));
        if self.world().pin_fails || !self.devices.join(id.to_string()).exists() {
            return Err(format!("/dev/rbd{id}: no such device"));
        }
        let listed = self.diskseq(id).expect("listed");
        let during = self.world().during_pin.take();
        if let Some(during) = during {
            during(self);
        }
        Ok(Pin {
            handle: fs::File::open("/dev/null").expect("null").into(),
            diskseq: self.world().pin_diskseq.take().unwrap_or(listed),
        })
    }

    fn watch(&self) -> Result<Box<dyn Watch + '_>, String> {
        let from = self.world().events.len();
        Ok(Box::new(FakeWatch { rbd: self, from }))
    }

    fn remove(&self, id: u32) -> Result<(), Refusal> {
        let (refuse, stuck, die) = {
            let mut world = self.world();
            world.calls.push(format!("remove {id}"));
            (world.refuse.take(), world.stuck, world.die_in_remove.take())
        };
        assert_ne!(
            die,
            Some(false),
            "the helper died before the kernel removed"
        );
        if let Some(refused) = refuse {
            return Err(refused);
        }
        let diskseq = self.diskseq(id).expect("a mapping to remove");
        self.world().removed.push((id, diskseq));
        if !stuck {
            self.drop_mapping(id);
        }
        assert_ne!(die, Some(true), "the helper died after the kernel removed");
        let after = self.world().after_remove.take();
        if let Some(after) = after {
            after(self);
        }
        Ok(())
    }

    fn busy_report(&self, _id: u32) -> String {
        "held open by pids [4242] (may be incomplete)".to_string()
    }

    fn sync_folder(&self, folder: BorrowedFd<'_>, path: &Path) -> Result<(), String> {
        let mut world = self.world();
        world.syncs.push(path.to_path_buf());
        if world.every_sync_fails {
            return Err(format!(
                "{}: Input/output error (os error 5)",
                path.display()
            ));
        }
        if path.ends_with("arca-ws/run") {
            match world.claims_sync_fails_after {
                Some(0) => {
                    world.claims_sync_fails_after = None;
                    return Err(format!(
                        "{}: Input/output error (os error 5)",
                        path.display()
                    ));
                }
                Some(more) => world.claims_sync_fails_after = Some(more - 1),
                None => {}
            }
        }
        drop(world);
        rustix::fs::fsync(folder).map_err(|error| error.to_string())
    }
}

pub struct Lab {
    pub top: Scratch,
    pub rbd: FakeRbd,
}

impl Lab {
    pub fn new() -> Self {
        let top = Scratch::new();
        let (devices, blocks) = (top.0.join("sys/bus/rbd/devices"), top.0.join("sys/block"));
        fs::create_dir_all(&devices).expect("devices");
        fs::create_dir_all(&blocks).expect("blocks");
        fs::create_dir(top.0.join("lib")).expect("lib");
        fs::set_permissions(top.0.join("lib"), fs::Permissions::from_mode(0o755)).expect("mode");
        fs::write(top.0.join("boot_id"), format!("{}\n", boot_n(1))).expect("boot");
        let rbd = FakeRbd {
            devices,
            blocks,
            world: Mutex::new(World::default()),
        };
        Self { top, rbd }
    }

    pub fn host(&self) -> WsHost<'_> {
        WsHost {
            root: self.top.0.clone(),
            state: self.top.0.join("lib/arca-ws"),
            devices: self.rbd.devices.clone(),
            blocks: self.rbd.blocks.clone(),
            boot: self.top.0.join("boot_id"),
            volumes: &self.rbd,
        }
    }

    pub fn reboot(&self) {
        fs::write(self.top.0.join("boot_id"), format!("{}\n", boot_n(2))).expect("boot");
    }

    pub fn state_dir(&self) -> PathBuf {
        self.top.0.join("lib/arca-ws")
    }

    pub fn claims(&self) -> PathBuf {
        self.state_dir().join("run")
    }

    pub fn claim_path(&self, svc: &str) -> PathBuf {
        self.claims().join(format!("{svc}.json"))
    }

    pub fn claim(&self, svc: &str) -> Option<Value> {
        let text = fs::read_to_string(self.claim_path(svc)).ok()?;
        Some(serde_json::from_str(&text).expect("a claim"))
    }

    pub fn token(&self, svc: &str) -> String {
        self.claim(svc).expect("claim")["mapToken"]
            .as_str()
            .expect("token")
            .to_string()
    }

    pub fn fence(&self, svc: &str) -> Value {
        self.claim(svc)
            .map_or(Value::Null, |claim| claim["fence"].clone())
    }

    pub fn fence_token(&self, svc: &str) -> String {
        self.fence(svc)["token"]
            .as_str()
            .expect("a fence token")
            .to_string()
    }

    pub fn map(&self, svc: &str) -> Result<Value, String> {
        ws_map(&self.host(), svc, 1, "incus", &image(svc)).map(json)
    }

    pub fn unmap(&self, svc: &str) -> Result<Value, String> {
        ws_unmap(&self.host(), svc).map(json)
    }

    pub fn release(&self, svc: &str, generation: u64, token: &str) -> Result<Value, String> {
        ws_release(&self.host(), svc, generation, token).map(json)
    }

    pub fn forget(&self, svc: &str, token: &str) -> Result<Value, String> {
        ws_forget(&self.host(), svc, token).map(json)
    }

    pub fn sweep(&self) -> Result<Value, String> {
        ws_sweep(&self.host()).map(json)
    }

    /// `ws-state` of workspace `svc`'s volume, incarnation 1.
    pub fn state(&self, svc: &str) -> Result<Value, String> {
        ws_state(&self.host(), svc, "incus", &image(svc)).map(json)
    }

    /// Every command of workspace `svc` but its state is refused, with no `rbd` step and no removal.
    pub fn all_refuse(&self, svc: &str, case: &str) {
        let (calls, removed) = (self.rbd.calls().len(), self.rbd.removed());
        assert!(self.map(svc).is_err(), "{case}: map");
        assert!(self.unmap(svc).is_err(), "{case}: unmap");
        assert!(
            self.release(svc, 1, &no_token()).is_err(),
            "{case}: release"
        );
        assert!(self.forget(svc, &no_token()).is_err(), "{case}: forget");
        let maps = self.rbd.calls()[calls..]
            .iter()
            .filter(|call| call.starts_with("map") || call.starts_with("remove"))
            .count();
        assert_eq!(maps, 0, "{case}: a map or a removal");
        assert_eq!(self.rbd.removed(), removed, "{case}: removed");
    }

    /// A map whose helper dies right after `rbd` mapped: its claim names no mapping.
    pub fn crashed_map(&self, svc: &str) {
        self.rbd.world().crash = true;
        let died = catch_unwind(AssertUnwindSafe(|| self.map(svc)));
        self.rbd.world().crash = false;
        assert!(died.is_err(), "the map's helper did not die: {died:?}");
    }

    /// A map whose helper dies before `rbd` runs: a pending claim, nothing mapped.
    pub fn map_dies_before_rbd(&self, svc: &str) {
        self.rbd.world().before_map = Some(Box::new(|_: &FakeRbd| {
            panic!("the helper died before rbd mapped");
        }));
        let died = catch_unwind(AssertUnwindSafe(|| self.map(svc)));
        assert!(died.is_err(), "the map's helper did not die: {died:?}");
    }

    /// Runs `step` and swallows the helper's death in it.
    pub fn dies(&self, step: impl FnOnce() -> Result<Value, String>) {
        let died = catch_unwind(AssertUnwindSafe(step));
        assert!(died.is_err(), "the helper did not die: {died:?}");
    }

    /// After the kernel removed: an unrelated mapping at the freed number whose option string cannot be read, so the
    /// next inventory fails until [`Lab::heal`].
    pub fn unreadable_after_remove(&self) {
        self.rbd.world().after_remove = Some(Box::new(|rbd: &FakeRbd| {
            let (id, _) = rbd.add(UNRELATED, None, false);
            fs::remove_file(rbd.devices.join(format!("{id}/config_info"))).expect("config");
        }));
    }

    pub fn heal(&self) {
        for entry in fs::read_dir(&self.rbd.devices).expect("devices") {
            let config = entry.expect("entry").path().join("config_info");
            if !config.exists() {
                fs::write(&config, "192.0.2.1:6789 name=incus incus x -\n").expect("config");
            }
        }
    }
}

fn json(answer: String) -> Value {
    serde_json::from_str(&answer).expect("json")
}

/// Makes a FIFO.
pub fn fifo(path: &Path) {
    rustix::fs::mknodat(
        rustix::fs::CWD,
        path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("fifo");
}

/// Waits until a process waits for the lock on `path` (`/proc/locks` lists it with `->`).
pub fn wait_for_a_waiter(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt as _;
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    let inode = meta.ino().to_string();
    let until = Instant::now() + Duration::from_secs(20);
    loop {
        let locks = fs::read_to_string("/proc/locks").expect("locks");
        let waiting = locks.lines().any(|line| {
            line.contains("->")
                && line.split_whitespace().any(|field| {
                    field.matches(':').count() == 2 && field.rsplit(':').next() == Some(&inode)
                })
        });
        if waiting {
            return true;
        }
        if Instant::now() >= until {
            return false;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}
