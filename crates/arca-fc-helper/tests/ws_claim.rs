//! The workspace volume claim (`ws-map`, `ws-unmap`, `ws-sweep`, `ws-release`, `ws-state`, `ws-forget`) on a fake
//! host: a temp state folder, a fake kernel mapping list with each mapping's option string, a fake `rbd` and scripted
//! kernel events ([`FakeRbd`]); and the real `rbd` adapter against a stub `rbd` and fake sysfs and proc trees. No test
//! maps, opens or unmaps a real device. Every name here is made up.

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::{Duration, Instant};

use arca_fc_helper::Command;
use arca_fc_helper::ws_claim::{
    Drained, ImageInfo, LOCK_WAIT, Pin, RbdTool, Refusal, TOKEN_OPTION, Volumes, Watch, WsHost,
    map_tokens, parse_uevent, ws_forget, ws_map, ws_release, ws_state, ws_sweep, ws_unmap,
};
use serde_json::{Value, json};

const BOOT: &str = "00000000-0000-4000-8000-000000000001";
const NEXT_BOOT: &str = "00000000-0000-4000-8000-000000000002";
const UNRELATED: &str = "custom_arcak-t-abcdefgh_web-test-1.block";
const ID: &str = "c0ffee01";

/// A made-up 32-hex value, built at run time so the source carries no secret-shaped literal.
fn hex32(cell: &'static OnceLock<String>, half: &str) -> &'static str {
    cell.get_or_init(|| half.repeat(2))
}

fn svc_id() -> &'static str {
    static CELL: OnceLock<String> = OnceLock::new();
    hex32(&CELL, "0123456789abcdef")
}

fn other_id() -> &'static str {
    static CELL: OnceLock<String> = OnceLock::new();
    hex32(&CELL, "fedcba9876543210")
}

fn no_token() -> &'static str {
    static CELL: OnceLock<String> = OnceLock::new();
    hex32(&CELL, "0000000000000000")
}

fn image(svc: &str) -> String {
    format!("custom_arcak-t-abcdefgh_ws-{svc}.block")
}

static SCRATCH: AtomicU64 = AtomicU64::new(0);

/// A private folder under the temp folder, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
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

type Hook = Box<dyn FnOnce(&FakeRbd) + Send>;

/// How the fake `rbd` map ends.
#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum MapEnd {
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
struct World {
    /// The last disk sequence number the fake kernel gave.
    seq: u64,
    /// Image id and whether its exclusive lock is enabled, by image; any other is `ID`, enabled.
    images: BTreeMap<String, (String, bool)>,
    calls: Vec<String>,
    /// Each removal the helper asked for and the kernel did: the number and the disk sequence number.
    removed: Vec<(u32, u64)>,
    /// The kernel's `remove` events, in order.
    events: Vec<(u32, Option<u64>)>,
    /// Removals send no event.
    lose_events: bool,
    /// The event socket overflowed.
    overflow: bool,
    map_end: MapEnd,
    /// The helper dies right after `rbd` mapped.
    crash: bool,
    /// A child holding the host lock, as an `rbd` that outlives its helper: it waits on this FIFO.
    child_fifo: Option<PathBuf>,
    child: Option<Child>,
    /// The map waits here: it says it has begun, then waits to be let go.
    gate: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
    /// Runs at the start of the map, as another mapper would.
    before_map: Option<Hook>,
    /// Runs inside the pin, after the device is held.
    during_pin: Option<Hook>,
    /// The disk sequence number the held device answers, when not the listed one.
    pin_diskseq: Option<u64>,
    pin_fails: bool,
    /// The next removal's refusal.
    refuse: Option<Refusal>,
    /// A removal the kernel acknowledges but that leaves the mapping.
    stuck: bool,
    /// Runs right after a removal.
    after_remove: Option<Hook>,
    /// The helper dies inside the removal: before the kernel removes (false) or after (true).
    die_in_remove: Option<bool>,
    /// The next sync of the claims' folder, after a claim was renamed into it, fails.
    sync_fails: bool,
}

/// An image's id: its own unless set; every workspace image of `svc_id()`'s, any tenant, is `ID`, every other image has
/// one of its own (Ceph gives each image its own id).
fn id_of(world: &World, image: &str) -> String {
    if let Some((id, _)) = world.images.get(image) {
        return id.clone();
    }
    if image.ends_with(&format!("_ws-{}.block", svc_id())) {
        return ID.to_string();
    }
    let hash = image.bytes().fold(0x811c_9dc5_u32, |hash, byte| {
        (hash ^ u32::from(byte)).wrapping_mul(0x0100_0193)
    });
    format!("{hash:08x}")
}

/// The fake kernel's mapping list (sysfs), its events, and a fake `rbd`.
struct FakeRbd {
    devices: PathBuf,
    blocks: PathBuf,
    world: Mutex<World>,
}

impl FakeRbd {
    fn world(&self) -> std::sync::MutexGuard<'_, World> {
        self.world
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// A new mapping of `image` at the lowest free number, holding `token` if any.
    fn add(&self, image: &str, token: Option<&str>, ro: bool) -> (u32, u64) {
        let id = (0..)
            .find(|id: &u32| !self.devices.join(id.to_string()).exists())
            .expect("a free number");
        self.add_at(id, image, token, ro)
    }

    fn add_at(&self, id: u32, image: &str, token: Option<&str>, ro: bool) -> (u32, u64) {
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
    fn drop_mapping(&self, id: u32) {
        let diskseq = self.diskseq(id);
        fs::remove_dir_all(self.devices.join(id.to_string())).expect("mapping");
        fs::remove_dir_all(self.blocks.join(format!("rbd{id}"))).expect("block");
        let mut world = self.world();
        if !world.lose_events {
            world.events.push((id, diskseq));
        }
    }

    fn diskseq(&self, id: u32) -> Option<u64> {
        let path = self.blocks.join(format!("rbd{id}")).join("diskseq");
        fs::read_to_string(path)
            .ok()
            .map(|text| text.trim().parse().expect("diskseq"))
    }

    fn image_at(&self, id: u32) -> Option<String> {
        let path = self.devices.join(id.to_string()).join("name");
        fs::read_to_string(path)
            .ok()
            .map(|text| text.trim().to_string())
    }

    fn removed(&self) -> Vec<(u32, u64)> {
        self.world().removed.clone()
    }

    fn calls(&self) -> Vec<String> {
        self.world().calls.clone()
    }
}

struct FakeWatch<'a> {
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

    fn sync_claims(&self, claims: BorrowedFd<'_>) -> Result<(), String> {
        if std::mem::take(&mut self.world().sync_fails) {
            return Err("Input/output error (os error 5)".to_string());
        }
        rustix::fs::fsync(claims).map_err(|error| error.to_string())
    }
}

struct Lab {
    top: Scratch,
    rbd: FakeRbd,
}

impl Lab {
    fn new() -> Self {
        let top = Scratch::new();
        let (devices, blocks) = (top.0.join("sys/bus/rbd/devices"), top.0.join("sys/block"));
        fs::create_dir_all(&devices).expect("devices");
        fs::create_dir_all(&blocks).expect("blocks");
        fs::create_dir(top.0.join("lib")).expect("lib");
        fs::set_permissions(top.0.join("lib"), fs::Permissions::from_mode(0o755)).expect("mode");
        fs::write(top.0.join("boot_id"), format!("{BOOT}\n")).expect("boot");
        let rbd = FakeRbd {
            devices,
            blocks,
            world: Mutex::new(World::default()),
        };
        Self { top, rbd }
    }

    fn host(&self) -> WsHost<'_> {
        WsHost {
            root: self.top.0.clone(),
            state: self.top.0.join("lib/arca-ws"),
            devices: self.rbd.devices.clone(),
            blocks: self.rbd.blocks.clone(),
            boot: self.top.0.join("boot_id"),
            volumes: &self.rbd,
        }
    }

    fn reboot(&self) {
        fs::write(self.top.0.join("boot_id"), format!("{NEXT_BOOT}\n")).expect("boot");
    }

    fn claims(&self) -> PathBuf {
        self.top.0.join("lib/arca-ws/run")
    }

    fn claim_path(&self, svc: &str) -> PathBuf {
        self.claims().join(format!("{svc}.json"))
    }

    fn claim(&self, svc: &str) -> Option<Value> {
        let text = fs::read_to_string(self.claim_path(svc)).ok()?;
        Some(serde_json::from_str(&text).expect("a claim"))
    }

    fn token(&self, svc: &str) -> String {
        self.claim(svc).expect("claim")["mapToken"]
            .as_str()
            .expect("token")
            .to_string()
    }

    fn fence(&self, svc: &str) -> Value {
        self.claim(svc).expect("claim")["fence"].clone()
    }

    fn fence_token(&self, svc: &str) -> String {
        self.fence(svc)["token"]
            .as_str()
            .expect("a fence token")
            .to_string()
    }

    fn map(&self, svc: &str) -> Result<Value, String> {
        ws_map(&self.host(), svc, 1, &image(svc))
            .map(|answer| serde_json::from_str(&answer).expect("json"))
    }

    fn unmap(&self, svc: &str) -> Result<Value, String> {
        ws_unmap(&self.host(), svc).map(|answer| serde_json::from_str(&answer).expect("json"))
    }

    fn release(&self, svc: &str, generation: u64, token: &str) -> Result<Value, String> {
        ws_release(&self.host(), svc, generation, token)
            .map(|answer| serde_json::from_str(&answer).expect("json"))
    }

    fn forget(&self, svc: &str, token: &str) -> Result<Value, String> {
        ws_forget(&self.host(), svc, token)
            .map(|answer| serde_json::from_str(&answer).expect("json"))
    }

    fn state(&self, svc: &str) -> Value {
        serde_json::from_str(&ws_state(&self.host(), svc).expect("state")).expect("json")
    }

    /// A map whose helper dies right after `rbd` mapped: its claim names no mapping.
    fn crashed_map(&self, svc: &str) {
        self.rbd.world().crash = true;
        let died = catch_unwind(AssertUnwindSafe(|| self.map(svc)));
        self.rbd.world().crash = false;
        assert!(died.is_err(), "the map's helper did not die: {died:?}");
        let claim = self.claim(svc).expect("the claim published before the map");
        assert_eq!(
            (&claim["device"], &claim["diskseq"], &claim["fence"]),
            (&Value::Null, &Value::Null, &Value::Null)
        );
    }

    /// After the kernel removed: an unrelated mapping at the freed number whose option string cannot be read, so the
    /// next inventory fails until [`Lab::heal`].
    fn unreadable_after_remove(&self) {
        self.rbd.world().after_remove = Some(Box::new(|rbd: &FakeRbd| {
            let (id, _) = rbd.add(UNRELATED, None, false);
            fs::remove_file(rbd.devices.join(format!("{id}/config_info"))).expect("config");
        }));
    }

    fn heal(&self) {
        for entry in fs::read_dir(&self.rbd.devices).expect("devices") {
            let config = entry.expect("entry").path().join("config_info");
            if !config.exists() {
                fs::write(&config, "192.0.2.1:6789 name=incus incus x -\n").expect("config");
            }
        }
    }

    fn sweep(&self) -> Value {
        serde_json::from_str(&ws_sweep(&self.host()).expect("sweep")).expect("json")
    }

    /// Every command but the operator's refuses workspace `svc`, its claim and the mappings unchanged.
    fn all_refuse(&self, svc: &str, why: &str) {
        let before = (self.claim(svc), self.rbd.removed());
        assert!(self.map(svc).is_err(), "{why}: map");
        assert!(self.unmap(svc).is_err(), "{why}: unmap");
        assert!(self.release(svc, 1, no_token()).is_err(), "{why}: release");
        let swept = self.sweep();
        assert!(
            swept["swept"]
                .as_array()
                .expect("swept")
                .iter()
                .all(|entry| entry["svc"] != svc),
            "{why}: {swept}"
        );
        assert_eq!((self.claim(svc), self.rbd.removed()), before, "{why}");
    }
}

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(ToString::to_string).collect()
}

#[test]
fn a_map_takes_its_own_workspace_volume_only() {
    let token = "5a".repeat(16);
    let map = Command::WsMap {
        svc: svc_id().into(),
        generation: 3,
        image: image(svc_id()),
    };
    assert_eq!(
        Command::parse(&args(&["ws-map", svc_id(), "3", &image(svc_id())])),
        Ok(map.clone())
    );
    for command in [
        map,
        Command::WsUnmap {
            svc: svc_id().into(),
        },
        Command::WsSweep,
        Command::WsRelease {
            svc: svc_id().into(),
            generation: 3,
            token: token.clone(),
        },
        Command::WsState {
            svc: svc_id().into(),
        },
        Command::WsForget {
            svc: svc_id().into(),
            token: token.clone(),
        },
    ] {
        assert_eq!(Command::parse(&command.args()), Ok(command));
    }
    for foreign in [
        image(other_id()),
        UNRELATED.to_string(),
        format!("custom_arcak-t-ABCDEFGH_ws-{}.block", svc_id()),
        format!("custom_arcak-t-abcdefgh_ws-{}.block@snap", svc_id()),
        format!("other/custom_arcak-t-abcdefgh_ws-{}.block", svc_id()),
    ] {
        assert!(
            Command::parse(&args(&["ws-map", svc_id(), "3", &foreign])).is_err(),
            "{foreign}"
        );
    }
    for refused in [
        args(&["ws-unmap", &format!("../{}", &svc_id()[..29])]),
        args(&["ws-release", svc_id(), "3", "0123"]),
        args(&["ws-release", svc_id(), "3", &token.to_uppercase()]),
        args(&["ws-forget", svc_id()]),
        args(&["ws-state", svc_id(), &image(svc_id())]),
    ] {
        assert!(Command::parse(&refused).is_err(), "{refused:?}");
    }
    let lab = Lab::new();
    assert!(ws_map(&lab.host(), svc_id(), 1, &image(other_id())).is_err());
    assert_eq!(lab.rbd.calls(), Vec::<String>::new());
}

#[test]
fn a_map_binds_the_one_mapping_that_holds_its_token_and_answers_no_token() {
    let lab = Lab::new();
    // An unrelated mapping at 0: the map's own lands at 1.
    lab.rbd.add(UNRELATED, None, false);
    lab.rbd
        .world()
        .images
        .insert(image(svc_id()), ("c0ffee02".into(), false));
    let answer = lab.map(svc_id()).expect("map");
    assert_eq!(
        answer,
        json!({ "device": "/dev/rbd1", "diskseq": 2, "imageId": "c0ffee02", "generation": 1 })
    );
    let mine = image(svc_id());
    assert_eq!(
        lab.rbd.calls(),
        [
            format!("info {mine}"),
            format!("enable {mine}"),
            format!("info {mine}"),
            format!("map {mine}"),
            "pin 1".to_string(),
        ]
    );
    let claim = lab.claim(svc_id()).expect("claim");
    let token = lab.token(svc_id());
    assert_eq!(token.len(), 32);
    assert_eq!(
        claim,
        json!({
            "svc": svc_id(), "generation": 1, "image": mine, "imageId": "c0ffee02", "boot": BOOT,
            "mapToken": token, "device": 1, "diskseq": 2, "removing": null, "fence": null,
        })
    );
    assert!(!answer.to_string().contains(&token));
    let state = lab.top.0.join("lib/arca-ws");
    for (path, mode) in [
        (state.clone(), 0o700),
        (state.join("run"), 0o700),
        (state.join("ws.lock"), 0o600),
        (lab.claim_path(svc_id()), 0o600),
    ] {
        assert_eq!(
            fs::symlink_metadata(&path).expect("there").mode() & 0o777,
            mode,
            "{}",
            path.display()
        );
    }
    let files: Vec<_> = fs::read_dir(lab.claims())
        .expect("claims")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("name")
        })
        .collect();
    assert_eq!(files, [format!("{}.json", svc_id())]);
    // A live claim is the map's: a second map is refused before any rbd step.
    let calls = lab.rbd.calls().len();
    assert!(lab.map(svc_id()).unwrap_err().contains("live claim"));
    assert_eq!(lab.rbd.calls().len(), calls);
    assert_eq!(lab.rbd.removed(), []);
    let mut map_tokens = 0;
    for id in 0..2 {
        let config =
            fs::read_to_string(lab.rbd.devices.join(format!("{id}/config_info"))).expect("config");
        map_tokens += usize::from(config.contains(&token));
    }
    assert_eq!(map_tokens, 1);
}

/// Waits until a process waits for the lock on `path` (`/proc/locks` lists it with `->`).
fn wait_for_a_waiter(path: &Path) {
    let inode = fs::metadata(path).expect("lock").ino().to_string();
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
            return;
        }
        assert!(
            Instant::now() < until,
            "nothing waited on the host lock: {locks}"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn two_maps_of_one_workspace_at_once_have_one_winner() {
    let lab = Lab::new();
    let (begun, begun_rx) = mpsc::channel();
    let (go, go_rx) = mpsc::channel();
    lab.rbd.world().gate = Some((begun, go_rx));
    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(|| lab.map(svc_id()));
        begun_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the first map reaches rbd holding the host lock");
        let second = scope.spawn(|| ws_map(&lab.host(), svc_id(), 2, &image(svc_id())));
        wait_for_a_waiter(&lab.top.0.join("lib/arca-ws/ws.lock"));
        go.send(()).expect("go");
        (first.join().expect("first"), second.join().expect("second"))
    });
    assert_eq!(first.expect("the first wins")["device"], "/dev/rbd0");
    assert!(second.expect_err("one winner").contains("live claim"));
    let maps = lab
        .rbd
        .calls()
        .iter()
        .filter(|call| call.starts_with("map"))
        .count();
    assert_eq!(maps, 1);
    assert_eq!(lab.claim(svc_id()).expect("claim")["generation"], 1);
}

#[test]
fn a_mapping_after_the_map_that_is_not_the_one_claimed_is_a_hard_anomaly_and_nothing_is_removed() {
    for (case, end, reason) in [
        (
            "no mapping holds the token",
            MapEnd::Untagged,
            "token_missing",
        ),
        ("two mappings hold the token", MapEnd::Twice, "token_twice"),
        (
            "the mapping is read-only",
            MapEnd::ReadOnly,
            "bad_attributes",
        ),
        (
            "a concurrent read-only map of the image",
            MapEnd::Maps,
            "extra_mapping",
        ),
    ] {
        let lab = Lab::new();
        lab.rbd.world().map_end = end;
        if case.starts_with("a concurrent") {
            // Another mapper's read-only map lands first, at the number `rbd` would print.
            lab.rbd.world().before_map = Some(Box::new(|rbd: &FakeRbd| {
                rbd.add(&image(svc_id()), None, true);
            }));
        }
        let refused = lab.map(svc_id()).expect_err(case);
        assert!(refused.contains("hard_anomaly"), "{case}: {refused}");
        let fence = lab.fence(svc_id());
        assert_eq!(
            (&fence["kind"], &fence["reason"]),
            (&json!("hard_anomaly"), &json!(reason)),
            "{case}"
        );
        let claim = lab.claim(svc_id()).expect("claim");
        assert_eq!(
            (&claim["device"], &claim["diskseq"]),
            (&Value::Null, &Value::Null)
        );
        assert_eq!(lab.rbd.removed(), [], "{case}");
        assert!(lab.rbd.image_at(0).is_some(), "{case}");
        assert_eq!(lab.state(svc_id())["state"], "anomaly", "{case}");
        lab.all_refuse(svc_id(), case);
    }
}

#[test]
fn a_mapping_of_the_image_before_the_map_is_a_lasting_hard_anomaly() {
    let lab = Lab::new();
    // Another mapper's plain map of the image, made first and with no token.
    let (id, _) = lab.rbd.add(&image(svc_id()), None, false);
    let refused = lab.map(svc_id()).expect_err("mapped already");
    assert!(refused.contains("no claim of the helper"), "{refused}");
    assert!(lab.rbd.calls().is_empty(), "no rbd step");
    let fence = lab.fence(svc_id());
    assert_eq!(fence["reason"], "claimless_mapping");
    assert_eq!(fence["seen"]["device"], id);
    // It lasts after the mapping is gone: never answered absent without the operator.
    lab.rbd.drop_mapping(id);
    assert_eq!(lab.state(svc_id())["state"], "anomaly");
    lab.all_refuse(svc_id(), "a pre-map mapping");
    let token = lab.fence_token(svc_id());
    assert_eq!(
        lab.forget(svc_id(), &token),
        Ok(json!({ "forgotten": svc_id() }))
    );
    assert_eq!(lab.state(svc_id())["state"], "absent");
    assert_eq!(lab.map(svc_id()).expect("map")["device"], "/dev/rbd0");
}

#[test]
fn a_failed_map_is_settled_by_the_inventory() {
    // Nothing mapped: withdrawn, the token kept out of the error.
    let lab = Lab::new();
    lab.rbd.add(UNRELATED, None, false);
    lab.rbd.world().map_end = MapEnd::FailsBefore;
    let refused = lab.map(svc_id()).expect_err("failed");
    assert!(
        refused.contains("<map token>") && refused.contains("map failed"),
        "{refused}"
    );
    assert_eq!(lab.claim(svc_id()), None);
    assert_eq!(lab.state(svc_id())["state"], "absent");
    assert_eq!(lab.rbd.image_at(0).as_deref(), Some(UNRELATED));
    // Another mapper maps the image while the map fails: a lasting hard anomaly, never absent.
    let lab = Lab::new();
    lab.rbd.world().map_end = MapEnd::FailsBefore;
    lab.rbd.world().before_map = Some(Box::new(|rbd: &FakeRbd| {
        rbd.add(&image(svc_id()), None, false);
    }));
    assert!(
        lab.map(svc_id())
            .expect_err("failed")
            .contains("hard_anomaly")
    );
    assert_eq!(lab.fence(svc_id())["reason"], "foreign_mapping");
    assert_eq!(lab.state(svc_id())["state"], "anomaly");
    lab.rbd.drop_mapping(0);
    assert_eq!(lab.state(svc_id())["state"], "anomaly");
    assert_eq!(lab.rbd.removed(), []);
    // rbd fails after the kernel made the mapping: the map's own, a crash orphan, never bound.
    let lab = Lab::new();
    lab.rbd.world().map_end = MapEnd::FailsAfter;
    assert!(
        lab.map(svc_id())
            .expect_err("failed")
            .contains("udev wait failed")
    );
    let fence = lab.fence(svc_id());
    assert_eq!(
        (&fence["kind"], &fence["reason"], &fence["seen"]),
        (
            &json!("crash_orphan"),
            &json!("map_failed_after_add"),
            &json!({ "device": 0, "diskseq": 1 })
        )
    );
    assert_eq!(lab.claim(svc_id()).expect("claim")["device"], Value::Null);
    assert_eq!(lab.state(svc_id())["state"], "fenced");
    lab.rbd.world().map_end = MapEnd::Maps;
    let token = lab.fence_token(svc_id());
    assert_eq!(
        lab.release(svc_id(), 1, &token),
        Ok(json!({ "released": svc_id(), "unmapped": "/dev/rbd0" }))
    );
    assert_eq!(lab.rbd.removed(), [(0, 1)]);
}

#[test]
fn a_mapping_that_changes_while_it_is_held_is_refused() {
    // While a map's mapping is held: its token rewritten, or the handle's disk sequence number not the listed one.
    for case in ["token", "diskseq"] {
        let lab = Lab::new();
        if case == "token" {
            lab.rbd.world().during_pin = Some(Box::new(|rbd: &FakeRbd| {
                let config = rbd.devices.join("0/config_info");
                fs::write(&config, "192.0.2.1:6789 name=incus incus x -\n").expect("config");
            }));
        } else {
            lab.rbd.world().pin_diskseq = Some(99);
        }
        assert!(
            lab.map(svc_id())
                .expect_err(case)
                .contains("changed_under_pin"),
            "{case}"
        );
        assert_eq!(lab.rbd.removed(), []);
    }
    // While an unmap holds it: the mapping replaced by another image's at the same number. That one is left alone.
    let lab = Lab::new();
    lab.map(svc_id()).expect("map");
    lab.rbd.world().during_pin = Some(Box::new(|rbd: &FakeRbd| {
        rbd.drop_mapping(0);
        rbd.add_at(0, UNRELATED, None, false);
    }));
    let refused = lab.unmap(svc_id()).expect_err("changed");
    assert!(refused.contains("changed_under_pin"), "{refused}");
    assert_eq!(lab.rbd.removed(), []);
    assert!(!lab.rbd.calls().contains(&"remove 0".to_string()));
    assert_eq!(lab.rbd.image_at(0).as_deref(), Some(UNRELATED));
    assert_eq!(lab.fence(svc_id())["kind"], "hard_anomaly");
}

#[test]
fn a_held_device_is_in_use_and_the_unmap_retries_with_the_number_alone() {
    let lab = Lab::new();
    lab.map(svc_id()).expect("map");
    let diskseq = lab.rbd.diskseq(0).expect("mapped");
    lab.rbd.world().refuse = Some(Refusal::Busy);
    let refused = lab.unmap(svc_id()).expect_err("busy");
    assert!(
        refused.contains("in use") && refused.contains("pids [4242]"),
        "{refused}"
    );
    let claim = lab.claim(svc_id()).expect("kept");
    assert_eq!(
        (&claim["device"], &claim["removing"]),
        (&json!(0), &Value::Null)
    );
    assert_eq!(claim["fence"]["kind"], "in_use");
    assert_eq!(lab.rbd.image_at(0), Some(image(svc_id())));
    // In use: a map, a sweep and a release are refused; the unmap retries.
    assert!(lab.map(svc_id()).is_err());
    assert!(
        lab.release(svc_id(), 1, &lab.fence_token(svc_id()))
            .expect_err("in use")
            .contains("not that crash_orphan")
    );
    assert_eq!(lab.sweep()["fenced"][0]["fence"]["kind"], "in_use");
    assert_eq!(lab.unmap(svc_id()), Ok(json!({ "unmapped": "/dev/rbd0" })));
    assert_eq!(lab.rbd.removed(), [(0, diskseq)]);
    let calls = lab.rbd.calls();
    assert_eq!(calls[calls.len() - 2..], ["pin 0", "remove 0"]);
    assert_eq!(lab.claim(svc_id()), None);
    assert_eq!(lab.state(svc_id())["state"], "absent");
    // No claim: nothing touched, nothing written.
    let calls = lab.rbd.calls().len();
    assert_eq!(lab.unmap(svc_id()), Ok(json!({ "unmapped": null })));
    assert_eq!(lab.rbd.calls().len(), calls);
    assert_eq!(fs::read_dir(lab.claims()).expect("claims").count(), 0);
    // A removal the kernel finds gone, or already under way: a hard anomaly.
    for (refusal, reason) in [
        (Refusal::Gone, "removed_by_other"),
        (Refusal::InProgress, "remove_in_progress"),
    ] {
        let lab = Lab::new();
        lab.map(svc_id()).expect("map");
        lab.rbd.world().refuse = Some(refusal);
        assert!(lab.unmap(svc_id()).is_err());
        assert_eq!(lab.fence(svc_id())["reason"], reason);
        lab.all_refuse(svc_id(), reason);
    }
}

#[test]
fn a_removal_needs_its_own_event_and_no_trace_of_the_image() {
    type Setup = fn(&Lab);
    /// A withdrawal, or the fence kind and reason.
    type Outcome = Result<&'static str, (&'static str, &'static str)>;
    let cases: [(&str, Setup, Outcome); 7] = [
        ("the kernel's own event", |_| {}, Ok("withdrawn")),
        (
            "the number reused by an unrelated image",
            |lab| {
                lab.rbd.world().after_remove = Some(Box::new(|rbd: &FakeRbd| {
                    rbd.add_at(0, UNRELATED, None, false);
                }));
            },
            Ok("withdrawn"),
        ),
        (
            "another lifetime made and removed at the number",
            |lab| {
                lab.rbd.world().after_remove = Some(Box::new(|rbd: &FakeRbd| {
                    rbd.add_at(0, UNRELATED, None, false);
                    rbd.drop_mapping(0);
                }));
            },
            Err(("hard_anomaly", "remove_of_other_lifetime")),
        ),
        (
            "the event socket overflowed",
            |lab| lab.rbd.world().overflow = true,
            Err(("crash_orphan", "removal_unconfirmed")),
        ),
        (
            "no event came",
            |lab| lab.rbd.world().lose_events = true,
            Err(("crash_orphan", "removal_unconfirmed")),
        ),
        (
            "the token is still mapped",
            |lab| lab.rbd.world().stuck = true,
            Err(("hard_anomaly", "still_mapped")),
        ),
        (
            "an untagged mapping of the image after the removal",
            |lab| {
                lab.rbd.world().after_remove = Some(Box::new(|rbd: &FakeRbd| {
                    rbd.add(&image(svc_id()), None, true);
                }));
            },
            Err(("hard_anomaly", "foreign_mapping")),
        ),
    ];
    for (case, setup, expected) in cases {
        let lab = Lab::new();
        lab.map(svc_id()).expect("map");
        let diskseq = lab.rbd.diskseq(0).expect("mapped");
        setup(&lab);
        let unmapped = lab.unmap(svc_id());
        assert_eq!(lab.rbd.removed(), [(0, diskseq)], "{case}");
        match expected {
            Ok(_) => {
                assert_eq!(unmapped, Ok(json!({ "unmapped": "/dev/rbd0" })), "{case}");
                assert_eq!(lab.claim(svc_id()), None, "{case}");
                assert_eq!(lab.state(svc_id())["state"], "absent", "{case}");
            }
            Err((kind, reason)) => {
                assert!(unmapped.is_err(), "{case}");
                let claim = lab.claim(svc_id()).expect(case);
                assert_eq!(
                    (&claim["fence"]["kind"], &claim["fence"]["reason"]),
                    (&json!(kind), &json!(reason)),
                    "{case}"
                );
                assert_eq!(
                    (&claim["device"], &claim["removing"]),
                    (&Value::Null, &Value::Null),
                    "{case}: a fence holds no proven lifetime"
                );
                assert_ne!(lab.state(svc_id())["state"], "absent", "{case}");
                assert_eq!(lab.rbd.removed().len(), 1, "{case}: nothing else removed");
            }
        }
    }
}

#[test]
fn a_crash_orphan_is_only_released_with_its_boot_generation_and_token() {
    let lab = Lab::new();
    lab.rbd.add(UNRELATED, None, false);
    lab.crashed_map(svc_id());
    let diskseq = lab.rbd.diskseq(1).expect("the crashed map's mapping");
    // The sweep proves it the map's own and fences it; it unmaps nothing.
    let swept = lab.sweep();
    assert_eq!(swept["swept"], json!([]));
    let fence = &swept["fenced"][0]["fence"];
    assert_eq!(
        (&fence["kind"], &fence["reason"], &fence["seen"]),
        (
            &json!("crash_orphan"),
            &json!("map_interrupted"),
            &json!({ "device": 1, "diskseq": diskseq })
        )
    );
    assert!(!swept.to_string().contains(&lab.token(svc_id())));
    assert_eq!(lab.rbd.removed(), []);
    let token = lab.fence_token(svc_id());
    assert_eq!(lab.state(svc_id())["fence"]["token"], token);
    // Wrong token, other generation, after a reboot (same number and disk sequence number listed): refused.
    for (case, generation, offered) in [
        ("another token", 1, no_token().to_string()),
        ("another generation", 2, token.clone()),
    ] {
        assert!(
            lab.release(svc_id(), generation, &offered).is_err(),
            "{case}"
        );
    }
    lab.reboot();
    assert!(lab.release(svc_id(), 1, &token).is_err(), "another boot");
    fs::write(lab.top.0.join("boot_id"), format!("{BOOT}\n")).expect("boot");
    assert!(lab.map(svc_id()).is_err() && lab.unmap(svc_id()).is_err());
    assert_eq!(lab.rbd.removed(), []);
    // Busy: it stays a crash orphan with the same token, and a later release removes it.
    lab.rbd.world().refuse = Some(Refusal::Busy);
    assert!(
        lab.release(svc_id(), 1, &token)
            .expect_err("busy")
            .contains("in use")
    );
    assert_eq!(
        (
            lab.fence(svc_id())["kind"].clone(),
            lab.fence_token(svc_id())
        ),
        (json!("crash_orphan"), token.clone())
    );
    assert_eq!(
        lab.release(svc_id(), 1, &token),
        Ok(json!({ "released": svc_id(), "unmapped": "/dev/rbd1" }))
    );
    assert_eq!(lab.rbd.removed(), [(1, diskseq)]);
    assert_eq!(lab.claim(svc_id()), None);
    assert_eq!(lab.rbd.image_at(0).as_deref(), Some(UNRELATED));
    assert_eq!(lab.sweep(), json!({ "swept": [], "fenced": [] }));
}

#[test]
fn a_pending_claim_is_withdrawn_only_when_nothing_of_its_image_is_mapped() {
    // The map never ran: withdrawn.
    let lab = Lab::new();
    lab.rbd.world().before_map = Some(Box::new(|_: &FakeRbd| {
        panic!("the helper died before rbd mapped");
    }));
    assert!(catch_unwind(AssertUnwindSafe(|| lab.map(svc_id()))).is_err());
    assert!(lab.claim(svc_id()).is_some());
    assert_eq!(
        lab.sweep(),
        json!({ "swept": [{ "svc": svc_id(), "unmapped": null }], "fenced": [] })
    );
    assert_eq!(lab.claim(svc_id()), None);
    // Its mapping unmapped by someone else and the image mapped again without the token, at the same number: not
    // its own, never adopted.
    let lab = Lab::new();
    lab.crashed_map(svc_id());
    lab.rbd.drop_mapping(0);
    lab.rbd.add_at(0, &image(svc_id()), None, false);
    assert_eq!(
        lab.sweep()["fenced"][0]["fence"]["reason"],
        "foreign_mapping"
    );
    assert_eq!(lab.rbd.removed(), []);
    assert_eq!(lab.rbd.image_at(0), Some(image(svc_id())));
    assert_eq!(lab.state(svc_id())["state"], "anomaly");
    lab.all_refuse(svc_id(), "a foreign remap");
    // A failed publication while the mapping was held: the claim stays pending, and the sweep proves it the map's.
    let lab = Lab::new();
    let stage = lab.claims().join(format!(".{}.part", svc_id()));
    let fifo = stage.clone();
    lab.rbd.world().during_pin = Some(Box::new(move |_: &FakeRbd| {
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .expect("fifo");
    }));
    assert!(
        lab.map(svc_id())
            .expect_err("publication")
            .contains("stays pending")
    );
    assert_eq!(lab.claim(svc_id()).expect("pending")["device"], Value::Null);
    fs::remove_file(&stage).expect("stage");
    assert_eq!(lab.sweep()["fenced"][0]["fence"]["kind"], "crash_orphan");
    assert_eq!(lab.rbd.removed(), []);
}

#[test]
fn a_removal_cut_short_is_finished_or_fenced_never_withdrawn_blind() {
    // The helper died before the kernel removed: the token is still mapped, so the sweep finishes it.
    let lab = Lab::new();
    lab.map(svc_id()).expect("map");
    lab.rbd.world().die_in_remove = Some(false);
    assert!(catch_unwind(AssertUnwindSafe(|| lab.unmap(svc_id()))).is_err());
    assert_eq!(
        lab.claim(svc_id()).expect("marked")["removing"],
        json!({ "device": 0, "diskseq": 1 })
    );
    assert_eq!(
        lab.sweep(),
        json!({ "swept": [{ "svc": svc_id(), "unmapped": "/dev/rbd0" }], "fenced": [] })
    );
    assert_eq!(lab.rbd.removed(), [(0, 1)]);
    assert_eq!(lab.claim(svc_id()), None);
    // The helper died after the kernel removed: neither the token nor the image is mapped (an unrelated image may
    // reuse the number), so whether the removed mapping was its own is unknown: a crash orphan, with the alert.
    for reuse in [false, true] {
        let lab = Lab::new();
        lab.map(svc_id()).expect("map");
        lab.rbd.world().die_in_remove = Some(true);
        assert!(catch_unwind(AssertUnwindSafe(|| lab.unmap(svc_id()))).is_err());
        if reuse {
            lab.rbd.add_at(0, UNRELATED, None, false);
        }
        let refused = lab.unmap(svc_id()).expect_err("unconfirmed");
        assert!(refused.contains("may not have been its own"), "{refused}");
        let fence = lab.fence(svc_id());
        assert_eq!(
            (&fence["kind"], &fence["reason"], &fence["seen"]),
            (
                &json!("crash_orphan"),
                &json!("removal_unconfirmed"),
                &json!({ "device": 0, "diskseq": 1 })
            )
        );
        assert_eq!(lab.rbd.removed(), [(0, 1)]);
        assert_ne!(lab.state(svc_id())["state"], "absent");
        if reuse {
            assert_eq!(lab.rbd.image_at(0).as_deref(), Some(UNRELATED));
        }
    }
    // The helper died after the kernel removed and an untagged mapping of the image is there now: a hard anomaly.
    let lab = Lab::new();
    lab.map(svc_id()).expect("map");
    lab.rbd.world().die_in_remove = Some(true);
    assert!(catch_unwind(AssertUnwindSafe(|| lab.unmap(svc_id()))).is_err());
    lab.rbd.add(&image(svc_id()), None, true);
    assert_eq!(
        lab.sweep()["fenced"][0]["fence"]["reason"],
        "foreign_mapping"
    );
    assert_eq!(lab.state(svc_id())["state"], "anomaly");
    assert_eq!(lab.rbd.removed(), [(0, 1)]);
}

/// Makes a FIFO.
fn fifo(path: &Path) {
    rustix::fs::mknodat(
        rustix::fs::CWD,
        path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("fifo");
}

#[test]
fn an_rbd_that_outlives_its_helper_keeps_the_host_lock_until_it_ends() {
    let lab = Lab::new();
    let pipe = lab.top.0.join("hold");
    fifo(&pipe);
    {
        let mut world = lab.rbd.world();
        world.child_fifo = Some(pipe.clone());
        world.crash = true;
    }
    assert!(catch_unwind(AssertUnwindSafe(|| lab.map(svc_id()))).is_err());
    lab.rbd.world().crash = false;
    let swept = std::thread::scope(|scope| {
        let sweep = scope.spawn(|| ws_sweep(&lab.host()));
        wait_for_a_waiter(&lab.top.0.join("lib/arca-ws/ws.lock"));
        assert!(!sweep.is_finished(), "the sweep waits for the map's rbd");
        // The map's rbd ends.
        drop(
            fs::OpenOptions::new()
                .write(true)
                .open(&pipe)
                .expect("writer"),
        );
        sweep.join().expect("sweep")
    });
    let mut child = lab.rbd.world().child.take().expect("child");
    child.wait().expect("reaped");
    let swept: Value = serde_json::from_str(&swept.expect("sweep")).expect("json");
    assert_eq!(swept["fenced"][0]["fence"]["kind"], "crash_orphan");
    assert_eq!(lab.rbd.removed(), []);
}

#[test]
fn unrelated_mappings_reused_numbers_and_other_boots_unmap_nothing() {
    // Unrelated and other workspaces' claimless mappings: no command of this workspace touches them.
    let lab = Lab::new();
    lab.rbd.add(UNRELATED, None, false);
    lab.rbd.add(&image(other_id()), None, false);
    lab.map(svc_id()).expect("map");
    assert_eq!(lab.sweep(), json!({ "swept": [], "fenced": [] }));
    assert_eq!(lab.unmap(svc_id()), Ok(json!({ "unmapped": "/dev/rbd2" })));
    assert_eq!(lab.rbd.removed(), [(2, 3)]);
    assert_eq!(lab.rbd.image_at(0).as_deref(), Some(UNRELATED));
    assert_eq!(lab.rbd.image_at(1), Some(image(other_id())));
    // Its mapping removed by someone else and the number reused by an unrelated image: not unmapped, fenced.
    let lab = Lab::new();
    lab.map(svc_id()).expect("map");
    lab.rbd.drop_mapping(0);
    lab.rbd.add_at(0, UNRELATED, None, false);
    assert!(
        lab.unmap(svc_id())
            .expect_err("taken")
            .contains("token_missing")
    );
    assert_eq!(lab.rbd.removed(), []);
    assert_eq!(lab.rbd.image_at(0).as_deref(), Some(UNRELATED));
    // Another boot: withdrawn when nothing of the image is mapped now (an unrelated image at the old number is
    // ordinary); a mapping of the image now is a hard anomaly.
    for (case, now) in [
        (
            "an unrelated image at the number",
            Some(UNRELATED.to_string()),
        ),
        ("nothing at the number", None),
        ("the image mapped without the token", Some(image(svc_id()))),
    ] {
        let lab = Lab::new();
        lab.map(svc_id()).expect("map");
        lab.reboot();
        lab.rbd.drop_mapping(0);
        if let Some(now) = &now {
            lab.rbd.add_at(0, now, None, false);
        }
        let unmapped = lab.unmap(svc_id());
        assert_eq!(lab.rbd.removed(), [], "{case}");
        if now == Some(image(svc_id())) {
            assert!(unmapped.is_err(), "{case}");
            assert_eq!(
                lab.fence(svc_id())["reason"],
                "other_boot_mapping",
                "{case}"
            );
            assert_eq!(lab.state(svc_id())["state"], "anomaly", "{case}");
        } else {
            assert_eq!(unmapped, Ok(json!({ "unmapped": null })), "{case}");
            assert_eq!(lab.claim(svc_id()), None, "{case}");
            assert_eq!(lab.state(svc_id())["state"], "absent", "{case}");
        }
    }
    // A crash orphan of another boot is settled the same way by the sweep (every other state: the reboot test below).
    let lab = Lab::new();
    lab.crashed_map(svc_id());
    lab.sweep();
    lab.reboot();
    lab.rbd.drop_mapping(0);
    assert_eq!(
        lab.sweep(),
        json!({ "swept": [{ "svc": svc_id(), "unmapped": null }], "fenced": [] })
    );
}

#[test]
fn a_hard_anomaly_survives_every_command_and_only_the_operator_forgets_it_once_unmapped() {
    let lab = Lab::new();
    lab.rbd.world().map_end = MapEnd::Untagged;
    assert!(lab.map(svc_id()).is_err());
    lab.rbd.world().map_end = MapEnd::Maps;
    let token = lab.fence_token(svc_id());
    lab.all_refuse(svc_id(), "hard");
    lab.reboot();
    lab.all_refuse(svc_id(), "hard after a reboot");
    // The operator: the wrong token, or the image still mapped, is refused; nothing is ever unmapped.
    assert!(lab.forget(svc_id(), no_token()).is_err());
    assert!(
        lab.forget(svc_id(), &token)
            .expect_err("mapped")
            .contains("still maps")
    );
    lab.rbd.drop_mapping(0);
    assert_eq!(
        lab.forget(svc_id(), &token),
        Ok(json!({ "forgotten": svc_id() }))
    );
    assert_eq!(lab.claim(svc_id()), None);
    assert_eq!(lab.rbd.removed(), []);
    // Forget is for hard anomalies only.
    let lab = Lab::new();
    lab.crashed_map(svc_id());
    lab.sweep();
    assert!(lab.forget(svc_id(), &lab.fence_token(svc_id())).is_err());
    assert!(lab.claim(svc_id()).is_some());
    assert!(lab.forget(other_id(), no_token()).is_err());
}

#[test]
fn an_unreadable_claim_refuses_every_command_and_only_the_operator_removes_it_once_unmapped() {
    let lab = Lab::new();
    lab.map(svc_id()).expect("map");
    let good = lab.claim(svc_id()).expect("claim");
    let path = lab.claim_path(svc_id());
    let spoilt = |field: &str, value: Option<Value>| {
        let mut claim = good.clone();
        match value {
            Some(value) => claim[field] = value,
            None => drop(claim.as_object_mut().expect("object").remove(field)),
        }
        claim.to_string()
    };
    let in_use = {
        let mut claim = good.clone();
        claim["fence"] = json!({ "kind": "crash_orphan", "reason": "busy", "seen": null, "token": no_token(), "at": 1 });
        claim.to_string()
    };
    for (case, text, mode) in [
        ("open to others", good.to_string(), 0o644),
        (
            "one field: another workspace's image",
            spoilt("image", Some(json!(image(other_id())))),
            0o600,
        ),
        ("no device key", spoilt("device", None), 0o600),
        ("no fence key", spoilt("fence", None), 0o600),
        (
            "half a lifetime",
            spoilt("device", Some(Value::Null)),
            0o600,
        ),
        ("unknown field", spoilt("extra", Some(json!(1))), 0o600),
        ("a fence that breaks its rules", in_use, 0o600),
        ("broken", "{".to_string(), 0o600),
        ("too big", format!("{}{}", good, " ".repeat(5000)), 0o600),
        ("a fifo", String::new(), 0),
        ("a link", String::new(), 0),
        ("a second name", String::new(), 0),
    ] {
        let _ = fs::remove_file(&path);
        match case {
            "a fifo" => fifo(&path),
            "a link" | "a second name" => {
                let real = lab.top.0.join("elsewhere.json");
                let _ = fs::remove_file(&real);
                fs::write(&real, good.to_string()).expect("write");
                fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).expect("mode");
                if case == "a link" {
                    symlink(&real, &path).expect("link");
                } else {
                    fs::hard_link(&real, &path).expect("link");
                }
            }
            _ => {
                fs::write(&path, text).expect("write");
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("mode");
            }
        }
        let calls = lab.rbd.calls().len();
        for refused in [
            lab.map(svc_id()).map(drop),
            lab.unmap(svc_id()).map(drop),
            lab.release(svc_id(), 1, no_token()).map(drop),
            lab.forget(svc_id(), no_token()).map(drop),
        ] {
            assert!(
                refused.expect_err(case).contains("cannot be read"),
                "{case}"
            );
        }
        let swept = lab.sweep();
        assert_eq!(swept["fenced"][0]["kind"], "unreadable", "{case}: {swept}");
        let state = lab.state(svc_id());
        assert_eq!(state["state"], "unreadable", "{case}");
        assert!(state["handle"].is_string(), "{case}");
        assert_eq!(lab.rbd.calls().len(), calls, "{case}: no rbd step");
        assert!(
            fs::symlink_metadata(&path).is_ok(),
            "{case}: the file stays"
        );
    }
    assert_eq!(lab.rbd.removed(), []);
    assert_eq!(lab.rbd.image_at(0), Some(image(svc_id())));
    // The operator names what is there now; it goes only once nothing of the workspace image is mapped.
    let handle = lab.state(svc_id())["handle"]
        .as_str()
        .expect("handle")
        .to_string();
    assert!(
        lab.forget(svc_id(), &handle)
            .expect_err("mapped")
            .contains("still maps")
    );
    lab.rbd.drop_mapping(0);
    assert_eq!(
        lab.forget(svc_id(), &handle),
        Ok(json!({ "forgotten": svc_id() }))
    );
    assert!(fs::symlink_metadata(&path).is_err());
    assert_eq!(lab.rbd.removed(), []);
}

#[test]
fn the_state_answer_is_read_only_names_the_image_and_is_absent_only_on_a_whole_inventory() {
    // No state folder yet: absent, and nothing is made.
    let lab = Lab::new();
    let absent = lab.state(svc_id());
    assert_eq!(
        absent,
        json!({
            "svc": svc_id(), "state": "absent", "covers": format!("incus/custom_arcak-t-<tenant>_ws-{}.block", svc_id()),
            "image": null, "imageId": null, "generation": null, "boot": null, "bound": null, "removing": null,
            "fence": null, "handle": null, "mapped": [],
        })
    );
    assert!(!lab.top.0.join("lib/arca-ws").exists());
    // A claimless mapping of the workspace image, by any tenant's name: an anomaly, never absent.
    let other_tenant = format!("custom_arcak-t-zyxwvuts_ws-{}.block", svc_id());
    let (id, diskseq) = lab.rbd.add(&other_tenant, None, true);
    let anomaly = lab.state(svc_id());
    assert_eq!(anomaly["state"], "anomaly");
    assert_eq!(
        anomaly["mapped"],
        json!([{ "device": "/dev/rbd0", "diskseq": diskseq, "image": other_tenant, "imageId": ID, "ro": true, "claimed": false }])
    );
    // Recorded once seen: once it is gone a map is still refused, until the operator forgets it.
    lab.rbd.drop_mapping(id);
    assert!(lab.map(svc_id()).is_err());
    let token = lab.fence_token(svc_id());
    lab.forget(svc_id(), &token).expect("forget");
    // A bound claim: claimed, with its image, id and generation, never the map token.
    lab.map(svc_id()).expect("map");
    let claimed = lab.state(svc_id());
    assert_eq!(
        (
            &claimed["state"],
            &claimed["image"],
            &claimed["imageId"],
            &claimed["generation"]
        ),
        (
            &json!("claimed"),
            &json!(image(svc_id())),
            &json!(ID),
            &json!(1)
        )
    );
    assert_eq!(claimed["mapped"][0]["claimed"], true);
    assert!(!claimed.to_string().contains(&lab.token(svc_id())));
    // An untagged mapping of the image beside the claim's: an anomaly in the answer, and recorded as one.
    lab.rbd.add(&image(svc_id()), None, true);
    assert_eq!(lab.state(svc_id())["state"], "anomaly");
    assert_eq!(lab.fence(svc_id())["kind"], "hard_anomaly");
    // An inventory that cannot be read whole is an error, never absent.
    let lab = Lab::new();
    lab.rbd.add(UNRELATED, None, false);
    fs::remove_file(lab.rbd.devices.join("0/config_info")).expect("config");
    assert!(ws_state(&lab.host(), svc_id()).is_err());
    fs::remove_dir_all(&lab.rbd.devices).expect("devices");
    fs::write(&lab.rbd.devices, "").expect("not a folder");
    assert!(ws_state(&lab.host(), svc_id()).is_err());
    assert!(lab.unmap(svc_id()).is_err() && lab.map(svc_id()).is_err());
}

#[test]
fn the_state_folder_is_checked_before_anything_is_made_or_changed_in_it() {
    let lab = Lab::new();
    let lib = lab.top.0.join("lib");
    let real = lab.top.0.join("real");
    fs::create_dir(&real).expect("real");
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).expect("mode");
    let refused_everywhere = |case: &str| {
        let calls = lab.rbd.calls().len();
        assert!(lab.map(svc_id()).is_err(), "{case}: map");
        assert!(lab.unmap(svc_id()).is_err(), "{case}: unmap");
        assert!(ws_sweep(&lab.host()).is_err(), "{case}: sweep");
        assert_eq!(lab.rbd.calls().len(), calls, "{case}: no rbd step");
    };
    // Above the state folder: a link, a folder others may write, a sticky one that is not root's.
    fs::remove_dir(&lib).expect("lib");
    symlink(&real, &lib).expect("link");
    refused_everywhere("a link above");
    assert_eq!(fs::read_dir(&real).expect("real").count(), 0);
    fs::remove_file(&lib).expect("link");
    fs::create_dir(&lib).expect("lib");
    for mode in [0o777, 0o775, 0o1777] {
        // Root's sticky folder is allowed above: the case only holds for a folder that is not root's.
        if mode == 0o1777 && rustix::process::geteuid().is_root() {
            continue;
        }
        fs::set_permissions(&lib, fs::Permissions::from_mode(mode)).expect("mode");
        refused_everywhere(&format!("{mode:o} above"));
        assert_eq!(
            fs::metadata(&lib).expect("lib").mode() & 0o7777,
            mode,
            "never chmodded"
        );
        assert_eq!(fs::read_dir(&lib).expect("lib").count(), 0);
    }
    fs::set_permissions(&lib, fs::Permissions::from_mode(0o755)).expect("mode");
    // The state folder or the claims' folder: a link, or open to others.
    let state = lib.join("arca-ws");
    for (case, at) in [("state", state.clone()), ("claims", state.join("run"))] {
        symlink(&real, &at).expect("link");
        refused_everywhere(&format!("the {case} folder a link"));
        fs::remove_file(&at).expect("link");
        fs::create_dir(&at).expect("folder");
        fs::set_permissions(&at, fs::Permissions::from_mode(0o750)).expect("mode");
        refused_everywhere(&format!("the {case} folder open to others"));
        assert_eq!(fs::metadata(&at).expect("there").mode() & 0o777, 0o750);
        fs::set_permissions(&at, fs::Permissions::from_mode(0o700)).expect("mode");
    }
    // The lock: a link, or a second name.
    let lock = state.join("ws.lock");
    let elsewhere = lab.top.0.join("elsewhere");
    fs::write(&elsewhere, "").expect("file");
    fs::set_permissions(&elsewhere, fs::Permissions::from_mode(0o600)).expect("mode");
    symlink(&elsewhere, &lock).expect("link");
    refused_everywhere("the lock a link");
    fs::remove_file(&lock).expect("link");
    fs::hard_link(&elsewhere, &lock).expect("link");
    refused_everywhere("the lock with a second name");
    fs::remove_file(&lock).expect("link");
    // A stage file a crash left: removed if it is the helper's own plain file; a second name refused, its other
    // name's bytes untouched.
    let stage = state.join("run").join(format!(".{}.part", svc_id()));
    let victim = lab.top.0.join("victim");
    fs::write(&victim, "keep me").expect("victim");
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).expect("mode");
    fs::hard_link(&victim, &stage).expect("link");
    assert!(lab.map(svc_id()).expect_err("stage").contains("stage file"));
    assert_eq!(fs::read_to_string(&victim).expect("victim"), "keep me");
    fs::remove_file(&stage).expect("stage");
    fs::write(&stage, "half a claim").expect("stage");
    fs::set_permissions(&stage, fs::Permissions::from_mode(0o600)).expect("mode");
    assert_eq!(lab.map(svc_id()).expect("map")["device"], "/dev/rbd0");
    assert!(!stage.exists());
    // A claims' folder a crash left unmade is made on the next call.
    let lab = Lab::new();
    let state = lab.top.0.join("lib/arca-ws");
    fs::create_dir(&state).expect("state");
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).expect("mode");
    assert_eq!(lab.unmap(svc_id()), Ok(json!({ "unmapped": null })));
    assert_eq!(
        fs::metadata(state.join("run")).expect("run").mode() & 0o777,
        0o700
    );
}

/// Writes an executable stub.
fn write_stub(path: &Path, script: &str) {
    let status = std::process::Command::new("sh")
        .args([
            "-c",
            "rm -f \"$2\" && printf %s \"$1\" > \"$2\" && chmod 755 \"$2\"",
            "sh",
            script,
        ])
        .arg(path)
        .status()
        .expect("sh");
    assert!(status.success());
}

#[test]
fn the_rbd_tool_maps_with_a_token_keeping_the_host_lock_and_removes_by_number_alone() {
    let dir = Scratch::new();
    let calls = dir.0.join("calls");
    write_stub(
        &dir.0.join("rbd"),
        &format!(
            "#!/bin/sh\ninput=$(readlink /proc/$$/fd/0); output=$(readlink /proc/$$/fd/1)\n\
             printf '%s\\n' \"$*\" \"$input\" \"$output\" >> {calls}\n\
             case \"$3\" in\n\
             info) echo '{{\"name\":\"x\",\"id\":\"{ID}\",\"features\":[\"layering\"],\"size\":1}}' ;;\n\
             device) echo /dev/rbd7 ;;\nfeature) echo 'no such image' >&2; exit 3 ;;\nesac\n",
            calls = calls.display()
        ),
    );
    let remove = dir.0.join("remove");
    fs::write(&remove, "").expect("remove");
    let tool = RbdTool {
        program: dir.0.join("rbd"),
        devices: dir.0.join("devices"),
        blocks: dir.0.join("blocks"),
        dev: dir.0.join("dev"),
        proc: dir.0.join("proc"),
        remove: remove.clone(),
    };
    let image = image(svc_id());
    assert_eq!(
        tool.info(&image),
        Ok(ImageInfo {
            id: ID.into(),
            features: vec!["layering".into()]
        })
    );
    let refused = tool.enable_exclusive_lock(&image).expect_err("refused");
    assert!(refused.contains("no such image"), "{refused}");
    let lock_path = dir.0.join("ws.lock");
    let lock = fs::File::create(&lock_path).expect("lock");
    let token = "5a".repeat(16);
    tool.map(&image, &token, lock.as_fd()).expect("map");
    let lines: Vec<String> = fs::read_to_string(&calls)
        .expect("calls")
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        lines[..2],
        [
            format!("--id incus info --format json incus/{image}"),
            "/dev/null".to_string()
        ]
    );
    assert_eq!(
        lines[3..5],
        [
            format!("--id incus feature enable incus/{image} exclusive-lock"),
            "/dev/null".to_string()
        ]
    );
    assert_eq!(
        lines[6..8],
        [
            format!(
                "--id incus device map --exclusive -o lock_timeout={LOCK_WAIT},crush_location=arcaws:{token} incus/{image}"
            ),
            lock_path.display().to_string(),
        ]
    );
    // Every output goes to a memory file, the map's too: the device it prints is not read.
    for line in [&lines[2], &lines[5], &lines[8]] {
        assert!(line.starts_with("/memfd:rbd"), "{line}");
    }
    tool.remove(7).expect("remove");
    assert_eq!(fs::read_to_string(&remove).expect("remove"), "7");
    // The pin opens only a block device, never through a link.
    fs::create_dir_all(dir.0.join("dev")).expect("dev");
    fs::create_dir_all(dir.0.join("devices/5")).expect("devices");
    fs::write(dir.0.join("devices/5/major"), "251\n").expect("major");
    fs::write(dir.0.join("devices/5/minor"), "80\n").expect("minor");
    fs::write(dir.0.join("dev/rbd5"), "").expect("file");
    assert!(
        tool.pin(5)
            .is_err_and(|why| why.contains("not the block device"))
    );
    symlink("/dev/null", dir.0.join("dev/rbd6")).expect("link");
    assert!(tool.pin(6).is_err());
}

/// A block device node: made when this process may, else one the host has. None when neither.
fn block_node(dir: &Path) -> Option<PathBuf> {
    let made = dir.join("blk");
    let device = rustix::fs::makedev(7, 250);
    let mode = rustix::fs::Mode::from_raw_mode(0o600);
    if rustix::fs::mknodat(
        rustix::fs::CWD,
        &made,
        rustix::fs::FileType::BlockDevice,
        mode,
        device,
    )
    .is_ok()
    {
        return Some(made);
    }
    fs::read_dir("/dev")
        .ok()?
        .flatten()
        .map(|entry| entry.path())
        .find(|path| {
            use std::os::unix::fs::FileTypeExt as _;
            fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_block_device())
        })
}

#[test]
fn a_busy_report_says_when_it_cannot_look() {
    // No block device node is needed: the mapping's device number is read from its sysfs folder.
    let dir = Scratch::new();
    fs::create_dir_all(dir.0.join("devices/5")).expect("mapping");
    fs::write(dir.0.join("devices/5/major"), "251\n").expect("major");
    fs::write(dir.0.join("devices/5/minor"), "80\n").expect("minor");
    let tool = RbdTool {
        program: PathBuf::from("/nonexistent"),
        devices: dir.0.join("devices"),
        blocks: dir.0.join("blocks"),
        dev: dir.0.join("dev"),
        proc: dir.0.join("proc"),
        remove: dir.0.join("remove"),
    };
    assert!(tool.holders(5).is_err());
    let report = tool.busy_report(5);
    assert!(
        report.contains("the process scan failed") && report.contains("may be incomplete"),
        "{report}"
    );
}

/// Needs a block device node, made or found: where there is none, this test says so and checks nothing (its error
/// case is [`a_busy_report_says_when_it_cannot_look`]).
#[test]
fn a_busy_report_names_the_holders_it_finds_given_a_block_device_node() {
    let dir = Scratch::new();
    let Some(node) = block_node(&dir.0) else {
        eprintln!("not run: no block device node can be made or found here");
        return;
    };
    let rdev = fs::metadata(&node).expect("node").rdev();
    let mapping = dir.0.join("devices/5");
    fs::create_dir_all(&mapping).expect("mapping");
    fs::write(
        mapping.join("major"),
        format!("{}\n", rustix::fs::major(rdev)),
    )
    .expect("major");
    fs::write(
        mapping.join("minor"),
        format!("{}\n", rustix::fs::minor(rdev)),
    )
    .expect("minor");
    fs::create_dir_all(dir.0.join("blocks/rbd5/holders/dm-0")).expect("holders");
    let me = std::process::id().to_string();
    for (pid, fd, target) in [
        ("111", "3", node.clone()),
        ("111", "4", node.clone()),
        ("222", "0", PathBuf::from("/dev/null")),
        (me.as_str(), "9", node.clone()),
    ] {
        let fds = dir.0.join("proc").join(pid).join("fd");
        fs::create_dir_all(&fds).expect("fds");
        symlink(&target, fds.join(fd)).expect("fd");
    }
    fs::create_dir_all(dir.0.join("proc/333")).expect("a process without fds");
    fs::create_dir_all(dir.0.join("proc/self")).expect("not a process");
    fs::write(
        dir.0.join("proc/self/mountinfo"),
        format!(
            "36 35 {}:{} / /srv/ws rw - ext4 /dev/rbd5 rw\n37 35 8:1 / / rw - ext4 /dev/sda1 rw\n",
            rustix::fs::major(rdev),
            rustix::fs::minor(rdev)
        ),
    )
    .expect("mountinfo");
    let tool = RbdTool {
        program: PathBuf::from("/nonexistent"),
        devices: dir.0.join("devices"),
        blocks: dir.0.join("blocks"),
        dev: dir.0.join("dev"),
        proc: dir.0.join("proc"),
        remove: dir.0.join("remove"),
    };
    assert_eq!(tool.holders(5), Ok(vec![111]));
    let report = tool.busy_report(5);
    for part in [
        "pids [111]",
        "devices [\"dm-0\"]",
        "mounted at [\"/srv/ws\"]",
        "may be incomplete",
    ] {
        assert!(report.contains(part), "{part}: {report}");
    }
}

#[test]
fn a_map_token_is_an_exact_option_field() {
    let token = "5a".repeat(16);
    let config = format!(
        "192.0.2.1:6789 name=incus,key=client.incus,lock_timeout=100,{TOKEN_OPTION}{token} incus \
         custom_arcak-t-abcdefgh_ws-x.block -"
    );
    assert_eq!(map_tokens(&config), [token.as_str()]);
    for other in [
        "192.0.2.1:6789 name=incus,xcrush_location=arcaws:abc incus img -".to_string(),
        "192.0.2.1:6789 name=incus incus img -".to_string(),
        format!("192.0.2.1:6789 name=incus incus {TOKEN_OPTION}{token} -"),
        String::new(),
    ] {
        assert_eq!(map_tokens(&other), Vec::<String>::new(), "{other}");
    }
}

#[test]
fn only_a_block_disk_rbd_remove_is_an_event() {
    let event = |fields: &[&str]| {
        let mut bytes = b"remove@/devices/virtual/block/rbd3".to_vec();
        for field in fields {
            bytes.push(0);
            bytes.extend_from_slice(field.as_bytes());
        }
        bytes
    };
    let disk = [
        "ACTION=remove",
        "SUBSYSTEM=block",
        "DEVTYPE=disk",
        "DEVNAME=rbd3",
        "DISKSEQ=91",
    ];
    assert_eq!(parse_uevent(&event(&disk)), Some((3, Some(91))));
    assert_eq!(parse_uevent(&event(&disk[..4])), Some((3, None)));
    for (index, other) in [
        "ACTION=add",
        "SUBSYSTEM=bdi",
        "DEVTYPE=partition",
        "DEVNAME=rbd3p1",
    ]
    .iter()
    .enumerate()
    {
        let mut fields = disk;
        fields[index] = other;
        assert_eq!(parse_uevent(&event(&fields)), None, "{other}");
    }
    let mut loop_disk = disk;
    loop_disk[3] = "DEVNAME=loop3";
    assert_eq!(parse_uevent(&event(&loop_disk)), None);
}

#[test]
fn a_missing_device_list_is_no_answer_unless_krbd_is_not_loaded() {
    // The device list, the krbd bus folder or the bus folder gone while a workspace disk is still in the block view,
    // with no claim or with a crashed map's pending claim: no answer, nothing withdrawn or recorded.
    for hidden in ["sys/bus/rbd/devices", "sys/bus/rbd", "sys/bus"] {
        for claimed in [false, true] {
            let case = format!("{hidden} missing, a claim {claimed}");
            let lab = Lab::new();
            if claimed {
                lab.crashed_map(svc_id());
            } else {
                lab.rbd.add(&image(svc_id()), None, false);
            }
            let before = lab.claim(svc_id());
            let (at, to) = (lab.top.0.join(hidden), lab.top.0.join("hidden"));
            fs::rename(&at, &to).expect("hide");
            assert!(ws_state(&lab.host(), svc_id()).is_err(), "{case}: state");
            assert!(lab.unmap(svc_id()).is_err(), "{case}: unmap");
            assert!(lab.map(svc_id()).is_err(), "{case}: map");
            lab.sweep();
            assert_eq!(
                lab.claim(svc_id()),
                before,
                "{case}: nothing withdrawn or recorded"
            );
            assert_eq!(lab.rbd.removed(), [], "{case}");
            fs::rename(&to, &at).expect("back");
        }
    }
    // krbd not loaded: no krbd bus among the buses, no rbd disk in the block view. Nothing is mapped.
    let lab = Lab::new();
    fs::create_dir(lab.top.0.join("sys/bus/pci")).expect("bus");
    fs::create_dir(lab.top.0.join("sys/block/sda")).expect("disk");
    fs::remove_dir_all(lab.top.0.join("sys/bus/rbd")).expect("krbd");
    assert_eq!(lab.state(svc_id())["state"], "absent");
    assert_eq!(lab.unmap(svc_id()), Ok(json!({ "unmapped": null })));
    lab.rbd.world().before_map = Some(Box::new(|_: &FakeRbd| {
        panic!("the helper died before rbd mapped");
    }));
    assert!(catch_unwind(AssertUnwindSafe(|| lab.map(svc_id()))).is_err());
    assert_eq!(
        lab.sweep(),
        json!({ "swept": [{ "svc": svc_id(), "unmapped": null }], "fenced": [] })
    );
    // ... but with no block view to show it, or no buses listed, it proves nothing.
    for hidden in ["sys/block", "sys/bus/pci"] {
        let (at, to) = (lab.top.0.join(hidden), lab.top.0.join("hidden"));
        fs::rename(&at, &to).expect("hide");
        assert!(ws_state(&lab.host(), svc_id()).is_err(), "{hidden} missing");
        fs::rename(&to, &at).expect("back");
    }
}

#[test]
fn a_mapping_of_the_image_without_the_claims_token_is_recorded_once_seen_and_outlasts_the_mapping()
{
    // No claim: the state answer records it; once it is gone the answer is still an anomaly, until the operator.
    let lab = Lab::new();
    let other_tenant = format!("custom_arcak-t-zyxwvuts_ws-{}.block", svc_id());
    let (id, _) = lab.rbd.add(&other_tenant, None, true);
    assert_eq!(lab.state(svc_id())["state"], "anomaly");
    assert_eq!(
        lab.claim(svc_id())
            .map(|claim| claim["fence"]["kind"].clone()),
        Some(json!("hard_anomaly")),
        "recorded once seen"
    );
    lab.rbd.drop_mapping(id);
    assert_eq!(lab.state(svc_id())["state"], "anomaly");
    lab.all_refuse(svc_id(), "a claimless mapping seen once");
    let token = lab.fence_token(svc_id());
    assert_eq!(
        lab.forget(svc_id(), &token),
        Ok(json!({ "forgotten": svc_id() }))
    );
    assert_eq!(lab.state(svc_id())["state"], "absent");
    // Beside a bound claim, or a crash orphan: recorded hard, so the orphan's release token no longer releases it.
    for case in ["bound", "crash orphan"] {
        let lab = Lab::new();
        if case == "bound" {
            lab.map(svc_id()).expect("map");
        } else {
            lab.crashed_map(svc_id());
            lab.sweep();
        }
        let release = lab.fence(svc_id())["token"].as_str().map(str::to_string);
        let (id, _) = lab.rbd.add(&image(svc_id()), None, true);
        assert_eq!(lab.state(svc_id())["state"], "anomaly", "{case}");
        assert_eq!(
            lab.fence(svc_id())["kind"],
            "hard_anomaly",
            "{case}: recorded once seen"
        );
        lab.rbd.drop_mapping(id);
        assert_eq!(lab.state(svc_id())["state"], "anomaly", "{case}");
        if let Some(token) = release {
            assert!(
                lab.release(svc_id(), 1, &token).is_err(),
                "{case}: the old token"
            );
        }
        lab.all_refuse(svc_id(), case);
        assert_eq!(lab.rbd.removed(), [], "{case}");
    }
}

#[test]
fn an_unmap_retried_after_in_use_leaves_a_readable_claim_wherever_it_stops() {
    let in_use = |lab: &Lab| {
        lab.map(svc_id()).expect("map");
        lab.rbd.world().refuse = Some(Refusal::Busy);
        assert!(lab.unmap(svc_id()).is_err());
        assert_eq!(lab.fence(svc_id())["kind"], "in_use");
    };
    type Stop = fn(&Lab);
    let stops: [(&str, Stop, bool); 4] = [
        (
            "dies holding the device, after the mark",
            |lab| {
                lab.rbd.world().during_pin = Some(Box::new(|_: &FakeRbd| {
                    panic!("the helper died holding the device");
                }));
            },
            false,
        ),
        (
            "dies before the kernel removes",
            |lab| lab.rbd.world().die_in_remove = Some(false),
            false,
        ),
        (
            "dies after the kernel removed",
            |lab| lab.rbd.world().die_in_remove = Some(true),
            true,
        ),
        (
            "cannot read the mappings after the kernel removed",
            Lab::unreadable_after_remove,
            true,
        ),
    ];
    for (case, stop, removed) in stops {
        let lab = Lab::new();
        in_use(&lab);
        stop(&lab);
        let retried = catch_unwind(AssertUnwindSafe(|| lab.unmap(svc_id())));
        assert!(!matches!(retried, Ok(Ok(_))), "{case}");
        lab.heal();
        assert_ne!(
            lab.state(svc_id())["state"],
            "unreadable",
            "{case}: the claim the retry left is readable"
        );
        let claim = lab.claim(svc_id()).expect(case);
        assert_eq!(
            (&claim["removing"], &claim["fence"]),
            (&json!({ "device": 0, "diskseq": 1 }), &Value::Null),
            "{case}"
        );
        let swept = lab.sweep();
        assert_eq!(lab.rbd.removed(), [(0, 1)], "{case}");
        if removed {
            let fenced = &swept["fenced"][0];
            assert_eq!(
                fenced["fence"]["reason"], "removal_unconfirmed",
                "{case}: {swept}"
            );
            assert!(
                fenced["why"]
                    .as_str()
                    .is_some_and(|why| why.contains("may not have been its own")),
                "{case}: {swept}"
            );
        } else {
            assert_eq!(
                swept,
                json!({ "swept": [{ "svc": svc_id(), "unmapped": "/dev/rbd0" }], "fenced": [] }),
                "{case}"
            );
            assert_eq!(lab.claim(svc_id()), None, "{case}");
        }
    }
    // Refused again: in use again, with a fresh fence token, and the next retry removes it.
    let lab = Lab::new();
    in_use(&lab);
    let first = lab.fence_token(svc_id());
    lab.rbd.world().refuse = Some(Refusal::Busy);
    assert!(lab.unmap(svc_id()).expect_err("busy").contains("in use"));
    let claim = lab.claim(svc_id()).expect("kept");
    assert_eq!(
        (&claim["fence"]["kind"], &claim["removing"]),
        (&json!("in_use"), &Value::Null)
    );
    assert_ne!(lab.fence_token(svc_id()), first);
    assert_eq!(lab.unmap(svc_id()), Ok(json!({ "unmapped": "/dev/rbd0" })));
    assert_eq!(lab.claim(svc_id()), None);
}

#[test]
fn a_release_cut_short_after_the_kernel_removed_is_never_withdrawn_blind() {
    // Cut short after the kernel removed (a death, or mappings that cannot be read): the next sweep, or the same
    // release again, fences it removal_unconfirmed with the alert and a new token; the old token is spent.
    for case in [
        "dies, then a sweep",
        "dies, then the same release",
        "cannot read, then a sweep",
    ] {
        let lab = Lab::new();
        lab.crashed_map(svc_id());
        lab.sweep();
        let old = lab.fence_token(svc_id());
        if case.starts_with("cannot read") {
            lab.unreadable_after_remove();
        } else {
            lab.rbd.world().die_in_remove = Some(true);
        }
        let released = catch_unwind(AssertUnwindSafe(|| lab.release(svc_id(), 1, &old)));
        assert!(!matches!(released, Ok(Ok(_))), "{case}");
        lab.heal();
        assert_eq!(lab.rbd.removed(), [(0, 1)], "{case}");
        let why = if case.ends_with("the same release") {
            lab.release(svc_id(), 1, &old).expect_err(case)
        } else {
            let swept = lab.sweep();
            swept["fenced"][0]["why"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        };
        assert!(why.contains("may not have been its own"), "{case}: {why}");
        let fence = lab.fence(svc_id());
        assert_eq!(
            (&fence["kind"], &fence["reason"]),
            (&json!("crash_orphan"), &json!("removal_unconfirmed")),
            "{case}"
        );
        let new = lab.fence_token(svc_id());
        assert_ne!(new, old, "{case}: a new token");
        assert!(
            lab.release(svc_id(), 1, &old).is_err(),
            "{case}: the old token"
        );
        assert_ne!(lab.state(svc_id())["state"], "absent", "{case}");
        // The caller, having seen the alert, releases with the new token: neither the token nor the image is mapped.
        assert_eq!(
            lab.release(svc_id(), 1, &new),
            Ok(json!({ "released": svc_id(), "unmapped": null })),
            "{case}"
        );
        assert_eq!(lab.state(svc_id())["state"], "absent", "{case}");
        assert_eq!(lab.rbd.removed(), [(0, 1)], "{case}");
    }
    // Cut short before the kernel removed: the sweep keeps the orphan and its token and unmaps nothing; the release
    // finishes it.
    let lab = Lab::new();
    lab.crashed_map(svc_id());
    lab.sweep();
    let token = lab.fence_token(svc_id());
    lab.rbd.world().die_in_remove = Some(false);
    assert!(catch_unwind(AssertUnwindSafe(|| lab.release(svc_id(), 1, &token))).is_err());
    assert_eq!(lab.sweep()["swept"], json!([]));
    assert_eq!(lab.fence_token(svc_id()), token);
    assert_eq!(lab.rbd.removed(), []);
    assert_eq!(
        lab.release(svc_id(), 1, &token),
        Ok(json!({ "released": svc_id(), "unmapped": "/dev/rbd0" }))
    );
    assert_eq!(lab.rbd.removed(), [(0, 1)]);
    assert_eq!(lab.claim(svc_id()), None);
}

#[test]
fn every_claim_state_is_settled_after_a_reboot_and_a_cut_short_removal_keeps_its_alert() {
    type Make = fn(&Lab);
    let states: [(&str, Make); 8] = [
        ("pending", |lab| {
            lab.rbd.world().before_map = Some(Box::new(|_: &FakeRbd| {
                panic!("the helper died before rbd mapped");
            }));
            assert!(catch_unwind(AssertUnwindSafe(|| lab.map(svc_id()))).is_err());
        }),
        ("bound", |lab| drop(lab.map(svc_id()).expect("map"))),
        ("in use", |lab| {
            lab.map(svc_id()).expect("map");
            lab.rbd.world().refuse = Some(Refusal::Busy);
            assert!(lab.unmap(svc_id()).is_err());
        }),
        ("crash orphan", |lab| {
            lab.crashed_map(svc_id());
            lab.sweep();
        }),
        ("removal unconfirmed", |lab| {
            lab.map(svc_id()).expect("map");
            lab.rbd.world().lose_events = true;
            assert!(lab.unmap(svc_id()).is_err());
            lab.rbd.world().lose_events = false;
        }),
        ("hard anomaly", |lab| {
            lab.rbd.world().map_end = MapEnd::Untagged;
            assert!(lab.map(svc_id()).is_err());
            lab.rbd.world().map_end = MapEnd::Maps;
        }),
        ("an unmap cut short after the kernel removed", |lab| {
            lab.map(svc_id()).expect("map");
            lab.rbd.world().die_in_remove = Some(true);
            assert!(catch_unwind(AssertUnwindSafe(|| lab.unmap(svc_id()))).is_err());
        }),
        ("a release cut short after the kernel removed", |lab| {
            lab.crashed_map(svc_id());
            lab.sweep();
            let token = lab.fence_token(svc_id());
            lab.rbd.world().die_in_remove = Some(true);
            assert!(catch_unwind(AssertUnwindSafe(|| lab.release(svc_id(), 1, &token))).is_err());
        }),
    ];
    for (case, make) in states {
        let cut_short = case.contains("cut short");
        let hard = case == "hard anomaly";
        for after in ["a sweep", "the image mapped now", "a map or unmap first"] {
            let case = format!("{case}, then {after}");
            let lab = Lab::new();
            make(&lab);
            let removed = lab.rbd.removed();
            // A reboot ends every mapping.
            lab.reboot();
            let ids: Vec<u32> = fs::read_dir(&lab.rbd.devices)
                .expect("devices")
                .map(|entry| {
                    let name = entry.expect("entry").file_name();
                    name.to_str().expect("name").parse().expect("number")
                })
                .collect();
            for id in ids {
                lab.rbd.drop_mapping(id);
            }
            if let Some(token) = lab.fence(svc_id())["token"].as_str() {
                assert!(
                    lab.release(svc_id(), 1, token).is_err(),
                    "{case}: a release after a reboot"
                );
            }
            match after {
                "a sweep" => {
                    let swept = lab.sweep();
                    if hard {
                        assert_eq!(swept["swept"], json!([]), "{case}");
                        assert_eq!(lab.fence(svc_id())["kind"], "hard_anomaly", "{case}");
                    } else {
                        assert_eq!(swept["swept"][0]["svc"], svc_id(), "{case}: {swept}");
                        let alert = swept["swept"][0]["alert"]
                            .as_str()
                            .is_some_and(|alert| alert.contains("may not have been its own"));
                        assert_eq!(alert, cut_short, "{case}: {swept}");
                        assert_eq!(lab.state(svc_id())["state"], "absent", "{case}");
                    }
                }
                "the image mapped now" => {
                    lab.rbd.add(&image(svc_id()), None, false);
                    lab.sweep();
                    let reason = if hard {
                        "token_missing"
                    } else {
                        "other_boot_mapping"
                    };
                    assert_eq!(lab.fence(svc_id())["reason"], reason, "{case}");
                    assert_eq!(lab.state(svc_id())["state"], "anomaly", "{case}");
                }
                _ => {
                    // A cut-short removal is withdrawn only by the sweep, whose answer carries its alert.
                    let before = lab.claim(svc_id());
                    let unmapped = lab.unmap(svc_id());
                    if hard || cut_short {
                        assert!(unmapped.is_err(), "{case}");
                        assert!(lab.map(svc_id()).is_err(), "{case}");
                        assert_eq!(lab.claim(svc_id()), before, "{case}");
                    } else {
                        assert_eq!(unmapped, Ok(json!({ "unmapped": null })), "{case}");
                        assert_eq!(lab.claim(svc_id()), None, "{case}");
                    }
                }
            }
            assert_eq!(
                lab.rbd.removed(),
                removed,
                "{case}: nothing removed after the reboot"
            );
        }
    }
}

#[test]
fn a_bound_claim_renamed_into_place_but_not_synced_is_answered_bound_and_unmaps() {
    let lab = Lab::new();
    // The folder sync after the bound claim's rename fails, the mapping held.
    lab.rbd.world().during_pin = Some(Box::new(|rbd: &FakeRbd| rbd.world().sync_fails = true));
    let refused = lab.map(svc_id()).expect_err("not synced");
    assert!(
        refused.contains("is bound to /dev/rbd0") && !refused.contains("stays pending"),
        "{refused}"
    );
    let claim = lab.claim(svc_id()).expect("claim");
    assert_eq!(
        (&claim["device"], &claim["diskseq"], &claim["fence"]),
        (&json!(0), &json!(1), &Value::Null)
    );
    // Under the lock: the state says claimed, the sweep keeps it, the unmap removes it.
    assert_eq!(lab.state(svc_id())["state"], "claimed");
    assert_eq!(lab.sweep(), json!({ "swept": [], "fenced": [] }));
    assert_eq!(lab.unmap(svc_id()), Ok(json!({ "unmapped": "/dev/rbd0" })));
    assert_eq!(lab.rbd.removed(), [(0, 1)]);
    assert_eq!(lab.claim(svc_id()), None);
}

#[test]
fn the_state_answer_shows_the_bound_lifetime_and_a_removal_under_way() {
    let lab = Lab::new();
    lab.map(svc_id()).expect("map");
    let healthy = lab.state(svc_id());
    assert_eq!(
        (&healthy["bound"], &healthy["removing"]),
        (&json!({ "device": 0, "diskseq": 1 }), &Value::Null)
    );
    // The helper died after marking the removal and before the kernel removed: the disk is still mapped.
    lab.rbd.world().die_in_remove = Some(false);
    assert!(catch_unwind(AssertUnwindSafe(|| lab.unmap(svc_id()))).is_err());
    let removing = lab.state(svc_id());
    assert_eq!(removing["removing"], json!({ "device": 0, "diskseq": 1 }));
    assert_ne!(removing, healthy);
}

#[test]
fn the_pin_never_waits_on_a_pipe_at_the_device_path() {
    let dir = Scratch::new();
    fs::create_dir_all(dir.0.join("dev")).expect("dev");
    fs::create_dir_all(dir.0.join("devices/8")).expect("devices");
    fs::write(dir.0.join("devices/8/major"), "251\n").expect("major");
    fs::write(dir.0.join("devices/8/minor"), "128\n").expect("minor");
    fifo(&dir.0.join("dev/rbd8"));
    let tool = RbdTool {
        program: PathBuf::from("/nonexistent"),
        devices: dir.0.join("devices"),
        blocks: dir.0.join("blocks"),
        dev: dir.0.join("dev"),
        proc: dir.0.join("proc"),
        remove: dir.0.join("remove"),
    };
    let (done, answer) = mpsc::channel();
    // Not scoped: an open that waits for a writer would never end.
    std::thread::spawn(move || {
        let _ = done.send(tool.pin(8).map(drop));
    });
    let pinned = answer.recv_timeout(Duration::from_secs(10));
    assert!(
        pinned.as_ref().is_ok_and(|pinned| pinned
            .as_ref()
            .is_err_and(|why| why.contains("not the block device"))),
        "{pinned:?}"
    );
}

#[test]
fn a_mapping_that_cannot_be_held_open_is_never_bound_or_removed() {
    // At the map: a hard anomaly, never bound, the mapping left.
    let lab = Lab::new();
    lab.rbd.world().pin_fails = true;
    let refused = lab.map(svc_id()).expect_err("no pin");
    assert!(refused.contains("cannot be held open"), "{refused}");
    let claim = lab.claim(svc_id()).expect("claim");
    assert_eq!(
        (
            &claim["fence"]["kind"],
            &claim["fence"]["reason"],
            &claim["device"]
        ),
        (&json!("hard_anomaly"), &json!("pin_failed"), &Value::Null)
    );
    assert_eq!(lab.rbd.removed(), []);
    assert_eq!(lab.rbd.image_at(0), Some(image(svc_id())));
    // At an unmap: a hard anomaly, nothing written to the kernel.
    let lab = Lab::new();
    lab.map(svc_id()).expect("map");
    lab.rbd.world().pin_fails = true;
    let refused = lab.unmap(svc_id()).expect_err("no pin");
    assert!(refused.contains("cannot be held open"), "{refused}");
    assert_eq!(lab.fence(svc_id())["reason"], "pin_failed");
    assert!(!lab.rbd.calls().contains(&"remove 0".to_string()));
    assert_eq!(lab.rbd.removed(), []);
}
