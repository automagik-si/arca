//! The workspace volume claim (`ws-map`, `ws-unmap`, `ws-sweep`) on a fake host: a temp state folder, a fake kernel
//! mapping list and a fake `rbd` ([`FakeRbd`]); and the real `rbd` adapter against a stub `rbd` and fake sysfs and
//! proc trees. No test maps, opens or unmaps a real device. Every name here is made up.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::fd::{AsFd as _, BorrowedFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _, symlink};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant};

use arca_fc_helper::Command;
use arca_fc_helper::ws_claim::{
    ImageInfo, LOCK_WAIT, Pin, RbdTool, Volumes, WsHost, ws_map, ws_sweep, ws_unmap,
};
use serde_json::{Value, json};

const SVC: &str = "0123456789abcdef0123456789abcdef";
const OTHER: &str = "fedcba9876543210fedcba9876543210";
const BOOT: &str = "00000000-0000-4000-8000-000000000001";
const UNRELATED: &str = "custom_arcak-t-abcdefgh_web-test-1.block";
const ID: &str = "c0ffee01";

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

#[derive(Default)]
struct World {
    /// The last disk sequence number the fake kernel gave.
    seq: u64,
    /// Image id and whether its exclusive lock is enabled, by image; any other is `ID`, enabled.
    images: BTreeMap<String, (String, bool)>,
    calls: Vec<String>,
    /// Each removal: the number and the disk sequence number it removed.
    removed: Vec<(u32, u64)>,
    held: Vec<u32>,
    /// The helper dies right after `rbd` mapped.
    crash: bool,
    /// A removal that leaves the mapping.
    stuck: bool,
    /// Another disk is made right before the map's.
    disk_first: bool,
    /// The map waits here: it says it has begun, then waits to be let go.
    gate: Option<(mpsc::Sender<()>, mpsc::Receiver<()>)>,
    /// Runs inside the holder check.
    during_holders: Option<Hook>,
}

/// The fake kernel's mapping list (sysfs) and a fake `rbd`.
struct FakeRbd {
    devices: PathBuf,
    blocks: PathBuf,
    world: Mutex<World>,
}

impl FakeRbd {
    fn world(&self) -> std::sync::MutexGuard<'_, World> {
        self.world.lock().expect("world")
    }

    /// A new mapping of `image` at the lowest free number; its number and disk sequence number.
    fn add(&self, image: &str) -> (u32, u64) {
        let id = (0..)
            .find(|id: &u32| !self.devices.join(id.to_string()).exists())
            .expect("a free number");
        self.add_at(id, image)
    }

    fn add_at(&self, id: u32, image: &str) -> (u32, u64) {
        let mut world = self.world();
        world.seq += 1;
        let image_id = world
            .images
            .get(image)
            .map_or(ID.to_string(), |(id, _)| id.clone());
        let folder = self.devices.join(id.to_string());
        fs::create_dir_all(&folder).expect("mapping");
        let minor = (id * 16).to_string();
        for (file, text) in [
            ("pool", "incus"),
            ("pool_ns", ""),
            ("name", image),
            ("image_id", &image_id),
            ("current_snap", "-"),
            ("major", "251"),
            ("minor", &minor),
        ] {
            fs::write(folder.join(file), format!("{text}\n")).expect("field");
        }
        let block = self.blocks.join(format!("rbd{id}"));
        fs::create_dir_all(&block).expect("block");
        fs::write(block.join("diskseq"), format!("{}\n", world.seq)).expect("diskseq");
        (id, world.seq)
    }

    /// Unmapped by someone else.
    fn drop_mapping(&self, id: u32) {
        fs::remove_dir_all(self.devices.join(id.to_string())).expect("mapping");
        fs::remove_dir_all(self.blocks.join(format!("rbd{id}"))).expect("block");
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
}

impl Volumes for FakeRbd {
    fn info(&self, image: &str) -> Result<ImageInfo, String> {
        let mut world = self.world();
        world.calls.push(format!("info {image}"));
        let (id, locked) = world
            .images
            .get(image)
            .cloned()
            .unwrap_or((ID.to_string(), true));
        let mut features = vec!["layering".to_string()];
        if locked {
            features.push("exclusive-lock".to_string());
        }
        Ok(ImageInfo { id, features })
    }

    fn enable_exclusive_lock(&self, image: &str) -> Result<(), String> {
        let mut world = self.world();
        world.calls.push(format!("enable {image}"));
        world
            .images
            .entry(image.to_string())
            .or_insert((ID.to_string(), false))
            .1 = true;
        Ok(())
    }

    fn map(&self, image: &str, _lock: BorrowedFd<'_>, out: OwnedFd) -> Result<(), String> {
        let (gate, crash) = {
            let mut world = self.world();
            world.calls.push(format!("map {image}"));
            world.seq += u64::from(world.disk_first);
            (world.gate.take(), world.crash)
        };
        if let Some((begun, go)) = gate {
            begun.send(()).expect("begun");
            // Bounded, so a run that fails while a map waits here still ends.
            go.recv_timeout(Duration::from_secs(30)).expect("go");
        }
        let (id, _) = self.add(image);
        fs::File::from(out)
            .write_all(format!("/dev/rbd{id}\n").as_bytes())
            .expect("output");
        assert!(!crash, "the helper died right after rbd mapped {image}");
        Ok(())
    }

    fn pin(&self, id: u32) -> Result<Pin, String> {
        self.world().calls.push(format!("pin {id}"));
        if !self.devices.join(id.to_string()).exists() {
            return Err(format!("/dev/rbd{id}: no such device"));
        }
        Ok(Pin(fs::File::open("/dev/null").expect("null").into()))
    }

    fn holders(&self, _id: u32) -> Result<Vec<u32>, String> {
        let hook = self.world().during_holders.take();
        if let Some(hook) = hook {
            hook(self);
        }
        Ok(self.world().held.clone())
    }

    fn remove(&self, id: u32, _pin: &Pin) -> Result<(), String> {
        let diskseq = self.diskseq(id).expect("a mapping to remove");
        let stuck = {
            let mut world = self.world();
            world.calls.push(format!("remove {id}"));
            world.removed.push((id, diskseq));
            world.stuck
        };
        if !stuck {
            self.drop_mapping(id);
        }
        Ok(())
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
            state: self.top.0.join("state"),
            devices: self.rbd.devices.clone(),
            blocks: self.rbd.blocks.clone(),
            boot: self.top.0.join("boot_id"),
            volumes: &self.rbd,
        }
    }

    fn claim_path(&self, svc: &str) -> PathBuf {
        self.top.0.join("state/run").join(format!("{svc}.json"))
    }

    fn claim(&self, svc: &str) -> Option<Value> {
        let text = fs::read_to_string(self.claim_path(svc)).ok()?;
        Some(serde_json::from_str(&text).expect("a claim"))
    }

    fn map(&self, svc: &str) -> Result<Value, String> {
        ws_map(&self.host(), svc, 1, &image(svc))
            .map(|answer| serde_json::from_str(&answer).expect("json"))
    }

    /// A map whose helper dies right after `rbd` mapped: its claim names no mapping.
    fn crashed_map(&self, svc: &str) {
        self.rbd.world().crash = true;
        let died = catch_unwind(AssertUnwindSafe(|| self.map(svc)));
        self.rbd.world().crash = false;
        assert!(died.is_err(), "the map's helper did not die: {died:?}");
        let claim = self.claim(svc).expect("the claim published before the map");
        assert_eq!(
            (&claim["device"], &claim["diskseq"]),
            (&Value::Null, &Value::Null)
        );
    }

    fn sweep(&self) -> Value {
        serde_json::from_str(&ws_sweep(&self.host()).expect("sweep")).expect("json")
    }

    fn removed(&self) -> Vec<(u32, u64)> {
        self.rbd.world().removed.clone()
    }
}

fn args(words: &[&str]) -> Vec<String> {
    words.iter().map(ToString::to_string).collect()
}

#[test]
fn a_map_takes_its_own_workspace_volume_only() {
    let map = Command::WsMap {
        svc: SVC.into(),
        generation: 3,
        image: image(SVC),
    };
    assert_eq!(
        Command::parse(&args(&["ws-map", SVC, "3", &image(SVC)])),
        Ok(map.clone())
    );
    for command in [map, Command::WsUnmap { svc: SVC.into() }, Command::WsSweep] {
        assert_eq!(Command::parse(&command.args()), Ok(command));
    }
    for foreign in [
        image(OTHER),
        UNRELATED.to_string(),
        format!("custom_arcak-t-ABCDEFGH_ws-{SVC}.block"),
        format!("custom_arcak-t-abcdefgh_ws-{SVC}.block@snap"),
        format!("other/custom_arcak-t-abcdefgh_ws-{SVC}.block"),
    ] {
        assert!(
            Command::parse(&args(&["ws-map", SVC, "3", &foreign])).is_err(),
            "{foreign}"
        );
    }
    assert!(Command::parse(&args(&["ws-unmap", "../0123456789abcdef0123456789abc"])).is_err());
    let lab = Lab::new();
    assert!(ws_map(&lab.host(), SVC, 1, &image(OTHER)).is_err());
    assert_eq!(lab.rbd.world().calls, Vec::<String>::new());
}

#[test]
fn a_map_enables_the_exclusive_lock_first_and_publishes_a_durable_claim_of_its_mapping() {
    let lab = Lab::new();
    lab.rbd.add(UNRELATED);
    lab.rbd
        .world()
        .images
        .insert(image(SVC), ("c0ffee02".into(), false));
    assert_eq!(
        lab.map(SVC),
        Ok(json!({ "device": "/dev/rbd1", "imageId": "c0ffee02", "generation": 1 }))
    );
    let mine = image(SVC);
    assert_eq!(
        lab.rbd.world().calls,
        [
            format!("info {mine}"),
            format!("enable {mine}"),
            format!("info {mine}"),
            format!("map {mine}"),
            "pin 1".to_string(),
        ]
    );
    assert_eq!(
        lab.claim(SVC),
        Some(json!({
            "svc": SVC, "generation": 1, "image": mine, "imageId": "c0ffee02", "boot": BOOT,
            "after": 1, "device": 1, "diskseq": 2,
        }))
    );
    let state = lab.top.0.join("state");
    for (path, mode) in [
        (state.clone(), 0o700),
        (state.join("run"), 0o700),
        (lab.claim_path(SVC), 0o600),
    ] {
        assert_eq!(
            fs::symlink_metadata(&path).expect("there").mode() & 0o777,
            mode,
            "{}",
            path.display()
        );
    }
    let mut files: Vec<_> = fs::read_dir(state.join("run"))
        .expect("claims")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("name")
        })
        .collect();
    files.sort();
    assert_eq!(files, [format!(".{SVC}.map"), format!("{SVC}.json")]);
    // A live claim is the map's: a second map is refused, and so is a map of an image mapped with no claim.
    assert!(lab.map(SVC).unwrap_err().contains("live claim"));
    lab.rbd.add(&image(OTHER));
    assert!(
        lab.map(OTHER)
            .unwrap_err()
            .contains("no claim of workspace")
    );
    assert_eq!(lab.removed(), []);
    assert_eq!(lab.claim(OTHER), None);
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
            "no map waited on the host lock: {locks}"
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
        let first = scope.spawn(|| lab.map(SVC));
        begun_rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the first map reaches rbd holding the host lock");
        let second = scope.spawn(|| ws_map(&lab.host(), SVC, 2, &image(SVC)));
        wait_for_a_waiter(&lab.top.0.join("state/ws.lock"));
        go.send(()).expect("go");
        (first.join().expect("first"), second.join().expect("second"))
    });
    assert_eq!(
        first,
        Ok(json!({ "device": "/dev/rbd0", "imageId": ID, "generation": 1 }))
    );
    assert!(second.expect_err("one winner").contains("live claim"));
    let maps = lab
        .rbd
        .world()
        .calls
        .iter()
        .filter(|call| call.starts_with("map"))
        .count();
    assert_eq!(maps, 1);
    assert_eq!(lab.claim(SVC).expect("claim")["generation"], 1);
}

#[test]
fn an_unreadable_claim_refuses_every_map_and_unmap_of_its_workspace() {
    let lab = Lab::new();
    lab.map(SVC).expect("map");
    let good = lab.claim(SVC).expect("claim");
    let path = lab.claim_path(SVC);
    let spoilt = |field: &str, value: Option<Value>| {
        let mut claim = good.clone();
        match value {
            Some(value) => claim[field] = value,
            None => drop(claim.as_object_mut().expect("object").remove(field)),
        }
        claim.to_string()
    };
    for (case, text, mode) in [
        ("open to others", good.to_string(), 0o644),
        (
            "wrong image",
            spoilt("image", Some(json!(image(OTHER)))),
            0o600,
        ),
        ("no device", spoilt("device", None), 0o600),
        (
            "no lifetime fields",
            {
                let mut bare = good.clone();
                let fields = bare.as_object_mut().expect("object");
                fields.remove("device");
                fields.remove("diskseq");
                bare.to_string()
            },
            0o600,
        ),
        (
            "half a lifetime",
            spoilt("device", Some(Value::Null)),
            0o600,
        ),
        ("unknown field", spoilt("extra", Some(json!(1))), 0o600),
        ("broken", "{".to_string(), 0o600),
        ("a fifo", String::new(), 0),
        ("a link", String::new(), 0),
    ] {
        let _ = fs::remove_file(&path);
        if case == "a fifo" {
            let fifo = rustix::fs::FileType::Fifo;
            let mode = rustix::fs::Mode::from_raw_mode(0o600);
            rustix::fs::mknodat(rustix::fs::CWD, &path, fifo, mode, 0).expect("fifo");
        } else if case == "a link" {
            let real = lab.top.0.join("elsewhere.json");
            fs::write(&real, good.to_string()).expect("write");
            fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).expect("mode");
            symlink(&real, &path).expect("link");
        } else {
            fs::write(&path, text).expect("write");
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("mode");
        }
        let calls = lab.rbd.world().calls.len();
        for refused in [lab.map(SVC).map(drop), ws_unmap(&lab.host(), SVC).map(drop)] {
            assert!(
                refused.expect_err(case).contains("cannot be read"),
                "{case}"
            );
        }
        let swept = lab.sweep();
        assert_eq!(swept["fenced"][0]["svc"], SVC, "{case}: {swept}");
        assert_eq!(lab.rbd.world().calls.len(), calls, "{case}: no rbd step");
        assert!(
            fs::symlink_metadata(&path).is_ok(),
            "{case}: the file stays"
        );
    }
    assert_eq!(lab.removed(), []);
    assert_eq!(lab.rbd.image_at(0), Some(image(SVC)));
}

#[test]
fn a_held_or_stuck_mapping_keeps_its_claim_and_the_unmap_acts_on_the_pinned_lifetime() {
    let lab = Lab::new();
    lab.map(SVC).expect("map");
    let diskseq = lab.rbd.diskseq(0).expect("mapped");
    lab.rbd.world().held = vec![4242];
    let refused = ws_unmap(&lab.host(), SVC).expect_err("held");
    assert!(refused.contains("held open by pids [4242]"), "{refused}");
    assert_eq!(lab.removed(), []);
    assert!(lab.claim(SVC).is_some());
    // A removal that leaves the mapping is refused too, the claim kept.
    lab.rbd.world().held = Vec::new();
    lab.rbd.world().stuck = true;
    let refused = ws_unmap(&lab.host(), SVC).expect_err("stuck");
    assert!(
        refused.contains("still mapped after its removal"),
        "{refused}"
    );
    assert!(lab.claim(SVC).is_some());
    lab.rbd.world().stuck = false;
    lab.rbd.world().removed.clear();
    assert_eq!(
        ws_unmap(&lab.host(), SVC),
        Ok(json!({ "unmapped": "/dev/rbd0" }).to_string())
    );
    assert_eq!(lab.removed(), [(0, diskseq)]);
    let calls = lab.rbd.world().calls.clone();
    assert_eq!(calls[calls.len() - 2..], ["pin 0", "remove 0"]);
    assert_eq!(lab.claim(SVC), None);
    assert_eq!(
        ws_unmap(&lab.host(), SVC),
        Ok(json!({ "unmapped": null }).to_string())
    );
}

#[test]
fn an_image_changed_between_the_check_and_the_unmap_is_refused() {
    let lab = Lab::new();
    lab.map(SVC).expect("map");
    lab.rbd.world().during_holders = Some(Box::new(|rbd: &FakeRbd| {
        rbd.drop_mapping(0);
        rbd.add_at(0, UNRELATED);
    }));
    let refused = ws_unmap(&lab.host(), SVC).expect_err("changed");
    assert!(
        refused.contains("changed between the check and the unmap"),
        "{refused}"
    );
    assert_eq!(lab.removed(), []);
    assert_eq!(lab.rbd.image_at(0).as_deref(), Some(UNRELATED));
    assert!(lab.claim(SVC).is_some());
}

#[test]
fn a_crashed_map_is_swept_and_an_unrelated_claimless_mapping_is_left_alone() {
    let lab = Lab::new();
    lab.rbd.add(UNRELATED);
    lab.rbd.add(&image(OTHER));
    lab.crashed_map(SVC);
    let diskseq = lab.rbd.diskseq(2).expect("the crashed map's mapping");
    assert_eq!(lab.rbd.image_at(2), Some(image(SVC)));
    assert_eq!(
        lab.sweep(),
        json!({ "swept": [{ "svc": SVC, "unmapped": "/dev/rbd2" }], "fenced": [] })
    );
    assert_eq!(lab.removed(), [(2, diskseq)]);
    assert_eq!(lab.claim(SVC), None);
    assert_eq!(lab.rbd.image_at(0).as_deref(), Some(UNRELATED));
    assert_eq!(lab.rbd.image_at(1), Some(image(OTHER)));
    assert_eq!(lab.sweep(), json!({ "swept": [], "fenced": [] }));
}

#[test]
fn a_crashed_maps_claim_adopts_no_later_mapping_of_its_image() {
    let lab = Lab::new();
    lab.crashed_map(SVC);
    // Its mapping is unmapped by someone else, and the image mapped again later, at the same number.
    lab.rbd.drop_mapping(0);
    lab.rbd.add_at(0, &image(SVC));
    let swept = lab.sweep();
    assert_eq!(swept["swept"], json!([]));
    assert_eq!(swept["fenced"][0]["svc"], SVC, "{swept}");
    for refused in [
        lab.map(SVC).map(|_| ()),
        ws_unmap(&lab.host(), SVC).map(|_| ()),
    ] {
        assert!(refused.expect_err("fenced").contains("nothing proves"));
    }
    // Another disk made between the claim and the map leaves the same doubt.
    let other = Lab::new();
    other.rbd.world().disk_first = true;
    other.crashed_map(SVC);
    assert_eq!(other.sweep()["fenced"][0]["svc"], SVC);
    assert_eq!((lab.removed(), other.removed()), (vec![], vec![]));
    assert_eq!(lab.rbd.image_at(0), Some(image(SVC)));
    assert!(lab.claim(SVC).is_some() && other.claim(SVC).is_some());
}

#[test]
fn a_reused_device_number_or_another_boot_unmaps_nothing() {
    for (case, after) in [
        ("an unrelated image at the number", UNRELATED.to_string()),
        ("the image mapped again at the number", image(SVC)),
        ("another boot", String::new()),
    ] {
        let lab = Lab::new();
        lab.map(SVC).expect("map");
        if after.is_empty() {
            fs::write(
                lab.top.0.join("boot_id"),
                "00000000-0000-4000-8000-000000000002\n",
            )
            .expect("boot");
        } else {
            lab.rbd.drop_mapping(0);
            lab.rbd.add_at(0, &after);
        }
        assert_eq!(
            ws_unmap(&lab.host(), SVC),
            Ok(json!({ "unmapped": null }).to_string()),
            "{case}"
        );
        assert_eq!(lab.removed(), [], "{case}");
        assert!(lab.rbd.image_at(0).is_some(), "{case}");
        assert_eq!(lab.claim(SVC), None, "{case}: a stale claim is withdrawn");
    }
}

#[test]
fn the_state_folder_is_checked_before_anything_is_made_or_changed_in_it() {
    let lab = Lab::new();
    assert_eq!(
        ws_unmap(&lab.host(), SVC),
        Ok(json!({ "unmapped": null }).to_string())
    );
    let target = lab.top.0.join("target");
    fs::create_dir(&target).expect("target");
    // Closed to others, as the helper wants its own: only refusing the link keeps it out.
    fs::set_permissions(&target, fs::Permissions::from_mode(0o700)).expect("mode");
    let open = lab.top.0.join("open");
    fs::create_dir(&open).expect("open");
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).expect("mode");
    let shared = lab.top.0.join("shared");
    fs::create_dir(&shared).expect("shared");
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o770)).expect("mode");
    symlink(&target, lab.top.0.join("linked")).expect("link");
    for (case, state) in [
        ("a link", lab.top.0.join("linked")),
        ("others may write its parent", open.join("state")),
        ("others may enter it", shared.clone()),
    ] {
        let host = WsHost {
            state,
            ..lab.host()
        };
        assert!(ws_unmap(&host, SVC).is_err(), "{case}");
        assert!(ws_sweep(&host).is_err(), "{case}");
    }
    for (folder, mode) in [(&target, 0o700), (&open, 0o777), (&shared, 0o770)] {
        assert_eq!(fs::metadata(folder).expect("there").mode() & 0o777, mode);
        assert_eq!(
            fs::read_dir(folder).expect("folder").count(),
            0,
            "{}",
            folder.display()
        );
    }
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
fn the_rbd_tool_maps_exclusively_keeping_the_host_lock_and_removes_by_number() {
    let dir = Scratch::new();
    let calls = dir.0.join("calls");
    write_stub(
        &dir.0.join("rbd"),
        &format!(
            "#!/bin/sh\necho \"$*\" >> {calls}\nreadlink /proc/self/fd/0 >> {calls}\ncase \"$3\" in\n\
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
        dev: dir.0.join("dev"),
        proc: dir.0.join("proc"),
        remove: remove.clone(),
    };
    let image = image(SVC);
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
    let out_path = dir.0.join("out");
    let out = fs::File::create(&out_path).expect("out");
    tool.map(&image, lock.as_fd(), out.into()).expect("map");
    assert_eq!(fs::read_to_string(&out_path).expect("out"), "/dev/rbd7\n");
    assert_eq!(
        fs::read_to_string(&calls).expect("calls"),
        format!(
            "--id incus info --format json incus/{image}\n/dev/null\n\
             --id incus feature enable incus/{image} exclusive-lock\n/dev/null\n\
             --id incus device map --exclusive -o lock_timeout={LOCK_WAIT} incus/{image}\n{}\n",
            lock_path.display()
        )
    );
    let pin = Pin(fs::File::open("/dev/null").expect("null").into());
    tool.remove(7, &pin).expect("remove");
    assert_eq!(fs::read_to_string(&remove).expect("remove"), "7 force");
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
            fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_block_device())
        })
}

#[test]
fn the_rbd_tool_finds_the_processes_holding_a_mapping_open() {
    let dir = Scratch::new();
    let Some(node) = block_node(&dir.0) else {
        eprintln!("skipped: no block device node can be made or found here");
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
    let tool = RbdTool {
        program: PathBuf::from("/nonexistent"),
        devices: dir.0.join("devices"),
        dev: dir.0.join("dev"),
        proc: dir.0.join("proc"),
        remove: dir.0.join("remove"),
    };
    assert_eq!(tool.holders(5), Ok(vec![111]));
}
