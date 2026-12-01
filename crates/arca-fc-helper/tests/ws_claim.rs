//! A workspace volume's claim (`ws-map`, `ws-unmap`, `ws-sweep`) on a fake `rbd` and a fake mapping list, in a
//! scratch folder: no test maps, unmaps or changes anything on the host.

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::{AsFd as _, BorrowedFd};
use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _};
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use arca_fc_helper::Command;
use arca_fc_helper::ws_claim::{
    ClaimRead, ImageInfo, RbdTool, Volumes, WsHost, read_claim, ws_map, ws_sweep, ws_unmap,
};
use serde_json::{Value, json};

const SVC: &str = "0123456789abcdef0123456789abcdef";
const OTHER: &str = "fedcba9876543210fedcba9876543210";
const THIRD: &str = "00112233445566778899aabbccddeeff";
const UNRELATED: &str = "unrelated-fixture-0000";

fn image(svc: &str) -> String {
    format!("custom_arcak-t-abcd2345_ws-{svc}.block")
}

static SCRATCH: AtomicU64 = AtomicU64::new(0);

/// A new scratch folder under the temp folder, removed when dropped.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let n = SCRATCH.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("afh-ws-{}-{n}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch");
        Self(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

type Hook = Box<dyn FnOnce(&Path) + Send>;

#[derive(Default)]
struct World {
    images: BTreeMap<String, ImageInfo>,
    calls: Vec<String>,
    held: BTreeMap<String, Vec<u32>>,
    crash_after_map: bool,
    on_holders: Option<Hook>,
    on_map: Option<Hook>,
    on_unmap: Option<Hook>,
    /// Holds the next map once its mapping is made: it says so, then waits to be let go.
    map_gate: Option<(Sender<()>, Receiver<()>)>,
}

/// A fake `rbd` over a fake mapping list laid out as the kernel's: one folder per mapping number, with its pool,
/// namespace, image name, image id and snapshot. A second map of a mapped image fails, as krbd's exclusive lock does.
struct FakeRbd {
    devices: PathBuf,
    world: Mutex<World>,
}

/// The kernel's disk sequence: every new disk's number is larger than any before it in the same boot.
static DISKSEQ: AtomicU64 = AtomicU64::new(1);

/// Adds a mapping of `name` under the lowest free number, as the kernel does, and answers that number. Its disk
/// sequence number is in `sys/dev/block/<major>:<minor>/diskseq`, beside the mapping list `sys/bus/rbd/devices`.
fn attach(devices: &Path, name: &str, image_id: &str) -> String {
    let id = (0_u32..)
        .find(|id| !devices.join(id.to_string()).exists())
        .expect("a free number");
    let dir = devices.join(id.to_string());
    fs::create_dir(&dir).expect("mapping");
    let minor = (id * 16).to_string();
    for (file, value) in [
        ("pool", "incus"),
        ("pool_ns", ""),
        ("name", name),
        ("image_id", image_id),
        ("current_snap", "-"),
        ("major", "251"),
        ("minor", minor.as_str()),
    ] {
        fs::write(dir.join(file), format!("{value}\n")).expect("sysfs file");
    }
    let block = devices.join(format!("../../../dev/block/251:{minor}"));
    fs::create_dir_all(&block).expect("block");
    let seq = DISKSEQ.fetch_add(1, Ordering::SeqCst);
    fs::write(block.join("diskseq"), format!("{seq}\n")).expect("diskseq");
    id.to_string()
}

fn mapping_of(devices: &Path, name: &str) -> Option<String> {
    let read = |dir: &Path, file: &str| {
        fs::read_to_string(dir.join(file))
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    fs::read_dir(devices).ok()?.flatten().find_map(|entry| {
        let dir = entry.path();
        (read(&dir, "pool") == "incus"
            && read(&dir, "name") == name
            && read(&dir, "current_snap") == "-")
            .then(|| entry.file_name().to_string_lossy().into_owned())
    })
}

impl FakeRbd {
    fn new(dir: &Path) -> Self {
        let devices = dir.join("sys/bus/rbd/devices");
        fs::create_dir_all(&devices).expect("devices");
        fs::write(
            dir.join("boot_id"),
            "00000000-0000-4000-8000-000000000001\n",
        )
        .expect("boot id");
        Self {
            devices,
            world: Mutex::new(World::default()),
        }
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.world
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn image(&self, name: &str, id: &str, features: &[&str]) {
        self.world().images.insert(
            name.to_string(),
            ImageInfo {
                id: id.to_string(),
                features: features.iter().map(ToString::to_string).collect(),
            },
        );
    }

    /// A mapping made by someone other than the helper.
    fn attach(&self, name: &str, image_id: &str) -> String {
        attach(&self.devices, name, image_id)
    }

    /// A mapping gone without the helper (a host restart).
    fn detach(&self, id: &str) {
        fs::remove_dir_all(self.devices.join(id)).expect("detach");
    }

    /// The host restarts: a new boot, and every mapping gone.
    fn restart(&self) {
        let dir = self.devices.join("../../../..");
        fs::write(
            dir.join("boot_id"),
            "00000000-0000-4000-8000-000000000002\n",
        )
        .expect("boot id");
        fs::remove_dir_all(&self.devices).expect("mappings");
        fs::create_dir_all(&self.devices).expect("devices");
    }

    /// Every mapping: its number and image name.
    fn mapped(&self) -> Vec<(String, String)> {
        let mut found: Vec<(String, String)> = fs::read_dir(&self.devices)
            .expect("devices")
            .flatten()
            .map(|entry| {
                let name = fs::read_to_string(entry.path().join("name")).unwrap_or_default();
                (
                    entry.file_name().to_string_lossy().into_owned(),
                    name.trim().to_string(),
                )
            })
            .collect();
        found.sort();
        found
    }

    fn unmaps(&self) -> Vec<String> {
        self.world()
            .calls
            .iter()
            .filter(|call| call.starts_with("unmap"))
            .cloned()
            .collect()
    }

    fn host(&self, dir: &Path) -> WsHost<'_> {
        WsHost {
            state: dir.join("state"),
            devices: self.devices.clone(),
            blocks: dir.join("sys/dev/block"),
            boot: dir.join("boot_id"),
            volumes: self,
        }
    }
}

impl Volumes for FakeRbd {
    fn info(&self, image: &str) -> Result<ImageInfo, String> {
        let mut world = self.world();
        world.calls.push(format!("info {image}"));
        world.images.get(image).cloned().ok_or_else(|| {
            format!("rbd: error opening image {image}: (2) No such file or directory")
        })
    }

    fn enable_exclusive_lock(&self, image: &str) -> Result<(), String> {
        let mut world = self.world();
        world
            .calls
            .push(format!("feature enable {image} exclusive-lock"));
        let info = world.images.get_mut(image).ok_or("rbd: no such image")?;
        info.features.push("exclusive-lock".to_string());
        Ok(())
    }

    fn map(&self, image: &str, _lock: BorrowedFd<'_>) -> Result<String, String> {
        let (gate, crash, id) = {
            let mut world = self.world();
            world.calls.push(format!("map --exclusive {image}"));
            let id = world.images.get(image).map(|info| info.id.clone());
            (world.map_gate.take(), world.crash_after_map, id)
        };
        if let Some(hook) = self.world().on_map.take() {
            hook(&self.devices);
        }
        let id = id.ok_or("rbd: map failed: (2) No such file or directory")?;
        if mapping_of(&self.devices, image).is_some() {
            return Err("rbd: map failed: (30) Read-only file system".to_string());
        }
        let number = attach(&self.devices, image, &id);
        if let Some((entered, release)) = gate {
            entered.send(()).expect("the test waits");
            release.recv().expect("the test lets the map go");
        }
        assert!(!crash, "the helper crashed after its map, before its claim");
        Ok(format!("/dev/rbd{number}"))
    }

    fn unmap(&self, target: &str) -> Result<(), String> {
        let held = {
            let mut world = self.world();
            world.calls.push(format!("unmap {target}"));
            world.held.clone()
        };
        if let Some(hook) = self.world().on_unmap.take() {
            hook(&self.devices);
        }
        let id = match target.strip_prefix("/dev/rbd") {
            Some(id) => Some(id.to_string()),
            None => target
                .strip_prefix("incus/")
                .and_then(|name| mapping_of(&self.devices, name)),
        };
        let id = id
            .filter(|id| self.devices.join(id).exists())
            .ok_or_else(|| format!("rbd: {target}: not mapped"))?;
        if held.get(&id).is_some_and(|pids| !pids.is_empty()) {
            return Err("rbd: sysfs write failed: (16) Device or resource busy".to_string());
        }
        fs::remove_dir_all(self.devices.join(&id)).map_err(|error| error.to_string())
    }

    fn holders(&self, id: &str) -> Result<Vec<u32>, String> {
        let (hook, held) = {
            let mut world = self.world();
            world.calls.push(format!("holders {id}"));
            (
                world.on_holders.take(),
                world.held.get(id).cloned().unwrap_or_default(),
            )
        };
        if let Some(hook) = hook {
            hook(&self.devices);
        }
        Ok(held)
    }
}

fn words(list: &[&str]) -> Vec<String> {
    list.iter().map(ToString::to_string).collect()
}

fn mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).expect("metadata").mode() & 0o7777
}

fn claims(dir: &Path) -> PathBuf {
    dir.join("state/run")
}

/// Maps `svc`'s volume through the helper, made as an image that has the exclusive lock already.
fn mapped(rbd: &FakeRbd, dir: &Path, svc: &str, image_id: &str) -> Value {
    rbd.image(&image(svc), image_id, &["layering", "exclusive-lock"]);
    let answer = ws_map(&rbd.host(dir), svc, 1, &image(svc)).expect("mapped");
    serde_json::from_str(&answer).expect("json")
}

/// A map that crashes after `rbd` mapped the image and before its claim names the device.
fn crashed_map(rbd: &FakeRbd, dir: &Path, svc: &str, image_id: &str) {
    rbd.image(&image(svc), image_id, &["layering", "exclusive-lock"]);
    rbd.world().crash_after_map = true;
    let crashed = std::panic::catch_unwind(AssertUnwindSafe(|| {
        ws_map(&rbd.host(dir), svc, 1, &image(svc))
    }));
    rbd.world().crash_after_map = false;
    assert!(crashed.is_err(), "the map crashed: {crashed:?}");
    assert!(
        mapping_of(&rbd.devices, &image(svc)).is_some(),
        "the crash left its map"
    );
}

/// Waits until a process waits for the host lock `lock`, as the kernel's lock list shows it.
fn await_lock_waiter(lock: &Path) {
    let meta = fs::metadata(lock).expect("the lock");
    let key = format!(
        " {:02x}:{:02x}:{} ",
        rustix::fs::major(meta.dev()),
        rustix::fs::minor(meta.dev()),
        meta.ino()
    );
    let until = Instant::now() + Duration::from_secs(60);
    while !fs::read_to_string("/proc/locks")
        .expect("/proc/locks")
        .lines()
        .any(|line| line.contains("->") && line.contains(&key))
    {
        assert!(
            Instant::now() < until,
            "nothing waits for {}",
            lock.display()
        );
        std::thread::yield_now();
    }
}

#[test]
fn two_maps_of_one_workspace_at_once_have_one_winner() {
    let dir = Scratch::new();
    let rbd = FakeRbd::new(&dir.0);
    rbd.image(&image(SVC), "1a2b3c", &["layering", "exclusive-lock"]);
    let (entered, in_map) = channel();
    let (release, released) = channel();
    rbd.world().map_gate = Some((entered, released));
    let answers = std::thread::scope(|scope| {
        let first = scope.spawn(|| ws_map(&rbd.host(&dir.0), SVC, 1, &image(SVC)));
        in_map.recv().expect("the first map is under way");
        // The second starts while the first is mapping, and waits for the host lock.
        let second = scope.spawn(|| ws_map(&rbd.host(&dir.0), SVC, 2, &image(SVC)));
        await_lock_waiter(&dir.0.join("state/ws.lock"));
        release.send(()).expect("the first map goes on");
        [first.join().expect("first"), second.join().expect("second")]
    });
    let won = answers[0].as_ref().expect("the first map wins");
    let why = answers[1].as_ref().expect_err("the second is refused");
    assert!(why.contains("live claim"), "{why}");
    assert_eq!(rbd.mapped().len(), 1, "one mapping");
    let device: Value = serde_json::from_str(won).expect("json");
    match read_claim(&claims(&dir.0), SVC) {
        ClaimRead::Claim(claim) => {
            assert_eq!(claim.device.as_deref(), device["device"].as_str());
            assert_eq!(claim.generation, 1);
        }
        other => panic!("the winner's claim: {other:?}"),
    }
}

#[test]
fn a_name_other_than_the_workspaces_own_image_is_refused_before_any_step() {
    let good = words(&["ws-map", SVC, "3", &image(SVC)]);
    let parsed = Command::parse(&good).expect("the workspace's own image");
    assert_eq!(parsed.args(), good);
    for name in [
        UNRELATED.to_string(),
        image(OTHER),
        format!("{}@snap", image(SVC)),
        format!("incus/{}", image(SVC)),
        format!("custom_arcak-t-abcd2345_ws-{SVC}"),
        format!("custom_arcak-t-ABCD2345_ws-{SVC}.block"),
        format!("custom_arcak-t-abcd234_ws-{SVC}.block"),
        format!("custom_arcak-scratch-t-abcd2345_ws-{SVC}.block"),
    ] {
        let why = Command::parse(&words(&["ws-map", SVC, "3", &name])).expect_err(&name);
        assert!(why.contains("is not workspace"), "{name}: {why}");
    }
    for svc in [
        "0123",
        "0123456789ABCDEF0123456789ABCDEF",
        "../23456789abcdef0123456789abcdef",
    ] {
        let why = Command::parse(&words(&["ws-unmap", svc])).expect_err(svc);
        assert!(why.contains("is not a workspace id"), "{svc}: {why}");
    }
    assert!(Command::parse(&words(&["ws-map", SVC, "-1", &image(SVC)])).is_err());
    assert_eq!(
        Command::parse(&words(&["ws-sweep"])).map(|command| command.args()),
        Ok(words(&["ws-sweep"]))
    );
    // The library refuses it too, before any `rbd` step.
    let dir = Scratch::new();
    let rbd = FakeRbd::new(&dir.0);
    rbd.image(UNRELATED, "99", &["layering"]);
    let why = ws_map(&rbd.host(&dir.0), SVC, 1, UNRELATED).expect_err("a foreign name");
    assert!(why.contains("is not workspace"), "{why}");
    assert!(rbd.world().calls.is_empty(), "{:?}", rbd.world().calls);
    assert!(rbd.mapped().is_empty());
}

#[test]
fn a_map_enables_the_exclusive_lock_first_maps_exclusively_and_publishes_its_claim() {
    let dir = Scratch::new();
    let rbd = FakeRbd::new(&dir.0);
    let name = image(SVC);
    rbd.image(&name, "5e6f", &["layering"]);
    let answer: Value =
        serde_json::from_str(&ws_map(&rbd.host(&dir.0), SVC, 7, &name).expect("mapped"))
            .expect("json");
    assert_eq!(
        rbd.world().calls,
        [
            format!("info {name}"),
            format!("feature enable {name} exclusive-lock"),
            format!("info {name}"),
            format!("map --exclusive {name}"),
        ]
    );
    assert_eq!(answer["device"], "/dev/rbd0");
    let path = claims(&dir.0).join(format!("{SVC}.json"));
    assert_eq!(mode(&claims(&dir.0)), 0o700);
    assert_eq!(mode(&path), 0o600);
    let mut claim: Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("claim")).expect("json");
    // The mapping was made after the claim: its disk sequence number is larger than any the host had before.
    let (after, diskseq) = (claim["after"].take(), claim["diskseq"].take());
    assert!(after.as_u64() < diskseq.as_u64(), "{after} {diskseq}");
    assert_eq!(
        claim,
        json!({"svc": SVC, "generation": 7, "pool": "incus", "image": name, "imageId": "5e6f",
            "boot": "00000000-0000-4000-8000-000000000001", "after": null, "device": "/dev/rbd0", "diskseq": null,
            "fenced": false})
    );
    let files: Vec<String> = fs::read_dir(claims(&dir.0))
        .expect("claims")
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(files, [format!("{SVC}.json")], "no temporary file is left");
}

#[test]
fn an_unreadable_claim_refuses_every_map_and_unmap_of_its_workspace() {
    let dir = Scratch::new();
    let rbd = FakeRbd::new(&dir.0);
    mapped(&rbd, &dir.0, SVC, "1a2b");
    let path = claims(&dir.0).join(format!("{SVC}.json"));
    let other_image = json!({"svc": SVC, "generation": 1, "pool": "incus", "image": image(OTHER), "imageId": "1a2b", "device": "/dev/rbd0"});
    for broken in ["{\"svc\": \"012", &other_image.to_string(), ""] {
        fs::write(&path, broken).expect("broken claim");
        let calls = rbd.world().calls.len();
        let mapped_before = rbd.mapped();
        for answer in [
            ws_map(&rbd.host(&dir.0), SVC, 2, &image(SVC)),
            ws_unmap(&rbd.host(&dir.0), SVC),
        ] {
            let why = answer.expect_err(broken);
            assert!(why.contains("cannot be read"), "{broken}: {why}");
        }
        assert_eq!(rbd.mapped(), mapped_before, "{broken}");
        assert!(
            rbd.world().calls[calls..]
                .iter()
                .all(|call| !call.contains("map")),
            "{broken}: {:?}",
            rbd.world().calls
        );
        assert!(matches!(
            read_claim(&claims(&dir.0), SVC),
            ClaimRead::Unreadable(_)
        ));
    }
    // A link in the claim's place is no claim.
    fs::remove_file(&path).expect("remove");
    std::os::unix::fs::symlink(dir.0.join("elsewhere.json"), &path).expect("link");
    let why = ws_unmap(&rbd.host(&dir.0), SVC).expect_err("a link");
    assert!(why.contains("cannot be read"), "{why}");
    assert_eq!(rbd.mapped().len(), 1);
}

#[test]
fn a_map_abandoned_by_a_crash_before_its_claim_is_swept() {
    let dir = Scratch::new();
    let rbd = FakeRbd::new(&dir.0);
    crashed_map(&rbd, &dir.0, SVC, "77aa");
    let swept = ws_sweep(&rbd.host(&dir.0)).expect("the sweep");
    assert!(rbd.mapped().is_empty(), "{swept}");
    assert!(matches!(
        read_claim(&claims(&dir.0), SVC),
        ClaimRead::Absent
    ));
    // The workspace maps again.
    let answer: Value = serde_json::from_str(
        &ws_map(&rbd.host(&dir.0), SVC, 2, &image(SVC)).expect("mapped again"),
    )
    .expect("json");
    assert_eq!(answer["device"], "/dev/rbd0");
}

#[test]
fn the_rbd_tool_maps_exclusively_as_the_ceph_client_incus() {
    let dir = Scratch::new();
    let calls = dir.0.join("calls");
    let stub = dir.0.join("rbd");
    let script = format!(
        "#!/bin/sh\necho \"$*\" >> {}\ncase \"$*\" in\n *' info '*) echo '{{\"id\":\"ab12\",\"features\":[\"layering\"],\"name\":\"x\"}}' ;;\n *' map '*) echo /dev/rbd4 ;;\nesac\n",
        calls.display()
    );
    let status = std::process::Command::new("sh")
        .args([
            "-c",
            "rm -f \"$2\" && printf %s \"$1\" > \"$2\" && chmod 755 \"$2\"",
            "sh",
            &script,
        ])
        .arg(&stub)
        .status()
        .expect("sh");
    assert!(status.success());
    let tool = RbdTool {
        program: stub,
        devices: dir.0.join("devices"),
        proc: dir.0.join("proc"),
    };
    let name = image(SVC);
    assert_eq!(
        tool.info(&name),
        Ok(ImageInfo {
            id: "ab12".to_string(),
            features: vec!["layering".to_string()]
        })
    );
    tool.enable_exclusive_lock(&name).expect("enable");
    let lock = fs::File::create(dir.0.join("lock")).expect("lock");
    assert_eq!(tool.map(&name, lock.as_fd()).as_deref(), Ok("/dev/rbd4"));
    tool.unmap("/dev/rbd4").expect("unmap");
    assert_eq!(
        fs::read_to_string(&calls)
            .expect("calls")
            .lines()
            .collect::<Vec<_>>(),
        [
            format!("--id incus info --format json incus/{name}"),
            format!("--id incus feature enable incus/{name} exclusive-lock"),
            format!("--id incus device map --exclusive incus/{name}"),
            "--id incus device unmap /dev/rbd4".to_string(),
        ]
    );
}

#[test]
#[ignore = "needs a block device node in /dev, which CI's test sandbox lacks: run it with --ignored on a host"]
fn a_mappings_holders_are_the_processes_with_its_device_open() {
    // A block device of this host stands in for the mapping: `holders` reads its number from the mapping's `major`
    // and `minor`, and the processes' open files from `/proc`, here a scratch one whose descriptors are links.
    // A host without one cannot run this test: it fails rather than passing on nothing.
    let block = fs::read_dir("/dev")
        .expect("/dev")
        .flatten()
        .map(|entry| entry.path())
        .find(|path| fs::metadata(path).is_ok_and(|meta| meta.file_type().is_block_device()))
        .expect("a block device node in /dev to stand in for a mapping");
    let rdev = fs::metadata(&block).expect("block").rdev();
    let dir = Scratch::new();
    let devices = dir.0.join("devices");
    fs::create_dir_all(devices.join("3")).expect("mapping");
    fs::write(
        devices.join("3/major"),
        format!("{}\n", rustix::fs::major(rdev)),
    )
    .expect("major");
    fs::write(
        devices.join("3/minor"),
        format!("{}\n", rustix::fs::minor(rdev)),
    )
    .expect("minor");
    let proc = dir.0.join("proc");
    for (pid, fd, target) in [
        ("41", "3", block.as_path()),
        ("42", "1", Path::new("/dev/null")),
        ("43", "7", block.as_path()),
    ] {
        fs::create_dir_all(proc.join(pid).join("fd")).expect("fd folder");
        std::os::unix::fs::symlink(target, proc.join(pid).join("fd").join(fd)).expect("fd");
    }
    fs::create_dir_all(proc.join("self")).expect("not a pid");
    let tool = RbdTool {
        program: PathBuf::from("/nonexistent/rbd"),
        devices,
        proc,
    };
    let mut held = tool.holders("3").expect("holders");
    held.sort_unstable();
    assert_eq!(held, [41, 43]);
}

#[test]
fn a_sweep_leaves_every_mapping_it_cannot_prove_a_crashed_workspace_map_alone() {
    let dir = Scratch::new();
    let rbd = FakeRbd::new(&dir.0);
    // Claimless mappings that are not the helper's: another image of the pool, and a workspace's image mapped by
    // someone else.
    rbd.attach(UNRELATED, "b1b1");
    rbd.attach(&image(THIRD), "c3c3");
    // A workspace whose claim cannot be read.
    mapped(&rbd, &dir.0, SVC, "a0a0");
    fs::write(claims(&dir.0).join(format!("{SVC}.json")), "{").expect("broken claim");
    // A crashed map whose device a process holds.
    crashed_map(&rbd, &dir.0, OTHER, "d4d4");
    rbd.world().held.insert(
        mapping_of(&rbd.devices, &image(OTHER)).expect("mapped"),
        vec![4242],
    );
    let before = rbd.mapped();
    let answer: Value =
        serde_json::from_str(&ws_sweep(&rbd.host(&dir.0)).expect("the sweep")).expect("json");
    assert_eq!(rbd.mapped(), before, "{answer}");
    assert!(rbd.unmaps().is_empty(), "{:?}", rbd.unmaps());
    let fenced: Vec<&str> = answer["fenced"]
        .as_array()
        .expect("fenced")
        .iter()
        .filter_map(|entry| entry["svc"].as_str())
        .collect();
    assert_eq!(fenced, [SVC, OTHER], "{answer}");
}

#[test]
fn a_device_number_reused_by_an_unrelated_mapping_is_not_unmapped() {
    let dir = Scratch::new();
    let rbd = FakeRbd::new(&dir.0);
    assert_eq!(mapped(&rbd, &dir.0, SVC, "a1a1")["device"], "/dev/rbd0");
    // The host restarts: the mapping is gone, the claim is not, and another image now has number 0.
    rbd.detach("0");
    assert_eq!(rbd.attach(UNRELATED, "b2b2"), "0");
    let answer = ws_unmap(&rbd.host(&dir.0), SVC).expect("a stale claim is cleared");
    assert_eq!(
        rbd.mapped(),
        [("0".to_string(), UNRELATED.to_string())],
        "{answer}"
    );
    assert!(rbd.unmaps().is_empty(), "{:?}", rbd.unmaps());
    assert!(matches!(
        read_claim(&claims(&dir.0), SVC),
        ClaimRead::Absent
    ));
}

#[test]
fn an_image_changed_between_the_check_and_the_unmap_is_refused() {
    let dir = Scratch::new();
    let rbd = FakeRbd::new(&dir.0);
    mapped(&rbd, &dir.0, SVC, "a2a2");
    // While the helper looks for holders, number 0 is unmapped and given to another image.
    rbd.world().on_holders = Some(Box::new(|devices: &Path| {
        fs::remove_dir_all(devices.join("0")).expect("gone");
        assert_eq!(attach(devices, UNRELATED, "b3b3"), "0");
    }));
    let why = ws_unmap(&rbd.host(&dir.0), SVC).expect_err("refused");
    assert!(why.contains("changed"), "{why}");
    assert_eq!(rbd.mapped(), [("0".to_string(), UNRELATED.to_string())]);
    assert!(rbd.unmaps().is_empty(), "{:?}", rbd.unmaps());
    assert!(
        matches!(read_claim(&claims(&dir.0), SVC), ClaimRead::Claim(_)),
        "the claim stays"
    );
}

#[test]
fn a_map_after_a_crash_before_its_claim_ends_the_abandoned_map_first() {
    let dir = Scratch::new();
    let rbd = FakeRbd::new(&dir.0);
    rbd.attach(UNRELATED, "b4b4");
    crashed_map(&rbd, &dir.0, SVC, "a3a3");
    let answer: Value = serde_json::from_str(
        &ws_map(&rbd.host(&dir.0), SVC, 2, &image(SVC)).expect("mapped again"),
    )
    .expect("json");
    assert_eq!(
        rbd.mapped(),
        [
            ("0".to_string(), UNRELATED.to_string()),
            ("1".to_string(), image(SVC))
        ],
        "{answer}"
    );
    assert_eq!(rbd.unmaps(), ["unmap /dev/rbd1"]);
    match read_claim(&claims(&dir.0), SVC) {
        ClaimRead::Claim(claim) => {
            assert_eq!(
                (claim.generation, claim.device.as_deref()),
                (2, Some("/dev/rbd1"))
            );
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_mapping_made_after_a_restart_is_not_a_crashed_maps_own() {
    let dir = Scratch::new();
    let rbd = FakeRbd::new(&dir.0);
    crashed_map(&rbd, &dir.0, SVC, "a5a5");
    // The host restarts, and someone maps the same image again: it gets the crashed map's number.
    rbd.restart();
    assert_eq!(rbd.attach(&image(SVC), "a5a5"), "0");
    let before = rbd.mapped();
    let answer: Value =
        serde_json::from_str(&ws_sweep(&rbd.host(&dir.0)).expect("the sweep")).expect("json");
    assert_eq!(answer["swept"], json!([]), "{answer}");
    assert_eq!(answer["fenced"][0]["svc"], SVC, "{answer}");
    for refused in [
        ws_map(&rbd.host(&dir.0), SVC, 2, &image(SVC)),
        ws_unmap(&rbd.host(&dir.0), SVC),
    ] {
        refused.expect_err("fenced");
    }
    assert_eq!(rbd.mapped(), before);
    assert!(rbd.unmaps().is_empty(), "{:?}", rbd.unmaps());
    assert!(matches!(
        read_claim(&claims(&dir.0), SVC),
        ClaimRead::Claim(_)
    ));
}

#[test]
fn a_map_that_fails_after_another_mapper_won_leaves_that_mapping_alone() {
    let dir = Scratch::new();
    let rbd = FakeRbd::new(&dir.0);
    rbd.image(&image(SVC), "a6a6", &["layering", "exclusive-lock"]);
    // Between the helper's check and its map, someone else maps the image: the helper's map fails.
    rbd.world().on_map = Some(Box::new(|devices: &Path| {
        assert_eq!(attach(devices, &image(SVC), "a6a6"), "0");
    }));
    let why = ws_map(&rbd.host(&dir.0), SVC, 1, &image(SVC)).expect_err("the map failed");
    assert!(why.contains("Read-only"), "{why}");
    let theirs = [("0".to_string(), image(SVC))];
    assert_eq!(rbd.mapped(), theirs);
    assert!(rbd.unmaps().is_empty(), "{:?}", rbd.unmaps());
    assert!(matches!(
        read_claim(&claims(&dir.0), SVC),
        ClaimRead::Claim(_)
    ));
    // A sweep does not take it for the failed map's either; once it is gone, the claim is cleared.
    let answer: Value =
        serde_json::from_str(&ws_sweep(&rbd.host(&dir.0)).expect("the sweep")).expect("json");
    assert_eq!(answer["fenced"][0]["svc"], SVC, "{answer}");
    assert_eq!(rbd.mapped(), theirs);
    assert!(rbd.unmaps().is_empty(), "{:?}", rbd.unmaps());
    rbd.detach("0");
    let answer: Value =
        serde_json::from_str(&ws_sweep(&rbd.host(&dir.0)).expect("the sweep")).expect("json");
    assert_eq!(answer["swept"], json!([SVC]), "{answer}");
    assert!(matches!(
        read_claim(&claims(&dir.0), SVC),
        ClaimRead::Absent
    ));
}

#[test]
fn a_mapping_replaced_under_its_name_before_the_unmap_is_not_unmapped() {
    let dir = Scratch::new();
    let rbd = FakeRbd::new(&dir.0);
    assert_eq!(mapped(&rbd, &dir.0, SVC, "a7a7")["device"], "/dev/rbd0");
    // After the last check, before the unmap: another image of that name (another id) is mapped, and the
    // workspace's own mapping goes.
    rbd.world().on_unmap = Some(Box::new(|devices: &Path| {
        assert_eq!(attach(devices, &image(SVC), "b7b7"), "1");
        fs::remove_dir_all(devices.join("0")).expect("gone");
    }));
    let why = ws_unmap(&rbd.host(&dir.0), SVC).expect_err("refused");
    assert!(why.contains("claim kept"), "{why}");
    assert_eq!(rbd.mapped(), [("1".to_string(), image(SVC))]);
    assert!(matches!(
        read_claim(&claims(&dir.0), SVC),
        ClaimRead::Claim(_)
    ));
}

#[test]
fn a_claim_missing_any_member_is_unreadable() {
    let dir = Scratch::new();
    let rbd = FakeRbd::new(&dir.0);
    mapped(&rbd, &dir.0, SVC, "a8a8");
    let path = claims(&dir.0).join(format!("{SVC}.json"));
    let whole: serde_json::Map<String, Value> =
        serde_json::from_str(&fs::read_to_string(&path).expect("claim")).expect("json");
    let before = rbd.mapped();
    for member in whole.keys() {
        let mut part = whole.clone();
        part.remove(member);
        fs::write(&path, Value::Object(part).to_string()).expect("claim");
        assert!(
            matches!(read_claim(&claims(&dir.0), SVC), ClaimRead::Unreadable(_)),
            "a claim without {member}: {:?}",
            read_claim(&claims(&dir.0), SVC)
        );
        let answer: Value =
            serde_json::from_str(&ws_sweep(&rbd.host(&dir.0)).expect("the sweep")).expect("json");
        assert_eq!(answer["fenced"][0]["svc"], SVC, "{member}: {answer}");
        ws_map(&rbd.host(&dir.0), SVC, 2, &image(SVC)).expect_err(member);
        assert_eq!(rbd.mapped(), before, "{member}");
        assert!(rbd.unmaps().is_empty(), "{member}: {:?}", rbd.unmaps());
    }
}

#[test]
fn a_holder_check_that_cannot_read_a_descriptor_is_no_answer() {
    let dir = Scratch::new();
    let devices = dir.0.join("devices");
    fs::create_dir_all(devices.join("3")).expect("mapping");
    fs::write(devices.join("3/major"), "251\n").expect("major");
    fs::write(devices.join("3/minor"), "48\n").expect("minor");
    let proc = dir.0.join("proc");
    // A process that ended (no descriptors any more) holds nothing; a descriptor that cannot be looked at is no
    // answer.
    fs::create_dir_all(proc.join("42")).expect("an ended process");
    fs::create_dir_all(proc.join("41/fd")).expect("fd folder");
    std::os::unix::fs::symlink("/dev/null/unreadable", proc.join("41/fd/3")).expect("fd");
    let tool = RbdTool {
        program: PathBuf::from("/nonexistent/rbd"),
        devices,
        proc,
    };
    let why = tool.holders("3").expect_err("no answer");
    assert!(why.contains("41"), "{why}");
}

/// This test's binary, run as the helper that a map is left running by.
const HELPER_DIR: &str = "AFH_WS_TEST_HELPER_DIR";
const CRASH_TEST: &str = "a_map_left_running_by_a_crashed_helper_keeps_the_host_lock_until_it_ends";

/// The real tool over a stub `rbd` in `dir`, whose map says `map <its pid>` in the fifo `started`, waits at the fifo `gate`,
/// then maps the image at number 0 in the scratch mapping list; its unmap of `/dev/rbd0` removes it.
fn stub_tool(dir: &Path) -> RbdTool {
    RbdTool {
        program: dir.join("rbd"),
        devices: dir.join("sys/bus/rbd/devices"),
        proc: dir.join("proc"),
    }
}

fn stub_host<'a>(dir: &Path, tool: &'a RbdTool) -> WsHost<'a> {
    WsHost {
        state: dir.join("state"),
        devices: tool.devices.clone(),
        blocks: dir.join("sys/dev/block"),
        boot: dir.join("boot_id"),
        volumes: tool,
    }
}

/// Kills the helper, and the map it left, when the test ends early.
struct Helper(std::process::Child, Option<i32>);

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        if let Some(pid) = self.1.and_then(rustix::process::Pid::from_raw) {
            let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
        }
    }
}

#[test]
fn a_map_left_running_by_a_crashed_helper_keeps_the_host_lock_until_it_ends() {
    if let Some(dir) = std::env::var_os(HELPER_DIR) {
        let dir = PathBuf::from(dir);
        let tool = stub_tool(&dir);
        let answer = std::panic::catch_unwind(AssertUnwindSafe(|| {
            ws_map(&stub_host(&dir, &tool), SVC, 1, &image(SVC))
        }));
        let _ = fs::write(dir.join("started"), format!("the map returned: {answer:?}"));
        return;
    }
    let dir = Scratch::new();
    let script = format!(
        r#"#!/bin/sh
d='{dir}'
case "$*" in
 *' info '*) echo '{{"id":"a9a9","features":["layering","exclusive-lock"]}}' ;;
 *' device map '*)
  echo "map $$" > "$d/started"
  read go < "$d/gate"
  m="$d/sys/bus/rbd/devices/0"
  mkdir -p "$m" "$d/sys/dev/block/251:0"
  echo incus > "$m/pool"; echo > "$m/pool_ns"; echo "${{*##*/}}" > "$m/name"; echo a9a9 > "$m/image_id"
  echo - > "$m/current_snap"; echo 251 > "$m/major"; echo 0 > "$m/minor"
  echo 7 > "$d/sys/dev/block/251:0/diskseq"
  echo /dev/rbd0 ;;
 *' device unmap /dev/rbd0') rm -rf "$d/sys/bus/rbd/devices/0" "$d/sys/dev/block/251:0" ;;
 *) exit 1 ;;
esac
"#,
        dir = dir.0.display()
    );
    let status = std::process::Command::new("sh")
        .args([
            "-c",
            "printf %s \"$1\" > \"$2/rbd\" && chmod 755 \"$2/rbd\" && mkfifo \"$2/started\" \"$2/gate\" \\
             && mkdir -p \"$2/sys/bus/rbd/devices\" \"$2/proc\" \\
             && echo 00000000-0000-4000-8000-000000000003 > \"$2/boot_id\"",
            "sh",
            &script,
        ])
        .arg(&dir.0)
        .status()
        .expect("sh");
    assert!(status.success());
    let helper = std::process::Command::new(std::env::current_exe().expect("this test"))
        .args([CRASH_TEST, "--exact", "--nocapture"])
        .env(HELPER_DIR, &dir.0)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("the helper");
    let mut helper = Helper(helper, None);
    let started = fs::read_to_string(dir.0.join("started")).expect("started");
    let pid = started.trim().strip_prefix("map ").expect(&started);
    helper.1 = Some(pid.parse().expect("the map's pid"));
    // The helper dies while its map runs.
    helper.0.kill().expect("kill");
    helper.0.wait().expect("wait");
    let lock = fs::File::open(dir.0.join("state/ws.lock")).expect("the lock");
    assert_eq!(
        rustix::fs::flock(&lock, rustix::fs::FlockOperation::NonBlockingLockExclusive),
        Err(rustix::io::Errno::WOULDBLOCK),
        "a map its helper left keeps the host lock: no sweep runs while it may still map"
    );
    drop(lock);
    // The map ends; the next sweep finds the map its claim proves, and ends it.
    fs::write(dir.0.join("gate"), "go\n").expect("the gate");
    let tool = stub_tool(&dir.0);
    let answer: Value =
        serde_json::from_str(&ws_sweep(&stub_host(&dir.0, &tool)).expect("the sweep"))
            .expect("json");
    assert_eq!(answer, json!({"swept": [SVC], "fenced": []}));
    assert!(
        fs::read_dir(&tool.devices)
            .expect("mappings")
            .next()
            .is_none(),
        "nothing is left mapped"
    );
    assert!(matches!(
        read_claim(&claims(&dir.0), SVC),
        ClaimRead::Absent
    ));
}
