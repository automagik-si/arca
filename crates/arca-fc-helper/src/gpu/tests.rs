use super::spec::{DataVolume, config};
use super::*;
use std::net::Ipv4Addr;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::sync::atomic::{AtomicU32, Ordering};

#[path = "../../tests/support/gpu_host.rs"]
mod gpu_host;

struct Lab(PathBuf);

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

impl Lab {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir().join(format!("arca-gpu-unit-{}-{n}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        gpu_host::make(&root);
        Self(root)
    }

    fn host(&self) -> Host {
        let user = rustix::process::geteuid().as_raw();
        Host {
            root: self.0.clone(),
            owner: user,
            fake: true,
        }
    }

    fn put(&self, path: &str, text: &str, mode: u32) {
        gpu_host::put(&self.0, path, text, mode);
    }

    fn cards(&self, spec: &Value) -> Result<Cards, String> {
        Cards::parse(&self.host(), &spec.to_string())
    }
}

fn spec() -> Value {
    serde_json::from_str(gpu_host::CDI).unwrap()
}

fn request() -> Request {
    Request {
        image: format!("{}.v1.erofs", "a".repeat(64)),
        args: vec!["/usr/bin/server".into(), "--port=8000".into()],
        env: BTreeMap::from([("PATH".into(), "/usr/bin".into())]),
        cwd: "/srv".into(),
        uid: 1000,
        gid: 1001,
        cards: GpuCount::Count(1),
        busy: vec![],
        memory_bytes: 8 << 30,
        cpus: 4,
        shm_bytes: 1 << 30,
        data: Some(DataVolume {
            file: "one.ext4".into(),
            path: "/data".into(),
        }),
        subnet: "10.219.0.0/28".into(),
        slot: 1,
        users: 3,
        dns: vec![Ipv4Addr::new(1, 1, 1, 1)],
    }
}

#[test]
fn the_stock_spec_gives_a_card_its_own_node_and_nothing_a_compute_service_does_without() {
    let lab = Lab::new();
    let cards = lab.cards(&spec()).unwrap();
    assert_eq!(cards.minors().collect::<Vec<_>>(), [0, 1]);
    let edits = cards.edits(&[1]).unwrap();
    let nodes: Vec<_> = edits
        .devices
        .iter()
        .map(|device| device.path.as_str())
        .collect();
    assert_eq!(
        nodes,
        [
            "/dev/nvidia-uvm",
            "/dev/nvidia-uvm-tools",
            "/dev/nvidiactl",
            "/dev/nvidia1"
        ]
    );
    assert!(
        edits
            .devices
            .iter()
            .any(|device| (device.major, device.minor) == (195, 1))
    );
    assert_eq!(
        edits.mounts.iter().map(String::as_str).collect::<Vec<_>>(),
        [
            "/lib/firmware/nvidia/999.88.77/gsp_ga10x.bin",
            "/usr/bin/nvidia-smi",
            "/usr/lib/x86_64-linux-gnu/libcuda.so.999.88.77",
            "/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.999.88.77",
        ]
    );
    let hooks: Vec<_> = edits.hooks.iter().map(|words| words[0].as_str()).collect();
    assert_eq!(
        hooks,
        [
            "create-symlinks",
            "enable-cuda-compat",
            "update-ldcache",
            "disable-device-node-modification"
        ]
    );
    assert_eq!(
        edits.hooks[2][1..],
        [
            "--folder=/usr/lib/x86_64-linux-gnu",
            "--folder=/usr/lib/x86_64-linux-gnu/gbm"
        ]
    );
    assert_eq!(edits.env["NVIDIA_VISIBLE_DEVICES"], "void");
}

/// Every one of these is a spec that would get something out of a root process if its check were gone.
#[test]
fn a_spec_that_asks_for_anything_else_is_refused_whole() {
    let lab = Lab::new();
    lab.put("/etc/shadow", "secret", 0o600);
    lab.put("/usr/lib/open.so", "anyone", 0o666);
    lab.put("/dev/nvidia7", "c 8:0\n", 0o666);
    lab.put("/dev/nvidia8", "c 195:8\n", 0o600);
    lab.put("/dev/nvidia9", "not a device", 0o666);
    symlink("nvidia0", lab.0.join("dev/nvidia6")).unwrap();
    symlink(lab.0.join("etc/shadow"), lab.0.join("usr/lib/shadow.so")).unwrap();
    let mount = |from: &str, to: &str| json!({"hostPath": from, "containerPath": to});
    let hook =
        |at: &str, path: &str, args: &[&str]| json!({"hookName": at, "path": path, "args": args});
    let ours = "/usr/bin/nvidia-cdi-hook";
    let node = |path: &str| json!({"path": path});
    for (list, item, why) in [
        (
            "mounts",
            mount("/etc/shadow", "/etc/shadow"),
            "outside /usr and /lib",
        ),
        (
            "mounts",
            mount("/usr/../etc/shadow", "/usr/../etc/shadow"),
            "not a plain absolute path",
        ),
        (
            "mounts",
            mount("usr/bin/nvidia-smi", "usr/bin/nvidia-smi"),
            "not a plain absolute path",
        ),
        ("mounts", mount("/usr", "/usr"), "outside /usr and /lib"),
        (
            "mounts",
            mount("/usrlocal/x", "/usrlocal/x"),
            "outside /usr and /lib",
        ),
        (
            "mounts",
            mount("/usr/bin", "/usr/bin"),
            "must be a file of root's",
        ),
        (
            "mounts",
            mount("/usr/bin/nvidia-smi", "/etc/passwd"),
            "another path in the container",
        ),
        (
            "mounts",
            mount("/usr/lib/open.so", "/usr/lib/open.so"),
            "nobody else may write",
        ),
        (
            "mounts",
            mount("/usr/lib/shadow.so", "/usr/lib/shadow.so"),
            "leads outside /usr",
        ),
        (
            "mounts",
            mount("/usr/lib/gone.so", "/usr/lib/gone.so"),
            "a driver update needs a new CDI spec",
        ),
        (
            "deviceNodes",
            node("/dev/sda"),
            "not an NVIDIA compute device",
        ),
        (
            "deviceNodes",
            node("/dev/nvidia0/../sda"),
            "not a plain absolute path",
        ),
        (
            "deviceNodes",
            node("/dev/nvidia00"),
            "not an NVIDIA compute device",
        ),
        (
            "deviceNodes",
            node("/dev/nvidia7"),
            "not a device of the NVIDIA driver",
        ),
        ("deviceNodes", node("/dev/nvidia8"), "closed to other users"),
        (
            "deviceNodes",
            node("/dev/nvidia9"),
            "not a character device",
        ),
        (
            "deviceNodes",
            node("/dev/nvidia0"),
            "a card to every container",
        ),
        (
            "deviceNodes",
            json!({"path": "/dev/nvidiactl", "hostPath": "/dev/mem"}),
            "another path on the host",
        ),
        (
            "hooks",
            hook("createContainer", "/bin/sh", &["sh", "-c", "id"]),
            "is not /usr/bin/nvidia-cdi-hook",
        ),
        (
            "hooks",
            hook("createRuntime", ours, &["x", "update-ldcache"]),
            "runs at \"createRuntime\"",
        ),
        (
            "hooks",
            hook("createContainer", ours, &["x", "exec"]),
            "is not known",
        ),
        (
            "hooks",
            hook("createContainer", ours, &["x"]),
            "names no sub-command",
        ),
        (
            "hooks",
            hook(
                "createContainer",
                ours,
                &["x", "update-ldcache", "--ldconfig-path", "/tmp/evil"],
            ),
            "has the argument",
        ),
        (
            "hooks",
            hook(
                "createContainer",
                ours,
                &["x", "update-ldcache", "--container-spec=/etc/shadow"],
            ),
            "has the argument",
        ),
        (
            "hooks",
            hook(
                "createContainer",
                ours,
                &["x", "update-ldcache", "--folder", "/etc"],
            ),
            "outside /usr and /lib",
        ),
        (
            "hooks",
            hook(
                "createContainer",
                ours,
                &[
                    "x",
                    "create-symlinks",
                    "--link",
                    "libcuda.so::/etc/ld.so.preload",
                ],
            ),
            "outside /usr and /lib",
        ),
        (
            "hooks",
            hook(
                "createContainer",
                ours,
                &[
                    "x",
                    "create-symlinks",
                    "--link",
                    "../../etc/shadow::/usr/lib/a.so",
                ],
            ),
            "leads to",
        ),
        (
            "env",
            json!("LD_PRELOAD=/usr/lib/evil.so"),
            "not one of NVIDIA's",
        ),
        (
            "env",
            json!("NVIDIA_X=a\nLD_PRELOAD=b"),
            "not one of NVIDIA's",
        ),
    ] {
        let mut spec = spec();
        spec["containerEdits"][list]
            .as_array_mut()
            .unwrap()
            .push(item.clone());
        let refusal = lab
            .cards(&spec)
            .err()
            .unwrap_or_else(|| panic!("{item} was taken"));
        assert!(refusal.contains(why), "{item}: {refusal}");
    }
    let mut one = spec();
    one["devices"][0]["containerEdits"]["deviceNodes"][0]["path"] = json!("/dev/nvidia6");
    let refusal = lab.cards(&one).unwrap_err();
    assert!(
        refusal.contains("not a character device"),
        "a link in place of a node: {refusal}"
    );
    let mut unknown = spec();
    unknown["containerEdits"]["netDevices"] = json!([{"hostInterfaceName": "eth0"}]);
    assert!(lab.cards(&unknown).unwrap_err().contains("unknown field"));
    let mut other = spec();
    other["kind"] = json!("example.com/gpu");
    assert!(
        lab.cards(&other)
            .unwrap_err()
            .contains("not nvidia.com/gpu")
    );
}

#[test]
fn a_spec_file_someone_else_could_write_or_swap_is_not_read() {
    let lab = Lab::new();
    assert!(Cards::read(&lab.host()).is_ok());
    lab.put(cdi::CDI_SPEC, gpu_host::CDI, 0o646);
    assert!(
        Cards::read(&lab.host())
            .unwrap_err()
            .contains("nobody else may write")
    );
    lab.put("/run/cdi/other.json", gpu_host::CDI, 0o644);
    let at = lab.host().path(cdi::CDI_SPEC);
    fs::remove_file(&at).unwrap();
    symlink("other.json", &at).unwrap();
    assert!(Cards::read(&lab.host()).is_err(), "a link is not followed");
    fs::remove_file(&at).unwrap();
    assert!(
        Cards::read(&lab.host())
            .unwrap_err()
            .contains("has no NVIDIA CDI spec")
    );
}

#[test]
fn a_root_helper_never_takes_its_host_from_the_environment() {
    let host = Host::choose(0, Some("/tmp/elsewhere".into()));
    assert_eq!(
        (host.root, host.owner, host.fake),
        (PathBuf::from("/"), 0, false)
    );
    assert!(Host::choose(1000, Some("/tmp/elsewhere".into())).fake);
    assert!(!Host::choose(1000, None).fake);
}

#[test]
fn the_node_names_every_part_it_lacks() {
    let lab = Lab::new();
    assert!(Ready::check(&lab.host()).is_ok());
    let missing = |lab: &Lab| {
        Ready::check(&lab.host())
            .err()
            .unwrap_or_default()
            .join("; ")
    };
    fs::remove_file(lab.host().path(CRUN)).unwrap();
    assert!(missing(&lab).contains("no container runtime (/usr/bin/crun)"));
    lab.put(CRUN, "", 0o775);
    assert!(missing(&lab).contains("nobody else may write"));
    lab.put(CRUN, "", 0o644);
    assert!(missing(&lab).contains("is not a program"));
    lab.put(CRUN, "", 0o755);
    fs::remove_file(lab.host().path(cdi::CDI_HOOK)).unwrap();
    assert!(missing(&lab).contains("no NVIDIA container hook"));
    lab.put(cdi::CDI_HOOK, "", 0o755);
    fs::remove_dir_all(lab.host().path(DRIVER_CARDS).join("0000:02:00.0")).unwrap();
    assert!(missing(&lab).contains("does not list the cards the driver has now"));
    fs::remove_dir_all(lab.host().path(DRIVER_CARDS)).unwrap();
    assert!(missing(&lab).contains("no NVIDIA card with its driver loaded"));
}

#[test]
fn cards_go_to_one_holder_at_a_time() {
    let cards = driver_cards(&Lab::new().host()).unwrap();
    let minors = |chosen: Vec<Card>| chosen.iter().map(|card| card.minor).collect::<Vec<_>>();
    let taken = BTreeMap::from([(0, "gpu-a".to_string())]);
    let none = BTreeMap::new();
    assert_eq!(
        minors(choose(&cards, GpuCount::All, &none, &[]).unwrap()),
        [0, 1]
    );
    assert_eq!(
        minors(choose(&cards, GpuCount::Count(1), &taken, &[]).unwrap()),
        [1]
    );
    let refusal = choose(&cards, GpuCount::All, &taken, &[]).unwrap_err();
    assert_eq!(
        refusal,
        "the service needs 2 NVIDIA cards and 1 are free: card 0 is held by service gpu-a"
    );
    let busy = ["0000:02:00.0".to_string()];
    let refusal = choose(&cards, GpuCount::Count(1), &taken, &busy).unwrap_err();
    assert!(
        refusal.contains("card 1 is held by another program"),
        "{refusal}"
    );
    let refusal = choose(&cards, GpuCount::Count(3), &none, &[]).unwrap_err();
    assert_eq!(
        refusal,
        "the service needs 3 NVIDIA cards and the node has 2"
    );
}

#[test]
fn a_request_gets_no_more_than_a_service_may_have() {
    assert!(request().check().is_ok());
    type Change = fn(&mut Request);
    let changes: [(Change, &str); 14] = [
        (|r| r.image = "../../etc/shadow".into(), "invalid OCI image"),
        (|r| r.args = vec!["server".into()], "absolute program"),
        (|r| r.args.push("a\0b".into()), "NUL"),
        (
            |r| drop(r.env.insert("A=B".into(), String::new())),
            "not a variable",
        ),
        (
            |r| drop(r.env.insert("NVIDIA_GPU_MEMORY_LIMIT".into(), "1".into())),
            "whole cards",
        ),
        (|r| r.cwd = "/srv/../etc".into(), "plain absolute path"),
        (|r| r.uid = IDS, "must be below 4096"),
        (|r| r.gid = 65_534, "must be below 4096"),
        (|r| r.shm_bytes = r.memory_bytes + 1, "cannot be larger"),
        (|r| r.cpus = 0, "CPU limit"),
        (|r| r.slot = SLOTS, "outside the pool"),
        (|r| r.dns.clear(), "DNS servers"),
        (
            |r| r.data.as_mut().unwrap().file = "../x.ext4".into(),
            "not a file name",
        ),
        (
            |r| r.data.as_mut().unwrap().path = "/etc/ssl".into(),
            "cannot hold the data volume",
        ),
    ];
    for (change, why) in changes {
        let mut request = request();
        change(&mut request);
        let refusal = request.check().unwrap_err();
        assert!(refusal.contains(why), "{refusal}");
    }
    let mut extra = serde_json::to_value(request()).unwrap();
    extra["privileged"] = json!(true);
    assert!(serde_json::from_value::<Request>(extra).is_err());
}

#[test]
fn the_config_holds_the_service_in() {
    let lab = Lab::new();
    let edits = lab.cards(&spec()).unwrap().edits(&[0]).unwrap();
    let hook = ["/usr/local/sbin/arca-fc-helper".to_string(), "gpu".into()];
    let config = config(
        &request(),
        &edits,
        Path::new("/run/arca-gpu/gpu-a"),
        700_000,
        &hook,
    );
    let process = &config["process"];
    assert_eq!(process["noNewPrivileges"], true);
    for set in [
        "bounding",
        "effective",
        "inheritable",
        "permitted",
        "ambient",
    ] {
        assert_eq!(process["capabilities"][set], json!([]), "{set}");
    }
    assert_eq!(process["user"], json!({"uid": 1000, "gid": 1001}));
    assert_eq!(config["root"]["readonly"], true);
    let linux = &config["linux"];
    let kinds: BTreeSet<_> = linux["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["type"].as_str().unwrap())
        .collect();
    assert_eq!(
        kinds,
        BTreeSet::from(["cgroup", "ipc", "mount", "network", "pid", "user", "uts"])
    );
    let ids = json!([{"containerID": 0, "hostID": 700_000, "size": 4096}]);
    assert_eq!((&linux["uidMappings"], &linux["gidMappings"]), (&ids, &ids));
    assert_eq!(linux["seccomp"]["defaultAction"], "SCMP_ACT_ERRNO");
    let devices: Vec<_> = linux["devices"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["path"].as_str().unwrap())
        .collect();
    assert!(devices.contains(&"/dev/nvidia0") && !devices.contains(&"/dev/nvidia1"));
    for mount in config["mounts"].as_array().unwrap() {
        let options: Vec<_> = mount["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o.as_str().unwrap())
            .collect();
        assert!(options.contains(&"nosuid"), "{mount}");
        assert!(
            options.contains(&"nodev")
                || mount["destination"].as_str().unwrap().starts_with("/dev"),
            "{mount}"
        );
        let writable = !options.contains(&"ro") && mount["type"] == "bind";
        assert_eq!(writable, mount["destination"] == "/data", "{mount}");
    }
    assert_eq!(
        config["hooks"]["createRuntime"].as_array().unwrap().len(),
        1
    );
    for hook in config["hooks"]["createContainer"].as_array().unwrap() {
        assert_eq!(
            (&hook["path"], &hook["env"]),
            (&json!(cdi::CDI_HOOK), &json!([]))
        );
    }
    // What the kernel shows every container of itself, and what would change it: hidden, or read-only. `/proc` is always
    // a mount of its own: crun's read-only remount trusted an image's `/proc` before 1.31 (CVE-2026-115521).
    let mounted = |at: &str| {
        let mounts = config["mounts"].as_array().unwrap();
        mounts
            .iter()
            .find(|mount| mount["destination"] == at)
            .unwrap()
    };
    assert_eq!(mounted("/proc")["type"], "proc");
    assert_eq!(mounted("/dev")["type"], "tmpfs");
    assert_eq!(mounted("/sys")["type"], "sysfs");
    assert!(
        mounted("/sys")["options"]
            .as_array()
            .unwrap()
            .contains(&json!("ro"))
    );
    let paths = |key: &str| -> BTreeSet<&str> {
        let paths = linux[key].as_array().unwrap();
        paths.iter().map(|path| path.as_str().unwrap()).collect()
    };
    assert_eq!(
        paths("maskedPaths"),
        BTreeSet::from([
            "/proc/acpi",
            "/proc/asound",
            "/proc/interrupts",
            "/proc/kcore",
            "/proc/keys",
            "/proc/latency_stats",
            "/proc/sched_debug",
            "/proc/scsi",
            "/proc/timer_list",
            "/proc/timer_stats",
            "/sys/devices/virtual/powercap",
            "/sys/firmware",
        ])
    );
    assert_eq!(
        paths("readonlyPaths"),
        BTreeSet::from([
            "/proc/bus",
            "/proc/fs",
            "/proc/irq",
            "/proc/sys",
            "/proc/sysrq-trigger"
        ])
    );
    let env = process["env"].as_array().unwrap();
    assert!(
        env.contains(&json!("NVIDIA_VISIBLE_DEVICES=void"))
            && env.contains(&json!("PATH=/usr/bin"))
    );
}

#[test]
fn a_copy_ends_when_the_disk_fills_under_it() {
    /// Gives one byte at a time, as a slow pipe may.
    struct Drip(u64);
    impl io::Read for Drip {
        fn read(&mut self, to: &mut [u8]) -> io::Result<usize> {
            let Some(left) = self.0.checked_sub(1) else {
                return Ok(0);
            };
            self.0 = left;
            to[0] = b'x';
            Ok(1)
        }
    }
    let asked = std::cell::RefCell::new(Vec::new());
    let room = |more| {
        asked.borrow_mut().push(more);
        // Another copy takes the rest meanwhile.
        super::room(
            KEPT_FREE + 200 - 150 * (asked.borrow().len() as u64 - 1),
            more,
        )
    };
    let mut to = Vec::new();
    let refusal = copy_image(Drip(200), &mut to, 200, "", room).unwrap_err();
    assert!(refusal.contains("10 GiB stay free"), "{refusal}");
    assert_eq!((asked.take(), to.len()), (vec![200, 136], 64));
}

#[test]
fn a_step_of_the_unit_is_refused_outside_it() {
    let lab = Lab::new();
    lab.put(
        "/proc/self/cgroup",
        "0::/system.slice/arca-gpu-gpu-ab.service\n",
        0o444,
    );
    assert!(in_unit(&lab.host(), "gpu-ab", "self").is_ok());
    assert!(in_unit(&lab.host(), "gpu-a", "self").is_err());
    lab.put(
        "/proc/self/cgroup",
        "0::/system.slice/arca.service\n",
        0o444,
    );
    assert!(in_unit(&lab.host(), "gpu-ab", "self").is_err());
    fs::set_permissions(&lab.0, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn commands_read_back_as_they_are_written() {
    let image = "b".repeat(64) + ".v1.squashfs";
    for words in [
        "probe".to_string(),
        format!("publish {image} 1 {}", "0a".repeat(32)),
        format!("publish {image} {} {}", 48_u64 << 30, "0a".repeat(32)),
        "volume gpu one.ext4 16777216".into(),
        "volume-remove gpu one.ext4".into(),
        "prune".into(),
        "list gpu".into(),
        "start gpu gpu-a".into(),
        "stop gpu gpu-a".into(),
        "state gpu gpu-a".into(),
        "run gpu gpu-a".into(),
        "net gpu gpu-a".into(),
        "logs gpu gpu-a 50".into(),
    ] {
        let words: Vec<_> = words.split(' ').collect();
        assert_eq!(GpuCommand::parse(&words).unwrap().args()[1..], words[..]);
    }
    for words in [
        "start gpu other-a",
        "logs gpu gpu-a 100000",
        "start gpu ../x",
        "exec gpu gpu-a",
        "volume gpu ../one.ext4 16777216",
        "volume gpu one.img 16777216",
        "volume gpu one.ext4 4096",
        "volume gpu one.ext4 16777217",
        "volume ../gpu one.ext4 16777216",
        "volume-remove gpu ../one.ext4",
        "volume-remove ../gpu one.ext4",
    ] {
        assert!(
            GpuCommand::parse(&words.split(' ').collect::<Vec<_>>()).is_err(),
            "{words}"
        );
    }
    let digest = "0a".repeat(32);
    for (image, bytes, sha256, why) in [
        ("x.erofs", "1", digest.as_str(), "OCI image file"),
        (&image, "0", &digest, "invalid image size"),
        (&image, "51539607553", &digest, "invalid image size"),
        (&image, "-1", &digest, "image size"),
        (&image, "1", "0a", "invalid image digest"),
        (&image, "1", &digest.to_uppercase(), "invalid image digest"),
    ] {
        let refusal = GpuCommand::parse(&["publish", image, bytes, sha256]).unwrap_err();
        assert!(refusal.contains(why), "{refusal}");
    }
}
