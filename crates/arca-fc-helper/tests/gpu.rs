//! `arca-fc-helper gpu` through the real binary, on a synthetic NVIDIA host. The programs it runs are stubs that write
//! down what they were asked, and they are the whole `PATH`: no test reaches the machine's own systemd, network or
//! mounts. What only a machine with a card can show is in `docs/OPERATING.md`, "GPU services".

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, PermissionsExt as _, symlink};
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

#[path = "support/gpu_host.rs"]
mod gpu_host;

struct Lab {
    top: PathBuf,
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.top);
    }
}

impl Lab {
    fn new() -> Self {
        assert!(
            !rustix::process::geteuid().is_root(),
            "as root the binary acts on the machine's own settings and host"
        );
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let top = std::env::temp_dir().join(format!("arca-gpu-lab-{}-{n}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&top).unwrap();
        let lab = Self { top };
        for folder in [
            "bin",
            "units",
            "host",
            "jails",
            "store/.gpu/data/gpu",
            "images",
        ] {
            fs::create_dir_all(lab.at(folder)).unwrap();
        }
        for folder in [
            "",
            "jails",
            "store",
            "store/.gpu",
            "store/.gpu/data",
            "store/.gpu/data/gpu",
            "images",
            "host",
        ] {
            fs::set_permissions(lab.at(folder), fs::Permissions::from_mode(0o755)).unwrap();
        }
        gpu_host::make(&lab.at("host"));
        fs::write(lab.at("jails/arca-fc-pool-ranges.json"), r#"{"gpu":3}"#).unwrap();
        for volume in ["one.ext4", "two.ext4"] {
            fs::write(lab.at("store/.gpu/data/gpu").join(volume), "volume").unwrap();
        }
        fs::write(
            lab.at("settings.json"),
            json!({"firecracker": "/nowhere/firecracker", "jailer": "/nowhere/jailer", "jails": lab.at("jails"),
                "store": lab.at("store"), "images": lab.at("images"), "uidBase": 200_000, "gid": 200_000,
                "gpuServices": true})
            .to_string(),
        )
        .unwrap();
        let top = lab.top.display();
        for program in ["modprobe", "mount", "ip", "nsenter", "journalctl"] {
            lab.stub(program, "");
        }
        // It reads its rules: one that ended first would break the pipe under the helper.
        lab.stub("nft", "/bin/cat > /dev/null\n");
        lab.stub(
            "systemctl",
            &format!(
                "if [ \"$1\" = show ]; then\n\
                 \x20 if [ -e {top}/units/$2 ]; then while read -r line; do echo \"$line\"; done < {top}/units/$2\n\
                 \x20 else echo LoadState=not-found; echo ActiveState=inactive; fi\n\
                 elif [ \"$1\" = stop ]; then\n\
                 \x20 read -r stuck 2>/dev/null < {top}/stuck\n\
                 \x20 [ \"$stuck\" = \"$2\" ] && {{ echo 'it does not end' >&2; exit 1; }}\n\
                 \x20 /bin/rm -f {top}/units/$2; fi\n"
            ),
        );
        lab.stub(
            "systemd-run",
            &format!(
                "for word in \"$@\"; do case $word in --unit=*) unit=${{word#--unit=}};; esac; done\n\
                 [ -e {top}/refuse-units ] && {{ echo 'no more units' >&2; exit 1; }}\n\
                 echo LoadState=loaded > {top}/units/$unit; echo ActiveState=active >> {top}/units/$unit\n\
                 echo SubState=running >> {top}/units/$unit\n"
            ),
        );
        gpu_host::put(
            &lab.at("host"),
            "/usr/bin/crun",
            &format!(
                "#!/bin/sh\n[ \"$1\" = --version ] && {{ echo crun version 1.32; exit; }}\n\
                 echo \"crun $*\" >> {top}/calls\n"
            ),
            0o755,
        );
        lab
    }

    fn at(&self, path: &str) -> PathBuf {
        self.top.join(path)
    }

    /// Root's settings, with its switch for GPU services as `on` says. `null` is a file that does not name it.
    fn allow(&self, on: Value) {
        let mut settings: Value =
            serde_json::from_slice(&fs::read(self.at("settings.json")).unwrap()).unwrap();
        settings.as_object_mut().unwrap().remove("gpuServices");
        if !on.is_null() {
            settings["gpuServices"] = on;
        }
        fs::write(self.at("settings.json"), settings.to_string()).unwrap();
    }

    fn stub(&self, name: &str, body: &str) {
        let calls = self.at("calls");
        let text = format!(
            "#!/bin/sh\necho \"{name} $*\" >> {}\n{body}",
            calls.display()
        );
        let bin = self.at("bin").join(name);
        fs::write(&bin, text).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn calls(&self) -> Vec<String> {
        let calls = fs::read_to_string(self.at("calls")).unwrap_or_default();
        let _ = fs::remove_file(self.at("calls"));
        calls.lines().map(String::from).collect()
    }

    fn host(&self, path: &str, text: &str) {
        gpu_host::put(&self.at("host"), path, text, 0o644);
    }

    fn spawn(&self, words: &str) -> Child {
        Command::new(env!("CARGO_BIN_EXE_arca-fc-helper"))
            .args(words.split(' '))
            .env_clear()
            .env("PATH", self.at("bin"))
            .env("ARCA_FC_HELPER_SETTINGS", self.at("settings.json"))
            .env("ARCA_FC_HELPER_HOST_ROOT", self.at("host"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    fn output(&self, words: &str, input: &str) -> Output {
        let mut child = self.spawn(words);
        // A refusal may come before the input is read.
        let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
        child.wait_with_output().unwrap()
    }

    fn ok(&self, words: &str, input: &str) -> String {
        let output = self.output(words, input);
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{words}: {error}");
        String::from_utf8(output.stdout).unwrap()
    }

    fn json(&self, words: &str, input: &str) -> Value {
        serde_json::from_str(&self.ok(words, input)).unwrap()
    }

    fn refusal(&self, words: &str, input: &str) -> String {
        let output = self.output(words, input);
        assert!(!output.status.success(), "{words} was not refused");
        String::from_utf8(output.stderr).unwrap()
    }

    fn published() -> Self {
        let lab = Self::new();
        lab.ok(&publish(&image(), "an image"), "an image");
        lab
    }

    fn run_folder(&self, name: &str) -> PathBuf {
        self.at("host/run/arca-gpu").join(name)
    }

    /// The unit's own view of `/proc`, as the process `id` of the service `name` has it.
    fn enter_unit(&self, name: &str, id: &str) {
        self.host(
            &format!("/proc/{id}/cgroup"),
            &format!("0::/system.slice/arca-gpu-{name}.service\n"),
        );
    }
}

fn image() -> String {
    format!("{}.v1.erofs", "a".repeat(64))
}

/// The words that publish `content`, whole, as the image `name`.
fn publish(name: &str, content: &str) -> String {
    let digest = Sha256::digest(content);
    let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    format!("gpu publish {name} {} {hex}", content.len())
}

fn request(slot: u32, cards: Value) -> Value {
    json!({
        "image": image(), "args": ["/usr/bin/server"], "env": {"API_KEY": "do-not-log-me"}, "cwd": "/",
        "uid": 1000, "gid": 1000, "cards": cards, "memoryBytes": 8_u64 << 30, "cpus": 4,
        "shmBytes": 1 << 30, "subnet": "10.219.0.0/28", "slot": slot, "users": 3, "dns": ["1.1.1.1"],
    })
}

#[test]
fn a_start_makes_one_limited_unit_and_a_stop_leaves_nothing() {
    let lab = Lab::published();
    let mut asked = request(1, json!(1));
    asked["data"] = json!({"file": "one.ext4", "path": "/data"});
    let state = lab.json("gpu start gpu gpu-a", &asked.to_string());
    assert_eq!(
        (&state["state"], &state["cards"][0]["minor"]),
        (&json!("running"), &json!(0))
    );
    let calls = lab.calls();
    assert!(
        !calls.join("\n").contains("do-not-log-me"),
        "a secret in an argument: {calls:?}"
    );
    let unit = calls
        .iter()
        .find(|call| call.starts_with("systemd-run"))
        .unwrap();
    for part in [
        "--unit=arca-gpu-gpu-a.service",
        "--property=PrivateMounts=yes",
        "--property=MemoryMax=8589934592",
        "--property=MemorySwapMax=0",
        "--property=CPUQuota=400%",
        "--property=TasksMax=16384",
        "--property=Restart=always",
        "--property=DevicePolicy=closed",
        "--property=DeviceAllow=/dev/nvidia0 rw",
        "gpu run gpu gpu-a",
    ] {
        assert!(unit.contains(part), "{part}: {unit}");
    }
    assert!(!unit.contains("/dev/nvidia1"), "the other card: {unit}");

    let folder = lab.run_folder("gpu-a");
    let mode = |file: &str| fs::metadata(folder.join(file)).unwrap().mode() & 0o777;
    assert_eq!(
        (mode(""), mode("config.json"), mode("claim.json")),
        (0o750, 0o640, 0o600)
    );
    let config: Value =
        serde_json::from_slice(&fs::read(folder.join("config.json")).unwrap()).unwrap();
    // Slot 1 of UID range 3: 200000 + 3 * 16384 + 1 * 4096.
    assert_eq!(config["linux"]["uidMappings"][0]["hostID"], 253_248);
    let claim: Value =
        serde_json::from_slice(&fs::read(folder.join("claim.json")).unwrap()).unwrap();
    assert_eq!(claim["data"], "one.ext4");

    let probe = lab.json("gpu probe", "");
    assert_eq!(
        (&probe["ready"], &probe["cards"][0]["heldBy"]),
        (&json!(true), &json!("gpu-a"))
    );
    assert_eq!(probe["cards"][1]["heldBy"], Value::Null);

    lab.ok("gpu stop gpu gpu-a", "");
    assert!(
        lab.calls()
            .iter()
            .any(|call| call == "systemctl stop arca-gpu-gpu-a.service")
    );
    assert!(!folder.exists());
    assert_eq!(lab.json("gpu state gpu gpu-a", "")["state"], "stopped");
    lab.ok("gpu stop gpu gpu-a", "");
}

#[test]
fn cards_slots_and_volumes_have_one_holder_until_it_stops() {
    let lab = Lab::published();
    let volume = |mut asked: Value, file: &str| {
        asked["data"] = json!({"file": file, "path": "/data"});
        asked.to_string()
    };
    lab.ok(
        "gpu start gpu gpu-a",
        &volume(request(0, json!(1)), "one.ext4"),
    );
    let one = |slot: u32| request(slot, json!(1)).to_string();
    assert!(
        lab.refusal("gpu start gpu gpu-a", &one(0))
            .contains("already running")
    );
    assert!(
        lab.refusal("gpu start gpu gpu-b", &one(0))
            .contains("holds slot 0")
    );
    let same = volume(request(1, json!(1)), "one.ext4");
    assert!(
        lab.refusal("gpu start gpu gpu-b", &same)
            .contains("holds the data volume")
    );
    let all = request(1, json!("all")).to_string();
    let refusal = lab.refusal("gpu start gpu gpu-b", &all);
    assert!(
        refusal.contains("needs 2 NVIDIA cards and 1 are free: card 0 is held by service gpu-a"),
        "{refusal}"
    );
    // The node says which cards other programs compute on, and the free one is among them.
    let mut busy = request(1, json!(1));
    busy["busy"] = json!(["0000:02:00.0"]);
    let refusal = lab.refusal("gpu start gpu gpu-b", &busy.to_string());
    assert!(
        refusal.contains("0 are free")
            && refusal
                .contains("card 0 is held by service gpu-a, card 1 is held by another program"),
        "{refusal}"
    );
    let second = lab.json("gpu start gpu gpu-b", &one(1));
    assert_eq!(second["cards"][0]["minor"], 1);
    assert!(
        lab.refusal("gpu start gpu gpu-c", &one(2))
            .contains("0 are free")
    );

    // A unit waiting to start again still holds its card. One that failed for good does not.
    let unit = lab.at("units/arca-gpu-gpu-a.service");
    fs::write(
        &unit,
        "LoadState=loaded\nActiveState=activating\nSubState=auto-restart\nNRestarts=2\n",
    )
    .unwrap();
    let state = lab.json("gpu state gpu gpu-a", "");
    assert_eq!(
        (&state["state"], &state["restarts"]),
        (&json!("restarting"), &json!(2))
    );
    assert!(
        lab.refusal("gpu start gpu gpu-c", &one(2))
            .contains("0 are free")
    );
    fs::write(
        &unit,
        "LoadState=loaded\nActiveState=failed\nResult=oom-kill\nExecMainStatus=137\n",
    )
    .unwrap();
    let state = lab.json("gpu state gpu gpu-a", "");
    assert_eq!(
        (&state["result"], &state["exit"]),
        (&json!("oom-kill"), &json!(137))
    );
    assert_eq!(
        lab.json("gpu start gpu gpu-c", &one(2))["cards"][0]["minor"],
        0
    );
    assert_eq!(lab.json("gpu list gpu", "").as_array().unwrap().len(), 3);
}

#[test]
fn a_node_that_lacks_a_part_says_which_and_starts_nothing() {
    for (gone, why) in [
        ("run/cdi/nvidia.json", "no NVIDIA CDI spec"),
        ("usr/bin/crun", "no container runtime"),
        ("usr/bin/nvidia-cdi-hook", "no NVIDIA container hook"),
        ("proc/driver/nvidia/gpus", "no NVIDIA card"),
    ] {
        let lab = Lab::published();
        let gone = lab.at("host").join(gone);
        if gone.is_dir() {
            fs::remove_dir_all(gone).unwrap();
        } else {
            fs::remove_file(gone).unwrap();
        }
        let refusal = lab.refusal("gpu start gpu gpu-a", &request(0, json!("all")).to_string());
        assert!(refusal.contains(why), "{refusal}");
        let probe = lab.json("gpu probe", "");
        assert_eq!(probe["ready"], false);
        assert!(probe["missing"].to_string().contains(why), "{probe}");
        assert!(
            !lab.calls()
                .iter()
                .any(|call| call.starts_with("systemd-run"))
        );
    }
}

#[test]
fn a_start_that_fails_leaves_no_claim_on_a_card() {
    let lab = Lab::new();
    let asked = request(0, json!("all"));
    assert!(
        lab.refusal("gpu start gpu gpu-a", &asked.to_string())
            .contains(".gpu"),
        "no image store"
    );
    lab.ok(&publish(&image(), "an image"), "an image");
    let mut other = asked.clone();
    other["image"] = json!(image().replace('a', "b"));
    assert!(
        lab.refusal("gpu start gpu gpu-a", &other.to_string())
            .contains("not published")
    );
    let mut other = asked.clone();
    other["data"] = json!({"file": "gone.ext4", "path": "/data"});
    assert!(
        lab.refusal("gpu start gpu gpu-a", &other.to_string())
            .contains("volume is missing")
    );
    // A name that leads to another file is not the volume, whoever made it, and neither is a link in the image store.
    let volumes = lab.at("store/.gpu/data/gpu");
    let missing = |file: &str| {
        let mut other = asked.clone();
        other["data"] = json!({"file": file, "path": "/data"});
        let refusal = lab.refusal("gpu start gpu gpu-a", &other.to_string());
        assert!(refusal.contains("volume is missing"), "{file}: {refusal}");
    };
    symlink("one.ext4", volumes.join("link.ext4")).unwrap();
    missing("link.ext4");
    fs::hard_link(volumes.join("one.ext4"), volumes.join("hard.ext4")).unwrap();
    missing("hard.ext4");
    missing("one.ext4");
    let linked = image().replace('a', "c");
    symlink(
        lab.at("store/.gpu/images").join(image()),
        lab.at("store/.gpu/images").join(&linked),
    )
    .unwrap();
    let mut other = asked.clone();
    other["image"] = json!(linked);
    assert!(
        lab.refusal("gpu start gpu gpu-a", &other.to_string())
            .contains("not published")
    );
    let mut other = asked.clone();
    other["users"] = json!(4);
    assert!(
        lab.refusal("gpu start gpu gpu-a", &other.to_string())
            .contains("does not hold UID range 4")
    );
    fs::write(lab.at("refuse-units"), "").unwrap();
    assert!(
        lab.refusal("gpu start gpu gpu-a", &asked.to_string())
            .contains("no more units")
    );
    assert!(!lab.run_folder("gpu-a").exists());
    assert_eq!(lab.json("gpu probe", "")["cards"][0]["heldBy"], Value::Null);
}

#[test]
fn a_request_has_a_size_and_runs_only_in_a_folder_of_roots_own() {
    let lab = Lab::published();
    let asked = request(0, json!(1));
    let mut large = asked.clone();
    large["env"]["FILL"] = json!("x".repeat(512 << 10));
    assert!(
        lab.refusal("gpu start gpu gpu-a", &large.to_string())
            .contains("the request is too large")
    );
    // Whoever may write to the folder of the runs could swap a config between its check and its use.
    let runs = lab.at("host/run/arca-gpu");
    fs::create_dir(&runs).unwrap();
    fs::set_permissions(&runs, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(
        lab.refusal("gpu start gpu gpu-a", &asked.to_string())
            .contains("not a protected")
    );
    fs::remove_dir(&runs).unwrap();
    fs::create_dir(lab.at("elsewhere")).unwrap();
    symlink(lab.at("elsewhere"), &runs).unwrap();
    assert!(
        lab.refusal("gpu start gpu gpu-a", &asked.to_string())
            .contains("not a protected")
    );
    assert_eq!(fs::read_dir(lab.at("elsewhere")).unwrap().count(), 0);
    assert!(
        !lab.calls()
            .iter()
            .any(|call| call.starts_with("systemd-run"))
    );
}

#[test]
fn two_starts_take_turns_so_that_both_cannot_choose_one_card() {
    let lab = Lab::published();
    let lock = fs::File::open(lab.at("jails").join("arca-fc-start.lock")).unwrap();
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive).unwrap();
    let mut start = lab.spawn("gpu start gpu gpu-a");
    let asked = request(0, json!("all")).to_string();
    start
        .stdin
        .take()
        .unwrap()
        .write_all(asked.as_bytes())
        .unwrap();
    // It has to be seen waiting for the lock: the kernel lists who waits behind an arrow.
    let waits = |id: u32| {
        fs::read_to_string("/proc/locks")
            .unwrap()
            .lines()
            .any(|line| {
                let words: Vec<_> = line.split_whitespace().collect();
                words.get(1) == Some(&"->") && words.get(5) == Some(&id.to_string().as_str())
            })
    };
    while !waits(start.id()) {
        assert!(
            start.try_wait().unwrap().is_none(),
            "it did not wait for the lock"
        );
        std::thread::yield_now();
    }
    assert!(
        !lab.calls()
            .iter()
            .any(|call| call.starts_with("systemd-run"))
    );
    drop(lock);
    assert!(start.wait_with_output().unwrap().status.success());
    assert_eq!(lab.json("gpu state gpu gpu-a", "")["state"], "running");
}

#[test]
fn a_stop_that_leaves_the_service_running_says_so_and_keeps_its_claim() {
    let lab = Lab::published();
    lab.ok("gpu start gpu gpu-a", &request(0, json!("all")).to_string());
    lab.stub(
        "systemctl",
        "[ \"$1\" = show ] && { echo LoadState=loaded; echo ActiveState=deactivating; }; exit 0\n",
    );
    assert!(
        lab.refusal("gpu stop gpu gpu-a", "")
            .contains("still running")
    );
    assert!(lab.run_folder("gpu-a").join("claim.json").exists());
    assert_eq!(lab.json("gpu probe", "")["cards"][1]["heldBy"], "gpu-a");
}

#[test]
fn a_crun_that_would_end_every_start_at_the_hooks_is_refused_before_it_runs() {
    let lab = Lab::published();
    let crun = |answer: &str| {
        let text = format!("#!/bin/sh\necho '{answer}'\n");
        gpu_host::put(&lab.at("host"), "/usr/bin/crun", &text, 0o755);
    };
    for (answer, why) in [
        (
            "crun version 1.21",
            "crun 1.21 is too old: a GPU service needs 1.31 or newer",
        ),
        ("crun version 1.30.1", "crun 1.30 is too old"),
        ("crun version 0.27", "crun 0.27 is too old"),
        ("runc version 1.3.0", "does not say its version"),
        ("", "does not say its version"),
    ] {
        crun(answer);
        let refusal = lab.refusal("gpu start gpu gpu-a", &request(0, json!(1)).to_string());
        assert!(refusal.contains(why), "{answer}: {refusal}");
        let probe = lab.json("gpu probe", "");
        assert_eq!(probe["ready"], false, "{answer}");
        assert!(probe["missing"].to_string().contains(why), "{probe}");
    }
    for answer in [
        "crun version 1.31",
        "crun version 1.32.0.0.4-1a2b",
        "crun version 2.0",
    ] {
        crun(answer);
        assert_eq!(lab.json("gpu probe", "")["ready"], true, "{answer}");
    }
}

#[test]
fn the_units_process_mounts_and_becomes_crun_only_inside_its_unit() {
    let lab = Lab::published();
    let mut asked = request(1, json!(1));
    asked["data"] = json!({"file": "one.ext4", "path": "/data"});
    lab.ok("gpu start gpu gpu-a", &asked.to_string());
    lab.calls();
    lab.host("/proc/self/cgroup", "0::/system.slice/arca.service\n");
    assert!(
        lab.refusal("gpu run gpu gpu-a", "")
            .contains("only inside the service's own unit")
    );
    lab.enter_unit("gpu-a", "self");
    for process in ["self", "1"] {
        fs::create_dir_all(lab.at("host/proc").join(process).join("ns")).unwrap();
        symlink("mnt:[1]", lab.at("host/proc").join(process).join("ns/mnt")).unwrap();
    }
    assert!(
        lab.refusal("gpu run gpu gpu-a", "")
            .contains("no mount namespace of its own")
    );
    assert!(lab.calls().is_empty(), "nothing was mounted");
    let own = lab.at("host/proc/self/ns/mnt");
    fs::remove_file(&own).unwrap();
    symlink("mnt:[2]", &own).unwrap();
    lab.ok("gpu run gpu gpu-a", "");
    let calls = lab.calls();
    assert_eq!(calls.len(), 5, "{calls:?}");
    assert!(
        calls[0]
            .starts_with("mount -t erofs -o loop,ro,nodev,nosuid,X-mount.idmap=b:0:253248:4096 "),
        "{calls:?}"
    );
    assert!(
        calls[2].contains("overlay") && calls[2].contains("nodev,nosuid"),
        "{calls:?}"
    );
    assert!(
        calls[3]
            .starts_with("mount -t ext4 -o loop,rw,nodev,nosuid,X-mount.idmap=b:0:253248:4096 "),
        "{calls:?}"
    );
    assert!(
        calls[4].starts_with("crun --root ") && calls[4].ends_with(" gpu-a"),
        "{calls:?}"
    );
    assert!(
        calls[4].contains("--cgroup-manager=disabled run --bundle"),
        "{calls:?}"
    );
    // systemd starts the unit again after somebody put an old crun in its place.
    gpu_host::put(
        &lab.at("host"),
        "/usr/bin/crun",
        "#!/bin/sh\necho crun version 1.30.1\n",
        0o755,
    );
    assert!(
        lab.refusal("gpu run gpu gpu-a", "")
            .contains("crun 1.30 is too old")
    );
    assert!(lab.calls().is_empty(), "nothing was mounted");
}

#[test]
fn the_network_hook_links_only_a_process_of_its_own_unit() {
    let lab = Lab::published();
    lab.ok("gpu start gpu gpu-a", &request(1, json!(1)).to_string());
    lab.calls();
    lab.enter_unit("gpu-a", "self");
    lab.host("/proc/4242/cgroup", "0::/system.slice/sshd.service\n");
    let state = json!({"ociVersion": "1.1.0", "id": "gpu-a", "pid": 4242}).to_string();
    assert!(
        lab.refusal("gpu net gpu gpu-a", &state)
            .contains("only inside")
    );
    assert!(
        lab.refusal("gpu net gpu gpu-a", r#"{"pid":1}"#)
            .contains("names no process")
    );
    assert!(lab.calls().is_empty(), "no link was made");
    lab.enter_unit("gpu-a", "4242");
    lab.ok("gpu net gpu gpu-a", &state);
    let link = arca_fc_helper::tap_name("gpu", 1);
    let mac = arca_fc_helper::GUEST_MAC;
    assert_eq!(
        lab.calls(),
        [
            format!("ip link del {link}"),
            format!("ip link add {link} type veth peer name eth0 address {mac} netns 4242"),
            format!("ip addr add 10.219.0.5/30 dev {link}"),
            format!("ip link set {link} up"),
            "nsenter -t 4242 -n ip addr add 10.219.0.6/30 dev eth0".into(),
            "nsenter -t 4242 -n ip link set lo up".into(),
            "nsenter -t 4242 -n ip link set eth0 up".into(),
            "nsenter -t 4242 -n ip route add default via 10.219.0.5".into(),
        ]
    );
}

#[test]
fn nothing_starts_unless_root_allows_it_and_what_runs_can_be_ended() {
    let lab = Lab::published();
    let asked = request(0, json!(1)).to_string();
    fs::create_dir_all(lab.at("host/sys/block")).unwrap();
    // `mkfs.ext4` is run by its own path, so the volume is put there by hand.
    let volume = lab.at("store/.gpu/data/gpu/three.ext4");
    fs::write(&volume, "volume").unwrap();
    fs::set_permissions(&volume, fs::Permissions::from_mode(0o600)).unwrap();
    lab.ok("gpu start gpu gpu-a", &asked);
    lab.enter_unit("gpu-a", "self");
    let files = |lab: &Lab| {
        let mut found = Vec::new();
        let mut folders = vec![lab.at("store"), lab.at("host/run")];
        while let Some(folder) = folders.pop() {
            for entry in fs::read_dir(folder).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    folders.push(entry.path());
                }
                found.push((entry.path(), entry.metadata().unwrap().len()));
            }
        }
        found.sort();
        found
    };
    let (before, publish) = (files(&lab), publish(&image(), "an image"));
    lab.calls();
    for off in [Value::Null, json!(false)] {
        lab.allow(off);
        for (words, input) in [
            ("gpu probe", ""),
            (&publish, "an image"),
            ("gpu volume gpu new.ext4 1073741824", ""),
            ("gpu start gpu gpu-b", &asked),
            ("gpu run gpu gpu-a", ""),
            ("gpu net gpu gpu-a", r#"{"id":"gpu-a","pid":1}"#),
        ] {
            let why = lab.refusal(words, input);
            // What to change, and where.
            assert!(
                why.contains(r#"/etc/arca/firecracker.json needs "gpuServices": true"#),
                "{words}: {why}"
            );
        }
    }
    assert_eq!((lab.calls(), files(&lab)), (vec![], before));

    let state = lab.json("gpu state gpu gpu-a", "");
    assert_eq!(
        (&state["state"], &state["cards"][0]["minor"]),
        (&json!("running"), &json!(0))
    );
    assert_eq!(lab.json("gpu list gpu", "").as_array().unwrap().len(), 1);
    lab.ok("gpu logs gpu gpu-a 5", "");
    lab.ok("gpu stop gpu gpu-a", "");
    lab.ok("gpu volume-remove gpu three.ext4", "");
    lab.ok("gpu prune", "");
    assert_eq!(lab.json("gpu state gpu gpu-a", "")["state"], "stopped");
    for gone in [
        lab.run_folder("gpu-a"),
        volume,
        lab.at("store/.gpu/images").join(image()),
    ] {
        assert!(!gone.exists(), "{}", gone.display());
    }

    // On a machine that never had one there is nothing to end, and nothing comes of asking.
    let lab = Lab::new();
    lab.allow(Value::Null);
    fs::remove_dir_all(lab.at("store/.gpu")).unwrap();
    let before = files(&lab);
    for words in [
        "gpu stop gpu gpu-a",
        "gpu state gpu gpu-a",
        "gpu logs gpu gpu-a 5",
        "gpu list gpu",
        "gpu volume-remove gpu two.ext4",
        "gpu prune",
    ] {
        lab.output(words, "");
    }
    assert_eq!(files(&lab), before);
}

#[test]
fn a_service_that_will_not_stop_keeps_no_other_from_being_stopped() {
    for off in [false, true] {
        let lab = Lab::published();
        for (slot, name) in [(0, "gpu-a"), (1, "gpu-b")] {
            let asked = request(slot, json!(1)).to_string();
            lab.ok(&format!("gpu start gpu {name}"), &asked);
        }
        // Root turned them off, or their pool left Arca's config.
        let words = if off {
            "reconcile gpu"
        } else {
            "reconcile apps"
        };
        lab.allow(json!(!off));
        fs::write(lab.at("stuck"), "arca-gpu-gpu-a.service").unwrap();
        lab.calls();
        let why = lab.refusal(words, "");
        assert!(why.contains("gpu-a: ") && !why.contains("gpu-b"), "{why}");
        assert_eq!(
            ["gpu-a", "gpu-b"].map(|name| lab.run_folder(name).exists()),
            [true, false]
        );
        // The one that still runs keeps its network and its users.
        assert!(!lab.calls().iter().any(|call| call.starts_with("nft")));
        let ranges = || fs::read_to_string(lab.at("jails/arca-fc-pool-ranges.json")).unwrap();
        assert!(ranges().contains("gpu"));
        fs::remove_file(lab.at("stuck")).unwrap();
        if !off {
            // Nor does a service that ended hide what is wrong with its pool.
            lab.stub("nft", "/bin/cat > /dev/null; exit 1\n");
            assert!(lab.refusal(words, "").contains("pool gpu: "));
            lab.stub("nft", "/bin/cat > /dev/null\n");
        }
        lab.ok(words, "");
        assert!(!lab.run_folder("gpu-a").exists());
        assert_eq!(ranges().contains("gpu"), off);
    }
}

#[test]
fn a_pool_that_left_the_config_loses_its_services_and_no_other_does() {
    let lab = Lab::published();
    lab.ok("gpu start gpu gpu-a", &request(0, json!(1)).to_string());
    lab.ok("reconcile gpu apps", "");
    assert_eq!(lab.json("gpu state gpu gpu-a", "")["state"], "running");
    lab.ok("reconcile apps", "");
    assert_eq!(lab.json("gpu state gpu gpu-a", "")["state"], "stopped");
    assert!(!lab.run_folder("gpu-a").exists());
}

#[test]
fn only_an_image_no_service_holds_is_pruned() {
    let lab = Lab::published();
    let named = |letter: &str| format!("{}.v1.erofs", letter.repeat(64));
    lab.ok(&publish(&named("b"), "another"), "another");
    lab.ok("gpu start gpu gpu-a", &request(0, json!(1)).to_string());
    lab.ok("gpu prune", "");
    let store = lab.at("store/.gpu/images");
    let left = |letter: &str| store.join(named(letter)).exists();
    assert_eq!((left("a"), left("b")), (true, false));
    // A copy that was killed is deleted, by a removal or by the next copy. One whose process lives is not.
    let mut gone = Command::new("/bin/true").spawn().unwrap();
    gone.wait().unwrap();
    let part = |process: u32| store.join(format!(".{}.{process}.part", named("c")));
    for clear in ["gpu prune".to_string(), publish(&named("a"), "an image")] {
        for process in [gone.id(), std::process::id()] {
            fs::write(part(process), "half").unwrap();
        }
        lab.ok(&clear, "");
        assert!(!part(gone.id()).exists(), "{clear}");
        assert!(part(std::process::id()).exists(), "{clear}");
    }
    assert_eq!(fs::metadata(&store).unwrap().mode() & 0o777, 0o700);
}

#[test]
fn only_the_whole_image_that_was_built_is_published_and_never_onto_a_full_disk() {
    let lab = Lab::new();
    let store = lab.at("store/.gpu/images");
    let whole = publish(&image(), "an image");
    let nothing_left = || fs::read_dir(&store).unwrap().next().is_none();
    for (given, why) in [
        ("", "not whole"),
        ("an ima", "not whole"),
        ("an image and more", "larger than it was said to be"),
        ("an imagE", "not the one that was built"),
    ] {
        let refusal = lab.refusal(&whole, given);
        assert!(refusal.contains(why), "{given}: {refusal}");
        assert!(nothing_left(), "{given}");
    }
    // The volumes of the microVMs grow on the same disk.
    let kept = 10_u64 << 30;
    lab.host("/free", &(kept + 7).to_string());
    let refusal = lab.refusal(&whole, "an image");
    assert!(
        refusal.contains("has 10240 MiB free") && refusal.contains("10 GiB stay free"),
        "{refusal}"
    );
    assert!(nothing_left());
    lab.host("/free", &(kept + 8).to_string());
    lab.ok(&whole, "an image");
    assert_eq!(fs::read(store.join(image())).unwrap(), b"an image");
    // One that is there is not copied again, so it needs no room.
    lab.host("/free", "0");
    lab.ok(&whole, "");
}

#[test]
fn a_gpu_service_is_refused_for_a_live_move_and_nothing_changes() {
    let lab = Lab::published();
    let hex = "0123456789abcdef0123456789abcdef";
    let name = format!("gpu-{hex}");
    lab.ok(
        &format!("gpu start gpu {name}"),
        &request(1, json!(1)).to_string(),
    );
    lab.calls();
    let every_file = || {
        let list = Command::new("/usr/bin/find")
            .arg(&lab.top)
            .args(["-printf", "%p %i %m %s %T@\\n"])
            .output()
            .unwrap();
        assert!(list.status.success());
        let mut files: Vec<_> = String::from_utf8(list.stdout)
            .unwrap()
            .lines()
            .map(String::from)
            .collect();
        files.sort();
        files
    };
    let before = every_file();
    let peer = "a".repeat(64);
    let answer = lab.output(&format!("workspace hot-send svc_{hex} {peer}"), "");
    let answer = String::from_utf8_lossy(&answer.stdout);
    assert!(
        answer.contains("uses a GPU of this host and cannot move while it runs"),
        "{answer:?}"
    );
    // Not one file, lock or mark is new, and no program ran.
    assert_eq!(every_file(), before);
    assert!(lab.calls().is_empty());
    assert_eq!(
        lab.json(&format!("gpu state gpu {name}"), "")["state"],
        "running"
    );
}

#[test]
fn a_volume_is_kept_where_no_microvm_finds_it() {
    let lab = Lab::new();
    // `mkfs.ext4` is run by its own path, so the volume is put there by hand: it is taken as it is or refused.
    let volume = lab.at("store/.gpu/data/gpu/three.ext4");
    let file = fs::File::create(&volume).unwrap();
    file.set_len(16 << 20).unwrap();
    fs::set_permissions(&volume, fs::Permissions::from_mode(0o600)).unwrap();
    lab.ok("gpu volume gpu three.ext4 16777216", "");
    assert!(
        lab.refusal("gpu volume gpu three.ext4 33554432", "")
            .contains("size differs")
    );
    assert!(
        lab.refusal("gpu volume other three.ext4 16777216", "")
            .contains("unknown workload pool")
    );
    // The commands of the microVMs' volumes do not see it.
    lab.ok("workload-volume-remove gpu three.ext4", "");
    assert!(volume.exists());
    assert!(!lab.at("store/.workload-data").exists());
    // It stays while nobody can say whether a loop device still uses it.
    let unknown = lab.refusal("gpu volume-remove gpu three.ext4", "");
    assert!(unknown.contains("could not verify"), "{unknown}");
    assert!(volume.exists());
    fs::create_dir_all(lab.at("host/sys/block")).unwrap();
    lab.ok("gpu volume-remove gpu three.ext4", "");
    assert!(!volume.exists());
    lab.ok("gpu volume-remove gpu three.ext4", "");
}
