//! What `arca serve` does with the guests when it is told to end: a restart of Arca leaves them alone, a host that stops
//! has them shut down first. A script stands in for `systemctl` and another for the root helper.

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Child, Command};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use arca::desired_store::{DesiredStore, EntryChange};
use serde_json::json;

use crate::common::*;

const WAIT: Duration = Duration::from_secs(60);

struct Serve(Child);

impl Drop for Serve {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Serve {
    fn end(&mut self) {
        let sent = Command::new("kill")
            .args(["-TERM", &self.0.id().to_string()])
            .status()
            .unwrap();
        assert!(sent.success());
        let deadline = Instant::now() + WAIT;
        while self.0.try_wait().unwrap().is_none() {
            assert!(Instant::now() < deadline, "serve ends");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

fn private_dir(path: &std::path::Path) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

#[test]
fn a_restart_of_arca_leaves_a_guest_running_and_a_host_that_stops_shuts_it_down() {
    let scratch = Scratch::new("host-stop");
    let fake = start_fake(&scratch);
    let (state, guest, bin) = (
        scratch.path("state"),
        scratch.path("vm"),
        scratch.path("bin"),
    );
    for dir in [&state, &guest, &bin, &scratch.path("tokens")] {
        private_dir(dir);
    }
    let script = |name: &str, text: &str| {
        let path = bin.join(name);
        fs::write(&path, text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        path
    };
    let host = scratch.path("host");
    script(
        "systemctl",
        &format!(
            "#!/bin/sh\ntest \"$1\" = is-system-running || exit 2\nrm '{0}.killed' 2>/dev/null && kill $$\ncat '{0}'\nexit 1\n",
            host.display()
        ),
    );
    let helper = script(
        "helper",
        &format!(
            r#"#!/bin/sh
root='{}'
case "$1 $2" in
    'workspace inspect')
        running=false; [ ! -e "$root/up" ] || running=true
        printf '{{"root":"%s","running":%s}}' "$root" "$running";;
    'workspace wait')
        while [ -e "$root/up" ]; do sleep 0.02; done
        printf true;;
    'workspace clean') test ! -e "$root/up";;
    *) exit 1;;
esac
"#,
            guest.display()
        ),
    );

    let record = json!({
        "id": format!("svc_{}", "1".repeat(32)), "name": "machine", "template": "cloud-imported-vm",
        "instance": "machine", "project": PROJECT, "ipv4": "192.0.2.2", "gateway": "192.0.2.1",
        "ports": [], "created": 0, "source": {}, "pool": "pool1", "bridge": "arca-svc", "start": false,
        "backend": { "type": "imported", "vcpu": 1, "memMib": 512, "diskImage": "disk.ext4", "bytes": 4096 },
    });
    DesiredStore::open(&state, node_key_at(&state))
        .unwrap()
        .propose(
            vec![EntryChange::Put(entry(
                "service-machine",
                "arca.service",
                record,
            ))],
            NOW,
        )
        .unwrap();
    let desired = state.join("workspace-microvms/service-machine/desired_state");
    fs::create_dir_all(desired.parent().unwrap()).unwrap();
    fs::write(&desired, "running").unwrap();

    let config = scratch.path("node.json");
    fs::write(
        &config,
        json!({
            "stateDir": state,
            "incus": { "socket": fake.socket(), "pools": [] },
            "listen": { "unix": scratch.path("arca.sock") },
            "tokens": { "hashDir": scratch.path("tokens") },
            "kernel": { "projects": [PROJECT], "scratch": true, "droiddProjects": ["droid"] },
            "runners": { "pools": [{
                "name": "jobs", "binding": "example", "launcher": "firecracker",
                "budget": { "cpu": 2, "memory": "2GiB" },
                "classes": [{ "labels": ["example"], "cpu": 2, "memory": "2GiB", "max": 1 }],
                "firecracker": {
                    "kernel": "vmlinux", "rootfs": "root.ext4", "subnet": "10.218.0.0/28", "helper": [helper],
                },
            }] },
        })
        .to_string(),
    )
    .unwrap();

    // The guest shuts down when Firecracker presses Ctrl+Alt+Del for it.
    let up = guest.join("up");
    fs::write(&up, "").unwrap();
    let api = UnixListener::bind(guest.join("api.sock")).unwrap();
    let (pressed, keys) = mpsc::channel();
    let ends = up.clone();
    std::thread::spawn(move || {
        for stream in api.incoming() {
            let mut stream = BufReader::new(stream.unwrap());
            let (mut head, mut length) = (String::new(), 0);
            while !head.ends_with("\r\n\r\n") {
                let start = head.len();
                if stream.read_line(&mut head).unwrap() == 0 {
                    break;
                }
                if let Some(value) = head[start..].strip_prefix("Content-Length:") {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            let _ = stream
                .get_mut()
                .write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
            if String::from_utf8_lossy(&body).contains("SendCtrlAltDel") {
                fs::remove_file(&ends).unwrap();
                pressed.send(()).unwrap();
            }
        }
    });

    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let serve = || {
        let mut serve = Serve(
            Command::new(env!("CARGO_BIN_EXE_arca"))
                .args(["serve", "--config"])
                .arg(&config)
                .env("PATH", &path)
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + WAIT;
        while UnixStream::connect(scratch.path("arca.sock")).is_err() {
            assert!(
                Instant::now() < deadline && serve.0.try_wait().unwrap().is_none(),
                "the server listens"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        serve
    };

    for state in ["running", "degraded", "starting", "unknown", ""] {
        fs::write(&host, state).unwrap();
        serve().end();
        assert!(
            up.exists() && keys.try_recv().is_err(),
            "{state:?} is not a host that stops"
        );
    }

    // systemd's SIGTERM to all of the service's processes also reaches the first question.
    fs::write(scratch.path("host.killed"), "").unwrap();
    fs::write(&host, "stopping\n").unwrap();
    serve().end();
    assert!(!up.exists());
    keys.recv_timeout(WAIT).unwrap();
    assert_eq!(
        fs::read_to_string(&desired).unwrap(),
        "running",
        "the owner still wants it to run"
    );
    let journal = fs::read_to_string(state.join("instance-actions.jsonl")).unwrap();
    assert!(journal.contains(r#""outcome":"clean""#), "{journal}");
}
