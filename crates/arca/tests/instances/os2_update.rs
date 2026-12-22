//! OS updates on an Arca OS 2 machine: the same verbs, approvals and answers as with incus-osd, over a signed release
//! served by a local HTTP server and a stand-in for the OS's root step.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use arca::config::OsUpdateConfig;
use arca::os2_update::{Os2Updates, RECORD_FILE};
use arca_incus::IncusOsUpdate;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

use crate::os_update::{NOW, Rig, refusal_code};

const OLD: &str = "202610150000";
const RUNNING: &str = "202611010000";
const NEW: &str = "202611080000";
const ORIGIN: &str = "arca-os2/tpm2/required";
const TREE: &str = "arca-os2-tpm2-required";

#[derive(Default)]
struct Served {
    files: HashMap<String, Vec<u8>>,
    /// Paths whose next answer stops half way.
    cut: Vec<String>,
    /// `path range` of every request.
    asked: Vec<String>,
}

/// A static file server that continues a download where it is asked to.
#[derive(Clone)]
struct Feed {
    address: String,
    served: Arc<Mutex<Served>>,
}

impl Feed {
    fn start() -> Feed {
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
        let address = format!("http://{}", listener.local_addr().expect("an address"));
        let served = Arc::new(Mutex::new(Served::default()));
        let feed = Feed { address, served };
        let answering = feed.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let feed = answering.clone();
                std::thread::spawn(move || feed.answer(stream));
            }
        });
        feed
    }

    fn answer(&self, mut stream: TcpStream) -> Option<()> {
        let mut lines = BufReader::new(stream.try_clone().ok()?).lines();
        let path = lines.next()?.ok()?.split(' ').nth(1)?.to_string();
        let mut from = 0;
        for line in lines.map_while(Result::ok).take_while(|l| !l.is_empty()) {
            if let Some(range) = line.to_ascii_lowercase().strip_prefix("range: bytes=") {
                from = range.trim_end_matches('-').parse().ok()?;
            }
        }
        let mut served = self.served.lock().unwrap();
        served.asked.push(format!("{path} {from}"));
        let Some(body) = served.files.get(&path).cloned() else {
            return stream
                .write_all(
                    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .ok();
        };
        let cut = served.cut.iter().position(|cut| *cut == path);
        if let Some(cut) = cut {
            served.cut.remove(cut);
        }
        drop(served);
        let rest = &body[from..];
        let status = if from == 0 {
            "200 OK".to_string()
        } else {
            format!(
                "206 Partial Content\r\nContent-Range: bytes {from}-{}/{}",
                body.len() - 1,
                body.len()
            )
        };
        let head = format!(
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            rest.len()
        );
        stream.write_all(head.as_bytes()).ok()?;
        stream
            .write_all(if cut.is_some() {
                &rest[..rest.len() / 2]
            } else {
                rest
            })
            .ok()
    }

    fn put(&self, path: String, body: Vec<u8>) {
        self.served.lock().unwrap().files.insert(path, body);
    }

    fn asked(&self) -> Vec<String> {
        std::mem::take(&mut self.served.lock().unwrap().asked)
    }
}

struct Release {
    metadata: Value,
    files: Vec<(String, Vec<u8>)>,
}

impl Release {
    fn new(version: &str) -> Release {
        let files: Vec<(String, Vec<u8>)> = [
            "efi",
            "usr-x86-64-verity-sig.a.raw",
            "usr-x86-64-verity.b.raw",
            "usr-x86-64.c.raw",
        ]
        .iter()
        .enumerate()
        .map(|(index, part)| {
            (
                format!("ArcaOS_{version}.{part}.gz"),
                format!("{part} of {version} ")
                    .repeat(400 * (index + 1))
                    .into_bytes(),
            )
        })
        .collect();
        let kinds = [
            "update-efi",
            "update-usr-verity-signature",
            "update-usr-verity",
            "update-usr",
        ];
        let mut listed: Vec<Value> = files
            .iter()
            .zip(kinds)
            .map(|((name, body), kind)| {
                json!({
                    "architecture": "x86_64", "component": "os", "filename": format!("x86_64/{name}"), "type": kind,
                    "sha256": Sha256::digest(body).iter().map(|b| format!("{b:02x}")).collect::<String>(), "size": body.len(),
                })
            })
            .collect();
        // An installer image is part of the release and never downloaded.
        listed.push(json!({
            "architecture": "x86_64", "component": "os", "filename": "x86_64/ArcaOS.img.gz", "type": "image-raw",
            "sha256": "00", "size": 1u64 << 40,
        }));
        Release {
            metadata: json!({ "format": "1.0", "version": version, "origin": ORIGIN, "channels": ["stable"], "files": listed }),
            files,
        }
    }

    /// Publishes the release and points the channel at it. Returns what the root step must receive.
    fn publish(&self, feed: &Feed, key: &SigningKey) -> Vec<u8> {
        let raw = self.metadata.to_string().into_bytes();
        let signature = key.sign(&raw).to_vec();
        let version = self.metadata["version"].as_str().unwrap();
        for at in ["stable", version] {
            feed.put(format!("/{TREE}-{at}/update.json"), raw.clone());
            feed.put(format!("/{TREE}-{at}/update.json.sig"), signature.clone());
        }
        let mut stream = [signature, (raw.len() as u32).to_be_bytes().to_vec(), raw].concat();
        for (name, body) in &self.files {
            feed.put(format!("/{TREE}-{version}/{name}"), body.clone());
            stream.extend_from_slice(body);
        }
        stream
    }
}

struct Machine {
    rig: Rig,
    updates: Os2Updates,
    feed: Feed,
    key: SigningKey,
    os: PathBuf,
}

impl Machine {
    fn new() -> Machine {
        let feed = Feed::start();
        let source = feed.address.clone();
        let mut made = None;
        let rig = Rig::build(vec!["arcak-svc"], |dir, clock, published| {
            let os = dir.join("os");
            fs::create_dir(&os).unwrap();
            let helper = os.join("os-update");
            // The stand-in keeps what it received and answers from files the test writes.
            fs::write(
                &helper,
                "#!/bin/sh\ncd \"${0%/*}\"\ncase \"$1\" in\nstatus) cat status; exit ;;\nstage | retry) cat >stream ;;\nesac\n\
                 echo \"$*\" >>calls\n[ ! -e refuse ] || { cat refuse; exit 1; }\n[ ! -e after ] || mv after status\n",
            )
            .unwrap();
            fs::set_permissions(&helper, fs::Permissions::from_mode(0o700)).unwrap();
            let config = OsUpdateConfig {
                source,
                ..OsUpdateConfig::default()
            };
            let updates = Os2Updates::new(
                dir,
                config,
                vec![helper.to_str().unwrap().into()],
                clock,
                Some(published),
            )
            .with_pause(Duration::from_millis(1));
            made = Some((updates.clone(), os));
            Some(Arc::new(updates) as Arc<dyn IncusOsUpdate>)
        });
        let (updates, os) = made.unwrap();
        let machine = Machine {
            rig,
            updates,
            feed,
            key: SigningKey::from_bytes(&[7; 32]),
            os,
        };
        machine.status("status", json!({ "previous": OLD }));
        machine
    }

    fn status(&self, file: &str, fields: Value) {
        let mut status = json!({
            "schema": 1, "version": RUNNING, "origin": ORIGIN, "trying": false, "tries_done": 0, "busy": false,
            "key": STANDARD.encode(self.key.verifying_key().to_bytes()),
        });
        for (name, value) in fields.as_object().unwrap() {
            status[name] = value.clone();
        }
        fs::write(self.os.join(file), status.to_string()).unwrap();
    }

    fn calls(&self) -> String {
        fs::read_to_string(self.os.join("calls")).unwrap_or_default()
    }

    /// Waits for the step that runs and gives `os_update` as it is then.
    fn settled(&self) -> Value {
        let until = Instant::now() + Duration::from_secs(20);
        while self.updates.get_update().unwrap()["state"]["status"] == "Checking for OS updates"
            || self.rig.read_cached_os_update()["lastCheckAt"] != json!(self.rig.now())
        {
            assert!(Instant::now() < until, "the step ends");
            std::thread::sleep(Duration::from_millis(5));
        }
        self.rig.read_cached_os_update()
    }

    fn look(&self) -> Value {
        self.rig.set_now(self.rig.now() + 1000);
        self.updates.look().unwrap();
        self.settled()
    }

    /// Proposes a step, approves it with the owner's passkey and waits for it.
    fn approve(&self, args: Value) -> Value {
        self.rig.set_now(self.rig.now() + 1000);
        let proposal = self.rig.propose(args).expect("the proposal");
        self.rig.approve_passkey(&proposal).expect("the approval")
    }

    fn downloads(&self) -> bool {
        self.rig.dir.join("os-update").exists()
    }
}

#[test]
fn a_new_version_is_found_staged_booted_and_rolled_back_like_on_the_old_machines() {
    let machine = Machine::new();
    let expected = Release::new(NEW).publish(&machine.feed, &machine.key);

    // Looking alone downloads and changes nothing.
    let found = machine.look();
    assert_eq!(found["version"], RUNNING);
    assert_eq!(found["availableVersion"], NEW);
    assert_eq!(found["updateAvailable"], true);
    assert_eq!(found["automatic"], false);
    assert_eq!(found["needsReboot"], false);
    assert_eq!(found["lastResult"], "good");
    assert_eq!(machine.feed.asked().len(), 2);
    assert!(!machine.downloads());

    // The connection breaks during the largest file. The download continues where it stopped.
    let usr = format!("/{TREE}-{NEW}/ArcaOS_{NEW}.usr-x86-64.c.raw.gz");
    machine.feed.served.lock().unwrap().cut.push(usr.clone());
    machine.status("after", json!({ "pending": NEW }));
    machine.approve(json!({ "step": "stage" }));
    let staged = machine.settled();
    assert_eq!(staged["pendingVersion"], NEW);
    assert_eq!(staged["needsReboot"], true);
    assert_eq!(staged["updateAvailable"], false);
    assert_eq!(staged["lastUpdatedVersion"], NEW);
    assert_eq!(machine.calls(), format!("stage {NEW}\n"));
    assert_eq!(fs::read(machine.os.join("stream")).unwrap(), expected);
    let asked = machine.feed.asked();
    let again: Vec<&String> = asked.iter().filter(|line| line.starts_with(&usr)).collect();
    assert_eq!(again.len(), 2);
    assert!(!again[1].ends_with(" 0"), "{again:?}");
    assert!(!asked.iter().any(|line| line.contains("ArcaOS.img")));
    assert!(!machine.downloads(), "the download goes once it is staged");

    // The restart is a second approval.
    let answer = machine.approve(json!({ "step": "reboot" }));
    assert_eq!(answer["rebootInitiated"], true);
    assert_eq!(answer["targetVersion"], NEW);
    assert_eq!(machine.calls(), format!("stage {NEW}\nreboot {NEW}\n"));

    // The new version runs on trial, where it cannot be left yet, and is then confirmed.
    machine.status(
        "status",
        json!({ "version": NEW, "previous": RUNNING, "trying": true, "tries_done": 1 }),
    );
    let trial = machine.look();
    assert_eq!(trial["version"], NEW);
    assert_eq!(trial["lastResult"], "baking");
    assert_eq!(trial["bake"]["previous"], RUNNING);
    assert_eq!(
        refusal_code(machine.rig.propose(json!({ "step": "rollback" }))),
        "OsUpdatePreconditionFailed"
    );
    machine.status("status", json!({ "version": NEW, "previous": RUNNING }));
    let good = machine.look();
    assert_eq!(good["lastResult"], "good");
    assert_eq!(good["updateAvailable"], false);
    let answer = machine.approve(json!({ "step": "rollback" }));
    assert_eq!(answer["targetVersion"], RUNNING);
    assert!(machine.calls().ends_with(&format!("rollback {RUNNING}\n")));
}

#[test]
fn a_version_that_failed_to_boot_is_reported_and_needs_the_owners_retry() {
    let machine = Machine::new();
    Release::new(NEW).publish(&machine.feed, &machine.key);
    machine.status("status", json!({ "failed": NEW }));
    let fell_back = machine.look();
    assert_eq!(fell_back["version"], RUNNING);
    assert_eq!(fell_back["lastResult"], "rolled_back");
    assert_eq!(fell_back["lastReason"], "boot marked bad");
    assert_eq!(fell_back["failedVersions"], json!([NEW]));

    machine.approve(json!({ "step": "stage" }));
    assert_eq!(machine.settled()["pendingVersion"], Value::Null);
    assert_eq!(machine.calls(), "");

    machine.status("after", json!({ "pending": NEW }));
    machine.approve(json!({ "step": "retry", "version": NEW }));
    assert_eq!(machine.settled()["pendingVersion"], NEW);
    assert_eq!(machine.calls(), format!("retry {NEW}\n"));
}

#[test]
fn nothing_untrusted_reaches_the_root_step() {
    type Change = fn(&Machine, &mut Release);
    let cases: [(&str, &str, Change); 7] = [
        ("another key", "signature", |machine, release| {
            release.publish(&machine.feed, &SigningKey::from_bytes(&[8; 32]));
        }),
        ("no signature", "signature", |machine, release| {
            release.publish(&machine.feed, &machine.key);
            machine
                .feed
                .served
                .lock()
                .unwrap()
                .files
                .remove(&format!("/{TREE}-stable/update.json.sig"));
        }),
        ("another profile", "trust", |machine, release| {
            release.metadata["origin"] = json!("arca-os2/no-tpm2-opt-in/required");
            release.publish(&machine.feed, &machine.key);
        }),
        ("a wrong digest", "signature", |machine, release| {
            release.publish(&machine.feed, &machine.key);
            let (name, body) = &release.files[0];
            machine
                .feed
                .put(format!("/{TREE}-{NEW}/{name}"), vec![0; body.len()]);
        }),
        ("a missing file", "network", |machine, release| {
            release.publish(&machine.feed, &machine.key);
            machine
                .feed
                .served
                .lock()
                .unwrap()
                .files
                .remove(&format!("/{TREE}-{NEW}/{}", release.files[3].0));
        }),
        ("a full disk", "other", |machine, release| {
            release.metadata["files"][3]["size"] = json!(1u64 << 60);
            release.publish(&machine.feed, &machine.key);
        }),
        ("not a release", "parse", |machine, release| {
            release.metadata["files"][0]["filename"] = json!("x86_64/ArcaOS $(id).efi.gz");
            release.publish(&machine.feed, &machine.key);
        }),
    ];
    for (name, kind, change) in cases {
        let machine = Machine::new();
        change(&machine, &mut Release::new(NEW));
        machine.approve(json!({ "step": "stage" }));
        let state = machine.settled();
        assert_eq!(state["lastErrorKind"], kind, "{name}");
        assert_eq!(state["pendingVersion"], Value::Null, "{name}");
        assert_eq!(state["lastSuccessAt"], Value::Null, "{name}");
        assert_eq!(machine.calls(), "", "{name}");

        // The next approval starts over and works.
        Release::new(NEW).publish(&machine.feed, &machine.key);
        machine.status("after", json!({ "pending": NEW }));
        machine.approve(json!({ "step": "stage" }));
        assert_eq!(machine.settled()["pendingVersion"], NEW, "{name}");
    }
}

#[test]
fn an_older_version_an_empty_feed_and_a_refusal_of_the_root_step_change_nothing() {
    let machine = Machine::new();
    let nothing = machine.look();
    assert_eq!(nothing["availableVersion"], Value::Null);
    assert_eq!(nothing["lastErrorKind"], Value::Null);
    assert_eq!(nothing["lastSuccessAt"], json!(NOW + 1000));

    for version in [OLD, RUNNING] {
        Release::new(version).publish(&machine.feed, &machine.key);
        machine.approve(json!({ "step": "stage" }));
        assert_eq!(machine.settled()["updateAvailable"], false);
        assert_eq!(machine.calls(), "");
    }

    Release::new(NEW).publish(&machine.feed, &machine.key);
    fs::write(
        machine.os.join("refuse"),
        r#"{"error":"space","message":"the root volume is full"}"#,
    )
    .unwrap();
    machine.approve(json!({ "step": "stage" }));
    let refused = machine.settled();
    assert_eq!(refused["lastErrorKind"], "other");
    assert_eq!(refused["updateAvailable"], true);
    let record = fs::read_to_string(machine.rig.dir.join(RECORD_FILE)).unwrap();
    assert!(!record.contains("root volume"), "{record}");
}

#[test]
fn one_update_runs_at_a_time() {
    let machine = Machine::new();
    Release::new(NEW).publish(&machine.feed, &machine.key);
    machine.look();
    machine.rig.set_now(machine.rig.now() + 1000);
    // The feed waits while its state is held here, so the step cannot end.
    let held = machine.feed.served.lock().unwrap();
    machine.updates.look().unwrap();
    assert_eq!(
        refusal_code(machine.rig.propose(json!({ "step": "stage" }))),
        "OsUpdateInProgress"
    );
    assert!(machine.updates.check_os_only().is_err());
    drop(held);
    machine.settled();
    assert_eq!(machine.calls(), "");
}
