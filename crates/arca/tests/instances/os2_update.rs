//! OS updates on an Arca OS 2 machine: the same verbs, approvals and answers as with incus-osd, over a signed release
//! served by a local HTTP server and a stand-in for the OS's root step.

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead as _, BufReader, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use arca::config::{NodeConfig, OsUpdateConfig};
use arca::os2_update::{Os2Updates, RECORD_FILE, Trial};
use arca_api::Scope;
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

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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
                    "sha256": hex(&Sha256::digest(body)), "size": body.len(),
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

    /// What the owner approves.
    fn digest(&self) -> String {
        hex(&Sha256::digest(self.metadata.to_string()))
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
    offline: SigningKey,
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
            // The stand-in keeps what it received and answers from files the test writes. With a pipe `gate` it says on the
            // pipe `reached` that it was asked after a result was stored, and waits.
            fs::write(
                &helper,
                "#!/bin/sh\ncd \"${0%/*}\"\ncase \"$1\" in\nstatus)\n echo >>asked\n\
                 [ ! -p gate ] || [ ! -e ../os-update-state.json ] || { echo >reached; read -r _ <gate; }\n\
                 cat status; exit ;;\nstage | retry) cat >stream ;;\nesac\n\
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
            offline: SigningKey::from_bytes(&[9; 32]),
            os,
        };
        machine.status("status", json!({ "previous": OLD }));
        machine
    }

    fn status(&self, file: &str, fields: Value) {
        let keys =
            [&self.offline, &self.key].map(|key| STANDARD.encode(key.verifying_key().to_bytes()));
        let mut status = json!({
            "schema": 1, "version": RUNNING, "origin": ORIGIN, "trying": false, "tries_done": 0, "busy": false,
            "keys": keys,
        });
        for (name, value) in fields.as_object().unwrap() {
            status[name] = value.clone();
        }
        fs::write(self.os.join(file), status.to_string()).unwrap();
    }

    fn calls(&self) -> String {
        fs::read_to_string(self.os.join("calls")).unwrap_or_default()
    }

    /// Waits for the step that runs, and gives `os_update` as it is then: a step publishes how it ended before it ends.
    fn settled(&self) -> Value {
        let until = Instant::now() + Duration::from_secs(60);
        while self.updates.get_update().unwrap()["state"]["status"] == "Checking for OS updates" {
            assert!(Instant::now() < until, "the step ends");
            std::thread::sleep(Duration::from_millis(5));
        }
        self.rig.read_cached_os_update()
    }

    fn look(&self) -> Value {
        self.rig.set_now(self.rig.now() + 1000);
        self.updates.look().unwrap();
        let state = self.settled();
        assert_eq!(state["lastCheckAt"], json!(self.rig.now()));
        state
    }

    /// Proposes a step, approves it with the owner's passkey and waits for it.
    fn approve(&self, args: Value) -> Value {
        self.rig.set_now(self.rig.now() + 1000);
        let proposal = self.rig.propose(args).expect("the proposal");
        self.rig.approve_passkey(&proposal).expect("the approval")
    }

    /// Publishes a release and finds it, so that a step can name it.
    fn offer(&self, release: &Release) -> Vec<u8> {
        let stream = release.publish(&self.feed, &self.key);
        self.look();
        self.feed.asked();
        stream
    }

    fn downloads(&self) -> bool {
        self.rig.dir.join("os-update").exists()
    }
}

#[test]
fn a_new_version_is_found_staged_booted_and_rolled_back_like_on_the_old_machines() {
    let machine = Machine::new();
    let release = Release::new(NEW);
    let expected = release.publish(&machine.feed, &machine.key);
    let digest = release.digest();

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
    machine.status(
        "after",
        json!({ "pending": NEW, "pending_digest": digest, "previous": null }),
    );
    machine.approve(json!({ "step": "stage" }));
    let staged = machine.settled();
    assert_eq!(staged["pendingVersion"], NEW);
    assert_eq!(staged["needsReboot"], true);
    assert_eq!(staged["updateAvailable"], false);
    assert_eq!(staged["lastUpdatedVersion"], NEW);
    assert_eq!(machine.calls(), format!("stage {NEW} stable {digest}\n"));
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
    assert!(machine.calls().ends_with(&format!("\nreboot {NEW}\n")));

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
    let release = Release::new(NEW);
    release.publish(&machine.feed, &machine.key);
    let failed =
        |reason: &str| json!([{ "version": NEW, "digest": release.digest(), "reason": reason }]);
    let reason = "the network gateway does not answer";
    machine.status("status", json!({ "failed": failed(reason) }));
    let fell_back = machine.look();
    assert_eq!(fell_back["version"], RUNNING);
    assert_eq!(fell_back["lastResult"], "rolled_back");
    assert_eq!(fell_back["lastReason"], reason);
    assert_eq!(fell_back["failedVersions"], json!([NEW]));
    assert_eq!(fell_back["updateAvailable"], false);
    assert_eq!(
        refusal_code(machine.rig.propose(json!({ "step": "stage" }))),
        "OsUpdatePreconditionFailed"
    );

    // The channel moved on. The retry still installs the version it names.
    let newer = Release::new("202611150000");
    newer.publish(&machine.feed, &machine.key);
    machine.look();
    machine.status(
        "after",
        json!({ "pending": NEW, "pending_digest": release.digest() }),
    );
    machine.approve(json!({ "step": "retry", "version": NEW }));
    assert_eq!(machine.settled()["pendingVersion"], NEW);
    assert_eq!(
        machine.calls(),
        format!("retry {NEW} stable {}\n", release.digest())
    );

    // What failed earlier does not block the way back to a version that is still installed.
    machine.status(
        "status",
        json!({ "failed": failed("it did not start"), "previous": OLD }),
    );
    let good = machine.look();
    assert_eq!(good["lastResult"], "good");
    assert_eq!(good["failedVersions"], json!([NEW]));
    machine.approve(json!({ "step": "rollback" }));
    assert!(machine.calls().ends_with(&format!("rollback {OLD}\n")));
}

#[test]
fn the_card_names_the_release_and_only_that_release_is_installed() {
    let machine = Machine::new();

    // Nothing is known yet, so nothing can be approved. The node looks at once.
    let refused = machine.rig.propose(json!({ "step": "stage" }));
    assert_eq!(refusal_code(refused), "OsUpdatePreconditionFailed");
    machine.settled();

    let release = Release::new(NEW);
    machine.offer(&release);
    let proposal = machine
        .rig
        .propose(json!({ "step": "stage", "targetDigest": "0".repeat(64) }))
        .expect("the proposal");
    let card = proposal.to_string();
    for fact in [NEW, &release.digest(), RUNNING] {
        assert!(card.contains(fact), "{fact} is on the card: {card}");
    }

    // The source changes the release after the owner read the card: the same version with other content.
    let mut other = Release::new(NEW);
    other.metadata["channels"] = json!(["stable", "testing"]);
    other.publish(&machine.feed, &machine.key);
    machine
        .rig
        .approve_passkey(&proposal)
        .expect("the approval");
    assert_eq!(machine.settled()["lastErrorKind"], "trust");
    assert_eq!(machine.calls(), "");

    // A newer release does not change what was approved either.
    release.publish(&machine.feed, &machine.key);
    machine.look();
    machine.rig.set_now(machine.rig.now() + 1000);
    let proposal = machine
        .rig
        .propose(json!({ "step": "stage" }))
        .expect("the proposal");
    Release::new("202611150000").publish(&machine.feed, &machine.key);
    machine
        .rig
        .approve_passkey(&proposal)
        .expect("the approval");
    machine.settled();
    assert_eq!(
        machine.calls(),
        format!("stage {NEW} stable {}\n", release.digest())
    );

    // The staged release was replaced between the card and the approval of the restart.
    machine.status(
        "status",
        json!({ "pending": NEW, "pending_digest": release.digest() }),
    );
    machine.rig.set_now(machine.rig.now() + 1000);
    let proposal = machine
        .rig
        .propose(json!({ "step": "reboot" }))
        .expect("the proposal");
    assert!(proposal.to_string().contains(&release.digest()));
    machine.status(
        "status",
        json!({ "pending": NEW, "pending_digest": other.digest() }),
    );
    assert_eq!(
        refusal_code(machine.rig.approve_passkey(&proposal)),
        "OsUpdateDrifted"
    );
    assert!(!machine.calls().contains("reboot"));
}

#[test]
fn a_release_older_than_a_confirmed_one_is_not_offered_and_an_old_one_is_called_old() {
    let machine = Machine::new();
    machine.status("status", json!({ "confirmed": "202611100000" }));
    machine.offer(&Release::new(NEW));
    let state = machine.look();
    assert_eq!(state["availableVersion"], NEW);
    assert_eq!(state["updateAvailable"], false);
    assert_eq!(
        refusal_code(machine.rig.propose(json!({ "step": "stage" }))),
        "OsUpdatePreconditionFailed"
    );
    machine.settled();

    let made = arca_metrics::rfc3339_ms("2026-11-08T00:00:00Z").unwrap();
    for (days, old) in [(89, false), (91, true)] {
        machine.rig.set_now(made + days * 24 * 60 * 60 * 1000);
        assert_eq!(machine.look()["releaseOld"], old, "{days} days");
    }

    // The root step says why nothing can be staged. The owner reads that, and everybody else a fixed sentence.
    let words = "the running version is not confirmed yet: wait ten minutes";
    machine.status("status", json!({ "blocked": words }));
    let stage = |scope| {
        let refused = machine.rig.propose_as(scope, json!({ "step": "stage" }));
        format!("{refused:?}")
    };
    assert!(stage(Scope::Admin).contains(words));
    let refused = stage(Scope::Operator);
    assert!(refused.contains("the OS takes no version now (state)"));
    assert!(!refused.contains("ten minutes"), "{refused}");
}

#[test]
fn either_key_signs_a_release() {
    let machine = Machine::new();
    let release = Release::new(NEW);
    release.publish(&machine.feed, &machine.offline);
    assert_eq!(machine.look()["availableVersion"], NEW);
}

#[test]
fn a_machine_that_missed_a_change_of_the_key_takes_the_bridge_first() {
    let machine = Machine::new();
    let new_key = SigningKey::from_bytes(&[8; 32]);
    let newest = Release::new("202611200000");
    newest.publish(&machine.feed, &new_key);
    let bridge_at = |release: &Release, key: &SigningKey| {
        release.publish(&machine.feed, key);
        let mut served = machine.feed.served.lock().unwrap();
        for file in ["update.json", "update.json.sig"] {
            let body = served.files[&format!("/{TREE}-stable/{file}")].clone();
            served
                .files
                .insert(format!("/{TREE}-stable-bridge/{file}"), body);
        }
        drop(served);
        newest.publish(&machine.feed, &new_key);
    };
    let unknown = |why: &str| {
        let state = machine.look();
        assert_eq!(state["lastErrorKind"], "signature", "{why}");
        assert_eq!(state["availableVersion"], Value::Null, "{why}");
    };
    unknown("no bridge");
    bridge_at(&Release::new(NEW), &new_key);
    unknown("a bridge with the unknown key");
    bridge_at(&Release::new(RUNNING), &machine.offline);
    unknown("a bridge that this machine already runs");

    let bridge = Release::new(NEW);
    bridge_at(&bridge, &machine.offline);

    // Only a key that this image does not know asks for the bridge. Every other fault of the newest release is named.
    let signature = format!("/{TREE}-stable/update.json.sig");
    let mut other = Release::new("202611200000");
    other.metadata["channels"] = json!(["testing"]);
    other.publish(&machine.feed, &machine.key);
    machine.feed.asked();
    assert_eq!(machine.look()["lastErrorKind"], "trust");
    newest.publish(&machine.feed, &new_key);
    machine.feed.served.lock().unwrap().files.remove(&signature);
    let state = machine.look();
    assert_eq!(state["lastErrorKind"], "network");
    assert_eq!(state["availableVersion"], Value::Null);
    assert!(!machine.feed.asked().iter().any(|a| a.contains("bridge")));

    newest.publish(&machine.feed, &new_key);
    let state = machine.look();
    assert_eq!(state["availableVersion"], NEW);
    assert_eq!(state["lastErrorKind"], Value::Null);
    machine.status("after", json!({ "pending": NEW }));
    machine.approve(json!({ "step": "stage" }));
    assert_eq!(machine.settled()["pendingVersion"], NEW);
    assert_eq!(
        machine.calls(),
        format!("stage {NEW} stable {}\n", bridge.digest())
    );

    // The bridge brings the new key, and with it the machine finds the newest release.
    let keys =
        [&machine.offline, &new_key].map(|key| STANDARD.encode(key.verifying_key().to_bytes()));
    machine.status("status", json!({ "version": NEW, "keys": keys }));
    assert_eq!(machine.look()["availableVersion"], "202611200000");
}

#[test]
fn the_owner_moves_the_node_to_another_source_and_channel() {
    let machine = Machine::new();
    machine.offer(&Release::new(NEW));
    let mirror = Feed::start();
    let mut release = Release::new("202611150000");
    release.metadata["channels"] = json!(["testing"]);
    release.publish(&mirror, &machine.key);
    let raw = mirror.served.lock().unwrap().files[&format!("/{TREE}-stable/update.json")].clone();
    let sig =
        mirror.served.lock().unwrap().files[&format!("/{TREE}-stable/update.json.sig")].clone();
    mirror.put(format!("/{TREE}-testing/update.json"), raw);
    mirror.put(format!("/{TREE}-testing/update.json.sig"), sig);

    for bad in [
        json!({ "step": "follow" }),
        json!({ "step": "stage", "source": "https://mirror.example" }),
        json!({ "step": "follow", "channel": "nightly" }),
    ] {
        assert!(machine.rig.propose(bad.clone()).is_err(), "{bad}");
    }
    // An address without encryption is refused when it runs, and nothing changes.
    let refused = machine
        .rig
        .propose(json!({ "step": "follow", "source": "http://mirror.example" }))
        .map(|proposal| machine.rig.approve_passkey(&proposal));
    assert!(!matches!(refused, Ok(Ok(_))));
    assert_eq!(machine.look()["availableVersion"], NEW);

    machine.approve(json!({ "step": "follow", "source": mirror.address, "channel": "testing" }));
    let state = machine.settled();
    assert_eq!(state["channel"], "testing");
    assert_eq!(state["availableVersion"], "202611150000");
    machine.approve(json!({ "step": "stage" }));
    machine.settled();
    assert_eq!(
        machine.calls(),
        format!("stage 202611150000 testing {}\n", release.digest())
    );
}

#[test]
fn what_waits_for_the_confirmation_is_done_by_itself_and_once() {
    let machine = Machine::new();
    let trial = || Trial::new(Some(machine.updates.clone()));
    let (say, said) = mpsc::channel();
    let cfg: NodeConfig = serde_json::from_value(json!({
        "stateDir": machine.rig.dir.join("store"),
        "incus": { "socket": machine.rig.dir.join("incus.sock") },
        "listen": { "unix": machine.rig.dir.join("arca.sock") },
        "tokens": { "hashDir": machine.rig.dir.join("tokens") },
        "kernel": { "projects": ["arcak-svc"], "droiddProjects": [] },
    }))
    .unwrap();
    fs::create_dir(&cfg.state_dir).unwrap();

    // An OS that cannot say whether it is on trial may be on trial.
    fs::write(machine.os.join("status"), "").unwrap();
    assert!(!trial().confirmed().load(Ordering::SeqCst));

    machine.status("status", json!({ "trying": true }));
    let running = trial();
    assert!(running.open_store(&cfg.state_dir, NOW).unwrap().held);
    let mut tries = 0;
    running.when_confirmed(Duration::from_millis(1), move || {
        tries += 1;
        say.send(tries).unwrap();
        if tries == 1 { Err("not yet") } else { Ok(()) }
    });
    let asked = || {
        fs::read_to_string(machine.os.join("asked"))
            .unwrap()
            .lines()
            .count()
    };
    let before = asked();
    let until = Instant::now() + Duration::from_secs(60);
    while asked() < before + 3 {
        assert!(Instant::now() < until, "the end of the trial is looked for");
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(said.try_recv(), Err(mpsc::TryRecvError::Empty));
    assert!(!running.confirmed().load(Ordering::SeqCst));

    // Nothing restarts: the running process does the work, again after a failure, and then never again.
    machine.status("status", json!({}));
    let wait = Duration::from_secs(60);
    assert_eq!(said.recv_timeout(wait), Ok(1));
    assert_eq!(said.recv_timeout(wait), Ok(2));
    assert_eq!(
        said.recv_timeout(wait),
        Err(mpsc::RecvTimeoutError::Disconnected)
    );
    assert!(running.confirmed().load(Ordering::SeqCst));

    // A start that is not on trial, as after a power cut before the work was done, does it before it goes on. The store
    // still opens without its migrations: one that fails must not stop the start.
    let (say, said) = mpsc::channel();
    let later = trial();
    assert!(later.open_store(&cfg.state_dir, NOW).unwrap().held);
    assert!(later.confirmed().load(Ordering::SeqCst));
    later.when_confirmed(wait, move || say.send(()));
    assert_eq!(said.try_recv(), Ok(()));
    let without = Trial::new(None).open_store(&cfg.state_dir, NOW).unwrap();
    assert!(!without.held);
}

#[test]
fn a_step_that_ended_is_already_published() {
    let machine = Machine::new();
    Release::new(NEW).publish(&machine.feed, &machine.key);
    let pipes = ["gate", "reached"].map(|name| machine.os.join(name));
    let made = std::process::Command::new("mkfifo").args(&pipes).status();
    assert!(made.unwrap().success());
    machine.updates.look().unwrap();
    // The result is stored, and the state is being read to publish it. The step is not over yet.
    fs::read(&pipes[1]).unwrap();
    assert!(machine.updates.check_os_only().is_err());
    let mut gate = fs::OpenOptions::new().write(true).open(&pipes[0]).unwrap();
    fs::remove_file(&pipes[0]).unwrap();
    gate.write_all(b"\n").unwrap();
    assert_eq!(machine.settled()["availableVersion"], NEW);
}

#[test]
fn nothing_untrusted_reaches_the_root_step() {
    type Change = fn(&Machine, &mut Release);
    let cases: [(&str, &str, Change); 9] = [
        ("another key", "signature", |machine, release| {
            release.publish(&machine.feed, &SigningKey::from_bytes(&[8; 32]));
        }),
        ("no signature", "network", |machine, release| {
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
        ("another channel", "trust", |machine, release| {
            release.metadata["channels"] = json!(["testing"]);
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
        ("a full disk", "space", |machine, release| {
            release.metadata["files"][3]["size"] = json!(1u64 << 60);
            release.publish(&machine.feed, &machine.key);
        }),
        ("a disk that fills up", "space", |machine, release| {
            release.publish(&machine.feed, &machine.key);
            let dir = machine.rig.dir.join("os-update").join(NEW);
            fs::create_dir_all(&dir).unwrap();
            std::os::unix::fs::symlink("/dev/full", dir.join(&release.files[1].0)).unwrap();
        }),
        ("not a release", "parse", |machine, release| {
            release.metadata["files"][0]["filename"] = json!("x86_64/ArcaOS $(id).efi.gz");
            release.publish(&machine.feed, &machine.key);
        }),
    ];
    for (name, kind, change) in cases {
        let machine = Machine::new();
        change(&machine, &mut Release::new(NEW));
        let mut state = machine.look();
        if state["lastErrorKind"].is_null() {
            machine.approve(json!({ "step": "stage" }));
            state = machine.settled();
        }
        assert_eq!(state["lastErrorKind"], kind, "{name}");
        assert_eq!(state["pendingVersion"], Value::Null, "{name}");
        assert_ne!(state["lastSuccessAt"], json!(machine.rig.now()), "{name}");
        assert_eq!(machine.calls(), "", "{name}");

        // The next approval starts over and works.
        let _ = fs::remove_dir_all(machine.rig.dir.join("os-update"));
        Release::new(NEW).publish(&machine.feed, &machine.key);
        machine.look();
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
        assert_eq!(machine.look()["updateAvailable"], false);
        assert_eq!(
            refusal_code(machine.rig.propose(json!({ "step": "stage" }))),
            "OsUpdatePreconditionFailed"
        );
        machine.settled();
        assert_eq!(machine.calls(), "");
    }

    machine.offer(&Release::new(NEW));
    for (kind, reported) in [("space", "space"), ("internal", "other")] {
        fs::write(
            machine.os.join("refuse"),
            json!({ "error": kind, "message": "the root volume is full" }).to_string(),
        )
        .unwrap();
        machine.approve(json!({ "step": "stage" }));
        let refused = machine.settled();
        assert_eq!(refused["lastErrorKind"], reported);
        assert_eq!(refused["updateAvailable"], true);
        let record = fs::read_to_string(machine.rig.dir.join(RECORD_FILE)).unwrap();
        assert!(!record.contains("root volume"), "{record}");
    }
}

#[test]
fn a_machine_that_cannot_tell_its_slot_says_so() {
    let machine = Machine::new();
    fs::write(
        machine.os.join("status"),
        r#"{"error":"state","message":"cannot tell which slot is running"}"#,
    )
    .unwrap();
    // The owner reads the OS's own sentence, and everybody else the kind and a fixed one.
    let words = "cannot tell which slot is running";
    let told = |scope, step: &str| {
        let refused = machine.rig.propose_as(scope, json!({ "step": step }));
        format!("{:?}", refused.unwrap_err())
    };
    for step in ["stage", "reboot", "rollback"] {
        assert!(told(Scope::Admin, step).contains(words));
        for scope in [Scope::Viewer, Scope::Operator] {
            let refused = told(scope, step);
            assert!(!refused.contains(words), "{refused}");
            assert!(refused.contains("the OS cannot tell its update state (state)"));
        }
    }

    // What is not meant for the owner is shown to nobody.
    fs::write(
        machine.os.join("status"),
        r#"{"error":"internal","message":"cannot tell which slot is running"}"#,
    )
    .unwrap();
    for scope in [Scope::Viewer, Scope::Admin] {
        let refused = told(scope, "stage");
        assert!(!refused.contains(words), "{refused}");
        assert!(refused.contains("the OS did not report its update state (other)"));
    }
    assert_eq!(machine.calls(), "");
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
