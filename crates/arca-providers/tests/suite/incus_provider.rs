//! The kernel's Incus write provider, tested against the fake Incus and against small servers that answer a scripted sequence.
//! Every refusal is checked twice: the provider returns the refusal, and the server sees no write. No test touches a real Incus
//! socket, and every scratch directory is under the default temporary directory.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arca_incus::{Appears, FakeIncus, FakeState, IncusRead, OPERATIONS_PATH, UnixIncus};
use arca_kernel::canon::Digest;
use arca_kernel::desired::{EntryId, PluginId};
use arca_kernel::journal::{
    EffectClass, EffectState, FileJournal, Inverse, Journal, JournalStore, MemJournal,
};
use arca_kernel::ownership::{IncusKind, ObjectRef, OwnerClass};
use arca_kernel::plugin::{
    Ctx, EffectOp, EffectRefusal, Manifest, Observe, Planned, Provider, ReadBack, op_digest,
};
use arca_providers::incus::{
    DROIDD_PROJECTS_FIXED, Family, IncusProvider, RetainedSet, Retirement, SECRET_PREFIX,
    host_addresses, kind_path,
};
use serde_json::{Value, json};

const MARK: &str = "user.arcakernel.entry";
const RETIRING: &str = "user.arcakernel.retiring";
const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../arca-incus/tests/fixtures/state.json"
);
const SECRET_VALUE: &str = "SECRET-VALUE-7731";
const OTHER_ENTRY_VALUE: &str = "OTHER-ENTRY-VALUE-8842";
const TOY_VALUE: &str = "TOY-VALUE-9953";
const READ_UUID: &str = "00000000-0000-4000-8000-0000000000e1";
const OTHER_UUID: &str = "00000000-0000-4000-8000-0000000000e2";

/// The process-wide sequence every scratch directory name carries. Two directories made in one clock tick still differ.
static SCRATCH_SEQ: AtomicU64 = AtomicU64::new(0);

/// A fresh directory under the default temporary directory, removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .subsec_nanos();
        let seq = SCRATCH_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "arca-prov-{}-{nanos}-{seq}-{tag}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).expect("create the scratch directory");
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn entry(name: &str) -> EntryId {
    EntryId(name.to_string())
}

fn family() -> Family {
    Family {
        projects: vec!["svc".into(), "kfam".into(), "kbare".into()],
        scratch: false,
        droidd_projects: vec!["droid".into()],
        reserved_cidrs: vec!["198.51.100.0/24".into()],
    }
}

fn features(values: &[(&str, &str)]) -> Value {
    let mut map = serde_json::Map::new();
    for (key, value) in values {
        map.insert((*key).to_string(), json!(value));
    }
    Value::Object(map)
}

/// The fixture the provider tests run against. `svc` has every feature the kernel needs; `kbare` has networks but no volumes.
/// `guest1` is a foreign object, moved into `svc` so the family reaches it. `k1` is the kernel's, for entry `toy`.
fn state() -> FakeState {
    let mut state = FakeState::load(Path::new(FIXTURE)).expect("load the fixture");
    for project in &mut state.projects {
        if project["name"].as_str() == Some("svc") {
            project["config"] = features(&[
                ("features.networks", "true"),
                ("features.profiles", "true"),
                ("features.storage.volumes", "true"),
                ("features.storage.buckets", "true"),
            ]);
        }
    }
    state.projects.push(json!({
        "name": "kbare", "description": "", "config": features(&[
            ("features.networks", "true"),
            ("features.profiles", "true"),
            ("features.storage.volumes", "false"),
            ("features.storage.buckets", "true"),
        ])
    }));
    for instance in &mut state.instances {
        if instance["name"] == "guest1" {
            instance["project"] = json!("svc");
        }
    }
    // The bridges the host keeps in `default`: `kbr` is the entry `toy`'s, `plainbr` carries no mark, and `droidbr` is droidd's.
    state.networks = vec![
        json!({"name": "kbr", "project": "default", "type": "bridge", "config": {
            "ipv4.address": "192.0.2.1/24", "ipv6.address": "none", MARK: "toy"}}),
        json!({"name": "plainbr", "project": "default", "type": "bridge", "config": {
            "ipv4.address": "192.0.2.2/24", "ipv6.address": "none"}}),
        json!({"name": "droidbr", "project": "default", "type": "bridge", "config": {
            "ipv4.address": "192.0.2.3/24", "ipv6.address": "none", "user.droid.lease": "1"}}),
    ];
    state
}

fn start(tag: &str) -> (Scratch, FakeIncus) {
    let dir = Scratch::new(tag);
    let fake = FakeIncus::start(&dir.0, state()).expect("start the fake");
    (dir, fake)
}

fn provider(fake: &FakeIncus, secrets: &Path) -> IncusProvider {
    IncusProvider::new(
        fake.socket().to_path_buf(),
        family(),
        secrets.to_path_buf(),
        RetainedSet::empty(),
    )
    .expect("a valid family")
}

fn object(kind: IncusKind, project: &str, parent: Option<&str>, name: &str) -> ObjectRef {
    ObjectRef {
        kind,
        project: project.to_string(),
        parent: parent.map(str::to_string),
        name: name.to_string(),
        uuid: None,
    }
}

fn create(
    kind: IncusKind,
    project: &str,
    parent: Option<&str>,
    name: &str,
    body: Value,
) -> EffectOp {
    EffectOp::IncusCreate {
        kind,
        project: project.to_string(),
        parent: parent.map(str::to_string),
        name: name.to_string(),
        body,
    }
}

fn patch(object: ObjectRef, pairs: &[(&str, Option<&str>)]) -> EffectOp {
    EffectOp::IncusPatchConfig {
        object,
        config: pairs
            .iter()
            .map(|(key, value)| ((*key).to_string(), value.map(str::to_string)))
            .collect(),
    }
}

fn changes(pairs: &[(&str, Option<&str>)]) -> BTreeMap<String, Option<String>> {
    pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), value.map(str::to_string)))
        .collect()
}

/// The planned answer a provider's `plan` gives for `op`, for a test that calls `effect` without a plan of its own.
fn forged(op: &EffectOp, class: EffectClass, etag: Option<String>) -> Planned {
    Planned {
        acl_patch: None,
        class,
        op_digest: op_digest(op),
        pre_image: None,
        etag,
    }
}

fn manifest() -> Manifest {
    Manifest {
        id: PluginId("arca.test".to_string()),
        version: "0.1.0".to_string(),
        provides: Vec::new(),
        effects: vec![
            (IncusKind::Project, EffectClass::B),
            (IncusKind::Instance, EffectClass::B),
            (IncusKind::Volume, EffectClass::B),
            (IncusKind::Bucket, EffectClass::B),
            (IncusKind::Network, EffectClass::B),
            (IncusKind::Acl, EffectClass::A),
            (IncusKind::Profile, EffectClass::A),
            (IncusKind::Zone, EffectClass::A),
            (IncusKind::Forward, EffectClass::A),
        ],
        projects: vec!["svc".into(), "kfam".into(), "kbare".into()],
        observes: false,
    }
}

fn writes(fake: &FakeIncus) -> Vec<(String, String)> {
    fake.writes()
        .into_iter()
        .map(|w| (w.method, w.path))
        .collect()
}

fn only_gets(fake: &FakeIncus) -> bool {
    fake.requests().iter().all(|r| r.method == "GET")
}

/// Reads an object's metadata through the GET-only client.
fn read(fake: &FakeIncus, path: &str) -> Value {
    UnixIncus::new(fake.socket().to_path_buf())
        .get(path)
        .expect("a GET of the object")
}

fn secrets_dir(scratch: &Scratch) -> PathBuf {
    let dir = scratch.0.join("secrets");
    fs::create_dir_all(&dir).expect("create the secrets directory");
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).expect("mode 0700");
    dir
}

/// Writes a secret file with mode 0600, as the provider requires.
fn write_secret(dir: &Path, name: &str, value: &str) {
    let path = dir.join(name);
    fs::write(&path, value).expect("write the secret");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("mode 0600");
}

/// Writes an entry's secret under a private owner directory.
fn write_scoped_secret(dir: &Path, owner: &str, name: &str, value: &str) {
    let scoped = dir.join(owner);
    fs::create_dir_all(&scoped).expect("create the owner directory");
    fs::set_permissions(&scoped, fs::Permissions::from_mode(0o700)).expect("mode 0700");
    write_secret(&scoped, name, value);
}

// ---------------------------------------------------------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn concurrent_constructions_never_collide_on_the_uid_probe() {
    // The uid probe names its directory from the pid and the clock. Two constructions that read the same clock value would name
    // the same directory, and the second would be refused. The name carries a process-wide sequence, so no two probes share it.
    let failures = Arc::new(AtomicUsize::new(0));
    let threads: Vec<JoinHandle<()>> = (0..32)
        .map(|_| {
            let failures = Arc::clone(&failures);
            thread::spawn(move || {
                for _ in 0..200 {
                    let built = IncusProvider::new(
                        PathBuf::from("/nonexistent/probe.sock"),
                        family(),
                        PathBuf::from("/nonexistent/secrets"),
                        RetainedSet::empty(),
                    );
                    if built.is_err() {
                        failures.fetch_add(1, Ordering::SeqCst);
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().expect("a construction thread");
    }
    let refused = failures.load(Ordering::SeqCst);
    assert_eq!(
        refused, 0,
        "constructions the uid probe refused: {refused} of 6400"
    );
}

#[test]
fn concurrent_scratch_directories_are_distinct() {
    // Two scratch directories with one tag, made in one clock tick, would be one directory, and dropping either would remove both.
    let threads: Vec<JoinHandle<Vec<Scratch>>> = (0..32)
        .map(|_| thread::spawn(move || (0..200).map(|_| Scratch::new("same-tag")).collect()))
        .collect();
    let mut made: Vec<Scratch> = Vec::new();
    for thread in threads {
        made.extend(thread.join().expect("a scratch thread"));
    }
    let distinct: BTreeSet<&PathBuf> = made.iter().map(|scratch| &scratch.0).collect();
    assert_eq!(
        distinct.len(),
        made.len(),
        "scratch directories share a name"
    );
}

#[test]
fn a_family_that_names_bench_or_default_is_refused_at_construction() {
    for reserved in DROIDD_PROJECTS_FIXED {
        let mut bad = family();
        bad.projects.push(reserved.to_string());
        let result = IncusProvider::new(
            PathBuf::from("/nonexistent/incus.sock"),
            bad,
            PathBuf::from("/nonexistent"),
            RetainedSet::empty(),
        );
        assert!(
            matches!(result, Err(EffectRefusal::Provider(_))),
            "{reserved}: {result:?}"
        );
    }
}

#[test]
fn a_family_that_names_a_droidd_project_is_refused_at_construction() {
    let mut bad = family();
    bad.projects.push("droid".into());
    let result = IncusProvider::new(
        PathBuf::from("/nonexistent/incus.sock"),
        bad,
        PathBuf::from("/nonexistent"),
        RetainedSet::empty(),
    );
    assert!(
        matches!(result, Err(EffectRefusal::Provider(_))),
        "{result:?}"
    );
}

#[test]
fn a_scratch_family_names_only_scratch_projects_and_a_bad_reserved_range_is_refused() {
    let mut scratch = family();
    scratch.scratch = true;
    let result = IncusProvider::new(
        PathBuf::from("/nonexistent/incus.sock"),
        scratch.clone(),
        PathBuf::from("/nonexistent"),
        RetainedSet::empty(),
    );
    assert!(
        matches!(result, Err(EffectRefusal::Provider(_))),
        "a project without the prefix: {result:?}"
    );

    scratch.projects = vec!["arcak-scratch-1".into()];
    IncusProvider::new(
        PathBuf::from("/nonexistent/incus.sock"),
        scratch.clone(),
        PathBuf::from("/nonexistent"),
        RetainedSet::empty(),
    )
    .expect("a scratch family of scratch projects is accepted");

    scratch.reserved_cidrs = vec!["not-a-range".into()];
    let result = IncusProvider::new(
        PathBuf::from("/nonexistent/incus.sock"),
        scratch,
        PathBuf::from("/nonexistent"),
        RetainedSet::empty(),
    );
    assert!(
        matches!(result, Err(EffectRefusal::Provider(_))),
        "{result:?}"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------
// The family and ownership, checked in plan
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_create_outside_the_family_is_refused_before_any_request() {
    let (scratch, fake) = start("family");
    let provider = provider(&fake, &secrets_dir(&scratch));
    for project in ["bench", "default", "droid", "other"] {
        let op = create(IncusKind::Instance, project, None, "i9", json!({}));
        assert_eq!(
            provider.plan(&entry("toy"), &op),
            Err(EffectRefusal::ProjectNotAllowed),
            "{project}"
        );
    }
    let op = create(IncusKind::Project, "bench", None, "bench", json!({}));
    assert_eq!(
        provider.plan(&entry("toy"), &op),
        Err(EffectRefusal::ProjectNotAllowed)
    );
    assert!(
        fake.requests().is_empty(),
        "no request was made: {:?}",
        fake.requests()
    );
}

#[test]
fn a_patch_or_delete_of_an_object_not_owned_by_the_entry_is_refused_and_only_read() {
    let (scratch, fake) = start("not-owned");
    let provider = provider(&fake, &secrets_dir(&scratch));
    // db1 is droidd's, guest1 is foreign, x1 is contested, and k1 belongs to entry `toy`, not `other`.
    let cases = [
        ("db1", OwnerClass::Droidd),
        ("guest1", OwnerClass::Foreign),
        ("x1", OwnerClass::Contested),
        (
            "k1",
            OwnerClass::Kernel {
                entry: entry("toy"),
            },
        ),
    ];
    for (name, class) in cases {
        let target = object(IncusKind::Instance, "svc", None, name);
        let op = patch(target.clone(), &[("user.note", Some("x"))]);
        assert_eq!(
            provider.plan(&entry("other"), &op),
            Err(EffectRefusal::NotOwned(class.clone())),
            "patch of {name}"
        );
        let delete = EffectOp::IncusDelete {
            object: target,
            plan: Digest::of(b"plan"),
        };
        assert_eq!(
            provider.plan(&entry("other"), &delete),
            Err(EffectRefusal::NotOwned(class)),
            "delete of {name}"
        );
    }
    assert!(
        writes(&fake).is_empty(),
        "nothing was written: {:?}",
        writes(&fake)
    );
    assert!(
        only_gets(&fake),
        "only GET reached the fake: {:?}",
        fake.requests()
    );
}

#[test]
fn a_create_naming_another_entrys_mark_is_refused_before_any_write() {
    let (scratch, fake) = start("mark-conflict");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let op = create(
        IncusKind::Instance,
        "svc",
        None,
        "i9",
        json!({"config": {MARK: "other"}}),
    );
    // The plan refuses the body, so no intent is journalled for it. The effect refuses it again if it is reached.
    assert!(matches!(
        provider.plan(&entry("toy"), &op),
        Err(EffectRefusal::Provider(_))
    ));
    let planned = forged(&op, EffectClass::B, None);
    assert!(matches!(
        provider.effect(&entry("toy"), &op, &planned),
        Err(EffectRefusal::Provider(_))
    ));
    assert!(writes(&fake).is_empty(), "nothing was written");
}

// ---------------------------------------------------------------------------------------------------------------------------
// Plans and effects through the kernel's Ctx
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_patch_journals_the_pre_image_read_at_plan_and_an_absent_key_restores_as_absent() {
    // The object holds a secret reference at a and no b. The patch sets a=new and b=x, so the inverse restores a to the reference
    // and removes b. A value that is no secret cannot be replaced by a patch, so the old value is a secret.
    let (scratch, fake) = start("pre-image");
    let secrets = secrets_dir(&scratch);
    write_secret(&secrets, "t1", SECRET_VALUE);
    let reference = format!("{SECRET_PREFIX}t1");
    let mut provider = provider(&fake, &secrets);
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    let made = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Instance,
            "svc",
            None,
            "p1",
            json!({"config": {MARK: "toy", "a": reference}}),
        ))
        .expect("create");
    let target = ObjectRef {
        uuid: made.uuid.clone(),
        ..made
    };
    let op = patch(target.clone(), &[("a", Some("new")), ("b", Some("x"))]);
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 2)
        .effect(op)
        .expect("the patch applies");
    let patched = journal
        .live(&entry("toy"))
        .into_iter()
        .find(|r| matches!(r.inverse, Some(Inverse::IncusRestoreConfig { .. })))
        .expect("the patch is journalled");
    assert_eq!(patched.state, EffectState::Applied);
    assert_eq!(
        patched.inverse,
        Some(Inverse::IncusRestoreConfig {
            object: target,
            config: changes(&[("a", Some(reference.as_str())), ("b", None)]),
        })
    );
}

#[test]
fn an_etag_that_changes_between_plan_and_effect_is_stale_and_writes_nothing() {
    let (scratch, fake) = start("stale");
    let secrets = secrets_dir(&scratch);
    let mut provider = provider(&fake, &secrets);
    let target = object(IncusKind::Instance, "svc", None, "k1");
    let op = patch(target.clone(), &[("user.note", Some("planned"))]);
    let planned = provider
        .plan(&entry("toy"), &op)
        .expect("the plan reads the object");
    // Another write from the entry changes the object, so the ETag the plan read is out of date.
    let writer = arca_incus::UnixIncusWriter::new(
        fake.socket().to_path_buf(),
        entry("toy"),
        BTreeMap::new(),
        arca_incus::ProjectFamily::new(["svc"], ["droid"]).expect("family"),
    );
    writer
        .patch(
            &writer.read_owned(&target).expect("read"),
            &changes(&[("user.other", Some("1"))]),
        )
        .expect("the other write lands");
    let before = writes(&fake).len();
    let result = provider.effect(&entry("toy"), &op, &planned);
    assert_eq!(result, Err(EffectRefusal::Stale));
    assert_eq!(writes(&fake).len(), before, "the stale patch sent no write");
}

#[test]
fn every_create_carries_the_entry_mark_in_its_post_body() {
    let (scratch, fake) = start("mark-in-body");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Instance,
            "svc",
            None,
            "m5",
            json!({"config": {"user.note": "n"}}),
        ))
        .expect("create");
    let post = fake
        .writes()
        .into_iter()
        .find(|w| w.method == "POST")
        .expect("one POST");
    assert!(
        post.config_keys.contains(&MARK.to_string()),
        "{:?}",
        post.config_keys
    );
    assert!(post.config_keys.contains(&"user.note".to_string()));
}

#[test]
fn a_project_create_carries_the_mark_the_features_restricted_and_the_op_config() {
    let (scratch, fake) = start("project-create");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    let made = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Project,
            "kfam",
            None,
            "kfam",
            json!({"config": {"limits.virtual-machines": "4"}}),
        ))
        .expect("the project is created");
    assert_eq!(made.uuid, None, "a project has no uuid");
    let config = read(&fake, "/1.0/projects/kfam")["config"].clone();
    assert_eq!(config[MARK], json!("toy"));
    assert!(
        config.get("features.networks").is_none(),
        "networks live in default, so the kernel project does not set features.networks: {config}"
    );
    assert_eq!(config["features.profiles"], json!("true"));
    assert_eq!(config["features.storage.volumes"], json!("true"));
    assert_eq!(config["features.storage.buckets"], json!("true"));
    assert_eq!(
        config["features.images"],
        json!("true"),
        "a kernel project keeps its own image store, which its retirement clears: {config}"
    );
    assert_eq!(config["restricted"], json!("true"));
    assert_eq!(config["limits.virtual-machines"], json!("4"));
}

#[test]
fn a_project_create_that_sets_a_kernel_key_another_way_is_refused() {
    let (scratch, fake) = start("project-conflict");
    let provider = provider(&fake, &secrets_dir(&scratch));
    let op = create(
        IncusKind::Project,
        "kfam",
        None,
        "kfam",
        json!({"config": {"features.networks": "false"}}),
    );
    let planned = forged(&op, EffectClass::B, None);
    let mut provider = provider;
    assert!(matches!(
        provider.effect(&entry("toy"), &op, &planned),
        Err(EffectRefusal::Provider(_))
    ));
    assert!(writes(&fake).is_empty());
}

#[test]
fn a_project_create_gets_a_delete_by_name_inverse_through_the_kernel() {
    let (scratch, fake) = start("project-inverse");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(IncusKind::Project, "kfam", None, "kfam", json!({})))
        .expect("the project is created");
    let live = journal.live(&entry("toy"));
    assert_eq!(live[0].state, EffectState::Applied);
    assert_eq!(
        live[0].inverse,
        Some(Inverse::IncusDelete {
            object: object(IncusKind::Project, "kfam", None, "kfam"),
        })
    );
}

#[test]
fn a_volume_create_names_its_pool_and_its_inverse_names_the_same_pool() {
    let (scratch, fake) = start("volume");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Volume,
            "svc",
            Some("fast"),
            "vol1",
            json!({"config": {}}),
        ))
        .expect("the volume is created");
    let live = journal.live(&entry("toy"));
    let Some(Inverse::IncusDelete { object: named }) = live[0].inverse.clone() else {
        panic!("a delete inverse: {:?}", live[0].inverse);
    };
    assert_eq!(named.parent.as_deref(), Some("fast"));
    assert_eq!(
        named.uuid, None,
        "a volume has no uuid, so its inverse deletes it by name"
    );
}

#[test]
fn a_bridge_network_is_refused_without_ipv6_none_outside_ipv4_or_inside_a_reserved_range() {
    let (scratch, fake) = start("bridge");
    let provider = provider(&fake, &secrets_dir(&scratch));
    let bridge = |config: Value| json!({"type": "bridge", "config": config});
    let bad = [
        (
            "no ipv6 setting",
            bridge(json!({"ipv4.address": "192.0.2.1/24"})),
        ),
        (
            "ipv6 not none",
            bridge(json!({"ipv4.address": "192.0.2.1/24", "ipv6.address": "auto"})),
        ),
        (
            "inside the reserved range",
            bridge(json!({"ipv4.address": "198.51.100.1/24", "ipv6.address": "none"})),
        ),
        (
            "overlapping the reserved range",
            bridge(json!({"ipv4.address": "198.51.0.0/16", "ipv6.address": "none"})),
        ),
        ("no ipv4", bridge(json!({"ipv6.address": "none"}))),
        (
            "not a bridge",
            json!({"type": "macvlan", "config": {"ipv6.address": "none"}}),
        ),
    ];
    for (why, body) in bad {
        let op = create(IncusKind::Network, "default", None, "br1", body);
        let result = provider.plan(&entry("toy"), &op);
        assert!(
            matches!(result, Err(EffectRefusal::Provider(_))),
            "{why}: {result:?}"
        );
    }
    assert!(
        writes(&fake).is_empty(),
        "no bridge was created: {:?}",
        writes(&fake)
    );

    let good = create(
        IncusKind::Network,
        "default",
        None,
        "br2",
        bridge(json!({"ipv4.address": "192.0.2.1/24", "ipv6.address": "none"})),
    );
    let planned = provider
        .plan(&entry("toy"), &good)
        .expect("a bridge outside the reserved range plans");
    let mut provider = provider;
    provider
        .effect(&entry("toy"), &good, &planned)
        .expect("the bridge is created");
    assert_eq!(
        writes(&fake),
        vec![(
            "POST".to_string(),
            "/1.0/networks?project=default".to_string()
        )]
    );
}

#[test]
fn a_non_instance_write_is_refused_before_any_write_when_its_project_lacks_the_feature() {
    // `kbare` has its storage volumes feature off, so a volume there would route to the default project.
    let (scratch, fake) = start("features");
    let provider = provider(&fake, &secrets_dir(&scratch));
    let volume = create(IncusKind::Volume, "kbare", Some("default"), "v9", json!({}));
    assert!(matches!(
        provider.plan(&entry("toy"), &volume),
        Err(EffectRefusal::Provider(_))
    ));
    let network = create(
        IncusKind::Network,
        "default",
        None,
        "br9",
        json!({"type": "bridge", "config": {"ipv6.address": "none", "ipv4.address": "203.0.113.1/24"}}),
    );
    provider
        .plan(&entry("toy"), &network)
        .expect("a network is held by default, which needs no feature in the kernel project");
    assert!(writes(&fake).is_empty());
    assert!(only_gets(&fake));
}

#[test]
fn an_effect_rechecks_the_family_for_a_plan_the_caller_made_by_hand() {
    // `Planned` has public fields, so a caller can hand the provider an effect for a project outside the family. The effect
    // checks the family again and sends nothing.
    let (scratch, fake) = start("forged");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    for project in ["bench", "default", "droid"] {
        let op = create(IncusKind::Instance, project, None, "i9", json!({}));
        let planned = forged(&op, EffectClass::B, None);
        assert_eq!(
            provider.effect(&entry("toy"), &op, &planned),
            Err(EffectRefusal::ProjectNotAllowed),
            "{project}"
        );
    }
    assert!(fake.requests().is_empty(), "{:?}", fake.requests());
}

#[test]
fn an_effect_whose_plan_names_another_op_is_refused_before_any_write() {
    let (scratch, fake) = start("other-op");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let op = create(IncusKind::Instance, "svc", None, "i8", json!({}));
    let other = create(IncusKind::Instance, "svc", None, "i7", json!({}));
    let planned = forged(&other, EffectClass::B, None);
    assert!(matches!(
        provider.effect(&entry("toy"), &op, &planned),
        Err(EffectRefusal::Provider(_))
    ));
    assert!(writes(&fake).is_empty());
}

#[test]
fn an_incus_get_observation_is_refused_and_host_addresses_is_answered_only_by_listings() {
    let (scratch, fake) = start("observe");
    let provider = provider(&fake, &secrets_dir(&scratch));
    let refused = provider.observe(
        &entry("toy"),
        &["svc".into()],
        &Observe::IncusGet {
            path: "/1.0/instances".into(),
        },
    );
    assert_eq!(refused, Err(EffectRefusal::NotDeclared));
    assert!(
        fake.requests().is_empty(),
        "the refused read reached nothing"
    );
}

#[test]
fn host_addresses_collects_inet_and_inet6_and_reads_only_the_listing_and_each_state() {
    let (_scratch, fake) = start("host-addresses");
    fake.set_host_interfaces(vec![
        (
            "eth0".to_string(),
            vec![
                "203.0.113.5".parse::<IpAddr>().unwrap(),
                "2001:db8::5".parse().unwrap(),
            ],
        ),
        ("br0".to_string(), vec!["192.0.2.1".parse().unwrap()]),
    ]);
    let read = UnixIncus::new(fake.socket().to_path_buf());
    let mut found = host_addresses(&read).expect("the host's addresses");
    found.sort();
    let mut expected: Vec<IpAddr> = vec![
        "203.0.113.5".parse().unwrap(),
        "2001:db8::5".parse().unwrap(),
        "192.0.2.1".parse().unwrap(),
    ];
    expected.sort();
    assert_eq!(found, expected);
    let paths: Vec<String> = fake.requests().into_iter().map(|r| r.path).collect();
    assert_eq!(
        paths,
        vec![
            "/1.0/networks?recursion=1".to_string(),
            "/1.0/networks/eth0/state".to_string(),
            "/1.0/networks/br0/state".to_string(),
        ]
    );
    assert!(only_gets(&fake));
}

#[test]
fn host_addresses_on_incus_os_read_the_physical_interfaces_incus_osd_holds() {
    // On IncusOS the uplink is not in /1.0/networks: only the managed bridges are, and incus-osd answers the rest.
    let (_scratch, fake) = start("host-addresses-os");
    fake.set_host_interfaces(vec![("br0".to_string(), vec!["10.0.9.1".parse().unwrap()])]);
    fake.set_host_netmask("10.0.9.1".parse().unwrap(), 24);
    fake.set_os_network(json!({
        "config": {"interfaces": [{"name": "eth0", "addresses": ["192.0.2.7/24", "dhcp6"]}]},
        "state": {"interfaces": {
            "eth0": {"addresses": ["192.0.2.7", "2001:db8::7"], "state": "routable"},
            "wlan0": {"state": "no-carrier"},
            "br0": {"addresses": ["10.0.9.1"]},
        }},
    }));
    let read = UnixIncus::new(fake.socket().to_path_buf());
    let mut found = arca_providers::incus::host_networks(&read).expect("the host's addresses");
    found.sort();
    let mut expected: Vec<(IpAddr, Option<u8>)> = vec![
        ("10.0.9.1".parse().unwrap(), Some(24)),
        ("192.0.2.7".parse().unwrap(), Some(24)),
        ("2001:db8::7".parse().unwrap(), None),
    ];
    expected.sort();
    assert_eq!(found, expected);
    let paths: Vec<String> = fake.requests().into_iter().map(|r| r.path).collect();
    assert_eq!(
        paths,
        vec![
            "/1.0/networks?recursion=1".to_string(),
            "/1.0/networks/br0/state".to_string(),
            "/os/1.0/system/network".to_string(),
        ]
    );
    assert!(only_gets(&fake));
}

#[test]
fn host_addresses_through_the_kernel_needs_the_plugin_to_declare_observes() {
    let (scratch, fake) = start("observes");
    fake.set_host_interfaces(vec![(
        "eth0".to_string(),
        vec!["203.0.113.5".parse().unwrap()],
    )]);
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let mut declared = manifest();
    declared.observes = true;
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    let answer = Ctx::new(entry("toy"), &declared, &mut provider, &mut journal, 1)
        .observe(Observe::HostAddresses);
    let answer = answer.expect("an observing plugin reads the host");
    assert_eq!(answer, json!(["203.0.113.5"]));
    // An address whose prefix length Incus gives is answered with it; the address before the slash is the same.
    fake.set_host_netmask("203.0.113.5".parse().unwrap(), 24);
    let answer = Ctx::new(entry("toy"), &declared, &mut provider, &mut journal, 1)
        .observe(Observe::HostAddresses);
    assert_eq!(answer, Ok(json!(["203.0.113.5/24"])));
    assert_eq!(
        arca_providers::incus::host_addresses(&arca_incus::UnixIncus::new(
            fake.socket().to_path_buf()
        ))
        .expect("the addresses"),
        vec!["203.0.113.5".parse::<std::net::IpAddr>().unwrap()]
    );

    let undeclared = manifest();
    let refused = Ctx::new(entry("toy"), &undeclared, &mut provider, &mut journal, 1)
        .observe(Observe::HostAddresses);
    assert_eq!(refused, Err(EffectRefusal::NotDeclared));
}

#[test]
fn kind_path_names_each_kind_and_has_no_path_for_a_kind_that_needs_its_parent() {
    assert_eq!(
        kind_path(IncusKind::Project, "kfam", Some("kfam")).as_deref(),
        Some("/1.0/projects/kfam")
    );
    assert_eq!(
        kind_path(IncusKind::Project, "kfam", None).as_deref(),
        Some("/1.0/projects")
    );
    assert_eq!(
        kind_path(IncusKind::Instance, "svc", Some("db1")).as_deref(),
        Some("/1.0/instances/db1?project=svc")
    );
    assert_eq!(
        kind_path(IncusKind::Network, "svc", Some("br0")).as_deref(),
        Some("/1.0/networks/br0?project=svc")
    );
    assert_eq!(
        kind_path(IncusKind::Acl, "svc", None).as_deref(),
        Some("/1.0/network-acls?project=svc")
    );
    assert_eq!(
        kind_path(IncusKind::Profile, "svc", Some("p")).as_deref(),
        Some("/1.0/profiles/p?project=svc")
    );
    assert_eq!(
        kind_path(IncusKind::Zone, "svc", None).as_deref(),
        Some("/1.0/network-zones?project=svc")
    );
    for kind in [IncusKind::Volume, IncusKind::Bucket, IncusKind::Forward] {
        assert_eq!(
            kind_path(kind, "svc", Some("x")),
            None,
            "{kind:?} is addressed with its parent"
        );
    }
}

// ---------------------------------------------------------------------------------------------------------------------------
// Secrets
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_secret_reference_is_sent_as_the_file_content_and_the_value_is_never_journalled() {
    let (scratch, fake) = start("secret-create");
    let secrets = secrets_dir(&scratch);
    write_secret(&secrets, "t1", SECRET_VALUE);
    let mut provider = provider(&fake, &secrets);
    let manifest = manifest();
    let journal_path = scratch.0.join("journal.jsonl");
    let mut journal =
        Journal::open(FileJournal::open(&journal_path).expect("open the journal")).expect("folds");
    let made = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Instance,
            "svc",
            None,
            "s1",
            json!({"config": {"user.key": format!("{SECRET_PREFIX}t1")}}),
        ))
        .expect("the create applies");
    let sent = read(&fake, &format!("/1.0/instances/{}?project=svc", made.name));
    assert_eq!(
        sent["config"]["user.key"],
        json!(SECRET_VALUE),
        "the request carried the file's content"
    );
    let on_disk = fs::read_to_string(&journal_path).expect("the journal file");
    assert!(
        !on_disk.contains(SECRET_VALUE),
        "the journal holds no secret value"
    );
    assert!(
        !format!("{:?}", fake.writes()).contains(SECRET_VALUE),
        "the fake records no value"
    );
}

#[test]
fn a_create_or_patch_naming_another_entrys_secret_is_refused_and_own_and_shared_resolve() {
    let scratch = Scratch::new("secret-scope-writes");
    let secrets = secrets_dir(&scratch);
    write_secret(&secrets, "database", SECRET_VALUE);
    write_scoped_secret(&secrets, "other", "database", OTHER_ENTRY_VALUE);
    write_scoped_secret(&secrets, "toy", "database", TOY_VALUE);
    let mut state = state();
    let mut other = state
        .instances
        .iter()
        .find(|i| i["name"] == "k1")
        .unwrap()
        .clone();
    other["name"] = json!("other-instance");
    other["config"][MARK] = json!("other");
    other["config"]["volatile.uuid"] = json!(OTHER_UUID);
    state.instances.push(other);
    let fake = FakeIncus::start(&scratch.0, state).unwrap();
    let mut provider = provider(&fake, &secrets);
    let toy = entry("toy");
    let refused = Err(EffectRefusal::Provider(
        "a secret reference names another entry's secret".to_string(),
    ));
    let foreign_create = create(
        IncusKind::Instance,
        "svc",
        None,
        "foreign-secret",
        json!({"config": {"user.key": "arca-secret:other/database"}}),
    );
    let before = fake.requests();
    assert_eq!(provider.plan(&toy, &foreign_create), refused);
    assert_eq!(
        fake.requests().len(),
        before.len(),
        "a refused create sends no request"
    );
    let foreign_patch = patch(
        object(IncusKind::Instance, "svc", None, "k1"),
        &[("user.key", Some("arca-secret:other/database"))],
    );
    assert_eq!(provider.plan(&toy, &foreign_patch), refused);
    assert!(only_gets(&fake), "a refused patch sends no write");
    for (name, reference, expected) in [
        ("own-secret", "arca-secret:toy/database", TOY_VALUE),
        ("shared-secret", "arca-secret:database", SECRET_VALUE),
    ] {
        let op = create(
            IncusKind::Instance,
            "svc",
            None,
            name,
            json!({"config": {"user.key": reference}}),
        );
        let planned = provider
            .plan(&toy, &op)
            .expect("an own or shared reference plans");
        provider
            .effect(&toy, &op, &planned)
            .expect("the create applies");
        assert_eq!(
            read(&fake, &format!("/1.0/instances/{name}?project=svc"))["config"]["user.key"],
            expected
        );
    }
    assert_eq!(
        fake.writes().iter().filter(|w| w.method == "POST").count(),
        2
    );
    assert!(!format!("{:?}", fake.writes()).contains(OTHER_ENTRY_VALUE));
}

/// A registry's credential is the node's own. Two hosts never share a name in the secret store, the credential is
/// given only to the address it was set for, and no entry can name it as a secret of its own or a shared one.
#[test]
fn a_registrys_credential_has_a_name_of_its_own_goes_to_its_own_host_and_is_no_entrys_to_name() {
    use arca_providers::incus::{registry_credential, registry_owner};
    let scratch = Scratch::new("registry-names");
    let secrets = secrets_dir(&scratch);
    let name = |server: &str| registry_owner(server).expect("a registry address");
    // Hosts that differ only in a dot, a dash or a colon were one name once.
    let twins = [
        ("https://registry.example", "https://registry-example"),
        ("https://us.gcr.example", "https://us-gcr.example"),
        ("https://a.b:5000", "https://a-b:5000"),
        ("https://a.b:5000", "https://a.b-5000"),
    ];
    for (one, other) in twins {
        assert_ne!(name(one), name(other), "{one} and {other}");
    }
    // One length whatever the host's, in the shape of an entry id; the case of the host does not matter.
    let long = format!(
        "https://registry.{}.example",
        "platform-engineering-internal".repeat(3)
    );
    for server in ["https://r.example", long.as_str()] {
        let owner = name(server);
        assert_eq!(owner.len(), "registry-".len() + 32, "{owner}");
        assert!(arca_kernel::desired::EntryId::parse(&owner).is_some());
    }
    assert_eq!(
        name("https://Registry.Example"),
        name("https://registry.example")
    );
    for bad in [
        "http://registry.example",
        "https://registry.example/path",
        "https://user@registry.example",
        "https://",
    ] {
        assert!(registry_owner(bad).is_none(), "{bad}");
    }

    // The credential is given to the address stored with it, and to no other.
    let word = ["pull", "only", "word", "8901"].join("-");
    let store = |server: &str, stored: &str| {
        let owner = name(server);
        write_scoped_secret(&secrets, &owner, "server", stored);
        write_scoped_secret(&secrets, &owner, "username", "puller");
        write_scoped_secret(&secrets, &owner, "password", &word);
    };
    store("https://registry.example", "https://registry.example");
    let held = registry_credential(&secrets, "https://registry.example").expect("held");
    assert_eq!(
        (held.username.as_str(), held.password.as_str()),
        ("puller", word.as_str())
    );
    assert!(registry_credential(&secrets, "https://REGISTRY.example").is_some());
    for other in [
        "https://registry-example",
        "https://registry.example:443",
        "https://registry.example.evil.example",
    ] {
        assert!(registry_credential(&secrets, other).is_none(), "{other}");
    }
    // A directory under another host's name whose stored address is not that host's gives nothing.
    store("https://registry-example", "https://registry.example");
    assert!(registry_credential(&secrets, "https://registry-example").is_none());

    // No entry can name it: under its own name, or under a longer one that is no entry id.
    let old_style = format!("registry-{}", "long-internal-host-name".repeat(3));
    write_scoped_secret(&secrets, &old_style, "password", &word);
    let (_fake_dir, fake) = start("registry-names-fake");
    let provider = provider(&fake, &secrets);
    let refused = Err(EffectRefusal::Provider(
        "a secret reference names another entry's secret".to_string(),
    ));
    for owner in [name("https://registry.example"), old_style] {
        for who in ["toy", "service-web"] {
            let op = create(
                IncusKind::Instance,
                "svc",
                None,
                "wants-the-password",
                json!({"config": {"environment.X": format!("arca-secret:{owner}/password")}}),
            );
            assert_eq!(provider.plan(&entry(who), &op), refused, "{who} {owner}");
        }
    }
    assert!(only_gets(&fake));
}

#[test]
fn a_patch_that_clears_a_key_holding_a_secret_journals_the_reference_as_its_pre_image() {
    let (scratch, fake) = start("secret-clear");
    let secrets = secrets_dir(&scratch);
    write_secret(&secrets, "t1", SECRET_VALUE);
    let mut provider = provider(&fake, &secrets);
    let manifest = manifest();
    let journal_path = scratch.0.join("journal.jsonl");
    let mut journal =
        Journal::open(FileJournal::open(&journal_path).expect("open")).expect("folds");
    let made = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Instance,
            "svc",
            None,
            "s2",
            json!({"config": {"user.key": format!("{SECRET_PREFIX}t1")}}),
        ))
        .expect("create");
    let target = ObjectRef {
        uuid: made.uuid.clone(),
        ..made
    };
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 2)
        .effect(patch(target.clone(), &[("user.key", None)]))
        .expect("the clear applies");
    let on_disk = fs::read_to_string(&journal_path).expect("the journal file");
    assert!(
        !on_disk.contains(SECRET_VALUE),
        "the journal holds no secret value"
    );
    let restore = journal
        .live(&entry("toy"))
        .into_iter()
        .find_map(|r| match r.inverse {
            Some(Inverse::IncusRestoreConfig { config, .. }) => Some(config),
            _ => None,
        })
        .expect("the clear is journalled with its restore");
    assert_eq!(
        restore,
        changes(&[("user.key", Some(&format!("{SECRET_PREFIX}t1")))])
    );
}

#[test]
fn a_secret_reference_that_is_not_a_valid_name_or_has_no_file_is_refused_at_plan() {
    let (scratch, fake) = start("secret-bad");
    let secrets = secrets_dir(&scratch);
    // Decoys: a usable 0600 file the traversal reference reaches, and one under a name that is not a valid secret name. Only
    // the name check refuses them, so a name check that is missing lets them through and the test fails.
    write_secret(&scratch.0, "escape", SECRET_VALUE);
    write_secret(&secrets, "Bad_Name", SECRET_VALUE);
    let provider = provider(&fake, &secrets);
    for reference in [
        format!("{SECRET_PREFIX}../escape"),
        format!("{SECRET_PREFIX}Bad_Name"),
        format!("{SECRET_PREFIX}missing"),
    ] {
        let op = create(
            IncusKind::Instance,
            "svc",
            None,
            "s3",
            json!({"config": {"user.key": reference}}),
        );
        assert!(matches!(
            provider.plan(&entry("toy"), &op),
            Err(EffectRefusal::Provider(_))
        ));
    }
    assert!(writes(&fake).is_empty());
}

#[test]
fn a_secret_file_that_is_a_symlink_or_is_not_mode_0600_is_refused_at_plan() {
    let (scratch, fake) = start("secret-mode");
    let secrets = secrets_dir(&scratch);
    write_secret(&secrets, "loose", SECRET_VALUE);
    fs::set_permissions(secrets.join("loose"), fs::Permissions::from_mode(0o644))
        .expect("mode 0644");
    symlink(secrets.join("loose"), secrets.join("linked")).expect("make the symlink");
    let provider = provider(&fake, &secrets);
    for name in ["loose", "linked"] {
        let op = create(
            IncusKind::Instance,
            "svc",
            None,
            "s4",
            json!({"config": {"user.key": format!("{SECRET_PREFIX}{name}")}}),
        );
        assert!(
            matches!(
                provider.plan(&entry("toy"), &op),
                Err(EffectRefusal::Provider(_))
            ),
            "{name}"
        );
    }
    assert!(writes(&fake).is_empty());
}

// ---------------------------------------------------------------------------------------------------------------------------
// Outcomes that are not known: a write that answered with an error, or timed out, may have landed
// ---------------------------------------------------------------------------------------------------------------------------

/// Answers scripted replies in order, records each request's method and target, and stops when dropped.
struct Script {
    _dir: Scratch,
    socket: PathBuf,
    seen: Arc<Mutex<Vec<(String, String)>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Script {
    fn start(tag: &str, mut answer: impl FnMut(&str, &str) -> Vec<u8> + Send + 'static) -> Script {
        let dir = Scratch::new(tag);
        let socket = dir.0.join("script.sock");
        let listener = UnixListener::bind(&socket).expect("bind");
        listener.set_nonblocking(true).expect("non-blocking");
        let seen = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let seen = Arc::clone(&seen);
            let stop = Arc::clone(&stop);
            thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => serve_one(stream, &mut answer, &seen),
                        Err(_) => thread::sleep(Duration::from_millis(2)),
                    }
                }
            })
        };
        Script {
            _dir: dir,
            socket,
            seen,
            stop,
            thread: Some(thread),
        }
    }

    fn provider(&self, secrets: &Path) -> IncusProvider {
        IncusProvider::new(
            self.socket.clone(),
            family(),
            secrets.to_path_buf(),
            RetainedSet::empty(),
        )
        .expect("a valid family")
    }

    fn seen(&self) -> Vec<(String, String)> {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn count(&self, method: &str) -> usize {
        self.seen().iter().filter(|(m, _)| m == method).count()
    }
}

impl Drop for Script {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve_one(
    mut stream: UnixStream,
    answer: &mut impl FnMut(&str, &str) -> Vec<u8>,
    seen: &Mutex<Vec<(String, String)>>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut parts = text.lines().next().unwrap_or("").split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let length = text
        .lines()
        .find_map(|line| line.strip_prefix("Content-Length: "))
        .and_then(|value| value.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = vec![0u8; length];
    if stream.read_exact(&mut body).is_err() {
        return;
    }
    seen.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push((method.clone(), target.clone()));
    let reply = answer(&method, &target);
    let _ = stream.write_all(&reply);
}

fn http(status: u16, etag: Option<&str>, envelope: &Value) -> Vec<u8> {
    let text = envelope.to_string();
    let tag = etag.map(|t| format!("ETag: {t}\r\n")).unwrap_or_default();
    format!(
        "HTTP/1.1 {status} Reply\r\n{tag}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{text}",
        text.len()
    )
    .into_bytes()
}

fn sync_env(metadata: Value) -> Value {
    json!({"type": "sync", "status": "Success", "status_code": 200, "operation": "", "error_code": 0, "error": "", "metadata": metadata})
}

fn error_env(status: u16) -> Value {
    json!({"type": "error", "status": "Failure", "status_code": status, "operation": "", "error_code": status, "error": "refused", "metadata": null})
}

/// An object's answer to a GET: its metadata with the ETag the object carries.
fn object_reply(metadata: &Value, etag: &str) -> Vec<u8> {
    http(200, Some(etag), &sync_env(metadata.clone()))
}

fn ok_reply() -> Vec<u8> {
    http(200, None, &sync_env(Value::Null))
}

fn not_found() -> Vec<u8> {
    http(404, None, &error_env(404))
}

fn instance_meta(config: Value) -> Value {
    json!({"name": "c1", "project": "svc", "config": config})
}

const GARAGE_COLLECTION: &str = "/1.0/instances?project=arcak-svc";
const GARAGE_INSTANCE: &str = "/1.0/instances/objects?project=arcak-svc";
const GARAGE_ENTRY: &str = "service-objects";

fn garage_create(secrets: &Path, token: &str) -> (EffectOp, Value) {
    let template: Value =
        serde_json::from_str(include_str!("../../../../templates/garage.json")).unwrap();
    let mut config = serde_json::Map::from_iter([("user.arca.template".into(), json!("garage"))]);
    for (key, value) in template["env"].as_object().unwrap() {
        if !value.as_str().unwrap().starts_with("{{secret:") {
            config.insert(format!("environment.{key}"), value.clone());
        }
    }
    let mut resolved = config.clone();
    for (key, file, value) in [
        ("GARAGE_RPC_SECRET", "rpc", "ab".repeat(32)),
        ("GARAGE_ADMIN_TOKEN", "admin", token.into()),
        ("GARAGE_RPC_PUBLIC_ADDR", "public", "192.0.2.8:3901".into()),
    ] {
        write_secret(secrets, file, &value);
        let key = format!("environment.{key}");
        config.insert(key.clone(), json!(format!("{SECRET_PREFIX}{file}")));
        resolved.insert(key, json!(value));
    }
    resolved.insert(MARK.into(), json!(GARAGE_ENTRY));
    resolved.insert("volatile.uuid".into(), json!(READ_UUID));
    (
        create(
            IncusKind::Instance,
            arca_incus::exec::SERVICE_PROJECT,
            None,
            "objects",
            json!({"start": true, "config": config}),
        ),
        json!({"status": "Stopped", "config": resolved}),
    )
}

fn garage_provider(script: &Script, secrets: &Path) -> IncusProvider {
    let mut family = family();
    family
        .projects
        .push(arca_incus::exec::SERVICE_PROJECT.into());
    IncusProvider::new(
        script.socket.clone(),
        family,
        secrets.into(),
        RetainedSet::empty(),
    )
    .unwrap()
}

#[test]
fn garage_create_refuses_an_invalid_stored_token_before_posting() {
    let scratch = Scratch::new("garage-invalid-config");
    let secrets = secrets_dir(&scratch);
    let (op, instance) = garage_create(&secrets, "invalid+/=");
    let mut created = false;
    let script = Script::start("garage-invalid", move |method, target| {
        match (method, target) {
            ("POST", GARAGE_COLLECTION) => {
                created = true;
                ok_reply()
            }
            ("GET", GARAGE_INSTANCE) if created => object_reply(&instance, "\"created\""),
            _ => not_found(),
        }
    });
    let mut provider = garage_provider(&script, &secrets);
    let entry = entry(GARAGE_ENTRY);
    let plan = provider.plan(&entry, &op).unwrap();
    let result = provider.effect(&entry, &op, &plan);
    assert_eq!(
        script.count("POST"),
        0,
        "invalid config must prevent create"
    );
    assert!(matches!(
        result,
        Err(EffectRefusal::Provider(reason)) if reason.contains("GARAGE_ADMIN_TOKEN")
    ));
    let reader = UnixIncus::new(script.socket.clone());
    assert!(matches!(
        reader.get(GARAGE_INSTANCE),
        Err(arca_incus::IncusError::Status { code: 404, .. })
    ));
}

#[test]
fn garage_create_journals_the_instance_when_config_staging_detects_etag_drift() {
    let scratch = Scratch::new("garage-drift-config");
    let secrets = secrets_dir(&scratch);
    let (op, instance) = garage_create(&secrets, "fixture-admin");
    let mut etags = ["\"created\"", "\"changed\""].into_iter();
    let mut created = false;
    let script = Script::start("garage-drift", move |method, target| {
        match (method, target) {
            ("POST", GARAGE_COLLECTION) => {
                created = true;
                ok_reply()
            }
            ("GET", GARAGE_INSTANCE) if created => {
                object_reply(&instance, etags.next().unwrap_or("\"changed\""))
            }
            _ => not_found(),
        }
    });
    let mut provider = garage_provider(&script, &secrets);
    let mut manifest = manifest();
    manifest
        .projects
        .push(arca_incus::exec::SERVICE_PROJECT.into());
    let mut journal = Journal::open(MemJournal::new()).unwrap();
    let entry = entry(GARAGE_ENTRY);
    let result = Ctx::new(entry.clone(), &manifest, &mut provider, &mut journal, 1).effect(op);
    assert!(matches!(result, Err(EffectRefusal::Provider(_))));
    assert_eq!(
        script
            .seen()
            .iter()
            .filter(|(method, target)| method == "GET" && target == GARAGE_INSTANCE)
            .count(),
        3,
        "the free check, create confirmation and staging ownership check each read the instance"
    );
    assert_eq!(script.count("POST"), 1, "only the instance was created");
    assert_eq!(script.count("PUT"), 0, "no start after staging failed");
    let live = journal.live(&entry);
    assert_eq!(live.len(), 1, "the create must be journalled as applied");
    let target = ObjectRef {
        uuid: Some(READ_UUID.into()),
        ..object(
            IncusKind::Instance,
            arca_incus::exec::SERVICE_PROJECT,
            None,
            "objects",
        )
    };
    assert_eq!(live[0].state, EffectState::Applied);
    assert_eq!(live[0].object.as_ref(), Some(&target));
    assert_eq!(
        live[0].inverse,
        Some(Inverse::IncusDelete { object: target })
    );
    assert!(journal.unresolved().is_empty());
}

#[test]
fn a_create_whose_answer_is_an_error_and_whose_read_back_finds_nothing_is_a_failed_effect() {
    let script = Script::start("create-failed", move |method, _| {
        if method == "POST" {
            return http(500, None, &error_env(500));
        }
        not_found()
    });
    let secrets = Scratch::new("secrets-failed");
    let mut provider = script.provider(&secrets.0);
    let op = create(
        IncusKind::Instance,
        "svc",
        None,
        "c1",
        json!({"config": {MARK: "toy"}}),
    );
    let planned = provider.plan(&entry("toy"), &op).expect("plan");
    let result = provider.effect(&entry("toy"), &op, &planned);
    assert!(
        matches!(result, Err(EffectRefusal::Provider(_))),
        "the create did not land: {result:?}"
    );
    assert_eq!(script.count("POST"), 1);
}

#[test]
fn a_create_that_timed_out_stays_open_even_when_the_read_back_finds_nothing() {
    // A timed-out wait says nothing about the object: a create still in progress can land after the read.
    let script = Script::start("create-timeout", move |method, target| {
        if method == "POST" {
            return http(
                202,
                None,
                &json!({"type": "async", "status": "Operation created", "status_code": 100, "operation": "/1.0/operations/00000000-0000-4000-8000-0000000000ab", "error_code": 0, "error": "", "metadata": null}),
            );
        }
        if target.contains("/wait") {
            return http(
                200,
                None,
                &json!({"type": "sync", "status": "Success", "status_code": 200, "operation": "", "error_code": 0, "error": "", "metadata": {"id": "00000000-0000-4000-8000-0000000000ab", "status_code": 103, "status": "Running", "err": ""}}),
            );
        }
        not_found()
    });
    let secrets = Scratch::new("secrets-timeout");
    let mut provider = script
        .provider(&secrets.0)
        .with_operation_deadline(Duration::from_millis(300));
    let op = create(
        IncusKind::Instance,
        "svc",
        None,
        "c2",
        json!({"config": {MARK: "toy"}}),
    );
    let planned = provider.plan(&entry("toy"), &op).expect("plan");
    let result = provider.effect(&entry("toy"), &op, &planned);
    assert_eq!(
        result,
        Err(EffectRefusal::Unresolved),
        "a timed-out create is not known"
    );
}

#[test]
fn a_create_whose_read_back_finds_an_object_is_unresolved_not_failed() {
    let mut posted = false;
    let script = Script::start("create-landed", move |method, target| {
        if method == "POST" {
            posted = true;
            return http(500, None, &error_env(500));
        }
        if method == "GET" && target.starts_with("/1.0/instances/c3") {
            return if posted {
                object_reply(
                    &instance_meta(json!({MARK: "toy", "volatile.uuid": READ_UUID})),
                    "\"e9\"",
                )
            } else {
                not_found()
            };
        }
        not_found()
    });
    let secrets = Scratch::new("secrets-landed");
    let mut provider = script.provider(&secrets.0);
    let op = create(
        IncusKind::Instance,
        "svc",
        None,
        "c3",
        json!({"config": {MARK: "toy"}}),
    );
    let planned = provider.plan(&entry("toy"), &op).expect("plan");
    assert_eq!(
        provider.effect(&entry("toy"), &op, &planned),
        Err(EffectRefusal::Unresolved)
    );
}

#[test]
fn a_patch_answered_412_is_stale_and_not_unresolved() {
    let script = Script::start("patch-412", move |method, target| {
        if method == "GET" && target.starts_with("/1.0/instances/p9") {
            return object_reply(&instance_meta(json!({MARK: "toy"})), "\"e1\"");
        }
        if method == "PATCH" {
            return http(412, None, &error_env(412));
        }
        not_found()
    });
    let secrets = Scratch::new("secrets-412");
    let mut provider = script.provider(&secrets.0);
    let op = patch(
        object(IncusKind::Instance, "svc", None, "p9"),
        &[("user.note", Some("x"))],
    );
    let planned = provider.plan(&entry("toy"), &op).expect("plan");
    assert_eq!(
        provider.effect(&entry("toy"), &op, &planned),
        Err(EffectRefusal::Stale)
    );
}

// ---------------------------------------------------------------------------------------------------------------------------
// Retirement: the tombstone and the delete, in order, with drift and staleness stopping the delete
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn retire_tombstones_then_deletes_an_owned_instance_in_order() {
    let (scratch, fake) = start("retire");
    let provider = provider(&fake, &secrets_dir(&scratch));
    let writer = arca_incus::UnixIncusWriter::new(
        fake.socket().to_path_buf(),
        entry("toy"),
        BTreeMap::new(),
        arca_incus::ProjectFamily::new(["svc"], ["droid"]).expect("family"),
    );
    let made = writer
        .create(
            &object(IncusKind::Instance, "svc", None, "r1"),
            &json!({"config": {MARK: "toy"}}),
        )
        .expect("create");
    let uuid = made.uuid().map(str::to_string);
    assert!(uuid.is_some(), "an instance has a uuid");
    let plan = Digest::of(b"the approved plan");
    // The approved plan names the instance by its uuid, so the retirement names it too.
    let named = ObjectRef {
        uuid: uuid.clone(),
        ..made.target().clone()
    };
    let outcome = provider.retire(&entry("toy"), &named, &plan);
    assert_eq!(
        outcome,
        Ok(Retirement::Deleted(ObjectRef {
            uuid,
            ..object(IncusKind::Instance, "svc", None, "r1")
        }))
    );
    let methods: Vec<String> = writes(&fake).into_iter().map(|(m, _)| m).collect();
    assert_eq!(
        methods,
        vec![
            "POST".to_string(),
            "PATCH".to_string(),
            "PUT".to_string(),
            "DELETE".to_string()
        ]
    );
    let gone = UnixIncus::new(fake.socket().to_path_buf()).get("/1.0/instances/r1?project=svc");
    assert!(
        matches!(gone, Err(arca_incus::IncusError::Status { code: 404, .. })),
        "{gone:?}"
    );
}

/// The instance `r2` as a read sees it, owned by `toy` with the given uuid and tombstone.
fn r2(uuid: &str, tombstone: Option<&str>) -> Value {
    let mut config = json!({MARK: "toy", "volatile.uuid": uuid});
    if let Some(plan) = tombstone {
        config[RETIRING] = json!(plan);
    }
    instance_meta(config)
}

#[test]
fn retire_skips_the_delete_as_drift_when_the_delete_read_back_shows_another_uuid() {
    let plan = Digest::of(b"the approved plan");
    let plan_hex = plan.to_hex();
    let mut step = 0;
    let script = Script::start("drift-uuid", move |method, _| {
        step += 1;
        match (method, step) {
            ("GET", 1) => object_reply(&r2(READ_UUID, None), "\"e1\""),
            ("PATCH", 2) => ok_reply(),
            ("GET", 3) => object_reply(&r2(READ_UUID, Some(&plan_hex)), "\"e2\""),
            ("GET", 4) => object_reply(&r2(OTHER_UUID, Some(&plan_hex)), "\"e3\""),
            _ => not_found(),
        }
    });
    let secrets = Scratch::new("secrets-drift");
    let provider = script.provider(&secrets.0);
    let target = ObjectRef {
        uuid: Some(READ_UUID.to_string()),
        ..object(IncusKind::Instance, "svc", None, "r2")
    };
    let outcome = provider
        .retire(&entry("toy"), &target, &plan)
        .expect("the retirement reports drift");
    assert!(matches!(outcome, Retirement::Drift(_)), "{outcome:?}");
    assert_eq!(script.count("DELETE"), 0, "no DELETE was sent");
}

#[test]
fn retire_skips_the_delete_as_drift_when_the_tombstone_is_gone_at_delete() {
    let plan = Digest::of(b"the approved plan");
    let plan_hex = plan.to_hex();
    let mut step = 0;
    let script = Script::start("drift-tombstone", move |method, _| {
        step += 1;
        match (method, step) {
            ("GET", 1) => object_reply(&r2(READ_UUID, None), "\"e1\""),
            ("PATCH", 2) => ok_reply(),
            ("GET", 3) => object_reply(&r2(READ_UUID, Some(&plan_hex)), "\"e2\""),
            ("GET", 4) => object_reply(&r2(READ_UUID, None), "\"e4\""),
            _ => not_found(),
        }
    });
    let secrets = Scratch::new("secrets-drift2");
    let provider = script.provider(&secrets.0);
    let target = ObjectRef {
        uuid: Some(READ_UUID.to_string()),
        ..object(IncusKind::Instance, "svc", None, "r2")
    };
    let outcome = provider
        .retire(&entry("toy"), &target, &plan)
        .expect("the retirement reports drift");
    assert!(matches!(outcome, Retirement::Drift(_)), "{outcome:?}");
    assert_eq!(script.count("DELETE"), 0);
}

#[test]
fn retire_stops_on_a_stale_etag_and_sends_no_delete() {
    let plan = Digest::of(b"the approved plan");
    let script = Script::start("retire-412", move |method, _| match method {
        "GET" => object_reply(&r2(READ_UUID, None), "\"e1\""),
        "PATCH" => http(412, None, &error_env(412)),
        _ => not_found(),
    });
    let secrets = Scratch::new("secrets-412b");
    let provider = script.provider(&secrets.0);
    let target = ObjectRef {
        uuid: Some(READ_UUID.to_string()),
        ..object(IncusKind::Instance, "svc", None, "r2")
    };
    assert_eq!(
        provider.retire(&entry("toy"), &target, &plan),
        Err(EffectRefusal::Stale)
    );
    assert_eq!(script.count("DELETE"), 0);
}

// ---------------------------------------------------------------------------------------------------------------------------
// The fixtures a test relies on must hold: the object families, and the fixture the provider tests build on
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_retained_entrys_object_is_refused_for_a_patch_and_a_retirement_and_nothing_is_written() {
    let (scratch, fake) = start("retained");
    // The object is made while nothing is retained, so it carries a uuid for the retirement to name.
    let writer = arca_incus::UnixIncusWriter::new(
        fake.socket().to_path_buf(),
        entry("toy"),
        BTreeMap::new(),
        arca_incus::ProjectFamily::new(["svc"], ["droid"]).expect("family"),
    );
    let made = writer
        .create(
            &object(IncusKind::Instance, "svc", None, "rk1"),
            &json!({"config": {MARK: "toy"}}),
        )
        .expect("create");
    let before = writes(&fake).len();
    let retained = BTreeMap::from([(
        entry("toy"),
        (PluginId("toy-plugin".to_string()), Digest::of(b"declined")),
    )]);
    let provider = IncusProvider::new(
        fake.socket().to_path_buf(),
        family(),
        secrets_dir(&scratch),
        RetainedSet::new(retained),
    )
    .expect("a valid family");
    let rk1 = object(IncusKind::Instance, "svc", None, "rk1");
    let op = patch(rk1.clone(), &[("user.note", Some("x"))]);
    let planned = provider.plan(&entry("toy"), &op);
    assert!(
        matches!(
            planned,
            Err(EffectRefusal::NotOwned(OwnerClass::Retained { .. }))
        ),
        "{planned:?}"
    );
    let named = ObjectRef {
        uuid: made.uuid().map(str::to_string),
        ..rk1
    };
    let retired = provider.retire(&entry("toy"), &named, &Digest::of(b"approved"));
    assert!(
        matches!(
            retired,
            Err(EffectRefusal::NotOwned(OwnerClass::Retained { .. }))
        ),
        "{retired:?}"
    );
    assert_eq!(
        writes(&fake).len(),
        before,
        "nothing was written after the create"
    );
}

#[test]
fn a_patch_that_sets_the_tombstone_a_volatile_key_or_another_owners_mark_is_refused_at_plan() {
    let (scratch, fake) = start("patch-keys");
    let provider = provider(&fake, &secrets_dir(&scratch));
    let k1 = object(IncusKind::Instance, "svc", None, "k1");
    for key in [RETIRING, "volatile.uuid", "user.droid.x"] {
        let op = patch(k1.clone(), &[(key, Some("1"))]);
        assert!(
            matches!(
                provider.plan(&entry("toy"), &op),
                Err(EffectRefusal::Provider(_))
            ),
            "{key}"
        );
    }
    assert!(writes(&fake).is_empty(), "nothing was written");
}

#[test]
fn a_create_whose_body_carries_a_retiring_tombstone_is_refused_at_plan_and_sends_nothing() {
    let (scratch, fake) = start("create-tombstone");
    let provider = provider(&fake, &secrets_dir(&scratch));
    let op = create(
        IncusKind::Instance,
        "svc",
        None,
        "i10",
        json!({"config": {MARK: "toy", RETIRING: "abc"}}),
    );
    assert!(matches!(
        provider.plan(&entry("toy"), &op),
        Err(EffectRefusal::Provider(_))
    ));
    assert!(writes(&fake).is_empty(), "nothing was written");
}

#[test]
fn a_create_whose_body_is_not_an_object_or_holds_a_config_value_that_is_not_text_is_refused_at_plan()
 {
    let (scratch, fake) = start("create-shape");
    let provider = provider(&fake, &secrets_dir(&scratch));
    for body in [
        json!("not an object"),
        json!({"config": "text"}),
        json!({"config": {"user.n": 3}}),
    ] {
        let op = create(IncusKind::Instance, "svc", None, "i11", body.clone());
        assert!(
            matches!(
                provider.plan(&entry("toy"), &op),
                Err(EffectRefusal::Provider(_))
            ),
            "{body}"
        );
    }
    assert!(writes(&fake).is_empty(), "nothing was written");
}

#[test]
fn the_fixture_gives_the_objects_the_tests_name_their_owners() {
    let (scratch, fake) = start("fixture-owners");
    let writer = arca_incus::UnixIncusWriter::new(
        fake.socket().to_path_buf(),
        entry("toy"),
        BTreeMap::new(),
        arca_incus::ProjectFamily::new(["svc"], ["droid"]).expect("family"),
    );
    let read_class = |name: &str| {
        writer
            .read_class(&object(IncusKind::Instance, "svc", None, name))
            .expect("a read")
            .class
    };
    assert_eq!(read_class("db1"), OwnerClass::Droidd);
    assert_eq!(read_class("guest1"), OwnerClass::Foreign);
    assert_eq!(read_class("x1"), OwnerClass::Contested);
    assert_eq!(
        read_class("k1"),
        OwnerClass::Kernel {
            entry: entry("toy")
        }
    );
    let _ = scratch;
}

// ---------------------------------------------------------------------------------------------------------------------------
// Project keys: the zones feature, and no plugin key that loosens the pinned project
// ---------------------------------------------------------------------------------------------------------------------------

/// The fixture with one more kernel project, `kzone`, that enables network zones as well as networks.
fn zone_fixture() -> FakeState {
    let mut state = state();
    state.projects.push(json!({
        "name": "kzone", "description": "", "config": features(&[
            ("features.networks", "true"),
            ("features.networks.zones", "true"),
            ("features.profiles", "true"),
            ("features.storage.volumes", "true"),
            ("features.storage.buckets", "true"),
        ])
    }));
    state
}

#[test]
fn a_zone_write_is_refused_before_any_write_in_a_project_without_the_zones_key() {
    let dir = Scratch::new("zones");
    let fake = FakeIncus::start(&dir.0, zone_fixture()).expect("start the fake");
    let secrets = secrets_dir(&dir);
    let fam = Family {
        projects: vec!["svc".into(), "kzone".into()],
        ..family()
    };
    let provider = IncusProvider::new(
        fake.socket().to_path_buf(),
        fam,
        secrets,
        RetainedSet::empty(),
    )
    .expect("a valid family");
    // `svc` enables networks but not network zones, so a zone there would route to the default project.
    let in_svc = create(IncusKind::Zone, "svc", None, "z1", json!({}));
    assert!(
        matches!(
            provider.plan(&entry("toy"), &in_svc),
            Err(EffectRefusal::Provider(_))
        ),
        "a zone without the zones key is refused"
    );
    assert!(
        writes(&fake).is_empty(),
        "no zone was written: {:?}",
        writes(&fake)
    );
    // `kzone` enables the zones key, so the same zone plans and is created there.
    let in_kzone = create(IncusKind::Zone, "kzone", None, "z1", json!({}));
    let planned = provider
        .plan(&entry("toy"), &in_kzone)
        .expect("a zone in a project with the zones key plans");
    let mut provider = provider;
    provider
        .effect(&entry("toy"), &in_kzone, &planned)
        .expect("the zone is created");
    assert_eq!(
        writes(&fake),
        vec![(
            "POST".to_string(),
            "/1.0/network-zones?project=kzone".to_string()
        )]
    );
}

#[test]
fn a_project_create_refuses_a_restricted_or_features_key_that_loosens_the_pinned_project() {
    let (scratch, fake) = start("project-loosen");
    let provider = provider(&fake, &secrets_dir(&scratch));
    for (key, value) in [
        ("restricted", "false"),
        ("restricted.containers.privilege", "allow"),
        ("restricted.devices.disk", "allow"),
        ("restricted.containers.lowlevel", "allow"),
        ("features.images", "false"),
        ("features.networks", "false"),
        ("features.networks.zones", "false"),
    ] {
        let op = create(
            IncusKind::Project,
            "kfam",
            None,
            "kfam",
            json!({"config": {key: value}}),
        );
        assert!(
            matches!(
                provider.plan(&entry("toy"), &op),
                Err(EffectRefusal::Provider(_))
            ),
            "{key}={value} is refused"
        );
    }
    // The pinned values are accepted, and none of these requests reaches the fake.
    let pinned = create(
        IncusKind::Project,
        "kfam",
        None,
        "kfam",
        json!({"config": {"restricted": "true", "features.networks.zones": "true"}}),
    );
    provider
        .plan(&entry("toy"), &pinned)
        .expect("the pinned values plan");
    assert!(
        fake.requests().is_empty(),
        "no request was made: {:?}",
        fake.requests()
    );
}

#[test]
fn a_project_patch_refuses_every_restricted_or_features_key_before_any_request() {
    let (scratch, fake) = start("project-patch");
    let provider = provider(&fake, &secrets_dir(&scratch));
    let project = object(IncusKind::Project, "svc", None, "svc");
    for (key, value) in [
        ("restricted", Some("false")),
        ("restricted.containers.privilege", Some("allow")),
        ("features.images", Some("false")),
        ("features.networks", Some("true")),
        ("features.networks.zones", None),
        ("restricted", None),
    ] {
        let op = patch(project.clone(), &[(key, value)]);
        assert!(
            matches!(
                provider.plan(&entry("toy"), &op),
                Err(EffectRefusal::Provider(_))
            ),
            "{key} is refused on a project patch"
        );
    }
    assert!(
        fake.requests().is_empty(),
        "no request was made: {:?}",
        fake.requests()
    );
}

#[test]
fn a_project_create_carries_the_zones_key_pinned_to_true() {
    let (scratch, fake) = start("project-zones");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Project,
            "kfam",
            None,
            "kfam",
            json!({"config": {}}),
        ))
        .expect("the project is created");
    let config = read(&fake, "/1.0/projects/kfam")["config"].clone();
    assert_eq!(config["features.networks.zones"], json!("true"), "{config}");
}

// ---------------------------------------------------------------------------------------------------------------------------
// By-name patches: the answer and the inverse name the object as the op did
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_by_name_patch_of_an_instance_with_a_read_back_uuid_lands_and_its_inverse_names_the_op_object()
{
    let (scratch, fake) = start("by-name");
    let secrets = secrets_dir(&scratch);
    write_secret(&secrets, "n1", SECRET_VALUE);
    let mut provider = provider(&fake, &secrets);
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Instance,
            "svc",
            None,
            "bn1",
            json!({"config": {MARK: "toy"}}),
        ))
        .expect("the instance is created");
    // The instance now carries a uuid the read-back shows. The op names it by name only. The value is a secret reference, so
    // the reverse patch may replace it.
    let by_name = object(IncusKind::Instance, "svc", None, "bn1");
    let reference = format!("{SECRET_PREFIX}n1");
    let answered = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 2)
        .effect(patch(
            by_name.clone(),
            &[("user.note", Some(reference.as_str()))],
        ))
        .expect("the by-name patch applies");
    assert_eq!(
        answered, by_name,
        "the answer names the object as the op did"
    );
    assert!(journal.unresolved().is_empty(), "no intent stays open");
    let restore = journal
        .live(&entry("toy"))
        .into_iter()
        .find_map(|record| match record.inverse {
            Some(Inverse::IncusRestoreConfig { object, config }) if object.name == "bn1" => {
                Some((object, config))
            }
            _ => None,
        })
        .expect("the patch is journalled with its restore");
    assert_eq!(restore, (by_name, changes(&[("user.note", None)])));
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 3)
        .effect(patch(restore.0, &[("user.note", None)]))
        .expect("the reverse patch applies");
    let config = read(&fake, "/1.0/instances/bn1?project=svc")["config"].clone();
    assert!(config.get("user.note").is_none(), "{config}");
}

// ---------------------------------------------------------------------------------------------------------------------------
// A volume's size only grows, compared on the very read whose ETag the PATCH sends as If-Match
// ---------------------------------------------------------------------------------------------------------------------------

/// The data volume the grow tests make, as its PATCH and GET name it.
const GROW_VOLUME: &str = "/1.0/storage-pools/fast/volumes/custom/v1?project=svc";

/// Makes the volume `v1` for `toy` at 10GiB through the kernel, as a service's data volume is made, and names it by name.
fn ten_gib_volume(
    provider: &mut IncusProvider,
    journal: &mut Journal<MemJournal>,
    manifest: &Manifest,
) -> ObjectRef {
    Ctx::new(entry("toy"), manifest, provider, journal, 1)
        .effect(create(
            IncusKind::Volume,
            "svc",
            Some("fast"),
            "v1",
            json!({"config": {"size": "10GiB"}}),
        ))
        .expect("the volume is made");
    object(IncusKind::Volume, "svc", Some("fast"), "v1")
}

/// A writer for `toy` that goes around the provider, as an operator's `incus storage volume set` does.
fn by_hand(fake: &FakeIncus) -> arca_incus::UnixIncusWriter {
    arca_incus::UnixIncusWriter::new(
        fake.socket().to_path_buf(),
        entry("toy"),
        BTreeMap::new(),
        arca_incus::ProjectFamily::new(["svc"], []).expect("family"),
    )
}

/// Sets, or with `None` unsets, the volume's size by hand.
fn resize_by_hand(fake: &FakeIncus, volume: &ObjectRef, size: Option<&str>) {
    let writer = by_hand(fake);
    let owned = writer.read_owned(volume).expect("the volume is toy's");
    writer
        .patch(&owned, &changes(&[("size", size)]))
        .expect("the out-of-band resize lands");
}

/// The volume's size as Incus holds it now.
fn live_size(fake: &FakeIncus) -> Option<String> {
    read(fake, GROW_VOLUME)["config"]
        .get("size")
        .and_then(Value::as_str)
        .map(str::to_string)
}

/// The PATCHes of the volume since `from` writes, each with the config keys it carried and its status.
fn volume_patches(fake: &FakeIncus, from: usize) -> Vec<(Vec<String>, u16)> {
    fake.writes()[from..]
        .iter()
        .filter(|write| write.method == "PATCH" && write.path == GROW_VOLUME)
        .map(|write| (write.config_keys.clone(), write.status))
        .collect()
}

#[test]
fn a_volume_grown_out_of_band_before_the_provider_reads_it_is_never_sent_a_smaller_size() {
    // The service plugin observed the volume at 10GiB and emitted a grow to 50GiB. Before the provider read the volume, an
    // operator changed it by hand: grew it to 80GiB, unset its size (a pool default may be larger), or set it in plain bytes
    // Arca cannot read. The provider compares on its own read, the one whose ETag the PATCH would send, so 50GiB is never sent
    // over any of them: the effect is a clean no-op with zero PATCH, and the volume keeps what the operator set.
    for out_of_band in [Some("80GiB"), None, Some("53687091200")] {
        let (scratch, fake) = start("grow-race");
        let mut provider = provider(&fake, &secrets_dir(&scratch));
        let manifest = manifest();
        let mut journal = Journal::open(MemJournal::new()).expect("opens");
        let volume = ten_gib_volume(&mut provider, &mut journal, &manifest);
        assert_eq!(live_size(&fake).as_deref(), Some("10GiB"));
        // The op as reconcile emits it from the 10GiB it observed.
        let op = patch(volume.clone(), &[("size", Some("50GiB"))]);
        resize_by_hand(&fake, &volume, out_of_band);
        let from = fake.writes().len();

        let answered = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 2)
            .effect(op)
            .unwrap_or_else(|refusal| panic!("{out_of_band:?}: a clean no-op, not {refusal:?}"));

        assert_eq!(answered, volume, "{out_of_band:?}");
        assert_eq!(
            volume_patches(&fake, from),
            Vec::<(Vec<String>, u16)>::new(),
            "{out_of_band:?}: no PATCH may reach Incus"
        );
        assert!(
            fake.writes()[from..].is_empty(),
            "{out_of_band:?}: nothing is written"
        );
        assert_eq!(
            live_size(&fake).as_deref(),
            out_of_band,
            "the volume keeps the size the operator set"
        );
        assert!(journal.unresolved().is_empty(), "no intent stays open");
        // The journal's restore names the size the volume holds, so it never claims 10GiB was replaced.
        let restore = journal
            .live(&entry("toy"))
            .into_iter()
            .find_map(|record| match record.inverse {
                Some(Inverse::IncusRestoreConfig { config, .. }) => Some(config),
                _ => None,
            })
            .expect("the no-op is journalled with its restore");
        assert_eq!(
            restore,
            changes(&[("size", out_of_band)]),
            "{out_of_band:?}"
        );
    }
}

#[test]
fn a_volume_patch_sends_its_other_keys_but_never_a_size_that_does_not_grow_the_volume() {
    // The same race with a second key: the size is left out of the write and the other key is sent alone.
    let (scratch, fake) = start("grow-race-keys");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    let volume = ten_gib_volume(&mut provider, &mut journal, &manifest);
    let op = patch(
        volume.clone(),
        &[("size", Some("50GiB")), ("user.note", Some("x"))],
    );
    resize_by_hand(&fake, &volume, Some("80GiB"));
    let from = fake.writes().len();
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 2)
        .effect(op)
        .expect("the other key lands");
    assert_eq!(
        volume_patches(&fake, from),
        vec![(vec!["user.note".to_string()], 200)]
    );
    let config = read(&fake, GROW_VOLUME)["config"].clone();
    assert_eq!(config["size"], "80GiB", "{config}");
    assert_eq!(config["user.note"], "x", "{config}");
}

#[test]
fn a_volume_grow_is_sent_under_the_etag_of_the_read_its_size_was_compared_with() {
    // A real grow (10GiB to 50GiB) is one PATCH, and its If-Match is the ETag of the read that showed 10GiB.
    let (scratch, fake) = start("grow-etag");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    let volume = ten_gib_volume(&mut provider, &mut journal, &manifest);
    let compared = by_hand(&fake)
        .read_owned(&volume)
        .expect("the volume is toy's");
    assert_eq!(
        compared.config().get("size").map(String::as_str),
        Some("10GiB")
    );
    let from = fake.writes().len();
    let calls_from = fake.service_requests().len();
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 2)
        .effect(patch(volume.clone(), &[("size", Some("50GiB"))]))
        .expect("the grow lands");
    assert_eq!(
        volume_patches(&fake, from),
        vec![(vec!["size".to_string()], 200)]
    );
    let if_match: Vec<String> = fake.service_requests()[calls_from..]
        .iter()
        .filter(|call| call.method == "PATCH" && call.path == GROW_VOLUME)
        .filter_map(|call| {
            call.headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("if-match"))
                .map(|(_, value)| value.clone())
        })
        .collect();
    assert_eq!(if_match, vec![compared.etag().to_string()]);
    assert_eq!(live_size(&fake).as_deref(), Some("50GiB"));

    // A resize that lands after the provider's read but before its PATCH changes the ETag: Incus answers 412, the write
    // changes nothing, and the 80GiB an operator set stays.
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    fake.race_patch_config("/1.0/storage-pools/fast/volumes/custom/v1", "size", "80GiB");
    let from = fake.writes().len();
    let raced = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 3)
        .effect(patch(volume, &[("size", Some("60GiB"))]));
    assert!(raced.is_err(), "{raced:?}");
    assert_eq!(
        volume_patches(&fake, from),
        vec![(vec!["size".to_string()], 412)]
    );
    assert_eq!(live_size(&fake).as_deref(), Some("80GiB"));
}

#[test]
fn a_volume_patch_that_clears_or_names_an_invalid_size_is_refused_before_any_read() {
    let (scratch, fake) = start("grow-invalid");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    let volume = ten_gib_volume(&mut provider, &mut journal, &manifest);
    for size in [
        None,
        Some("0GiB"),
        Some("53687091200"),
        Some("lots"),
        Some(""),
        // Above what Incus holds in signed 64-bit bytes, so Incus would refuse it.
        Some("8EiB"),
    ] {
        let requests = fake.requests().len();
        let op = patch(volume.clone(), &[("size", size)]);
        assert!(
            matches!(
                provider.plan(&entry("toy"), &op),
                Err(EffectRefusal::Provider(_))
            ),
            "{size:?}"
        );
        assert!(
            fake.requests()[requests..]
                .iter()
                .all(|request| request.path != GROW_VOLUME),
            "{size:?}: the volume is not even read"
        );
        assert_eq!(live_size(&fake).as_deref(), Some("10GiB"), "{size:?}");
    }
    assert!(journal.unresolved().is_empty());
}

// ---------------------------------------------------------------------------------------------------------------------------
// Failed creates: only a status error that a GET settles as absent is recorded as failed
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_create_whose_wait_fails_without_an_answer_stays_unresolved_when_the_name_is_free() {
    // The request was accepted and named an operation. The wait then gives no answer the writer can read. The name is still
    // free, but a transport or decode failure says nothing about whether the create landed.
    let waits: [(&str, Vec<u8>); 2] = [
        ("a garbled wait", b"not an http answer\r\n\r\n".to_vec()),
        ("a wait the server drops", Vec::new()),
    ];
    for (why, wait_reply) in waits {
        let script = Script::start("create-wait", move |method, target| {
            if method == "POST" {
                return http(
                    202,
                    None,
                    &json!({"type": "async", "status": "Operation created", "status_code": 100, "operation": "/1.0/operations/00000000-0000-4000-8000-0000000000ac", "error_code": 0, "error": "", "metadata": null}),
                );
            }
            if target.contains("/wait") {
                return wait_reply.clone();
            }
            not_found()
        });
        let secrets = Scratch::new("secrets-wait");
        let mut provider = script.provider(&secrets.0);
        let op = create(
            IncusKind::Instance,
            "svc",
            None,
            "c4",
            json!({"config": {MARK: "toy"}}),
        );
        let planned = provider.plan(&entry("toy"), &op).expect("plan");
        assert_eq!(
            provider.effect(&entry("toy"), &op, &planned),
            Err(EffectRefusal::Unresolved),
            "{why}"
        );
    }
}

#[test]
fn a_create_whose_answer_is_garbled_stays_unresolved_when_the_name_is_free() {
    let script = Script::start("create-garbled", move |method, _| {
        if method == "POST" {
            return b"not an http answer\r\n\r\n".to_vec();
        }
        not_found()
    });
    let secrets = Scratch::new("secrets-garbled");
    let mut provider = script.provider(&secrets.0);
    let op = create(
        IncusKind::Instance,
        "svc",
        None,
        "c5",
        json!({"config": {MARK: "toy"}}),
    );
    let planned = provider.plan(&entry("toy"), &op).expect("plan");
    assert_eq!(
        provider.effect(&entry("toy"), &op, &planned),
        Err(EffectRefusal::Unresolved)
    );
}

#[test]
fn a_create_whose_wait_answers_an_error_stays_unresolved_when_the_name_is_free() {
    // The wait request itself is answered 500, so the operation's status is unknown. The name is free, but that says nothing
    // about a create that may still be running.
    let script = Script::start("create-wait-500", move |method, target| {
        if method == "POST" {
            return http(
                202,
                None,
                &json!({"type": "async", "status": "Operation created", "status_code": 100, "operation": "/1.0/operations/00000000-0000-4000-8000-0000000000ad", "error_code": 0, "error": "", "metadata": null}),
            );
        }
        if target.contains("/wait") {
            return http(500, None, &error_env(500));
        }
        not_found()
    });
    let secrets = Scratch::new("secrets-wait-500");
    let mut provider = script.provider(&secrets.0);
    let op = create(
        IncusKind::Instance,
        "svc",
        None,
        "c6",
        json!({"config": {MARK: "toy"}}),
    );
    let planned = provider.plan(&entry("toy"), &op).expect("plan");
    assert_eq!(
        provider.effect(&entry("toy"), &op, &planned),
        Err(EffectRefusal::Unresolved)
    );
    assert_eq!(script.count("POST"), 1);
}

/// Answers one connection of a patch test. A GET of the object is answered with the object as it stands. A PATCH's head is read
/// and then the connection is dropped with its body unread, so the client's read of the answer fails with a reset.
fn serve_patch_then_drop(mut stream: UnixStream, seen: &Mutex<Vec<(String, String)>>) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return,
        }
    }
    let text = String::from_utf8_lossy(&head).into_owned();
    let mut parts = text.lines().next().unwrap_or("").split(' ');
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    seen.lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push((method.clone(), target.clone()));
    if method == "PATCH" {
        return;
    }
    let reply = if method == "GET" && target == OPERATIONS_PATH {
        http(200, None, &sync_env(json!({})))
    } else if method == "GET" && target == "/1.0/instances/io1?project=svc" {
        object_reply(&instance_meta(json!({MARK: "toy"})), "\"e1\"")
    } else {
        not_found()
    };
    let _ = stream.write_all(&reply);
}

#[test]
fn a_patch_whose_answer_is_an_io_error_preserves_its_pre_image_as_may_have_landed() {
    // A synchronous PATCH can still land after this read, even when the operations list is empty.
    let dir = Scratch::new("patch-io");
    let socket = dir.0.join("patch-io.sock");
    let listener = UnixListener::bind(&socket).expect("bind");
    listener.set_nonblocking(true).expect("non-blocking");
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let server = {
        let seen = Arc::clone(&seen);
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => serve_patch_then_drop(stream, &seen),
                    Err(_) => thread::sleep(Duration::from_millis(2)),
                }
            }
        })
    };
    let secrets = Scratch::new("secrets-patch-io");
    let mut provider =
        IncusProvider::new(socket, family(), secrets.0.clone(), RetainedSet::empty())
            .expect("a valid family");
    let op = patch(
        object(IncusKind::Instance, "svc", None, "io1"),
        &[("user.note", Some("x"))],
    );
    let planned = provider.plan(&entry("toy"), &op).expect("plan");
    let result = provider.effect(&entry("toy"), &op, &planned);
    stop.store(true, Ordering::SeqCst);
    server.join().expect("the server thread");
    assert_eq!(
        result,
        Err(EffectRefusal::Landed(Box::new(
            arca_kernel::plugin::Landed {
                object: object(IncusKind::Instance, "svc", None, "io1"),
                inverse: Inverse::IncusRestoreConfig {
                    object: object(IncusKind::Instance, "svc", None, "io1"),
                    config: BTreeMap::from([("user.note".into(), None)]),
                },
                why: "the patch may have landed; its original pre-image is kept".into(),
            }
        )))
    );
    let seen = seen.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert!(
        seen.iter()
            .any(|(method, target)| method == "GET" && target == OPERATIONS_PATH)
    );
    assert_eq!(
        seen.last(),
        Some(&("GET".into(), "/1.0/instances/io1?project=svc".into()))
    );
}

// ---------------------------------------------------------------------------------------------------------------------------
// Bridges: only the keys the plan's bridges set, and no reserved route, external interface or raw key
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_bridge_key_outside_the_allowlist_or_a_route_external_interface_or_raw_key_is_refused_at_plan()
{
    let (scratch, fake) = start("bridge-keys");
    let provider = provider(&fake, &secrets_dir(&scratch));
    let bridge_with = |key: &str, value: &str| {
        let mut config = json!({"ipv4.address": "192.0.2.1/24", "ipv6.address": "none"});
        config[key] = json!(value);
        create(
            IncusKind::Network,
            "default",
            None,
            "br-x",
            json!({"type": "bridge", "config": config}),
        )
    };
    for (key, value) in [
        ("ipv4.routes", "198.51.100.0/24"),
        ("ipv4.routes", "203.0.113.0/24"),
        ("ipv6.routes", "2001:db8::/32"),
        ("bridge.external_interfaces", "eth9"),
        ("raw.dnsmasq", "dhcp-option=6,192.0.2.53"),
        ("raw.anything", "x"),
        ("dns.mode", "none"),
        ("dns.domain", "arca.test"),
        ("ipv6.nat", "true"),
        ("ipv4.dhcp", "true"),
    ] {
        assert!(
            matches!(
                provider.plan(&entry("toy"), &bridge_with(key, value)),
                Err(EffectRefusal::Provider(_))
            ),
            "{key}={value} is refused"
        );
    }
    provider
        .plan(&entry("toy"), &bridge_with("ipv4.nat", "true"))
        .expect("ipv4.nat is on the allowlist");
    assert!(writes(&fake).is_empty(), "no bridge was created");
}

#[test]
fn a_bridge_patch_into_a_reserved_range_is_refused_at_plan_and_sends_no_patch() {
    let (scratch, fake) = start("bridge-patch");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let bridge = create(
        IncusKind::Network,
        "default",
        None,
        "br-p",
        json!({"type": "bridge", "config": {"ipv4.address": "192.0.2.1/24", "ipv6.address": "none"}}),
    );
    let planned = provider
        .plan(&entry("toy"), &bridge)
        .expect("the bridge plans");
    provider
        .effect(&entry("toy"), &bridge, &planned)
        .expect("the bridge is created");
    let move_into_reserved = patch(
        object(IncusKind::Network, "default", None, "br-p"),
        &[("ipv4.address", Some("198.51.100.1/24"))],
    );
    match provider.plan(&entry("toy"), &move_into_reserved) {
        Err(EffectRefusal::Provider(reason)) => {
            assert!(
                reason.contains("reserved"),
                "the refusal names the range: {reason}"
            )
        }
        other => panic!("a patch into a reserved range is refused: {other:?}"),
    }
    assert_eq!(
        writes(&fake),
        vec![(
            "POST".to_string(),
            "/1.0/networks?project=default".to_string()
        )],
        "only the create was sent"
    );
}

// ---------------------------------------------------------------------------------------------------------------------------
// Plain patches and secret rotation: a plain value is journalled as it is, a secret's content never is, and an inverse is a patch
// ---------------------------------------------------------------------------------------------------------------------------

/// The restore a journal holds for the object's patch: the first restore record in the entry's live records.
fn journalled_restore<S: JournalStore>(
    journal: &Journal<S>,
    entry_name: &str,
) -> BTreeMap<String, Option<String>> {
    journal
        .live(&entry(entry_name))
        .into_iter()
        .find_map(|r| match r.inverse {
            Some(Inverse::IncusRestoreConfig { config, .. }) => Some(config),
            _ => None,
        })
        .expect("the patch is journalled with its restore")
}

#[test]
fn a_plain_patch_journals_a_removal_inverse_that_runs_as_a_patch() {
    let (scratch, fake) = start("plain-add");
    let secrets = secrets_dir(&scratch);
    let mut provider = provider(&fake, &secrets);
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    let made = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Instance,
            "svc",
            None,
            "pa1",
            json!({"config": {MARK: "toy"}}),
        ))
        .expect("the create applies");
    let target = ObjectRef {
        uuid: made.uuid.clone(),
        ..made
    };
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 2)
        .effect(patch(target.clone(), &[("user.note", Some("plain"))]))
        .expect("the plain patch lands");
    let restore = journalled_restore(&journal, "toy");
    assert_eq!(restore, changes(&[("user.note", None)]));
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 3)
        .effect(EffectOp::IncusPatchConfig {
            object: target.clone(),
            config: restore,
        })
        .expect("the inverse runs as a patch");
    let path = format!("/1.0/instances/{}?project=svc", target.name);
    assert!(read(&fake, &path)["config"]["user.note"].is_null());
}

#[test]
fn a_landed_plain_patch_can_be_planned_again() {
    let (scratch, fake) = start("plain-replan");
    let secrets = secrets_dir(&scratch);
    let mut provider = provider(&fake, &secrets);
    let op = patch(
        object(IncusKind::Instance, "svc", None, "k1"),
        &[("user.note", Some("plain"))],
    );
    let planned = provider.plan(&entry("toy"), &op).expect("the first plan");
    provider
        .effect(&entry("toy"), &op, &planned)
        .expect("the patch lands");
    let replanned = provider
        .plan(&entry("toy"), &op)
        .expect("a patch that already landed plans again");
    assert_eq!(
        replanned.pre_image,
        Some(changes(&[("user.note", Some("plain"))]))
    );
    provider
        .effect(&entry("toy"), &op, &replanned)
        .expect("and applies again");
}

#[test]
fn a_plain_value_that_a_patch_replaces_is_journalled_as_it_is_and_its_inverse_restores_it() {
    const OLD: &str = "PLAIN-OLD-VALUE-7713";
    let (scratch, fake) = start("plain-old");
    let secrets = secrets_dir(&scratch);
    let mut provider = provider(&fake, &secrets);
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    let made = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Instance,
            "svc",
            None,
            "pl1",
            json!({"config": {MARK: "toy", "user.note": OLD}}),
        ))
        .expect("the create applies");
    let target = ObjectRef {
        uuid: made.uuid.clone(),
        ..made
    };
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 2)
        .effect(patch(target.clone(), &[("user.note", Some("new"))]))
        .expect("the replacement lands");
    let restore = journalled_restore(&journal, "toy");
    assert_eq!(restore, changes(&[("user.note", Some(OLD))]));
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 3)
        .effect(EffectOp::IncusPatchConfig {
            object: target.clone(),
            config: restore,
        })
        .expect("the inverse restores the old value");
    let path = format!("/1.0/instances/{}?project=svc", target.name);
    assert_eq!(read(&fake, &path)["config"]["user.note"], json!(OLD));
}

#[test]
fn a_patch_that_rotates_a_secret_journals_no_value_and_its_inverse_removes_the_key() {
    const ROTATED: &str = "SECRET-VALUE-ROTATED-4409";
    let (scratch, fake) = start("rotation");
    let secrets = secrets_dir(&scratch);
    write_secret(&secrets, "t1", SECRET_VALUE);
    let reference = format!("{SECRET_PREFIX}t1");
    let mut provider = provider(&fake, &secrets);
    let manifest = manifest();
    let journal_path = scratch.0.join("journal.jsonl");
    let mut journal =
        Journal::open(FileJournal::open(&journal_path).expect("open")).expect("folds");
    let made = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Instance,
            "svc",
            None,
            "rot1",
            json!({"config": {MARK: "toy", "user.key": reference}}),
        ))
        .expect("the create applies");
    // The file is rotated, and the entry sets the key to the reference again. The object holds the old content, which no
    // secret file holds now.
    write_secret(&secrets, "t1", ROTATED);
    let target = ObjectRef {
        uuid: made.uuid.clone(),
        ..made
    };
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 2)
        .effect(patch(
            target.clone(),
            &[("user.key", Some(reference.as_str()))],
        ))
        .expect("the rotation applies");
    let on_disk = fs::read_to_string(&journal_path).expect("the journal file");
    assert!(
        !on_disk.contains(SECRET_VALUE) && !on_disk.contains(ROTATED),
        "the journal holds no secret value"
    );
    let restore = journalled_restore(&journal, "toy");
    assert_eq!(
        restore,
        changes(&[("user.key", None)]),
        "a redacted key restores as absent"
    );
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 3)
        .effect(EffectOp::IncusPatchConfig {
            object: target.clone(),
            config: restore,
        })
        .expect("the inverse runs as a patch");
    let path = format!("/1.0/instances/{}?project=svc", target.name);
    assert!(read(&fake, &path)["config"]["user.key"].is_null());
}

#[test]
fn a_patch_that_sets_a_key_holding_a_current_secret_to_a_plain_value_journals_the_reference() {
    const PLAIN: &str = "plain-after-7702";
    let (scratch, fake) = start("secret-to-plain");
    let secrets = secrets_dir(&scratch);
    write_secret(&secrets, "t1", SECRET_VALUE);
    let reference = format!("{SECRET_PREFIX}t1");
    let mut provider = provider(&fake, &secrets);
    let manifest = manifest();
    let journal_path = scratch.0.join("journal.jsonl");
    let mut journal =
        Journal::open(FileJournal::open(&journal_path).expect("open")).expect("folds");
    let made = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Instance,
            "svc",
            None,
            "sp1",
            json!({"config": {MARK: "toy", "user.key": reference}}),
        ))
        .expect("the create applies");
    let target = ObjectRef {
        uuid: made.uuid.clone(),
        ..made
    };
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 2)
        .effect(patch(target, &[("user.key", Some(PLAIN))]))
        .expect("the plain value lands");
    let on_disk = fs::read_to_string(&journal_path).expect("the journal file");
    assert!(
        !on_disk.contains(SECRET_VALUE),
        "the journal holds no secret value"
    );
    assert_eq!(
        journalled_restore(&journal, "toy"),
        changes(&[("user.key", Some(reference.as_str()))]),
        "the old content is journalled as its reference"
    );
}

#[test]
fn a_plain_patch_over_a_reference_shaped_value_that_no_secret_matches_is_refused_and_nothing_is_written()
 {
    // A value that starts with the reference prefix and matches no secret would restore as a reference, so it is refused.
    let mut state = state();
    for instance in &mut state.instances {
        if instance["name"] == "k1" {
            instance["config"]["user.raw"] = json!(format!("{SECRET_PREFIX}absent"));
        }
    }
    let scratch = Scratch::new("reference-shaped");
    let fake = FakeIncus::start(&scratch.0, state).expect("start the fake");
    let secrets = secrets_dir(&scratch);
    let provider = provider(&fake, &secrets);
    let op = patch(
        object(IncusKind::Instance, "svc", None, "k1"),
        &[("user.raw", Some("plain"))],
    );
    assert!(
        matches!(
            provider.plan(&entry("toy"), &op),
            Err(EffectRefusal::Provider(_))
        ),
        "a reference-shaped value is not journalled as it is"
    );
    assert!(writes(&fake).is_empty(), "nothing was written");
}

// ---------------------------------------------------------------------------------------------------------------------------
// Retirement needs the uuid; an effect checks the class and the pre-image it is given
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn retire_refuses_an_instance_named_without_its_uuid_before_any_request() {
    let (scratch, fake) = start("retire-no-uuid");
    let provider = provider(&fake, &secrets_dir(&scratch));
    let plan = Digest::of(b"approved");
    let target = object(IncusKind::Instance, "svc", None, "k1");
    assert!(
        matches!(
            provider.retire(&entry("toy"), &target, &plan),
            Err(EffectRefusal::Provider(_))
        ),
        "an instance without a uuid"
    );
    assert!(
        fake.requests().is_empty(),
        "no request was made: {:?}",
        fake.requests()
    );
}

#[test]
fn a_volume_without_a_uuid_is_made_and_retired_by_its_pool_and_name() {
    // Incus 7.3 gives a custom volume no uuid. Its create answers with none, its inverse deletes it by name, and its retirement
    // tombstones and deletes it by name.
    let (scratch, fake) = start("volume-by-name");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let op = create(IncusKind::Volume, "svc", Some("fast"), "v1", json!({}));
    let planned = provider.plan(&entry("toy"), &op).expect("the plan");
    let (made, inverse) = provider
        .effect(&entry("toy"), &op, &planned)
        .expect("the volume is made");
    let by_name = object(IncusKind::Volume, "svc", Some("fast"), "v1");
    assert_eq!(made, by_name, "a volume carries no uuid");
    assert_eq!(
        inverse,
        Inverse::IncusDelete {
            object: by_name.clone()
        }
    );
    let volume = read(
        &fake,
        "/1.0/storage-pools/fast/volumes/custom/v1?project=svc",
    );
    assert!(volume["config"].get("volatile.uuid").is_none(), "{volume}");

    let plan = Digest::of(b"approved");
    assert_eq!(
        provider.retire(&entry("toy"), &by_name, &plan),
        Ok(Retirement::Deleted(by_name.clone()))
    );
    assert_eq!(
        writes(&fake),
        vec![
            (
                "POST".to_string(),
                "/1.0/storage-pools/fast/volumes/custom?project=svc".to_string()
            ),
            (
                "PATCH".to_string(),
                "/1.0/storage-pools/fast/volumes/custom/v1?project=svc".to_string()
            ),
            (
                "DELETE".to_string(),
                "/1.0/storage-pools/fast/volumes/custom/v1?project=svc".to_string()
            ),
        ]
    );
}

#[test]
fn an_effect_rechecks_the_class_and_the_pre_image_of_a_plan_made_by_hand() {
    let (scratch, fake) = start("forged-plan");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let op = patch(
        object(IncusKind::Instance, "svc", None, "k1"),
        &[("user.note", Some("x"))],
    );
    let planned = provider.plan(&entry("toy"), &op).expect("the plan is real");
    assert_eq!(planned.class, EffectClass::B);
    let wrong_class = Planned {
        class: EffectClass::A,
        ..planned.clone()
    };
    assert!(
        matches!(
            provider.effect(&entry("toy"), &op, &wrong_class),
            Err(EffectRefusal::Provider(_))
        ),
        "a class the kind does not give is refused"
    );
    let wrong_pre_image = Planned {
        pre_image: Some(changes(&[("user.note", Some("forged"))])),
        ..planned
    };
    assert!(
        matches!(
            provider.effect(&entry("toy"), &op, &wrong_pre_image),
            Err(EffectRefusal::Provider(_))
        ),
        "a pre-image the object does not hold is refused"
    );
    assert!(
        writes(&fake).is_empty(),
        "no patch was sent: {:?}",
        writes(&fake)
    );
}

// ---------------------------------------------------------------------------------------------------------------------------
// The secrets directory itself: not a symlink, and private
// ---------------------------------------------------------------------------------------------------------------------------

#[test]
fn a_secrets_directory_that_is_a_symlink_or_is_readable_by_others_is_refused_at_plan() {
    let scratch = Scratch::new("secrets-dir");
    let (_fake_dir, fake) = start("secrets-dir-fake");
    let real = scratch.0.join("real");
    fs::create_dir_all(&real).expect("the private directory");
    fs::set_permissions(&real, fs::Permissions::from_mode(0o700)).expect("mode 0700");
    write_secret(&real, "t1", SECRET_VALUE);
    let linked = scratch.0.join("linked");
    symlink(&real, &linked).expect("the symlink");
    let loose = scratch.0.join("loose");
    fs::create_dir_all(&loose).expect("the loose directory");
    fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).expect("mode 0755");
    write_secret(&loose, "t1", SECRET_VALUE);
    let op = create(
        IncusKind::Instance,
        "svc",
        None,
        "s5",
        json!({"config": {"user.key": format!("{SECRET_PREFIX}t1")}}),
    );
    // The private directory resolves the reference, so the refusals below are about the directories and nothing else.
    provider(&fake, &real)
        .plan(&entry("toy"), &op)
        .expect("the private directory resolves the reference");
    for (why, dir) in [("a symlink", &linked), ("readable by others", &loose)] {
        assert!(
            matches!(
                provider(&fake, dir).plan(&entry("toy"), &op),
                Err(EffectRefusal::Provider(_))
            ),
            "{why} is refused"
        );
    }
    assert!(writes(&fake).is_empty(), "nothing was written");
}

#[test]
fn a_write_is_refused_once_the_retained_set_is_updated_through_a_handle_the_boxed_provider_shares()
{
    // A reconciler boxes the provider and keeps a clone of the set. A plan declined after the boxing must reach the provider.
    let (scratch, fake) = start("retained-handle");
    let retained = RetainedSet::empty();
    let provider = IncusProvider::new(
        fake.socket().to_path_buf(),
        family(),
        secrets_dir(&scratch),
        retained.clone(),
    )
    .expect("a valid family");
    let boxed: Box<dyn Provider> = Box::new(provider);
    let k1 = object(IncusKind::Instance, "svc", None, "k1");
    let op = patch(k1, &[("user.note", Some("x"))]);
    boxed
        .plan(&entry("toy"), &op)
        .expect("before the update, the entry's object is writable");
    retained
        .retain(
            entry("toy"),
            PluginId("toy-plugin".to_string()),
            Digest::of(b"declined"),
        )
        .expect("the set is writable");
    let refused = boxed.plan(&entry("toy"), &op);
    assert!(
        matches!(
            refused,
            Err(EffectRefusal::NotOwned(OwnerClass::Retained { .. }))
        ),
        "{refused:?}"
    );
    assert!(writes(&fake).is_empty(), "nothing was written");
}

#[test]
fn a_read_back_in_a_project_without_the_feature_is_refused_and_sends_only_gets() {
    // `kbare` has no storage volumes feature, so a read there would route to the default project, as a write does.
    let (scratch, fake) = start("read-back-features");
    let provider = provider(&fake, &secrets_dir(&scratch));
    let volume = object(IncusKind::Volume, "kbare", Some("default"), "v9");
    let answer = Provider::read_back(&provider, &entry("toy"), &volume, None);
    assert!(
        matches!(&answer, Err(EffectRefusal::Provider(reason)) if reason.contains("features.storage.volumes")),
        "{answer:?}"
    );
    assert!(writes(&fake).is_empty());
    assert!(only_gets(&fake));
}

// ---------------------------------------------------------------------------------------------------------------------------
// Bridges in default: a network is addressed there, and only a bridge the entry marked is written
// ---------------------------------------------------------------------------------------------------------------------------

/// The manifest of a plugin whose networks and forwards are addressed in `default`, as the probe's is.
fn manifest_with_default() -> Manifest {
    let mut manifest = manifest();
    manifest.projects.push("default".into());
    manifest
}

/// A bridge body with an IPv4 range and no IPv6, as a kernel bridge sets it.
fn bridge_body(cidr: &str) -> Value {
    json!({"type": "bridge", "config": {"ipv4.address": cidr, "ipv6.address": "none"}})
}

fn method_path(method: &str, path: &str) -> (String, String) {
    (method.to_string(), path.to_string())
}

#[test]
fn a_marked_bridge_in_default_is_created_patched_and_removed() {
    let (scratch, fake) = start("bridge-life");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let manifest = manifest_with_default();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    let bridge = object(IncusKind::Network, "default", None, "br-life");
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Network,
            "default",
            None,
            "br-life",
            bridge_body("192.0.2.9/24"),
        ))
        .expect("the bridge is created in default");
    let stored = read(&fake, "/1.0/networks/br-life?project=default");
    assert_eq!(
        stored["config"][MARK],
        json!("toy"),
        "the create stamps the entry's mark: {stored}"
    );

    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 2)
        .effect(patch(bridge.clone(), &[("ipv4.nat", Some("true"))]))
        .expect("the marked bridge is patched");
    assert_eq!(
        read(&fake, "/1.0/networks/br-life?project=default")["config"]["ipv4.nat"],
        json!("true")
    );

    let plan = Digest::of(b"the approved plan");
    assert_eq!(
        provider.retire(&entry("toy"), &bridge, &plan),
        Ok(Retirement::Deleted(bridge.clone()))
    );
    let gone =
        UnixIncus::new(fake.socket().to_path_buf()).get("/1.0/networks/br-life?project=default");
    assert!(
        matches!(gone, Err(arca_incus::IncusError::Status { code: 404, .. })),
        "{gone:?}"
    );
    assert_eq!(
        writes(&fake),
        vec![
            method_path("POST", "/1.0/networks?project=default"),
            method_path("PATCH", "/1.0/networks/br-life?project=default"),
            method_path("PATCH", "/1.0/networks/br-life?project=default"),
            method_path("DELETE", "/1.0/networks/br-life?project=default"),
        ],
        "a set, a tombstone and a delete, in that order"
    );
}

#[test]
fn an_unmarked_bridge_in_default_is_refused_for_patch_and_delete_and_no_write_is_sent() {
    let (scratch, fake) = start("bridge-foreign");
    let provider = provider(&fake, &secrets_dir(&scratch));
    let plan = Digest::of(b"the approved plan");
    for (name, class) in [
        ("plainbr", OwnerClass::Foreign),
        ("droidbr", OwnerClass::Droidd),
    ] {
        let target = object(IncusKind::Network, "default", None, name);
        let op = patch(target.clone(), &[("ipv4.nat", Some("true"))]);
        assert_eq!(
            provider.plan(&entry("toy"), &op),
            Err(EffectRefusal::NotOwned(class.clone())),
            "a patch of {name}"
        );
        assert_eq!(
            provider.retire(&entry("toy"), &target, &plan),
            Err(EffectRefusal::NotOwned(class)),
            "a delete of {name}"
        );
    }
    assert!(
        writes(&fake).is_empty(),
        "no write reached an unmarked bridge: {:?}",
        writes(&fake)
    );
    assert!(
        only_gets(&fake),
        "only reads were sent: {:?}",
        fake.requests()
    );
}

#[test]
fn a_non_network_create_in_default_is_still_refused_before_any_request() {
    let (scratch, fake) = start("default-kinds");
    let provider = provider(&fake, &secrets_dir(&scratch));
    for (kind, parent, name) in [
        (IncusKind::Project, None, "default"),
        (IncusKind::Instance, None, "i9"),
        (IncusKind::Profile, None, "p9"),
        (IncusKind::Zone, None, "z9"),
        (IncusKind::Volume, Some("default"), "v9"),
        (IncusKind::Bucket, Some("default"), "b9"),
    ] {
        let op = create(kind, "default", parent, name, json!({}));
        assert_eq!(
            provider.plan(&entry("toy"), &op),
            Err(EffectRefusal::ProjectNotAllowed),
            "a {kind:?} in default"
        );
    }
    let network_in_kernel = create(
        IncusKind::Network,
        "svc",
        None,
        "br-s",
        bridge_body("192.0.2.9/24"),
    );
    assert_eq!(
        provider.plan(&entry("toy"), &network_in_kernel),
        Err(EffectRefusal::ProjectNotAllowed),
        "a network is addressed in default and nowhere else"
    );
    let forward_in_kernel = create(
        IncusKind::Forward,
        "svc",
        Some("kbr"),
        "192.0.2.10",
        json!({"config": {}}),
    );
    assert_eq!(
        provider.plan(&entry("toy"), &forward_in_kernel),
        Err(EffectRefusal::ProjectNotAllowed),
        "a forward is addressed in default and nowhere else"
    );
    assert!(fake.requests().is_empty(), "{:?}", fake.requests());
}

#[test]
fn a_project_create_may_grant_only_bridges_the_entry_holds_in_default() {
    let (scratch, fake) = start("access-list");
    let provider = provider(&fake, &secrets_dir(&scratch));
    let granting = |list: &str| {
        create(
            IncusKind::Project,
            "kfam",
            None,
            "kfam",
            json!({"config": {"restricted.networks.access": list}}),
        )
    };
    provider
        .plan(&entry("toy"), &granting("kbr"))
        .expect("the entry's own bridge is granted");
    assert_eq!(
        provider.plan(&entry("toy"), &granting("plainbr")),
        Err(EffectRefusal::NotOwned(OwnerClass::Foreign)),
        "an unmarked bridge is not granted"
    );
    assert_eq!(
        provider.plan(&entry("toy"), &granting("kbr,droidbr")),
        Err(EffectRefusal::NotOwned(OwnerClass::Droidd)),
        "one unmarked name refuses the whole list"
    );
    for list in ["", "kbr,", "bad name", "missing"] {
        assert!(
            matches!(
                provider.plan(&entry("toy"), &granting(list)),
                Err(EffectRefusal::Provider(_))
            ),
            "{list:?} is refused"
        );
    }
    assert!(
        only_gets(&fake),
        "only reads were sent: {:?}",
        fake.requests()
    );

    let mut provider = provider;
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(granting("kbr"))
        .expect("the project is created with the grant");
    let config = read(&fake, "/1.0/projects/kfam")["config"].clone();
    assert_eq!(
        config["restricted.networks.access"],
        json!("kbr"),
        "{config}"
    );
    assert_eq!(config["restricted"], json!("true"), "{config}");
    assert!(
        config.get("features.networks").is_none(),
        "the kernel project does not set features.networks: {config}"
    );
}

#[test]
fn a_forward_is_made_only_on_a_network_the_entry_holds_in_default() {
    let (scratch, fake) = start("forward-parent");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let on_foreign = create(
        IncusKind::Forward,
        "default",
        Some("plainbr"),
        "192.0.2.10",
        json!({"config": {}}),
    );
    assert_eq!(
        provider.plan(&entry("toy"), &on_foreign),
        Err(EffectRefusal::NotOwned(OwnerClass::Foreign)),
        "a forward on an unmarked bridge"
    );
    assert!(writes(&fake).is_empty());

    let on_own = create(
        IncusKind::Forward,
        "default",
        Some("kbr"),
        "192.0.2.10",
        json!({"config": {}}),
    );
    let planned = provider
        .plan(&entry("toy"), &on_own)
        .expect("a forward on the entry's own bridge plans");
    provider
        .effect(&entry("toy"), &on_own, &planned)
        .expect("the forward is made under the entry's bridge");
    assert_eq!(
        writes(&fake),
        vec![method_path(
            "POST",
            "/1.0/networks/kbr/forwards?project=default"
        )]
    );
}

#[test]
fn an_acl_is_made_marked_in_default_and_refused_in_a_kernel_project_before_any_request() {
    // Incus 7.3 keeps the ACLs of a project that does not enable networks in the default project, so an ACL is addressed there and
    // nowhere else, as a bridge is.
    let (scratch, fake) = start("acl-home");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let in_kernel = create(IncusKind::Acl, "svc", None, "a1", json!({"config": {}}));
    assert_eq!(
        provider.plan(&entry("toy"), &in_kernel),
        Err(EffectRefusal::ProjectNotAllowed)
    );
    assert!(fake.requests().is_empty(), "{:?}", fake.requests());

    let mut manifest = manifest();
    manifest.projects.push("default".into());
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    let made = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
        .effect(create(
            IncusKind::Acl,
            "default",
            None,
            "a1",
            json!({"config": {}}),
        ))
        .expect("an ACL in default");
    assert_eq!(made, object(IncusKind::Acl, "default", None, "a1"));
    let acl = read(&fake, "/1.0/network-acls/a1?project=default");
    assert_eq!(acl["config"][MARK], json!("toy"), "{acl}");
    assert_eq!(
        provider.plan(
            &entry("other"),
            &patch(made.clone(), &[("user.note", Some("x"))])
        ),
        Err(EffectRefusal::NotOwned(OwnerClass::Kernel {
            entry: entry("toy")
        })),
        "another entry may not change it"
    );
    assert_eq!(
        provider.retire(&entry("toy"), &made, &Digest::of(b"approved")),
        Ok(Retirement::Deleted(made.clone()))
    );
    assert!(
        UnixIncus::new(fake.socket().to_path_buf())
            .get("/1.0/network-acls/a1?project=default")
            .is_err(),
        "the ACL is gone"
    );
}

#[test]
fn an_acl_an_earlier_kernel_named_in_its_kernel_project_is_read_and_retired_in_default() {
    // An earlier kernel sent an ACL to its kernel project, and Incus made it in default, since the project does not enable
    // networks. Its journal record names the kernel project. The provider reads and retires that ACL in default.
    let (scratch, fake) = start("acl-earlier");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let mut manifest = manifest();
    manifest.projects.push("default".into());
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    {
        let mut ctx = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1);
        ctx.effect(create(
            IncusKind::Project,
            "kfam",
            None,
            "kfam",
            json!({"config": {}}),
        ))
        .expect("a kernel project, without networks");
        ctx.effect(create(
            IncusKind::Acl,
            "default",
            None,
            "a-old",
            json!({"config": {}}),
        ))
        .expect("the ACL, held in default");
    }
    let earlier = object(IncusKind::Acl, "kfam", None, "a-old");
    assert_eq!(
        provider.read_back(&entry("toy"), &earlier, None),
        Ok(ReadBack::Present {
            object: earlier.clone(),
            owned: true,
            holds_pre_image: false,
        }),
        "the record's ACL is read in default, and named as the record names it"
    );
    let plan = Digest::of(b"the create's own digest");
    assert_eq!(
        provider.retire(&entry("toy"), &earlier, &plan),
        Ok(Retirement::Deleted(object(
            IncusKind::Acl,
            "default",
            None,
            "a-old"
        )))
    );
    assert!(
        UnixIncus::new(fake.socket().to_path_buf())
            .get("/1.0/network-acls/a-old?project=default")
            .is_err(),
        "the ACL is gone from default"
    );

    // A project that enables networks keeps its own ACLs, so a record naming one keeps its address, and the family refuses it.
    let before = writes(&fake).len();
    assert_eq!(
        provider.retire(
            &entry("toy"),
            &object(IncusKind::Acl, "svc", None, "a-old"),
            &plan
        ),
        Err(EffectRefusal::ProjectNotAllowed)
    );
    assert_eq!(writes(&fake).len(), before, "nothing was written");
}

// ---------------------------------------------------------------------------------------------------------------------------
// A project's config: every write is a PUT of the whole config, since Incus 7.3's project PATCH replaces it
// ---------------------------------------------------------------------------------------------------------------------------

/// The PATCHes the fake received at a project's own path. A kernel path that sent one would have Incus 7.3 replace the project's
/// whole config with the keys it named.
fn project_patches(fake: &FakeIncus) -> Vec<(String, String)> {
    writes(fake)
        .into_iter()
        .filter(|(method, path)| method == "PATCH" && path.starts_with("/1.0/projects"))
        .collect()
}

/// Makes the kernel project `kfam` for `toy` through the kernel, then puts an image in its own store, as a probe's instance or
/// a copy by hand would, so the project is in use. Returns the project's address.
fn kernel_project_in_use<S: JournalStore>(
    provider: &mut IncusProvider,
    fake: &FakeIncus,
    journal: &mut Journal<S>,
) -> ObjectRef {
    let manifest = manifest();
    Ctx::new(entry("toy"), &manifest, provider, journal, 1)
        .effect(create(IncusKind::Project, "kfam", None, "kfam", json!({})))
        .expect("the project is created");
    fake.add_image("kfam", "alpine/edge");
    object(IncusKind::Project, "kfam", None, "kfam")
}

#[test]
fn a_project_patch_and_its_restore_are_puts_that_keep_every_other_key() {
    let (scratch, fake) = start("project-patch-put");
    let secrets = secrets_dir(&scratch);
    let mut provider = provider(&fake, &secrets);
    let manifest = manifest();
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    let project = kernel_project_in_use(&mut provider, &fake, &mut journal);
    let made = read(&fake, "/1.0/projects/kfam")["config"].clone();

    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 2)
        .effect(patch(project.clone(), &[("user.note", Some("plain"))]))
        .expect("the project patch lands");
    let mut noted = made.clone();
    noted["user.note"] = json!("plain");
    assert_eq!(read(&fake, "/1.0/projects/kfam")["config"], noted);

    let restore = journalled_restore(&journal, "toy");
    Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 3)
        .effect(EffectOp::IncusPatchConfig {
            object: project,
            config: restore,
        })
        .expect("the restore lands");
    assert_eq!(
        read(&fake, "/1.0/projects/kfam")["config"],
        made,
        "the restore leaves the mark, restricted and every feature as they were made"
    );
    assert_eq!(project_patches(&fake), Vec::<(String, String)>::new());
    let puts: Vec<(String, String)> = writes(&fake)
        .into_iter()
        .filter(|(method, _)| method == "PUT")
        .collect();
    assert_eq!(
        puts,
        vec![
            method_path("PUT", "/1.0/projects/kfam"),
            method_path("PUT", "/1.0/projects/kfam"),
        ]
    );
}

#[test]
fn retire_of_a_project_in_use_tombstones_it_with_a_put_then_deletes_its_image_and_itself() {
    let (scratch, fake) = start("project-retire-put");
    let secrets = secrets_dir(&scratch);
    let mut provider = provider(&fake, &secrets);
    let mut journal = Journal::open(MemJournal::new()).expect("opens");
    let project = kernel_project_in_use(&mut provider, &fake, &mut journal);
    let plan = Digest::of(b"the approved plan");

    assert_eq!(
        provider.retire(&entry("toy"), &project, &plan),
        Ok(Retirement::Deleted(project.clone()))
    );
    assert!(fake.images().is_empty(), "{:?}", fake.images());
    let methods: Vec<String> = writes(&fake)
        .into_iter()
        .map(|(method, path)| format!("{method} {}", path.split('?').next().unwrap_or("")))
        .map(|line| {
            if line.starts_with("DELETE /1.0/images/") {
                "DELETE image".to_string()
            } else {
                line
            }
        })
        .collect();
    assert_eq!(
        methods,
        vec![
            "POST /1.0/projects".to_string(),
            "PUT /1.0/projects/kfam".to_string(),
            "DELETE image".to_string(),
            "DELETE /1.0/projects/kfam".to_string(),
        ]
    );
    assert_eq!(project_patches(&fake), Vec::<(String, String)>::new());
}

#[test]
fn a_tombstone_refused_with_a_4xx_that_reads_back_without_it_is_drift_and_no_delete_is_sent() {
    let plan = Digest::of(b"the approved plan");
    let script = Script::start("tombstone-400", move |method, _| match method {
        "GET" => object_reply(&r2(READ_UUID, None), "\"e1\""),
        "PATCH" => http(400, None, &error_env(400)),
        _ => not_found(),
    });
    let secrets = Scratch::new("secrets-tombstone-400");
    let provider = script.provider(&secrets.0);
    let target = ObjectRef {
        uuid: Some(READ_UUID.to_string()),
        ..object(IncusKind::Instance, "svc", None, "r2")
    };
    let outcome = provider
        .retire(&entry("toy"), &target, &plan)
        .expect("a refused tombstone is settled, not open");
    assert!(matches!(outcome, Retirement::Drift(_)), "{outcome:?}");
    assert_eq!(script.count("DELETE"), 0, "no DELETE was sent");
    assert_eq!(
        script.count("GET"),
        2,
        "the object was read, then read back after the refusal: {:?}",
        script.seen()
    );
}

#[test]
fn a_project_tombstone_incus_refuses_with_400_is_drift_and_not_an_open_outcome() {
    // On Incus 7.3 a project's tombstone was refused with 400, nothing landed, and the delete's intent was left open, so no
    // later run could open the journal. A refusal whose read-back shows no tombstone is a delete that did not happen.
    let plan = Digest::of(b"the approved plan");
    let script = Script::start("project-tombstone-400", move |method, target| {
        match (method, target) {
            ("GET", "/1.0/projects/kfam") => object_reply(
                &json!({"name": "kfam", "description": "", "config": {
                    MARK: "toy", "restricted": "true", "features.images": "true"}}),
                "\"p1\"",
            ),
            ("GET", _) => not_found(),
            _ => http(400, None, &error_env(400)),
        }
    });
    let secrets = Scratch::new("secrets-project-400");
    let provider = script.provider(&secrets.0);
    let outcome = provider
        .retire(
            &entry("toy"),
            &object(IncusKind::Project, "kfam", None, "kfam"),
            &plan,
        )
        .expect("a refused tombstone is settled, not open");
    assert!(matches!(outcome, Retirement::Drift(_)), "{outcome:?}");
    assert_eq!(script.count("DELETE"), 0, "no DELETE was sent");
    assert_eq!(script.count("PATCH"), 0, "a project takes no PATCH");
}

#[test]
fn a_tombstone_that_reads_back_after_a_4xx_or_is_answered_5xx_stays_unresolved() {
    let plan = Digest::of(b"the approved plan");
    let plan_hex = plan.to_hex();
    let target = ObjectRef {
        uuid: Some(READ_UUID.to_string()),
        ..object(IncusKind::Instance, "svc", None, "r2")
    };
    // A 4xx whose read-back shows the tombstone: the write landed after all, so the outcome cannot be vouched for.
    let mut step = 0;
    let landed = Script::start("tombstone-400-landed", move |method, _| {
        step += 1;
        match (method, step) {
            ("GET", 1) => object_reply(&r2(READ_UUID, None), "\"e1\""),
            ("PATCH", 2) => http(400, None, &error_env(400)),
            ("GET", _) => object_reply(&r2(READ_UUID, Some(&plan_hex)), "\"e2\""),
            _ => not_found(),
        }
    });
    let secrets = Scratch::new("secrets-tombstone-landed");
    assert_eq!(
        landed
            .provider(&secrets.0)
            .retire(&entry("toy"), &target, &plan),
        Err(EffectRefusal::Unresolved)
    );
    assert_eq!(landed.count("DELETE"), 0);
    // A 5xx says nothing about whether the write landed, so it stays open.
    let failed = Script::start("tombstone-500", move |method, _| match method {
        "GET" => object_reply(&r2(READ_UUID, None), "\"e1\""),
        "PATCH" => http(500, None, &error_env(500)),
        _ => not_found(),
    });
    assert_eq!(
        failed
            .provider(&secrets.0)
            .retire(&entry("toy"), &target, &plan),
        Err(EffectRefusal::Unresolved)
    );
    assert_eq!(failed.count("DELETE"), 0);
}

// ---------------------------------------------------------------------------------------------------------------------------
// Running operations: a read-back is never judged while Incus still works on its target
// ---------------------------------------------------------------------------------------------------------------------------

/// An instance in `svc`, the project the provider tests write in.
fn svc_instance(name: &str) -> ObjectRef {
    object(IncusKind::Instance, "svc", None, name)
}

/// Sends a create to the fake outside the provider, as a killed process left it, and returns the status.
fn post_create(fake: &FakeIncus, name: &str) -> u16 {
    let mut stream = UnixStream::connect(fake.socket()).expect("the fake accepts");
    let body = json!({ "name": name, "config": { MARK: "toy" } }).to_string();
    let request = format!(
        "POST /1.0/instances?project=svc HTTP/1.1\r\nHost: incus\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .expect("the request is written");
    let mut answer = String::new();
    stream
        .read_to_string(&mut answer)
        .expect("the answer is read");
    answer
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("a status")
}

/// Whether every request the fake received from the `from`th on was a GET.
fn only_gets_since(fake: &FakeIncus, from: usize) -> bool {
    fake.requests()[from..]
        .iter()
        .all(|request| request.method == "GET")
}

/// The paths of the requests the fake received from the `from`th on.
fn paths_since(fake: &FakeIncus, from: usize) -> Vec<String> {
    fake.requests()[from..]
        .iter()
        .map(|request| request.path.clone())
        .collect()
}

#[test]
fn a_read_back_while_a_create_still_runs_on_its_target_is_unresolved_and_reads_no_object() {
    let (scratch, fake) = start("op-running");
    let provider =
        provider(&fake, &secrets_dir(&scratch)).with_operation_deadline(Duration::from_millis(300));
    let target = svc_instance("new1");
    let held = fake.hold_create(&target, Appears::OnCompletion);
    assert_eq!(post_create(&fake, "new1"), 202);
    let from = fake.requests().len();

    let started = Instant::now();
    assert_eq!(
        Provider::read_back(&provider, &entry("toy"), &target, None),
        Err(EffectRefusal::Unresolved),
        "a create whose operation still runs is not read as absent"
    );
    assert!(
        started.elapsed() >= Duration::from_millis(300),
        "the read-back waited for the operation up to the deadline"
    );
    let paths = paths_since(&fake, from);
    assert!(only_gets_since(&fake, from), "{paths:?}");
    assert_eq!(paths[0], OPERATIONS_PATH);
    assert!(
        paths
            .iter()
            .any(|path| path
                .starts_with(&format!("/1.0/operations/{}/wait?timeout=", held.as_str()))),
        "{paths:?}"
    );
    assert!(
        !paths.iter().any(|path| path.starts_with("/1.0/instances/")),
        "the object was not read while its create ran: {paths:?}"
    );

    fake.release_operation(&held);
    assert!(
        matches!(
            Provider::read_back(&provider, &entry("toy"), &target, None),
            Ok(ReadBack::Present { owned: true, ref object, .. }) if object.uuid.is_some()
        ),
        "once the operation ends the object is read"
    );
}

#[test]
fn a_read_back_waits_for_an_operation_that_ends_before_the_deadline_and_then_reads_the_object() {
    let (scratch, fake) = start("op-completes");
    let provider =
        provider(&fake, &secrets_dir(&scratch)).with_operation_deadline(Duration::from_secs(20));
    let target = svc_instance("new2");
    let held = fake.hold_create(&target, Appears::OnCompletion);
    assert_eq!(post_create(&fake, "new2"), 202);
    let from = fake.requests().len();
    let fake = Arc::new(fake);
    let releaser = {
        let fake = Arc::clone(&fake);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            fake.release_operation(&held);
        })
    };

    let answer = Provider::read_back(&provider, &entry("toy"), &target, None);
    releaser.join().expect("the releaser ends");
    assert!(
        matches!(&answer, Ok(ReadBack::Present { owned: true, object, .. }) if object.uuid.is_some()),
        "the object the create made is read once its operation ends: {answer:?}"
    );
    assert!(only_gets_since(&fake, from));
}

#[test]
fn a_read_back_whose_operation_fails_before_the_deadline_reads_the_object_as_absent() {
    // The object shows while its create runs, and Incus removes it when the create fails. A read taken while it ran would have
    // reported an object that never landed.
    let (scratch, fake) = start("op-fails");
    let provider =
        provider(&fake, &secrets_dir(&scratch)).with_operation_deadline(Duration::from_secs(20));
    let target = svc_instance("new3");
    let held = fake.hold_create(&target, Appears::WhileRunning);
    assert_eq!(post_create(&fake, "new3"), 202);
    let fake = Arc::new(fake);
    let failer = {
        let fake = Arc::clone(&fake);
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(150));
            fake.fail_operation(&held, "the create failed");
        })
    };

    let answer = Provider::read_back(&provider, &entry("toy"), &target, None);
    failer.join().expect("the failer ends");
    assert_eq!(answer, Ok(ReadBack::Absent));
}

#[test]
fn a_read_back_whose_operations_listing_fails_is_unresolved_and_reads_no_object() {
    let (scratch, fake) = start("op-unreadable");
    let provider = provider(&fake, &secrets_dir(&scratch));
    fake.set_operations_unreadable(true);
    let target = svc_instance("k1");
    assert_eq!(
        Provider::read_back(&provider, &entry("toy"), &target, None),
        Err(EffectRefusal::Unresolved)
    );
    assert_eq!(paths_since(&fake, 0), vec![OPERATIONS_PATH.to_string()]);

    fake.set_operations_unreadable(false);
    assert!(
        matches!(
            Provider::read_back(&provider, &entry("toy"), &target, None),
            Ok(ReadBack::Present { .. })
        ),
        "a listing that reads again lets the object be read"
    );
}

#[test]
fn a_read_back_reads_its_object_at_once_while_only_an_exec_or_a_console_session_runs_on_it() {
    // An interactive exec or console stays running for as long as its session is open, and writes nothing. A token operation
    // runs nothing. Before this rule each one held the read-back to the operation deadline.
    let (scratch, fake) = start("op-sessions");
    let provider =
        provider(&fake, &secrets_dir(&scratch)).with_operation_deadline(Duration::from_secs(20));
    let target = svc_instance("k1");
    fake.hold_operation_as(&target, "websocket", "Executing command");
    fake.hold_operation_as(&target, "task", "Executing command");
    fake.hold_operation_as(&target, "websocket", "Showing console");
    fake.hold_operation_as(&target, "token", "Image download token");
    let started = Instant::now();
    assert!(
        matches!(
            Provider::read_back(&provider, &entry("toy"), &target, None),
            Ok(ReadBack::Present { .. })
        ),
        "the object is read while only sessions run on it"
    );
    assert!(started.elapsed() < Duration::from_secs(5));
    let paths = paths_since(&fake, 0);
    assert!(
        !paths.iter().any(|path| path.contains("/wait")),
        "no session is waited on: {paths:?}"
    );
}

#[test]
fn a_read_back_still_waits_for_a_websocket_create_on_its_object() {
    // Incus runs a push migration's create as a websocket operation, so its class does not free the object.
    let (scratch, fake) = start("op-websocket-create");
    let provider =
        provider(&fake, &secrets_dir(&scratch)).with_operation_deadline(Duration::from_millis(300));
    let target = svc_instance("k1");
    fake.hold_operation_as(&target, "websocket", "Executing command");
    fake.hold_operation_as(&target, "websocket", "Creating instance");
    assert_eq!(
        Provider::read_back(&provider, &entry("toy"), &target, None),
        Err(EffectRefusal::Unresolved)
    );
    assert!(
        !paths_since(&fake, 0)
            .iter()
            .any(|path| path.starts_with("/1.0/instances/")),
        "the object was not read while a create ran on it"
    );
}

#[test]
fn a_read_back_pauses_between_listings_when_a_wait_says_an_operation_ended_that_is_still_listed() {
    let (scratch, fake) = start("op-wait-ended");
    let provider =
        provider(&fake, &secrets_dir(&scratch)).with_operation_deadline(Duration::from_millis(500));
    let target = svc_instance("k1");
    let held = fake.hold_operation(&target);
    fake.answer_wait_ended(&held);
    assert_eq!(
        Provider::read_back(&provider, &entry("toy"), &target, None),
        Err(EffectRefusal::Unresolved),
        "an operation still listed at the deadline holds the object"
    );
    let listings = paths_since(&fake, 0)
        .iter()
        .filter(|path| path.as_str() == OPERATIONS_PATH)
        .count();
    assert!(
        listings <= 10,
        "a pause of 100 ms comes between two listings: {listings} in 500 ms"
    );
}

#[test]
fn a_read_back_with_no_deadline_left_is_unresolved_at_once_while_an_operation_runs() {
    let (scratch, fake) = start("op-zero");
    let provider = provider(&fake, &secrets_dir(&scratch)).with_operation_deadline(Duration::ZERO);
    let target = svc_instance("k1");
    fake.hold_operation(&target);
    assert_eq!(
        Provider::read_back(&provider, &entry("toy"), &target, None),
        Err(EffectRefusal::Unresolved)
    );
    assert_eq!(paths_since(&fake, 0), vec![OPERATIONS_PATH.to_string()]);
}

#[test]
fn environment_uppercase_suffix_is_accepted_and_other_uppercase_keys_are_refused() {
    let (scratch, fake) = start("environment-case");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let target = object(IncusKind::Instance, "svc", None, "k1");
    for key in [
        "Environment.X",
        "foo.BAR",
        "environment.É",
        "environment.BAD/KEY",
    ] {
        assert!(
            provider
                .plan(
                    &entry("toy"),
                    &patch(target.clone(), &[(key, Some("value"))])
                )
                .is_err()
        );
    }
    assert!(fake.requests().is_empty());
    let op = patch(target, &[("environment.DATABASE_URL", Some("value"))]);
    let plan = provider.plan(&entry("toy"), &op).unwrap();
    provider.effect(&entry("toy"), &op, &plan).unwrap();
    assert_eq!(
        read(&fake, "/1.0/instances/k1?project=svc")["config"]["environment.DATABASE_URL"],
        "value"
    );
}

fn make_acl(provider: &mut IncusProvider, name: &str) -> ObjectRef {
    let op = create(
        IncusKind::Acl,
        "default",
        None,
        name,
        json!({"name": name, "config": {}, "ingress": [{"action": "reject"}], "egress": []}),
    );
    let planned = provider.plan(&entry("toy"), &op).unwrap();
    provider.effect(&entry("toy"), &op, &planned).unwrap().0
}

/// Model a server that leaves the ACL unchanged. Run the patch and the following
/// instance create through Ctx, so an unsettled patch stops the same effect chain
/// as Postgres::apply. These are modeled replies, not a captured live response.
fn acl_unchanged_response(reply: Vec<u8>, rules: Vec<Value>, succeeds: bool) {
    use arca_kernel::journal::AclField;
    let mut created = false;
    let script = Script::start("acl-unchanged", move |method, target| {
        match (method, target) {
            ("PATCH", "/1.0/network-acls/database?project=default") => reply.clone(),
            ("GET", "/1.0/network-acls/database?project=default") => object_reply(
                &json!({"name":"database", "config":{MARK:"toy"}, "ingress":[], "egress":[]}),
                "\"acl\"",
            ),
            ("GET", OPERATIONS_PATH) => http(200, None, &sync_env(json!({}))),
            ("POST", "/1.0/instances?project=svc") => {
                created = true;
                ok_reply()
            }
            ("GET", "/1.0/instances/database?project=svc") if created => object_reply(
                &json!({"name":"database", "config":{MARK:"toy", "volatile.uuid":READ_UUID}}),
                "\"instance\"",
            ),
            _ => not_found(),
        }
    });
    let secrets = Scratch::new("acl-unchanged-secrets");
    let mut provider = script.provider(&secrets.0);
    let manifest = manifest_with_default();
    let path = secrets.0.join("journal.jsonl");
    let mut journal = Journal::open(FileJournal::open(&path).unwrap()).unwrap();
    let op = EffectOp::IncusPatchAclField {
        object: object(IncusKind::Acl, "default", None, "database"),
        field: AclField::Ingress,
        rules,
    };
    let result = (|| {
        let mut ctx = Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1);
        ctx.effect(op.clone())?;
        ctx.effect(create(
            IncusKind::Instance,
            "svc",
            None,
            "database",
            json!({"config":{}}),
        ))
    })();
    let unresolved = journal.unresolved();
    drop(journal);
    let (records, _) = FileJournal::open(&path).unwrap().load().unwrap();
    let last_patch = records
        .iter()
        .rev()
        .find(|r| r.acl_patch.is_some())
        .unwrap();
    eprintln!(
        "ACL effect: {result:?}; patch state: {:?}; open intents: {}",
        last_patch.state,
        unresolved.len()
    );
    assert!(unresolved.is_empty(), "a settled ACL must leave no Intent");
    if succeeds {
        assert!(
            result.is_ok(),
            "an already satisfied ACL succeeds: {result:?}"
        );
        assert_eq!(last_patch.state, EffectState::Applied);
        assert_eq!(script.count("POST"), 1, "the instance create ran");
        // Restart uses this same observation: wanted wins when previous == wanted.
        let planned = provider.plan(&entry("toy"), &op).unwrap();
        assert!(matches!(
            provider
                .read_back_acl(
                    &entry("toy"),
                    &last_patch.target,
                    planned.acl_patch.as_ref().unwrap()
                )
                .unwrap(),
            ReadBack::Present {
                owned: true,
                holds_pre_image: false,
                ..
            }
        ));
    } else {
        assert!(matches!(result, Err(EffectRefusal::Provider(_))));
        assert_eq!(last_patch.state, EffectState::Applied);
        assert!(
            matches!(&last_patch.inverse, Some(Inverse::IncusRestoreAclField {rules, ..}) if rules.is_empty())
        );
        assert_eq!(
            script.count("POST"),
            0,
            "an uncertain patch stops the create"
        );
    }
}

#[test]
fn acl_noop_304_is_applied_and_allows_the_next_create() {
    acl_unchanged_response(
        b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        vec![],
        true,
    );
}

#[test]
fn acl_noop_empty_response_is_applied_and_allows_the_next_create() {
    acl_unchanged_response(
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        vec![],
        true,
    );
}

#[test]
fn acl_noop_without_operation_is_applied_and_allows_the_next_create() {
    acl_unchanged_response(http(200, None, &sync_env(Value::Null)), vec![], true);
}

#[test]
fn acl_patch_with_an_unconfirmed_answer_keeps_its_inverse_not_an_open_intent() {
    acl_unchanged_response(
        http(200, None, &sync_env(Value::Null)),
        vec![json!({"action":"reject"})],
        false,
    );
}

#[test]
fn acl_array_patch_journals_typed_pre_image_and_inverse_restores_both_fields() {
    use arca_kernel::journal::AclField;
    let (scratch, fake) = start("acl-array");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let target = make_acl(&mut provider, "own-acl");
    let mut manifest = manifest();
    manifest.projects.push("default".into());
    let mut journal = Journal::open(MemJournal::new()).unwrap();
    for field in [AclField::Ingress, AclField::Egress] {
        let before = read(&fake, "/1.0/network-acls/own-acl?project=default");
        let rules = vec![json!({"action": "allow", "protocol": "tcp", "destination_port": "5432"})];
        let op = EffectOp::IncusPatchAclField {
            object: target.clone(),
            field,
            rules: rules.clone(),
        };
        let wire = serde_json::to_value(&op).unwrap();
        assert_eq!(wire["op"], "IncusPatchAclField");
        assert_eq!(wire["field"], field.as_str());
        Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1)
            .effect(op)
            .unwrap();
        let record = journal.live(&entry("toy")).pop().unwrap();
        let patch = record.acl_patch.unwrap();
        assert_eq!(json!(patch.previous), before[field.as_str()]);
        assert_eq!(patch.rules, rules);
        assert_eq!(
            read(&fake, "/1.0/network-acls/own-acl?project=default")[field.as_str()],
            json!(rules)
        );
        let inverse = record.inverse.unwrap();
        let serialized = serde_json::to_value(&inverse).unwrap();
        assert_eq!(serialized["op"], "IncusRestoreAclField");
        assert_eq!(
            serde_json::from_value::<Inverse>(serialized).unwrap(),
            inverse
        );
        let Inverse::IncusRestoreAclField {
            object,
            field,
            rules,
        } = inverse
        else {
            panic!("ACL restore required")
        };
        Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 2)
            .effect(EffectOp::IncusPatchAclField {
                object,
                field,
                rules,
            })
            .unwrap();
        assert_eq!(
            read(&fake, "/1.0/network-acls/own-acl?project=default"),
            before
        );
    }
    let patches: Vec<_> = fake
        .writes()
        .into_iter()
        .filter(|w| w.method == "PATCH")
        .collect();
    assert_eq!(patches.len(), 4);
    assert!(patches.iter().all(|patch| patch.config_keys.is_empty()));
}

#[test]
fn acl_array_patch_refuses_foreign_droidd_non_acl_and_non_object_rules() {
    use arca_kernel::journal::AclField;
    let scratch = Scratch::new("acl-refusals");
    let state = state();
    let acls = vec![
        json!({"name":"foreign", "project":"default", "config":{}, "ingress":[], "egress":[]}),
        json!({"name":"droid-acl", "project":"default", "config":{"user.droid.lease":"1"}, "ingress":[], "egress":[]}),
        json!({"name":"other", "project":"default", "config":{MARK:"other"}, "ingress":[], "egress":[]}),
    ];
    let fake = FakeIncus::start(&scratch.0, state).unwrap();
    for acl in acls {
        post_acl(&fake, acl);
    }
    let before = writes(&fake).len();
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    for name in ["foreign", "droid-acl", "other"] {
        let op = EffectOp::IncusPatchAclField {
            object: object(IncusKind::Acl, "default", None, name),
            field: AclField::Ingress,
            rules: vec![],
        };
        assert!(matches!(
            provider.plan(&entry("toy"), &op),
            Err(EffectRefusal::NotOwned(_))
        ));
        let mut forged = forged(&op, EffectClass::A, None);
        forged.acl_patch = Some(arca_kernel::journal::AclPatch {
            field: AclField::Ingress,
            previous: vec![],
            rules: vec![],
        });
        assert!(matches!(
            provider.effect(&entry("toy"), &op, &forged),
            Err(EffectRefusal::NotOwned(_))
        ));
    }
    for (kind, project, rules) in [
        (IncusKind::Instance, "svc", vec![]),
        (IncusKind::Acl, "svc", vec![]),
        (IncusKind::Acl, "default", vec![json!("bad")]),
    ] {
        let op = EffectOp::IncusPatchAclField {
            object: object(kind, project, None, "k1"),
            field: AclField::Ingress,
            rules,
        };
        assert!(provider.plan(&entry("toy"), &op).is_err());
    }
    assert!(serde_json::from_value::<AclField>(json!("config")).is_err());
    assert_eq!(writes(&fake).len(), before);
}

#[test]
fn scoped_observe_allows_instance_state_and_own_acl_and_redacts_secret_values() {
    let scratch = Scratch::new("scoped-observe");
    let secrets = secrets_dir(&scratch);
    write_secret(&secrets, "database", SECRET_VALUE);
    let mut state = state();
    state
        .instances
        .iter_mut()
        .find(|i| i["name"] == "k1")
        .unwrap()["config"]["environment.DATABASE_URL"] = json!(SECRET_VALUE);
    let acls = vec![
        json!({"name":"own", "project":"default", "config":{MARK:"toy"}, "ingress":[], "egress":[]}),
        json!({"name":"foreign", "project":"default", "config":{MARK:"other"}, "ingress":[], "egress":[]}),
        json!({"name":"droid-acl", "project":"default", "config":{"user.droid.lease":"1"}, "ingress":[], "egress":[]}),
    ];
    let fake = FakeIncus::start(&scratch.0, state).unwrap();
    for acl in acls {
        post_acl(&fake, acl);
    }
    let before = fake.requests().len();
    let provider = provider(&fake, &secrets);
    let get = |path: &str| {
        provider.observe(
            &entry("toy"),
            &["svc".into()],
            &Observe::IncusGet { path: path.into() },
        )
    };
    assert!(get("/1.0/instances/k1/state?project=svc").is_ok());
    assert_eq!(
        get("/1.0/network-acls/own?project=default").unwrap()["config"][MARK],
        "toy"
    );
    let answer = get("/1.0/instances/k1?project=svc").unwrap();
    assert_eq!(
        answer["config"]["environment.DATABASE_URL"],
        "arca-secret:database"
    );
    assert!(!answer.to_string().contains(SECRET_VALUE));
    for path in [
        "/1.0/instances/phone1?project=droid",
        "/1.0/instances/k1?project=foreign",
        "/1.0/instances/guest1?project=default",
        "/1.0/instances/k1?project=bench",
        "/1.0/network-acls/foreign?project=default",
        "/1.0/network-acls/droid-acl?project=default",
        "/1.0/certificates?project=svc",
        "/1.0/instances/k1?project=svc&project=droid",
        "/1.0/instances/k1?project=%73vc",
        "/1.0/instances/%6b1?project=svc",
        "/1.0/instances/k1/state/extra?project=svc",
        "/1.0/instances/k1?project=svc#x",
        "/1.0/instances/k1",
        "/1.0/instances/k1?project=kfam",
    ] {
        assert!(get(path).is_err(), "{path}");
    }
    assert!(fake.requests()[before..].iter().all(|r| r.method == "GET"));
}

#[test]
fn scoped_observe_marks_another_entrys_secret_and_keeps_own_and_shared_references() {
    let scratch = Scratch::new("scoped-observe-secrets");
    let secrets = secrets_dir(&scratch);
    write_secret(&secrets, "database", SECRET_VALUE);
    write_scoped_secret(&secrets, "other", "database", OTHER_ENTRY_VALUE);
    write_scoped_secret(&secrets, "toy", "database", TOY_VALUE);
    let mut state = state();
    let own = state
        .instances
        .iter_mut()
        .find(|i| i["name"] == "k1")
        .unwrap();
    own["config"]["environment.DATABASE_URL"] = json!(SECRET_VALUE);
    own["config"]["user.key"] = json!(TOY_VALUE);
    let mut other = own.clone();
    other["name"] = json!("other-instance");
    other["config"][MARK] = json!("other");
    other["config"]["volatile.uuid"] = json!(OTHER_UUID);
    other["config"]["user.key"] = json!(OTHER_ENTRY_VALUE);
    state.instances.push(other);
    let fake = FakeIncus::start(&scratch.0, state).unwrap();
    let provider = provider(&fake, &secrets);
    let get = |owner: &str, name: &str| {
        provider
            .observe(
                &entry(owner),
                &["svc".into()],
                &Observe::IncusGet {
                    path: format!("/1.0/instances/{name}?project=svc"),
                },
            )
            .unwrap()
    };
    let own = get("toy", "k1");
    assert_eq!(
        own["config"]["environment.DATABASE_URL"],
        "arca-secret:database"
    );
    assert_eq!(own["config"]["user.key"], "arca-secret:toy/database");
    assert!(!own.to_string().contains(SECRET_VALUE));
    assert!(!own.to_string().contains(TOY_VALUE));
    let foreign = get("toy", "other-instance");
    assert_eq!(
        foreign["config"]["user.key"],
        "<redacted: another entry's secret>"
    );
    assert!(!foreign.to_string().contains(OTHER_ENTRY_VALUE));
    assert!(!foreign.to_string().contains("arca-secret:other/database"));
    let other = get("other", "other-instance");
    assert_eq!(other["config"]["user.key"], "arca-secret:other/database");
    assert!(!other.to_string().contains(OTHER_ENTRY_VALUE));
    assert!(only_gets(&fake));
}

// Populate only the temporary fake with objects the kernel itself must refuse to create.
fn post_acl(fake: &FakeIncus, body: Value) {
    let mut stream = UnixStream::connect(fake.socket()).unwrap();
    let body = body.to_string();
    write!(stream, "POST /1.0/network-acls?project=default HTTP/1.1\r\nHost: incus\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert!(response.starts_with("HTTP/1.1 201"), "{response}");
}

#[test]
fn acl_array_patch_answered_412_is_stale() {
    use arca_kernel::journal::AclField;
    let script = Script::start("acl-array-412", |method, target| {
        if method == "GET" && target.starts_with("/1.0/network-acls/") {
            return object_reply(
                &json!({"name":"own", "config":{MARK:"toy"}, "ingress":[], "egress":[]}),
                "\"e1\"",
            );
        }
        if method == "PATCH" {
            return http(412, None, &error_env(412));
        }
        not_found()
    });
    let secrets = Scratch::new("acl-array-412-secrets");
    let mut provider = script.provider(&secrets.0);
    let op = EffectOp::IncusPatchAclField {
        object: object(IncusKind::Acl, "default", None, "own"),
        field: AclField::Ingress,
        rules: vec![json!({"action":"allow"})],
    };
    let plan = provider.plan(&entry("toy"), &op).unwrap();
    assert_eq!(
        provider.effect(&entry("toy"), &op, &plan),
        Err(EffectRefusal::Stale)
    );
    assert_eq!(script.count("PATCH"), 1);
}

#[test]
fn acl_array_patch_read_back_requires_the_sent_array_and_the_entrys_ownership() {
    use arca_kernel::journal::AclField;
    for after in ["missing", "foreign", "droidd"] {
        let mut patched = false;
        let script = Script::start("acl-array-unconfirmed", move |method, target| {
            if method == "PATCH" {
                patched = true;
                return http(
                    200,
                    None,
                    &json!({"type":"sync", "status":"Success", "status_code":200, "metadata":{}}),
                );
            }
            if method == "GET" && target.starts_with("/1.0/network-acls/") {
                let mut body =
                    json!({"name":"own", "config":{MARK:"toy"}, "ingress":[], "egress":[]});
                if patched {
                    body["ingress"] = json!([{"action":"allow"}]);
                    match after {
                        "missing" => body["ingress"] = json!([]),
                        "foreign" => body["config"] = json!({}),
                        "droidd" => body["config"] = json!({"user.droid.lease":"1"}),
                        _ => unreachable!(),
                    }
                }
                return object_reply(&body, "\"e1\"");
            }
            not_found()
        });
        let secrets = Scratch::new("acl-array-unconfirmed-secrets");
        let mut provider = script.provider(&secrets.0);
        let mut manifest = manifest();
        manifest.projects.push("default".into());
        let mut journal = Journal::open(MemJournal::new()).unwrap();
        let op = EffectOp::IncusPatchAclField {
            object: object(IncusKind::Acl, "default", None, "own"),
            field: AclField::Ingress,
            rules: vec![json!({"action":"allow"})],
        };
        assert_eq!(
            Ctx::new(entry("toy"), &manifest, &mut provider, &mut journal, 1).effect(op),
            Err(EffectRefusal::Unresolved)
        );
        assert_eq!(journal.unresolved().len(), 1, "{after}");
        assert_eq!(script.count("PATCH"), 1);
    }
}

#[test]
fn own_project_and_network_observe_are_scoped() {
    let (dir, fake) = start("own-network-observe");
    let mut p = provider(&fake, &dir.0);
    let e = entry("toy");
    let op = create(
        IncusKind::Project,
        "kfam",
        None,
        "kfam",
        json!({"config":{}}),
    );
    let plan = p.plan(&e, &op).unwrap();
    p.effect(&e, &op, &plan).unwrap();
    for path in [
        "/1.0/projects/kfam?project=kfam",
        "/1.0/networks/kbr?project=default",
    ] {
        assert!(
            p.observe(
                &e,
                &["kfam".into(), "default".into()],
                &Observe::IncusGet { path: path.into() }
            )
            .is_ok()
        );
    }
    let requests = fake.requests();
    let before = requests.len();
    assert!(
        p.observe(
            &e,
            &[],
            &Observe::IncusGet {
                path: "/1.0/networks/kbr?project=default".into()
            }
        )
        .is_err()
    );
    assert_eq!(fake.requests().len(), before);
}
#[test]
fn own_project_and_network_observe_refuses_foreign_and_other_routes() {
    let (dir, fake) = start("foreign-network-observe");
    let p = provider(&fake, &dir.0);
    let before = fake.writes().len();
    for path in [
        "/1.0/projects/svc?project=svc",
        "/1.0/projects/default?project=default",
        "/1.0/projects/bench?project=bench",
        "/1.0/projects/droid?project=droid",
        "/1.0/projects/foreign?project=foreign",
        "/1.0/projects/svc?project=kfam",
        "/1.0/networks/plainbr?project=default",
        "/1.0/networks/droidbr?project=default",
        "/1.0/networks/kbr?project=svc",
        "/1.0/networks/kbr?project=default&recursion=1",
        "/1.0/networks/kbr/state?project=default",
        "/1.0/networks?project=default",
    ] {
        assert!(
            p.observe(
                &entry("toy"),
                &["svc".into(), "default".into()],
                &Observe::IncusGet { path: path.into() }
            )
            .is_err(),
            "{path}"
        );
    }
    assert!(
        p.observe(
            &entry("other"),
            &["default".into()],
            &Observe::IncusGet {
                path: "/1.0/networks/kbr?project=default".into()
            }
        )
        .is_err()
    );
    assert_eq!(fake.writes().len(), before);
}

#[test]
fn proxy_allowance_is_scoped_to_the_service_network_entry_and_project() {
    let (scratch, fake) = start("proxy-allowance-scope");
    let mut family = family();
    family.projects.push("arcak-svc".into());
    let provider = IncusProvider::new(
        fake.socket().into(),
        family,
        secrets_dir(&scratch),
        RetainedSet::empty(),
    )
    .unwrap();
    for (owner, project, key, value) in [
        (
            "toy",
            "arcak-svc",
            "restricted.devices.proxy",
            Some("allow"),
        ),
        (
            "net-arcak-svc",
            "svc",
            "restricted.devices.proxy",
            Some("allow"),
        ),
        (
            "net-arcak-svc",
            "arcak-svc",
            "restricted.devices.proxy",
            Some("block"),
        ),
        (
            "net-arcak-svc",
            "arcak-svc",
            "restricted.devices.proxy",
            None,
        ),
        (
            "net-arcak-svc",
            "arcak-svc",
            "restricted.devices.disk",
            Some("allow"),
        ),
        ("net-arcak-svc", "arcak-svc", "restricted", Some("false")),
    ] {
        let op = patch(
            object(IncusKind::Project, project, None, project),
            &[(key, value)],
        );
        assert!(
            matches!(
                provider.plan(&entry(owner), &op),
                Err(EffectRefusal::Provider(_))
            ),
            "{owner}: {project} {key}={value:?}"
        );
        if let Some(value) = value {
            let op = create(
                IncusKind::Project,
                project,
                None,
                project,
                json!({"config":{key:value}}),
            );
            assert!(matches!(
                provider.plan(&entry(owner), &op),
                Err(EffectRefusal::Provider(_))
            ));
        }
    }
    assert!(fake.requests().is_empty(), "refused before any request");
}

#[test]
fn the_host_bridge_nic_allowance_is_scoped_to_the_bridged_project_entry_and_to_a_create() {
    let (scratch, fake) = start("bridged-nic-allowance");
    let mut family = family();
    family.projects.push("arcak-svc".into());
    let mut provider = IncusProvider::new(
        fake.socket().into(),
        family,
        secrets_dir(&scratch),
        RetainedSet::empty(),
    )
    .unwrap();
    let project = |project: &str, key: &str, value: &str| {
        create(
            IncusKind::Project,
            project,
            None,
            project,
            json!({"config":{key:value}}),
        )
    };
    for (owner, name, key, value) in [
        ("toy", "arcak-svc", "restricted.devices.nic", "allow"),
        (
            "net-arcak-svc",
            "arcak-svc",
            "restricted.devices.nic",
            "allow",
        ),
        (
            "bridged-arcak-svc",
            "svc",
            "restricted.devices.nic",
            "allow",
        ),
        (
            "bridged-arcak-svc",
            "arcak-svc",
            "restricted.devices.nic",
            "block",
        ),
        (
            "bridged-arcak-svc",
            "arcak-svc",
            "restricted.devices.disk",
            "allow",
        ),
        ("bridged-arcak-svc", "arcak-svc", "restricted", "false"),
    ] {
        assert!(
            matches!(
                provider.plan(&entry(owner), &project(name, key, value)),
                Err(EffectRefusal::Provider(_))
            ),
            "{owner}: {name} {key}={value}"
        );
    }
    assert!(fake.requests().is_empty(), "refused before any request");

    // The bridged entry creates its own project with the key, restricted like every kernel project.
    let owner = entry("bridged-arcak-svc");
    let op = project("arcak-svc", "restricted.devices.nic", "allow");
    let plan = provider.plan(&owner, &op).expect("the create is planned");
    provider
        .effect(&owner, &op, &plan)
        .expect("the project is created");
    let made = arca_incus::UnixIncus::new(fake.socket().into())
        .get("/1.0/projects/arcak-svc?project=arcak-svc")
        .expect("the project");
    assert_eq!(made["config"]["restricted"], "true");
    assert_eq!(made["config"]["restricted.devices.nic"], "allow");

    // No patch sets or clears the key afterwards, by the owner or anyone else.
    for value in [Some("allow"), Some("managed"), None] {
        let op = patch(
            object(IncusKind::Project, "arcak-svc", None, "arcak-svc"),
            &[("restricted.devices.nic", value)],
        );
        assert!(
            matches!(provider.plan(&owner, &op), Err(EffectRefusal::Provider(_))),
            "{value:?}"
        );
    }
}

/// Rule 55: whichever entry made the service project widens it when the node gains the other network, and nothing else
/// passes the guard.
#[test]
fn the_service_project_owners_may_widen_it_and_no_other_entry_or_key_may() {
    let (scratch, fake) = start("service-project-widening");
    let mut family = family();
    family.projects.push("arcak-svc".into());
    let mut provider = IncusProvider::new(
        fake.socket().into(),
        family,
        secrets_dir(&scratch),
        RetainedSet::empty(),
    )
    .unwrap();
    let widen = |keys: &[(&str, Option<&str>)]| {
        patch(
            object(IncusKind::Project, "arcak-svc", None, "arcak-svc"),
            keys,
        )
    };
    for (owner, key, value) in [
        ("toy", "restricted.devices.nic", Some("allow")),
        ("toy", "restricted.networks.access", None),
        ("toy", "restricted.devices.proxy", Some("allow")),
        // The bridged entry sets the NIC allowance at its create only, and has no grant to drop.
        ("bridged-arcak-svc", "restricted.devices.nic", Some("allow")),
        ("bridged-arcak-svc", "restricted.networks.access", None),
        ("net-arcak-svc", "restricted.devices.nic", Some("managed")),
        ("net-arcak-svc", "restricted.devices.nic", None),
        ("net-arcak-svc", "restricted.networks.access", Some("br0")),
        ("net-arcak-svc", "restricted.networks.access", Some("")),
        ("net-arcak-svc", "restricted.devices.disk", Some("allow")),
        ("net-arcak-svc", "restricted", None),
    ] {
        assert!(
            matches!(
                provider.plan(&entry(owner), &widen(&[(key, value)])),
                Err(EffectRefusal::Provider(_))
            ),
            "{owner}: {key}={value:?}"
        );
    }
    assert!(fake.requests().is_empty(), "refused before any request");

    // The bridged entry's project gains the managed network: the container cap and the aggregate caps go, proxies come.
    let owner = entry("bridged-arcak-svc");
    let op = create(
        IncusKind::Project,
        "arcak-svc",
        None,
        "arcak-svc",
        json!({"config":{"restricted.devices.nic":"allow","limits.containers":"0","limits.cpu":"8"}}),
    );
    let plan = provider.plan(&owner, &op).expect("the create is planned");
    provider.effect(&owner, &op, &plan).expect("created");
    let op = widen(&[
        ("limits.containers", None),
        ("limits.cpu", None),
        ("restricted.devices.proxy", Some("allow")),
    ]);
    let plan = provider.plan(&owner, &op).expect("the widening is planned");
    provider.effect(&owner, &op, &plan).expect("widened");
    let read = arca_incus::UnixIncus::new(fake.socket().into());
    let made = read
        .get("/1.0/projects/arcak-svc?project=arcak-svc")
        .expect("the project");
    assert_eq!(made["config"]["restricted"], "true");
    assert_eq!(made["config"]["restricted.devices.nic"], "allow");
    assert_eq!(made["config"]["restricted.devices.proxy"], "allow");
    assert!(made["config"].get("limits.containers").is_none());
    assert!(made["config"].get("limits.cpu").is_none());
    assert!(
        fake.requests().iter().all(
            |request| !(request.method == "PATCH" && request.path.starts_with("/1.0/projects"))
        ),
        "a project is written with a PUT (Rule 43)"
    );
}

#[test]
fn custom_volume_observe_checks_pool_route_family_project_and_ownership() {
    let (scratch, fake) = start("volume-observe");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let op = create(
        IncusKind::Volume,
        "svc",
        Some("fast"),
        "own-data",
        json!({"name":"own-data", "config":{}}),
    );
    let plan = provider.plan(&entry("toy"), &op).unwrap();
    provider.effect(&entry("toy"), &op, &plan).unwrap();
    let path = "/1.0/storage-pools/fast/volumes/custom/own-data?project=svc";
    let get = |owner: &str, projects: &[String], path: &str| {
        provider.observe(
            &entry(owner),
            projects,
            &Observe::IncusGet { path: path.into() },
        )
    };
    assert_eq!(
        get("toy", &["svc".into()], path).unwrap()["config"][MARK],
        "toy"
    );
    assert!(matches!(
        get("other", &["svc".into()], path),
        Err(EffectRefusal::NotOwned(_))
    ));
    let before = fake.requests().len();
    assert_eq!(get("toy", &[], path), Err(EffectRefusal::ProjectNotAllowed));
    for path in [
        "/1.0/storage-pools/fast/volumes/custom/own-data?project=foreign",
        "/1.0/storage-pools/fast/volumes/custom/own-data?project=default",
        "/1.0/storage-pools/fast/volumes/custom/own-data?project=svc&recursion=1",
        "/1.0/storage-pools/%66ast/volumes/custom/own-data?project=svc",
        "/1.0/storage-pools/fast/volumes/custom/own%2ddata?project=svc",
        "/1.0/storage-pools/fast/volumes/custom?project=svc",
        "/1.0/storage-pools/fast/volumes/container/own-data?project=svc",
    ] {
        assert!(get("toy", &["svc".into()], path).is_err(), "{path}");
    }
    assert_eq!(fake.requests().len(), before);
}

#[test]
fn a_patch_whose_operation_wait_times_out_is_settled_from_read_back() {
    // Defensive handling of an async protocol response, not Incus's normal synchronous config PATCH.
    // The delayed synchronous PATCH regression has no operation and does not rely on this case.
    const OP: &str = "00000000-0000-4000-8000-0000000000aa";
    let mut patched = false;
    let script = Script::start("patch-timeout", move |method, target| {
        if method == "PATCH" {
            patched = true;
            return http(
                202,
                None,
                &json!({"type":"async", "status":"Operation created", "status_code":100,
                "operation":format!("/1.0/operations/{OP}"), "error_code":0, "error":"", "metadata":null}),
            );
        }
        if target.contains("/wait") {
            return http(
                200,
                None,
                &sync_env(json!({"id":OP, "status":"Running", "status_code":103})),
            );
        }
        if target == OPERATIONS_PATH {
            // The operation ended after the writer's short injected deadline.
            return http(200, None, &sync_env(json!({})));
        }
        if method == "GET" && target.starts_with("/1.0/instances/slow") {
            let config = if patched {
                json!({MARK:"toy", "user.note":"after"})
            } else {
                json!({MARK:"toy"})
            };
            return object_reply(&instance_meta(config), "\"e1\"");
        }
        not_found()
    });
    let secrets = Scratch::new("patch-timeout-secrets");
    let mut provider = script
        .provider(&secrets.0)
        .with_operation_deadline(Duration::from_millis(20));
    let op = patch(
        object(IncusKind::Instance, "svc", None, "slow"),
        &[("user.note", Some("after"))],
    );
    let mut journal = Journal::open(MemJournal::new()).unwrap();
    Ctx::new(entry("toy"), &manifest(), &mut provider, &mut journal, 1)
        .effect(op)
        .expect("read-back settles the timed-out PATCH");
    assert!(journal.unresolved().is_empty());
    assert_eq!(script.count("PATCH"), 1);
}

#[test]
fn gateway_patch_statuses_preserve_the_original_config_inverse() {
    for status in [502, 503, 504] {
        let script = Script::start("gateway-config", move |method, target| {
            if method == "PATCH" {
                return http(status, None, &error_env(status));
            }
            if target == OPERATIONS_PATH {
                return http(200, None, &sync_env(json!({})));
            }
            object_reply(
                &instance_meta(json!({MARK:"toy", "user.note":"before"})),
                "\"e1\"",
            )
        });
        let secrets = Scratch::new("gateway-config-secret");
        let mut provider = script.provider(&secrets.0);
        let target = object(IncusKind::Instance, "svc", None, "c1");
        let op = patch(target.clone(), &[("user.note", Some("after"))]);
        let plan = provider.plan(&entry("toy"), &op).unwrap();
        let result = provider.effect(&entry("toy"), &op, &plan);
        assert!(
            matches!(result, Err(EffectRefusal::Landed(ref landed))
            if landed.inverse == Inverse::IncusRestoreConfig {
                object: target,
                config: BTreeMap::from([("user.note".into(), Some("before".into()))]),
            }),
            "status {status}: {result:?}"
        );
        assert_eq!(script.count("PATCH"), 1);
    }
}

#[test]
fn definite_patch_statuses_with_the_pre_image_prove_the_patch_did_not_land() {
    for status in [400, 422, 500] {
        let script = Script::start("definite-config", move |method, _| {
            if method == "PATCH" {
                return http(status, None, &error_env(status));
            }
            object_reply(&instance_meta(json!({MARK:"toy"})), "\"e1\"")
        });
        let secrets = Scratch::new("definite-config-secret");
        let mut provider = script.provider(&secrets.0);
        let op = patch(
            object(IncusKind::Instance, "svc", None, "c1"),
            &[("user.note", Some("after"))],
        );
        let plan = provider.plan(&entry("toy"), &op).unwrap();
        assert_eq!(
            provider.effect(&entry("toy"), &op, &plan),
            Err(EffectRefusal::Provider("the patch did not land".into())),
            "status {status}"
        );
        assert_eq!(script.count("PATCH"), 1);
    }
}

#[test]
fn gateway_create_statuses_stay_unresolved_when_the_sync_object_is_absent() {
    for status in [502, 503, 504] {
        let script = Script::start("gateway-create", move |method, _| {
            if method == "POST" {
                return http(status, None, &error_env(status));
            }
            not_found()
        });
        let secrets = Scratch::new("gateway-create-secret");
        let mut provider = script.provider(&secrets.0);
        let op = create(
            IncusKind::Acl,
            "default",
            None,
            "gateway-acl",
            json!({"name":"gateway-acl", "config":{}, "ingress":[], "egress":[]}),
        );
        let plan = provider.plan(&entry("toy"), &op).unwrap();
        assert_eq!(
            provider.effect(&entry("toy"), &op, &plan),
            Err(EffectRefusal::Unresolved),
            "status {status}"
        );
        assert_eq!(script.count("POST"), 1);
    }
}

fn acl_status_pre_image(status: u16, uncertain: bool) {
    use arca_kernel::journal::AclField;
    let script = Script::start("acl-status", move |method, target| {
        if method == "PATCH" {
            return http(status, None, &error_env(status));
        }
        if target == OPERATIONS_PATH {
            return http(200, None, &sync_env(json!({})));
        }
        object_reply(
            &json!({"name":"own", "config":{MARK:"toy"}, "ingress":[{"action":"reject"}], "egress":[]}),
            "\"e1\"",
        )
    });
    let secrets = Scratch::new("acl-status-secret");
    let mut provider = script.provider(&secrets.0);
    let path = secrets.0.join("journal.jsonl");
    let mut journal = Journal::open(FileJournal::open(&path).unwrap()).unwrap();
    let target = object(IncusKind::Acl, "default", None, "own");
    let op = EffectOp::IncusPatchAclField {
        object: target.clone(),
        field: AclField::Ingress,
        rules: vec![json!({"action":"allow"})],
    };
    let result = Ctx::new(
        entry("toy"),
        &manifest_with_default(),
        &mut provider,
        &mut journal,
        1,
    )
    .effect(op);
    assert!(journal.unresolved().is_empty());
    drop(journal);
    let (records, _) = FileJournal::open(&path).unwrap().load().unwrap();
    let last = records.last().unwrap();
    if uncertain {
        assert!(
            matches!(result, Err(EffectRefusal::Provider(ref why)) if why.contains("may have landed")),
            "status {status}: {result:?}"
        );
        assert_eq!(last.state, EffectState::Applied);
        assert_eq!(
            last.inverse,
            Some(Inverse::IncusRestoreAclField {
                object: target,
                field: AclField::Ingress,
                rules: vec![json!({"action":"reject"})]
            })
        );
    } else {
        assert_eq!(
            result,
            Err(EffectRefusal::Provider(
                "the ACL array patch did not land".into()
            ))
        );
        assert_eq!(last.state, EffectState::Failed);
    }
    assert_eq!(script.count("PATCH"), 1);
}

#[test]
fn gateway_acl_patch_statuses_journal_the_original_rules_as_may_have_landed() {
    for status in [502, 503, 504] {
        acl_status_pre_image(status, true);
    }
}

#[test]
fn definite_acl_patch_statuses_with_the_pre_image_are_failed() {
    for status in [400, 422, 500] {
        acl_status_pre_image(status, false);
    }
}

#[test]
fn a_live_acl_patch_landing_after_the_next_get_keeps_its_original_inverse() {
    use arca_kernel::journal::AclField;
    let (scratch, fake) = start("acl-late");
    let mut provider = provider(&fake, &secrets_dir(&scratch));
    let target = make_acl(&mut provider, "late-acl");
    let path = scratch.0.join("journal.jsonl");
    let mut journal = Journal::open(FileJournal::open(&path).unwrap()).unwrap();
    let op = EffectOp::IncusPatchAclField {
        object: target.clone(),
        field: AclField::Ingress,
        rules: vec![json!({"action":"allow"})],
    };
    fake.patch_after_next_get("/1.0/network-acls/late-acl?project=default");
    let result = Ctx::new(
        entry("toy"),
        &manifest_with_default(),
        &mut provider,
        &mut journal,
        1,
    )
    .effect(op.clone());
    assert!(
        matches!(result, Err(EffectRefusal::Provider(ref why)) if why.contains("may have landed")),
        "{result:?}"
    );
    assert!(journal.unresolved().is_empty());
    let original = Inverse::IncusRestoreAclField {
        object: target.clone(),
        field: AclField::Ingress,
        rules: vec![json!({"action":"reject"})],
    };
    assert_eq!(journal.live(&entry("toy"))[0].inverse, Some(original));
    assert_eq!(
        read(&fake, "/1.0/network-acls/late-acl?project=default")["ingress"],
        json!([{"action":"allow"}])
    );
    Ctx::new(
        entry("toy"),
        &manifest_with_default(),
        &mut provider,
        &mut journal,
        2,
    )
    .effect(op)
    .unwrap();
    assert_eq!(journal.live(&entry("toy")).len(), 2);
    assert_eq!(
        fake.writes().iter().filter(|w| w.method == "PATCH").count(),
        2
    );
    drop(journal);
    let (records, _) = FileJournal::open(&path).unwrap().load().unwrap();
    assert_eq!(records[1].state, EffectState::Applied);
}

#[test]
fn either_owner_of_the_service_project_may_let_it_hold_snapshots_and_no_other_entry_key_or_value_may()
 {
    let provider_on = |tag: &str| {
        let (scratch, fake) = start(tag);
        let mut family = family();
        family.projects.push("arcak-svc".into());
        let provider = IncusProvider::new(
            fake.socket().into(),
            family,
            secrets_dir(&scratch),
            RetainedSet::empty(),
        );
        (scratch, fake, provider.unwrap())
    };
    let (_scratch, fake, provider) = provider_on("service-project-snapshots");
    let (net, br, svc, key) = (
        "net-arcak-svc",
        "bridged-arcak-svc",
        "arcak-svc",
        "restricted.snapshots",
    );
    let project = |name: &str| object(IncusKind::Project, name, None, name);
    for (owner, name, key, value) in [
        ("toy", svc, key, Some("allow")),
        (net, "svc", key, Some("allow")),
        (net, svc, key, Some("block")),
        (net, svc, key, None),
        (br, svc, key, Some("")),
        (net, svc, "restricted.backups", Some("allow")),
        (br, svc, "restricted.backups", Some("allow")),
        (net, svc, "restricted.containers.privilege", Some("allow")),
        (net, svc, "restricted.containers.nesting", Some("allow")),
        (net, svc, "restricted.devices.disk", Some("allow")),
        (net, svc, "restricted.devices.gpu", Some("allow")),
        (br, svc, "restricted.devices.disk", Some("allow")),
        (net, svc, "restricted", Some("false")),
        (net, svc, "features.images", Some("false")),
    ] {
        let op = patch(project(name), &[(key, value)]);
        let planned = provider.plan(&entry(owner), &op);
        assert!(
            matches!(planned, Err(EffectRefusal::Provider(_))),
            "patch by {owner} of {name}: {key}={value:?}"
        );
        if let Some(value) = value {
            let op = create(
                IncusKind::Project,
                name,
                None,
                name,
                json!({"config":{ key: value }}),
            );
            let planned = provider.plan(&entry(owner), &op);
            assert!(
                matches!(planned, Err(EffectRefusal::Provider(_))),
                "create by {owner} of {name}: {key}={value}"
            );
        }
    }
    // Every other guarded restriction Incus has, by either owner, at a create and by a patch. The keys other rules
    // admit for these owners (the proxy and NIC allowances, the bridge grant) are left to their own tests.
    let others = "backups cluster.groups cluster.target containers.interception containers.lowlevel \
        containers.nesting containers.privilege devices.disk devices.disk.paths devices.gpu \
        devices.infiniband devices.pci devices.unix-block devices.unix-char devices.unix-hotplug \
        devices.usb idmap.gid idmap.uid images.servers networks.integrations networks.subnets \
        networks.uplinks networks.zones storage-pools.access virtual-machines.lowlevel \
        virtual-machines.nesting";
    for owner in [net, br] {
        for key in others
            .split_whitespace()
            .map(|key| format!("restricted.{key}"))
        {
            let key = key.as_str();
            let op = patch(project(svc), &[(key, Some("allow"))]);
            let patched = provider.plan(&entry(owner), &op);
            let config = json!({"config":{ key: "allow" }});
            let op = create(IncusKind::Project, svc, None, svc, config);
            for planned in [patched, provider.plan(&entry(owner), &op)] {
                assert!(
                    matches!(planned, Err(EffectRefusal::Provider(_))),
                    "{owner}: {key}"
                );
            }
        }
    }
    assert!(fake.requests().is_empty(), "refused before any request");

    // Each owner sets it, on its project's create or by a patch of it, and the project then holds it.
    for (tag, owner, at_create) in [("snapshots-br", br, true), ("snapshots-net", net, false)] {
        let (_scratch, fake, mut provider) = provider_on(tag);
        let owner = entry(owner);
        let mut config = json!({"restricted.devices.proxy":"allow"});
        if at_create {
            config[key] = json!("allow");
        }
        let op = create(
            IncusKind::Project,
            svc,
            None,
            svc,
            json!({ "config": config }),
        );
        let plan = provider.plan(&owner, &op).expect("the create is planned");
        provider.effect(&owner, &op, &plan).expect("created");
        if !at_create {
            let op = patch(project(svc), &[(key, Some("allow"))]);
            let plan = provider.plan(&owner, &op).expect("the widening is planned");
            provider.effect(&owner, &op, &plan).expect("widened");
        }
        let made = arca_incus::UnixIncus::new(fake.socket().into())
            .get("/1.0/projects/arcak-svc?project=arcak-svc")
            .expect("the project");
        assert_eq!(made["config"]["restricted"], "true", "{tag}");
        assert_eq!(made["config"][key], "allow", "{tag}");
        assert!(made["config"].get("restricted.backups").is_none(), "{tag}");
    }
}
