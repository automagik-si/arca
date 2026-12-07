//! The services whose running boot may not be what their config says: one durable file in the state directory,
//! [`BOOT_UNSETTLED_FILE`], that `replica_signals` reads before it lets a replica's KV cache count as not applicable.
//!
//! Every live change of a service's config, image or settings (`service_reconfigure`, `service_update` with or
//! without its template, its `noNewPrivileges` change, the Automagik follower's moves through it, a VM's pin and
//! settings) marks the service's entry here before its first write, and fails before writing anything when the mark
//! cannot be kept. The mark is taken off only when the change ends where nothing doubts the boot:
//!
//! - [`Mark::settle`]: the change was applied, the instance was found positively stopped before and after the write
//!   (an ordinary start in between booted the old config, so it keeps the mark) or was restarted and confirmed live,
//!   and its config read back exactly as applied. The boot is the config, whatever an earlier change left.
//! - [`Mark::undo`]: the change wrote nothing that reached the running boot, or it was put back whole and the instance
//!   restarted on the old config (or left stopped), or it ended well without a whole read back. The entry is as it was
//!   before the mark: settled only if it was settled then.
//!
//! Anything else keeps it: a failed restart (even one Incus finished before the read after it failed), a read back
//! that failed or differs, a rollback whose restart failed, a rollback that could not put the record back, and an Arca
//! that stopped in the middle (the mark was synced to disk before the first write). It stays until a later change
//! settles it.
//!
//! The file is one JSON object, `{"version": 1, "entries": {"<entry id>": true}, "unlisted": false}`, all three fields
//! required and no entry id twice, keyed by the
//! service's entry id, never its name, so two tenants' services of one name never settle each other. It is never
//! rotated, so other services' activity cannot age a mark out, and reading it costs one small file per call.
//!
//! A file that is there and is not a private (`0600`) regular file, cannot be read, is too large, does not parse, is not
//! one object (a positional array is refused), lacks a field, names one twice or lists an entry twice says nothing that
//! can be trusted: every entry reads unsettled. The next write over it keeps that doubt (`unlisted: true`,
//! which every entry not listed takes) and lists each entry settled since with `false`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use arca_kernel::desired::EntryId;
use serde::{Deserialize, Deserializer, Serialize};

use crate::config::NodeConfig;

/// The file's name in the node's state directory.
pub const BOOT_UNSETTLED_FILE: &str = "service-boot-unsettled.json";

/// A file larger than this was not written by Arca: it is not read.
const MAX_BYTES: u64 = 4 * 1024 * 1024;

/// The only version this node reads and writes.
const VERSION: u32 = 1;

/// Read only from a JSON object with exactly these three named fields, each once (see its [`Deserialize`]); serde's
/// derived reader would also take a positional array such as `[1, {}, false]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct State {
    version: u32,
    /// Each listed entry: `true` while its boot may not be its config, `false` when it was settled after a file that
    /// could not be trusted (only while `unlisted` is true). An entry listed twice makes the whole file untrusted.
    entries: BTreeMap<String, bool>,
    /// What an entry that is not listed reads: `false`, unless the file was replaced after it could not be trusted.
    /// Required: a file without it cannot say whether the entries it does not list were in doubt.
    unlisted: bool,
}

/// A map only: every field named, each once, none other. An array, a missing field, a field twice or an unknown one is
/// an error, so the file is not trusted.
impl<'de> Deserialize<'de> for State {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<State, D::Error> {
        struct Entries(BTreeMap<String, bool>);
        impl<'de> Deserialize<'de> for Entries {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Entries, D::Error> {
                entries_once(deserializer).map(Entries)
            }
        }

        struct Fields;
        impl<'de> serde::de::Visitor<'de> for Fields {
            type Value = State;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("an object with version, entries and unlisted, each once")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<State, A::Error> {
                use serde::de::Error as _;
                let (mut version, mut entries, mut unlisted) = (None, None, None);
                while let Some(key) = map.next_key::<String>()? {
                    let twice = match key.as_str() {
                        "version" => version.replace(map.next_value::<u32>()?).is_some(),
                        "entries" => entries.replace(map.next_value::<Entries>()?.0).is_some(),
                        "unlisted" => unlisted.replace(map.next_value::<bool>()?).is_some(),
                        _ => {
                            return Err(A::Error::unknown_field(
                                &key,
                                &["version", "entries", "unlisted"],
                            ));
                        }
                    };
                    if twice {
                        return Err(A::Error::custom(format!("the field {key} is there twice")));
                    }
                }
                Ok(State {
                    version: version.ok_or_else(|| A::Error::missing_field("version"))?,
                    entries: entries.ok_or_else(|| A::Error::missing_field("entries"))?,
                    unlisted: unlisted.ok_or_else(|| A::Error::missing_field("unlisted"))?,
                })
            }
        }
        deserializer.deserialize_map(Fields)
    }
}

/// The `entries` map, refusing an entry id that comes twice: serde's own map keeps the last value, so two contradicting
/// marks for one entry would read as whichever came last.
fn entries_once<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, bool>, D::Error> {
    struct Once;
    impl<'de> serde::de::Visitor<'de> for Once {
        type Value = BTreeMap<String, bool>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a map of entry ids to booleans, each id once")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            while let Some((entry, unsettled)) = map.next_entry::<String, bool>()? {
                if entries.insert(entry, unsettled).is_some() {
                    return Err(serde::de::Error::custom("an entry is listed twice"));
                }
            }
            Ok(entries)
        }
    }
    deserializer.deserialize_map(Once)
}

impl State {
    fn empty(unlisted: bool) -> State {
        State {
            version: VERSION,
            entries: BTreeMap::new(),
            unlisted,
        }
    }

    fn of(&self, entry: &str) -> bool {
        self.entries.get(entry).copied().unwrap_or(self.unlisted)
    }

    fn set(&mut self, entry: &str, unsettled: bool) {
        if unsettled == self.unlisted {
            self.entries.remove(entry);
        } else {
            self.entries.insert(entry.to_string(), unsettled);
        }
    }
}

/// What the file says, read once.
enum Read {
    /// No file: no change was ever left unsettled.
    Absent,
    Trusted(State),
    /// There, and not to be trusted.
    Untrusted,
}

fn path_in(dir: &Path) -> PathBuf {
    dir.join(BOOT_UNSETTLED_FILE)
}

/// The services a write of which may still land on their objects, whichever call made it and whatever later calls found:
/// one durable file in the state directory, in the same form and kept the same way as [`BOOT_UNSETTLED_FILE`]. A call
/// that ends with a write whose outcome is not known lists its entry here, so a later call that writes nothing of its
/// own never takes that write for ended ([`carried_open`]).
pub const WRITE_OPEN_FILE: &str = "service-write-open.json";

/// Whether an earlier call left a write to `entry` whose outcome is not known. No file is `false`; a file that cannot be
/// trusted is `true` for every entry.
pub(crate) fn carried_open(cfg: &NodeConfig, entry: &EntryId) -> bool {
    match read(&cfg.state_dir.join(WRITE_OPEN_FILE)) {
        Read::Absent => false,
        Read::Trusted(state) => state.of(&entry.0),
        Read::Untrusted => true,
    }
}

/// Lists `entry` as holding a write whose outcome is not known (`open`), or takes it off once a later write of the
/// call's own superseded it: an Incus config PATCH is sent under the `If-Match` of the read it was checked against, so
/// one that has not landed can no longer land once a later write changed the object.
pub(crate) fn carry_open(cfg: &NodeConfig, entry: &EntryId, open: bool) -> std::io::Result<bool> {
    set_in(&cfg.state_dir, WRITE_OPEN_FILE, &entry.0, open)
}

/// Reads the file without following a link or blocking on a FIFO, and judges it by the descriptor it opened: a regular
/// file, mode `0600`, at most [`MAX_BYTES`], whose whole text is the state.
fn read(path: &Path) -> Read {
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Read::Absent,
        Err(_) => return Read::Untrusted,
    };
    let Ok(meta) = file.metadata() else {
        return Read::Untrusted;
    };
    if !meta.is_file() || meta.permissions().mode() & 0o777 != 0o600 || meta.len() > MAX_BYTES {
        return Read::Untrusted;
    }
    let mut text = String::new();
    if file.take(MAX_BYTES + 1).read_to_string(&mut text).is_err() || text.len() as u64 > MAX_BYTES
    {
        return Read::Untrusted;
    }
    match serde_json::from_str::<State>(&text) {
        Ok(state) if state.version == VERSION => Read::Trusted(state),
        _ => Read::Untrusted,
    }
}

/// Whether the service `entry` may run a boot that is not its config. No file is `false`; a file that cannot be trusted
/// is `true` for every entry.
pub fn unsettled(cfg: &NodeConfig, entry: &EntryId) -> bool {
    match read(&path_in(&cfg.state_dir)) {
        Read::Absent => false,
        Read::Trusted(state) => state.of(&entry.0),
        Read::Untrusted => true,
    }
}

/// One writer at a time in this process: each write reads the file, changes one entry and replaces it whole.
fn gate() -> MutexGuard<'static, ()> {
    static GATE: Mutex<()> = Mutex::new(());
    GATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Sets `entry` to `unsettled`, keeping every other entry: replaced atomically (a private temporary file in the same
/// directory, synced, renamed over the file, and the directory synced). Returns what `entry` read before.
fn set(dir: &Path, entry: &str, unsettled: bool) -> std::io::Result<bool> {
    set_in(dir, BOOT_UNSETTLED_FILE, entry, unsettled)
}

fn set_in(dir: &Path, file: &str, entry: &str, unsettled: bool) -> std::io::Result<bool> {
    let _gate = gate();
    let path = dir.join(file);
    let mut state = match read(&path) {
        Read::Absent => State::empty(false),
        Read::Trusted(state) => state,
        // Nothing listed in it can be told apart: every entry stays unsettled until it is settled on its own.
        Read::Untrusted => State::empty(true),
    };
    let before = state.of(entry);
    state.set(entry, unsettled);
    write(dir, file, &path, &state)?;
    Ok(before)
}

fn write(dir: &Path, file: &str, path: &Path, state: &State) -> std::io::Result<()> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let bytes = serde_json::to_vec(state).map_err(std::io::Error::other)?;
    // A file the reader would refuse as too large is never published: the change that needed it does not go on.
    if bytes.len() as u64 > MAX_BYTES {
        return Err(std::io::Error::other(
            "the boot record would be larger than a reader accepts",
        ));
    }
    let temporary = dir.join(format!(
        ".{file}.{}.{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let written = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&temporary)?;
        // The process umask may take bits away from the create's mode: the file is set to exactly 0600.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)?;
        File::open(dir)?.sync_all()
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written
}

/// The mark a live change of one service took before its first write, and what the entry read before it.
///
/// Dropped without [`Mark::settle`] or [`Mark::undo`], it stays: the change ended where its boot is in doubt.
#[must_use = "a mark is kept unless the change settles or undoes it"]
pub(crate) struct Mark {
    dir: PathBuf,
    entry: String,
    before: bool,
}

impl Mark {
    /// Marks `entry` unsettled, durably, before the change writes anything. An error means nothing may be written.
    pub(crate) fn take(cfg: &NodeConfig, entry: &EntryId) -> std::io::Result<Mark> {
        let before = set(&cfg.state_dir, &entry.0, true)?;
        Ok(Mark {
            dir: cfg.state_dir.clone(),
            entry: entry.0.clone(),
            before,
        })
    }

    /// The instance boots the config, which read back as applied: settled, whatever an earlier change left. A write
    /// that fails leaves it marked. Returns whether the settlement was written.
    pub(crate) fn settle(self) -> bool {
        set(&self.dir, &self.entry, false).is_ok()
    }

    /// Nothing of the change is in the running boot or the config: the entry is as it was before the mark. A write that
    /// fails leaves it marked.
    pub(crate) fn undo(self) {
        if !self.before {
            let _ = set(&self.dir, &self.entry, false);
        }
    }

    /// Whether the entry read unsettled before this mark.
    #[cfg(test)]
    pub(crate) fn was_unsettled(&self) -> bool {
        self.before
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn node(name: &str) -> (PathBuf, NodeConfig) {
        let dir = std::env::temp_dir().join(format!(
            "arca-boot-unsettled-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        let cfg = serde_json::from_value(serde_json::json!({
            "stateDir": dir,
            "incus": { "socket": "/nonexistent/incus.sock" },
            "listen": { "unix": "/nonexistent/arca.sock" },
            "tokens": { "hashDir": "/nonexistent/tokens" },
            "kernel": { "droiddProjects": [] }
        }))
        .expect("the fixture config parses");
        (dir, cfg)
    }

    fn id(text: &str) -> EntryId {
        EntryId(text.to_string())
    }

    #[test]
    fn a_mark_is_kept_per_entry_until_it_is_settled_or_undone() {
        let (dir, cfg) = node("lifecycle");
        let (a, b) = (id("service-a"), id("service-b"));
        assert!(!unsettled(&cfg, &a), "no file: nothing to doubt");
        let mark = Mark::take(&cfg, &a).unwrap();
        assert!(!mark.was_unsettled());
        assert!(unsettled(&cfg, &a));
        assert!(!unsettled(&cfg, &b));
        let mode = fs::metadata(dir.join(BOOT_UNSETTLED_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
        // Dropped: kept, as a change that ended in doubt leaves it.
        drop(mark);
        assert!(unsettled(&cfg, &a));
        // A second change that undoes itself leaves the first one's doubt.
        let again = Mark::take(&cfg, &a).unwrap();
        assert!(again.was_unsettled());
        again.undo();
        assert!(unsettled(&cfg, &a));
        // One that settles takes it off; one that undoes itself from a settled entry leaves it settled.
        assert!(
            Mark::take(&cfg, &a).unwrap().settle(),
            "the settlement was written"
        );
        assert!(!unsettled(&cfg, &a));
        Mark::take(&cfg, &b).unwrap().undo();
        assert!(!unsettled(&cfg, &b));
        let text = fs::read_to_string(dir.join(BOOT_UNSETTLED_FILE)).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&text).unwrap(),
            serde_json::json!({"version": 1, "entries": {}, "unlisted": false})
        );
        // No temporary file is left behind.
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, vec![std::ffi::OsString::from(BOOT_UNSETTLED_FILE)]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_that_cannot_be_trusted_leaves_every_entry_unsettled_until_each_is_settled() {
        let (dir, cfg) = node("untrusted");
        let path = dir.join(BOOT_UNSETTLED_FILE);
        let (a, b) = (id("service-a"), id("service-b"));
        let good = r#"{"version":1,"entries":{},"unlisted":false}"#;
        let private = |text: &str, mode: u32| {
            let _ = fs::remove_file(&path);
            let _ = fs::remove_dir(&path);
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
        };
        private(good, 0o600);
        assert!(!unsettled(&cfg, &a));
        // Another mode than the writer's.
        private(good, 0o644);
        assert!(unsettled(&cfg, &a));
        // Text that is not the state, another version, a field it does not hold.
        for text in [
            "{",
            "",
            r#"{"version":2,"entries":{},"unlisted":false}"#,
            r#"{"version":1,"entries":{"service-a":"yes"}}"#,
            r#"{"version":1,"entries":{},"extra":1}"#,
            r#"{"version":1,"entries":{},"unlisted":false,"extra":1}"#,
            r#"{"entries":{},"unlisted":false}"#,
            r#"{"version":1,"unlisted":false}"#,
        ] {
            private(text, 0o600);
            assert!(unsettled(&cfg, &a), "{text}");
        }
        // Too large to be Arca's.
        private(&" ".repeat(MAX_BYTES as usize + 1), 0o600);
        assert!(unsettled(&cfg, &a));
        // A link, even to a good file.
        let target = dir.join("elsewhere.json");
        fs::write(&target, good).unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        fs::remove_file(&path).unwrap();
        symlink(&target, &path).unwrap();
        assert!(unsettled(&cfg, &a));
        // A directory, and a FIFO, which the read neither follows nor waits on.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(unsettled(&cfg, &a));
        fs::remove_dir(&path).unwrap();
        rustix::fs::mkfifoat(
            rustix::fs::CWD,
            &path,
            rustix::fs::Mode::from_raw_mode(0o600),
        )
        .unwrap();
        assert!(unsettled(&cfg, &a));
        fs::remove_file(&path).unwrap();

        // Written over, the doubt stays for every entry but the one settled since.
        private("{", 0o600);
        Mark::take(&cfg, &a).unwrap().settle();
        assert!(!unsettled(&cfg, &a));
        assert!(unsettled(&cfg, &b));
        assert!(unsettled(&cfg, &id("service-never-seen")));
        // An undo cannot settle what was in doubt before it.
        let mark = Mark::take(&cfg, &b).unwrap();
        assert!(mark.was_unsettled());
        mark.undo();
        assert!(unsettled(&cfg, &b));
        Mark::take(&cfg, &a).unwrap().undo();
        assert!(!unsettled(&cfg, &a));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&path).unwrap()).unwrap(),
            serde_json::json!({"version": 1, "entries": {"service-a": false}, "unlisted": true})
        );
        fs::remove_dir_all(dir).unwrap();
    }

    /// Astra round 5 #4: a version-1 file without `unlisted`, or listing one entry twice, is not trusted: every entry
    /// reads unsettled, and the next write keeps that doubt for every entry it does not settle.
    #[test]
    fn a_file_without_unlisted_or_with_an_entry_twice_is_not_trusted_and_its_doubt_is_kept() {
        let (dir, cfg) = node("strict");
        let path = dir.join(BOOT_UNSETTLED_FILE);
        let (a, b) = (id("service-a"), id("service-b"));
        for text in [
            // Without `unlisted`: the entries it does not list could have been in doubt.
            r#"{"version":1,"entries":{"service-a":false}}"#,
            // One entry twice, the last saying settled.
            r#"{"version":1,"entries":{"service-a":true,"service-a":false},"unlisted":false}"#,
            // Astra round 6 #2: the three fields by position, not by name.
            r#"[1,{},false]"#,
            r#"[1,{"service-a":false},false]"#,
            // A field twice, the last saying nothing is in doubt.
            r#"{"version":1,"entries":{},"unlisted":true,"unlisted":false}"#,
            r#"{"version":1,"entries":{"service-a":true},"entries":{},"unlisted":false}"#,
            r#"{"version":1,"version":1,"entries":{},"unlisted":false}"#,
            // Not an object at all.
            "1",
            "null",
            r#""version""#,
        ] {
            let _ = fs::remove_file(&path);
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(unsettled(&cfg, &a), "{text}");
            assert!(unsettled(&cfg, &b), "{text}");
            // The next write keeps the doubt for every entry but the one it changes.
            let mark = Mark::take(&cfg, &b).unwrap();
            assert!(mark.was_unsettled(), "{text}");
            mark.undo();
            assert!(unsettled(&cfg, &a), "{text}");
            assert!(unsettled(&cfg, &b), "{text}");
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&path).unwrap())
                    .unwrap(),
                serde_json::json!({"version": 1, "entries": {}, "unlisted": true}),
                "{text}"
            );
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// A record the reader would refuse as too large is never written: the mark fails, and the file is as it was.
    #[test]
    fn a_record_too_large_for_the_reader_is_never_written() {
        let (dir, cfg) = node("cap");
        let path = dir.join(BOOT_UNSETTLED_FILE);
        let long = "x".repeat(MAX_BYTES as usize);
        let before = r#"{"version":1,"entries":{},"unlisted":false}"#;
        fs::write(&path, before).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(Mark::take(&cfg, &id(&long)).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), before);
        assert!(!unsettled(&cfg, &id("service-a")));
        fs::remove_dir_all(dir).unwrap();
    }

    /// Astra round 6 M2: a settlement that could not be written says so, and the entry stays marked.
    #[test]
    fn a_settlement_that_cannot_be_written_says_so() {
        let (dir, cfg) = node("settle-fails");
        let path = dir.join(BOOT_UNSETTLED_FILE);
        let a = id("service-a");
        let mark = Mark::take(&cfg, &a).unwrap();
        // A directory where the file goes: the rename over it fails.
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(!mark.settle());
        assert!(unsettled(&cfg, &a));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_mark_that_cannot_be_written_is_an_error() {
        let (dir, cfg) = node("unwritable");
        // A directory where the file goes: the rename over it fails, and the change must not go on.
        fs::create_dir(dir.join(BOOT_UNSETTLED_FILE)).unwrap();
        assert!(Mark::take(&cfg, &id("service-a")).is_err());
        assert!(unsettled(&cfg, &id("service-a")));
        let names: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1, "no temporary file is left: {names:?}");
        fs::remove_dir_all(dir).unwrap();
    }
}
