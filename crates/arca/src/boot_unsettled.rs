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
//! The boot record may also hold `"resume": {"<entry id>": "<instance uuid>"}`, the services a boot-only retry or a
//! reconfigure stopped to empty `/run` and has not yet started again and verified ([`resume_live`]), each bound to the
//! instance it stopped: another instance under the name (the service removed and made again) is never started by it.
//! An older file has no such field and holds none; a node of an older version does not trust a file that has it, so it
//! keeps every entry unsettled. A `resume` that is not such a map, or that names one entry twice, makes the whole file
//! untrusted.
//!
//! A file that is there and is not a private (`0600`) regular file, cannot be read, is too large, does not parse, is not
//! one object (a positional array is refused), lacks a field, names one twice or lists an entry twice says nothing that
//! can be trusted: every entry reads unsettled. It is never written over: it may hold a start owed to any service, which
//! a file written in its place could not say, so a mark, a settlement, an obligation and a removal's retirement all fail
//! and the file stays as it is until an operator puts it right (docs/OPERATING.md says how). A file an older node wrote
//! over such a one says that doubt with `unlisted: true`, which every entry not listed takes, and lists each entry
//! settled since with `false`.

use std::collections::{BTreeMap, BTreeSet};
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

/// What one entry of a durable record holds, and what an entry the record does not list reads.
trait Listed: Sized + Clone + PartialEq + Serialize + serde::de::DeserializeOwned {
    /// What an entry that is not listed reads, given the record's `unlisted`.
    fn unlisted(unlisted: bool) -> Self;

    /// The state a whole file `text` of an older version this record replaced reads as: none but the pending-operation
    /// record's.
    fn legacy(_text: &str) -> Option<State<Self>> {
        None
    }
}

impl Listed for bool {
    fn unlisted(unlisted: bool) -> bool {
        unlisted
    }
}

/// The open targets of one entry ([`WRITE_OPEN_FILE`]): an entry not listed in a record that could not be trusted holds
/// [`ENTRY_WIDE`], every object of it.
impl Listed for BTreeSet<String> {
    fn unlisted(unlisted: bool) -> BTreeSet<String> {
        if unlisted {
            BTreeSet::from([ENTRY_WIDE.to_string()])
        } else {
            BTreeSet::new()
        }
    }
}

/// Read only from a JSON object with exactly these three named fields, each once (see its [`Deserialize`]); serde's
/// derived reader would also take a positional array such as `[1, {}, false]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct State<V> {
    version: u32,
    /// Each listed entry: for the boot record, `true` while its boot may not be its config, `false` when it was settled
    /// after a file that could not be trusted (only while `unlisted` is true); for the open-write record, the objects a
    /// write may still land on. An entry listed twice makes the whole file untrusted.
    entries: BTreeMap<String, V>,
    /// What an entry that is not listed reads: `false`, unless the file was replaced after it could not be trusted.
    /// Required: a file without it cannot say whether the entries it does not list were in doubt.
    unlisted: bool,
    /// The boot record's entries to be started again, each with the uuid of the instance that was stopped
    /// ([`resume_live`]). Optional, and written only when there is one.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    resume: BTreeMap<String, String>,
    /// The open-write record's carried effect watermarks, persisted atomically alongside `entries` so a failed
    /// `desired.json` save never lets a later retry or restart resurrect an operator-cleared target.
    #[serde(
        default,
        rename = "carriedThrough",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    carried_through: BTreeMap<String, u64>,
    /// The pending-operation record's instance UUID bindings, so an `InFlight` entry belonging to a different,
    /// already-removed incarnation never wedges its replacement while preserving uncertainty for matching/unknown UUIDs.
    #[serde(
        default,
        rename = "opUuids",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    op_uuids: BTreeMap<String, String>,
    /// The pending-operation record's Firecracker workspace-stop ownership stamps: present ONLY when a workspace Stop
    /// (or its recovery pass) itself created the current unbound `PendingOp::InFlight` entry from `PendingOp::None`,
    /// storing the workspace's `workspace_id`. Never set over a pre-existing unrelated/UUID-bound/stronger marker, and
    /// cleared whenever the entry leaves workspace-stop ownership.
    #[serde(
        default,
        rename = "workspaceStop",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    workspace_stop: BTreeMap<String, String>,
}

/// A map only: every field named, each once, none other. An array, a missing field, a field twice or an unknown one is
/// an error, so the file is not trusted.
impl<'de, V: Listed> Deserialize<'de> for State<V> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<State<V>, D::Error> {
        struct Entries<V>(BTreeMap<String, V>);
        impl<'de, V: Listed> Deserialize<'de> for Entries<V> {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Entries<V>, D::Error> {
                entries_once(deserializer).map(Entries)
            }
        }

        /// The `resume` / `opUuids` map, refusing an entry named twice as `entries` does: two bindings of one entry
        /// would read as whichever came last.
        struct StringMap(BTreeMap<String, String>);
        impl<'de> Deserialize<'de> for StringMap {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<StringMap, D::Error> {
                entries_once(deserializer).map(StringMap)
            }
        }

        /// The `carriedThrough` watermark map, refusing an entry named twice.
        struct WatermarkMap(BTreeMap<String, u64>);
        impl<'de> Deserialize<'de> for WatermarkMap {
            fn deserialize<D: Deserializer<'de>>(
                deserializer: D,
            ) -> Result<WatermarkMap, D::Error> {
                entries_once(deserializer).map(WatermarkMap)
            }
        }

        struct Fields<V>(std::marker::PhantomData<V>);
        impl<'de, V: Listed> serde::de::Visitor<'de> for Fields<V> {
            type Value = State<V>;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("an object with version, entries and unlisted, each once")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<State<V>, A::Error> {
                use serde::de::Error as _;
                let (
                    mut version,
                    mut entries,
                    mut unlisted,
                    mut resume,
                    mut carried_through,
                    mut op_uuids,
                    mut workspace_stop,
                ) = (None, None, None, None, None, None, None);
                while let Some(key) = map.next_key::<String>()? {
                    let twice = match key.as_str() {
                        "version" => version.replace(map.next_value::<u32>()?).is_some(),
                        "entries" => entries.replace(map.next_value::<Entries<V>>()?.0).is_some(),
                        "unlisted" => unlisted.replace(map.next_value::<bool>()?).is_some(),
                        "resume" => resume.replace(map.next_value::<StringMap>()?.0).is_some(),
                        "carriedThrough" => carried_through
                            .replace(map.next_value::<WatermarkMap>()?.0)
                            .is_some(),
                        "opUuids" => op_uuids.replace(map.next_value::<StringMap>()?.0).is_some(),
                        "workspaceStop" => workspace_stop
                            .replace(map.next_value::<StringMap>()?.0)
                            .is_some(),
                        _ => {
                            return Err(A::Error::unknown_field(
                                &key,
                                &[
                                    "version",
                                    "entries",
                                    "unlisted",
                                    "resume",
                                    "carriedThrough",
                                    "opUuids",
                                    "workspaceStop",
                                ],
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
                    resume: resume.unwrap_or_default(),
                    carried_through: carried_through.unwrap_or_default(),
                    op_uuids: op_uuids.unwrap_or_default(),
                    workspace_stop: workspace_stop.unwrap_or_default(),
                })
            }
        }
        deserializer.deserialize_map(Fields(std::marker::PhantomData))
    }
}

/// The `entries` map, refusing an entry id that comes twice: serde's own map keeps the last value, so two contradicting
/// marks for one entry would read as whichever came last.
fn entries_once<'de, D: Deserializer<'de>, V: serde::de::DeserializeOwned>(
    deserializer: D,
) -> Result<BTreeMap<String, V>, D::Error> {
    struct Once<V>(std::marker::PhantomData<V>);
    impl<'de, V: serde::de::DeserializeOwned> serde::de::Visitor<'de> for Once<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("a map of entry ids to their marks, each id once")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            let mut entries = BTreeMap::new();
            while let Some((entry, mark)) = map.next_entry::<String, V>()? {
                if entries.insert(entry, mark).is_some() {
                    return Err(serde::de::Error::custom("an entry is listed twice"));
                }
            }
            Ok(entries)
        }
    }
    deserializer.deserialize_map(Once(std::marker::PhantomData))
}

impl<V: Listed> State<V> {
    fn empty(version: u32, unlisted: bool) -> State<V> {
        State {
            version,
            entries: BTreeMap::new(),
            unlisted,
            resume: BTreeMap::new(),
            carried_through: BTreeMap::new(),
            op_uuids: BTreeMap::new(),
            workspace_stop: BTreeMap::new(),
        }
    }

    fn of(&self, entry: &str) -> V {
        self.entries
            .get(entry)
            .cloned()
            .unwrap_or_else(|| V::unlisted(self.unlisted))
    }

    fn set(&mut self, entry: &str, mark: V) {
        if mark == V::unlisted(self.unlisted) {
            self.entries.remove(entry);
        } else {
            self.entries.insert(entry.to_string(), mark);
        }
    }
}

/// What the file says, read once.
enum Read<V> {
    /// No file: no change was ever left unsettled.
    Absent,
    Trusted(State<V>),
    /// There, and not to be trusted.
    Untrusted,
}

impl<V: Listed> Read<V> {
    /// What `entry` reads: no file is the unlisted value of a trusted file, one that cannot be trusted the doubt.
    fn of(self, entry: &str) -> V {
        match self {
            Read::Absent => V::unlisted(false),
            Read::Trusted(state) => state.of(entry),
            Read::Untrusted => V::unlisted(true),
        }
    }
}

fn path_in(dir: &Path) -> PathBuf {
    dir.join(BOOT_UNSETTLED_FILE)
}

/// The objects of each service a write of which may still land, whichever call made it and whatever later calls found:
/// one durable file in the state directory, kept the same way as [`BOOT_UNSETTLED_FILE`], its entries lists of
/// [`target_key`]s (`{"version": 2, "entries": {"<entry id>": ["instance/<project>//<name>"]}, "unlisted": false}`).
/// A call that ends with a write whose outcome is not known lists the objects it may land on here, so a later call
/// that writes nothing of its own, or writes other objects only, never takes that write for ended ([`carried_open`]).
pub const WRITE_OPEN_FILE: &str = "service-write-open.json";

/// The open-write record's version: a version-1 record, which held one flag per entry, is not trusted.
const WRITE_OPEN_VERSION: u32 = 2;

/// The target standing for every object of an entry: an entry whose open objects could not be told (a journal that
/// stopped, a kernel that could not be read, a record that could not be trusted). Only a later call that rewrote every
/// object of the entry, converged, takes it off.
pub(crate) const ENTRY_WIDE: &str = "*";

/// The canonical name of one object a write may land on: its kind, project, parent and name, never its uuid (a write
/// names the object by name, under the `If-Match` of the object it read).
pub(crate) fn target_key(object: &arca_kernel::ownership::ObjectRef) -> String {
    let kind = serde_json::to_value(object.kind)
        .ok()
        .and_then(|kind| kind.as_str().map(str::to_string))
        .unwrap_or_else(|| format!("{:?}", object.kind).to_lowercase());
    format!(
        "{kind}/{}/{}/{}",
        object.project,
        object.parent.as_deref().unwrap_or(""),
        object.name
    )
}

/// Whether a later converged write of the same object proves an earlier open write to `target` can no longer land.
/// Only an instance's: Incus sends an instance PATCH under its `If-Match` and serializes it with the instance's other
/// operations. Incus 7.6 checks a network ACL's ETag before it applies the update and writes the database without
/// that ETag, so an earlier ACL PATCH that passed its check may still commit after a later one: an open ACL target, or
/// one of any other kind, stays open.
pub(crate) fn supersedable(target: &str) -> bool {
    target.starts_with("instance/")
}

/// The objects left open at a call's end: each of `held` (what earlier calls left open) is kept unless the call's own
/// converged write superseded it ([`supersedable`] and in `written`), [`ENTRY_WIDE`] only when `every` object of the
/// entry was written anew (`every` says nothing of a named target), and every object of `open_now` is added.
pub(crate) fn left_open(
    held: &BTreeSet<String>,
    written: &BTreeSet<String>,
    every: bool,
    open_now: &BTreeSet<String>,
) -> BTreeSet<String> {
    held.iter()
        .filter(|target| {
            if target.as_str() == ENTRY_WIDE {
                !every
            } else {
                !(supersedable(target) && written.contains(*target))
            }
        })
        .chain(open_now.iter())
        .cloned()
        .collect()
}

/// The objects an earlier call left a write to `entry` open on. No file is none; a file that cannot be trusted is
/// [`ENTRY_WIDE`] for every entry.
pub(crate) fn open_targets(cfg: &NodeConfig, entry: &EntryId) -> BTreeSet<String> {
    read::<BTreeSet<String>>(&cfg.state_dir.join(WRITE_OPEN_FILE), WRITE_OPEN_VERSION).of(&entry.0)
}

/// Whether an earlier call left a write to `entry` whose outcome is not known, on any of its objects.
pub(crate) fn carried_open(cfg: &NodeConfig, entry: &EntryId) -> bool {
    !open_targets(cfg, entry).is_empty()
}

/// The carried effect watermark recorded in [`WRITE_OPEN_FILE`] for `entry`, or `0` if absent/untrusted.
pub(crate) fn carried_watermark(state_dir: &Path, entry: &EntryId) -> u64 {
    match read::<BTreeSet<String>>(&state_dir.join(WRITE_OPEN_FILE), WRITE_OPEN_VERSION) {
        Read::Trusted(state) => state.carried_through.get(&entry.0).copied().unwrap_or(0),
        Read::Absent | Read::Untrusted => 0,
    }
}

/// Every carried effect watermark recorded in [`WRITE_OPEN_FILE`], for reconciling into `desired.json`.
pub(crate) fn all_carried_watermarks(state_dir: &Path) -> BTreeMap<EntryId, u64> {
    match read::<BTreeSet<String>>(&state_dir.join(WRITE_OPEN_FILE), WRITE_OPEN_VERSION) {
        Read::Trusted(state) => state
            .carried_through
            .into_iter()
            .map(|(entry, through)| (EntryId(entry), through))
            .collect(),
        Read::Absent | Read::Untrusted => BTreeMap::new(),
    }
}

/// Changes the objects `entry` holds open by `change`, under the one writer gate: a call adds the objects its own
/// write may still land on, and takes off those a later write of its own superseded (an Incus config PATCH is sent
/// under the `If-Match` of the read it was checked against, so one that has not landed can no longer land once a later
/// write changed that object; a write to another object supersedes nothing). Returns the objects left open. Nothing is
/// written when nothing changes; an error leaves the file as it was.
pub(crate) fn change_open(
    cfg: &NodeConfig,
    entry: &EntryId,
    change: impl FnOnce(&BTreeSet<String>) -> BTreeSet<String>,
) -> std::io::Result<BTreeSet<String>> {
    change_open_in_with_watermark(&cfg.state_dir, entry, None, change)
}

/// [`change_open`], atomically advancing `carriedThrough[entry]` to at least `through` in the same file replacement.
pub(crate) fn change_open_with_watermark(
    cfg: &NodeConfig,
    entry: &EntryId,
    through: Option<u64>,
    change: impl FnOnce(&BTreeSet<String>) -> BTreeSet<String>,
) -> std::io::Result<BTreeSet<String>> {
    change_open_in_with_watermark(&cfg.state_dir, entry, through, change)
}

/// [`change_open`] in the state directory `state_dir`: what the kernel uses, which holds no node config.
#[allow(dead_code)]
pub(crate) fn change_open_in(
    state_dir: &Path,
    entry: &EntryId,
    change: impl FnOnce(&BTreeSet<String>) -> BTreeSet<String>,
) -> std::io::Result<BTreeSet<String>> {
    change_open_in_with_watermark(state_dir, entry, None, change)
}

/// [`change_open_in`], atomically advancing `carriedThrough[entry]` to at least `through` in the same file replacement.
pub(crate) fn change_open_in_with_watermark(
    state_dir: &Path,
    entry: &EntryId,
    through: Option<u64>,
    change: impl FnOnce(&BTreeSet<String>) -> BTreeSet<String>,
) -> std::io::Result<BTreeSet<String>> {
    let _gate = gate();
    let path = state_dir.join(WRITE_OPEN_FILE);
    let mut state = match read::<BTreeSet<String>>(&path, WRITE_OPEN_VERSION) {
        Read::Absent => State::empty(WRITE_OPEN_VERSION, false),
        Read::Trusted(state) => state,
        Read::Untrusted => State::empty(WRITE_OPEN_VERSION, true),
    };
    let before = state.of(&entry.0);
    let after = change(&before);
    let prev_mark = state.carried_through.get(&entry.0).copied().unwrap_or(0);
    let next_mark = through.map_or(prev_mark, |through| prev_mark.max(through));
    let mark_changed = next_mark > prev_mark;
    if after != before || mark_changed || (!path.exists() && (!after.is_empty() || next_mark > 0)) {
        state.set(&entry.0, after.clone());
        if next_mark > 0 {
            state.carried_through.insert(entry.0.clone(), next_mark);
        }
        write(state_dir, WRITE_OPEN_FILE, &path, &state)?;
    }
    Ok(after)
}

/// Reads the file without following a link or blocking on a FIFO, and judges it by the descriptor it opened: a regular
/// file, mode `0600`, at most [`MAX_BYTES`], whose whole text is the state at `version`.
fn read<V: Listed>(path: &Path, version: u32) -> Read<V> {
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
    match serde_json::from_str::<State<V>>(&text) {
        Ok(state) if state.version == version => Read::Trusted(state),
        _ => V::legacy(&text).map_or(Read::Untrusted, Read::Trusted),
    }
}

/// Whether the service `entry` may run a boot that is not its config. No file is `false`; a file that cannot be trusted
/// is `true` for every entry.
pub fn unsettled(cfg: &NodeConfig, entry: &EntryId) -> bool {
    read::<bool>(&path_in(&cfg.state_dir), VERSION).of(&entry.0)
}

/// Whether the service `entry`, whose instance is `uuid`, was stopped by a boot-only retry or a reconfigure to empty its
/// `/run` and not started again and verified since (Arca stopped in between, the start failed, or the service did not
/// come back healthy): a later retry that finds that same instance stopped starts it and checks its health before it
/// settles, and an owner's stop takes it off. An obligation bound to another instance (the service removed and made
/// again under its name) is not this one's. No file holds none; a file that cannot be read or trusted is an error, so
/// a caller never takes an obligation it cannot read for one that is not there.
pub(crate) fn resume_live(cfg: &NodeConfig, entry: &EntryId, uuid: &str) -> std::io::Result<bool> {
    match read::<bool>(&path_in(&cfg.state_dir), VERSION) {
        Read::Absent => Ok(false),
        Read::Trusted(state) => Ok(state.resume.get(&entry.0).map(String::as_str) == Some(uuid)),
        Read::Untrusted => Err(untrusted()),
    }
}

fn untrusted() -> std::io::Error {
    std::io::Error::other("the boot record cannot be read or trusted")
}

/// The boot record to change and write back whole: `None` when there is no file. One that cannot be read or trusted is
/// an error and is never written over: it may hold a start owed to any service ([`resume_live`]), which a file written
/// in its place could not say, so writing over it would drop another service's obligation for good. It stays as it is
/// until an operator puts it right.
fn boot_state(path: &Path) -> std::io::Result<Option<State<bool>>> {
    match read::<bool>(path, VERSION) {
        Read::Absent => Ok(None),
        Read::Trusted(state) => Ok(Some(state)),
        Read::Untrusted => Err(untrusted()),
    }
}

/// Unconditionally validates that the boot record is trusted (or absent) and that `state_dir` accepts durable atomic
/// replacement plus parent-directory sync BEFORE a stop sends anything, without erasing any owed `resume` UUID yet.
/// Fails closed on an untrusted boot record, read-only `state_dir` (`0500`), or unreadable `state_dir` (`0300`), even
/// when `resume` is empty or the boot record does not yet exist.
pub(crate) fn preflight_stop(cfg: &NodeConfig) -> std::io::Result<()> {
    let _gate = gate();
    let path = path_in(&cfg.state_dir);
    let state = boot_state(&path)?.unwrap_or_else(|| State::empty(VERSION, false));
    write(&cfg.state_dir, BOOT_UNSETTLED_FILE, &path, &state)
}

/// Failure from [`take_resume_live`], distinguishing clean pre-send refusals (where any prior owed
/// `resume` binding is still durably on disk) from an ambiguous publication where `fs::rename`
/// already removed an owed UUID from the visible boot record, parent `dir_fd.sync_all()` failed,
/// AND immediately restoring that prior state also failed.
#[derive(Debug)]
pub(crate) struct TakeResumeError {
    pub(crate) error: std::io::Error,
    /// `true` when `fs::rename` already replaced the visible boot record without an owed `resume`
    /// UUID and immediately restoring the prior state also failed. Callers MUST keep `op_pending`
    /// fail-closed (`PendingOp::InFlight`) rather than restoring it to empty.
    pub(crate) ambiguous_publication: bool,
}

impl std::fmt::Display for TakeResumeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.error)
    }
}

/// Removes and returns any start owed to `entry` ([`resume_live`]) in one durable write immediately before a stop is
/// sent (or recorded as already stopped). Always writes and syncs the boot record — even when `resume` is empty or no
/// boot record existed yet — so a read-only (`0500`) or unreadable (`0300`) state directory refuses before any stop is
/// sent. Returns `Ok(None)` when no start was owed, `Ok(Some(uuid))` once the owed start has been durably cleared on
/// disk, or `Err(TakeResumeError)` if the boot record cannot be read, trusted or written.
///
/// If `fs::rename` already replaced the visible file (removing an owed UUID) and the subsequent parent
/// `dir_fd.sync_all()` fails:
/// 1. Immediately attempts to durably restore the prior boot state (with the owed UUID back on disk). On a transient
///    single `EIO`, the restore succeeds cleanly and returns `ambiguous_publication: false`.
/// 2. If restoring the prior state also fails, returns `ambiguous_publication: true` so the caller keeps
///    `PendingOp::InFlight` fail-closed rather than clearing it back to empty.
pub(crate) fn take_resume_live(
    cfg: &NodeConfig,
    entry: &EntryId,
) -> Result<Option<String>, TakeResumeError> {
    let _gate = gate();
    let path = path_in(&cfg.state_dir);
    let prior = boot_state(&path).map_err(|error| TakeResumeError {
        error,
        ambiguous_publication: false,
    })?;
    let mut next = prior
        .clone()
        .unwrap_or_else(|| State::empty(VERSION, false));
    let prev = next.resume.remove(&entry.0);
    match write_checked(&cfg.state_dir, BOOT_UNSETTLED_FILE, &path, &next) {
        Ok(()) => Ok(prev),
        Err(WriteError::BeforeRename(error)) => Err(TakeResumeError {
            error,
            ambiguous_publication: false,
        }),
        Err(WriteError::AfterRenameSync(error)) => {
            if prev.is_some() {
                let restored_state = prior.expect("prev came from prior state");
                let restored =
                    write_checked(&cfg.state_dir, BOOT_UNSETTLED_FILE, &path, &restored_state)
                        .is_ok();
                return Err(TakeResumeError {
                    error,
                    ambiguous_publication: !restored,
                });
            }
            Err(TakeResumeError {
                error,
                ambiguous_publication: false,
            })
        }
    }
}

/// Binds `entry` to be started again on its instance `uuid` ([`resume_live`]), or takes it off (`None`), keeping every
/// other entry and mark. A file that cannot be read or trusted is never written over here and is an error either way:
/// an obligation that cannot be read is never told as taken off.
pub(crate) fn set_resume_live(
    cfg: &NodeConfig,
    entry: &EntryId,
    uuid: Option<&str>,
) -> std::io::Result<()> {
    let _gate = gate();
    let path = path_in(&cfg.state_dir);
    let mut state = match boot_state(&path)? {
        None if uuid.is_none() => return Ok(()),
        None => State::empty(VERSION, false),
        Some(state) => state,
    };
    let changed = match uuid {
        Some(uuid) => {
            state
                .resume
                .insert(entry.0.clone(), uuid.to_string())
                .as_deref()
                != Some(uuid)
        }
        None => state.resume.remove(&entry.0).is_some(),
    };
    if changed {
        write(&cfg.state_dir, BOOT_UNSETTLED_FILE, &path, &state)?;
    }
    Ok(())
}

/// Retires what the boot record holds of `entry` once its service is gone (removed): its unsettled mark and any start
/// left to make. A service made again under the name starts from its own create, never from the old one's record. A
/// record that cannot be trusted is never written over ([`boot_state`]): an error, and the file stays as it is.
pub(crate) fn retire(cfg: &NodeConfig, entry: &EntryId) -> std::io::Result<()> {
    let _gate = gate();
    let path = path_in(&cfg.state_dir);
    let Some(mut state) = boot_state(&path)? else {
        return Ok(());
    };
    let before = (state.of(&entry.0), state.resume.contains_key(&entry.0));
    state.set(&entry.0, false);
    state.resume.remove(&entry.0);
    if before != (false, false) {
        write(&cfg.state_dir, BOOT_UNSETTLED_FILE, &path, &state)?;
    }
    Ok(())
}

/// Retires every entry in [`BOOT_UNSETTLED_FILE`] matching `prefix` plus every explicitly tracked `removed` service id
/// (used once every instance of a removed tenant is verified absent, including across an ACL-only retry). Always settles
/// through the default-aware [`State::set`] and clears `resume`, preserving explicit `false` exceptions when
/// `unlisted == true`.
pub(crate) fn retire_tenant_boot(
    cfg: &NodeConfig,
    prefix: &str,
    removed: &[EntryId],
) -> std::io::Result<()> {
    let _gate = gate();
    let path = path_in(&cfg.state_dir);
    let Some(mut state) = boot_state(&path)? else {
        return Ok(());
    };
    let mut keys: BTreeSet<String> = state
        .entries
        .keys()
        .chain(state.resume.keys())
        .filter(|id| id.starts_with(prefix))
        .cloned()
        .collect();
    for id in removed {
        keys.insert(id.0.clone());
    }
    let mut changed = false;
    for key in keys {
        let before = (state.of(&key), state.resume.contains_key(&key));
        state.set(&key, false);
        state.resume.remove(&key);
        if before != (false, false) {
            changed = true;
        }
    }
    if changed {
        write(&cfg.state_dir, BOOT_UNSETTLED_FILE, &path, &state)?;
    }
    Ok(())
}

/// Retires what [`OP_PENDING_FILE`] holds of `entry` once its service was removed, its instance deleted, at `now_ms`.
/// The entry is keyed by the service's name, which a service made again under it reuses: an operation listed in flight
/// ([`PendingOp::InFlight`], no time of its send known, which no empty listing ends) would wedge every stop of that
/// replacement for good. It is bound to the removal instead: [`PendingOp::Unacknowledged`] from `now_ms`, so a send that
/// may still reach Incus under the name is still waited for, until Incus's empty listing [`UNACKED_SETTLE_MS`] after the
/// removal proves it ended. One registered or unacknowledged keeps what it says. A record that cannot be trusted is never
/// written over: an error, and every entry in it stays as it reads.
pub(crate) fn retire_pending(
    cfg: &NodeConfig,
    entry: &EntryId,
    now_ms: u64,
) -> std::io::Result<()> {
    let _gate = gate();
    let path = cfg.state_dir.join(OP_PENDING_FILE);
    let mut state = match read::<PendingOp>(&path, OP_PENDING_VERSION) {
        Read::Absent => return Ok(()),
        Read::Trusted(state) => state,
        Read::Untrusted => {
            return Err(std::io::Error::other(
                "the pending-operation record cannot be trusted",
            ));
        }
    };
    if state.of(&entry.0) != PendingOp::InFlight {
        return Ok(());
    }
    state.set(&entry.0, PendingOp::Unacknowledged { since_ms: now_ms });
    state.op_uuids.remove(&entry.0);
    state.workspace_stop.remove(&entry.0);
    write(&cfg.state_dir, OP_PENDING_FILE, &path, &state)
}

/// Retires every effective [`PendingOp::InFlight`] entry in [`OP_PENDING_FILE`] matching `prefix` or listed in
/// `removed` (binding each to `now_ms` as [`PendingOp::Unacknowledged`], including entries that inherit `InFlight` via
/// `unlisted == true` in v1 or v2 records), used once all instances of a removed tenant are verified absent so an
/// ACL-only retry never strands an implicit or explicit `InFlight` marker.
pub(crate) fn retire_tenant_pending(
    cfg: &NodeConfig,
    prefix: &str,
    removed: &[EntryId],
    now_ms: u64,
) -> std::io::Result<()> {
    let _gate = gate();
    let path = cfg.state_dir.join(OP_PENDING_FILE);
    let mut state = match read::<PendingOp>(&path, OP_PENDING_VERSION) {
        Read::Absent => return Ok(()),
        Read::Trusted(state) => state,
        Read::Untrusted => {
            return Err(std::io::Error::other(
                "the pending-operation record cannot be trusted",
            ));
        }
    };
    let mut keys: BTreeSet<String> = state
        .entries
        .keys()
        .filter(|id| id.starts_with(prefix))
        .cloned()
        .collect();
    for id in removed {
        keys.insert(id.0.clone());
    }
    let mut changed = false;
    for key in keys {
        if state.of(&key) == PendingOp::InFlight {
            state.set(&key, PendingOp::Unacknowledged { since_ms: now_ms });
            state.op_uuids.remove(&key);
            state.workspace_stop.remove(&key);
            changed = true;
        }
    }
    if !changed {
        return Ok(());
    }
    write(&cfg.state_dir, OP_PENDING_FILE, &path, &state)
}

/// Durable record of service entry IDs being retired by an in-progress tenant teardown so partial removals (e.g.
/// ACL-only retries or temporary state-file errors) never lose the exact removed service IDs before retirement succeeds.
pub const TENANT_TEARDOWN_FILE: &str = "tenant-teardown.json";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct TenantTeardown {
    version: u32,
    tenants: BTreeMap<String, BTreeSet<String>>,
}

fn read_tenant_teardown(path: &Path) -> std::io::Result<Option<TenantTeardown>> {
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(path)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let meta = file.metadata()?;
    if !meta.is_file() || meta.permissions().mode() & 0o777 != 0o600 || meta.len() > MAX_BYTES {
        return Err(std::io::Error::other(
            "the tenant teardown record cannot be trusted",
        ));
    }
    let mut text = String::new();
    file.take(MAX_BYTES + 1).read_to_string(&mut text)?;
    if text.len() as u64 > MAX_BYTES {
        return Err(std::io::Error::other(
            "the tenant teardown record is too large",
        ));
    }
    let parsed: TenantTeardown = serde_json::from_str(&text)
        .map_err(|_| std::io::Error::other("the tenant teardown record cannot be parsed"))?;
    if parsed.version != VERSION {
        return Err(std::io::Error::other(
            "the tenant teardown record has an unknown version",
        ));
    }
    Ok(Some(parsed))
}

/// Merges `entries` into the durable teardown list for `tenant_id` and returns the full set of tracked service entry IDs
/// for `tenant_id`. Fails closed if an existing teardown record cannot be read, trusted or updated.
pub(crate) fn record_tenant_teardown(
    cfg: &NodeConfig,
    tenant_id: &str,
    entries: &[EntryId],
) -> std::io::Result<BTreeSet<EntryId>> {
    let _gate = gate();
    let path = cfg.state_dir.join(TENANT_TEARDOWN_FILE);
    let mut state = read_tenant_teardown(&path)?.unwrap_or(TenantTeardown {
        version: VERSION,
        tenants: BTreeMap::new(),
    });
    let mut changed = false;
    if !entries.is_empty() {
        let tracked = state.tenants.entry(tenant_id.to_string()).or_default();
        for entry in entries {
            if tracked.insert(entry.0.clone()) {
                changed = true;
            }
        }
    }
    if changed {
        let bytes = serde_json::to_vec(&state).map_err(std::io::Error::other)?;
        write_bytes(&cfg.state_dir, TENANT_TEARDOWN_FILE, &path, &bytes)?;
    }
    Ok(state
        .tenants
        .get(tenant_id)
        .into_iter()
        .flatten()
        .cloned()
        .map(EntryId)
        .collect())
}

/// Removes `tenant_id` from the durable teardown list once all of its service retirements and project deletion have
/// succeeded. Removes the file when no tenants remain tracked.
pub(crate) fn clear_tenant_teardown(cfg: &NodeConfig, tenant_id: &str) -> std::io::Result<()> {
    let _gate = gate();
    let path = cfg.state_dir.join(TENANT_TEARDOWN_FILE);
    let Some(mut state) = read_tenant_teardown(&path)? else {
        return Ok(());
    };
    if state.tenants.remove(tenant_id).is_none() {
        return Ok(());
    }
    if state.tenants.is_empty() {
        let dir_fd = open_dir_for_sync(&cfg.state_dir)?;
        match fs::remove_file(&path) {
            Ok(()) => dir_fd.sync_all(),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    } else {
        let bytes = serde_json::to_vec(&state).map_err(std::io::Error::other)?;
        write_bytes(&cfg.state_dir, TENANT_TEARDOWN_FILE, &path, &bytes)
    }
}

/// The services whose running root may not be the image their record names: one durable file in the state directory,
/// kept the same way as [`BOOT_UNSETTLED_FILE`] and in its form. A digest rebuild marks it before its first write, and
/// only a rebuild confirmed done and healthy (or one that never reached the instance) takes it off; a config change
/// (`service_reconfigure`) never does. While it is marked, no "already runs this digest" shortcut is taken and a
/// rollback never claims the image from before was put back.
pub const IMAGE_UNSETTLED_FILE: &str = "service-image-unsettled.json";

/// The services a start, stop, restart or rebuild of which Incus may still be running: one durable file in the state
/// directory, kept the same way as [`BOOT_UNSETTLED_FILE`], its entries [`PendingOp`]s
/// (`{"version": 2, "entries": {"<entry id>": {"kind": "unacknowledged", "sinceMs": 0}}, "unlisted": false}`).
/// An update or a reconfigure lists the service as [`PendingOp::InFlight`] before it sends each of them (the forward
/// stop, rebuild and start, the rollback's rebuild and the old version's start, a key's or a reconfigure's restart, and
/// each recovery start), and sends nothing when the listing cannot be saved, so neither a crash nor a lost answer loses
/// it. Once the answer is in, a definite end (done, never sent, or Incus's own refusal) takes it off, an operation Incus
/// registered is [`PendingOp::Registered`], and a lost answer is [`PendingOp::Unacknowledged`] from then. A later
/// direct update or reconfigure goes on only once [`PendingOp::settled_by_empty_listing`] says Incus's empty listing
/// proves it ended.
pub const OP_PENDING_FILE: &str = "service-op-pending.json";

/// The pending-operation record's version: a version-1 record, which held one flag per entry, is not trusted.
const OP_PENDING_VERSION: u32 = 2;

/// How long after a request whose answer was lost Incus's empty operations listing is believed: Incus does work
/// (pulling an image, checking the instance) before it registers a rebuild or a start, so a listing read sooner may
/// come before the operation is there.
pub const UNACKED_SETTLE_MS: u64 = 30_000;

/// What one service's entry in [`OP_PENDING_FILE`] says of an operation Incus may still run on its instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PendingOp {
    /// Nothing sent is still open.
    None,
    /// Incus registered the operation (its id was read) and the wait on it stopped before its end: it has ended once
    /// Incus lists no operation on the instance.
    Registered,
    /// Saved before the request is sent, and kept until its answer is in: a crash, or a listing that could not be
    /// changed once the answer was in, leaves it. No time of the send is known, so no empty listing ever proves its
    /// end: a later update waits until an operator, once Incus is confirmed idle, takes it off.
    InFlight,
    /// The request was sent, its answer was lost, and no answer naming an operation was read: Incus may not have
    /// registered it yet. `since_ms` is read once the send returned, so the window is measured from after the lost
    /// answer. An empty listing proves its end only from [`UNACKED_SETTLE_MS`] after `since_ms`.
    Unacknowledged {
        #[serde(rename = "sinceMs")]
        since_ms: u64,
    },
}

impl PendingOp {
    /// Whether Incus listing no operation on the instance at `now_ms` proves this one ended. An empty listing says what
    /// Incus had registered at the instant it was read: an operation in flight never ends by it.
    pub fn settled_by_empty_listing(self, now_ms: u64) -> bool {
        match self {
            PendingOp::None | PendingOp::Registered => true,
            PendingOp::InFlight => false,
            PendingOp::Unacknowledged { since_ms } => {
                now_ms >= since_ms.saturating_add(UNACKED_SETTLE_MS)
            }
        }
    }
}

/// A record that could not be read or trusted (an I/O error, a damaged file) may have held an operation of any entry in
/// flight, whose send no time is known of: no empty listing ends it ([`PendingOp::InFlight`]).
impl Listed for PendingOp {
    fn unlisted(unlisted: bool) -> PendingOp {
        if unlisted {
            PendingOp::InFlight
        } else {
            PendingOp::None
        }
    }

    /// A whole version-1 record, which held one flag per entry: its writer also set the flag for a request whose answer
    /// was lost before Incus named an operation, so no flag proves one was registered. Each flagged entry is
    /// [`PendingOp::InFlight`], which no empty listing ends; an explicit `false` was a clear, and stays one
    /// ([`PendingOp::None`]) whatever the record's `unlisted` says; an entry it does not list reads as `unlisted` says.
    fn legacy(text: &str) -> Option<State<PendingOp>> {
        let old = serde_json::from_str::<State<bool>>(text)
            .ok()
            .filter(|old| old.version == VERSION)?;
        Some(State {
            version: OP_PENDING_VERSION,
            entries: old
                .entries
                .into_iter()
                .map(|(entry, held)| {
                    let op = if held {
                        PendingOp::InFlight
                    } else {
                        PendingOp::None
                    };
                    (entry, op)
                })
                .collect(),
            unlisted: old.unlisted,
            resume: BTreeMap::new(),
            carried_through: BTreeMap::new(),
            op_uuids: BTreeMap::new(),
            workspace_stop: BTreeMap::new(),
        })
    }
}

/// Whether the service `entry` may run another root than its record's image. No file is `false`; a file that cannot be
/// trusted is `true` for every entry.
pub(crate) fn image_unsettled(cfg: &NodeConfig, entry: &EntryId) -> bool {
    read::<bool>(&cfg.state_dir.join(IMAGE_UNSETTLED_FILE), VERSION).of(&entry.0)
}

/// Whether the service `entry` may run a boot that is not its config ([`unsettled`]) or a root that is not its record's
/// image ([`image_unsettled`]): what a live replica's KV verdict reads, so a root still in doubt after a reconfigure
/// settled the boot never counts as verified.
pub(crate) fn boot_or_image_unsettled(cfg: &NodeConfig, entry: &EntryId) -> bool {
    unsettled(cfg, entry) || image_unsettled(cfg, entry)
}

/// Marks `entry`'s root unsettled (`true`) or takes the mark off. Returns what it read before.
pub(crate) fn set_image_unsettled(
    cfg: &NodeConfig,
    entry: &EntryId,
    unsettled: bool,
) -> std::io::Result<bool> {
    set_in(
        &cfg.state_dir,
        IMAGE_UNSETTLED_FILE,
        VERSION,
        &entry.0,
        unsettled,
    )
}

/// What operation of the service `entry` Incus may still be running. No file is [`PendingOp::None`]; a file that cannot
/// be read or trusted is [`PendingOp::InFlight`] for every entry, and a version-1 record [`PendingOp::InFlight`] for
/// each entry it flags.
pub(crate) fn op_pending(cfg: &NodeConfig, entry: &EntryId) -> PendingOp {
    op_pending_entry(cfg, entry).0
}

/// Both the pending operation and any bound instance UUID recorded for `entry` in [`OP_PENDING_FILE`].
/// A file that cannot be read or trusted reads `(PendingOp::InFlight, None)` (fail-closed).
pub(crate) fn op_pending_entry(cfg: &NodeConfig, entry: &EntryId) -> (PendingOp, Option<String>) {
    match read::<PendingOp>(&cfg.state_dir.join(OP_PENDING_FILE), OP_PENDING_VERSION) {
        Read::Absent => (PendingOp::None, None),
        Read::Trusted(state) => {
            let op = state.of(&entry.0);
            let uuid = if op == PendingOp::None {
                None
            } else {
                state.op_uuids.get(&entry.0).cloned()
            };
            (op, uuid)
        }
        Read::Untrusted => (PendingOp::InFlight, None),
    }
}

/// Whether `op` is an [`PendingOp::InFlight`] entry explicitly bound to a different, already-replaced incarnation
/// than `live_uuid`: such an entry does not permanently wedge the new occupant once Incus lists no live operations,
/// while matching or unknown UUIDs remain fail-closed.
pub(crate) fn is_stale_incarnation_in_flight(
    op: PendingOp,
    pending_uuid: Option<&str>,
    live_uuid: Option<&str>,
) -> bool {
    op == PendingOp::InFlight && matches!((pending_uuid, live_uuid), (Some(p), Some(l)) if p != l)
}

/// Lists `entry` as holding `pending`, or takes it off ([`PendingOp::None`]). Returns what it read before.
#[cfg(test)]
pub(crate) fn set_op_pending(
    cfg: &NodeConfig,
    entry: &EntryId,
    pending: PendingOp,
) -> std::io::Result<PendingOp> {
    set_op_pending_for(cfg, entry, pending, None)
}

/// Lists `entry` as holding `pending` bound to `uuid` (or clears both on [`PendingOp::None`]).
/// Refuses to overwrite an untrusted record (fail-closed).
pub(crate) fn set_op_pending_for(
    cfg: &NodeConfig,
    entry: &EntryId,
    pending: PendingOp,
    uuid: Option<&str>,
) -> std::io::Result<PendingOp> {
    let _gate = gate();
    let path = cfg.state_dir.join(OP_PENDING_FILE);
    let mut state = match read::<PendingOp>(&path, OP_PENDING_VERSION) {
        Read::Absent => State::empty(OP_PENDING_VERSION, false),
        Read::Trusted(state) => state,
        Read::Untrusted => {
            return Err(std::io::Error::other(
                "the pending-operation record cannot be trusted",
            ));
        }
    };
    let before = state.of(&entry.0);
    state.set(&entry.0, pending);
    state.workspace_stop.remove(&entry.0);
    if pending == PendingOp::None {
        state.op_uuids.remove(&entry.0);
    } else if let Some(uuid) = uuid {
        state.op_uuids.insert(entry.0.clone(), uuid.to_string());
    } else {
        state.op_uuids.remove(&entry.0);
    }
    write(&cfg.state_dir, OP_PENDING_FILE, &path, &state)?;
    Ok(before)
}

/// Publishes `next` fail-closed under `gate()`. If `fs::rename` already made `next` visible on disk and the
/// subsequent parent `dir_fd.sync_all()` fails before any request is sent, attempts one durable restoration of
/// `prior` so a single transient directory-sync EIO does not wedge later calls:
/// - `Ok(())` on restore: `prior` is durably restored.
/// - `Err(WriteError::BeforeRename(_))` on restore: `next` is still visibly on disk (fail-closed).
/// - `Err(WriteError::AfterRenameSync(_))` on restore: the restore rename just made `prior` visibly clear on disk
///   without a confirmed sync, so `next` is immediately re-published while still holding `gate()` so subsequent
///   readers observe fail-closed `next` rather than an unconfirmed clear `prior`.
fn write_checked_fail_closed<V: Listed>(
    dir: &Path,
    file: &str,
    path: &Path,
    prior: &State<V>,
    next: &State<V>,
) -> std::io::Result<()> {
    match write_checked(dir, file, path, next) {
        Ok(()) => Ok(()),
        Err(WriteError::BeforeRename(error)) => Err(error),
        Err(WriteError::AfterRenameSync(error)) => {
            if let Err(WriteError::AfterRenameSync(_)) = write_checked(dir, file, path, prior) {
                let _ = write_checked(dir, file, path, next);
            }
            Err(error)
        }
    }
}

/// Persists an incarnation-bound [`PendingOp::InFlight`] marker for `entry` BEFORE sending a lifecycle power request.
/// Refuses (returning `Err`) if the file is untrusted or cannot be written, returning the previous `(PendingOp, uuid)`
/// on success so a confirmed-unsent/failed request can restore prior state without weakening it.
///
/// Never strips an existing `opUuids` binding when `uuid` is `None` and a prior pending state already exists on disk.
/// If `fs::rename` already replaced the visible file and the subsequent parent `dir_fd.sync_all()` fails (before
/// cancellation or any state request has begun), immediately attempts to durably restore the prior pending state under
/// `gate()` via [`write_checked_fail_closed`] so a single transient sync error does not wedge later stops while any
/// unconfirmed restoration leaves fail-closed `InFlight` visible on disk.
pub(crate) fn begin_op_pending(
    cfg: &NodeConfig,
    entry: &EntryId,
    uuid: Option<&str>,
) -> std::io::Result<(PendingOp, Option<String>)> {
    let _gate = gate();
    let path = cfg.state_dir.join(OP_PENDING_FILE);
    let prior = match read::<PendingOp>(&path, OP_PENDING_VERSION) {
        Read::Absent => State::empty(OP_PENDING_VERSION, false),
        Read::Trusted(state) => state,
        Read::Untrusted => {
            return Err(std::io::Error::other(
                "the pending-operation record cannot be trusted",
            ));
        }
    };
    let before_op = prior.of(&entry.0);
    let before_uuid = if before_op == PendingOp::None {
        None
    } else {
        prior.op_uuids.get(&entry.0).cloned()
    };
    let mut next = prior.clone();
    next.set(&entry.0, PendingOp::InFlight);
    next.workspace_stop.remove(&entry.0);
    if let Some(uuid) = uuid {
        next.op_uuids.insert(entry.0.clone(), uuid.to_string());
    } else if before_op == PendingOp::None {
        next.op_uuids.remove(&entry.0);
    }
    write_checked_fail_closed(&cfg.state_dir, OP_PENDING_FILE, &path, &prior, &next)?;
    Ok((before_op, before_uuid))
}

/// Durable ownership snapshot recorded before a Firecracker workspace Stop (or its recovery pass).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WorkspaceStopPending {
    pub(crate) before_op: PendingOp,
    pub(crate) before_uuid: Option<String>,
    /// True ONLY when this workspace Stop created the temporary unbound `InFlight` marker from `PendingOp::None` or
    /// inherited a pre-existing unbound `InFlight` marker durably stamped with this exact `workspace_id` in
    /// `workspaceStop`. False when any pre-existing unrelated/UUID-bound/stronger marker was already on disk — in
    /// which case disk was never weakened and this workspace Stop MUST NEVER retire it.
    pub(crate) owned_by_workspace_stop: bool,
    workspace_id: String,
    before_ws_owner: Option<String>,
}

/// Outcome of attempting to retire a workspace Stop's pending marker once cleanup and `Stopped` verification succeed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WorkspaceStopRetire {
    /// Either this workspace Stop retired its own temporary `InFlight` marker to `PendingOp::None`, or it did not own
    /// the marker on disk (leaving any pre-existing unrelated/UUID-bound marker untouched).
    Done,
    /// This workspace Stop owns the temporary `InFlight` marker on disk, but cannot safely retire it right now
    /// (for example because an Incus operation or unfinished start/restart is active). The caller MUST keep the Stop
    /// journal entries open so a later recovery pass or owner Stop retries retirement once idle.
    Deferred,
}

/// Whether `service-op-pending.json` durably proves that the current unbound `PendingOp::InFlight` entry for `entry`
/// belongs to Firecracker workspace `workspace_id`.
pub(crate) fn is_workspace_stop_owned(
    cfg: &NodeConfig,
    entry: &EntryId,
    workspace_id: &str,
) -> bool {
    let _gate = gate();
    let path = cfg.state_dir.join(OP_PENDING_FILE);
    match read::<PendingOp>(&path, OP_PENDING_VERSION) {
        Read::Trusted(state) => {
            state.of(&entry.0) == PendingOp::InFlight
                && !state.op_uuids.contains_key(&entry.0)
                && state.workspace_stop.get(&entry.0).map(String::as_str) == Some(workspace_id)
        }
        Read::Absent | Read::Untrusted => false,
    }
}

/// Monotonically publishes or preserves `service-op-pending.json` before a Firecracker workspace Stop (or recovery).
///
/// - When `entry` is currently `PendingOp::None`: publishes `(PendingOp::InFlight, opUuids: absent,
///   workspaceStop: workspace_id)` via [`write_checked_fail_closed`] (`owned_by_workspace_stop = true`).
/// - When `entry` is already an unbound `PendingOp::InFlight` stamped with this exact `workspace_id`: keeps it intact
///   (`owned_by_workspace_stop = true`) and verifies `service-op-pending.json` is writable and syncable.
/// - When `entry` holds ANY other pre-existing pending state (e.g., `(InFlight, Some(prior_uuid))`, an unstamped
///   `InFlight`, `Registered`, or `Unacknowledged`): NEVER overwrites, weakens, or strips `opUuids`, and NEVER claims
///   `workspaceStop` ownership (`owned_by_workspace_stop = false`); still verifies writability/syncability by
///   re-writing `prior` unchanged.
pub(crate) fn begin_workspace_stop_pending(
    cfg: &NodeConfig,
    entry: &EntryId,
    workspace_id: &str,
) -> std::io::Result<WorkspaceStopPending> {
    let _gate = gate();
    let path = cfg.state_dir.join(OP_PENDING_FILE);
    let prior = match read::<PendingOp>(&path, OP_PENDING_VERSION) {
        Read::Absent => State::empty(OP_PENDING_VERSION, false),
        Read::Trusted(state) => state,
        Read::Untrusted => {
            return Err(std::io::Error::other(
                "the pending-operation record cannot be trusted",
            ));
        }
    };
    let before_op = prior.of(&entry.0);
    let before_uuid = if before_op == PendingOp::None {
        None
    } else {
        prior.op_uuids.get(&entry.0).cloned()
    };
    let before_ws_owner = prior.workspace_stop.get(&entry.0).cloned();
    let mut next = prior.clone();
    let owned_by_workspace_stop = if before_op == PendingOp::None {
        next.set(&entry.0, PendingOp::InFlight);
        next.op_uuids.remove(&entry.0);
        next.workspace_stop
            .insert(entry.0.clone(), workspace_id.to_string());
        true
    } else {
        before_op == PendingOp::InFlight
            && before_uuid.is_none()
            && before_ws_owner.as_deref() == Some(workspace_id)
    };
    write_checked_fail_closed(&cfg.state_dir, OP_PENDING_FILE, &path, &prior, &next)?;
    Ok(WorkspaceStopPending {
        before_op,
        before_uuid,
        owned_by_workspace_stop,
        workspace_id: workspace_id.to_string(),
        before_ws_owner,
    })
}

/// Restores `service-op-pending.json` after a failed or unsent Firecracker workspace Stop without ever weakening a
/// pre-existing unrelated/UUID-bound marker.
pub(crate) fn restore_workspace_stop_pending(
    cfg: &NodeConfig,
    entry: &EntryId,
    saved: &WorkspaceStopPending,
) -> std::io::Result<()> {
    let _gate = gate();
    let path = cfg.state_dir.join(OP_PENDING_FILE);
    let mut state = match read::<PendingOp>(&path, OP_PENDING_VERSION) {
        Read::Absent => State::empty(OP_PENDING_VERSION, false),
        Read::Trusted(state) => state,
        Read::Untrusted => {
            return Err(std::io::Error::other(
                "the pending-operation record cannot be trusted",
            ));
        }
    };
    if saved.owned_by_workspace_stop {
        state.set(&entry.0, saved.before_op);
        if saved.before_op == PendingOp::None {
            state.op_uuids.remove(&entry.0);
            state.workspace_stop.remove(&entry.0);
        } else {
            state.op_uuids.remove(&entry.0);
            if let Some(owner) = &saved.before_ws_owner {
                state.workspace_stop.insert(entry.0.clone(), owner.clone());
            } else {
                state
                    .workspace_stop
                    .insert(entry.0.clone(), saved.workspace_id.clone());
            }
        }
    }
    write(&cfg.state_dir, OP_PENDING_FILE, &path, &state)
}

/// Retires a workspace Stop's temporary `InFlight` marker once cleanup and `Stopped` verification succeed.
///
/// - If `!saved.owned_by_workspace_stop`: never retires the pre-existing marker on disk (returns `Done`).
/// - If `saved.owned_by_workspace_stop && !can_retire`: keeps the workspace-owned marker on disk and returns
///   `Deferred` so the caller leaves the Stop journal entries open for retry once idle.
/// - If `saved.owned_by_workspace_stop && can_retire`: clears the entry to `PendingOp::None` (removing its
///   `workspaceStop` stamp) and returns `Done`.
pub(crate) fn retire_workspace_stop_pending(
    cfg: &NodeConfig,
    entry: &EntryId,
    saved: &WorkspaceStopPending,
    can_retire: bool,
) -> std::io::Result<WorkspaceStopRetire> {
    if !saved.owned_by_workspace_stop {
        return Ok(WorkspaceStopRetire::Done);
    }
    if !can_retire {
        return Ok(WorkspaceStopRetire::Deferred);
    }
    set_op_pending_for(cfg, entry, PendingOp::None, None)?;
    Ok(WorkspaceStopRetire::Done)
}

/// Records an unfinished lifecycle operation (`pending`) for `entry` without ever weakening a stricter pending state
/// already on disk (`InFlight` stays `InFlight`, an `Unacknowledged` keeps the later `since_ms`, and an untrusted
/// record is never overwritten).
#[allow(dead_code)]
pub(crate) fn note_op_pending(
    cfg: &NodeConfig,
    entry: &EntryId,
    pending: PendingOp,
) -> std::io::Result<PendingOp> {
    note_op_pending_for(cfg, entry, pending, None)
}

/// Transitions a pre-send [`PendingOp::InFlight`] entry to `pending` (for a lost/registered reply), preserving any
/// prior stricter `before` state (for the same/unknown incarnation) and binding `uuid`.
pub(crate) fn finish_open_op_pending(
    cfg: &NodeConfig,
    entry: &EntryId,
    before: &(PendingOp, Option<String>),
    pending: PendingOp,
    uuid: Option<&str>,
) -> std::io::Result<()> {
    let same_or_unknown = !is_stale_incarnation_in_flight(before.0, before.1.as_deref(), uuid);
    let merged = match (before.0, pending) {
        (PendingOp::InFlight, _) if same_or_unknown => PendingOp::InFlight,
        (_, PendingOp::InFlight) => PendingOp::InFlight,
        (PendingOp::Unacknowledged { since_ms: a }, PendingOp::Unacknowledged { since_ms: b }) => {
            PendingOp::Unacknowledged { since_ms: a.max(b) }
        }
        (PendingOp::Unacknowledged { since_ms }, _)
        | (_, PendingOp::Unacknowledged { since_ms }) => PendingOp::Unacknowledged { since_ms },
        (PendingOp::Registered, _) | (_, PendingOp::Registered) => PendingOp::Registered,
        (_, PendingOp::None) => PendingOp::None,
    };
    set_op_pending_for(cfg, entry, merged, uuid).map(|_| ())
}

#[allow(dead_code)]
pub(crate) fn note_op_pending_for(
    cfg: &NodeConfig,
    entry: &EntryId,
    pending: PendingOp,
    uuid: Option<&str>,
) -> std::io::Result<PendingOp> {
    let _gate = gate();
    let path = cfg.state_dir.join(OP_PENDING_FILE);
    let mut state = match read::<PendingOp>(&path, OP_PENDING_VERSION) {
        Read::Absent => State::empty(OP_PENDING_VERSION, false),
        Read::Trusted(state) => state,
        Read::Untrusted => {
            return Err(std::io::Error::other(
                "the pending-operation record cannot be trusted",
            ));
        }
    };
    let before = state.of(&entry.0);
    let merged = match (before, pending) {
        (PendingOp::InFlight, _) | (_, PendingOp::InFlight) => PendingOp::InFlight,
        (PendingOp::Unacknowledged { since_ms: a }, PendingOp::Unacknowledged { since_ms: b }) => {
            PendingOp::Unacknowledged { since_ms: a.max(b) }
        }
        (PendingOp::Unacknowledged { since_ms }, _)
        | (_, PendingOp::Unacknowledged { since_ms }) => PendingOp::Unacknowledged { since_ms },
        (PendingOp::Registered, _) | (_, PendingOp::Registered) => PendingOp::Registered,
        (PendingOp::None, PendingOp::None) => PendingOp::None,
    };
    let uuid_changed = uuid.is_some() && state.op_uuids.get(&entry.0).map(String::as_str) != uuid;
    if merged == before && !uuid_changed {
        return Ok(before);
    }
    state.set(&entry.0, merged);
    if merged == PendingOp::None {
        state.op_uuids.remove(&entry.0);
        state.workspace_stop.remove(&entry.0);
    } else if let Some(uuid) = uuid {
        state.op_uuids.insert(entry.0.clone(), uuid.to_string());
        state.workspace_stop.remove(&entry.0);
    }
    write(&cfg.state_dir, OP_PENDING_FILE, &path, &state)?;
    Ok(before)
}

/// One writer at a time in this process: each write reads the file, changes one entry and replaces it whole.
fn gate() -> MutexGuard<'static, ()> {
    static GATE: Mutex<()> = Mutex::new(());
    GATE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Sets `entry` to `unsettled`, keeping every other entry and every start owed: replaced atomically (a private
/// temporary file in the same directory, synced, renamed over the file, and the directory synced). Returns what `entry`
/// read before. A record that cannot be trusted is an error and is never written over ([`boot_state`]).
fn set(dir: &Path, entry: &str, unsettled: bool) -> std::io::Result<bool> {
    let _gate = gate();
    let path = path_in(dir);
    let mut state = boot_state(&path)?.unwrap_or_else(|| State::empty(VERSION, false));
    let before = state.of(entry);
    state.set(entry, unsettled);
    write(dir, BOOT_UNSETTLED_FILE, &path, &state)?;
    Ok(before)
}

/// Settles `entry` and takes off any start left to make of it ([`resume_live`]) in one durable write: a boot that read
/// back as its config, live or positively stopped as verified, owes no start any more. A record that cannot be trusted
/// is an error and is never written over ([`boot_state`]): the mark and every obligation stay.
fn settle_in(dir: &Path, entry: &str) -> std::io::Result<()> {
    let _gate = gate();
    let path = path_in(dir);
    let mut state = boot_state(&path)?.unwrap_or_else(|| State::empty(VERSION, false));
    state.set(entry, false);
    state.resume.remove(entry);
    write(dir, BOOT_UNSETTLED_FILE, &path, &state)
}

fn set_in<V: Listed>(
    dir: &Path,
    file: &str,
    version: u32,
    entry: &str,
    unsettled: V,
) -> std::io::Result<V> {
    let _gate = gate();
    let path = dir.join(file);
    let mut state = match read::<V>(&path, version) {
        Read::Absent => State::empty(version, false),
        Read::Trusted(state) => state,
        // Nothing listed in it can be told apart: every entry stays unsettled until it is settled on its own.
        Read::Untrusted => State::empty(version, true),
    };
    let before = state.of(entry);
    state.set(entry, unsettled);
    write(dir, file, &path, &state)?;
    Ok(before)
}

/// Distinguishes pre-rename I/O errors (visible target file untouched) from post-rename parent
/// directory sync errors (visible target file already replaced, durability unconfirmed).
enum WriteError {
    BeforeRename(std::io::Error),
    AfterRenameSync(std::io::Error),
}

impl WriteError {
    fn into_io(self) -> std::io::Error {
        match self {
            Self::BeforeRename(error) | Self::AfterRenameSync(error) => error,
        }
    }
}

fn write<V: Listed>(dir: &Path, file: &str, path: &Path, state: &State<V>) -> std::io::Result<()> {
    write_checked(dir, file, path, state).map_err(WriteError::into_io)
}

fn write_checked<V: Listed>(
    dir: &Path,
    file: &str,
    path: &Path,
    state: &State<V>,
) -> Result<(), WriteError> {
    let bytes = serde_json::to_vec(state)
        .map_err(std::io::Error::other)
        .map_err(WriteError::BeforeRename)?;
    write_bytes_checked(dir, file, path, &bytes)
}

fn open_dir_for_sync(dir: &Path) -> std::io::Result<File> {
    let flags = rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC;
    OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits() as i32)
        .open(dir)
}

#[cfg(test)]
#[derive(Debug, Clone, Copy)]
pub(crate) enum SyncFault {
    /// Fail `count` post-rename `dir_fd.sync_all()` calls with `EIO` after skipping `skip` writes.
    PostRenameEio { skip: usize, count: usize },
    /// Fail 1 post-rename `dir_fd.sync_all()` with `EIO` after skipping `skip` writes, then fail
    /// subsequent writes before `fs::rename` with `EIO` (simulating storage turning unwritable
    /// immediately after the cancellation rename, leaving the visible file without the owed UUID).
    PostRenameThenUnwritable { skip: usize },
}

#[cfg(test)]
enum SyncFaultState {
    PostRenameEio { skip: usize, remaining: usize },
    PostRenameThenUnwritable { skip: usize, armed_unwritable: bool },
}

#[cfg(test)]
fn sync_faults() -> &'static Mutex<BTreeMap<(PathBuf, String), SyncFaultState>> {
    static FAULTS: std::sync::OnceLock<Mutex<BTreeMap<(PathBuf, String), SyncFaultState>>> =
        std::sync::OnceLock::new();
    FAULTS.get_or_init(|| Mutex::new(BTreeMap::new()))
}

#[cfg(test)]
pub(crate) fn inject_sync_fault(dir: &Path, file: &str, fault: SyncFault) {
    let state = match fault {
        SyncFault::PostRenameEio { skip, count } => SyncFaultState::PostRenameEio {
            skip,
            remaining: count,
        },
        SyncFault::PostRenameThenUnwritable { skip } => SyncFaultState::PostRenameThenUnwritable {
            skip,
            armed_unwritable: false,
        },
    };
    sync_faults()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert((dir.to_path_buf(), file.to_string()), state);
}

#[cfg(test)]
pub(crate) fn clear_sync_fault(dir: &Path, file: &str) {
    sync_faults()
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .remove(&(dir.to_path_buf(), file.to_string()));
}

#[cfg(test)]
fn take_pre_rename_fault(dir: &Path, file: &str) -> std::io::Result<()> {
    let mut map = sync_faults().lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(SyncFaultState::PostRenameThenUnwritable {
        armed_unwritable: true,
        ..
    }) = map.get_mut(&(dir.to_path_buf(), file.to_string()))
    {
        return Err(std::io::Error::from_raw_os_error(5));
    }
    Ok(())
}

#[cfg(test)]
fn take_post_rename_sync_fault(dir: &Path, file: &str) -> std::io::Result<()> {
    let mut map = sync_faults().lock().unwrap_or_else(PoisonError::into_inner);
    let key = (dir.to_path_buf(), file.to_string());
    let mut remove = false;
    let outcome = match map.get_mut(&key) {
        Some(SyncFaultState::PostRenameEio { skip, remaining }) => {
            if *skip > 0 {
                *skip -= 1;
                Ok(())
            } else if *remaining > 0 {
                *remaining -= 1;
                if *remaining == 0 {
                    remove = true;
                }
                Err(std::io::Error::from_raw_os_error(5))
            } else {
                remove = true;
                Ok(())
            }
        }
        Some(SyncFaultState::PostRenameThenUnwritable {
            skip,
            armed_unwritable,
        }) => {
            if *skip > 0 {
                *skip -= 1;
                Ok(())
            } else {
                *armed_unwritable = true;
                Err(std::io::Error::from_raw_os_error(5))
            }
        }
        None => Ok(()),
    };
    if remove {
        map.remove(&key);
    }
    outcome
}

fn write_bytes(dir: &Path, file: &str, path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    write_bytes_checked(dir, file, path, bytes).map_err(WriteError::into_io)
}

fn write_bytes_checked(
    dir: &Path,
    file: &str,
    path: &Path,
    bytes: &[u8],
) -> Result<(), WriteError> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    // A file the reader would refuse as too large is never published: the change that needed it does not go on.
    if bytes.len() as u64 > MAX_BYTES {
        return Err(WriteError::BeforeRename(std::io::Error::other(
            "the boot record would be larger than a reader accepts",
        )));
    }
    #[cfg(test)]
    take_pre_rename_fault(dir, file).map_err(WriteError::BeforeRename)?;
    // Open the parent directory fd BEFORE creating or renaming the temporary file so an unreadable directory
    // (for example mode `0300`) fails before replacing the visible target file.
    let dir_fd = open_dir_for_sync(dir).map_err(WriteError::BeforeRename)?;
    let temporary = dir.join(format!(
        ".{file}.{}.{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    let renamed = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
            .open(&temporary)?;
        // The process umask may take bits away from the create's mode: the file is set to exactly 0600.
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
    })();
    if let Err(error) = renamed {
        let _ = fs::remove_file(&temporary);
        return Err(WriteError::BeforeRename(error));
    }
    #[cfg(test)]
    take_post_rename_sync_fault(dir, file).map_err(WriteError::AfterRenameSync)?;
    dir_fd.sync_all().map_err(WriteError::AfterRenameSync)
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
    /// Marks `entry` unsettled, durably, before the change writes anything. An error means nothing may be written: a
    /// record that cannot be trusted is one ([`boot_state`]), and is left as it is.
    pub(crate) fn take(cfg: &NodeConfig, entry: &EntryId) -> std::io::Result<Mark> {
        let before = set(&cfg.state_dir, &entry.0, true)?;
        Ok(Mark {
            dir: cfg.state_dir.clone(),
            entry: entry.0.clone(),
            before,
        })
    }

    /// The instance boots the config, which read back as applied: settled, whatever an earlier change left, and any
    /// start a retry left to make of it ([`resume_live`]) taken off in the same write. A write that fails leaves both as
    /// they were. Returns whether the settlement was written.
    pub(crate) fn settle(self) -> bool {
        settle_in(&self.dir, &self.entry).is_ok()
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

        // Round 18 (Astra HIGH #4): never written over. A mark, a settlement and a retirement are errors, and the file
        // stays as it is, so whatever it holds is still there once it is put right.
        private("{", 0o600);
        assert!(Mark::take(&cfg, &a).is_err());
        assert!(settle_in(&dir, "service-a").is_err());
        assert!(retire(&cfg, &a).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "{", "not written over");
        assert!(unsettled(&cfg, &a));
        assert!(unsettled(&cfg, &b));
        assert!(unsettled(&cfg, &id("service-never-seen")));
        // A file an older node wrote over such a one keeps its doubt for every entry but the one settled since.
        private(
            r#"{"version":1,"entries":{"service-a":false},"unlisted":true}"#,
            0o600,
        );
        assert!(!unsettled(&cfg, &a));
        assert!(unsettled(&cfg, &b));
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
    /// reads unsettled. Round 18 (Astra HIGH #4): it is never written over, so a mark fails and the file stays.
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
            // No write goes over it: the mark is an error, and the file stays as it was.
            assert!(Mark::take(&cfg, &b).is_err(), "{text}");
            assert!(unsettled(&cfg, &a), "{text}");
            assert!(unsettled(&cfg, &b), "{text}");
            assert_eq!(fs::read_to_string(&path).unwrap(), text, "{text}");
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

    /// Round 11: the open-write record holds objects per entry. Adding and taking off one object leaves the others; a
    /// version-1 record (one flag per entry) or any record that cannot be trusted holds every object of every entry.
    #[test]
    fn the_open_write_record_holds_objects_per_entry() {
        let (dir, cfg) = node("open-objects");
        let (a, b) = (id("service-a"), id("service-b"));
        let acl = "acl/p//a-health".to_string();
        let instance = "instance/p//a".to_string();
        assert!(!carried_open(&cfg, &a), "no file: nothing open");
        let both = BTreeSet::from([acl.clone(), instance.clone()]);
        change_open(&cfg, &a, |held| held.union(&both).cloned().collect()).unwrap();
        assert_eq!(open_targets(&cfg, &a), both);
        assert!(!carried_open(&cfg, &b));
        let path = dir.join(WRITE_OPEN_FILE);
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        // A write to the instance takes the instance off, never the ACL.
        let left = change_open(&cfg, &a, |held| {
            held.iter().filter(|t| **t != instance).cloned().collect()
        })
        .unwrap();
        assert_eq!(left, BTreeSet::from([acl.clone()]));
        change_open(&cfg, &a, |_| BTreeSet::new()).unwrap();
        assert!(!carried_open(&cfg, &a));
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&path).unwrap()).unwrap(),
            serde_json::json!({"version": 2, "entries": {}, "unlisted": false})
        );
        // A version-1 record, or one not trusted: every entry holds every object, kept for those not settled since.
        for text in [
            r#"{"version":1,"entries":{"service-a":true},"unlisted":false}"#,
            r#"{"version":2,"entries":{"service-a":true},"unlisted":false}"#,
            "{",
        ] {
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert_eq!(
                open_targets(&cfg, &b),
                BTreeSet::from([ENTRY_WIDE.to_string()]),
                "{text}"
            );
            change_open(&cfg, &a, |_| BTreeSet::new()).unwrap();
            assert!(!carried_open(&cfg, &a), "{text}");
            assert!(carried_open(&cfg, &b), "{text}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// Round 11: the root's mark and the pending operation's listing are kept apart from the boot's, in its form.
    #[test]
    fn the_image_and_pending_operation_records_are_kept_per_entry() {
        let (dir, cfg) = node("image-op");
        let a = id("service-a");
        assert!(!image_unsettled(&cfg, &a));
        assert_eq!(op_pending(&cfg, &a), PendingOp::None);
        assert!(!set_image_unsettled(&cfg, &a, true).unwrap());
        let lost = PendingOp::Unacknowledged { since_ms: 5 };
        assert_eq!(set_op_pending(&cfg, &a, lost).unwrap(), PendingOp::None);
        assert!(image_unsettled(&cfg, &a));
        assert_eq!(op_pending(&cfg, &a), lost);
        assert!(!unsettled(&cfg, &a), "the boot's own record is apart");
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(
                &fs::read_to_string(dir.join(OP_PENDING_FILE)).unwrap()
            )
            .unwrap(),
            serde_json::json!({
                "version": 2,
                "entries": {"service-a": {"kind": "unacknowledged", "sinceMs": 5}},
                "unlisted": false
            })
        );
        set_image_unsettled(&cfg, &a, false).unwrap();
        set_op_pending(&cfg, &a, PendingOp::None).unwrap();
        assert!(!image_unsettled(&cfg, &a));
        assert_eq!(op_pending(&cfg, &a), PendingOp::None);
        // Round 15 (Astra HIGH #5): a version-1 flag does not prove Incus registered the operation (its writer set it for
        // a lost answer too), so a flagged entry is in flight, which no empty listing ends; an entry it does not list
        // reads as its `unlisted` says, and a write over it keeps them so.
        let path = dir.join(OP_PENDING_FILE);
        fs::write(
            &path,
            r#"{"version":1,"entries":{"service-a":true},"unlisted":false}"#,
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(op_pending(&cfg, &a), PendingOp::InFlight);
        assert_eq!(op_pending(&cfg, &id("service-b")), PendingOp::None);
        set_op_pending(&cfg, &id("service-b"), PendingOp::InFlight).unwrap();
        assert_eq!(op_pending(&cfg, &a), PendingOp::InFlight);
        // With `unlisted: true`, an explicit `false` stays a clear, a flag is in flight, and an entry not listed is too.
        fs::write(
            &path,
            r#"{"version":1,"entries":{"service-a":false,"service-b":true},"unlisted":true}"#,
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(op_pending(&cfg, &a), PendingOp::None);
        assert_eq!(op_pending(&cfg, &id("service-b")), PendingOp::InFlight);
        assert_eq!(op_pending(&cfg, &id("service-c")), PendingOp::InFlight);
        // Round 14 (Astra HIGH #5): a record that cannot be read or trusted (damaged, or not a private regular file) may
        // have held an operation in flight: every entry reads in flight, which no empty listing ends.
        fs::write(&path, "{").unwrap();
        assert_eq!(op_pending(&cfg, &a), PendingOp::InFlight);
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert_eq!(op_pending(&cfg, &id("service-b")), PendingOp::InFlight);
        assert!(!op_pending(&cfg, &a).settled_by_empty_listing(u64::MAX));
        fs::remove_dir_all(dir).unwrap();
    }

    /// Round 12 (Astra HIGH #6): an empty listing ends a registered operation at once, a lost answer's only once the
    /// settle window has passed since it was sent.
    #[test]
    fn an_unacknowledged_operation_outlives_an_instant_empty_listing() {
        assert!(PendingOp::None.settled_by_empty_listing(0));
        assert!(PendingOp::Registered.settled_by_empty_listing(0));
        let lost = PendingOp::Unacknowledged { since_ms: 1_000 };
        assert!(!lost.settled_by_empty_listing(1_000));
        assert!(!lost.settled_by_empty_listing(1_000 + UNACKED_SETTLE_MS - 1));
        assert!(lost.settled_by_empty_listing(1_000 + UNACKED_SETTLE_MS));
        let late = PendingOp::Unacknowledged { since_ms: u64::MAX };
        assert!(!late.settled_by_empty_listing(u64::MAX - 1));
    }

    /// Round 13 (Astra HIGH #3): an operation saved before its send and never given its answer is in flight, and no empty
    /// listing ends it, however late; a lost answer's window is measured from the `since_ms` read after the send.
    #[test]
    fn an_operation_in_flight_never_ends_by_an_empty_listing() {
        assert!(!PendingOp::InFlight.settled_by_empty_listing(0));
        assert!(!PendingOp::InFlight.settled_by_empty_listing(u64::MAX));
        let sent_at = 1_000;
        let answered_at = sent_at + 25_000;
        let lost = PendingOp::Unacknowledged {
            since_ms: answered_at,
        };
        assert!(!lost.settled_by_empty_listing(sent_at + UNACKED_SETTLE_MS));
        assert!(!lost.settled_by_empty_listing(answered_at + UNACKED_SETTLE_MS - 1));
        assert!(lost.settled_by_empty_listing(answered_at + UNACKED_SETTLE_MS));
        assert_eq!(
            serde_json::to_value(PendingOp::InFlight).unwrap(),
            serde_json::json!({ "kind": "inFlight" })
        );
    }

    /// Round 12 (Astra HIGH #1): only an instance's open write is superseded by a later converged write to it. An ACL's
    /// stays open whatever was written, `every` takes `*` off and never a named target absent from `written`.
    #[test]
    fn only_an_instance_target_is_superseded_and_every_applies_to_the_entry_wide_target_alone() {
        let set = |items: &[&str]| -> BTreeSet<String> {
            items.iter().map(|item| item.to_string()).collect()
        };
        let acl = "acl/default//p-svc-a";
        let instance = "instance/p//a";
        let volume = "volume/p/pool/a";
        let held = set(&[acl, instance, volume, ENTRY_WIDE]);
        // The ACL written anew, every object covered: the ACL stays, the instance not written stays, `*` goes.
        assert_eq!(
            left_open(&held, &set(&[acl]), true, &BTreeSet::new()),
            set(&[acl, instance, volume])
        );
        // The instance written anew: it goes, the ACL and the volume stay, `*` stays without `every`.
        assert_eq!(
            left_open(
                &held,
                &set(&[acl, instance, volume]),
                false,
                &BTreeSet::new()
            ),
            set(&[acl, volume, ENTRY_WIDE])
        );
        // What the kernel holds open now is always added.
        assert_eq!(
            left_open(&BTreeSet::new(), &set(&[instance]), true, &set(&[instance])),
            set(&[instance])
        );
    }

    /// Round 16 (Astra HIGH #3), Round 17 (Astra HIGH #2, #3): the boot record's `resume` map is optional, so an older
    /// file reads as before; each obligation is bound to the instance it stopped, so another instance under the name is
    /// never started by it; a settlement takes it off in the same write as the mark; a removal retires both.
    #[test]
    fn the_resume_map_is_bound_to_its_instance_and_goes_with_the_settlement() {
        let (dir, cfg) = node("resume");
        let path = path_in(&dir);
        let (a, b) = (id("service-a"), id("service-b"));
        fs::write(
            &path,
            r#"{"version": 1, "entries": {"service-a": true}, "unlisted": false}"#,
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(unsettled(&cfg, &a));
        assert!(!resume_live(&cfg, &a, "uuid-1").unwrap());
        set_resume_live(&cfg, &a, Some("uuid-1")).unwrap();
        assert!(resume_live(&cfg, &a, "uuid-1").unwrap());
        assert!(
            !resume_live(&cfg, &a, "uuid-2").unwrap(),
            "another instance under the name owes nothing"
        );
        assert!(!resume_live(&cfg, &b, "uuid-1").unwrap());
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&path).unwrap()).unwrap(),
            serde_json::json!({"version": 1, "entries": {"service-a": true}, "unlisted": false, "resume": {"service-a": "uuid-1"}})
        );
        // A mark taken and dropped (a change that ended in doubt, a health check that failed) keeps the obligation.
        drop(Mark::take(&cfg, &a).unwrap());
        assert!(
            resume_live(&cfg, &a, "uuid-1").unwrap(),
            "kept until settled"
        );
        // A settlement takes the mark and the obligation off in one write.
        assert!(Mark::take(&cfg, &a).unwrap().settle());
        assert!(!unsettled(&cfg, &a));
        assert!(
            !resume_live(&cfg, &a, "uuid-1").unwrap(),
            "settled: owes nothing"
        );
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&fs::read_to_string(&path).unwrap()).unwrap(),
            serde_json::json!({"version": 1, "entries": {}, "unlisted": false})
        );
        // A settlement that cannot be written keeps both.
        set_resume_live(&cfg, &a, Some("uuid-1")).unwrap();
        let mark = Mark::take(&cfg, &a).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(!mark.settle());
        fs::remove_dir(&path).unwrap();
        fs::write(&path, &text).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(unsettled(&cfg, &a));
        assert!(resume_live(&cfg, &a, "uuid-1").unwrap());
        // A removal retires the mark and the obligation.
        retire(&cfg, &a).unwrap();
        assert!(!unsettled(&cfg, &a));
        assert!(!resume_live(&cfg, &a, "uuid-1").unwrap());
        // A `resume` that is not a map of uuids (the round 16 list) makes the whole file untrusted.
        fs::write(
            &path,
            r#"{"version": 1, "entries": {}, "unlisted": false, "resume": ["service-a"]}"#,
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(unsettled(&cfg, &b));
        assert!(resume_live(&cfg, &a, "uuid-1").is_err());
        // Round 18 (Astra HIGH #4, Neon LOW-1): one entry bound twice makes the whole file untrusted, whichever binding
        // comes last.
        for text in [
            r#"{"version": 1, "entries": {}, "unlisted": false, "resume": {"service-a": "uuid-2", "service-a": "uuid-1"}}"#,
            r#"{"version": 1, "entries": {}, "unlisted": false, "resume": {"service-a": "uuid-1", "service-a": "uuid-1"}}"#,
        ] {
            fs::write(&path, text).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(resume_live(&cfg, &a, "uuid-1").is_err(), "{text}");
            assert!(unsettled(&cfg, &b), "{text}");
        }
        fs::remove_dir_all(dir).unwrap();
    }

    /// Round 18 (Astra HIGH #4): service A owes a start, and its boot record reads untrusted for a while (another mode
    /// than the writer's). Changes to service B (a mark, a settlement, an undo, a removal's retirement) never write over
    /// it: once the mode is back, A's obligation is where it was, bound to its instance, and A is still unsettled.
    #[test]
    fn a_record_that_cannot_be_read_keeps_another_services_owed_start() {
        let (dir, cfg) = node("resume-kept");
        let path = path_in(&dir);
        let (a, b) = (id("service-a"), id("service-b"));
        drop(Mark::take(&cfg, &a).unwrap());
        set_resume_live(&cfg, &a, Some("uuid-a")).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Mark::take(&cfg, &b).is_err(), "no mark over it");
        assert!(
            settle_in(&dir, "service-b").is_err(),
            "no settlement over it"
        );
        assert!(retire(&cfg, &b).is_err(), "no retirement over it");
        Mark {
            dir: dir.clone(),
            entry: "service-b".into(),
            before: false,
        }
        .undo();
        assert_eq!(
            fs::read_to_string(&path).unwrap(),
            text,
            "never written over"
        );
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            resume_live(&cfg, &a, "uuid-a").unwrap(),
            "A still owes its start"
        );
        assert!(unsettled(&cfg, &a));
        // B's changes go on once it reads again, and A's obligation stays through them.
        Mark::take(&cfg, &b).unwrap().settle();
        retire(&cfg, &b).unwrap();
        assert!(resume_live(&cfg, &a, "uuid-a").unwrap());
        assert!(unsettled(&cfg, &a));
        fs::remove_dir_all(dir).unwrap();
    }

    /// Round 17 (Astra HIGH #3): a boot record that cannot be read or trusted (here another mode than the writer's) is
    /// never written over by taking an obligation off, and the take-off is an error: an owner's stop is never told as
    /// cancelling a start it could not read. Restoring the mode finds the obligation where it was.
    #[test]
    fn an_obligation_that_cannot_be_read_is_never_told_as_taken_off() {
        let (dir, cfg) = node("resume-untrusted");
        let path = path_in(&dir);
        let a = id("service-a");
        set_resume_live(&cfg, &a, Some("uuid-1")).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(resume_live(&cfg, &a, "uuid-1").is_err());
        assert!(set_resume_live(&cfg, &a, None).is_err());
        assert!(set_resume_live(&cfg, &a, Some("uuid-1")).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), text, "not written over");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(resume_live(&cfg, &a, "uuid-1").unwrap());
        // No file is a verified absence: nothing to take off.
        fs::remove_file(&path).unwrap();
        set_resume_live(&cfg, &a, None).unwrap();
        assert!(!path.exists(), "nothing written for nothing");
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

    /// Round 20 (Astra #5c, #8): `carriedThrough` and `opUuids` reject duplicate keys fail-closed, preserve backward
    /// compatibility when absent, and bind `InFlight` pending state to the service incarnation.
    #[test]
    fn carried_through_and_op_uuids_validate_duplicates_and_bind_incarnation() {
        let (dir, cfg) = node("r20-maps");
        let a = id("service-a");
        // Atomic watermark carry in service-write-open.json.
        let targets = BTreeSet::from(["acl/default//p-svc-a".to_string()]);
        change_open_with_watermark(&cfg, &a, Some(42), |held| {
            held.union(&targets).cloned().collect()
        })
        .unwrap();
        assert_eq!(carried_watermark(&dir, &a), 42);
        // Duplicate key in carriedThrough makes the open-write file untrusted (entry-wide `*`, watermark 0).
        let open_path = dir.join(WRITE_OPEN_FILE);
        fs::write(
            &open_path,
            r#"{"version":2,"entries":{},"unlisted":false,"carriedThrough":{"service-a":42,"service-a":1}}"#,
        )
        .unwrap();
        fs::set_permissions(&open_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(
            open_targets(&cfg, &a),
            BTreeSet::from([ENTRY_WIDE.to_string()])
        );
        assert_eq!(carried_watermark(&dir, &a), 0);

        // Incarnation-bound pending op: `begin_op_pending` binds uuid and refuses untrusted files.
        let before = begin_op_pending(&cfg, &a, Some("uuid-a")).unwrap();
        assert_eq!(before, (PendingOp::None, None));
        let (op, uuid) = op_pending_entry(&cfg, &a);
        assert_eq!(op, PendingOp::InFlight);
        assert_eq!(uuid.as_deref(), Some("uuid-a"));
        assert!(!is_stale_incarnation_in_flight(
            op,
            uuid.as_deref(),
            Some("uuid-a")
        ));
        assert!(!is_stale_incarnation_in_flight(op, uuid.as_deref(), None));
        assert!(is_stale_incarnation_in_flight(
            op,
            uuid.as_deref(),
            Some("uuid-b")
        ));

        // Duplicate key in opUuids makes service-op-pending.json untrusted (fail-closed, begin refuses).
        let pending_path = dir.join(OP_PENDING_FILE);
        fs::write(
            &pending_path,
            r#"{"version":2,"entries":{"service-a":{"kind":"inFlight"}},"unlisted":false,"opUuids":{"service-a":"uuid-a","service-a":"uuid-b"}}"#,
        )
        .unwrap();
        fs::set_permissions(&pending_path, fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(op_pending_entry(&cfg, &a), (PendingOp::InFlight, None));
        assert!(begin_op_pending(&cfg, &a, Some("uuid-a")).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    /// Round 24 (Astra HIGH #2): a post-rename `dir_fd.sync_all()` EIO in `take_resume_live`
    /// MUST restore the prior owed UUID on a transient single EIO (`ambiguous_publication == false`),
    /// and MUST report `ambiguous_publication == true` when restoring the prior state also fails.
    #[test]
    fn take_resume_live_recovers_transient_post_rename_sync_eio_and_marks_persistent_ambiguous() {
        let (dir, cfg) = node("r24-post-rename-sync");
        let a = id("service-a");
        set_resume_live(&cfg, &a, Some("uuid-a")).unwrap();

        // Case A: transient single EIO after rename -> immediately restores uuid-a cleanly.
        inject_sync_fault(
            &dir,
            BOOT_UNSETTLED_FILE,
            SyncFault::PostRenameEio { skip: 0, count: 1 },
        );
        let err = take_resume_live(&cfg, &a).unwrap_err();
        assert!(
            !err.ambiguous_publication,
            "transient single EIO restored prior state cleanly: {err:?}"
        );
        assert!(
            resume_live(&cfg, &a, "uuid-a").unwrap(),
            "owed UUID must be durably back on disk after transient post-rename EIO"
        );

        // Case B: post-rename EIO followed by unwritable storage -> visible file lacks uuid-a AND
        // restore fails -> ambiguous_publication MUST be true.
        inject_sync_fault(
            &dir,
            BOOT_UNSETTLED_FILE,
            SyncFault::PostRenameThenUnwritable { skip: 0 },
        );
        let err = take_resume_live(&cfg, &a).unwrap_err();
        clear_sync_fault(&dir, BOOT_UNSETTLED_FILE);
        assert!(
            err.ambiguous_publication,
            "persistent post-rename failure must report ambiguous_publication=true: {err:?}"
        );
        assert!(
            !resume_live(&cfg, &a, "uuid-a").unwrap(),
            "visible file lost uuid-a because rename succeeded before storage failed"
        );

        // Case C: persistent post-rename EIO on both cancellation AND restore -> ambiguous_publication=true.
        set_resume_live(&cfg, &a, Some("uuid-a")).unwrap();
        inject_sync_fault(
            &dir,
            BOOT_UNSETTLED_FILE,
            SyncFault::PostRenameEio { skip: 0, count: 2 },
        );
        let err = take_resume_live(&cfg, &a).unwrap_err();
        clear_sync_fault(&dir, BOOT_UNSETTLED_FILE);
        assert!(
            err.ambiguous_publication,
            "persistent EIO on both cancellation and restore must report ambiguous_publication=true: {err:?}"
        );

        fs::remove_dir_all(dir).unwrap();
    }
}
