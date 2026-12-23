//! The desired-state store: the one signed document this node holds, the entries it carries, and the two sets the reconciler
//! keeps across a restart. The store lives in the state directory under an exclusive lock. Every document it holds is verified
//! against this node's own key when the store opens, and a new document is written whole and atomically, only after the gate
//! has accepted it.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use arca_approval::effective_uid;
use arca_kernel::KernelError;
use arca_kernel::canon::Digest;
use arca_kernel::desired::{
    Applied, DesiredStateGate, DocRefusal, Document, Entry, EntryId, PluginId, SignedDocument,
    Target, instant_ms, sign_document,
};
use arca_kernel::identity::{NodeId, NodeKey};
use serde::{Deserialize, Serialize};

use crate::handlers::iso_utc;

/// The file the signed document, the converged set and the retained set are written to.
pub const STATE_FILE: &str = "desired.json";
/// The lock file. Its exclusive lock is held for as long as the store is open.
pub const LOCK_FILE: &str = "desired.lock";
/// The file a new state is written to before it replaces [`STATE_FILE`].
const TEMP_FILE: &str = "desired.json.tmp";
/// How long a document is valid from its issue. A document past its expiry holds the applied state, as the gate reports it stale.
pub const DOCUMENT_TTL_MS: u64 = 30 * 24 * 60 * 60 * 1000;

/// One change to the entries a document holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EntryChange {
    /// Adds the entry, or replaces the held entry with the same id in place.
    Put(Entry),
    /// Removes the held entry with this id. An entry the document does not hold is refused.
    Remove(EntryId),
}

impl EntryChange {
    fn id(&self) -> &EntryId {
        match self {
            Self::Put(entry) => &entry.id,
            Self::Remove(id) => id,
        }
    }
}

/// What the state file holds. Every key is named, and an unknown key refuses the file.
#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct StateFile {
    current: Option<SignedDocument>,
    converged: Vec<Entry>,
    retained: Vec<RetainedRecord>,
}

impl StateFile {
    fn prune_converged(&mut self) {
        let held: BTreeSet<&EntryId> = self
            .current
            .iter()
            .flat_map(|signed| signed.document.entries.iter().map(|entry| &entry.id))
            .chain(self.retained.iter().map(|record| &record.entry))
            .collect();
        self.converged.retain(|entry| held.contains(&entry.id));
    }
}

/// One retained entry: the plugin that owned it and the digest of the declined plan.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedRecord {
    entry: EntryId,
    plugin: PluginId,
    plan: Digest,
}

type Retained = BTreeMap<EntryId, (PluginId, Digest)>;

#[cfg(test)]
thread_local! {
    /// A test's fault: this thread's next this many writes fail after their rename, as a failed directory sync does.
    pub(crate) static AFTER_RENAME_FAULTS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// The desired-state store for one node. It holds the node key that signs every document it writes.
pub struct DesiredStore {
    dir: PathBuf,
    key: NodeKey,
    /// The lock on the state directory. It is released when the store is dropped.
    _lock: File,
    current: Option<SignedDocument>,
    applied: Option<Applied>,
    converged: Vec<Entry>,
    retained: Retained,
    // Each entry must save its durable binding before another binding can replace it.
    unsaved_bindings: BTreeSet<EntryId>,
}

impl DesiredStore {
    /// Opens the store in `dir`, taking its lock. A store that another open holds is refused as [`KernelError::Locked`]. The
    /// state file, when there is one, must be private and must verify as this node's own signed document; anything else is
    /// refused and nothing is changed.
    pub fn open(dir: &Path, key: NodeKey) -> Result<Self, KernelError> {
        let lock = lock_state_dir(dir)?;
        let mut state = read_state(&dir.join(STATE_FILE))?;
        let signer = key.public();
        let applied = match &state.current {
            None => None,
            Some(signed) => {
                let base = base_of(&signed.document).map_err(KernelError::Refused)?;
                let mut gate = DesiredStateGate::new(signer, base);
                // The stored document is judged at time zero, so an expired document is still verified as this node's own.
                match gate.accept(signed, 0) {
                    Ok(Target::Apply(applied)) => Some(applied),
                    Ok(Target::Hold { .. }) => {
                        return Err(KernelError::Refused(DocRefusal::Malformed(
                            "the stored document has no validity".to_string(),
                        )));
                    }
                    Err(refusal) => return Err(KernelError::Refused(refusal)),
                }
            }
        };
        state.prune_converged();
        let retained = state
            .retained
            .into_iter()
            .map(|record| (record.entry, (record.plugin, record.plan)))
            .collect();
        Ok(DesiredStore {
            dir: dir.to_path_buf(),
            key,
            _lock: lock,
            current: state.current,
            applied,
            converged: state.converged,
            retained,
            unsaved_bindings: BTreeSet::new(),
        })
    }

    /// The public key of this node: the signer every document must carry.
    pub fn signer(&self) -> [u8; 32] {
        self.key.public()
    }

    /// The document the store holds, if one was ever proposed.
    pub fn current(&self) -> Option<&SignedDocument> {
        self.current.as_ref()
    }

    /// The document the gate last applied, if any.
    pub fn applied(&self) -> Option<&Applied> {
        self.applied.as_ref()
    }

    pub(crate) fn binding_unsaved(&self, entry: &EntryId) -> bool {
        self.unsaved_bindings.contains(entry)
    }

    /// The entries that applied with their current config, as the reconciler last reported them.
    pub fn converged(&self) -> &[Entry] {
        &self.converged
    }

    /// The entries whose plans were declined, with the plugin that owned each and the declined plan's digest.
    pub fn retained(&self) -> &Retained {
        &self.retained
    }

    /// Proposes the change list as the next document. The change list is applied to the entries the current document holds,
    /// and the result is signed with the node key, checked through the gate, and written to the state file before it becomes
    /// the current document. A refused change list persists nothing: either every change lands, or none does.
    pub fn propose(
        &mut self,
        changes: Vec<EntryChange>,
        now_ms: u64,
    ) -> Result<SignedDocument, KernelError> {
        self.propose_with_converged(changes, self.converged.clone(), now_ms)
    }

    /// Replaces an entry after a metadata-only change. A matching converged record moves forward in the same save.
    pub(crate) fn put_metadata(
        &mut self,
        previous: &Entry,
        updated: &Entry,
        now_ms: u64,
    ) -> Result<SignedDocument, KernelError> {
        let mut converged = self.converged.clone();
        if let Some(entry) = converged.iter_mut().find(|entry| *entry == previous) {
            *entry = updated.clone();
        }
        self.propose_with_converged(vec![EntryChange::Put(updated.clone())], converged, now_ms)
    }

    fn propose_with_converged(
        &mut self,
        changes: Vec<EntryChange>,
        converged: Vec<Entry>,
        now_ms: u64,
    ) -> Result<SignedDocument, KernelError> {
        let signed = sign_document(self.next_document(changes, now_ms)?, &self.key);
        let applied = self.verify_next(&signed, now_ms)?;
        let mut next = StateFile {
            current: Some(signed.clone()),
            converged,
            retained: records(&self.retained),
        };
        next.prune_converged();
        self.persist(&next)?;
        self.converged = next.converged;
        self.current = Some(signed.clone());
        self.applied = Some(applied);
        Ok(signed)
    }

    fn next_document(
        &self,
        changes: Vec<EntryChange>,
        now_ms: u64,
    ) -> Result<Document, KernelError> {
        let mut named = BTreeSet::new();
        for change in &changes {
            if !named.insert(change.id().0.as_str()) {
                return Err(KernelError::Refused(DocRefusal::DuplicateEntry(
                    change.id().clone(),
                )));
            }
        }
        let (seq, prev, mut entries) = match &self.current {
            None => (1, None, Vec::new()),
            Some(signed) => (
                signed.document.seq + 1,
                Some(signed.document.digest()),
                signed.document.entries.clone(),
            ),
        };
        for change in changes {
            match change {
                EntryChange::Put(entry) => {
                    match entries.iter().position(|held| held.id == entry.id) {
                        Some(index) => entries[index] = entry,
                        None => entries.push(entry),
                    }
                }
                EntryChange::Remove(id) => match entries.iter().position(|held| held.id == id) {
                    Some(index) => {
                        entries.remove(index);
                    }
                    None => {
                        return Err(KernelError::Refused(DocRefusal::Malformed(
                            "a removed entry is not in the document".to_string(),
                        )));
                    }
                },
            }
        }
        Ok(Document {
            node: NodeId::of_public(&self.signer()),
            seq,
            prev,
            issued_at: iso_utc(now_ms),
            expires_at: iso_utc(now_ms.saturating_add(DOCUMENT_TTL_MS)),
            entries,
        })
    }

    fn verify_next(&self, signed: &SignedDocument, now_ms: u64) -> Result<Applied, KernelError> {
        let mut gate = DesiredStateGate::new(self.signer(), self.applied.clone());
        match gate.accept(signed, now_ms) {
            Ok(Target::Apply(applied)) => Ok(applied),
            Ok(Target::Hold { .. }) => Err(KernelError::Refused(DocRefusal::Malformed(
                "the document is already expired".to_string(),
            ))),
            Err(refusal) => Err(KernelError::Refused(refusal)),
        }
    }

    /// Confirm a renamed inverse against the same full document the proposal would have built.
    /// Its original issue time survives a retry at a later time.
    pub(crate) fn adopt_renamed_inverse(
        &mut self,
        changes: Vec<EntryChange>,
        now_ms: u64,
    ) -> Result<Option<SignedDocument>, KernelError> {
        let state = read_state(&self.dir.join(STATE_FILE))?;
        let Some(signed) = state.current else {
            return Ok(None);
        };
        let Some(issued_at) = instant_ms(&signed.document.issued_at) else {
            return Ok(None);
        };
        if signed.document != self.next_document(changes, issued_at)?
            || state.converged != self.converged
            || state.retained != records(&self.retained)
        {
            return Ok(None);
        }
        let applied = self.verify_next(&signed, now_ms)?;
        self.sync_directory()?;
        self.current = Some(signed.clone());
        self.applied = Some(applied);
        Ok(Some(signed))
    }

    /// Binding facts are already durable. Publish the repaired in-memory record
    /// even if its cache cannot be saved; reopen repeats this before any apply.
    pub(crate) fn recover_bindings(
        &mut self,
        events: &[arca_kernel::journal::BindingEvent],
        now_ms: u64,
    ) -> Result<(), KernelError> {
        if events.is_empty() {
            return Ok(());
        }
        let Some(mut signed) = self.current.clone() else {
            return Ok(());
        };
        let old = signed.document.clone();
        let mut converged = self.converged.clone();
        let mut projected = BTreeSet::new();
        for event in events {
            for entry in signed
                .document
                .entries
                .iter_mut()
                .chain(converged.iter_mut())
            {
                let before = entry.digest.clone();
                crate::service_rebind::project(entry, event)?;
                if entry.digest != before {
                    projected.insert(entry.id.clone());
                }
            }
        }
        if signed.document.entries == old.entries && converged == self.converged {
            return Ok(());
        }
        if signed.document.entries != old.entries {
            signed.document.seq = old.seq + 1;
            signed.document.prev = Some(old.digest());
            signed.document.issued_at = iso_utc(now_ms);
            signed.document.expires_at = iso_utc(now_ms.saturating_add(DOCUMENT_TTL_MS));
            signed = sign_document(signed.document, &self.key);
            let mut gate = DesiredStateGate::new(self.signer(), self.applied.clone());
            if !matches!(gate.accept(&signed, now_ms), Ok(Target::Apply(_))) {
                return Err(KernelError::Journal(
                    "repaired binding document was refused".into(),
                ));
            }
        }
        let next = StateFile {
            current: Some(signed.clone()),
            converged,
            retained: records(&self.retained),
        };
        self.applied = Some(Applied {
            seq: signed.document.seq,
            digest: signed.document.digest(),
        });
        self.current = next.current.clone();
        self.converged = next.converged.clone();
        self.unsaved_bindings.extend(projected);
        self.persist(&next)
    }

    /// As [`Self::save_applied`], but the file stays as it is when nothing changed, in the form of the version that wrote it.
    /// That one may start again when this version is on trial.
    pub(crate) fn save_applied_at_start(
        &mut self,
        converged: Vec<Entry>,
        retained: Retained,
    ) -> Result<(), KernelError> {
        if self.converged == converged && self.retained == retained {
            // The process before may have ended between the rename and this step.
            return self.sync_directory();
        }
        self.save_applied(converged, retained)
    }

    /// Persists the converged set and the retained set the reconciler now holds, keeping the current document. Nothing changes
    /// in memory unless the state is written.
    pub fn save_applied(
        &mut self,
        converged: Vec<Entry>,
        retained: Retained,
    ) -> Result<(), KernelError> {
        let mut next = StateFile {
            current: self.current.clone(),
            converged,
            retained: records(&retained),
        };
        next.prune_converged();
        self.persist(&next)?;
        self.converged = next.converged;
        self.retained = retained;
        Ok(())
    }

    /// Whether the state file on disk may hold another document than the one in memory: a write can fail after its
    /// rename, when the parent directory is synced, and leave the new document in place. A file that cannot be read is
    /// counted as one that differs.
    pub(crate) fn disk_differs(&self) -> bool {
        let Ok(state) = read_state(&self.dir.join(STATE_FILE)) else {
            return true;
        };
        state.current != self.current
    }

    /// Rewrites the last accepted signed document after a failed replacement.
    pub(crate) fn restore_current(&mut self) -> Result<(), KernelError> {
        self.persist(&StateFile {
            current: self.current.clone(),
            converged: self.converged.clone(),
            retained: records(&self.retained),
        })
    }

    /// Writes `state` to a new file, makes it durable, and renames it over the state file. A failure before the rename
    /// leaves the old file in place; one after it (the directory sync) leaves the new one, which [`Self::disk_differs`]
    /// tells.
    fn persist(&mut self, state: &StateFile) -> Result<(), KernelError> {
        let bytes = serde_json::to_vec(state).map_err(|_| KernelError::Io {
            path: STATE_FILE.to_string(),
            why: "the state does not serialize".to_string(),
        })?;
        let temp = self.dir.join(TEMP_FILE);
        match fs::remove_file(&temp) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(&temp, &error)),
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)
            .map_err(|error| io_error(&temp, &error))?;
        file.write_all(&bytes)
            .and_then(|()| file.sync_all())
            .map_err(|error| io_error(&temp, &error))?;
        drop(file);
        let path = self.dir.join(STATE_FILE);
        fs::rename(&temp, &path).map_err(|error| io_error(&path, &error))?;
        self.sync_directory()
    }

    fn sync_directory(&mut self) -> Result<(), KernelError> {
        #[cfg(test)]
        if AFTER_RENAME_FAULTS.with(|left| {
            let failing = left.get() > 0;
            left.set(left.get().saturating_sub(1));
            failing
        }) {
            return Err(io_error(&self.dir, &io::Error::other("injected fault")));
        }
        File::open(&self.dir)
            .and_then(|dir| dir.sync_all())
            .map_err(|error| io_error(&self.dir, &error))?;
        self.unsaved_bindings.clear();
        Ok(())
    }
}

impl fmt::Debug for DesiredStore {
    // The node key is left out: a store's debug text must never carry key material.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DesiredStore")
            .field("dir", &self.dir)
            .field(
                "seq",
                &self.current.as_ref().map(|signed| signed.document.seq),
            )
            .finish_non_exhaustive()
    }
}

/// The applied state a stored document continues from. The first document continues from nothing; any later one names the
/// document before it by its digest, and the sequence number before it.
fn base_of(doc: &Document) -> Result<Option<Applied>, DocRefusal> {
    match (doc.seq, &doc.prev) {
        (0, _) => Err(DocRefusal::Malformed("seq starts at 1".to_string())),
        (1, _) => Ok(None),
        (seq, Some(prev)) => Ok(Some(Applied {
            seq: seq - 1,
            digest: prev.clone(),
        })),
        (_, None) => Err(DocRefusal::Malformed(
            "a later document names the one it follows".to_string(),
        )),
    }
}

fn records(retained: &Retained) -> Vec<RetainedRecord> {
    retained
        .iter()
        .map(|(entry, (plugin, plan))| RetainedRecord {
            entry: entry.clone(),
            plugin: plugin.clone(),
            plan: plan.clone(),
        })
        .collect()
}

/// Takes the state directory's exclusive lock, [`LOCK_FILE`], and holds it for as long as the returned file lives. A lock that
/// another open holds is refused as [`KernelError::Locked`]. The store takes it, and so does `arca adopt apply`, so an
/// adoption never runs beside a server over the same state directory.
pub fn lock_state_dir(dir: &Path) -> Result<File, KernelError> {
    let lock_path = dir.join(LOCK_FILE);
    let lock = open_private(&lock_path)?;
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(KernelError::Locked {
            path: lock_path.display().to_string(),
        }),
        Err(TryLockError::Error(error)) => Err(io_error(&lock_path, &error)),
    }
}

/// Opens `path` for reading and writing, creating it at mode 0600 when it is missing. A link is refused before anything is
/// opened, so a dangling link creates nothing and a live one is never chmodded through. The file that was opened must be the
/// one the path names, a regular file owned by this user. The mode is set again on that file, so a file that existed with
/// other bits is made private.
fn open_private(path: &Path) -> Result<File, KernelError> {
    let refuse = |why: &str| KernelError::Io {
        path: path.display().to_string(),
        why: why.to_string(),
    };
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(refuse("the lock file is a symbolic link"));
        }
        Ok(meta) if !meta.is_file() => return Err(refuse("the lock file is not a regular file")),
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(io_error(path, &error)),
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|error| io_error(path, &error))?;
    let opened = file.metadata().map_err(|error| io_error(path, &error))?;
    let linked = fs::symlink_metadata(path).map_err(|error| io_error(path, &error))?;
    if linked.file_type().is_symlink()
        || (linked.dev(), linked.ino()) != (opened.dev(), opened.ino())
    {
        return Err(refuse("the lock file changed while it was opened"));
    }
    if !opened.is_file() {
        return Err(refuse("the lock file is not a regular file"));
    }
    let uid = effective_uid().map_err(|_| refuse("the effective uid cannot be read"))?;
    if opened.uid() != uid {
        return Err(refuse("the lock file is not owned by this user"));
    }
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|error| io_error(path, &error))?;
    Ok(file)
}

/// The state file as it is on disk. A file that is missing is an empty state. A link, a file that is not regular, a file with a
/// group or other bit, or one that does not parse is refused.
fn read_state(path: &Path) -> Result<StateFile, KernelError> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(StateFile::default()),
        Err(error) => return Err(io_error(path, &error)),
    };
    let refuse = |why: &str| KernelError::Io {
        path: path.display().to_string(),
        why: why.to_string(),
    };
    if meta.file_type().is_symlink() {
        return Err(refuse("the state file is a symbolic link"));
    }
    if !meta.is_file() {
        return Err(refuse("the state file is not a regular file"));
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(refuse(
            "the state file has a group or other permission bit; it must be mode 0600",
        ));
    }
    let bytes = fs::read(path).map_err(|error| io_error(path, &error))?;
    serde_json::from_slice(&bytes).map_err(|_| refuse("the state file does not parse"))
}

fn io_error(path: &Path, error: &io::Error) -> KernelError {
    KernelError::Io {
        path: path.display().to_string(),
        why: error.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_start_writes_a_changed_retained_set_and_always_syncs_the_directory() {
        let dir = std::env::temp_dir().join(format!("arca-start-saves-{}", std::process::id()));
        fs::create_dir(&dir).unwrap();
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let mut store = DesiredStore::open(&dir, NodeKey::generate()).unwrap();
        store.save_applied(Vec::new(), Retained::new()).unwrap();
        let file = || fs::metadata(dir.join(STATE_FILE)).unwrap().ino();
        let written = file();

        store
            .save_applied_at_start(Vec::new(), Retained::new())
            .unwrap();
        assert_eq!(file(), written);
        // The process before may have ended before its rename was durable.
        AFTER_RENAME_FAULTS.set(1);
        assert!(
            store
                .save_applied_at_start(Vec::new(), Retained::new())
                .is_err()
        );
        assert_eq!(AFTER_RENAME_FAULTS.replace(0), 0);

        let entry = EntryId("service-gone".into());
        let retained = Retained::from([(
            entry.clone(),
            (PluginId("toy.scratch".into()), Digest::of(b"plan")),
        )]);
        store.save_applied_at_start(Vec::new(), retained).unwrap();
        let state = read_state(&dir.join(STATE_FILE)).unwrap();
        assert_eq!(state.retained.len(), 1);
        assert_eq!(state.retained[0].entry, entry);
        fs::remove_dir_all(dir).unwrap();
    }
}
