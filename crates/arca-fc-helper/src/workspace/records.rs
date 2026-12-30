//! Durable records of moves, held by the privileged helper alone.
//!
//! In the workspace disk directory, per workspace: `<id>.moved` is the source's
//! mark and `<id>.arriving` the target's fence. Host wide, in `moves/`: this
//! host's signing key, the keys of paired hosts, the target's ledger and its
//! clock floor. A file is replaced whole or not at all, and content that this
//! version does not know is never read as "nothing there".
//!
//! Releases before the first move know none of these files. While `<id>.moved`
//! is there, the ownership marker `<id>` therefore holds a word that they do not
//! know, and they refuse to boot, change or remove such a disk.
use super::migration::{absent, err, read_file};
use arca_fc_migrate::v2_core::*;
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use serde::{Serialize, de::DeserializeOwned};
use std::{
    cell::Cell,
    fs::{self, File},
    io::{self, Read as _, Write as _},
    os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _},
    path::{Path, PathBuf},
    sync::Mutex,
};

const MAX_RECORD_BYTES: u64 = 4096;

fn sync_directory(path: &Path) -> io::Result<()> {
    File::open(path.parent().expect("record directory"))?.sync_all()
}

fn read(path: &Path) -> Result<Option<Vec<u8>>, StoreError> {
    if absent(path).map_err(|_| StoreError::Unavailable)? {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    read_file(path)
        .map_err(|_| StoreError::UnrecognizedState)?
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| StoreError::Unavailable)?;
    if bytes.len() as u64 > MAX_RECORD_BYTES {
        return Err(StoreError::UnrecognizedState);
    }
    Ok(Some(bytes))
}

fn load<T: DeserializeOwned>(path: &Path) -> Result<Option<T>, StoreError> {
    read(path)?
        .map(|bytes| serde_json::from_slice(&bytes).map_err(|_| StoreError::UnrecognizedState))
        .transpose()
}

// The caller holds the lock that covers `path` and its `.tmp` name.
fn publish(path: &Path, contents: &[u8]) -> Result<(), StoreError> {
    let temp = path.with_extension("tmp");
    let staged = (|| {
        match fs::remove_file(&temp) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => (),
        }
        let mut file = File::options()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp)?;
        file.write_all(contents)?;
        file.sync_all()
    })();
    if staged.is_err() {
        let _ = fs::remove_file(&temp);
        return Err(StoreError::Unavailable);
    }
    fs::rename(&temp, path)
        .and_then(|()| sync_directory(path))
        .map_err(|_| StoreError::Indeterminate)
}

fn erase(path: &Path) -> Result<(), StoreError> {
    match fs::remove_file(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => {
            return Err(StoreError::Indeterminate);
        }
        _ => (),
    }
    sync_directory(path).map_err(|_| StoreError::Indeterminate)
}

/// The word in the ownership marker of a disk that a move has fenced on its source.
pub(super) const MOVED: &[u8] = b"moved";

fn has_word(marker: &Path) -> Result<bool, StoreError> {
    read(marker).map(|bytes| bytes.as_deref() == Some(MOVED))
}

/// Keep older releases from the disk. Only a disk without a block-device owner moves, so no owner's word is lost.
fn bar(marker: &Path) -> Result<(), StoreError> {
    if has_word(marker)? {
        return Ok(());
    }
    match absent(marker) {
        Ok(true) => publish(marker, MOVED),
        _ => Err(StoreError::Conflict),
    }
}

fn lift(marker: &Path) -> Result<(), StoreError> {
    if has_word(marker)? {
        erase(marker)
    } else {
        Ok(())
    }
}

/// A helper that was cut just before it wrote the mark leaves the word without it. The caller holds the disk's lock.
pub(super) fn lift_stale(marker: &Path) -> Result<(), String> {
    if absent(&marker.with_extension("moved"))? {
        lift(marker).map_err(|error| err(CoreError::from(error)))?;
    }
    Ok(())
}

/// After a write of unknown durability this process trusts nothing it reads.
/// The next one syncs the directory first, so it reads what is durable.
#[derive(Default)]
struct Doubt(Cell<bool>);

impl Doubt {
    fn check(&self) -> Result<(), StoreError> {
        if self.0.get() {
            return Err(StoreError::Unavailable);
        }
        Ok(())
    }

    fn note(&self, result: Result<(), StoreError>) -> Result<(), StoreError> {
        if result == Err(StoreError::Indeterminate) {
            self.0.set(true);
        }
        result
    }
}

/// The source's mark. The caller holds the workspace's transfer lock.
pub(super) struct MarkFile {
    path: PathBuf,
    doubt: Doubt,
}

impl MarkFile {
    pub(super) fn open(marker: &Path) -> Result<Self, String> {
        let path = marker.with_extension("moved");
        sync_directory(&path).map_err(err)?;
        Ok(Self {
            path,
            doubt: Doubt::default(),
        })
    }
}

impl SourceStore for MarkFile {
    fn load(&self) -> Result<Option<SourceMark>, StoreError> {
        self.doubt.check()?;
        load(&self.path)
    }

    fn cas(
        &mut self,
        expected: Option<&SourceMark>,
        next: Option<SourceMark>,
    ) -> Result<(), StoreError> {
        if self.load()?.as_ref() != expected {
            return Err(StoreError::Conflict);
        }
        let marker = self.path.with_extension("");
        self.doubt.note(match next {
            // The word comes first and goes first. So where the mark is written, no older release boots the disk, and
            // where it is erased, the disk may boot here already.
            Some(mark) => bar(&marker)
                .map_err(|_| StoreError::Unavailable)
                .and_then(|()| publish(&self.path, &json(&mark))),
            None => lift(&marker).and_then(|()| erase(&self.path)),
        })
    }
}

fn json(record: &impl Serialize) -> Vec<u8> {
    serde_json::to_vec(record).expect("a record is plain data")
}

fn moves(disks: &Path) -> Result<PathBuf, String> {
    let path = disks.join("moves");
    match fs::DirBuilder::new().mode(0o700).create(&path) {
        Ok(()) => sync_directory(&path).map_err(err)?,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (),
        Err(error) => return Err(err(error)),
    }
    if !path.symlink_metadata().map_err(err)?.is_dir() {
        return Err("invalid move record directory".into());
    }
    Ok(path)
}

// Host-wide records are written by moves of different workspaces.
fn lock(moves: &Path) -> io::Result<File> {
    let file = File::options()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(moves.join("lock"))?;
    file.lock()?;
    Ok(file)
}

/// The target's ledger, opened for one workspace whose transfer lock the
/// caller holds. That lock is the core's workspace lock.
pub(super) struct Ledger {
    moves: PathBuf,
    disks: PathBuf,
    workspace: WorkspaceId,
    doubt: Doubt,
}

impl Ledger {
    pub(super) fn open(marker: &Path, workspace: WorkspaceId) -> Result<Self, String> {
        let disks = marker.parent().expect("marker directory").to_owned();
        let moves = moves(&disks)?;
        File::open(&disks)
            .and_then(|dir| dir.sync_all())
            .and_then(|()| File::open(&moves)?.sync_all())
            .map_err(err)?;
        Ok(Self {
            moves,
            disks,
            workspace,
            doubt: Doubt::default(),
        })
    }

    fn entry(&self, id: &MigrationId) -> PathBuf {
        self.moves.join(format!("{id}.json"))
    }

    fn fence(&self, workspace: &WorkspaceId) -> PathBuf {
        self.disks.join(format!("{workspace}.arriving"))
    }

    fn write(&self, work: impl FnOnce() -> Result<(), StoreError>) -> Result<(), StoreError> {
        self.doubt.check()?;
        let _lock = lock(&self.moves).map_err(|_| StoreError::Unavailable)?;
        self.doubt.note(work())
    }
}

impl TargetLedger for Ledger {
    fn get(&self, id: &MigrationId) -> Result<Option<LedgerEntry>, StoreError> {
        self.doubt.check()?;
        load(&self.entry(id))
    }

    fn cas(
        &mut self,
        id: &MigrationId,
        expected: Option<&LedgerEntry>,
        next: LedgerEntry,
    ) -> Result<(), StoreError> {
        self.write(|| {
            let path = self.entry(id);
            if load(&path)?.as_ref() != expected {
                return Err(StoreError::Conflict);
            }
            publish(&path, &json(&next))
        })
    }

    fn floor(&self) -> Result<u64, StoreError> {
        self.doubt.check()?;
        Ok(load(&self.moves.join("floor"))?.unwrap_or(0))
    }

    fn advance_floor(&mut self, new_floor: u64) -> Result<u64, StoreError> {
        self.write(|| {
            let path = self.moves.join("floor");
            if load::<u64>(&path)?.unwrap_or(0) >= new_floor {
                return Ok(());
            }
            publish(&path, &json(&new_floor))
        })?;
        self.floor()
    }

    fn gc_aborted_up_to(&mut self, floor: u64) -> Result<usize, StoreError> {
        let mut removed = 0;
        self.write(|| {
            let files = fs::read_dir(&self.moves).map_err(|_| StoreError::Unavailable)?;
            for file in files {
                let path = file.map_err(|_| StoreError::Unavailable)?.path();
                if path.extension().is_none_or(|kind| kind != "json") {
                    continue;
                }
                // An entry that cannot be read is kept, and blocks only itself.
                let Ok(Some(LedgerEntry::RollbackAcknowledged(tuple))) = load(&path) else {
                    continue;
                };
                let fence = load::<DestFence>(&self.fence(&tuple.workspace_id))?;
                if tuple.not_after_unix_s <= floor && fence != Some(DestFence::from(&tuple)) {
                    erase(&path)?;
                    removed += 1;
                }
            }
            Ok(())
        })?;
        Ok(removed)
    }

    fn gc_retired(&mut self, id: &MigrationId, expected: &LedgerEntry) -> Result<(), StoreError> {
        self.write(|| {
            let path = self.entry(id);
            if load(&path)?.as_ref() != Some(expected) {
                return Err(StoreError::Conflict);
            }
            erase(&path)
        })
    }

    fn try_lock_workspace(&mut self, ws: &WorkspaceId) -> Result<bool, StoreError> {
        Ok(*ws == self.workspace)
    }

    fn unlock_workspace(&mut self, _: &WorkspaceId) {}

    fn set_dest_fence(&mut self, ws: &WorkspaceId, fence: DestFence) -> Result<(), StoreError> {
        self.write(|| {
            let path = self.fence(ws);
            if load::<DestFence>(&path)?.is_some() {
                return Err(StoreError::Conflict);
            }
            publish(&path, &json(&fence))
        })
    }

    fn clear_dest_fence(&mut self, ws: &WorkspaceId, fence: DestFence) -> Result<(), StoreError> {
        self.write(|| {
            let path = self.fence(ws);
            if load(&path)? != Some(fence) {
                return Err(StoreError::Conflict);
            }
            erase(&path)
        })
    }

    fn dest_fence(&self, ws: &WorkspaceId) -> Result<Option<DestFence>, StoreError> {
        self.doubt.check()?;
        load(&self.fence(ws))
    }
}

/// The move to this host that is not over: its ledger entry, or `None` inside if the entry is missing.
/// The caller holds the workspace's lock, or only wants a refusal.
pub(super) fn arrival(marker: &Path) -> Result<Option<Option<LedgerEntry>>, String> {
    let sentence = |error| err(CoreError::from(error));
    let Some(fence) = load::<DestFence>(&marker.with_extension("arriving")).map_err(sentence)?
    else {
        return Ok(None);
    };
    let entry = marker
        .with_file_name("moves")
        .join(format!("{}.json", fence.migration_id));
    load(&entry).map(Some).map_err(sentence)
}

/// Whether this host may boot the disk of a move to it that is not over.
pub(super) fn arrival_owns_disk(marker: &Path) -> Result<Option<bool>, String> {
    Ok(arrival(marker)?.map(|entry| {
        matches!(
            entry,
            Some(LedgerEntry::Committed(_) | LedgerEntry::Uncertain(_) | LedgerEntry::Trying(_))
        )
    }))
}

/// This host's key, and the key it trusts for one paired host.
pub(super) struct Keys {
    own: SigningKey,
    /// The key was made just now, so no earlier attempt can name it.
    pub(super) fresh: bool,
    moves: PathBuf,
    peer: String,
    trusted: Mutex<Option<KeyId>>,
}

impl Keys {
    /// `peer` is the authenticated Link identity, checked by the caller.
    pub(super) fn open(disks: &Path, peer: &str) -> Result<Self, String> {
        let moves = moves(disks)?;
        let _lock = lock(&moves).map_err(err)?;
        let path = moves.join("key");
        let stored = read(&path).map_err(|_| "cannot read this host's move key")?;
        let fresh = stored.is_none();
        let seed: [u8; 32] = match stored {
            Some(seed) => seed.try_into().map_err(|_| "invalid move key")?,
            None => {
                let mut seed = [0; 32];
                getrandom::fill(&mut seed).map_err(err)?;
                publish(&path, &seed).map_err(|_| "cannot store this host's move key")?;
                seed
            }
        };
        let trusted = read(&moves.join(format!("peer-{peer}")))
            .map_err(|_| "cannot read the other host's move key")?
            .map(|text| String::from_utf8_lossy(&text).parse())
            .transpose()?;
        Ok(Self {
            own: SigningKey::from_bytes(&seed),
            fresh,
            moves,
            peer: peer.into(),
            trusted: Mutex::new(trusted),
        })
    }

    pub(super) fn id(&self) -> KeyId {
        KeyId(self.own.verifying_key().to_bytes())
    }

    /// Trust the first key a paired host shows, and never another one. The
    /// owner has approved this move between the two hosts.
    pub(super) fn trust(&self, key: &KeyId) -> Result<(), String> {
        let mut trusted = self.trusted.lock().map_err(err)?;
        if *key == self.id() || VerifyingKey::from_bytes(&key.0).is_err() {
            return Err("the other host shows an unusable move key".into());
        }
        match *trusted {
            Some(known) if known == *key => Ok(()),
            Some(_) => Err(format!(
                "the other host's move key changed; if it was reinstalled, remove peer-{} from this host's move records",
                self.peer
            )),
            None => {
                let _lock = lock(&self.moves).map_err(err)?;
                let path = self.moves.join(format!("peer-{}", self.peer));
                publish(&path, key.to_string().as_bytes())
                    .map_err(|_| "cannot store the other host's move key")?;
                *trusted = Some(*key);
                Ok(())
            }
        }
    }
}

impl ProofAuthority for Keys {
    fn sign(&self, key: &KeyId, msg: &[u8]) -> Result<Signature, AuthError> {
        if *key != self.id() {
            return Err(AuthError::SigningFailed);
        }
        Ok(Signature(self.own.sign(msg).to_bytes()))
    }

    fn verify(&self, key: &KeyId, msg: &[u8], sig: &Signature) -> Result<(), AuthError> {
        let known = self
            .trusted
            .lock()
            .is_ok_and(|trusted| *trusted == Some(*key));
        if !known {
            return Err(AuthError::InvalidSignature);
        }
        VerifyingKey::from_bytes(&key.0)
            .and_then(|key| key.verify_strict(msg, &sig.0.into()))
            .map_err(|_| AuthError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const WORKSPACE: &str = "svc_0123456789abcdef0123456789abcdef";

    struct Dir(PathBuf);

    impl Dir {
        fn new() -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let path = std::env::temp_dir().join(format!(
                "records-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn marker(&self) -> PathBuf {
            self.0.join(WORKSPACE)
        }

        fn ledger(&self) -> Ledger {
            Ledger::open(&self.marker(), workspace()).unwrap()
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn workspace() -> WorkspaceId {
        WORKSPACE.try_into().unwrap()
    }

    fn tuple(id: u8, not_after_unix_s: u64) -> AttemptTuple {
        AttemptTuple {
            workspace_id: workspace(),
            migration_id: MigrationId([id; 16]),
            source_key: KeyId([1; 32]),
            target_key: KeyId([2; 32]),
            snapshot_digest: Digest32([3; 32]),
            not_after_unix_s,
        }
    }

    #[test]
    fn records_survive_a_new_process_and_compare_before_writing() {
        let dir = Dir::new();
        let (a, b) = (tuple(1, 100), tuple(2, 100));
        let mut mark = MarkFile::open(&dir.marker()).unwrap();
        mark.cas(None, Some(SourceMark::Activated(a))).unwrap();
        assert_eq!(
            mark.cas(None, Some(SourceMark::Activated(b))),
            Err(StoreError::Conflict)
        );
        let mut mark = MarkFile::open(&dir.marker()).unwrap();
        assert_eq!(mark.load(), Ok(Some(SourceMark::Activated(a))));
        mark.cas(Some(&SourceMark::Activated(a)), None).unwrap();
        assert_eq!(mark.load(), Ok(None));

        let mut ledger = dir.ledger();
        ledger.set_dest_fence(&workspace(), (&a).into()).unwrap();
        assert_eq!(arrival_owns_disk(&dir.marker()), Ok(Some(false)));
        assert_eq!(
            ledger.set_dest_fence(&workspace(), (&b).into()),
            Err(StoreError::Conflict)
        );
        assert_eq!(
            ledger.clear_dest_fence(&workspace(), (&b).into()),
            Err(StoreError::Conflict)
        );
        let id = a.migration_id;
        ledger.cas(&id, None, LedgerEntry::Admitted(a)).unwrap();
        assert_eq!(arrival_owns_disk(&dir.marker()), Ok(Some(false)));
        ledger
            .cas(
                &id,
                Some(&LedgerEntry::Admitted(a)),
                LedgerEntry::Committed(a),
            )
            .unwrap();
        assert_eq!(arrival_owns_disk(&dir.marker()), Ok(Some(true)));
        assert_eq!(dir.ledger().get(&id), Ok(Some(LedgerEntry::Committed(a))));
        assert_eq!(ledger.advance_floor(9), Ok(9));
        assert_eq!(dir.ledger().advance_floor(5), Ok(9));
        ledger.clear_dest_fence(&workspace(), (&a).into()).unwrap();
        assert_eq!(arrival_owns_disk(&dir.marker()), Ok(None));
    }

    #[test]
    fn collection_keeps_what_may_still_matter() {
        let dir = Dir::new();
        let mut ledger = dir.ledger();
        let entries = [
            LedgerEntry::RollbackAcknowledged(tuple(1, 100)),
            LedgerEntry::RollbackAcknowledged(tuple(2, 101)),
            LedgerEntry::RollbackAcknowledged(tuple(3, 100)),
            LedgerEntry::Aborted(tuple(4, 100)),
        ];
        for entry in &entries {
            ledger
                .cas(&entry.tuple().migration_id, None, *entry)
                .unwrap();
        }
        let fenced = tuple(3, 100);
        ledger
            .set_dest_fence(&workspace(), (&fenced).into())
            .unwrap();
        fs::write(dir.0.join("moves/ff.json"), "not a record").unwrap();
        assert_eq!(ledger.gc_aborted_up_to(100), Ok(1));
        let kept = entries.map(|entry| ledger.get(&entry.tuple().migration_id).unwrap().is_some());
        assert_eq!(kept, [false, true, true, true]);
        assert!(dir.0.join("moves/ff.json").exists());
    }

    #[test]
    fn unknown_content_is_never_an_empty_record() {
        let dir = Dir::new();
        for text in [
            "",
            "migration activated",
            "{}",
            "null",
            "{\"activated\":{}}",
        ] {
            fs::write(dir.marker().with_extension("moved"), text).unwrap();
            fs::write(dir.marker().with_extension("arriving"), text).unwrap();
            let mut mark = MarkFile::open(&dir.marker()).unwrap();
            assert_eq!(mark.load(), Err(StoreError::UnrecognizedState), "{text}");
            assert_eq!(mark.cas(None, None), Err(StoreError::UnrecognizedState));
            assert!(arrival_owns_disk(&dir.marker()).is_err());
        }
        fs::remove_file(dir.marker().with_extension("moved")).unwrap();
        std::os::unix::fs::symlink("/dev/null", dir.marker().with_extension("moved")).unwrap();
        let mark = MarkFile::open(&dir.marker()).unwrap();
        assert_eq!(mark.load(), Err(StoreError::UnrecognizedState));
    }

    #[test]
    fn a_failed_write_says_whether_it_happened() {
        let dir = Dir::new();
        let mut mark = MarkFile::open(&dir.marker()).unwrap();
        let next = Some(SourceMark::Activated(tuple(1, 100)));
        // Nothing was written when even the temporary file is impossible.
        fs::create_dir(dir.marker().with_extension("tmp")).unwrap();
        assert_eq!(mark.cas(None, next), Err(StoreError::Unavailable));
        assert_eq!(mark.load(), Ok(None));
        fs::remove_dir(dir.marker().with_extension("tmp")).unwrap();
        // A failed rename is in doubt, and this process stops trusting reads.
        fs::create_dir(dir.marker().with_extension("arriving")).unwrap();
        let ledger = dir.ledger();
        assert_eq!(
            ledger.write(|| publish(&dir.marker().with_extension("arriving"), b"x")),
            Err(StoreError::Indeterminate)
        );
        assert_eq!(ledger.floor(), Err(StoreError::Unavailable));
        assert_eq!(dir.ledger().floor(), Ok(0));
    }

    #[test]
    fn a_host_trusts_the_first_key_of_a_peer_and_no_other() {
        let (here, there, other) = (Dir::new(), Dir::new(), Dir::new());
        let peer = "a".repeat(64);
        let source = Keys::open(&here.0, &peer).unwrap();
        let target = Keys::open(&there.0, &peer).unwrap();
        let stranger = Keys::open(&other.0, &peer).unwrap();
        assert!(source.fresh);
        let again = Keys::open(&here.0, &peer).unwrap();
        assert!(!again.fresh && again.id() == source.id());
        let sign = |keys: &Keys| {
            Certificate::sign(keys, &keys.id(), CertKind::Aborted, tuple(1, 100)).unwrap()
        };
        let check = |keys: &Keys, cert: &Certificate, signer: KeyId| {
            cert.verify(keys, &signer, CertKind::Aborted, &tuple(1, 100))
        };
        let cert = sign(&target);
        assert!(check(&source, &cert, target.id()).is_err());
        assert!(source.trust(&source.id()).is_err());
        source.trust(&target.id()).unwrap();
        check(&source, &cert, target.id()).unwrap();
        // The choice is durable, for this peer only.
        let again = Keys::open(&here.0, &peer).unwrap();
        check(&again, &cert, target.id()).unwrap();
        assert!(again.trust(&stranger.id()).unwrap_err().contains("changed"));
        assert!(check(&again, &sign(&stranger), stranger.id()).is_err());
        assert!(check(&again, &sign(&stranger), target.id()).is_err());
        let elsewhere = Keys::open(&here.0, &"b".repeat(64)).unwrap();
        assert!(check(&elsewhere, &cert, target.id()).is_err());
        // A host never signs with a key that is not its own.
        assert!(
            Certificate::sign(&source, &target.id(), CertKind::Aborted, tuple(1, 100)).is_err()
        );
    }

    #[test]
    fn an_unreadable_marker_is_not_treated_as_absent() {
        let dir = Dir::new();
        // A directory in place of the marker file fails closed even as root.
        fs::create_dir(dir.marker()).unwrap();
        assert_eq!(bar(&dir.marker()), Err(StoreError::UnrecognizedState));
        assert_eq!(lift(&dir.marker()), Err(StoreError::UnrecognizedState));
        assert!(lift_stale(&dir.marker()).is_err());

        // A symlink in place of the marker file also fails closed (O_NOFOLLOW).
        let linked = Dir::new();
        let target = linked.0.join("elsewhere");
        fs::write(&target, MOVED).unwrap();
        std::os::unix::fs::symlink(&target, linked.marker()).unwrap();
        assert_eq!(bar(&linked.marker()), Err(StoreError::UnrecognizedState));
        assert_eq!(lift(&linked.marker()), Err(StoreError::UnrecognizedState));
        assert!(lift_stale(&linked.marker()).is_err());

        // A normal marker held by another owner still reports Conflict on bar and is preserved by lift.
        let owned = Dir::new();
        fs::write(owned.marker(), b"helper").unwrap();
        assert_eq!(bar(&owned.marker()), Err(StoreError::Conflict));
        assert_eq!(lift(&owned.marker()), Ok(()));
        assert_eq!(fs::read(owned.marker()).unwrap(), b"helper");
    }
}
