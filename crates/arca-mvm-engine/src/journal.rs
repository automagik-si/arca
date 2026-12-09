//! Durable intents for instance lifecycle operations. The journal is opened by one
//! controller on a node and the controller serializes lifecycle operations through it.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::LaunchError;
use crate::class::ClassKey;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InstanceState {
    Reserved,
    Creating,
    Restoring,
    Identifying,
    Running,
    Draining,
    Destroying,
    Gone,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Step {
    HoldResources,
    CreateJail,
    Restore,
    Identify,
    Serve,
    Drain,
    Destroy,
    ReleaseResources,
}

impl InstanceState {
    fn intent(self) -> (Step, Option<Step>) {
        match self {
            Self::Reserved => (Step::HoldResources, Some(Step::ReleaseResources)),
            Self::Creating => (Step::CreateJail, Some(Step::Destroy)),
            Self::Restoring => (Step::Restore, Some(Step::Destroy)),
            Self::Identifying => (Step::Identify, Some(Step::Destroy)),
            Self::Running => (Step::Serve, Some(Step::Drain)),
            Self::Draining => (Step::Drain, Some(Step::Destroy)),
            Self::Destroying => (Step::Destroy, None),
            Self::Gone => (Step::ReleaseResources, None),
        }
    }

    fn allows(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Reserved, Self::Creating)
                | (Self::Creating, Self::Restoring)
                | (Self::Restoring, Self::Identifying)
                | (Self::Identifying, Self::Running)
                | (Self::Running, Self::Draining)
        )
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalRecord {
    pub instance_id: String,
    /// Monotonic across starts on this node, including starts aborted during reservation.
    pub generation: u64,
    pub class_key: ClassKey,
    pub pool_or_group: String,
    pub jail: String,
    pub slot: Option<u32>,
    pub tap: Option<String>,
    pub volume: Option<String>,
    pub cpu_milli: u32,
    pub memory_mib: u64,
    pub state: InstanceState,
    pub step: Step,
    pub inverse: Option<Step>,
    pub created_at_s: u64,
    pub updated_at_s: u64,
    pub last_active_at_s: u64,
}

#[derive(Debug)]
pub struct Reservation {
    pub instance_id: String,
    pub class_key: ClassKey,
    pub pool_or_group: String,
    pub jail: String,
    pub slot: Option<u32>,
    pub tap: Option<String>,
    /// A stable volume identifier on this node.
    pub volume: Option<String>,
    pub cpu_milli: u32,
    pub memory_mib: u64,
}

/// A successful save must survive a process or host crash. The backing store has a
/// single writer for the lifetime of the journal.
pub trait JournalStore {
    fn load(&mut self) -> io::Result<Vec<JournalRecord>>;
    fn save(&mut self, record: &JournalRecord) -> io::Result<()>;
    fn load_checkpoint(&mut self) -> io::Result<JournalCheckpoint>;
    /// Persist the checkpoint before deleting any of the supplied Gone records.
    fn compact(&mut self, checkpoint: &JournalCheckpoint, gone: &BTreeSet<u64>) -> io::Result<()>;
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct JournalCheckpoint {
    /// The greatest generation observed when the checkpoint was written.
    pub high_water: u64,
    /// Live generations superseded by records that have already been compacted.
    pub fenced: BTreeSet<u64>,
}

#[derive(Default)]
pub struct MemoryJournalStore {
    records: BTreeMap<u64, JournalRecord>,
    checkpoint: JournalCheckpoint,
}

impl JournalStore for MemoryJournalStore {
    fn load(&mut self) -> io::Result<Vec<JournalRecord>> {
        Ok(self.records.values().cloned().collect())
    }

    fn save(&mut self, record: &JournalRecord) -> io::Result<()> {
        self.records.insert(record.generation, record.clone());
        Ok(())
    }

    fn load_checkpoint(&mut self) -> io::Result<JournalCheckpoint> {
        Ok(self.checkpoint.clone())
    }

    fn compact(&mut self, checkpoint: &JournalCheckpoint, gone: &BTreeSet<u64>) -> io::Result<()> {
        self.checkpoint = checkpoint.clone();
        for generation in gone {
            self.records.remove(generation);
        }
        Ok(())
    }
}

const CHECKPOINT_FILE: &str = "high_water.json";

/// Each generation has one file containing its current intent. Save syncs the
/// replacement, renames it over the old record and syncs the directory before
/// returning. An interrupted write leaves the old or new intent and may leave a temp file.
pub struct FileJournalStore {
    path: PathBuf,
    directory: File,
    _lock: File,
}

impl FileJournalStore {
    /// Open an existing directory dedicated to this journal.
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref().to_owned();
        let directory = File::open(&path)?;
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(path.join("journal.lock"))?;
        lock.try_lock()?;
        Ok(Self {
            path,
            directory,
            _lock: lock,
        })
    }

    fn write_json(&self, name: &str, value: &impl Serialize) -> io::Result<()> {
        let temp = self.path.join("record.tmp");
        // Discard the temp left by an interrupted write. Creation is exclusive.
        if let Err(error) = fs::remove_file(&temp)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error);
        }
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&temp)?;
        serde_json::to_writer(&mut file, value)?;
        file.flush()?;
        file.sync_all()?;
        fs::rename(temp, self.path.join(name))?;
        self.directory.sync_all()
    }
}

impl JournalStore for FileJournalStore {
    fn load(&mut self) -> io::Result<Vec<JournalRecord>> {
        let mut records = Vec::new();
        for entry in fs::read_dir(&self.path)? {
            let path = entry?.path();
            if path.file_name().is_some_and(|name| name != CHECKPOINT_FILE)
                && path
                    .extension()
                    .is_some_and(|extension| extension == "json")
            {
                let record: JournalRecord = serde_json::from_reader(File::open(&path)?)?;
                if path
                    .file_stem()
                    .and_then(|name| name.to_str())
                    .and_then(|name| name.parse().ok())
                    != Some(record.generation)
                {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "journal filename and generation disagree",
                    ));
                }
                records.push(record);
            }
        }
        Ok(records)
    }

    fn save(&mut self, record: &JournalRecord) -> io::Result<()> {
        self.write_json(&format!("{}.json", record.generation), record)
    }

    fn load_checkpoint(&mut self) -> io::Result<JournalCheckpoint> {
        match File::open(self.path.join(CHECKPOINT_FILE)) {
            Ok(file) => Ok(serde_json::from_reader(file)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Ok(JournalCheckpoint::default())
            }
            Err(error) => Err(error),
        }
    }

    fn compact(&mut self, checkpoint: &JournalCheckpoint, gone: &BTreeSet<u64>) -> io::Result<()> {
        self.write_json(CHECKPOINT_FILE, checkpoint)?;
        for generation in gone {
            fs::remove_file(self.path.join(format!("{generation}.json")))?;
        }
        self.directory.sync_all()
    }
}

pub struct Journal<S> {
    store: S,
    records: BTreeMap<u64, JournalRecord>,
    active: BTreeSet<u64>,
    in_flight: BTreeSet<u64>,
    latest_instance: BTreeMap<String, u64>,
    latest_volume: BTreeMap<String, u64>,
    checkpoint: JournalCheckpoint,
    accepting: bool,
    failed: bool,
}

impl<S: JournalStore> Journal<S> {
    pub fn open(mut store: S) -> Result<Self, LaunchError> {
        let records = store.load().map_err(journal_error)?;
        let checkpoint = store.load_checkpoint().map_err(journal_error)?;
        let mut journal = Self {
            store,
            records: BTreeMap::new(),
            active: BTreeSet::new(),
            in_flight: BTreeSet::new(),
            latest_instance: BTreeMap::new(),
            latest_volume: BTreeMap::new(),
            checkpoint,
            accepting: true,
            failed: false,
        };
        let mut gone = BTreeSet::new();
        for record in records {
            if record.generation == 0
                || journal.records.contains_key(&record.generation)
                || record.state.intent() != (record.step, record.inverse)
            {
                return Err(LaunchError("invalid lifecycle journal record".into()));
            }
            if record.state == InstanceState::Gone {
                gone.insert(record.generation);
            }
            journal.index(record);
        }
        if !gone.is_empty() {
            journal.compact_gone(&gone)?;
        }
        Ok(journal)
    }

    pub fn get(&self, generation: u64) -> Option<&JournalRecord> {
        self.records.get(&generation)
    }

    pub fn active_records(&self) -> impl Iterator<Item = &JournalRecord> {
        self.active
            .iter()
            .map(|generation| &self.records[generation])
    }

    pub fn is_in_flight(&self, generation: u64) -> bool {
        self.in_flight.contains(&generation)
    }

    pub(crate) fn finish_step(&mut self, generation: u64) {
        self.in_flight.remove(&generation);
    }

    pub(crate) fn is_gone(&self, generation: u64) -> bool {
        self.get(generation).map_or_else(
            || generation != 0 && generation <= self.checkpoint.high_water,
            |record| record.state == InstanceState::Gone,
        )
    }

    /// The newest live intent for this volume. A predecessor may still be undergoing
    /// cleanup. Creating the successor is fenced until that cleanup is confirmed.
    pub fn active_generation(&self, volume: &str) -> Option<u64> {
        let generation = *self.latest_volume.get(volume)?;
        let record = &self.records[&generation];
        (record.state != InstanceState::Gone && self.is_current(record)).then_some(generation)
    }

    pub fn is_current(&self, record: &JournalRecord) -> bool {
        !self.checkpoint.fenced.contains(&record.generation)
            && self.latest_instance.get(&record.instance_id) == Some(&record.generation)
            && record
                .volume
                .as_ref()
                .is_none_or(|volume| self.latest_volume.get(volume) == Some(&record.generation))
    }

    pub fn stop_admitting(&mut self) {
        self.accepting = false;
    }

    /// Persist the resource claim before creating a jail, tap or attaching a volume.
    pub fn reserve(&mut self, reservation: Reservation) -> Result<u64, LaunchError> {
        if !self.accepting {
            return Err(LaunchError("the host is draining".into()));
        }
        if self.active_records().any(|record| {
            record.jail == reservation.jail
                || (record.pool_or_group == reservation.pool_or_group
                    && record.slot.is_some()
                    && record.slot == reservation.slot)
                || (record.tap.is_some() && record.tap == reservation.tap)
        }) {
            return Err(LaunchError(
                "the jail, slot or tap is already reserved".into(),
            ));
        }
        let generation = self
            .checkpoint
            .high_water
            .checked_add(1)
            .ok_or_else(|| LaunchError("lifecycle journal generations exhausted".into()))?;
        let state = InstanceState::Reserved;
        let (step, inverse) = state.intent();
        let now = unix_seconds();
        self.save(JournalRecord {
            instance_id: reservation.instance_id,
            generation,
            class_key: reservation.class_key,
            pool_or_group: reservation.pool_or_group,
            jail: reservation.jail,
            slot: reservation.slot,
            tap: reservation.tap,
            volume: reservation.volume,
            cpu_milli: reservation.cpu_milli,
            memory_mib: reservation.memory_mib,
            state,
            step,
            inverse,
            created_at_s: now,
            updated_at_s: now,
            last_active_at_s: now,
        })?;
        self.in_flight.insert(generation);
        Ok(generation)
    }

    /// Persist the next intent, then run its effect. An effect failure leaves the
    /// intent recorded for cleanup. Advance again only after the effect succeeds.
    pub fn advance<T>(
        &mut self,
        generation: u64,
        next: InstanceState,
        effect: impl FnOnce(&JournalRecord) -> Result<T, LaunchError>,
    ) -> Result<T, LaunchError> {
        let result = self
            .begin_step(generation, next)
            .and_then(|record| effect(&record));
        if result.is_err() || next == InstanceState::Running {
            self.finish_step(generation);
        }
        result
    }

    /// Persist an intent and protect it from periodic reconciliation while the
    /// controller performs its effect outside the journal lock.
    pub fn begin_step(
        &mut self,
        generation: u64,
        next: InstanceState,
    ) -> Result<JournalRecord, LaunchError> {
        let record = self.record(generation)?;
        if !record.state.allows(next) {
            return Err(LaunchError(format!(
                "invalid instance transition {:?} -> {next:?}",
                record.state
            )));
        }
        if next != InstanceState::Draining
            && (!self.accepting || !self.is_current(record) || self.has_predecessor(record))
        {
            return Err(LaunchError(format!(
                "instance generation {generation} is fenced"
            )));
        }
        self.set_state(generation, next)?;
        self.in_flight.insert(generation);
        Ok(self.record(generation)?.clone())
    }

    /// Confirm activity for idle expiry. A touch never moves the clock backwards.
    pub fn touch(&mut self, generation: u64, now_s: u64) -> Result<(), LaunchError> {
        let mut record = self.record(generation)?.clone();
        if record.state != InstanceState::Running || !self.is_current(&record) {
            return Err(LaunchError(format!(
                "instance generation {generation} cannot be touched"
            )));
        }
        record.last_active_at_s = record.last_active_at_s.max(now_s);
        record.updated_at_s = record.updated_at_s.max(now_s);
        self.save(record)
    }

    /// Run an idempotent cleanup. The reservation stays charged until cleanup confirms
    /// that the jail, tap and any attached volume have been released.
    pub fn destroy(
        &mut self,
        generation: u64,
        cleanup: impl FnOnce(&JournalRecord) -> Result<(), LaunchError>,
    ) -> Result<(), LaunchError> {
        self.check_writable()?;
        if self.is_gone(generation) {
            return Ok(());
        }
        self.finish_step(generation);
        if self.record(generation)?.state != InstanceState::Destroying {
            self.set_state(generation, InstanceState::Destroying)?;
        }
        cleanup(self.record(generation)?)?;
        self.set_state(generation, InstanceState::Gone)
    }

    fn has_predecessor(&self, record: &JournalRecord) -> bool {
        self.active_records().any(|other| {
            other.generation < record.generation
                && (other.instance_id == record.instance_id
                    || (other.volume.is_some() && other.volume == record.volume))
        })
    }

    fn record(&self, generation: u64) -> Result<&JournalRecord, LaunchError> {
        self.get(generation)
            .ok_or_else(|| LaunchError(format!("unknown instance generation {generation}")))
    }

    fn set_state(&mut self, generation: u64, state: InstanceState) -> Result<(), LaunchError> {
        let mut record = self.record(generation)?.clone();
        record.state = state;
        (record.step, record.inverse) = state.intent();
        record.updated_at_s = record.updated_at_s.max(unix_seconds());
        if state == InstanceState::Running {
            record.last_active_at_s = record.updated_at_s;
        }
        self.save(record)
    }

    fn check_writable(&self) -> Result<(), LaunchError> {
        if self.failed {
            return Err(LaunchError(
                "reopen the lifecycle journal after a failed write".into(),
            ));
        }
        Ok(())
    }

    fn save(&mut self, record: JournalRecord) -> Result<(), LaunchError> {
        self.check_writable()?;
        if let Err(error) = self.store.save(&record) {
            // A failed directory sync can leave a rename visible. Do not authorize
            // further effects using possibly stale in-memory state.
            self.failed = true;
            return Err(journal_error(error));
        }
        let generation = record.generation;
        let gone = record.state == InstanceState::Gone;
        self.index(record);
        if gone {
            self.compact_gone(&BTreeSet::from([generation]))?;
        }
        Ok(())
    }

    fn index(&mut self, record: JournalRecord) {
        let generation = record.generation;
        self.checkpoint.high_water = self.checkpoint.high_water.max(generation);
        let latest = self
            .latest_instance
            .entry(record.instance_id.clone())
            .or_default();
        *latest = (*latest).max(generation);
        if let Some(volume) = &record.volume {
            let latest = self.latest_volume.entry(volume.clone()).or_default();
            *latest = (*latest).max(generation);
        }
        if record.state == InstanceState::Gone {
            self.active.remove(&generation);
        } else {
            self.active.insert(generation);
        }
        self.records.insert(generation, record);
    }

    fn compact_gone(&mut self, gone: &BTreeSet<u64>) -> Result<(), LaunchError> {
        // Removing a newer record must never make a superseded live record current again.
        for generation in &self.active {
            let record = &self.records[generation];
            if self
                .latest_instance
                .get(&record.instance_id)
                .is_some_and(|latest| gone.contains(latest))
                || record
                    .volume
                    .as_ref()
                    .and_then(|volume| self.latest_volume.get(volume))
                    .is_some_and(|latest| gone.contains(latest))
            {
                self.checkpoint.fenced.insert(*generation);
            }
        }
        self.checkpoint
            .fenced
            .retain(|generation| self.active.contains(generation));
        if let Err(error) = self.store.compact(&self.checkpoint, gone) {
            self.failed = true;
            return Err(journal_error(error));
        }
        self.latest_instance
            .retain(|_, generation| !gone.contains(generation));
        self.latest_volume
            .retain(|_, generation| !gone.contains(generation));
        for generation in gone {
            self.records.remove(generation);
        }
        Ok(())
    }
}

fn journal_error(error: io::Error) -> LaunchError {
    LaunchError(format!("lifecycle journal: {error}"))
}

fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
