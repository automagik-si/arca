use super::super::*;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

pub(super) enum Event {
    Write(LedgerEntry),
    Collect(MigrationId),
    Sign(KeyId, Vec<u8>),
}

#[derive(Default)]
pub(super) struct FakeAuthority {
    pub fail_sign: bool,
    pub signatures: Cell<usize>,
    pub events: Rc<RefCell<Vec<Event>>>,
}

// Deliberately non-cryptographic. A single flipped bit anywhere in the
// message or key changes the result, enough for the binding tests.
fn tag(key: &KeyId, msg: &[u8]) -> Signature {
    let mut bytes = [0xa5; 64];
    for (i, byte) in key.0.iter().chain(msg).enumerate() {
        bytes[i % 64] ^= *byte;
    }
    Signature(bytes)
}

impl ProofAuthority for FakeAuthority {
    fn sign(&self, key: &KeyId, msg: &[u8]) -> Result<Signature, AuthError> {
        if self.fail_sign {
            return Err(AuthError::SigningFailed);
        }
        self.signatures.set(self.signatures.get() + 1);
        self.events
            .borrow_mut()
            .push(Event::Sign(*key, msg.to_vec()));
        Ok(tag(key, msg))
    }

    fn verify(&self, key: &KeyId, msg: &[u8], sig: &Signature) -> Result<(), AuthError> {
        if tag(key, msg) != *sig {
            return Err(AuthError::InvalidSignature);
        }
        Ok(())
    }
}

pub(super) struct FakeClock(pub u64);

impl Clock for FakeClock {
    fn now_unix_s(&self) -> u64 {
        self.0
    }
}

/// Every reading is one second later than the one before.
pub(super) struct TickingClock(Cell<u64>);

impl From<u64> for TickingClock {
    fn from(first: u64) -> Self {
        Self(Cell::new(first))
    }
}

impl Clock for TickingClock {
    fn now_unix_s(&self) -> u64 {
        self.0.replace(self.0.get() + 1)
    }
}

#[derive(Default)]
pub(super) struct Writes {
    pub count: usize,
    pub fail_at: Option<usize>,
}

impl Writes {
    fn record(&mut self) -> Result<(), StoreError> {
        self.count += 1;
        if self.fail_at == Some(self.count) {
            return Err(StoreError::Unavailable);
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct CrashableSourceStore {
    pub writes: Writes,
    pub mark: Option<SourceMark>,
    pub legacy: bool,
    pub indeterminate_at: Option<usize>,
    pub refuse_cas: Option<StoreError>,
}

impl SourceStore for CrashableSourceStore {
    fn load(&self) -> Result<Option<SourceMark>, StoreError> {
        if self.legacy {
            return Err(StoreError::UnrecognizedState);
        }
        Ok(self.mark)
    }

    fn cas(
        &mut self,
        expected: Option<&SourceMark>,
        next: Option<SourceMark>,
    ) -> Result<(), StoreError> {
        if let Some(error) = self.refuse_cas {
            return Err(error);
        }
        if self.load()?.as_ref() != expected {
            return Err(StoreError::Conflict);
        }
        self.writes.record()?;
        self.mark = next;
        if self.indeterminate_at == Some(self.writes.count) {
            return Err(StoreError::Indeterminate);
        }
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct CrashableTargetLedger {
    pub writes: Writes,
    pub entries: BTreeMap<MigrationId, LedgerEntry>,
    pub history: Vec<LedgerEntry>,
    pub events: Rc<RefCell<Vec<Event>>>,
    pub locks: BTreeSet<WorkspaceId>,
    pub fences: BTreeMap<WorkspaceId, DestFence>,
    pub abort_race: bool,
    pub(super) floor: u64,
}

impl TargetLedger for CrashableTargetLedger {
    fn get(&self, id: &MigrationId) -> Result<Option<LedgerEntry>, StoreError> {
        Ok(self.entries.get(id).copied())
    }

    fn cas(
        &mut self,
        id: &MigrationId,
        expected: Option<&LedgerEntry>,
        next: LedgerEntry,
    ) -> Result<(), StoreError> {
        if self.abort_race
            && let LedgerEntry::Committed(tuple) = next
        {
            // Model a concurrent successful CAS immediately before ours.
            self.abort_race = false;
            self.cas(id, expected, LedgerEntry::Aborted(tuple))?;
        }
        if self.entries.get(id) != expected || next.tuple().migration_id != *id {
            return Err(StoreError::Conflict);
        }
        self.writes.record()?;
        self.entries.insert(*id, next);
        self.history.push(next);
        self.events.borrow_mut().push(Event::Write(next));
        Ok(())
    }

    fn floor(&self) -> Result<u64, StoreError> {
        Ok(self.floor)
    }

    fn advance_floor(&mut self, new_floor: u64) -> Result<u64, StoreError> {
        self.writes.record()?;
        self.floor = self.floor.max(new_floor);
        Ok(self.floor)
    }

    fn gc_aborted_up_to(&mut self, floor: u64) -> Result<usize, StoreError> {
        if floor > self.floor {
            return Err(StoreError::Conflict);
        }
        self.writes.record()?;
        let before = self.entries.len();
        self.entries.retain(|id, entry| match &*entry {
            LedgerEntry::RollbackAcknowledged(tuple) => {
                let keep = tuple.not_after_unix_s > floor
                    || self.fences.get(&tuple.workspace_id) == Some(&DestFence::from(tuple));
                if !keep {
                    self.events.borrow_mut().push(Event::Collect(*id));
                }
                keep
            }
            _ => true,
        });
        Ok(before - self.entries.len())
    }

    fn gc_retired(&mut self, id: &MigrationId, expected: &LedgerEntry) -> Result<(), StoreError> {
        if self.entries.get(id) != Some(expected)
            || !matches!(expected, LedgerEntry::Resumed(tuple) if tuple.not_after_unix_s <= self.floor)
        {
            return Err(StoreError::Conflict);
        }
        self.writes.record()?;
        self.entries.remove(id);
        self.events.borrow_mut().push(Event::Collect(*id));
        Ok(())
    }

    fn try_lock_workspace(&mut self, ws: &WorkspaceId) -> Result<bool, StoreError> {
        Ok(self.locks.insert(*ws))
    }

    fn unlock_workspace(&mut self, ws: &WorkspaceId) {
        assert!(self.locks.remove(ws));
    }

    fn set_dest_fence(&mut self, ws: &WorkspaceId, fence: DestFence) -> Result<(), StoreError> {
        if self.fences.contains_key(ws) {
            return Err(StoreError::Conflict);
        }
        self.writes.record()?;
        self.fences.insert(*ws, fence);
        Ok(())
    }

    fn clear_dest_fence(&mut self, ws: &WorkspaceId, fence: DestFence) -> Result<(), StoreError> {
        if self.fences.get(ws) != Some(&fence) {
            return Err(StoreError::Conflict);
        }
        self.writes.record()?;
        self.fences.remove(ws);
        Ok(())
    }

    fn dest_fence(&self, ws: &WorkspaceId) -> Result<Option<DestFence>, StoreError> {
        Ok(self.fences.get(ws).copied())
    }
}

pub(super) struct FakeVm {
    pub state: VmState,
    pub fail_state: bool,
    pub fail_paused_state: bool,
    pub fail_load: bool,
    pub pause_error_after_effect: bool,
    pub resume_error_after_effect: bool,
    pub fail_resume: bool,
    pub fail_stop: bool,
    pub loads: usize,
    pub resumes: usize,
    pub stops: usize,
}

impl FakeVm {
    pub fn new(state: VmState) -> Self {
        Self {
            state,
            fail_state: false,
            fail_paused_state: false,
            fail_load: false,
            pause_error_after_effect: false,
            resume_error_after_effect: false,
            fail_resume: false,
            fail_stop: false,
            loads: 0,
            resumes: 0,
            stops: 0,
        }
    }
}

impl VmControl for FakeVm {
    fn state(&self) -> Result<VmState, VmError> {
        if self.fail_state || (self.fail_paused_state && self.state == VmState::Paused) {
            return Err(VmError::Unavailable);
        }
        Ok(self.state)
    }

    fn pause(&mut self) -> Result<(), VmError> {
        assert_eq!(self.state, VmState::Running);
        self.state = VmState::Paused;
        if self.pause_error_after_effect {
            return Err(VmError::Unavailable);
        }
        Ok(())
    }

    fn load_paused(&mut self) -> Result<(), VmError> {
        self.loads += 1;
        self.state = VmState::Paused;
        if self.fail_load {
            return Err(VmError::Unavailable);
        }
        Ok(())
    }

    fn resume(&mut self) -> Result<(), VmError> {
        self.resumes += 1;
        assert_eq!(self.state, VmState::Paused);
        if self.fail_resume {
            return Err(VmError::Unavailable);
        }
        self.state = VmState::Running;
        if self.resume_error_after_effect {
            return Err(VmError::Unavailable);
        }
        Ok(())
    }

    fn stop(&mut self) -> Result<(), VmError> {
        self.stops += 1;
        if self.fail_stop {
            return Err(VmError::Unavailable);
        }
        self.state = VmState::Stopped;
        Ok(())
    }
}
