//! Real signatures and in-memory records for the engine's tests. The durable
//! records belong to the privileged helper, which tests them itself.
use arca_fc_migrate::{
    host::{HostFacts, Tsc},
    v2_core::*,
};
use ed25519_dalek::{Signer as _, SigningKey, VerifyingKey};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

pub const WORKSPACE: &str = "svc_0123456789abcdef0123456789abcdef";

pub fn workspace() -> WorkspaceId {
    WORKSPACE.try_into().unwrap()
}

pub struct Keys(SigningKey);

impl Keys {
    pub fn new(seed: u8) -> Self {
        Self(SigningKey::from_bytes(&[seed; 32]))
    }

    pub fn id(&self) -> KeyId {
        KeyId(self.0.verifying_key().to_bytes())
    }
}

impl ProofAuthority for Keys {
    fn sign(&self, key: &KeyId, msg: &[u8]) -> Result<Signature, AuthError> {
        if *key != self.id() {
            return Err(AuthError::SigningFailed);
        }
        Ok(Signature(self.0.sign(msg).to_bytes()))
    }

    fn verify(&self, key: &KeyId, msg: &[u8], sig: &Signature) -> Result<(), AuthError> {
        VerifyingKey::from_bytes(&key.0)
            .and_then(|key| key.verify_strict(msg, &sig.0.into()))
            .map_err(|_| AuthError::InvalidSignature)
    }
}

pub struct Now;

impl Clock for Now {
    fn now_unix_s(&self) -> u64 {
        arca_fc_migrate::host::unix_now()
    }
}

/// Both ends of these tests run on one machine.
pub const TSC: Tsc = Tsc {
    khz: 2_000_000,
    scaling: false,
};

pub fn host() -> HostFacts {
    HostFacts::read("1.18.0", TSC).unwrap()
}

#[derive(Clone, Default)]
pub struct Mark(pub Arc<Mutex<Option<SourceMark>>>);

impl Mark {
    pub fn get(&self) -> Option<SourceMark> {
        *self.0.lock().unwrap()
    }
}

impl SourceStore for Mark {
    fn load(&self) -> Result<Option<SourceMark>, StoreError> {
        Ok(self.get())
    }

    fn cas(
        &mut self,
        expected: Option<&SourceMark>,
        next: Option<SourceMark>,
    ) -> Result<(), StoreError> {
        let mut mark = self.0.lock().unwrap();
        if mark.as_ref() != expected {
            return Err(StoreError::Conflict);
        }
        *mark = next;
        Ok(())
    }
}

#[derive(Clone, Default)]
pub struct Ledger(Arc<Mutex<Records>>);

#[derive(Default)]
struct Records {
    entries: HashMap<[u8; 16], LedgerEntry>,
    fence: Option<DestFence>,
    floor: u64,
    locked: bool,
}

impl Ledger {
    pub fn entry(&self) -> Option<LedgerEntry> {
        self.0.lock().unwrap().entries.values().next().copied()
    }

    pub fn fenced(&self) -> bool {
        self.0.lock().unwrap().fence.is_some()
    }
}

impl TargetLedger for Ledger {
    fn get(&self, id: &MigrationId) -> Result<Option<LedgerEntry>, StoreError> {
        Ok(self.0.lock().unwrap().entries.get(&id.0).copied())
    }

    fn cas(
        &mut self,
        id: &MigrationId,
        expected: Option<&LedgerEntry>,
        next: LedgerEntry,
    ) -> Result<(), StoreError> {
        let mut records = self.0.lock().unwrap();
        if records.entries.get(&id.0) != expected {
            return Err(StoreError::Conflict);
        }
        records.entries.insert(id.0, next);
        Ok(())
    }

    fn floor(&self) -> Result<u64, StoreError> {
        Ok(self.0.lock().unwrap().floor)
    }

    fn advance_floor(&mut self, new_floor: u64) -> Result<u64, StoreError> {
        let mut records = self.0.lock().unwrap();
        records.floor = records.floor.max(new_floor);
        Ok(records.floor)
    }

    fn gc_aborted_up_to(&mut self, _: u64) -> Result<usize, StoreError> {
        Ok(0)
    }

    fn gc_retired(&mut self, id: &MigrationId, expected: &LedgerEntry) -> Result<(), StoreError> {
        let mut records = self.0.lock().unwrap();
        if records.entries.get(&id.0) != Some(expected) {
            return Err(StoreError::Conflict);
        }
        records.entries.remove(&id.0);
        Ok(())
    }

    fn try_lock_workspace(&mut self, _: &WorkspaceId) -> Result<bool, StoreError> {
        Ok(!std::mem::replace(&mut self.0.lock().unwrap().locked, true))
    }

    fn unlock_workspace(&mut self, _: &WorkspaceId) {
        self.0.lock().unwrap().locked = false;
    }

    fn set_dest_fence(&mut self, _: &WorkspaceId, fence: DestFence) -> Result<(), StoreError> {
        let mut records = self.0.lock().unwrap();
        if records.fence.is_some() {
            return Err(StoreError::Conflict);
        }
        records.fence = Some(fence);
        Ok(())
    }

    fn clear_dest_fence(&mut self, _: &WorkspaceId, fence: DestFence) -> Result<(), StoreError> {
        let mut records = self.0.lock().unwrap();
        if records.fence != Some(fence) {
            return Err(StoreError::Conflict);
        }
        records.fence = None;
        Ok(())
    }

    fn dest_fence(&self, _: &WorkspaceId) -> Result<Option<DestFence>, StoreError> {
        Ok(self.0.lock().unwrap().fence)
    }
}
