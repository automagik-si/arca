use crate::{
    Error, MAX_RESOURCES, MAX_TTL_MS, MIN_TTL_MS, Refusal, Request, Response, SignedLease,
    lease::{endpoint_id, valid_resource},
    valid_request_id, verify_lease,
};
use arca_link::State;
use ed25519_dalek::SigningKey;
use iroh_base::EndpointId;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    sync::Mutex,
    time::Duration,
};
use tokio::time::Instant;

const LEASES: &str = "witness-leases.json";
const TEMP: &str = ".witness-leases.tmp";
const LOCK: &str = ".witness-leases.lock";
const SERVE_GATE: &str = ".witness-serve-gate.lock";
const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;

type Resource = (String, String);

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    lease: SignedLease,
    released: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hold_over: Option<LeaseWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request_id: Option<String>,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LeaseWindow {
    issued_at_ms: u64,
    ttl_ms: u64,
}

impl Record {
    fn resource(&self) -> Resource {
        (
            self.lease.cluster_id.clone(),
            self.lease.resource_id.clone(),
        )
    }

    fn window(&self) -> LeaseWindow {
        LeaseWindow {
            issued_at_ms: self.lease.issued_at_ms,
            ttl_ms: self.lease.ttl_ms,
        }
    }

    fn at_boot(mut self, now: Instant) -> Entry {
        // A restart loses the original monotonic deadlines, so recover each
        // window conservatively with its full TTL from boot.
        let grace = Duration::from_millis(self.lease.ttl_ms);
        let prior_grace = self
            .hold_over
            .map_or(Duration::ZERO, |old| Duration::from_millis(old.ttl_ms));
        if prior_grace <= grace {
            self.hold_over = None;
        }
        Entry {
            record: self,
            lease_deadline: now + grace,
            exclusion_deadline: now + grace.max(prior_grace),
        }
    }
}

struct Entry {
    record: Record,
    lease_deadline: Instant,
    exclusion_deadline: Instant,
}

impl Entry {
    fn remaining(&self, now: Instant) -> Duration {
        if self.record.released {
            Duration::ZERO
        } else {
            self.exclusion_deadline.saturating_duration_since(now)
        }
    }

    fn active(&self, now: Instant) -> bool {
        !self.record.released && self.lease_deadline > now
    }
}

#[derive(Clone, Copy)]
struct Clock {
    monotonic: Instant,
    wall_ms: u64,
}

impl Clock {
    fn now() -> Self {
        Self {
            monotonic: Instant::now(),
            wall_ms: arca_link::now_ms(),
        }
    }
}

struct Ledger {
    entries: BTreeMap<Resource, Entry>,
    // After rename succeeds but directory fsync fails, the on-disk outcome
    // is uncertain. Stop issuing decisions until a fresh open syncs and reads it.
    uncertain: bool,
}

pub struct LeaseStore {
    state: State,
    witness_id: String,
    key: SigningKey,
    ledger: Mutex<Ledger>,
    directory: File,
    _lock: File,
}

impl LeaseStore {
    pub fn open(state: State) -> Result<Self, Error> {
        Self::open_with_clock(state, Clock::now)
    }

    fn open_with_clock(state: State, clock: impl FnOnce() -> Clock) -> Result<Self, Error> {
        let dir = state.dir();
        if fs::metadata(dir)?.permissions().mode() & 0o777 != 0o700 {
            return Err(Error::InvalidState);
        }
        let lock = {
            let _gate = serve_gate(dir)?;
            let lock = OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(dir.join(LOCK))?;
            lock.try_lock().map_err(io::Error::from)?;
            lock
        };
        let directory = File::open(dir)?;
        if state.existing_id()?.is_none() && dir.join(LEASES).try_exists()? {
            return Err(Error::InvalidState);
        }
        let secret = state.secret()?;
        let witness_id = secret.public().to_string();
        let key = SigningKey::from_bytes(&secret.to_bytes());
        remove_temp(dir)?;
        directory.sync_all()?;
        let records = load(dir, Some(&witness_id))?;
        let now = clock().monotonic;
        let entries = records
            .into_iter()
            .map(|(resource, record)| (resource, record.at_boot(now)))
            .collect();
        Ok(Self {
            state,
            witness_id,
            key,
            ledger: Mutex::new(Ledger {
                entries,
                uncertain: false,
            }),
            directory,
            _lock: lock,
        })
    }

    /// Judge a request from a caller whose identity the transport authenticated.
    pub fn handle(&self, caller: EndpointId, request: Request) -> Response {
        self.handle_with_clock(caller, request, Clock::now)
    }

    fn handle_with_clock(
        &self,
        caller: EndpointId,
        request: Request,
        clock: impl FnOnce() -> Clock,
    ) -> Response {
        let result = self
            .ledger
            .lock()
            .map_err(|_| Refusal::StorageUnavailable)
            .and_then(|mut ledger| self.apply(&mut ledger, caller, request, clock()));
        result.unwrap_or_else(|reason| Response::Refused { reason })
    }

    fn apply(
        &self,
        ledger: &mut Ledger,
        caller: EndpointId,
        request: Request,
        now: Clock,
    ) -> Result<Response, Refusal> {
        if ledger.uncertain {
            return Err(Refusal::StorageUnavailable);
        }
        let caller = caller.to_string();
        if caller == self.witness_id {
            return Err(Refusal::WitnessCannotHold);
        }

        let (cluster_id, resource_id) = match &request {
            Request::Ping => {
                return Ok(Response::Pong {
                    witness_node_id: self.witness_id.clone(),
                    now_ms: now.wall_ms,
                    resource_count: ledger.entries.len(),
                });
            }
            Request::Claim {
                cluster_id,
                resource_id,
                ..
            }
            | Request::Release {
                cluster_id,
                resource_id,
                ..
            }
            | Request::Inspect {
                cluster_id,
                resource_id,
            } => (cluster_id, resource_id),
        };
        if !valid_resource(cluster_id) || !valid_resource(resource_id) {
            return Err(Refusal::InvalidResource);
        }
        let resource = (cluster_id.clone(), resource_id.clone());
        let entry = ledger.entries.get(&resource);
        let current = entry.map(|entry| &entry.record.lease);
        let epoch = current.map_or(0, |lease| lease.epoch);
        let remaining = entry.map_or(Duration::ZERO, |entry| entry.remaining(now.monotonic));
        let active = entry.is_some_and(|entry| entry.active(now.monotonic));

        match request {
            Request::Claim {
                cluster_id,
                resource_id,
                expected_epoch,
                holder_node_id,
                fence_target_node_id,
                ttl_ms,
                request_id,
            } => {
                if request_id
                    .as_deref()
                    .is_some_and(|id| !valid_request_id(id))
                {
                    return Err(Refusal::InvalidFrame);
                }
                if holder_node_id.is_some_and(|holder| holder != caller) {
                    return Err(Refusal::HolderMismatch);
                }
                if !(MIN_TTL_MS..=MAX_TTL_MS).contains(&ttl_ms) {
                    return Err(Refusal::InvalidTtl);
                }
                if fence_target_node_id.as_deref().is_some_and(|target| {
                    target == caller || target == self.witness_id || endpoint_id(target).is_none()
                }) {
                    return Err(Refusal::InvalidFenceTarget);
                }
                if expected_epoch != epoch {
                    let remaining_ms = entry.filter(|_| active).map_or(0, |entry| {
                        // Round down so the reply never promises a fractional millisecond.
                        entry
                            .lease_deadline
                            .saturating_duration_since(now.monotonic)
                            .as_millis() as u64
                    });
                    let request_id = entry
                        .filter(|entry| active && entry.record.lease.holder_node_id == caller)
                        .and_then(|entry| entry.record.request_id.as_ref())
                        .filter(|id| Some(*id) == request_id.as_ref())
                        .cloned();
                    return Ok(Response::Conflict {
                        current_epoch: epoch,
                        current_lease: current.cloned(),
                        active,
                        remaining_ms,
                        request_id,
                    });
                }
                if let Some(prior) = current.filter(|lease| lease.holder_node_id != caller) {
                    if !remaining.is_zero() {
                        return Ok(Response::LeaseHeld {
                            lease: prior.clone(),
                            retry_after_ms: remaining.as_nanos().div_ceil(1_000_000) as u64,
                        });
                    }
                    if fence_target_node_id.as_deref() != Some(prior.holder_node_id.as_str()) {
                        return Err(Refusal::FenceTargetRequired);
                    }
                }
                if entry.is_none() && ledger.entries.len() >= MAX_RESOURCES {
                    return Err(Refusal::Capacity);
                }
                let mut lease = SignedLease {
                    cluster_id,
                    resource_id,
                    epoch: epoch.checked_add(1).ok_or(Refusal::EpochExhausted)?,
                    holder_node_id: caller,
                    fence_target_node_id,
                    issued_at_ms: now.wall_ms,
                    ttl_ms,
                    witness_node_id: self.witness_id.clone(),
                    witness_sig: String::new(),
                };
                lease.sign(&self.key);
                // A lost renewal response can leave the holder acting on its
                // previous, longer lease. Keep that exclusion until it expires.
                let lease_deadline = now.monotonic + Duration::from_millis(ttl_ms);
                let extended = entry
                    .filter(|old| !old.record.released && old.exclusion_deadline > lease_deadline);
                let hold_over =
                    extended.map(|old| old.record.hold_over.unwrap_or_else(|| old.record.window()));
                self.commit(
                    ledger,
                    resource,
                    Entry {
                        record: Record {
                            lease: lease.clone(),
                            released: false,
                            hold_over,
                            request_id,
                        },
                        lease_deadline,
                        exclusion_deadline: extended
                            .map_or(lease_deadline, |old| old.exclusion_deadline),
                    },
                )?;
                Ok(Response::Granted {
                    lease,
                    remaining_ms: None,
                })
            }
            Request::Release {
                epoch: requested, ..
            } => {
                let Some(entry) = entry.filter(|entry| {
                    requested == epoch && entry.record.lease.holder_node_id == caller
                }) else {
                    return Err(Refusal::NotHolder);
                };
                if !entry.record.released {
                    let mut record = entry.record.clone();
                    record.released = true;
                    record.hold_over = None;
                    self.commit(
                        ledger,
                        resource,
                        Entry {
                            record,
                            lease_deadline: entry.lease_deadline,
                            exclusion_deadline: entry.exclusion_deadline,
                        },
                    )?;
                }
                Ok(Response::Released { epoch })
            }
            Request::Inspect { .. } => Ok(Response::Inspected {
                epoch,
                lease: current.cloned(),
                active,
            }),
            Request::Ping => unreachable!("ping handled before resource lookup"),
        }
    }

    fn commit(&self, ledger: &mut Ledger, resource: Resource, entry: Entry) -> Result<(), Refusal> {
        let dir = self.state.dir();
        let temp = dir.join(TEMP);
        let before_rename = || -> io::Result<()> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)?;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
            let records: Vec<_> = ledger
                .entries
                .iter()
                .filter(|(key, _)| *key != &resource)
                .map(|(_, old)| &old.record)
                .chain(std::iter::once(&entry.record))
                .collect();
            file.write_all(&serde_json::to_vec(&records)?)?;
            file.sync_all()?;
            fs::rename(&temp, dir.join(LEASES))
        };
        if before_rename().is_err() {
            let _ = remove_temp(dir);
            return Err(Refusal::StorageUnavailable);
        }
        if self.directory.sync_all().is_err() {
            ledger.uncertain = true;
            return Err(Refusal::StorageUnavailable);
        }
        ledger.entries.insert(resource, entry);
        Ok(())
    }
}

fn remove_temp(dir: &Path) -> io::Result<()> {
    match fs::remove_file(dir.join(TEMP)) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

// Serialize the brief status lock and serve's exclusive try-lock.
fn serve_gate(dir: &Path) -> io::Result<File> {
    let gate = match File::open(dir.join(SERVE_GATE)) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(dir.join(SERVE_GATE))?,
        result => result?,
    };
    gate.lock()?;
    Ok(gate)
}

fn load(dir: &Path, witness: Option<&str>) -> Result<BTreeMap<Resource, Record>, Error> {
    let file = match File::open(dir.join(LEASES)) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(err) => return Err(err.into()),
    };
    let metadata = file.metadata()?;
    if metadata.permissions().mode() & 0o777 != 0o600 || !metadata.is_file() {
        return Err(Error::InvalidState);
    }
    let witness = witness.ok_or(Error::InvalidState)?;
    let mut bytes = Vec::new();
    file.take(MAX_STATE_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STATE_BYTES {
        return Err(Error::InvalidState);
    }
    let records: Vec<Record> = serde_json::from_slice(&bytes).map_err(|_| Error::InvalidState)?;
    if records.len() > MAX_RESOURCES {
        return Err(Error::InvalidState);
    }
    let mut entries = BTreeMap::new();
    for record in records {
        verify_lease(witness, &record.lease).map_err(|_| Error::InvalidState)?;
        if record
            .request_id
            .as_deref()
            .is_some_and(|id| !valid_request_id(id))
        {
            return Err(Error::InvalidState);
        }
        if record
            .hold_over
            .is_some_and(|old| record.released || !(MIN_TTL_MS..=MAX_TTL_MS).contains(&old.ttl_ms))
        {
            return Err(Error::InvalidState);
        }
        if entries.insert(record.resource(), record).is_some() {
            return Err(Error::InvalidState);
        }
    }
    Ok(entries)
}

/// Public lease metadata for local status, including the last released epoch.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LeaseStatus {
    cluster_id: String,
    resource_id: String,
    epoch: u64,
    holder_node_id: String,
    fence_target_node_id: Option<String>,
    issued_at_ms: u64,
    ttl_ms: u64,
    released: bool,
}

impl LeaseStatus {
    pub fn read(state: &State, witness: Option<&str>) -> Result<Vec<Self>, Error> {
        Ok(load(state.dir(), witness)?
            .into_values()
            .map(|record| Self {
                cluster_id: record.lease.cluster_id,
                resource_id: record.lease.resource_id,
                epoch: record.lease.epoch,
                holder_node_id: record.lease.holder_node_id,
                fence_target_node_id: record.lease.fence_target_node_id,
                issued_at_ms: record.lease.issued_at_ms,
                ttl_ms: record.lease.ttl_ms,
                released: record.released,
            })
            .collect())
    }

    /// Probe the existing judge lock, initializing the gate for legacy state if needed.
    pub fn running(state: &State) -> Result<bool, Error> {
        Self::running_with(state, || {})
    }

    fn running_with(state: &State, on_idle_lock: impl FnOnce()) -> Result<bool, Error> {
        let path = state.dir().join(LOCK);
        if !path.try_exists()? {
            return Ok(false);
        }
        let _gate = serve_gate(state.dir())?;
        let lock = File::open(path)?;
        match lock.try_lock_shared() {
            Ok(()) => {
                on_idle_lock();
                Ok(false)
            }
            Err(std::fs::TryLockError::WouldBlock) => {
                Ok(state.dir().join("status.json").try_exists()?)
            }
            Err(err) => Err(io::Error::from(err).into()),
        }
    }
}

#[cfg(test)]
mod tests;
