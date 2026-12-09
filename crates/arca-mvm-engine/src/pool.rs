//! Admission for a pool of microVMs. Live journal reservations are the accounting
//! ledger, including instances that are still starting or being destroyed.

use std::collections::BTreeSet;

use crate::LaunchError;
use crate::class::ClassKey;
use crate::helper::{Command, POOL_USERS, Subnet, tap_name};
use crate::journal::{InstanceState, Journal, JournalRecord, JournalStore, Reservation};

#[derive(Debug, Clone, Copy)]
pub struct PoolBudget {
    pub max_instances: u32,
    pub max_cpu: u64,
    pub max_memory_mib: u64,
    pub max_slots: u32,
    pub idle_ttl_s: u64,
    pub max_lifetime_s: u64,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PoolUsage {
    pub instances: usize,
    pub slots: usize,
    pub cpu_milli: u64,
    pub memory_mib: u64,
}

pub struct AdmissionRequest {
    pub instance_id: String,
    pub jail: String,
    pub class_key: ClassKey,
    pub cpu_milli: u32,
    pub memory_mib: u64,
    pub volume: Option<String>,
}

pub struct PoolAdmission {
    pool: String,
    budget: PoolBudget,
    slot_ceiling: u32,
}

impl PoolAdmission {
    pub fn new(pool: &str, budget: PoolBudget, subnet: Subnet) -> Result<Self, LaunchError> {
        Command::parse(&["list".into(), pool.into()]).map_err(LaunchError)?;
        let slot_ceiling = budget.max_slots.min(POOL_USERS).min(subnet.slots());
        Ok(Self {
            pool: pool.into(),
            budget,
            slot_ceiling,
        })
    }

    pub fn pool(&self) -> &str {
        &self.pool
    }

    pub fn slot_ceiling(&self) -> u32 {
        self.slot_ceiling
    }

    pub fn usage(&self, journal: &Journal<impl JournalStore>) -> PoolUsage {
        self.account(journal).0
    }

    /// Check the entire request before claiming anything. A successful reservation
    /// holds its slot and full CPU and memory budget until the journal records Gone.
    pub fn admit(
        &self,
        journal: &mut Journal<impl JournalStore>,
        request: AdmissionRequest,
    ) -> Result<u64, LaunchError> {
        Command::parse(&["end".into(), self.pool.clone(), request.jail.clone()])
            .map_err(LaunchError)?;
        if request.cpu_milli == 0 || request.memory_mib == 0 {
            return Err(LaunchError(
                "pool requests need positive CPU and memory".into(),
            ));
        }
        let (usage, slots) = self.account(journal);
        let refused =
            |dimension| LaunchError(format!("pool {} exceeds its {dimension} budget", self.pool));
        if usage.instances >= self.budget.max_instances as usize {
            return Err(refused("instance"));
        }
        if request.cpu_milli as u64 > self.budget.max_cpu.saturating_sub(usage.cpu_milli) {
            return Err(refused("CPU"));
        }
        if request.memory_mib > self.budget.max_memory_mib.saturating_sub(usage.memory_mib) {
            return Err(refused("memory"));
        }
        let slot = (0..self.slot_ceiling)
            .find(|slot| !slots.contains(slot))
            .ok_or_else(|| refused("slot"))?;
        journal.reserve(Reservation {
            instance_id: request.instance_id,
            class_key: request.class_key,
            pool_or_group: self.pool.clone(),
            jail: request.jail,
            slot: Some(slot),
            tap: Some(tap_name(&self.pool, slot)),
            volume: request.volume,
            cpu_milli: request.cpu_milli,
            memory_mib: request.memory_mib,
        })
    }

    /// Running generations that have reached either limit. Send them through the
    /// same drain path as a requested stop, so expiry never releases live resources.
    pub fn expired(&self, journal: &Journal<impl JournalStore>, now_s: u64) -> Vec<u64> {
        self.records(journal)
            .filter(|record| {
                record.state == InstanceState::Running
                    && (now_s.saturating_sub(record.last_active_at_s) >= self.budget.idle_ttl_s
                        || now_s.saturating_sub(record.created_at_s) >= self.budget.max_lifetime_s)
            })
            .map(|record| record.generation)
            .collect()
    }

    pub(crate) fn records<'a>(
        &'a self,
        journal: &'a Journal<impl JournalStore>,
    ) -> impl Iterator<Item = &'a JournalRecord> {
        journal
            .active_records()
            .filter(|record| record.pool_or_group == self.pool)
    }

    fn account(&self, journal: &Journal<impl JournalStore>) -> (PoolUsage, BTreeSet<u32>) {
        let mut usage = PoolUsage::default();
        let mut slots = BTreeSet::new();
        for record in self.records(journal) {
            usage.instances += 1;
            usage.cpu_milli = usage.cpu_milli.saturating_add(u64::from(record.cpu_milli));
            usage.memory_mib = usage.memory_mib.saturating_add(record.memory_mib);
            slots.extend(record.slot);
        }
        usage.slots = slots.len();
        (usage, slots)
    }
}
