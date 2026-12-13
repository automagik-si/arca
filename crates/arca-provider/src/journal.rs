//! A writer locks before reading either the fence or the tenant balance.
//! Only digests cross the storage boundary for identifiers and evidence.
use crate::{
    client::Clock,
    elastic::{ScopeKey, WitnessLease},
    wire::{Digest, Id, OpId},
};
use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Storage,
    Overflow,
    Fenced,
    Conflict,
    Expired,
    BudgetExceeded,
    Denied,
    Interrupted,
    RetryAfter { ms: u64 },
}
impl From<rusqlite::Error> for Error {
    fn from(_: rusqlite::Error) -> Self {
        Self::Storage
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Phase {
    Planned,
    Reserved,
    Dispatched,
    Ambiguous,
    Committed,
    Releasing,
    Released,
    Aborted,
    NeedsOperator,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Operation {
    pub external_op_id: Digest,
    pub phase: Phase,
    pub generation: u64,
    pub fencing_epoch: u64,
    pub reserved_micros: u64,
    pub committed_micros: u64,
    pub receipt_digest: Option<Digest>,
    pub closing: bool,
    pub residual_disk: bool,
    pub residual_reservation: bool,
    pub expires_ms: u64,
    pub updated_ms: u64,
}

pub struct Journal<C> {
    pub(crate) db: Connection,
    pub(crate) clock: C,
}

impl<C: Clock> Journal<C> {
    pub fn open(path: &Path, clock: C) -> Result<Self, Error> {
        let db = Connection::open(path)?;
        let mode: String = db.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        if mode != "wal" {
            return Err(Error::Storage);
        }
        db.execute_batch(
            "PRAGMA synchronous=FULL;
            CREATE TABLE IF NOT EXISTS budgets(
                tenant BLOB PRIMARY KEY, cap INTEGER NOT NULL CHECK(cap>=0)
            ) STRICT;
            CREATE TABLE IF NOT EXISTS operations(
                tenant BLOB NOT NULL REFERENCES budgets(tenant),
                op_id BLOB NOT NULL, step_key BLOB NOT NULL,
                external_op_id BLOB UNIQUE NOT NULL, scope BLOB NOT NULL,
                phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 8),
                generation INTEGER NOT NULL, fencing_epoch INTEGER NOT NULL,
                plan_digest BLOB NOT NULL, approval_nonce BLOB UNIQUE,
                reserved_micros INTEGER NOT NULL CHECK(reserved_micros>=0),
                committed_micros INTEGER NOT NULL CHECK(committed_micros>=0),
                created_ms INTEGER NOT NULL, updated_ms INTEGER NOT NULL,
                expires_ms INTEGER NOT NULL, receipt_digest BLOB,
                closing INTEGER NOT NULL,
                residual_disk INTEGER NOT NULL DEFAULT 0,
                residual_reservation INTEGER NOT NULL DEFAULT 0,
                PRIMARY KEY(tenant, op_id, step_key)
            ) STRICT;
            CREATE INDEX IF NOT EXISTS pending ON operations(scope,updated_ms);",
        )?;
        db.execute_batch(crate::elastic::SCHEMA)?;
        Ok(Self { db, clock })
    }

    pub(crate) fn write(&mut self) -> Result<(Transaction<'_>, u64), Error> {
        let tx = self
            .db
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        Ok((tx, self.clock.now_ms()))
    }

    /// A tenant's cap is fixed independently of individual requests.
    pub fn set_budget(&mut self, tenant: &Id, cap_micros: u64) -> Result<(), Error> {
        let tenant = Digest::of(tenant.as_str().as_bytes());
        let (tx, _) = self.write()?;
        tx.execute(
            "INSERT OR IGNORE INTO budgets VALUES (?,?)",
            params![tenant.0, cap_micros],
        )?;
        if cap(&tx, &tenant)? != cap_micros {
            return Err(Error::Conflict);
        }
        Ok(tx.commit()?)
    }

    pub fn operation(&self, external: &Digest) -> Result<Operation, Error> {
        load(&self.db, external)
    }
}

fn cap(db: &Connection, tenant: &Digest) -> Result<u64, Error> {
    db.query_row("SELECT cap FROM budgets WHERE tenant=?", [tenant.0], |r| {
        r.get(0)
    })
    .optional()?
    .ok_or(Error::Denied)
}

pub(crate) struct Reservation<'a> {
    pub op_id: &'a OpId,
    pub step_key: &'a Digest,
    pub external: &'a Digest,
    pub plan: &'a Digest,
    pub micros: u64,
    pub closing: bool,
    pub expires_ms: u64,
}

impl Reservation<'_> {
    pub(crate) fn insert(
        &self,
        tx: &Transaction<'_>,
        lease: &WitnessLease,
        now: u64,
        phase: Phase,
    ) -> Result<(), Error> {
        lease.validate(tx, now)?;
        if now >= self.expires_ms {
            return Err(Error::Expired);
        }
        let ScopeKey { tenant, scope, .. } = &lease.key;
        let limit = cap(tx, tenant)?;
        let (held, spent): (u64, u64) = tx.query_row(
            "SELECT coalesce(sum(reserved_micros),0),coalesce(sum(committed_micros),0)
             FROM operations WHERE tenant=?",
            [tenant.0],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if held
            .checked_add(spent)
            .and_then(|v| v.checked_add(self.micros))
            .is_none_or(|total| total > limit)
        {
            return Err(Error::BudgetExceeded);
        }
        let inserted = tx.execute(
            "INSERT INTO operations(tenant,op_id,step_key,external_op_id,scope,phase,generation,
                fencing_epoch,plan_digest,reserved_micros,committed_micros,created_ms,updated_ms,expires_ms,closing)
             VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,0,?11,?11,?12,?13) ON CONFLICT(external_op_id)
             DO UPDATE SET phase=excluded.phase,reserved_micros=excluded.reserved_micros,updated_ms=excluded.updated_ms
             WHERE operations.phase=?14 AND excluded.phase=?15 AND operations.updated_ms<=excluded.updated_ms
                AND operations.generation=excluded.generation AND operations.fencing_epoch=excluded.fencing_epoch
             ON CONFLICT DO NOTHING",
            params![
                tenant.0, self.op_id.0, self.step_key.0, self.external.0, scope.0,
                phase as u8,lease.generation,lease.epoch,self.plan.0,self.micros,now,self.expires_ms,self.closing,
                Phase::Planned as u8, Phase::Reserved as u8,
            ],
        )?;
        if inserted != 1 {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

pub(crate) fn load(db: &Connection, external: &Digest) -> Result<Operation, Error> {
    Ok(db.query_row(
        "SELECT phase,generation,fencing_epoch,reserved_micros,committed_micros,
            receipt_digest,expires_ms,updated_ms,residual_disk,residual_reservation,closing FROM operations WHERE external_op_id=?",
        [external.0],
        |r| {
            use Phase::*;
            let phase = [
                Planned,
                Reserved,
                Dispatched,
                Ambiguous,
                Committed,
                Releasing,
                Released,
                Aborted,
                NeedsOperator,
            ]
            .get(r.get::<_, usize>(0)?)
            .copied()
            .ok_or(rusqlite::Error::InvalidQuery)?;
            Ok(Operation {
                external_op_id: external.clone(),
                phase,
                generation: r.get(1)?,
                fencing_epoch: r.get(2)?,
                reserved_micros: r.get(3)?,
                committed_micros: r.get(4)?,
                receipt_digest: r.get::<_, Option<_>>(5)?.map(Digest),
                expires_ms: r.get(6)?,
                updated_ms: r.get(7)?,
                closing: r.get(10)?,
                residual_disk: r.get(8)?,
                residual_reservation: r.get(9)?,
            })
        },
    )?)
}
