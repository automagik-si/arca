//! Reconcile from durable timestamps. No timer, disconnect or missed
//! heartbeat constitutes evidence that an external resource disappeared.
use crate::{
    broker::{EffectBroker, Observation},
    client::Clock,
    elastic::WitnessLease,
    journal::{Error, Journal, Operation, Phase, load},
    wire::Digest,
};
use rusqlite::{Transaction, params};

pub const RECONCILE_INTERVAL_MS: u64 = 300_000;

impl<C: Clock> Journal<C> {
    /// A new writer may adopt outstanding work for readback only.
    pub fn reconcile(
        &mut self,
        lease: &WitnessLease,
        broker: &mut impl EffectBroker,
    ) -> Result<usize, Error> {
        let (tx, now) = self.write()?;
        lease.validate(&tx, now)?;
        let Some(cutoff) = now.checked_sub(RECONCILE_INTERVAL_MS) else {
            return Ok(0);
        };
        let due = tx
            .prepare(
                "SELECT external_op_id FROM operations WHERE scope=? AND updated_ms<=?
             AND phase NOT IN (?,?) ORDER BY updated_ms,external_op_id",
            )?
            .query_map(
                params![
                    lease.key.scope.0,
                    cutoff,
                    Phase::Released as u8,
                    Phase::Aborted as u8
                ],
                |r| Ok(Digest(r.get(0)?)),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        let mut processed = 0;
        for external in &due {
            let row = load(&tx, external)?;
            let observed = if matches!(row.phase, Phase::Planned | Phase::Reserved) {
                if now < row.expires_ms && (row.generation, row.fencing_epoch) == lease.fence() {
                    continue;
                }
                // No committed dispatch intent exists for this reservation.
                Observation::Absent
            } else {
                broker.readback(external)
            };
            record(&tx, lease, &row, observed, now)?;
            processed += 1;
        }
        tx.commit()?;
        Ok(processed)
    }
}

pub(crate) fn record(
    tx: &Transaction<'_>,
    lease: &WitnessLease,
    row: &Operation,
    observed: Observation,
    now: u64,
) -> Result<Phase, Error> {
    use Phase::*;
    if row.generation > lease.generation || row.fencing_epoch > lease.epoch || now < row.updated_ms
    {
        return Err(Error::Fenced);
    }
    let mut reserved = row.reserved_micros;
    let mut committed = row.committed_micros;
    let mut receipt = row.receipt_digest.clone();
    let mut disk = row.residual_disk;
    let mut reservation = row.residual_reservation;
    let phase = match observed {
        Observation::Confirmed(digest) => {
            if receipt.as_ref().is_some_and(|old| *old != digest) {
                NeedsOperator
            } else {
                committed = committed.checked_add(reserved).ok_or(Error::Overflow)?;
                reserved = 0;
                receipt = Some(digest);
                if disk || reservation {
                    Releasing
                } else if row.closing {
                    Released
                } else {
                    Committed
                }
            }
        }
        Observation::Absent => {
            reserved = 0;
            disk = false;
            reservation = false;
            if matches!(row.phase, Planned | Reserved) {
                Aborted
            } else {
                Released
            }
        }
        // Releasing is the durable cleanup queue. Readback cannot itself
        // authorize a deletion. Keep the hold until absence is observed.
        Observation::ResidualDisk => {
            disk = true;
            Releasing
        }
        Observation::ResidualReservation => {
            reservation = true;
            Releasing
        }
        Observation::Disabled => NeedsOperator,
        Observation::Unknown => match row.phase {
            Committed | Releasing | NeedsOperator => row.phase,
            _ => Ambiguous,
        },
    };
    let changed = tx.execute(
        "UPDATE operations SET phase=?,reserved_micros=?,committed_micros=?,receipt_digest=?,
            updated_ms=?,generation=?,fencing_epoch=?,residual_disk=?,residual_reservation=?
         WHERE external_op_id=? AND scope=? AND generation=? AND fencing_epoch=? AND phase=?",
        params![
            phase as u8,
            reserved,
            committed,
            receipt.map(|r| r.0),
            now,
            lease.generation,
            lease.epoch,
            disk,
            reservation,
            row.external_op_id.0,
            lease.key.scope.0,
            row.generation,
            row.fencing_epoch,
            row.phase as u8
        ],
    )?;
    if changed != 1 {
        return Err(Error::Fenced);
    }
    Ok(phase)
}
