//! Monthly costs are in millionths of one currency. Energy ranges describe
//! the same completed work on each side of the comparison.
use crate::wire::{Digest, Failure, Field, Id};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub start_ms: u64,
    pub end_ms: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Range {
    pub low: u64,
    pub high: u64,
}

/// Measurements supplied by the caller. A missing reading stays unknown.
#[derive(Clone, Debug)]
pub struct Measurements {
    pub period: Window,
    pub currency: Id,
    pub one_time: Field<u64>,
    pub overlap: Field<u64>,
    pub useful_units: u64,
    pub utilization_bp: Field<Range>,
    pub idle_w: Field<Range>,
    pub before_wh: Field<Range>,
    pub after_wh: Field<Range>,
    pub carbon_g: Field<Range>,
    pub assumptions: BTreeSet<Id>,
    pub provenance: Vec<Digest>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EfficiencyProof {
    pub period: Window,
    pub currency: Id,
    /// Recurring totals, each including retained spend exactly once.
    pub before: Field<u64>,
    pub after: Field<u64>,
    pub retained: Field<u64>,
    pub one_time: Field<u64>,
    pub overlap: Field<u64>,
    pub useful_units: u64,
    pub utilization_bp: Field<Range>,
    pub idle_w: Field<Range>,
    pub before_wh: Field<Range>,
    pub after_wh: Field<Range>,
    pub carbon_g: Field<Range>,
    pub assumptions: Vec<Id>,
    pub provenance: Vec<Digest>,
}

/// An exact fraction of a month. No rounding to whole billing periods.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Payback {
    pub one_time_micros: u64,
    pub saved_micros_per_month: u64,
}

pub(crate) fn add(a: Field<u64>, b: Field<u64>) -> Result<Field<u64>, Failure> {
    match (a, b) {
        (Field::Known(a), Field::Known(b)) => a
            .checked_add(b)
            .map(Field::Known)
            .ok_or(Failure::Incomplete),
        (Field::Unknown(r), _) | (_, Field::Unknown(r)) => Ok(Field::Unknown(r)),
    }
}

impl EfficiencyProof {
    pub fn new(
        m: &Measurements,
        avoidable_before: Field<u64>,
        incremental_after: Field<u64>,
        retained: Field<u64>,
    ) -> Result<Self, Failure> {
        if m.period.start_ms >= m.period.end_ms
            || matches!(m.utilization_bp, Field::Known(r) if r.high > 10_000)
            || [
                m.utilization_bp,
                m.idle_w,
                m.before_wh,
                m.after_wh,
                m.carbon_g,
            ]
            .iter()
            .any(|v| matches!(v, Field::Known(r) if r.low > r.high))
        {
            return Err(Failure::Incomplete);
        }
        let mut provenance = m.provenance.clone();
        provenance.sort_by_key(|d| d.0);
        provenance.dedup();
        Ok(Self {
            period: m.period,
            currency: m.currency.clone(),
            before: add(avoidable_before, retained)?,
            after: add(incremental_after, retained)?,
            retained,
            one_time: m.one_time,
            overlap: m.overlap,
            useful_units: m.useful_units,
            utilization_bp: m.utilization_bp,
            idle_w: m.idle_w,
            before_wh: m.before_wh,
            after_wh: m.after_wh,
            carbon_g: m.carbon_g,
            assumptions: m.assumptions.iter().cloned().collect(),
            provenance,
        })
    }

    pub fn monthly_saved(&self) -> Field<i128> {
        match (self.before, self.after, self.retained) {
            (Field::Known(a), Field::Known(b), Field::Known(_)) => {
                Field::Known(i128::from(a) - i128::from(b))
            }
            (Field::Unknown(r), _, _) | (_, Field::Unknown(r), _) | (_, _, Field::Unknown(r)) => {
                Field::Unknown(r)
            }
        }
    }

    /// Overlap is disclosed separately from the one-time investment.
    pub fn payback_months(&self) -> Field<Option<Payback>> {
        match (self.monthly_saved(), self.one_time) {
            (Field::Known(..=0), _) => Field::Known(None),
            (Field::Known(saved), Field::Known(cost)) => Field::Known(Some(Payback {
                one_time_micros: cost,
                saved_micros_per_month: saved as u64,
            })),
            (Field::Unknown(r), _) | (_, Field::Unknown(r)) => Field::Unknown(r),
        }
    }

    /// Bounds on absolute Wh saved. A negative lower bound allows a regression.
    pub fn saved_wh(&self) -> Field<(i128, i128)> {
        match (self.before_wh, self.after_wh) {
            (Field::Known(a), Field::Known(b)) => Field::Known((
                i128::from(a.low) - i128::from(b.high),
                i128::from(a.high) - i128::from(b.low),
            )),
            (Field::Unknown(r), _) | (_, Field::Unknown(r)) => Field::Unknown(r),
        }
    }
}
