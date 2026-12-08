//! Consolidated integration test suite for `arca-reconcile`.

mod common;

#[path = "suite/gate.rs"]
mod gate;
#[path = "suite/patch_settlement.rs"]
mod patch_settlement;
#[path = "suite/probe.rs"]
mod probe;
#[path = "suite/reapply.rs"]
mod reapply;
#[path = "suite/refusals.rs"]
mod refusals;
#[path = "suite/removal.rs"]
mod removal;
#[path = "suite/replan.rs"]
mod replan;
#[path = "suite/restart.rs"]
mod restart;
#[path = "suite/resume.rs"]
mod resume;
#[path = "suite/retirement.rs"]
mod retirement;
#[path = "suite/runtime_settlement.rs"]
mod runtime_settlement;
#[path = "suite/unchanged.rs"]
mod unchanged;
