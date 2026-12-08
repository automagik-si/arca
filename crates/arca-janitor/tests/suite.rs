//! Consolidated integration tests for `arca-janitor` (excluding `mounts`, which uses `harness = false`).

#[path = "suite/apply_truth.rs"]
mod apply_truth;
#[path = "suite/cli.rs"]
mod cli;
#[path = "suite/git_budget.rs"]
mod git_budget;
#[path = "suite/lifecycle.rs"]
mod lifecycle;
#[path = "suite/protections.rs"]
mod protections;
#[path = "suite/safety.rs"]
mod safety;
#[path = "suite/throttle.rs"]
mod throttle;
