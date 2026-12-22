//! Consolidated in-process desired-store, export, ontology, plan, and watcher integration tests.

mod common;

#[path = "core/desired_store.rs"]
mod desired_store;
#[path = "core/export_contract.rs"]
mod export_contract;
#[path = "core/held_steps.rs"]
mod held_steps;
#[path = "core/mode.rs"]
mod mode;
#[path = "core/ontology_query.rs"]
mod ontology_query;
#[path = "core/plan_verbs.rs"]
mod plan_verbs;
#[path = "core/printed_commands.rs"]
mod printed_commands;
#[path = "core/state_before.rs"]
mod state_before;
#[path = "core/support_reports.rs"]
mod support_reports;
#[path = "core/units.rs"]
mod units;
#[path = "core/watcher.rs"]
mod watcher;
