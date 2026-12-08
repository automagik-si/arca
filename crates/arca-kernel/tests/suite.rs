//! Consolidated integration test suite for `arca-kernel`.
//!
//! `journal_fifo.rs` stays in its own test binary because it spawns `mkfifo` while other
//! journal tests hold `flock` locks in-process.

#[path = "suite/binding.rs"]
mod binding;
#[path = "suite/desired.rs"]
mod desired;
#[path = "suite/identity.rs"]
mod identity;
#[path = "suite/inverse_by_name.rs"]
mod inverse_by_name;
#[path = "suite/journal.rs"]
mod journal;
#[path = "suite/ownership.rs"]
mod ownership;
#[path = "suite/plugin.rs"]
mod plugin;
#[path = "suite/vectors.rs"]
mod vectors;
