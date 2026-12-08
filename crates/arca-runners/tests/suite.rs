//! Consolidated integration tests for `arca-runners`.

#[path = "suite/fake_github.rs"]
mod fake_github;
#[path = "suite/firecracker_launcher.rs"]
mod firecracker_launcher;
#[path = "suite/incus_launcher.rs"]
mod incus_launcher;
#[path = "suite/real_firecracker.rs"]
mod real_firecracker;
#[path = "suite/real_incus_runner.rs"]
mod real_incus_runner;
