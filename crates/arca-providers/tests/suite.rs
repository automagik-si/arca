//! Consolidated integration test suite for `arca-providers`.

#[path = "suite/boundary.rs"]
mod boundary;
#[path = "suite/incus_provider.rs"]
mod incus_provider;
#[path = "suite/watch_shim.rs"]
mod watch_shim;
