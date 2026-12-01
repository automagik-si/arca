//! A workspace as a Firecracker microVM: a cold boot from a read-only root, with the workspace's data on its own
//! durable volume. The node's kernel keeps each workspace's record; this crate acts on it.
//!
//! Nothing here acts yet: each module names the part of the machine's life it will hold.

pub mod boot;
pub mod drain;
pub mod journal;
pub mod reconcile;
pub mod start;
pub mod stop;
