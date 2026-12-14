//! Offline provider protocol, placement and durable execution state.
#![forbid(unsafe_code)]

pub mod broker;
pub mod client;
pub mod compute_profile;
pub mod elastic;
pub mod journal;
pub mod mock;
pub mod planner;
pub mod policy;
pub mod proof;
pub mod reconcile;
pub mod registry;
pub mod traits;
pub mod wire;

pub use client::StdioClient;
pub use mock::MockClient;
pub use traits::{ComputeSourceV1, ManagedServiceV1, ProviderV1};
