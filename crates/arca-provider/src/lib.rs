//! Read-only provider protocol, inventory and placement policy.

pub mod client;
pub mod mock;
pub mod planner;
pub mod policy;
pub mod proof;
pub mod registry;
pub mod traits;
pub mod wire;

pub use client::StdioClient;
pub use mock::MockClient;
pub use traits::{ComputeSourceV1, ManagedServiceV1, ProviderV1};
