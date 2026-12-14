//! Two-tier inference proxy and verified GPU compute lifecycle.
#![forbid(unsafe_code)]
mod budget;
mod config;
mod journal;
pub mod offer_gate;
mod provider;
mod proxy;
mod scaler;
pub use config::Config;
pub use provider::ProviderStatus;
pub use proxy::serve;

type Result<T> = std::result::Result<T, &'static str>;
