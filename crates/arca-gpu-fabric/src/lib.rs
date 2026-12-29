//! Two-tier inference proxy and verified GPU compute lifecycle.
#![forbid(unsafe_code)]
mod budget;
mod config;
mod journal;
pub mod offer_gate;
mod provider;
mod proxy;
mod scaler;
mod watchdog;
pub use config::Config;
pub use provider::ProviderStatus;
pub use proxy::serve;
pub use watchdog::{WatchdogConfig, watch, watch_once};

type Result<T> = std::result::Result<T, &'static str>;
