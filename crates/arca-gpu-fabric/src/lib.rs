//! Two-tier inference proxy and verified GPU compute lifecycle.
#![forbid(unsafe_code)]
mod config;
mod journal;
mod provider;
mod proxy;
mod scaler;
pub use config::Config;
pub use provider::ProviderStatus;
pub use proxy::serve;

type Result<T> = std::result::Result<T, &'static str>;
