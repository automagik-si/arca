//! Consolidated integration test suite for `arca-mcp`.

mod common;

#[path = "suite/auth.rs"]
mod auth;
#[path = "suite/confirm.rs"]
mod confirm;
#[path = "suite/elicit.rs"]
mod elicit;
#[path = "suite/elicit_listen.rs"]
mod elicit_listen;
#[path = "suite/elicit_session.rs"]
mod elicit_session;
#[path = "suite/listen.rs"]
mod listen;
#[path = "suite/mcp.rs"]
mod mcp;
#[path = "suite/pileup.rs"]
mod pileup;
#[path = "suite/service_log_stream.rs"]
mod service_log_stream;
#[path = "suite/tenant_tokens.rs"]
mod tenant_tokens;
#[path = "suite/token_limits.rs"]
mod token_limits;
#[path = "suite/versions.rs"]
mod versions;
