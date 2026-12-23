//! Consolidated subprocess-driving CLI, daemon, token, link, and MCP integration tests.

#[path = "common/chrome_pipe.rs"]
mod chrome_pipe;
mod common;
mod templates_before;
#[path = "../../arca-approval/tests/common/webauthn.rs"]
mod webauthn;

#[path = "ops/admin_token.rs"]
mod admin_token;
#[path = "ops/alerts_file.rs"]
mod alerts_file;
#[path = "ops/alerts_tracer.rs"]
mod alerts_tracer;
#[path = "ops/browser_passkey.rs"]
mod browser_passkey;
#[path = "ops/call.rs"]
mod call;
#[path = "ops/console_token.rs"]
mod console_token;
#[path = "ops/e2e_mcp.rs"]
mod e2e_mcp;
#[path = "ops/group_status.rs"]
mod group_status;
#[path = "ops/host_stop.rs"]
mod host_stop;
#[path = "ops/init.rs"]
mod init;
#[path = "ops/link.rs"]
mod link;
#[path = "ops/link_call.rs"]
mod link_call;
#[path = "ops/onboard_listeners.rs"]
mod onboard_listeners;
#[path = "ops/os_trial.rs"]
mod os_trial;
#[path = "ops/pid_file.rs"]
mod pid_file;
