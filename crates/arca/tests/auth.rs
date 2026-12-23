//! Consolidated in-process auth, approval, OAuth, and GitHub integration tests.

#[path = "core/before.rs"]
mod before;
#[path = "common/chrome_pipe.rs"]
mod chrome_pipe;
mod common;
#[path = "github/fake.rs"]
mod fake;
#[path = "../../arca-approval/tests/common/webauthn.rs"]
mod webauthn;

#[path = "auth/action_proposals.rs"]
mod action_proposals;
#[path = "auth/approve_page.rs"]
mod approve_page;
#[path = "auth/github_link.rs"]
mod github_link;
#[path = "auth/github_signer.rs"]
mod github_signer;
#[path = "auth/mcp_oauth.rs"]
mod mcp_oauth;
#[path = "auth/owner_session_live.rs"]
mod owner_session_live;
#[path = "auth/passkey_approvals.rs"]
mod passkey_approvals;
