//! Consolidated integration tests for `arca-approval`.

mod common;
#[path = "common/webauthn.rs"]
mod webauthn;

#[path = "suite/approval.rs"]
mod approval;
#[path = "suite/foreign.rs"]
mod foreign;
#[path = "suite/nonces.rs"]
mod nonces;
#[path = "suite/owner_approvals.rs"]
mod owner_approvals;
#[path = "suite/pages.rs"]
mod pages;
#[path = "suite/passkey.rs"]
mod passkey;
#[path = "suite/passkey_rs256.rs"]
mod passkey_rs256;
#[path = "suite/signers.rs"]
mod signers;
#[path = "suite/sshsig.rs"]
mod sshsig;
