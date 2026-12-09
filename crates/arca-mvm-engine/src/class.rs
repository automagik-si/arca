//! Host-local snapshot classes. Tenants enter the guest only after restore and identity.

use std::fmt;

use arca_fc_agent::Request;
use serde::{Deserialize, Serialize};

use crate::LaunchError;
use crate::helper::{KeyInputs, key_digest};

/// The full SHA-256 of a class's canonical inputs. The helper's snapshot directory
/// protocol uses the first 16 hex digits of this digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ClassKey([u8; 32]);

impl ClassKey {
    pub fn from_inputs(inputs: &KeyInputs) -> Self {
        Self(key_digest(inputs))
    }

    pub const fn from_digest(digest: [u8; 32]) -> Self {
        Self(digest)
    }
}

impl fmt::Display for ClassKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for byte in self.0 {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ClassState {
    #[default]
    Absent,
    Building,
    Ready,
    Stale,
}

impl ClassState {
    pub fn transition(&mut self, next: Self) -> Result<(), LaunchError> {
        if !matches!(
            (*self, next),
            (Self::Absent | Self::Stale, Self::Building)
                | (Self::Building, Self::Ready | Self::Absent)
                | (Self::Ready, Self::Stale)
        ) {
            return Err(LaunchError(format!(
                "invalid class transition {self:?} -> {next:?}"
            )));
        }
        *self = next;
        Ok(())
    }
}

/// The snapshot builder may ask the guest about readiness. Keep the allowlist closed so
/// tenant configuration, credentials and identity cannot be sent by the snapshot builder.
pub fn assert_secret_free(request: &Request) -> Result<(), LaunchError> {
    match request {
        Request::Hello => Ok(()),
        _ => Err(LaunchError(
            "only readiness requests are allowed before a class snapshot".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use arca_fc_agent::{Start, WorkspaceStart};

    use super::*;

    #[test]
    fn class_lifecycle_and_secret_free_build() {
        let mut state = ClassState::default();
        assert!(state.transition(ClassState::Ready).is_err());
        state.transition(ClassState::Building).unwrap();
        state.transition(ClassState::Ready).unwrap();
        state.transition(ClassState::Stale).unwrap();
        state.transition(ClassState::Building).unwrap();
        state.transition(ClassState::Absent).unwrap();

        assert_secret_free(&Request::Hello).unwrap();
        assert!(
            assert_secret_free(&Request::Start(Start {
                script: "runner fixture".into(),
                jit: "fixture".into(),
                runner_dir: "/runner".into(),
                work_folder: "/work".into(),
            }))
            .is_err()
        );
        assert!(
            assert_secret_free(&Request::WorkspaceStart(WorkspaceStart {
                settings: serde_json::Value::Null,
                secrets: [("TENANT_SECRET".into(), "fixture".into())].into(),
            }))
            .is_err()
        );
    }
}
