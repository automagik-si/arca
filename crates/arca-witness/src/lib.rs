//! Signed, persistent epoch leases for failover between paired Arca nodes.
#![forbid(unsafe_code)]

mod lease;
mod store;
#[cfg(feature = "transport")]
mod wire;

pub use lease::{SignedLease, VerifyError, verify_lease};
pub use store::{LeaseStatus, LeaseStore};
#[cfg(feature = "transport")]
pub use wire::{WitnessClient, read_lease, serve};

use serde::{Deserialize, Serialize};
use std::fmt;

pub const WITNESS_ALPN: &[u8] = b"arca/witness/1";
pub const MIN_TTL_MS: u64 = 1_000;
pub const MAX_TTL_MS: u64 = 300_000;
pub const DEFAULT_TTL_MS: u64 = 10_000;
pub const MAX_RESOURCES: usize = 4096;
pub const MAX_FRAME_BYTES: usize = 16 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "op",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Request {
    Claim {
        cluster_id: String,
        resource_id: String,
        expected_epoch: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        holder_node_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fence_target_node_id: Option<String>,
        #[serde(default = "default_ttl")]
        ttl_ms: u64,
        /// The client replaces this with a fresh ID for each call and reuses it across retries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
    },
    Release {
        cluster_id: String,
        resource_id: String,
        epoch: u64,
    },
    Inspect {
        cluster_id: String,
        resource_id: String,
    },
    Ping,
}

fn default_ttl() -> u64 {
    DEFAULT_TTL_MS
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(
    tag = "outcome",
    rename_all = "camelCase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Response {
    Granted {
        lease: SignedLease,
        /// A recovered grant's conservative TTL budget. The signed lease is unchanged.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remaining_ms: Option<u64>,
    },
    Conflict {
        current_epoch: u64,
        current_lease: Option<SignedLease>,
        active: bool,
        /// Remaining lifetime of the grant itself, excluding any older holdover.
        #[serde(default, skip_serializing_if = "is_zero")]
        remaining_ms: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        request_id: Option<String>,
    },
    LeaseHeld {
        lease: SignedLease,
        retry_after_ms: u64,
    },
    Released {
        epoch: u64,
    },
    Inspected {
        epoch: u64,
        lease: Option<SignedLease>,
        active: bool,
    },
    Pong {
        witness_node_id: String,
        now_ms: u64,
        resource_count: usize,
    },
    Refused {
        reason: Refusal,
    },
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

#[cfg(test)]
mod tests {
    use super::Response;
    use serde_json::json;

    #[test]
    fn conflict_omits_zero_remaining_ms_but_preserves_a_positive_budget() {
        let mut wire = json!({
            "outcome": "conflict",
            "currentEpoch": 3,
            "currentLease": null,
            "active": false
        });
        for remaining_ms in [0, 1_500] {
            let conflict = Response::Conflict {
                current_epoch: 3,
                current_lease: None,
                active: false,
                remaining_ms,
                request_id: None,
            };
            if remaining_ms > 0 {
                wire["remainingMs"] = json!(remaining_ms);
            }
            assert_eq!(serde_json::to_value(&conflict).unwrap(), wire);
            assert_eq!(
                serde_json::from_value::<Response>(wire.clone()).unwrap(),
                conflict
            );
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum Refusal {
    InvalidFrame,
    InvalidResource,
    InvalidTtl,
    HolderMismatch,
    WitnessCannotHold,
    InvalidFenceTarget,
    FenceTargetRequired,
    NotHolder,
    Capacity,
    EpochExhausted,
    StorageUnavailable,
}

fn valid_request_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

#[derive(Debug)]
pub enum Error {
    Link(arca_link::Error),
    Io(std::io::Error),
    InvalidState,
    InvalidFrame,
    UnexpectedWitness,
    Unreachable,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Link(err) => err.fmt(f),
            Self::Io(err) => write!(f, "witness state I/O failed ({})", err.kind()),
            Self::InvalidState => f.write_str("invalid or inconsistent witness state"),
            Self::InvalidFrame => f.write_str("invalid witness message"),
            Self::UnexpectedWitness => f.write_str("paired peer does not match the pinned witness"),
            Self::Unreachable => f.write_str("witness did not respond within the retry budget"),
        }
    }
}

impl std::error::Error for Error {}
impl From<arca_link::Error> for Error {
    fn from(err: arca_link::Error) -> Self {
        Self::Link(err)
    }
}
impl From<std::io::Error> for Error {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

/// Call the witness only after losing DC peer heartbeats on all configured DC paths.
#[derive(Debug, PartialEq, Eq)]
pub enum FailoverPolicy {
    ContinueInDatacenter,
    RequestWitness,
}

impl FailoverPolicy {
    pub fn decide(dc_peer_healthy: bool) -> Self {
        if dc_peer_healthy {
            Self::ContinueInDatacenter
        } else {
            Self::RequestWitness
        }
    }
}

#[cfg(test)]
mod test_support {
    use super::*;
    use arca_link::State;
    use iroh_base::SecretKey;
    use std::path::PathBuf;

    pub struct Temp(PathBuf);

    impl Temp {
        pub fn new() -> Self {
            Self(std::env::temp_dir().join(format!(
                "aw-{}",
                &SecretKey::generate().public().to_string()[..16]
            )))
        }

        pub fn state(&self) -> State {
            State::new(self.0.clone()).unwrap()
        }
    }

    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub fn claim(epoch: u64, fence: Option<String>, ttl_ms: u64) -> Request {
        Request::Claim {
            cluster_id: "cluster".into(),
            resource_id: "tenant/ws".into(),
            expected_epoch: epoch,
            holder_node_id: None,
            fence_target_node_id: fence,
            ttl_ms,
            request_id: None,
        }
    }

    pub fn inspect() -> Request {
        Request::Inspect {
            cluster_id: "cluster".into(),
            resource_id: "tenant/ws".into(),
        }
    }

    pub fn release(epoch: u64) -> Request {
        Request::Release {
            cluster_id: "cluster".into(),
            resource_id: "tenant/ws".into(),
            epoch,
        }
    }

    pub fn granted(response: Response) -> SignedLease {
        match response {
            Response::Granted { lease, .. } => lease,
            other => panic!("expected a grant, got {other:?}"),
        }
    }
}
