use crate::{MAX_TTL_MS, MIN_TTL_MS};
use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use iroh_base::EndpointId;
use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SignedLease {
    pub cluster_id: String,
    pub resource_id: String,
    pub epoch: u64,
    pub holder_node_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fence_target_node_id: Option<String>,
    pub issued_at_ms: u64,
    pub ttl_ms: u64,
    pub witness_node_id: String,
    pub witness_sig: String,
}

impl SignedLease {
    pub(crate) fn sign(&mut self, key: &SigningKey) {
        self.witness_sig = STANDARD.encode(key.sign(&self.canonical()).to_bytes());
    }

    // All variable-length fields have a u64 big-endian byte length. Integers
    // use big-endian u64. An option has a one-byte presence tag before its value.
    fn canonical(&self) -> Vec<u8> {
        fn field(bytes: &mut Vec<u8>, value: &str) {
            bytes.extend_from_slice(&(value.len() as u64).to_be_bytes());
            bytes.extend_from_slice(value.as_bytes());
        }

        let mut bytes = b"arca-witness-lease-v1\0".to_vec();
        field(&mut bytes, &self.cluster_id);
        field(&mut bytes, &self.resource_id);
        bytes.extend_from_slice(&self.epoch.to_be_bytes());
        field(&mut bytes, &self.holder_node_id);
        bytes.push(u8::from(self.fence_target_node_id.is_some()));
        if let Some(target) = &self.fence_target_node_id {
            field(&mut bytes, target);
        }
        bytes.extend_from_slice(&self.issued_at_ms.to_be_bytes());
        bytes.extend_from_slice(&self.ttl_ms.to_be_bytes());
        field(&mut bytes, &self.witness_node_id);
        bytes
    }
}

pub(crate) fn valid_resource(id: &str) -> bool {
    (1..=128).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:/-".contains(&b))
}

pub(crate) fn endpoint_id(id: &str) -> Option<EndpointId> {
    if id.len() != 64 {
        return None;
    }
    let key: EndpointId = id.parse().ok()?;
    // Iroh also parses alternate encodings. All identity comparisons use
    // the same representation as the authenticated remote_id().
    (key.to_string() == id).then_some(key)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    UnexpectedWitness,
    InvalidFields,
    InvalidSignature,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnexpectedWitness => "lease does not identify the expected witness",
            Self::InvalidFields => "lease fields violate the witness protocol",
            Self::InvalidSignature => "lease signature is invalid",
        })
    }
}

impl std::error::Error for VerifyError {}

/// Verify the signed claims offline. Current ownership and release status
/// require a live epoch check; the signature remains valid after release.
pub fn verify_lease(expected_witness: &str, lease: &SignedLease) -> Result<(), VerifyError> {
    if lease.witness_node_id != expected_witness {
        return Err(VerifyError::UnexpectedWitness);
    }
    let witness = endpoint_id(expected_witness).ok_or(VerifyError::InvalidFields)?;
    let target = lease.fence_target_node_id.as_deref();
    if lease.epoch == 0
        || !(MIN_TTL_MS..=MAX_TTL_MS).contains(&lease.ttl_ms)
        || !valid_resource(&lease.cluster_id)
        || !valid_resource(&lease.resource_id)
        || endpoint_id(&lease.holder_node_id).is_none()
        || lease.holder_node_id == expected_witness
        || target == Some(lease.holder_node_id.as_str())
        || target == Some(expected_witness)
        || target.is_some_and(|id| endpoint_id(id).is_none())
    {
        return Err(VerifyError::InvalidFields);
    }
    if lease.witness_sig.len() != 88 {
        return Err(VerifyError::InvalidSignature);
    }
    let signature = STANDARD
        .decode(&lease.witness_sig)
        .ok()
        .and_then(|bytes| Signature::from_slice(&bytes).ok())
        .ok_or(VerifyError::InvalidSignature)?;
    VerifyingKey::from_bytes(witness.as_bytes())
        .and_then(|key| key.verify_strict(&lease.canonical(), &signature))
        .map_err(|_| VerifyError::InvalidSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh_base::SecretKey;

    fn id(byte: u8) -> String {
        SecretKey::from_bytes(&[byte; 32]).public().to_string()
    }

    fn signed() -> (SigningKey, SignedLease) {
        let key = SigningKey::from_bytes(&[1; 32]);
        let mut lease = SignedLease {
            cluster_id: "cluster".into(),
            resource_id: "tenant/ws".into(),
            epoch: 42,
            holder_node_id: id(2),
            fence_target_node_id: Some(id(3)),
            issued_at_ms: 1_000_000,
            ttl_ms: 10_000,
            witness_node_id: id(1),
            witness_sig: String::new(),
        };
        lease.sign(&key);
        (key, lease)
    }

    #[test]
    fn link_and_lease_use_exactly_the_same_ed25519_public_key() {
        let secret = SecretKey::from_bytes(&[19; 32]);
        let endpoint_id: EndpointId = secret.public();
        let signing_key = SigningKey::from_bytes(&secret.to_bytes());
        assert_eq!(
            signing_key.verifying_key().as_bytes(),
            endpoint_id.as_bytes()
        );
    }

    #[test]
    fn every_field_is_signed_and_json_layout_is_irrelevant() {
        use serde_json::json;
        let (_, lease) = signed();
        let wire = serde_json::to_value(&lease).unwrap();
        let round_trip =
            serde_json::from_str(&serde_json::to_string_pretty(&wire).unwrap()).unwrap();
        verify_lease(&lease.witness_node_id, &round_trip).unwrap();

        for (field, value) in [
            ("clusterId", json!("another-cluster")),
            ("resourceId", json!("tenant/other")),
            ("epoch", json!(43)),
            ("holderNodeId", json!(id(4))),
            ("fenceTargetNodeId", json!(id(5))),
            ("fenceTargetNodeId", json!(null)),
            ("issuedAtMs", json!(1_000_001)),
            ("ttlMs", json!(9_999)),
            ("witnessNodeId", json!(id(7))),
            ("witnessSig", json!(STANDARD.encode([0; 64]))),
        ] {
            let mut tampered = wire.clone();
            tampered[field] = value;
            let tampered: SignedLease = serde_json::from_value(tampered).unwrap();
            assert_eq!(
                verify_lease(&tampered.witness_node_id, &tampered),
                Err(VerifyError::InvalidSignature),
                "{field}"
            );
        }
        assert_eq!(
            verify_lease(&id(7), &lease),
            Err(VerifyError::UnexpectedWitness)
        );
    }

    #[test]
    fn canonical_framing_distinguishes_field_boundaries_and_fence_presence() {
        let (key, mut lease) = signed();
        lease.cluster_id = "ab".into();
        lease.resource_id = "c".into();
        lease.fence_target_node_id = None;
        lease.issued_at_ms = 0x7f00_0000_0000_0000;
        lease.sign(&key);
        verify_lease(&lease.witness_node_id, &lease).unwrap();

        let fence_tag = b"arca-witness-lease-v1\0".len() + (8 + 2) + (8 + 1) + 8 + (8 + 64);
        assert_eq!(lease.canonical()[fence_tag], 0u8);
        let with_fence = SignedLease {
            fence_target_node_id: Some(id(3)),
            ..lease.clone()
        };
        assert_eq!(with_fence.canonical()[fence_tag], 1u8);
        for changed in [
            SignedLease {
                cluster_id: "a".into(),
                resource_id: "bc".into(),
                ..lease.clone()
            },
            with_fence,
        ] {
            assert_ne!(lease.canonical(), changed.canonical());
            assert_eq!(
                verify_lease(&lease.witness_node_id, &changed),
                Err(VerifyError::InvalidSignature)
            );
        }
    }

    #[test]
    fn a_valid_signature_cannot_override_protocol_constraints() {
        let (key, lease) = signed();
        for invalid in [
            SignedLease {
                epoch: 0,
                ..lease.clone()
            },
            SignedLease {
                ttl_ms: MIN_TTL_MS - 1,
                ..lease.clone()
            },
            SignedLease {
                ttl_ms: MAX_TTL_MS + 1,
                ..lease.clone()
            },
            SignedLease {
                holder_node_id: lease.witness_node_id.clone(),
                ..lease.clone()
            },
            SignedLease {
                fence_target_node_id: Some(lease.holder_node_id.clone()),
                ..lease.clone()
            },
            SignedLease {
                fence_target_node_id: Some(lease.witness_node_id.clone()),
                ..lease.clone()
            },
            SignedLease {
                fence_target_node_id: Some(lease.witness_node_id.to_uppercase()),
                ..lease.clone()
            },
            SignedLease {
                resource_id: "tenant/\0ws".into(),
                ..lease.clone()
            },
        ] {
            let mut invalid = invalid;
            invalid.sign(&key);
            assert_eq!(
                verify_lease(&lease.witness_node_id, &invalid),
                Err(VerifyError::InvalidFields)
            );
        }
    }
}
