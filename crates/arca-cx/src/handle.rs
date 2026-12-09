//! A handle is a signed routing assertion. Only the issuing node owns the session.

use arca_kernel::identity::{NodeId, NodeKey, verify};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};

const SIGNING_DOMAIN: &[u8] = b"arca.cx-handle.v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Payload {
    pub cluster_id: String,
    pub node_id: NodeId,
    pub pool: String,
    pub instance_id: String,
    pub tenant: String,
    pub exp_ms: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandleError {
    Malformed,
    Signer,
    Signature,
    Expired,
}

pub fn issue(payload: &Payload, key: &NodeKey) -> Result<String, HandleError> {
    if payload.node_id != key.id() {
        return Err(HandleError::Signer);
    }
    let json = serde_json::to_vec(payload).map_err(|_| HandleError::Malformed)?;
    let signature = key.sign(&[SIGNING_DOMAIN, &json].concat());
    Ok(format!(
        "cx1.{}.{}",
        URL_SAFE_NO_PAD.encode(json),
        URL_SAFE_NO_PAD.encode(signature),
    ))
}

/// Resolve keys only from trusted node bindings. The public key must hash to the signed node ID.
pub fn validate(
    handle: &str,
    now_ms: u64,
    trusted_key: impl FnOnce(NodeId) -> Option<[u8; 32]>,
) -> Result<Payload, HandleError> {
    let (msg, sig) = handle
        .strip_prefix("cx1.")
        .filter(|_| handle.len() <= 4096)
        .and_then(|parts| parts.split_once('.'))
        .ok_or(HandleError::Malformed)?;
    let decode = |part| {
        URL_SAFE_NO_PAD
            .decode(part)
            .map_err(|_| HandleError::Malformed)
    };
    let msg = decode(msg)?;
    let sig: [u8; 64] = decode(sig)?
        .try_into()
        .map_err(|_| HandleError::Malformed)?;
    let payload: Payload = serde_json::from_slice(&msg).map_err(|_| HandleError::Malformed)?;
    let key = trusted_key(payload.node_id)
        .filter(|key| NodeId::of_public(key) == payload.node_id)
        .ok_or(HandleError::Signer)?;
    if !verify(&key, &[SIGNING_DOMAIN, &msg].concat(), &sig) {
        return Err(HandleError::Signature);
    }
    if payload.exp_ms <= now_ms {
        return Err(HandleError::Expired);
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(key: &NodeKey) -> Payload {
        Payload {
            cluster_id: "test".into(),
            node_id: key.id(),
            pool: "test-pool".into(),
            instance_id: "cx-test".into(),
            tenant: "test-tenant".into(),
            exp_ms: 20,
        }
    }

    #[test]
    fn forged_or_altered_handles_are_rejected() {
        let key = NodeKey::generate();
        let payload = fixture(&key);
        let handle = issue(&payload, &key).unwrap();
        let trusted = |_| Some(key.public());
        assert_eq!(validate(&handle, 19, trusted), Ok(payload.clone()));
        assert_eq!(
            validate(&handle, 19, |_| Some(NodeKey::generate().public())),
            Err(HandleError::Signer)
        );
        let other = NodeKey::generate();
        let msg = serde_json::to_vec(&payload).unwrap();
        let forged = format!(
            "cx1.{}.{}",
            URL_SAFE_NO_PAD.encode(&msg),
            URL_SAFE_NO_PAD.encode(other.sign(&[SIGNING_DOMAIN, &msg].concat()))
        );
        assert_eq!(validate(&forged, 19, trusted), Err(HandleError::Signature));
        let changed = Payload {
            tenant: "other-tenant".into(),
            ..payload
        };
        let altered = format!(
            "cx1.{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&changed).unwrap()),
            handle.rsplit_once('.').unwrap().1
        );
        assert_eq!(validate(&altered, 19, trusted), Err(HandleError::Signature));
        let mut unknown = serde_json::to_value(changed).unwrap();
        unknown["extra"] = true.into();
        let msg = serde_json::to_vec(&unknown).unwrap();
        let extra = format!(
            "cx1.{}.{}",
            URL_SAFE_NO_PAD.encode(&msg),
            URL_SAFE_NO_PAD.encode(key.sign(&msg))
        );
        for invalid in ["cx2.a.b", "cx1.?.b", "cx1.e30.=", "cx1.e30.A.A", &extra] {
            assert_eq!(validate(invalid, 19, trusted), Err(HandleError::Malformed));
        }
    }

    #[test]
    fn a_raw_json_signature_cannot_authorize_a_handle() {
        let key = NodeKey::generate();
        let msg = serde_json::to_vec(&fixture(&key)).unwrap();
        let raw = format!(
            "cx1.{}.{}",
            URL_SAFE_NO_PAD.encode(&msg),
            URL_SAFE_NO_PAD.encode(key.sign(&msg))
        );
        assert_eq!(
            validate(&raw, 19, |_| Some(key.public())),
            Err(HandleError::Signature)
        );
    }

    #[test]
    fn handle_expires_at_its_deadline() {
        let key = NodeKey::generate();
        let handle = issue(&fixture(&key), &key).unwrap();
        assert_eq!(
            validate(&handle, 20, |_| Some(key.public())),
            Err(HandleError::Expired)
        );
        assert_eq!(
            validate(&handle, 21, |_| Some(key.public())),
            Err(HandleError::Expired)
        );
    }
}
