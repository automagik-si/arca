//! A landing's receipt: an in-toto statement in a DSSE envelope, signed with Ed25519, so that an auditor can check it
//! without this program. Each one names the one before it.

use crate::config::write_private;
use crate::wire::CheckResult;
use crate::{Error, Result, internal, random};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::path::Path;

const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const PREDICATE_TYPE: &str = "https://arca.automagik.si/land-receipt/v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Statement {
    #[serde(rename = "_type")]
    kind: String,
    subject: Vec<Subject>,
    predicate_type: String,
    predicate: Receipt,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Subject {
    name: String,
    digest: Digest,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Digest {
    git_tree: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub repo: String,
    pub branch: String,
    pub change_id: String,
    /// The branch's commit the change was merged with.
    pub base: String,
    pub source_head: String,
    /// The base's commit this landing brought in. It is the landed commit's second parent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update: Option<String>,
    pub merged_tree: String,
    pub patch_sha256: String,
    pub policy_sha256: String,
    pub toolchain: String,
    pub checks: Vec<CheckResult>,
    pub approvals: Vec<Approval>,
    pub landed_at: u64,
    pub prev_receipt: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Approval {
    pub patch_sha256: String,
    pub approved_at: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Envelope {
    payload_type: String,
    payload: String,
    signatures: Vec<EnvelopeSignature>,
}

#[derive(Debug, Serialize, Deserialize)]
struct EnvelopeSignature {
    keyid: String,
    sig: String,
}

/// DSSE's pre-authentication encoding: what is signed.
fn to_sign(payload: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "DSSEv1 {} {PAYLOAD_TYPE} {} ",
        PAYLOAD_TYPE.len(),
        payload.len()
    )
    .into_bytes();
    out.extend_from_slice(payload);
    out
}

pub fn sign(receipt: &Receipt, key: &SigningKey) -> Result<Vec<u8>> {
    let payload = serde_json::to_vec(&Statement {
        kind: "https://in-toto.io/Statement/v1".into(),
        subject: vec![Subject {
            name: receipt.repo.clone(),
            digest: Digest {
                git_tree: receipt.merged_tree.clone(),
            },
        }],
        predicate_type: PREDICATE_TYPE.into(),
        predicate: receipt.clone(),
    })?;
    Ok(serde_json::to_vec(&Envelope {
        payload_type: PAYLOAD_TYPE.into(),
        signatures: vec![EnvelopeSignature {
            keyid: hex::encode(key.verifying_key().as_bytes()),
            sig: B64.encode(key.sign(&to_sign(&payload)).to_bytes()),
        }],
        payload: B64.encode(payload),
    })?)
}

pub fn open(envelope: &[u8], key: &VerifyingKey) -> Result<Receipt> {
    let bad = |why: &str| Error::Internal(format!("receipt: {why}"));
    let envelope: Envelope = serde_json::from_slice(envelope)?;
    let payload = B64
        .decode(&envelope.payload)
        .map_err(|_| bad("payload is not base64"))?;
    let signed = envelope.payload_type == PAYLOAD_TYPE
        && envelope.signatures.iter().any(|s| {
            let sig = B64
                .decode(&s.sig)
                .ok()
                .and_then(|b| Signature::from_slice(&b).ok());
            sig.is_some_and(|sig| key.verify_strict(&to_sign(&payload), &sig).is_ok())
        });
    if !signed {
        return Err(bad("the signature is not this Lander's"));
    }
    let statement: Statement = serde_json::from_slice(&payload)?;
    let named = statement.subject.first().map(|s| &s.digest.git_tree);
    if statement.predicate_type != PREDICATE_TYPE || named != Some(&statement.predicate.merged_tree)
    {
        return Err(bad("it is not a landing's receipt"));
    }
    Ok(statement.predicate)
}

/// The Lander's key. [`create_key`] makes it.
pub fn load_key(path: &Path) -> Result<SigningKey> {
    match <[u8; 32]>::try_from(std::fs::read(path)?.as_slice()) {
        Ok(seed) => Ok(SigningKey::from_bytes(&seed)),
        Err(_) => internal(format!("{} is not a key", path.display())),
    }
}

/// The public half: all it takes to check receipts, also on another machine.
pub fn load_public(path: &Path) -> Result<VerifyingKey> {
    let text = std::fs::read_to_string(path)?;
    hex::decode(text.trim())
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
        .ok_or_else(|| Error::Internal(format!("{} is not a public key", path.display())))
}

/// Makes the key if there is none. Its public half is written beside it, for auditors.
pub fn create_key(path: &Path) -> Result<()> {
    if path.exists() {
        return Ok(());
    }
    let key = SigningKey::from_bytes(&random::<32>()?);
    write_private(
        &path.with_extension("pub"),
        hex::encode(key.verifying_key().as_bytes()).as_bytes(),
    )?;
    write_private(path, &key.to_bytes())
}
