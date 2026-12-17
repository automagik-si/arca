//! Canonical input to the injected proof authority. No wire framing.
use super::AuthError;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KeyId(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Signature(pub [u8; 64]);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct MigrationId(pub [u8; 16]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Digest32(pub [u8; 32]);

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct WorkspaceId([u8; 36]);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidWorkspaceId;

impl WorkspaceId {
    pub fn new(value: &[u8]) -> Result<Self, InvalidWorkspaceId> {
        let bytes: [u8; 36] = value.try_into().map_err(|_| InvalidWorkspaceId)?;
        if !bytes.starts_with(b"svc_")
            || !bytes[4..]
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        {
            return Err(InvalidWorkspaceId);
        }
        Ok(Self(bytes))
    }

    pub fn as_bytes(&self) -> &[u8; 36] {
        &self.0
    }
}

impl TryFrom<&str> for WorkspaceId {
    type Error = InvalidWorkspaceId;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        Self::new(value.as_bytes())
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CertKind {
    Ready = 1,
    Activate = 2,
    Resumed = 3,
    Aborted = 4,
    QueryOutcome = 5,
    RetiredAck = 6,
    RollbackAck = 7,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AttemptTuple {
    pub workspace_id: WorkspaceId,
    pub migration_id: MigrationId,
    pub source_key: KeyId,
    pub target_key: KeyId,
    pub snapshot_digest: Digest32,
    pub not_after_unix_s: u64,
}

const DOMAIN: &[u8] = b"arca-fc-migrate-v2:";
pub const CANONICAL_LEN: usize = DOMAIN.len() + 1 + 36 + 16 + 32 + 32 + 32 + 8;

pub fn canonical_signing_bytes(kind: CertKind, tuple: &AttemptTuple) -> [u8; CANONICAL_LEN] {
    let mut bytes = [0; CANONICAL_LEN];
    let mut offset = 0;
    for field in [
        DOMAIN,
        &[kind as u8],
        tuple.workspace_id.as_bytes(),
        &tuple.migration_id.0,
        &tuple.source_key.0,
        &tuple.target_key.0,
        &tuple.snapshot_digest.0,
        &tuple.not_after_unix_s.to_be_bytes(),
    ] {
        let end = offset + field.len();
        bytes[offset..end].copy_from_slice(field);
        offset = end;
    }
    bytes
}

/// Implementations must authorize key use, not merely recognize a key ID.
pub trait ProofAuthority {
    fn sign(&self, key: &KeyId, msg: &[u8]) -> Result<Signature, AuthError>;
    fn verify(&self, key: &KeyId, msg: &[u8], sig: &Signature) -> Result<(), AuthError>;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Certificate {
    pub kind: CertKind,
    pub tuple: AttemptTuple,
    pub signature: Signature,
}

impl Certificate {
    pub fn sign(
        auth: &impl ProofAuthority,
        key: &KeyId,
        kind: CertKind,
        tuple: AttemptTuple,
    ) -> Result<Self, AuthError> {
        let signature = auth.sign(key, &canonical_signing_bytes(kind, &tuple))?;
        Ok(Self {
            kind,
            tuple,
            signature,
        })
    }

    pub fn verify(
        &self,
        auth: &impl ProofAuthority,
        expected_signer: &KeyId,
        expected_kind: CertKind,
        expected_tuple: &AttemptTuple,
    ) -> Result<(), AuthError> {
        if self.kind != expected_kind {
            return Err(AuthError::WrongKind);
        }
        if self.tuple != *expected_tuple {
            return Err(AuthError::WrongTuple);
        }
        auth.verify(
            expected_signer,
            &canonical_signing_bytes(self.kind, &self.tuple),
            &self.signature,
        )
    }
}
