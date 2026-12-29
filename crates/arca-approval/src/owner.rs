//! The owner's keys: the one [`SignatureVerifier`] the kernel holds, which sends each proof to the verifier its first byte
//! names. One seam, one nonce store and one statement format serve both kinds of proof.

use crate::ApprovalRefusal;
use crate::passkey::{PasskeyLine, PasskeyVerifier};
use crate::sshsig::SshSigVerifier;
use crate::statement::PASSKEY_PROOF_OPEN;
use crate::verifier::SignatureVerifier;

/// The owner's SSH hardware keys and passkeys. A proof that opens a JSON object (`{`) is a passkey proof, checked by the
/// passkey verifier. Any other is an armoured SSH signature, checked by the SSH verifier. Neither verifier is asked about
/// the other's proof, so a refusal always comes from the verifier the proof chose.
pub struct OwnerKeys {
    ssh: SshSigVerifier,
    passkeys: PasskeyVerifier,
}

impl OwnerKeys {
    /// The owner keys that `ssh` and `passkeys` trust.
    pub fn new(ssh: SshSigVerifier, passkeys: PasskeyVerifier) -> Self {
        Self { ssh, passkeys }
    }

    /// The number of SSH keys and the number of passkeys trusted, in that order.
    pub fn key_counts(&self) -> (usize, usize) {
        (self.ssh.key_count(), self.passkeys.key_count())
    }

    /// The passkey lines this owner trusts. An enrolling page appends to them and replaces them without a restart.
    pub fn passkey_lines(&self) -> &[PasskeyLine] {
        self.passkeys.lines()
    }

    /// Why every passkey proof is refused, when the passkeys file could not be trusted or read.
    pub fn passkey_refusal(&self) -> Option<&ApprovalRefusal> {
        self.passkeys.refusal()
    }

    /// Replaces the passkey lines while keeping their sign-count store. The SSH keys are untouched.
    pub fn replace_passkey_lines(&mut self, lines: Vec<PasskeyLine>) {
        self.passkeys.replace_lines(lines);
    }

    /// Verifies a passkey assertion over `statement` against this kernel's own passkeys, sharing the approval verifier's
    /// sign-count store. SSH proofs and other kernels' passkeys are not accepted here; the sign-in route only asks this for a
    /// WebAuthn proof by a passkey this kernel holds.
    pub fn verify_passkey(
        &self,
        namespace: &str,
        statement: &[u8],
        signature: &[u8],
    ) -> Result<String, ApprovalRefusal> {
        self.passkeys.verify_own(namespace, statement, signature)
    }

    /// Whether a passkey proof answers from one of the owner's other pages. See [`PasskeyVerifier::from_page`].
    pub fn from_page(&self, statement: &[u8], signature: &[u8]) -> bool {
        self.passkeys.from_page(statement, signature)
    }

    /// The other kernels' passkeys files trusted for approvals.
    pub fn foreign(&self) -> &crate::foreign::ForeignPasskeys {
        self.passkeys.foreign()
    }

    /// The passkeys the first source's page host keeps in sync here, when the config keeps any.
    pub fn peer(&self) -> Option<&crate::peer::PeerPasskeys> {
        self.passkeys.peer()
    }

    /// Every source's peer passkeys, in the config's order.
    pub fn peers(&self) -> &[crate::peer::PeerPasskeys] {
        self.passkeys.peers()
    }
}

impl SignatureVerifier for OwnerKeys {
    fn verify(
        &self,
        namespace: &str,
        statement: &[u8],
        signature: &[u8],
    ) -> Result<String, ApprovalRefusal> {
        if signature.first() == Some(&PASSKEY_PROOF_OPEN) {
            self.passkeys.verify(namespace, statement, signature)
        } else {
            self.ssh.verify(namespace, statement, signature)
        }
    }

    fn peek(
        &self,
        namespace: &str,
        statement: &[u8],
        signature: &[u8],
    ) -> Result<String, ApprovalRefusal> {
        if signature.first() == Some(&PASSKEY_PROOF_OPEN) {
            self.passkeys.peek(namespace, statement, signature)
        } else {
            self.ssh.verify(namespace, statement, signature)
        }
    }
}
