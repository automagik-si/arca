//! The part of a move in which the guest changes hands. The copy is complete
//! and verified before it starts. Every step here is a transition of the
//! protocol core, so each side acts only on a proof the other side signed.
use crate::{
    cluster_move::{display, send},
    hot_snapshot::{Firecracker, SourceState},
    transport::{MigrateFrame, MigrationStream, NoProof},
    v2_core::*,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Long enough to start the target's process and load the snapshot, and
/// shorter than what the core accepts, so a small clock difference fits.
const WINDOW_S: u64 = MAX_ACTIVATE_WINDOW_S - 2 * crate::host::MAX_CLOCK_SKEW_S;
pub(crate) const REPLY_TIMEOUT: Duration = Duration::from_secs(120);
const ACK_TIMEOUT: Duration = Duration::from_secs(10);

/// A guest whose process this host controls.
pub trait Guest: VmControl + Send {
    fn api(&self) -> &Firecracker;
}

pub trait Arrival: VmControl + Send {
    /// Install the verified files and start a fresh Firecracker process. The
    /// ledger already fences the workspace. `stop` must undo all of it.
    fn prepare(&mut self) -> Result<(), String>;
}

/// This host's own key, and what it may sign and trust.
pub struct Signer<'a, A, C> {
    pub key: KeyId,
    pub auth: &'a A,
    pub clock: &'a C,
}

/// How an attempt ended for the source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settled {
    /// The target proved that it runs the guest.
    pub moved: bool,
    pub source_state: SourceState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cleanup_error: Option<String>,
}

fn retired(retirement: Retirement) -> (Settled, Option<Certificate>) {
    let settled = Settled {
        moved: true,
        source_state: match retirement.stop {
            Ok(()) => SourceState::Stopped,
            Err(_) => SourceState::PausedFenced,
        },
        cleanup_error: retirement
            .stop
            .err()
            .map(|_| "the stopped copy still has to be removed; settle the move again".into()),
    };
    (settled, retirement.ack.ok())
}

fn returned(running: bool, ack: Certificate) -> (Settled, Option<Certificate>) {
    let settled = Settled {
        moved: false,
        source_state: if running {
            SourceState::Running
        } else {
            SourceState::Stopped
        },
        cleanup_error: None,
    };
    (settled, Some(ack))
}

fn finished(finished: Finished) -> (Settled, Option<Certificate>) {
    match finished {
        Finished::Retired(retirement) => retired(retirement),
        Finished::RolledBack { running, ack } => returned(running, ack),
    }
}

fn apply(
    guest: &mut impl VmControl,
    store: &mut impl SourceStore,
    auth: &impl ProofAuthority,
    proof: &Certificate,
) -> Result<(Settled, Option<Certificate>), CoreError> {
    match proof.kind {
        CertKind::Resumed => apply_resumed(store, guest, auth, proof).map(retired),
        CertKind::Aborted => match apply_aborted(store, guest, auth, proof) {
            Ok(ack) => Ok(returned(true, ack)),
            // The paused guest died meanwhile. Its disk may boot again.
            Err(CoreError::Vm(_)) if guest.state() == Ok(VmState::Stopped) => {
                finish_decided(store, guest, auth).map(finished)
            }
            Err(error) => Err(error),
        },
        _ => Err(AuthError::WrongKind.into()),
    }
}

async fn acknowledge(stream: &mut impl MigrationStream, ack: Option<Certificate>) {
    // The source has nothing left to decide. A lost acknowledgement only
    // leaves a small record on the target, which settling again clears.
    if let Some(cert) = ack {
        let _ = send(
            stream,
            ACK_TIMEOUT,
            MigrateFrame::Proof { cert, note: None },
        )
        .await;
    }
}

async fn next(stream: &mut impl MigrationStream, limit: Duration) -> Result<MigrateFrame, String> {
    tokio::time::timeout(limit, stream.recv())
        .await
        .map_err(display)?
        .map_err(display)
}

async fn proof(
    stream: &mut impl MigrationStream,
    limit: Duration,
    kind: CertKind,
) -> Result<Certificate, String> {
    match next(stream, limit).await? {
        MigrateFrame::Proof { cert, .. } if cert.kind == kind => Ok(cert),
        MigrateFrame::Proof {
            note: Some(note), ..
        }
        | MigrateFrame::Failed { message: note, .. } => Err(note),
        _ => Err(format!("expected a signed {kind:?}")),
    }
}

/// The source's half. `resumable` tells whether the caller may simply resume
/// the guest after an error, because the target can never have been activated.
pub(crate) async fn give<A: ProofAuthority, C: Clock>(
    stream: &mut impl MigrationStream,
    guest: &mut impl VmControl,
    store: &mut impl SourceStore,
    signer: &Signer<'_, A, C>,
    attempt: AttemptTuple,
    resumable: &mut bool,
) -> Result<Settled, String> {
    let tuple = AttemptTuple {
        not_after_unix_s: signer.clock.now_unix_s().saturating_add(WINDOW_S),
        ..attempt
    };
    send(stream, REPLY_TIMEOUT, MigrateFrame::Attempt { tuple }).await?;
    let ready = proof(stream, REPLY_TIMEOUT, CertKind::Ready).await?;
    // The core owns the pause from here. A cancelled caller must not resume.
    *resumable = false;
    let cert = match activate_source(store, guest, signer.auth, signer.clock, tuple, &ready) {
        Ok(cert) => cert,
        Err(error) => {
            *resumable = matches!(store.load(), Ok(None))
                && !matches!(
                    error,
                    CoreError::UnrecognizedState
                        | CoreError::Store(StoreError::Conflict | StoreError::Indeterminate)
                );
            return Err(format!("the source could not hand over the guest: {error}"));
        }
    };
    let answer = async {
        send(
            stream,
            REPLY_TIMEOUT,
            MigrateFrame::Proof { cert, note: None },
        )
        .await?;
        next(stream, Duration::from_secs(WINDOW_S) + REPLY_TIMEOUT).await
    }
    .await;
    let (cert, note) = match answer {
        Ok(MigrateFrame::Proof { cert, note }) => (cert, note),
        Ok(MigrateFrame::NoProof { reason }) => return Err(reason.to_string()),
        Ok(_) => return Err("the target answered without a proof".into()),
        Err(error) => {
            return Err(format!(
                "the target's answer was lost ({error}); the guest stays paused here until the move is settled"
            ));
        }
    };
    let (settled, ack) = apply(guest, store, signer.auth, &cert)
        .map_err(|error| format!("cannot apply the target's answer: {error}"))?;
    acknowledge(stream, ack).await;
    if !settled.moved {
        return Err(note.unwrap_or_else(|| "the target could not start the guest".into()));
    }
    Ok(settled)
}

/// Finish an attempt whose end the source did not see. Opens the stream with
/// the question, or with the acknowledgement of what is already decided.
pub async fn settle(
    stream: &mut impl MigrationStream,
    guest: &mut impl VmControl,
    store: &mut impl SourceStore,
    auth: &impl ProofAuthority,
) -> Result<Settled, String> {
    let (settled, ack) = match store.load().map_err(CoreError::from).map_err(display)? {
        // Without a mark no target was ever activated. A guest that is still
        // paused was left so by a source that was killed during its copy.
        None if guest.state() == Ok(VmState::Paused) => {
            let resumed = guest.resume();
            if guest.state() != Ok(VmState::Running) {
                return Err(match resumed {
                    Err(error) => CoreError::RollbackFailed(error).to_string(),
                    Ok(()) => "the paused guest did not resume".into(),
                });
            }
            return Ok(Settled {
                moved: false,
                source_state: SourceState::Running,
                cleanup_error: None,
            });
        }
        None => return Err("this workspace has no move to settle".into()),
        Some(SourceMark::RollbackVerified(_) | SourceMark::Retired(_)) => {
            finish_decided(store, guest, auth).map(finished)
        }
        Some(_) => {
            let cert = build_query_outcome(store, auth).map_err(display)?;
            let query = MigrateFrame::Proof { cert, note: None };
            let answer = async {
                send(stream, REPLY_TIMEOUT, query).await?;
                next(stream, REPLY_TIMEOUT).await
            }
            .await
            .map_err(|error| {
                format!("the other host did not answer ({error}); bring it back, then settle the move again")
            })?;
            let cert = match answer {
                MigrateFrame::Proof { cert, .. } => cert,
                MigrateFrame::NoProof { reason } => return Err(reason.to_string()),
                MigrateFrame::Failed { message, .. } => return Err(message),
                _ => return Err("the target answered without a proof".into()),
            };
            apply(guest, store, auth, &cert)
        }
    }
    .map_err(|error| format!("cannot settle the move: {error}"))?;
    acknowledge(stream, ack).await;
    Ok(settled)
}

fn withdraw(
    ledger: &mut impl TargetLedger,
    guest: &mut impl VmControl,
    auth: &impl ProofAuthority,
    id: &MigrationId,
    cause: String,
) -> (Option<Certificate>, String) {
    match withdraw_admission(ledger, guest, auth, id) {
        Ok(cert) => (Some(cert), cause),
        Err(error) => (
            None,
            format!("{cause}; the target still has to clean up: {error}"),
        ),
    }
}

/// Admit the attempt that the source names. `expected` is what this host
/// checked itself. Only the deadline is the source's to choose.
async fn admit_attempt<A: ProofAuthority, C: Clock>(
    stream: &mut impl MigrationStream,
    ledger: &mut impl TargetLedger,
    signer: &Signer<'_, A, C>,
    expected: AttemptTuple,
) -> Result<Certificate, String> {
    let admitted = async {
        let MigrateFrame::Attempt { tuple } = next(stream, REPLY_TIMEOUT).await? else {
            return Err("missing the attempt to admit".into());
        };
        let expected = AttemptTuple {
            not_after_unix_s: tuple.not_after_unix_s,
            ..expected
        };
        if tuple != expected {
            return Err("the attempt differs from the copy this host verified".into());
        }
        // The fence is durable before any file is published under a bootable name.
        admit(ledger, signer.auth, signer.clock, tuple)
            .map_err(|error| format!("the target cannot admit the guest: {error}"))
    }
    .await;
    if let Err(message) = &admitted {
        refuse(stream, message).await;
    }
    admitted
}

/// Offer the admission and wait, inside its window, for the source to use it.
async fn await_activate(
    stream: &mut impl MigrationStream,
    ready: Certificate,
    clock: &impl Clock,
) -> Result<Certificate, String> {
    let offer = MigrateFrame::Proof {
        cert: ready,
        note: None,
    };
    send(stream, REPLY_TIMEOUT, offer).await?;
    let left = ready
        .tuple
        .not_after_unix_s
        .saturating_sub(clock.now_unix_s());
    proof(stream, Duration::from_secs(left.max(1)), CertKind::Activate).await
}

/// The target's half of a cold move. After `Ok` the source is fenced and the
/// guest may boot here on trial.
pub(crate) async fn take_trial<A: ProofAuthority, C: Clock>(
    stream: &mut impl MigrationStream,
    guest: &mut impl VmControl,
    ledger: &mut impl TargetLedger,
    signer: &Signer<'_, A, C>,
    expected: AttemptTuple,
) -> Result<(), String> {
    let ready = admit_attempt(stream, ledger, signer, expected).await?;
    let id = ready.tuple.migration_id;
    let begun = await_activate(stream, ready, signer.clock)
        .await
        .and_then(|cert| {
            begin_trial(ledger, signer.auth, signer.clock, &cert).map_err(|e| e.to_string())
        });
    let Err(cause) = begun else {
        // A lost answer changes nothing: the source asks again.
        let reason = NoProof::Trying;
        let _ = send(stream, ACK_TIMEOUT, MigrateFrame::NoProof { reason }).await;
        return Ok(());
    };
    let (cert, cause) = withdraw(ledger, guest, signer.auth, &id, cause);
    let frame = match cert {
        Some(cert) => MigrateFrame::Proof {
            cert,
            note: Some(short(&cause)),
        },
        None => MigrateFrame::NoProof {
            reason: NoProof::Busy,
        },
    };
    if send(stream, REPLY_TIMEOUT, frame).await.is_ok()
        && let Ok(MigrateFrame::Proof { cert, .. }) = next(stream, ACK_TIMEOUT).await
    {
        let _ = acknowledged(ledger, signer.auth, &cert);
    }
    Err(cause)
}

/// The target's half, once it holds a verified copy.
pub(crate) async fn take<A: ProofAuthority, C: Clock>(
    stream: &mut impl MigrationStream,
    arrival: &mut impl Arrival,
    ledger: &mut impl TargetLedger,
    signer: &Signer<'_, A, C>,
    expected: AttemptTuple,
) -> Result<(), String> {
    let ready = admit_attempt(stream, ledger, signer, expected).await?;
    let tuple = ready.tuple;
    let accepted = match arrival.prepare() {
        Ok(()) => await_activate(stream, ready, signer.clock).await,
        Err(cause) => Err(cause),
    };
    let id = tuple.migration_id;
    let (cert, note) = match accepted {
        Err(cause) => withdraw(ledger, arrival, signer.auth, &id, cause),
        Ok(cert) => match activate(ledger, arrival, signer.auth, signer.clock, &cert) {
            Ok(cert) if cert.kind == CertKind::Resumed => (Some(cert), String::new()),
            Ok(cert) => (
                Some(cert),
                "the target's Firecracker did not load the snapshot".into(),
            ),
            Err(CoreError::Uncertain) => (None, NoProof::Uncertain.to_string()),
            Err(error) => withdraw(ledger, arrival, signer.auth, &id, error.to_string()),
        },
    };
    let Some(cert) = cert else {
        let frame = MigrateFrame::NoProof {
            reason: NoProof::Uncertain,
        };
        let _ = send(stream, REPLY_TIMEOUT, frame).await;
        return Err(note);
    };
    let frame = MigrateFrame::Proof {
        cert,
        note: (!note.is_empty()).then(|| short(&note)),
    };
    // The outcome is durable. A lost reply is answered again on request.
    if send(stream, REPLY_TIMEOUT, frame).await.is_ok()
        && let Ok(MigrateFrame::Proof { cert, .. }) = next(stream, ACK_TIMEOUT).await
    {
        let _ = acknowledged(ledger, signer.auth, &cert);
    }
    if note.is_empty() { Ok(()) } else { Err(note) }
}

fn acknowledged(
    ledger: &mut impl TargetLedger,
    auth: &impl ProofAuthority,
    ack: &Certificate,
) -> Result<(), CoreError> {
    match ack.kind {
        CertKind::RetiredAck => handle_retired_ack(ledger, auth, ack),
        CertKind::RollbackAck => handle_rollback_ack(ledger, auth, ack),
        _ => Err(AuthError::WrongKind.into()),
    }
}

/// Answer a source that settles an attempt. `first` opened the stream.
pub async fn answer(
    stream: &mut impl MigrationStream,
    guest: &mut impl VmControl,
    ledger: &mut impl TargetLedger,
    auth: &impl ProofAuthority,
    first: &Certificate,
) -> Result<(), String> {
    if first.kind != CertKind::QueryOutcome {
        return acknowledged(ledger, auth, first).map_err(display);
    }
    let id = first.tuple.migration_id;
    // Only the authenticated query may lead to any work.
    first
        .verify(
            auth,
            &first.tuple.source_key,
            CertKind::QueryOutcome,
            &first.tuple,
        )
        .map_err(CoreError::from)
        .map_err(display)?;
    if matches!(
        ledger.get(&id),
        Ok(Some(LedgerEntry::Committed(tuple) | LedgerEntry::Uncertain(tuple)))
            if tuple == first.tuple
    ) {
        // The guest may have been seen running, or booted, since the attempt.
        let _ = recover_committed(ledger, guest, auth, &id);
    }
    let reply = handle_query_outcome(ledger, guest, auth, first).map_err(display)?;
    let frame = match reply {
        QueryReply::Resumed(cert) | QueryReply::Aborted(cert) => {
            MigrateFrame::Proof { cert, note: None }
        }
        QueryReply::Uncertain => MigrateFrame::NoProof {
            reason: NoProof::Uncertain,
        },
        QueryReply::Busy => MigrateFrame::NoProof {
            reason: NoProof::Busy,
        },
        QueryReply::Unknown => MigrateFrame::NoProof {
            reason: NoProof::Unknown,
        },
        QueryReply::Trying => MigrateFrame::NoProof {
            reason: NoProof::Trying,
        },
        QueryReply::Held => MigrateFrame::NoProof {
            reason: NoProof::Held,
        },
    };
    let decided = matches!(frame, MigrateFrame::Proof { .. });
    send(stream, REPLY_TIMEOUT, frame).await?;
    if decided && let Ok(MigrateFrame::Proof { cert, .. }) = next(stream, ACK_TIMEOUT).await {
        let _ = acknowledged(ledger, auth, &cert);
    }
    Ok(())
}

/// Tell the source why nothing was taken over. It resumes on its own.
pub async fn refuse(stream: &mut impl MigrationStream, message: &str) {
    let frame = MigrateFrame::Failed {
        message: short(message),
        target_stopped: true,
    };
    let _ = send(stream, ACK_TIMEOUT, frame).await;
}

pub(crate) fn short(message: &str) -> String {
    message.chars().take(512).collect()
}
