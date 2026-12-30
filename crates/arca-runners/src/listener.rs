//! The listener of one size class: the port of `actions/scaleset`'s `listener.Run`.
//!
//! It finds or makes the class's scale set, opens a message session, hands the session's statistics to the pool, then
//! polls the queue: each message's offered jobs are acquired first (so GitHub assigns them as early as possible), the
//! message is handed to the pool, the jobs it says started are put on their machines' records, and only then is it
//! acknowledged. An expired queue token refreshes the session. Any other
//! failure closes the session and starts over after a pause that grows with each failure; a credential failure is put on
//! the sign-in board, which Arca's alerts read.
//!
//! GitHub lets a scale set have one session at a time, so one left open keeps the class from listening. Every way out of
//! an open session closes it, and its id is on disk while it is open: a session a crash left, or whose close failed, is
//! closed by its id before the next one is opened.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::watch;

use crate::access::Access;
use crate::launcher::Launcher;
use crate::pool::{BACKOFF_MAX, Pool};
use crate::record::SavedSession;
use crate::scaleset::{ApiError, Session};

/// How long a stop waits for the call under way, so a session GitHub is just opening is known and closed.
const STOP_GRACE: Duration = Duration::from_secs(4);

/// What went wrong in a row, since the last session that opened.
#[derive(Default)]
struct Tries {
    failures: u32,
    /// Sessions refused with 409.
    conflicts: usize,
}

/// Listens for one class until `stop` turns true.
pub async fn listen<A: Access, L: Launcher>(
    pool: Arc<Pool<A, L>>,
    class: usize,
    mut stop: watch::Receiver<bool>,
) {
    let mut tries = Tries::default();
    loop {
        if *stop.borrow() {
            return;
        }
        let pause = match session(&pool, class, &mut stop, &mut tries).await {
            Ok(()) => return,
            Err(error) => {
                let name = pool.config().classes[class].scale_set_name().to_string();
                if let Some(reason) = error.signin() {
                    pool.signin().failing(&pool.config().name, reason);
                }
                let pause = if matches!(error, ApiError::Status { status: 409, .. }) {
                    tries.conflicts = tries.conflicts.saturating_add(1);
                    pool.timing().conflict_pause(tries.conflicts)
                } else {
                    tries.failures = tries.failures.saturating_add(1);
                    BACKOFF_MAX.min(Duration::from_secs(
                        2u64.saturating_mul(1 << tries.failures.min(8)),
                    ))
                };
                pool.say(&format!(
                    "scale set {name}: {error}; trying again in {}s",
                    pause.as_secs()
                ));
                pause
            }
        };
        tokio::select! {
            () = stopped(&mut stop) => return,
            () = tokio::time::sleep(pause) => {}
        }
    }
}

/// Resolves once `stop` turns true (or its sender is gone). The borrow of the value ends inside, so the future
/// stays `Send` across the `select!` it sits in.
pub(crate) async fn stopped(stop: &mut watch::Receiver<bool>) {
    let _ = stop.wait_for(|stopped| *stopped).await;
}

/// The answer of `call`, or `None` when `stop` turned true and `grace` passed without one. With no grace, a call is
/// never begun once `stop` is true.
async fn unless_stopped<T>(
    stop: &mut watch::Receiver<bool>,
    grace: Duration,
    call: impl Future<Output = T>,
) -> Option<T> {
    if *stop.borrow() && grace.is_zero() {
        return None;
    }
    tokio::select! {
        biased;
        () = async {
            stopped(stop).await;
            if !grace.is_zero() {
                tokio::time::sleep(grace).await;
            }
        } => None,
        answer = call => Some(answer),
    }
}

/// One session, from its open to its close. `Ok` only when `stop` ended it.
async fn session<A: Access, L: Launcher>(
    pool: &Arc<Pool<A, L>>,
    class: usize,
    stop: &mut watch::Receiver<bool>,
    tries: &mut Tries,
) -> Result<(), ApiError> {
    let Some(scale_set) = unless_stopped(stop, Duration::ZERO, pool.scale_set(class)).await else {
        return Ok(());
    };
    let scale_set = scale_set?;
    close_left(pool, scale_set).await;
    if *stop.borrow() {
        return Ok(());
    }
    let opening = pool.client().create_session(scale_set, pool.owner());
    let Some(opened) = unless_stopped(stop, STOP_GRACE, opening).await else {
        return Ok(());
    };
    let mut session = opened?;
    save(pool, scale_set, &session).await;
    *tries = Tries::default();
    // Every way out of the poll comes back here, so the session is closed whatever ended it. One that opened during a
    // stop is closed at once: a poll would make machines for it first.
    let ended = if *stop.borrow() {
        Ok(())
    } else {
        poll(pool, class, scale_set, &mut session, stop).await
    };
    if let Err(error) = close(pool, scale_set, &session.session_id).await {
        pool.say(&format!(
            "scale set {scale_set}: its session could not be closed, the next one closes it first: {error}"
        ));
    }
    ended
}

/// Polls the open session's queue until `stop` turns true (`Ok`) or a call fails. The caller closes the session.
async fn poll<A: Access, L: Launcher>(
    pool: &Arc<Pool<A, L>>,
    class: usize,
    scale_set: u64,
    session: &mut Session,
    stop: &mut watch::Receiver<bool>,
) -> Result<(), ApiError> {
    pool.signin().ok(&pool.config().name);
    pool.statistics(class, session.statistics);
    pool.reconcile(class);
    let client = pool.client();
    let mut last: i64 = 0;
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        let capacity = pool.capacity(class);
        let polling = client.get_message(session, last, capacity);
        let Some(polled) = unless_stopped(stop, Duration::ZERO, polling).await else {
            return Ok(());
        };
        match polled {
            Ok(None) => {
                pool.signin().ok(&pool.config().name);
                pool.reconcile(class);
            }
            Ok(Some(message)) => {
                let handling = async {
                    if !message.available.is_empty() {
                        let ids: Vec<i64> = message
                            .available
                            .iter()
                            .map(|job| job.runner_request_id)
                            .collect();
                        match client.acquire_jobs(scale_set, session, &ids).await {
                            Err(ApiError::QueueTokenExpired) => {
                                refresh(pool, scale_set, session).await?;
                                client.acquire_jobs(scale_set, session, &ids).await?;
                            }
                            acquired => {
                                acquired?;
                            }
                        }
                    }
                    pool.message(class, &message);
                    // On disk before GitHub is told the message was taken: it is not sent again.
                    pool.keep_jobs(&message).await;
                    match client.delete_message(session, message.message_id).await {
                        Err(ApiError::QueueTokenExpired) => {
                            refresh(pool, scale_set, session).await?;
                            client.delete_message(session, message.message_id).await
                        }
                        deleted => deleted,
                    }
                };
                let Some(handled) = unless_stopped(stop, STOP_GRACE, handling).await else {
                    return Ok(());
                };
                handled?;
                last = message.message_id;
                pool.signin().ok(&pool.config().name);
            }
            Err(ApiError::QueueTokenExpired) => {
                let refreshing = refresh(pool, scale_set, session);
                let Some(refreshed) = unless_stopped(stop, STOP_GRACE, refreshing).await else {
                    return Ok(());
                };
                refreshed?;
            }
            Err(error) => return Err(error),
        }
    }
}

/// Gives the session a new queue token.
async fn refresh<A: Access, L: Launcher>(
    pool: &Arc<Pool<A, L>>,
    scale_set: u64,
    session: &mut Session,
) -> Result<(), ApiError> {
    let fresh = pool.client().refresh_session(scale_set, session).await?;
    let renamed = fresh.session_id != session.session_id;
    *session = fresh;
    if renamed {
        save(pool, scale_set, session).await;
    }
    Ok(())
}

/// Keeps the open session's id on disk. A failure is said and the session goes on: only a crash would need the file.
async fn save<A: Access, L: Launcher>(pool: &Arc<Pool<A, L>>, scale_set: u64, session: &Session) {
    let saved = SavedSession {
        scale_set_id: scale_set,
        session_id: session.session_id.clone(),
    };
    if let Err(error) = pool
        .record(move |recorder| recorder.save_session(&saved))
        .await
    {
        pool.say(&format!(
            "scale set {scale_set}: its session could not be recorded: {error}"
        ));
    }
}

/// Closes the session an earlier run, or an earlier try of this one, left open on the scale set. One that cannot be
/// closed stays on record: GitHub then answers 409 to the next session, and the try after that closes it first again.
async fn close_left<A: Access, L: Launcher>(pool: &Arc<Pool<A, L>>, scale_set: u64) {
    let Ok(Some(left)) = pool
        .record(move |recorder| Ok(recorder.saved_session(scale_set)))
        .await
    else {
        return;
    };
    match close(pool, scale_set, &left.session_id).await {
        Ok(()) => pool.say(&format!(
            "scale set {scale_set}: closed the session left open before"
        )),
        Err(error) => pool.say(&format!(
            "scale set {scale_set}: the session left open before could not be closed: {error}"
        )),
    }
}

/// Closes a session within the pool's close time, and forgets it once GitHub says it is gone.
async fn close<A: Access, L: Launcher>(
    pool: &Arc<Pool<A, L>>,
    scale_set: u64,
    session_id: &str,
) -> Result<(), ApiError> {
    let wait = pool.timing().close;
    tokio::time::timeout(wait, pool.client().delete_session(scale_set, session_id))
        .await
        .unwrap_or_else(|_| {
            Err(ApiError::Network(format!(
                "no answer in {} s",
                wait.as_secs_f64()
            )))
        })?;
    if let Err(error) = pool
        .record(move |recorder| recorder.forget_session(scale_set))
        .await
    {
        pool.say(&format!(
            "scale set {scale_set}: its closed session is still on record: {error}"
        ));
    }
    Ok(())
}
