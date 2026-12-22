//! Which size classes have jobs that wait for a runner, since when and for what. Arca's alerts read it on every tick
//! (rule `runner-queue`), so a full pool is seen, with the limit that holds it.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// How long a class's jobs wait before the alert.
pub const QUEUE_WAIT_MS: u64 = 5 * 60 * 1000;

/// A class whose jobs have waited longer than [`QUEUE_WAIT_MS`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QueueWait {
    pub pool: String,
    pub class: String,
    pub limit: String,
    pub since_ms: u64,
}

/// One class's wait, while it lasts.
#[derive(Debug)]
struct Wait {
    limit: String,
    since_ms: u64,
}

fn is_over(since_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(since_ms) > QUEUE_WAIT_MS
}

/// Which classes have jobs that wait, since when and for what. Clones share it.
#[derive(Debug, Clone, Default)]
pub struct QueueBoard(Arc<Mutex<BTreeMap<(String, String), Wait>>>);

impl QueueBoard {
    /// Jobs of the class wait since `since_ms` at the latest, held by `limit`.
    pub fn waiting(&self, pool: &str, class: &str, limit: &str, since_ms: u64, now_ms: u64) {
        if let Ok(mut board) = self.0.lock() {
            let wait = board
                .entry((pool.to_string(), class.to_string()))
                .or_insert_with(|| Wait {
                    limit: limit.to_string(),
                    since_ms,
                });
            // The limit is a label of the alert, and a new label set is a new alert whose timer starts again. So the
            // newest limit wins only until the wait is over, and then it stays.
            if !is_over(wait.since_ms, now_ms) {
                wait.limit = limit.to_string();
            }
            wait.since_ms = wait.since_ms.min(since_ms);
        }
    }

    /// No job of the class waits.
    pub fn clear(&self, pool: &str, class: &str) {
        if let Ok(mut board) = self.0.lock() {
            board.remove(&(pool.to_string(), class.to_string()));
        }
    }

    /// The classes past the wait at `now_ms`, by pool and class.
    pub fn over(&self, now_ms: u64) -> Vec<QueueWait> {
        let Ok(board) = self.0.lock() else {
            return Vec::new();
        };
        board
            .iter()
            .filter(|(_, wait)| is_over(wait.since_ms, now_ms))
            .map(|((pool, class), wait)| QueueWait {
                pool: pool.clone(),
                class: class.clone(),
                limit: wait.limit.clone(),
                since_ms: wait.since_ms,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_793_491_200_000;

    fn row(class: &str, limit: &str, since_ms: u64) -> QueueWait {
        QueueWait {
            pool: "acme".to_string(),
            class: class.to_string(),
            limit: limit.to_string(),
            since_ms,
        }
    }

    #[test]
    fn a_wait_is_over_only_past_five_minutes() {
        let board = QueueBoard::default();
        board.waiting("acme", "small", "class-max", T0, T0);
        assert!(board.over(T0).is_empty());
        assert!(board.over(T0 + QUEUE_WAIT_MS).is_empty());
        assert_eq!(
            board.over(T0 + QUEUE_WAIT_MS + 1),
            [row("small", "class-max", T0)]
        );
    }

    #[test]
    fn the_limit_is_the_newest_until_the_alert_and_then_stays() {
        let board = QueueBoard::default();
        board.waiting("acme", "small", "host-memory", T0, T0);
        board.waiting("acme", "small", "budget-cpu", T0, T0 + QUEUE_WAIT_MS);
        let past = T0 + QUEUE_WAIT_MS + 1;
        assert_eq!(board.over(past), [row("small", "budget-cpu", T0)]);
        board.waiting("acme", "small", "host-memory", T0, past);
        assert_eq!(board.over(past), [row("small", "budget-cpu", T0)]);
    }

    #[test]
    fn an_older_start_moves_the_wait_back_and_a_newer_one_does_not() {
        let board = QueueBoard::default();
        board.waiting("acme", "small", "backoff", T0, T0);
        board.waiting("acme", "small", "backoff", T0 - 60_000, T0 + 1_000);
        board.waiting("acme", "small", "backoff", T0 + 60_000, T0 + 61_000);
        assert_eq!(
            board.over(T0 + QUEUE_WAIT_MS),
            [row("small", "backoff", T0 - 60_000)]
        );
    }

    #[test]
    fn clearing_starts_a_new_wait() {
        let board = QueueBoard::default();
        let past = T0 + QUEUE_WAIT_MS + 1;
        board.waiting("acme", "small", "class-max", T0, T0);
        board.waiting("acme", "large", "budget-memory", T0, T0);
        board.clear("acme", "small");
        // The other class of the pool keeps its wait.
        assert_eq!(board.over(past), [row("large", "budget-memory", T0)]);
        // The cleared class starts over: a new start, and a limit that is free to change again.
        board.waiting("acme", "small", "budget-cpu", past, past);
        board.waiting("acme", "small", "host-disk", past, past + 1_000);
        assert_eq!(
            board.over(past + QUEUE_WAIT_MS + 1),
            [
                row("large", "budget-memory", T0),
                row("small", "host-disk", past)
            ]
        );
    }
}
