//! Short-lived admission backoff, independent of canaries and rental lifecycle.
use super::*;
use crate::config::Policy;
use chrono::TimeDelta;
use std::hash::{DefaultHasher, Hash, Hasher};

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
pub(crate) enum BackendId {
    Static(BackendTier),
    Registered(String),
}

#[derive(Default)]
pub(super) struct Breaker {
    consecutive_failures: u32,
    tripped_until: Option<Time>,
}

fn backoff(policy: &Policy, id: &BackendId, failures: u32, now: Time) -> u64 {
    let mut hash = DefaultHasher::new();
    (id, failures, now).hash(&mut hash);
    let base = policy.circuit_breaker_base_s;
    let max = policy.circuit_breaker_max_s;
    let ceiling = base.saturating_mul(1 << failures.min(63)).min(max);
    base + hash.finish() % (ceiling - base + 1)
}

impl State {
    fn breaker_now(&self) -> Time {
        self.started_utc + TimeDelta::from_std(self.started.elapsed()).expect("service uptime")
    }

    pub(super) fn tripped_until(&self, id: &BackendId) -> Option<Time> {
        self.breakers
            .get(id)?
            .tripped_until
            .filter(|until| *until > self.breaker_now())
    }
}

impl Lease {
    pub fn id(&self) -> BackendId {
        match &self.dynamic {
            Some(route) => route.id.clone(),
            None => BackendId::Static(self.burst.map_or(BackendTier::Tier0, burst_tier)),
        }
    }

    pub fn record_response(&self, retryable: bool) {
        let mut s = self.fabric.lock();
        if let Some(route) = &self.dynamic
            && !s.registry.current(route)
        {
            return;
        }
        let id = self.id();
        if !retryable {
            s.breakers.remove(&id);
            return;
        }
        let now = s.breaker_now();
        let breaker = s.breakers.entry(id.clone()).or_default();
        if breaker.tripped_until.is_some_and(|until| now >= until) {
            breaker.consecutive_failures = 0;
        }
        breaker.consecutive_failures = breaker.consecutive_failures.saturating_add(1);
        let delay = backoff(
            &self.fabric.cfg.policy,
            &id,
            breaker.consecutive_failures,
            now,
        );
        let until = TimeDelta::from_std(Duration::from_secs(delay))
            .ok()
            .and_then(|delta| now.checked_add_signed(delta))
            .unwrap_or(Time::MAX_UTC);
        breaker.tripped_until = Some(until);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jitter_is_bounded_and_repeatable() {
        let policy = Policy::default();
        let now = Time::UNIX_EPOCH;
        let mut delays = HashSet::new();
        for n in 1..100 {
            let id = BackendId::Registered(n.to_string());
            let delay = backoff(&policy, &id, n, now);
            assert_eq!(delay, backoff(&policy, &id, n, now));
            assert!((30..=90).contains(&delay));
            delays.insert(delay);
        }
        assert!(delays.len() > 1);
    }
}
