use std::collections::BTreeMap;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use arca_api::refusals::GROUP_NOT_FORMED;
use arca_kernel::identity::NodeId;
use serde_json::{Value, json};

use crate::config::LinkedHost;
use crate::linked::{self, RelayError};

use super::Member;

/// The linked-host label is local configuration. Only the node id the kernel reports identifies a member.
pub(super) struct Peers {
    hosts: Vec<LinkedHost>,
    resolved: Mutex<BTreeMap<NodeId, usize>>,
}

impl Peers {
    pub(super) fn new(hosts: Vec<LinkedHost>) -> Self {
        Self {
            hosts,
            resolved: Mutex::default(),
        }
    }

    pub(super) fn read(
        &self,
        members: &[&Member],
        verb: &str,
        args: impl Fn(&Member) -> Value + Sync,
    ) -> Vec<Result<Value, RelayError>> {
        let cached = self.resolved.lock().expect("linked group cache").clone();
        // Service status carries no node id of its own, so a passkey-gated create confirms where each link goes first.
        let fresh = verb == "service_status"
            || members
                .iter()
                .any(|member| !cached.contains_key(&member.node));
        let (resolved, token_failed) = if fresh {
            self.discover()
        } else {
            (cached, false)
        };
        let call = |member: &Member, hosts: &BTreeMap<NodeId, usize>| {
            let index = hosts.get(&member.node).ok_or(if token_failed {
                RelayError::Token
            } else {
                RelayError::Unreachable
            })?;
            let answer = linked::call_within(
                &self.hosts[*index],
                verb,
                args(member),
                Duration::from_secs(8),
            )?;
            if verb == "group_status" && answer["members"][0]["node"] != json!(member.node) {
                return Err(RelayError::Unreachable);
            }
            Ok(answer)
        };

        let mut answers = parallel(members, |member| call(member, &resolved));
        let retry: Vec<_> = answers.iter().enumerate().filter_map(|(i, answer)| {
            // A missing group is an answer from a reachable node. Rediscover after a failed call to a known link.
            let missing = matches!(answer, Err(RelayError::Refused { code, .. }) if code == GROUP_NOT_FORMED);
            (answer.is_err() && !missing && resolved.contains_key(&members[i].node)).then_some(i)
        }).collect();
        if !retry.is_empty() {
            let (refreshed, _) = self.discover();
            let retried = parallel(&retry, |&i| {
                if refreshed.contains_key(&members[i].node) {
                    call(members[i], &refreshed)
                } else {
                    answers[i].clone()
                }
            });
            for (i, answer) in retry.into_iter().zip(retried) {
                answers[i] = answer;
            }
        }
        answers
    }

    fn discover(&self) -> (BTreeMap<NodeId, usize>, bool) {
        let answers = parallel(&self.hosts, |host| {
            linked::call(host, "arca_status", json!({}))
        });
        let mut resolved = BTreeMap::new();
        let mut token_failed = false;
        for (index, answer) in answers.into_iter().enumerate() {
            match answer {
                Ok(value) => {
                    if let Ok(node) = serde_json::from_value::<NodeId>(value["node"].clone()) {
                        resolved.entry(node).or_insert(index);
                    }
                }
                Err(RelayError::Token) => token_failed = true,
                Err(_) => {}
            }
        }
        *self.resolved.lock().expect("linked group cache") = resolved.clone();
        (resolved, token_failed)
    }
}

// One unresponsive socket should cost one deadline, even when several members or links are down.
fn parallel<T: Sync, U: Send>(
    inputs: &[T],
    read: impl Fn(&T) -> Result<U, RelayError> + Sync,
) -> Vec<Result<U, RelayError>> {
    thread::scope(|scope| {
        let read = &read;
        inputs
            .iter()
            .map(|input| thread::Builder::new().spawn_scoped(scope, move || read(input)))
            .collect::<Vec<_>>()
            .into_iter()
            .map(|worker| {
                worker
                    .map_err(|_| RelayError::Unreachable)?
                    .join()
                    .map_err(|_| RelayError::Unreachable)?
            })
            .collect()
    })
}
