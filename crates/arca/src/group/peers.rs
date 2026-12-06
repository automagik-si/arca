use std::collections::{BTreeMap, BTreeSet};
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
    links: Mutex<Links>,
}

#[derive(Clone, Default)]
struct Links {
    // These indices refer to the fixed linked-host list for this kernel process.
    by_node: BTreeMap<NodeId, usize>,
    last_host: BTreeMap<NodeId, usize>,
    token_failed_hosts: BTreeSet<usize>,
    scope_refused_hosts: BTreeSet<usize>,
    any_unreachable: bool,
}

impl Links {
    fn unresolved(&self, node: NodeId) -> RelayError {
        if self
            .last_host
            .get(&node)
            .is_some_and(|index| self.scope_refused_hosts.contains(index))
        {
            return RelayError::Scope;
        }
        let token_failed = self.last_host.get(&node).map_or_else(
            || !self.token_failed_hosts.is_empty() && !self.any_unreachable,
            |index| self.token_failed_hosts.contains(index),
        );
        if token_failed {
            RelayError::Token
        } else {
            RelayError::Unreachable
        }
    }

    fn remember(&mut self, old: &Self, identified: &BTreeMap<usize, NodeId>) {
        self.last_host.clone_from(&old.last_host);
        self.last_host
            .retain(|node, index| identified.get(index).is_none_or(|owner| node == owner));
        self.last_host
            .extend(self.by_node.iter().map(|(&node, &index)| (node, index)));
    }
}

impl Peers {
    pub(super) fn new(hosts: Vec<LinkedHost>) -> Self {
        Self {
            hosts,
            links: Mutex::default(),
        }
    }

    pub(super) fn read(
        &self,
        members: &[&Member],
        verb: &str,
        args: impl Fn(&Member) -> Value + Sync,
    ) -> Vec<Result<Value, RelayError>> {
        let cached = self.links.lock().expect("linked group cache").clone();
        // Service status carries no node id of its own, so a passkey-gated create confirms where each link goes first.
        let fresh = verb == "service_status"
            || members
                .iter()
                .any(|member| !cached.by_node.contains_key(&member.node));
        let links = if fresh { self.discover() } else { cached };
        let call = |member: &Member, links: &Links| {
            let index = links
                .by_node
                .get(&member.node)
                .ok_or_else(|| links.unresolved(member.node))?;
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

        let mut answers = parallel(members, |member| call(member, &links));
        let retry: Vec<_> = answers.iter().enumerate().filter_map(|(i, answer)| {
            // A missing group is an answer from a reachable node. Rediscover after a failed call to a known link.
            let missing = matches!(answer, Err(RelayError::Refused { code, .. }) if code == GROUP_NOT_FORMED);
            (answer.is_err() && !missing && links.by_node.contains_key(&members[i].node)).then_some(i)
        }).collect();
        if !retry.is_empty() {
            let refreshed = self.discover();
            let retried = parallel(&retry, |&i| call(members[i], &refreshed));
            for (i, answer) in retry.into_iter().zip(retried) {
                answers[i] = answer;
            }
        }
        answers
    }

    fn discover(&self) -> Links {
        let answers = parallel(&self.hosts, |host| {
            linked::call(host, "arca_status", json!({}))
        });
        let mut links = Links::default();
        let mut identified = BTreeMap::new();
        for (index, answer) in answers.into_iter().enumerate() {
            let node = answer.and_then(|value| {
                serde_json::from_value::<NodeId>(value["node"].clone())
                    .map_err(|_| RelayError::Unreachable)
            });
            match node {
                Ok(node) => {
                    identified.insert(index, node);
                    links.by_node.entry(node).or_insert(index);
                }
                Err(RelayError::Token) => {
                    links.token_failed_hosts.insert(index);
                }
                Err(RelayError::Scope) => {
                    links.scope_refused_hosts.insert(index);
                }
                Err(error) if error.token_refused() => {
                    links.scope_refused_hosts.insert(index);
                }
                Err(_) => links.any_unreachable = true,
            }
        }
        let mut cached = self.links.lock().expect("linked group cache");
        links.remember(&cached, &identified);
        *cached = links.clone();
        links
    }

    /// Freeze the link used for the read immediately before a write. Never rediscover and retry a write.
    pub(super) fn host(&self, node: NodeId) -> Option<&LinkedHost> {
        let links = self.links.lock().expect("linked group cache");
        links.by_node.get(&node).map(|&index| &self.hosts[index])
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rediscovery_forgets_a_prior_node_when_its_slot_answers_as_another() {
        let stale = NodeId([1; 32]);
        let current = NodeId([2; 32]);
        let old = Links {
            last_host: BTreeMap::from([(stale, 1)]),
            ..Links::default()
        };
        let mut discovered = Links {
            by_node: BTreeMap::from([(current, 0)]),
            ..Links::default()
        };
        // Both slots now go to the same node. Even the duplicate, unused slot cannot belong to the old node.
        discovered.remember(&old, &BTreeMap::from([(0, current), (1, current)]));
        assert_eq!(discovered.last_host, BTreeMap::from([(current, 0)]));
        let mut later = Links {
            token_failed_hosts: BTreeSet::from([1]),
            any_unreachable: true,
            ..Links::default()
        };
        later.remember(&discovered, &BTreeMap::new());
        assert_eq!(later.unresolved(stale), RelayError::Unreachable);
    }
}
