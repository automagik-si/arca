//! Inventory is additive. Even a complete snapshot cannot confer ownership.
use crate::{traits::ProviderV1, wire::*};
use std::collections::{BTreeMap, BTreeSet};

// At 128 resources per page, this covers the GCP provider's 32,768-node limit.
const MAX_REFRESH_PAGES: usize = 256;
const MAX_REFRESH_BYTES: usize = 16 << 20;

/// Grants remain in the broker. No credential material is returned.
pub trait GrantBroker: Send + Sync {
    fn permits(&self, context: &Context, method: Method, now_ms: u64) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Observed,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Inventory {
    Complete,
    Partial,
}
#[derive(Debug, PartialEq, Eq)]
pub enum Event {
    InventoryPartial,
    InventoryComplete,
}

#[derive(Debug)]
pub struct Record {
    pub observation: Observation,
    pub phase: Phase,
    pub methods: Capabilities,
    pub origin: Digest,
}

impl Observation {
    pub(crate) fn in_scope(&self, scope: &Scope) -> bool {
        self.key.scope == *scope && self.dependencies.iter().all(|key| key.scope == *scope)
    }
}

impl ServiceGraph {
    pub(crate) fn in_scope(&self, scope: &Scope) -> bool {
        self.root.scope == *scope && self.resources.iter().all(|o| o.in_scope(scope))
    }
}

#[derive(Default)]
pub struct Registry {
    records: BTreeMap<ResourceKey, Record>,
    inventory: BTreeMap<Scope, Inventory>,
}

impl Registry {
    pub fn get(&self, c: &Context, key: &ResourceKey) -> Result<Option<&Record>, Failure> {
        if key.scope != c.scope {
            return Err(Failure::PolicyDenied);
        }
        Ok(self.records.get(key).filter(|r| r.origin == c.policy_rev))
    }

    pub fn status(&self, scope: &Scope) -> Inventory {
        self.inventory
            .get(scope)
            .copied()
            .unwrap_or(Inventory::Partial)
    }

    /// A denied, repeated, inconsistent or over-budget page ends this scan.
    /// Mark partial before awaiting so cancellation cannot preserve a complete flag.
    pub async fn refresh(
        &mut self,
        provider: &impl ProviderV1,
        c: &Context,
    ) -> Result<Event, Failure> {
        self.inventory.insert(c.scope.clone(), Inventory::Partial);
        let mut query = PageQuery::default();
        let mut cursors = BTreeSet::new();
        let mut keys = BTreeSet::new();
        let mut remaining = MAX_REFRESH_BYTES;
        for _ in 0..MAX_REFRESH_PAGES {
            let page = match provider.discover(c, query.clone()).await {
                Ok(p) => p,
                Err(Failure::PolicyDenied) => return Err(Failure::PolicyDenied),
                Err(_) => return Ok(Event::InventoryPartial),
            };
            let size = serde_json::to_vec(&page)
                .map_err(|_| Failure::Incomplete)?
                .len();
            let Some(left) = remaining.checked_sub(size) else {
                return Ok(Event::InventoryPartial);
            };
            if query.snapshot.as_ref().is_some_and(|s| *s != page.snapshot) {
                return Ok(Event::InventoryPartial);
            }
            remaining = left;
            for o in &page.resources {
                if !o.in_scope(&c.scope) {
                    return Err(Failure::PolicyDenied);
                }
                if !keys.insert(o.key.clone())
                    || self.records.get(&o.key).is_some_and(|old| {
                        old.observation.observed_ms > o.observed_ms
                            || (old.observation.observed_ms == o.observed_ms
                                && old.observation.revision != o.revision)
                    })
                {
                    return Ok(Event::InventoryPartial);
                }
            }
            for observation in page.resources {
                self.records.insert(
                    observation.key.clone(),
                    Record {
                        observation,
                        phase: Phase::Observed,
                        methods: provider.capabilities(),
                        origin: c.policy_rev.clone(),
                    },
                );
            }
            if page.partial {
                return Ok(Event::InventoryPartial);
            }
            let Some(next) = page.next else {
                self.inventory.insert(c.scope.clone(), Inventory::Complete);
                return Ok(Event::InventoryComplete);
            };
            if !cursors.insert(next.clone()) {
                return Ok(Event::InventoryPartial);
            }
            query = PageQuery {
                snapshot: Some(page.snapshot),
                cursor: Some(next),
            };
        }
        Ok(Event::InventoryPartial)
    }
}
