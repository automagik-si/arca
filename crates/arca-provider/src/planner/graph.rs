use super::{Decision, Hold, Role, Snapshot, Step};
use crate::{registry::Inventory, wire::Failure};
use std::collections::{BTreeMap, BTreeSet};

/// Resources and decisions are paired in immutable key order. Using their indices
/// for the ready set gives a stable tie break without recursive graph traversal.
pub(super) fn schedule(
    inventory: &Snapshot,
    decisions: &mut [Decision],
) -> Result<(Vec<Step>, Vec<Hold>), Failure> {
    let resources = &inventory.resources;
    let index: BTreeMap<_, _> = resources
        .iter()
        .enumerate()
        .map(|(i, r)| (&r.observation.key, i))
        .collect();
    if index.len() != resources.len() {
        return Err(Failure::Conflict);
    }
    let partial = inventory.status == Inventory::Partial;
    let mut holds = Vec::new();
    if partial {
        holds.push(Hold::PartialInventory);
    }
    let mut consumers = vec![Vec::new(); resources.len()];
    let mut remaining = Vec::new();
    let mut ready = BTreeSet::new();
    for (i, resource) in resources.iter().enumerate() {
        let deps = &resource.observation.dependencies;
        for key in deps {
            let Some(&provider) = index.get(key) else {
                holds.push(Hold::MissingDependency);
                return Ok((vec![], holds));
            };
            consumers[provider].push(i);
        }
        remaining.push(deps.len());
        if deps.is_empty() {
            ready.insert(i);
        }
    }
    let mut order = Vec::new();
    while let Some(i) = ready.pop_first() {
        order.push(i);
        for &c in &consumers[i] {
            remaining[c] -= 1;
            if remaining[c] == 0 {
                ready.insert(c);
            }
        }
    }
    if order.len() != resources.len() {
        holds.push(Hold::Cycle);
        return Ok((vec![], holds));
    }
    if decisions.iter().any(|d| d.selected_quote.is_none()) {
        holds.push(Hold::NoEligibleQuote);
        return Ok((vec![], holds));
    }

    let mut steps: Vec<_> = order
        .iter()
        .map(|&i| Step::Restore(decisions[i].key.clone()))
        .collect();
    for &i in &order {
        if resources[i].role == Role::Producer {
            steps.push(Step::Enable(decisions[i].key.clone()));
        }
    }
    if !partial {
        let mut retained = vec![false; resources.len()];
        for &i in order.iter().rev() {
            let d = &mut decisions[i];
            if consumers[i].iter().any(|&c| retained[c]) {
                d.hold_reasons.push(Hold::RetainedConsumer);
            }
            retained[i] = d.hold_reasons.iter().any(|h| {
                matches!(
                    h,
                    Hold::SharedAsset | Hold::OwnershipUnknown | Hold::RetainedConsumer
                )
            });
            if !retained[i] {
                steps.push(Step::Retire(d.key.clone()));
            }
        }
    }
    Ok((steps, holds))
}
