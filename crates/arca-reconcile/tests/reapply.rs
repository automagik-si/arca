//! An entry that is removed and then put back, and an apply that failed, are both applied again. Runs on the fake Incus through the
//! real provider.

mod common;

use arca_kernel::desired::EntryId;
use arca_providers::incus::RetainedSet;
use arca_reconcile::Outcome;
use common::*;
use serde_json::json;

const ENTRY: &str = "toy-scratch";

#[test]
fn a_removed_entry_that_comes_back_has_its_acl_applied_again_and_its_pending_plan_withdrawn() {
    let scratch = Scratch::new("readd");
    let fake = start_fake(&scratch);
    let key = node_key();
    let retained = RetainedSet::empty();
    let mut r = reconciler(&scratch, &fake, &key, &retained);
    let first = signed(&key, 1, None, vec![toy_entry("t1")]);
    assert_eq!(
        r.reconcile(&first, NOW),
        vec![Outcome::Applied {
            entry: EntryId(ENTRY.to_string())
        }]
    );
    let second = signed(&key, 2, Some(first.document.digest()), vec![]);
    r.reconcile(&second, NOW);
    assert_eq!(
        r.pending_plans().len(),
        1,
        "the instance waits for approval"
    );
    assert!(
        get(&fake, &acl_path("toy-acl-t1")).is_none(),
        "the ACL was reverted"
    );

    // The owner puts the same entry back before approving the plan.
    let third = signed(
        &key,
        3,
        Some(second.document.digest()),
        vec![toy_entry("t1")],
    );
    let outcomes = r.reconcile(&third, NOW);

    assert!(
        get(&fake, &acl_path("toy-acl-t1")).is_some(),
        "the ACL is applied again: {outcomes:?}"
    );
    assert!(
        r.pending_plans().is_empty(),
        "the entry is wanted again, so its pending plan is withdrawn"
    );
    assert!(
        get(&fake, &instance_path("toy-box-t1")).is_some(),
        "a re-add deletes nothing"
    );
    assert_eq!(
        deletes_for(&fake, "toy-box-t1"),
        0,
        "no delete was sent for the instance"
    );
    // The instance still exists under its name, so the create that follows it is refused and the entry fails closed.
    assert!(
        matches!(outcomes.as_slice(), [Outcome::Failed { entry, .. }] if entry == &EntryId(ENTRY.to_string())),
        "the re-add fails closed on the instance it cannot create again: {outcomes:?}"
    );
    assert!(
        r.journal().unresolved().is_empty(),
        "no intent is left open"
    );
}

#[test]
fn a_failed_apply_is_applied_again_on_the_next_reconcile_with_the_same_config() {
    let scratch = Scratch::new("retry");
    let fake = start_fake(&scratch);
    let key = node_key();
    let retained = RetainedSet::empty();
    let mut r = reconciler(&scratch, &fake, &key, &retained);
    // A name the kernel does not own is taken, so the first apply's ACL create is refused before anything is written.
    let (status, _) = raw(
        &fake,
        "POST",
        "/1.0/network-acls?project=default",
        Some(&json!({ "name": "toy-acl-t1", "config": {} })),
    );
    assert_eq!(status, 201, "the foreign ACL is in place");

    let first = signed(&key, 1, None, vec![toy_entry("t1")]);
    let failed = r.reconcile(&first, NOW);
    assert!(
        matches!(failed.as_slice(), [Outcome::Failed { .. }]),
        "the first apply fails: {failed:?}"
    );

    // The foreign ACL goes, and the same config arrives again.
    let (status, _) = raw(&fake, "DELETE", &acl_path("toy-acl-t1"), None);
    assert_eq!(status, 200, "the foreign ACL is removed");
    let second = signed(
        &key,
        2,
        Some(first.document.digest()),
        vec![toy_entry("t1")],
    );
    assert_eq!(
        r.reconcile(&second, NOW),
        vec![Outcome::Applied {
            entry: EntryId(ENTRY.to_string())
        }],
        "a failed apply is not remembered as applied, so it runs again"
    );
    assert!(get(&fake, &acl_path("toy-acl-t1")).is_some());
    assert!(get(&fake, &instance_path("toy-box-t1")).is_some());
}

/// Round 13 (Astra HIGH #1): an entry the caller asks to leave as it is (a write of it may still land, and its record
/// could not be kept) gets no provider write, no journal effect and no convergence, and fails closed, while the other
/// entry of the same document applies and converges. The next pass that does not skip it applies it as usual.
#[test]
fn a_skipped_entry_is_neither_written_nor_converged_while_another_entry_applies() {
    use std::collections::BTreeSet;
    let scratch = Scratch::new("skip");
    let fake = start_fake(&scratch);
    let key = node_key();
    let retained = RetainedSet::empty();
    let mut r = reconciler(&scratch, &fake, &key, &retained);
    let a = entry("toy-a", "toy.scratch", json!({ "tag": "a" }));
    let b = entry("toy-b", "toy.scratch", json!({ "tag": "b" }));
    let first = signed(&key, 1, None, vec![a.clone(), b.clone()]);
    let outcomes = r.reconcile_skipping(&first, NOW, &BTreeSet::from([a.id.clone()]));
    assert_eq!(
        outcomes,
        vec![
            Outcome::Failed {
                entry: a.id.clone(),
                why: arca_reconcile::SKIPPED_WHY.to_string(),
            },
            Outcome::Applied {
                entry: b.id.clone()
            },
        ]
    );
    assert!(get(&fake, &acl_path("toy-acl-a")).is_none(), "nothing of a");
    assert!(get(&fake, &instance_path("toy-box-a")).is_none());
    assert!(r.journal().live(&a.id).is_empty(), "no effect of a");
    assert!(!r.converged().contains(&a));
    assert!(r.converged().contains(&b));
    assert!(get(&fake, &acl_path("toy-acl-b")).is_some());

    let second = signed(
        &key,
        2,
        Some(first.document.digest()),
        vec![a.clone(), b.clone()],
    );
    let outcomes = r.reconcile(&second, NOW);
    assert!(
        outcomes.contains(&Outcome::Applied {
            entry: a.id.clone()
        }),
        "{outcomes:?}"
    );
    assert!(r.converged().contains(&a));
    assert!(get(&fake, &acl_path("toy-acl-a")).is_some());

    // Round 15 (Astra HIGH #3): a document that omits a skipped entry does not remove it either: no inverse is sent and
    // no removal is planned. The next pass that does not skip it removes it as usual.
    let third = signed(&key, 3, Some(second.document.digest()), vec![b.clone()]);
    let outcomes = r.reconcile_skipping(&third, NOW, &BTreeSet::from([a.id.clone()]));
    assert!(
        outcomes.contains(&Outcome::Failed {
            entry: a.id.clone(),
            why: arca_reconcile::SKIPPED_WHY.to_string(),
        }),
        "{outcomes:?}"
    );
    assert!(
        get(&fake, &acl_path("toy-acl-a")).is_some(),
        "a's ACL is kept"
    );
    assert!(r.pending_plans().is_empty(), "no removal planned");
    let fourth = signed(&key, 4, Some(third.document.digest()), vec![b.clone()]);
    r.reconcile(&fourth, NOW);
    assert!(
        get(&fake, &acl_path("toy-acl-a")).is_none(),
        "removed once not skipped"
    );
}
