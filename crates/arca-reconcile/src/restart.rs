//! Settling the journal after an uncertain write or a restart. Both can leave intents with no outcome. Before any effect runs,
//! each one is read back with a GET and settled from what the host shows, so the journal is a legal history again and the removal
//! that follows sees what landed.
//!
//! The restart rules, by the kind of intent (runtime differences follow below):
//!
//! - A create. An object the entry owns at the intent's place is adopted, with the delete that undoes it. Nothing there means the
//!   create never landed, and the intent is reverted. Any other object is not the entry's, so the intent is failed and reported.
//! - A patch. Its entry is held, so nothing is written for it until a document is accepted again. An object that shows the pre-image
//!   did not change, and the intent is failed. Any other value means the patch may have landed, so the intent is settled with the
//!   pre-image as its inverse, which is what a later removal restores.
//! - A delete (an intent marked [`IntentKind::Delete`]). An object still there is kept, and the intent is failed, so the next removal
//!   retries it. An absent object means the delete landed, so the intent and the create it undid are reverted.
//!
//! Nothing here sends a provider write. A read that cannot be answered leaves its intent open: opening the reconciler or
//! the next write call then refuses. Runtime recovery never waits on operations and shares a 5 s Incus I/O budget for all intents.
//! At runtime, an absent synchronous create stays open, and a patch showing its pre-image is recorded as may-have-landed
//! with its original inverse, marked uncertain, so the kernel still carries its target once it has an outcome. The restart
//! path keeps its existing absence and pre-image rules. An intent of an entry the caller skips is left as it is.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use arca_kernel::KernelError;
use arca_kernel::desired::EntryId;
use arca_kernel::journal::{EffectRecord, IntentKind, Inverse, JournalSink, JournalStore};
use arca_kernel::ownership::ObjectRef;
use arca_kernel::plugin::ReadBack;

use crate::Reconciler;

/// Reads on a loaded daemon can exceed a fraction of a second. Share five seconds across the whole pass, rather
/// than restarting a long wait for each intent. Running operations are only polled, never waited on.
const RUNTIME_RESOLUTION_BUDGET: Duration = Duration::from_secs(5);

/// Why a create's intent is failed when the name holds an object the entry does not own.
const NAME_HELD: &str = "the name holds an object the entry does not own; the create did not land";
/// Why a delete or a patch is failed when its object is not the one the entry owns.
const NOT_THE_ENTRYS: &str =
    "the object at the intent's place is not the one the entry owns; nothing is sent";
/// Why a delete is failed when its object is still there.
const KEPT: &str = "the object is still there after a restart; its delete did not land";
/// Why a patch is failed when its object is gone.
const GONE: &str = "the object the patch names is gone";
/// Why a patch is failed when the object shows its pre-image.
const NOT_LANDED: &str = "the object shows its pre-image; the patch did not land";

/// What one resolution settled. Every list is in the order the intents were settled, which is the order they were journalled.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolution {
    /// Creates found by their mark, now recorded as applied, with the delete that undoes each.
    pub adopted: Vec<ObjectRef>,
    /// The ids of intents settled as reverted: nothing of theirs was left.
    pub reverted: Vec<u64>,
    /// The entries whose patches were unresolved. Nothing is written for them until a document is accepted again.
    pub held: Vec<EntryId>,
    /// The objects whose live state differs from what their intent left, so a person can see it.
    pub drift: Vec<ObjectRef>,
    /// The clock the resolution ran at, in milliseconds.
    pub at_ms: u64,
}

/// Whether an intent was settled, or must stay open.
enum Step {
    Settled,
    Open,
}

impl<S: JournalStore> Reconciler<S> {
    /// Settles every intent left open when the reconciler starts. Each one is
    /// read back and settled by the rules in the module's documentation. The resolution is kept for [`Reconciler::resolution`].
    ///
    /// Returns [`KernelError::Unresolved`] with the ids of the intents it could not settle, because a read could not be answered.
    /// Those intents stay open and keep writes blocked. Calling it again settles nothing that is already settled.
    pub fn resolve(&mut self, now_ms: u64) -> Result<Resolution, KernelError> {
        self.resolve_with(now_ms, None, &BTreeSet::new())
    }

    /// Polls open intents without waiting on operations. One daemon I/O budget covers the whole batch, not each object.
    pub(crate) fn resolve_runtime(
        &mut self,
        now_ms: u64,
        skip: &BTreeSet<EntryId>,
    ) -> Result<Resolution, KernelError> {
        self.resolve_with(
            now_ms,
            Some(Instant::now() + RUNTIME_RESOLUTION_BUDGET),
            skip,
        )
    }

    /// Settles every open intent but those of an entry in `skip`, which stay open and untouched: the caller could not keep a
    /// record of their writes elsewhere, so the intent is their only trace.
    pub(crate) fn resolve_with(
        &mut self,
        now_ms: u64,
        until: Option<Instant>,
        skip: &BTreeSet<EntryId>,
    ) -> Result<Resolution, KernelError> {
        let mut resolution = Resolution {
            at_ms: now_ms,
            ..Resolution::default()
        };
        let mut open = Vec::new();
        for record in self.journal.unresolved() {
            if skip.contains(&record.entry) {
                continue;
            }
            if let Step::Open = self.settle(&record, &mut resolution, until)? {
                open.push(record.id);
            }
        }
        self.check_journal()?;
        if !open.is_empty() {
            return Err(KernelError::Unresolved { ids: open });
        }
        resolution.held.sort();
        resolution.held.dedup();
        for entry in &resolution.held {
            // A held entry has not converged, so the next accepted document applies it again.
            self.converged.remove(entry);
        }
        self.resolution = resolution.clone();
        Ok(resolution)
    }

    /// Rebuilds which plugin each entry belongs to, from the plugin each live effect was journalled with. It runs once, when the
    /// reconciler opens, before any removal can need a plugin.
    pub(crate) fn rebuild_applied_by(&mut self) {
        for entry in self.journal.live_entries() {
            let plugin = self
                .journal
                .live(&entry)
                .into_iter()
                .rev()
                .find_map(|record| record.plugin);
            if let Some(plugin) = plugin {
                self.applied_by.insert(entry, plugin);
            }
        }
    }

    /// Settles one unresolved intent.
    fn settle(
        &mut self,
        record: &EffectRecord,
        out: &mut Resolution,
        until: Option<Instant>,
    ) -> Result<Step, KernelError> {
        if record.intent == Some(IntentKind::Delete) {
            return self.settle_delete(record, out, until);
        }
        if let Some(patch) = &record.acl_patch {
            return self.settle_acl_patch(record, patch, out, until);
        }
        match record.pre_image.clone() {
            Some(pre_image) => self.settle_patch(record, &pre_image, out, until),
            None => self.settle_create(record, out, until),
        }
    }

    /// The object an intent names, read back. `None` when the read cannot be answered, so the intent stays open.
    fn read(
        &self,
        record: &EffectRecord,
        pre_image: Option<&BTreeMap<String, Option<String>>>,
        until: Option<Instant>,
    ) -> Option<ReadBack> {
        match until {
            None => self
                .provider
                .read_back(&record.entry, &record.target, pre_image)
                .ok(),
            Some(until) => self
                .provider
                .read_back_now(
                    &record.entry,
                    &record.target,
                    pre_image,
                    until.saturating_duration_since(Instant::now()),
                )
                .ok(),
        }
    }

    fn settle_create(
        &mut self,
        record: &EffectRecord,
        out: &mut Resolution,
        until: Option<Instant>,
    ) -> Result<Step, KernelError> {
        let Some(back) = self.read(record, None, until) else {
            return Ok(Step::Open);
        };
        match back {
            ReadBack::Absent
                if until.is_some()
                    && record.target.kind != arca_kernel::ownership::IncusKind::Instance =>
            {
                // A synchronous create can still land after this read. Only restart recovery treats absence as final.
                return Ok(Step::Open);
            }
            ReadBack::Absent => {
                self.journal.reverted(record.id);
                out.reverted.push(record.id);
            }
            ReadBack::Present {
                object,
                owned: true,
                ..
            } if object.kind.has_uuid() == object.uuid.is_some() => {
                let inverse = Inverse::IncusDelete {
                    object: object.clone(),
                };
                self.journal.applied(record.id, object.clone(), inverse)?;
                out.adopted.push(object);
            }
            // Owned, but the uuid does not fit the kind, so no delete could name it. Only a person can settle that.
            ReadBack::Present { owned: true, .. } => return Ok(Step::Open),
            ReadBack::Present { object, .. } => {
                self.journal.failed(record.id, NAME_HELD)?;
                out.drift.push(object);
            }
        }
        self.check_journal()?;
        Ok(Step::Settled)
    }

    fn settle_patch(
        &mut self,
        record: &EffectRecord,
        pre_image: &BTreeMap<String, Option<String>>,
        out: &mut Resolution,
        until: Option<Instant>,
    ) -> Result<Step, KernelError> {
        let Some(back) = self.read(record, Some(pre_image), until) else {
            return Ok(Step::Open);
        };
        out.held.push(record.entry.clone());
        match back {
            ReadBack::Absent => {
                self.journal.failed(record.id, GONE)?;
                out.drift.push(record.target.clone());
            }
            ReadBack::Present {
                object,
                owned,
                holds_pre_image,
            } => {
                let same = record.target.uuid.is_none() || record.target.uuid == object.uuid;
                if !owned || !same {
                    self.journal.failed(record.id, NOT_THE_ENTRYS)?;
                    out.drift.push(object);
                } else if holds_pre_image && until.is_none() {
                    self.journal.failed(record.id, NOT_LANDED)?;
                } else {
                    // The patch may have landed. Its inverse is the pre-image, the values it replaced, so the removal restores them.
                    // One still showing its pre-image (at runtime only) may land after this read: it stays marked uncertain.
                    let inverse = Inverse::IncusRestoreConfig {
                        object: object.clone(),
                        config: pre_image.clone(),
                    };
                    if holds_pre_image {
                        self.journal
                            .applied_uncertain(record.id, object.clone(), inverse)?;
                    } else {
                        self.journal.applied(record.id, object.clone(), inverse)?;
                    }
                    out.drift.push(object);
                }
            }
        }
        self.check_journal()?;
        Ok(Step::Settled)
    }

    fn settle_acl_patch(
        &mut self,
        record: &EffectRecord,
        patch: &arca_kernel::journal::AclPatch,
        out: &mut Resolution,
        until: Option<Instant>,
    ) -> Result<Step, KernelError> {
        let back = match until {
            None => self
                .provider
                .read_back_acl(&record.entry, &record.target, patch),
            Some(until) => self.provider.read_back_acl_now(
                &record.entry,
                &record.target,
                patch,
                until.saturating_duration_since(Instant::now()),
            ),
        };
        let Ok(back) = back else {
            return Ok(Step::Open);
        };
        out.held.push(record.entry.clone());
        match back {
            ReadBack::Present {
                object,
                owned: true,
                holds_pre_image,
            } if !holds_pre_image || until.is_some() => {
                let inverse = Inverse::IncusRestoreAclField {
                    object: object.clone(),
                    field: patch.field,
                    rules: patch.previous.clone(),
                };
                // Still showing the old rules at runtime, the patch may land after this read: it stays marked uncertain.
                if holds_pre_image {
                    self.journal.applied_uncertain(record.id, object, inverse)?;
                } else {
                    self.journal.applied(record.id, object, inverse)?;
                }
                out.adopted.push(record.target.clone());
            }
            ReadBack::Present {
                owned: true,
                holds_pre_image: true,
                ..
            } => {
                self.journal.failed(record.id, NOT_LANDED)?;
            }
            _ => return Ok(Step::Open),
        }
        self.check_journal()?;
        Ok(Step::Settled)
    }

    fn settle_delete(
        &mut self,
        record: &EffectRecord,
        out: &mut Resolution,
        until: Option<Instant>,
    ) -> Result<Step, KernelError> {
        let Some(back) = self.read(record, None, until) else {
            return Ok(Step::Open);
        };
        match back {
            ReadBack::Absent => {
                // The delete landed. Its intent is done, and so is the create it undid.
                self.journal.reverted(record.id);
                self.settle_deleted(&record.entry, &record.target);
                out.reverted.push(record.id);
            }
            ReadBack::Present { object, owned, .. } => {
                let same = record.target.uuid.is_none() || record.target.uuid == object.uuid;
                if owned && same {
                    // The object is still the entry's, so its delete did not land. The entry's live effects stay, and the next
                    // removal retries.
                    self.journal.failed(record.id, KEPT)?;
                } else {
                    self.journal.failed(record.id, NOT_THE_ENTRYS)?;
                    out.drift.push(object);
                }
            }
        }
        self.check_journal()?;
        Ok(Step::Settled)
    }

    /// The journal's own refusal, if it has stopped, since the void settlements cannot return one.
    fn check_journal(&self) -> Result<(), KernelError> {
        match self.journal.poisoned() {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }
}
