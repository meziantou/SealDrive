//! Rollback detection (spec 06 §9): what this device remembers of the storage, and must still find there.
//!
//! Checkpoint generations alone aren't enough: a storage provider can show each device another branch of the vault, and
//! the generation of the other branch catches up. This device's changes would then vanish without a warning.

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use super::{EngineState, LoadedCheckpoint};
use crate::clock::{DAY_MS, hlc_ms};
use crate::ids::Id;

/// Clocks of two devices may differ by up to a day (more is reported as clock skew).
const CLOCK_MARGIN_MS: u64 = DAY_MS;

/// Something the storage held, and since when. No device deletes it before the grace period has passed: until then, it
/// can only be missing because the storage was rolled back.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Seen {
    since: u64,
    grace: u64,
    /// It was missing when it had to be there: remembered until it comes back or the user accepts the loss.
    missing: bool,
}

impl Seen {
    const fn new(since: u64, grace: u64) -> Self {
        Self { since, grace, missing: false }
    }

    fn must_exist(&self, now: u64, grace: u64) -> bool {
        self.missing || now < self.since.saturating_add(grace.min(self.grace).saturating_sub(CLOCK_MARGIN_MS))
    }
}

/// This device's logs that a checkpoint includes. Saved apart from the rest of the local state: it can be long, and only
/// changes with the checkpoint.
#[derive(Default)]
pub(crate) struct CoveredLogs {
    logs: BTreeMap<Id, Seen>,
    unsaved: bool,
}

impl CoveredLogs {
    pub(crate) fn from_bytes(bytes: &[u8]) -> Self {
        let logs: Vec<(Id, Seen)> = serde_json::from_slice(bytes).unwrap_or_default();
        Self { logs: logs.into_iter().collect(), unsaved: false }
    }

    /// What to save, if it changed since the last call.
    pub(crate) fn take_unsaved(&mut self) -> Option<Vec<u8>> {
        std::mem::take(&mut self.unsaved).then(|| super::to_json(&self.logs.iter().collect::<Vec<_>>()))
    }

    /// The save failed: to do again.
    pub(crate) const fn set_unsaved(&mut self) {
        self.unsaved = true;
    }

    fn set(&mut self, id: Id, seen: Seen) {
        if self.logs.insert(id, seen) != Some(seen) {
            self.unsaved = true;
        }
    }

    fn remove(&mut self, id: &Id) {
        if self.logs.remove(id).is_some() {
            self.unsaved = true;
        }
    }
}

impl EngineState {
    /// Whether the last checkpoint this device used, or a change of its own that a checkpoint had included, is gone
    /// although nobody can have deleted it yet. `listed`: the logs in storage. Then remembers the checkpoint in use.
    pub(crate) fn check_seen(&mut self, listed: &HashSet<Id>, now: u64, grace: u64) -> bool {
        let base = self.base.clone();
        let included = base.as_ref().map(|b| &b.included);
        let mut lost = false;
        for (id, seen) in self.covered_logs.logs.clone() {
            if included.is_some_and(|i| i.contains(&id)) {
                if seen.missing {
                    self.covered_logs.remove(&id); // back; `cover_own_logs` adds it again if it is recent
                    self.own_logs.insert(id);
                }
            } else if listed.contains(&id) {
                // Another branch won: until a checkpoint includes it again, this log is the only trace of the change.
                self.covered_logs.remove(&id);
                self.own_logs.insert(id);
            } else if seen.must_exist(now, grace) {
                self.covered_logs.set(id, Seen { missing: true, ..seen });
                lost = true;
            } else {
                self.covered_logs.remove(&id);
            }
        }
        let checkpoint_lost = match self.last_checkpoint {
            Some((id, seen)) if !self.has_checkpoint(&id) && seen.must_exist(now, grace) => {
                self.last_checkpoint = Some((id, Seen { missing: true, ..seen }));
                true
            }
            _ => false,
        };
        if let Some(b) = &base {
            // With a date in the future, nobody knows when it was made, so when others may delete it: its absence proves nothing.
            let made = Some(hlc_ms(b.cp.hlc)).filter(|ms| *ms <= now.saturating_add(DAY_MS)).unwrap_or(0);
            self.cover_own_logs(b, made, grace);
            if !checkpoint_lost {
                self.last_checkpoint = Some((b.id, Seen::new(made, grace)));
            }
        }
        lost || checkpoint_lost
    }

    /// Whether a checkpoint is in storage, or the one in use was made from it (and so has all it had).
    fn has_checkpoint(&self, id: &Id) -> bool {
        if self.listed_checkpoints.contains(id) && self.checkpoints.contains_key(id) {
            return true;
        }
        let Some(base) = &self.base else { return false };
        let mut visited = HashSet::from([base.id]);
        let mut next = base.cp.parent;
        while let Some(p) = next {
            if p == *id {
                return true;
            }
            if !visited.insert(p) {
                break;
            }
            next = self.checkpoints.get(&p).and_then(|c| c.parent);
        }
        false
    }

    /// This device's logs that `base` includes don't have to be in storage any more, but every later state must have them.
    fn cover_own_logs(&mut self, base: &LoadedCheckpoint, made: u64, grace: u64) {
        let seen = Seen::new(made, grace);
        for id in &base.cp.included_logs {
            if self.own_logs.contains(id) || self.covered_logs.logs.contains_key(id) {
                self.covered_logs.set(*id, seen);
            }
        }
        self.own_logs.retain(|l| !base.included.contains(l));
    }

    /// This device just wrote `base`.
    pub(crate) fn wrote_checkpoint(&mut self, base: &LoadedCheckpoint, now: u64, grace: u64) {
        self.cover_own_logs(base, now, grace);
        self.last_checkpoint = Some((base.id, Seen::new(now, grace)));
    }

    /// The user accepts what the storage shows: forgets what is missing.
    pub(crate) fn forget_missing(&mut self, listed: &HashSet<Id>, included: &HashSet<Id>) {
        let missing: Vec<Id> = self.covered_logs.logs.keys().filter(|id| !listed.contains(id) && !included.contains(id)).copied().collect();
        for id in missing {
            self.covered_logs.remove(&id);
        }
        self.last_checkpoint = None; // the next sync remembers the one in use
    }
}
