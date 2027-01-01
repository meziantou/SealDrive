//! Incremental update of the effective view: same result as `View::compute`, without going through the whole vault.
//!
//! The view differs from the stored placements only for items with a flag or in `rescued`: attached to the root because
//! their folder is unknown, to break a cycle, or because their folder is purged. There are few of them, so those that
//! may be concerned are looked at again each time. Everywhere else, a change matters only to the items it names, to what
//! is below them if their effective state changes, and to the names shown in the folders involved.

use std::collections::{HashMap, HashSet};

use super::{
    Eff, FLAG_CYCLE, FLAG_NAME_CONFLICT, FLAG_RECOVERED, FLAG_RESURRECTED, FLAG_VERSION_CONFLICT, FolderNames, Names, View, conflicting_versions, own_state,
    raw_parent,
};
use crate::ids::Id;
use crate::state::{KIND_FILE, Op, State, Ts};

/// What the operations applied since the view was computed can have changed in it.
#[derive(Default, Debug)]
pub struct ViewChanges {
    /// Items whose placement, lifecycle or versions changed.
    nodes: HashSet<Id>,
    /// Those created, moved or renamed.
    placed: HashSet<Id>,
    /// The name of a device appears in the names of conflicting items.
    device_names: bool,
}

impl ViewChanges {
    pub fn record(&mut self, op: &Op) {
        match op {
            Op::CreateNode { node, .. } | Op::SetPlacement { node, .. } => {
                self.nodes.insert(*node);
                self.placed.insert(*node);
            }
            Op::SetLifecycle { node, .. } | Op::AddVersion { node, .. } | Op::RemoveVersion { node, .. } | Op::AckConflict { node, .. } => {
                self.nodes.insert(*node);
            }
            Op::SetDevice { .. } => self.device_names = true,
            Op::SetAttrs { .. }
            | Op::AddPack { .. }
            | Op::AddChunkLocations { .. }
            | Op::RemoveChunkLocations { .. }
            | Op::CondemnPack { .. }
            | Op::UncondemnPack { .. }
            | Op::ForgetPack { .. }
            | Op::SetSetting { .. }
            | Op::ForgetDevice { .. }
            | Op::RecordOrphan { .. }
            | Op::ClearOrphan { .. } => {}
        }
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty() && !self.device_names
    }

    /// The number of items to look at.
    pub fn len(&self) -> usize {
        self.nodes.len()
    }
}

/// An update in progress. The effective states are written to the view at once; the lists of children keep their former
/// content until the end.
struct Update<'a> {
    view: &'a mut View,
    state: &'a State,
    /// The items to place again, with their folder before the rescue of what is below a purged folder. Every other item
    /// is still in the folder that the view has.
    placed: HashMap<Id, Id>,
    /// Items that go to another folder of the view, or are new.
    moved: HashMap<Id, Id>,
    /// Folders in which the displayed names may change.
    renamed: HashSet<Id>,
    /// The items that change these names.
    touched: HashSet<Id>,
}

impl View {
    /// Brings the view of a state up to date after operations were applied to that state. `changes` has all of them.
    /// For anything else (another checkpoint, pruned records), use `compute`, with new `names`: they are kept for this view.
    pub fn update(&mut self, state: &State, changes: &ViewChanges, names: &mut Names) {
        // 1. Items whose folder may be another one. An unknown folder may exist now; a cycle may be broken, or its item
        // to detach may be another one; and a folder may not be purged any more.
        let mut seeds = changes.nodes.clone();
        for (id, flags) in &self.flags {
            let was_unknown = || state.nodes.get(id).and_then(|n| n.placement.as_ref()).is_some_and(|p| changes.nodes.contains(&p.parent));
            if flags & FLAG_CYCLE != 0 || (flags & FLAG_RECOVERED != 0 && was_unknown()) {
                seeds.insert(*id);
            }
        }
        seeds.extend(self.rescued.keys());

        // 2. A cycle that did not exist before goes through one of them.
        let detached = cycle_breakers(state, &seeds);
        seeds.extend(&detached);

        let mut placed = HashMap::new();
        for id in seeds {
            let Some((parent, recovered)) = raw_parent(state, &id) else { continue };
            let cycle = detached.contains(&id);
            placed.insert(id, if cycle { Id::ZERO } else { parent });
            self.set_flag(id, FLAG_RECOVERED, recovered);
            self.set_flag(id, FLAG_CYCLE, cycle);
            self.own.insert(id, own_state(state, &id).0);
        }

        // 3. Effective states, from the top: the state of a folder is final before the items in it are looked at.
        let mut u = Update { view: self, state, placed, moved: HashMap::new(), renamed: HashSet::new(), touched: changes.placed.clone() };
        for (id, parent) in u.top_down() {
            u.refresh(id, parent);
        }
        let Update { moved, mut renamed, touched, .. } = u;
        for id in &touched {
            if let Some(n) = self.parent.get(id).and_then(|folder| names.folders.get_mut(folder)) {
                n.remove(self, *id);
            }
        }

        // 4. Children lists. Each one is filtered once, however many items leave the folder.
        let mut left: HashMap<Id, HashSet<Id>> = HashMap::new();
        for (id, parent) in moved {
            if let Some(old) = self.parent.insert(id, parent) {
                left.entry(old).or_default().insert(id);
            }
            self.children.entry(parent).or_default().push(id);
        }
        for (folder, gone) in left {
            if let Some(children) = self.children.get_mut(&folder) {
                children.retain(|c| !gone.contains(c));
                if children.is_empty() {
                    self.children.remove(&folder);
                }
            }
        }

        // 5. Displayed names.
        renamed.extend(changes.placed.iter().filter_map(|id| self.parent.get(id)));
        if changes.device_names {
            renamed.extend(self.flags.iter().filter(|(_, f)| *f & FLAG_NAME_CONFLICT != 0).filter_map(|(id, _)| self.parent.get(id)));
        }
        for id in touched {
            if let Some(n) = self.parent.get(&id).and_then(|folder| names.folders.get_mut(folder)) {
                n.insert(self, state, id);
            }
        }
        for folder in renamed {
            if let Some(n) = names.folders.get_mut(&folder) {
                n.rename_conflicts(self, state);
            } else {
                let n = FolderNames::build(self, state, folder);
                names.keep(folder, n);
            }
        }

        // 6. Version conflicts.
        for id in &changes.nodes {
            let is_file = state.nodes.get(id).is_some_and(|n| n.kind == Some(KIND_FILE));
            self.set_flag(*id, FLAG_VERSION_CONFLICT, is_file && !conflicting_versions(state, *id).is_empty());
        }
    }
}

impl Update<'_> {
    fn parent_of(&self, id: &Id) -> Option<Id> {
        self.placed.get(id).or_else(|| self.view.parent.get(id)).copied()
    }

    /// The items to place, those nearest to the root first, with their folder.
    fn top_down(&self) -> Vec<(Id, Id)> {
        let mut depths: HashMap<Id, usize> = HashMap::new();
        let mut out = Vec::with_capacity(self.placed.len());
        for (id, parent) in &self.placed {
            let mut path = Vec::new();
            let mut cur = Some(*id);
            let mut depth = 0;
            while let Some(c) = cur.filter(|c| !c.is_zero()) {
                if let Some(d) = depths.get(&c) {
                    depth = *d;
                    break;
                }
                path.push(c);
                cur = self.parent_of(&c);
            }
            for c in path.into_iter().rev() {
                depth = depth.saturating_add(1);
                depths.insert(c, depth);
            }
            out.push((depth, *id, *parent));
        }
        out.sort_unstable();
        out.into_iter().map(|(_, id, parent)| (id, parent)).collect()
    }

    /// Computes the effective state of an item, then of what is below it as far as it changes. The items to place are
    /// left out below: each has its turn.
    fn refresh(&mut self, id: Id, parent: Id) {
        let mut stack = vec![(id, parent)];
        while let Some((id, parent)) = stack.pop() {
            if !self.refresh_one(id, parent) {
                continue;
            }
            if let Some(children) = self.view.children.get(&id) {
                stack.extend(children.iter().filter(|c| !self.placed.contains_key(c)).map(|c| (*c, id)));
            }
        }
    }

    /// Whether what is below the item has to be looked at.
    fn refresh_one(&mut self, id: Id, parent: Id) -> bool {
        let v = &mut *self.view;
        let above = if parent.is_zero() { Some((Eff::Active, Ts::default())) } else { v.eff.get(&parent).map(|e| (*e, v.purge_time(&parent))) };
        let old = v.eff.get(&id).map(|e| (*e, v.purge_time(&id)));
        let own = v.own.get(&id).copied().unwrap_or(Eff::Active);
        let edited = own_state(self.state, &id).1;
        let rescued = v.set_effective(self.state, id, own, above);
        v.set_flag(id, FLAG_RESURRECTED, edited || rescued);
        let new = v.eff.get(&id).map(|e| (*e, v.purge_time(&id)));

        let folder = if rescued { Id::ZERO } else { parent };
        let old_folder = v.parent.get(&id).copied();
        if old_folder != Some(folder) {
            self.moved.insert(id, folder);
        }
        let active = |s: Option<(Eff, Ts)>| s.is_some_and(|(e, _)| e.is_active());
        if old_folder != Some(folder) || active(old) != active(new) {
            self.renamed.insert(folder);
            self.renamed.extend(old_folder);
            self.touched.insert(id);
        }
        old != new
    }
}

/// The items to detach to break the cycles that `starts` are in or below, following the stored placements: in each cycle,
/// the one with the greatest placement timestamp.
fn cycle_breakers(state: &State, starts: &HashSet<Id>) -> HashSet<Id> {
    let mut out = HashSet::new();
    let mut done: HashSet<Id> = HashSet::new();
    for start in starts {
        let mut path = Vec::new();
        let mut on_path = HashSet::new();
        let mut cur = *start;
        while !cur.is_zero() && !done.contains(&cur) {
            if !on_path.insert(cur) {
                let cycle = path.iter().position(|x| *x == cur).and_then(|pos| path.get(pos..)).unwrap_or_default();
                out.extend(cycle.iter().max_by_key(|n| (super::placement_ts(state, n), **n)));
                break;
            }
            path.push(cur);
            let Some((parent, _)) = raw_parent(state, &cur) else { break };
            cur = parent;
        }
        done.extend(path);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::ChunkId;
    use crate::state::{Attrs, ChunkRef, Content, KIND_FOLDER, Lifecycle, VersionRecord};
    use crate::view::name_key;

    /// Few items, names, devices and times, so that random operations often meet: cycles, unknown folders, purges that
    /// did not see an edit, name and version conflicts.
    struct Random(u64);

    impl Random {
        fn below(&mut self, n: u64) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 20).checked_rem(n).unwrap_or(0)
        }

        fn id(&mut self, first: u8, n: u8) -> Id {
            Id([first.saturating_add(u8::try_from(self.below(n.into())).unwrap_or(0)); 16])
        }

        fn op(&mut self, seq: u64) -> Op {
            // Unique, but in any order: changes of other devices arrive late.
            let time = self.below(40);
            let ts = Ts { hlc: (time << 40) | seq, device: self.id(200, 3) };
            let node = self.id(1, 9);
            let parent = if self.below(3) == 0 { Id::ZERO } else { self.id(1, 9) };
            let name = ["a", "A", "b.txt", "B.txt", "a (conflict c8c8c8c8 1970-01-01)"]
                .get(usize::try_from(self.below(5)).unwrap_or(0))
                .copied()
                .unwrap_or("a")
                .to_string();
            match self.below(12) {
                0..=3 => {
                    // The kind of an item never changes.
                    let kind = if node.0[0].is_multiple_of(4) { KIND_FILE } else { KIND_FOLDER };
                    Op::CreateNode { node, kind, parent, name, attrs: Attrs::default(), ts }
                }
                4 | 5 => Op::SetPlacement { node, parent, name, ts },
                6 => Op::SetLifecycle { node, lifecycle: Lifecycle::Active(ts) },
                7 => Op::SetLifecycle { node, lifecycle: Lifecycle::Trashed(ts, Box::default()) },
                8 => {
                    let observed = (self.below(2) == 0).then(|| Ts { hlc: self.below(40) << 40, device: Id::ZERO });
                    Op::SetLifecycle { node, lifecycle: Lifecycle::Purged(ts, observed) }
                }
                9 => {
                    let based_on = (self.below(2) == 0).then(|| self.id(100, 6));
                    let content = Some(Content::Inline(vec![ChunkRef { id: ChunkId([9; 32]), len: 1 }]));
                    let record = VersionRecord { created: Some(ts), size: 1, content, based_on, ..Default::default() };
                    Op::AddVersion { node, version: self.id(100, 6), record, make_current: self.below(2) == 0, ts }
                }
                10 if self.below(2) == 0 => Op::RemoveVersion { node, version: self.id(100, 6), ts },
                10 => Op::AckConflict { node, version: self.id(100, 6), ts },
                _ => Op::SetDevice { device: self.id(200, 3), name: format!("device {}", self.below(3)), ts },
            }
        }
    }

    #[test]
    fn same_as_the_full_computation() {
        let mut seen = 0;
        let mut rescued = 0;
        let mut kept = 0;
        for seed in 1..=3000 {
            let mut random = Random(seed * 0x9E37_79B9);
            let mut state = State::default();
            let mut view = View::default();
            let mut changes = ViewChanges::default();
            let mut names = Names::default();
            for seq in 0..60 {
                let op = random.op(seq);
                state.apply(&op);
                changes.record(&op);
                if random.below(3) == 0 {
                    continue; // several operations in one update
                }
                kept += names.folders.len();
                view.update(&state, &std::mem::take(&mut changes), &mut names);
                let expected = View::compute(&state).normalized();
                assert_eq!(view.clone().normalized(), expected, "seed {seed}, after operation {seq}: {op:?}");
                // The names that were kept are found, and no other.
                for folder in (0..10).map(|i| Id([i; 16])) {
                    let shown: HashMap<_, _> =
                        view.children.get(&folder).into_iter().flatten().filter(|c| view.is_active(c)).map(|c| (name_key(&view.display[c]), *c)).collect();
                    for key in shown.keys().cloned().chain(["a", "b.txt", "a (conflict c8c8c8c8 1970-01-01)"].map(Into::into)) {
                        assert_eq!(names.find(&view, &state, folder, &key), shown.get(&key).copied(), "seed {seed}, after operation {seq}: {key}");
                    }
                    if random.below(4) == 0 {
                        names.folders.remove(&folder);
                    }
                }
                seen |= expected.flags.values().fold(0, |a, f| a | f);
                rescued += expected.rescued.len();
            }
        }
        assert_eq!(seen, FLAG_RECOVERED | FLAG_CYCLE | FLAG_NAME_CONFLICT | FLAG_VERSION_CONFLICT | FLAG_RESURRECTED, "every case is covered");
        assert!(rescued > 0 && kept > 0);
    }

    /// Compared with the full computation, so that the speed of the computer doesn't matter.
    #[test]
    fn a_change_in_a_large_folder_does_not_look_at_every_item() {
        let id = |i: u32| {
            let mut id = [1; 16];
            id[..4].copy_from_slice(&i.to_be_bytes());
            Id(id)
        };
        let create = |i: u32| {
            let ts = Ts { hlc: u64::from(i), device: Id::ZERO };
            Op::CreateNode { node: id(i), kind: KIND_FILE, parent: Id::ZERO, name: format!("IMG_{i}.jpg"), attrs: Attrs::default(), ts }
        };
        let mut state = State::default();
        for i in 1..=30_000 {
            state.apply(&create(i));
        }
        let start = std::time::Instant::now();
        let mut view = View::compute(&state);
        let full = start.elapsed();
        let mut names = Names::default();
        assert_eq!(names.find(&view, &state, Id::ZERO, "img_7.jpg"), Some(id(7)));
        let start = std::time::Instant::now();
        for i in 30_001..=31_000 {
            let mut changes = ViewChanges::default();
            state.apply(&create(i));
            changes.record(&create(i));
            view.update(&state, &changes, &mut names);
            assert_eq!(names.find(&view, &state, Id::ZERO, &format!("img_{i}.jpg")), Some(id(i)));
        }
        let updates = start.elapsed();
        assert!(updates < full * 10, "1,000 updates in {updates:?}, a full computation in {full:?}");
        assert_eq!(view.normalized(), View::compute(&state).normalized());
    }
}
