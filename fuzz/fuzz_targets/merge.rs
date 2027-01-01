//! Multi-device merge: any operations other devices publish, received in any order, must never crash the
//! state or the view, and every device must end up with the same view whatever order they arrived in.
//!
//! Operations are generated like real devices produce them: node and version IDs are created once, and
//! every timestamp is unique (an HLC never repeats on one device).
#![no_main]

use std::collections::HashSet;

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use sealdrive_core::Id;
use sealdrive_core::state::{Attrs, ChunkRef, Content, KIND_FILE, KIND_FOLDER, Lifecycle, Op, State, TrashInfo, Ts, VersionRecord};
use sealdrive_core::view::{Names, View, ViewChanges, name_key};

const NODES: u8 = 6;
const NAMES: [&str; 4] = ["a", "A", "b", "a.txt"];

fn node(i: u8) -> Id {
    if i.is_multiple_of(NODES + 1) { Id::ZERO } else { Id([i % (NODES + 1); 16]) }
}

struct Gen {
    created: HashSet<Id>,
    versions: Vec<(Id, Id)>,
    seq: u64,
    /// Every timestamp generated so far.
    stamps: Vec<Ts>,
}

impl Gen {
    fn ts(&mut self, u: &mut Unstructured) -> arbitrary::Result<Ts> {
        self.seq += 1;
        let device = Id([200 + u.int_in_range(0..=2u8)?; 16]);
        // Unique, but not in generation order: devices' clocks interleave.
        let ts = Ts { hlc: (u.int_in_range(0..=255u64)? << 20) | self.seq, device };
        self.stamps.push(ts);
        Ok(ts)
    }

    fn op(&mut self, u: &mut Unstructured) -> arbitrary::Result<Option<Op>> {
        let n = node(u.int_in_range(1..=NODES)?);
        let parent = node(u.int_in_range(0..=NODES)?);
        let name = NAMES[u.int_in_range(0..=NAMES.len() - 1)?].to_string();
        Ok(Some(match u.int_in_range(0..=6u8)? {
            0 => {
                if !self.created.insert(n) {
                    return Ok(None);
                }
                let kind = if u.arbitrary()? { KIND_FILE } else { KIND_FOLDER };
                Op::CreateNode { node: n, kind, parent, name, attrs: Attrs::default(), ts: self.ts(u)? }
            }
            1 => Op::SetPlacement { node: n, parent, name, ts: self.ts(u)? },
            2 => Op::SetLifecycle { node: n, lifecycle: Lifecycle::Active(self.ts(u)?) },
            3 => {
                let info = TrashInfo { original_parent: parent, original_name: name, path_hint: String::new(), size_estimate: 0, item_count: 1 };
                Op::SetLifecycle { node: n, lifecycle: Lifecycle::Trashed(self.ts(u)?, Box::new(info)) }
            }
            4 => {
                // What the deleting device had seen: any earlier timestamp, or none in older vaults.
                let observed = if self.stamps.is_empty() || u.arbitrary()? { None } else { Some(*u.choose(&self.stamps)?) };
                Op::SetLifecycle { node: n, lifecycle: Lifecycle::Purged(self.ts(u)?, observed) }
            }
            5 => {
                let version = Id([100 + self.versions.len() as u8; 16]);
                let based_on = if self.versions.is_empty() { None } else { Some(u.choose(&self.versions)?.1) };
                self.versions.push((n, version));
                let ts = self.ts(u)?;
                let record = VersionRecord {
                    created: Some(ts),
                    size: 1,
                    mtime: 0,
                    content: Some(Content::Inline(vec![ChunkRef { id: sealdrive_core::ChunkId([9; 32]), len: 1 }])),
                    based_on,
                    removed: None,
                    acked: None,
                };
                Op::AddVersion { node: n, version, record, make_current: u.arbitrary()?, ts }
            }
            _ => {
                if self.versions.is_empty() {
                    return Ok(None);
                }
                let (vn, version) = *u.choose(&self.versions)?;
                if u.arbitrary()? { Op::RemoveVersion { node: vn, version, ts: self.ts(u)? } } else { Op::AckConflict { node: vn, version, ts: self.ts(u)? } }
            }
        }))
    }
}

/// What a user sees: for every node, its state, folder, displayed name and flags.
fn snapshot(view: &View) -> Vec<String> {
    let mut out: Vec<String> =
        view.eff.iter().map(|(id, e)| format!("{id:?} {e:?} {:?} {:?} {:?}", view.parent.get(id), view.display.get(id), view.flags.get(id))).collect();
    out.sort();
    out
}

fuzz_target!(|data: &[u8]| {
    let mut u = Unstructured::new(data);
    let mut g = Gen { created: HashSet::new(), versions: Vec::new(), seq: 0, stamps: Vec::new() };
    let mut ops = Vec::new();
    while ops.len() < 64 && !u.is_empty() {
        match g.op(&mut u) {
            Ok(Some(op)) => ops.push(op),
            Ok(None) => {}
            Err(_) => break,
        }
    }
    let mut a = State::default();
    // The view updated after every few operations is the one computed from scratch.
    let mut updated = View::default();
    let mut changes = ViewChanges::default();
    let mut names = Names::default();
    for (i, op) in ops.iter().enumerate() {
        a.apply(op);
        changes.record(op);
        if data.get(i).is_none_or(|b| b % 3 != 0) {
            updated.update(&a, &std::mem::take(&mut changes), &mut names);
            assert_eq!(updated.clone().normalized(), View::compute(&a).normalized(), "incremental view");
            for (folder, children) in &updated.children {
                for c in children.iter().filter(|c| updated.is_active(c)) {
                    assert_eq!(names.find(&updated, &a, *folder, &name_key(&updated.display[c])), Some(*c), "name lookup");
                }
            }
        }
    }
    updated.update(&a, &changes, &mut names);
    let view_a = View::compute(&a);
    assert_eq!(updated.normalized(), view_a.clone().normalized(), "incremental view");
    // Another device receives the same operations in a different order.
    let mut order: Vec<usize> = (0..ops.len()).collect();
    for i in (1..order.len()).rev() {
        let j = (data.get(i).copied().unwrap_or(0) as usize) % (i + 1);
        order.swap(i, j);
    }
    let mut b = State::default();
    for &i in &order {
        b.apply(&ops[i]);
    }
    let view_b = View::compute(&b);
    assert_eq!(snapshot(&view_a), snapshot(&view_b), "the view depends on the order operations arrived in");
});
