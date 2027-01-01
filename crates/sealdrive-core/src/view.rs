//! Effective view: deterministic interpretation of the state for display (spec 06 §10).

mod names;
mod update;

use std::collections::{HashMap, HashSet};

use names::FolderNames;
pub use names::Names;
pub use update::ViewChanges;

use crate::ids::Id;
use crate::state::{KIND_FILE, KIND_FOLDER, Lifecycle, State, Ts, VersionRecord};

pub const FLAG_RECOVERED: u32 = 1;
pub const FLAG_CYCLE: u32 = 2;
pub const FLAG_NAME_CONFLICT: u32 = 4;
pub const FLAG_VERSION_CONFLICT: u32 = 8;
pub const FLAG_RESURRECTED: u32 = 16;
pub(crate) const MAX_NAME_BYTES: usize = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Eff {
    Active,
    Trashed { explicit: bool },
    Purged { explicit: bool },
}

impl Eff {
    pub const fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }
    pub const fn is_purged(&self) -> bool {
        matches!(self, Self::Purged { .. })
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct View {
    pub parent: HashMap<Id, Id>,
    pub children: HashMap<Id, Vec<Id>>,
    pub eff: HashMap<Id, Eff>,
    /// Own (not inherited) lifecycle after the "purged but edited" rule.
    pub own: HashMap<Id, Eff>,
    /// The latest effective purge, including a purge inherited from a folder.
    pub purged_at: HashMap<Id, Ts>,
    pub display: HashMap<Id, String>,
    pub flags: HashMap<Id, u32>,
    /// Items below a purged folder that were changed after the purge: shown in the recycle bin, at the root. The value
    /// is the time of the purge.
    pub rescued: HashMap<Id, Ts>,
}

pub fn name_key(name: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    caseless::default_case_fold_str(&name.nfc().collect::<String>())
}

pub fn device_label(state: &State, device: &Id) -> String {
    state.devices.get(device).and_then(|d| d.name.as_ref()).map_or_else(|| device.short(), |n| n.name.clone())
}

/// The name shown for a stored name: always a single path component.
///
/// Local operations validate names (`normalize_name`), but another client's changes are applied as they are: rejecting them here would make devices
/// diverge, so every device shows the same harmless name instead. Characters that only some systems forbid are left to
/// the code that writes local files (`local_file_name`).
pub fn safe_name(name: &str) -> String {
    // Earlier clients could store an overlong name when keeping both copies.
    let name = name.get(..name.floor_char_boundary(MAX_NAME_BYTES)).unwrap_or_default();
    match name {
        "" | "." => "_".into(),
        ".." => "__".into(),
        _ => name.replace(['/', '\0'], "_"),
    }
}

/// The name of the local file or folder that a vault item is exported to.
///
/// It is a single path component that the target system can create. On Windows, `\`, `:` and other characters allowed in vaults are separators or invalid, some names
/// are devices, and trailing dots and spaces are dropped.
pub fn local_file_name(name: &str, windows: bool) -> String {
    let name = safe_name(name);
    if !windows {
        return name;
    }
    let mut n: String = name.chars().map(|c| if c < ' ' || "<>:\"/\\|?*".contains(c) { '_' } else { c }).collect();
    let replace_trailing = |n: &mut String| {
        let kept = n.trim_end_matches(['.', ' ']).len();
        let trailing = n.len().saturating_sub(kept);
        n.truncate(kept);
        n.extend(std::iter::repeat_n('_', trailing));
    };
    replace_trailing(&mut n);
    let stem = n.split('.').next().unwrap_or_default().trim_end().to_uppercase();
    let numbered = |p: &str| stem.strip_prefix(p).is_some_and(|d| d.chars().count() == 1 && d.chars().all(|c| c.is_ascii_digit() || "¹²³".contains(c)));
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"].contains(&stem.as_str()) || numbered("COM") || numbered("LPT") {
        n.insert(0, '_');
        n.truncate(n.floor_char_boundary(MAX_NAME_BYTES));
        replace_trailing(&mut n);
    }
    n
}

/// Splits "name.ext" into ("name", ".ext"); folders and dot-files have no extension.
pub fn split_ext(name: &str, is_file: bool) -> (&str, &str) {
    if is_file
        && let Some(i) = name.rfind('.')
        && i > 0
        && let Some(parts) = name.split_at_checked(i)
    {
        return parts;
    }
    (name, "")
}

/// Keeps the disambiguating number intact, even for a long device label or extension.
pub fn numbered_name(name: &str, is_file: bool, label: &str, i: u32) -> String {
    let number = match (label.is_empty(), i) {
        (true, _) => i.to_string(),
        (false, 1) => String::new(),
        _ => format!(" {i}"),
    };
    // Room for " (", ")" and a 4-byte character of the name.
    let label = label.get(..label.floor_char_boundary(MAX_NAME_BYTES.saturating_sub(7).saturating_sub(number.len()))).unwrap_or_default();
    let suffix = format!(" ({label}{number})");
    let room = MAX_NAME_BYTES.saturating_sub(suffix.len());
    let (stem, ext) = split_ext(name, is_file);
    let (stem, ext) = if ext.len().saturating_add(stem.chars().next().map_or(0, char::len_utf8)) <= room { (stem, ext) } else { (name, "") };
    let stem = stem.get(..stem.floor_char_boundary(room.saturating_sub(ext.len()))).unwrap_or_default();
    format!("{stem}{suffix}{ext}")
}

impl View {
    pub fn compute(state: &State) -> Self {
        let mut v = Self::default();
        // 1. Raw parents; unknown or non-folder parents go to the root.
        for id in state.nodes.keys() {
            let Some((parent, recovered)) = raw_parent(state, id) else { continue };
            v.set_flag(*id, FLAG_RECOVERED, recovered);
            v.parent.insert(*id, parent);
        }

        // 2. Break cycles: the node with the greatest placement Ts in each cycle goes to the root.
        let mut color: HashMap<Id, u8> = HashMap::new(); // 1 = on path, 2 = done
        let ids: Vec<Id> = {
            let mut ids: Vec<Id> = v.parent.keys().copied().collect();
            ids.sort();
            ids
        };
        for start in ids {
            if color.contains_key(&start) {
                continue;
            }
            let mut path = Vec::new();
            let mut cur = start;
            loop {
                if cur.is_zero() || color.get(&cur) == Some(&2) {
                    break;
                }
                if color.get(&cur) == Some(&1) {
                    // `cur` is on the path: the cycle is the end of the path, from `cur`.
                    let cycle = path.iter().position(|x| *x == cur).and_then(|pos| path.get(pos..)).unwrap_or_default();
                    if let Some(&breaker) = cycle.iter().max_by_key(|n| (placement_ts(state, n), **n)) {
                        v.parent.insert(breaker, Id::ZERO);
                        *v.flags.entry(breaker).or_default() |= FLAG_CYCLE;
                    }
                    break;
                }
                color.insert(cur, 1);
                path.push(cur);
                match v.parent.get(&cur) {
                    Some(p) => cur = *p,
                    None => break,
                }
            }
            for n in path {
                color.insert(n, 2);
            }
        }

        // 3. Children lists.
        for (id, p) in &v.parent {
            v.children.entry(*p).or_default().push(*id);
        }

        // 4. Own lifecycle, with "purged but edited later" → trashed.
        let ids: Vec<Id> = v.parent.keys().copied().collect();
        for id in ids {
            let (own, edited) = own_state(state, &id);
            v.set_flag(id, FLAG_RESURRECTED, edited);
            v.own.insert(id, own);
        }

        // 5. Effective state, top-down from the root. Below a purged folder everything is purged, except what was
        // changed after the purge (a version saved, or an item put there, by a device that had not seen it): that comes
        // back in the recycle bin, like a file purged itself. Its folder is gone, so it is shown at the root.
        let mut stack = vec![(Id::ZERO, Eff::Active, Ts::default())];
        while let Some((node, eff, purged_at)) = stack.pop() {
            for c in v.children.get(&node).cloned().unwrap_or_default() {
                let own = v.own.get(&c).copied().unwrap_or(Eff::Active);
                if v.set_effective(state, c, own, Some((eff, purged_at))) {
                    v.set_flag(c, FLAG_RESURRECTED, true);
                }
                stack.push((c, v.eff.get(&c).copied().unwrap_or(Eff::Active), v.purge_time(&c)));
            }
        }
        let mut rescued: Vec<Id> = v.rescued.keys().copied().collect();
        rescued.sort();
        for id in rescued {
            if let Some(old) = v.parent.insert(id, Id::ZERO)
                && let Some(siblings) = v.children.get_mut(&old)
            {
                siblings.retain(|c| *c != id);
            }
            v.children.entry(Id::ZERO).or_default().push(id);
        }
        v.children.retain(|_, c| !c.is_empty());

        // 6. Display names, with deterministic renaming of name conflicts among active siblings.
        let mut folders: Vec<Id> = v.children.keys().copied().collect();
        folders.sort();
        for folder in folders {
            FolderNames::build(&mut v, state, folder);
        }

        // 7. Version conflicts.
        for (id, n) in &state.nodes {
            if n.kind != Some(KIND_FILE) {
                continue;
            }
            if !conflicting_versions(state, *id).is_empty() {
                *v.flags.entry(*id).or_default() |= FLAG_VERSION_CONFLICT;
            }
        }
        v
    }

    /// The same view with sorted lists of children: their order has no meaning, but would make two views differ.
    #[must_use]
    pub fn normalized(mut self) -> Self {
        for c in self.children.values_mut() {
            c.sort_unstable();
        }
        self
    }

    fn set_flag(&mut self, id: Id, flag: u32, on: bool) {
        if on {
            *self.flags.entry(id).or_default() |= flag;
        } else if let Some(f) = self.flags.get_mut(&id) {
            *f &= !flag;
            if *f == 0 {
                self.flags.remove(&id);
            }
        }
    }

    fn purge_time(&self, id: &Id) -> Ts {
        self.purged_at.get(id).copied().unwrap_or_default()
    }

    /// Computes the effective state of an item from its `own` one and from the state and purge time of its folder (`None`
    /// if the folder itself can't be reached from the root). Returns whether the item is rescued from a purged folder.
    fn set_effective(&mut self, state: &State, id: Id, own: Eff, folder: Option<(Eff, Ts)>) -> bool {
        self.rescued.remove(&id);
        self.purged_at.remove(&id);
        let Some((eff, purged_at)) = folder else {
            self.eff.remove(&id);
            return false;
        };
        let mut rescued = false;
        let e = match (eff, own) {
            (Eff::Purged { .. }, Eff::Active | Eff::Trashed { .. }) if changed_after(state, &id, purged_at) => {
                self.rescued.insert(id, purged_at);
                rescued = true;
                Eff::Trashed { explicit: true }
            }
            (Eff::Purged { .. }, o) => Eff::Purged { explicit: o.is_purged() },
            (_, Eff::Purged { .. }) => Eff::Purged { explicit: true },
            (Eff::Trashed { .. }, o) => Eff::Trashed { explicit: matches!(o, Eff::Trashed { .. }) },
            (_, Eff::Trashed { .. }) => Eff::Trashed { explicit: true },
            _ => Eff::Active,
        };
        if e.is_purged() {
            // The last purge of this item or of a folder above it.
            let own_purge = match state.nodes.get(&id).and_then(|n| n.effective_lifecycle()) {
                Some(Lifecycle::Purged(t, _)) => *t,
                _ => Ts::default(),
            };
            self.purged_at.insert(id, if eff.is_purged() { purged_at.max(own_purge) } else { own_purge });
        }
        self.eff.insert(id, e);
        rescued
    }

    pub fn flags(&self, id: &Id) -> u32 {
        self.flags.get(id).copied().unwrap_or(0)
    }

    pub fn is_active(&self, id: &Id) -> bool {
        id.is_zero() || self.eff.get(id).is_some_and(Eff::is_active)
    }

    pub fn ancestors(&self, id: &Id) -> Vec<Id> {
        let mut out = Vec::new();
        let mut cur = *id;
        while let Some(p) = self.parent.get(&cur) {
            out.push(*p);
            if p.is_zero() || out.len() > 100_000 {
                break;
            }
            cur = *p;
        }
        out
    }
}

/// The folder an item is stored in, and whether that is the root only because the folder is unknown or not a folder.
/// `None` if the item is not shown at all.
fn raw_parent(state: &State, id: &Id) -> Option<(Id, bool)> {
    let n = state.nodes.get(id).filter(|n| n.kind.is_some() && !id.is_zero())?;
    let parent = n.placement.as_ref()?.parent;
    let is_folder = parent.is_zero() || state.nodes.get(&parent).is_some_and(|p| p.kind == Some(KIND_FOLDER));
    Some(if parent != *id && is_folder { (parent, false) } else { (Id::ZERO, true) })
}

fn placement_ts(state: &State, id: &Id) -> Ts {
    state.nodes.get(id).and_then(|n| n.placement.as_ref()).map_or_default(|p| p.ts)
}

/// The item's own state, whatever the state of its folder, and whether it was purged but edited after that.
fn own_state(state: &State, id: &Id) -> (Eff, bool) {
    match state.nodes.get(id).and_then(|n| n.effective_lifecycle()) {
        Some(Lifecycle::Purged(t, _)) => {
            let edited = state.versions_of(*id).any(|(_, r)| r.created.is_some_and(|c| c > *t));
            (if edited { Eff::Trashed { explicit: true } } else { Eff::Purged { explicit: true } }, edited)
        }
        Some(Lifecycle::Trashed(..)) => (Eff::Trashed { explicit: true }, false),
        _ => (Eff::Active, false),
    }
}

/// Whether an item got a version, or was put where it is, after `t`.
fn changed_after(state: &State, node: &Id, t: Ts) -> bool {
    state.nodes.get(node).and_then(|n| n.placement.as_ref()).is_some_and(|p| p.ts > t)
        || state.versions_of(*node).any(|(_, r)| r.created.is_some_and(|c| c > t))
}

/// Current version of a file: the register's value unless removed or unknown; otherwise the newest live version.
pub fn current_version(state: &State, node: Id) -> Option<Id> {
    let n = state.nodes.get(&node)?;
    if let Some(c) = &n.current
        && let Some(r) = state.versions.get(&(node, c.version))
        && r.removed.is_none()
        && r.content.is_some()
    {
        return Some(c.version);
    }
    state.versions_of(node).filter(|(_, r)| r.removed.is_none() && r.content.is_some()).max_by_key(|(_, r)| r.created).map(|(v, _)| v)
}

/// The unresolved conflicts of a file.
#[derive(Default, Debug)]
pub struct VersionConflicts {
    /// The versions to show as conflicting copies: the last one of each branch.
    pub tips: Vec<Id>,
    /// Every version of those branches.
    pub branches: Vec<Id>,
    /// The versions that lead from where the branches start to the current version. Without them, nothing tells a
    /// conflicting copy from an old version.
    pub lineage: Vec<Id>,
}

/// Finds the versions saved by another device without having seen a version the current one comes from: they branch off
/// the chain of `based_on` links that ends at the current version (spec 06 §10.6).
///
/// A removed version is treated like one that is unknown (its links aren't followed): its record disappears after the
/// grace period, which must not change what is shown.
pub fn version_conflicts(state: &State, node: Id) -> VersionConflicts {
    let mut out = VersionConflicts::default();
    let Some(cur) = current_version(state, node) else { return out };
    let live: HashMap<Id, &VersionRecord> = state.versions_of(node).filter(|(_, r)| r.removed.is_none() && r.content.is_some()).collect();
    if live.len() < 2 {
        return out;
    }
    // The current version and the ones it comes from, newest first. `None` is the start of the file.
    let mut chain: Vec<Option<Id>> = vec![Some(cur)];
    let mut position: HashMap<Option<Id>, usize> = HashMap::from([(Some(cur), 0)]);
    while let Some(Some(v)) = chain.last()
        && let Some(r) = live.get(v)
        && !position.contains_key(&r.based_on)
    {
        position.insert(r.based_on, chain.len());
        chain.push(r.based_on);
    }
    let device = |v: &Id| live.get(v).and_then(|r| r.created).map(|t| t.device);
    let mut parents: HashSet<Id> = HashSet::new();
    let mut deepest = 0;
    for (v, rec) in live.iter().filter(|(v, _)| !position.contains_key(&Some(**v))) {
        // Back to the chain: `first` is the version of this branch that is based on it.
        let mut first = *v;
        let mut seen = HashSet::from([first]);
        let start = loop {
            let Some(base) = live.get(&first).map(|r| r.based_on) else { break None };
            if let Some(p) = position.get(&base) {
                break Some(*p);
            }
            match base {
                Some(b) if live.contains_key(&b) && seen.insert(b) => first = b,
                _ => break None,
            }
        };
        // Based on the current version itself, or on nothing known: not a conflict.
        let Some(start) = start.filter(|p| *p > 0) else { continue };
        // Only the last link can be the start of the file (`None`), so the link before `start` is a version.
        let Some(Some(sibling)) = start.checked_sub(1).and_then(|i| chain.get(i)).copied() else { continue };
        if device(&first) == device(&sibling) {
            continue;
        }
        out.branches.push(*v);
        parents.extend(rec.based_on);
        if rec.acked.is_none() {
            deepest = deepest.max(start);
        }
    }
    out.branches.sort();
    out.tips = out.branches.iter().filter(|v| !parents.contains(v) && live.get(v).is_some_and(|r| r.acked.is_none())).copied().collect();
    if out.tips.is_empty() {
        return VersionConflicts::default();
    }
    out.lineage = chain.get(..=deepest).unwrap_or_default().iter().flatten().copied().collect();
    out
}

/// Versions to show as conflicting copies of the current one.
pub fn conflicting_versions(state: &State, node: Id) -> Vec<Id> {
    version_conflicts(state, node).tips
}

#[cfg(test)]
mod name_tests {
    use super::{local_file_name, safe_name};

    #[test]
    fn names_from_other_clients_are_single_components() {
        for (name, shown) in
            [("..", "__"), (".", "_"), ("", "_"), ("../../.zshrc", ".._.._.zshrc"), ("/etc/passwd", "_etc_passwd"), ("a\0b", "a_b"), ("ok.txt", "ok.txt")]
        {
            assert_eq!(safe_name(name), shown);
            let local = local_file_name(name, false);
            let mut c = std::path::Path::new(&local).components();
            assert!(matches!(c.next(), Some(std::path::Component::Normal(_))) && c.next().is_none(), "{local}");
        }
    }

    #[test]
    fn names_windows_cannot_create_are_replaced() {
        for (name, local) in [
            (r"..\..\AppData\x.bat", ".._.._AppData_x.bat"),
            (r"C:\Windows\x", "C__Windows_x"),
            (r"\\host\share", "__host_share"),
            ("a?b.txt", "a_b.txt"),
            ("a:b.txt", "a_b.txt"),
            ("x.bat.", "x.bat_"),
            ("x. .", "x___"),
            ("...", "___"),
            ("tab\t", "tab_"),
            ("con", "_con"),
            ("NUL.txt", "_NUL.txt"),
            ("com1 .log", "_com1 .log"),
            ("LPT².txt", "_LPT².txt"),
            ("com10", "com10"),
            ("console", "console"),
            ("été.txt", "été.txt"),
        ] {
            assert_eq!(local_file_name(name, true), local);
            assert_eq!(local_file_name(local, true), local, "stable");
        }
        assert_eq!(local_file_name(r"a\b:c?", false), r"a\b:c?", "legal on other systems");
        assert_eq!(local_file_name(&format!("CON.{}", "a".repeat(251)), true).len(), 255);
    }
}
