//! The displayed names in a folder: conflicts between active siblings get a deterministic new name (spec 06 §10).

use std::collections::{BTreeSet, HashMap};

use super::{Eff, FLAG_NAME_CONFLICT, View, device_label, name_key, numbered_name, placement_ts, safe_name};
use crate::clock::format_date;
use crate::ids::Id;
use crate::state::{KIND_FILE, State};

/// The names in one folder, to change some of them without looking at the others. Only active items: the names of the others
/// can't conflict.
#[derive(Clone, Default, Debug)]
pub(super) struct FolderNames {
    /// The items by the key of their stored name.
    stored: HashMap<String, Vec<Id>>,
    /// The keys that several items have.
    conflicts: BTreeSet<String>,
    /// The items shown under another name than the stored one: by the key of this name, with the key of the stored one.
    renamed: HashMap<String, (Id, String)>,
}

impl FolderNames {
    /// Sets the names displayed in a folder.
    pub(super) fn build(view: &mut View, state: &State, folder: Id) -> Self {
        let mut names = Self::default();
        for id in view.children.get(&folder).cloned().unwrap_or_default() {
            names.insert(view, state, id);
        }
        names.rename_conflicts(view, state);
        names
    }

    /// Adds an item of the folder, with its stored name. `rename_conflicts` must follow.
    pub(super) fn insert(&mut self, view: &mut View, state: &State, id: Id) {
        // Every node in the tree has a placement.
        let Some(name) = stored_name(state, &id) else { return };
        view.set_flag(id, FLAG_NAME_CONFLICT, false);
        if view.eff.get(&id).is_some_and(Eff::is_active) {
            self.add(id, name_key(&name));
        }
        view.display.insert(id, name);
    }

    fn add(&mut self, id: Id, key: String) {
        let items = self.stored.entry(key.clone()).or_default();
        items.push(id);
        if items.len() > 1 {
            self.conflicts.insert(key);
        }
    }

    /// The names that a folder has in an up-to-date view.
    fn displayed(view: &View, state: &State, folder: Id) -> Self {
        let mut names = Self::default();
        for id in view.children.get(&folder).into_iter().flatten().filter(|id| view.is_active(id)) {
            let (Some(stored), Some(displayed)) = (stored_name(state, id), view.display.get(id)) else { continue };
            let key = name_key(&stored);
            if *displayed != stored {
                names.renamed.insert(name_key(displayed), (*id, key.clone()));
            }
            names.add(*id, key);
        }
        names
    }

    /// Removes an item, which still has the name that this displayed. `rename_conflicts` must follow.
    pub(super) fn remove(&mut self, view: &View, id: Id) {
        let Some(name) = view.display.get(&id) else { return };
        let mut key = name_key(name);
        if self.renamed.get(&key).is_some_and(|(renamed, _)| *renamed == id)
            && let Some((_, stored)) = self.renamed.remove(&key)
        {
            key = stored;
        }
        let Some(items) = self.stored.get_mut(&key) else { return };
        items.retain(|i| *i != id);
        if items.len() < 2 {
            self.conflicts.remove(&key);
        }
        if items.is_empty() {
            self.stored.remove(&key);
        }
    }

    /// Chooses the names of the items in conflict. All of them: a name that is free or taken now can change the others.
    pub(super) fn rename_conflicts(&mut self, view: &mut View, state: &State) {
        for (id, _) in std::mem::take(&mut self.renamed).into_values() {
            view.display.extend(stored_name(state, &id).map(|name| (id, name)));
            view.set_flag(id, FLAG_NAME_CONFLICT, false);
        }
        for key in &self.conflicts {
            let mut items = self.stored.get(key).cloned().unwrap_or_default();
            items.sort_by_key(|id| (placement_ts(state, id), *id));
            for id in items.into_iter().skip(1) {
                let Some(node) = state.nodes.get(&id) else { continue };
                let Some(p) = node.placement.as_ref() else { continue };
                let name = safe_name(&p.name);
                let label = format!("conflict {} {}", safe_name(&device_label(state, &p.ts.device)), format_date(p.ts.ms()));
                // The names are finite, so a free number is found.
                let free = (1..=u32::MAX)
                    .map(|i| numbered_name(&name, node.kind == Some(KIND_FILE), &label, i))
                    .map(|name| (name_key(&name), name))
                    .find(|(k, _)| !self.stored.contains_key(k) && !self.renamed.contains_key(k));
                if let Some((k, name)) = free {
                    self.renamed.insert(k, (id, key.clone()));
                    view.display.insert(id, name);
                }
                view.set_flag(id, FLAG_NAME_CONFLICT, true);
            }
        }
    }

    /// The item displayed with a name that has this key.
    fn find(&self, state: &State, key: &str) -> Option<Id> {
        if let Some((id, _)) = self.renamed.get(key) {
            return Some(*id);
        }
        // The first one keeps its name.
        self.stored.get(key)?.iter().min_by_key(|id| (placement_ts(state, id), **id)).copied()
    }

    fn len(&self) -> usize {
        self.stored.len()
    }
}

fn stored_name(state: &State, id: &Id) -> Option<String> {
    state.nodes.get(id).and_then(|n| n.placement.as_ref()).map(|p| safe_name(&p.name))
}

/// The names of the folders in use. `View::update` keeps them up to date, so they are only valid with the view that it
/// updates.
#[derive(Default)]
pub struct Names {
    pub(super) folders: HashMap<Id, FolderNames>,
}

impl Names {
    /// For most vaults, all the large folders.
    const MAX_FOLDERS: usize = 8;

    /// Past this number, the smallest folder goes: it is the fastest to look at again.
    pub(super) fn keep(&mut self, folder: Id, names: FolderNames) {
        self.folders.insert(folder, names);
        if self.folders.len() > Self::MAX_FOLDERS
            && let Some(smallest) = self.folders.iter().min_by_key(|(id, n)| (n.len(), **id)).map(|(id, _)| *id)
        {
            self.folders.remove(&smallest);
        }
    }

    /// The active item of `folder` displayed with a name that has this key.
    pub fn find(&mut self, view: &View, state: &State, folder: Id, key: &str) -> Option<Id> {
        if let Some(names) = self.folders.get(&folder) {
            return names.find(state, key);
        }
        let names = FolderNames::displayed(view, state, folder);
        let found = names.find(state, key);
        self.keep(folder, names);
        found
    }
}
