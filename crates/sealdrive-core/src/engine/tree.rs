//! Tree operations, recycle bin, versions, settings and devices (spec 08 §5-7).

use std::collections::HashSet;
use std::num::NonZeroU64;

use serde::Serialize;

use super::{NodeInfo, Vault, normalize_name};
use crate::error::{Error, Result};
use crate::format::marker::PublicLabel;
use crate::format::{PREFIX_LABELS, id_from_name, label_name};
use crate::ids::Id;
use crate::state::{Attrs, KIND_FILE, KIND_FOLDER, Lifecycle, MAX_MIN_LIVE_RATIO, Op, SettingValue, State, TrashInfo, setting_limits};
use crate::view::{Eff, View, conflicting_versions, current_version, device_label, name_key, numbered_name, version_conflicts};

#[derive(Serialize, Clone, Debug)]
pub struct TrashItem {
    pub id: Id,
    pub kind: &'static str,
    pub name: String,
    pub original_parent: Id,
    pub original_path: String,
    pub trashed_ms: u64,
    pub trashed_by: String,
    pub size_estimate: u64,
    pub item_count: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct VersionInfo {
    pub id: Id,
    pub size: u64,
    pub mtime: i64,
    pub created_ms: u64,
    pub device: Id,
    pub device_name: String,
    pub current: bool,
    pub conflict: bool,
}

/// What [`Vault::purge_versions`] did.
#[derive(Serialize, Clone, Debug, Default)]
pub struct VersionPurge {
    pub versions_removed: u64,
    /// Files that lost at least one version.
    pub files_changed: u64,
    /// Files left alone because they have an unresolved version conflict.
    pub conflicts: Vec<Id>,
}

#[derive(Serialize, Clone, Debug)]
pub struct DeviceInfo {
    pub id: Id,
    pub name: String,
    pub first_seen_ms: u64,
    pub last_seen_ms: u64,
    pub this_device: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RestoreTarget {
    Original,
    Folder(Id),
}

impl Vault {
    // ----- browsing -----

    pub fn stat(&self, node: Id) -> Result<NodeInfo> {
        let view = self.view();
        self.with_state(|s| Self::node_info(s, &view, node)).ok_or_else(|| Error::NotFound(format!("node {node}")))
    }

    /// Lists the active children of a folder, folders first, then by name.
    pub fn list(&self, folder: Id) -> Result<Vec<NodeInfo>> {
        let view = self.view();
        if !view.is_active(&folder) || !self.is_folder(folder) {
            return Err(Error::NotFound(format!("folder {folder}")));
        }
        Ok(self.children_infos(&view, folder, Eff::is_active))
    }

    /// Size of the current versions of the active files in `nodes` and, for folders, in all they contain. A file is counted
    /// once, even if a folder that contains it is also in `nodes`.
    pub fn total_size(&self, nodes: &[Id]) -> u64 {
        let view = self.view();
        let mut seen = HashSet::new();
        let mut pending = nodes.to_vec();
        self.with_state(|s| {
            let mut total = 0u64;
            while let Some(id) = pending.pop() {
                if !view.is_active(&id) || !seen.insert(id) {
                    continue;
                }
                let size = current_version(s, id).and_then(|v| s.versions.get(&(id, v))).map_or(0, |r| r.size);
                total = total.saturating_add(size);
                pending.extend(view.children.get(&id).into_iter().flatten());
            }
            total
        })
    }

    /// Lists the content of a folder that is in the recycle bin.
    pub fn list_trashed_folder(&self, folder: Id) -> Result<Vec<NodeInfo>> {
        let view = self.view();
        if !matches!(view.eff.get(&folder), Some(Eff::Trashed { .. })) {
            return Err(Error::NotFound(format!("trashed folder {folder}")));
        }
        Ok(self.children_infos(&view, folder, |e| !e.is_purged()))
    }

    fn children_infos(&self, view: &View, folder: Id, keep: impl Fn(&Eff) -> bool) -> Vec<NodeInfo> {
        let mut out: Vec<NodeInfo> = self.with_state(|s| {
            view.children
                .get(&folder)
                .map_or_default(|c| c.iter().filter(|c| view.eff.get(c).is_some_and(&keep)).filter_map(|c| Self::node_info(s, view, *c)).collect())
        });
        out.sort_by(|a, b| (a.kind != "folder").cmp(&(b.kind != "folder")).then_with(|| name_key(&a.name).cmp(&name_key(&b.name))).then(a.id.cmp(&b.id)));
        out
    }

    pub(crate) fn is_folder(&self, id: Id) -> bool {
        id.is_zero() || self.with_state(|s| s.nodes.get(&id).is_some_and(|n| n.kind == Some(KIND_FOLDER)))
    }

    pub fn resolve_path(&self, path: &str) -> Result<Id> {
        let mut cur = Id::ZERO;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            let key = name_key(seg);
            cur = self.find_child(cur, &key).map(|x| x.0).ok_or_else(|| Error::NotFound(path.to_string()))?;
        }
        Ok(cur)
    }

    /// Display path of a node ("/a/b/c.txt").
    pub fn path_of(&self, node: Id) -> String {
        let view = self.view();
        Self::path_in(&view, node)
    }

    fn path_in(view: &View, node: Id) -> String {
        if node.is_zero() {
            return "/".into();
        }
        let mut parts = vec![view.display.get(&node).cloned().unwrap_or_default()];
        for a in view.ancestors(&node) {
            if a.is_zero() {
                break;
            }
            parts.push(view.display.get(&a).cloned().unwrap_or_default());
        }
        parts.reverse();
        format!("/{}", parts.join("/"))
    }

    /// The path an item was stored at, whatever happened to its folders since.
    fn stored_path(s: &State, node: Id) -> String {
        let mut parts = Vec::new();
        let mut cur = node;
        while let Some(p) = s.nodes.get(&cur).and_then(|n| n.placement.as_ref())
            && parts.len() < 1000
        {
            parts.push(crate::view::safe_name(&p.name));
            cur = p.parent;
        }
        parts.reverse();
        format!("/{}", parts.join("/"))
    }

    /// Case- and accent-insensitive search on names of active nodes: those that contain `query` or, if it has a `*` (any
    /// text) or a `?` (any character), those that it matches as a whole.
    pub fn search(&self, query: &str, limit: usize) -> Vec<(NodeInfo, String)> {
        let pattern = NamePattern::new(query);
        let view = self.view();
        let mut out: Vec<(NodeInfo, String)> = self
            .with_state(|s| {
                view.eff
                    .iter()
                    .filter(|(_, e)| e.is_active())
                    .filter(|(id, _)| view.display.get(id).is_some_and(|d| pattern.matches(d)))
                    .filter_map(|(id, _)| Self::node_info(s, &view, *id))
                    .collect::<Vec<_>>()
            })
            .into_iter()
            .map(|i| {
                let p = Self::path_in(&view, i.id);
                (i, p)
            })
            .collect();
        out.sort_by(|a, b| a.1.cmp(&b.1));
        out.truncate(limit);
        out
    }

    /// The active files with a version conflict, wherever they are, with their paths, by path.
    pub fn version_conflicts(&self) -> Vec<(NodeInfo, String)> {
        let view = self.view();
        let mut out: Vec<(NodeInfo, String)> = self.with_state(|s| {
            let conflicts = view.flags.iter().filter(|(id, f)| **f & crate::view::FLAG_VERSION_CONFLICT != 0 && view.is_active(id));
            conflicts.filter_map(|(id, _)| Some((Self::node_info(s, &view, *id)?, Self::path_in(&view, *id)))).collect()
        });
        out.sort_by(|a, b| a.1.cmp(&b.1));
        out
    }

    // ----- tree operations -----

    fn check_active_folder(&self, view: &View, folder: Id) -> Result<()> {
        if view.is_active(&folder) && self.is_folder(folder) { Ok(()) } else { Err(Error::NotFound(format!("folder {folder}"))) }
    }

    fn check_active(view: &View, node: Id) -> Result<()> {
        if !node.is_zero() && view.is_active(&node) { Ok(()) } else { Err(Error::NotFound(format!("node {node}"))) }
    }

    pub async fn create_folder(&self, parent: Id, name: &str) -> Result<Id> {
        self.rejoin_if_needed().await?;
        let mut b = self.batch();
        let key = name_key(&normalize_name(name)?);
        if self.find_child(parent, &key).is_some() {
            return Err(Error::NameConflict(name.to_string()));
        }
        let id = b.create_folder(parent, name)?;
        b.commit().await?;
        Ok(id)
    }

    /// Creates every missing folder of a path and returns the last one.
    pub async fn mkdir_p(&self, path: &str) -> Result<Id> {
        self.rejoin_if_needed().await?;
        let mut b = self.batch();
        let mut cur = Id::ZERO;
        for seg in path.split('/').filter(|s| !s.is_empty()) {
            cur = b.create_folder(cur, seg)?;
        }
        b.commit().await?;
        Ok(cur)
    }

    pub async fn rename(&self, node: Id, new_name: &str) -> Result<()> {
        self.rejoin_if_needed().await?;
        let view = self.view();
        let parent = view.parent.get(&node).copied().ok_or_else(|| Error::NotFound(format!("node {node}")))?;
        self.move_node(node, parent, Some(new_name)).await
    }

    pub async fn move_node(&self, node: Id, new_parent: Id, new_name: Option<&str>) -> Result<()> {
        self.rejoin_if_needed().await?;
        let view = self.view();
        Self::check_active(&view, node)?;
        self.check_active_folder(&view, new_parent)?;
        if node == new_parent || view.ancestors(&new_parent).contains(&node) {
            return Err(Error::InvalidArgument("cannot move a folder into itself".into()));
        }
        let name = match new_name {
            Some(n) => normalize_name(n)?,
            None => display_of(&view, &node)?,
        };
        if let Some((other, _)) = self.find_child(new_parent, &name_key(&name))
            && other != node
        {
            return Err(Error::NameConflict(name));
        }
        self.publish(vec![Op::SetPlacement { node, parent: new_parent, name, ts: self.next_ts() }]).await
    }

    /// Copies a file or folder tree (current versions only; no data is uploaded).
    pub async fn copy(&self, node: Id, dest_parent: Id, new_name: Option<&str>) -> Result<Id> {
        self.rejoin_if_needed().await?;
        let view = self.view();
        Self::check_active(&view, node)?;
        self.check_active_folder(&view, dest_parent)?;
        if node == dest_parent || view.ancestors(&dest_parent).contains(&node) {
            return Err(Error::InvalidArgument("cannot copy a folder into itself".into()));
        }
        let name = match new_name {
            Some(n) => normalize_name(n)?,
            None => display_of(&view, &node)?,
        };
        if self.find_child(dest_parent, &name_key(&name)).is_some() {
            return Err(Error::NameConflict(name));
        }
        let mut ops = Vec::new();
        let new_id = self.with_state(|s| self.copy_ops(s, &view, node, dest_parent, name, &mut ops))?;
        self.publish_references(ops).await?;
        Ok(new_id)
    }

    /// Copies `node` into `dest_parent`, adding " (1)", " (2)"… to the name when it is taken (like keep-both uploads).
    pub async fn copy_keep_both(&self, node: Id, dest_parent: Id) -> Result<Id> {
        self.rejoin_if_needed().await?;
        let view = self.view();
        Self::check_active(&view, node)?;
        let name = view.display.get(&node).cloned().ok_or_else(|| Error::NotFound(node.to_hex()))?;
        if self.find_child(dest_parent, &name_key(&name)).is_none() {
            return self.copy(node, dest_parent, None).await;
        }
        let is_file = self.with_state(|s| s.nodes.get(&node).and_then(|n| n.kind)) == Some(KIND_FILE);
        let free = (1..=u32::MAX)
            .map(|i| numbered_name(&name, is_file, "", i))
            .find(|n| self.find_child(dest_parent, &name_key(n)).is_none())
            .ok_or_else(|| Error::NameConflict(name.clone()))?;
        self.copy(node, dest_parent, Some(&free)).await
    }

    fn copy_ops(&self, s: &State, view: &View, node: Id, parent: Id, name: String, ops: &mut Vec<Op>) -> Result<Id> {
        let missing = || Error::NotFound(format!("node {node}"));
        let n = s.nodes.get(&node).ok_or_else(missing)?;
        let kind = n.kind.ok_or_else(missing)?;
        let id = Id::random();
        let ts = self.next_ts();
        let attrs = n.attrs.as_ref().map_or_default(|a| a.attrs.clone());
        ops.push(Op::CreateNode { node: id, kind, parent, name, attrs, ts });
        if kind == KIND_FILE {
            if let Some(r) = current_version(s, node).and_then(|v| s.versions.get(&(node, v))) {
                let mut r = r.clone();
                r.created = Some(ts);
                r.based_on = None;
                r.acked = None;
                ops.push(Op::AddVersion { node: id, version: Id::random(), record: r, make_current: true, ts });
            }
        } else if let Some(children) = view.children.get(&node) {
            for c in children.iter().filter(|c| view.is_active(c)) {
                let name = view.display.get(c).cloned().ok_or_else(|| Error::NotFound(format!("node {c}")))?;
                self.copy_ops(s, view, *c, id, name, ops)?;
            }
        }
        Ok(id)
    }

    pub async fn set_attrs(&self, node: Id, attrs: Attrs) -> Result<()> {
        self.publish(vec![Op::SetAttrs { node, attrs, ts: self.next_ts() }]).await
    }

    // ----- recycle bin -----

    pub async fn trash(&self, nodes: &[Id]) -> Result<()> {
        self.rejoin_if_needed().await?;
        let view = self.view();
        let mut ops = Vec::new();
        for n in nodes {
            Self::check_active(&view, *n)?;
            let (size, count) = self.with_state(|s| subtree_size(s, &view, *n));
            let info = TrashInfo {
                original_parent: parent_of(&view, n)?,
                original_name: display_of(&view, n)?,
                path_hint: Self::path_in(&view, *n),
                size_estimate: size,
                item_count: count,
            };
            ops.push(Op::SetLifecycle { node: *n, lifecycle: Lifecycle::Trashed(self.next_ts(), Box::new(info)) });
        }
        self.publish(ops).await
    }

    /// Top-level items of the recycle bin, newest first.
    pub fn list_trash(&self) -> Vec<TrashItem> {
        let view = self.view();
        let mut out: Vec<TrashItem> = self.with_dates(|s, dates| {
            view.eff
                .iter()
                .filter(|(id, e)| matches!(e, Eff::Trashed { explicit: true }) && view.parent.get(id).is_some_and(|p| view.is_active(p)))
                .filter_map(|(id, _)| {
                    let n = s.nodes.get(id)?;
                    let (original_parent, original_name) = (*view.parent.get(id)?, view.display.get(id)?);
                    let unknown = || TrashInfo { original_parent, original_name: original_name.clone(), ..Default::default() };
                    let rescued = view.rescued.get(id);
                    let (ts, info) = match (n.effective_lifecycle(), rescued) {
                        (Some(Lifecycle::Trashed(ts, info)), _) => (*ts, info.as_ref().clone()),
                        (Some(Lifecycle::Purged(ts, _)), _) | (_, Some(ts)) => (*ts, unknown()),
                        _ => return None,
                    };
                    Some(TrashItem {
                        id: *id,
                        kind: if n.kind == Some(KIND_FOLDER) { "folder" } else { "file" },
                        name: view.display.get(id).cloned().unwrap_or_default(),
                        original_parent: info.original_parent,
                        original_path: if !info.path_hint.is_empty() {
                            info.path_hint.clone()
                        } else if rescued.is_some() {
                            Self::stored_path(s, *id)
                        } else {
                            Self::path_in(&view, *id)
                        },
                        trashed_ms: dates.when(ts),
                        trashed_by: device_label(s, &ts.device),
                        size_estimate: info.size_estimate,
                        item_count: info.item_count,
                    })
                })
                .collect()
        });
        out.sort_by(|a, b| b.trashed_ms.cmp(&a.trashed_ms).then(a.id.cmp(&b.id)));
        out
    }

    pub async fn restore(&self, node: Id, target: RestoreTarget) -> Result<()> {
        self.rejoin_if_needed().await?;
        let view = self.view();
        let eff = view.eff.get(&node).copied().ok_or_else(|| Error::NotFound(format!("node {node}")))?;
        if !matches!(eff, Eff::Trashed { .. }) {
            return Err(Error::InvalidArgument("item is not in the recycle bin".into()));
        }
        let own_trashed = matches!(view.own.get(&node), Some(Eff::Trashed { .. }));
        let parent = match target {
            RestoreTarget::Folder(f) => f,
            RestoreTarget::Original => {
                let p = parent_of(&view, &node)?;
                if !view.is_active(&p) {
                    return Err(Error::NotFound("the original folder no longer exists".into()));
                }
                p
            }
        };
        self.check_active_folder(&view, parent)?;
        let mut ops = Vec::new();
        let name = display_of(&view, &node)?;
        let is_file = self.with_state(|s| s.nodes.get(&node).is_some_and(|n| n.kind == Some(KIND_FILE)));
        let final_name = if self.find_child(parent, &name_key(&name)).is_some() {
            (1..=u32::MAX)
                .map(|i| numbered_name(&name, is_file, "restored", i))
                .find(|n| self.find_child(parent, &name_key(n)).is_none())
                .ok_or_else(|| Error::NameConflict(name.clone()))?
        } else {
            name.clone()
        };
        // The folder of a rescued item is gone for good: the item needs a new place even when it is shown at the root.
        if Some(&parent) != view.parent.get(&node) || final_name != name || view.rescued.contains_key(&node) {
            ops.push(Op::SetPlacement { node, parent, name: final_name, ts: self.next_ts() });
        }
        if own_trashed {
            ops.push(Op::SetLifecycle { node, lifecycle: Lifecycle::Active(self.next_ts()) });
        }
        self.publish(ops).await
    }

    /// Permanently deletes items that are in the recycle bin.
    pub async fn purge(&self, nodes: &[Id]) -> Result<()> {
        self.rejoin_if_needed().await?;
        let view = self.view();
        let mut ops = Vec::new();
        for n in nodes {
            if !matches!(view.eff.get(n), Some(Eff::Trashed { .. })) {
                return Err(Error::InvalidArgument("only items in the recycle bin can be deleted permanently".into()));
            }
            // Only what this device sees is deleted: a concurrent restore wins (spec 06 §3.2).
            let observed = self.with_state(|s| s.nodes.get(n).and_then(|n| n.purge_observation())).unwrap_or_default();
            ops.push(Op::SetLifecycle { node: *n, lifecycle: Lifecycle::Purged(self.next_ts(), Some(observed)) });
        }
        self.publish(ops).await
    }

    pub async fn empty_trash(&self) -> Result<usize> {
        self.rejoin_if_needed().await?;
        let items: Vec<Id> = self.list_trash().iter().map(|t| t.id).collect();
        if items.is_empty() {
            return Ok(0);
        }
        self.purge(&items).await?;
        Ok(items.len())
    }

    // ----- versions -----

    pub fn versions(&self, node: Id) -> Result<Vec<VersionInfo>> {
        self.with_dates(|s, dates| {
            let n = s.nodes.get(&node).filter(|n| n.kind == Some(KIND_FILE)).ok_or_else(|| Error::NotFound(format!("file {node}")))?;
            let _ = n;
            let cur = current_version(s, node);
            let conflicts = conflicting_versions(s, node);
            let mut recs: Vec<(Id, &crate::state::VersionRecord)> = s.versions_of(node).filter(|(_, r)| r.removed.is_none() && r.content.is_some()).collect();
            recs.sort_by(|a, b| b.1.created.cmp(&a.1.created).then(b.0.cmp(&a.0)));
            let out: Vec<VersionInfo> = recs
                .into_iter()
                .map(|(v, r)| {
                    let c = r.created.unwrap_or_default();
                    VersionInfo {
                        id: v,
                        size: r.size,
                        mtime: r.mtime,
                        created_ms: dates.when(c),
                        device: c.device,
                        device_name: device_label(s, &c.device),
                        current: Some(v) == cur,
                        conflict: conflicts.contains(&v),
                    }
                })
                .collect();
            Ok(out)
        })
    }

    pub async fn restore_version(&self, node: Id, version: Id) -> Result<Id> {
        self.rejoin_if_needed().await?;
        let (record, cur) = self.with_state(|s| {
            let r = s
                .versions
                .get(&(node, version))
                .filter(|r| r.removed.is_none() && r.content.is_some())
                .cloned()
                .ok_or_else(|| Error::NotFound(format!("version {version}")))?;
            Ok::<_, Error>((r, current_version(s, node)))
        })?;
        let ts = self.next_ts();
        let new_version = Id::random();
        let rec = crate::state::VersionRecord { created: Some(ts), based_on: cur, removed: None, acked: None, ..record };
        let ops = vec![Op::AddVersion { node, version: new_version, record: rec, make_current: true, ts }];
        self.publish_references(ops).await?;
        Ok(new_version)
    }

    pub async fn delete_version(&self, node: Id, version: Id) -> Result<()> {
        self.rejoin_if_needed().await?;
        if self.with_state(|s| current_version(s, node)) == Some(version) {
            return Err(Error::InvalidArgument("the current version cannot be deleted".into()));
        }
        self.publish(vec![Op::RemoveVersion { node, version, ts: self.next_ts() }]).await
    }

    /// Permanently deletes the old versions of files, and of every file below folders, except the newest ones.
    /// `max_versions` includes the current version, which is always kept, like the `versions.max_count` setting.
    ///
    /// Items in the recycle bin are not touched. Neither are files with an unresolved version conflict: one of their
    /// "old" versions is an edit of another device that nobody has looked at yet.
    pub async fn purge_versions(&self, nodes: &[Id], max_versions: NonZeroU64) -> Result<VersionPurge> {
        self.rejoin_if_needed().await?;
        // The versions to remove are chosen on the state the change applies to: no upload or sync in between.
        let _listing = self.lock_listing().await?;
        let _c = self.inner.commit_lock.lock().await;
        let _s = self.inner.sync_lock.lock().await;
        let view = self.view();
        for n in nodes.iter().filter(|n| !n.is_zero()) {
            Self::check_active(&view, *n)?;
        }
        let keep_old = usize::try_from(max_versions.get()).unwrap_or(usize::MAX).saturating_sub(1);
        let mut out = VersionPurge::default();
        let ops = self.with_state(|s| {
            let mut ops = Vec::new();
            // A file can be given twice, or be inside a folder that is given too.
            let mut seen = HashSet::new();
            let mut stack = nodes.to_vec();
            while let Some(node) = stack.pop() {
                if !seen.insert(node) {
                    continue;
                }
                if let Some(c) = view.children.get(&node) {
                    stack.extend(c.iter().filter(|c| view.is_active(c)));
                }
                if s.nodes.get(&node).is_none_or(|n| n.kind != Some(KIND_FILE)) {
                    continue;
                }
                if !conflicting_versions(s, node).is_empty() {
                    out.conflicts.push(node);
                    continue;
                }
                let Some(cur) = current_version(s, node) else { continue };
                let mut old: Vec<_> =
                    s.versions_of(node).filter(|(v, r)| *v != cur && r.removed.is_none() && r.content.is_some()).map(|(v, r)| (r.created, v)).collect();
                old.sort_by(|a, b| b.cmp(a));
                let before = ops.len();
                ops.extend(old.into_iter().skip(keep_old).map(|(_, version)| Op::RemoveVersion { node, version, ts: self.next_ts() }));
                if ops.len() > before {
                    out.files_changed = out.files_changed.saturating_add(1);
                }
            }
            ops
        });
        out.versions_removed = u64::try_from(ops.len()).unwrap_or(u64::MAX);
        self.publish_locked(ops).await?;
        Ok(out)
    }

    /// Makes `keep` the current version and acknowledges the conflicting versions.
    pub async fn resolve_conflict(&self, node: Id, keep: Id) -> Result<()> {
        self.rejoin_if_needed().await?;
        let _listing = self.lock_listing().await?;
        let _c = self.inner.commit_lock.lock().await;
        let _s = self.inner.sync_lock.lock().await;
        let (cur, conflicts) = self.with_state(|s| (current_version(s, node), version_conflicts(s, node)));
        if conflicts.tips.is_empty() || (cur != Some(keep) && !conflicts.tips.contains(&keep)) {
            return Err(Error::InvalidArgument("the version is not part of an unresolved conflict".into()));
        }
        let mut ops = Vec::new();
        if cur != Some(keep) {
            let r = self
                .with_state(|s| s.versions.get(&(node, keep)).filter(|r| r.removed.is_none() && r.content.is_some()).cloned())
                .ok_or_else(|| Error::NotFound(format!("version {keep}")))?;
            let ts = self.next_ts();
            ops.push(Op::AddVersion {
                node,
                version: Id::random(),
                record: crate::state::VersionRecord { created: Some(ts), based_on: cur, removed: None, acked: None, ..r },
                make_current: true,
                ts,
            });
        }
        // `keep` too: it stays in the history, next to the new version with its content. And every version of the
        // conflicting branches, not only the last one: the others would show up when retention removes it.
        for v in conflicts.branches {
            ops.push(Op::AckConflict { node, version: v, ts: self.next_ts() });
        }
        self.check_references(&ops).await?;
        self.publish_locked(ops).await
    }

    // ----- settings, devices, label -----

    pub fn settings(&self) -> Vec<(String, SettingValue)> {
        // Effective values: what the log set, else the default.
        self.with_state(|s| {
            let mut out: Vec<(String, SettingValue)> =
                crate::state::setting_defaults().into_iter().filter(|(k, _)| !s.settings.contains_key(*k)).map(|(k, v)| (k.to_string(), v)).collect();
            out.extend(s.settings.keys().filter(|k| !super::keys::is_slot_check(k)).filter_map(|k| s.setting(k).map(|v| (k.clone(), v))));
            out.sort_by(|a, b| a.0.cmp(&b.0));
            out
        })
    }

    pub fn setting(&self, key: &str) -> Option<SettingValue> {
        self.with_state(|s| s.setting(key))
    }

    pub async fn set_setting(&self, key: &str, value: SettingValue) -> Result<()> {
        let value = validate_setting(key, value)?;
        self.publish(vec![self.setting_op(key, value)]).await
    }

    pub fn display_name(&self) -> String {
        self.with_state(|s| s.setting_text("vault.display_name").unwrap_or("").to_string())
    }

    pub fn devices(&self) -> Vec<DeviceInfo> {
        self.with_state(|s| {
            let mut out: Vec<DeviceInfo> = s
                .devices
                .iter()
                .filter(|(_, d)| d.forgotten.is_none())
                .map(|(id, d)| DeviceInfo {
                    id: *id,
                    name: device_label(s, id),
                    first_seen_ms: d.first_seen.map_or(0, |t| t.ms()),
                    last_seen_ms: d.last_seen.map_or(0, |t| t.ms()),
                    this_device: *id == self.inner.device_id,
                })
                .collect();
            out.sort_by_key(|d| std::cmp::Reverse(d.last_seen_ms));
            out
        })
    }

    pub async fn forget_device(&self, device: Id) -> Result<()> {
        if device == self.inner.device_id {
            return Err(Error::InvalidArgument("cannot forget this device".into()));
        }
        self.publish(vec![Op::ForgetDevice { device, ts: self.next_ts() }]).await
    }

    /// Sets or removes the optional plaintext public label (add-then-remove).
    pub async fn set_public_label(&self, label: Option<&str>) -> Result<()> {
        if let Some(d) = self.begin_direct().await? {
            let r = Box::pin(d.set_public_label(label)).await;
            Box::pin(self.end_direct(&d)).await;
            return r;
        }
        self.ensure_writable()?;
        let backend = &self.inner.backend;
        let old: Vec<String> = backend.list(PREFIX_LABELS).await?.into_iter().map(|(n, _)| n).filter(|n| id_from_name(n).is_some()).collect();
        if let Some(l) = label {
            let l = PublicLabel::validate(l)?;
            let body = super::to_json(&PublicLabel { label: l, updated: self.now_ms() });
            backend.put(&label_name(&Id::random()), body).await?;
        }
        for n in old {
            backend.delete(&n).await?;
        }
        Ok(())
    }
}

fn display_of(view: &View, node: &Id) -> Result<String> {
    view.display.get(node).cloned().ok_or_else(|| Error::NotFound(format!("node {node}")))
}

fn parent_of(view: &View, node: &Id) -> Result<Id> {
    view.parent.get(node).copied().ok_or_else(|| Error::NotFound(format!("node {node}")))
}

fn subtree_size(s: &State, view: &View, node: Id) -> (u64, u64) {
    let mut size = 0;
    let mut count = 0_u64;
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        count = count.saturating_add(1);
        if let Some(r) = current_version(s, n).and_then(|v| s.versions.get(&(n, v))) {
            size = r.size.saturating_add(size);
        }
        if let Some(c) = view.children.get(&n) {
            stack.extend(c.iter().filter(|c| !view.eff.get(c).is_some_and(Eff::is_purged)));
        }
    }
    (size, count)
}

fn fold_for_search(s: &str) -> String {
    use unicode_normalization::UnicodeNormalization;
    let folded = caseless::default_case_fold_str(s);
    // Composed again: `?` is then a whole Korean syllable, not one of its letters.
    folded.nfd().filter(|c| !unicode_normalization::char::is_combining_mark(*c)).nfc().collect()
}

/// What a search looks for in names.
enum NamePattern {
    Contains(String),
    /// With `*` or `?`: the whole name.
    Glob(Vec<char>),
}

impl NamePattern {
    fn new(query: &str) -> Self {
        let q = fold_for_search(query);
        if q.contains(['*', '?']) { Self::Glob(q.chars().collect()) } else { Self::Contains(q) }
    }

    fn matches(&self, name: &str) -> bool {
        let name = fold_for_search(name);
        match self {
            Self::Contains(text) => name.contains(text),
            Self::Glob(pattern) => glob_matches(pattern, &name),
        }
    }
}

/// Only goes back to the last `*`, so that a pattern with many of them stays fast.
fn glob_matches(pattern: &[char], name: &str) -> bool {
    let (mut pattern, mut name) = (pattern, name.chars());
    // What follows the last `*`, and the text that it is tried on next.
    let mut retry = None;
    loop {
        if let Some(('*', rest)) = pattern.split_first() {
            pattern = rest;
            retry = Some((rest, name.clone()));
            continue;
        }
        let next = name.next();
        match (pattern.split_first(), next) {
            (None, None) => return true,
            (Some((p, rest)), Some(c)) if *p == '?' || *p == c => pattern = rest,
            // The name is too short, wherever the last `*` ends.
            (Some(_), None) => return false,
            _ => {
                let Some((rest, from)) = &mut retry else { return false };
                // The `*` takes one more character.
                from.next();
                (pattern, name) = (*rest, from.clone());
            }
        }
    }
}

/// Checks a setting before it is saved, so that what Settings shows is what applies: the engine falls back to the default
/// for a value of another type, and never looks at a key it doesn't know. Returns the value to save.
pub(crate) fn validate_setting(key: &str, value: SettingValue) -> Result<SettingValue> {
    let invalid = |expected: &str| Err(Error::InvalidArgument(format!("{key} must be {expected}")));
    if let Some((min, max)) = setting_limits(key) {
        return match value {
            SettingValue::U64(n) if (min..=max).contains(&n) => Ok(value),
            _ if min == 0 => invalid(&format!("a whole number from 1 to {max}, or 0 for no limit")),
            _ => invalid(&format!("a whole number from {min} to {max}")),
        };
    }
    match key {
        "dedup.enabled" | "compression.enabled" | "writes.verify" => match value {
            SettingValue::Bool(_) => Ok(value),
            _ => invalid("true or false"),
        },
        "compaction.min_live_ratio" => match value {
            SettingValue::F64(r) if (0.0..=MAX_MIN_LIVE_RATIO).contains(&r) => Ok(value),
            SettingValue::U64(0) => Ok(SettingValue::F64(0.0)),
            _ => invalid(&format!("a number from 0 to {MAX_MIN_LIVE_RATIO}")),
        },
        _ if key == "vault.display_name" || key.strip_prefix("slots.").and_then(|k| k.strip_suffix(".label")).is_some_and(|id| Id::from_hex(id).is_some()) => {
            match value {
                SettingValue::Text(_) => Ok(value),
                _ => invalid("a text"),
            }
        }
        _ => Err(Error::InvalidArgument(format!("unknown setting: {key}"))),
    }
}
