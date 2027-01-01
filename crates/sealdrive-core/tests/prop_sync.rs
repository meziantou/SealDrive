//! Property tests for the vault engine and its multi-device sync. proptest generates the operations, which
//! device runs them, when devices sync and how long the simulated sync service delays each object, then
//! shrinks any failure to a short sequence. `PROPTEST_CASES` overrides the number of cases.
//!
//! - `single_device_matches_a_model`: one device at a time, checked after every operation against a simple
//!   in-memory model of the tree and the recycle bin (names, nesting, contents, expected errors).
//! - `devices_converge`: several devices writing concurrently through an eventually consistent store always
//!   end up with the same tree, and a new device reading the vault from scratch sees it too.
//! - `acknowledged_writes_survive`: with nothing deleted for good, every write a device reported as saved is
//!   still readable at the end, whatever the other devices did meanwhile (as a current, older or conflicting
//!   version, possibly in the recycle bin).
//!
//! Random values (IDs, keys) are seeded per case (the test-only `deterministic-random` feature) and operations pick their targets by
//! creation order (model) or by path (devices), so a failing sequence replays, and shrinks, the same way.

#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::unreadable_literal,
    clippy::panic,
    clippy::print_stderr,
    reason = "test code: fails loudly on unexpected values; the regression cases are proptest output, pasted as printed"
)]

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use common::*;
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;
use sealdrive_core::clock::ManualClock;
use sealdrive_core::localstore::{LocalStore, MemoryLocalStore};
use sealdrive_core::state::SettingValue;
use sealdrive_core::storage::{DynBackend, MemoryBackend, SimWorld};
use sealdrive_core::{Error, Id, MaintenanceOptions, OnConflict, RestoreTarget, Vault, WriteOptions};
use unicode_normalization::UnicodeNormalization;

/// `default_cases` unless `PROPTEST_CASES` is set. Failing cases are saved next to this file
/// (`<file>.proptest-regressions`, to commit) and replayed first on the next runs.
fn config(default_cases: u32) -> ProptestConfig {
    let mut c = ProptestConfig { failure_persistence: Some(Box::new(FileFailurePersistence::WithSource("proptest-regressions"))), ..ProptestConfig::default() };
    if std::env::var_os("PROPTEST_CASES").is_none() {
        c.cases = default_cases;
    }
    c
}

/// `SD_TRACE=1` prints every event of the multi-device tests and its result (to read a shrunk failure).
fn trace() -> bool {
    std::env::var_os("SD_TRACE").is_some()
}

/// Runs a case on this thread, with every random value derived from `seed` so that it replays exactly.
fn run_case<F: Future>(seed: u64, f: F) -> F::Output {
    sealdrive_core::crypto::seed_random_for_tests(Some(seed));
    let out = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("build test runtime").block_on(f);
    sealdrive_core::crypto::seed_random_for_tests(None);
    out
}

/// Names that collide within a folder: case-insensitively ("a" and "A", "Doc.txt" and "doc.TXT") and after
/// Unicode normalization (a precomposed "é" and "e" followed by a combining accent).
const NAMES: &[&str] = &["a", "A", "b", "\u{e9}", "e\u{301}", "Doc.txt", "doc.TXT", "x y"];

/// What the vault stores and shows for a name (NFC).
fn display(name: &str) -> String {
    name.nfc().collect()
}

/// When two names collide (same folder).
fn key(name: &str) -> String {
    display(name).to_lowercase()
}

// ----- generated operations -----

/// Picks one item of a list: the list's position at the fraction `p / 2^64` (shrinks towards the first item).
type Pick = u64;

fn at(len: usize, p: Pick) -> usize {
    ((len as u128 * u128::from(p)) >> 64) as usize
}

fn pick<T: Copy>(items: &[T], p: Pick) -> T {
    items[at(items.len(), p)]
}

#[derive(Clone, Debug)]
enum Act {
    Mkdir { parent: Pick, name: usize },
    Write { parent: Pick, name: usize, seed: u8, len: usize, mode: OnConflict },
    Rename { node: Pick, name: usize },
    Move { node: Pick, parent: Pick },
    Copy { node: Pick, parent: Pick, name: usize },
    Trash { node: Pick },
    Restore { item: Pick },
    Purge { item: Pick },
    Checkpoint { force: bool },
}

fn content_len() -> impl Strategy<Value = usize> {
    // Mostly small files (stored in the log), sometimes several chunks (stored in packs).
    prop_oneof![3 => 0usize..2_000, 1 => 2_000usize..40_000]
}

fn mode() -> impl Strategy<Value = OnConflict> {
    prop_oneof![Just(OnConflict::Fail), Just(OnConflict::NewVersion), Just(OnConflict::KeepBoth), Just(OnConflict::Skip)]
}

fn act() -> impl Strategy<Value = Act> {
    let name = 0..NAMES.len();
    prop_oneof![
        3 => (any::<Pick>(), name.clone()).prop_map(|(parent, name)| Act::Mkdir { parent, name }),
        5 => (any::<Pick>(), name.clone(), any::<u8>(), content_len(), mode())
            .prop_map(|(parent, name, seed, len, mode)| Act::Write { parent, name, seed, len, mode }),
        2 => (any::<Pick>(), name.clone()).prop_map(|(node, name)| Act::Rename { node, name }),
        2 => (any::<Pick>(), any::<Pick>()).prop_map(|(node, parent)| Act::Move { node, parent }),
        1 => (any::<Pick>(), any::<Pick>(), name).prop_map(|(node, parent, name)| Act::Copy { node, parent, name }),
        2 => any::<Pick>().prop_map(|node| Act::Trash { node }),
        1 => any::<Pick>().prop_map(|item| Act::Restore { item }),
        1 => any::<Pick>().prop_map(|item| Act::Purge { item }),
        1 => any::<bool>().prop_map(|force| Act::Checkpoint { force }),
    ]
}

/// Single device: an operation, a maintenance run a day later, or closing and reopening the vault (as the
/// same device, or as a new one).
#[derive(Clone, Debug)]
enum Step {
    Do(Act),
    Maintenance,
    Reopen { new_device: bool },
}

fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
        12 => act().prop_map(Step::Do),
        1 => Just(Step::Maintenance),
        1 => any::<bool>().prop_map(|new_device| Step::Reopen { new_device }),
    ]
}

/// Several devices: an operation on one of them, a sync, time passing (objects written by a device reach the
/// others after a random delay), or a maintenance run.
#[derive(Clone, Debug)]
enum Event {
    Do { device: Pick, act: Act },
    Sync { device: Pick },
    Wait { ms: u64 },
    Maintenance { device: Pick },
}

fn event() -> impl Strategy<Value = Event> {
    prop_oneof![
        8 => (any::<Pick>(), act()).prop_map(|(device, act)| Event::Do { device, act }),
        4 => any::<Pick>().prop_map(|device| Event::Sync { device }),
        2 => (0u64..90_000).prop_map(|ms| Event::Wait { ms }),
        1 => any::<Pick>().prop_map(|device| Event::Maintenance { device }),
    ]
}

// ----- snapshots -----

/// The visible tree (path, ID, content) and the recycle bin, sorted.
#[derive(Debug, PartialEq, Eq)]
struct Snapshot {
    tree: Vec<String>,
    trash: Vec<String>,
}

async fn snapshot(v: &Vault) -> Snapshot {
    let mut tree = Vec::new();
    let mut stack = vec![(Id::ZERO, String::new())];
    while let Some((folder, path)) = stack.pop() {
        for c in v.list(folder).expect("list entries") {
            let p = format!("{path}/{}", c.name);
            if c.kind == "folder" {
                tree.push(format!("D {p} {}", c.id));
                stack.push((c.id, p));
            } else {
                let content = v.read_file(c.id, None).await.map_or_else(|e| format!("ERR {e}"), |d| hash(&d));
                tree.push(format!("F {p} {} {content}", c.id));
            }
        }
    }
    tree.sort();
    let mut trash: Vec<String> = v.list_trash().iter().map(|t| format!("{} {} {}", t.kind, t.name, t.id)).collect();
    trash.sort();
    Snapshot { tree, trash }
}

// ----- the model -----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Own {
    Active,
    Trashed,
    Purged,
}

#[derive(Clone, Debug)]
struct MNode {
    parent: Id,
    name: String,
    folder: bool,
    content: Vec<u8>,
    own: Own,
}

#[derive(Default)]
struct Model {
    nodes: BTreeMap<Id, MNode>,
    /// Node IDs in creation order: operations pick their targets in this order, which does not depend on the
    /// random IDs.
    order: Vec<Id>,
}

impl Model {
    /// Effective state: purged if the node or a folder above it is purged, else trashed if one of them is.
    fn state(&self, id: Id) -> Own {
        let (mut cur, mut trashed) = (id, false);
        while !cur.is_zero() {
            let n = &self.nodes[&cur];
            match n.own {
                Own::Purged => return Own::Purged,
                Own::Trashed => trashed = true,
                Own::Active => {}
            }
            cur = n.parent;
        }
        if trashed { Own::Trashed } else { Own::Active }
    }

    fn active(&self, id: Id) -> bool {
        id.is_zero() || self.state(id) == Own::Active
    }

    /// The active child of `parent` whose name collides with `name`.
    fn child(&self, parent: Id, name: &str) -> Option<Id> {
        let k = key(name);
        self.nodes.iter().find(|(id, n)| n.parent == parent && key(&n.name) == k && self.active(**id)).map(|(id, _)| *id)
    }

    fn insert(&mut self, id: Id, node: MNode) {
        assert!(self.nodes.insert(id, node).is_none(), "{id} reused");
        self.order.push(id);
    }

    fn active_folders(&self) -> Vec<Id> {
        std::iter::once(Id::ZERO).chain(self.order.iter().copied().filter(|id| self.nodes[id].folder && self.active(*id))).collect()
    }

    fn active_nodes(&self) -> Vec<Id> {
        self.order.iter().copied().filter(|id| self.active(*id)).collect()
    }

    /// Whether `a` is `b` or a folder above it.
    fn contains(&self, a: Id, b: Id) -> bool {
        let mut cur = b;
        loop {
            if cur == a {
                return true;
            }
            if cur.is_zero() {
                return false;
            }
            cur = self.nodes[&cur].parent;
        }
    }

    /// Recycle bin: items deleted explicitly whose folder is still active.
    fn trash(&self) -> Vec<Id> {
        self.order.iter().copied().filter(|id| self.nodes[id].own == Own::Trashed && self.active(self.nodes[id].parent)).collect()
    }

    fn snapshot(&self) -> Snapshot {
        let path = |mut id: Id| {
            let mut parts = Vec::new();
            while !id.is_zero() {
                parts.push(self.nodes[&id].name.as_str());
                id = self.nodes[&id].parent;
            }
            parts.reverse();
            format!("/{}", parts.join("/"))
        };
        let mut tree: Vec<String> = self
            .active_nodes()
            .into_iter()
            .map(|id| {
                let n = &self.nodes[&id];
                if n.folder { format!("D {} {id}", path(id)) } else { format!("F {} {id} {}", path(id), hash(&n.content)) }
            })
            .collect();
        tree.sort();
        let mut trash: Vec<String> = self
            .trash()
            .into_iter()
            .map(|id| {
                let n = &self.nodes[&id];
                format!("{} {} {id}", if n.folder { "folder" } else { "file" }, n.name)
            })
            .collect();
        trash.sort();
        Snapshot { tree, trash }
    }

    /// Records a copy of the model node `src` made by the vault as `dst` (walking the vault's copy to learn the
    /// IDs of the copied children).
    fn record_copy(&mut self, v: &Vault, src: Id, dst: Id, parent: Id, name: String) {
        let s = self.nodes[&src].clone();
        self.insert(dst, MNode { parent, name, folder: s.folder, content: s.content.clone(), own: Own::Active });
        if s.folder {
            let copied = v.list(dst).expect("list entries");
            let originals: Vec<Id> = self.order.iter().copied().filter(|id| self.nodes[id].parent == src && self.active(*id)).collect();
            assert_eq!(copied.len(), originals.len(), "copy of {src} has {} children, expected {}", copied.len(), originals.len());
            for o in originals {
                let name = self.nodes[&o].name.clone();
                let c = copied.iter().find(|c| c.name == name).unwrap_or_else(|| panic!("{name} missing from the copy"));
                self.record_copy(v, o, c.id, dst, name);
            }
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Outcome {
    Ok,
    NameConflict,
    InvalidArgument,
}

fn outcome<T>(r: &Result<T, Error>) -> Outcome {
    match r {
        Ok(_) => Outcome::Ok,
        Err(Error::NameConflict(_)) => Outcome::NameConflict,
        Err(Error::InvalidArgument(_)) => Outcome::InvalidArgument,
        Err(e) => panic!("unexpected error: {e}"),
    }
}

/// Keeps every version and every recycle bin item, whatever the clock says.
async fn keep_everything(v: &Vault) {
    for k in ["trash.retention_days", "versions.max_count", "versions.max_age_days"] {
        v.set_setting(k, SettingValue::U64(0)).await.expect("set vault option");
    }
}

/// Runs one operation on the vault and on the model, and checks that both agree on the outcome.
async fn apply(v: &Vault, m: &mut Model, act: &Act) {
    let folders = m.active_folders();
    let nodes = m.active_nodes();
    match *act {
        Act::Mkdir { parent, name } => {
            let p = pick(&folders, parent);
            let n = NAMES[name];
            let expected = if m.child(p, n).is_some() { Outcome::NameConflict } else { Outcome::Ok };
            let r = v.create_folder(p, n).await;
            assert_eq!(outcome(&r), expected);
            if let Ok(id) = r {
                m.insert(id, MNode { parent: p, name: display(n), folder: true, content: Vec::new(), own: Own::Active });
            }
        }
        Act::Write { parent, name, seed, len, mode } => {
            let p = pick(&folders, parent);
            let n = NAMES[name];
            let content = data(u64::from(seed), len);
            let existing = m.child(p, n);
            let r = v.write_file(p, n, &content, WriteOptions { on_conflict: mode, ..Default::default() }).await;
            match (mode, existing) {
                (_, None) => {
                    m.insert(r.expect("model expects a successful write"), MNode { parent: p, name: display(n), folder: false, content, own: Own::Active });
                }
                (OnConflict::Fail, Some(_)) => assert_eq!(outcome(&r), Outcome::NameConflict),
                (OnConflict::Skip, Some(e)) => assert_eq!(r.expect("model expects a successful write"), e, "skip returns the existing item"),
                (OnConflict::NewVersion, Some(e)) if m.nodes[&e].folder => assert_eq!(outcome(&r), Outcome::NameConflict),
                (OnConflict::NewVersion, Some(e)) => {
                    assert_eq!(r.expect("model expects a successful write"), e, "a new version keeps the file's ID");
                    m.nodes.get_mut(&e).expect("node exists in model").content = content;
                }
                (OnConflict::KeepBoth, Some(_)) => {
                    let id = r.expect("model expects a successful write");
                    let actual = v.stat(id).expect("read node metadata").name;
                    assert!(m.child(p, &actual).is_none(), "keep-both name {actual:?} collides");
                    m.insert(id, MNode { parent: p, name: actual, folder: false, content, own: Own::Active });
                }
            }
        }
        Act::Rename { node, name } if !nodes.is_empty() => {
            let x = pick(&nodes, node);
            let n = NAMES[name];
            let parent = m.nodes[&x].parent;
            let expected = if m.child(parent, n).is_some_and(|o| o != x) { Outcome::NameConflict } else { Outcome::Ok };
            let r = v.rename(x, n).await;
            assert_eq!(outcome(&r), expected);
            if r.is_ok() {
                m.nodes.get_mut(&x).expect("node exists in model").name = display(n);
            }
        }
        Act::Move { node, parent } if !nodes.is_empty() => {
            let x = pick(&nodes, node);
            let q = pick(&folders, parent);
            let expected = if m.contains(x, q) {
                Outcome::InvalidArgument
            } else if m.child(q, &m.nodes[&x].name).is_some_and(|o| o != x) {
                Outcome::NameConflict
            } else {
                Outcome::Ok
            };
            let r = v.move_node(x, q, None).await;
            assert_eq!(outcome(&r), expected);
            if r.is_ok() {
                m.nodes.get_mut(&x).expect("node exists in model").parent = q;
            }
        }
        Act::Copy { node, parent, name } if !nodes.is_empty() => {
            let x = pick(&nodes, node);
            let q = pick(&folders, parent);
            let n = NAMES[name];
            let expected = if m.contains(x, q) {
                Outcome::InvalidArgument
            } else if m.child(q, n).is_some() {
                Outcome::NameConflict
            } else {
                Outcome::Ok
            };
            let r = v.copy(x, q, Some(n)).await;
            assert_eq!(outcome(&r), expected);
            if let Ok(id) = r {
                m.record_copy(v, x, id, q, display(n));
            }
        }
        Act::Trash { node } if !nodes.is_empty() => {
            let x = pick(&nodes, node);
            v.trash(&[x]).await.expect("trash node");
            m.nodes.get_mut(&x).expect("node exists in model").own = Own::Trashed;
        }
        Act::Restore { item } => {
            let items = m.trash();
            if items.is_empty() {
                return;
            }
            let x = pick(&items, item);
            let (parent, name) = (m.nodes[&x].parent, m.nodes[&x].name.clone());
            let taken = m.child(parent, &name).is_some();
            v.restore(x, RestoreTarget::Original).await.expect("restore trashed node");
            let actual = v.stat(x).expect("read node metadata").name;
            if taken {
                assert!(actual.contains("(restored"), "restored as {actual:?} while {name:?} is taken");
                assert!(m.child(parent, &actual).is_none(), "restored name {actual:?} collides");
            } else {
                assert_eq!(actual, name, "restored under another name");
            }
            let n = m.nodes.get_mut(&x).expect("node exists in model");
            n.own = Own::Active;
            n.name = actual;
        }
        Act::Purge { item } => {
            let items = m.trash();
            if items.is_empty() {
                return;
            }
            let x = pick(&items, item);
            v.purge(&[x]).await.expect("purge trashed node");
            m.nodes.get_mut(&x).expect("node exists in model").own = Own::Purged;
        }
        Act::Checkpoint { force } => {
            v.checkpoint(force).await.expect("checkpoint vault");
        }
        // Rename, move, copy or delete with nothing in the vault yet.
        _ => {}
    }
}

async fn single_device(steps: Vec<Step>) {
    let clock = clock();
    let backend: DynBackend = MemoryBackend::new();
    let mut local: Arc<dyn LocalStore> = MemoryLocalStore::new();
    let mut v = Vault::create(backend.clone(), local.clone(), opts("device-0", clock.clone()), create_opts()).await.expect("create vault").vault;
    keep_everything(&v).await;
    let mut m = Model::default();
    let mut devices = 1;
    for (i, s) in steps.iter().enumerate() {
        match s {
            Step::Do(act) => apply(&v, &mut m, act).await,
            Step::Maintenance => {
                clock.advance(days(1));
                v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
            }
            Step::Reopen { new_device } => {
                drop(v);
                if *new_device {
                    local = MemoryLocalStore::new();
                    devices += 1;
                }
                v = open_with(backend.clone(), &format!("device-{}", devices - 1), clock.clone(), local.clone()).await;
            }
        }
        assert_eq!(snapshot(&v).await, m.snapshot(), "after step {i}: {s:?}");
    }
    // A device that has never seen the vault reads the same state from storage.
    let fresh = open(backend, "fresh", clock).await;
    assert_eq!(snapshot(&fresh).await, m.snapshot(), "fresh device");
}

// ----- several devices -----

/// The node and the content of every write a device reported as saved.
type Acked = Vec<(Id, String)>;

/// Runs operations picked from what the device itself sees. Only errors a user can cause with a stale view
/// are allowed: never integrity or storage errors.
async fn apply_on_device(v: &Vault, device: usize, act: &Act, allow_purge: bool, acked: &mut Acked) {
    // Targets in path order (IDs are random: picking by ID would not replay).
    let mut folders = vec![(String::new(), Id::ZERO)];
    let mut nodes = Vec::new();
    let mut stack = vec![(Id::ZERO, String::new())];
    while let Some((f, path)) = stack.pop() {
        for c in v.list(f).unwrap_or_default() {
            let p = format!("{path}/{}", c.name);
            if c.kind == "folder" {
                folders.push((p.clone(), c.id));
                stack.push((c.id, p.clone()));
            }
            nodes.push((p, c.id));
        }
    }
    folders.sort();
    nodes.sort();
    let folders: Vec<Id> = folders.into_iter().map(|x| x.1).collect();
    let nodes: Vec<Id> = nodes.into_iter().map(|x| x.1).collect();
    let mut trash: Vec<(String, String, Id)> = v.list_trash().into_iter().map(|t| (t.original_path, t.name, t.id)).collect();
    trash.sort();
    let trash: Vec<Id> = trash.into_iter().map(|x| x.2).collect();
    let r: Result<(), Error> = match *act {
        Act::Mkdir { parent, name } => v.create_folder(pick(&folders, parent), NAMES[name]).await.map(drop),
        Act::Write { parent, name, seed, len, mode } => {
            let content = data(u64::from(seed), len);
            let r = v.write_file(pick(&folders, parent), NAMES[name], &content, WriteOptions { on_conflict: mode, ..Default::default() }).await;
            // A skipped write returns the existing file, whose content was not written.
            match r {
                Ok(id) if mode != OnConflict::Skip => {
                    acked.push((id, hash(&content)));
                    Ok(())
                }
                r => r.map(drop),
            }
        }
        Act::Rename { node, name } if !nodes.is_empty() => v.rename(pick(&nodes, node), NAMES[name]).await,
        Act::Move { node, parent } if !nodes.is_empty() => v.move_node(pick(&nodes, node), pick(&folders, parent), None).await,
        Act::Copy { node, parent, name } if !nodes.is_empty() => v.copy(pick(&nodes, node), pick(&folders, parent), Some(NAMES[name])).await.map(drop),
        Act::Trash { node } if !nodes.is_empty() => v.trash(&[pick(&nodes, node)]).await,
        Act::Restore { item } if !trash.is_empty() => v.restore(pick(&trash, item), RestoreTarget::Original).await,
        Act::Purge { item } if allow_purge && !trash.is_empty() => v.purge(&[pick(&trash, item)]).await,
        Act::Checkpoint { force } => v.checkpoint(force).await.map(drop),
        _ => Ok(()),
    };
    if trace() {
        eprintln!("  device {device}: {act:?} -> {r:?}");
    }
    if let Err(e) = r {
        assert!(matches!(e, Error::NameConflict(_) | Error::NotFound(_) | Error::InvalidArgument(_) | Error::ContentPending), "{act:?}: unexpected error {e}");
    }
}

/// Runs the events, then lets every object reach every device and checks they all show the same vault, as
/// does a new device. Returns that device and the acknowledged writes.
async fn several_devices(devices: usize, seed: u64, max_delay_ms: u64, partial: bool, events: Vec<Event>, allow_purge: bool) -> (Vault, Acked) {
    let clock: Arc<ManualClock> = clock();
    let world = SimWorld::new(devices, clock.clone(), seed, max_delay_ms, partial);
    let first = Vault::create(world.view(0), MemoryLocalStore::new(), opts("device-0", clock.clone()), create_opts()).await.expect("create vault").vault;
    first.set_setting("gc.grace_days", SettingValue::U64(7)).await.expect("set vault option");
    if !allow_purge {
        keep_everything(&first).await;
    }
    world.propagate_all();
    let mut vs = vec![first];
    for d in 1..devices {
        vs.push(open(world.view(d), &format!("device-{d}"), clock.clone()).await);
    }
    let mut acked = Acked::new();
    for e in &events {
        if trace() && !matches!(e, Event::Do { .. }) {
            eprintln!("{e:?}");
        }
        match e {
            Event::Do { device, act } => {
                let d = at(devices, *device);
                apply_on_device(&vs[d], d, act, allow_purge, &mut acked).await;
            }
            Event::Sync { device } => {
                vs[at(devices, *device)].sync().await.expect("sync vault");
            }
            Event::Wait { ms } => clock.advance(*ms),
            Event::Maintenance { device } => {
                // Every device checks in at least once a day: well within the 7-day grace period.
                for v in &vs {
                    v.sync().await.expect("sync vault");
                }
                clock.advance(days(1));
                vs[at(devices, *device)].maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
            }
        }
    }
    if trace() {
        eprintln!("-- everything delivered");
    }
    world.propagate_all();
    for _ in 0..2 {
        for v in &vs {
            v.sync().await.expect("sync vault");
        }
    }
    let expected = dump(&vs[0]).await;
    for (d, v) in vs.iter().enumerate().skip(1) {
        assert_eq!(dump(v).await, expected, "device {d} differs from device 0");
    }
    for line in &expected {
        assert!(!line.contains("ERR"), "unreadable file: {line}");
    }
    let fresh = open(world.view(0), "fresh", clock.clone()).await;
    assert_eq!(dump(&fresh).await, expected, "a new device differs");
    // Maintenance (compaction, garbage collection, checkpoints) never changes what users see. Retention is
    // turned off first: it removes old versions and recycle bin items on purpose.
    keep_everything(&vs[0]).await;
    for day in 0..9 {
        for v in &vs {
            v.sync().await.expect("sync vault");
        }
        clock.advance(days(1));
        vs[day % devices].maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
        world.propagate_all();
    }
    for (d, v) in vs.iter().enumerate() {
        v.sync().await.expect("sync vault");
        assert_eq!(dump(v).await, expected, "device {d} changed after maintenance");
    }
    (fresh, acked)
}

/// Runs the events with nothing deleted for good, then checks that every acknowledged write can still be read.
async fn writes_survive(devices: usize, seed: u64, max_delay_ms: u64, partial: bool, events: Vec<Event>) {
    let (v, acked) = several_devices(devices, seed, max_delay_ms, partial, events, false).await;
    for (node, expected) in acked {
        let versions = v.versions(node).unwrap_or_else(|e| panic!("file {node} is gone: {e}"));
        let mut found = BTreeSet::new();
        for ver in versions {
            let content = v.read_file(node, Some(ver.id)).await.unwrap_or_else(|e| panic!("file {node} version {}: {e}", ver.id));
            found.insert(hash(&content));
        }
        assert!(found.contains(&expected), "file {node} lost the content {expected} (has {found:?})");
    }
}

// ----- the properties -----

proptest! {
    #![proptest_config(config(128))]

    #[test]
    fn single_device_matches_a_model(steps in vec(step(), 1..60)) {
        run_case(1, single_device(steps));
    }

    #[test]
    fn devices_converge(
        devices in 2usize..=3,
        seed in any::<u64>(),
        max_delay_ms in 0u64..120_000,
        partial in any::<bool>(),
        events in vec(event(), 1..100),
    ) {
        run_case(seed, several_devices(devices, seed, max_delay_ms, partial, events, true));
    }

    #[test]
    fn acknowledged_writes_survive(
        devices in 2usize..=3,
        seed in any::<u64>(),
        max_delay_ms in 0u64..120_000,
        partial in any::<bool>(),
        events in vec(event(), 1..100),
    ) {
        run_case(seed, writes_survive(devices, seed, max_delay_ms, partial, events));
    }
}

// ----- shrunk failures, kept as regression tests (run with SD_TRACE=1 to see each event) -----

/// A device purges a file while another device, which has not seen the purge yet, restores it. Meanwhile
/// compaction had moved the live chunks out of the file's pack and condemned it: it used to drop the purged
/// chunk's location too, so the restored file could never be read again (and its pack was later deleted).
#[test]
fn regression_restore_of_a_purged_file_after_compaction() {
    let events = vec![
        Event::Wait { ms: 1 },
        Event::Do { device: 9223372036854775808, act: Act::Mkdir { parent: 0, name: 6 } },
        Event::Do { device: 0, act: Act::Write { parent: 0, name: 3, seed: 0, len: 1, mode: OnConflict::Fail } },
        Event::Do { device: 0, act: Act::Write { parent: 0, name: 5, seed: 0, len: 2, mode: OnConflict::Fail } },
        Event::Do { device: 9223372036854775808, act: Act::Mkdir { parent: 9223372036854775808, name: 2 } },
        Event::Maintenance { device: 0 },
        Event::Do { device: 0, act: Act::Move { node: 13835058055282163712, parent: 0 } },
        Event::Wait { ms: 1 },
        Event::Maintenance { device: 0 },
        Event::Maintenance { device: 0 },
        Event::Do { device: 0, act: Act::Rename { node: 4611686018427387904, name: 5 } },
        Event::Do { device: 0, act: Act::Write { parent: 0, name: 0, seed: 0, len: 3, mode: OnConflict::Fail } },
        Event::Do { device: 0, act: Act::Move { node: 0, parent: 0 } },
        Event::Do { device: 0, act: Act::Write { parent: 0, name: 5, seed: 0, len: 4, mode: OnConflict::KeepBoth } },
        Event::Do { device: 9223372036854775808, act: Act::Move { node: 0, parent: 6148914691236517206 } },
        Event::Do { device: 0, act: Act::Write { parent: 0, name: 0, seed: 0, len: 5, mode: OnConflict::NewVersion } },
        Event::Do { device: 0, act: Act::Trash { node: 15372286728091293014 } },
        Event::Do { device: 9223372036854775808, act: Act::Rename { node: 0, name: 0 } },
        Event::Do { device: 9223372036854775808, act: Act::Mkdir { parent: 6148914691236517206, name: 0 } },
        Event::Do { device: 0, act: Act::Write { parent: 0, name: 2, seed: 0, len: 6, mode: OnConflict::Fail } },
        Event::Do { device: 0, act: Act::Purge { item: 0 } },
        Event::Wait { ms: 6445 },
        Event::Maintenance { device: 0 },
        Event::Do { device: 9223372036854775808, act: Act::Restore { item: 0 } },
    ];
    run_case(3710181750837044708, several_devices(2, 3710181750837044708, 36252, false, events, true));
}

/// Two devices write the same file with the same content at once: the chunk is uploaded twice, in two small
/// packs. Compaction picked both packs in one pass and, for each, counted the copy in the other one as "kept
/// elsewhere": it removed both locations and condemned both packs, losing the data.
#[test]
fn regression_identical_uploads_compacted_together() {
    let write = Act::Write { parent: 0, name: 0, seed: 203, len: 1199, mode: OnConflict::Fail };
    let events = vec![Event::Do { device: 1 << 63, act: write.clone() }, Event::Do { device: 0, act: write }];
    run_case(3451478845223490712, writes_survive(2, 3451478845223490712, 0, false, events));
}

/// Two devices move two folders into each other (a cycle, broken by moving one back to the root, flagged
/// "cycle") while a third purges the other folder. Checkpoint pruning then forgot the purged folder although
/// the first one's placement still names it, so the view's flag changed to "recovered" after maintenance.
#[test]
fn regression_pruning_a_folder_named_by_a_cycle() {
    let events = vec![
        Event::Sync { device: 0 },
        Event::Do { device: 0, act: Act::Mkdir { parent: 0, name: 0 } },
        Event::Do { device: 0, act: Act::Mkdir { parent: 0, name: 3 } },
        Event::Do { device: 6148914691236517206, act: Act::Mkdir { parent: 0, name: 0 } },
        Event::Wait { ms: 15 },
        Event::Maintenance { device: 0 },
        Event::Do { device: 0, act: Act::Restore { item: 0 } },
        Event::Do { device: 6148914691236517206, act: Act::Move { node: 12297829382473034411, parent: 4611686018427387904 } },
        Event::Do { device: 0, act: Act::Move { node: 0, parent: 9223372036854775808 } },
        Event::Do { device: 0, act: Act::Mkdir { parent: 4611686018427387904, name: 0 } },
        Event::Do { device: 12297829382473034411, act: Act::Trash { node: 12297829382473034411 } },
        Event::Do { device: 0, act: Act::Mkdir { parent: 0, name: 0 } },
        Event::Do { device: 0, act: Act::Move { node: 0, parent: 13835058055282163712 } },
        Event::Do { device: 12297829382473034411, act: Act::Mkdir { parent: 0, name: 0 } },
        Event::Do { device: 0, act: Act::Rename { node: 6148914691236517206, name: 0 } },
        Event::Do { device: 12297829382473034411, act: Act::Purge { item: 0 } },
        Event::Wait { ms: 1 },
    ];
    run_case(0, several_devices(3, 0, 18, false, events, true));
}

/// Device 1's log cleanup deleted old logs and its next checkpoint, written without them, no longer listed them as
/// included. Device 0, whose view of storage still listed the deleted logs, switched to that checkpoint and applied
/// them again: a file purged on device 0, whose purge record the checkpoint had pruned, came back.
#[test]
fn regression_deleted_logs_still_listed_after_a_new_checkpoint() {
    let events = vec![
        Event::Wait { ms: 1 },
        Event::Maintenance { device: 0 },
        Event::Do { device: 9223372036854775808, act: Act::Write { parent: 0, name: 0, seed: 0, len: 1, mode: OnConflict::Fail } },
        Event::Wait { ms: 4189 },
        Event::Sync { device: 0 },
        Event::Do { device: 0, act: Act::Rename { node: 0, name: 3 } },
        Event::Do { device: 0, act: Act::Write { parent: 0, name: 3, seed: 0, len: 2, mode: OnConflict::NewVersion } },
        Event::Do { device: 0, act: Act::Rename { node: 0, name: 0 } },
        Event::Do { device: 0, act: Act::Move { node: 0, parent: 0 } },
        Event::Do { device: 9223372036854775808, act: Act::Trash { node: 0 } },
        Event::Do { device: 0, act: Act::Mkdir { parent: 0, name: 5 } },
        Event::Do { device: 0, act: Act::Rename { node: 0, name: 2 } },
        Event::Do { device: 0, act: Act::Trash { node: 0 } },
        Event::Do { device: 0, act: Act::Purge { item: 0 } },
        Event::Do { device: 0, act: Act::Write { parent: 0, name: 0, seed: 0, len: 3, mode: OnConflict::Fail } },
        Event::Do { device: 0, act: Act::Rename { node: 0, name: 3 } },
        Event::Do { device: 0, act: Act::Rename { node: 9223372036854775808, name: 3 } },
        Event::Do { device: 0, act: Act::Checkpoint { force: true } },
        Event::Maintenance { device: 0 },
        Event::Wait { ms: 1 },
        Event::Do { device: 0, act: Act::Checkpoint { force: false } },
        Event::Maintenance { device: 9223372036854775808 },
        Event::Do { device: 9223372036854775808, act: Act::Checkpoint { force: true } },
        Event::Wait { ms: 52328 },
        Event::Sync { device: 0 },
    ];
    run_case(8519829143668280610, several_devices(2, 8519829143668280610, 88538, false, events, true));
}

/// Found on Windows: a device whose view of storage lagged saw a new checkpoint before its parent and before the
/// deletion of an old log, re-applied that log, and brought back a file purged long before (fixed by the checkpoints'
/// `retired_logs`).
#[test]
fn regression_checkpoint_seen_before_its_parent() {
    let events = vec![
        Event::Do { device: 0, act: Act::Mkdir { parent: 0, name: 0 } },
        Event::Do { device: 0, act: Act::Trash { node: 0 } },
        Event::Do { device: 160, act: Act::Write { parent: 11979393191356167697, name: 7, seed: 16, len: 6306, mode: OnConflict::NewVersion } },
        Event::Do { device: 15096017610740728477, act: Act::Write { parent: 5610171411780821647, name: 1, seed: 145, len: 26495, mode: OnConflict::Fail } },
        Event::Do { device: 17430790774534374384, act: Act::Trash { node: 6299899733838433389 } },
        Event::Do { device: 11203386087782725644, act: Act::Purge { item: 1179932017544983660 } },
        Event::Do { device: 13539333969864779700, act: Act::Mkdir { parent: 512026925827191206, name: 2 } },
        Event::Do { device: 9511726156675169696, act: Act::Mkdir { parent: 18357199314960051327, name: 4 } },
        Event::Do { device: 4434340375260639330, act: Act::Write { parent: 12780549102655150531, name: 0, seed: 191, len: 15454, mode: OnConflict::Skip } },
        Event::Wait { ms: 46678 },
        Event::Do { device: 14418731724890973831, act: Act::Rename { node: 5396315934731991565, name: 4 } },
        Event::Do { device: 3237756229798105732, act: Act::Write { parent: 11465572334748093017, name: 3, seed: 82, len: 1440, mode: OnConflict::Skip } },
        Event::Sync { device: 2210632203208173497 },
        Event::Sync { device: 17831564294384834851 },
        Event::Do { device: 5607759382333610031, act: Act::Rename { node: 9577551448269419640, name: 1 } },
        Event::Do { device: 13839771617488665375, act: Act::Mkdir { parent: 17638018199101771387, name: 6 } },
        Event::Do { device: 9693925316134629981, act: Act::Mkdir { parent: 18151289017403859768, name: 1 } },
        Event::Wait { ms: 9415 },
        Event::Do { device: 17515585327760800803, act: Act::Copy { node: 9399033006565271151, parent: 3387469954564393355, name: 6 } },
        Event::Do { device: 12995015873620862993, act: Act::Write { parent: 14619630030466304353, name: 3, seed: 22, len: 11135, mode: OnConflict::Fail } },
        Event::Do { device: 3994476216205099800, act: Act::Restore { item: 1499057754032929470 } },
        Event::Do { device: 12795577065993378240, act: Act::Mkdir { parent: 2437118138550471578, name: 3 } },
        Event::Do { device: 16209594055719941064, act: Act::Mkdir { parent: 13791976106167519497, name: 2 } },
        Event::Do { device: 9365382668225719950, act: Act::Write { parent: 6596612063915349295, name: 0, seed: 231, len: 1454, mode: OnConflict::NewVersion } },
        Event::Do { device: 13342538126260315856, act: Act::Checkpoint { force: true } },
        Event::Sync { device: 1634009004687018364 },
        Event::Do { device: 1727230009968386221, act: Act::Write { parent: 13657540919408571143, name: 3, seed: 230, len: 1249, mode: OnConflict::Fail } },
        Event::Do { device: 9770232846705709015, act: Act::Move { node: 7498642072532867763, parent: 6690457511785969556 } },
        Event::Do { device: 11608986474230305269, act: Act::Restore { item: 2912221168975816788 } },
        Event::Wait { ms: 76905 },
        Event::Maintenance { device: 376423422898879815 },
        Event::Do { device: 17924138757639140073, act: Act::Write { parent: 11194094867942248000, name: 2, seed: 161, len: 523, mode: OnConflict::Skip } },
        Event::Do { device: 12848310703355456793, act: Act::Write { parent: 486261175599914337, name: 3, seed: 133, len: 199, mode: OnConflict::KeepBoth } },
        Event::Do { device: 5200397491548486545, act: Act::Copy { node: 10932742691383040707, parent: 14128336805361385963, name: 5 } },
        Event::Wait { ms: 71579 },
        Event::Do { device: 1280818491351186463, act: Act::Move { node: 12948140594676456103, parent: 5767796289237294011 } },
        Event::Maintenance { device: 16371341666049075376 },
        Event::Do { device: 16321540004236751631, act: Act::Checkpoint { force: true } },
        Event::Wait { ms: 21157 },
        Event::Sync { device: 4449495219086882009 },
    ];
    run_case(1551415618149082561, several_devices(2, 1551415618149082561, 32275, false, events, true));
}
