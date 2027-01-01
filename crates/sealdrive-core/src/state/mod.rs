//! The vault state: a CRDT whose value is a pure function of the set of applied operations (spec 06).

mod locations;
pub mod ops;
pub mod records;

use std::collections::{BTreeMap, HashMap};

pub use locations::Locations;
pub use ops::{LocEntry, Op};
pub use records::*;

use crate::crypto::SUITE_V1;
use crate::error::{Error, Result};
use crate::format::pack::{DEFAULT_COMPRESSION_LEVEL, MAX_COMPRESSION_LEVEL};
use crate::ids::{ChunkId, Id};

#[derive(Clone, Default, Debug)]
pub struct State {
    /// Boxed: a hash table has up to twice as many slots as entries, and these records are large.
    pub nodes: HashMap<Id, Box<NodeRecord>>,
    pub versions: BTreeMap<(Id, Id), VersionRecord>,
    pub chunks: HashMap<ChunkId, Locations>,
    pub packs: HashMap<Id, PackRecord>,
    pub devices: HashMap<Id, DeviceRecord>,
    pub settings: BTreeMap<String, SettingRecord>,
    pub orphans: HashMap<Id, OrphanRecord>,
}

/// Last-writer-wins merge on an optional register.
fn lww<T>(slot: &mut Option<T>, new: T, ts: impl Fn(&T) -> Ts) {
    let replace = match slot {
        Some(old) => ts(&new) > ts(old),
        None => true,
    };
    if replace {
        *slot = Some(new);
    }
}

fn max_opt(slot: &mut Option<Ts>, ts: Ts) {
    if slot.is_none_or(|o| ts > o) {
        *slot = Some(ts);
    }
}

fn min_opt(slot: &mut Option<Ts>, ts: Ts) {
    if slot.is_none_or(|o| ts < o) {
        *slot = Some(ts);
    }
}

/// Vault settings and their defaults (spec 05 §5.3). A setting absent from the log has its default value.
pub mod defaults {
    pub const PACK_TARGET_SIZE: u64 = 32 << 20;
    pub const COMPRESSION: bool = true;
    pub const COMPRESSION_LEVEL: u64 = super::DEFAULT_COMPRESSION_LEVEL as u64;
    pub const DEDUP: bool = true;
    pub const VERIFY_WRITES: bool = false;
    pub const GC_GRACE_DAYS: u64 = 14;
    /// A sync client that uploaded data files but not the log before the device slept longer than this would see them
    /// deleted as orphans: the bound must cover a long weekend or a week away (spec 09 §2).
    pub const MIN_GRACE_DAYS: u64 = 7;
    pub const TRASH_RETENTION_DAYS: u64 = 30;
    pub const VERSIONS_MAX_COUNT: u64 = 20;
    pub const VERSIONS_MAX_AGE_DAYS: u64 = 90;
    pub const COMPACTION_MIN_LIVE_RATIO: f64 = 0.5;
}

/// The allowed range of a numeric setting.
///
/// `0` means "no limit" for the retention settings. The upper limits keep a
/// huge value, meant as "forever", from overflowing the date arithmetic, and maintenance from rewriting the vault each time.
pub fn setting_limits(key: &str) -> Option<(u64, u64)> {
    Some(match key {
        "gc.grace_days" => (defaults::MIN_GRACE_DAYS, 3650),
        "trash.retention_days" | "versions.max_age_days" => (0, 36_500),
        "versions.max_count" => (0, 1_000_000),
        "pack.target_size" => (1 << 20, 256 << 20),
        "compression.level" => (1, u64::from(MAX_COMPRESSION_LEVEL)),
        _ => return None,
    })
}

/// Encryption and padding take up to 12 % of a pack: above this ratio, a pack without any unused data would be a
/// candidate for compaction again and again.
pub const MAX_MIN_LIVE_RATIO: f64 = 0.8;

/// A stored value as it applies: another client, or an older version of this one, may have saved a value out of range.
fn in_limits(key: &str, value: &SettingValue) -> SettingValue {
    match (value, setting_limits(key)) {
        (SettingValue::U64(v), Some((min, max))) => SettingValue::U64((*v).clamp(min, max)),
        (SettingValue::F64(v), _) if key == "compaction.min_live_ratio" => {
            SettingValue::F64(if v.is_nan() { defaults::COMPACTION_MIN_LIVE_RATIO } else { v.clamp(0.0, MAX_MIN_LIVE_RATIO) })
        }
        _ => value.clone(),
    }
}

/// Every setting with a default, as `settings()` reports it.
pub fn setting_defaults() -> Vec<(&'static str, SettingValue)> {
    use defaults::{
        COMPACTION_MIN_LIVE_RATIO, COMPRESSION, COMPRESSION_LEVEL, DEDUP, GC_GRACE_DAYS, PACK_TARGET_SIZE, TRASH_RETENTION_DAYS, VERIFY_WRITES,
        VERSIONS_MAX_AGE_DAYS, VERSIONS_MAX_COUNT,
    };
    vec![
        ("pack.target_size", SettingValue::U64(PACK_TARGET_SIZE)),
        ("compression.enabled", SettingValue::Bool(COMPRESSION)),
        ("compression.level", SettingValue::U64(COMPRESSION_LEVEL)),
        ("dedup.enabled", SettingValue::Bool(DEDUP)),
        ("writes.verify", SettingValue::Bool(VERIFY_WRITES)),
        ("gc.grace_days", SettingValue::U64(GC_GRACE_DAYS)),
        ("trash.retention_days", SettingValue::U64(TRASH_RETENTION_DAYS)),
        ("versions.max_count", SettingValue::U64(VERSIONS_MAX_COUNT)),
        ("versions.max_age_days", SettingValue::U64(VERSIONS_MAX_AGE_DAYS)),
        ("compaction.min_live_ratio", SettingValue::F64(COMPACTION_MIN_LIVE_RATIO)),
    ]
}

impl State {
    pub fn apply(&mut self, op: &Op) {
        match op {
            Op::CreateNode { node, kind, parent, name, attrs, ts } => {
                let n = self.nodes.entry(*node).or_default();
                if n.kind.is_none() {
                    n.kind = Some(*kind);
                }
                min_opt(&mut n.created, *ts);
                lww(&mut n.placement, Placement { parent: *parent, name: name.clone(), ts: *ts }, |p| p.ts);
                n.apply_lifecycle(&Lifecycle::Active(*ts));
                lww(&mut n.attrs, AttrsReg { attrs: attrs.clone(), ts: *ts }, |a| a.ts);
            }
            Op::SetPlacement { node, parent, name, ts } => {
                let n = self.nodes.entry(*node).or_default();
                lww(&mut n.placement, Placement { parent: *parent, name: name.clone(), ts: *ts }, |p| p.ts);
            }
            Op::SetLifecycle { node, lifecycle } => {
                let n = self.nodes.entry(*node).or_default();
                n.apply_lifecycle(lifecycle);
            }
            Op::AddVersion { node, version, record, make_current, ts } => {
                let v = self.versions.entry((*node, *version)).or_default();
                if v.content.is_none() {
                    let removed = v.removed;
                    let acked = v.acked;
                    *v = record.clone();
                    v.removed = removed.max(record.removed);
                    v.acked = acked.max(record.acked);
                }
                if *make_current {
                    let n = self.nodes.entry(*node).or_default();
                    lww(&mut n.current, CurrentVersion { version: *version, ts: *ts }, |c| c.ts);
                }
            }
            Op::RemoveVersion { node, version, ts } => {
                let v = self.versions.entry((*node, *version)).or_default();
                max_opt(&mut v.removed, *ts);
            }
            Op::AckConflict { node, version, ts } => {
                let v = self.versions.entry((*node, *version)).or_default();
                max_opt(&mut v.acked, *ts);
            }
            Op::SetAttrs { node, attrs, ts } => {
                let n = self.nodes.entry(*node).or_default();
                lww(&mut n.attrs, AttrsReg { attrs: attrs.clone(), ts: *ts }, |a| a.ts);
            }
            Op::AddPack { pack, size, suite, epoch, ts } => {
                let p = self.packs.entry(*pack).or_default();
                if p.added.is_none() {
                    p.size = *size;
                    p.suite = *suite;
                    p.epoch = *epoch;
                }
                min_opt(&mut p.added, *ts);
            }
            Op::AddChunkLocations { pack, entries } => {
                for e in entries {
                    let loc = self.chunks.entry(e.chunk).or_default().get_or_default(*pack);
                    if !loc.known {
                        let removed = loc.removed;
                        *loc = ChunkLocation {
                            blob_type: e.blob_type,
                            offset: e.offset,
                            ct_len: e.ct_len,
                            plain_len: e.plain_len,
                            removed,
                            blob_index: e.blob_index,
                            known: true,
                        };
                    }
                }
            }
            Op::RemoveChunkLocations { pack, chunks, ts } => {
                for c in chunks {
                    let loc = self.chunks.entry(*c).or_default().get_or_default(*pack);
                    max_opt(&mut loc.removed, *ts);
                }
            }
            Op::CondemnPack { pack, ts } => max_opt(&mut self.packs.entry(*pack).or_default().condemned, *ts),
            Op::UncondemnPack { pack, ts } => max_opt(&mut self.packs.entry(*pack).or_default().uncondemned, *ts),
            Op::ForgetPack { pack, ts } => max_opt(&mut self.packs.entry(*pack).or_default().forgotten, *ts),
            Op::SetSetting { key, value, ts } => {
                let new = SettingRecord { value: value.clone(), ts: *ts };
                match self.settings.get(key) {
                    Some(old) if old.ts >= *ts => {}
                    _ => {
                        self.settings.insert(key.clone(), new);
                    }
                }
            }
            Op::SetDevice { device, name, ts } => {
                let d = self.devices.entry(*device).or_default();
                lww(&mut d.name, NameReg { name: name.clone(), ts: *ts }, |n| n.ts);
                min_opt(&mut d.first_seen, *ts);
                max_opt(&mut d.last_seen, *ts);
            }
            Op::ForgetDevice { device, ts } => max_opt(&mut self.devices.entry(*device).or_default().forgotten, *ts),
            Op::RecordOrphan { object, object_type, ts } => {
                let o = self.orphans.entry(*object).or_insert(OrphanRecord { object_type: *object_type, first_seen: *ts, cleared: None });
                if *ts < o.first_seen {
                    o.first_seen = *ts;
                }
            }
            Op::ClearOrphan { object, ts } => {
                let o = self.orphans.entry(*object).or_insert(OrphanRecord { object_type: 0, first_seen: *ts, cleared: None });
                max_opt(&mut o.cleared, *ts);
            }
        }
    }

    /// Records that a device wrote a log segment at `ts`.
    pub fn touch_device(&mut self, device: Id, ts: Ts, generation: u64) {
        let d = self.devices.entry(device).or_default();
        min_opt(&mut d.first_seen, ts);
        max_opt(&mut d.last_seen, ts);
        d.last_generation = d.last_generation.max(generation);
    }

    pub(crate) fn record_commit(&mut self, device: Id, ts: Ts, generation: u64, seq: u64) {
        self.touch_device(device, ts, generation);
        self.devices.entry(device).or_default().record_commit(seq);
    }

    /// Whether the vault uses something that this version doesn't know. Each feature that an older version could damage has
    /// a setting of its own, `required_features.<name>`: with one list for all, two devices that each add one would lose
    /// the other. This version knows none.
    pub fn needs_newer_version(&self) -> bool {
        self.settings.iter().any(|(key, s)| match key.as_str() {
            "crypto.write_suite" => s.value != SettingValue::U64(u64::from(SUITE_V1)),
            _ => key.starts_with("required_features") && s.value != SettingValue::Bool(false),
        })
    }

    pub fn setting(&self, key: &str) -> Option<SettingValue> {
        self.settings.get(key).map(|s| in_limits(key, &s.value))
    }

    pub fn setting_u64(&self, key: &str, default: u64) -> u64 {
        match self.setting(key) {
            Some(SettingValue::U64(v)) => v,
            _ => default,
        }
    }

    pub fn setting_bool(&self, key: &str, default: bool) -> bool {
        match self.setting(key) {
            Some(SettingValue::Bool(v)) => v,
            _ => default,
        }
    }

    /// Whether content is read back from the storage before a change that uses it is published.
    pub fn verify_writes(&self) -> bool {
        self.setting_bool("writes.verify", defaults::VERIFY_WRITES)
    }

    /// The zstd level of new chunks (1 to 19).
    pub fn compression_level(&self) -> u8 {
        u8::try_from(self.setting_u64("compression.level", defaults::COMPRESSION_LEVEL)).unwrap_or(DEFAULT_COMPRESSION_LEVEL)
    }

    pub fn setting_f64(&self, key: &str, default: f64) -> f64 {
        match self.setting(key) {
            Some(SettingValue::F64(v)) => v,
            Some(SettingValue::U64(v)) => f64::from(u32::try_from(v).unwrap_or(u32::MAX)).min(MAX_MIN_LIVE_RATIO),
            _ => default,
        }
    }

    pub fn setting_text(&self, key: &str) -> Option<&str> {
        match self.settings.get(key).map(|s| &s.value) {
            Some(SettingValue::Text(v)) => Some(v),
            _ => None,
        }
    }

    pub fn versions_of(&self, node: Id) -> impl Iterator<Item = (Id, &VersionRecord)> {
        self.versions.range((node, Id::ZERO)..=(node, Id([0xff; 16]))).map(|((_, v), r)| (*v, r))
    }

    /// Usable locations of a chunk: known, not removed, in a pack that is added, not forgotten.
    pub fn usable_locations(&self, chunk: &ChunkId, allow_condemned: bool) -> Vec<(Id, ChunkLocation)> {
        let Some(locs) = self.chunks.get(chunk) else { return Vec::new() };
        let mut out: Vec<(Id, ChunkLocation)> = locs
            .iter()
            .filter(|(p, l)| l.known && l.removed.is_none() && self.packs.get(p).is_some_and(|pr| pr.is_live() && (allow_condemned || !pr.is_condemned())))
            .map(|(p, l)| (*p, *l))
            .collect();
        // Prefer non-condemned packs.
        out.sort_by_key(|(p, _)| self.packs.get(p).is_some_and(PackRecord::is_condemned));
        out
    }

    /// Where a chunk was before a compaction, in packs that are still there. Enough to read it when its new copy is damaged,
    /// but not to rely on: these packs are about to be deleted.
    pub fn retired_locations(&self, chunk: &ChunkId) -> Vec<(Id, ChunkLocation)> {
        let locs = self.chunks.get(chunk).into_iter().flatten();
        locs.filter(|(p, l)| l.known && l.removed.is_some() && self.packs.get(p).is_some_and(PackRecord::is_live)).map(|(p, l)| (*p, *l)).collect()
    }

    // ---- Serialization to sorted key/value pairs (checkpoint pages) ----

    pub fn to_kv(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let capacity = self.nodes.len().saturating_add(self.versions.len()).saturating_add(self.chunks.len()).saturating_add(self.packs.len());
        let mut out: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(capacity);
        for (id, n) in &self.nodes {
            out.push((key1(b'N', &id.0), minicbor::to_vec(n)?));
        }
        for ((n, v), r) in &self.versions {
            out.push((key2(b'V', &n.0, &v.0), minicbor::to_vec(r)?));
        }
        for (c, locs) in &self.chunks {
            for (p, l) in locs {
                out.push((key2(b'C', &c.0, &p.0), minicbor::to_vec(l)?));
            }
        }
        for (id, p) in &self.packs {
            out.push((key1(b'P', &id.0), minicbor::to_vec(p)?));
        }
        for (id, d) in &self.devices {
            out.push((key1(b'X', &id.0), minicbor::to_vec(d)?));
        }
        for (k, s) in &self.settings {
            out.push((key1(b'S', k.as_bytes()), minicbor::to_vec(s)?));
        }
        for (id, o) in &self.orphans {
            out.push((key1(b'O', &id.0), minicbor::to_vec(o)?));
        }
        out.sort_unstable_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    pub fn insert_kv(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let (tag, rest) = key.split_first().ok_or_else(|| Error::format("empty key"))?;
        let id = |b: &[u8]| Id::from_slice(b).ok_or_else(|| Error::format("bad id in key"));
        match tag {
            b'N' => {
                self.nodes.insert(id(rest)?, minicbor::decode(value)?);
            }
            b'V' if rest.len() == 32 => {
                let (node, version) = rest.split_at_checked(16).ok_or_else(|| Error::format("bad id in key"))?;
                self.versions.insert((id(node)?, id(version)?), minicbor::decode(value)?);
            }
            b'C' if rest.len() == 48 => {
                let (chunk, pack) = rest.split_first_chunk::<32>().ok_or_else(|| Error::format("bad id in key"))?;
                *self.chunks.entry(ChunkId(*chunk)).or_default().get_or_default(id(pack)?) = minicbor::decode(value)?;
            }
            b'P' => {
                self.packs.insert(id(rest)?, minicbor::decode(value)?);
            }
            b'X' => {
                self.devices.insert(id(rest)?, minicbor::decode(value)?);
            }
            b'S' => {
                let k = std::str::from_utf8(rest).map_err(|_| Error::format("bad setting key"))?;
                self.settings.insert(k.to_string(), minicbor::decode(value)?);
            }
            b'O' => {
                self.orphans.insert(id(rest)?, minicbor::decode(value)?);
            }
            _ => return Err(Error::format("unknown record key")),
        }
        Ok(())
    }
}

fn key1(tag: u8, a: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(a.len().saturating_add(1));
    k.push(tag);
    k.extend_from_slice(a);
    k
}

fn key2(tag: u8, a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut k = key1(tag, a);
    k.extend_from_slice(b);
    k
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hex;

    fn ts(h: u64, d: u8) -> Ts {
        Ts { hlc: h, device: Id([d; 16]) }
    }

    /// Values that an older version accepted.
    #[test]
    #[expect(clippy::float_cmp_const, reason = "the value is clamped to exactly this constant")]
    fn stored_settings_apply_within_their_limits() {
        let mut s = State::default();
        let mut time = 0;
        let mut set = |k: &str, v| {
            time += 1;
            s.apply(&Op::SetSetting { key: k.into(), value: v, ts: ts(time, 1) });
            (s.setting_u64(k, 7), s.setting_f64(k, 0.5))
        };
        assert_eq!(set("trash.retention_days", SettingValue::U64(213_503_982_335)).0, 36_500);
        assert_eq!(set("gc.grace_days", SettingValue::U64(0)).0, defaults::MIN_GRACE_DAYS);
        assert_eq!(set("gc.grace_days", SettingValue::U64(u64::MAX)).0, 3650);
        assert_eq!(set("pack.target_size", SettingValue::U64(1 << 40)).0, 256 << 20);
        assert_eq!(set("compression.level", SettingValue::U64(0)).0, 1);
        assert_eq!(set("compression.level", SettingValue::U64(22)).0, 19);
        assert_eq!(set("trash.retention_days", SettingValue::Text("x".into())).0, 7);
        assert_eq!(set("compaction.min_live_ratio", SettingValue::F64(1.0)).1, MAX_MIN_LIVE_RATIO);
        assert_eq!(set("compaction.min_live_ratio", SettingValue::U64(1)).1, MAX_MIN_LIVE_RATIO);
        assert_eq!(set("compaction.min_live_ratio", SettingValue::F64(f64::NAN)).1, 0.5);
    }

    /// The layout in memory can change, the index pages can't: these bytes were written by the version that kept every
    /// field inline and a map per chunk.
    #[test]
    fn records_keep_their_encoding() {
        let (n, chunk) = (Id([7; 16]), ChunkId([3; 32]));
        let mut s = State::default();
        let attrs = Attrs { mtime: Some(5), btime: None, mode: None };
        s.apply(&Op::CreateNode { node: n, kind: KIND_FILE, parent: Id([1; 16]), name: "a.txt".into(), attrs, ts: ts(1, 1) });
        let info = TrashInfo { original_parent: Id([1; 16]), original_name: "a.txt".into(), path_hint: "/d/a.txt".into(), size_estimate: 9, item_count: 1 };
        s.apply(&Op::SetLifecycle { node: n, lifecycle: Lifecycle::Trashed(ts(2, 1), Box::new(info)) });
        s.apply(&Op::SetLifecycle { node: n, lifecycle: Lifecycle::Purged(ts(3, 2), Some(ts(2, 1))) });
        for pack in [9, 8] {
            let entry = LocEntry { chunk, blob_type: 1, offset: 10, ct_len: 20, plain_len: 30, blob_index: 4 };
            s.apply(&Op::AddChunkLocations { pack: Id([pack; 16]), entries: vec![entry] });
        }
        s.apply(&Op::RemoveChunkLocations { pack: Id([8; 16]), chunks: vec![chunk], ts: ts(4, 1) });

        let kv = s.to_kv().expect("encode state entries");
        let id = |b: u8| hex::encode([b; 16]);
        let expected = [
            (format!("43{}{}{}", id(3), id(3), id(8)), format!("a70101020a031404181e05820450{}060407f5", id(1))),
            (format!("43{}{}{}", id(3), id(3), id(9)), "a60101020a031404181e060407f5".into()),
            (
                format!("4e{}", id(7)),
                format!(
                    "a7010202820150{one}038350{one}65612e747874820150{one}048302820350{two}820250{one}0682a10105820150{one}\
                     078301820250{one}a50150{one}0265612e74787403682f642f612e7478740409050108830282035\
                     0{two}820250{one}",
                    one = id(1),
                    two = id(2)
                ),
            ),
        ];
        let hex: Vec<(String, String)> = kv.iter().map(|(k, v)| (hex::encode(k), hex::encode(v))).collect();
        assert_eq!(hex, expected);

        let mut loaded = State::default();
        for (k, v) in &kv {
            loaded.insert_kv(k, v).expect("load state entry");
        }
        assert_eq!(loaded.to_kv().expect("encode state entries"), kv);
    }

    #[test]
    fn apply_is_order_independent() {
        let n = Id([1; 16]);
        let ops = vec![
            Op::CreateNode { node: n, kind: KIND_FILE, parent: Id::ZERO, name: "a".into(), attrs: Attrs::default(), ts: ts(1, 1) },
            Op::SetPlacement { node: n, parent: Id::ZERO, name: "b".into(), ts: ts(5, 2) },
            Op::SetPlacement { node: n, parent: Id::ZERO, name: "c".into(), ts: ts(4, 3) },
            Op::SetLifecycle { node: n, lifecycle: Lifecycle::Trashed(ts(6, 1), Box::default()) },
            Op::RemoveVersion { node: n, version: Id([9; 16]), ts: ts(8, 2) },
            Op::AddVersion {
                node: n,
                version: Id([9; 16]),
                record: VersionRecord { created: Some(ts(7, 1)), size: 3, ..Default::default() },
                make_current: true,
                ts: ts(7, 1),
            },
        ];
        let mut a = State::default();
        for op in &ops {
            a.apply(op);
        }
        let mut b = State::default();
        for op in ops.iter().rev() {
            b.apply(op);
            b.apply(op); // idempotent
        }
        assert_eq!(a.to_kv().expect("encode state entries"), b.to_kv().expect("encode state entries"));
        assert_eq!(a.nodes[&n].placement.as_ref().expect("node placement exists").name, "b");
        assert!(a.versions[&(n, Id([9; 16]))].removed.is_some());
        let mut c = State::default();
        for (k, v) in a.to_kv().expect("encode state entries") {
            c.insert_kv(&k, &v).expect("load state entry");
        }
        assert_eq!(c.to_kv().expect("encode state entries"), a.to_kv().expect("encode state entries"));
    }

    /// A purge of the bin entry that a concurrent restore brought back does not delete the restored item; a purge that
    /// saw the restore does. The outcome does not depend on the order of the operations.
    #[test]
    fn a_purge_only_deletes_what_it_saw() {
        let n = Id([1; 16]);
        let lc = |l| Op::SetLifecycle { node: n, lifecycle: l };
        let create = Op::CreateNode { node: n, kind: KIND_FILE, parent: Id::ZERO, name: "a".into(), attrs: Attrs::default(), ts: ts(1, 1) };
        let trash = lc(Lifecycle::Trashed(ts(2, 1), Box::default()));
        let restore = lc(Lifecycle::Active(ts(3, 2)));
        let stale_purge = lc(Lifecycle::Purged(ts(9, 1), Some(ts(2, 1))));
        let effective = |ops: &[&Op]| {
            let mut fwd = State::default();
            let mut rev = State::default();
            for op in ops {
                fwd.apply(op);
            }
            for op in ops.iter().rev() {
                rev.apply(op);
            }
            let (f, r) = (fwd.nodes[&n].effective_lifecycle().cloned(), rev.nodes[&n].effective_lifecycle().cloned());
            assert_eq!(f, r);
            f.expect("node has a lifecycle")
        };
        assert_eq!(effective(&[&create, &trash, &restore, &stale_purge]), Lifecycle::Active(ts(3, 2)));
        assert!(matches!(effective(&[&create, &trash, &stale_purge]), Lifecycle::Purged(..)));
        // Trashed again and purged by a device that saw it, while the stale purge comes later.
        let retrash = lc(Lifecycle::Trashed(ts(4, 2), Box::default()));
        let purge = lc(Lifecycle::Purged(ts(5, 2), Some(ts(4, 2))));
        assert!(matches!(effective(&[&create, &trash, &restore, &retrash, &purge, &stale_purge]), Lifecycle::Purged(..)));
        // Purges written before the observed timestamp existed keep last-writer-wins.
        assert!(matches!(effective(&[&create, &trash, &restore, &lc(Lifecycle::Purged(ts(9, 1), None))]), Lifecycle::Purged(..)));
        let mut old = Vec::new();
        let mut e = minicbor::Encoder::new(&mut old);
        e.array(2).and_then(|e| e.u32(2)).and_then(|e| e.encode(ts(9, 1))).expect("encode");
        assert_eq!(minicbor::decode::<Lifecycle>(&old).expect("decode an older purge"), Lifecycle::Purged(ts(9, 1), None));
    }

    /// A record loaded from an older checkpoint has only its last-writer-wins lifecycle. Later operations must give
    /// the same result as on a device that read every operation from the logs.
    #[test]
    fn legacy_lifecycles_merge_like_logs() {
        let n = Id([1; 16]);
        let lc = |l| Op::SetLifecycle { node: n, lifecycle: l };
        let create = Op::CreateNode { node: n, kind: KIND_FILE, parent: Id::ZERO, name: "a".into(), attrs: Attrs::default(), ts: ts(1, 1) };
        let trash = lc(Lifecycle::Trashed(ts(2, 1), Box::default()));
        let compare = |history: &[&Op], legacy: Lifecycle, later: &[&Op]| {
            let mut logs = State::default();
            for op in history.iter().chain(later) {
                logs.apply(op);
            }
            let mut old = State::default();
            old.apply(&create);
            let rec = old.nodes.get_mut(&n).expect("node exists");
            (rec.lifecycle, rec.live, rec.purge) = (Some(legacy), None, None);
            for op in later {
                old.apply(op);
            }
            let effective = logs.nodes[&n].effective_lifecycle().cloned();
            assert_eq!(old.nodes[&n].effective_lifecycle().cloned(), effective);
            effective.expect("node has a lifecycle")
        };
        // A restore that the purger did not see.
        let restore = lc(Lifecycle::Active(ts(5, 2)));
        let stale_purge = lc(Lifecycle::Purged(ts(9, 1), Some(ts(2, 1))));
        assert_eq!(compare(&[&create, &trash, &restore], Lifecycle::Active(ts(5, 2)), &[&stale_purge]), Lifecycle::Active(ts(5, 2)));
        // An older purge, which deletes everything before it, then a purge that saw less and a late restore.
        let old_purge = lc(Lifecycle::Purged(ts(9, 1), None));
        let purge = lc(Lifecycle::Purged(ts(10, 2), Some(ts(2, 1))));
        assert!(matches!(compare(&[&create, &trash, &old_purge], Lifecycle::Purged(ts(9, 1), None), &[&purge, &restore]), Lifecycle::Purged(..)));
    }

    /// A purge made after seeing an older purge supersedes it, for instance to delete an item that an edit rescued.
    #[test]
    fn a_new_purge_supersedes_the_purge_it_saw() {
        let n = Id([1; 16]);
        let mut state = State::default();
        state.apply(&Op::CreateNode { node: n, kind: KIND_FILE, parent: Id::ZERO, name: "a".into(), attrs: Attrs::default(), ts: ts(1, 1) });
        state.apply(&Op::SetLifecycle { node: n, lifecycle: Lifecycle::Trashed(ts(2, 1), Box::default()) });
        state.apply(&Op::SetLifecycle { node: n, lifecycle: Lifecycle::Purged(ts(9, 1), None) });
        let purge = Lifecycle::Purged(ts(20, 2), state.nodes[&n].purge_observation());
        state.apply(&Op::SetLifecycle { node: n, lifecycle: purge.clone() });
        assert_eq!(state.nodes[&n].effective_lifecycle(), Some(&purge));
    }
}
