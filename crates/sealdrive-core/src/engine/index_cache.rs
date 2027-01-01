//! The pages of the last index that this device used, kept from one unlock to the next (spec 06 §4).
//!
//! They are kept as the storage has them: encrypted, and authenticated again each time they are used. Only what loads a
//! checkpoint looks here. What checks or deletes something reads the storage itself.

use std::collections::hash_map::Entry;
use std::collections::{BTreeMap, HashMap, HashSet};

use minicbor::{Decode, Encode};

use super::Vault;
use crate::format::objects::PageRef;
use crate::ids::Id;

/// The pages of one pack, by offset.
#[derive(Encode, Decode, Default)]
#[cbor(map)]
struct CachedPack {
    #[n(1)]
    pages: BTreeMap<u64, CachedPage>,
    #[cbor(skip)]
    changed: bool,
}

#[derive(Encode, Decode)]
#[cbor(transparent)]
struct CachedPage(#[cbor(n(0), with = "minicbor::bytes")] Vec<u8>);

#[derive(Default)]
pub(super) struct IndexCache {
    packs: HashMap<Id, CachedPack>,
    /// Whether a page came from here.
    used: bool,
    /// What was kept is damaged: it is replaced, and not read.
    replaces: bool,
}

impl IndexCache {
    pub(super) fn replacement() -> Self {
        Self { replaces: true, ..Self::default() }
    }

    pub(super) const fn used(&self) -> bool {
        self.used
    }

    /// The pages of a run, if all of them are here.
    pub(super) fn get(&mut self, pages: &[PageRef]) -> Option<Vec<Vec<u8>>> {
        let page = |r: &PageRef| self.packs.get(&r.pack)?.pages.get(&r.offset).filter(|p| p.0.len() == r.ct_len as usize).map(|p| p.0.clone());
        let found = pages.iter().map(page).collect::<Option<Vec<_>>>()?;
        self.used = true;
        Some(found)
    }

    pub(super) fn add(&mut self, r: &PageRef, page: Vec<u8>) {
        let pack = self.packs.entry(r.pack).or_default();
        pack.changed = true;
        pack.pages.insert(r.offset, CachedPage(page));
    }
}

impl Vault {
    fn index_key(&self, pack: &Id) -> String {
        format!("vault/{}/index/{pack}", self.inner.vault_id)
    }

    /// Reads what was kept of these packs. What can't be read is only read from the storage again.
    pub(super) async fn read_cached_packs(&self, cache: &mut IndexCache, packs: impl Iterator<Item = Id>) {
        for pack in packs {
            if let Entry::Vacant(e) = cache.packs.entry(pack) {
                let bytes = if cache.replaces { None } else { self.inner.local.get(&self.index_key(&pack)).await.ok().flatten() };
                e.insert(bytes.and_then(|b| minicbor::decode(&b).ok()).unwrap_or_default());
            }
        }
    }

    /// Keeps the pages of the index just loaded, and nothing else. Best effort: the next unlock would only take longer.
    pub(super) async fn save_index_cache(&self, cache: IndexCache, pages: &[PageRef]) {
        let mut needed: HashMap<Id, HashSet<u64>> = HashMap::new();
        for r in pages {
            needed.entry(r.pack).or_default().insert(r.offset);
        }
        for (pack, mut cached) in cache.packs {
            let Some(needed) = needed.get(&pack).filter(|_| cached.changed) else { continue };
            cached.pages.retain(|offset, _| needed.contains(offset));
            if let Ok(bytes) = minicbor::to_vec(&cached) {
                let _ = self.inner.local.put(&self.index_key(&pack), bytes).await;
            }
        }
        let prefix = format!("vault/{}/index/", self.inner.vault_id);
        for key in self.inner.local.list(&prefix).await.unwrap_or_default() {
            if !key.strip_prefix(&prefix).and_then(Id::from_hex).is_some_and(|id| needed.contains_key(&id)) {
                let _ = self.inner.local.delete(&key).await;
            }
        }
    }
}
