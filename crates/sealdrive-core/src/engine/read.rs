//! Read path (spec 08 §4).

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_util::{StreamExt as _, TryStreamExt as _, stream};

use super::Vault;
use super::sync::is_not_found;
use crate::crypto::ct_eq;
use crate::error::{Error, Result};
use crate::format::envelope::Header;
use crate::format::pack::{BLOB_CHUNK_LIST, BLOB_DATA};
use crate::format::pack_name;
use crate::ids::{ChunkId, Id};
use crate::state::{ChunkLocation, ChunkRef, Content, KIND_FILE, ListRef, LocEntry};
use crate::storage::StorageError;
use crate::view::current_version;

/// Reuse, recovery and verification must observe storage, not the session's plaintext or pack header caches.
#[derive(Default)]
pub(super) struct StorageCheck {
    headers: HashMap<Id, Header>,
}

impl StorageCheck {
    pub(super) async fn read(&mut self, vault: &Vault, pack: Id, entry: &LocEntry) -> Result<Vec<u8>> {
        let header = match self.headers.entry(pack) {
            std::collections::hash_map::Entry::Occupied(e) => *e.get(),
            std::collections::hash_map::Entry::Vacant(e) => *e.insert(vault.fetch_pack_header(pack).await?),
        };
        let (t, payload) = vault.read_blob_with_header(pack, header, entry.offset, entry.ct_len, entry.blob_index, Some(entry.plain_len as usize)).await?;
        if t != entry.blob_type || !ct_eq(&vault.keys().dedup.chunk_id(&payload).0, &entry.chunk.0) {
            return Err(Error::integrity("chunk content does not match its id"));
        }
        Ok(payload)
    }

    /// None means that a fresh copy is needed. A transport failure is not evidence of damage.
    pub(super) async fn find(&mut self, vault: &Vault, id: ChunkId, blob_type: u8, allow_condemned: bool) -> Result<Option<Vec<u8>>> {
        let locations = vault.with_state(|s| s.usable_locations(&id, allow_condemned));
        self.find_in(vault, id, blob_type, &locations).await
    }

    /// Also looks where the chunk was before a compaction.
    pub(super) async fn find_anywhere(&mut self, vault: &Vault, id: ChunkId, blob_type: u8) -> Result<Option<Vec<u8>>> {
        let found = self.find(vault, id, blob_type, true).await;
        if matches!(found, Ok(Some(_))) {
            return found;
        }
        let locations = vault.with_state(|s| s.retired_locations(&id));
        match self.find_in(vault, id, blob_type, &locations).await {
            Ok(None) => found,
            older => older,
        }
    }

    pub(super) async fn find_in(&mut self, vault: &Vault, id: ChunkId, blob_type: u8, locations: &[(Id, ChunkLocation)]) -> Result<Option<Vec<u8>>> {
        let mut error = None;
        for &(pack, loc) in locations {
            if loc.blob_type != blob_type {
                continue;
            }
            let entry = LocEntry { chunk: id, blob_type, offset: loc.offset, ct_len: loc.ct_len, plain_len: loc.plain_len, blob_index: loc.blob_index };
            match self.read(vault, pack, &entry).await {
                Ok(payload) => return Ok(Some(payload)),
                Err(Error::Integrity(_) | Error::Format(_) | Error::Storage(StorageError::NotFound(_))) => {}
                Err(e @ Error::Storage(StorageError::Io(_))) => {
                    // A truncated pack can make a range read fail before authentication.
                    if vault.inner.backend.head(&pack_name(&pack)).await?.is_some_and(|n| n >= loc.offset.saturating_add(u64::from(loc.ct_len))) {
                        error = Some(e);
                    }
                }
                Err(e) => error = Some(e),
            }
        }
        match error {
            Some(e) => Err(e),
            None => Ok(None),
        }
    }
}

pub(super) fn decode_chunk_list(data: &[u8], list: &ListRef) -> Result<Vec<ChunkRef>> {
    let part: Vec<ChunkRef> = minicbor::decode(data)?;
    if part.len() != list.count as usize || part.iter().try_fold(0u64, |n, c| n.checked_add(c.len)) != Some(list.bytes) {
        return Err(Error::integrity("chunk list length mismatch"));
    }
    Ok(part)
}

/// How many chunks of a file are read at the same time.
const PARALLEL_READS: usize = 6;

/// Random-access reader over one version of a file.
pub struct FileReader {
    vault: Vault,
    chunks: Vec<ChunkRef>,
    offsets: Vec<u64>,
    size: u64,
    version: Id,
    mtime: i64,
}

impl FileReader {
    pub const fn size(&self) -> u64 {
        self.size
    }

    pub const fn version(&self) -> Id {
        self.version
    }

    /// The modification time of this particular revision, not necessarily the current one.
    pub fn modified(&self) -> std::io::Result<SystemTime> {
        let delta = Duration::from_millis(self.mtime.unsigned_abs());
        let time = if self.mtime < 0 { UNIX_EPOCH.checked_sub(delta) } else { UNIX_EPOCH.checked_add(delta) };
        time.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "file modification time is out of range"))
    }

    pub async fn read_at(&self, offset: u64, len: u64) -> Result<Vec<u8>> {
        let end = offset.saturating_add(len).min(self.size);
        if offset >= end {
            return Ok(Vec::new());
        }
        let too_large = || Error::InvalidArgument("the range is too large for this platform".into());
        let mut out = Vec::with_capacity(usize::try_from(end.saturating_sub(offset)).map_err(|_e| too_large())?);
        // The first chunk starts at 0: the chunk that holds `offset` is the one before the insertion point.
        let first = match self.offsets.binary_search(&offset) {
            Ok(i) => i,
            Err(i) => i.saturating_sub(1),
        };
        // Several at a time: over a network, most of the time of a read is spent waiting. They come back in order.
        let wanted = self.chunks.iter().zip(&self.offsets).skip(first).take_while(|(_, start)| **start < end);
        let reads: Vec<_> = wanted.map(|(c, start)| self.read_part(c, *start)).collect();
        let mut reads = stream::iter(reads).buffered(PARALLEL_READS);
        while let Some((chunk_start, data)) = reads.try_next().await? {
            let start = usize::try_from(offset.saturating_sub(chunk_start)).map_err(|_e| too_large())?;
            let stop = usize::try_from(end.saturating_sub(chunk_start)).map_err(|_e| too_large())?.min(data.len());
            out.extend_from_slice(data.get(start..stop).ok_or_else(|| Error::Integrity("a chunk is shorter than its reference".into()))?);
        }
        Ok(out)
    }

    async fn read_part(&self, c: &ChunkRef, start: u64) -> Result<(u64, Arc<Vec<u8>>)> {
        let len = usize::try_from(c.len).map_err(|_e| Error::InvalidArgument("a chunk is too large for this platform".into()))?;
        Ok((start, self.vault.read_chunk(c.id, Some(len)).await?))
    }

    pub async fn read_all(&self) -> Result<Vec<u8>> {
        self.read_at(0, self.size).await
    }
}

impl Vault {
    pub async fn open_read(&self, node: Id, version: Option<Id>) -> Result<FileReader> {
        let (version, content, size, mtime) = self.with_state(|s| {
            let n = s.nodes.get(&node).filter(|n| n.kind == Some(KIND_FILE)).ok_or_else(|| Error::NotFound(format!("file {node}")))?;
            let _ = n;
            let v = match version {
                Some(v) => v,
                None => current_version(s, node).ok_or_else(|| Error::NotFound("file has no content".into()))?,
            };
            let r = s.versions.get(&(node, v)).filter(|r| r.removed.is_none()).ok_or_else(|| Error::NotFound(format!("version {v}")))?;
            let content = r.content.clone().ok_or_else(|| Error::NotFound(format!("version {v}")))?;
            Ok::<_, Error>((v, content, r.size, r.mtime))
        })?;
        let chunks = self.load_content(&content).await?;
        let mut offsets = Vec::with_capacity(chunks.len());
        let mut acc = 0u64;
        for c in &chunks {
            offsets.push(acc);
            acc = acc.checked_add(c.len).ok_or_else(|| Error::integrity("file size overflow"))?;
        }
        if acc != size {
            return Err(Error::integrity("chunk list does not match the file size"));
        }
        Ok(FileReader { vault: self.clone(), chunks, offsets, size, version, mtime })
    }

    pub async fn read_file(&self, node: Id, version: Option<Id>) -> Result<Vec<u8>> {
        self.open_read(node, version).await?.read_all().await
    }

    pub(crate) async fn load_content(&self, content: &Content) -> Result<Vec<ChunkRef>> {
        match content {
            Content::Inline(c) => Ok(c.clone()),
            Content::Lists(lists) => {
                let mut out = Vec::new();
                for l in lists {
                    let data = self.read_blob_by_id(l.id, BLOB_CHUNK_LIST, None).await?;
                    out.extend(decode_chunk_list(&data, l)?);
                }
                Ok(out)
            }
        }
    }

    pub(crate) async fn read_chunk(&self, id: ChunkId, expected_len: Option<usize>) -> Result<Arc<Vec<u8>>> {
        let cached = self.inner.st.lock().chunk_cache.get(&id);
        if let Some(d) = cached {
            if expected_len.is_some_and(|len| len != d.len()) {
                return Err(Error::integrity("blob length mismatch"));
            }
            return Ok(d);
        }
        let data = Arc::new(self.read_blob_by_id(id, BLOB_DATA, expected_len).await?);
        let max = self.inner.opts.cache_bytes;
        self.inner.st.lock().chunk_cache.insert(id, data.clone(), max);
        Ok(data)
    }

    /// Reads a data or chunk-list blob by its keyed hash, trying every known location.
    pub(crate) async fn read_blob_by_id(&self, id: ChunkId, blob_type: u8, expected_len: Option<usize>) -> Result<Vec<u8>> {
        let (locs, retired, known) = self.with_state(|s| (s.usable_locations(&id, true), s.retired_locations(&id), s.chunks.contains_key(&id)));
        if !known {
            return Err(Error::integrity(format!("no location for chunk {id:?}")));
        }
        let mut last = None;
        for (pack, loc) in locs {
            match self.read_chunk_at(id, blob_type, pack, &loc, expected_len).await {
                Ok(payload) => return Ok(payload),
                Err(e) if is_not_found(&e) => {}
                Err(e) => last = Some(e),
            }
        }
        // Before a compaction: the pack that it made is damaged, or has not arrived yet.
        for (pack, loc) in retired {
            if let Ok(payload) = self.read_chunk_at(id, blob_type, pack, &loc, expected_len).await {
                return Ok(payload);
            }
        }
        Err(last.unwrap_or(Error::ContentPending))
    }

    async fn read_chunk_at(&self, id: ChunkId, blob_type: u8, pack: Id, loc: &ChunkLocation, expected_len: Option<usize>) -> Result<Vec<u8>> {
        match self.try_read_chunk_at(id, blob_type, pack, loc, expected_len).await {
            Err(e) if self.repair_in_copy(pack, &e).await? => self.try_read_chunk_at(id, blob_type, pack, loc, expected_len).await,
            r => r,
        }
    }

    async fn try_read_chunk_at(&self, id: ChunkId, blob_type: u8, pack: Id, loc: &ChunkLocation, expected_len: Option<usize>) -> Result<Vec<u8>> {
        let (t, payload) = self.read_blob(pack, loc.offset, loc.ct_len, loc.blob_index, expected_len.or(Some(loc.plain_len as usize))).await?;
        if t == blob_type && ct_eq(&self.keys().dedup.chunk_id(&payload).0, &id.0) {
            Ok(payload)
        } else {
            Err(Error::integrity("chunk content does not match its id"))
        }
    }
}
