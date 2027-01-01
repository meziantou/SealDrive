//! Write path: chunking, dedup, packing, transactions (spec 08 §3).

use std::collections::{HashMap, HashSet};

use super::read::StorageCheck;
use super::{OnConflict, UploadedVersion, Vault, WriteOptions, normalize_name};
use crate::chunker::Chunker;
use crate::error::{Error, Result};
use crate::format::pack::{BLOB_CHUNK_LIST, BLOB_DATA, PackBuilder};
use crate::format::pack_name;
use crate::ids::{ChunkId, Id};
use crate::state::defaults;
use crate::state::{Attrs, CHUNK_LIST_MAX, ChunkRef, Content, INLINE_CHUNK_LIMIT, KIND_FILE, KIND_FOLDER, ListRef, LocEntry, Op, VersionRecord};
#[cfg(not(target_arch = "wasm32"))]
use crate::storage::StorageError;
use crate::view::{name_key, numbered_name};

impl WriteOptions {
    /// Signed Unix milliseconds, including files last modified before 1970.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn source_mtime(metadata: &std::fs::Metadata) -> std::io::Result<Option<i64>> {
        let modified = match metadata.modified() {
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => return Ok(None),
            other => other?,
        };
        let ms = match modified.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => i64::try_from(d.as_millis()).ok(),
            Err(e) => i64::try_from(e.duration().as_millis()).ok().and_then(i64::checked_neg),
        };
        ms.map(Some).ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "file modification time is out of range"))
    }
}

/// A local file as it was before its content was read, to save nothing if it changed meanwhile.
#[cfg(not(target_arch = "wasm32"))]
pub struct SourceState {
    size: u64,
    modified: Option<std::time::SystemTime>,
}

#[cfg(not(target_arch = "wasm32"))]
impl SourceState {
    pub fn new(metadata: &std::fs::Metadata) -> Self {
        Self { size: metadata.len(), modified: metadata.modified().ok() }
    }

    /// To call once the `read` bytes that the file gave are read, and before they are saved.
    pub fn check(&self, now: &std::fs::Metadata, read: u64) -> Result<()> {
        if read == self.size && now.len() == self.size && now.modified().ok() == self.modified { Ok(()) } else { Err(Error::SourceChanged) }
    }
}

/// Accumulates the packs and operations of one transaction.
pub(crate) struct TxBuilder {
    pub ops: Vec<Op>,
    pack_ops: Vec<Op>,
    packer: Option<PackBuilder>,
    locs: Vec<LocEntry>,
    pending: HashSet<(ChunkId, u8)>,
    reused: HashSet<(ChunkId, u8)>,
    check: StorageCheck,
    replacements: HashMap<Id, Vec<ChunkId>>,
    /// Read back every pack (`writes.verify`).
    verify_all: bool,
    /// Read back the open pack, which replaces other copies.
    verify_pack: bool,
    listing_ms: u64,
    /// `Vault::storage_removals` when this transaction started.
    removals: u64,
    target: usize,
    /// Level of `compression.level`, `None` if compression is off.
    compression: Option<u8>,
}

impl TxBuilder {
    pub(super) fn new(vault: &Vault) -> Self {
        let (target, compression, verify_all) = vault.with_state(|s| {
            (
                usize::try_from(s.setting_u64("pack.target_size", defaults::PACK_TARGET_SIZE)).unwrap_or(usize::MAX),
                s.setting_bool("compression.enabled", defaults::COMPRESSION).then(|| s.compression_level()),
                s.verify_writes(),
            )
        });
        let (listing_ms, removals) = {
            let st = vault.inner.st.lock();
            (st.last_listing_ms, st.storage_removals)
        };
        Self {
            ops: Vec::new(),
            pack_ops: Vec::new(),
            packer: None,
            locs: Vec::new(),
            pending: HashSet::new(),
            reused: HashSet::new(),
            check: StorageCheck::default(),
            replacements: HashMap::new(),
            verify_all,
            verify_pack: false,
            listing_ms,
            removals,
            target: target.clamp(1 << 20, 256 << 20),
            compression,
        }
    }

    async fn store(&mut self, vault: &Vault, blob_type: u8, id: ChunkId, payload: &[u8], dedup: bool) -> Result<()> {
        if self.pending.contains(&(id, blob_type)) || self.reused.contains(&(id, blob_type)) {
            return Ok(());
        }
        let mut repair = false;
        if dedup {
            let locations = vault.with_state(|s| s.usable_locations(&id, false));
            if !locations.is_empty() {
                match self.check.find_in(vault, id, blob_type, &locations).await {
                    Ok(Some(_)) => {
                        self.reused.insert((id, blob_type));
                        return Ok(());
                    }
                    Ok(None) => {}
                    // Not in the offline copy yet. This says nothing about the stored one: both are kept.
                    #[cfg(not(target_arch = "wasm32"))]
                    Err(Error::Storage(StorageError::Unavailable(_))) if vault.is_offline_copy() => {
                        return self.add_blob(vault, blob_type, id, payload, false).await;
                    }
                    Err(e) => return Err(e),
                }
                // All copies failed. Only retire these specific locations, atomically with a verified replacement.
                for (pack, loc) in locations {
                    if loc.blob_type == blob_type {
                        repair = true;
                        self.replacements.entry(pack).or_default().push(id);
                    }
                }
            }
        }
        self.add_blob(vault, blob_type, id, payload, repair).await
    }

    pub(super) async fn add_blob(&mut self, vault: &Vault, blob_type: u8, id: ChunkId, payload: &[u8], verify: bool) -> Result<()> {
        if self.pending.contains(&(id, blob_type)) {
            return Ok(());
        }
        // The index can store only one location per (chunk id, pack), even when a file contains encoded list bytes.
        let other = if blob_type == BLOB_DATA { BLOB_CHUNK_LIST } else { BLOB_DATA };
        if let Some(p) = &self.packer
            && !p.is_empty()
            && (p.len().saturating_add(payload.len()).saturating_add(1024) > self.target || self.pending.contains(&(id, other)))
        {
            self.flush(vault).await?;
        }
        let packer = self.packer.get_or_insert_with(|| PackBuilder::new(&vault.keys()));
        let loc = packer.add_blob(blob_type, &id.0, payload, self.compression);
        self.locs.push(LocEntry { chunk: id, blob_type, offset: loc.offset, ct_len: loc.ct_len, plain_len: loc.plain_len, blob_index: loc.index });
        self.pending.insert((id, blob_type));
        self.verify_pack |= verify;
        Ok(())
    }

    /// Seals and uploads the open pack.
    pub(super) async fn flush(&mut self, vault: &Vault) -> Result<()> {
        let Some(p) = self.packer.take() else { return Ok(()) };
        if p.is_empty() {
            return Ok(());
        }
        vault.ensure_writable()?;
        let header = p.header;
        let (id, bytes) = p.finish(vault.now_ms(), vault.device_id());
        let size = bytes.len() as u64;
        if std::mem::take(&mut self.verify_pack) || self.verify_all {
            if !vault.inner.backend.put_verified(&pack_name(&id), bytes).await? {
                return Err(Error::integrity("the storage did not keep the data as it was written; nothing was saved, try again"));
            }
        } else {
            vault.inner.backend.put(&pack_name(&id), bytes).await?;
        }
        vault.inner.st.lock().pack_headers.insert(id, header);
        self.pack_ops.push(Op::AddPack { pack: id, size, suite: header.suite, epoch: header.epoch, ts: vault.next_ts() });
        self.pack_ops.push(Op::AddChunkLocations { pack: id, entries: std::mem::take(&mut self.locs) });
        Ok(())
    }

    pub(super) async fn commit(mut self, vault: &Vault) -> Result<()> {
        self.flush(vault).await?;
        vault.rejoin_if_needed().await?;
        let mut ops = std::mem::take(&mut self.pack_ops);
        for (pack, chunks) in self.replacements {
            ops.push(Op::RemoveChunkLocations { pack, chunks, ts: vault.next_ts() });
        }
        ops.append(&mut self.ops);
        let _listing = vault.lock_listing().await?;
        // A background sync can refresh the listing, but not an earlier decision made by this stream.
        if vault.expired(self.listing_ms) || self.removals != vault.storage_removals()? {
            vault.check_references(&ops).await?;
        }
        let _c = vault.inner.commit_lock.lock().await;
        vault.publish_locked(ops).await
    }

    /// The operations of the packs already flushed.
    pub(super) fn take_ops(&mut self) -> Vec<Op> {
        std::mem::take(&mut self.pack_ops)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(super) fn has(&self, id: &ChunkId, blob_type: u8) -> bool {
        self.pending.contains(&(*id, blob_type))
    }
}

struct FileState {
    parent: Id,
    name: String,
    opts: WriteOptions,
    chunker: Chunker,
    chunks: Vec<ChunkRef>,
    size: u64,
    existing: Option<Id>,
    /// The ID that the file gets if it is a new one.
    new_id: Id,
    based_on: Option<Id>,
    skip: bool,
}

/// A multi-operation transaction: folders and files committed atomically.
pub struct Batch {
    /// Not its view: an upload can last for hours, and holding the view would make every update of it copy it.
    vault: Vault,
    tx: TxBuilder,
    failed: bool,
    cur: Option<FileState>,
    /// Names created in this batch: (parent, name key) → node.
    names: HashMap<(Id, String), (Id, u8)>,
    folders: HashSet<Id>,
    /// The last version that this batch adds to each file.
    versions: HashMap<Id, Id>,
    dedup: bool,
}

/// A file that is in memory, for [`Vault::write_files`].
pub struct NewFile {
    pub parent: Id,
    pub name: String,
    pub data: Vec<u8>,
    pub opts: WriteOptions,
}

impl NewFile {
    /// How much to give to one [`Vault::write_files`]. Together, larger files are not faster, and an interruption loses more.
    pub const MAX_SIZE: usize = 1 << 20;
    pub const MAX_GROUP_FILES: usize = 256;
    pub const MAX_GROUP_SIZE: usize = 4 << 20;
}

impl Vault {
    pub fn batch(&self) -> Batch {
        let dedup = self.with_state(|s| s.setting_bool("dedup.enabled", defaults::DEDUP));
        Batch {
            vault: self.clone(),
            tx: TxBuilder::new(self),
            failed: false,
            cur: None,
            names: HashMap::new(),
            folders: HashSet::new(),
            versions: HashMap::new(),
            dedup,
        }
    }

    /// Saves small files in one transaction. Each transaction writes and flushes several objects: one per file would take most
    /// of the time of an import.
    ///
    /// The result has one entry per file: `None` if it was skipped, or why it was refused (its name or its folder). If the
    /// call fails, none is saved. The exception is `Error::is_outcome_unknown`: they are then all saved, or none.
    pub async fn write_files(&self, files: Vec<NewFile>) -> Result<Vec<Result<Option<UploadedVersion>>>> {
        self.rejoin_if_needed().await?;
        let mut b = self.batch();
        let mut out = Vec::with_capacity(files.len());
        for f in files {
            out.push(match b.begin_file(f.parent, &f.name, f.opts) {
                Ok(()) => {
                    b.write(&f.data).await?;
                    Ok(b.end_file_with_version().await?)
                }
                Err(e) => Err(e),
            });
        }
        b.commit_settled().await?;
        Ok(out)
    }

    /// Creates the folders at `paths`, relative to `parent`, with their parents, in one transaction. Those that exist are used
    /// as they are. The result has one entry per path, and fails as `write_files` does.
    pub async fn create_folders(&self, parent: Id, paths: &[Vec<String>]) -> Result<Vec<Result<Id>>> {
        self.rejoin_if_needed().await?;
        let mut b = self.batch();
        let out = paths.iter().map(|path| path.iter().try_fold(parent, |folder, name| b.create_folder(folder, name))).collect();
        b.commit_settled().await?;
        Ok(out)
    }

    /// Uploads a whole file in one transaction.
    pub async fn write_file(&self, parent: Id, name: &str, data: &[u8], opts: WriteOptions) -> Result<Id> {
        self.rejoin_if_needed().await?;
        let mut b = self.batch();
        let id = b.write_file(parent, name, data, opts).await?;
        b.commit().await?;
        Ok(id)
    }

    /// Starts a streaming upload of one file.
    pub fn begin_upload(&self, parent: Id, name: &str, opts: WriteOptions) -> Result<Upload> {
        let mut batch = self.batch();
        batch.begin_file(parent, name, opts)?;
        Ok(Upload { batch })
    }

    /// Like `begin_upload`, for a file that must be found again if the answer to its save is lost: a new one gets the ID
    /// `node`, which no file may have yet.
    pub(super) fn begin_upload_as(&self, node: Id, parent: Id, name: &str, opts: WriteOptions) -> Result<Upload> {
        let mut upload = self.begin_upload(parent, name, opts)?;
        if let Some(cur) = &mut upload.batch.cur {
            cur.new_id = node;
        }
        Ok(upload)
    }

    /// Starts a streaming upload of a new version of the file `node`, wherever it is now.
    /// `opts.based_on` should name the version the new content was derived from, so that a version written
    /// meanwhile by another device becomes a conflict instead of being silently superseded.
    pub fn begin_version_upload(&self, node: Id, opts: WriteOptions) -> Result<Upload> {
        let mut batch = self.batch();
        batch.begin_version(node, opts)?;
        Ok(Upload { batch })
    }
}

impl Batch {
    fn lookup(&self, parent: Id, key: &str) -> Option<(Id, u8)> {
        if let Some(x) = self.names.get(&(parent, key.to_string())) {
            return Some(*x);
        }
        if self.folders.contains(&parent) {
            return None;
        }
        self.vault.find_child(parent, key)
    }

    fn check_parent(&self, parent: Id) -> Result<()> {
        if parent.is_zero() || self.folders.contains(&parent) {
            return Ok(());
        }
        let ok = self.vault.view().is_active(&parent) && self.vault.with_state(|s| s.nodes.get(&parent).is_some_and(|n| n.kind == Some(KIND_FOLDER)));
        if ok { Ok(()) } else { Err(Error::NotFound(format!("folder {parent}"))) }
    }

    pub fn create_folder(&mut self, parent: Id, name: &str) -> Result<Id> {
        let name = normalize_name(name)?;
        self.check_parent(parent)?;
        let key = name_key(&name);
        if let Some((id, kind)) = self.lookup(parent, &key) {
            return if kind == KIND_FOLDER { Ok(id) } else { Err(Error::NameConflict(name)) };
        }
        let id = Id::random();
        let ts = self.vault.next_ts();
        self.tx.ops.push(Op::CreateNode { node: id, kind: KIND_FOLDER, parent, name, attrs: Attrs { btime: Some(ts.unix_ms()), ..Default::default() }, ts });
        self.names.insert((parent, key), (id, KIND_FOLDER));
        self.folders.insert(id);
        Ok(id)
    }

    pub fn begin_file(&mut self, parent: Id, name: &str, opts: WriteOptions) -> Result<()> {
        if self.cur.is_some() {
            return Err(Error::InvalidArgument("a file is already being written".into()));
        }
        let mut name = normalize_name(name)?;
        self.check_parent(parent)?;
        let mut existing = None;
        let mut skip = false;
        if let Some((id, kind)) = self.lookup(parent, &name_key(&name)) {
            match opts.on_conflict {
                OnConflict::Fail => return Err(Error::NameConflict(name)),
                OnConflict::Skip => skip = true,
                OnConflict::KeepBoth => {
                    name = (1..=u32::MAX)
                        .map(|i| numbered_name(&name, true, "", i))
                        .find(|n| self.lookup(parent, &name_key(n)).is_none())
                        .ok_or_else(|| Error::NameConflict(name.clone()))?;
                }
                OnConflict::NewVersion => {
                    if kind != KIND_FILE {
                        return Err(Error::NameConflict(name));
                    }
                    existing = Some(id);
                }
            }
        }
        let current = |e| self.versions.get(&e).copied().or_else(|| self.vault.with_state(|s| crate::view::current_version(s, e)));
        let based_on = opts.based_on.or_else(|| existing.and_then(current));
        self.cur = Some(FileState {
            parent,
            name,
            opts,
            chunker: Chunker::new(self.vault.inner.opts.chunk_params),
            chunks: Vec::new(),
            size: 0,
            existing,
            new_id: Id::random(),
            based_on,
            skip,
        });
        Ok(())
    }

    /// Like `begin_file` with `OnConflict::NewVersion`, but addressed by node ID rather than by name.
    pub fn begin_version(&mut self, node: Id, opts: WriteOptions) -> Result<()> {
        if self.cur.is_some() {
            return Err(Error::InvalidArgument("a file is already being written".into()));
        }
        let is_file = self.vault.with_state(|s| s.nodes.get(&node).is_some_and(|n| n.kind == Some(KIND_FILE)));
        let view = self.vault.view();
        let (Some(parent), Some(name)) = (view.parent.get(&node).copied(), view.display.get(&node).cloned()) else {
            return Err(Error::NotFound(format!("file {node}")));
        };
        if !is_file || !view.is_active(&node) {
            return Err(Error::NotFound(format!("file {node}")));
        }
        let based_on = opts.based_on.or_else(|| self.vault.with_state(|s| crate::view::current_version(s, node)));
        self.cur = Some(FileState {
            parent,
            name,
            opts,
            chunker: Chunker::new(self.vault.inner.opts.chunk_params),
            chunks: Vec::new(),
            size: 0,
            existing: Some(node),
            new_id: Id::random(),
            based_on,
            skip: false,
        });
        Ok(())
    }

    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        self.ensure_writable()?;
        self.failed = true;
        self.vault.rejoin_if_needed().await?;
        let keys = self.vault.keys();
        let Some(cur) = self.cur.as_mut() else { return Err(Error::InvalidArgument("no file in progress".into())) };
        if !cur.skip {
            cur.size = cur.size.checked_add(data.len() as u64).ok_or_else(|| Error::InvalidArgument("file is too large".into()))?;
            let chunks = cur.chunker.push(data, &keys.dedup.gear);
            for c in chunks {
                self.add_chunk(c).await?;
            }
        }
        self.failed = false;
        Ok(())
    }

    fn ensure_writable(&self) -> Result<()> {
        if self.failed { Err(Error::InvalidArgument("a write failed; restart the batch".into())) } else { Ok(()) }
    }

    async fn add_chunk(&mut self, chunk: Vec<u8>) -> Result<()> {
        let id = self.vault.keys().dedup.chunk_id(&chunk);
        self.tx.store(&self.vault, BLOB_DATA, id, &chunk, self.dedup).await?;
        let Some(cur) = self.cur.as_mut() else { return Err(Error::InvalidArgument("no file in progress".into())) };
        cur.chunks.push(ChunkRef { id, len: chunk.len() as u64 });
        Ok(())
    }

    /// Finishes the current file. Returns `None` when it was skipped because of a name clash.
    pub async fn end_file(&mut self) -> Result<Option<Id>> {
        Ok(self.end_file_with_version().await?.map(|saved| saved.node))
    }

    async fn end_file_with_version(&mut self) -> Result<Option<UploadedVersion>> {
        self.ensure_writable()?;
        self.failed = true;
        self.vault.rejoin_if_needed().await?;
        let keys = self.vault.keys();
        let Some(mut cur) = self.cur.take() else { return Err(Error::InvalidArgument("no file in progress".into())) };
        if cur.skip {
            self.failed = false;
            return Ok(None);
        }
        let rest = cur.chunker.finish(&keys.dedup.gear);
        self.cur = Some(cur);
        for c in rest {
            self.add_chunk(c).await?;
        }
        let Some(cur) = self.cur.take() else { return Err(Error::InvalidArgument("no file in progress".into())) };
        let content = if cur.chunks.len() <= INLINE_CHUNK_LIMIT {
            Content::Inline(cur.chunks)
        } else {
            let mut lists = Vec::new();
            for part in cur.chunks.chunks(CHUNK_LIST_MAX) {
                let encoded = minicbor::to_vec(part.to_vec())?;
                let id = keys.dedup.chunk_id(&encoded);
                self.tx.store(&self.vault, BLOB_CHUNK_LIST, id, &encoded, self.dedup).await?;
                #[expect(clippy::cast_possible_truncation, reason = "at most CHUNK_LIST_MAX")]
                let count = part.len() as u32;
                lists.push(ListRef { id, count, bytes: part.iter().map(|c| c.len).sum() });
            }
            Content::Lists(lists)
        };
        let ts = self.vault.next_ts();
        let version = Id::random();
        let record = VersionRecord {
            created: Some(ts),
            size: cur.size,
            mtime: cur.opts.mtime.unwrap_or_else(|| ts.unix_ms()),
            content: Some(content),
            based_on: cur.based_on,
            removed: None,
            acked: None,
        };
        let node = if let Some(n) = cur.existing {
            n
        } else {
            let n = cur.new_id;
            self.tx.ops.push(Op::CreateNode {
                node: n,
                kind: KIND_FILE,
                parent: cur.parent,
                name: cur.name.clone(),
                attrs: Attrs { mtime: Some(record.mtime), btime: Some(ts.unix_ms()), mode: None },
                ts,
            });
            self.names.insert((cur.parent, name_key(&cur.name)), (n, KIND_FILE));
            n
        };
        self.tx.ops.push(Op::AddVersion { node, version, record, make_current: true, ts });
        self.versions.insert(node, version);
        self.failed = false;
        Ok(Some(UploadedVersion { node, version }))
    }

    /// Writes a whole file. With `OnConflict::Skip`, returns the existing node.
    pub async fn write_file(&mut self, parent: Id, name: &str, data: &[u8], opts: WriteOptions) -> Result<Id> {
        self.begin_file(parent, name, opts)?;
        self.write(data).await?;
        match self.end_file().await? {
            Some(id) => Ok(id),
            None => self.lookup(parent, &name_key(&normalize_name(name)?)).map(|x| x.0).ok_or_else(|| Error::NotFound(name.to_string())),
        }
    }

    pub const fn op_count(&self) -> usize {
        self.tx.ops.len()
    }

    pub async fn commit(self) -> Result<()> {
        self.ensure_writable()?;
        if self.cur.is_some() {
            return Err(Error::InvalidArgument("a file is still being written".into()));
        }
        self.tx.commit(&self.vault).await
    }

    /// Like `commit`. When the connection is lost at the last step, tries to learn whether the changes are saved: whoever saves
    /// many files at once can't look for each of them.
    async fn commit_settled(self) -> Result<()> {
        let vault = self.vault.clone();
        // One of them is enough: a transaction is applied as a whole.
        let made = self.tx.ops.iter().find_map(|op| match op {
            Op::CreateNode { node, .. } => Some((*node, None)),
            Op::AddVersion { node, version, .. } => Some((*node, Some(*version))),
            _ => None,
        });
        let result = self.commit().await;
        let Some((node, version)) = made else { return result };
        if !result.as_ref().is_err_and(Error::is_outcome_unknown) {
            return result;
        }
        // Finishes the interrupted saves.
        let settled = vault.sync().await.is_ok_and(|r| r.recovery_pending == 0);
        let saved = || vault.with_state(|s| version.map_or_else(|| s.nodes.contains_key(&node), |v| s.versions.contains_key(&(node, v))));
        if settled && saved() { Ok(()) } else { result }
    }
}

/// Streaming upload of a single file.
pub struct Upload {
    batch: Batch,
}

impl Upload {
    pub async fn write(&mut self, data: &[u8]) -> Result<()> {
        self.batch.write(data).await
    }

    pub async fn finish(self) -> Result<Option<Id>> {
        Ok(self.finish_with_version().await?.map(|saved| saved.node))
    }

    /// The node and the exact version committed by this upload, even if another edit is already current.
    pub async fn finish_with_version(mut self) -> Result<Option<UploadedVersion>> {
        let ids = self.batch.end_file_with_version().await?;
        self.batch.commit().await?;
        Ok(ids)
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn a_source_that_changes_while_it_is_read_is_noticed() {
        let dir = tempfile::tempdir().expect("create temp directory");
        let f = dir.path().join("f");
        let metadata = || std::fs::metadata(&f).expect("read file metadata");
        std::fs::write(&f, "1234").expect("write test file");
        let before = SourceState::new(&metadata());
        before.check(&metadata(), 4).expect("no change");
        assert!(before.check(&metadata(), 3).is_err(), "not read whole");
        std::fs::write(&f, "12345").expect("write test file");
        assert!(before.check(&metadata(), 4).is_err(), "another size");
        std::fs::write(&f, "4321").expect("write test file");
        let file = std::fs::File::options().write(true).open(&f).expect("open test file");
        file.set_modified(std::time::UNIX_EPOCH).expect("set the date");
        assert!(matches!(before.check(&metadata(), 4), Err(Error::SourceChanged)), "another date");
    }
}
