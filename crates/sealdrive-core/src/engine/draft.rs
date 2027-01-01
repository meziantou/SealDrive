//! Changes that could not be saved in the vault before it was locked. They stay on this device, encrypted, until they are.

use minicbor::{Decode, Encode};
use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

use super::{OnConflict, UploadedVersion, Vault, WriteOptions};
use crate::error::{Error, Result};
use crate::format::envelope::{MAX_SINGLE_PAYLOAD, OBJ_DRAFT, P_DRAFT, open_single, seal_single};
use crate::ids::Id;
use crate::view::current_version;

#[derive(Encode, Decode)]
#[cbor(map)]
struct Draft {
    #[n(1)]
    node: Id,
    /// The version that was edited.
    #[n(2)]
    based_on: Option<Id>,
    /// Where the file was, and its name: it may be deleted meanwhile.
    #[n(3)]
    parent: Id,
    #[n(4)]
    name: String,
    #[n(5)]
    saved_ms: u64,
    #[cbor(n(6), with = "minicbor::bytes")]
    content: Vec<u8>,
}

impl Drop for Draft {
    fn drop(&mut self) {
        self.content.zeroize();
    }
}

#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct DraftInfo {
    pub id: Id,
    /// `None` if the draft can't be read.
    pub name: Option<String>,
    pub saved_ms: u64,
}

/// Where [`Vault::publish_draft`] saved a draft.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct PublishedDraft {
    pub node: Id,
    pub version: Id,
    pub name: String,
    /// The file was deleted meanwhile: this is a new one.
    pub new_file: bool,
}

impl Vault {
    fn draft_key(&self, id: &str) -> String {
        format!("vault/{}/draft/{id}", self.vault_id())
    }

    /// Keeps `content` on this device until [`Self::publish_draft`] or [`Self::delete_draft`]. `name` is the file's, and
    /// `based_on` the version that was edited (the current one by default). If `node` is a folder, the draft is the one of a
    /// new file in it. With `replaces`, the draft of that ID gets the new content: a crash leaves the one or the other.
    ///
    /// Never uses the storage. Also works when nothing can be saved in the vault any more: the keys can then be retired
    /// ones, but nobody else gets what they encrypt here.
    pub async fn keep_draft(&self, node: Id, name: &str, based_on: Option<Id>, content: &[u8], replaces: Option<Id>) -> Result<Id> {
        let is_new = self.is_folder(node);
        let draft = Draft {
            // An ID that no file has: the draft is then saved as a new one.
            node: if is_new { Id::random() } else { node },
            based_on: based_on.or_else(|| self.with_state(|s| current_version(s, node))),
            parent: if is_new { node } else { self.view().parent.get(&node).copied().unwrap_or(Id::ZERO) },
            name: name.to_string(),
            saved_ms: self.now_ms(),
            content: content.to_vec(),
        };
        // Allocated at once: a buffer that grows would leave copies of the content behind. The rest is a few numbers and IDs.
        let mut cbor = Zeroizing::new(Vec::with_capacity(content.len().saturating_add(name.len()).saturating_add(256)));
        minicbor::encode(&draft, &mut *cbor)?;
        if cbor.len() > MAX_SINGLE_PAYLOAD {
            return Err(Error::InvalidArgument("the content is too large to be kept on this device".into()));
        }
        let id = replaces.unwrap_or_else(Id::random);
        self.inner.local.put(&self.draft_key(&id.to_hex()), seal_single(&self.keys(), OBJ_DRAFT, P_DRAFT, &id, &cbor)).await?;
        Ok(id)
    }

    async fn read_draft(&self, id: Id) -> Result<Draft> {
        let bytes = self.inner.local.get(&self.draft_key(&id.to_hex())).await?.ok_or_else(|| Error::NotFound(format!("draft {id}")))?;
        let cbor = Zeroizing::new(open_single(&self.keys(), OBJ_DRAFT, P_DRAFT, &id, &bytes)?);
        Ok(minicbor::decode(&cbor)?)
    }

    /// The oldest first.
    pub async fn drafts(&self) -> Result<Vec<DraftInfo>> {
        let prefix = self.draft_key("");
        let mut out = Vec::new();
        for key in self.inner.local.list(&prefix).await? {
            let Some(id) = key.strip_prefix(&prefix).and_then(Id::from_hex) else { continue };
            out.push(match self.read_draft(id).await {
                Ok(d) => DraftInfo { id, name: Some(d.name.clone()), saved_ms: d.saved_ms },
                Err(_) => DraftInfo { id, name: None, saved_ms: 0 },
            });
        }
        out.sort_by_key(|d| d.saved_ms);
        Ok(out)
    }

    /// Saves a draft as a new version of its file, or as a new file if it was deleted meanwhile, and forgets it. A version
    /// saved since by another device becomes a conflict, as when the file is saved by an editor.
    ///
    /// The ID of a new file is the one of the draft: when the answer to its save is lost, the next call finds it.
    pub async fn publish_draft(&self, id: Id) -> Result<PublishedDraft> {
        let draft = self.read_draft(id).await?;
        let mut new_file = false;
        let saved = if let Some(version) = self.find_saved(draft.node, draft.based_on, &draft).await {
            UploadedVersion { node: draft.node, version }
        } else if let Some(version) = self.find_saved(id, None, &draft).await {
            new_file = true;
            UploadedVersion { node: id, version }
        } else {
            let mtime = i64::try_from(draft.saved_ms).ok();
            let version_of_it = WriteOptions { on_conflict: OnConflict::NewVersion, mtime, based_on: draft.based_on };
            let mut up = match self.begin_version_upload(draft.node, version_of_it) {
                Err(Error::NotFound(_)) => {
                    new_file = true;
                    // The draft may have been saved once, with another content.
                    let node = if self.with_state(|s| s.nodes.contains_key(&id)) { Id::random() } else { id };
                    let opts = || WriteOptions { on_conflict: OnConflict::KeepBoth, mtime, based_on: None };
                    let create = |folder| self.begin_upload_as(node, folder, &draft.name, opts());
                    // Its folder may be deleted too.
                    create(draft.parent).or_else(|_| create(Id::ZERO))?
                }
                up => up?,
            };
            up.write(&draft.content).await?;
            up.finish_with_version().await?.ok_or_else(|| Error::InvalidArgument("the draft was skipped".into()))?
        };
        let name = self.view().display.get(&saved.node).cloned().unwrap_or_else(|| draft.name.clone());
        // It is in the vault now. If it can't be forgotten, it will be found there the next time.
        let _ = self.delete_draft(id).await;
        Ok(PublishedDraft { node: saved.node, version: saved.version, name, new_file })
    }

    /// The version of `node` that already has the content of a draft: the save can succeed after all, or be finished by the
    /// recovery of interrupted saves. Saved twice, it would be a conflict, or a second file.
    async fn find_saved(&self, node: Id, based_on: Option<Id>, draft: &Draft) -> Option<Id> {
        let size = draft.content.len() as u64;
        let same_size: Vec<Id> =
            self.with_state(|s| s.versions_of(node).filter(|(_, r)| r.removed.is_none() && r.based_on == based_on && r.size == size).map(|(v, _)| v).collect());
        for version in same_size {
            // One that can't be read is not a reason to keep the draft out of the vault.
            if self.read_file(node, Some(version)).await.is_ok_and(|content| content == draft.content) {
                return Some(version);
            }
        }
        None
    }

    pub async fn delete_draft(&self, id: Id) -> Result<()> {
        self.inner.local.delete(&self.draft_key(&id.to_hex())).await
    }
}
