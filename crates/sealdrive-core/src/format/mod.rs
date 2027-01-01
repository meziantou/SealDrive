//! Byte-level codecs for every stored object (spec 05).

pub mod envelope;
pub mod keyslot;
pub mod marker;
pub mod objects;
pub mod pack;

pub const PREFIX_KEYS: &str = "keys/";
pub const PREFIX_LOGS: &str = "logs/";
pub const PREFIX_CHECKPOINTS: &str = "checkpoints/";
pub const PREFIX_PACKS: &str = "packs/";
pub const PREFIX_LABELS: &str = "labels/";
pub const MARKER_NAME: &str = "sealdrive.json";

use crate::error::{Error, Result};
use crate::ids::Id;

/// Reads fields one after the other from untrusted bytes. Every read checks the length, so a short input is a
/// format error (with the message given to `new`), never a panic.
pub(crate) struct Reader<'a> {
    data: &'a [u8],
    too_short: &'static str,
}

impl<'a> Reader<'a> {
    pub(crate) const fn new(data: &'a [u8], too_short: &'static str) -> Self {
        Self { data, too_short }
    }

    fn short(&self) -> Error {
        Error::format(self.too_short)
    }

    pub(crate) fn bytes(&mut self, len: usize) -> Result<&'a [u8]> {
        let (head, tail) = self.data.split_at_checked(len).ok_or_else(|| self.short())?;
        self.data = tail;
        Ok(head)
    }

    pub(crate) fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        let (head, tail) = self.data.split_first_chunk::<N>().ok_or_else(|| self.short())?;
        self.data = tail;
        Ok(*head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8> {
        self.array::<1>().map(|[b]| b)
    }

    pub(crate) fn u16_le(&mut self) -> Result<u16> {
        self.array().map(u16::from_le_bytes)
    }

    pub(crate) fn u32_le(&mut self) -> Result<u32> {
        self.array().map(u32::from_le_bytes)
    }

    pub(crate) fn u64_le(&mut self) -> Result<u64> {
        self.array().map(u64::from_le_bytes)
    }

    /// The bytes not read yet.
    pub(crate) const fn rest(&self) -> &'a [u8] {
        self.data
    }
}

pub fn pack_name(id: &Id) -> String {
    let h = id.to_hex();
    format!("packs/{}/{}", h.get(..2).unwrap_or_default(), h)
}

pub fn log_name(id: &Id) -> String {
    format!("logs/{id}")
}

pub fn checkpoint_name(id: &Id) -> String {
    format!("checkpoints/{id}")
}

pub fn slot_name(id: &Id) -> String {
    format!("keys/{id}.key")
}

pub fn label_name(id: &Id) -> String {
    format!("labels/{id}.json")
}

/// Extracts the object ID from a listed name (`logs/<id>`, `packs/xx/<id>`, `keys/<id>.key`, ...).
pub fn id_from_name(name: &str) -> Option<Id> {
    let last = name.rsplit('/').next()?;
    let stem = last.split('.').next()?;
    let id = Id::from_hex(stem)?;
    if let Some(rest) = name.strip_prefix(PREFIX_PACKS) {
        let shard = rest.split('/').next()?;
        if stem.get(..2) != Some(shard) || rest.split('/').count() != 2 {
            return None;
        }
    } else if name.matches('/').count() != 1 {
        return None;
    }
    Some(id)
}
