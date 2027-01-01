//! Common envelope for packs, log segments and checkpoints (spec 05 §3).

use crate::crypto::{Key32, SUITE_V1, VaultKeys, aead_open, aead_seal, nonce, object_key, random_array};
use crate::error::{Error, Result};
use crate::format::Reader;
use crate::ids::Id;
use crate::padme::padme;

pub const MAGIC: [u8; 4] = *b"SDRV";
pub const ENVELOPE_VERSION: u8 = 1;
pub const HEADER_LEN: usize = 48;
pub const TAG_LEN: usize = 16;

pub const OBJ_PACK: u8 = 1;
pub const OBJ_LOG: u8 = 2;
pub const OBJ_CHECKPOINT: u8 = 3;
/// Only in the local state of a device, never in the storage.
pub const OBJ_DRAFT: u8 = 4;

pub const P_BLOB: u32 = 1;
pub const P_DIRECTORY: u32 = 2;
pub const P_FOOTER: u32 = 3;
pub const P_LOG: u32 = 4;
pub const P_CHECKPOINT: u32 = 5;
pub const P_DRAFT: u32 = 6;

/// Maximum CBOR payload of a single-segment object (log segment, checkpoint).
pub const MAX_SINGLE_PAYLOAD: usize = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    pub object_type: u8,
    pub suite: u16,
    pub epoch: u32,
    pub salt: [u8; 32],
}

impl Header {
    pub fn new(object_type: u8, epoch: u32) -> Self {
        Self { object_type, suite: SUITE_V1, epoch, salt: random_array() }
    }

    pub fn to_bytes(&self) -> [u8; HEADER_LEN] {
        let mut b = [0u8; HEADER_LEN];
        b[0..4].copy_from_slice(&MAGIC);
        b[4] = ENVELOPE_VERSION;
        b[5] = self.object_type;
        b[6..8].copy_from_slice(&self.suite.to_le_bytes());
        b[8..12].copy_from_slice(&self.epoch.to_le_bytes());
        b[16..48].copy_from_slice(&self.salt);
        b
    }

    pub fn parse(b: &[u8]) -> Result<Self> {
        if b.len() < HEADER_LEN {
            return Err(Error::format("object shorter than envelope header"));
        }
        let mut r = Reader::new(b, "object shorter than envelope header");
        if r.array::<4>()? != MAGIC {
            return Err(Error::format("bad magic"));
        }
        // Versions and suites start at 1: 0 is damage, not something newer.
        let version = r.u8()?;
        if version > ENVELOPE_VERSION {
            return Err(Error::Unsupported(format!("envelope version {version}")));
        }
        let object_type = r.u8()?;
        let suite = r.u16_le()?;
        if suite > SUITE_V1 {
            return Err(Error::Unsupported(format!("cipher suite {suite:#06x}")));
        }
        if version == 0 || suite == 0 {
            return Err(Error::format("envelope version or cipher suite 0"));
        }
        let epoch = r.u32_le()?;
        if r.array::<4>()? != [0, 0, 0, 0] {
            return Err(Error::format("reserved header bytes not zero"));
        }
        if epoch == 0 {
            return Err(Error::format("key epoch 0"));
        }
        Ok(Self { object_type, suite, epoch, salt: r.array()? })
    }
}

/// Per-object key and associated data.
pub struct ObjectCipher {
    key: Key32,
    aad: [u8; 80],
}

impl ObjectCipher {
    pub fn new(keys: &VaultKeys, header: &Header, object_id: &Id) -> Result<Self> {
        let ek = keys.epoch(header.epoch)?;
        let key = object_key(&ek.obj_root, &header.salt, header.object_type, object_id);
        let mut aad = [0u8; 80];
        aad[..48].copy_from_slice(&header.to_bytes());
        aad[48..64].copy_from_slice(&object_id.0);
        aad[64..80].copy_from_slice(&keys.vault_id.0);
        Ok(Self { key, aad })
    }

    pub fn seal(&self, purpose: u32, counter: u64, pt: &[u8]) -> Vec<u8> {
        aead_seal(&self.key, &nonce(purpose, counter), &self.aad, pt)
    }

    pub fn open(&self, purpose: u32, counter: u64, ct: &[u8]) -> Result<Vec<u8>> {
        aead_open(&self.key, &nonce(purpose, counter), &self.aad, ct)
    }
}

/// Encrypts a single-segment object: header ‖ AEAD(u32 len ‖ cbor ‖ zero padding).
#[expect(clippy::arithmetic_side_effects, clippy::cast_possible_truncation, reason = "sizes of an in-memory buffer, padded by at most 12%")]
pub fn seal_single(keys: &VaultKeys, object_type: u8, purpose: u32, object_id: &Id, cbor: &[u8]) -> Vec<u8> {
    let header = Header::new(object_type, keys.write_epoch);
    #[expect(clippy::expect_used, reason = "`VaultKeys::new` rejects keys without the write epoch")]
    let cipher = ObjectCipher::new(keys, &header, object_id).expect("write epoch present");
    let unpadded = HEADER_LEN + 4 + cbor.len() + TAG_LEN;
    let total = padme(unpadded as u64) as usize;
    let mut pt = Vec::with_capacity(total - HEADER_LEN - TAG_LEN);
    pt.extend_from_slice(&(cbor.len() as u32).to_le_bytes());
    pt.extend_from_slice(cbor);
    pt.resize(total - HEADER_LEN - TAG_LEN, 0);
    let mut out = header.to_bytes().to_vec();
    out.extend_from_slice(&cipher.seal(purpose, 0, &pt));
    out
}

pub fn open_single(keys: &VaultKeys, object_type: u8, purpose: u32, object_id: &Id, data: &[u8]) -> Result<Vec<u8>> {
    let header = Header::parse(data)?;
    if header.object_type != object_type {
        return Err(Error::format("unexpected object type"));
    }
    let cipher = ObjectCipher::new(keys, &header, object_id)?;
    let ct = data.get(HEADER_LEN..).ok_or_else(|| Error::format("object shorter than envelope header"))?;
    let pt = cipher.open(purpose, 0, ct)?;
    let mut r = Reader::new(&pt, "payload too short");
    let len = r.u32_le()? as usize;
    if len > MAX_SINGLE_PAYLOAD {
        return Err(Error::format("payload length out of range"));
    }
    let payload = r.bytes(len).map_err(|_e| Error::format("payload length out of range"))?;
    if r.rest().iter().any(|b| *b != 0) {
        return Err(Error::format("non-zero padding"));
    }
    Ok(payload.to_vec())
}
