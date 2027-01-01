//! Pack objects (spec 05 §5).

use std::io::Read;

use minicbor::{Decode, Encode};

use super::envelope::{HEADER_LEN, Header, OBJ_PACK, ObjectCipher, P_BLOB, P_DIRECTORY, P_FOOTER, TAG_LEN};
use crate::crypto::VaultKeys;
use crate::error::{Error, Result};
use crate::format::Reader;
use crate::ids::Id;
use crate::padme::padme;

pub const BLOB_DATA: u8 = 1;
pub const BLOB_CHUNK_LIST: u8 = 2;
pub const BLOB_INDEX_PAGE: u8 = 3;
pub const BLOB_CHECKPOINT_COPY: u8 = 4;

pub const CODEC_RAW: u8 = 0;
pub const CODEC_ZSTD: u8 = 1;

pub const MAX_BLOB_PAYLOAD: usize = 16 * 1024 * 1024;
/// Decompression stops one byte past the limit, so that an oversized payload is detected without decompressing it all.
const ZSTD_OUTPUT_LIMIT: u64 = MAX_BLOB_PAYLOAD as u64 + 1;
pub const FOOTER_LEN: usize = 64;

#[derive(Encode, Decode, Clone, Debug)]
#[cbor(map)]
pub struct PackDirectory {
    #[n(1)]
    pub format: u32,
    #[n(2)]
    pub entries: Vec<DirEntry>,
    #[n(3)]
    pub created: u64,
    #[n(4)]
    pub device: Id,
}

#[derive(Encode, Decode, Clone, Debug)]
#[cbor(array)]
pub struct DirEntry {
    #[cbor(n(0), with = "minicbor::bytes")]
    pub id: Vec<u8>,
    #[n(1)]
    pub blob_type: u8,
    #[n(2)]
    pub offset: u64,
    #[n(3)]
    pub ct_len: u32,
    #[n(4)]
    pub plain_len: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BlobLoc {
    pub index: u32,
    pub offset: u64,
    pub ct_len: u32,
    pub plain_len: u32,
}

/// The level of a payload that has no setting of its own (index pages), and the default of `compression.level`.
pub const DEFAULT_COMPRESSION_LEVEL: u8 = 3;
/// Levels 20 to 22 of zstd are left out: they need far more memory, for almost nothing on payloads of a few MiB.
pub const MAX_COMPRESSION_LEVEL: u8 = 19;

/// One zstd frame, or `None` if the library fails: the payload is then stored as it is.
#[cfg(feature = "native-zstd")]
fn compress(payload: &[u8], level: u8) -> Option<Vec<u8>> {
    zstd::bulk::compress(payload, i32::from(level.clamp(1, MAX_COMPRESSION_LEVEL))).ok()
}

/// One zstd frame. `ruzstd` has a single level: `level` is ignored.
#[cfg(not(feature = "native-zstd"))]
#[expect(clippy::unnecessary_wraps, reason = "same signature as the native version")]
fn compress(payload: &[u8], _level: u8) -> Option<Vec<u8>> {
    Some(ruzstd::encoding::compress_to_vec(payload, ruzstd::encoding::CompressionLevel::Fastest))
}

/// Avoid compressing entire media chunks when even a sample from several regions doesn't shrink.
#[expect(clippy::arithmetic_side_effects, clippy::indexing_slicing, reason = "the payload has at least 64 KiB: every sampled part is inside it")]
fn worth_compressing(payload: &[u8]) -> bool {
    const PART: usize = 2048;
    if payload.len() < 64 * 1024 {
        return true;
    }
    let mut sample = [0; PART * 4];
    for (i, part) in sample.as_chunks_mut::<PART>().0.iter_mut().enumerate() {
        let start = (payload.len() - PART) * i / 3;
        part.copy_from_slice(&payload[start..start + PART]);
    }
    compress(&sample, 1).is_some_and(|c| c.len() < sample.len())
}

/// `level` is the zstd level, or `None` to store the payload as it is.
pub fn encode_blob(blob_type: u8, payload: &[u8], level: Option<u8>) -> Vec<u8> {
    if let Some(level) = level
        && payload.len() >= 64
        && (blob_type != BLOB_DATA || worth_compressing(payload))
        && let Some(c) = compress(payload, level)
        && c.len() <= payload.len().saturating_sub(payload.len() / 32)
    {
        let mut v = Vec::with_capacity(c.len().saturating_add(2));
        v.push(CODEC_ZSTD);
        v.push(blob_type);
        v.extend_from_slice(&c);
        return v;
    }
    let mut v = Vec::with_capacity(payload.len().saturating_add(2));
    v.push(CODEC_RAW);
    v.push(blob_type);
    v.extend_from_slice(payload);
    v
}

pub fn decode_blob(plain: &[u8], expected_len: Option<usize>) -> Result<(u8, Vec<u8>)> {
    let &[codec, blob_type, ref data @ ..] = plain else {
        return Err(Error::format("blob too short"));
    };
    let payload = match codec {
        CODEC_RAW => data.to_vec(),
        CODEC_ZSTD => {
            let mut src = data;
            let dec = ruzstd::decoding::StreamingDecoder::new(&mut src).map_err(|e| Error::format(format!("zstd: {e}")))?;
            let mut out = Vec::new();
            dec.take(ZSTD_OUTPUT_LIMIT).read_to_end(&mut out).map_err(|e| Error::format(format!("zstd: {e}")))?;
            out
        }
        c => return Err(Error::Unsupported(format!("codec {c}"))),
    };
    if payload.len() > MAX_BLOB_PAYLOAD {
        return Err(Error::format("blob payload too large"));
    }
    if let Some(n) = expected_len
        && payload.len() != n
    {
        return Err(Error::integrity("blob length mismatch"));
    }
    Ok((blob_type, payload))
}

pub struct PackBuilder {
    pub id: Id,
    pub header: Header,
    cipher: ObjectCipher,
    buf: Vec<u8>,
    entries: Vec<DirEntry>,
}

impl PackBuilder {
    pub fn new(keys: &VaultKeys) -> Self {
        let id = Id::random();
        let header = Header::new(OBJ_PACK, keys.write_epoch);
        #[expect(clippy::expect_used, reason = "`VaultKeys::new` rejects keys without the write epoch")]
        let cipher = ObjectCipher::new(keys, &header, &id).expect("write epoch");
        Self { id, header, cipher, buf: header.to_bytes().to_vec(), entries: Vec::new() }
    }

    pub const fn len(&self) -> usize {
        self.buf.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub const fn blob_count(&self) -> usize {
        self.entries.len()
    }

    #[expect(clippy::cast_possible_truncation, reason = "a payload is at most 16 MiB and a pack holds far fewer than 2^32 blobs")]
    pub fn add_blob(&mut self, blob_type: u8, id: &[u8], payload: &[u8], level: Option<u8>) -> BlobLoc {
        assert!(payload.len() <= MAX_BLOB_PAYLOAD);
        let index = self.entries.len() as u32;
        let plain = encode_blob(blob_type, payload, level);
        let ct = self.cipher.seal(P_BLOB, u64::from(index), &plain);
        let loc = BlobLoc { index, offset: self.buf.len() as u64, ct_len: ct.len() as u32, plain_len: payload.len() as u32 };
        self.buf.extend_from_slice(&ct);
        self.entries.push(DirEntry { id: id.to_vec(), blob_type, offset: loc.offset, ct_len: loc.ct_len, plain_len: loc.plain_len });
        loc
    }

    /// Seals the pack: directory, Padmé padding (inside the directory) and footer.
    #[expect(clippy::arithmetic_side_effects, clippy::cast_possible_truncation, reason = "sizes of an in-memory pack (tens of MiB), padded by at most 12%")]
    pub fn finish(self, created_ms: u64, device: Id) -> (Id, Vec<u8>) {
        let dir = PackDirectory { format: 1, entries: self.entries, created: created_ms, device };
        #[expect(clippy::expect_used, reason = "encoding a derived `Encode` type into a `Vec` cannot fail")]
        let cbor = minicbor::to_vec(&dir).expect("encode directory");
        let blobs_end = self.buf.len() as u64;
        let unpadded = self.buf.len() + 4 + cbor.len() + TAG_LEN + FOOTER_LEN;
        let total = padme(unpadded as u64) as usize;
        let mut dir_plain = Vec::with_capacity(4 + cbor.len() + (total - unpadded));
        dir_plain.extend_from_slice(&(cbor.len() as u32).to_le_bytes());
        dir_plain.extend_from_slice(&cbor);
        dir_plain.resize(4 + cbor.len() + (total - unpadded), 0);
        let dir_ct = self.cipher.seal(P_DIRECTORY, 0, &dir_plain);
        let mut buf = self.buf;
        let dir_offset = buf.len() as u64;
        buf.extend_from_slice(&dir_ct);
        let mut footer = [0u8; 48];
        footer[0..8].copy_from_slice(&dir_offset.to_le_bytes());
        footer[8..12].copy_from_slice(&(dir_ct.len() as u32).to_le_bytes());
        footer[12..16].copy_from_slice(&(dir.entries.len() as u32).to_le_bytes());
        footer[16..24].copy_from_slice(&blobs_end.to_le_bytes());
        buf.extend_from_slice(&self.cipher.seal(P_FOOTER, 0, &footer));
        debug_assert_eq!(buf.len(), total);
        (self.id, buf)
    }
}

pub fn open_blob(cipher: &ObjectCipher, index: u32, ct: &[u8], expected_len: Option<usize>) -> Result<(u8, Vec<u8>)> {
    let plain = cipher.open(P_BLOB, u64::from(index), ct)?;
    decode_blob(&plain, expected_len)
}

#[derive(Debug, Clone, Copy)]
pub struct Footer {
    pub dir_offset: u64,
    pub dir_ct_len: u32,
    pub blob_count: u32,
    pub blobs_end: u64,
}

pub fn read_footer(cipher: &ObjectCipher, last: &[u8]) -> Result<Footer> {
    let pt = cipher.open(P_FOOTER, 0, last)?;
    let mut r = Reader::new(&pt, "bad pack footer");
    let footer = Footer { dir_offset: r.u64_le()?, dir_ct_len: r.u32_le()?, blob_count: r.u32_le()?, blobs_end: r.u64_le()? };
    if pt.len() != 48 || r.rest().iter().any(|b| *b != 0) {
        return Err(Error::format("bad pack footer"));
    }
    Ok(footer)
}

pub fn read_directory(cipher: &ObjectCipher, dir_ct: &[u8]) -> Result<PackDirectory> {
    let pt = cipher.open(P_DIRECTORY, 0, dir_ct)?;
    let mut r = Reader::new(&pt, "directory too short");
    let len = r.u32_le()? as usize;
    let cbor = r.bytes(len).map_err(|_e| Error::format("bad directory padding"))?;
    if r.rest().iter().any(|b| *b != 0) {
        return Err(Error::format("bad directory padding"));
    }
    Ok(minicbor::decode(cbor)?)
}

/// A fully parsed pack: its header, directory and every blob as `(blob type, payload)`.
pub type ParsedPack = (Header, PackDirectory, Vec<(u8, Vec<u8>)>);

/// Fully parses and authenticates a pack (used by verify and repair).
pub fn parse_pack(keys: &VaultKeys, id: &Id, data: &[u8]) -> Result<ParsedPack> {
    let header = Header::parse(data)?;
    if header.object_type != OBJ_PACK || data.len() < HEADER_LEN + FOOTER_LEN {
        return Err(Error::format("not a pack"));
    }
    let cipher = ObjectCipher::new(keys, &header, id)?;
    let Some((body, footer_ct)) = data.split_last_chunk::<FOOTER_LEN>() else {
        return Err(Error::format("not a pack"));
    };
    let footer = read_footer(&cipher, footer_ct)?;
    let dir_end = footer.dir_offset.checked_add(u64::from(footer.dir_ct_len)).ok_or_else(|| Error::format("bad footer"))?;
    if dir_end != body.len() as u64 || footer.blobs_end != footer.dir_offset {
        return Err(Error::format("pack layout mismatch"));
    }
    let dir_ct = usize::try_from(footer.dir_offset).ok().and_then(|o| body.get(o..)).ok_or_else(|| Error::format("pack layout mismatch"))?;
    let dir = read_directory(&cipher, dir_ct)?;
    if dir.entries.len() != footer.blob_count as usize {
        return Err(Error::format("blob count mismatch"));
    }
    let mut blobs = Vec::with_capacity(dir.entries.len());
    let mut expected_offset = HEADER_LEN as u64;
    for (i, e) in dir.entries.iter().enumerate() {
        if e.offset != expected_offset {
            return Err(Error::format("blob offsets not contiguous"));
        }
        let end = e.offset.checked_add(u64::from(e.ct_len)).filter(|end| *end <= footer.dir_offset);
        let ct = end.and_then(|end| body.get(usize::try_from(e.offset).ok()?..usize::try_from(end).ok()?));
        let (Some(end), Some(ct)) = (end, ct) else {
            return Err(Error::format("blob beyond directory"));
        };
        let index = u32::try_from(i).map_err(|_e| Error::format("blob count mismatch"))?;
        let (t, payload) = open_blob(&cipher, index, ct, Some(e.plain_len as usize))?;
        if t != e.blob_type {
            return Err(Error::integrity("blob type mismatch"));
        }
        blobs.push((t, payload));
        expected_offset = end;
    }
    Ok((header, dir, blobs))
}
