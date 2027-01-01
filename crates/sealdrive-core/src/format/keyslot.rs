//! Key slot files `keys/<slot_id>.key` (spec 04 §4, 05 §4).

use minicbor::{Decode, Encode};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto::{Argon2Params, EpochVmk, SUITE_V1, VaultKeys, aead_open, aead_seal, random_array};
use crate::error::{Error, Result};
use crate::format::Reader;
use crate::format::envelope::TAG_LEN;
use crate::ids::Id;

pub const SLOT_MAGIC: [u8; 4] = *b"SDKS";
pub const SLOT_VERSION: u8 = 1;

pub const SLOT_PASSWORD: u8 = 1;
pub const SLOT_RECOVERY: u8 = 2;
pub const SLOT_PASSKEY: u8 = 3;

#[derive(Encode, Decode, Clone, Copy, Debug, PartialEq, Eq)]
#[cbor(map)]
pub struct ArgonCbor {
    #[n(1)]
    pub m: u32,
    #[n(2)]
    pub t: u32,
    #[n(3)]
    pub p: u32,
}

#[derive(Encode, Decode, Clone, Debug, PartialEq, Eq, serde::Serialize)]
#[cbor(map)]
pub struct PasskeyInfo {
    #[n(1)]
    pub rp_id: String,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub credential_id: Vec<u8>,
    #[cbor(n(3), with = "minicbor::bytes")]
    pub prf_salt: [u8; 32],
}

#[derive(Encode, Decode, Clone, Debug)]
#[cbor(map)]
pub struct SlotHeader {
    #[n(1)]
    pub slot_id: Id,
    #[n(2)]
    pub slot_type: u8,
    #[n(3)]
    pub suite: u16,
    #[cbor(n(4), with = "minicbor::bytes")]
    pub kdf_salt: [u8; 16],
    #[cbor(n(5), with = "minicbor::bytes")]
    pub wrap_nonce: [u8; 12],
    #[n(6)]
    pub argon: Option<ArgonCbor>,
    #[n(7)]
    pub passkey: Option<PasskeyInfo>,
    /// That of the bundle: whether the master key was replaced can be known without a credential. Slots made before this
    /// field existed don't have it.
    #[n(8)]
    pub write_epoch: Option<u32>,
}

#[derive(Encode, Decode, Clone, Zeroize, ZeroizeOnDrop)]
#[cbor(map)]
pub struct EpochKeyCbor {
    #[n(1)]
    pub epoch: u32,
    #[cbor(n(2), with = "minicbor::bytes")]
    pub vmk: [u8; 32],
    #[n(3)]
    pub flags: u32,
}

#[derive(Encode, Decode, Clone)]
#[cbor(map)]
pub struct KeyBundle {
    #[n(1)]
    pub vault_id: Id,
    #[cbor(n(2), decode_with = "decode_vmks")]
    pub vmks: Vec<EpochKeyCbor>,
    #[n(3)]
    pub write_epoch: u32,
    #[n(4)]
    pub dedup_epoch: u32,
    #[n(5)]
    pub label: Option<String>,
    #[n(6)]
    pub created: u64,
}

/// Allocates the list at once: one that grows would leave copies of the keys behind.
fn decode_vmks<C>(d: &mut minicbor::Decoder<'_>, ctx: &mut C) -> std::result::Result<Vec<EpochKeyCbor>, minicbor::decode::Error> {
    let count = d.probe().array()?.unwrap_or(0);
    let mut vmks = Vec::with_capacity(usize::try_from(count).unwrap_or(0).min(1024));
    for vmk in d.array_iter_with(ctx)? {
        vmks.push(vmk?);
    }
    Ok(vmks)
}

impl KeyBundle {
    /// At least the size of the encoded bundle: at most 48 bytes per key, and 64 for the rest.
    fn max_encoded_len(&self) -> usize {
        self.vmks.len().saturating_mul(48).saturating_add(self.label.as_ref().map_or(0, String::len)).saturating_add(64)
    }

    pub fn from_keys(keys: &VaultKeys, label: Option<String>, created: u64) -> Self {
        Self {
            vault_id: keys.vault_id,
            vmks: keys.vmks.iter().map(|v| EpochKeyCbor { epoch: v.epoch, vmk: *v.vmk, flags: u32::from(v.dedup_only) }).collect(),
            write_epoch: keys.write_epoch,
            dedup_epoch: keys.dedup_epoch,
            label,
            created,
        }
    }

    /// Encodes the bundle, which holds the keys in clear.
    pub fn to_cbor(&self) -> Result<Zeroizing<Vec<u8>>> {
        // A buffer that grows would leave copies of the keys behind.
        let mut out = Zeroizing::new(Vec::with_capacity(self.max_encoded_len()));
        minicbor::encode(self, &mut *out)?;
        Ok(out)
    }

    pub fn into_keys(self) -> Result<VaultKeys> {
        let vmks = self.vmks.iter().map(|v| EpochVmk { epoch: v.epoch, vmk: Zeroizing::new(v.vmk), dedup_only: v.flags & 1 != 0 }).collect();
        VaultKeys::new(self.vault_id, vmks, self.write_epoch, self.dedup_epoch)
    }
}

/// A parsed key slot file.
#[derive(Clone)]
pub struct KeySlot {
    pub header: SlotHeader,
    prefix: Vec<u8>,
    wrapped: Vec<u8>,
}

impl KeySlot {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes, "not a key slot");
        if bytes.len() < 9 || r.array::<4>()? != SLOT_MAGIC {
            return Err(Error::format("not a key slot"));
        }
        let version = r.u8()?;
        if version != SLOT_VERSION {
            return Err(Error::Unsupported(format!("key slot version {version}")));
        }
        let hlen = r.u32_le()? as usize;
        if hlen > 64 * 1024 {
            return Err(Error::format("bad key slot header length"));
        }
        let header_bytes = r.bytes(hlen).map_err(|_e| Error::format("bad key slot header length"))?;
        let header: SlotHeader = minicbor::decode(header_bytes)?;
        if header.suite != SUITE_V1 {
            return Err(Error::Unsupported(format!("suite {:#06x}", header.suite)));
        }
        match header.slot_type {
            SLOT_PASSWORD if header.argon.is_some() => {}
            SLOT_RECOVERY => {}
            SLOT_PASSKEY if header.passkey.is_some() => {}
            _ => return Err(Error::format("inconsistent key slot type")),
        }
        // Everything before the wrapped bundle is authenticated with it (`unwrap_bundle`).
        let wrapped = r.rest();
        let prefix = bytes.get(..bytes.len().saturating_sub(wrapped.len())).unwrap_or_default();
        Ok(Self { header, prefix: prefix.to_vec(), wrapped: wrapped.to_vec() })
    }

    /// The file that this was read from.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        [self.prefix.as_slice(), &self.wrapped].concat()
    }

    pub fn argon_params(&self) -> Option<Argon2Params> {
        self.header.argon.map(|a| Argon2Params { m_kib: a.m, t: a.t, p: a.p })
    }

    /// Opens the key bundle. It is authenticated together with the ID of its vault, which it also holds: that one is read
    /// first, so that a slot is enough to open a vault whose marker is lost.
    pub fn unwrap_bundle(&self, kek: &[u8; 32]) -> Result<KeyBundle> {
        #[derive(Decode)]
        #[cbor(map)]
        struct Owner {
            #[n(1)]
            vault_id: Id,
        }
        let encrypted = self.wrapped.len().checked_sub(TAG_LEN).and_then(|len| self.wrapped.get(..len)).ok_or(Error::WrongCredentials)?;
        // GCM adds a key stream to the plaintext: encrypting twice decrypts. Nothing here is authenticated yet.
        let unverified = Zeroizing::new(aead_seal(kek, &self.header.wrap_nonce, &[], encrypted));
        let owner: Owner = minicbor::decode(&unverified).map_err(|_e| Error::WrongCredentials)?;
        let mut aad = owner.vault_id.0.to_vec();
        aad.extend_from_slice(&self.prefix);
        // Fails unless this ID is the one that the slot was made with.
        let pt = Zeroizing::new(aead_open(kek, &self.header.wrap_nonce, &aad, &self.wrapped).map_err(|_| Error::WrongCredentials)?);
        Ok(minicbor::decode(&pt)?)
    }

    /// Builds a slot file. `make_kek` receives the header (slot ID and salts) and returns the KEK.
    pub fn build(
        vault_id: &Id,
        slot_type: u8,
        argon: Option<Argon2Params>,
        passkey: Option<PasskeyInfo>,
        bundle: &KeyBundle,
        make_kek: impl FnOnce(&SlotHeader) -> Result<Zeroizing<[u8; 32]>>,
    ) -> Result<(Id, Vec<u8>)> {
        let header = SlotHeader {
            slot_id: Id::random(),
            slot_type,
            suite: SUITE_V1,
            kdf_salt: random_array(),
            wrap_nonce: random_array(),
            argon: argon.map(|a| ArgonCbor { m: a.m_kib, t: a.t, p: a.p }),
            passkey,
            write_epoch: Some(bundle.write_epoch),
        };
        let kek = make_kek(&header)?;
        let hcbor = minicbor::to_vec(&header)?;
        let mut file = SLOT_MAGIC.to_vec();
        file.push(SLOT_VERSION);
        let hlen = u32::try_from(hcbor.len()).map_err(|_e| Error::format("key slot header too large"))?;
        file.extend_from_slice(&hlen.to_le_bytes());
        file.extend_from_slice(&hcbor);
        let mut aad = vault_id.0.to_vec();
        aad.extend_from_slice(&file);
        let pt = bundle.to_cbor()?;
        file.extend_from_slice(&aead_seal(&kek, &header.wrap_nonce, &aad, &pt));
        // Check the exact encoding while the wrapping key is available, without another password derivation.
        if Self::parse(&file)?.unwrap_bundle(&kek)?.into_keys()?.vault_id != *vault_id {
            return Err(Error::integrity("key slot of another vault"));
        }
        Ok((header.slot_id, file))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_key_bundle_fits_its_buffer() {
        for (keys, label) in [(0, None), (1, None), (30, Some("é".repeat(200)))] {
            let bundle = KeyBundle {
                vault_id: Id([0xff; 16]),
                vmks: vec![EpochKeyCbor { epoch: u32::MAX, vmk: [0xff; 32], flags: u32::MAX }; keys],
                write_epoch: u32::MAX,
                dedup_epoch: u32::MAX,
                label,
                created: u64::MAX,
            };
            let encoded = bundle.to_cbor().expect("encode key bundle");
            assert!(encoded.len() <= bundle.max_encoded_len(), "{} > {}", encoded.len(), bundle.max_encoded_len());
            let decoded: KeyBundle = minicbor::decode(&encoded).expect("decode key bundle");
            assert_eq!(decoded.vmks.len(), keys);
            assert_eq!(*decoded.to_cbor().expect("encode key bundle"), *encoded);
        }
    }
}
