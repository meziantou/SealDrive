//! Suite 0x0001: AES-256-GCM with per-object HKDF-SHA-256 keys, HMAC-SHA-256 chunk IDs, Argon2id.

use std::collections::BTreeMap;

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use ctutils::CtEq as _;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::ids::{ChunkId, Id};

pub const SUITE_V1: u16 = 0x0001;

pub type Key32 = Zeroizing<[u8; 32]>;

pub fn random_array<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    #[cfg(feature = "deterministic-random")]
    if test_random::fill(&mut b) {
        return b;
    }
    #[expect(clippy::expect_used, reason = "without the OS generator no key or nonce is safe: stop rather than go on")]
    getrandom::fill(&mut b).expect("OS random number generator unavailable");
    b
}

/// Test builds only (feature `deterministic-random`, never enabled in an application): random bytes (IDs, keys,
/// nonces, salts) derived from a seed, so that a randomized test replays exactly and a failure can be shrunk.
#[cfg(feature = "deterministic-random")]
mod test_random {
    use std::cell::Cell;

    thread_local! {
        static STATE: Cell<Option<u64>> = const { Cell::new(None) };
    }

    /// Fills `out` from the seeded generator if this thread has one.
    pub(super) fn fill(out: &mut [u8]) -> bool {
        STATE.with(|s| {
            let Some(mut x) = s.get() else { return false };
            for part in out.chunks_mut(8) {
                // SplitMix64.
                x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
                let mut z = x;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                for (dst, src) in part.iter_mut().zip(z.to_le_bytes()) {
                    *dst = src;
                }
            }
            s.set(Some(x));
            true
        })
    }

    /// Makes `random_array` (and so `Id::random`) on the calling thread return bytes derived from `seed`
    /// (`None`: the OS generator again).
    pub fn seed(seed: Option<u64>) {
        STATE.with(|s| s.set(seed));
    }
}

#[cfg(feature = "deterministic-random")]
pub use test_random::seed as seed_random_for_tests;

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

#[expect(clippy::expect_used, reason = "callers ask for 32 bytes; HKDF-SHA256 only fails above 8160")]
pub fn hkdf(salt: Option<&[u8]>, ikm: &[u8], info: &[&[u8]], out: &mut [u8]) {
    let hk = Hkdf::<Sha256>::new(salt, ikm);
    hk.expand_multi_info(info, out).expect("hkdf output length");
}

pub fn hkdf32(salt: Option<&[u8]>, ikm: &[u8], info: &[&[u8]]) -> Key32 {
    let mut out = Zeroizing::new([0u8; 32]);
    hkdf(salt, ikm, info, out.as_mut());
    out
}

#[expect(clippy::expect_used, reason = "HMAC accepts keys of any length")]
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac key");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

pub fn nonce(purpose: u32, counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..4].copy_from_slice(&purpose.to_be_bytes());
    n[4..].copy_from_slice(&counter.to_be_bytes());
    n
}

#[expect(clippy::expect_used, reason = "AES-GCM only fails above 64 GiB of plaintext; objects are at most 64 MiB")]
pub fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let cipher = Aes256Gcm::new(&(*key).into());
    cipher.encrypt(&(*nonce).into(), Payload { msg: pt, aad }).expect("aes-gcm encrypt")
}

pub fn aead_open(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new(&(*key).into());
    cipher.decrypt(&(*nonce).into(), Payload { msg: ct, aad }).map_err(|_| Error::integrity("authentication failed"))
}

pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// Argon2id parameters stored in a password key slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon2Params {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl Argon2Params {
    pub const DEFAULT: Self = Self { m_kib: 131_072, t: 3, p: 1 };
    /// Cheap parameters, only for tests (never accepted for real vaults unless `allow_weak` is set).
    pub const TEST_ONLY: Self = Self { m_kib: 256, t: 1, p: 1 };

    /// Of `cost`: about 2 seconds on a computer of 2026, and more than 10 times `DEFAULT`.
    pub const MAX_COST: u64 = 4 * 1024 * 1024;
    /// The most that RFC 9106 recommends.
    const MAX_M_KIB: u32 = 2 * 1024 * 1024;

    /// The memory filled in all the passes, in KiB: the time is proportional to it. `p` doesn't count: one thread does it all.
    pub fn cost(&self) -> u64 {
        u64::from(self.m_kib).saturating_mul(u64::from(self.t))
    }

    pub fn validate_for_read(&self, allow_weak: bool) -> Result<()> {
        if self.m_kib > Self::MAX_M_KIB || self.t > 64 || self.p == 0 || self.p > 16 || self.cost() > Self::MAX_COST {
            return Err(Error::format("argon2 parameters too large"));
        }
        if !allow_weak && (self.m_kib < 65_536 || self.t < 2) {
            return Err(Error::format("argon2 parameters too weak"));
        }
        Ok(())
    }
}

pub fn argon2id(password: &[u8], salt: &[u8], params: Argon2Params) -> Result<Key32> {
    use argon2::{Algorithm, Argon2, Block, Params, Version};
    let p = Params::new(params.m_kib, params.t, params.p, Some(32)).map_err(|e| Error::format(format!("argon2: {e}")))?;
    let a = Argon2::new(Algorithm::Argon2id, Version::V0x13, p);
    let mut out = Zeroizing::new([0u8; 32]);
    // Allocated here, because the library aborts when there isn't enough memory: a phone's browser can refuse 128 MiB.
    let count = a.params().block_count();
    let mut memory = Zeroizing::new(Vec::new());
    memory.try_reserve_exact(count).map_err(|_| Error::OutOfMemory { mib: params.m_kib.div_ceil(1024) })?;
    memory.resize(count, Block::new());
    a.hash_password_into_with_memory(password, salt, out.as_mut(), memory.as_mut_slice()).map_err(|e| Error::Other(format!("argon2: {e}")))?;
    Ok(out)
}

/// NFC-normalizes a password as required by the spec.
pub fn normalize_password(pw: &str) -> Zeroizing<Vec<u8>> {
    use unicode_normalization::UnicodeNormalization;
    // NFC makes UTF-8 text at most 3 times longer: a buffer that grows would leave copies behind.
    let mut out = Zeroizing::new(Vec::with_capacity(pw.len().saturating_mul(3)));
    for c in pw.nfc() {
        out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
    }
    out
}

/// Keys derived from one VMK epoch.
pub struct EpochKeys {
    pub obj_root: Key32,
}

/// Keys used for chunk identity and chunk boundaries (dedup epoch).
pub struct DedupKeys {
    pub chunk_mac: Key32,
    pub gear: Box<[u64; 256]>,
}

impl Drop for DedupKeys {
    fn drop(&mut self) {
        self.gear.zeroize();
    }
}

impl DedupKeys {
    pub fn chunk_id(&self, data: &[u8]) -> ChunkId {
        ChunkId(hmac_sha256(self.chunk_mac.as_ref(), data))
    }
}

fn prk(vmk: &[u8; 32], vault_id: &Id) -> Hkdf<Sha256> {
    let mut salt = b"SealDrive/v1".to_vec();
    salt.extend_from_slice(&vault_id.0);
    Hkdf::<Sha256>::new(Some(&salt), vmk)
}

pub fn derive_epoch_keys(vmk: &[u8; 32], vault_id: &Id) -> EpochKeys {
    let hk = prk(vmk, vault_id);
    let mut obj_root = Zeroizing::new([0u8; 32]);
    #[expect(clippy::expect_used, reason = "32 bytes is below HKDF-SHA256's 8160-byte limit")]
    hk.expand(b"SealDrive/v1/object-root", obj_root.as_mut()).expect("hkdf output length");
    EpochKeys { obj_root }
}

#[expect(clippy::expect_used, reason = "32 and 2048 bytes are below HKDF-SHA256's 8160-byte limit")]
pub fn derive_dedup_keys(vmk: &[u8; 32], vault_id: &Id) -> DedupKeys {
    let hk = prk(vmk, vault_id);
    let mut chunk_mac = Zeroizing::new([0u8; 32]);
    hk.expand(b"SealDrive/v1/chunk-id", chunk_mac.as_mut()).expect("hkdf output length");
    let mut raw = Zeroizing::new([0u8; 2048]);
    hk.expand(b"SealDrive/v1/cdc-gear", raw.as_mut()).expect("hkdf output length");
    let mut gear = Box::new([0u64; 256]);
    for (g, bytes) in gear.iter_mut().zip(raw.as_chunks::<8>().0) {
        *g = u64::from_le_bytes(*bytes);
    }
    DedupKeys { chunk_mac, gear }
}

pub fn object_key(obj_root: &[u8; 32], salt: &[u8; 32], object_type: u8, object_id: &Id) -> Key32 {
    hkdf32(Some(salt), obj_root, &[b"SealDrive/v1/object", &[object_type], &object_id.0])
}

/// One VMK of the key bundle.
#[derive(Clone)]
pub struct EpochVmk {
    pub epoch: u32,
    pub vmk: Key32,
    pub dedup_only: bool,
}

/// All unlocked key material of a vault.
pub struct VaultKeys {
    pub vault_id: Id,
    pub vmks: Vec<EpochVmk>,
    pub write_epoch: u32,
    pub dedup_epoch: u32,
    pub epochs: BTreeMap<u32, EpochKeys>,
    pub dedup: DedupKeys,
}

impl VaultKeys {
    pub fn new(vault_id: Id, vmks: Vec<EpochVmk>, write_epoch: u32, dedup_epoch: u32) -> Result<Self> {
        let mut epochs = BTreeMap::new();
        for v in &vmks {
            epochs.insert(v.epoch, derive_epoch_keys(&v.vmk, &vault_id));
        }
        let dedup_vmk = vmks.iter().find(|v| v.epoch == dedup_epoch).ok_or_else(|| Error::format("dedup epoch missing from key bundle"))?;
        if !epochs.contains_key(&write_epoch) {
            return Err(Error::format("write epoch missing from key bundle"));
        }
        let dedup = derive_dedup_keys(&dedup_vmk.vmk, &vault_id);
        Ok(Self { vault_id, vmks, write_epoch, dedup_epoch, epochs, dedup })
    }

    pub fn generate(vault_id: Id) -> Self {
        let vmk = EpochVmk { epoch: 1, vmk: Zeroizing::new(random_array()), dedup_only: false };
        #[expect(clippy::expect_used, reason = "the only epoch, 1, is both the write and the dedup epoch")]
        Self::new(vault_id, vec![vmk], 1, 1).expect("epoch 1 exists")
    }

    pub fn epoch(&self, epoch: u32) -> Result<&EpochKeys> {
        self.epochs.get(&epoch).ok_or(Error::UnknownKeyEpoch)
    }
}

/// KEK derivations for key slots.
pub fn kek_password(password: &str, salt: &[u8; 16], params: Argon2Params, slot_id: &Id) -> Result<Key32> {
    let pw = normalize_password(password);
    let a = argon2id(&pw, salt, params)?;
    Ok(hkdf32(None, a.as_ref(), &[b"SealDrive/v1/keyslot/password", &slot_id.0]))
}

pub fn kek_recovery(secret: &[u8; 32], salt: &[u8; 16], slot_id: &Id) -> Key32 {
    hkdf32(Some(salt), secret, &[b"SealDrive/v1/keyslot/recovery", &slot_id.0])
}

pub fn kek_passkey(prf: &[u8], salt: &[u8; 16], slot_id: &Id) -> Key32 {
    hkdf32(Some(salt), prf, &[b"SealDrive/v1/keyslot/passkey", &slot_id.0])
}

/// Recovery phrase: 24 BIP-39 English words encoding 256 bits.
#[expect(clippy::expect_used, reason = "BIP-39 accepts 32 bytes of entropy")]
pub fn recovery_phrase(secret: &[u8; 32]) -> Zeroizing<String> {
    let mnemonic = bip39::Mnemonic::from_entropy(secret).expect("32-byte entropy");
    // English words have at most 8 letters: a string that grows would leave copies behind.
    let mut phrase = Zeroizing::new(String::with_capacity(24 * 9));
    for word in mnemonic.words() {
        if !phrase.is_empty() {
            phrase.push(' ');
        }
        phrase.push_str(word);
    }
    phrase
}

pub fn parse_recovery_phrase(phrase: &str) -> Result<Zeroizing<[u8; 32]>> {
    let mut normalized = Zeroizing::new(String::with_capacity(phrase.len()));
    for word in phrase.split_whitespace() {
        if !normalized.is_empty() {
            normalized.push(' ');
        }
        normalized.extend(word.chars().flat_map(char::to_lowercase));
    }
    let m = bip39::Mnemonic::parse_normalized(&normalized).map_err(|_| Error::WrongCredentials)?;
    let (entropy, len) = m.to_entropy_array();
    let entropy = Zeroizing::new(entropy);
    let secret = entropy.first_chunk::<32>().ok_or(Error::WrongCredentials)?;
    if len != 32 {
        return Err(Error::WrongCredentials);
    }
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(secret);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_parameters_have_a_bounded_cost() {
        let read = |m_kib, t, p| Argon2Params { m_kib, t, p }.validate_for_read(false).is_ok();
        // What the apps and the command line make, also with the passes calibrated as spec 04 §4.1 allows.
        for t in 3..=32 {
            assert!(read(131_072, t, 1), "{t}");
        }
        assert!(read(65_536, 2, 1) && read(65_536, 64, 16) && read(1024 * 1024, 4, 4) && read(2 * 1024 * 1024, 2, 4));
        assert!(!read(65_535, 2, 1) && !read(65_536, 1, 1) && !read(131_072, 3, 0) && !read(131_072, 3, 17));
        // Each one is within the limits of its own, but not both.
        assert!(!read(131_072, 33, 1) && !read(1024 * 1024, 5, 1) && !read(2 * 1024 * 1024, 3, 1));
        assert!(!read(2 * 1024 * 1024 + 1, 1, 1) && !read(4 * 1024 * 1024, 2, 1) && !read(u32::MAX, u32::MAX, 1));
    }

    #[test]
    fn ct_eq_compares_content_and_length() {
        assert!(ct_eq(&[], &[]));
        assert!(ct_eq(&[7; 32], &[7; 32]));
        assert!(!ct_eq(&[7; 32], &[7; 31]));
        assert!(!ct_eq(&[], &[0]));
        for i in 0..32 {
            let mut other = [7; 32];
            other[i] ^= 0x80;
            assert!(!ct_eq(&[7; 32], &other), "byte {i}");
        }
    }

    #[test]
    fn seal_open_roundtrip() {
        let k = [7u8; 32];
        let n = nonce(1, 5);
        let ct = aead_seal(&k, &n, b"aad", b"hello");
        assert_eq!(aead_open(&k, &n, b"aad", &ct).expect("open freshly sealed data"), b"hello");
        assert!(aead_open(&k, &n, b"aaX", &ct).is_err());
        assert!(aead_open(&k, &nonce(1, 6), b"aad", &ct).is_err());
    }

    #[test]
    fn recovery_roundtrip() {
        let s = random_array::<32>();
        let p = recovery_phrase(&s);
        assert_eq!(p.split(' ').count(), 24);
        assert_eq!(*parse_recovery_phrase(&p.to_uppercase()).expect("parse recovery phrase"), s);
        let mut words: Vec<&str> = p.split(' ').collect();
        words.swap(0, 1);
        let swapped = words.join(" ");
        if swapped != *p {
            assert!(!parse_recovery_phrase(&swapped).is_ok_and(|parsed| *parsed == s));
        }
    }
}
