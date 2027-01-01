//! Everything read from storage before authentication: a hostile storage provider controls these bytes.
//! The parsers must reject bad input with an error, never panic, hang or allocate without bound.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sealdrive_core::Id;
use sealdrive_core::crypto::{Argon2Params, SUITE_V1, aead_seal, parse_recovery_phrase};
use sealdrive_core::format::envelope::{Header, OBJ_CHECKPOINT, OBJ_LOG, P_CHECKPOINT, P_LOG, open_single};
use sealdrive_core::format::keyslot::{KeySlot, SLOT_MAGIC, SLOT_RECOVERY, SLOT_VERSION, SlotHeader};
use sealdrive_core::format::marker::{Marker, PublicLabel};
use sealdrive_core::format::pack::parse_pack;

const WRAPPING_KEY: [u8; 32] = [7; 32];

/// A key slot whose bundle decrypts to `data`, with a tag that doesn't match. The vault ID is read from the bundle before it
/// is authenticated.
fn key_slot(data: &[u8]) -> KeySlot {
    let wrap_nonce = [6; 12];
    let header = SlotHeader {
        slot_id: Id([4; 16]),
        slot_type: SLOT_RECOVERY,
        suite: SUITE_V1,
        kdf_salt: [5; 16],
        wrap_nonce,
        argon: None,
        passkey: None,
        write_epoch: Some(1),
    };
    let header = minicbor::to_vec(&header).expect("encode key slot header");
    let mut slot = SLOT_MAGIC.to_vec();
    slot.push(SLOT_VERSION);
    slot.extend((header.len() as u32).to_le_bytes());
    slot.extend(header);
    slot.extend(aead_seal(&WRAPPING_KEY, &wrap_nonce, b"not this slot", data));
    KeySlot::parse(&slot).expect("valid key slot")
}

/// Whoever adds a slot must not be able to keep a device busy, or to take all its memory.
fn check_argon(params: Option<Argon2Params>) {
    if let Some(a) = params.filter(|a| a.validate_for_read(false).is_ok()) {
        assert!(a.m_kib <= 2 * 1024 * 1024 && a.cost() <= Argon2Params::MAX_COST, "{a:?}");
        assert!((1..=16).contains(&a.p), "{a:?}");
    }
}

fuzz_target!(|data: &[u8]| {
    let keys = sealdrive_fuzz::keys();
    let id = Id([3; 16]);
    let _ = Header::parse(data);
    // Random bytes must never authenticate.
    assert!(open_single(&keys, OBJ_LOG, P_LOG, &id, data).is_err());
    assert!(open_single(&keys, OBJ_CHECKPOINT, P_CHECKPOINT, &id, data).is_err());
    assert!(parse_pack(&keys, &id, data).is_err());
    // Plaintext objects: the marker, public labels, key slots, and a typed recovery phrase.
    let _ = Marker::parse(data);
    let _ = PublicLabel::parse(data);
    if let Ok(slot) = KeySlot::parse(data) {
        assert!(slot.unwrap_bundle(&WRAPPING_KEY).is_err());
        check_argon(slot.argon_params());
    }
    // Parameters that a slot with valid CBOR can have: random bytes rarely make one.
    if let Some((numbers, _)) = data.split_first_chunk::<9>() {
        let [m @ .., t, p0, p1, p2, p3] = *numbers;
        let p = u32::from_le_bytes([p0, p1, p2, p3]);
        check_argon(Some(Argon2Params { m_kib: u32::from_le_bytes(m), t: t.into(), p }));
        check_argon(Some(Argon2Params { m_kib: u32::from_le_bytes(m) >> 10, t: p, p: 1 }));
    }
    assert!(key_slot(data).unwrap_bundle(&WRAPPING_KEY).is_err());
    let _ = parse_recovery_phrase(&String::from_utf8_lossy(data));
});
