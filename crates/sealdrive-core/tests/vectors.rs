//! The values published in docs/storage-format.md §29, against the code of this version (spec 13 §2).
//!
//! Every other test encrypts and decrypts with the same code: it would also pass after a change that makes every existing
//! vault unreadable. Every change to the storage must be backward compatible (docs/storage-format.md, "Compatibility"): a
//! test that fails here means that the code is wrong, not the value. Add values for what is new, and keep the others.
#![expect(
    clippy::expect_used,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation,
    clippy::indexing_slicing,
    reason = "test code: fails loudly on unexpected values"
)]

use sealdrive_core::chunker::{ChunkParams, Chunker};
use sealdrive_core::crypto::{
    Argon2Params, SUITE_V1, VaultKeys, aead_seal, argon2id, derive_dedup_keys, derive_epoch_keys, kek_password, kek_recovery, normalize_password, object_key,
    parse_recovery_phrase, recovery_phrase, seed_random_for_tests, sha256,
};
use sealdrive_core::format::envelope::{
    Header, OBJ_CHECKPOINT, OBJ_LOG, OBJ_PACK, ObjectCipher, P_BLOB, P_CHECKPOINT, P_DIRECTORY, P_FOOTER, P_LOG, open_single, seal_single,
};
use sealdrive_core::format::keyslot::{ArgonCbor, EpochKeyCbor, KeyBundle, KeySlot, SLOT_PASSWORD, SLOT_RECOVERY, SlotHeader};
use sealdrive_core::format::marker::Marker;
use sealdrive_core::format::objects::LogSegment;
use sealdrive_core::format::pack::{BLOB_DATA, CODEC_RAW, DirEntry, PackBuilder, PackDirectory, parse_pack};
use sealdrive_core::format::{MARKER_NAME, log_name, pack_name, slot_name};
use sealdrive_core::hex;
use sealdrive_core::localstore::MemoryLocalStore;
use sealdrive_core::padme::padme;
use sealdrive_core::state::{Attrs, Content, Lifecycle, ListRef, LocEntry, Op, SettingValue, TrashInfo, Ts, VersionRecord};
use sealdrive_core::storage::{Backend, MemoryBackend};
use sealdrive_core::{ChunkId, Credential, Id, LockedVault, VaultOptions};

const PASSWORD: &str = "correct horse battery";
const TIME: u64 = 1_798_498_000_000;
const VAULT: Id = Id(seq(0));
const VMK: [u8; 32] = seq(0x20);
const SLOT: Id = Id([0x51; 16]);
const DEVICE: Id = Id([0xd1; 16]);
const PACK: Id = Id([0xa1; 16]);
const LOG: Id = Id([0xb1; 16]);
const CONTENT: &[u8] = b"hello world\n";
const CHUNK_ID: &str = "6761ef4ceb887756f92ee3e9e078ac12db514b7fb7a65622df9d7432c5a3bc79";
const KEK_RECOVERY: &str = "fdda44b575a1a22477a840fe2d829b93c3ffb49105bee1c41c4d33e7a8414bd4";
const KEK_PASSKEY: &str = "fb64dd274f96436930b9ffd9d45383d8ffae4c89dfc63cedf173d4a1cda14555";
const WRITTEN: [&str; 4] = ["8806c0eae771e4a4", "f56bd96e56067864", "8e66ee7da3410108", "a8208bc2f0170a90"];
const SEGMENT: &str = "aa01010250d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d103010450c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c105000601071b01a2bed59c80000509000a86840f\
50d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d165696e646570821b01a2bed59c80000250d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1840e727661756c742e6469\
73706c61795f6e616d6582026d46726f6d207468652073706563821b01a2bed59c80000350d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1860850a1a1a1a1a1\
a1a1a1a1a1a1a1a1a1a1a11910000101821b01a2bed59c80000450d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1830950a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1\
a1818658206761ef4ceb887756f92ee3e9e078ac12db514b7fb7a65622df9d7432c5a3bc79011830181e0c00870150f1f1f1f1f1f1f1f1f1f1f1f1f1f1\
f1f10250000000000000000000000000000000006968656c6c6f2e747874a2011b000001a2bed59c80021b000001a2bed59c80821b01a2bed59c800001\
50d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1860450f1f1f1f1f1f1f1f1f1f1f1f1f1f1f1f150e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1e1a401821b01a2bed5\
9c80000150d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1020c031b000001a2bed59c80048200818258206761ef4ceb887756f92ee3e9e078ac12db514b7fb7\
a65622df9d7432c5a3bc790cf5821b01a2bed59c80000150d1d1d1d1d1d1d1d1d1d1d1d1d1d1d1d10b65696e646570";

/// `N` increasing bytes from `from`.
const fn seq<const N: usize>(from: u8) -> [u8; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < N {
        out[i] = from + i as u8;
        i += 1;
    }
    out
}

fn bundle() -> KeyBundle {
    KeyBundle { vault_id: VAULT, vmks: vec![EpochKeyCbor { epoch: 1, vmk: VMK, flags: 0 }], write_epoch: 1, dedup_epoch: 1, label: None, created: TIME }
}

fn keys() -> VaultKeys {
    bundle().into_keys().expect("published keys")
}

const fn header(object_type: u8, salt: [u8; 32]) -> Header {
    Header { object_type, suite: SUITE_V1, epoch: 1, salt }
}

fn key_slot() -> Vec<u8> {
    let kek = kek_password(PASSWORD, &seq(0x40), Argon2Params::DEFAULT, &SLOT).expect("derive the key of the password");
    assert_eq!(hex::encode(*kek), "c26f100f0dd0304cdde6bcebe8dc311b6dae99bc025aa8018d1146952412c10d");
    let header = minicbor::to_vec(SlotHeader {
        slot_id: SLOT,
        slot_type: SLOT_PASSWORD,
        suite: SUITE_V1,
        kdf_salt: seq(0x40),
        wrap_nonce: seq(0x50),
        argon: Some(ArgonCbor { m: 131_072, t: 3, p: 1 }),
        passkey: None,
        write_epoch: Some(1),
    })
    .expect("encode the slot header");
    let mut file = [b"SDKS\x01".as_slice(), &(header.len() as u32).to_le_bytes(), &header].concat();
    let aad = [VAULT.0.as_slice(), &file].concat();
    file.extend(aead_seal(&kek, &seq(0x50), &aad, &bundle().to_cbor().expect("encode the key bundle")));
    file
}

fn pack() -> Vec<u8> {
    let header = header(OBJ_PACK, seq(0x60));
    let cipher = ObjectCipher::new(&keys(), &header, &PACK).expect("key of the pack");
    let blob = cipher.seal(P_BLOB, 0, &[&[CODEC_RAW, BLOB_DATA], CONTENT].concat());
    assert_eq!(hex::encode(&blob), "0ca1da5b90bdb958e6442a97114615bad86c9a640a219ef6a9e74978be39");
    let entry =
        DirEntry { id: hex::decode(CHUNK_ID).expect("chunk ID"), blob_type: BLOB_DATA, offset: 48, ct_len: blob.len() as u32, plain_len: CONTENT.len() as u32 };
    let directory = minicbor::to_vec(PackDirectory { format: 1, entries: vec![entry], created: TIME, device: DEVICE }).expect("encode the directory");
    let blobs_end = 48 + blob.len();
    let mut plain = [(directory.len() as u32).to_le_bytes().as_slice(), &directory].concat();
    plain.resize(4096 - blobs_end - 16 - 64, 0); // Padding: the pack has 4096 bytes, with this tag and the footer.
    let directory = cipher.seal(P_DIRECTORY, 0, &plain);
    let mut footer = [0; 48];
    footer[..8].copy_from_slice(&(blobs_end as u64).to_le_bytes());
    footer[8..12].copy_from_slice(&(directory.len() as u32).to_le_bytes());
    footer[12..16].copy_from_slice(&1_u32.to_le_bytes());
    footer[16..24].copy_from_slice(&(blobs_end as u64).to_le_bytes());
    [header.to_bytes().as_slice(), &blob, &directory, &cipher.seal(P_FOOTER, 0, &footer)].concat()
}

fn log() -> Vec<u8> {
    let header = header(OBJ_LOG, seq(0x80));
    let cbor = hex::decode(SEGMENT).expect("published segment");
    let mut plain = [(cbor.len() as u32).to_le_bytes().as_slice(), &cbor].concat();
    plain.resize(4096 - 48 - 16, 0);
    [header.to_bytes().as_slice(), &ObjectCipher::new(&keys(), &header, &LOG).expect("key of the log").seal(P_LOG, 0, &plain)].concat()
}

#[test]
fn keys_are_derived_as_published() {
    let argon = argon2id(PASSWORD.as_bytes(), &seq::<16>(0x40), Argon2Params { m_kib: 131_072, t: 3, p: 1 }).expect("Argon2id");
    assert_eq!(hex::encode(*argon), "1633704469f9c359378ac46a96a20406a416ea8c179d433b3fc1b4acc6ac0cc0");
    let epoch = derive_epoch_keys(&VMK, &VAULT);
    assert_eq!(hex::encode(*epoch.obj_root), "e1c7ddf76ddd4cc2a6d41103563279b25ae389eba497fade60f9bf2ae6bbe94a");
    let dedup = derive_dedup_keys(&VMK, &VAULT);
    assert_eq!(hex::encode(*dedup.chunk_mac), "15b1adb0b730f2a38279c6bcea7870ce40069c21e5b247aab34c5dccea2f4244");
    assert_eq!((dedup.gear[0], dedup.gear[255]), (0x818f_0fc6_7078_1eba, 0xc60c_af63_7c6e_3834));
    assert_eq!(dedup.chunk_id(CONTENT).to_hex(), CHUNK_ID);
    assert_eq!(hex::encode(*object_key(&epoch.obj_root, &seq(0x60), OBJ_PACK, &PACK)), "2e0469f6e00217976de0c2dfe1748a864ec619cdf34eec252303702ccab16ab6");
}

#[test]
fn passwords_and_recovery_words_are_read_as_published() {
    // "é" typed as one character or as two is the same password.
    assert_eq!(*normalize_password("cafe\u{301}"), *normalize_password("caf\u{e9}"));
    assert_eq!(hex::encode(&*normalize_password("cafe\u{301}")), "636166c3a9");
    // BIP-39's own test vector: 32 zero bytes.
    let words = format!("{}art", "abandon ".repeat(23));
    assert_eq!(*recovery_phrase(&[0; 32]), words);
    assert_eq!(*parse_recovery_phrase(&words).expect("published words"), [0; 32]);
    parse_recovery_phrase(&"abandon ".repeat(24)).expect_err("wrong checksum");
    assert_eq!(hex::encode(*kek_recovery(&VMK, &seq(0x40), &SLOT)), KEK_RECOVERY);
    assert_eq!(hex::encode(*sealdrive_core::crypto::kek_passkey(&VMK, &seq(0x40), &SLOT)), KEK_PASSKEY);
}

#[test]
fn objects_are_encoded_as_published() {
    let slot = key_slot();
    assert_eq!((slot.len(), hex::encode(sha256(&slot))), (169, "5f87c3301c856e592f1cc48af3604765813dca1f15a7d41a2f74acfc320d1cb0".into()));
    let pack = pack();
    assert_eq!((pack.len(), hex::encode(sha256(&pack))), (4096, "3d3be8870d0e8ae48ac11a83aeafac6a1db6b4fa95714d00529fb7460a00d3e5".into()));
    let (_, directory, blobs) = parse_pack(&keys(), &PACK, &pack).expect("read the published pack");
    assert_eq!((directory.device, directory.created, blobs), (DEVICE, TIME, vec![(BLOB_DATA, CONTENT.to_vec())]));
    let log = log();
    assert_eq!((log.len(), hex::encode(sha256(&log))), (4096, "54129fd32fcace70b7651cf6c71728bdcf74ecdb703a79eca332bc6cf42f2a66".into()));
    let cbor = open_single(&keys(), OBJ_LOG, P_LOG, &LOG, &log).expect("read the published log");
    let segment: LogSegment = minicbor::decode(&cbor).expect("decode the published segment");
    assert_eq!((segment.device, segment.ops.len()), (DEVICE, 6));
    assert_eq!(hex::encode(minicbor::to_vec(&segment).expect("encode the segment")), SEGMENT, "written as it was read");
}

/// The objects of the document, put together: what any other program that follows it writes.
#[tokio::test]
async fn the_published_vault_opens_with_its_password() {
    let storage = MemoryBackend::new();
    for (name, bytes) in
        [(MARKER_NAME.to_string(), Marker::new(VAULT).to_bytes()), (slot_name(&SLOT), key_slot()), (pack_name(&PACK), pack()), (log_name(&LOG), log())]
    {
        storage.put(&name, bytes).await.expect("store an object");
    }
    let locked = LockedVault::open(storage).await.expect("open the vault");
    let options = VaultOptions::new("reader", sealdrive_core::clock::ManualClock::new(TIME));
    let vault = locked.unlock(Credential::Password(PASSWORD.into()), MemoryLocalStore::new(), options).await.expect("unlock the vault");
    assert_eq!(vault.display_name(), "From the spec");
    let file = vault.resolve_path("/hello.txt").expect("find the file");
    assert_eq!(vault.read_file(file, None).await.expect("read the file"), CONTENT);
    vault.checkpoint(true).await.expect("add what the check compares with");
    let report = vault.verify(true).await.expect("check the vault");
    assert!(report.ok, "{report:?}");
}

#[test]
fn content_is_cut_as_published() {
    let mut data: Vec<u8> = (0_u32..312_500).flat_map(|i| sha256(&i.to_le_bytes())).collect();
    data.truncate(10_000_000);
    assert_eq!(hex::encode(sha256(&data)), "82279a82fc0e4247b5af8068efe23f0737985116b02130beb874ae6e6854c3e7");
    let keys = derive_dedup_keys(&VMK, &VAULT);
    let mut chunker = Chunker::new(ChunkParams::default());
    let mut chunks = chunker.push(&data, &keys.gear);
    chunks.extend(chunker.finish(&keys.gear));
    assert_eq!(chunks.iter().map(Vec::len).collect::<Vec<_>>(), [1_106_545, 2_446_263, 1_205_184, 3_094_955, 1_246_898, 732_089, 168_066]);
    assert_eq!(keys.chunk_id(&chunks[0]).to_hex(), "8657422187dbee4ee74488be75518121c774ee1c08844105a952171491652e1e");
}

#[test]
fn sizes_are_padded_as_published() {
    for (size, padded) in
        [(0, 4096), (4096, 4096), (4097, 4352), (10_000, 10_240), (65_537, 67_584), (1_000_000, 1_015_808), (33_554_433, 34_603_008), (1 << 40, 1 << 40)]
    {
        assert_eq!(padme(size), padded, "padme({size})");
    }
}

/// What this version writes, for the versions that are already installed: reading every old form isn't enough. The random
/// values come from a seed. A new format needs a new value here, and a version number that older versions refuse
/// (docs/storage-format.md).
#[test]
fn objects_are_written_as_before() {
    seed_random_for_tests(Some(1));
    let keys = keys();
    let mut pack = PackBuilder::new(&keys);
    pack.add_blob(BLOB_DATA, &keys.dedup.chunk_id(CONTENT).0, CONTENT, None);
    let (_, pack) = pack.finish(TIME, DEVICE);
    let log = seal_single(&keys, OBJ_LOG, P_LOG, &LOG, b"log");
    let checkpoint = seal_single(&keys, OBJ_CHECKPOINT, P_CHECKPOINT, &LOG, b"checkpoint");
    let (_, slot) = KeySlot::build(&VAULT, SLOT_RECOVERY, None, None, &bundle(), |h| Ok(kek_recovery(&VMK, &h.kdf_salt, &h.slot_id))).expect("build a slot");
    seed_random_for_tests(None);
    let written = [&pack, &log, &checkpoint, &slot].map(|object| hex::encode(&sha256(object)[..8]));
    assert_eq!(written, WRITTEN);
}

/// One operation of each type, as another program encodes it from docs/storage-format.md §12.
#[test]
fn every_operation_is_encoded_as_documented() {
    let ts = Ts { hlc: TIME << 16, device: DEVICE };
    let later = Ts { hlc: ts.hlc + 1, device: Id([0xd2; 16]) };
    let (node, version, chunk) = (Id([0xf1; 16]), Id([0xe1; 16]), ChunkId(seq(0)));
    let setting = |value| Op::SetSetting { key: "k".into(), value, ts };
    let lifecycle = |lifecycle| Op::SetLifecycle { node, lifecycle };
    let attrs = Attrs { mtime: Some(-5), btime: Some(6), mode: Some(0o644) };
    let record = VersionRecord {
        created: Some(ts),
        size: 300,
        mtime: -1,
        content: Some(Content::Lists(vec![ListRef { id: chunk, count: 65_536, bytes: 1 << 33 }])),
        based_on: Some(Id([0xe2; 16])),
        removed: None,
        acked: None,
    };
    let trash = TrashInfo { original_parent: Id::ZERO, original_name: "a".into(), path_hint: "/a".into(), size_estimate: 70_000, item_count: 3 };
    let operations = [
        Op::CreateNode { node, kind: 1, parent: Id::ZERO, name: "\u{c9}t\u{e9}".into(), attrs, ts },
        Op::SetPlacement { node, parent: PACK, name: "b".into(), ts },
        lifecycle(Lifecycle::Active(ts)),
        lifecycle(Lifecycle::Trashed(ts, Box::new(trash))),
        lifecycle(Lifecycle::Purged(later, Some(ts))),
        Op::AddVersion { node, version, record, make_current: false, ts },
        Op::RemoveVersion { node, version, ts },
        Op::AckConflict { node, version, ts },
        Op::SetAttrs { node, attrs: Attrs { mtime: Some(1), btime: None, mode: None }, ts },
        Op::AddPack { pack: PACK, size: 4096, suite: 1, epoch: 2, ts },
        Op::AddChunkLocations { pack: PACK, entries: vec![LocEntry { chunk, blob_type: 2, offset: 48, ct_len: 30, plain_len: 12, blob_index: 1 }] },
        Op::RemoveChunkLocations { pack: PACK, chunks: vec![chunk], ts },
        Op::CondemnPack { pack: PACK, ts },
        Op::UncondemnPack { pack: PACK, ts },
        Op::ForgetPack { pack: PACK, ts },
        setting(SettingValue::U64(1000)),
        setting(SettingValue::Bool(true)),
        setting(SettingValue::Text("x".into())),
        setting(SettingValue::F64(0.5)),
        Op::SetDevice { device: DEVICE, name: "Mac".into(), ts },
        Op::ForgetDevice { device: DEVICE, ts },
        Op::RecordOrphan { object: PACK, object_type: 1, ts },
        Op::ClearOrphan { object: PACK, ts },
    ];
    let published: Vec<_> = include_str!("vectors/operations.txt").lines().filter_map(|line| line.split_once(": ")).collect();
    assert_eq!(published.len(), operations.len());
    let mut types = std::collections::HashSet::new();
    for (op, (name, expected)) in operations.iter().zip(published) {
        assert_eq!(hex::encode(minicbor::to_vec(op).expect("encode")), expected, "{name}");
        assert_eq!(minicbor::decode::<Op>(&hex::decode(expected).expect("published value")).expect("decode"), *op, "{name}");
        types.insert(std::mem::discriminant(op));
        // A new operation doesn't compile here: add its value to operations.txt, and what makes older versions refuse it.
        match op {
            Op::CreateNode { .. }
            | Op::SetPlacement { .. }
            | Op::SetLifecycle { .. }
            | Op::AddVersion { .. }
            | Op::RemoveVersion { .. }
            | Op::AckConflict { .. }
            | Op::SetAttrs { .. }
            | Op::AddPack { .. }
            | Op::AddChunkLocations { .. }
            | Op::RemoveChunkLocations { .. }
            | Op::CondemnPack { .. }
            | Op::UncondemnPack { .. }
            | Op::ForgetPack { .. }
            | Op::SetSetting { .. }
            | Op::SetDevice { .. }
            | Op::ForgetDevice { .. }
            | Op::RecordOrphan { .. }
            | Op::ClearOrphan { .. } => {}
        }
    }
    assert_eq!(types.len(), 18, "one of each type");
}
