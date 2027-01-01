//! One damaged or foreign object must not lock everyone out of a vault, and a replaced key must still be noticed.

#![expect(clippy::expect_used, clippy::indexing_slicing, reason = "test code: fails loudly on unexpected values")]

mod common;

use std::sync::Arc;

use common::*;
use sealdrive_core::clock::ManualClock;
use sealdrive_core::crypto::{Argon2Params, VaultKeys, kek_password};
use sealdrive_core::format::keyslot::{KeyBundle, KeySlot, SLOT_PASSWORD};
use sealdrive_core::format::{MARKER_NAME, log_name, max_object_len, slot_name};
use sealdrive_core::localstore::MemoryLocalStore;
use sealdrive_core::storage::{Backend, DynBackend, MemoryBackend, StorageError, StorageResult};
use sealdrive_core::{Credential, Error, Id, LockedVault, MaintenanceOptions, OnConflict, Result, SlotSpec, Vault, WriteOptions};

fn nv() -> WriteOptions {
    WriteOptions { on_conflict: OnConflict::NewVersion, ..Default::default() }
}

fn password(password: &str) -> Credential {
    Credential::Password(password.into())
}

fn slot(password: &str) -> Vec<SlotSpec> {
    vec![SlotSpec::Password { password: password.into(), argon: Argon2Params::TEST_ONLY }]
}

async fn unlock(backend: DynBackend, cred: Credential, clock: &Arc<ManualClock>) -> Result<Vault> {
    LockedVault::open(backend).await?.unlock(cred, MemoryLocalStore::new(), opts("other", clock.clone())).await
}

/// Copies an object under a new name, with a key number that no vault uses. Returns its name.
async fn add_foreign(mem: &MemoryBackend, prefix: &str) -> String {
    let like = mem.names().into_iter().find(|n| n.starts_with(prefix)).expect("an object to copy");
    let mut bytes = mem.get(&like).await.expect("read stored object");
    bytes[8..12].copy_from_slice(&77_u32.to_le_bytes());
    let extension = like.rsplit_once('.').map_or("", |(_, e)| e);
    let name = format!("{prefix}{}.{extension}", Id::random());
    let name = name.trim_end_matches('.').to_string();
    mem.put(&name, bytes).await.expect("write stored object");
    name
}

/// Nobody made a new key: every device goes on, and remembered keys still open the vault.
#[tokio::test]
async fn an_object_with_an_unknown_key_does_not_lock_the_vault() {
    for prefix in ["logs/", "checkpoints/"] {
        let (mem, clock) = (MemoryBackend::new(), clock());
        let v = create(mem.clone(), clock.clone()).await;
        let f = v.write_file(Id::ZERO, "f", &data(1, 40_000), nv()).await.expect("write vault file");
        v.checkpoint(true).await.expect("write checkpoint");
        v.write_file(Id::ZERO, "g", b"g", nv()).await.expect("write vault file");
        let foreign = add_foreign(&mem, prefix).await;

        let r = v.sync().await.expect("sync vault");
        assert!(!r.needs_reunlock, "{r:?}");
        assert_eq!(r.unreadable_logs + r.unreadable_checkpoints, 1, "reported as damaged: {r:?}");
        v.write_file(Id::ZERO, "h", b"h", nv()).await.expect("write vault file");
        let bundle = Credential::KeyBundle(v.export_key_bundle().to_vec());
        for cred in [bundle, password(PASSWORD)] {
            let other = unlock(mem.clone(), cred, &clock).await.expect("unlock vault");
            assert_eq!(other.read_file(f, None).await.expect("read vault file"), data(1, 40_000));
            other.write_file(Id::ZERO, "h", b"new", nv()).await.expect("write vault file");
            other.add_key_slot(slot("another").remove(0), None).await.expect("add key slot");
        }
        // As for any object that can't be read: nothing is deleted while it may be on its way, then the vault goes on.
        let r = v.maintenance(MaintenanceOptions::default()).await;
        assert!(matches!(r, Err(Error::ContentPending)), "{r:?}");
        for _ in 0..20 {
            clock.advance(days(1));
            v.sync().await.expect("sync vault");
        }
        v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
        assert!(mem.names().contains(&foreign), "kept: it may be a sign of something else");

        // A key that is really replaced is noticed all the same.
        let new = unlock(mem.clone(), password(PASSWORD), &clock).await.expect("unlock vault");
        for _ in 0..20 {
            clock.advance(days(1));
            new.sync().await.expect("sync vault");
        }
        new.rotate_master_key(slot("new")).await.expect("rotate vault key");
        assert!(v.sync().await.expect("sync vault").needs_reunlock);
        assert!(matches!(v.write_file(Id::ZERO, "h", b"h", nv()).await, Err(Error::UnknownKeyEpoch)));
    }
}

/// The unlock methods only have the newest key, which is not the one of every object.
#[tokio::test]
async fn a_key_replaced_twice_is_noticed() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    let away = open(mem.clone(), "away", clock.clone()).await;
    v.rotate_master_key(slot("second")).await.expect("rotate vault key");
    let before = mem.names();
    v.rotate_master_key(slot("third")).await.expect("rotate vault key");
    // What was written with the third key has not arrived yet.
    for name in mem.names().iter().filter(|n| n.starts_with("logs/") && !before.contains(n)) {
        mem.delete(name).await.expect("delete stored object");
    }
    assert!(away.sync().await.expect("sync vault").needs_reunlock);
}

/// In a synchronized folder, the change can arrive before the new unlock method. Nothing is deleted meanwhile.
#[tokio::test]
async fn a_replaced_key_is_noticed_when_its_unlock_method_arrives() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    let away = open(mem.clone(), "away", clock.clone()).await;
    v.rotate_master_key(slot("new")).await.expect("rotate vault key");
    let name = mem.names().into_iter().find(|n| n.starts_with("keys/")).expect("the new unlock method");
    let bytes = mem.get(&name).await.expect("read stored object");
    mem.delete(&name).await.expect("delete stored object");
    let r = away.sync().await.expect("sync vault");
    assert!(!r.needs_reunlock && r.unreadable_logs == 1, "{r:?}");
    assert!(matches!(away.maintenance(MaintenanceOptions::default()).await, Err(Error::ContentPending)));
    mem.put(&name, bytes).await.expect("write stored object");
    assert!(away.sync().await.expect("sync vault").needs_reunlock);
    assert!(matches!(away.maintenance(MaintenanceOptions::default()).await, Err(Error::UnknownKeyEpoch)));
}

/// Adds a password slot of `v` whose parameters no reader accepts.
async fn add_unusable_slot(mem: &MemoryBackend, v: &Vault, argon: Argon2Params) -> Id {
    let id = v.vault_id();
    let keys: VaultKeys = minicbor::decode::<KeyBundle>(&v.export_key_bundle()).expect("decode bundle").into_keys().expect("keys of the vault");
    let bundle = KeyBundle::from_keys(&keys, None, 0);
    let build = |h: &sealdrive_core::format::keyslot::SlotHeader| kek_password(PASSWORD, &h.kdf_salt, Argon2Params::TEST_ONLY, &h.slot_id);
    let (slot, bytes) = KeySlot::build(&id, SLOT_PASSWORD, Some(argon), None, &bundle, build).expect("build slot");
    mem.put(&slot_name(&slot), bytes).await.expect("write stored object");
    slot
}

#[tokio::test]
async fn a_key_slot_that_cannot_be_used_does_not_keep_the_others_from_opening() {
    // Too large, too long, impossible, and too weak for a real vault. The second would take minutes for each slot.
    let too_long = Argon2Params { m_kib: 2 * 1024 * 1024, t: 64, p: 1 };
    for argon in [Argon2Params { m_kib: u32::MAX, t: 3, p: 1 }, too_long, Argon2Params { m_kib: 131_072, t: 3, p: 0 }, Argon2Params { m_kib: 1, t: 0, p: 16 }] {
        let (mem, clock) = (MemoryBackend::new(), clock());
        let v = create(mem.clone(), clock.clone()).await;
        // Some before the good one, and some after it: they are tried in the order of their random IDs.
        for _ in 0..4 {
            add_unusable_slot(&mem, &v, argon).await;
        }
        let good = v.key_slots().await.expect("list key slots").len();
        assert_eq!(good, 5);
        unlock(mem.clone(), password(PASSWORD), &clock).await.expect("unlock vault");
        let r = unlock(mem.clone(), password("wrong"), &clock).await.map(drop);
        assert!(matches!(r, Err(Error::WrongCredentials)), "{r:?}");
    }
    // Alone, it is not the password that is wrong.
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    let good = v.key_slots().await.expect("list key slots")[0].id;
    add_unusable_slot(&mem, &v, Argon2Params { m_kib: u32::MAX, t: 3, p: 1 }).await;
    mem.delete(&slot_name(&good)).await.expect("delete stored object");
    let r = unlock(mem.clone(), password(PASSWORD), &clock).await.map(drop);
    assert!(matches!(&r, Err(Error::Format(m)) if m.contains("argon2")), "{r:?}");
}

/// Files that are longer than any object of their kind are damaged ones, and are treated as such.
#[tokio::test]
async fn objects_that_are_too_large_do_not_keep_the_vault_from_opening() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    v.write_file(Id::ZERO, "f", b"f", nv()).await.expect("write vault file");
    let marker = mem.get(MARKER_NAME).await.expect("read stored object");
    let key = mem.names().into_iter().find(|n| n.starts_with("keys/")).expect("a key slot");
    let good = mem.get(&key).await.expect("read stored object");
    let large = |like: &[u8], name: &str, filler: u8| {
        let mut bytes = like.to_vec();
        bytes.resize(usize::try_from(max_object_len(name)).expect("size") + 1, filler);
        bytes
    };
    // JSON with spaces at the end, which can be parsed, and a slot with the ID of its name.
    replace(&mem, MARKER_NAME, large(&marker, MARKER_NAME, b' ')).await;
    let label = format!("labels/{}.json", Id::random());
    mem.put(&label, large(br#"{"label":"large","updated":99999999999999}"#, &label, b' ')).await.expect("write stored object");
    let other = Id::random();
    mem.put(&slot_name(&other), large(&good, &slot_name(&other), 0)).await.expect("write stored object");
    let log = log_name(&Id::random());
    mem.put(&log, large(b"", &log, 0)).await.expect("write stored object");

    let locked = LockedVault::open(mem.clone()).await.expect("open vault");
    assert_eq!(locked.slots().len(), 1);
    assert_ne!(locked.public_label().map(|l| l.label.as_str()), Some("large"));
    let r = unlock(mem.clone(), password("wrong"), &clock).await.map(drop);
    assert!(matches!(r, Err(Error::WrongCredentials)), "{r:?}");
    let other_device = unlock(mem.clone(), password(PASSWORD), &clock).await.expect("unlock vault");
    let r = other_device.sync().await.expect("sync vault");
    assert_eq!((r.unreadable_logs, r.unreadable_checkpoints), (1, 0), "reported as damaged: {r:?}");
    let r = other_device.verify(false).await.expect("verify vault");
    assert_eq!(r.damaged_unlock_methods, [other.to_string()]);
    assert_eq!(other_device.list(Id::ZERO).expect("list entries").len(), 1);
    // As with one that is damaged, the unlock methods can still be changed. Any log that can't be read makes that wait.
    mem.delete(&log).await.expect("delete stored object");
    other_device.rotate_master_key(slot("new")).await.expect("rotate vault key");
    unlock(mem.clone(), password("new"), &clock).await.expect("unlock vault");
}

/// A disk that can't read one file any more.
struct BadFile {
    inner: DynBackend,
    name: String,
}

#[async_trait::async_trait]
impl Backend for BadFile {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        self.inner.put(name, data).await
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        if name == self.name { Err(StorageError::Io("bad sector".into())) } else { self.inner.get(name).await }
    }
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        self.inner.get_range(name, offset, len).await
    }
    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        self.inner.head(name).await
    }
    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        self.inner.list(prefix).await
    }
    async fn delete(&self, name: &str) -> StorageResult<()> {
        self.inner.delete(name).await
    }
}

#[tokio::test]
async fn a_key_slot_that_cannot_be_read_does_not_keep_the_others_from_opening() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    let first = v.key_slots().await.expect("list key slots")[0].id;
    let (second, _) = v.add_key_slot(slot("second").remove(0), None).await.expect("add key slot");
    let bad = |id| Arc::new(BadFile { inner: mem.clone(), name: slot_name(&id) });
    unlock(bad(first), password("second"), &clock).await.expect("unlock vault");
    let v = unlock(bad(second), password(PASSWORD), &clock).await.expect("unlock vault");
    // Not "wrong password": it may be the right one.
    let r = unlock(bad(first), password(PASSWORD), &clock).await.map(drop);
    assert!(matches!(&r, Err(Error::Storage(StorageError::Io(m))) if m == "bad sector"), "{r:?}");
    // What needs to know every unlock method still refuses to go on without one.
    assert!(v.rotate_master_key(slot("new")).await.is_err());
    assert!(v.remove_key_slot(first).await.is_err());
}

async fn replace(mem: &MemoryBackend, name: &str, bytes: Vec<u8>) {
    mem.delete(name).await.expect("delete stored object");
    mem.put(name, bytes).await.expect("write stored object");
}

/// The integrity check looks at the unlock methods too, before the day when one is needed.
#[tokio::test]
async fn the_check_reports_damaged_and_missing_unlock_methods() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    let first = v.key_slots().await.expect("list key slots")[0].id;
    let (second, _) = v.add_key_slot(slot("second").remove(0), Some("laptop")).await.expect("add key slot");
    let (third, _) = v.add_key_slot(SlotSpec::Recovery, None).await.expect("add key slot");
    let r = v.verify(false).await.expect("verify vault");
    assert!(r.ok && r.unchecked_unlock_methods == 0, "{r:?}");

    // Still a key slot in every way, but no password opens it.
    let name = slot_name(&second);
    let good = mem.get(&name).await.expect("read stored object");
    let mut bad = good.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    replace(&mem, &name, bad).await;
    mem.delete(&slot_name(&third)).await.expect("delete stored object");
    // On another device too.
    let other = open(mem.clone(), "other", clock.clone()).await;
    for v in [&v, &other] {
        let r = v.verify(false).await.expect("verify vault");
        assert!(!r.ok);
        assert_eq!(r.damaged_unlock_methods, [format!("password \u{201c}laptop\u{201d} ({second})")]);
        assert_eq!(r.missing_unlock_methods, [format!("recovery key ({third})")]);
    }

    // The damaged ones don't count as another way to open the vault.
    let r = v.remove_key_slot(first).await;
    assert!(matches!(&r, Err(Error::InvalidArgument(m)) if m.contains("add a new one first")), "{r:?}");
    unlock(mem.clone(), password(PASSWORD), &clock).await.expect("unlock vault");
    replace(&mem, &name, good).await;
    v.remove_key_slot(first).await.expect("remove key slot");
    unlock(mem.clone(), password("second"), &clock).await.expect("unlock vault");
    assert!(!v.verify(false).await.expect("verify vault").ok, "one is still missing");
    // Someone who knows that it is gone can say so.
    v.remove_key_slot(third).await.expect("remove key slot");
    assert!(v.verify(true).await.expect("verify vault").ok);
}

#[tokio::test]
async fn new_passwords_and_keys_are_checked_and_the_old_ones_forgotten() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    let ok = async |v: &Vault| {
        let r = v.verify(false).await.expect("verify vault");
        assert!(r.ok && r.unchecked_unlock_methods == 0, "{r:?}");
    };
    let first = v.key_slots().await.expect("list key slots")[0].id;
    let id = v.change_password(first, "changed", Argon2Params::TEST_ONLY).await.expect("change password");
    ok(&v).await;
    v.rotate_master_key(vec![slot("new").remove(0), SlotSpec::Recovery]).await.expect("rotate vault key");
    ok(&v).await;
    assert!(v.remove_key_slot(id).await.is_err());
    // One that this version didn't add is not reported as damaged, but nothing relies on it.
    let other = add_unusable_slot(&mem, &v, Argon2Params::TEST_ONLY).await;
    let r = v.verify(false).await.expect("verify vault");
    assert!(r.ok && r.unchecked_unlock_methods == 1, "{r:?}");
    for s in v.key_slots().await.expect("list key slots").iter().filter(|s| s.id != other) {
        let last = !v.key_slots().await.expect("list key slots").iter().any(|o| o.id != s.id && o.id != other);
        assert_eq!(v.remove_key_slot(s.id).await.is_err(), last);
    }
}

/// Another device has replaced the key. An unlock method made with the old one would open the vault, without anything written
/// since: its user would only find out on the day when it is needed.
#[tokio::test]
async fn an_unlock_method_is_not_made_with_a_replaced_key() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    let other = open(mem.clone(), "other", clock.clone()).await;
    other.rotate_master_key(slot("new")).await.expect("rotate vault key");
    let slots = || mem.names().into_iter().filter(|n| n.starts_with("keys/")).collect::<Vec<_>>();
    let before = slots();
    assert!(matches!(v.add_key_slot(SlotSpec::Recovery, None).await, Err(Error::UnknownKeyEpoch)));
    assert_eq!(slots(), before);
}

/// What another device has just added counts, and so does what it has removed.
#[tokio::test]
async fn unlock_methods_are_removed_with_what_other_devices_did() {
    let (mem, clock) = (MemoryBackend::new(), clock());
    let v = create(mem.clone(), clock.clone()).await;
    let other = open(mem.clone(), "other", clock.clone()).await;
    let first = v.key_slots().await.expect("list key slots")[0].id;
    let (second, _) = other.add_key_slot(slot("second").remove(0), None).await.expect("add key slot");
    v.remove_key_slot(first).await.expect("the other one is known to be intact");
    assert!(matches!(v.remove_key_slot(first).await, Err(Error::NotFound(_))));
    assert!(matches!(other.remove_key_slot(second).await, Err(Error::InvalidArgument(_))));
    assert!(unlock(mem.clone(), password("second"), &clock).await.is_ok());
    // One that the vault knows nothing about can go too.
    let unknown = add_unusable_slot(&mem, &v, Argon2Params::TEST_ONLY).await;
    v.remove_key_slot(unknown).await.expect("remove key slot");
    assert_eq!(v.key_slots().await.expect("list key slots").len(), 1);
}
