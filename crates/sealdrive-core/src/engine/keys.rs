//! Key slot management and master-key rotation (spec 04 §4-6, 08 §8).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use serde::Serialize;
use zeroize::{Zeroize, Zeroizing};

use super::{Vault, read_slots};
use crate::crypto::{Argon2Params, EpochVmk, VaultKeys, kek_passkey, kek_password, kek_recovery, random_array, recovery_phrase, sha256};
use crate::error::{Error, Result};
use crate::format::keyslot::{KeyBundle, KeySlot, PasskeyInfo, SLOT_PASSKEY, SLOT_PASSWORD, SLOT_RECOVERY};
use crate::format::{PREFIX_KEYS, id_from_name, slot_name};
use crate::hex;
use crate::ids::Id;
use crate::state::{Op, SettingValue};
use crate::storage::{DynBackend, StorageError};

#[derive(Serialize, Clone, Debug)]
pub struct SlotInfo {
    pub id: Id,
    pub kind: &'static str,
    pub label: Option<String>,
    pub argon_m_kib: Option<u32>,
    pub rp_id: Option<String>,
    pub credential_id: Option<String>,
    /// Passkey slots: the PRF input (`prf.eval.first`) to use when unlocking.
    pub prf_salt: Option<String>,
}

/// A new key slot: `(slot id, encoded slot)` and, for a recovery slot, its phrase.
type BuiltSlot = ((Id, Vec<u8>), Option<Zeroizing<String>>);
type RecoverySlot = ((Id, Vec<u8>), Zeroizing<String>);
impl SlotInfo {
    pub(crate) fn from_slot(s: &KeySlot) -> Self {
        Self {
            id: s.header.slot_id,
            kind: match s.header.slot_type {
                SLOT_PASSWORD => "password",
                SLOT_RECOVERY => "recovery",
                _ => "passkey",
            },
            label: None,
            argon_m_kib: s.header.argon.map(|a| a.m),
            rp_id: s.header.passkey.as_ref().map(|p| p.rp_id.clone()),
            credential_id: s.header.passkey.as_ref().map(|p| hex::encode(&p.credential_id)),
            prf_salt: s.header.passkey.as_ref().map(|p| hex::encode(p.prf_salt)),
        }
    }
}

/// The result of `Vault::rotate_master_key`.
pub struct Rotation {
    /// The new slots and, for a recovery key, the phrase to show once.
    pub slots: Vec<(Id, Option<Zeroizing<String>>)>,
    /// The new key is in use, but something could not be done after that: old unlock methods are still in the storage, or
    /// this device could not remember the new key.
    pub problem: Option<Error>,
}

/// A new unlock method. Its secret is erased when it is dropped.
pub enum SlotSpec {
    Password { password: String, argon: Argon2Params },
    Recovery,
    Passkey { rp_id: String, credential_id: Vec<u8>, prf_salt: [u8; 32], prf_output: Vec<u8> },
}

impl SlotSpec {
    const fn kind(&self) -> &'static str {
        match self {
            Self::Password { .. } => "password",
            Self::Recovery => "recovery key",
            Self::Passkey { .. } => "passkey",
        }
    }
}

impl Drop for SlotSpec {
    fn drop(&mut self) {
        match self {
            Self::Password { password, .. } => password.zeroize(),
            Self::Passkey { prf_output, .. } => prf_output.zeroize(),
            Self::Recovery => {}
        }
    }
}

/// The apps check the password too, to help the user: here, no caller can forget to. `allow_weak_password` is
/// `VaultOptions::allow_weak_password`.
pub(crate) fn build_password_slot(vault_id: &Id, bundle: &KeyBundle, password: &str, argon: Argon2Params, allow_weak_password: bool) -> Result<(Id, Vec<u8>)> {
    let default = Argon2Params::DEFAULT;
    let for_tests = cfg!(feature = "insecure-tests") && argon == Argon2Params::TEST_ONLY;
    if (argon.m_kib < default.m_kib || argon.t < default.t) && !for_tests {
        return Err(Error::InvalidArgument(format!("Argon2id needs at least {} MiB and {} passes", default.m_kib / 1024, default.t)));
    }
    // Too much would make a slot that no device accepts to open.
    argon.validate_for_read(for_tests)?;
    if password.is_empty() {
        return Err(Error::InvalidArgument("the password cannot be empty".into()));
    }
    if !allow_weak_password {
        crate::password::check(password)?;
    }
    KeySlot::build(vault_id, SLOT_PASSWORD, Some(argon), None, bundle, |h| kek_password(password, &h.kdf_salt, argon, &h.slot_id))
}

pub(crate) fn build_recovery_slot(vault_id: &Id, bundle: &KeyBundle) -> Result<RecoverySlot> {
    let secret: Zeroizing<[u8; 32]> = Zeroizing::new(random_array());
    let phrase = recovery_phrase(&secret);
    let f = KeySlot::build(vault_id, SLOT_RECOVERY, None, None, bundle, |h| Ok(kek_recovery(&secret, &h.kdf_salt, &h.slot_id)))?;
    Ok((f, phrase))
}

/// Nothing else notices that the file of an unlock method is damaged, before the day when it is needed. So the vault remembers,
/// encrypted, what this file must be: its type and its hash. An empty text once the method is removed.
fn check_key(slot: &Id) -> String {
    format!("slots.{slot}.check")
}

/// These checks are not settings to show.
pub(super) fn is_slot_check(setting: &str) -> bool {
    setting.strip_prefix("slots.").is_some_and(|k| k.strip_suffix(".check").is_some())
}

pub(super) fn slot_check(kind: &str, id: &Id, bytes: &[u8]) -> (String, SettingValue) {
    (check_key(id), SettingValue::Text(format!("{kind} {}", hex::encode(sha256(bytes)))))
}

/// The state of the unlock methods in the storage.
#[derive(Default)]
pub(super) struct SlotChecks {
    intact: HashSet<Id>,
    /// For the user, as in `missing`: the type of each one, its label if it has one, and its ID.
    pub damaged: Vec<String>,
    pub missing: Vec<String>,
    /// Added by an older version, or by a device whose change has not arrived.
    pub unchecked: usize,
}

/// Builds the passkey PRF salt for a new slot (the client passes it to WebAuthn as `prf.eval.first`).
pub fn new_prf_salt() -> [u8; 32] {
    random_array()
}

/// Require the exact slot that was just checked with its wrapping key before retiring any working slot.
pub(super) async fn store_slot(backend: &DynBackend, name: &str, bytes: Vec<u8>) -> Result<()> {
    backend.put(name, bytes.clone()).await?;
    let result = match backend.get(name).await {
        Ok(stored) if stored == bytes => return Ok(()),
        Ok(_) => Error::integrity("the new unlock method failed readback"),
        Err(e) => e.into(),
    };
    if let Err(e) = backend.delete(name).await {
        return Err(Error::Other(format!("{result}; could not remove the unverified slot: {e}")));
    }
    Err(result)
}

impl Vault {
    pub async fn key_slots(&self) -> Result<Vec<SlotInfo>> {
        let slots = read_slots(&self.inner.backend).await?;
        Ok(slots
            .iter()
            .map(|s| {
                let mut i = SlotInfo::from_slot(s);
                i.label = self.with_state(|st| st.setting_text(&format!("slots.{}.label", s.header.slot_id)).map(str::to_string));
                i
            })
            .collect())
    }

    pub(super) async fn check_slots(&self) -> Result<SlotChecks> {
        let mut expected: HashMap<Id, (String, String)> = self.with_state(|s| {
            let slot = |key: &str| key.strip_prefix("slots.")?.strip_suffix(".check").and_then(Id::from_hex);
            let checks = s.settings.keys().filter_map(|key| {
                let id = slot(key)?;
                let (kind, hash) = s.setting_text(key)?.rsplit_once(' ')?;
                let label = s.setting_text(&format!("slots.{id}.label")).map_or_else(String::new, |l| format!(" \u{201c}{l}\u{201d}"));
                Some((id, (format!("{kind}{label} ({id})"), hash.to_string())))
            });
            checks.collect()
        });
        let mut r = SlotChecks::default();
        let backend = &self.inner.backend;
        for (name, _) in backend.list(PREFIX_KEYS).await? {
            let Some(id) = id_from_name(&name).filter(|id| slot_name(id) == name) else { continue };
            let known = expected.remove(&id);
            let bytes = match backend.get(&name).await {
                Ok(bytes) => Some(bytes),
                Err(StorageError::NotFound(_)) => {
                    r.missing.extend(known.map(|(what, _)| what));
                    continue;
                }
                Err(e @ StorageError::Unavailable(_)) => return Err(e.into()),
                Err(_) => None,
            };
            match (known, bytes) {
                (Some((_, hash)), Some(bytes)) if hash == hex::encode(sha256(&bytes)) => {
                    r.intact.insert(id);
                }
                (Some((what, _)), _) => r.damaged.push(what),
                (None, Some(bytes)) if KeySlot::parse(&bytes).is_ok_and(|s| s.header.slot_id == id) => r.unchecked = r.unchecked.saturating_add(1),
                (None, _) => r.damaged.push(format!("{id}")),
            }
        }
        r.missing.extend(expected.into_values().map(|(what, _)| what));
        r.damaged.sort();
        r.missing.sort();
        Ok(r)
    }

    /// The operations that forget these unlock methods.
    fn forget_slot_checks(&self, slots: impl IntoIterator<Item = Id>) -> Vec<Op> {
        let known = |key: &String| self.with_state(|s| s.setting_text(key).is_some_and(|c| !c.is_empty()));
        slots.into_iter().map(|id| check_key(&id)).filter(known).map(|key| self.setting_op(&key, SettingValue::Text(String::new()))).collect()
    }

    fn build_slot(&self, keys: &VaultKeys, spec: &SlotSpec) -> Result<BuiltSlot> {
        let bundle = KeyBundle::from_keys(keys, None, self.now_ms());
        let vid = self.inner.vault_id;
        Ok(match spec {
            SlotSpec::Password { password, argon } => (build_password_slot(&vid, &bundle, password, *argon, self.inner.opts.allow_weak_password)?, None),
            SlotSpec::Recovery => {
                let (f, p) = build_recovery_slot(&vid, &bundle)?;
                (f, Some(p))
            }
            SlotSpec::Passkey { rp_id, credential_id, prf_salt, prf_output } => {
                if prf_output.len() < 32 {
                    return Err(Error::InvalidArgument("the passkey PRF output must be 32 bytes".into()));
                }
                let info = PasskeyInfo { rp_id: rp_id.clone(), credential_id: credential_id.clone(), prf_salt: *prf_salt };
                (KeySlot::build(&vid, SLOT_PASSKEY, None, Some(info), &bundle, |h| Ok(kek_passkey(prf_output, &h.kdf_salt, &h.slot_id)))?, None)
            }
        })
    }

    /// Adds an unlock method. Returns the slot ID and, for a recovery key, the phrase to show once.
    pub async fn add_key_slot(&self, spec: SlotSpec, label: Option<&str>) -> Result<(Id, Option<Zeroizing<String>>)> {
        if let Some(d) = self.begin_direct().await? {
            let r = Box::pin(d.add_key_slot(spec, label)).await;
            Box::pin(self.end_direct(&d)).await;
            return r;
        }
        // A slot built from retired keys would lock its user out of everything written since.
        self.sync().await?;
        self.ensure_writable()?;
        let keys = self.keys();
        let ((id, bytes), phrase) = self.build_slot(&keys, &spec)?;
        let (key, check) = slot_check(spec.kind(), &id, &bytes);
        let mut ops = vec![self.setting_op(&key, check)];
        ops.extend(label.map(|l| self.setting_op(&format!("slots.{id}.label"), SettingValue::Text(l.to_string()))));
        store_slot(&self.inner.backend, &slot_name(&id), bytes).await?;
        // A change that is only late will be published by the next sync: the new unlock method already works.
        if let Err(e) = self.publish(ops).await
            && !e.is_outcome_unknown()
        {
            // Its recovery phrase would be lost with the error.
            let _ = self.inner.backend.delete(&slot_name(&id)).await;
            return Err(e);
        }
        Ok((id, phrase))
    }

    /// Removes an unlock method. The last slot cannot be removed.
    ///
    /// This does not revoke anything: the storage provider, a backup or a sync client's history may keep a copy of the
    /// slot, and its credential then still unlocks the current keys. Use `remove_key_slot_and_rotate` for that.
    pub async fn remove_key_slot(&self, slot: Id) -> Result<()> {
        if let Some(d) = self.begin_direct().await? {
            let r = Box::pin(d.remove_key_slot(slot)).await;
            Box::pin(self.end_direct(&d)).await;
            return r;
        }
        // Another device may have added or removed one.
        self.sync().await?;
        self.ensure_writable()?;
        let slots = read_slots(&self.inner.backend).await?;
        let forget = self.forget_slot_checks([slot]);
        // One that is damaged or missing can be removed too: the integrity check would report it for ever.
        if !slots.iter().any(|s| s.header.slot_id == slot) && forget.is_empty() {
            return Err(Error::NotFound(format!("key slot {slot}")));
        }
        if slots.iter().all(|s| s.header.slot_id == slot) {
            return Err(Error::InvalidArgument("the last unlock method cannot be removed".into()));
        }
        if !self.check_slots().await?.intact.iter().any(|id| *id != slot) {
            return Err(Error::InvalidArgument(
                "none of the other unlock methods is known to be intact, and removing this one could close the vault for ever: add a new one first".into(),
            ));
        }
        if !forget.is_empty() {
            self.publish(forget).await?;
        }
        self.inner.backend.delete(&slot_name(&slot)).await?;
        Ok(())
    }

    /// Replaces a password slot: the new slot is written before the old one is deleted.
    ///
    /// This does not revoke the old password: a copy of the old slot (kept by the provider, a backup or a sync client)
    /// still unlocks the same keys, as do key bundles saved by devices (Touch ID, Windows Hello). Use
    /// `change_password_and_rotate` when the old password may be known to someone else (spec 04 §4).
    pub async fn change_password(&self, old_slot: Id, new_password: &str, argon: Argon2Params) -> Result<Id> {
        if let Some(d) = self.begin_direct().await? {
            let r = Box::pin(d.change_password(old_slot, new_password, argon)).await;
            Box::pin(self.end_direct(&d)).await;
            return r;
        }
        let (id, _) = self.add_key_slot(SlotSpec::Password { password: new_password.to_string(), argon }, None).await?;
        // The new slot stays: after a lost answer, the old one may in fact be gone.
        let forget = self.forget_slot_checks([old_slot]);
        let removed = async {
            if !forget.is_empty() {
                self.publish(forget).await?;
            }
            Ok::<_, Error>(self.inner.backend.delete(&slot_name(&old_slot)).await?)
        };
        removed.await.map_err(|e| Error::Other(format!("the new password works, but the old one could not be removed and may still work: {e}")))?;
        Ok(id)
    }

    /// Replaces a password and revokes the old one: rotates the master key (spec 04 §6), so that copies of the old slots and
    /// saved key bundles no longer give access to anything written from now on. A slot can only be rewrapped with its
    /// own credential: `other_slots` are the unlock methods to keep besides the new password (a passkey needs a new
    /// PRF evaluation, a recovery key is replaced by a new phrase). Every other unlock method is removed.
    /// Run `migrate` afterwards to re-encrypt the existing data with the new key.
    pub async fn change_password_and_rotate(&self, new_password: &str, argon: Argon2Params, other_slots: Vec<SlotSpec>) -> Result<Rotation> {
        let mut slots = vec![SlotSpec::Password { password: new_password.to_string(), argon }];
        slots.extend(other_slots);
        self.rotate_master_key(slots).await
    }

    /// Removes an unlock method and revokes it: rotates the master key with `remaining`, the unlock methods to keep,
    /// which must not include the removed one. See `change_password_and_rotate`.
    pub async fn remove_key_slot_and_rotate(&self, slot: Id, remaining: Vec<SlotSpec>) -> Result<Rotation> {
        if !read_slots(&self.inner.backend).await?.iter().any(|s| s.header.slot_id == slot) {
            return Err(Error::NotFound(format!("key slot {slot}")));
        }
        self.rotate_master_key(remaining).await
    }

    /// Generates a new master-key epoch (spec 04 §6). Every existing slot is replaced by the given
    /// unlock methods, because a slot can only be rewrapped with its own credential.
    /// Old data stays readable; `migrate` re-encrypts it in the background.
    ///
    /// Until every new slot is stored, a failure removes those that are, and nothing has changed. From then on the
    /// rotation succeeds whatever happens: the caller gets the new recovery phrase, which exists nowhere else.
    ///
    /// Two devices rotating at the same time would each make its own key, and data the other can't read. Once its slots
    /// are stored, a rotation that finds slots it did not know, or misses one it knew, removes its own and fails with
    /// `Error::Other`: of two concurrent rotations, at least the one that looked last gives up. The user may then have to
    /// unlock again and retry.
    pub async fn rotate_master_key(&self, new_slots: Vec<SlotSpec>) -> Result<Rotation> {
        if let Some(d) = self.begin_direct().await? {
            let r = Box::pin(d.rotate_master_key(new_slots)).await;
            Box::pin(self.end_direct(&d)).await;
            return r;
        }
        if new_slots.is_empty() {
            return Err(Error::InvalidArgument("at least one unlock method is required".into()));
        }
        let _c = self.inner.commit_lock.lock().await;
        let _s = self.inner.sync_lock.lock().await;
        self.sync_locked(&self.journal_keys().await?).await?;
        // The migration that follows needs it too: don't stop halfway.
        self.ensure_maintenance_view()?;
        let old = self.keys();
        let newest = old.vmks.iter().map(|v| v.epoch).max().unwrap_or(0);
        // Not just the next number: another device may be doing the same without seeing this one yet (a synchronized folder, a
        // laptop that is offline). With the same number, each would take the other's data for damaged data of its own.
        let step = u32::from(u16::from_le_bytes(random_array())).saturating_add(1);
        let new_epoch = newest.checked_add(step).ok_or_else(|| Error::Other("no key epoch left".into()))?;
        // Allocated at once: a list that grows would leave copies of the keys behind.
        let mut vmks = Vec::with_capacity(old.vmks.len().saturating_add(1));
        vmks.extend(old.vmks.iter().cloned());
        vmks.push(EpochVmk { epoch: new_epoch, vmk: Zeroizing::new(random_array()), dedup_only: false });
        let keys = VaultKeys::new(old.vault_id, vmks, new_epoch, old.dedup_epoch)?;
        let old_slots = read_slots(&self.inner.backend).await?;
        let built = new_slots.iter().map(|spec| self.build_slot(&keys, spec)).collect::<Result<Vec<_>>>()?;
        let mut checks = Vec::new();
        let mut slots = Vec::new();
        let undo = async |slots: &[(Id, Option<Zeroizing<String>>)]| {
            for (id, _) in slots {
                let _ = self.inner.backend.delete(&slot_name(id)).await;
            }
        };
        for (((id, bytes), phrase), spec) in built.into_iter().zip(&new_slots) {
            checks.push(slot_check(spec.kind(), &id, &bytes));
            slots.push((id, phrase));
            if let Err(e) = store_slot(&self.inner.backend, &slot_name(&id), bytes).await {
                undo(&slots).await;
                return Err(e);
            }
        }
        // Every slot is stored before this listing: of two concurrent rotations, the one that lists last sees the other.
        let competing = match read_slots(&self.inner.backend).await {
            Ok(now) => {
                let known = |id: &Id| old_slots.iter().any(|s| s.header.slot_id == *id) || slots.iter().any(|s| s.0 == *id);
                now.iter().any(|s| !known(&s.header.slot_id)) || old_slots.iter().any(|o| !now.iter().any(|s| s.header.slot_id == o.header.slot_id))
            }
            Err(e) => {
                undo(&slots).await;
                return Err(e);
            }
        };
        if competing {
            undo(&slots).await;
            return Err(Error::Other(
                "the unlock methods were changed on another device at the same time; nothing was changed here: sync, unlock the vault again if asked, then retry".into(),
            ));
        }
        *self.inner.keys.write() = Arc::new(keys);
        let mut problem = self.save_local_state().await.err();
        // A change in the new key tells every other device at its next sync that its keys are retired (`needs_reunlock`),
        // and makes saved key bundles stop working, before anything else is written.
        let device = self.inner.device_id;
        let announce = Op::SetDevice { device, name: self.inner.opts.device_name.clone(), ts: self.next_ts() };
        let mut ops = vec![announce];
        ops.extend(checks.into_iter().map(|(key, check)| self.setting_op(&key, check)));
        ops.extend(self.forget_slot_checks(old_slots.iter().map(|s| s.header.slot_id)));
        let mut published = self.publish_locked(ops.clone()).await;
        // The key is replaced: without this change, the other devices don't know, and the old unlock methods look lost. An
        // error that is certain means that nothing was stored.
        if published.as_ref().is_err_and(|e| !e.is_outcome_unknown()) {
            published = self.publish_locked(ops).await;
        }
        if let Err(e) = published {
            problem = Some(e);
        }
        for s in old_slots {
            if let Err(e) = self.inner.backend.delete(&slot_name(&s.header.slot_id)).await {
                problem = Some(e.into());
            }
        }
        Ok(Rotation { slots, problem })
    }

    pub fn write_epoch(&self) -> u32 {
        self.keys().write_epoch
    }
}
