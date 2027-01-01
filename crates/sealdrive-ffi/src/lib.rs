//! C ABI for native front-ends (the macOS app, spec 12 §3).
//!
//! The surface is deliberately small and stable:
//! - every function returns a heap-allocated JSON string, `{"ok": <value>}` or
//!   `{"error": {"code": "...", "message": "..."}}`, that the caller frees with `sd_string_free`;
//! - an unlocked vault is an opaque handle, freed (keys erased) with `sd_vault_free`;
//! - operations on the vault go through `sd_vault_call(handle, method, args_json)`, plus two
//!   streaming helpers that copy file content from and to local paths;
//! - passwords and keys never go through JSON, whose libraries make copies that nobody can erase: the `*_secret` functions,
//!   `sd_vault_identify` and `sd_vault_export_key_bundle` exchange them as bytes, and this library erases its copies.
//!
//! Calls block the calling thread: call them from a background queue. A handle may be used from
//! several threads at once.

// The C ABI needs raw pointers: every `unsafe` block states why it is sound.
#![expect(unsafe_code, reason = "C ABI: raw pointers from the caller")]

use std::ffi::{CStr, CString, c_char};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use sealdrive_core::clock::{Clock, SystemClock};
use sealdrive_core::crypto::Argon2Params;
use sealdrive_core::hex;
use sealdrive_core::localstore::DirLocalStore;
use sealdrive_core::state::SettingValue;
use sealdrive_core::storage::{DynBackend, LocalFsBackend, ReplicaBackend, StorageError};
use sealdrive_core::{
    CreateOptions, CreatedVault, Credential, Error, FileReader, Id, LockedVault, MaintenanceOptions, NewFile, OnConflict, RestoreTarget, SlotSpec, SourceState,
    Upload, UploadedVersion, Vault, VaultOptions, WriteOptions, insecure_tests, password,
};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

const IO_CHUNK: usize = 4 << 20;

fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    #[expect(clippy::expect_used, reason = "no operation can run without it; `guard` reports the panic as an internal error")]
    RT.get_or_init(|| tokio::runtime::Builder::new_multi_thread().enable_all().thread_name("sealdrive").build().expect("tokio runtime"))
}

/// Runs a core operation to completion on the calling thread.
fn block_on<F: Future>(f: F) -> F::Output {
    if cfg!(miri) {
        // Miri (which checks this crate for undefined behaviour) requires every thread to have ended when the
        // program exits, but the shared runtime lives for the whole process: use a runtime per call instead.
        #[expect(clippy::expect_used, reason = "no operation can run without it; `guard` reports the panic as an internal error")]
        return tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime").block_on(f);
    }
    runtime().block_on(f)
}

/// Bytes that are erased when freed.
pub struct SdSecret(Zeroizing<Vec<u8>>);

impl SdSecret {
    fn into_raw(bytes: Zeroizing<Vec<u8>>) -> *mut Self {
        Box::into_raw(Box::new(Self(bytes)))
    }
}

/// A long transfer that the caller follows, and can cancel, from another thread.
#[derive(Default)]
pub struct SdTransfer {
    done: AtomicU64,
    cancelled: AtomicBool,
}

impl SdTransfer {
    /// Between two parts: fails once the transfer is cancelled.
    fn note(&self, done: u64) -> R<()> {
        self.done.store(done, Ordering::Relaxed);
        if self.cancelled.load(Ordering::Relaxed) { Err(Failure::new("Cancelled", "the transfer was cancelled".into())) } else { Ok(()) }
    }
}

/// Follows a call that takes a `SdTransfer`. Free it with `sd_transfer_free` once this call has returned.
#[unsafe(no_mangle)]
pub extern "C" fn sd_transfer_new() -> *mut SdTransfer {
    Box::into_raw(Box::default())
}

/// The number of bytes of the file transferred so far.
///
/// # Safety
/// `t` must come from `sd_transfer_new` (or be null), and not be freed yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_transfer_done(t: *const SdTransfer) -> u64 {
    // SAFETY: per this function's contract, `t` is null or live.
    unsafe { t.as_ref() }.map_or(0, |t| t.done.load(Ordering::Relaxed))
}

/// Makes the call fail with "Cancelled" before its next part. It can still succeed, if it was at its end.
///
/// # Safety
/// `t` must come from `sd_transfer_new` (or be null), and not be freed yet.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_transfer_cancel(t: *const SdTransfer) {
    // SAFETY: per this function's contract, `t` is null or live.
    if let Some(t) = unsafe { t.as_ref() } {
        t.cancelled.store(true, Ordering::Relaxed);
    }
}

/// # Safety
/// `t` must come from `sd_transfer_new` (or be null), and not be used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_transfer_free(t: *mut SdTransfer) {
    if !t.is_null() {
        // SAFETY: per this function's contract, `t` came from `Box::into_raw` in this library and is freed once.
        drop(unsafe { Box::from_raw(t) });
    }
}

/// An unlocked vault.
pub struct SdVault {
    vault: Vault,
}

#[derive(Debug)]
struct Failure {
    code: &'static str,
    message: String,
    /// The change is in the local journal, and may still be applied at the next sync.
    outcome_unknown: bool,
}

impl Failure {
    const fn new(code: &'static str, message: String) -> Self {
        Self { code, message, outcome_unknown: false }
    }
}

impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        let code = match &e {
            Error::NotFound(_) => "NotFound",
            Error::NameConflict(_) => "NameConflict",
            Error::InvalidName(_) => "InvalidName",
            Error::InvalidArgument(_) => "InvalidArgument",
            Error::WrongCredentials => "WrongCredentials",
            Error::Storage(StorageError::PermissionDenied(_)) => "PermissionDenied",
            Error::Storage(StorageError::Unavailable(_)) => "Unavailable",
            Error::Storage(_) => "Storage",
            Error::Integrity(_) => "Integrity",
            Error::ContentPending => "ContentPending",
            Error::UnknownKeyEpoch => "UnknownKeyEpoch",
            Error::UpdateRequired => "UpdateRequired",
            Error::RollbackSuspected => "RollbackSuspected",
            Error::SourceChanged => "SourceChanged",
            Error::OutOfMemory { .. } => "OutOfMemory",
            _ => "Error",
        };
        Self { code, message: e.to_string(), outcome_unknown: e.is_outcome_unknown() }
    }
}

impl From<std::io::Error> for Failure {
    fn from(e: std::io::Error) -> Self {
        Self::new("Io", e.to_string())
    }
}

fn bad(message: impl Into<String>) -> Failure {
    Failure::new("InvalidArgument", message.into())
}

type R<T> = Result<T, Failure>;

fn to_c(v: R<Value>) -> *mut c_char {
    let doc = match v {
        Ok(v) => json!({ "ok": v }),
        Err(f) if f.outcome_unknown => json!({ "error": { "code": f.code, "message": f.message, "outcome_unknown": true } }),
        Err(f) => json!({ "error": { "code": f.code, "message": f.message } }),
    };
    // JSON never contains an interior NUL byte (it is escaped as \u0000). This runs outside `guard`: no panic here.
    CString::new(doc.to_string()).unwrap_or_else(|_| c"{\"error\":{\"code\":\"Panic\",\"message\":\"internal error\"}}".to_owned()).into_raw()
}

unsafe fn str_arg<'a>(p: *const c_char) -> R<&'a str> {
    if p.is_null() {
        return Err(bad("null string argument"));
    }
    // SAFETY: `p` is not null (checked above) and, per the caller's contract, points to a NUL-terminated string.
    unsafe { CStr::from_ptr(p) }.to_str().map_err(|_| bad("argument is not UTF-8"))
}

/// A JSON argument, which can hold the names of files: its strings are erased when it is dropped.
struct Argument(Value);

impl std::ops::Deref for Argument {
    type Target = Value;
    fn deref(&self) -> &Value {
        &self.0
    }
}

impl Drop for Argument {
    fn drop(&mut self) {
        fn erase(v: &mut Value) {
            match v {
                Value::String(s) => s.zeroize(),
                Value::Array(a) => a.iter_mut().for_each(erase),
                Value::Object(o) => o.values_mut().for_each(erase),
                Value::Null | Value::Bool(_) | Value::Number(_) => {}
            }
        }
        erase(&mut self.0);
    }
}

/// The bytes of a password, key or content, still owned by the caller.
unsafe fn bytes_arg<'a>(p: *const u8, length: u64) -> R<&'a [u8]> {
    if p.is_null() {
        return Err(bad("null bytes"));
    }
    let length = usize::try_from(length).ok().filter(|l| isize::try_from(*l).is_ok()).ok_or_else(|| bad("too many bytes"))?;
    // SAFETY: `p` is not null (checked above) and, per the caller's contract, points to `length` readable bytes.
    Ok(unsafe { std::slice::from_raw_parts(p, length) })
}

/// A content of a file, which can be empty.
unsafe fn content_arg<'a>(p: *const u8, length: u64) -> R<&'a [u8]> {
    if length == 0 {
        return Ok(&[]);
    }
    // SAFETY: forwarded from this function's own contract (`p` is null or points to `length` bytes).
    unsafe { bytes_arg(p, length) }
}

unsafe fn json_arg(p: *const c_char) -> R<Argument> {
    // SAFETY: forwarded from this function's own contract (`p` is null or a NUL-terminated string).
    let s = unsafe { str_arg(p) }?;
    if s.is_empty() {
        return Ok(Argument(Value::Null));
    }
    serde_json::from_str(s).map(Argument).map_err(|e| bad(format!("invalid JSON: {e}")))
}

fn guard(f: impl FnOnce() -> R<Value>) -> *mut c_char {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => to_c(r),
        Err(_) => to_c(Err(Failure::new("Panic", "internal error".into()))),
    }
}

// ---------- connection description ----------

/// `{"storage": {"kind": "folder", "path": "..."}, "state_dir": "...", "device_name": "...", "offline_dir"?: "..."}`
///
/// `offline_dir` is the folder of a full copy of the vault, for this vault only: it is created if needed, then used
/// instead of the storage. Only the calls `replicate` and `download_content`, and the operations that need the storage
/// itself (maintenance, unlock methods...), then reach the storage. Processes that share a copy each have their own
/// `state_dir`. A new vault is always created in the storage.
struct Connection {
    backend: DynBackend,
    offline_dir: Option<PathBuf>,
    state_dir: PathBuf,
    device_name: String,
}

fn connection(cfg: &Argument) -> R<Connection> {
    let storage = cfg.get("storage").ok_or_else(|| bad("missing storage"))?;
    let text = |v: &Value, k: &str| v.get(k).and_then(Value::as_str).map(str::to_string);
    let backend: DynBackend = match storage.get("kind").and_then(Value::as_str) {
        Some("folder") => Arc::new(LocalFsBackend::new(text(storage, "path").ok_or_else(|| bad("missing storage.path"))?)),
        _ => return Err(bad("storage.kind must be folder")),
    };
    Ok(Connection {
        backend,
        offline_dir: text(cfg, "offline_dir").filter(|s| !s.is_empty()).map(PathBuf::from),
        state_dir: PathBuf::from(text(cfg, "state_dir").ok_or_else(|| bad("missing state_dir"))?),
        device_name: text(cfg, "device_name").unwrap_or_else(|| "Mac".into()),
    })
}

async fn open(c: &Connection) -> R<LockedVault> {
    Ok(match &c.offline_dir {
        Some(dir) => LockedVault::open_replica(ReplicaBackend::new(dir, c.backend.clone()).map_err(Error::Storage)?, SystemClock.now_ms()).await?,
        None => LockedVault::open(c.backend.clone()).await?,
    })
}

fn argon() -> Argon2Params {
    if insecure_tests() { Argon2Params::TEST_ONLY } else { Argon2Params::DEFAULT }
}

/// A password that is being set. The apps show the strength (`sd_password_strength`) before they get here.
fn new_password(text: &str) -> R<SlotSpec> {
    if !insecure_tests() {
        password::check(text)?;
    }
    Ok(SlotSpec::Password { password: text.to_string(), argon: argon() })
}

fn options(c: &Connection) -> VaultOptions {
    let mut o = VaultOptions::new(c.device_name.clone(), Arc::new(SystemClock));
    o.allow_weak_kdf = insecure_tests();
    o.allow_weak_password = insecure_tests();
    o
}

/// `v` says what the secret is.
fn credential(v: &Value, secret: &[u8]) -> R<Credential> {
    let text = || std::str::from_utf8(secret).map(str::to_string).map_err(|_| bad("the secret is not UTF-8"));
    Ok(match v.get("kind").and_then(Value::as_str) {
        Some("password") => Credential::Password(text()?),
        Some("recovery") => Credential::Recovery(text()?),
        Some("key_bundle") => Credential::KeyBundle(secret.to_vec()),
        Some("passkey") => {
            Credential::Passkey { credential_id: hex(v.get("credential_id").and_then(Value::as_str).unwrap_or_default())?, prf_output: secret.to_vec() }
        }
        _ => return Err(bad("credential.kind must be password, recovery, key_bundle or passkey")),
    })
}

fn hex(s: &str) -> R<Vec<u8>> {
    hex::decode(s).ok_or_else(|| bad("invalid hex"))
}

// ---------- exported functions ----------

/// Frees a string returned by this library, and erases it.
///
/// # Safety
/// `s` must be a pointer returned by this library, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_string_free(s: *mut c_char) {
    if !s.is_null() {
        // SAFETY: per this function's contract, `s` came from `CString::into_raw` in this library and is freed once.
        unsafe { CString::from_raw(s) }.into_bytes().zeroize();
    }
}

/// The bytes of a secret, valid until `sd_secret_free`. Null for null.
///
/// # Safety
/// `s` must be a live secret returned by this library, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_secret_data(s: *const SdSecret) -> *const u8 {
    // SAFETY: per this function's contract, `s` is null or a live secret from this library.
    unsafe { s.as_ref() }.map_or(std::ptr::null(), |s| s.0.as_ptr())
}

/// The number of bytes of a secret. 0 for null.
///
/// # Safety
/// `s` must be a live secret returned by this library, or null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_secret_length(s: *const SdSecret) -> u64 {
    // SAFETY: per this function's contract, `s` is null or a live secret from this library.
    unsafe { s.as_ref() }.map_or(0, |s| s.0.len() as u64)
}

/// Erases and frees a secret.
///
/// # Safety
/// `s` must be a secret returned by this library (or null), not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_secret_free(s: *mut SdSecret) {
    if !s.is_null() {
        // SAFETY: per this function's contract, `s` came from `Box::into_raw` in this library and is freed once.
        drop(unsafe { Box::from_raw(s) });
    }
}

/// Library version, as `{"ok": "1.0.0"}`.
#[unsafe(no_mangle)]
pub extern "C" fn sd_version() -> *mut c_char {
    to_c(Ok(json!(env!("CARGO_PKG_VERSION"))))
}

/// How hard a new password is to guess, as `{"ok": {"ok": bool, "score": 0 to 4, "hint": text or null}}`. One with `ok` false is
/// refused by every function that sets a password.
///
/// # Safety
/// `password` must point to `password_length` readable bytes, or be null with a length of 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_password_strength(password: *const u8, password_length: u64) -> *mut c_char {
    guard(|| {
        // SAFETY: per this function's contract, `password` is null or points to `password_length` bytes.
        let password = std::str::from_utf8(unsafe { content_arg(password, password_length) }?).map_err(|_| bad("the password is not UTF-8"))?;
        to_json(password::strength(password))
    })
}

/// Reads a vault's public information without unlocking it: `{"vault_id", "label", "slots"}`.
///
/// `vault_id` is null if the vault has lost its `sealdrive.json`: `sd_vault_identify` finds it, and unlocking the vault
/// writes the file again.
///
/// # Safety
/// `config` must be a NUL-terminated UTF-8 string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_probe(config: *const c_char) -> *mut c_char {
    guard(|| {
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let c = connection(&unsafe { json_arg(config) }?)?;
        let locked = block_on(open(&c))?;
        Ok(json!({ "vault_id": locked.vault_id(), "label": locked.public_label().map(|l| l.label.clone()), "slots": locked.slots() }))
    })
}

/// Creates a vault. `options`: `{"name", "recovery_key": bool, "label"?, "dedup"?: bool}`.
///
/// The password is `password_length` bytes of UTF-8. On success stores the handle in `*out`, and the recovery key's phrase
/// (UTF-8) in `*recovery_key`, to free with `sd_secret_free`: null unless `options` asks for one. Returns `{"vault_id",
/// "problem"}`. `problem` is null, or says why the vault's name, settings or label could not be saved: the vault exists all
/// the same.
///
/// # Safety
/// Strings must be NUL-terminated UTF-8; `password` must point to `password_length` readable bytes; `recovery_key` and
/// `out` must be valid pointers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_create_secret(
    config: *const c_char,
    options_json: *const c_char,
    password: *const u8,
    password_length: u64,
    recovery_key: *mut *mut SdSecret,
    out: *mut *mut SdVault,
) -> *mut c_char {
    guard(|| {
        if out.is_null() || recovery_key.is_null() {
            return Err(bad("out is null"));
        }
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let c = connection(&unsafe { json_arg(config) }?)?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let o = unsafe { json_arg(options_json) }?;
        // SAFETY: per this function's contract, `password` is null or points to `password_length` bytes.
        let password = std::str::from_utf8(unsafe { bytes_arg(password, password_length) }?).map_err(|_| bad("the password is not UTF-8"))?;
        let created = create(c, &o, password)?;
        let vault = created.vault;
        let id = vault.vault_id();
        let phrase = phrase_secret(created.recovery_phrase);
        // SAFETY: per this function's contract, `recovery_key` is valid for writes.
        unsafe { *recovery_key = phrase };
        // SAFETY: per this function's contract, `out` is valid for writes.
        unsafe { *out = Box::into_raw(Box::new(SdVault { vault })) };
        Ok(json!({ "vault_id": id, "problem": created.problem.map(|e| e.to_string()) }))
    })
}

fn create(c: Connection, o: &Value, password: &str) -> R<CreatedVault> {
    drop(new_password(password)?);
    let name = o.get("name").and_then(Value::as_str).ok_or_else(|| bad("missing name"))?;
    let mut co = CreateOptions::new(name, password);
    co.recovery_key = o.get("recovery_key").and_then(Value::as_bool).unwrap_or(false);
    co.public_label = o.get("label").and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_string);
    co.argon = argon();
    if o.get("dedup").and_then(Value::as_bool) == Some(false) {
        co.settings.push(("dedup.enabled".into(), SettingValue::Bool(false)));
    }
    let local = Arc::new(DirLocalStore::new(&c.state_dir)?);
    let opts = options(&c);
    Ok(block_on(Vault::create(c.backend, local, opts, co))?)
}

/// Unlocks a vault. Returns `{"vault_id", "name"}`.
///
/// `credential` is `{"kind": "password"|"recovery"|"key_bundle"}` or `{"kind": "passkey", "credential_id": hex}`. The
/// secret is `secret_length` bytes: a password or recovery phrase in UTF-8, a key bundle (`sd_vault_export_key_bundle`)
/// or a passkey's PRF output.
///
/// # Safety
/// Strings must be NUL-terminated UTF-8; `secret` must point to `secret_length` readable bytes; `out` must be a valid
/// pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_unlock_secret(
    config: *const c_char,
    credential_json: *const c_char,
    secret: *const u8,
    secret_length: u64,
    out: *mut *mut SdVault,
) -> *mut c_char {
    guard(|| {
        if out.is_null() {
            return Err(bad("out is null"));
        }
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let c = connection(&unsafe { json_arg(config) }?)?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let kind = unsafe { json_arg(credential_json) }?;
        // SAFETY: per this function's contract, `secret` is null or points to `secret_length` bytes.
        let cred = credential(&kind, unsafe { bytes_arg(secret, secret_length) }?)?;
        let vault = unlock(&c, cred)?;
        let r = json!({ "vault_id": vault.vault_id(), "name": vault.display_name() });
        // SAFETY: per this function's contract, `out` is valid for writes.
        unsafe { *out = Box::into_raw(Box::new(SdVault { vault })) };
        Ok(r)
    })
}

/// The ID of a vault that has lost its `sealdrive.json`, for which `sd_vault_probe` returns null: `{"vault_id"}`.
///
/// Takes an unlock method, and as long, as `sd_vault_unlock_secret`. Changes nothing.
///
/// # Safety
/// Strings must be NUL-terminated UTF-8; `secret` must point to `secret_length` readable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_identify(config: *const c_char, credential_json: *const c_char, secret: *const u8, secret_length: u64) -> *mut c_char {
    guard(|| {
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let c = connection(&unsafe { json_arg(config) }?)?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let kind = unsafe { json_arg(credential_json) }?;
        // SAFETY: per this function's contract, `secret` is null or points to `secret_length` bytes.
        let cred = credential(&kind, unsafe { bytes_arg(secret, secret_length) }?)?;
        let (keys, _) = block_on(open(&c))?.unlock_keys(&cred, insecure_tests())?;
        Ok(json!({ "vault_id": keys.vault_id }))
    })
}

fn unlock(c: &Connection, cred: Credential) -> R<Vault> {
    let local = Arc::new(DirLocalStore::new(&c.state_dir)?);
    let opts = options(c);
    block_on(async { Ok(open(c).await?.unlock(cred, local, opts).await?) })
}

/// Stores the vault's keys in `*out`, to free with `sd_secret_free`: for the Keychain / Touch ID unlock (spec 12 §4).
/// Returns null in JSON.
///
/// # Safety
/// `v` must be a live handle; `out` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_export_key_bundle(v: *const SdVault, out: *mut *mut SdSecret) -> *mut c_char {
    guard(|| {
        if out.is_null() {
            return Err(bad("out is null"));
        }
        // SAFETY: per this function's contract, `v` is null or a live handle from this library.
        let vault = &unsafe { v.as_ref() }.ok_or_else(|| bad("null vault"))?.vault;
        // SAFETY: per this function's contract, `out` is valid for writes.
        unsafe { *out = SdSecret::into_raw(vault.export_key_bundle()) };
        Ok(Value::Null)
    })
}

/// Locks the vault: frees the handle and erases its keys.
///
/// # Safety
/// `v` must be a handle returned by this library (or null), not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_free(v: *mut SdVault) {
    if !v.is_null() {
        // SAFETY: per this function's contract, `v` came from `Box::into_raw` in this library and is freed once.
        drop(unsafe { Box::from_raw(v) });
    }
}

/// Encrypts the local file at `source` into the vault as `name` in folder `parent` (hex ID, "" for the root).
/// `on_conflict`: "fail", "`new_version`", "`keep_both`" or "skip". Returns the node ID ("" when skipped).
///
/// # Safety
/// `v` must be a live handle; strings must be NUL-terminated UTF-8; `transfer` must be null or live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_import_file(
    v: *const SdVault,
    parent: *const c_char,
    name: *const c_char,
    source: *const c_char,
    on_conflict: *const c_char,
    transfer: *const SdTransfer,
) -> *mut c_char {
    guard(|| {
        // SAFETY: per this function's contract, `v` is null or a live handle from this library.
        let vault = &unsafe { v.as_ref() }.ok_or_else(|| bad("null vault"))?.vault;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let parent = id_arg(unsafe { str_arg(parent) }?)?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let name = unsafe { str_arg(name) }?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let source = PathBuf::from(unsafe { str_arg(source) }?);
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let conflict = conflict_arg(unsafe { str_arg(on_conflict) }?);
        // SAFETY: per this function's contract, `transfer` is null or live.
        let transfer = unsafe { transfer.as_ref() };
        let saved = block_on(import_file(vault, parent, name, &source, conflict, transfer))?;
        Ok(json!(saved.map_or_default(|s| s.node.to_hex())))
    })
}

/// Encrypts the local file at `source` as a new version of the file `node` (hex ID), wherever it now is.
///
/// `base_version` (hex, or "" for the current one) is the version the content was edited from: if another
/// version was added since, the two become a version conflict. Returns the node ID.
///
/// # Safety
/// `v` must be a live handle; strings must be NUL-terminated UTF-8; `transfer` must be null or live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_import_version(
    v: *const SdVault,
    node: *const c_char,
    base_version: *const c_char,
    source: *const c_char,
    transfer: *const SdTransfer,
) -> *mut c_char {
    guard(|| {
        // SAFETY: per this function's contract, `v` is null or a live handle from this library.
        let vault = &unsafe { v.as_ref() }.ok_or_else(|| bad("null vault"))?.vault;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let node = id_arg(unsafe { str_arg(node) }?)?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let base_version = unsafe { str_arg(base_version) }?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let source = PathBuf::from(unsafe { str_arg(source) }?);
        // SAFETY: per this function's contract, `transfer` is null or live.
        let transfer = unsafe { transfer.as_ref() };
        let saved = block_on(import_version(vault, node, base_version, &source, transfer))?;
        Ok(json!(saved.node))
    })
}

/// As `sd_vault_import_version`, for a content in memory: no decrypted copy has to be written to the disk.
///
/// `content` may be null if `length` is 0. Returns `{"node", "version"}`.
///
/// # Safety
/// `v` must be a live handle; strings must be NUL-terminated UTF-8; `content` must point to `length` readable bytes,
/// which nothing changes during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_write_version(
    v: *const SdVault,
    node: *const c_char,
    base_version: *const c_char,
    content: *const u8,
    length: u64,
) -> *mut c_char {
    guard(|| {
        // SAFETY: per this function's contract, `v` is null or a live handle from this library.
        let vault = &unsafe { v.as_ref() }.ok_or_else(|| bad("null vault"))?.vault;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let node = id_arg(unsafe { str_arg(node) }?)?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let base_version = unsafe { str_arg(base_version) }?;
        // SAFETY: per this function's contract, `content` is null or points to `length` bytes.
        let content = unsafe { content_arg(content, length) }?;
        to_json(block_on(write_version(vault, node, base_version, content))?)
    })
}

/// Keeps on this device, encrypted, a content that `sd_vault_write_version` could not save before the vault is locked.
///
/// Takes the same arguments, and the file's `name`. If `node` is a folder, the draft is the one of a new file in it. `draft`
/// is empty, or the ID of the draft whose content is replaced. Never uses the vault's storage. Returns the draft's ID:
/// `sd_vault_call` has `"drafts"`, `"publish_draft"` and `"delete_draft"`.
///
/// # Safety
/// As `sd_vault_write_version`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_keep_draft(
    v: *const SdVault,
    node: *const c_char,
    name: *const c_char,
    base_version: *const c_char,
    draft: *const c_char,
    content: *const u8,
    length: u64,
) -> *mut c_char {
    guard(|| {
        // SAFETY: per this function's contract, `v` is null or a live handle from this library.
        let vault = &unsafe { v.as_ref() }.ok_or_else(|| bad("null vault"))?.vault;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let node = strict_id(unsafe { str_arg(node) }?)?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let name = unsafe { str_arg(name) }?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let draft = version_arg(unsafe { str_arg(draft) }?)?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let based_on = version_arg(unsafe { str_arg(base_version) }?)?;
        // SAFETY: per this function's contract, `content` is null or points to `length` bytes.
        let content = unsafe { content_arg(content, length) }?;
        Ok(json!(block_on(vault.keep_draft(node, name, based_on, content, draft))?))
    })
}

async fn import_file(
    vault: &Vault,
    parent: Id,
    name: &str,
    source: &Path,
    on_conflict: OnConflict,
    transfer: Option<&SdTransfer>,
) -> R<Option<UploadedVersion>> {
    let source = Source::open(source).await?;
    let up = vault.begin_upload(parent, name, WriteOptions { on_conflict, mtime: source.mtime, based_on: None })?;
    source.upload(up, transfer).await
}

/// `files` has a [parent ID, name, source path] for each file.
async fn import_files(vault: &Vault, files: &Value, on_conflict: OnConflict) -> R<Value> {
    #[derive(serde::Deserialize)]
    struct Source(String, String, PathBuf);
    let sources: Vec<Source> = serde_json::from_value(files.clone()).map_err(|e| bad(format!("invalid list of files: {e}")))?;
    let mut read = Vec::new();
    let mut out = vec![Value::Null; sources.len()];
    let mut places = Vec::new();
    for (Source(parent, name, source), place) in sources.into_iter().zip(&mut out) {
        let parent = id_arg(&parent)?;
        if let Ok((data, mtime)) = read_small(&source).await {
            read.push(NewFile { parent, name, data, opts: WriteOptions { on_conflict, mtime, based_on: None } });
            places.push(place);
        }
    }
    for (place, saved) in places.into_iter().zip(vault.write_files(read).await?) {
        if let Ok(saved) = saved {
            *place = json!(saved.map_or_default(|s| s.node.to_hex()));
        }
    }
    Ok(Value::Array(out))
}

async fn read_small(source: &Path) -> R<(Vec<u8>, Option<i64>)> {
    use tokio::io::AsyncReadExt;
    let mut source = Source::open(source).await?;
    let mut data = Vec::new();
    (&mut source.file).take((NewFile::MAX_SIZE as u64).saturating_add(1)).read_to_end(&mut data).await?;
    if data.len() > NewFile::MAX_SIZE {
        return Err(bad("the file is too large for a group"));
    }
    source.check(data.len() as u64).await?;
    Ok((data, source.mtime))
}

/// "" is the current version.
fn version_arg(version: &str) -> R<Option<Id>> {
    if version.is_empty() { Ok(None) } else { strict_id(version).map(Some) }
}

async fn import_version(vault: &Vault, node: Id, base_version: &str, source: &Path, transfer: Option<&SdTransfer>) -> R<UploadedVersion> {
    let based_on = version_arg(base_version)?;
    let source = Source::open(source).await?;
    let up = vault.begin_version_upload(node, WriteOptions { on_conflict: OnConflict::NewVersion, mtime: source.mtime, based_on })?;
    source.upload(up, transfer).await?.ok_or_else(|| bad("version upload was skipped"))
}

async fn write_version(vault: &Vault, node: Id, base_version: &str, content: &[u8]) -> R<UploadedVersion> {
    let based_on = version_arg(base_version)?;
    let mtime = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).ok().and_then(|d| i64::try_from(d.as_millis()).ok());
    let mut up = vault.begin_version_upload(node, WriteOptions { on_conflict: OnConflict::NewVersion, mtime, based_on })?;
    for part in content.chunks(IO_CHUNK) {
        up.write(part).await?;
    }
    up.finish_with_version().await?.ok_or_else(|| bad("version upload was skipped"))
}

/// A local file to save in a vault.
struct Source {
    file: tokio::fs::File,
    mtime: Option<i64>,
    before: SourceState,
}

impl Source {
    async fn open(path: &Path) -> R<Self> {
        // Opening a pipe would wait for ever for someone to write in it.
        if !tokio::fs::metadata(path).await?.is_file() {
            return Err(bad("not a file"));
        }
        let file = tokio::fs::File::open(path).await?;
        let metadata = file.metadata().await?;
        Ok(Self { file, mtime: WriteOptions::source_mtime(&metadata)?, before: SourceState::new(&metadata) })
    }

    /// Before the `read` bytes that it gave are saved.
    async fn check(&self, read: u64) -> R<()> {
        Ok(self.before.check(&self.file.metadata().await?, read)?)
    }

    async fn upload(mut self, mut up: Upload, transfer: Option<&SdTransfer>) -> R<Option<UploadedVersion>> {
        use tokio::io::AsyncReadExt;
        let mut buf = vec![0u8; IO_CHUNK];
        let mut read = 0_u64;
        loop {
            let n = self.file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            read = read.saturating_add(n as u64);
            up.write(buf.get(..n).ok_or_else(|| bad("invalid read length"))?).await?;
            transfer.map_or(Ok(()), |t| t.note(read))?;
        }
        self.check(read).await?;
        Ok(up.finish_with_version().await?)
    }
}

/// Decrypts a file (current version, or `version` hex if not empty) to `dest`. The content is written to a
/// temporary file next to `dest`, then renamed over it: `dest` is never left half-written.
///
/// # Safety
/// `v` must be a live handle; strings must be NUL-terminated UTF-8; `transfer` must be null or live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_export_file(
    v: *const SdVault,
    node: *const c_char,
    version: *const c_char,
    dest: *const c_char,
    transfer: *const SdTransfer,
) -> *mut c_char {
    guard(|| {
        // SAFETY: per this function's contract, `v` is null or a live handle from this library.
        let vault = &unsafe { v.as_ref() }.ok_or_else(|| bad("null vault"))?.vault;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let node = id_arg(unsafe { str_arg(node) }?)?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let version = match unsafe { str_arg(version) }? {
            "" => None,
            s => Some(strict_id(s)?),
        };
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let dest = PathBuf::from(unsafe { str_arg(dest) }?);
        // SAFETY: per this function's contract, `transfer` is null or live.
        let transfer = unsafe { transfer.as_ref() };
        block_on(async {
            use tokio::io::AsyncWriteExt;
            let reader = vault.open_read(node, version).await?;
            let tmp = temp_path(&dest);
            let result: R<u64> = async {
                let mut f = tokio::fs::File::create(&tmp).await?;
                let size = reader.size();
                copy_range(size, |off, len| reader.read_at(off, len), &mut f, transfer).await?;
                // Tokio writes in the background: only `flush` returns the error of the last write (a full disk, for example).
                f.flush().await?;
                let f = f.into_std().await;
                f.set_modified(reader.modified()?)?;
                sealdrive_core::storage::sync_file(&f)?;
                Ok(size)
            }
            .await;
            match result {
                Ok(size) => match tokio::fs::rename(&tmp, &dest).await {
                    Ok(()) => Ok(json!(size)),
                    Err(e) => {
                        let _ = tokio::fs::remove_file(&tmp).await;
                        Err(e.into())
                    }
                },
                Err(e) => {
                    let _ = tokio::fs::remove_file(&tmp).await;
                    Err(e)
                }
            }
        })
    })
}

/// Writes the `size` bytes that `read_at(offset, len)` returns, part by part, to `out`. A part may be shorter than asked
/// for; an empty one before the end means the file is truncated.
async fn copy_range<F, Fut>(size: u64, mut read_at: F, out: &mut (impl tokio::io::AsyncWrite + Unpin), transfer: Option<&SdTransfer>) -> R<()>
where
    F: FnMut(u64, u64) -> Fut,
    Fut: Future<Output = sealdrive_core::Result<Vec<u8>>>,
{
    use tokio::io::AsyncWriteExt;
    let mut off = 0;
    while off < size {
        let part = read_at(off, size.saturating_sub(off).min(IO_CHUNK as u64)).await?;
        if part.is_empty() {
            return Err(Failure::new("Integrity", format!("the file ended after {off} of {size} bytes")));
        }
        out.write_all(&part).await?;
        off = off.saturating_add(part.len() as u64);
        transfer.map_or(Ok(()), |t| t.note(off))?;
    }
    Ok(())
}

/// A file (or one of its versions) opened for reading by parts.
pub struct SdReader {
    reader: FileReader,
}

/// Opens a file (or one of its versions; "" for the current one) for reading by parts.
///
/// For callers that must not wait for the whole file. Returns its size and writes the reader to `out`, to free with
/// `sd_reader_free`.
///
/// The reader keeps the vault's keys in memory, even after `sd_vault_free`.
///
/// # Safety
/// `v` must be a live handle; strings must be NUL-terminated UTF-8; `out` must be valid for writes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_open_read(v: *const SdVault, node: *const c_char, version: *const c_char, out: *mut *mut SdReader) -> *mut c_char {
    guard(|| {
        if out.is_null() {
            return Err(bad("null out pointer"));
        }
        // SAFETY: per this function's contract, `v` is null or a live handle from this library.
        let vault = &unsafe { v.as_ref() }.ok_or_else(|| bad("null vault"))?.vault;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let node = id_arg(unsafe { str_arg(node) }?)?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let version = match unsafe { str_arg(version) }? {
            "" => None,
            s => Some(strict_id(s)?),
        };
        let reader = block_on(vault.open_read(node, version))?;
        let size = reader.size();
        // SAFETY: `out` is not null (checked above) and, per this function's contract, valid for writes.
        unsafe { *out = Box::into_raw(Box::new(SdReader { reader })) };
        Ok(json!(size))
    })
}

/// Decrypts up to `length` bytes from `offset` into `buffer`. Returns how many: less than `length` only at the end of
/// the file. Nothing is written to `buffer` on failure.
///
/// # Safety
/// `r` must be a live reader; `buffer` must be valid for writes of `length` bytes and not used by anything else
/// during the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_reader_read(r: *const SdReader, offset: u64, buffer: *mut u8, length: u64) -> *mut c_char {
    guard(|| {
        // SAFETY: per this function's contract, `r` is null or a live reader from this library.
        let reader = &unsafe { r.as_ref() }.ok_or_else(|| bad("null reader"))?.reader;
        if buffer.is_null() {
            return Err(bad("null buffer"));
        }
        let data = block_on(reader.read_at(offset, length))?;
        // SAFETY: `read_at` returns at most `length` bytes, and per this function's contract `buffer` is valid for
        // writes of that many; `data` was just allocated, so they don't overlap.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), buffer, data.len()) };
        Ok(json!(data.len()))
    })
}

/// Closes a reader.
///
/// # Safety
/// `r` must be a reader returned by `sd_vault_open_read` (or null), not used afterwards.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_reader_free(r: *mut SdReader) {
    if !r.is_null() {
        // SAFETY: per this function's contract, `r` came from `Box::into_raw` in this library and is freed once.
        drop(unsafe { Box::from_raw(r) });
    }
}

/// A temporary name next to `dest`. It doesn't contain the file's own name, which may already be as long as a name can be.
fn temp_path(dest: &Path) -> PathBuf {
    dest.with_file_name(format!(".{}.cstmp", Id::random().to_hex()))
}

/// A node ID, "" meaning the root folder.
fn id_arg(s: &str) -> R<Id> {
    if s.is_empty() {
        return Ok(Id::ZERO);
    }
    strict_id(s)
}

/// An ID that is never the root by default: a version, a key slot, or an item of a list.
fn strict_id(s: &str) -> R<Id> {
    Id::from_hex(s).ok_or_else(|| bad(format!("invalid id {s:?}")))
}

fn conflict_arg(s: &str) -> OnConflict {
    match s {
        "new_version" => OnConflict::NewVersion,
        "keep_both" => OnConflict::KeepBoth,
        "skip" => OnConflict::Skip,
        _ => OnConflict::Fail,
    }
}

/// Calls a vault method with JSON arguments (an array, or empty for none). See `call` for the methods.
///
/// # Safety
/// `v` must be a live handle; strings must be NUL-terminated UTF-8.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_call(v: *const SdVault, method: *const c_char, args_json: *const c_char) -> *mut c_char {
    guard(|| {
        // SAFETY: per this function's contract, `v` is null or a live handle from this library.
        let vault = &unsafe { v.as_ref() }.ok_or_else(|| bad("null vault"))?.vault;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let method = unsafe { str_arg(method) }?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let args = unsafe { json_arg(args_json) }?;
        block_on(call(vault, method, args_array(&args)?))
    })
}

/// Calls a vault method that takes a new password or creates a recovery key.
///
/// As `sd_vault_call`, but the password is `password_length` bytes of UTF-8 (null and 0 if the method needs none), and the phrase of the recovery key (UTF-8) is stored
/// in `*recovery_key`, to free with `sd_secret_free`: null if none was created. See `call_secret` for the methods.
///
/// # Safety
/// `v` must be a live handle; strings must be NUL-terminated UTF-8; `password` must be null or point to `password_length`
/// readable bytes; `recovery_key` must be a valid pointer.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn sd_vault_call_secret(
    v: *const SdVault,
    method: *const c_char,
    args_json: *const c_char,
    password: *const u8,
    password_length: u64,
    recovery_key: *mut *mut SdSecret,
) -> *mut c_char {
    guard(|| {
        if recovery_key.is_null() {
            return Err(bad("recovery_key is null"));
        }
        // SAFETY: per this function's contract, `v` is null or a live handle from this library.
        let vault = &unsafe { v.as_ref() }.ok_or_else(|| bad("null vault"))?.vault;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let method = unsafe { str_arg(method) }?;
        // SAFETY: per this function's contract, string arguments are null or NUL-terminated.
        let args = unsafe { json_arg(args_json) }?;
        // SAFETY: per this function's contract, `password` is null or points to `password_length` bytes.
        let password = std::str::from_utf8(unsafe { content_arg(password, password_length) }?).map_err(|_| bad("the password is not UTF-8"))?;
        let (reply, phrase) = block_on(call_secret(vault, method, args_array(&args)?, password))?;
        // SAFETY: per this function's contract, `recovery_key` is valid for writes.
        unsafe { *recovery_key = phrase_secret(phrase) };
        Ok(reply)
    })
}

fn args_array(args: &Value) -> R<&[Value]> {
    match args {
        Value::Null => Ok(&[]),
        Value::Array(a) => Ok(a),
        _ => Err(bad("args must be a JSON array")),
    }
}

/// Null for none.
fn phrase_secret(phrase: Phrase) -> *mut SdSecret {
    phrase.map_or(std::ptr::null_mut(), |p| SdSecret::into_raw(Zeroizing::new(p.as_bytes().to_vec())))
}

struct Args<'a>(&'a [Value]);

impl Args<'_> {
    fn str(&self, i: usize) -> R<&str> {
        self.0.get(i).and_then(Value::as_str).ok_or_else(|| bad(format!("argument {i} must be a string")))
    }
    fn opt_str(&self, i: usize) -> Option<&str> {
        self.0.get(i).and_then(Value::as_str)
    }
    fn id(&self, i: usize) -> R<Id> {
        id_arg(self.str(i)?)
    }
    fn ids(&self, i: usize) -> R<Vec<Id>> {
        self.0
            .get(i)
            .and_then(Value::as_array)
            .ok_or_else(|| bad(format!("argument {i} must be an array")))?
            .iter()
            .map(|v| strict_id(v.as_str().ok_or_else(|| bad(format!("argument {i} must be an array of IDs")))?))
            .collect()
    }
    fn strict_id(&self, i: usize) -> R<Id> {
        strict_id(self.str(i)?)
    }
    fn bool(&self, i: usize) -> bool {
        self.0.get(i).and_then(Value::as_bool).unwrap_or(false)
    }
}

/// Unlock methods of a new master key: an array of `{"kind": "password"}`, whose password is given apart, and `{"kind":
/// "recovery"}`. At most one of each.
fn slot_specs(v: Option<&Value>, password: &str) -> R<Vec<SlotSpec>> {
    let Some(items) = v.and_then(Value::as_array) else {
        return Err(bad("the unlock methods must be an array"));
    };
    let kind = |i: &Value| i.get("kind").and_then(Value::as_str).unwrap_or_default().to_string();
    let kinds: Vec<String> = items.iter().map(kind).collect();
    if ["password", "recovery"].iter().any(|k| kinds.iter().filter(|x| x == k).count() > 1) {
        return Err(bad("there can be one password and one recovery key"));
    }
    kinds
        .iter()
        .map(|kind| match kind.as_str() {
            "password" => new_password(password),
            "recovery" => Ok(SlotSpec::Recovery),
            _ => Err(bad("an unlock method's kind must be password or recovery")),
        })
        .collect()
}

type Phrase = Option<Zeroizing<String>>;

fn rotation(r: sealdrive_core::Rotation) -> (Value, Phrase) {
    let slots: Vec<Value> = r.slots.iter().map(|(id, phrase)| json!({ "id": id, "is_recovery_key": phrase.is_some() })).collect();
    let phrase = r.slots.into_iter().find_map(|(_, phrase)| phrase);
    (json!({ "slots": slots, "problem": r.problem.map(|e| e.to_string()) }), phrase)
}

/// The methods of `sd_vault_call_secret`, and the recovery key that they create.
async fn call_secret(v: &Vault, method: &str, args: &[Value], password: &str) -> R<(Value, Phrase)> {
    let a = Args(args);
    Ok(match method {
        "add_password_slot" => (json!(v.add_key_slot(new_password(password)?, a.opt_str(0)).await?.0), None),
        "add_recovery_slot" => {
            let (id, phrase) = v.add_key_slot(SlotSpec::Recovery, None).await?;
            (json!(id), phrase)
        }
        "change_password" => {
            drop(new_password(password)?);
            (json!(v.change_password(a.strict_id(0)?, password, argon()).await?), None)
        }
        // Revokes the old unlock methods (spec 04 §4): `specs` are every unlock method to keep, see `slot_specs`.
        // Returns `{"slots": [{"id", "is_recovery_key"}], "problem"}`; run "migrate" afterwards.
        "rotate_master_key" => rotation(v.rotate_master_key(slot_specs(args.first(), password)?).await?),
        "remove_slot_and_rotate" => rotation(v.remove_key_slot_and_rotate(a.strict_id(0)?, slot_specs(args.get(1), password)?).await?),
        _ => return Err(bad(format!("unknown method {method}"))),
    })
}

fn to_json<T: serde::Serialize>(v: T) -> R<Value> {
    serde_json::to_value(v).map_err(|e| Failure::new("Error", e.to_string()))
}

async fn call(v: &Vault, method: &str, args: &[Value]) -> R<Value> {
    let a = Args(args);
    match method {
        "vault_id" => Ok(json!(v.vault_id())),
        "device_id" => Ok(json!(v.device_id())),
        "display_name" => Ok(json!(v.display_name())),
        "change_counter" => Ok(json!(v.change_counter())),
        "sync" => to_json(v.sync().await?),
        // For a vault with an offline copy. Fails with "Unavailable" when the storage can't be reached.
        "replicate" => to_json(v.replicate().await?),
        "replication_status" => to_json(v.replication_status()?),
        // Copies about `args[0]` bytes of content; returns what remains.
        "download_content" => {
            let budget = args.first().and_then(Value::as_u64).ok_or_else(|| bad("argument 0 must be a number of bytes"))?;
            Ok(json!(v.download_content(budget).await?))
        }
        // Before the folder of the copy is deleted: the changes that the storage doesn't have are lost.
        "discard_pending_changes" => {
            v.discard_pending_changes().await?;
            Ok(Value::Null)
        }
        "accept_rollback" => {
            v.accept_rollback().await?;
            Ok(Value::Null)
        }
        "list" => to_json(v.list(a.id(0)?)?),
        "list_trashed_folder" => to_json(v.list_trashed_folder(a.id(0)?)?),
        "stat" => to_json(v.stat(a.id(0)?)?),
        "path_of" => Ok(json!(v.path_of(a.id(0)?))),
        "resolve_path" => Ok(json!(v.resolve_path(a.str(0)?)?)),
        "search" => Ok(Value::Array(v.search(a.str(0)?, 500).into_iter().map(|(n, p)| json!({ "node": n, "path": p })).collect())),
        "create_folder" => Ok(json!(v.create_folder(a.id(0)?, a.str(1)?).await?)),
        "create_folders" => {
            let paths: Vec<Vec<String>> =
                serde_json::from_value(a.0.get(1).cloned().unwrap_or_default()).map_err(|e| bad(format!("invalid list of paths: {e}")))?;
            Ok(v.create_folders(a.id(0)?, &paths).await?.into_iter().map(|id| json!(id.ok())).collect())
        }
        "mkdir_p" => Ok(json!(v.mkdir_p(a.str(0)?).await?)),
        "rename" => {
            v.rename(a.id(0)?, a.str(1)?).await?;
            Ok(Value::Null)
        }
        "move" => {
            v.move_node(a.id(0)?, a.id(1)?, a.opt_str(2)).await?;
            Ok(Value::Null)
        }
        "copy" => Ok(json!(match a.opt_str(2) {
            Some(n) => v.copy(a.id(0)?, a.id(1)?, Some(n)).await?,
            None => v.copy_keep_both(a.id(0)?, a.id(1)?).await?,
        })),
        "trash" => {
            v.trash(&a.ids(0)?).await?;
            Ok(Value::Null)
        }
        "list_trash" => to_json(v.list_trash()),
        "restore" => {
            let target = match a.opt_str(1) {
                Some(f) => RestoreTarget::Folder(id_arg(f)?),
                None => RestoreTarget::Original,
            };
            v.restore(a.id(0)?, target).await?;
            Ok(Value::Null)
        }
        "purge" => {
            v.purge(&a.ids(0)?).await?;
            Ok(Value::Null)
        }
        "empty_trash" => Ok(json!(v.empty_trash().await?)),
        "versions" => to_json(v.versions(a.id(0)?)?),
        "import_file" => to_json(import_file(v, a.id(0)?, a.str(1)?, Path::new(a.str(2)?), conflict_arg(a.str(3)?), None).await?),
        "import_files" => import_files(v, a.0.first().unwrap_or(&Value::Null), conflict_arg(a.str(1)?)).await,
        "import_version" => to_json(import_version(v, a.id(0)?, a.str(1)?, Path::new(a.str(2)?), None).await?),
        "restore_version" => {
            v.restore_version(a.id(0)?, a.strict_id(1)?).await?;
            Ok(Value::Null)
        }
        "delete_version" => {
            v.delete_version(a.id(0)?, a.strict_id(1)?).await?;
            Ok(Value::Null)
        }
        "resolve_conflict" => {
            v.resolve_conflict(a.id(0)?, a.strict_id(1)?).await?;
            Ok(Value::Null)
        }
        // What `sd_vault_keep_draft` keeps: `[{"id", "name", "saved_ms"}]`, the oldest first. `name` is null for one that
        // can't be read.
        "drafts" => to_json(v.drafts().await?),
        // Saves a draft and forgets it. Returns `{"node", "version", "name", "new_file"}`.
        "publish_draft" => to_json(v.publish_draft(a.strict_id(0)?).await?),
        "delete_draft" => {
            v.delete_draft(a.strict_id(0)?).await?;
            Ok(Value::Null)
        }
        "settings" => Ok(Value::Object(v.settings().into_iter().map(|(k, s)| (k, serde_json::to_value(s).unwrap_or(Value::Null))).collect())),
        "set_setting" => {
            let value = match args.get(1) {
                Some(Value::Bool(b)) => SettingValue::Bool(*b),
                Some(Value::Number(n)) => n.as_u64().map_or_else(|| SettingValue::F64(n.as_f64().unwrap_or(0.0)), SettingValue::U64),
                Some(Value::String(s)) => SettingValue::Text(s.clone()),
                _ => return Err(bad("unsupported setting value")),
            };
            v.set_setting(a.str(0)?, value).await?;
            Ok(Value::Null)
        }
        "devices" => to_json(v.devices()),
        "key_slots" => to_json(v.key_slots().await?),
        "remove_slot" => {
            v.remove_key_slot(a.strict_id(0)?).await?;
            Ok(Value::Null)
        }
        "migrate" => to_json(v.migrate().await?),
        "set_public_label" => {
            v.set_public_label(a.opt_str(0).filter(|s| !s.is_empty())).await?;
            Ok(Value::Null)
        }
        // The user says that today's date is right: `maintenance_deferred` in the sync report is then false.
        "confirm_date" => {
            v.confirm_date().await?;
            Ok(Value::Null)
        }
        "maintenance" => to_json(v.maintenance(MaintenanceOptions::default()).await?),
        "automatic_maintenance" => {
            v.automatic_maintenance(true).await?;
            Ok(Value::Null)
        }
        "verify" => to_json(v.verify(a.bool(0)).await?),
        "stats" => to_json(v.stats()),
        // Of files and folders with all they contain; "" is the root.
        "version_conflicts" => Ok(Value::Array(v.version_conflicts().into_iter().map(|(n, p)| json!({ "node": n, "path": p })).collect())),
        "total_size" => {
            let ids = args.first().and_then(Value::as_array).ok_or_else(|| bad("argument 0 must be an array"))?;
            let ids = ids.iter().map(|i| id_arg(i.as_str().ok_or_else(|| bad("argument 0 must be an array of IDs"))?)).collect::<R<Vec<Id>>>()?;
            Ok(json!(v.total_size(&ids)))
        }
        "checkpoint" => {
            v.checkpoint(false).await?;
            Ok(Value::Null)
        }
        _ => Err(bad(format!("unknown method {method}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::{block_on, copy_range};

    fn part(data: &[u8], off: u64, len: u64) -> Vec<u8> {
        let start = usize::try_from(off).unwrap_or(usize::MAX).min(data.len());
        let end = usize::try_from(off.saturating_add(len)).unwrap_or(usize::MAX).min(data.len());
        data.get(start..end).unwrap_or_default().to_vec()
    }

    #[test]
    fn exports_follow_the_bytes_actually_read() {
        let data: Vec<u8> = (0..100u8).collect();
        let mut out = Vec::new();
        block_on(copy_range(100, |off, len| std::future::ready(Ok(part(&data, off, len.min(7)))), &mut out, None)).expect("short parts");
        assert_eq!(out, data);
        let mut out = Vec::new();
        let e = block_on(copy_range(200, |off, len| std::future::ready(Ok(part(&data, off, len))), &mut out, None)).expect_err("truncated");
        assert_eq!(e.code, "Integrity");
    }
}
