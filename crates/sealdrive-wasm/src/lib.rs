//! WebAssembly bindings: the web app's worker hosts one `WasmVault` per unlocked vault (spec 10 §3).
//! The web app only reads: nothing here changes a vault, and the storage refuses every write.
//! Storage and the local store are implemented in JavaScript (fetch, `IndexedDB`).
//! Values cross the boundary as JSON strings or byte arrays.
//! Native builds of the workspace compile this crate empty.
#![cfg(target_arch = "wasm32")]
#![forbid(unsafe_code)]
#![expect(clippy::future_not_send, reason = "wasm32 runs on one thread: JavaScript values and promises are not Send")]

use std::sync::Arc;

use js_sys::{Array, Promise, Reflect, Uint8Array};
use sealdrive_core::clock::Clock;
use sealdrive_core::format::max_object_len;
use sealdrive_core::localstore::LocalStore;
use sealdrive_core::storage::{Backend, DynBackend, StorageError, StorageResult};
use sealdrive_core::{Credential, Id, LockedVault, Vault, VaultOptions};
use serde::Serialize;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

// ---------- JS-implemented interfaces ----------

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = performance, js_name = now)]
    fn performance_now() -> f64;

    /// `{ get(name, maxLength), getRange(name, offset, len), head(name), list(prefix) }`,
    /// every method returning a Promise. Errors are objects with a `code` property. `get` fails with `TooLarge` when the
    /// object is longer than `maxLength`, without reading the rest.
    pub type JsBackend;
    #[wasm_bindgen(method, js_name = get)]
    fn js_get(this: &JsBackend, name: &str, max_length: f64) -> Promise;
    #[wasm_bindgen(method, js_name = getRange)]
    fn js_get_range(this: &JsBackend, name: &str, offset: f64, len: f64) -> Promise;
    #[wasm_bindgen(method, js_name = head)]
    fn js_head(this: &JsBackend, name: &str) -> Promise;
    #[wasm_bindgen(method, js_name = list)]
    fn js_list(this: &JsBackend, prefix: &str) -> Promise;
    /// `{ get(key) -> Uint8Array|null, put(key, bytes), delete(key), list(prefix) -> string[] }`.
    pub type JsLocalStore;
    #[wasm_bindgen(method, js_name = get)]
    fn ls_get(this: &JsLocalStore, key: &str) -> Promise;
    #[wasm_bindgen(method, js_name = put)]
    fn ls_put(this: &JsLocalStore, key: &str, value: Uint8Array) -> Promise;
    #[wasm_bindgen(method, js_name = delete)]
    fn ls_delete(this: &JsLocalStore, key: &str) -> Promise;
    #[wasm_bindgen(method, js_name = list)]
    fn ls_list(this: &JsLocalStore, prefix: &str) -> Promise;
}

fn js_storage_error(name: &str, e: &JsValue) -> StorageError {
    let code = Reflect::get(e, &"code".into()).ok().and_then(|c| c.as_string()).unwrap_or_default();
    let msg = Reflect::get(e, &"message".into()).ok().and_then(|c| c.as_string()).unwrap_or_else(|| format!("{e:?}"));
    match code.as_str() {
        "NotFound" => StorageError::NotFound(name.to_string()),
        "PermissionDenied" => StorageError::PermissionDenied(msg),
        "InvalidName" => StorageError::InvalidName(name.to_string()),
        "Unavailable" => StorageError::Unavailable(msg),
        "TooLarge" => StorageError::TooLarge(name.to_string()),
        _ => StorageError::Io(msg),
    }
}

struct WasmBackend(JsBackend);

/// A session tolerates it: it then only reads.
fn read_only() -> StorageError {
    StorageError::PermissionDenied("the web app only reads".into())
}

// wasm32 is single-threaded; the core requires no `Send` there.
#[async_trait::async_trait(?Send)]
impl Backend for WasmBackend {
    async fn put(&self, _name: &str, _data: Vec<u8>) -> StorageResult<()> {
        Err(read_only())
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        let v = JsFuture::from(self.0.js_get(name, to_js_number(max_object_len(name)))).await.map_err(|e| js_storage_error(name, &e))?;
        Ok(Uint8Array::new(&v).to_vec())
    }
    async fn get_range(&self, name: &str, offset: u64, len: u64) -> StorageResult<Vec<u8>> {
        let v = JsFuture::from(self.0.js_get_range(name, to_js_number(offset), to_js_number(len))).await.map_err(|e| js_storage_error(name, &e))?;
        let b = Uint8Array::new(&v).to_vec();
        if (b.len() as u64) < len {
            return Err(StorageError::Io(format!("short object: {name}")));
        }
        Ok(b)
    }
    async fn head(&self, name: &str) -> StorageResult<Option<u64>> {
        let v = JsFuture::from(self.0.js_head(name)).await.map_err(|e| js_storage_error(name, &e))?;
        Ok(v.as_f64().map(from_js_number))
    }
    async fn list(&self, prefix: &str) -> StorageResult<Vec<(String, u64)>> {
        let v = JsFuture::from(self.0.js_list(prefix)).await.map_err(|e| js_storage_error(prefix, &e))?;
        let arr = Array::from(&v);
        let mut out = Vec::with_capacity(arr.length() as usize);
        for item in arr.iter() {
            let name = Reflect::get(&item, &"name".into()).ok().and_then(|n| n.as_string()).unwrap_or_default();
            let size = from_js_number(Reflect::get(&item, &"size".into()).ok().and_then(|n| n.as_f64()).unwrap_or(0.0));
            out.push((name, size));
        }
        Ok(out)
    }
    async fn delete(&self, _name: &str) -> StorageResult<()> {
        Err(read_only())
    }
}

struct WasmLocalStore(JsLocalStore);

#[expect(clippy::needless_pass_by_value, reason = "used as `map_err(ls_err)`")]
fn ls_err(e: JsValue) -> sealdrive_core::Error {
    sealdrive_core::Error::Other(format!("local store: {e:?}"))
}

#[async_trait::async_trait(?Send)]
impl LocalStore for WasmLocalStore {
    async fn get(&self, key: &str) -> sealdrive_core::Result<Option<Vec<u8>>> {
        let v = JsFuture::from(self.0.ls_get(key)).await.map_err(ls_err)?;
        Ok(if v.is_null() || v.is_undefined() { None } else { Some(Uint8Array::new(&v).to_vec()) })
    }
    async fn put(&self, key: &str, value: Vec<u8>) -> sealdrive_core::Result<()> {
        JsFuture::from(self.0.ls_put(key, Uint8Array::from(value.as_slice()))).await.map(|_| ()).map_err(ls_err)
    }
    async fn delete(&self, key: &str) -> sealdrive_core::Result<()> {
        JsFuture::from(self.0.ls_delete(key)).await.map(|_| ()).map_err(ls_err)
    }
    async fn list(&self, prefix: &str) -> sealdrive_core::Result<Vec<String>> {
        let v = JsFuture::from(self.0.ls_list(prefix)).await.map_err(ls_err)?;
        Ok(Array::from(&v).iter().filter_map(|x| x.as_string()).collect())
    }
}

struct JsClock;
impl Clock for JsClock {
    fn now_ms(&self) -> u64 {
        from_js_number(js_sys::Date::now())
    }
    fn monotonic_ms(&self) -> u64 {
        from_js_number(performance_now())
    }
}

// ---------- helpers ----------

/// A size, offset, count or time for JavaScript.
#[expect(clippy::cast_precision_loss, reason = "exact below 2^53, far above any real size, count or time")]
const fn to_js_number(n: u64) -> f64 {
    n as f64
}

/// A size, offset or time from JavaScript. Rust float casts saturate: a negative or NaN value gives 0.
#[expect(clippy::cast_possible_truncation, clippy::cast_sign_loss, reason = "saturating cast")]
const fn from_js_number(n: f64) -> u64 {
    n as u64
}

fn err(e: impl std::fmt::Display) -> JsValue {
    js_sys::Error::new(&e.to_string()).into()
}

#[expect(clippy::needless_pass_by_value, reason = "used as `map_err(core_err)`")]
fn core_err(e: sealdrive_core::Error) -> JsValue {
    let code = match &e {
        sealdrive_core::Error::NotFound(_) => "NotFound",
        sealdrive_core::Error::InvalidArgument(_) => "InvalidArgument",
        sealdrive_core::Error::WrongCredentials => "WrongCredentials",
        sealdrive_core::Error::Storage(StorageError::PermissionDenied(_)) => "PermissionDenied",
        sealdrive_core::Error::Storage(_) => "Storage",
        sealdrive_core::Error::Integrity(_) => "Integrity",
        sealdrive_core::Error::ContentPending => "ContentPending",
        sealdrive_core::Error::UnknownKeyEpoch => "UnknownKeyEpoch",
        sealdrive_core::Error::UpdateRequired => "UpdateRequired",
        sealdrive_core::Error::RollbackSuspected => "RollbackSuspected",
        sealdrive_core::Error::OutOfMemory { .. } => "OutOfMemory",
        _ => "Error",
    };
    let o = js_sys::Error::new(&e.to_string());
    let _ = Reflect::set(&o, &"code".into(), &code.into());
    o.into()
}

fn json<T: Serialize>(v: &T) -> Result<String, JsValue> {
    serde_json::to_string(v).map_err(err)
}

fn id(s: &str) -> Result<Id, JsValue> {
    if s.is_empty() {
        return Ok(Id::ZERO);
    }
    Id::from_hex(s).ok_or_else(|| err(format!("invalid id {s}")))
}

/// This name is never written: the device changes nothing.
fn options() -> VaultOptions {
    VaultOptions::new("Web", Arc::new(JsClock))
}

#[wasm_bindgen(start)]
#[expect(clippy::missing_const_for_fn, reason = "wasm-bindgen exports can't be const")]
pub fn start() {}

#[wasm_bindgen(js_name = numberedName)]
pub fn numbered_name(name: &str, i: u32) -> String {
    sealdrive_core::view::numbered_name(name, false, "", i)
}

// ---------- locked vault ----------

#[wasm_bindgen]
pub struct WasmLocked {
    locked: LockedVault,
}

#[wasm_bindgen]
impl WasmLocked {
    /// Reads the marker, key slots and public label.
    pub async fn open(backend: JsBackend) -> Result<Self, JsValue> {
        let b: DynBackend = Arc::new(WasmBackend(backend));
        Ok(Self { locked: LockedVault::open(b).await.map_err(core_err)? })
    }

    /// `{ label, slots }` as JSON.
    pub fn info(&self) -> Result<String, JsValue> {
        json(&serde_json::json!({
            "label": self.locked.public_label().map(|l| l.label.clone()),
            "slots": self.locked.slots(),
        }))
    }

    pub async fn unlock(
        &self,
        kind: String,
        secret: String,
        credential_id: Option<Vec<u8>>,
        prf: Option<Vec<u8>>,
        local: JsLocalStore,
    ) -> Result<WasmVault, JsValue> {
        let cred = credential(&kind, secret, credential_id, prf)?;
        let v = self.locked.unlock(cred, Arc::new(WasmLocalStore(local)), options()).await.map_err(core_err)?;
        Ok(WasmVault { v })
    }
}

fn credential(kind: &str, secret: String, credential_id: Option<Vec<u8>>, prf: Option<Vec<u8>>) -> Result<Credential, JsValue> {
    Ok(match kind {
        "password" => Credential::Password(secret),
        "recovery" => Credential::Recovery(secret),
        "passkey" => Credential::Passkey { credential_id: credential_id.unwrap_or_default(), prf_output: prf.unwrap_or_default() },
        _ => return Err(err("unknown credential kind")),
    })
}

// ---------- unlocked vault ----------

#[wasm_bindgen]
pub struct WasmVault {
    v: Vault,
}

#[wasm_bindgen]
pub struct WasmReader {
    r: sealdrive_core::FileReader,
}

#[wasm_bindgen]
impl WasmReader {
    #[expect(clippy::missing_const_for_fn, reason = "wasm-bindgen exports can't be const")]
    pub fn size(&self) -> f64 {
        to_js_number(self.r.size())
    }
    #[wasm_bindgen(js_name = readAt)]
    pub async fn read_at(&self, offset: f64, len: f64) -> Result<Vec<u8>, JsValue> {
        self.r.read_at(from_js_number(offset), from_js_number(len)).await.map_err(core_err)
    }
}

#[wasm_bindgen]
impl WasmVault {
    #[wasm_bindgen(js_name = displayName)]
    pub fn display_name(&self) -> String {
        self.v.display_name()
    }
    #[wasm_bindgen(js_name = changeCounter)]
    pub fn change_counter(&self) -> f64 {
        to_js_number(self.v.change_counter())
    }

    pub async fn sync(&self) -> Result<String, JsValue> {
        json(&self.v.sync().await.map_err(core_err)?)
    }
    /// Accepts the state the storage shows after a suspected rollback.
    #[wasm_bindgen(js_name = acceptRollback)]
    pub async fn accept_rollback(&self) -> Result<(), JsValue> {
        self.v.accept_rollback().await.map_err(core_err)
    }
    pub fn list(&self, folder: &str) -> Result<String, JsValue> {
        json(&self.v.list(id(folder)?).map_err(core_err)?)
    }
    pub fn stat(&self, node: &str) -> Result<String, JsValue> {
        json(&self.v.stat(id(node)?).map_err(core_err)?)
    }
    pub fn search(&self, query: &str) -> Result<String, JsValue> {
        let r: Vec<serde_json::Value> = self.v.search(query, 500).into_iter().map(|(n, p)| serde_json::json!({ "node": n, "path": p })).collect();
        json(&r)
    }
    #[wasm_bindgen(js_name = openRead)]
    pub async fn open_read(&self, node: &str, version: Option<String>) -> Result<WasmReader, JsValue> {
        let version = version.filter(|v| !v.is_empty()).map(|v| id(&v)).transpose()?;
        Ok(WasmReader { r: self.v.open_read(id(node)?, version).await.map_err(core_err)? })
    }
    pub fn versions(&self, node: &str) -> Result<String, JsValue> {
        json(&self.v.versions(id(node)?).map_err(core_err)?)
    }
}
