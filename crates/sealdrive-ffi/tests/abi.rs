//! The C ABI used the way the macOS app uses it: raw C strings in, JSON strings out, an opaque handle.
//! Run under Miri (`cargo +nightly miri test -p sealdrive-ffi`) these also check the `unsafe` code for
//! undefined behaviour: dangling or double-freed pointers, out-of-bounds reads, leaks and data races.
#![expect(unsafe_code, reason = "calls the C ABI like the native apps do")]
#![expect(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::multiple_unsafe_ops_per_block,
    clippy::cast_possible_truncation,
    clippy::similar_names,
    clippy::needless_pass_by_value,
    reason = "test helpers fail loudly; each unsafe block is one scenario under the same contract"
)]

use std::ffi::{CStr, CString, c_char};
use std::io::Write;
use std::path::Path;
use std::ptr;
use std::sync::Once;
use std::sync::atomic::{AtomicBool, Ordering};

use sealdrive_ffi::*;
use serde_json::{Value, json};

const PASSWORD: &str = "correct horse battery staple";

fn test_kdf() {
    static ONCE: Once = Once::new();
    // SAFETY: set once, before any test thread reads the environment through the library.
    ONCE.call_once(|| unsafe { std::env::set_var("SEALDRIVE_INSECURE_TEST_KDF", "1") });
}

fn c(s: &str) -> CString {
    CString::new(s).expect("string without NUL bytes")
}

/// Takes ownership of a string returned by the library: parses it, then frees it like the app does.
fn take(p: *mut c_char) -> Value {
    assert!(!p.is_null());
    // SAFETY: the library returns NUL-terminated strings that stay valid until `sd_string_free`.
    let v: Value = serde_json::from_str(unsafe { CStr::from_ptr(p) }.to_str().expect("test path is UTF-8")).expect("decode JSON output");
    // SAFETY: `p` came from the library and is freed exactly once.
    unsafe { sd_string_free(p) };
    v
}

fn ok(p: *mut c_char) -> Value {
    let v = take(p);
    assert!(v.get("error").is_none(), "unexpected error: {v}");
    v["ok"].clone()
}

fn error_code(p: *mut c_char) -> String {
    let v = take(p);
    v["error"]["code"].as_str().unwrap_or_else(|| panic!("expected an error, got {v}")).to_string()
}

fn config(root: &Path, device: &str) -> CString {
    let cfg = json!({
        "storage": { "kind": "folder", "path": root.join("vault") },
        "state_dir": root.join(format!("state-{device}")),
        "device_name": device,
    });
    c(&cfg.to_string())
}

fn call(v: *const SdVault, method: &str, args: Value) -> Value {
    // SAFETY: `v` is a live handle; the strings are NUL-terminated and outlive the call.
    ok(unsafe { sd_vault_call(v, c(method).as_ptr(), c(&args.to_string()).as_ptr()) })
}

fn create(root: &Path) -> *mut SdVault {
    test_kdf();
    let (mut h, mut phrase): (*mut SdVault, *mut SdSecret) = (ptr::null_mut(), ptr::null_mut());
    let opts = c(&json!({ "name": "Miri", "recovery_key": false }).to_string());
    // SAFETY: valid strings, `PASSWORD` is valid for its length, and valid out-pointers.
    ok(unsafe { sd_vault_create_secret(config(root, "a").as_ptr(), opts.as_ptr(), PASSWORD.as_ptr(), PASSWORD.len() as u64, &raw mut phrase, &raw mut h) });
    assert!(phrase.is_null());
    assert!(!h.is_null());
    h
}

fn unlock(root: &Path, device: &str) -> *mut SdVault {
    test_kdf();
    unlock_config(&config(root, device))
}

fn unlock_config(config: &CStr) -> *mut SdVault {
    let mut h: *mut SdVault = ptr::null_mut();
    let kind = c(r#"{"kind":"password"}"#);
    // SAFETY: valid strings, `PASSWORD` is valid for its length, and a valid out-pointer.
    ok(unsafe { sd_vault_unlock_secret(config.as_ptr(), kind.as_ptr(), PASSWORD.as_ptr(), PASSWORD.len() as u64, &raw mut h) });
    assert!(!h.is_null());
    h
}

fn import(v: *const SdVault, root: &Path, name: &str, content: &[u8]) -> String {
    let src = root.join(format!("src-{name}"));
    std::fs::write(&src, content).expect("write test file");
    // SAFETY: live handle; NUL-terminated strings that outlive the call.
    let id = ok(unsafe {
        sd_vault_import_file(v, c("").as_ptr(), c(name).as_ptr(), c(src.to_str().expect("test path is UTF-8")).as_ptr(), c("fail").as_ptr(), ptr::null())
    });
    id.as_str().expect("JSON string").to_string()
}

fn export(v: *const SdVault, root: &Path, node: &str) -> Vec<u8> {
    let dest = root.join(format!("out-{node}"));
    // SAFETY: live handle; NUL-terminated strings that outlive the call.
    ok(unsafe { sd_vault_export_file(v, c(node).as_ptr(), c("").as_ptr(), c(dest.to_str().expect("test path is UTF-8")).as_ptr(), ptr::null()) });
    std::fs::read(dest).expect("read test file")
}

#[test]
fn returned_strings_are_freed_by_the_caller() {
    let v = ok(sd_version());
    assert!(v.as_str().is_some_and(|s| !s.is_empty()));
    // Freeing null is allowed (the app may free an optional result).
    // SAFETY: null is explicitly accepted.
    unsafe { sd_string_free(ptr::null_mut()) };
    // SAFETY: null is explicitly accepted.
    unsafe { sd_vault_free(ptr::null_mut()) };
}

#[test]
fn bad_arguments_are_errors_not_crashes() {
    // SAFETY: every pointer is null or a valid NUL-terminated string: the contract allows both.
    unsafe {
        assert_eq!(error_code(sd_vault_probe(ptr::null())), "InvalidArgument");
        let not_utf8 = [0xffu8, 0xfe, 0];
        assert_eq!(error_code(sd_vault_probe(not_utf8.as_ptr().cast())), "InvalidArgument");
        assert_eq!(error_code(sd_vault_probe(c("{not json").as_ptr())), "InvalidArgument");
        assert_eq!(error_code(sd_vault_probe(c("{}").as_ptr())), "InvalidArgument");
        let mut h: *mut SdVault = ptr::null_mut();
        assert_eq!(error_code(sd_vault_unlock_secret(c("{}").as_ptr(), c("{}").as_ptr(), b"x".as_ptr(), 1, &raw mut h)), "InvalidArgument");
        assert!(h.is_null(), "no handle on failure");
        assert_eq!(error_code(sd_vault_call(ptr::null(), c("list").as_ptr(), c("[]").as_ptr())), "InvalidArgument");
        // Not ASCII, with an even number of bytes: a parser that slices pairs of bytes would split the "é".
        let dir = tempfile::tempdir().expect("create temp directory");
        let cred = c(&json!({ "kind": "passkey", "credential_id": "aéb" }).to_string());
        assert_eq!(error_code(sd_vault_unlock_secret(config(dir.path(), "a").as_ptr(), cred.as_ptr(), b"x".as_ptr(), 1, &raw mut h)), "InvalidArgument");
    }
}

#[test]
fn vault_lifecycle_through_the_c_abi() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let root = dir.path();
    let h = create(root);
    let content = b"hello from C".repeat(50);
    let node = import(h, root, "hello.txt", &content);
    assert_eq!(export(h, root, &node), content);
    let list = call(h, "list", json!([""]));
    assert_eq!(list.as_array().expect("JSON array").len(), 1);
    // In a list, "" or a non-string is a mistake, never the root folder.
    for bad in [json!([[""]]), json!([[node, ""]]), json!([[1]])] {
        // SAFETY: `h` is a live handle; the strings are NUL-terminated and outlive the call.
        let r = unsafe { sd_vault_call(h, c("trash").as_ptr(), c(&bad.to_string()).as_ptr()) };
        assert_eq!(error_code(r), "InvalidArgument", "{bad}");
    }
    assert_eq!(call(h, "list", json!([""])).as_array().expect("JSON array").len(), 1, "nothing was moved to the recycle bin");
    // SAFETY: `h` is not null and is not used anymore.
    let wrong = unsafe { sd_vault_call(h, c("no_such_method").as_ptr(), c("[]").as_ptr()) };
    assert_ne!(error_code(wrong), "");
    // SAFETY: `h` came from `sd_vault_create_secret` and is freed once.
    unsafe { sd_vault_free(h) };

    // A second device unlocks the same vault and sees the file.
    let h2 = unlock(root, "b");
    assert_eq!(export(h2, root, &node), content);
    // SAFETY: `h2` came from `sd_vault_unlock_secret` and is freed once.
    unsafe { sd_vault_free(h2) };
}

/// Takes ownership of a secret returned by the library.
fn take_secret(s: *mut SdSecret) -> Vec<u8> {
    assert!(!s.is_null());
    // SAFETY: `s` is live, and `sd_secret_length` bytes are readable at `sd_secret_data` until it is freed.
    let bytes = unsafe { std::slice::from_raw_parts(sd_secret_data(s), usize::try_from(sd_secret_length(s)).expect("length fits")) }.to_vec();
    // SAFETY: `s` came from the library and is freed exactly once.
    unsafe { sd_secret_free(s) };
    bytes
}

fn unlock_secret(root: &Path, credential: Value, secret: &[u8]) -> (*mut c_char, *mut SdVault) {
    let mut h: *mut SdVault = ptr::null_mut();
    // SAFETY: valid strings, `secret` is valid for its length, and a valid out-pointer.
    let r =
        unsafe { sd_vault_unlock_secret(config(root, "s").as_ptr(), c(&credential.to_string()).as_ptr(), secret.as_ptr(), secret.len() as u64, &raw mut h) };
    (r, h)
}

#[test]
fn secrets_are_exchanged_as_bytes() {
    test_kdf();
    let dir = tempfile::tempdir().expect("create temp directory");
    let root = dir.path();
    let create = |root: &Path, recovery: bool| {
        let (mut h, mut phrase): (*mut SdVault, *mut SdSecret) = (ptr::null_mut(), ptr::null_mut());
        let opts = c(&json!({ "name": "S", "recovery_key": recovery }).to_string());
        // SAFETY: valid strings, `PASSWORD` is valid for its length, and valid out-pointers.
        let r = ok(unsafe {
            sd_vault_create_secret(config(root, "a").as_ptr(), opts.as_ptr(), PASSWORD.as_ptr(), PASSWORD.len() as u64, &raw mut phrase, &raw mut h)
        });
        assert!(r.get("recovery_key").is_none(), "the phrase is not in JSON");
        (h, phrase)
    };
    let (h, phrase) = create(root, true);
    let phrase = take_secret(phrase);
    assert_eq!(phrase.split(|b| *b == b' ').count(), 24);
    let mut bundle: *mut SdSecret = ptr::null_mut();
    // SAFETY: a live handle and a valid out-pointer.
    ok(unsafe { sd_vault_export_key_bundle(h, &raw mut bundle) });
    let bundle = take_secret(bundle);
    // SAFETY: `h` came from the library and is freed once.
    unsafe { sd_vault_free(h) };

    for (kind, secret) in [("password", PASSWORD.as_bytes()), ("recovery", &phrase), ("key_bundle", &bundle)] {
        let (r, h) = unlock_secret(root, json!({ "kind": kind }), secret);
        assert_eq!(ok(r)["name"], "S", "{kind}");
        // SAFETY: `h` came from the library and is freed once.
        unsafe { sd_vault_free(h) };
        // Miri takes minutes for all of them.
        if cfg!(miri) {
            continue;
        }
        let (r, h) = unlock_secret(root, json!({ "kind": kind }), &secret[1..]);
        assert_ne!(error_code(r), "", "{kind}");
        assert!(h.is_null(), "no handle on failure");
    }
    assert_eq!(error_code(unlock_secret(root, json!({ "kind": "password" }), &[0xff, 0xfe]).0), "InvalidArgument");
    assert_eq!(error_code(unlock_secret(root, json!({}), b"x").0), "InvalidArgument");

    let other = tempfile::tempdir().expect("create temp directory");
    let (h, none) = create(other.path(), false);
    assert!(none.is_null(), "no recovery key unless asked for");
    // SAFETY: `h` came from the library and is freed once; null is explicitly accepted by the others.
    unsafe {
        sd_vault_free(h);
        sd_secret_free(none);
        assert!(sd_secret_data(none).is_null());
        assert_eq!(sd_secret_length(none), 0);
    }
}

#[test]
#[cfg_attr(miri, ignore = "derives too many keys")]
fn unlock_methods_change_without_secrets_in_json() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let root = dir.path();
    let h = create(root);
    let change = |method: &str, args: Value, password: &[u8]| {
        let mut phrase: *mut SdSecret = ptr::null_mut();
        // SAFETY: a live handle, valid strings, `password` is valid for its length, and a valid out-pointer.
        let reply =
            unsafe { sd_vault_call_secret(h, c(method).as_ptr(), c(&args.to_string()).as_ptr(), password.as_ptr(), password.len() as u64, &raw mut phrase) };
        (take(reply), phrase)
    };
    let opens = |kind: &str, secret: &[u8]| {
        let (r, h) = unlock_secret(root, json!({ "kind": kind }), secret);
        // SAFETY: `h` came from the library, or is null, and is freed once.
        unsafe { sd_vault_free(h) };
        take(r).get("ok").is_some()
    };
    let (slot, none) = change("add_password_slot", json!(["Laptop"]), b"the second password");
    assert!(none.is_null() && opens("password", b"the second password"));
    let (reply, phrase) = change("add_recovery_slot", json!([]), b"");
    let first = take_secret(phrase);
    assert!(opens("recovery", &first) && !reply.to_string().contains(std::str::from_utf8(&first[..12]).expect("words")));
    let (changed, none) = change("change_password", json!([slot["ok"]]), b"the third password");
    assert!(none.is_null() && changed["ok"].is_string() && !opens("password", b"the second password"));
    let both = json!([{ "kind": "password" }, { "kind": "recovery" }]);
    let (rotated, phrase) = change("remove_slot_and_rotate", json!([changed["ok"], both]), b"the last password");
    let second = take_secret(phrase);
    let kinds: Vec<_> = rotated["ok"]["slots"].as_array().expect("JSON array").iter().map(|s| s["is_recovery_key"].clone()).collect();
    assert_eq!(kinds, [false, true]);
    assert!(opens("password", b"the last password") && opens("recovery", &second));
    assert!(!opens("password", PASSWORD.as_bytes()) && !opens("recovery", &first));

    for (method, args) in [
        ("add_password_slot", json!(["\u{e9}"])),
        ("export_key_bundle", json!([])),
        ("rotate_master_key", json!([[{ "kind": "recovery" }, { "kind": "recovery" }]])),
    ] {
        let password: &[u8] = if method == "add_password_slot" { &[0xff] } else { b"" };
        let (r, phrase) = change(method, args, password);
        assert_eq!((r["error"]["code"].as_str(), phrase.is_null()), (Some("InvalidArgument"), true), "{method}");
    }
    // None of them is a method of the calls whose arguments and results are only JSON.
    for method in ["export_key_bundle", "add_password_slot", "add_recovery_slot", "change_password", "rotate_master_key"] {
        // SAFETY: a live handle and valid strings.
        assert_eq!(error_code(unsafe { sd_vault_call(h, c(method).as_ptr(), c("[]").as_ptr()) }), "InvalidArgument");
    }
    // SAFETY: `h` came from the library and is freed once.
    unsafe { sd_vault_free(h) };
}

#[test]
fn null_secrets_are_errors_not_crashes() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let cfg = config(dir.path(), "a");
    let (mut h, mut s): (*mut SdVault, *mut SdSecret) = (ptr::null_mut(), ptr::null_mut());
    let kind = c(r#"{"kind":"password"}"#);
    // SAFETY: every pointer is null or valid: the contract allows both.
    unsafe {
        assert_eq!(error_code(sd_vault_unlock_secret(cfg.as_ptr(), kind.as_ptr(), ptr::null(), 4, &raw mut h)), "InvalidArgument");
        assert_eq!(error_code(sd_vault_create_secret(cfg.as_ptr(), c(r#"{"name":"S"}"#).as_ptr(), ptr::null(), 0, &raw mut s, &raw mut h)), "InvalidArgument");
        assert_eq!(error_code(sd_vault_create_secret(cfg.as_ptr(), kind.as_ptr(), b"x".as_ptr(), 1, ptr::null_mut(), &raw mut h)), "InvalidArgument");
        assert_eq!(error_code(sd_vault_export_key_bundle(ptr::null(), &raw mut s)), "InvalidArgument");
        let method = c("add_recovery_slot");
        assert_eq!(error_code(sd_vault_call_secret(ptr::null(), method.as_ptr(), c("[]").as_ptr(), ptr::null(), 0, &raw mut s)), "InvalidArgument");
        assert_eq!(error_code(sd_vault_call_secret(ptr::null(), method.as_ptr(), c("[]").as_ptr(), ptr::null(), 0, ptr::null_mut())), "InvalidArgument");
    }
    assert!(h.is_null() && s.is_null());
}

#[test]
fn exporting_an_older_revision_preserves_its_modification_time() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let root = dir.path();
    let h = create(root);
    let node = import(h, root, "notes", b"first");
    let src = root.join("edit");
    let dest = root.join("out");
    let modified = std::time::UNIX_EPOCH + std::time::Duration::from_hours(447_072);
    std::fs::write(&src, "second").expect("write test file");
    std::fs::File::options().write(true).open(&src).expect("open test file").set_modified(modified).expect("set file modification time");
    let saved = call(h, "import_version", json!([node, "", src]));
    assert_eq!(saved["node"], node);
    assert_eq!(saved["version"], call(h, "stat", json!([node]))["version"]);
    std::fs::write(&src, "third").expect("write test file");
    let version = c(saved["version"].as_str().expect("JSON string"));
    // SAFETY: live handle, valid NUL-terminated strings, freed after the last call.
    unsafe {
        assert_eq!(
            ok(sd_vault_import_version(h, c(&node).as_ptr(), version.as_ptr(), c(src.to_str().expect("test path is UTF-8")).as_ptr(), ptr::null())),
            node
        );
        ok(sd_vault_export_file(h, c(&node).as_ptr(), version.as_ptr(), c(dest.to_str().expect("test path is UTF-8")).as_ptr(), ptr::null()));
        sd_vault_free(h);
    }
    assert_eq!(std::fs::read(&dest).expect("read test file"), b"second");
    assert_eq!(std::fs::metadata(dest).expect("read test file metadata").modified().expect("read file modification time"), modified);
}

#[test]
fn a_version_is_written_from_memory() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let h = create(dir.path());
    let node = import(h, dir.path(), "a.txt", b"first");
    let first = call(h, "stat", json!([node]))["version"].as_str().expect("JSON string").to_owned();
    let write = |base: &str, content: *const u8, length: u64| {
        // SAFETY: live handle; NUL-terminated strings that outlive the call; `content` points to `length` bytes, or is null.
        unsafe { sd_vault_write_version(h, c(&node).as_ptr(), c(base).as_ptr(), content, length) }
    };
    let saved = ok(write(&first, b"second".as_ptr(), 6));
    assert_eq!(saved["node"], node);
    assert_eq!(saved["version"], call(h, "stat", json!([node]))["version"]);
    assert_eq!(export(h, dir.path(), &node), b"second");
    assert_eq!(error_code(write("", ptr::null(), 1)), "InvalidArgument");
    assert_eq!(error_code(write("zz", b"x".as_ptr(), 1)), "InvalidArgument");
    assert_eq!(export(h, dir.path(), &node), b"second");
    ok(write("", ptr::null(), 0));
    assert_eq!(export(h, dir.path(), &node), b"");
    assert_eq!(call(h, "versions", json!([node])).as_array().expect("JSON array").len(), 3);
    // SAFETY: `h` came from `sd_vault_create_secret` and is freed once.
    unsafe { sd_vault_free(h) };
}

#[test]
fn a_content_that_could_not_be_saved_is_kept_for_the_next_unlock() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let root = dir.path();
    let h = create(root);
    let node = import(h, root, "a.txt", b"first");
    let replace = |draft: &str, node: &str, base: &str, content: *const u8, length: u64| {
        // SAFETY: live handle; NUL-terminated strings that outlive the call; `content` points to `length` bytes, or is null.
        unsafe { sd_vault_keep_draft(h, c(node).as_ptr(), c("a.txt").as_ptr(), c(base).as_ptr(), c(draft).as_ptr(), content, length) }
    };
    let keep = |node: &str, base: &str, content, length| replace("", node, base, content, length);
    for (node, base, content, length) in [("", "", b"x".as_ptr(), 1), (&*node, "zz", b"x".as_ptr(), 1), (&*node, "", ptr::null(), 1)] {
        assert_eq!(error_code(keep(node, base, content, length)), "InvalidArgument");
    }
    assert_eq!(error_code(replace("zz", &node, "", b"x".as_ptr(), 1)), "InvalidArgument");
    let kept = ok(keep(&node, "", b"seco".as_ptr(), 4));
    assert_eq!(ok(replace(kept.as_str().expect("draft ID"), &node, "", b"second".as_ptr(), 6)), kept);
    let empty = ok(keep(&node, "", ptr::null(), 0));
    // SAFETY: `h` came from `sd_vault_create_secret` and is freed once.
    unsafe { sd_vault_free(h) };

    let h = unlock(root, "a");
    assert_eq!(export(h, root, &node), b"first");
    let drafts = call(h, "drafts", json!([]));
    let drafts = drafts.as_array().expect("JSON array");
    assert!(drafts.len() == 2 && drafts.iter().all(|d| d["name"] == "a.txt"), "{drafts:?}");
    call(h, "delete_draft", json!([empty]));
    let saved = call(h, "publish_draft", json!([kept]));
    assert_eq!(saved, json!({ "node": node, "version": call(h, "stat", json!([node]))["version"], "name": "a.txt", "new_file": false }));
    assert_eq!(export(h, root, &node), b"second");
    assert_eq!(call(h, "drafts", json!([])), json!([]));
    // SAFETY: `h` came from `sd_vault_unlock_secret` and is freed once.
    unsafe { sd_vault_free(h) };
}

#[test]
fn a_file_with_the_longest_name_is_exported() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let h = create(dir.path());
    let node = import(h, dir.path(), "a.txt", b"content");
    let name = format!("{}.txt", "n".repeat(251));
    let dest = dir.path().join(&name);
    // SAFETY: live handle; NUL-terminated strings that outlive the call.
    ok(unsafe { sd_vault_export_file(h, c(&node).as_ptr(), c("").as_ptr(), c(dest.to_str().expect("test path is UTF-8")).as_ptr(), ptr::null()) });
    assert_eq!(std::fs::read(&dest).expect("read test file"), b"content");
    // SAFETY: `h` came from `sd_vault_create_secret` and is freed once.
    unsafe { sd_vault_free(h) };
}

/// The disk is full for the last bytes of the export only: it fails, and what was there before stays.
#[cfg(all(unix, not(miri)))]
#[test]
fn an_export_that_does_not_fit_fails() {
    const ROOT: &str = "SEALDRIVE_TEST_FULL_DISK";
    if let Some(root) = std::env::var_os(ROOT) {
        // In the process started below, where no file can be larger than 102,400 bytes.
        let root = Path::new(&root);
        let h = unlock(root, "b");
        let list = call(h, "list", json!([""]));
        let (node, dest) = (c(list[0]["id"].as_str().expect("JSON string")), c(root.join("out").to_str().expect("test path is UTF-8")));
        // SAFETY: live handle; NUL-terminated strings that outlive the call.
        let code = error_code(unsafe { sd_vault_export_file(h, node.as_ptr(), c("").as_ptr(), dest.as_ptr(), ptr::null()) });
        assert_ne!(code, "");
        // SAFETY: `h` came from `sd_vault_unlock_secret` and is freed once.
        unsafe { sd_vault_free(h) };
        return;
    }
    let dir = tempfile::tempdir().expect("create temp directory");
    let h = create(dir.path());
    import(h, dir.path(), "big", &vec![7u8; 102_401]);
    // SAFETY: `h` came from `sd_vault_create_secret` and is freed once.
    unsafe { sd_vault_free(h) };
    std::fs::write(dir.path().join("out"), "before").expect("write test file");
    let r = std::process::Command::new("bash")
        .args(["-c", "trap '' XFSZ; ulimit -f 100; exec \"$0\" --exact an_export_that_does_not_fit_fails"])
        .arg(std::env::current_exe().expect("locate current test binary"))
        .env(ROOT, dir.path())
        .output()
        .expect("run test process");
    assert!(r.status.success(), "{}", String::from_utf8_lossy(&r.stdout));
    assert_eq!(std::fs::read_to_string(dir.path().join("out")).expect("read test file as text"), "before");
    let left: Vec<_> = std::fs::read_dir(dir.path())
        .expect("read test directory")
        .map(|e| e.expect("read directory entry").file_name())
        .filter(|n| n.to_string_lossy().ends_with(".cstmp"))
        .collect();
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn a_file_is_read_by_parts() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let h = create(dir.path());
    let content: Vec<u8> = (0..1000u32).map(|i| i as u8).collect();
    let node = import(h, dir.path(), "a.bin", &content);
    let mut r: *mut SdReader = ptr::null_mut();
    // SAFETY: live handle, NUL-terminated strings and a valid out-pointer.
    let size = ok(unsafe { sd_vault_open_read(h, c(&node).as_ptr(), c("").as_ptr(), &raw mut r) });
    assert_eq!(size, 1000);
    let mut got = Vec::new();
    loop {
        // Uninitialized, like a buffer from `malloc`.
        let mut buf: Vec<u8> = Vec::with_capacity(300);
        // SAFETY: live reader; the buffer has room for 300 bytes.
        let n = ok(unsafe { sd_reader_read(r, got.len() as u64, buf.as_mut_ptr(), 300) }).as_u64().expect("JSON unsigned integer") as usize;
        // SAFETY: the call wrote the first `n` bytes.
        unsafe { buf.set_len(n) };
        if n == 0 {
            break;
        }
        got.extend(buf);
    }
    assert_eq!(got, content);
    let mut none: *mut SdReader = ptr::null_mut();
    // SAFETY: null handles, readers, buffers and out-pointers are reported, not dereferenced; the rest is valid.
    unsafe {
        assert_eq!(error_code(sd_vault_open_read(ptr::null(), c(&node).as_ptr(), c("").as_ptr(), &raw mut none)), "InvalidArgument");
        assert_eq!(error_code(sd_vault_open_read(h, c(&node).as_ptr(), c("").as_ptr(), ptr::null_mut())), "InvalidArgument");
        assert_eq!(error_code(sd_vault_open_read(h, c(&"ab".repeat(16)).as_ptr(), c("").as_ptr(), &raw mut none)), "NotFound");
        assert!(none.is_null(), "no reader on failure");
        assert_eq!(error_code(sd_reader_read(r, 0, ptr::null_mut(), 10)), "InvalidArgument");
        assert_eq!(error_code(sd_reader_read(ptr::null(), 0, got.as_mut_ptr(), 10)), "InvalidArgument");
        sd_reader_free(ptr::null_mut());
        // In this order, as when a vault is locked while a file is being read.
        sd_vault_free(h);
        assert_eq!(ok(sd_reader_read(r, 990, got.as_mut_ptr(), 300)), 10);
        sd_reader_free(r);
    }
}

/// A handle shared between threads, as the app does.
#[derive(Clone, Copy)]
struct Shared(*mut SdVault);
// SAFETY: the C ABI documents that a handle may be used from several threads at once.
unsafe impl Send for Shared {}

#[test]
fn one_handle_used_from_several_threads() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let root = dir.path().to_path_buf();
    let h = Shared(create(&root));
    // Miri interprets every instruction of every thread: keep the work small there.
    let count = if cfg!(miri) { 2 } else { 4 };
    let threads: Vec<_> = (0..count)
        .map(|t| {
            let root = root.clone();
            std::thread::spawn(move || {
                let h = h;
                let node = import(h.0, &root, &format!("t{t}.bin"), &[t as u8; 300]);
                assert_eq!(export(h.0, &root, &node), [t as u8; 300]);
            })
        })
        .collect();
    for t in threads {
        t.join().expect("join test thread");
    }
    assert_eq!(call(h.0, "list", json!([""])).as_array().expect("JSON array").len(), count);
    // SAFETY: every thread has finished with the handle; freed once.
    unsafe { sd_vault_free(h.0) };
}

#[test]
fn a_vault_without_its_marker_is_identified_by_an_unlock_method() {
    let root = tempfile::tempdir().expect("create temp directory");
    let root = root.path();
    let v = create(root);
    let cfg = config(root, "b");
    // SAFETY: a NUL-terminated string.
    let probe = || ok(unsafe { sd_vault_probe(cfg.as_ptr()) });
    let id = probe()["vault_id"].clone();
    assert!(id.is_string());
    let marker = root.join("vault/sealdrive.json");
    std::fs::remove_file(&marker).expect("lose the marker");
    assert!(probe()["vault_id"].is_null());

    let identify = |credential: Value, secret: &[u8]| {
        // SAFETY: NUL-terminated strings, and `secret.len()` readable bytes.
        unsafe { sd_vault_identify(cfg.as_ptr(), c(&credential.to_string()).as_ptr(), secret.as_ptr(), secret.len() as u64) }
    };
    assert_eq!(ok(identify(json!({ "kind": "password" }), PASSWORD.as_bytes()))["vault_id"], id);
    assert_eq!(error_code(identify(json!({ "kind": "password" }), b"wrong")), "WrongCredentials");
    assert_eq!(error_code(identify(json!({}), b"x")), "InvalidArgument");
    // SAFETY: valid strings; null bytes are an error, not a crash.
    let null = unsafe { sd_vault_identify(cfg.as_ptr(), c(r#"{"kind":"password"}"#).as_ptr(), ptr::null(), 4) };
    assert_eq!(error_code(null), "InvalidArgument");
    assert!(!marker.exists(), "nothing was changed");
    assert!(!root.join("state-b").exists(), "nor on this device");

    let again = unlock(root, "b");
    assert!(marker.exists(), "unlocking writes it again");
    assert_eq!(probe()["vault_id"], id);
    // SAFETY: live handles, each freed once.
    unsafe {
        sd_vault_free(again);
        sd_vault_free(v);
    }
}

#[test]
#[cfg_attr(miri, ignore = "file locks are not emulated")]
fn a_vault_with_an_offline_copy_is_used_without_its_storage() {
    let root = tempfile::tempdir().expect("create temp directory");
    let root = root.path();
    let a = create(root);
    import(a, root, "one", b"1");
    let cfg = json!({
        "storage": { "kind": "folder", "path": root.join("vault") },
        "state_dir": root.join("state-copy"),
        "device_name": "copy",
        "offline_dir": root.join("copy"),
    });
    let cfg = c(&cfg.to_string());
    let open = || unlock_config(&cfg);
    let v = open();
    call(v, "replicate", json!([]));
    assert_eq!(call(v, "download_content", json!([1_000_000])), 0);
    // SAFETY: a live handle, freed once.
    unsafe { sd_vault_free(v) };
    std::fs::rename(root.join("vault"), root.join("away")).expect("disconnect");
    // SAFETY: a NUL-terminated string.
    ok(unsafe { sd_vault_probe(cfg.as_ptr()) });
    let v = open();
    let two = import(v, root, "two", b"2");
    // SAFETY: `v` is a live handle; the strings are NUL-terminated.
    assert_eq!(error_code(unsafe { sd_vault_call(v, c"replicate".as_ptr(), c"[]".as_ptr()) }), "Unavailable");
    assert_eq!(call(v, "replication_status", json!([]))["pending_changes"], 1);
    std::fs::rename(root.join("away"), root.join("vault")).expect("reconnect");
    assert_eq!(call(v, "replicate", json!([]))["sent"], 1);
    call(a, "sync", json!([]));
    assert_eq!(export(a, root, &two), b"2");
    // SAFETY: live handles, each freed once.
    unsafe {
        sd_vault_free(v);
        sd_vault_free(a);
    }
}

#[test]
fn small_files_are_imported_together() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let root = dir.path();
    let h = create(root);
    let folders = call(h, "create_folders", json!(["", [["a", "b"], [".."], ["a"]]]));
    let (b, a) = (folders[0].as_str().expect("folder"), folders[2].as_str().expect("folder"));
    assert_eq!((call(h, "path_of", json!([b])), &folders[1]), (json!("/a/b"), &Value::Null));
    for (name, size) in [("one", 10), ("two", 0), ("large", (1 << 20) + 1)] {
        std::fs::write(root.join(name), vec![7; size]).expect("write test file");
    }
    let file = |parent: &str, name: &str, source: &str| json!([parent, name, root.join(source)]);
    let files =
        json!([file(b, "one", "one"), file(a, "two", "two"), file(a, "large", "large"), file(a, "gone", "gone"), file(a, "..", "one"), file(a, "two", "one")]);
    let saved = call(h, "import_files", json!([files, "skip"]));
    let [one, two, large, gone, name, again] = &saved.as_array().expect("JSON array")[..] else { panic!("{saved}") };
    assert_eq!(export(h, root, one.as_str().expect("saved")), vec![7; 10]);
    assert_eq!(export(h, root, two.as_str().expect("saved")), Vec::<u8>::new());
    assert_eq!([large, gone, name], [&Value::Null; 3], "refused: imported on their own, they give their error");
    assert_eq!(again, "", "skipped");
    // SAFETY: `h` is a live handle; the strings are NUL-terminated and outlive the call.
    let r = unsafe { sd_vault_call(h, c("import_files").as_ptr(), c(r#"[["not a file"], "skip"]"#).as_ptr()) };
    assert_eq!(error_code(r), "InvalidArgument");
    // SAFETY: `h` came from `sd_vault_create_secret` and is freed once.
    unsafe { sd_vault_free(h) };
}

/// Changes a file again and again while `f` runs.
fn while_changing<T>(path: &Path, f: impl FnOnce() -> T) -> T {
    let stop = AtomicBool::new(false);
    std::thread::scope(|threads| {
        threads.spawn(|| {
            for i in (0..=u8::MAX).cycle() {
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                // At the same size: only the date tells.
                let mut file = std::fs::File::options().write(true).open(path).expect("open test file");
                file.write_all(&[i; 100]).expect("change test file");
                drop(file);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });
        let result = f();
        stop.store(true, Ordering::SeqCst);
        result
    })
}

/// A part of an old content with a part of a new one is not a version of the file.
#[test]
#[cfg_attr(miri, ignore = "needs a file that is large enough to change while it is read")]
fn a_file_that_changes_while_it_is_read_is_not_saved() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let root = dir.path();
    let h = create(root);
    let source = root.join("disk.img");
    std::fs::write(&source, vec![7; 60 << 20]).expect("write test file");
    let path = c(source.to_str().expect("test path is UTF-8"));
    // SAFETY: `h` is a live handle; the strings are NUL-terminated and outlive the call.
    let import = || unsafe { sd_vault_import_file(h, c("").as_ptr(), c("disk.img").as_ptr(), path.as_ptr(), c("fail").as_ptr(), ptr::null()) };
    assert_eq!(error_code(while_changing(&source, import)), "SourceChanged");
    assert_eq!(call(h, "list", json!([""])), json!([]), "nothing is saved");
    let node = ok(import());
    let node = node.as_str().expect("saved");
    // SAFETY: as above.
    let import = || unsafe { sd_vault_import_version(h, c(node).as_ptr(), c("").as_ptr(), path.as_ptr(), ptr::null()) };
    assert_eq!(error_code(while_changing(&source, import)), "SourceChanged");
    ok(import());
    // SAFETY: `h` came from `sd_vault_create_secret` and is freed once.
    unsafe { sd_vault_free(h) };
}

#[test]
fn weak_passwords_are_told_from_strong_ones() {
    // SAFETY: the pointer and length are those of the text.
    let strength = |p: &str| ok(unsafe { sd_password_strength(p.as_ptr(), p.len() as u64) });
    let weak = strength("password1234");
    assert!(weak["ok"] == false && weak["score"] == 0 && weak["hint"].is_string(), "{weak}");
    assert_eq!(strength(PASSWORD)["ok"], true);
    // SAFETY: no text at all.
    assert_eq!(ok(unsafe { sd_password_strength(ptr::null(), 0) })["ok"], false);
    // SAFETY: the pointer and length are those of the text.
    assert_eq!(error_code(unsafe { sd_password_strength([0xff_u8, 0xfe].as_ptr(), 2) }), "InvalidArgument");
}

/// A file larger than one part, so that a cancelled transfer ends between two of them.
#[test]
fn a_cancelled_transfer_leaves_nothing() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let h = create(tmp.path());
    let (src, dest) = (tmp.path().join("large.bin"), tmp.path().join("out.bin"));
    let size = if cfg!(miri) { 1_000 } else { 9_000_000 };
    std::fs::write(&src, vec![7_u8; size]).expect("write source file");
    let path = |p: &Path| c(p.to_str().expect("test path is UTF-8"));
    let transfer = sd_transfer_new();
    // SAFETY: a live handle, a live transfer and NUL-terminated strings.
    let import = || unsafe { sd_vault_import_file(h, c("").as_ptr(), c("large.bin").as_ptr(), path(&src).as_ptr(), c("fail").as_ptr(), transfer) };
    // SAFETY: the transfer is live.
    unsafe { sd_transfer_cancel(transfer) };
    assert_eq!(error_code(import()), "Cancelled");
    // SAFETY: the transfer is live, then used no more.
    let done = unsafe {
        let done = sd_transfer_done(transfer);
        sd_transfer_free(transfer);
        done
    };
    assert!(done > 0 && (cfg!(miri) || done < size as u64), "{done}");
    assert_eq!(call(h, "list", json!([""])), json!([]));

    let transfer = sd_transfer_new();
    // SAFETY: a live handle, a live transfer and NUL-terminated strings.
    let node = ok(unsafe { sd_vault_import_file(h, c("").as_ptr(), c("large.bin").as_ptr(), path(&src).as_ptr(), c("fail").as_ptr(), transfer) });
    // SAFETY: the transfer is live.
    assert_eq!(unsafe { sd_transfer_done(transfer) }, size as u64);
    let node = c(node.as_str().expect("node ID"));
    // SAFETY: the transfer is live, and the handle and the strings are valid.
    let code = error_code(unsafe {
        sd_transfer_cancel(transfer);
        sd_vault_export_file(h, node.as_ptr(), c("").as_ptr(), path(&dest).as_ptr(), transfer)
    });
    assert_eq!(code, "Cancelled");
    let left: Vec<_> = std::fs::read_dir(tmp.path()).expect("list files").map(|e| e.expect("read entry").file_name()).collect();
    assert!(!left.iter().any(|n| n == "out.bin" || n.to_string_lossy().ends_with(".cstmp")), "no part of the file is left: {left:?}");
    // SAFETY: neither is used any more. A null transfer is accepted.
    unsafe {
        sd_transfer_free(transfer);
        sd_transfer_cancel(ptr::null());
        sd_vault_free(h);
    }
}

/// Opening one waits until something writes in it: the call would never return.
#[test]
#[cfg(all(unix, not(miri)))]
fn a_named_pipe_is_refused() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let h = create(tmp.path());
    let pipe = tmp.path().join("pipe");
    assert!(std::process::Command::new("mkfifo").arg(&pipe).status().expect("run mkfifo").success());
    let path = c(pipe.to_str().expect("test path is UTF-8"));
    // SAFETY: a live handle and NUL-terminated strings.
    let reply = unsafe { sd_vault_import_file(h, c("").as_ptr(), c("pipe").as_ptr(), path.as_ptr(), c("fail").as_ptr(), ptr::null()) };
    assert_eq!(error_code(reply), "InvalidArgument");
    assert_eq!(call(h, "list", json!([""])), json!([]));
    // SAFETY: not used any more.
    unsafe { sd_vault_free(h) };
}
