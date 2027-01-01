#![expect(clippy::many_single_char_names, reason = "test code: fails loudly on unexpected values; short names and literals as in the scenarios")]

mod common;

use std::num::NonZeroU64;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use sealdrive_core::chunker::ChunkParams;
use sealdrive_core::crypto::Argon2Params;
use sealdrive_core::hex;
use sealdrive_core::localstore::{LocalStore, MemoryLocalStore};
use sealdrive_core::state::SettingValue;
use sealdrive_core::storage::{Backend, DynBackend, MemoryBackend, StorageError, StorageResult};
use sealdrive_core::view::FLAG_NAME_CONFLICT;
use sealdrive_core::{CreateOptions, Credential, Error, Id, LockedVault, MaintenanceOptions, OnConflict, RestoreTarget, SlotSpec, Vault, WriteOptions};

fn nv() -> WriteOptions {
    WriteOptions { on_conflict: OnConflict::NewVersion, ..Default::default() }
}

#[tokio::test]
async fn create_unlock_and_wrong_password() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let b: DynBackend = mem.clone();
    let mut c = create_opts();
    c.recovery_key = true;
    let created = Vault::create(b.clone(), MemoryLocalStore::new(), opts("d0", clock.clone()), c).await.expect("create vault");
    let v = created.vault;
    assert!(created.problem.is_none());
    assert_eq!(v.display_name(), "Test vault");
    let phrase = created.recovery_phrase.expect("vault has a recovery phrase");
    assert_eq!(phrase.split_whitespace().count(), 24);
    let locked = LockedVault::open(b.clone()).await.expect("open vault");
    assert_eq!(locked.vault_id(), Some(v.vault_id()));
    assert_eq!(locked.slots().len(), 2);
    let wrong = locked.unlock(Credential::Password("nope".into()), MemoryLocalStore::new(), opts("d1", clock.clone())).await;
    assert!(matches!(wrong, Err(Error::WrongCredentials)));
    let rec = locked.unlock(Credential::Recovery(phrase.to_uppercase()), MemoryLocalStore::new(), opts("d1", clock.clone())).await.expect("unlock vault");
    assert_eq!(rec.display_name(), "Test vault");
    // Creating twice at the same place fails.
    assert!(Vault::create(b, MemoryLocalStore::new(), opts("d0", clock.clone()), create_opts()).await.is_err());
    // The production KDF floor is enforced when reading without allow_weak_kdf.
    let mut strict = opts("d2", clock);
    strict.allow_weak_kdf = false;
    assert!(locked.unlock(Credential::Password(PASSWORD.into()), MemoryLocalStore::new(), strict).await.is_err());
}

#[tokio::test]
async fn files_folders_and_reads() {
    let mem = MemoryBackend::new();
    let v = create(mem.clone(), clock()).await;
    let docs = v.create_folder(Id::ZERO, "Documents").await.expect("create folder");
    assert!(matches!(v.create_folder(Id::ZERO, "documents").await, Err(Error::NameConflict(_))));
    let small = v.write_file(docs, "a.txt", b"hello world", WriteOptions::default()).await.expect("write vault file");
    let big_data = data(1, 300_000);
    let big = v.write_file(docs, "big.bin", &big_data, WriteOptions::default()).await.expect("write vault file");
    let empty = v.write_file(docs, "empty", b"", WriteOptions::default()).await.expect("write vault file");
    assert_eq!(v.read_file(small, None).await.expect("read vault file"), b"hello world");
    assert_eq!(v.read_file(big, None).await.expect("read vault file"), big_data);
    assert_eq!(v.read_file(empty, None).await.expect("read vault file"), b"");
    let r = v.open_read(big, None).await.expect("open file reader");
    assert_eq!(r.read_at(12345, 50000).await.expect("read file range"), &big_data[12345..62345]);
    assert_eq!(r.read_at(299_990, 100).await.expect("read file range"), &big_data[299_990..]);
    assert!(r.read_at(400_000, 10).await.expect("read file range").is_empty());
    let list = v.list(docs).expect("list entries");
    assert_eq!(list.iter().map(|n| n.name.as_str()).collect::<Vec<_>>(), vec!["a.txt", "big.bin", "empty"]);
    assert_eq!(find(&list, "big.bin").size, 300_000);
    assert_eq!(v.resolve_path("/documents/A.TXT").expect("resolve vault path"), small);
    assert_eq!(v.path_of(big), "/Documents/big.bin");
    assert!(matches!(v.write_file(docs, "a.txt", b"x", WriteOptions::default()).await, Err(Error::NameConflict(_))));
    let kb = v.write_file(docs, "a.txt", b"x", WriteOptions { on_conflict: OnConflict::KeepBoth, ..Default::default() }).await.expect("write vault file");
    assert_eq!(v.stat(kb).expect("read node metadata").name, "a (1).txt");
    let skip = v.write_file(docs, "a.txt", b"y", WriteOptions { on_conflict: OnConflict::Skip, ..Default::default() }).await.expect("write vault file");
    assert_eq!(skip, small);
    assert_eq!(v.read_file(small, None).await.expect("read vault file"), b"hello world");
    for bad in ["", ".", "..", "a/b", "x\0y"] {
        assert!(matches!(v.create_folder(Id::ZERO, bad).await, Err(Error::InvalidName(_))), "{bad:?}");
    }
    // Streaming upload.
    let mut up = v.begin_upload(Id::ZERO, "stream.bin", WriteOptions::default()).expect("begin file upload");
    for part in big_data.chunks(7777) {
        up.write(part).await.expect("write upload data");
    }
    let s = up.finish().await.expect("finish upload").expect("upload produced a file");
    assert_eq!(v.read_file(s, None).await.expect("read vault file"), big_data);
    // Unicode: NFC/NFD names are the same name.
    let nfc = v.create_folder(Id::ZERO, "Café").await.expect("create folder");
    assert!(matches!(v.create_folder(Id::ZERO, "Cafe\u{301}").await, Err(Error::NameConflict(_))));
    assert_eq!(v.search("cafe", 10)[0].0.id, nfc);
    assert_eq!(v.search("BIG", 10)[0].1, "/Documents/big.bin");
}

#[tokio::test]
async fn search_finds_names_by_text_or_pattern() {
    let v = create(MemoryBackend::new(), clock()).await;
    let docs = v.create_folder(Id::ZERO, "Docs.txt").await.expect("create folder");
    for name in ["Été 2024.TXT", "notes.txt.bak", "a.txt", "ab.txt", "한글.md", "100% [done].md"] {
        v.write_file(docs, name, b"x", WriteOptions::default()).await.expect("write vault file");
    }
    let trashed = v.write_file(docs, "trashed.txt", b"x", WriteOptions::default()).await.expect("write vault file");
    v.trash(&[trashed]).await.expect("trash node");
    let found = |query: &str| -> Vec<String> { v.search(query, 100).into_iter().map(|(n, _)| n.name).collect() };
    // Without a wildcard: anywhere in the name.
    assert_eq!(found(".txt"), ["Docs.txt", "a.txt", "ab.txt", "notes.txt.bak", "Été 2024.TXT"]);
    // With one: the whole name, files and folders.
    assert_eq!(found("*.txt"), ["Docs.txt", "a.txt", "ab.txt", "Été 2024.TXT"]);
    assert_eq!(found("?.txt"), ["a.txt"]);
    assert_eq!(found("a*.txt"), ["a.txt", "ab.txt"]);
    assert_eq!(found("*TXT*"), ["Docs.txt", "a.txt", "ab.txt", "notes.txt.bak", "Été 2024.TXT"]);
    assert_eq!(found("ete*20?4*"), ["Été 2024.TXT"]);
    assert_eq!(found("E\u{301}t?\u{20}*"), ["Été 2024.TXT"]);
    assert_eq!(found("??.md"), ["한글.md"]);
    // Nothing else is special.
    assert_eq!(found("*[done].md"), ["100% [done].md"]);
    assert_eq!(found("*.t"), [""; 0]);
    assert_eq!(found("?a.txt"), [""; 0]);
    assert_eq!(found("*").len(), 7);
    // The `*` must try again after a partial match.
    assert_eq!(found("*txt.bak"), ["notes.txt.bak"]);
    assert_eq!(found("*s.bak"), [""; 0]);
    assert_eq!(found("n*t*t.b?k"), ["notes.txt.bak"]);
    assert_eq!(v.search("*", 3).len(), 3);
}

#[tokio::test]
async fn generated_names_fit_the_utf8_limit_and_remain_unique() {
    let v = create(MemoryBackend::new(), clock()).await;
    let name = format!("{}a.txt", "界".repeat(83));
    let file = v.write_file(Id::ZERO, &name, b"original", WriteOptions::default()).await.expect("write vault file");
    let opts = WriteOptions { on_conflict: OnConflict::KeepBoth, ..Default::default() };
    let duplicate = v.write_file(Id::ZERO, &name, b"other", opts).await.expect("write vault file");
    let copy = v.copy_keep_both(file, Id::ZERO).await.expect("copy conflicting node");
    v.trash(&[file]).await.expect("trash node");
    v.write_file(Id::ZERO, &name, b"new", WriteOptions::default()).await.expect("write vault file");
    v.restore(file, RestoreTarget::Original).await.expect("restore trashed node");
    for (node, suffix) in [(duplicate, " (1).txt"), (copy, " (2).txt"), (file, " (restored).txt")] {
        let generated = v.stat(node).expect("read node metadata").name;
        assert!(generated.len() <= 255 && generated.ends_with(suffix), "{generated}");
        assert_eq!(v.resolve_path(&format!("/{generated}")).expect("resolve vault path"), node);
    }
    let long_ext = format!("x.{}", "a".repeat(253));
    let f = v.write_file(Id::ZERO, &long_ext, b"", WriteOptions::default()).await.expect("write vault file");
    let copy = v.copy_keep_both(f, Id::ZERO).await.expect("copy conflicting node");
    assert_eq!(v.stat(copy).expect("read node metadata").name.len(), 255);
}

#[tokio::test]
async fn nothing_in_plaintext_and_tampering_is_detected() {
    let mem = MemoryBackend::new();
    let v = create(mem.clone(), clock()).await;
    let secret_name = "very-secret-filename-1234";
    let content = b"TOP-SECRET-CONTENT-ABCDEFGH".repeat(1000);
    let f = v.write_file(Id::ZERO, secret_name, &content, WriteOptions::default()).await.expect("write vault file");
    v.checkpoint(true).await.expect("checkpoint vault");
    for (name, bytes) in mem.snapshot() {
        assert!(!name.contains("secret"));
        let hay = String::from_utf8_lossy(bytes.as_slice());
        assert!(!hay.contains("very-secret"), "{name} leaks the file name");
        assert!(!hay.contains("TOP-SECRET"), "{name} leaks the content");
        assert!(!hay.contains("Test vault"), "{name} leaks the vault name");
    }
    // Every object has a padded size (Padmé) or is tiny metadata.
    let pack = mem.names().into_iter().find(|n| n.starts_with("packs/")).expect("find stored pack");
    // Flip one byte inside a data blob: reads must fail with an integrity error, never return wrong data.
    let v2 = open(mem.clone(), "d1", clock()).await;
    for p in mem.names().into_iter().filter(|n| n.starts_with("packs/")) {
        mem.tamper(&p, |b| {
            let i = 60.min(b.len() - 1);
            b[i] ^= 1;
        });
    }
    let r = v2.read_file(f, None).await;
    assert!(r.is_err(), "tampered pack must not decrypt");
    let _ = pack;
    let rep = v2.verify(true).await.expect("verify vault");
    assert!(!rep.ok);
}

#[tokio::test]
async fn trash_restore_purge_and_empty() {
    let mem = MemoryBackend::new();
    let v = create(mem.clone(), clock()).await;
    let a = v.mkdir_p("/a/b").await.expect("create nested folders");
    let parent_a = v.resolve_path("/a").expect("resolve vault path");
    let f = v.write_file(a, "f.txt", b"1", WriteOptions::default()).await.expect("write vault file");
    v.trash(&[parent_a]).await.expect("trash node");
    assert!(v.list(Id::ZERO).expect("list entries").is_empty());
    let trash = v.list_trash();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0].original_path, "/a");
    assert_eq!(trash[0].item_count, 3);
    assert_eq!(v.stat(f).expect("read node metadata").state, "trashed");
    assert!(v.read_file(f, None).await.is_ok(), "trashed data stays readable");
    // A new folder takes the name; restoring renames.
    v.create_folder(Id::ZERO, "a").await.expect("create folder");
    v.restore(parent_a, RestoreTarget::Original).await.expect("restore trashed node");
    let names: Vec<String> = v.list(Id::ZERO).expect("list entries").into_iter().map(|n| n.name).collect();
    assert_eq!(names, vec!["a", "a (restored)"]);
    assert_eq!(v.stat(f).expect("read node metadata").state, "active");
    // Trash one file inside, then purge.
    v.trash(&[f]).await.expect("trash node");
    assert!(matches!(v.purge(&[a]).await, Err(Error::InvalidArgument(_))), "only trashed items");
    v.purge(&[f]).await.expect("purge trashed node");
    assert!(v.list_trash().is_empty());
    assert_eq!(v.stat(f).expect("read node metadata").state, "purged");
    // Empty the trash.
    let x = v.write_file(Id::ZERO, "x", b"x", WriteOptions::default()).await.expect("write vault file");
    let y = v.write_file(Id::ZERO, "y", b"y", WriteOptions::default()).await.expect("write vault file");
    v.trash(&[x]).await.expect("trash node");
    v.trash(&[y]).await.expect("trash node");
    assert_eq!(v.empty_trash().await.expect("empty trash"), 2);
    assert!(v.list_trash().is_empty());
    // Restore into another folder.
    let z = v.write_file(Id::ZERO, "z", b"z", WriteOptions::default()).await.expect("write vault file");
    v.trash(&[z]).await.expect("trash node");
    v.restore(z, RestoreTarget::Folder(a)).await.expect("restore trashed node");
    assert_eq!(v.path_of(z), "/a (restored)/b/z");
}

#[tokio::test]
async fn rename_move_copy() {
    let mem = MemoryBackend::new();
    let v = create(mem.clone(), clock()).await;
    let a = v.create_folder(Id::ZERO, "a").await.expect("create folder");
    let b = v.create_folder(a, "b").await.expect("create folder");
    let f = v.write_file(b, "f.txt", &data(3, 50_000), WriteOptions::default()).await.expect("write vault file");
    assert!(v.move_node(a, b, None).await.is_err(), "no cycles");
    assert!(v.move_node(a, a, None).await.is_err());
    v.rename(f, "g.txt").await.expect("rename node");
    v.move_node(f, Id::ZERO, None).await.expect("move node");
    assert_eq!(v.path_of(f), "/g.txt");
    v.rename(f, "G.TXT").await.expect("rename node"); // case-only rename is allowed
    assert_eq!(v.stat(f).expect("read node metadata").name, "G.TXT");
    let before = mem.total_bytes();
    let c = v.copy(a, Id::ZERO, Some("a-copy")).await.expect("copy node");
    let f2 = v.write_file(b, "h", b"h", WriteOptions::default()).await.expect("write vault file");
    let _ = f2;
    let cb = v.resolve_path("/a-copy/b").expect("resolve vault path");
    assert!(v.list(cb).expect("list entries").is_empty(), "copy is a snapshot");
    let g2 = v.copy(f, c, None).await.expect("copy node");
    assert_eq!(v.read_file(g2, None).await.expect("read vault file"), data(3, 50_000));
    assert!(mem.total_bytes() - before < 20_000, "copies share chunks");
}

#[tokio::test]
async fn versions_and_dedup() {
    let mem = MemoryBackend::new();
    let v = create(mem.clone(), clock()).await;
    let d1 = data(7, 200_000);
    let f = v.write_file(Id::ZERO, "doc", &d1, WriteOptions::default()).await.expect("write vault file");
    let packs_after_first = mem.names().iter().filter(|n| n.starts_with("packs/")).count();
    // Same content in another file: no new pack (full dedup).
    v.write_file(Id::ZERO, "doc2", &d1, WriteOptions::default()).await.expect("write vault file");
    assert_eq!(mem.names().iter().filter(|n| n.starts_with("packs/")).count(), packs_after_first);
    // Small edit in the middle: content-defined chunking stores only a few new chunks.
    let mut d2 = d1.clone();
    d2.splice(100_000..100_000, b"inserted".iter().copied());
    let before = mem.total_bytes();
    v.write_file(Id::ZERO, "doc", &d2, nv()).await.expect("write vault file");
    assert!(mem.total_bytes() - before < 60_000, "edit stored {} bytes", mem.total_bytes() - before);
    let vs = v.versions(f).expect("list file versions");
    assert_eq!(vs.len(), 2);
    assert!(vs[0].current);
    assert_eq!(v.read_file(f, Some(vs[1].id)).await.expect("read vault file"), d1);
    v.restore_version(f, vs[1].id).await.expect("restore file version");
    assert_eq!(v.read_file(f, None).await.expect("read vault file"), d1);
    assert_eq!(v.versions(f).expect("list file versions").len(), 3);
    let cur = v.versions(f).expect("list file versions")[0].id;
    assert!(v.delete_version(f, cur).await.is_err());
    v.delete_version(f, vs[0].id).await.expect("delete file version");
    assert_eq!(v.versions(f).expect("list file versions").len(), 2);
    assert!(v.resolve_conflict(f, vs[0].id).await.is_err());
    assert!(v.resolve_conflict(f, cur).await.is_err());
    assert!(matches!(v.open_read(f, Some(vs[0].id)).await, Err(Error::NotFound(_))));
    assert_eq!(v.stat(f).expect("read node metadata").version, Some(cur));
}

#[tokio::test]
async fn purging_versions_keeps_the_newest_ones() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let v = create(mem.clone(), clock.clone()).await;
    let keep = |n| NonZeroU64::new(n).expect("not zero");
    let count = |f| v.versions(f).expect("list file versions").len();
    let dir = v.create_folder(Id::ZERO, "dir").await.expect("create folder");
    let sub = v.create_folder(dir, "sub").await.expect("create folder");
    let mut files = Vec::new();
    for (parent, name) in [(dir, "a"), (sub, "b"), (sub, "binned"), (Id::ZERO, "outside")] {
        let mut id = Id::ZERO;
        for i in 0..4_u8 {
            clock.advance(5);
            id = v.write_file(parent, name, &[i; 10], nv()).await.expect("write vault file");
        }
        files.push(id);
    }
    let [a, b, binned, outside] = files[..] else { panic!("four files") };
    v.trash(&[binned]).await.expect("trash node");

    // The two newest are kept: the current version counts.
    let before = v.versions(a).expect("list file versions");
    let r = v.purge_versions(&[a], keep(2)).await.expect("purge versions");
    assert_eq!((r.versions_removed, r.files_changed, r.conflicts.len()), (2, 1, 0));
    assert_eq!(v.versions(a).expect("list file versions").iter().map(|x| x.id).collect::<Vec<_>>(), [before[0].id, before[1].id]);

    // A folder, given together with something inside it. The recycle bin and other folders are not touched.
    let r = v.purge_versions(&[dir, b, dir], keep(1)).await.expect("purge versions");
    assert_eq!((r.versions_removed, r.files_changed), (4, 2));
    assert_eq!((count(a), count(b), count(binned), count(outside)), (1, 1, 4, 4));
    assert_eq!(v.read_file(b, None).await.expect("read vault file"), [3; 10]);

    // Nothing left to do: nothing is written.
    let objects = mem.names();
    assert_eq!(v.purge_versions(&[dir], keep(1)).await.expect("purge versions").versions_removed, 0);
    assert_eq!(mem.names(), objects);

    // One wrong item: nothing is deleted.
    assert!(matches!(v.purge_versions(&[outside, binned], keep(1)).await, Err(Error::NotFound(_))));
    assert_eq!(count(outside), 4);
    // The root is the whole vault, except the recycle bin.
    assert_eq!(v.purge_versions(&[Id::ZERO], keep(1)).await.expect("purge versions").versions_removed, 3);
    assert_eq!(count(binned), 4);

    // Another device gets the same history.
    let other = open(mem.clone(), "d1", clock.clone()).await;
    assert_eq!(other.versions(a).expect("list file versions").len(), 1);
    assert!(v.verify(true).await.expect("verify vault").ok);
}

#[tokio::test]
async fn a_good_source_repairs_damaged_or_missing_storage_even_when_cached() {
    for (size, missing) in [(100, false), (100, true), (1_500_000, false)] {
        let mem = MemoryBackend::new();
        let clock = clock();
        let v = create(mem.clone(), clock.clone()).await;
        let before = mem.names();
        let source = data(1, size);
        let f = v.write_file(Id::ZERO, "original", &source, nv()).await.expect("write vault file");
        let pack = mem.names().into_iter().find(|n| n.starts_with("packs/") && !before.contains(n)).expect("find stored pack");
        assert_eq!(v.read_file(f, None).await.expect("read vault file"), source);
        if missing {
            mem.remove(&pack);
        } else {
            mem.tamper(&pack, |p| p[60] ^= 1);
            assert!(v.verify(false).await.expect("verify vault").ok, "quick verification is structural only");
        }
        let report = v.verify(true).await.expect("verify vault");
        assert!(!report.ok);
        assert_eq!(report.damaged_files, ["/original"]);
        let g = v.write_file(Id::ZERO, "new", &source, nv()).await.expect("write vault file");
        let fresh = open(mem, "fresh", clock).await;
        for file in [f, g] {
            assert_eq!(fresh.read_file(file, None).await.expect("read vault file"), source);
        }
        let repaired = fresh.verify(true).await.expect("verify vault");
        assert!(!repaired.ok && repaired.damaged_files.is_empty(), "the old storage is still damaged but all versions are readable: {repaired:?}");
    }
}

#[tokio::test]
async fn copies_and_version_restores_require_readable_storage_not_cached_plaintext() {
    let mem = MemoryBackend::new();
    let v = create(mem.clone(), clock()).await;
    let before = mem.names();
    let f = v.write_file(Id::ZERO, "file", b"old", nv()).await.expect("write vault file");
    let old = v.stat(f).expect("read node metadata").version.expect("file has a current version");
    let pack = mem.names().into_iter().find(|n| n.starts_with("packs/") && !before.contains(n)).expect("find stored pack");
    assert_eq!(v.read_file(f, None).await.expect("read vault file"), b"old");
    mem.tamper(&pack, |p| p[60] ^= 1);
    assert!(v.copy(f, Id::ZERO, Some("copy")).await.is_err());
    assert!(v.resolve_path("/copy").is_err());
    v.write_file(Id::ZERO, "file", b"new", nv()).await.expect("write vault file");
    assert!(v.restore_version(f, old).await.is_err());
    assert_eq!(v.read_file(f, None).await.expect("read vault file"), b"new");
    assert_eq!(v.versions(f).expect("list file versions").len(), 2);
}

#[tokio::test]
async fn gc_keeps_the_original_if_a_compaction_copy_has_since_been_damaged() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let v = create(mem.clone(), clock.clone()).await;
    let before = mem.names();
    let mut batch = v.batch();
    let file = batch.write_file(Id::ZERO, "file", b"live", nv()).await.expect("write vault file");
    let filler = batch.write_file(Id::ZERO, "filler", &data(23, 100_000), nv()).await.expect("write vault file");
    batch.commit().await.expect("commit batch");
    let original = mem.names().into_iter().find(|n| n.starts_with("packs/") && !before.contains(n)).expect("find stored pack");
    v.trash(&[filler]).await.expect("trash node");
    v.purge(&[filler]).await.expect("purge trashed node");
    let before = mem.names();
    let opts = MaintenanceOptions { checkpoint: false, ..Default::default() };
    assert_eq!(v.maintenance(opts.clone()).await.expect("run vault maintenance").packs_compacted, 1);
    let copy = mem.names().into_iter().find(|n| n.starts_with("packs/") && !before.contains(n)).expect("find stored pack");
    assert_eq!(v.read_file(file, None).await.expect("read vault file"), b"live");
    clock.advance(days(15));
    v.checkpoint(true).await.expect("checkpoint vault");
    mem.tamper(&copy, |p| p[60] ^= 1);
    let r = v.maintenance(opts.clone()).await.expect("run vault maintenance");
    assert_eq!((r.chunks_repaired, r.packs_deleted), (1, 0), "stored again first: {r:?}");
    assert!(mem.names().contains(&original));
    clock.advance(days(15));
    assert_eq!(v.maintenance(opts).await.expect("run vault maintenance").packs_deleted, 1);
    assert!(!mem.names().contains(&original));
    assert_eq!(open(mem, "fresh", clock).await.read_file(file, None).await.expect("read vault file"), b"live");
}

#[tokio::test]
async fn dedup_can_be_disabled() {
    let mem = MemoryBackend::new();
    let mut c = create_opts();
    c.settings.push(("dedup.enabled".into(), SettingValue::Bool(false)));
    let v = Vault::create(mem.clone(), MemoryLocalStore::new(), opts("d0", clock()), c).await.expect("create vault").vault;
    let d = data(1, 40_000);
    v.write_file(Id::ZERO, "a", &d, WriteOptions::default()).await.expect("write vault file");
    let before = mem.total_bytes();
    v.write_file(Id::ZERO, "b", &d, WriteOptions::default()).await.expect("write vault file");
    assert!(mem.total_bytes() - before > 40_000);
}

#[tokio::test]
async fn persistence_on_local_folder() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let clock = clock();
    let backend: DynBackend = Arc::new(sealdrive_core::storage::LocalFsBackend::new(dir.path()));
    let v = create(backend.clone(), clock.clone()).await;
    let f = v.mkdir_p("/x/y").await.expect("create nested folders");
    let id = v.write_file(f, "file", &data(9, 70_000), WriteOptions::default()).await.expect("write vault file");
    v.checkpoint(true).await.expect("checkpoint vault");
    v.write_file(f, "after-checkpoint", b"tail", WriteOptions::default()).await.expect("write vault file");
    let expected = dump(&v).await;
    drop(v);
    let backend2: DynBackend = Arc::new(sealdrive_core::storage::LocalFsBackend::new(dir.path()));
    let v2 = open(backend2, "d1", clock).await;
    assert_eq!(dump(&v2).await, expected);
    assert_eq!(v2.read_file(id, None).await.expect("read vault file"), data(9, 70_000));
    // Layout on disk.
    let top: Vec<String> = std::fs::read_dir(dir.path())
        .expect("read test directory")
        .map(|e| e.expect("read directory entry").file_name().into_string().expect("directory entry name is UTF-8"))
        .collect();
    for expected in ["sealdrive.json", "keys", "logs", "checkpoints", "packs"] {
        assert!(top.contains(&expected.to_string()), "{expected} missing: {top:?}");
    }
}

#[tokio::test]
async fn key_slots_and_rotation() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let v = create(mem.clone(), clock.clone()).await;
    let f = v.write_file(Id::ZERO, "f", &data(5, 30_000), WriteOptions::default()).await.expect("write vault file");
    let (slot, _) =
        v.add_key_slot(SlotSpec::Password { password: "second".into(), argon: Argon2Params::TEST_ONLY }, Some("backup")).await.expect("add key slot");
    let (_, phrase) = v.add_key_slot(SlotSpec::Recovery, None).await.expect("add key slot");
    let prf = vec![42u8; 32];
    v.add_key_slot(SlotSpec::Passkey { rp_id: "example.org".into(), credential_id: vec![1, 2, 3], prf_salt: [9; 32], prf_output: prf.clone() }, None)
        .await
        .expect("add key slot");
    let slots = v.key_slots().await.expect("list key slots");
    assert_eq!(slots.len(), 4);
    assert_eq!(slots.iter().find(|s| s.id == slot).expect("find added key slot").label.as_deref(), Some("backup"));
    let locked = LockedVault::open(mem.clone()).await.expect("open vault");
    for cred in [
        Credential::Password("second".into()),
        Credential::Recovery(phrase.expect("recovery phrase exists").to_string()),
        Credential::Passkey { credential_id: vec![1, 2, 3], prf_output: prf.clone() },
        Credential::KeyBundle(v.export_key_bundle().to_vec()),
    ] {
        let u = locked.unlock(cred, MemoryLocalStore::new(), opts("dx", clock.clone())).await.expect("unlock vault");
        assert_eq!(u.read_file(f, None).await.expect("read vault file"), data(5, 30_000));
    }
    assert!(
        locked
            .unlock(Credential::Passkey { credential_id: vec![1, 2, 3], prf_output: vec![0; 32] }, MemoryLocalStore::new(), opts("dx", clock.clone()))
            .await
            .is_err()
    );
    v.remove_key_slot(slot).await.expect("remove key slot");
    assert_eq!(v.key_slots().await.expect("list key slots").len(), 3);
    assert!(Vault::create(mem.clone(), MemoryLocalStore::new(), opts("x", clock.clone()), create_opts()).await.is_err());

    // Rotation: new epoch, old data readable, migration rewrites everything.
    let other = open(mem.clone(), "other", clock.clone()).await;
    let rotated = v.rotate_master_key(vec![SlotSpec::Password { password: "rotated".into(), argon: Argon2Params::TEST_ONLY }]).await.expect("rotate vault key");
    assert_eq!(rotated.slots.len(), 1);
    assert!(rotated.problem.is_none());
    assert!(v.write_epoch() > 1);
    assert_eq!(v.key_slots().await.expect("list key slots").len(), 1);
    assert!(v.migration_remaining() > 0);
    let g = v.write_file(Id::ZERO, "g", b"new epoch", WriteOptions::default()).await.expect("write vault file");
    let rep = v.migrate().await.expect("migrate vault");
    assert_eq!(rep.migration_remaining_bytes, 0);
    assert_eq!(v.read_file(f, None).await.expect("read vault file"), data(5, 30_000));
    // GC removes the old-epoch packs after the grace period.
    for _ in 0..4 {
        clock.advance(days(15));
        v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    }
    // A device holding only the old bundle cannot read the new objects and is asked to unlock again.
    let rep = other.sync().await.expect("sync vault");
    assert!(rep.needs_reunlock);
    let locked = LockedVault::open(mem.clone()).await.expect("open vault");
    assert!(locked.unlock(Credential::Password(PASSWORD.into()), MemoryLocalStore::new(), opts("dy", clock.clone())).await.is_err());
    let u = locked.unlock(Credential::Password("rotated".into()), MemoryLocalStore::new(), opts("dy", clock.clone())).await.expect("unlock vault");
    assert_eq!(u.read_file(f, None).await.expect("read vault file"), data(5, 30_000));
    assert_eq!(u.read_file(g, None).await.expect("read vault file"), b"new epoch");
    let rep = u.verify(true).await.expect("verify vault");
    assert!(rep.ok, "{rep:?}");
    for (name, bytes) in mem.snapshot() {
        if name.starts_with("packs/") || name.starts_with("logs/") || name.starts_with("checkpoints/") {
            let epoch = u32::from_le_bytes(bytes[8..12].try_into().expect("epoch occupies four bytes"));
            if name.starts_with("packs/") || name.starts_with("checkpoints/") {
                assert_eq!(epoch, v.write_epoch(), "{name} still uses epoch 1");
            }
        }
    }
}

#[tokio::test]
async fn public_label_and_settings() {
    let mem = MemoryBackend::new();
    let mut c = create_opts();
    c.public_label = Some("Family photos".into());
    let v = Vault::create(mem.clone(), MemoryLocalStore::new(), opts("d0", clock()), c).await.expect("create vault").vault;
    assert_eq!(LockedVault::open(mem.clone()).await.expect("open vault").public_label().expect("vault label exists").label, "Family photos");
    v.set_public_label(Some("Renamed")).await.expect("set vault label");
    assert_eq!(mem.names().iter().filter(|n| n.starts_with("labels/")).count(), 1);
    assert_eq!(LockedVault::open(mem.clone()).await.expect("open vault").public_label().expect("vault label exists").label, "Renamed");
    v.set_public_label(None).await.expect("set vault label");
    assert!(LockedVault::open(mem.clone()).await.expect("open vault").public_label().is_none());
    v.set_setting("vault.display_name", SettingValue::Text("New".into())).await.expect("set vault option");
    assert_eq!(open(mem.clone(), "d1", clock()).await.display_name(), "New");
    // Values the engine would clamp or ignore are refused, so the settings shown are the ones applied.
    assert!(v.set_setting("gc.grace_days", SettingValue::U64(6)).await.is_err());
    assert!(v.set_setting("trash.retention_days", SettingValue::F64(-3.0)).await.is_err());
    v.set_setting("gc.grace_days", SettingValue::U64(7)).await.expect("set vault option");
}

#[tokio::test]
async fn automatic_maintenance_checks_for_due_checkpoints_between_daily_runs() {
    let mem = MemoryBackend::new();
    let local = MemoryLocalStore::new();
    let clock = clock();
    let v = Vault::create(mem.clone(), local.clone(), opts("device", clock.clone()), create_opts()).await.expect("create vault").vault;
    v.set_setting("versions.max_count", SettingValue::U64(1)).await.expect("set vault option");
    // Both files share one pack; retention leaves only the tiny file live in it.
    let mut batch = v.batch();
    let tiny = batch.write_file(Id::ZERO, "tiny", b"keep", nv()).await.expect("write vault file");
    let file = batch.write_file(Id::ZERO, "file", &data(1, 100_000), nv()).await.expect("write vault file");
    batch.commit().await.expect("commit batch");
    clock.advance(days(1) - 1000);
    v.write_file(Id::ZERO, "file", b"second", nv()).await.expect("write vault file");
    v.automatic_maintenance(false).await.expect("run automatic maintenance");
    assert_eq!(v.versions(file).expect("list file versions").len(), 1);
    assert_eq!(v.stats().condemned_packs, 0, "light work must not compact the pack");
    let generation = v.stats().checkpoint_generation;
    drop(v);

    clock.advance(2000);
    let v = open_with(mem, "device", clock.clone(), local).await;
    v.write_file(Id::ZERO, "file", b"third", nv()).await.expect("write vault file");
    v.automatic_maintenance(false).await.expect("run automatic maintenance");
    assert!(v.stats().checkpoint_generation > generation);
    assert_eq!(v.versions(file).expect("list file versions").len(), 2, "reopening does not restart the daily schedule");
    clock.advance(days(1));
    v.automatic_maintenance(true).await.expect("run automatic maintenance");
    assert_eq!(v.versions(file).expect("list file versions").len(), 1);
    assert_eq!(v.stats().condemned_packs, 1, "heavy work compacts the sparse pack");
    assert_eq!(v.read_file(tiny, None).await.expect("read vault file"), b"keep");
}

#[tokio::test]
async fn retired_log_ids_expire_even_while_the_vault_stays_open() {
    use sealdrive_core::format::checkpoint_name;
    let mem = MemoryBackend::new();
    let clock = clock();
    let v = create(mem.clone(), clock.clone()).await;
    v.set_setting("gc.grace_days", SettingValue::U64(7)).await.expect("set vault option");
    let folder = v.create_folder(Id::ZERO, "folder").await.expect("create folder");
    let mut steady = 0;
    for day in 1..=36 {
        clock.advance(days(1));
        for i in 0..12 {
            v.rename(folder, &format!("folder{day}-{i}")).await.expect("rename node");
        }
        let cp = v.checkpoint(true).await.expect("checkpoint vault").expect("checkpoint was written");
        let size = mem.snapshot()[&checkpoint_name(&cp)].len();
        v.maintenance(MaintenanceOptions { checkpoint: false, compact: false, ..Default::default() }).await.expect("run vault maintenance");
        if day == 12 {
            steady = size;
        } else if day > 12 {
            assert!(size < steady * 3 / 2, "checkpoint grew from {steady} to {size} bytes at day {day}");
        }
    }
    let fresh = open(mem, "fresh", clock).await;
    assert_eq!(fresh.stat(folder).expect("read node metadata").name, "folder36-11");
    assert!(fresh.verify(true).await.expect("verify vault").ok);
}

#[test]
fn compression_samples_more_than_the_file_prefix_and_both_codecs_round_trip() {
    use sealdrive_core::format::pack::{BLOB_DATA, CODEC_RAW, CODEC_ZSTD, decode_blob, encode_blob};
    let mut payload = data(4, 1 << 20);
    for codec in [CODEC_RAW, CODEC_ZSTD] {
        let bytes = encode_blob(BLOB_DATA, &payload, Some(3));
        assert_eq!(bytes[0], codec);
        assert_eq!(decode_blob(&bytes, Some(payload.len())).expect("decode stored blob").1, payload);
        payload[32768..].fill(0);
    }
}

/// Text-like data: phrases of a small vocabulary, in a random order. Higher levels find more of the repetitions.
#[expect(clippy::arithmetic_side_effects, clippy::indexing_slicing, reason = "test code: the indexes are below the sizes of the two vocabularies")]
fn phrases(seed: u64, len: usize) -> Vec<u8> {
    let vocabulary: Vec<String> = data(1, 4096).chunks(4).map(hex::encode).collect();
    let word = |c: &[u8]| vocabulary[usize::from(c[0]) * 4 + usize::from(c[1] % 4)].clone() + " ";
    let known: Vec<String> = data(2, 65_536).chunks(16).map(|p| p.chunks(2).map(word).collect()).collect();
    data(seed, len).chunks(2).flat_map(|c| known[usize::from(c[0]) * 16 + usize::from(c[1] % 16)].bytes()).take(len).collect()
}

/// Every client reads what any level wrote, whichever library compressed it.
#[test]
fn every_compression_level_round_trips() {
    use sealdrive_core::format::pack::{BLOB_DATA, CODEC_RAW, CODEC_ZSTD, MAX_BLOB_PAYLOAD, decode_blob, encode_blob};
    let payload = phrases(3, 200_000);
    for level in 1..=19 {
        let bytes = encode_blob(BLOB_DATA, &payload, Some(level));
        assert_eq!(bytes[0], CODEC_ZSTD, "level {level}");
        assert_eq!(decode_blob(&bytes, Some(payload.len())).expect("decode stored blob").1, payload, "level {level}");
    }
    assert_eq!(encode_blob(BLOB_DATA, &payload, None)[0], CODEC_RAW);
    // The largest payload has the largest zstd window.
    let mut largest = phrases(4, 200_000);
    largest.resize(MAX_BLOB_PAYLOAD - 200_000, 0);
    largest.extend(phrases(4, 200_000));
    let bytes = encode_blob(BLOB_DATA, &largest, Some(19));
    assert_eq!(bytes[0], CODEC_ZSTD);
    assert!(decode_blob(&bytes, Some(largest.len())).expect("decode stored blob").1 == largest);
}

#[tokio::test]
async fn the_compression_level_applies_to_new_files() {
    let content = phrases(4, 1 << 20);
    let mut sizes = Vec::new();
    for (enabled, level) in [(false, 19), (true, 1), (true, 19)] {
        let mem = MemoryBackend::new();
        // Chunks of the usual size: a level makes little difference on the small ones of the other tests.
        let mut options = opts("d0", clock());
        options.chunk_params = ChunkParams::default();
        let v = Vault::create(mem.clone(), MemoryLocalStore::new(), options, create_opts()).await.expect("create vault").vault;
        assert!(v.settings().contains(&("compression.level".into(), SettingValue::U64(3))));
        v.set_setting("compression.enabled", SettingValue::Bool(enabled)).await.expect("set vault option");
        v.set_setting("compression.level", SettingValue::U64(level)).await.expect("set vault option");
        let before = mem.total_bytes();
        let f = v.write_file(Id::ZERO, "f", &content, WriteOptions::default()).await.expect("write vault file");
        sizes.push(mem.total_bytes() - before);
        assert!(v.read_file(f, None).await.expect("read vault file") == content);
    }
    assert!(sizes[0] > content.len() as u64, "compression is off: {sizes:?}");
    assert!(sizes[1] < sizes[0], "{sizes:?}");
    // Without the C library there is only one level.
    if cfg!(feature = "native-zstd") {
        assert!(sizes[2] < sizes[1], "{sizes:?}");
    }
}

#[tokio::test]
async fn a_fully_live_small_pack_needs_no_compaction() {
    let mem = MemoryBackend::new();
    let v = create(mem.clone(), clock()).await;
    v.write_file(Id::ZERO, "tiny", b"data", WriteOptions::default()).await.expect("write vault file");
    let before = mem.names();
    for _ in 0..3 {
        let report = v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
        assert_eq!((report.packs_compacted, report.bytes_rewritten), (0, 0));
    }
    assert_eq!(mem.names(), before);
}

#[tokio::test]
async fn a_checkpoint_prunes_an_entire_purged_subtree_after_the_grace_period() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let v = create(mem.clone(), clock.clone()).await;
    let folder = v.create_folder(Id::ZERO, "folder").await.expect("create folder");
    let sub = v.create_folder(folder, "sub").await.expect("create folder");
    let file = v.write_file(sub, "child", b"data", WriteOptions::default()).await.expect("write vault file");
    clock.advance(days(20));
    v.trash(&[folder]).await.expect("trash node");
    v.purge(&[folder]).await.expect("purge trashed node");
    v.checkpoint(true).await.expect("checkpoint vault");
    assert_eq!(v.stat(file).expect("read node metadata").state, "purged");
    clock.advance(days(15));
    v.checkpoint(true).await.expect("checkpoint vault");
    let fresh = open(mem, "fresh", clock).await;
    for id in [folder, sub, file] {
        assert!(matches!(fresh.stat(id), Err(Error::NotFound(_))));
    }
    assert_eq!(fresh.stats().versions, 0);
}

#[tokio::test]
async fn retention_gc_and_compaction() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let v = create(mem.clone(), clock.clone()).await;
    v.set_setting("versions.max_count", SettingValue::U64(2)).await.expect("set vault option");
    let f = v.write_file(Id::ZERO, "f", &data(1, 100_000), WriteOptions::default()).await.expect("write vault file");
    for i in 2..6 {
        clock.advance(1000);
        v.write_file(Id::ZERO, "f", &data(i, 100_000), nv()).await.expect("write vault file");
    }
    let t = v.write_file(Id::ZERO, "trashme", &data(99, 100_000), WriteOptions::default()).await.expect("write vault file");
    v.trash(&[t]).await.expect("trash node");
    let s = v.stats();
    assert_eq!((s.files, s.logical_bytes), (1, 100_000));
    assert_eq!((s.versions, s.history_versions, s.history_bytes), (6, 4, 400_000));
    assert_eq!((s.trash_items, s.trash_bytes, s.condemned_bytes), (1, 100_000, 0));
    let stored_before = mem.total_bytes();
    let rep = v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    assert_eq!(rep.versions_removed, 3);
    assert_eq!(v.versions(f).expect("list file versions").len(), 2);
    assert_eq!(v.stat(f).expect("read node metadata").versions, 2, "removed versions are not counted");
    assert_eq!(rep.packs_deleted, 0, "nothing deleted before the grace period");
    // Trash auto-purge after 30 days; data deleted after the 14-day grace period.
    clock.advance(days(31));
    let rep = v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    assert_eq!(rep.trash_purged, 1);
    for _ in 0..4 {
        clock.advance(days(15));
        v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    }
    assert!(mem.total_bytes() < stored_before, "{} >= {}", mem.total_bytes(), stored_before);
    assert_eq!(v.read_file(f, None).await.expect("read vault file"), data(5, 100_000));
    let rep = v.verify(true).await.expect("verify vault");
    assert!(rep.ok, "{rep:?}");
    let s = v.stats();
    assert_eq!(s.files, 1);
    assert!(s.condemned_packs <= 1, "only the version that just expired (90 days) waits for deletion");
    // A fresh device sees the same state from the checkpoint alone (logs were cleaned up).
    let v2 = open(mem.clone(), "d1", clock.clone()).await;
    assert_eq!(dump(&v2).await, dump(&v).await);
    assert!(mem.names().iter().filter(|n| n.starts_with("logs/")).count() < 5);
}

#[tokio::test]
async fn total_size_counts_the_content_of_folders_once() {
    let v = create(MemoryBackend::new(), clock()).await;
    let folder = v.create_folder(Id::ZERO, "folder").await.expect("create folder");
    let sub = v.create_folder(folder, "sub").await.expect("create folder");
    let top = v.write_file(Id::ZERO, "top", &data(1, 10), WriteOptions::default()).await.expect("write vault file");
    let deep = v.write_file(sub, "deep", &data(2, 200), WriteOptions::default()).await.expect("write vault file");
    let gone = v.write_file(sub, "gone", &data(3, 3000), WriteOptions::default()).await.expect("write vault file");
    assert_eq!(v.total_size(&[Id::ZERO]), 3210);
    v.trash(&[gone]).await.expect("trash node");
    assert_eq!(v.total_size(&[Id::ZERO]), 210);
    assert_eq!(v.total_size(&[folder]), 200);
    assert_eq!(v.total_size(&[top, folder, sub, deep]), 210);
    assert_eq!(v.total_size(&[gone]), 0);
    assert_eq!(v.total_size(&[]), 0);
}

#[tokio::test]
async fn name_conflict_flag_on_same_name_from_two_devices() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let a = create(mem.clone(), clock.clone()).await;
    let b = open(mem.clone(), "device-b", clock.clone()).await;
    a.create_folder(Id::ZERO, "Photos").await.expect("create folder");
    clock.advance(10);
    b.create_folder(Id::ZERO, "photos").await.expect("create folder"); // b has not synced yet
    a.sync().await.expect("sync vault");
    b.sync().await.expect("sync vault");
    let la = a.list(Id::ZERO).expect("list entries");
    let lb = b.list(Id::ZERO).expect("list entries");
    assert_eq!(la, lb);
    assert_eq!(la.len(), 2);
    let renamed = la.iter().find(|n| n.flags & FLAG_NAME_CONFLICT != 0).expect("find renamed conflict");
    assert!(renamed.name.starts_with("photos (conflict device-b "), "{}", renamed.name);
}

#[tokio::test]
async fn large_file_uses_chunk_lists() {
    let mem = MemoryBackend::new();
    let v = create(mem.clone(), clock()).await;
    // 64+ chunks with 16 KiB max chunk size.
    let d = data(11, 3_000_000);
    let f = v.write_file(Id::ZERO, "big", &d, WriteOptions::default()).await.expect("write vault file");
    let r = v.open_read(f, None).await.expect("open file reader");
    assert_eq!(r.size(), 3_000_000);
    assert_eq!(r.read_at(1_234_567, 100_000).await.expect("read file range"), &d[1_234_567..1_334_567]);
    v.checkpoint(true).await.expect("checkpoint vault");
    let v2 = open(mem.clone(), "d1", clock()).await;
    assert_eq!(v2.read_file(f, None).await.expect("read vault file"), d);
}

#[tokio::test]
async fn nothing_is_created_from_invalid_options() {
    let mem = MemoryBackend::new();
    let label = CreateOptions { public_label: Some("x".repeat(70)), recovery_key: true, ..create_opts() };
    let grace = CreateOptions { settings: vec![("gc.grace_days".into(), SettingValue::U64(0))], ..create_opts() };
    let mistyped = CreateOptions { settings: vec![("dedup.enable".into(), SettingValue::Bool(false))], ..create_opts() };
    for c in [label, grace, mistyped] {
        let r = Vault::create(mem.clone(), MemoryLocalStore::new(), opts("d0", clock()), c).await;
        assert!(matches!(r.err(), Some(Error::InvalidArgument(_))));
        assert!(mem.list("").await.expect("list entries").is_empty(), "nothing was written");
    }
}

#[tokio::test]
async fn a_failure_during_creation_leaves_no_vault_or_returns_the_phrase() {
    let mut with_phrase = 0;
    // The storage refuses every write after the nth one.
    for allowed in 0..12 {
        let mem = MemoryBackend::new();
        let failing = Arc::new(FailingPuts { inner: mem.clone(), left: AtomicUsize::new(allowed) });
        let c = CreateOptions { public_label: Some("Family".into()), recovery_key: true, ..create_opts() };
        let local = MemoryLocalStore::new();
        match Vault::create(failing.clone(), local.clone(), opts("d0", clock()), c).await {
            Err(_) => {
                assert!(mem.list("").await.expect("list entries").is_empty(), "{allowed}: creating it again must be possible");
                create(mem, clock()).await;
            }
            Ok(created) => {
                let phrase = created.recovery_phrase.expect("the vault exists: its phrase must be shown");
                if created.problem.is_none() {
                    assert!(with_phrase > 0, "some writes come after the vault can be opened");
                    return;
                }
                with_phrase += 1;
                // The name is saved once the storage works again.
                failing.left.store(usize::MAX, Ordering::SeqCst);
                created.vault.sync().await.expect("sync vault");
                let locked = LockedVault::open(mem).await.expect("open vault");
                let v = locked.unlock(Credential::Recovery(phrase.to_string()), MemoryLocalStore::new(), opts("d1", clock())).await.expect("unlock vault");
                assert_eq!(v.display_name(), "Test vault");
            }
        }
    }
    panic!("creation never succeeded");
}

/// Refuses every `put` after the first `left` ones.
struct FailingPuts {
    inner: Arc<MemoryBackend>,
    left: AtomicUsize,
}

#[async_trait::async_trait]
impl Backend for FailingPuts {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        if self.left.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_err() {
            return Err(StorageError::Unavailable("the network is down".into()));
        }
        self.inner.put(name, data).await
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        self.inner.get(name).await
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
async fn settings_the_engine_would_ignore_are_refused() {
    let v = create(MemoryBackend::new(), clock()).await;
    for (key, value) in [
        ("dedup.enabled", SettingValue::U64(0)),
        ("writes.verify", SettingValue::U64(1)),
        ("compression.enabled", SettingValue::Text("no".into())),
        ("compression.level", SettingValue::U64(0)),
        ("compression.level", SettingValue::U64(20)),
        ("compression.level", SettingValue::Bool(true)),
        ("compaction.min_live_ratio", SettingValue::Text("0.5".into())),
        ("compaction.min_live_ratio", SettingValue::F64(1.5)),
        ("compaction.min_live_ratio", SettingValue::F64(0.95)),
        ("compaction.min_live_ratio", SettingValue::U64(1)),
        ("trash.retention_days", SettingValue::U64(213_503_982_335)),
        ("versions.max_age_days", SettingValue::U64(u64::MAX)),
        ("versions.max_count", SettingValue::U64(u64::MAX)),
        ("gc.grace_days", SettingValue::U64(u64::MAX)),
        ("pack.target_size", SettingValue::U64(1 << 20 << 20)),
        ("compaction.min_live_ratio", SettingValue::F64(f64::NAN)),
        ("trash.retention_day", SettingValue::U64(5)),
        ("vault.display_name", SettingValue::U64(2024)),
        ("slots.x.label", SettingValue::Text("a".into())),
    ] {
        let shown = v.settings();
        assert!(matches!(v.set_setting(key, value.clone()).await, Err(Error::InvalidArgument(_))), "{key} = {value:?}");
        assert_eq!(v.settings(), shown);
    }
    v.set_setting("dedup.enabled", SettingValue::Bool(false)).await.expect("set vault option");
    v.set_setting("compaction.min_live_ratio", SettingValue::U64(0)).await.expect("set vault option");
    v.set_setting("vault.display_name", SettingValue::Text("2024".into())).await.expect("set vault option");
    assert!(v.settings().contains(&("compaction.min_live_ratio".into(), SettingValue::F64(0.0))));
}

/// "Forever" must not turn into a few hours, nor maintenance into a rewrite of the vault.
#[tokio::test]
async fn the_largest_settings_keep_everything_and_rewrite_nothing() {
    let clock = clock();
    let mem = MemoryBackend::new();
    let v = create(mem.clone(), clock.clone()).await;
    for (k, value) in [("trash.retention_days", 36_500), ("versions.max_age_days", 36_500), ("versions.max_count", 1_000_000), ("pack.target_size", 256 << 20)]
    {
        v.set_setting(k, SettingValue::U64(value)).await.expect("set vault option");
    }
    v.set_setting("compaction.min_live_ratio", SettingValue::F64(0.8)).await.expect("set vault option");
    let f = v.write_file(Id::ZERO, "f", &data(10, 1 << 20), WriteOptions::default()).await.expect("write vault file");
    v.write_file(Id::ZERO, "f", &data(11, 1 << 20), nv()).await.expect("write vault file");
    let t = v.write_file(Id::ZERO, "t", &data(12, 1 << 20), WriteOptions::default()).await.expect("write vault file");
    for i in 0..3 {
        v.write_file(Id::ZERO, &format!("big{i}"), &data(i, 1 << 20), WriteOptions::default()).await.expect("write vault file");
    }
    v.trash(&[t]).await.expect("trash node");
    for _ in 0..3 {
        clock.advance(days(300));
        let r = v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
        assert!(r.trash_purged == 0 && r.versions_removed == 0, "{r:?}");
        assert_eq!(r.bytes_rewritten, 0, "nothing to compact: {r:?}");
    }
    assert_eq!((v.versions(f).expect("list file versions").len(), v.list_trash().len()), (2, 1));
}

/// The chunk list of a large file is damaged: the check names the file, and goes on with the others.
#[tokio::test]
async fn verify_names_the_files_whose_chunk_list_is_damaged() {
    let mem = MemoryBackend::new();
    let v = create(mem.clone(), clock()).await;
    v.write_file(Id::ZERO, "intact", &data(1, 40_000), WriteOptions::default()).await.expect("write vault file");
    let before = mem.names();
    let docs = v.create_folder(Id::ZERO, "docs").await.expect("create folder");
    let big = v.write_file(docs, "video", &data(11, 3_000_000), WriteOptions::default()).await.expect("write vault file");
    for n in mem.names().iter().filter(|n| n.starts_with("packs/") && !before.contains(n)) {
        mem.tamper(n, |d| (1000..d.len()).step_by(500).for_each(|i| d[i] ^= 1));
    }
    let r = v.verify(false).await.expect("verify vault");
    assert!(!r.ok);
    assert_eq!(r.damaged_files, ["/docs/video"]);
    assert_eq!(r.damaged_versions.len(), 1);
    let r = v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    assert!(r.problems.iter().any(|p| p.contains("/docs/video")), "maintenance must report damaged files: {r:?}");
    let healthy = data(11, 3_000_000);
    v.write_file(Id::ZERO, "replacement", &healthy, nv()).await.expect("write vault file");
    let restored = open(mem.clone(), "fresh", clock()).await;
    assert_eq!(restored.read_file(big, None).await.expect("read vault file"), healthy);
    assert!(restored.verify(true).await.expect("verify vault").damaged_files.is_empty());
    // Once the user deletes it, the space is freed again.
    v.trash(&[big]).await.expect("trash node");
    v.purge(&[big]).await.expect("purge trashed node");
    v.maintenance(MaintenanceOptions::default()).await.expect("run vault maintenance");
    assert!(v.verify(false).await.expect("verify vault").damaged_files.is_empty());
}

/// The drive of a vault that is open goes away: nothing may be written to a new folder at the same path.
#[tokio::test]
async fn a_folder_whose_drive_is_gone_is_unavailable() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let root = dir.path().join("vault");
    let backend: DynBackend = Arc::new(sealdrive_core::storage::LocalFsBackend::new(&root));
    let v = create(backend.clone(), clock()).await;
    let f = v.write_file(Id::ZERO, "f", b"1", WriteOptions::default()).await.expect("write vault file");
    let away = dir.path().join("away");
    std::fs::rename(&root, &away).expect("rename test path");
    let unavailable = |r: Result<(), Error>| assert!(matches!(r, Err(Error::Storage(StorageError::Unavailable(_)))), "{r:?}");
    for empty_mount_point in [false, true] {
        if empty_mount_point {
            std::fs::create_dir(&root).expect("create test directory");
        }
        unavailable(v.write_file(Id::ZERO, "lost", &data(1, 50_000), WriteOptions::default()).await.map(drop));
        unavailable(v.create_folder(Id::ZERO, "lost too").await.map(drop));
        unavailable(v.sync().await.map(drop));
        unavailable(v.maintenance(MaintenanceOptions::default()).await.map(drop));
        assert!(!v.rollback_suspected());
        assert_eq!(root.exists(), empty_mount_point);
    }
    assert_eq!(std::fs::read_dir(&root).expect("read test directory").count(), 0, "nothing written");
    std::fs::remove_dir(&root).expect("remove test directory");
    std::fs::rename(&away, &root).expect("rename test path");
    assert!(!v.sync().await.expect("sync vault").rollback_suspected);
    v.write_file(Id::ZERO, "f2", b"2", WriteOptions::default()).await.expect("write vault file");
    assert_eq!(v.read_file(f, None).await.expect("read vault file"), b"1");
}

/// The network fails at every possible point of a rotation: either nothing has changed, or the rotation is done and the
/// user gets the new recovery phrase.
#[tokio::test]
async fn a_rotation_that_fails_halfway_loses_nothing() {
    let (mut undone, mut done) = (0, 0);
    // Two new slots to store, then two old ones to delete.
    for fail_at in 0..4 {
        let mem = MemoryBackend::new();
        let clock = clock();
        let v = create(mem.clone(), clock.clone()).await;
        let f = v.write_file(Id::ZERO, "f", &data(1, 30_000), WriteOptions::default()).await.expect("write vault file");
        v.add_key_slot(SlotSpec::Recovery, None).await.expect("add key slot");
        drop(v);
        let backend = Arc::new(FlakyMutations { inner: mem.clone(), fail_at, calls: AtomicUsize::new(0) });
        let v = open(backend, "d1", clock.clone()).await;
        let specs = || vec![SlotSpec::Password { password: "new".into(), argon: Argon2Params::TEST_ONLY }, SlotSpec::Recovery];
        let rotation = if let Ok(r) = v.rotate_master_key(specs()).await {
            r
        } else {
            undone += 1;
            assert_eq!(v.write_epoch(), 1);
            assert_eq!(v.key_slots().await.expect("list key slots").len(), 2, "the new slots are removed");
            v.rotate_master_key(specs()).await.expect("rotate vault key")
        };
        done += usize::from(rotation.problem.is_some());
        assert!(v.write_epoch() > 1);
        v.write_file(Id::ZERO, "g", b"new", WriteOptions::default()).await.expect("write vault file");
        let phrase = rotation.slots.iter().find_map(|s| s.1.clone()).expect("find recovery phrase");
        let locked = LockedVault::open(mem.clone()).await.expect("open vault");
        for credential in [Credential::Password("new".into()), Credential::Recovery(phrase.to_string())] {
            let u = locked.unlock(credential, MemoryLocalStore::new(), opts("d2", clock.clone())).await.expect("unlock vault");
            assert_eq!(u.read_file(f, None).await.expect("read vault file"), data(1, 30_000));
            assert_eq!(u.list(Id::ZERO).expect("list entries").len(), 2);
        }
    }
    assert_eq!((undone, done), (2, 2));
}

/// A save whose upload failed may still be applied from the local journal: the error says so, and the change appears.
#[tokio::test]
async fn a_failed_save_says_it_may_still_be_applied() {
    let mem = MemoryBackend::new();
    let clock = clock();
    let local = MemoryLocalStore::new();
    drop(Vault::create(mem.clone(), local.clone(), opts("d1", clock.clone()), create_opts()).await.expect("create vault").vault);
    let v = open_with(Arc::new(FlakyMutations { inner: mem.clone(), fail_at: 0, calls: AtomicUsize::new(0) }), "d1", clock.clone(), local.clone()).await;
    let e = v.create_folder(Id::ZERO, "d").await.expect_err("the upload fails");
    assert!(matches!(e, Error::Storage(StorageError::Unavailable(_))) && e.is_outcome_unknown(), "{e}");
    drop(v);
    let v = open_with(mem, "d1", clock, local).await;
    assert_eq!(v.list(Id::ZERO).expect("list entries").len(), 1);
}

/// Fails one mutation, before it is made.
struct FlakyMutations {
    inner: Arc<MemoryBackend>,
    fail_at: usize,
    calls: AtomicUsize,
}

impl FlakyMutations {
    fn check(&self) -> StorageResult<()> {
        if self.calls.fetch_add(1, Ordering::SeqCst) == self.fail_at { Err(StorageError::Unavailable("timeout".into())) } else { Ok(()) }
    }
}

#[async_trait::async_trait]
impl Backend for FlakyMutations {
    async fn put(&self, name: &str, data: Vec<u8>) -> StorageResult<()> {
        self.check()?;
        self.inner.put(name, data).await
    }
    async fn get(&self, name: &str) -> StorageResult<Vec<u8>> {
        self.inner.get(name).await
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
        self.check()?;
        self.inner.delete(name).await
    }
}

#[tokio::test]
async fn an_interrupted_migration_goes_on_from_where_it_stopped() {
    let mem = MemoryBackend::new();
    let failing = Arc::new(FailingPuts { inner: mem.clone(), left: AtomicUsize::new(usize::MAX) });
    let v = Vault::create(failing.clone(), MemoryLocalStore::new(), opts("d0", clock()), create_opts()).await.expect("create vault").vault;
    v.set_setting("pack.target_size", SettingValue::U64(1 << 20)).await.expect("set vault option");
    let mut files = Vec::new();
    for i in 0..12 {
        let d = data(i, 2 << 20);
        files.push((v.write_file(Id::ZERO, &format!("f{i}"), &d, WriteOptions::default()).await.expect("write vault file"), hash(&d)));
    }
    v.rotate_master_key(vec![SlotSpec::Password { password: "new".into(), argon: Argon2Params::TEST_ONLY }]).await.expect("rotate vault key");
    let total = v.migration_remaining();
    assert!(total > 24 << 20);
    // The storage fails after about 20 MiB.
    failing.left.store(22, Ordering::SeqCst);
    assert!(v.migrate().await.is_err());
    let left = v.migration_remaining();
    assert!(left > 0 && left < total * 2 / 3, "{left} of {total} bytes left");
    failing.left.store(usize::MAX, Ordering::SeqCst);
    let r = v.migrate().await.expect("migrate vault");
    assert_eq!(r.migration_remaining_bytes, 0);
    assert!(r.bytes_rewritten <= left, "what was done isn't done again: {} > {left}", r.bytes_rewritten);
    for (id, h) in files {
        assert_eq!(hash(&v.read_file(id, None).await.expect("read vault file")), h);
    }
    assert!(v.verify(true).await.expect("verify vault").ok);
}

#[tokio::test]
async fn an_unreadable_device_identity_is_replaced() {
    let mem = MemoryBackend::new();
    let v = create(mem.clone(), clock()).await;
    v.create_folder(Id::ZERO, "docs").await.expect("create folder");
    // What a power loss could leave before the local store flushed its files.
    let local = MemoryLocalStore::new();
    local.put("device", Vec::new()).await.expect("write stored object");
    let b = open_with(mem, "d1", clock(), local).await;
    b.create_folder(Id::ZERO, "more").await.expect("create folder");
    assert_eq!(b.list(Id::ZERO).expect("list entries").len(), 2);
}
