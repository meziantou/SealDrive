//! End-to-end tests: real `sealdrive` processes, alone and concurrently, on a local folder.
#![expect(
    clippy::expect_used,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    reason = "test code: fails loudly on unexpected values; short names and literals as in the scenarios"
)]

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};

use serde_json::Value;

const PW: &str = "e2e password";

#[derive(Clone)]
struct Client {
    vault: PathBuf,
    state: PathBuf,
    name: String,
    offset_days: u64,
    password: String,
}

impl Client {
    fn new(vault: PathBuf, root: &Path, name: &str) -> Self {
        Self { vault, state: root.join(format!("state-{name}")), name: name.into(), offset_days: 0, password: PW.into() }
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_sealdrive"));
        c.env_clear();
        // What a process needs to run at all: PATH, and on Windows SystemRoot (without it, opening a socket fails with
        // WSAEPROVIDERFAILEDINIT) and the temp directory.
        for keep in ["PATH", "SystemRoot", "SYSTEMROOT", "TEMP", "TMP"] {
            if let Some(v) = std::env::var_os(keep) {
                c.env(keep, v);
            }
        }
        c.env("SEALDRIVE_VAULT", &self.vault)
            .env("SEALDRIVE_PASSWORD", &self.password)
            .env("SEALDRIVE_INSECURE_TEST_KDF", "1")
            .env("SEALDRIVE_STATE_DIR", &self.state)
            .env("SEALDRIVE_DEVICE_NAME", &self.name)
            .env("SEALDRIVE_TEST_CLOCK_OFFSET_DAYS", self.offset_days.to_string());
        c.args(args);
        c
    }

    fn run(&self, args: &[&str]) -> Output {
        self.command(args).output().expect("run test process")
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.run(args);
        assert!(o.status.success(), "{} {:?} failed: {}", self.name, args, String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).expect("CLI output is UTF-8")
    }

    fn json(&self, args: &[&str]) -> Value {
        let mut a = vec!["--format", "json"];
        a.extend_from_slice(args);
        serde_json::from_str(&self.ok(&a)).expect("decode JSON output")
    }

    fn spawn(&self, args: &[&str]) -> Child {
        self.command(args).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("spawn test process")
    }

    fn tree(&self) -> Vec<String> {
        self.json(&["tree"]).as_array().expect("JSON array").iter().map(|l| format!("{} {}", l["path"].as_str().expect("JSON string"), l["size"])).collect()
    }
}

fn wait_ok(children: Vec<Child>) {
    for c in children {
        let o = c.wait_with_output().expect("wait for test process output");
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    }
}

fn write_tree(root: &Path, seed: u8) {
    std::fs::create_dir_all(root.join("docs/deep/er")).expect("create test directories");
    std::fs::write(root.join("docs/readme.md"), format!("# hello {seed}\n")).expect("write test file");
    std::fs::write(root.join("docs/deep/er/empty"), b"").expect("write test file");
    let big: Vec<u8> = (0..3_500_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8 ^ seed).collect();
    std::fs::write(root.join("docs/deep/big.bin"), big).expect("write test file");
    std::fs::write(root.join("unicode é 文件.txt"), "naïve").expect("write test file");
}

fn diff_dirs(a: &Path, b: &Path) {
    let mut ea: Vec<_> = std::fs::read_dir(a).expect("read test directory").map(|e| e.expect("read directory entry").file_name()).collect();
    let mut eb: Vec<_> = std::fs::read_dir(b).expect("read test directory").map(|e| e.expect("read directory entry").file_name()).collect();
    ea.sort();
    eb.sort();
    assert_eq!(ea, eb, "{} vs {}", a.display(), b.display());
    for n in ea {
        let (pa, pb) = (a.join(&n), b.join(&n));
        if pa.is_dir() {
            diff_dirs(&pa, &pb);
        } else {
            assert!(std::fs::read(&pa).expect("read test file") == std::fs::read(&pb).expect("read test file"), "{} differs", pa.display());
        }
    }
}

#[test]
fn local_folder_round_trip_and_two_devices() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let vault = tmp.path().join("vault");
    let a = Client::new(vault.clone(), tmp.path(), "laptop");
    let b = Client::new(vault, tmp.path(), "desktop");
    let created = a.json(&["create", "--name", "E2E", "--recovery-key", "--label", "e2e label"]);
    let recovery = created["recovery_key"].as_str().expect("JSON string").to_string();
    let src = tmp.path().join("src");
    write_tree(&src, 1);
    a.ok(&["put", src.join("docs").to_str().expect("test path is UTF-8"), src.join("unicode é 文件.txt").to_str().expect("test path is UTF-8"), "/"]);
    // A second device downloads everything identically.
    let out = tmp.path().join("out");
    b.ok(&["get", "/docs", out.join("docs").to_str().expect("test path is UTF-8")]);
    b.ok(&["get", "/unicode é 文件.txt", out.join("unicode é 文件.txt").to_str().expect("test path is UTF-8")]);
    diff_dirs(&src, &out);
    // Edit on B, history visible on A.
    let edited = tmp.path().join("readme.md");
    std::fs::write(&edited, "# edited by desktop\n").expect("write test file");
    b.ok(&["put", "--on-conflict", "new-version", edited.to_str().expect("test path is UTF-8"), "/docs"]);
    assert_eq!(a.ok(&["cat", "/docs/readme.md"]), "# edited by desktop\n");
    let versions = a.json(&["versions", "/docs/readme.md"]);
    assert_eq!(versions.as_array().expect("JSON array").len(), 2);
    let old = versions[1]["id"].as_str().expect("JSON string");
    assert_eq!(a.ok(&["cat", "--version", old, "/docs/readme.md"]), "# hello 1\n");
    // Trash and restore across devices.
    a.ok(&["rm", "/docs/deep"]);
    assert_ne!(b.run(&["cat", "/docs/deep/er/empty"]).status.code(), Some(0));
    assert_eq!(b.json(&["trash", "ls"]).as_array().expect("JSON array").len(), 1);
    b.ok(&["trash", "restore", "/docs/deep"]);
    assert_eq!(a.ok(&["cat", "/docs/deep/er/empty"]), "");
    // Rename/move/copy/search.
    a.ok(&["mv", "/docs/readme.md", "/README.md"]);
    a.ok(&["cp", "/docs", "/docs-copy"]);
    assert_eq!(b.json(&["search", "readme"]).as_array().expect("JSON array").len(), 1);
    assert_eq!(b.json(&["search", "BIG"]).as_array().expect("JSON array").len(), 2);
    // Public label without unlocking; recovery key unlock; wrong password fails cleanly.
    let mut nopw = a.clone();
    nopw.password = "wrong".into();
    assert_eq!(nopw.ok(&["label", "show"]).trim(), "e2e label");
    let o = nopw.run(&["ls"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("wrong password"), "{}", String::from_utf8_lossy(&o.stderr));
    let o = nopw.command(&["ls", "/"]).env("SEALDRIVE_RECOVERY_KEY", &recovery).output().expect("run test process");
    assert!(o.status.success());
    assert!(a.ok(&["verify", "--full"]).contains("OK"));
    assert_eq!(a.tree(), b.tree());
    // Nothing readable on disk.
    let names: Vec<String> = walk(&tmp.path().join("vault"));
    for n in &names {
        assert!(!n.contains("readme") && !n.contains("docs") && !n.contains("big"), "{n}");
        let bytes = std::fs::read(n).expect("read test file");
        assert!(!String::from_utf8_lossy(&bytes).contains("hello 1"), "{n} leaks content");
    }
}

fn walk(p: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(p).expect("read test directory").flatten() {
        if e.path().is_dir() {
            out.extend(walk(&e.path()));
        } else {
            out.push(e.path().to_string_lossy().into_owned());
        }
    }
    out
}

#[test]
fn verification_of_an_incomplete_backup_never_prints_ok() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let vault = tmp.path().join("vault");
    let c = Client::new(vault.clone(), tmp.path(), "a");
    c.ok(&["create", "--name", "Backup"]);
    let index = walk(&vault.join("packs"));
    c.ok(&["mkdir", "/docs"]);
    c.ok(&["checkpoint", "--force"]);
    // The current checkpoint still works, but not the one needed for fallback.
    std::fs::remove_file(&index[0]).expect("remove test file");
    let output = c.run(&["verify", "--full"]);
    assert_eq!(output.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("INCOMPLETE"));
    let output = c.run(&["--format", "json", "verify"]);
    assert_eq!(output.status.code(), Some(3));
    let report: Value = serde_json::from_slice(&output.stdout).expect("decode CLI report");
    assert_eq!(report["ok"], false);
    assert_eq!(report["incomplete"], true);
    assert_eq!(report["unreadable_checkpoints"], 1);
}

#[test]
fn skip_is_not_an_upload_and_exports_use_the_selected_versions_timestamp() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Transfers"]);
    let src = tmp.path().join("notes");
    let dest = tmp.path().join("out");
    let modified = std::time::UNIX_EPOCH - std::time::Duration::from_secs(3600);
    std::fs::write(&src, "old").expect("write test file");
    std::fs::File::options().write(true).open(&src).expect("open test file").set_modified(modified).expect("set file modification time");
    c.ok(&["put", src.to_str().expect("test path is UTF-8"), "/"]);
    std::fs::write(&src, "new").expect("write test file");
    let r = c.json(&["put", "--on-conflict", "skip", src.to_str().expect("test path is UTF-8"), "/"]);
    assert_eq!(r["files"], 0);
    assert_eq!(r["skipped"], 1);
    assert_eq!(c.ok(&["cat", "/notes"]), "old");
    c.ok(&["put", "--on-conflict", "new-version", src.to_str().expect("test path is UTF-8"), "/"]);
    let versions = c.json(&["versions", "/notes"]);
    c.ok(&["get", "--version", versions[1]["id"].as_str().expect("JSON string"), "/notes", dest.to_str().expect("test path is UTF-8")]);
    assert_eq!(std::fs::metadata(dest).expect("read test file metadata").modified().expect("read file modification time"), modified);
}

#[test]
fn many_processes_write_the_same_folder_concurrently() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let vault = tmp.path().join("vault");
    let first = Client::new(vault.clone(), tmp.path(), "c0");
    first.ok(&["create", "--name", "Concurrent"]);
    first.ok(&["mkdir", "/shared"]);
    let clients: Vec<Client> = (0..6).map(|i| Client::new(vault.clone(), tmp.path(), &format!("c{i}"))).collect();
    for round in 0..3 {
        let mut children = Vec::new();
        for (i, c) in clients.iter().enumerate() {
            let f = tmp.path().join(format!("src-{i}-{round}"));
            std::fs::create_dir_all(&f).expect("create test directories");
            std::fs::write(f.join(format!("file-{i}-{round}.txt")), format!("from {i} round {round}")).expect("write test file");
            std::fs::write(f.join("same-name.txt"), format!("{i}/{round}")).expect("write test file");
            children.push(c.spawn(&[
                "put",
                "--on-conflict",
                "new-version",
                f.join(format!("file-{i}-{round}.txt")).to_str().expect("test path is UTF-8"),
                f.join("same-name.txt").to_str().expect("test path is UTF-8"),
                "/shared",
            ]));
            if round == 1 && i % 2 == 0 {
                children.push(c.spawn(&["checkpoint", "--force"]));
            }
        }
        wait_ok(children);
    }
    let trees: Vec<Vec<String>> = clients.iter().map(Client::tree).collect();
    for t in &trees[1..] {
        assert_eq!(t, &trees[0]);
    }
    let files = trees[0].iter().filter(|l| l.contains("/shared/file-")).count();
    assert_eq!(files, 18, "{:?}", trees[0]);
    // Every process created "same-name.txt" at least once without seeing the others. Name conflicts are
    // renamed deterministically and every write is kept as a node or a version.
    let same: Vec<&String> = trees[0].iter().filter(|l| l.contains("same-name")).collect();
    assert!(!same.is_empty());
    let mut versions = 0;
    for l in &same {
        let path = l.rsplit_once(' ').expect("tree line contains a size").0;
        versions += first.json(&["versions", path]).as_array().expect("JSON array").len();
    }
    assert_eq!(versions, 18, "every write is kept");
    assert!(first.ok(&["verify", "--full"]).contains("OK"));
}

/// Commands of one device share its identity, clock and journal: they must not disturb each other.
#[test]
fn commands_started_together_on_one_device_all_succeed() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "one");
    c.ok(&["create", "--name", "One device"]);
    for round in 0..4 {
        let mut children = Vec::new();
        for i in 0..6 {
            let f = tmp.path().join(format!("f-{round}-{i}"));
            std::fs::write(&f, format!("content {round} {i}")).expect("write test file");
            children.push(c.spawn(&["put", f.to_str().expect("test path is UTF-8"), "/"]));
            children.push(c.spawn(&["ls", "/"]));
        }
        wait_ok(children);
    }
    assert_eq!(c.tree().len(), 24, "{:?}", c.tree());
    assert_eq!(c.json(&["devices"]).as_array().expect("JSON array").len(), 1);
}

#[test]
fn get_puts_files_into_folders_and_leaves_nothing_behind_when_it_fails() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Get"]);
    // Random enough to be stored in several packs, so that one can be damaged.
    let mut x = 1u32;
    let big: Vec<u8> = (0..70 << 20)
        .map(|_| {
            x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (x >> 24) as u8
        })
        .collect();
    std::fs::write(tmp.path().join("report.pdf"), &big).expect("write test file");
    c.ok(&["put", tmp.path().join("report.pdf").to_str().expect("test path is UTF-8"), "/"]);
    let out = tmp.path().join("Downloads.dir");
    std::fs::create_dir(&out).expect("create test directory");
    c.ok(&["get", "/report.pdf", out.to_str().expect("test path is UTF-8")]);
    assert!(std::fs::read(out.join("report.pdf")).expect("read test file") == big);

    // The pack that holds the end of the file disappears: the download fails half way.
    let packs = walk(&tmp.path().join("vault").join("packs"));
    let newest = packs
        .iter()
        .filter(|p| std::fs::metadata(p).expect("read test file metadata").len() > 1 << 20)
        .max_by_key(|p| std::fs::metadata(p).expect("read test file metadata").modified().expect("read file modification time"));
    std::fs::remove_file(newest.expect("latest checkpoint exists")).expect("remove test file");
    let before = (walk(&out), std::fs::read_dir(tmp.path()).expect("read test directory").count());
    for dest in [out.clone(), out.join("copy.pdf"), tmp.path().join("other")] {
        assert!(!c.run(&["get", "--overwrite", "/report.pdf", dest.to_str().expect("test path is UTF-8")]).status.success());
    }
    assert_eq!((walk(&out), std::fs::read_dir(tmp.path()).expect("read test directory").count()), before, "no decrypted data left");
    assert!(std::fs::read(out.join("report.pdf")).expect("read test file") == big, "a failed --overwrite keeps the old file");
}

#[test]
fn get_never_replaces_local_files_without_overwrite() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Overwrite"]);
    let src = tmp.path().join("src");
    std::fs::create_dir_all(src.join("sub")).expect("create test directories");
    std::fs::write(src.join("a.txt"), "vault a").expect("write test file");
    std::fs::write(src.join("sub/b.txt"), "vault b").expect("write test file");
    c.ok(&["put", src.to_str().expect("test path is UTF-8"), "/"]);

    let file = tmp.path().join("a.txt");
    std::fs::write(&file, "mine").expect("write test file");
    let o = c.run(&["get", "/src/a.txt", file.to_str().expect("test path is UTF-8")]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("already exists"), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(std::fs::read_to_string(&file).expect("read test file as text"), "mine");
    // Into a folder, under the file's own name: the same rule.
    assert!(!c.run(&["get", "/src/a.txt", tmp.path().to_str().expect("test path is UTF-8")]).status.success());
    assert_eq!(std::fs::read_to_string(&file).expect("read test file as text"), "mine");
    c.ok(&["get", "-f", "/src/a.txt", file.to_str().expect("test path is UTF-8")]);
    assert_eq!(std::fs::read_to_string(&file).expect("read test file as text"), "vault a");

    // A folder merges into an existing one, but the files already there are reported and kept.
    let out = tmp.path().join("out");
    std::fs::create_dir_all(out.join("sub")).expect("create test directories");
    std::fs::write(out.join("sub/b.txt"), "mine").expect("write test file");
    let o = c.run(&["get", "/src", out.to_str().expect("test path is UTF-8")]);
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(!o.status.success());
    assert!(err.contains("/src/sub/b.txt") && err.contains("already exists") && err.contains("1 item(s) could not be exported, 1 file(s) were"), "{err}");
    assert_eq!(std::fs::read_to_string(out.join("sub/b.txt")).expect("read test file as text"), "mine");
    assert_eq!(std::fs::read_to_string(out.join("a.txt")).expect("read test file as text"), "vault a");
    c.ok(&["get", "--overwrite", "/src", out.to_str().expect("test path is UTF-8")]);
    assert_eq!(std::fs::read_to_string(out.join("sub/b.txt")).expect("read test file as text"), "vault b");
    assert_eq!(walk(&out).len(), 2, "no temporary file left");
}

#[cfg(unix)]
#[test]
fn put_refuses_pipes_and_devices() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Special"]);
    let src = tmp.path().join("src");
    std::fs::create_dir(&src).expect("create test directory");
    std::fs::write(src.join("a.txt"), "a").expect("write test file");
    let fifo = src.join("pipe");
    if !Command::new("mkfifo").arg(&fifo).status().is_ok_and(|s| s.success()) {
        return;
    }
    // Reading them would never end.
    let o = c.run(&["put", fifo.to_str().expect("test path is UTF-8"), "/"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("not a regular file"), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!c.run(&["put", "/dev/zero", "/"]).status.success());
    let r = c.json(&["put", src.to_str().expect("test path is UTF-8"), "/"]);
    assert_eq!((r["files"].as_u64(), r["skipped"].as_u64()), (Some(1), Some(1)));
    assert_eq!(c.ok(&["cat", "/src/a.txt"]), "a");
}

#[test]
fn a_file_that_fails_does_not_stop_the_others() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Partial"]);
    let packs = tmp.path().join("vault").join("packs");
    let src = tmp.path().join("src");
    std::fs::create_dir_all(src.join("sub")).expect("create test directories");
    std::fs::write(src.join("a.txt"), "a").expect("write test file");
    // The CLI writes the packs of a folder file by file: remember the ones of the file to damage.
    c.ok(&["put", src.to_str().expect("test path is UTF-8"), "/"]);
    let before = walk(&packs);
    std::fs::write(tmp.path().join("damaged.bin"), vec![7u8; 100_000]).expect("write test file");
    c.ok(&["put", tmp.path().join("damaged.bin").to_str().expect("test path is UTF-8"), "/src/sub"]);
    let damaged: Vec<_> = walk(&packs).into_iter().filter(|p| !before.contains(p)).collect();
    std::fs::write(tmp.path().join("z.txt"), "z").expect("write test file");
    c.ok(&["put", tmp.path().join("z.txt").to_str().expect("test path is UTF-8"), "/src"]);
    c.ok(&["put", tmp.path().join("z.txt").to_str().expect("test path is UTF-8"), "/src/sub"]);
    assert!(!damaged.is_empty());
    for p in &damaged {
        std::fs::write(p, vec![0u8; std::fs::metadata(p).expect("read test file metadata").len() as usize]).expect("write test file");
    }
    let out = tmp.path().join("out");
    let o = c.run(&["get", "/src", out.to_str().expect("test path is UTF-8")]);
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(!o.status.success());
    assert!(err.contains("/src/sub/damaged.bin") && err.contains("1 item(s) could not be exported, 3 file(s) were"), "{err}");
    assert_eq!(std::fs::read_to_string(out.join("a.txt")).expect("read test file as text"), "a");
    assert_eq!(std::fs::read_to_string(out.join("z.txt")).expect("read test file as text"), "z");
    assert_eq!(std::fs::read_to_string(out.join("sub/z.txt")).expect("read test file as text"), "z");
    assert!(!out.join("sub/damaged.bin").exists());

    // The other way round: a local file that can't be read.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let up = tmp.path().join("up");
        std::fs::create_dir(&up).expect("create test directory");
        for f in ["1", "2", "3"] {
            std::fs::write(up.join(f), f).expect("write test file");
        }
        std::fs::set_permissions(up.join("2"), std::fs::Permissions::from_mode(0o0)).expect("set test permissions");
        if std::fs::read(up.join("2")).is_err() {
            let o = c.run(&["--format", "json", "put", up.to_str().expect("test path is UTF-8"), "/"]);
            assert!(!o.status.success());
            let r: Value = serde_json::from_slice(&o.stdout).expect("decode CLI report");
            assert_eq!((r["files"].as_u64(), r["failed"].as_array().expect("JSON array").len()), (Some(2), 1));
            assert_eq!(c.tree().iter().filter(|l| l.starts_with("/up/")).count(), 2);
        }
    }
}

#[cfg(unix)]
#[test]
fn put_does_not_follow_links_to_folders() {
    use std::os::unix::fs::symlink;
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Links"]);
    let src = tmp.path().join("project");
    std::fs::create_dir_all(src.join("sub")).expect("create test directories");
    std::fs::write(src.join("file"), "content").expect("write test file");
    symlink("..", src.join("sub/current")).expect("create test symlink");
    symlink("missing", src.join("broken")).expect("create test symlink");
    symlink("file", src.join("alias")).expect("create test symlink");
    let o = c.run(&["put", src.to_str().expect("test path is UTF-8"), "/"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(c.tree(), ["/project null", "/project/alias 7", "/project/file 7", "/project/sub null"]);
    assert_eq!(String::from_utf8_lossy(&o.stderr).matches("skipped").count(), 2);
    // A link given by the user is what they want to upload.
    symlink("project", tmp.path().join("link")).expect("create test symlink");
    c.ok(&["put", tmp.path().join("link").to_str().expect("test path is UTF-8"), "/"]);
    assert!(c.tree().contains(&"/link/file 7".to_string()));
}

#[test]
fn mv_changes_only_the_case_of_a_name() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Case"]);
    std::fs::write(tmp.path().join("readme.txt"), "x").expect("write test file");
    c.ok(&["mkdir", "/docs"]);
    c.ok(&["put", tmp.path().join("readme.txt").to_str().expect("test path is UTF-8"), "/docs"]);
    c.ok(&["mv", "/docs/readme.txt", "/docs/README.txt"]);
    c.ok(&["mv", "/docs", "/Docs"]);
    assert_eq!(c.tree(), ["/Docs null", "/Docs/README.txt 1"]);
    // Another item is still in the way.
    c.ok(&["put", tmp.path().join("readme.txt").to_str().expect("test path is UTF-8"), "/"]);
    assert!(!c.run(&["mv", "/readme.txt", "/docs/readme.txt"]).status.success());
}

/// Copies the files that `to` doesn't have, like a sync service.
fn copy_missing(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("create test directories");
    for e in std::fs::read_dir(from).expect("read test directory") {
        let e = e.expect("read directory entry");
        let dest = to.join(e.file_name());
        if e.file_type().expect("read entry type").is_dir() {
            copy_missing(&e.path(), &dest);
        } else if !dest.exists() {
            std::fs::copy(e.path(), dest).expect("copy test file");
        }
    }
}

#[test]
fn concurrent_edits_of_the_same_file_produce_a_resolvable_conflict() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let vault = tmp.path().join("vault");
    let a = Client::new(vault.clone(), tmp.path(), "alice");
    let b = Client::new(vault, tmp.path(), "bob");
    a.ok(&["create", "--name", "Conflicts"]);
    let f = tmp.path().join("notes.txt");
    std::fs::write(&f, "base").expect("write test file");
    a.ok(&["put", f.to_str().expect("test path is UTF-8"), "/"]);
    b.ok(&["sync"]);
    // Both edit from the same base, in a folder that a sync service copies from one computer to the other: neither sees
    // the other's edit, whichever comes first.
    let other_folder = tmp.path().join("vault of bob");
    copy_missing(&tmp.path().join("vault"), &other_folder);
    let bob_away = Client::new(other_folder.clone(), tmp.path(), "bob");
    let fa = tmp.path().join("a/notes.txt");
    let fb = tmp.path().join("b/notes.txt");
    std::fs::create_dir_all(fa.parent().expect("test path has a parent")).expect("create test directories");
    std::fs::create_dir_all(fb.parent().expect("test path has a parent")).expect("create test directories");
    std::fs::write(&fa, "alice's text").expect("write test file");
    std::fs::write(&fb, "bob's text").expect("write test file");
    wait_ok(vec![
        a.spawn(&["put", "--on-conflict", "new-version", fa.to_str().expect("test path is UTF-8"), "/"]),
        bob_away.spawn(&["put", "--on-conflict", "new-version", fb.to_str().expect("test path is UTF-8"), "/"]),
    ]);
    copy_missing(&other_folder, &tmp.path().join("vault"));
    let v = a.json(&["versions", "/notes.txt"]);
    let conflicts: Vec<&Value> = v.as_array().expect("JSON array").iter().filter(|x| x["conflict"] == true).collect();
    assert_eq!(conflicts.len(), 1, "{v}");
    let tree = a.json(&["tree"]);
    assert!(tree[0]["flags"].as_u64().expect("JSON unsigned integer") & 8 != 0, "conflict flag");
    let keep = conflicts[0]["id"].as_str().expect("JSON string");
    let kept_text = a.ok(&["cat", "--version", keep, "/notes.txt"]);
    assert_eq!(b.json(&["stat", "/notes.txt"])[0]["flag_names"][0], "version_conflict");
    assert_eq!(b.json(&["resolve", "/notes.txt", "--keep", keep])["version"], keep);
    assert_eq!(a.ok(&["cat", "/notes.txt"]), kept_text);
    assert_eq!(a.json(&["tree"])[0]["flags"].as_u64().expect("JSON unsigned integer") & 8, 0);
}

#[test]
fn killed_upload_leaves_the_vault_consistent_and_gc_cleans_up() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let vault = tmp.path().join("vault");
    let a = Client::new(vault, tmp.path(), "a");
    a.ok(&["create", "--name", "Crash", "--grace-days", "7"]);
    let f = tmp.path().join("ok.txt");
    std::fs::write(&f, "kept").expect("write test file");
    a.ok(&["put", f.to_str().expect("test path is UTF-8"), "/"]);
    let big = tmp.path().join("huge.bin");
    let mut x = 88_172_645_463_325_252_u64;
    let data: Vec<u8> = (0..80_000_000u32)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as u8
        })
        .collect();
    std::fs::write(&big, data).expect("write test file");
    // The process aborts (like a crash or power loss) on its third object write: two packs are stored,
    // the transaction log is never written.
    let o = a.command(&["put", big.to_str().expect("test path is UTF-8"), "/"]).env("SEALDRIVE_TEST_CRASH_AFTER_PUTS", "2").output().expect("run test process");
    assert!(!o.status.success());
    // A second, real SIGKILL in the middle of an upload.
    let killed = tmp.path().join("killed.bin");
    std::fs::hard_link(&big, &killed).expect("link test file");
    let mut child = a.spawn(&["put", killed.to_str().expect("test path is UTF-8"), "/"]);
    std::thread::sleep(std::time::Duration::from_millis(150));
    let _ = child.kill();
    let _ = child.wait();
    let tree = a.tree();
    assert!(tree.iter().all(|l| !l.contains("huge")), "partial upload must be invisible: {tree:?}");
    assert!(tree.iter().all(|l| !l.contains("killed") || l.contains("80000000")), "{tree:?}");
    assert_eq!(a.ok(&["cat", "/ok.txt"]), "kept");
    assert!(a.ok(&["verify", "--full"]).contains("OK"));
    let bytes = |p: &Path| walk(p).iter().map(|f| std::fs::metadata(f).expect("read test file metadata").len()).sum::<u64>();
    let before = bytes(&tmp.path().join("vault/packs"));
    let r = a.json(&["maintenance"]);
    assert!(r["orphans_recorded"].as_u64().expect("JSON unsigned integer") >= 1, "{r}");
    let mut later = a;
    // Used every day: a longer absence counts for one day.
    for day in 1..8 {
        later.offset_days = day;
        later.ok(&["ls"]);
    }
    later.offset_days = 8;
    let r = later.json(&["maintenance"]);
    assert!(r["orphans_deleted"].as_u64().expect("JSON unsigned integer") >= 1, "{r}");
    let after = bytes(&tmp.path().join("vault/packs"));
    assert!(after < before / 2, "orphan packs removed: {before} -> {after}");
    assert!(later.ok(&["verify", "--full"]).contains("OK"));
    // Stale temp files of the killed process are ignored by listings.
    assert_eq!(later.ok(&["cat", "/ok.txt"]), "kept");
}

#[test]
fn trash_gc_and_key_rotation_through_the_cli() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let root = tmp.path().join("vault");
    let a = Client::new(root.clone(), tmp.path(), "a");
    a.ok(&["create", "--name", "GC", "--grace-days", "7"]);
    let src = tmp.path().join("src");
    write_tree(&src, 3);
    a.ok(&["put", src.join("docs").to_str().expect("test path is UTF-8"), "/"]);
    let size = |p: &Path| walk(p).iter().map(|f| std::fs::metadata(f).expect("read test file metadata").len()).sum::<u64>();
    let full = size(&root);
    a.ok(&["rm", "/docs/deep"]);
    a.ok(&["trash", "empty"]);
    let mut t = a;
    for day in 1..=24 {
        t.offset_days = day;
        t.ok(&["maintenance"]);
    }
    assert!(size(&root) < full / 2, "{} vs {}", size(&root), full);
    assert_eq!(t.ok(&["cat", "/docs/readme.md"]), "# hello 3\n");
    // Rotate the master key: old password stops working, data is re-encrypted.
    let o = t.command(&["--format", "json", "rotate-key"]).env("SEALDRIVE_NEW_PASSWORD", "new password").output().expect("run test process");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!t.run(&["ls"]).status.success());
    let mut n = t;
    n.password = "new password".into();
    assert_eq!(n.ok(&["cat", "/docs/readme.md"]), "# hello 3\n");
    for day in 25..=48 {
        n.offset_days = day;
        n.ok(&["maintenance"]);
    }
    assert!(n.ok(&["verify", "--full"]).contains("OK"));
    assert_eq!(n.json(&["stats"])["migration_remaining_bytes"], 0);
    assert!(n.json(&["stats"])["write_epoch"].as_u64().is_some_and(|epoch| epoch > 1));
}

/// Scripts see that something is wrong, and the rest of the maintenance is done.
#[test]
fn maintenance_reports_what_it_left_out_because_of_a_damaged_file() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let root = tmp.path().join("vault");
    let a = Client::new(root.clone(), tmp.path(), "a");
    a.ok(&["create", "--name", "Damaged"]);
    let put = |name: &str| {
        let (file, before) = (tmp.path().join(name), walk(&root.join("packs")));
        std::fs::write(&file, name.repeat(1000)).expect("write test file");
        a.ok(&["put", file.to_str().expect("test path is UTF-8"), "/"]);
        walk(&root.join("packs")).into_iter().find(|p| !before.contains(p)).expect("find stored pack")
    };
    put("intact");
    let pack = put("damaged");
    let mut content = std::fs::read(&pack).expect("read pack");
    content[60] ^= 1;
    std::fs::write(&pack, content).expect("damage pack");
    // Everything is encrypted again with the new key, except what can't be read.
    let o = a.command(&["rotate-key"]).env("SEALDRIVE_NEW_PASSWORD", "new password").output().expect("run test process");
    assert!(o.status.success() && String::from_utf8_lossy(&o.stderr).contains("damaged"), "{o:?}");
    let mut n = a;
    n.password = "new password".into();
    let o = n.run(&["--format", "json", "maintenance"]);
    let report: Value = serde_json::from_slice(&o.stdout).expect("the report is printed too");
    assert!(report["problems"][0].as_str().is_some_and(|p| p.contains("damaged")), "{report}");
    assert_eq!(failure(&n, &["maintenance"]), (Some(1), "partial".into()));
    assert_eq!(n.ok(&["cat", "/intact"]), "intact".repeat(1000));
    // Until the user deletes the file.
    n.ok(&["rm", "/damaged"]);
    n.ok(&["trash", "empty"]);
    n.ok(&["maintenance"]);
}

#[test]
fn changing_or_removing_an_unlock_method_revokes_it_only_with_rotate() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let root = tmp.path().join("vault");
    let a = Client::new(root.clone(), tmp.path(), "a");
    a.ok(&["create", "--name", "Revoke"]);
    a.ok(&["mkdir", "/before"]);
    let kept = tmp.path().join("kept-keys");
    copy_tree(&root.join("keys"), &kept);
    // The provider kept the old key file: what it unlocks.
    let with = |password: &str, name: &str| {
        copy_missing(&kept, &root.join("keys"));
        let mut c = Client::new(root.clone(), tmp.path(), name);
        c.password = password.into();
        c
    };

    let o = a.command(&["slots", "passwd"]).env("SEALDRIVE_NEW_PASSWORD", "second password").output().expect("run test process");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("--rotate"), "{}", String::from_utf8_lossy(&o.stderr));
    with(PW, "old-1").ok(&["mkdir", "/still-works"]);

    let mut b = a;
    b.password = "second password".into();
    let o = b
        .command(&["--format", "json", "slots", "passwd", "--rotate", "--recovery-key"])
        .env("SEALDRIVE_NEW_PASSWORD", "third password")
        .output()
        .expect("run test process");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let r: Value = serde_json::from_slice(&o.stdout).expect("decode JSON output");
    let phrase = r["recovery_key"].as_str().expect("a new recovery key").to_string();
    assert_eq!(phrase.split_whitespace().count(), 24);
    assert_eq!(r["migration_remaining_bytes"], 0);
    assert!(!with(PW, "old-2").run(&["mkdir", "/revoked"]).status.success());
    assert!(!with("second password", "old-3").run(&["mkdir", "/revoked"]).status.success());
    let mut c = Client::new(root.clone(), tmp.path(), "new");
    c.password = "third password".into();
    c.ok(&["mkdir", "/after"]);
    let slots = c.json(&["slots", "ls"]);
    let recovery = slots.as_array().expect("JSON array").iter().find(|s| s["kind"] == "recovery").expect("a recovery slot")["id"]
        .as_str()
        .expect("JSON string")
        .to_string();
    assert!(c.command(&["ls", "/"]).env("SEALDRIVE_RECOVERY_KEY", &phrase).output().expect("run test process").status.success());

    let o = c.command(&["slots", "rm", &recovery, "--rotate"]).env("SEALDRIVE_NEW_PASSWORD", "fourth password").output().expect("run test process");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    copy_missing(&kept, &root.join("keys"));
    assert!(!c.command(&["mkdir", "/revoked"]).env("SEALDRIVE_RECOVERY_KEY", &phrase).output().expect("run test process").status.success());
    c.password = "fourth password".into();
    let names = c.ok(&["ls", "/"]);
    assert!(["before", "still-works", "after"].iter().all(|n| names.contains(n)), "{names}");
}

fn copy_tree(from: &Path, to: &Path) {
    for f in walk(from) {
        let d = to.join(Path::new(&f).strip_prefix(from).expect("source path is under fixture root"));
        std::fs::create_dir_all(d.parent().expect("test path has a parent")).expect("create test directories");
        std::fs::copy(&f, &d).expect("copy test file");
    }
}

#[test]
fn a_rolled_back_storage_is_reported_until_accepted() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let root = tmp.path().join("vault");
    std::fs::create_dir_all(&root).expect("create test directories");
    let a = Client::new(root.clone(), tmp.path(), "a");
    a.ok(&["create", "--name", "V"]);
    a.ok(&["mkdir", "/before"]);
    let backup = tmp.path().join("backup");
    copy_tree(&root, &backup);
    a.ok(&["mkdir", "/after"]);
    a.ok(&["maintenance"]);
    a.ok(&["checkpoint"]);

    // The storage goes back to the backup.
    std::fs::remove_dir_all(&root).expect("remove test directory tree");
    copy_tree(&backup, &root);
    let o = a.run(&["ls"]);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("looks older than last time"), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!a.run(&["maintenance"]).status.success(), "maintenance must not make the rollback permanent");

    a.ok(&["accept-rollback"]);
    let o = a.run(&["ls"]);
    assert!(!String::from_utf8_lossy(&o.stderr).contains("looks older"), "{}", String::from_utf8_lossy(&o.stderr));
    a.ok(&["maintenance"]);
}

fn stdin_from(c: &Client, args: &[&str], input: &[u8]) -> Output {
    use std::io::Write;
    let mut child = c.command(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().expect("spawn test process");
    child.stdin.take().expect("stdin is piped").write_all(input).expect("write to the test process");
    child.wait_with_output().expect("wait for test process output")
}

fn json_of(o: &Output) -> Value {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    serde_json::from_slice(&o.stdout).expect("decode JSON output")
}

/// The exit code, and the code in the JSON error.
fn failure(c: &Client, args: &[&str]) -> (Option<i32>, String) {
    let mut a = vec!["--format", "json"];
    a.extend_from_slice(args);
    let o = c.run(&a);
    let err = String::from_utf8(o.stderr).expect("CLI errors are UTF-8");
    let last: Value = serde_json::from_str(err.lines().last().expect("an error is printed")).expect("decode JSON error");
    let field = |name: &str| last.get(name).and_then(Value::as_str).expect("JSON string").to_string();
    assert!(!field("error").is_empty());
    (o.status.code(), field("code"))
}

#[test]
fn write_stores_a_file_at_an_exact_path() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Write"]);

    // From the standard input, with missing parents.
    let first = json_of(&stdin_from(&c, &["--format", "json", "write", "/logs/today/app.log"], b"one"));
    assert_eq!((first["path"].as_str(), first["size"].as_u64(), first["skipped"].as_bool()), (Some("/logs/today/app.log"), Some(3), Some(false)));
    assert_eq!(c.ok(&["cat", "/logs/today/app.log"]), "one");

    // Every way to handle an existing file.
    let o = stdin_from(&c, &["write", "/logs/today/app.log"], b"two");
    assert_eq!(o.status.code(), Some(5), "{}", String::from_utf8_lossy(&o.stderr));
    let skipped = json_of(&stdin_from(&c, &["--format", "json", "write", "--on-conflict", "skip", "/logs/today/app.log"], b"two"));
    assert_eq!((skipped["skipped"].as_bool(), &skipped["id"], &skipped["version"]), (Some(true), &first["id"], &first["version"]));
    assert_eq!(c.ok(&["cat", "/logs/today/app.log"]), "one");
    let both = json_of(&stdin_from(&c, &["--format", "json", "write", "--on-conflict", "keep-both", "/logs/today/app.log"], b"two"));
    assert_ne!(both["path"], first["path"]);
    assert_eq!(c.ok(&["cat", both["path"].as_str().expect("JSON string")]), "two");
    let new = json_of(&stdin_from(&c, &["--format", "json", "write", "--on-conflict", "new-version", "/logs/today/app.log"], b"three"));
    assert_eq!(new["id"], first["id"]);
    assert_ne!(new["version"], first["version"]);
    assert_eq!(c.ok(&["cat", "/logs/today/app.log"]), "three");

    // Nothing to read is an empty file.
    assert_eq!(json_of(&stdin_from(&c, &["--format", "json", "write", "/empty"], b""))["size"], 0);

    // From a local file, under another name.
    let src = tmp.path().join("local name");
    std::fs::write(&src, "local").expect("write test file");
    let src = src.to_str().expect("test path is UTF-8");
    c.ok(&["write", "/renamed", src]);
    assert_eq!(c.ok(&["cat", "/renamed"]), "local");

    // Paths that can't be a file.
    assert_eq!(failure(&c, &["write", "/logs/", src]), (Some(1), "invalid_argument".into()));
    assert_eq!(failure(&c, &["write", "/", src]), (Some(1), "invalid_argument".into()));
    assert_eq!(failure(&c, &["write", "/renamed/below", src]), (Some(5), "name_conflict".into()));
    assert_eq!(failure(&c, &["write", "/x", tmp.path().to_str().expect("test path is UTF-8")]), (Some(1), "invalid_argument".into()));
}

/// Both commands use the same vault from the same device: one must not wait for the lock while the other waits for it.
#[test]
fn a_file_can_be_piped_through_the_same_vault() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Pipe"]);
    let content: Vec<u8> = (0..5_000_000u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8).collect();
    std::fs::write(tmp.path().join("big"), &content).expect("write test file");
    c.ok(&["put", tmp.path().join("big").to_str().expect("test path is UTF-8"), "/"]);

    let mut reader = c.spawn(&["cat", "/big"]);
    let pipe = reader.stdout.take().expect("stdout is piped");
    let mut writer = c.command(&["write", "--on-conflict", "new-version", "/big"]).stdin(pipe).spawn().expect("spawn test process");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = writer.try_wait().expect("poll test process") {
            break Some(status);
        }
        if std::time::Instant::now() > deadline {
            break None;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    };
    if status.is_none() {
        let _ = writer.kill();
        let _ = reader.kill();
    }
    let _ = reader.wait();
    assert!(status.expect("the commands wait for each other").success());
    assert_eq!(c.json(&["versions", "/big"]).as_array().expect("JSON array").len(), 2);
    let out = tmp.path().join("out");
    c.ok(&["get", "/big", out.to_str().expect("test path is UTF-8")]);
    assert!(std::fs::read(out).expect("read test file") == content);
}

#[test]
fn stat_describes_files_and_folders() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let a = Client::new(tmp.path().join("vault"), tmp.path(), "laptop");
    let mut b = a.clone();
    b.state = tmp.path().join("state-desktop");
    b.name = "desktop".into();
    a.ok(&["create", "--name", "Stat"]);
    let src = tmp.path().join("notes.txt");
    std::fs::write(&src, vec![b'x'; 1536]).expect("write test file");
    let modified = std::time::UNIX_EPOCH + std::time::Duration::from_secs(981_173_106);
    std::fs::File::options().write(true).open(&src).expect("open test file").set_modified(modified).expect("set file modification time");
    let src = src.to_str().expect("test path is UTF-8");
    a.ok(&["put", src, "/docs/work"]);
    b.ok(&["put", "--on-conflict", "new-version", src, "/docs/work"]);
    a.ok(&["mkdir", "/docs/empty"]);

    let s = a.json(&["stat", "/docs/work/notes.txt", "/docs", "/"]);
    let (file, folder, root) = (&s[0], &s[1], &s[2]);
    assert_eq!((file["path"].as_str(), file["name"].as_str(), file["kind"].as_str()), (Some("/docs/work/notes.txt"), Some("notes.txt"), Some("file")));
    assert_eq!((file["size"].as_u64(), file["mtime"].as_i64()), (Some(1536), Some(981_173_106_000)));
    assert_eq!((file["versions"].as_u64(), file["modified_by"].as_str()), (Some(2), Some("desktop")));
    assert!(file["modified_ms"].as_u64() > Some(981_173_106_000), "{file}");
    assert_eq!(file["flag_names"], Value::Array(vec![]));
    for (folder, path, folders) in [(folder, "/docs", 2), (root, "/", 3)] {
        assert_eq!((folder["path"].as_str(), folder["kind"].as_str()), (Some(path), Some("folder")));
        assert_eq!((folder["files"].as_u64(), folder["folders"].as_u64(), folder["total_size"].as_u64()), (Some(1), Some(folders), Some(1536)));
    }

    let o = a.command(&["stat", "/docs/work/notes.txt"]).env("TZ", "Asia/Tokyo").output().expect("run test process");
    let text = String::from_utf8(o.stdout).expect("CLI output is UTF-8");
    assert!(text.contains("1.5 KiB (1536 bytes)") && text.contains("2001-02-03 04:05:06 UTC") && text.contains("desktop"), "{text}");

    // One missing path fails the command, without a partial answer.
    let o = a.run(&["--format", "json", "stat", "/docs", "/missing"]);
    assert_eq!((o.status.code(), o.stdout.len()), (Some(4), 0));
}

#[test]
fn ls_shows_tables_and_whole_folders() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "List"]);
    let src = tmp.path().join("notes.txt");
    std::fs::write(&src, vec![b'x'; 1536]).expect("write test file");
    let modified = std::time::UNIX_EPOCH + std::time::Duration::from_secs(981_173_106);
    std::fs::File::options().write(true).open(&src).expect("open test file").set_modified(modified).expect("set file modification time");
    c.ok(&["put", src.to_str().expect("test path is UTF-8"), "/docs/work"]);
    c.ok(&["mkdir", "/other"]);

    assert_eq!(c.ok(&["ls"]), "docs/\nother/\n");
    assert_eq!(c.ok(&["ls", "-R"]), "/docs/\n/docs/work/\n/docs/work/notes.txt\n/other/\n");
    assert_eq!(c.ok(&["ls", "-R", "/docs"]), "/docs/work/\n/docs/work/notes.txt\n");
    assert_eq!(c.ok(&["ls", "/other"]), "");
    let o = c.command(&["ls", "-l", "/docs/work"]).env("TZ", "Asia/Tokyo").output().expect("run test process");
    let table = String::from_utf8(o.stdout).expect("CLI output is UTF-8");
    let lines: Vec<Vec<&str>> = table.lines().map(|l| l.split_whitespace().collect()).collect();
    assert_eq!(lines, [vec!["MODIFIED", "(UTC)", "SIZE", "NAME"], vec!["2001-02-03", "04:05", "1.5", "KiB", "notes.txt"]]);

    assert_eq!(c.json(&["ls", "/other"]), Value::Array(vec![]));
    let all = c.json(&["ls", "-R", "/docs"]);
    assert_eq!((all[1]["path"].as_str(), all[1]["name"].as_str(), all[1]["size"].as_u64()), (Some("/docs/work/notes.txt"), Some("notes.txt"), Some(1536)));
    assert_eq!(c.json(&["ls", "/docs/work/notes.txt"])[0], all[1]);
}

/// The names in a vault can come from another client.
#[test]
fn names_cannot_forge_the_output() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Names"]);
    let name = "/a\nfake\u{1b}[2J";
    c.ok(&["mkdir", name]);
    for args in [&["ls"][..], &["ls", "-l"], &["ls", "-R"], &["tree"], &["stat", name], &["search", "fake"], &["rm", name], &["trash", "ls"]] {
        let text = c.ok(args);
        assert!(!text.contains('\u{1b}') && !text.contains("\nfake"), "{args:?}: {text:?}");
    }
    assert_eq!(c.json(&["trash", "ls"])[0]["original_path"], name);
}

#[test]
fn permanent_deletion_skips_the_recycle_bin() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Delete"]);
    c.ok(&["mkdir", "/a/b"]);
    c.ok(&["mkdir", "/c"]);
    // An item given twice, and one inside another.
    let r = c.json(&["rm", "--permanent", "/a", "/a/b", "/A"]);
    assert_eq!((r["permanent"].as_bool(), r["items"].as_array().expect("JSON array").len()), (Some(true), 2));
    assert_eq!(c.tree(), ["/c null"]);
    assert_eq!(c.json(&["trash", "ls"]), Value::Array(vec![]));

    assert_eq!(failure(&c, &["rm", "/"]), (Some(1), "invalid_argument".into()));
    // Nothing is deleted when one of the paths is wrong.
    assert_eq!(failure(&c, &["rm", "--permanent", "/c", "/missing"]), (Some(4), "not_found".into()));
    assert_eq!(c.tree(), ["/c null"]);
    assert_eq!(c.json(&["rm", "/c"])["permanent"], false);
    assert_eq!(c.json(&["trash", "ls"]).as_array().expect("JSON array").len(), 1);
}

#[test]
fn purge_deletes_old_versions_and_empties_the_recycle_bin() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Purge"]);
    for path in ["/d/f", "/d/sub/f", "/g", "/old"] {
        for content in ["1", "2", "3", "4"] {
            json_of(&stdin_from(&c, &["--format", "json", "write", "--on-conflict", "new-version", path], content.as_bytes()));
        }
    }
    c.ok(&["rm", "/old"]);
    let count = |path| c.json(&["versions", path]).as_array().expect("JSON array").len();
    let bin = || c.json(&["trash", "ls"]).as_array().expect("JSON array").len();

    // Nothing is deleted when the command is wrong.
    for args in [&["purge"][..], &["purge", "--max-versions", "0", "/g"], &["purge", "--trash", "--max-versions", "2"], &["purge", "--trash", "-R"]] {
        assert_eq!(c.run(args).status.code(), Some(2), "{args:?}");
    }
    assert_eq!(failure(&c, &["purge", "--trash", "/g", "/missing"]), (Some(4), "not_found".into()));
    for folder in ["/d", "/"] {
        assert_eq!(failure(&c, &["purge", "--trash", "/g", folder]), (Some(1), "invalid_argument".into()));
    }
    assert_eq!((count("/g"), bin()), (4, 1));

    let r = c.json(&["purge", "--max-versions", "3", "/g"]);
    assert_eq!((r["versions_removed"].as_u64(), r["files_changed"].as_u64(), r["purged"].as_u64()), (Some(1), Some(1), Some(0)));
    assert_eq!((count("/g"), count("/d/f"), bin()), (3, 4, 1));
    // One version by default, and every file of a folder and its subfolders.
    assert!(c.ok(&["purge", "--recursive", "/d"]).contains("Deleted 6 old version(s) of 2 file(s) permanently"));
    assert_eq!((count("/d/f"), count("/d/sub/f"), count("/g"), bin()), (1, 1, 3, 1));
    assert_eq!(c.ok(&["cat", "/d/f"]), "4");
    // The recycle bin alone.
    assert_eq!(c.json(&["purge", "--trash"])["purged"], 1);
    assert_eq!((count("/g"), bin()), (3, 0));
    // The whole vault.
    assert_eq!(c.json(&["purge", "-R", "/"])["versions_removed"], 2);
}

#[test]
fn every_change_is_described_in_json() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Json"]);
    let write = |content: &[u8]| json_of(&stdin_from(&c, &["--format", "json", "write", "--on-conflict", "new-version", "/f"], content));
    let (old, _) = (write(b"1"), write(b"2"));
    let old = old["version"].as_str().expect("JSON string");
    let out = tmp.path().join("out");
    let out = out.to_str().expect("test path is UTF-8");

    assert_eq!(c.json(&["mkdir", "/d"])["created"], true);
    assert_eq!(c.json(&["mkdir", "/d"])["created"], false);
    assert_eq!((c.json(&["get", "/f", out])["files"].as_u64(), c.json(&["get", "--overwrite", "/f", out])["dest"].as_str()), (Some(1), Some(out)));
    assert_eq!(c.json(&["cp", "/f", "/d"])["path"], "/d/f");
    assert_eq!(c.json(&["mv", "/d/f", "/d/g"])["path"], "/d/g");
    c.json(&["rm", "/d/g"]);
    assert_eq!(c.json(&["trash", "restore", "/d/g"])["path"], "/d/g");
    c.json(&["rm", "/d/g"]);
    assert_eq!(c.json(&["trash", "purge", "/d/g"])["purged"], 1);
    let restored = c.json(&["version-restore", "/f", old]);
    assert_eq!(restored["version"], c.json(&["stat", "/f"])[0]["version"]);
    assert_eq!(c.ok(&["cat", "/f"]), "1");
    assert_eq!(c.json(&["version-rm", "/f", old])["version"], old);
    assert_eq!(c.json(&["label", "set", "shown"])["label"], "shown");
    assert_eq!(c.json(&["label", "clear"])["label"], Value::Null);
    assert_eq!(c.json(&["settings", "set", "gc.grace_days", "20"])["value"], 20);
    assert_eq!(c.json(&["settings", "set", "writes.verify", "true"])["value"], true);
    write(b"read back before it is saved");
    assert_eq!(c.ok(&["cat", "/f"]), "read back before it is saved");
    let o = c.command(&["--format", "json", "slots", "add-password"]).env("SEALDRIVE_NEW_PASSWORD", "second").output().expect("run test process");
    let slot = json_of(&o)["slot"].clone();
    assert_eq!(c.json(&["slots", "rm", slot.as_str().expect("JSON string")])["slot"], slot);
}

#[test]
fn failures_have_stable_codes() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Errors"]);
    let src = tmp.path().join("f");
    std::fs::write(&src, "x").expect("write test file");
    let src = src.to_str().expect("test path is UTF-8");
    c.ok(&["put", src, "/"]);
    c.ok(&["mkdir", "/d"]);

    for args in [&["stat", "/missing"][..], &["cat", "/missing"], &["get", "/missing", "x"], &["ls", "/missing"], &["trash", "restore", "/missing"]] {
        assert_eq!(failure(&c, args), (Some(4), "not_found".into()), "{args:?}");
    }
    assert_eq!(failure(&c, &["put", src, "/"]), (Some(5), "name_conflict".into()));
    let local = tmp.path().join("existing");
    std::fs::write(&local, "mine").expect("write test file");
    assert_eq!(failure(&c, &["get", "/f", local.to_str().expect("test path is UTF-8")]), (Some(5), "name_conflict".into()));
    assert_eq!(std::fs::read_to_string(&local).expect("read test file"), "mine");
    // Some files were uploaded: this is not only a conflict.
    let other = tmp.path().join("other");
    std::fs::write(&other, "x").expect("write test file");
    assert_eq!(failure(&c, &["put", src, other.to_str().expect("test path is UTF-8"), "/"]), (Some(1), "partial".into()));
    assert_eq!(failure(&c, &["cat", "/d"]), (Some(1), "invalid_argument".into()));
    assert_eq!(failure(&c, &["version-rm", "/f", &"0".repeat(32)]), (Some(4), "not_found".into()));

    let mut wrong = c.clone();
    wrong.password = "wrong".into();
    assert_eq!(failure(&wrong, &["ls"]), (Some(6), "wrong_credentials".into()));
    let mut elsewhere = c.clone();
    elsewhere.vault = tmp.path().join("no vault");
    assert_eq!(failure(&elsewhere, &["stat", "/f"]), (Some(1), "vault_not_found".into()));

    // The option that `--format json` replaces.
    assert_eq!(c.run(&["--json", "ls"]).status.code(), Some(2));
}

#[cfg(unix)]
#[test]
fn a_reader_that_stops_early_is_not_an_error() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "Closed pipe"]);
    c.ok(&["mkdir", "/a"]);
    let mut child = c.spawn(&["ls", "-R"]);
    drop(child.stdout.take());
    let o = child.wait_with_output().expect("wait for test process output");
    assert!(o.status.success() && o.stderr.is_empty(), "{}", String::from_utf8_lossy(&o.stderr));
}

/// The file is lost by a backup or a sync tool, and only the unlock methods know which vault this is.
#[test]
fn a_vault_opens_without_its_marker_and_gets_it_back() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let vault = dir.path().join("vault");
    let c = Client::new(vault.clone(), dir.path(), "a");
    let phrase = c.json(&["create", "--name", "V", "--recovery-key"])["recovery_key"].as_str().expect("JSON string").to_string();
    c.ok(&["mkdir", "/docs"]);
    let file = vault.join("sealdrive.json");
    let marker = || serde_json::from_slice::<Value>(&std::fs::read(&file).expect("read test file")).expect("decode JSON");
    let id = marker()["vault_id"].clone();
    for (secret, with_phrase) in [(PW, false), ("wrong", true)] {
        std::fs::remove_file(&file).expect("remove test file");
        let mut wrong = c.clone();
        wrong.password = "wrong".into();
        assert_eq!(failure(&wrong, &["ls"]), (Some(6), "wrong_credentials".into()));
        assert_eq!(c.json(&["label", "show"])["vault_id"], Value::Null);
        let mut other = Client::new(c.vault.clone(), dir.path(), "b");
        other.password = secret.into();
        let mut command = other.command(&["ls", "/"]);
        if with_phrase {
            command.env("SEALDRIVE_RECOVERY_KEY", &phrase);
        }
        let o = command.output().expect("run test process");
        assert!(o.status.success() && o.stderr.is_empty(), "{}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(o.stdout, b"docs/\n");
        assert_eq!(marker()["vault_id"], id);
    }
    // It can't be written again.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::remove_file(&file).expect("remove test file");
        std::fs::set_permissions(&vault, std::fs::Permissions::from_mode(0o500)).expect("change test permissions");
        let o = c.run(&["verify"]);
        std::fs::set_permissions(&vault, std::fs::Permissions::from_mode(0o700)).expect("change test permissions");
        assert_eq!(o.status.code(), Some(3));
        assert!(String::from_utf8_lossy(&o.stderr).contains("has lost its sealdrive.json"), "{}", String::from_utf8_lossy(&o.stderr));
        assert_eq!(c.json(&["verify"])["marker_missing"], false);
    }
}

#[test]
fn a_vault_changed_by_a_newer_version_is_read_only() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let vault = dir.path().join("vault");
    let c = Client::new(vault.clone(), dir.path(), "a");
    c.ok(&["create", "--name", "V"]);
    let source = dir.path().join("f");
    std::fs::write(&source, "x").expect("write test file");
    let source = source.to_str().expect("test path is UTF-8");
    c.ok(&["put", source, "/"]);
    // A log with the next version of the envelope.
    let mut log = std::fs::read(walk(&vault.join("logs")).first().expect("a log")).expect("read test file");
    log[4] = 2;
    let newer = vault.join("logs").join("f".repeat(32));
    std::fs::write(&newer, log).expect("write test file");
    let before = walk(&vault);

    let o = c.run(&["cat", "/f"]);
    assert_eq!(o.stdout, b"x");
    assert!(String::from_utf8_lossy(&o.stderr).contains("until you update this program"), "{}", String::from_utf8_lossy(&o.stderr));
    for args in [&["mkdir", "/d"][..], &["put", source, "/g"], &["rm", "/f"], &["maintenance"], &["checkpoint", "--force"], &["label", "set", "x"]] {
        assert_eq!(failure(&c, args), (Some(1), "update_required".into()), "{args:?}");
    }
    let o = c.run(&["--format", "json", "verify"]);
    assert_eq!(o.status.code(), Some(3));
    assert_eq!(serde_json::from_slice::<Value>(&o.stdout).expect("decode JSON output")["needs_update"], true);
    assert_eq!(walk(&vault), before);
    std::fs::remove_file(&newer).expect("remove test file");
    c.ok(&["mkdir", "/d"]);

    std::fs::write(vault.join("sealdrive.json"), r#"{"format":"sealdrive-vault","layout":2}"#).expect("write test file");
    assert_eq!(failure(&c, &["ls"]), (Some(1), "update_required".into()));
}

/// The storage loses its key files. The copy, which can still be opened, repairs it.
#[test]
fn an_offline_copy_keeps_the_unlock_methods_that_the_storage_loses() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let vault = dir.path().join("vault");
    let mut c = Client::new(vault.clone(), dir.path(), "a");
    c.ok(&["create", "--name", "v"]);
    c.ok(&["mkdir", "/docs"]);
    let copy = dir.path().join("copy").to_str().expect("test path is UTF-8").to_string();
    let run = |c: &Client, args: &[&str]| {
        let mut all = vec!["--offline-copy", &copy];
        all.extend_from_slice(args);
        let o = c.command(&all).env("SEALDRIVE_NEW_PASSWORD", "new password").output().expect("run test process");
        let errors = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(o.status.success(), "{args:?}: {errors}");
        (String::from_utf8(o.stdout).expect("CLI output is UTF-8"), errors.contains("the storage has no unlock method"))
    };
    assert!(!run(&c, &["offline", "sync"]).1);
    for f in walk(&vault.join("keys")) {
        std::fs::remove_file(f).expect("lose the key file");
    }
    assert!(run(&c, &["offline", "sync"]).1);
    assert_eq!(run(&c, &["ls", "/"]), ("docs/\n".into(), true));
    assert!(!c.run(&["ls", "/"]).status.success(), "nothing opens the storage");
    run(&c, &["slots", "passwd"]);
    c.password = "new password".into();
    assert_eq!(run(&c, &["ls", "/"]), ("docs/\n".into(), false));
    assert_eq!(c.ok(&["ls", "/"]), "docs/\n");
}

/// The folder of the vault disappears and comes back, like a network share.
#[test]
fn an_offline_copy_is_used_while_the_vault_is_away() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let (vault, away, copy) = (dir.path().join("vault"), dir.path().join("away"), dir.path().join("copy"));
    let office = Client::new(vault.clone(), dir.path(), "office");
    office.ok(&["create", "--name", "v"]);
    let put = |c: &Client, path: &str, text: &str| {
        let f = dir.path().join("source");
        std::fs::write(&f, text).expect("write test file");
        let o = c.run(&["write", path, f.to_str().expect("test path is UTF-8"), "--on-conflict", "new-version"]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stderr).expect("CLI output is UTF-8")
    };
    put(&office, "/docs/a", "from the office");
    let laptop = Client::new(vault.clone(), dir.path(), "laptop");
    let copy_arg = copy.to_str().expect("test path is UTF-8").to_string();
    let run = |args: &[&str]| {
        let mut all = vec!["--format", "json", "--offline-copy", &copy_arg];
        all.extend_from_slice(args);
        laptop.run(&all)
    };
    let ok = |args: &[&str]| {
        let o = run(args);
        assert!(o.status.success(), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        serde_json::from_slice::<Value>(&o.stdout).expect("decode JSON output")
    };
    assert_eq!(ok(&["offline", "sync"])["status"]["missing_bytes"], 0);
    // A command sends its changes at once.
    ok(&["mkdir", "/from laptop"]);
    assert_eq!(office.ok(&["ls", "/"]).trim(), "docs/\nfrom laptop/");

    std::fs::rename(&vault, &away).expect("disconnect");
    assert_eq!(run(&["cat", "/docs/a"]).stdout, b"from the office");
    let source = dir.path().join("offline");
    std::fs::write(&source, "written on the train").expect("write test file");
    let o = run(&["write", "/docs/b", source.to_str().expect("test path is UTF-8")]);
    assert!(o.status.success());
    let warnings = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(warnings.contains("1 change(s) are saved in the offline copy only"), "{warnings}");
    assert_eq!(ok(&["offline", "status"])["pending_changes"], 1);
    assert_eq!(run(&["offline", "sync"]).status.code(), Some(8));
    assert_eq!(run(&["maintenance"]).status.code(), Some(8));
    assert!(!run(&["offline", "remove"]).status.success(), "a change would be lost");
    assert!(!vault.exists(), "nothing is created where the share was");

    std::fs::rename(&away, &vault).expect("reconnect");
    put(&office, "/docs/c", "meanwhile");
    assert_eq!(ok(&["offline", "sync"])["sent"], 1);
    assert_eq!(office.ok(&["cat", "/docs/b"]), "written on the train");
    assert_eq!(ok(&["tree"]), office.json(&["tree"]));
    office.ok(&["verify", "--full"]);
    ok(&["maintenance"]);
    ok(&["offline", "remove"]);
    assert!(!copy.exists());
    assert_eq!(office.ok(&["cat", "/docs/a"]), "from the office");
}

/// A project folder: many small files in many folders, and a large one among them.
fn project(root: &Path) -> PathBuf {
    let src = root.join("project");
    for d in 0..30 {
        let dir = src.join(format!("d{}/sub{d}", d % 3));
        std::fs::create_dir_all(&dir).expect("create test directories");
        for f in 0..20 {
            std::fs::write(dir.join(format!("{f}.txt")), format!("{d} {f}").repeat(200)).expect("write test file");
        }
    }
    std::fs::create_dir_all(src.join("empty/nested")).expect("create test directories");
    let large: Vec<u8> = (0..3_000_000_u32).map(|i| i.wrapping_mul(2_654_435_761).to_be_bytes()[0]).collect();
    std::fs::write(src.join("d1/large.bin"), large).expect("write test file");
    src
}

fn contents(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    let mut files: Vec<_> = walk(root)
        .into_iter()
        .map(|p| (Path::new(&p).strip_prefix(root).expect("path below the root").to_path_buf(), std::fs::read(&p).expect("read test file")))
        .collect();
    files.sort();
    files
}

#[test]
fn many_small_files_are_imported_in_few_transactions() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let vault = tmp.path().join("vault");
    let c = Client::new(vault.clone(), tmp.path(), "a");
    c.ok(&["create", "--name", "Project"]);
    let src = project(tmp.path());
    let count = || walk(&vault).len();
    let before = count();
    assert_eq!(c.json(&["put", src.to_str().expect("test path is UTF-8"), "/"])["files"], 601);
    // The folders; three groups, one of them cut by the large file; the large file; a checkpoint.
    let added = count() - before;
    assert!(added < 20, "{added} objects for 601 files");
    let out = tmp.path().join("out");
    c.ok(&["get", "/project", out.to_str().expect("test path is UTF-8")]);
    assert_eq!(contents(&out), contents(&src));
    assert!(out.join("empty/nested").is_dir());
    assert!(c.ok(&["verify", "--full"]).contains("OK"));
    // Again, then as new versions: nothing twice.
    let r = c.json(&["put", "--on-conflict", "skip", src.to_str().expect("test path is UTF-8"), "/"]);
    assert_eq!((&r["files"], &r["skipped"]), (&0.into(), &601.into()));
    c.ok(&["put", "--on-conflict", "new-version", src.to_str().expect("test path is UTF-8"), "/"]);
    assert_eq!(c.tree().iter().filter(|l| l.contains(".txt")).count(), 600);
}

/// The process is killed at each of its writes: running the same command again completes the import, without duplicates.
#[test]
fn an_import_that_was_killed_is_completed_by_the_next_one() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let src = project(tmp.path());
    let src_arg = src.to_str().expect("test path is UTF-8");
    let whole = Client::new(tmp.path().join("whole"), tmp.path(), "whole");
    whole.ok(&["create", "--name", "Whole"]);
    whole.ok(&["put", src_arg, "/"]);
    let expected = &whole.tree();
    // Whether the process ended before it was killed.
    let import = |writes: usize| {
        let root = tmp.path().join(writes.to_string());
        std::fs::create_dir(&root).expect("create test directory");
        let c = Client::new(root.join("vault"), &root, "a");
        c.ok(&["create", "--name", "Killed"]);
        let o = c.command(&["put", src_arg, "/"]).env("SEALDRIVE_TEST_CRASH_AFTER_PUTS", writes.to_string()).output().expect("run test process");
        c.ok(&["put", "--on-conflict", "skip", src_arg, "/"]);
        assert_eq!(&c.tree(), expected, "killed after {writes} writes");
        assert!(c.ok(&["verify", "--full"]).contains("OK"));
        o.status.success()
    };
    let import = &import;
    let finished: Vec<_> = std::thread::scope(|s| {
        #[expect(clippy::needless_collect, reason = "all of them start before the first one is waited for")]
        let threads: Vec<_> = (0..16).map(|writes| s.spawn(move || import(writes))).collect();
        threads.into_iter().map(|t| t.join().expect("import")).collect()
    });
    assert!(!finished[0] && finished[15], "every write was reached: {finished:?}");
}

/// `write` and `put` don't save a mix of an old and a new content.
#[test]
fn a_file_that_changes_while_it_is_read_is_not_saved() {
    let dir = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(dir.path().join("vault"), dir.path(), "a");
    c.ok(&["create", "--name", "Changes"]);
    let source = dir.path().join("disk.img");
    std::fs::write(&source, vec![7; 60 << 20]).expect("write test file");
    let path = source.to_str().expect("test path is UTF-8");
    let stop = std::sync::atomic::AtomicBool::new(false);
    std::thread::scope(|threads| {
        threads.spawn(|| {
            for i in (0..=u8::MAX).cycle() {
                if stop.load(std::sync::atomic::Ordering::SeqCst) {
                    break;
                }
                let mut file = std::fs::File::options().write(true).open(&source).expect("open test file");
                std::io::Write::write_all(&mut file, &[i; 100]).expect("change test file");
                drop(file);
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
        });
        let write = failure(&c, &["write", "/disk.img", path]);
        let put = c.run(&["put", path, "/"]);
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(write, (Some(1), "source_changed".into()));
        assert!(!put.status.success() && String::from_utf8_lossy(&put.stderr).contains("changed while it was being read"), "{put:?}");
    });
    assert_eq!(c.ok(&["ls", "/"]).trim(), "");
    c.ok(&["write", "/disk.img", path]);
    c.ok(&["put", "--on-conflict", "new-version", path, "/"]);
}

/// What the vault depends on is asked for with care, and its state is told.
#[test]
fn weak_passwords_and_lost_unlock_methods_are_reported() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    // Without the shortcut of the tests: a real password.
    let create = |password: &str, extra: &[&str]| {
        let mut args = vec!["create", "--name", "V", "--recovery-key"];
        args.extend_from_slice(extra);
        c.command(&args).env_remove("SEALDRIVE_INSECURE_TEST_KDF").env("SEALDRIVE_PASSWORD", password).output().expect("run test process")
    };
    for weak in ["short", "password1234"] {
        let o = create(weak, &[]);
        assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("too weak"), "{o:?}");
        assert!(!c.vault.exists());
    }
    let o = create("short", &["--allow-weak-password"]);
    assert!(o.status.success() && String::from_utf8_lossy(&o.stderr).contains("not very strong"), "{o:?}");
    std::fs::remove_dir_all(&c.vault).expect("remove the test vault");

    c.ok(&["create", "--name", "V", "--recovery-key"]);
    assert_eq!(c.json(&["verify"])["ok"], true);
    let slots = c.json(&["slots", "ls"]);
    let id = |kind: &str| {
        slots.as_array().expect("JSON array").iter().find(|s| s["kind"] == kind).expect("an unlock method")["id"].as_str().expect("ID").to_string()
    };
    let recovery = c.vault.join("keys").join(format!("{}.key", id("recovery")));
    std::fs::remove_file(recovery).expect("lose the recovery key");
    let o = c.run(&["verify"]);
    let text = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.code() == Some(3) && text.contains("Unlock methods that are missing: recovery key"), "{text}");
    c.ok(&["slots", "rm", &id("recovery")]);
    assert_eq!(c.json(&["verify"])["ok"], true);
}

/// The CLI never runs it by itself.
#[test]
fn a_late_maintenance_is_announced() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let mut c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "V"]);
    c.ok(&["mkdir", "/old"]);
    c.ok(&["rm", "/old"]);
    let late = |c: &Client| String::from_utf8_lossy(&c.run(&["ls", "/"]).stderr).contains("sealdrive maintenance");
    // Used every day: a longer absence counts for one day.
    for day in 1..=38 {
        c.offset_days = day;
        let late = late(&c);
        // On day 37, it depends on how long the commands took.
        assert!(day == 37 || late == (day == 38), "day {day}");
    }
    assert_eq!(c.json(&["maintenance"])["trash_purged"], 1);
    assert!(!late(&c));
}

/// Someone who opens a vault every other month: the date is confirmed once, and what is old enough goes.
#[test]
fn a_confirmed_date_resumes_the_cleanup() {
    let tmp = tempfile::tempdir().expect("create temp directory");
    let mut c = Client::new(tmp.path().join("vault"), tmp.path(), "a");
    c.ok(&["create", "--name", "V"]);
    c.ok(&["mkdir", "/old"]);
    c.ok(&["rm", "/old"]);
    c.offset_days = 60;
    let o = c.run(&["maintenance"]);
    assert!(o.status.success() && String::from_utf8_lossy(&o.stderr).contains("--confirm-date"), "{o:?}");
    assert_eq!(c.json(&["trash", "ls"]).as_array().map(Vec::len), Some(1));
    assert_eq!(c.json(&["maintenance", "--confirm-date"])["trash_purged"], 1);
    assert_eq!(c.json(&["maintenance"])["maintenance_deferred"], false);
}
