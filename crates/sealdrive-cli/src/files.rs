//! Listing, describing and writing files.

use std::collections::HashSet;
use std::io::{Cursor, Read};
use std::num::NonZeroU64;
use std::path::Path;

use anyhow::{Context, Result, anyhow};
use sealdrive_core::{Error, Id, NodeInfo, OnConflict, SourceState, UploadedVersion, Vault, WriteOptions};
use serde_json::{Value, json};

use crate::output::{Format, flag_names, full_time, human_size, printable, short_time};
use crate::split_parent;

/// How much of a pipe is read before the vault is locked. See `Source::open`.
const READ_AHEAD: u64 = 64 << 20;

// ---------- Paths ----------

pub(crate) fn is_folder(n: &NodeInfo) -> bool {
    n.kind == "folder"
}

pub(crate) fn resolve_file(v: &Vault, path: &str) -> Result<Id> {
    let id = v.resolve_path(path)?;
    if is_folder(&v.stat(id)?) {
        return Err(Error::InvalidArgument(format!("{path} is a folder")).into());
    }
    Ok(id)
}

/// The folder at `path`, created if it doesn't exist.
pub(crate) async fn ensure_folder(v: &Vault, path: &str) -> Result<Id> {
    match v.resolve_path(path) {
        Ok(id) if is_folder(&v.stat(id)?) => Ok(id),
        Ok(_) => Err(Error::NameConflict(format!("{path} is a file")).into()),
        Err(_) => Ok(v.mkdir_p(path).await?),
    }
}

// ---------- Listing ----------

/// Everything below a folder, with its path, sorted by path.
pub(crate) fn walk(v: &Vault, folder: Id) -> Result<Vec<(String, NodeInfo)>> {
    let mut out = Vec::new();
    let mut stack = vec![(folder, folder_prefix(v, folder))];
    while let Some((id, prefix)) = stack.pop() {
        for n in v.list(id)? {
            let path = format!("{prefix}/{}", n.name);
            if is_folder(&n) {
                stack.push((n.id, path.clone()));
            }
            out.push((path, n));
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

fn folder_prefix(v: &Vault, folder: Id) -> String {
    if folder.is_zero() { String::new() } else { v.path_of(folder) }
}

/// The information the core gives about an item, and its path.
fn node_json(path: &str, n: &NodeInfo) -> Result<Value> {
    let mut value = serde_json::to_value(n)?;
    if let Value::Object(fields) = &mut value {
        fields.insert("path".into(), path.into());
    }
    Ok(value)
}

pub(crate) fn ls(v: &Vault, format: Format, path: &str, long: bool, recursive: bool) -> Result<()> {
    let id = v.resolve_path(path)?;
    let info = v.stat(id)?;
    let nodes = if !is_folder(&info) {
        vec![(v.path_of(id), info)]
    } else if recursive {
        walk(v, id)?
    } else {
        let prefix = folder_prefix(v, id);
        v.list(id)?.into_iter().map(|n| (format!("{prefix}/{}", n.name), n)).collect()
    };
    let json = nodes.iter().map(|(p, n)| node_json(p, n)).collect::<Result<Vec<_>>>()?;
    format.print(json.into(), || {
        let shown: Vec<(String, &NodeInfo)> = nodes
            .iter()
            .map(|(p, n)| {
                let name = printable(if recursive { p } else { &n.name });
                (if is_folder(n) { format!("{name}/") } else { name }, n)
            })
            .collect();
        if long { table(&shown) } else { shown.into_iter().map(|(name, _)| name).collect::<Vec<_>>().join("\n") }
    })
}

fn table(nodes: &[(String, &NodeInfo)]) -> String {
    if nodes.is_empty() {
        return String::new();
    }
    let rows: Vec<(String, String, &str)> = nodes
        .iter()
        .map(|(name, n)| {
            let size = if is_folder(n) { "-".into() } else { human_size(n.size) };
            (short_time(last_write(n)), size, name.as_str())
        })
        .collect();
    let mut lines = vec![format!("{:<16}  {:>10}  NAME", "MODIFIED (UTC)", "SIZE")];
    lines.extend(rows.iter().map(|(time, size, name)| format!("{time:<16}  {size:>10}  {name}")));
    lines.join("\n")
}

/// When the content was last written, as recorded by the system it comes from. Folders only have the time of their last
/// change in the vault.
fn last_write(n: &NodeInfo) -> i64 {
    n.mtime.unwrap_or_else(|| signed_ms(n.modified_ms))
}

fn signed_ms(ms: u64) -> i64 {
    i64::try_from(ms).unwrap_or(i64::MAX)
}

// ---------- Details ----------

pub(crate) fn stat(v: &Vault, format: Format, paths: &[String]) -> Result<()> {
    let mut documents = Vec::new();
    let mut texts = Vec::new();
    for p in paths {
        let (document, text) = describe(v, v.resolve_path(p)?)?;
        documents.push(document);
        texts.push(text);
    }
    format.print(documents.into(), || texts.join("\n\n"))
}

fn describe(v: &Vault, id: Id) -> Result<(Value, String)> {
    let n = v.stat(id)?;
    let path = v.path_of(id);
    let flags = flag_names(n.flags);
    let mut document = node_json(&path, &n)?;
    let mut extra = vec![("flag_names", json!(flags))];
    let mut lines = vec![("Path", printable(&path)), ("Kind", n.kind.to_string())];
    // The root has no dates.
    let time = |ms: u64| if ms == 0 { "-".into() } else { full_time(signed_ms(ms)) };

    if is_folder(&n) {
        let (mut files, mut folders, mut bytes) = (0u64, 0u64, 0u64);
        for (_, c) in walk(v, id)? {
            if is_folder(&c) {
                folders = folders.saturating_add(1);
            } else {
                files = files.saturating_add(1);
                bytes = bytes.saturating_add(c.size);
            }
        }
        extra.extend([("files", json!(files)), ("folders", json!(folders)), ("total_size", json!(bytes))]);
        lines.push(("Contains", format!("{files} file(s), {folders} folder(s)")));
        lines.push(("Total size", exact_size(bytes)));
    } else {
        let versions = v.versions(id)?;
        let author = versions.iter().find(|x| x.current).map(|x| x.device_name.clone());
        extra.extend([("versions", json!(versions.len())), ("modified_by", json!(author))]);
        lines.push(("Size", exact_size(n.size)));
        lines.push(("Last write", full_time(last_write(&n))));
        lines.push(("Written by", printable(author.as_deref().unwrap_or("-"))));
        lines.push(("Version", format!("{} ({} kept)", n.version.map_or_else(|| "-".into(), |x| x.to_string()), versions.len())));
    }
    lines.push(("Changed", format!("{} (in the vault, including moves)", time(n.modified_ms))));
    lines.push(("Created", format!("{} (in the vault)", time(n.created_ms))));
    lines.push(("ID", id.to_string()));
    if !flags.is_empty() {
        lines.push(("Attention", flags.join(", ").replace('_', " ")));
    }

    if let Value::Object(fields) = &mut document {
        fields.extend(extra.into_iter().map(|(k, x)| (k.to_string(), x)));
    }
    let text = lines.into_iter().map(|(label, value)| format!("{:<12}{value}", format!("{label}:"))).collect::<Vec<_>>().join("\n");
    Ok((document, text))
}

fn exact_size(bytes: u64) -> String {
    if bytes < 1024 { human_size(bytes) } else { format!("{} ({bytes} bytes)", human_size(bytes)) }
}

// ---------- Writing ----------

/// The new content of a file.
pub(crate) struct Source {
    reader: Box<dyn Read + Send>,
    mtime: Option<i64>,
    /// For a regular file, which must not change while it is read.
    file: Option<(std::fs::File, SourceState)>,
}

impl Source {
    /// Opens a local file, or the standard input for "-". To call before unlocking the vault.
    ///
    /// The other end of a pipe can be a command that waits for the same vault, as in `cat /a | sort | write /a`: the
    /// pipe is read first, or each command would wait for the other. Beyond `READ_AHEAD` the rest is streamed, as it
    /// may not fit in memory.
    pub(crate) fn open(path: &Path) -> Result<Self> {
        if path == Path::new("-") {
            return Self::read_ahead(std::io::stdin()).context("reading the standard input");
        }
        let context = || path.display().to_string();
        // Before opening it: Windows refuses to open a folder, as if access were denied.
        if path.is_dir() {
            return Err(Error::InvalidArgument(format!("{} is a folder; use `put`", path.display())).into());
        }
        let file = std::fs::File::open(path).with_context(context)?;
        let metadata = file.metadata().with_context(context)?;
        if metadata.is_file() {
            let state = Some((file.try_clone().with_context(context)?, SourceState::new(&metadata)));
            return Ok(Self { mtime: WriteOptions::source_mtime(&metadata)?, reader: Box::new(file), file: state });
        }
        Self::read_ahead(file).with_context(context)
    }

    fn read_ahead(mut pipe: impl Read + Send + 'static) -> Result<Self> {
        let mut head = Vec::new();
        pipe.by_ref().take(READ_AHEAD).read_to_end(&mut head)?;
        Ok(Self { reader: Box::new(Cursor::new(head).chain(pipe)), mtime: None, file: None })
    }
}

/// Uploads everything `reader` gives as one file. Nothing is saved if reading fails, or if `check`, which gets the number of
/// bytes read, refuses them: dropping the unfinished upload saves nothing.
pub(crate) async fn upload(
    v: &Vault,
    mut reader: impl Read + Send,
    name: &str,
    parent: Id,
    opts: WriteOptions,
    check: impl FnOnce(u64) -> Result<()> + Send,
) -> Result<Option<UploadedVersion>> {
    let mut up = v.begin_upload(parent, name, opts)?;
    let mut buf = vec![0u8; 4 << 20];
    let mut read: u64 = 0;
    loop {
        let n = match reader.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        };
        read = read.saturating_add(n as u64);
        up.write(buf.get(..n).ok_or_else(|| anyhow!("invalid read length"))?).await?;
    }
    check(read)?;
    Ok(up.finish_with_version().await?)
}

/// Writes one file at an exact path.
pub(crate) async fn write(v: &Vault, format: Format, path: &str, source: Source, on_conflict: OnConflict) -> Result<()> {
    let (folder, name) = split_parent(path);
    if path.ends_with('/') || name.is_empty() {
        return Err(Error::InvalidArgument(format!("{path:?} is not the path of a file")).into());
    }
    let parent = ensure_folder(v, &folder).await?;
    let opts = WriteOptions { on_conflict, mtime: source.mtime, based_on: None };
    let check = |read| match &source.file {
        Some((file, before)) => Ok(before.check(&file.metadata()?, read)?),
        None => Ok(()),
    };
    let saved = upload(v, source.reader, &name, parent, opts, check).await?;
    if saved.is_some() {
        checkpoint(v, format).await;
    }
    // The name differs from the requested one after `keep-both`.
    let id = match saved {
        Some(s) => s.node,
        None => v.resolve_path(path)?,
    };
    let n = v.stat(id)?;
    let path = v.path_of(id);
    let version = saved.map(|s| s.version).or(n.version);
    format.print(json!({ "path": path, "id": id, "version": version, "size": n.size, "skipped": saved.is_none() }), || {
        if saved.is_none() {
            format!("Skipped {}: it already exists", printable(&path))
        } else {
            format!("Wrote {} ({})", printable(&path), human_size(n.size))
        }
    })
}

pub(crate) async fn checkpoint(v: &Vault, format: Format) {
    if let Err(e) = v.checkpoint_if_due().await {
        format.warn(&format!("the files already uploaded are saved, but checkpointing failed: {e}"));
    }
}

// ---------- Deleting ----------

/// Moves items to the recycle bin, then out of it if `permanent`.
pub(crate) async fn rm(v: &Vault, format: Format, paths: &[String], permanent: bool) -> Result<()> {
    let mut seen = HashSet::new();
    let mut ids = Vec::new();
    let mut items = Vec::new();
    for p in paths {
        let id = v.resolve_path(p)?;
        if id.is_zero() {
            return Err(Error::InvalidArgument("the root of the vault cannot be deleted".into()).into());
        }
        if seen.insert(id) {
            ids.push(id);
            items.push(json!({ "id": id, "path": v.path_of(id) }));
        }
    }
    v.trash(&ids).await?;
    if permanent {
        v.purge(&ids).await.context("the items are in the recycle bin, but they could not be deleted permanently")?;
    }
    let n = items.len();
    format.print(json!({ "items": items, "permanent": permanent }), || {
        if permanent { format!("Deleted {n} item(s) permanently") } else { format!("Moved {n} item(s) to the recycle bin") }
    })
}

/// Deletes the old versions of files, then empties the recycle bin if `trash`.
pub(crate) async fn purge(v: &Vault, format: Format, paths: &[String], recursive: bool, max_versions: NonZeroU64, trash: bool) -> Result<()> {
    let mut ids = Vec::new();
    for p in paths {
        let id = v.resolve_path(p)?;
        if !recursive && (id.is_zero() || is_folder(&v.stat(id)?)) {
            return Err(Error::InvalidArgument(format!("{p} is a folder; use --recursive to purge every file in it")).into());
        }
        ids.push(id);
    }
    let r = v.purge_versions(&ids, max_versions).await?;
    let mut skipped: Vec<String> = r.conflicts.iter().map(|id| v.path_of(*id)).collect();
    skipped.sort();
    for p in &skipped {
        format.warn(&format!("skipped {p}: it has a version conflict. Choose the version to keep with `sealdrive resolve`, then purge it again."));
    }
    let purged = if trash { v.empty_trash().await.context("the old versions are deleted, but the recycle bin could not be emptied")? } else { 0 };
    let value = json!({ "versions_removed": r.versions_removed, "files_changed": r.files_changed, "conflicts": skipped, "purged": purged });
    format.print(value, || {
        let mut lines = Vec::new();
        if !paths.is_empty() {
            lines.push(format!("Deleted {} old version(s) of {} file(s) permanently", r.versions_removed, r.files_changed));
        }
        if trash {
            lines.push(format!("Deleted {purged} item(s) of the recycle bin permanently"));
        }
        if r.versions_removed > 0 || purged > 0 {
            lines.push("Their encrypted data leaves the storage during maintenance, after the grace period.".into());
        }
        lines.join("\n")
    })
}
