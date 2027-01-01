import { useCallback, useEffect, useRef, useState } from "react";
import { FLAG_VERSION_CONFLICT, NodeInfo, Progress, VersionInfo } from "../core";
import { MEMORY_FILE_LIMIT, PREVIEW_LIMIT, SAVE_PICKER_THRESHOLD } from "../limits";
import { formatBytes, formatDate, mimeOf, pickSaveFile, previewKind, saveBlob } from "../util";
import { Dialog } from "./Dialog";
import type { Ctx } from "./VaultView";

const percent = (p: Progress) => (p.total ? Math.floor((100 * p.done) / p.total) : 0);

/** A file: its preview, a button to download it, and its earlier versions. */
export default function FileDialog({ ctx, node, onClose }: { ctx: Ctx; node: NodeInfo; onClose: () => void }) {
  const { core, notify, run } = ctx;
  const kind = node.size <= MEMORY_FILE_LIMIT ? previewKind(node.name) : null;
  const [blob, setBlob] = useState<Blob | null>(null);
  const [loading, setLoading] = useState<Progress | null>(null);
  const [saving, setSaving] = useState<Progress | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [versions, setVersions] = useState<VersionInfo[]>([]);
  const conflict = (node.flags & FLAG_VERSION_CONFLICT) !== 0;

  const preview = useCallback(async () => {
    setLoading({ done: 0, total: node.size });
    try {
      setBlob(await core.download(node.id, node.version, mimeOf(node.name), node.name, setLoading));
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(null);
    }
  }, [core, node]);

  const started = useRef(false);
  useEffect(() => {
    if (!kind || node.size > PREVIEW_LIMIT || started.current) return;
    started.current = true;
    void preview();
  }, [kind, node.size, preview]);

  useEffect(() => {
    if (node.versions > 1) core.call<VersionInfo[]>("versions", node.id).then(setVersions, () => {});
  }, [core, node]);

  const download = async (version: string | null, size: number) => {
    // Already here, for the preview.
    if (blob && version === node.version) {
      saveBlob(blob, node.name);
      return;
    }
    // A save picker needs a fresh user gesture. Keep the ordinary browser download for small files.
    if (window.showSaveFilePicker && size >= SAVE_PICKER_THRESHOLD) {
      const file = await pickSaveFile(node.name, (m) => notify(m, true));
      if (!file) return;
      setSaving({ done: 0, total: size });
      if (await run(async () => (await core.downloadTo(node.id, version, file, setSaving), true))) notify(`Saved ${node.name}`);
    } else {
      setSaving({ done: 0, total: size });
      const b = await run(() => core.download(node.id, version, mimeOf(node.name), node.name, setSaving));
      if (b) saveBlob(b, node.name);
    }
    setSaving(null);
  };

  return (
    <Dialog title={node.name} onClose={onClose}>
      <p className="muted small">
        {formatBytes(node.size)} · {formatDate(node.modified_ms)}
      </p>
      <button className="wide" disabled={!!saving || !!loading} onClick={() => download(node.version, node.size)}>
        {saving ? `Downloading… ${percent(saving)}%` : "Download"}
      </button>
      {conflict && <p className="warn-box">This file was changed on two devices at the same time. Choose the version to keep in an app on a computer.</p>}
      {error && (
        <p role="alert" className="error">
          {error}
        </p>
      )}
      {loading && <p className="muted">Decrypting… {percent(loading)}%</p>}
      {kind && !blob && !loading && !error && node.size > PREVIEW_LIMIT && (
        <button className="ghost wide" onClick={preview}>
          Show it here ({formatBytes(node.size)})
        </button>
      )}
      {kind && blob && <Preview kind={kind} name={node.name} blob={blob} />}
      {versions.length > 1 && (
        <details open={conflict}>
          <summary>{versions.length} versions</summary>
          <ul className="list">
            {versions.map((v) => (
              <li key={v.id} className="version" data-version={v.id}>
                <span className="text">
                  <span>
                    {formatDate(v.created_ms)}
                    {v.current && <span className="badge">current</span>}
                    {v.conflict && <span className="badge warn">conflict</span>}
                  </span>
                  <span className="muted small">
                    {formatBytes(v.size)} · {v.device_name}
                  </span>
                </span>
                <button className="ghost" disabled={!!saving} onClick={() => download(v.id, v.size)}>
                  Download
                </button>
              </li>
            ))}
          </ul>
        </details>
      )}
    </Dialog>
  );
}

/** More text would freeze the page. */
const TEXT_LIMIT = 2 << 20;

/**
 * Active content (HTML, SVG scripts) is never interpreted in the app's origin: text is shown as text, images go through <img>
 * (no scripts), PDFs and media through blob: URLs (WEB-SEC-04).
 */
function Preview({ kind, name, blob }: { kind: NonNullable<ReturnType<typeof previewKind>>; name: string; blob: Blob }) {
  const [url, setUrl] = useState<string | null>(null);
  const [text, setText] = useState<string | null>(null);
  useEffect(() => {
    if (kind === "text") {
      void blob.slice(0, TEXT_LIMIT).text().then(setText);
      return;
    }
    const u = URL.createObjectURL(blob);
    setUrl(u);
    return () => URL.revokeObjectURL(u);
  }, [kind, blob]);
  return (
    <div className="preview">
      {text !== null && blob.size > TEXT_LIMIT && <p className="warn-box">Only the first {formatBytes(TEXT_LIMIT)} are shown. Download the file to read all of it.</p>}
      {text !== null && <pre data-testid="preview-text">{text}</pre>}
      {url && kind === "image" && <img src={url} alt={name} />}
      {url && kind === "pdf" && <iframe src={url} title={name} />}
      {url && kind === "audio" && <audio src={url} controls />}
      {url && kind === "video" && <video src={url} controls playsInline />}
    </div>
  );
}
