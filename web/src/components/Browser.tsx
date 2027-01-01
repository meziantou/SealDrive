import { memo, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { CoreError, FLAG_NAME_CONFLICT, FLAG_RESURRECTED, FLAG_VERSION_CONFLICT, Failure, NodeInfo, Progress } from "../core";
import { SEARCH_LIMIT } from "../limits";
import { formatBytes, formatDate, pickSaveFile, saveBlob } from "../util";
import { Dialog } from "./Dialog";
import FileDialog from "./FileDialog";
import type { Ctx } from "./VaultView";

type Crumb = { id: string; name: string };
type Found = { node: NodeInfo; path: string };

const ROOT: Crumb[] = [{ id: "", name: "Files" }];

/**
 * The folder shown. The back button (or gesture) of the browser returns to the previous one, instead of leaving the page and
 * locking the vault. The history of the browser is kept on the disk: it only gets numbers, not the names of the folders.
 */
function useFolderHistory(onBack: () => void): [Crumb[], (path: Crumb[]) => void] {
  const visited = useRef([ROOT]);
  const [index, setIndex] = useState(0);
  const latest = useRef(onBack);
  latest.current = onBack;
  useEffect(() => {
    history.replaceState(0, "");
    const pop = (e: PopStateEvent) => {
      setIndex(typeof e.state === "number" && visited.current[e.state] ? e.state : 0);
      latest.current();
    };
    window.addEventListener("popstate", pop);
    return () => window.removeEventListener("popstate", pop);
  }, []);
  const go = useCallback(
    (path: Crumb[]) => {
      visited.current = [...visited.current.slice(0, index + 1), path];
      history.pushState(index + 1, "");
      setIndex(index + 1);
    },
    [index],
  );
  return [visited.current[index], go];
}

export default function Browser({ ctx }: { ctx: Ctx }) {
  const { core, revision, run, notify } = ctx;
  const [listed, setListed] = useState<{ folder: string; items: NodeInfo[] } | null>(null);
  const [opened, setOpened] = useState<NodeInfo | null>(null);
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<Found[] | null>(null);
  const [zipping, setZipping] = useState<Progress | null>(null);
  const [missing, setMissing] = useState<{ name: string; failed: Failure[] } | null>(null);
  const [path, go] = useFolderHistory(() => {
    setOpened(null);
    setQuery("");
  });
  const folder = path[path.length - 1];
  const items = listed?.folder === folder.id ? listed.items : null;

  useEffect(() => {
    let stale = false;
    core.call<NodeInfo[]>("list", folder.id).then(
      (l) => {
        if (!stale) setListed({ folder: folder.id, items: l });
      },
      (e) => {
        // The folder was deleted elsewhere: go back to the root.
        if (!stale && (e as CoreError).code !== "Locked" && folder.id) go(ROOT);
      },
    );
    return () => {
      stale = true;
    };
  }, [core, folder.id, revision, go]);

  useEffect(() => {
    if (!query.trim()) {
      setResults(null);
      return;
    }
    // An answer that arrives after the text changed is not shown.
    let stale = false;
    const t = setTimeout(async () => {
      try {
        const found = await core.call<Found[]>("search", query);
        if (!stale) setResults(found);
      } catch (e) {
        if (!stale && (e as CoreError).code !== "Locked") {
          setQuery("");
          notify((e as Error).message, true);
        }
      }
    }, 150);
    return () => {
      stale = true;
      clearTimeout(t);
    };
  }, [core, query, revision, notify]);

  const enter = (next: Crumb[]) => {
    setQuery("");
    go(next);
    window.scrollTo(0, 0);
  };

  /** Opens a folder found by search: rebuilds the breadcrumbs from its ancestors. */
  const openFound = async (n: NodeInfo) => {
    const crumbs: Crumb[] = [];
    for (let cur = n; ; ) {
      crumbs.unshift({ id: cur.id, name: cur.name });
      if (/^0*$/.test(cur.parent)) break;
      const parent = await run(() => core.call<NodeInfo>("stat", cur.parent));
      if (!parent) return;
      cur = parent;
    }
    enter([...ROOT, ...crumbs]);
  };

  /** Written straight to disk when the browser can, otherwise built in memory (with a size limit). */
  const downloadFolder = async () => {
    const name = `${folder.name}.zip`;
    let file: FileSystemFileHandle | null = null;
    if (window.showSaveFilePicker) {
      file = await pickSaveFile(name, (m) => notify(m, true));
      if (!file) return;
    }
    setZipping({ done: 0, total: 0 });
    const zip = await run(() => (file ? core.zipTo(folder.id, file, setZipping) : core.zip(folder.id, folder.name, setZipping)));
    setZipping(null);
    if (!zip) return;
    if (zip.blob) saveBlob(zip.blob, name);
    notify(`Saved ${name}`);
    if (zip.failed.length) setMissing({ name, failed: zip.failed });
  };

  const searching = query.trim() !== "";
  const files = useMemo(() => items?.map((node) => ({ node, path: node.name })) ?? null, [items]);
  const rows = searching ? results : files;
  // The same function each time, for `Rows`.
  const openItem = useRef((_: NodeInfo) => {});
  openItem.current = (n) => (n.kind === "file" ? setOpened(n) : searching ? void openFound(n) : enter([...path, { id: n.id, name: n.name }]));
  const onOpen = useCallback((n: NodeInfo) => openItem.current(n), []);

  return (
    <>
      <input
        className="search"
        type="search"
        placeholder="Search names"
        aria-label="Search"
        value={query}
        onChange={(e) => {
          setResults(null);
          setQuery(e.target.value);
        }}
      />
      {!searching && (
        <div className="toolbar">
          <nav className="crumbs" aria-label="Breadcrumbs">
            {path.map((c, i) => (
              <span key={c.id || "root"}>
                {i > 0 && <span className="sep">/</span>}
                {i < path.length - 1 ? (
                  <button className="link" onClick={() => enter(path.slice(0, i + 1))}>
                    {c.name}
                  </button>
                ) : (
                  <strong>{c.name}</strong>
                )}
              </span>
            ))}
          </nav>
          {folder.id && items && items.length > 0 && (
            <button className="ghost" disabled={!!zipping} onClick={downloadFolder}>
              {zipping ? `Preparing… ${zipping.done}/${zipping.total}` : "Download as ZIP"}
            </button>
          )}
        </div>
      )}
      <Rows
        rows={rows}
        label={searching ? "Results" : "Files"}
        placeholder={searching ? (rows ? "No match" : "Searching…") : rows ? "This folder is empty." : "Loading…"}
        onOpen={onOpen}
      />
      {searching && results && results.length >= SEARCH_LIMIT && <p className="muted">Only {SEARCH_LIMIT} results are shown. Type more of the name to find the others.</p>}
      {opened && <FileDialog key={opened.id} ctx={ctx} node={opened} onClose={() => setOpened(null)} />}
      {missing && (
        <Dialog title={`${missing.failed.length} file(s) are missing from ${missing.name}`} onClose={() => setMissing(null)}>
          <ul className="failures" data-testid="failures">
            {missing.failed.slice(0, 200).map((f, i) => (
              <li key={i}>
                <strong>{f.name}</strong>: {f.message}
              </li>
            ))}
          </ul>
          {missing.failed.length > 200 && <p className="muted">And {missing.failed.length - 200} more.</p>}
        </Dialog>
      )}
    </>
  );
}

type RowsProps = { rows: Found[] | null; label: string; placeholder: string; onOpen: (n: NodeInfo) => void };

/** Drawn again only when its content changes, not at each sync or each step of a download: a folder can have thousands of items. */
const Rows = memo(function Rows({ rows, label, placeholder, onOpen }: RowsProps) {
  return (
    <ul className="list" aria-label={label}>
      {rows?.map(({ node: n, path }) => (
        <li key={n.id} data-name={n.name}>
          <button className="item" onClick={() => onOpen(n)}>
            <span className="icon" aria-hidden>
              {n.kind === "folder" ? "📁" : "📄"}
            </span>
            <span className="text">
              <span className="name">{path}</span>
              <span className="muted small">
                {n.kind === "file" && `${formatBytes(n.size)} · `}
                {formatDate(n.modified_ms)}
              </span>
            </span>
            {n.flags & FLAG_VERSION_CONFLICT ? <span className="badge warn">conflict</span> : null}
            {n.flags & FLAG_NAME_CONFLICT ? <span className="badge">renamed</span> : null}
            {n.flags & FLAG_RESURRECTED ? <span className="badge">recovered</span> : null}
          </button>
        </li>
      ))}
      {!rows?.length && <li className="empty">{placeholder}</li>}
    </ul>
  );
});
