export function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  const units = ["KiB", "MiB", "GiB", "TiB"];
  let v = n / 1024;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return `${v.toFixed(v < 10 ? 1 : 0)} ${units[i]}`;
}

export function formatDate(ms: number | null | undefined): string {
  if (!ms) return "";
  return new Date(ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
}

const TYPES: Record<string, string> = {
  txt: "text/plain", md: "text/plain", log: "text/plain", csv: "text/plain", json: "text/plain", xml: "text/plain", yml: "text/plain", yaml: "text/plain",
  js: "text/plain", ts: "text/plain", rs: "text/plain", py: "text/plain", css: "text/plain", html: "text/plain", htm: "text/plain", sh: "text/plain", toml: "text/plain",
  png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", svg: "image/svg+xml", avif: "image/avif", bmp: "image/bmp",
  pdf: "application/pdf",
  mp3: "audio/mpeg", m4a: "audio/mp4", ogg: "audio/ogg", wav: "audio/wav", flac: "audio/flac",
  mp4: "video/mp4", webm: "video/webm", mov: "video/quicktime",
};

export function mimeOf(name: string): string {
  const ext = name.includes(".") ? name.split(".").pop()!.toLowerCase() : "";
  return TYPES[ext] ?? "application/octet-stream";
}

export function previewKind(name: string): "text" | "image" | "pdf" | "audio" | "video" | null {
  const m = mimeOf(name);
  if (m.startsWith("text/")) return "text";
  if (m.startsWith("image/")) return "image";
  if (m === "application/pdf") return "pdf";
  if (m.startsWith("audio/")) return "audio";
  if (m.startsWith("video/")) return "video";
  return null;
}

/**
 * Saves a blob through a temporary `blob:` URL (WEB-SEC-04). Not revoked at once: Safari on iOS asks for a confirmation, and only
 * reads the file after it.
 */
export function saveBlob(blob: Blob, name: string) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 120_000);
}

export function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

/** Asks where to save a download. Null if the user cancelled, or if it failed. */
export async function pickSaveFile(name: string, onError: (message: string) => void) {
  try {
    return await window.showSaveFilePicker!({ id: "sealdrive-download", suggestedName: name.replaceAll("\\", "_") });
  } catch (e) {
    if ((e as Error).name !== "AbortError") onError((e as Error).message);
    return null;
  }
}
