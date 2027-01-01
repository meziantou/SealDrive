// Download limits (spec 10 §6). Without a save picker, a download is held in memory until it is complete: past these
// sizes, the tab could run out of memory, so such downloads are refused with an explanation instead.

/** Files at least this large are saved through the save picker when the browser has one. */
export const SAVE_PICKER_THRESHOLD = 16 << 20;
/** The largest file downloaded or previewed in memory. */
export const MEMORY_FILE_LIMIT = 1 << 30;
/** The largest folder ZIP built in memory. */
export const MEMORY_ZIP_LIMIT = 1 << 30;

/** Larger files are only shown when the user asks: they may be on a mobile connection. */
export const PREVIEW_LIMIT = 20 << 20;

const MEMORY_HINT = "Use a browser that can save straight to disk (Chrome or Edge on a computer), or the desktop app.";

export function tooLargeForMemory(name: string) {
  return `${name} is too large to download in this browser (limit ${MEMORY_FILE_LIMIT / 2 ** 30} GiB). ${MEMORY_HINT}`;
}

export function folderTooLargeForMemory(name: string) {
  return `${name} is too large to download as a ZIP file in this browser (limit ${MEMORY_ZIP_LIMIT / 2 ** 30} GiB). Download its subfolders separately. ${MEMORY_HINT}`;
}

/** The core stops looking for names there (`search` in crates/sealdrive-wasm). */
export const SEARCH_LIMIT = 500;
