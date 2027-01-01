// Locks the open vault when it is not used (FR-V-04).

import { useEffect, useRef } from "react";

const KEY = "sealdrive.autoLockMinutes";
const DEFAULT_MINUTES = 15;

/** Minutes without activity before the vault locks; 0: never. A setting of this browser. */
export function autoLockMinutes(): number {
  const v = Number(localStorage.getItem(KEY) ?? DEFAULT_MINUTES);
  return Number.isFinite(v) && v >= 0 ? v : DEFAULT_MINUTES;
}

export function setAutoLockMinutes(minutes: number) {
  localStorage.setItem(KEY, String(minutes));
}

/** `working` says whether something the user started is still running. Background work never postpones a lock. */
export function useAutoLock(working: () => boolean, lock: (minutes: number) => void) {
  const latest = useRef({ working, lock });
  latest.current = { working, lock };
  useEffect(() => {
    let last = Date.now();
    // Compares dates: browsers slow down or stop the timers of hidden pages and of a sleeping device.
    const check = () => {
      const now = Date.now();
      const minutes = autoLockMinutes();
      const playing = Array.from(document.querySelectorAll<HTMLMediaElement>("video, audio")).some((m) => !m.paused && !m.ended);
      if (playing || latest.current.working()) last = now;
      if (minutes === 0 || now - last < minutes * 60_000) return false;
      latest.current.lock(minutes);
      return true;
    };
    const used = () => {
      // A device that wakes up locks first, whatever woke it up.
      if (!check()) last = Date.now();
    };
    const events = ["pointerdown", "pointermove", "keydown", "wheel", "touchstart"] as const;
    for (const e of events) window.addEventListener(e, used, { capture: true, passive: true });
    document.addEventListener("visibilitychange", check);
    const timer = setInterval(check, 10_000);
    return () => {
      for (const e of events) window.removeEventListener(e, used, { capture: true });
      document.removeEventListener("visibilitychange", check);
      clearInterval(timer);
    };
  }, []);
}
