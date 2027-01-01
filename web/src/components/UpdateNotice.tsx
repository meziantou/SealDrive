import { useEffect, useRef, useState } from "react";

/** Only the home screen (no unlocked vault or transfers) offers to activate a waiting update. */
export default function UpdateNotice() {
  const [waiting, setWaiting] = useState<ServiceWorker | null>(null);
  const [warning, setWarning] = useState("");
  const requested = useRef(false);

  useEffect(() => {
    if (!import.meta.env.PROD || !("serviceWorker" in navigator)) return;
    const workers = navigator.serviceWorker;
    const controller = new AbortController();
    const signal = controller.signal;
    workers.addEventListener("controllerchange", () => {
      if (requested.current) location.reload();
    }, { signal });
    workers.addEventListener("message", (event) => {
      if (event.data === "other-tabs-open") {
        requested.current = false;
        setWarning("Close the other SealDrive tabs before updating.");
      }
    }, { signal });
    workers.register("/sw.js", { updateViaCache: "none" }).then((registration) => {
      if (signal.aborted) return;
      const watch = () => {
        if (registration.active && registration.waiting) setWaiting(registration.waiting);
        const installing = registration.installing;
        installing?.addEventListener("statechange", () => {
          if (installing.state === "installed" && registration.active) {
            setWarning("");
            setWaiting(installing);
          }
          if (installing.state === "redundant") setWarning("The new app files could not be verified or saved. Try again when online.");
        }, { signal });
      };
      registration.addEventListener("updatefound", watch, { signal });
      watch();
    }).catch(() => setWarning("Offline access and update checks could not be enabled."));
    return () => controller.abort();
  }, []);

  if (!waiting && !warning) return null;
  return (
    <div className="warn-box banner" role="status">
      <span>{warning || "An app update is ready. Reload now or close all SealDrive tabs to use it next time."}</span>
      {waiting && (
        <button onClick={() => {
          requested.current = true;
          waiting.postMessage("activate-update");
        }}>
          Update and reload
        </button>
      )}
    </div>
  );
}
