import { ReactNode, useEffect, useRef } from "react";

export function Dialog({ title, onClose, children, wide }: { title: string; onClose: () => void; children: ReactNode; wide?: boolean }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current!;
    if (!d.open) d.showModal();
    const cancel = (e: Event) => {
      e.preventDefault();
      onClose();
    };
    // Browsers close a dialog at the second Escape in a row, whatever the page answers to "cancel".
    const close = () => onClose();
    d.addEventListener("cancel", cancel);
    d.addEventListener("close", close);
    return () => {
      d.removeEventListener("cancel", cancel);
      d.removeEventListener("close", close);
    };
  }, [onClose]);
  return (
    <dialog ref={ref} className={wide ? "wide" : ""} aria-label={title}>
      <header className="dialog-head">
        <h2>{title}</h2>
        <button className="ghost" aria-label="Close" onClick={onClose}>
          ✕
        </button>
      </header>
      {children}
    </dialog>
  );
}
