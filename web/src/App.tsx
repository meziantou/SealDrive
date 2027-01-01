import { useEffect, useRef, useState } from "react";
import { Core, Vault, VaultInfo } from "./core";
import Home from "./components/Home";
import Unlock from "./components/Unlock";
import VaultView from "./components/VaultView";

type Screen = { kind: "home" } | { kind: "unlock"; label: string; info: VaultInfo } | { kind: "vault"; name: string };

export default function App() {
  const [screen, setScreen] = useState<Screen>({ kind: "home" });
  const [notice, setNotice] = useState<string | null>(null);
  const core = useRef<Core | null>(null);

  // Terminating the worker erases the keys (WEB-SEC-06).
  const close = () => {
    core.current?.terminate();
    core.current = null;
  };
  useEffect(() => close, []);

  const open = async (vault: Vault) => {
    close();
    core.current = new Core();
    const info = await core.current.open(vault.vault_id);
    setNotice(null);
    setScreen({ kind: "unlock", label: vault.label, info });
  };

  const lock = (minutes?: number) => {
    close();
    setNotice(minutes ? `The vault was locked after ${minutes === 1 ? "a minute" : `${minutes} minutes`} without activity.` : null);
    setScreen({ kind: "home" });
  };

  switch (screen.kind) {
    case "home":
      return <Home onOpen={open} notice={notice} />;
    case "unlock":
      return <Unlock core={core.current!} label={screen.label} info={screen.info} onCancel={() => lock()} onUnlocked={(name) => setScreen({ kind: "vault", name })} />;
    case "vault":
      return <VaultView core={core.current!} name={screen.name} onLock={lock} />;
  }
}
