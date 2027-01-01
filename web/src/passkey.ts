// Passkeys with the WebAuthn PRF extension (spec 10 §8).

import { hexToBytes } from "./util";

function b64url(b: Uint8Array) {
  return btoa(String.fromCharCode(...b)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function passkeysSupported() {
  return typeof PublicKeyCredential !== "undefined";
}

/** Asks for one of the given passkeys and returns its PRF output. */
export async function getPrf(slots: { credentialId: string; salt: string }[]): Promise<{ credentialId: Uint8Array; prf: Uint8Array }> {
  const evalByCredential: Record<string, { first: Uint8Array }> = {};
  for (const s of slots) evalByCredential[b64url(hexToBytes(s.credentialId))] = { first: hexToBytes(s.salt) };
  const cred = (await navigator.credentials.get({
    publicKey: {
      challenge: crypto.getRandomValues(new Uint8Array(32)),
      rpId: location.hostname,
      allowCredentials: slots.map((s) => ({ type: "public-key" as const, id: hexToBytes(s.credentialId) })),
      userVerification: "required",
      extensions: { prf: { evalByCredential } } as AuthenticationExtensionsClientInputs,
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("Passkey request was cancelled");
  const ext = cred.getClientExtensionResults() as { prf?: { results?: { first?: ArrayBuffer } } };
  const first = ext.prf?.results?.first;
  if (!first) throw new Error("The passkey did not return a PRF result");
  return { credentialId: new Uint8Array(cred.rawId), prf: new Uint8Array(first) };
}
