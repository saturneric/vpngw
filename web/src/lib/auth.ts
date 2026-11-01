// Passkey login state and the WebAuthn plumbing around it.
//
// Whether the login screen shows is held *here*, not read from a query's error. TanStack Query
// resets a never-successful query to `pending` with `error: null` on every refetch, so a gate
// driven by `query.error` unmounts and remounts on each poll — which is exactly how the old token
// prompt kept clearing its input every five seconds. This flag is set by any 401 and cleared
// only by a successful login, so nothing in between can flip it.

import { useSyncExternalStore } from "react";

let locked = false;
const listeners = new Set<() => void>();

function set(v: boolean) {
  if (locked === v) return;
  locked = v;
  listeners.forEach((l) => l());
}

/** Called by the API client on a 401. */
export const lock = () => set(true);
/** Called after a successful login. */
export const unlock = () => set(false);

export function useLocked(): boolean {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => locked,
  );
}

// --- WebAuthn JSON <-> browser objects ------------------------------------------------------
//
// The daemon sends and expects binary fields as base64url strings; the browser API wants and
// returns ArrayBuffers. Converted by hand rather than with `PublicKeyCredential.parse…FromJSON`,
// which older Safari and Firefox releases still lack.

export function fromB64url(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(s.length / 4) * 4, "=");
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

export function toB64url(buf: ArrayBuffer | null | undefined): string | undefined {
  if (!buf) return undefined;
  let bin = "";
  for (const b of new Uint8Array(buf)) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

type Descriptor = { id: string; type: string; transports?: AuthenticatorTransport[] };

const descriptors = (list?: Descriptor[]) =>
  list?.map((d) => ({ ...d, id: fromB64url(d.id) })) as PublicKeyCredentialDescriptor[] | undefined;

// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Json = any;

export async function createCredential(options: Json): Promise<Json> {
  const pk = options.publicKey;
  const cred = (await navigator.credentials.create({
    publicKey: {
      ...pk,
      challenge: fromB64url(pk.challenge),
      user: { ...pk.user, id: fromB64url(pk.user.id) },
      excludeCredentials: descriptors(pk.excludeCredentials),
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was created.");
  const r = cred.response as AuthenticatorAttestationResponse;
  return {
    id: cred.id,
    rawId: toB64url(cred.rawId),
    type: cred.type,
    extensions: cred.getClientExtensionResults(),
    response: {
      attestationObject: toB64url(r.attestationObject),
      clientDataJSON: toB64url(r.clientDataJSON),
      transports: r.getTransports?.(),
    },
  };
}

export async function getAssertion(options: Json): Promise<Json> {
  const pk = options.publicKey;
  const cred = (await navigator.credentials.get({
    publicKey: {
      ...pk,
      challenge: fromB64url(pk.challenge),
      allowCredentials: descriptors(pk.allowCredentials),
    },
  })) as PublicKeyCredential | null;
  if (!cred) throw new Error("No passkey was used.");
  const r = cred.response as AuthenticatorAssertionResponse;
  return {
    id: cred.id,
    rawId: toB64url(cred.rawId),
    type: cred.type,
    extensions: cred.getClientExtensionResults(),
    response: {
      authenticatorData: toB64url(r.authenticatorData),
      clientDataJSON: toB64url(r.clientDataJSON),
      signature: toB64url(r.signature),
      userHandle: toB64url(r.userHandle),
    },
  };
}

/** Passkeys need a secure context (HTTPS, or localhost); explain rather than fail obscurely. */
export const passkeysUsable = () =>
  window.isSecureContext && typeof window.PublicKeyCredential !== "undefined";
