// Hive posting-key signing and verification.
//
// The relay holds only a dedicated relay account's posting WIF. Signatures use
// the same recoverable secp256k1 construction as Keychain: SHA-256 of the UTF-8
// payload, then a 65-byte recoverable signature. hive-tx is the only Hive
// dependency and does not handle vault content keys or funds.

import { PrivateKey, PublicKey, Signature } from 'hive-tx';
import { sha256Hex } from './crypto.js';

const HEX_SIG_RE = /^[0-9a-fA-F]{130}$/;
const STM_RE = /^STM[1-9A-HJ-NP-Za-km-z]{40,60}$/;

function digestBytes (hex: string): Uint8Array {
  const out = new Uint8Array(32);
  for (let i = 0; i < 32; i++) out[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export function normalizePublicKey (value: string): string {
  return String(value || '').trim();
}

export function isHivePublicKey (value: string): boolean {
  return STM_RE.test(normalizePublicKey(value));
}

/** Public key for a posting WIF, without ever logging the WIF. */
export function publicKeyForWif (wif: string): string {
  try {
    return PrivateKey.from(String(wif || '').trim()).createPublic().toString();
  } catch {
    throw new Error('The relay posting WIF is invalid.');
  }
}

/** Sign a UTF-8 payload with a posting WIF; returns a 130-char hex signature. */
export async function signPostingPayload (payload: string, wif: string): Promise<string> {
  if (typeof payload !== 'string' || !payload) throw new Error('The signing payload is empty.');
  const key = PrivateKey.from(String(wif || '').trim());
  const digest = digestBytes(await sha256Hex(payload));
  const signature = key.sign(digest);
  const text = signature.customToString();
  if (!HEX_SIG_RE.test(text)) throw new Error('The signer returned an invalid signature.');
  return text;
}

/** Recover the public key and compare it with an expected key. */
export async function verifyPostingSignature (payload: string, signature: string, publicKey: string): Promise<boolean> {
  if (typeof payload !== 'string' || !payload) return false;
  if (!HEX_SIG_RE.test(String(signature || '').trim().replace(/^0x/i, ''))) return false;
  const expected = normalizePublicKey(publicKey);
  if (!isHivePublicKey(expected)) return false;
  try {
    const digest = digestBytes(await sha256Hex(payload));
    const recovered = Signature.from(String(signature).trim().replace(/^0x/i, '')).getPublicKey(digest).toString();
    return recovered === expected;
  } catch {
    return false;
  }
}

export async function verifyPostingSignatureAny (
  payload: string,
  signature: string,
  publicKeys: string[]
): Promise<boolean> {
  for (const key of Array.isArray(publicKeys) ? publicKeys : []) {
    if (await verifyPostingSignature(payload, signature, key)) return true;
  }
  return false;
}

export function postingKeysFromAccount (account: unknown): string[] {
  const source = account as { posting?: { key_auths?: unknown[] } } | null;
  const keyAuths = Array.isArray(source?.posting?.key_auths) ? source!.posting!.key_auths! : [];
  return keyAuths
    .map(entry => Array.isArray(entry) ? entry[0] : (entry as { key?: string } | null)?.key)
    .filter((key): key is string => typeof key === 'string' && isHivePublicKey(key));
}

export function publicKeyFromObject (value: unknown): string {
  if (typeof value === 'string') return value;
  try {
    return PublicKey.from(value as string).toString();
  } catch {
    return '';
  }
}
