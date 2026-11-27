// Relay-authored bulletin construction and verification.
//
// The wire format is the v1 `banksia_vault_bulletin` object with a non-null
// `delegation` block. The manifest is signed by the dedicated relay account's
// posting key; the creator-signed certificate is referenced by canonical hash.
// Parts are authored by the same relay account and bound by signed hashes.

import {
  BULLETIN_SIG_PREFIX,
  VAULT_ALG,
  canonicalJson,
  isPlainObject,
  sealKeyring,
  sha256Hex
} from './crypto.js';
import type { GrantHeader, WrappedRingKey } from './crypto.js';
import { certificateHash, type RelayCertificate } from './certificate.js';
import { verifyPostingSignature } from './signing.js';

export const BULLETIN_MAX_ENTRIES = 300;
export const BULLETIN_MAX_BYTES = 60_000;

const PERIOD_RE = /^\d{4}-(?:0[1-9]|1[0-2])$/;
const HIVE_ACCOUNT_RE = /^[a-z][a-z0-9.-]{2,15}$/;
const RKT_RE = /^[0-9a-f]{16}$/;

export interface BulletinEntry extends WrappedRingKey {
  rkt: string;
  tier: string;
  expires: string;
}

export interface BulletinDelegation {
  certHash: string;
  delegate_account: string;
  delegate: string;
}

export interface RelayBulletin {
  v: 1;
  blog: string;
  period: string;
  seq: number;
  issued: string;
  keyring: { alg: typeof VAULT_ALG; iv: string; ct: string };
  entries: BulletinEntry[];
  parts?: Array<{ permlink: string; hash: string; entries: number }>;
  claims: unknown[];
  signer: string;
  delegation: BulletinDelegation;
  sig?: string;
}

export interface BulletinPartBody {
  v: 1;
  blog: string;
  period: string;
  seq: number;
  part: number;
  parts: number;
  entries: BulletinEntry[];
}

export interface SignedBulletinBundle {
  bulletin: RelayBulletin;
  parts: Array<{ permlink: string; hash: string; entries: number; part: BulletinPartBody }>;
}

export function bulletinPermlink (period: string, seq: number, part: number | null = null): string {
  if (!PERIOD_RE.test(period)) throw new Error('The bulletin period must be YYYY-MM.');
  if (!Number.isInteger(seq) || seq < 1) throw new Error('The bulletin sequence must be positive.');
  if (part === null || part === undefined) return `vault-${period}-${seq}`;
  if (!Number.isInteger(part) || part < 1) throw new Error('The bulletin part must be positive.');
  return `vault-${period}-${seq}-${part}`;
}

function withoutSig (bulletin: RelayBulletin): Record<string, unknown> {
  const { sig: _sig, ...rest } = bulletin;
  return rest;
}

/** The canonical payload, recomputing keyringHash from the received keyring. */
export async function bulletinPayloadObject (bulletin: RelayBulletin): Promise<Record<string, unknown>> {
  const payload = withoutSig(bulletin);
  if (bulletin.keyring !== undefined && bulletin.keyring !== null) {
    payload.keyringHash = `sha256:${await sha256Hex(canonicalJson(bulletin.keyring))}`;
  }
  return payload;
}

export async function bulletinSigningPayload (bulletin: RelayBulletin): Promise<string> {
  return `${BULLETIN_SIG_PREFIX}|${canonicalJson(await bulletinPayloadObject(bulletin))}`;
}

function byteLength (value: unknown): number {
  return new TextEncoder().encode(JSON.stringify(value)).length;
}

export interface BuildBulletinOptions {
  blog: string;
  period: string;
  seq: number;
  keyring: Record<string, string>;
  ringKey: string;
  entries: BulletinEntry[];
  signer: string;
  certificate: RelayCertificate;
  issued?: string;
  sign: (payload: string) => Promise<string>;
  maxEntries?: number;
  maxBytes?: number;
}

/**
 * Build a signed manifest (plus parts when needed). The keyring is sealed once;
 * the manifest never carries entries when parts are used.
 */
export async function buildRelayBulletinBundle (options: BuildBulletinOptions): Promise<SignedBulletinBundle> {
  const blog = String(options.blog || '').toLowerCase();
  if (!HIVE_ACCOUNT_RE.test(blog)) throw new Error('A valid blog account is required.');
  if (!PERIOD_RE.test(options.period)) throw new Error('The bulletin period must be YYYY-MM.');
  if (!Number.isInteger(options.seq) || options.seq < 1) throw new Error('The bulletin sequence must be positive.');
  const signer = String(options.signer || '').toLowerCase();
  if (!HIVE_ACCOUNT_RE.test(signer)) throw new Error('A valid relay account is required.');
  if (!isPlainObject(options.keyring)) throw new Error('The keyring must be an object.');

  const certHash = await certificateHash(options.certificate);
  const delegation: BulletinDelegation = {
    certHash,
    delegate_account: options.certificate.delegate_account,
    delegate: options.certificate.delegate
  };
  const sealed = await sealKeyring(options.keyring, options.ringKey, { blog, period: options.period });
  const entries = Array.isArray(options.entries) ? options.entries : [];
  const issued = options.issued ?? new Date().toISOString();
  const maxEntries = options.maxEntries ?? BULLETIN_MAX_ENTRIES;
  const maxBytes = options.maxBytes ?? BULLETIN_MAX_BYTES;

  const chunks: BulletinEntry[][] = [];
  let current: BulletinEntry[] = [];
  for (const entry of entries) {
    const candidate = [...current, entry];
    const wrapper = {
      app: 'banksia.io',
      banksia_vault_bulletin_part: {
        v: 1, blog, period: options.period, seq: options.seq,
        part: chunks.length + 1, parts: 0, entries: candidate
      }
    };
    if (current.length && (candidate.length > maxEntries || byteLength(wrapper) > maxBytes)) {
      chunks.push(current);
      current = [entry];
    } else {
      current = candidate;
    }
  }
  if (current.length) chunks.push(current);
  if (!chunks.length) chunks.push([]);

  const singleWrapper = {
    app: 'banksia.io',
    banksia_vault_bulletin: {
      v: 1, blog, period: options.period, seq: options.seq, issued,
      keyring: sealed, entries, claims: [], signer, delegation
    }
  };
  if (chunks.length === 1 && entries.length <= maxEntries && byteLength(singleWrapper) <= maxBytes) {
    const bulletin: RelayBulletin = {
      v: 1,
      blog,
      period: options.period,
      seq: options.seq,
      issued,
      keyring: sealed,
      entries,
      claims: [],
      signer,
      delegation
    };
    bulletin.sig = await options.sign(await bulletinSigningPayload(bulletin));
    return { bulletin, parts: [] };
  }

  const parts: SignedBulletinBundle['parts'] = [];
  for (let index = 0; index < chunks.length; index++) {
    const part: BulletinPartBody = {
      v: 1,
      blog,
      period: options.period,
      seq: options.seq,
      part: index + 1,
      parts: chunks.length,
      entries: chunks[index]!
    };
    parts.push({
      permlink: bulletinPermlink(options.period, options.seq, index + 1),
      hash: `sha256:${await sha256Hex(canonicalJson(part))}`,
      entries: chunks[index]!.length,
      part
    });
  }

  const manifest: RelayBulletin = {
    v: 1,
    blog,
    period: options.period,
    seq: options.seq,
    issued,
    keyring: sealed,
    entries: [],
    parts: parts.map(({ permlink, hash, entries: count }) => ({ permlink, hash, entries: count })),
    claims: [],
    signer,
    delegation
  };
  manifest.sig = await options.sign(await bulletinSigningPayload(manifest));
  return { bulletin: manifest, parts };
}

export interface VerifyBulletinOptions {
  certificate: RelayCertificate;
  certHash?: string;
  relayAccount: string;
  relayPublicKey: string;
  verify?: (payload: string, signature: string, publicKey: string) => Promise<boolean>;
}

/** Verify a delegated bulletin structurally and cryptographically. */
export async function verifyRelayBulletin (
  value: unknown,
  options: VerifyBulletinOptions
): Promise<{ ok: boolean; reason: string; bulletin?: RelayBulletin }> {
  if (!isPlainObject(value)) return { ok: false, reason: 'bulletin' };
  const bulletin = value as unknown as RelayBulletin;
  if (bulletin.v !== 1) return { ok: false, reason: 'bulletin' };
  if (!HIVE_ACCOUNT_RE.test(String(bulletin.blog || ''))) return { ok: false, reason: 'bulletin' };
  if (!PERIOD_RE.test(String(bulletin.period || ''))) return { ok: false, reason: 'bulletin' };
  if (!Number.isInteger(bulletin.seq) || bulletin.seq < 1) return { ok: false, reason: 'bulletin' };
  if (!isPlainObject(bulletin.keyring) || typeof bulletin.keyring.iv !== 'string' || typeof bulletin.keyring.ct !== 'string') {
    return { ok: false, reason: 'bulletin' };
  }
  const hasParts = Array.isArray(bulletin.parts) && bulletin.parts.length > 0;
  if ((!Array.isArray(bulletin.entries) || !bulletin.entries.length) && !hasParts) {
    return { ok: false, reason: 'bulletin' };
  }
  if (typeof bulletin.sig !== 'string' || !bulletin.sig) return { ok: false, reason: 'missing-sig' };
  if (String(bulletin.signer || '').toLowerCase() !== String(options.relayAccount || '').toLowerCase()) {
    return { ok: false, reason: 'signer' };
  }
  const delegation = bulletin.delegation;
  if (!isPlainObject(delegation)) return { ok: false, reason: 'delegation' };
  const certHash = options.certHash ?? await certificateHash(options.certificate);
  if (delegation.certHash !== certHash) return { ok: false, reason: 'cert-hash' };
  if (delegation.delegate_account !== options.certificate.delegate_account) return { ok: false, reason: 'delegation-account' };
  if (delegation.delegate !== options.certificate.delegate) return { ok: false, reason: 'delegation-key' };
  if (options.relayPublicKey && options.certificate.delegate !== options.relayPublicKey) {
    return { ok: false, reason: 'delegation-key' };
  }

  let payload: string;
  try {
    payload = await bulletinSigningPayload(bulletin);
  } catch {
    return { ok: false, reason: 'bulletin' };
  }
  const verify = options.verify ?? verifyPostingSignature;
  let ok = false;
  try {
    ok = await verify(payload, bulletin.sig, options.certificate.delegate);
  } catch {
    ok = false;
  }
  return ok ? { ok: true, reason: '', bulletin } : { ok: false, reason: 'signature' };
}

/** Verify each part against the signed manifest and merge entries in order. */
export async function mergeVerifiedParts (
  bulletin: RelayBulletin,
  fetchPart: (permlink: string) => Promise<unknown>
): Promise<RelayBulletin | null> {
  if (!Array.isArray(bulletin.parts) || !bulletin.parts.length) return bulletin;
  const entries: BulletinEntry[] = [];
  for (let index = 0; index < bulletin.parts.length; index++) {
    const descriptor = bulletin.parts[index]!;
    if (!descriptor || typeof descriptor.permlink !== 'string') return null;
    let raw = await fetchPart(descriptor.permlink);
    if (raw && typeof raw === 'object' && 'json_metadata' in (raw as Record<string, unknown>)) {
      let metadata = (raw as { json_metadata: unknown }).json_metadata;
      if (typeof metadata === 'string') {
        try { metadata = JSON.parse(metadata); } catch { return null; }
      }
      if (isPlainObject(metadata) && isPlainObject(metadata.banksia_vault_bulletin_part)) {
        raw = metadata.banksia_vault_bulletin_part;
      }
    }
    if (!isPlainObject(raw)) return null;
    const part = raw as unknown as BulletinPartBody;
    if (part.v !== 1 || part.blog !== bulletin.blog) return null;
    if (part.period !== bulletin.period || Number(part.seq) !== Number(bulletin.seq)) return null;
    if (Number(part.part) !== index + 1 || Number(part.parts) !== bulletin.parts.length) return null;
    if (!Array.isArray(part.entries)) return null;
    const hash = `sha256:${await sha256Hex(canonicalJson(part))}`;
    if (hash !== descriptor.hash) return null;
    entries.push(...part.entries);
  }
  return { ...bulletin, entries };
}

/** Validate a raw entry before wrapping. */
export function isValidBulletinEntry (entry: unknown): entry is BulletinEntry {
  if (!isPlainObject(entry)) return false;
  return typeof entry.rkt === 'string' && RKT_RE.test(entry.rkt) &&
    entry.alg === 'P256-HKDF-SHA256-A256GCM' &&
    typeof entry.epk === 'string' && typeof entry.iv === 'string' && typeof entry.ct === 'string' &&
    typeof entry.tier === 'string' && typeof entry.expires === 'string' && Number.isFinite(Date.parse(entry.expires));
}

export type { GrantHeader };
