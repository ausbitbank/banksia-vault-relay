// Relay-authored bulletin construction and verification.
//
// The wire format is the v1 `banksia_vault_bulletin` object with a non-null
// `delegation` block. The manifest is signed by the dedicated relay account's
// posting key; the creator-signed certificate is referenced by canonical hash.
// Parts are authored by the same relay account and bound by signed hashes.

import {
  BULLETIN_SIG_PREFIX,
  VAULT_ALG,
  base64UrlDecode,
  base64UrlEncode,
  canonicalJson,
  isPlainObject,
  sealKeyring,
  sha256Base64Url,
  sha256Hex
} from './crypto.js';
import type { GrantHeader, WrappedRingKey } from './crypto.js';
import { COMPRESSION_GZIP } from './compression.js';
import { certificateHash, type RelayCertificate } from './certificate.js';
import { verifyPostingSignature } from './signing.js';

export const BULLETIN_MAX_ENTRIES = 300;
export const BULLETIN_MAX_BYTES = 60_000;
export const BULLETIN_V2_VERSION = 2;
export const BULLETIN_SIG_PREFIX_V2 = 'banksia.vault.bulletin.v2';
export const BULLETIN_SHARD_TARGET = 200;
export const BULLETIN_SHARD_MIN = 8;
// 512 shards keeps the signed manifest and every shard inside the 60 KB
// comment budget. Legacy manifests may still use up to 1024.
export const BULLETIN_SHARD_MAX = 512;
export const BULLETIN_SHARD_COUNTS = Object.freeze([8, 16, 32, 64, 128, 256, 512]);
export const BULLETIN_SHARD_ALG_LEGACY = 1;
export const BULLETIN_SHARD_ALG_WIDE = 2;
export const BULLETIN_SHARD_ALG_WIDE_FROM = 256;
const BULLETIN_VERIFY_SHARD_COUNTS = new Set([...BULLETIN_SHARD_COUNTS, 1024]);

const PERIOD_RE = /^\d{4}-(?:0[1-9]|1[0-2])$/;
const HIVE_ACCOUNT_RE = /^[a-z][a-z0-9.-]{2,15}$/;
const RKT_RE = /^[0-9a-f]{16}$/;
const TIER_RE = /^[a-z][a-z0-9_-]{0,31}$/;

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

export interface SealedKeyring {
  alg?: typeof VAULT_ALG;
  comp?: typeof COMPRESSION_GZIP;
  iv: string;
  ct: string;
}

export interface TierKeySetInput {
  keyring: Record<string, string>;
  ringKey: string;
}

export interface RelayBulletin {
  v: 1 | 2;
  blog: string;
  period: string;
  seq: number;
  issued: string;
  keyring: SealedKeyring;
  /** Sealed keyrings for named tiers; the member keyring stays in `keyring`. */
  tierKeyrings?: Record<string, SealedKeyring>;
  entries?: BulletinEntry[];
  parts?: Array<{ permlink: string; hash: string; entries?: number }>;
  ringId?: string;
  shardCount?: number;
  shardAlg?: 1 | 2;
  shards?: ShardDescriptor[];
  claims?: unknown[];
  signer: string;
  delegation: BulletinDelegation;
  sig?: string;
}

/**
 * Compact v2 shard tuple: [rktB64u, epk, iv, ct, expiresEpochSeconds].
 *
 * A sixth element carries the grant tier when it is not `member`, so v2 no
 * longer loses the value that is bound into the HKDF info and AES-GCM AAD.
 * Five-element tuples remain valid and expand as `member`.
 */
export type ShardTuple =
  | [string, string, string, string, number]
  | [string, string, string, string, number, string];

export interface BulletinShard {
  v: 2;
  blog: string;
  period: string;
  shard: number;
  rev: number;
  entries: ShardTuple[];
}

/** Signed manifest descriptor: [shardIndex, revision, sha256Base64Url(shard)]. */
export type ShardDescriptor = [number, number, string];

export interface PlannedShard {
  index: number;
  rev: number;
  hash: string;
  permlink: string;
  entries: ShardTuple[];
  object: BulletinShard;
  changed: boolean;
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

function hexToBytes (value: string): Uint8Array | null {
  const text = String(value || '').toLowerCase();
  if (!/^[0-9a-f]{16}$/.test(text)) return null;
  const bytes = new Uint8Array(8);
  for (let index = 0; index < 8; index++) bytes[index] = Number.parseInt(text.slice(index * 2, index * 2 + 2), 16);
  return bytes;
}

/** 16-hex rkt -> 11-character base64url (8 raw bytes). */
export function compactRkt (rkt: string): string {
  const bytes = hexToBytes(rkt);
  return bytes ? base64UrlEncode(bytes) : '';
}

/** 8-byte base64url rkt -> 16 lowercase hex. */
export function expandRkt (compact: string): string {
  if (typeof compact !== 'string' || !compact) return '';
  try {
    const bytes = base64UrlDecode(compact);
    return bytes.length === 8 ? Buffer.from(bytes).toString('hex') : '';
  } catch {
    return '';
  }
}

export function expiresEpoch (expires: string): number {
  const time = Date.parse(String(expires || ''));
  return Number.isFinite(time) ? Math.floor(time / 1000) : 0;
}

export function epochExpires (epoch: unknown): string {
  const value = Number(epoch);
  return Number.isInteger(value) && value > 0 ? new Date(value * 1000).toISOString() : '';
}

/**
 * The shard a reader thumbprint belongs to.
 *
 * `shardAlg` 2 reads the first 32 bits so shard counts above 256 are fully
 * addressable. Legacy manifests (no `shardAlg`) use the first byte.
 */
export function shardIndexForRkt (
  rkt: string,
  shardCount: number,
  shardAlg: number = BULLETIN_SHARD_ALG_LEGACY
): number {
  const count = Math.trunc(Number(shardCount));
  if (!Number.isInteger(count) || count < 1) return -1;
  const width = Number(shardAlg) === BULLETIN_SHARD_ALG_WIDE ? 8 : 2;
  const first = Number.parseInt(String(rkt || '').slice(0, width), 16);
  return Number.isFinite(first) ? first % count : -1;
}

/** Power-of-two shard width around 200 entries per shard. */
export function shardCountForEntries (entries: number): number {
  const count = Math.max(1, Math.trunc(Number(entries) || 1));
  const target = Math.ceil(count / BULLETIN_SHARD_TARGET);
  let shards = BULLETIN_SHARD_MIN;
  while (shards < target && shards < BULLETIN_SHARD_MAX) shards *= 2;
  return Math.min(shards, BULLETIN_SHARD_MAX);
}

/** Deterministic v2 shard permlink. */
export function shardPermlink (period: string, shard: number, rev: number): string {
  if (!PERIOD_RE.test(String(period || ''))) return '';
  const index = Math.trunc(Number(shard));
  const revision = Math.trunc(Number(rev));
  if (!Number.isInteger(index) || index < 0 || !Number.isInteger(revision) || revision < 1) return '';
  return `vault-${period}-s${index}-r${revision}`;
}

/** Compact a full v1 entry to the v2 tuple. */
export function compactShardEntry (entry: BulletinEntry): ShardTuple | null {
  if (!isPlainObject(entry)) return null;
  const rkt = compactRkt(String(entry.rkt || ''));
  if (!rkt || typeof entry.epk !== 'string' || typeof entry.iv !== 'string' || typeof entry.ct !== 'string') return null;
  const expires = expiresEpoch(String(entry.expires || ''));
  if (!expires) return null;
  const tier = typeof entry.tier === 'string' ? entry.tier.trim() : '';
  if (tier && tier !== 'member') return [rkt, entry.epk, entry.iv, entry.ct, expires, tier];
  return [rkt, entry.epk, entry.iv, entry.ct, expires];
}

/** Expand a v2 tuple into the full reader entry shape. */
export function expandShardEntry (tuple: unknown): BulletinEntry | null {
  if (!Array.isArray(tuple) || (tuple.length !== 5 && tuple.length !== 6)) return null;
  const rkt = expandRkt(String(tuple[0] || ''));
  const expires = epochExpires(tuple[4]);
  if (!rkt || typeof tuple[1] !== 'string' || typeof tuple[2] !== 'string' ||
    typeof tuple[3] !== 'string' || !expires) return null;
  const tier = typeof tuple[5] === 'string' && tuple[5].trim() ? tuple[5].trim() : 'member';
  return {
    rkt,
    alg: 'P256-HKDF-SHA256-A256GCM',
    epk: tuple[1],
    iv: tuple[2],
    ct: tuple[3],
    tier,
    expires
  };
}

export function buildShardObject (input: {
  blog: string;
  period: string;
  shard: number;
  rev: number;
  entries: ShardTuple[];
}): BulletinShard {
  const blog = String(input.blog || '').toLowerCase();
  if (!HIVE_ACCOUNT_RE.test(blog) || !PERIOD_RE.test(input.period)) throw new Error('A valid blog and period are required.');
  if (!Number.isInteger(input.shard) || input.shard < 0) throw new Error('The shard index is invalid.');
  if (!Number.isInteger(input.rev) || input.rev < 1) throw new Error('The shard revision is invalid.');
  return {
    v: BULLETIN_V2_VERSION,
    blog,
    period: input.period,
    shard: input.shard,
    rev: input.rev,
    entries: input.entries.map(tuple => [...tuple] as ShardTuple)
  };
}

export async function shardHash (shard: BulletinShard): Promise<string> {
  return sha256Base64Url(canonicalJson(shard));
}

/**
 * Plan an incremental v2 update. Existing shards with identical canonical entry
 * tuples keep their revision and hash; changed shards get `previous rev + 1`.
 * Existing revisions are considered even when the shard count changes, which
 * avoids reusing a permlink that is already on chain.
 */
export async function planShardUpdates (input: {
  blog: string;
  period: string;
  shardCount: number;
  entries: Array<BulletinEntry | ShardTuple>;
  existingShards?: Array<{ index: number; rev: number; hash: string; entries: ShardTuple[] }>;
  shardAlg?: number;
}): Promise<{ shards: PlannedShard[]; descriptors: ShardDescriptor[]; shardAlg: number }> {
  const count = Math.trunc(Number(input.shardCount));
  if (!BULLETIN_SHARD_COUNTS.includes(count)) {
    throw new Error('The shard count must be a power of two between 8 and 512.');
  }
  const wide = input.shardAlg === undefined
    ? count > BULLETIN_SHARD_ALG_WIDE_FROM
    : Number(input.shardAlg) === BULLETIN_SHARD_ALG_WIDE;
  const shardAlg = wide ? BULLETIN_SHARD_ALG_WIDE : BULLETIN_SHARD_ALG_LEGACY;
  const existingByIndex = new Map<number, { index: number; rev: number; hash: string; entries: ShardTuple[] }>();
  for (const existing of input.existingShards || []) {
    if (!existing || !Number.isInteger(existing.index) || existing.index < 0) continue;
    existingByIndex.set(existing.index, existing);
  }

  const grouped = new Map<number, ShardTuple[]>();
  for (const entry of input.entries || []) {
    const tuple = Array.isArray(entry) && (entry.length === 5 || entry.length === 6)
      ? entry as ShardTuple
      : compactShardEntry(entry as BulletinEntry);
    if (!tuple) throw new Error('A compact shard entry could not be built.');
    const rkt = expandRkt(tuple[0]);
    if (!rkt) throw new Error('A shard entry has an invalid reader thumbprint.');
    const index = shardIndexForRkt(rkt, count, shardAlg);
    if (index < 0) throw new Error('A reader key could not be assigned to a shard.');
    const list = grouped.get(index) || [];
    list.push(tuple);
    grouped.set(index, list);
  }
  for (const list of grouped.values()) list.sort((a, b) => a[0].localeCompare(b[0]));

  const shards: PlannedShard[] = [];
  const descriptors: ShardDescriptor[] = [];
  for (let index = 0; index < count; index++) {
    const tuples = grouped.get(index) || [];
    if (!tuples.length) continue;
    const existing = existingByIndex.get(index);
    if (existing && canonicalJson(existing.entries) === canonicalJson(tuples)) {
      descriptors.push([index, existing.rev, existing.hash]);
      shards.push({
        index,
        rev: existing.rev,
        hash: existing.hash,
        permlink: shardPermlink(input.period, index, existing.rev),
        entries: tuples,
        object: buildShardObject({ blog: input.blog, period: input.period, shard: index, rev: existing.rev, entries: tuples }),
        changed: false
      });
      continue;
    }
    const rev = existing ? existing.rev + 1 : 1;
    const object = buildShardObject({ blog: input.blog, period: input.period, shard: index, rev, entries: tuples });
    const hash = await shardHash(object);
    descriptors.push([index, rev, hash]);
    shards.push({
      index,
      rev,
      hash,
      permlink: shardPermlink(input.period, index, rev),
      entries: tuples,
      object,
      changed: true
    });
  }
  return { shards, descriptors, shardAlg };
}

/** Parse a `banksia_vault_shard` comment body. */
export function parseShard (value: unknown): BulletinShard | null {
  let root = value;
  if (typeof root === 'string') {
    try { root = JSON.parse(root); } catch { return null; }
  }
  if (!isPlainObject(root)) return null;
  const raw = isPlainObject(root.banksia_vault_shard) ? root.banksia_vault_shard : root;
  if (!isPlainObject(raw) || raw.v !== BULLETIN_V2_VERSION) return null;
  if (!HIVE_ACCOUNT_RE.test(String(raw.blog || ''))) return null;
  if (!PERIOD_RE.test(String(raw.period || ''))) return null;
  if (typeof raw.shard !== 'number' || !Number.isInteger(raw.shard) || raw.shard < 0) return null;
  if (typeof raw.rev !== 'number' || !Number.isInteger(raw.rev) || raw.rev < 1) return null;
  if (!Array.isArray(raw.entries)) return null;
  return raw as unknown as BulletinShard;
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
  const prefix = bulletin.v === 2 ? BULLETIN_SIG_PREFIX_V2 : BULLETIN_SIG_PREFIX;
  return `${prefix}|${canonicalJson(await bulletinPayloadObject(bulletin))}`;
}

function byteLength (value: unknown): number {
  return new TextEncoder().encode(JSON.stringify(value)).length;
}

/**
 * Seal every named-tier keyring with its own ring key. The member keyring is
 * sealed separately into `keyring`; `tier` binds each blob so it cannot be
 * moved to another tier or the member slot.
 */
async function sealTierKeyrings (
  tierKeyrings: Record<string, TierKeySetInput> | undefined,
  context: { blog: string; period: string; compact: boolean }
): Promise<Record<string, SealedKeyring> | undefined> {
  if (!tierKeyrings) return undefined;
  if (!isPlainObject(tierKeyrings)) throw new Error('The tier keyrings must be an object.');
  const out: Record<string, SealedKeyring> = {};
  for (const [tier, set] of Object.entries(tierKeyrings)) {
    if (tier === 'member' || !TIER_RE.test(tier)) throw new Error('A tier keyring has an invalid tier id.');
    if (!isPlainObject(set) || !isPlainObject(set.keyring) || typeof set.ringKey !== 'string' || !set.ringKey) {
      throw new Error('A tier keyring is missing its keyring or ring key.');
    }
    const sealed = await sealKeyring(set.keyring, set.ringKey, {
      blog: context.blog,
      period: context.period,
      tier
    });
    out[tier] = context.compact
      ? { ...(sealed.comp ? { comp: sealed.comp } : {}), iv: sealed.iv, ct: sealed.ct }
      : sealed;
  }
  return Object.keys(out).length ? out : undefined;
}

export interface BuildBulletinOptions {
  blog: string;
  period: string;
  seq: number;
  keyring: Record<string, string>;
  ringKey: string;
  tierKeyrings?: Record<string, TierKeySetInput>;
  entries: BulletinEntry[];
  signer: string;
  certificate: RelayCertificate;
  issued?: string;
  sign: (payload: string) => Promise<string>;
  maxEntries?: number;
  maxBytes?: number;
  ringId?: string;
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
  const sealedTiers = await sealTierKeyrings(options.tierKeyrings, { blog, period: options.period, compact: false });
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
      keyring: sealed,
      ...(sealedTiers ? { tierKeyrings: sealedTiers } : {}),
      entries, claims: [], signer, delegation,
      ...(options.ringId ? { ringId: options.ringId } : {})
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
      ...(sealedTiers ? { tierKeyrings: sealedTiers } : {}),
      entries,
      claims: [],
      signer,
      delegation,
      ...(options.ringId ? { ringId: options.ringId } : {})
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
    ...(sealedTiers ? { tierKeyrings: sealedTiers } : {}),
    entries: [],
    parts: parts.map(({ permlink, hash, entries: count }) => ({ permlink, hash, entries: count })),
    claims: [],
    signer,
    delegation,
    ...(options.ringId ? { ringId: options.ringId } : {})
  };
  manifest.sig = await options.sign(await bulletinSigningPayload(manifest));
  return { bulletin: manifest, parts };
}

export interface BuildShardedBulletinOptions {
  blog: string;
  period: string;
  seq: number;
  keyring: Record<string, string>;
  ringKey: string;
  tierKeyrings?: Record<string, TierKeySetInput>;
  shardCount: number;
  descriptors: ShardDescriptor[];
  signer: string;
  certificate: RelayCertificate;
  issued?: string;
  shardAlg?: number;
  ringId?: string;
  sign: (payload: string) => Promise<string>;
}

/** Build and sign a v2 sharded relay manifest. Shards are built separately. */
export async function buildRelayShardedBulletin (options: BuildShardedBulletinOptions): Promise<RelayBulletin> {
  const blog = String(options.blog || '').toLowerCase();
  if (!HIVE_ACCOUNT_RE.test(blog)) throw new Error('A valid blog account is required.');
  if (!PERIOD_RE.test(options.period)) throw new Error('The bulletin period must be YYYY-MM.');
  if (!Number.isInteger(options.seq) || options.seq < 1) throw new Error('The bulletin sequence must be positive.');
  if (!BULLETIN_SHARD_COUNTS.includes(options.shardCount)) {
    throw new Error('The shard count must be a power of two between 8 and 512.');
  }
  const alg = options.shardAlg === undefined
    ? (options.shardCount > BULLETIN_SHARD_ALG_WIDE_FROM ? BULLETIN_SHARD_ALG_WIDE : BULLETIN_SHARD_ALG_LEGACY)
    : (Number(options.shardAlg) === BULLETIN_SHARD_ALG_WIDE ? BULLETIN_SHARD_ALG_WIDE : BULLETIN_SHARD_ALG_LEGACY);
  const signer = String(options.signer || '').toLowerCase();
  if (!HIVE_ACCOUNT_RE.test(signer)) throw new Error('A valid relay account is required.');
  if (!isPlainObject(options.keyring)) throw new Error('The keyring must be an object.');
  const descriptors = options.descriptors.map(descriptor => {
    const [index, rev, hash] = descriptor;
    if (!Number.isInteger(index) || index < 0 || index >= options.shardCount ||
      !Number.isInteger(rev) || rev < 1 || !/^[A-Za-z0-9_-]{43}$/.test(String(hash || ''))) {
      throw new Error('A shard descriptor is invalid.');
    }
    return [index, rev, hash] as ShardDescriptor;
  });
  const sealed = await sealKeyring(options.keyring, options.ringKey, { blog, period: options.period });
  const sealedTiers = await sealTierKeyrings(options.tierKeyrings, { blog, period: options.period, compact: true });
  const delegation: BulletinDelegation = {
    certHash: await certificateHash(options.certificate),
    delegate_account: options.certificate.delegate_account,
    delegate: options.certificate.delegate
  };
  const bulletin: RelayBulletin = {
    v: 2,
    blog,
    period: options.period,
    seq: options.seq,
    issued: options.issued ?? new Date().toISOString(),
    keyring: { ...(sealed.comp ? { comp: sealed.comp } : {}), iv: sealed.iv, ct: sealed.ct },
    ...(sealedTiers ? { tierKeyrings: sealedTiers } : {}),
    shardCount: options.shardCount,
    shards: descriptors,
    ...(alg === BULLETIN_SHARD_ALG_WIDE ? { shardAlg: BULLETIN_SHARD_ALG_WIDE } : {}),
    signer,
    delegation,
    ...(options.ringId ? { ringId: options.ringId } : {})
  };
  bulletin.sig = await options.sign(await bulletinSigningPayload(bulletin));
  return bulletin;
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
  if (bulletin.v !== 1 && bulletin.v !== 2) return { ok: false, reason: 'bulletin' };
  if (!HIVE_ACCOUNT_RE.test(String(bulletin.blog || ''))) return { ok: false, reason: 'bulletin' };
  if (!PERIOD_RE.test(String(bulletin.period || ''))) return { ok: false, reason: 'bulletin' };
  if (!Number.isInteger(bulletin.seq) || bulletin.seq < 1) return { ok: false, reason: 'bulletin' };
  if (!isPlainObject(bulletin.keyring) || typeof bulletin.keyring.iv !== 'string' || typeof bulletin.keyring.ct !== 'string') {
    return { ok: false, reason: 'bulletin' };
  }
  if (bulletin.tierKeyrings !== undefined) {
    if (!isPlainObject(bulletin.tierKeyrings)) return { ok: false, reason: 'bulletin' };
    for (const [tier, sealed] of Object.entries(bulletin.tierKeyrings)) {
      if (tier === 'member' || !TIER_RE.test(tier)) return { ok: false, reason: 'bulletin' };
      if (!isPlainObject(sealed)) return { ok: false, reason: 'bulletin' };
      if (sealed.alg !== undefined && sealed.alg !== VAULT_ALG) return { ok: false, reason: 'bulletin' };
      if (sealed.comp !== undefined && sealed.comp !== COMPRESSION_GZIP) return { ok: false, reason: 'bulletin' };
      if (typeof sealed.iv !== 'string' || typeof sealed.ct !== 'string') return { ok: false, reason: 'bulletin' };
    }
  }
  if (bulletin.v === 2) {
    if (bulletin.shardAlg !== undefined && bulletin.shardAlg !== 1 && bulletin.shardAlg !== 2) {
      return { ok: false, reason: 'bulletin' };
    }
    const shardCount = Number(bulletin.shardCount);
    if (!Number.isInteger(shardCount) || !BULLETIN_VERIFY_SHARD_COUNTS.has(shardCount)) {
      return { ok: false, reason: 'bulletin' };
    }
    if (!Array.isArray(bulletin.shards) || bulletin.shards.length === 0) return { ok: false, reason: 'bulletin' };
    for (const descriptor of bulletin.shards) {
      if (!Array.isArray(descriptor) || descriptor.length !== 3) return { ok: false, reason: 'bulletin' };
      const [index, rev, hash] = descriptor;
      if (!Number.isInteger(index) || index < 0 || index >= shardCount) return { ok: false, reason: 'bulletin' };
      if (!Number.isInteger(rev) || rev < 1 || !/^[A-Za-z0-9_-]{43}$/.test(String(hash || ''))) {
        return { ok: false, reason: 'bulletin' };
      }
    }
  } else {
    const hasParts = Array.isArray(bulletin.parts) && bulletin.parts.length > 0;
    if ((!Array.isArray(bulletin.entries) || !bulletin.entries.length) && !hasParts) {
      return { ok: false, reason: 'bulletin' };
    }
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

/** Fetch and verify every shard named by a v2 manifest, then merge entries. */
export async function mergeVerifiedShards (
  bulletin: RelayBulletin,
  fetchShard: (permlink: string) => Promise<unknown>,
  { only = null }: { only?: number[] | null } = {}
): Promise<RelayBulletin | null> {
  if (bulletin.v !== 2 || !Array.isArray(bulletin.shards) || !Number.isInteger(bulletin.shardCount)) return null;
  const wanted = only === null ? bulletin.shards : bulletin.shards.filter(descriptor => only.includes(descriptor[0]));
  const entries: BulletinEntry[] = [];
  for (const descriptor of wanted) {
    const [index, rev, hash] = descriptor;
    const permlink = shardPermlink(bulletin.period, index, rev);
    if (!permlink) return null;
    let raw = await fetchShard(permlink);
    if (raw && typeof raw === 'object' && 'json_metadata' in (raw as Record<string, unknown>)) {
      let metadata = (raw as { json_metadata: unknown }).json_metadata;
      if (typeof metadata === 'string') {
        try { metadata = JSON.parse(metadata); } catch { return null; }
      }
      raw = metadata;
    }
    const shard = parseShard(raw);
    if (!shard) return null;
    if (shard.blog !== bulletin.blog || shard.period !== bulletin.period || shard.shard !== index || shard.rev !== rev) {
      return null;
    }
    if (await shardHash(shard) !== hash) return null;
    const expanded = shard.entries.map(expandShardEntry);
    if (expanded.some(entry => !entry)) return null;
    entries.push(...expanded as BulletinEntry[]);
  }
  return { ...bulletin, entries };
}

/** Validate a raw v1 entry, including compact entries that omit defaults. */
export function isValidBulletinEntry (entry: unknown): entry is BulletinEntry {
  if (!isPlainObject(entry)) return false;
  return typeof entry.rkt === 'string' && RKT_RE.test(entry.rkt) &&
    (entry.alg === undefined || entry.alg === 'P256-HKDF-SHA256-A256GCM') &&
    typeof entry.epk === 'string' && typeof entry.iv === 'string' && typeof entry.ct === 'string' &&
    (entry.tier === undefined || typeof entry.tier === 'string') &&
    typeof entry.expires === 'string' && Number.isFinite(Date.parse(entry.expires));
}

export type { GrantHeader };
