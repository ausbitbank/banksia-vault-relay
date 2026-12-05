// Encrypted relay vault bundle (`banksia.vault.relay@1`).
//
// The creator exports this file from the Banksia dashboard. It contains the
// keyring and the current ring key, encrypted with a passphrase using
// PBKDF2-SHA256 (310k) + AES-256-GCM. The AAD binds the bundle to the blog and
// relay account, so a bundle cannot be replayed for another relay.
//
// The relay only holds the ciphertext at rest and decrypts into memory. The
// plaintext is the trust boundary: a compromised relay can leak content or
// issue free grants, but cannot post as the creator or move funds.

import {
  PBKDF2_ITERATIONS,
  RELAY_BUNDLE_AAD_PREFIX,
  base64UrlDecode,
  canonicalJson,
  isPlainObject,
  openWithPassphrase,
  sealWithPassphrase,
  sha256Hex,
  type PassphraseEnvelope,
  zeroBytes
} from './crypto.js';
import { normalizeAccount } from './payments.js';

export const RELAY_BUNDLE_TYPE = 'banksia.vault.relay@1';
export const RELAY_BUNDLE_VERSION = 1;

const PERIOD_RE = /^\d{4}-(?:0[1-9]|1[0-2])$/;
const TIER_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const AES_KEY_BYTES = 32;

export interface RelayBundle extends PassphraseEnvelope {
  v: 1;
  type: typeof RELAY_BUNDLE_TYPE;
  blog: string;
  relay_account: string;
}

export interface RelayTierKeySet {
  /** Current content-key period for this tier. */
  kid: string;
  keyring: Record<string, string>;
  ringKid: string;
  ringKey: string;
  /** Optional opaque ring identifier for this tier. */
  ringId?: string;
}

export interface RelayBundlePlaintext {
  keyring: Record<string, string>;
  ringKid: string;
  ringKey: string;
  period: string;
  createdAt: string;
  /** Optional opaque ring identifier, matching the dashboard's vault.ringId. */
  ringId?: string;
  /**
   * Optional named-tier key sets from the creator vault. `member` stays in the
   * top-level fields; every other tier is sealed into `tierKeyrings` and the
   * relay wraps the product's tier with the matching ring key.
   */
  tierKeys?: Record<string, RelayTierKeySet>;
}

export function relayBundleAad (blog: string, relayAccount: string): string {
  return `${RELAY_BUNDLE_AAD_PREFIX}|${normalizeAccount(blog)}|${normalizeAccount(relayAccount)}`;
}

function isRawKey (value: unknown): value is string {
  if (typeof value !== 'string' || !value) return false;
  try {
    return base64UrlDecode(value).length === AES_KEY_BYTES;
  } catch {
    return false;
  }
}

function validateKeyring (keyring: Record<string, string>, label: string): void {
  for (const [kid, key] of Object.entries(keyring)) {
    if (!PERIOD_RE.test(kid)) throw new Error(`The ${label} contains an invalid period.`);
    if (!isRawKey(key)) throw new Error(`The ${label} contains an invalid content key.`);
  }
}

function validateTierKeys (value: unknown): Record<string, RelayTierKeySet> | undefined {
  if (value === undefined || value === null) return undefined;
  if (!isPlainObject(value)) throw new Error('The relay bundle tierKeys must be an object.');
  const out: Record<string, RelayTierKeySet> = {};
  for (const [tier, raw] of Object.entries(value)) {
    if (tier === 'member' || !TIER_RE.test(tier)) {
      throw new Error('The relay bundle tierKeys contains an invalid tier id.');
    }
    if (!isPlainObject(raw)) throw new Error(`The relay bundle tierKeys[${tier}] must be an object.`);
    const kid = raw.kid;
    const ringKid = raw.ringKid;
    const ringKey = raw.ringKey;
    const keyring = raw.keyring;
    if (typeof kid !== 'string' || !PERIOD_RE.test(kid)) {
      throw new Error(`The relay bundle tierKeys[${tier}] kid must be YYYY-MM.`);
    }
    if (typeof ringKid !== 'string' || !PERIOD_RE.test(ringKid)) {
      throw new Error(`The relay bundle tierKeys[${tier}] ringKid must be YYYY-MM.`);
    }
    if (!isPlainObject(keyring)) throw new Error(`The relay bundle tierKeys[${tier}] keyring is missing.`);
    validateKeyring(keyring as Record<string, string>, `relay bundle tierKeys[${tier}] keyring`);
    if (!isRawKey(ringKey)) throw new Error(`The relay bundle tierKeys[${tier}] ringKey must be a 32-byte base64url key.`);
    if (raw.ringId !== undefined && (typeof raw.ringId !== 'string' || !raw.ringId.trim())) {
      throw new Error(`The relay bundle tierKeys[${tier}] ringId must be a non-empty string when present.`);
    }
    out[tier] = {
      kid,
      keyring: keyring as Record<string, string>,
      ringKid,
      ringKey,
      ...(typeof raw.ringId === 'string' && raw.ringId.trim() ? { ringId: raw.ringId.trim() } : {})
    };
  }
  return Object.keys(out).length ? out : undefined;
}

export function validateBundlePlaintext (value: unknown): RelayBundlePlaintext {
  if (!isPlainObject(value)) throw new Error('The relay bundle payload must be an object.');
  const keyring = value.keyring;
  if (!isPlainObject(keyring)) throw new Error('The relay bundle keyring is missing.');
  validateKeyring(keyring as Record<string, string>, 'relay bundle keyring');
  if (typeof value.ringKid !== 'string' || !PERIOD_RE.test(value.ringKid)) {
    throw new Error('The relay bundle ringKid must be YYYY-MM.');
  }
  if (!isRawKey(value.ringKey)) throw new Error('The relay bundle ringKey must be a 32-byte base64url key.');
  if (typeof value.period !== 'string' || !PERIOD_RE.test(value.period)) {
    throw new Error('The relay bundle period must be YYYY-MM.');
  }
  if (typeof value.createdAt !== 'string' || !Number.isFinite(Date.parse(value.createdAt))) {
    throw new Error('The relay bundle createdAt timestamp is invalid.');
  }
  if (value.ringId !== undefined && (typeof value.ringId !== 'string' || !value.ringId.trim())) {
    throw new Error('The relay bundle ringId must be a non-empty string when present.');
  }
  const tierKeys = validateTierKeys(value.tierKeys);
  return {
    keyring: keyring as Record<string, string>,
    ringKid: value.ringKid,
    ringKey: value.ringKey,
    period: value.period,
    createdAt: new Date(value.createdAt).toISOString(),
    ...(value.ringId ? { ringId: String(value.ringId).trim() } : {}),
    ...(tierKeys ? { tierKeys } : {})
  };
}

/** Build the encrypted bundle envelope. Used by the dashboard and test fixtures. */
export async function createRelayBundle (
  plaintext: RelayBundlePlaintext,
  passphrase: string,
  options: { blog: string; relayAccount: string; iterations?: number }
): Promise<RelayBundle> {
  const payload = validateBundlePlaintext(plaintext);
  const blog = normalizeAccount(options.blog);
  const relayAccount = normalizeAccount(options.relayAccount);
  if (!blog || !relayAccount) throw new Error('A blog and relay account are required.');
  const envelope = await sealWithPassphrase(
    payload,
    passphrase,
    relayBundleAad(blog, relayAccount),
    { iterations: options.iterations ?? PBKDF2_ITERATIONS }
  );
  return {
    v: 1,
    type: RELAY_BUNDLE_TYPE,
    blog,
    relay_account: relayAccount,
    ...envelope
  };
}

export function parseRelayBundle (value: unknown): RelayBundle {
  let bundle = value;
  if (typeof bundle === 'string') {
    try {
      bundle = JSON.parse(bundle);
    } catch {
      throw new Error('The relay bundle is not valid JSON.');
    }
  }
  if (!isPlainObject(bundle)) throw new Error('The relay bundle must be an object.');
  if (bundle.v !== RELAY_BUNDLE_VERSION) throw new Error('Unsupported relay bundle version.');
  if (bundle.type !== RELAY_BUNDLE_TYPE) throw new Error('This is not a banksia.vault.relay@1 bundle.');
  if (typeof bundle.blog !== 'string' || !bundle.blog) throw new Error('The relay bundle blog is missing.');
  if (typeof bundle.relay_account !== 'string' || !bundle.relay_account) {
    throw new Error('The relay bundle relay account is missing.');
  }
  if (!isPlainObject(bundle.kdf)) throw new Error('The relay bundle KDF is missing.');
  return bundle as unknown as RelayBundle;
}

/**
 * Decrypt a relay bundle, binding the expected blog and relay account.
 * Throws a generic error for a wrong passphrase; callers must not log details.
 */
export async function openRelayBundle (
  value: unknown,
  passphrase: string,
  expected: { blog: string; relayAccount: string }
): Promise<{ bundle: RelayBundle; plaintext: RelayBundlePlaintext; fingerprint: string }> {
  const bundle = parseRelayBundle(value);
  const blog = normalizeAccount(expected.blog);
  const relayAccount = normalizeAccount(expected.relayAccount);
  if (bundle.blog !== blog) throw new Error('The relay bundle belongs to a different blog.');
  if (bundle.relay_account !== relayAccount) throw new Error('The relay bundle belongs to a different relay account.');

  const raw = await openWithPassphrase(bundle, passphrase, relayBundleAad(blog, relayAccount));
  const plaintext = validateBundlePlaintext(raw);
  const fingerprint = await sha256Hex(canonicalJson({ blog, relayAccount, period: plaintext.period, ringKid: plaintext.ringKid }));
  return { bundle, plaintext, fingerprint };
}

/** Zero a plaintext key buffer after use. Strings remain immutable in JS. */
export function zeroBundlePlaintext (plaintext: RelayBundlePlaintext | null): void {
  if (!plaintext) return;
  try {
    zeroBytes(base64UrlDecode(plaintext.ringKey));
    for (const key of Object.values(plaintext.keyring)) zeroBytes(base64UrlDecode(key));
    for (const set of Object.values(plaintext.tierKeys || {})) {
      zeroBytes(base64UrlDecode(set.ringKey));
      for (const key of Object.values(set.keyring)) zeroBytes(base64UrlDecode(key));
    }
  } catch {
    // Best effort only.
  }
}
