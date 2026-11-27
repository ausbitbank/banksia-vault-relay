// banksia.vault.delegate@1 — the creator-signed relay delegation certificate.
//
// W90 is deliberately stricter than the reserved §7.6 sketch: the certificate
// names a dedicated Hive relay account and that account's posting public key.
// The relay never needs (and never receives) a creator key. A new blog metadata
// write without `relay` revokes the certificate immediately.

import { canonicalJson, isPlainObject, sha256Hex } from './crypto.js';
import { DELEGATION_SIG_PREFIX } from './crypto.js';
import { isHivePublicKey, postingKeysFromAccount, verifyPostingSignature } from './signing.js';

export const DELEGATION_ID = 'banksia.vault.delegate';
export const RELAY_CERT_VERSION = 1;
export const RELAY_SCOPE = ['grant', 'bulletin'] as const;

const HIVE_ACCOUNT_RE = /^[a-z][a-z0-9.-]{2,15}$/;
const NONCE_RE = /^[A-Za-z0-9_-]{16,128}$/;

export interface RelayCertificate {
  v: 1;
  id: typeof DELEGATION_ID;
  blog: string;
  delegate_account: string;
  delegate: string;
  scope: string[];
  notBefore: string;
  notAfter: string;
  nonce: string;
  sig?: string;
}

export interface CertificateCheckOptions {
  blog: string;
  relayAccount: string;
  relayPublicKey: string;
  creatorAccount?: unknown;
  creatorPostingKeys?: string[];
  relayAccountObject?: unknown;
  certHash?: string;
  now?: number;
  verify?: (payload: string, signature: string, publicKey: string) => Promise<boolean>;
}

export interface CertificateCheck {
  ok: boolean;
  reason: string;
  certificate?: RelayCertificate;
  hash?: string;
  publicKeys?: string[];
}

function normalizeHiveAccount (value: unknown): string {
  return String(value || '').trim().replace(/^@/, '').toLowerCase();
}

export function isValidAccount (value: unknown): boolean {
  return HIVE_ACCOUNT_RE.test(normalizeHiveAccount(value));
}

function withoutSig (cert: RelayCertificate): Record<string, unknown> {
  const { sig: _sig, ...rest } = cert;
  return rest;
}

/** Canonical certificate hash used by a relay bulletin's `delegation.certHash`. */
export async function certificateHash (cert: RelayCertificate): Promise<string> {
  return `sha256:${await sha256Hex(canonicalJson(withoutSig(cert)))}`;
}

export function delegationSigningPayload (cert: RelayCertificate): string {
  if (!isPlainObject(cert)) throw new Error('The delegation certificate must be an object.');
  return `${DELEGATION_SIG_PREFIX}|${canonicalJson(withoutSig(cert))}`;
}

/** Extract `posting_json_metadata["banksia.io"].blog.vault.relay`. */
export function relayCertificateFromAccount (account: unknown): RelayCertificate | null {
  const source = account as { posting_json_metadata?: unknown } | null;
  let metadata = source?.posting_json_metadata;
  if (typeof metadata === 'string') {
    try {
      metadata = JSON.parse(metadata);
    } catch {
      return null;
    }
  }
  if (!isPlainObject(metadata)) return null;
  const banksia = metadata['banksia.io'];
  if (!isPlainObject(banksia)) return null;
  const blog = banksia.blog;
  if (!isPlainObject(blog)) return null;
  const vault = blog.vault;
  if (!isPlainObject(vault)) return null;
  const relay = vault.relay;
  if (!isPlainObject(relay)) return null;
  return relay as unknown as RelayCertificate;
}

/** Structural validation before any signature work. */
export function parseRelayCertificate (value: unknown): RelayCertificate | null {
  if (!isPlainObject(value)) return null;
  if (value.v !== RELAY_CERT_VERSION) return null;
  if (value.id !== DELEGATION_ID) return null;
  if (!isValidAccount(value.blog)) return null;
  if (!isValidAccount(value.delegate_account)) return null;
  if (!isHivePublicKey(String(value.delegate || ''))) return null;
  if (!Array.isArray(value.scope) || !value.scope.every(item => typeof item === 'string')) return null;
  if (typeof value.notBefore !== 'string' || !Number.isFinite(Date.parse(value.notBefore))) return null;
  if (typeof value.notAfter !== 'string' || !Number.isFinite(Date.parse(value.notAfter))) return null;
  if (typeof value.nonce !== 'string' || !NONCE_RE.test(value.nonce)) return null;
  if (typeof value.sig !== 'string' || !value.sig.trim()) return null;
  // Preserve the signed strings byte-for-byte. Normalising a timestamp (for
  // example adding .000 to a `Z` timestamp) would invalidate the creator's
  // signature even though the value is semantically identical.
  return {
    v: 1,
    id: DELEGATION_ID,
    blog: String(value.blog),
    delegate_account: String(value.delegate_account),
    delegate: String(value.delegate),
    scope: [...value.scope] as string[],
    notBefore: String(value.notBefore),
    notAfter: String(value.notAfter),
    nonce: String(value.nonce),
    sig: String(value.sig)
  };
}

/**
 * Full relay certificate check.
 *
 * Verifies the creator posting signature, blog, relay account, posting key,
 * scope, time window, certificate hash and — when supplied — the relay
 * account's current posting authority. Returns a typed reason, never throws.
 */
export async function verifyRelayCertificate (
  value: unknown,
  options: CertificateCheckOptions
): Promise<CertificateCheck> {
  const cert = parseRelayCertificate(value);
  if (!cert) return { ok: false, reason: 'malformed-certificate' };

  try {
    if (cert.blog !== normalizeHiveAccount(options.blog)) return { ok: false, reason: 'wrong-blog' };
    if (cert.delegate_account !== normalizeHiveAccount(options.relayAccount)) {
      return { ok: false, reason: 'wrong-delegate-account' };
    }
    if (cert.delegate !== options.relayPublicKey) return { ok: false, reason: 'wrong-delegate-key' };
    for (const scope of RELAY_SCOPE) {
      if (!cert.scope.includes(scope)) return { ok: false, reason: `missing-scope-${scope}` };
    }

    const now = Number.isFinite(options.now) ? Number(options.now) : Date.now();
    const notBefore = Date.parse(cert.notBefore);
    const notAfter = Date.parse(cert.notAfter);
    if (!Number.isFinite(notBefore) || !Number.isFinite(notAfter) || notAfter <= notBefore) {
      return { ok: false, reason: 'bad-window' };
    }
    if (now < notBefore) return { ok: false, reason: 'not-yet-valid' };
    if (now > notAfter) return { ok: false, reason: 'expired' };

    const hash = await certificateHash(cert);
    if (options.certHash && options.certHash !== hash) return { ok: false, reason: 'cert-hash-mismatch' };

    const keys = Array.isArray(options.creatorPostingKeys) && options.creatorPostingKeys.length
      ? options.creatorPostingKeys
      : postingKeysFromAccount(options.creatorAccount);
    if (!keys.length) return { ok: false, reason: 'no-creator-posting-key' };

    const verify = options.verify ?? verifyPostingSignature;
    const payload = delegationSigningPayload(cert);
    let verified = false;
    for (const key of keys) {
      if (await verify(payload, cert.sig!, key)) {
        verified = true;
        break;
      }
    }
    if (!verified) return { ok: false, reason: 'bad-creator-signature', hash, publicKeys: keys };

    // The relay account must still control the posting key named by the
    // certificate. A rotated relay key invalidates the delegation.
    const relayKeys = postingKeysFromAccount(options.relayAccountObject);
    if (relayKeys.length && !relayKeys.includes(cert.delegate)) {
      return { ok: false, reason: 'relay-authority-mismatch', hash, publicKeys: keys };
    }

    return { ok: true, reason: '', certificate: cert, hash, publicKeys: keys };
  } catch {
    return { ok: false, reason: 'certificate-error' };
  }
}

/** True when a bulletin's delegation object is shaped for this certificate. */
export function delegationMatchesCertificate (
  delegation: unknown,
  cert: RelayCertificate,
  hash: string
): boolean {
  if (!isPlainObject(delegation)) return false;
  return delegation.certHash === hash &&
    delegation.delegate_account === cert.delegate_account &&
    delegation.delegate === cert.delegate;
}
