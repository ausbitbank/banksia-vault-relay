// Independent WebCrypto implementation of the banksia.vault@1 primitives the
// relay needs. No third-party crypto library is used: AES-256-GCM,
// P-256 ECDH, HKDF-SHA256, PBKDF2-SHA256 and SHA-256 come from Node's
// globalThis.crypto.subtle.
//
// The relay never encrypts or decrypts post payloads in production. Content
// helpers are included because they are the normative v1 vectors and because
// the integration tests need a reader-side decryptor.

import {
  COMPRESSION_GZIP,
  DEFAULT_DECOMPRESSED_LIMIT,
  gzipIfSmaller,
  gunzipWithLimit
} from './compression.js';

export const VAULT_VERSION = 1;
export const VAULT_ALG = 'A256GCM';
export const VAULT_WRAP_ALG = 'P256-HKDF-SHA256-A256GCM';
export const VAULT_WRAP_INFO_PREFIX = 'banksia.vault.wrap.v1';
export const CONTENT_AAD_PREFIX = 'banksia.vault.content.v1';
export const KEYRING_AAD_PREFIX = 'banksia.vault.keyring.v1';
export const BULLETIN_SIG_PREFIX = 'banksia.vault.bulletin.v1';
export const GRANT_SIG_PREFIX = 'banksia.vault.grant.v1';
export const DELEGATION_SIG_PREFIX = 'banksia.vault.delegation.v1';
export const RELAY_BUNDLE_AAD_PREFIX = 'banksia.vault.relay@1';

export const AES_KEY_BYTES = 32;
export const GCM_IV_BYTES = 12;
export const GCM_TAG_BYTES = 16;
export const P256_UNCOMPRESSED_BYTES = 65;
export const PBKDF2_SALT_BYTES = 16;
export const PBKDF2_ITERATIONS = 310_000;

const READER_KEY_PREFIX = 'p256:';
const HEX_64_RE = /^[0-9a-f]{64}$/;
const BASE64URL_RE = /^[A-Za-z0-9_-]*={0,2}$/;

export class VaultCryptoError extends Error {
  readonly code: string;

  constructor (code: string, message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = 'VaultCryptoError';
    this.code = code;
  }
}

// The DOM lib's BufferSource is stricter than Node's Uint8Array generic; the
// runtime API is standard WebCrypto, so this boundary stays intentionally thin.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
function subtle (): any {
  const api = globalThis.crypto?.subtle;
  if (!api) throw new VaultCryptoError('VAULT_UNAVAILABLE', 'WebCrypto is not available in this environment.');
  return api;
}

export function isPlainObject (value: unknown): value is Record<string, unknown> {
  if (!value || typeof value !== 'object') return false;
  if (Object.prototype.toString.call(value) !== '[object Object]') return false;
  const proto = Object.getPrototypeOf(value);
  return proto === null || Object.getPrototypeOf(proto) === null;
}

function utf8 (value: string): Uint8Array {
  return new TextEncoder().encode(value);
}

function concatBytes (...parts: Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, part) => sum + part.length, 0);
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function bytesToHex (bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

/**
 * Canonical JSON as specified by banksia.vault@1 §5.
 *
 * Keys sort by UTF-16 code units, numbers must be finite integers and every
 * non-plain object is rejected instead of silently serialized.
 */
export function canonicalJson (value: unknown): string {
  return serializeCanonical(value, new Set());
}

function serializeCanonical (value: unknown, seen: Set<object>): string {
  if (value === null) return 'null';
  const type = typeof value;
  if (type === 'boolean') return value ? 'true' : 'false';
  if (type === 'string') return JSON.stringify(value);
  if (type === 'number') {
    if (!Number.isFinite(value) || !Number.isInteger(value)) {
      throw new VaultCryptoError('VAULT_BAD_INPUT', 'Canonical JSON only accepts finite integers.');
    }
    return JSON.stringify(value);
  }
  if (type !== 'object') {
    throw new VaultCryptoError('VAULT_BAD_INPUT', `Canonical JSON cannot serialize ${type}.`);
  }
  if (seen.has(value as object)) {
    throw new VaultCryptoError('VAULT_BAD_INPUT', 'Canonical JSON cannot serialize cyclic structures.');
  }
  seen.add(value as object);
  try {
    if (Array.isArray(value)) {
      return '[' + value.map(item => serializeCanonical(item, seen)).join(',') + ']';
    }
    if (!isPlainObject(value)) {
      throw new VaultCryptoError('VAULT_BAD_INPUT', 'Canonical JSON only accepts plain objects.');
    }
    const keys = Object.keys(value).sort();
    return '{' + keys.map(key => {
      return JSON.stringify(key) + ':' + serializeCanonical(value[key], seen);
    }).join(',') + '}';
  } finally {
    seen.delete(value as object);
  }
}

/** RFC 4648 §5 base64url without padding. */
export function base64UrlEncode (value: Uint8Array | ArrayBuffer): string {
  const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
  return Buffer.from(bytes).toString('base64url');
}

/** Strict base64url decode. Padded input is accepted; invalid alphabet/length is not. */
export function base64UrlDecode (value: string): Uint8Array {
  if (typeof value !== 'string') throw new VaultCryptoError('VAULT_BAD_INPUT', 'base64url input must be a string.');
  const text = value.trim();
  if (!BASE64URL_RE.test(text)) {
    throw new VaultCryptoError('VAULT_BAD_INPUT', 'Malformed base64url value.');
  }
  const unpadded = text.replace(/=+$/, '');
  if (unpadded.length % 4 === 1) {
    throw new VaultCryptoError('VAULT_BAD_INPUT', 'Malformed base64url length.');
  }
  const bytes = Buffer.from(unpadded, 'base64url');
  // Buffer silently ignores some malformed input; re-encode to prove the value.
  if (Buffer.from(bytes).toString('base64url') !== unpadded) {
    throw new VaultCryptoError('VAULT_BAD_INPUT', 'Malformed base64url value.');
  }
  return new Uint8Array(bytes);
}

export function randomBytes (length: number): Uint8Array {
  if (!Number.isInteger(length) || length <= 0) throw new VaultCryptoError('VAULT_BAD_INPUT', 'Invalid random byte length.');
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

export function randomKey (): string {
  return base64UrlEncode(randomBytes(AES_KEY_BYTES));
}

export async function sha256Hex (value: string | Uint8Array): Promise<string> {
  const bytes = typeof value === 'string' ? utf8(value) : value;
  const digest = await subtle().digest('SHA-256', bytes);
  return bytesToHex(new Uint8Array(digest));
}

export async function sha256Base64Url (value: string | Uint8Array): Promise<string> {
  const bytes = typeof value === 'string' ? utf8(value) : value;
  const digest = await subtle().digest('SHA-256', bytes);
  return base64UrlEncode(new Uint8Array(digest));
}

function rawKeyBytes (keyB64: string, label: string): Uint8Array {
  let bytes: Uint8Array;
  try {
    bytes = base64UrlDecode(keyB64);
  } catch (error) {
    throw new VaultCryptoError('VAULT_BAD_KEY', `The ${label} is not valid base64url.`, { cause: error });
  }
  if (bytes.length !== AES_KEY_BYTES) {
    throw new VaultCryptoError('VAULT_BAD_KEY', `The ${label} must be 32 bytes.`);
  }
  return bytes;
}

async function importAesKey (keyB64: string, label: string): Promise<CryptoKey> {
  const bytes = rawKeyBytes(keyB64, label);
  try {
    return await subtle().importKey('raw', bytes, { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
  } catch (error) {
    throw new VaultCryptoError('VAULT_BAD_KEY', `The ${label} could not be imported.`, { cause: error });
  }
}

async function aesGcmEncrypt (key: CryptoKey, plaintext: Uint8Array, iv: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  try {
    const ct = await subtle().encrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      key,
      plaintext
    );
    return new Uint8Array(ct);
  } catch (error) {
    throw new VaultCryptoError('VAULT_TAG', 'The payload could not be encrypted.', { cause: error });
  }
}

async function aesGcmDecrypt (key: CryptoKey, ciphertext: Uint8Array, iv: Uint8Array, aad: Uint8Array): Promise<Uint8Array> {
  if (ciphertext.length < GCM_TAG_BYTES) {
    throw new VaultCryptoError('VAULT_TAG', 'The ciphertext is too short to contain an AES-GCM tag.');
  }
  try {
    const plain = await subtle().decrypt(
      { name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 },
      key,
      ciphertext
    );
    return new Uint8Array(plain);
  } catch (error) {
    throw new VaultCryptoError('VAULT_TAG', 'Decryption failed: key, IV or authenticated data mismatch.', { cause: error });
  }
}

export async function importP256PublicKey (value: string | Uint8Array): Promise<CryptoKey> {
  let bytes: Uint8Array;
  if (typeof value === 'string') {
    const raw = value.startsWith(READER_KEY_PREFIX) ? value.slice(READER_KEY_PREFIX.length) : value;
    bytes = base64UrlDecode(raw);
  } else {
    bytes = value;
  }
  if (bytes.length !== P256_UNCOMPRESSED_BYTES || bytes[0] !== 0x04) {
    throw new VaultCryptoError('VAULT_BAD_KEY', 'The reader public key must be a 65-byte uncompressed P-256 point.');
  }
  try {
    return await subtle().importKey('raw', bytes, { name: 'ECDH', namedCurve: 'P-256' }, true, []);
  } catch (error) {
    throw new VaultCryptoError('VAULT_BAD_KEY', 'The reader public key is not a valid P-256 point.', { cause: error });
  }
}

async function exportPublicKeyBytes (key: CryptoKey): Promise<Uint8Array> {
  return new Uint8Array(await subtle().exportKey('raw', key));
}

export async function readerPublicKeyBytes (value: string): Promise<Uint8Array> {
  const key = await importP256PublicKey(value);
  return exportPublicKeyBytes(key);
}

/** 16 lowercase hex characters: SHA-256(65-byte point)[0..16]. */
export async function readerKeyThumbprint (publicKey: string | Uint8Array): Promise<string> {
  const bytes = typeof publicKey === 'string'
    ? await readerPublicKeyBytes(publicKey)
    : publicKey;
  const digest = new Uint8Array(await subtle().digest('SHA-256', bytes));
  return bytesToHex(digest).slice(0, 16);
}

export async function isP256PublicKey (value: string): Promise<boolean> {
  try {
    await importP256PublicKey(value);
    return true;
  } catch {
    return false;
  }
}

/** Import a reader private JWK (used by tests and the reader integration). */
export async function importP256PrivateJwk (jwk: JsonWebKey, extractable = true): Promise<CryptoKey> {
  if (!isPlainObject(jwk) || jwk.kty !== 'EC' || jwk.crv !== 'P-256' || typeof jwk.d !== 'string') {
    throw new VaultCryptoError('VAULT_BAD_KEY', 'The private JWK must be an EC P-256 key.');
  }
  try {
    return await subtle().importKey('jwk', jwk, { name: 'ECDH', namedCurve: 'P-256' }, extractable, ['deriveBits']);
  } catch (error) {
    throw new VaultCryptoError('VAULT_BAD_KEY', 'The reader private key could not be imported.', { cause: error });
  }
}

async function hkdfWrapKey (sharedSecret: Uint8Array, readerBytes: Uint8Array, epkBytes: Uint8Array, header: Record<string, unknown>): Promise<CryptoKey> {
  const salt = concatBytes(epkBytes, readerBytes, utf8(VAULT_WRAP_INFO_PREFIX));
  const info = utf8(canonicalJson(header));
  try {
    const hkdfKey = await subtle().importKey('raw', sharedSecret, 'HKDF', false, ['deriveKey']);
    return await subtle().deriveKey(
      { name: 'HKDF', hash: 'SHA-256', salt, info },
      hkdfKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } catch (error) {
    throw new VaultCryptoError('VAULT_BAD_KEY', 'The ring wrapping key could not be derived.', { cause: error });
  }
}

function normalizeEpk (epk: string): Uint8Array {
  const bytes = base64UrlDecode(epk);
  if (bytes.length !== P256_UNCOMPRESSED_BYTES || bytes[0] !== 0x04) {
    throw new VaultCryptoError('VAULT_BAD_KEY', 'The ephemeral public key must be a 65-byte uncompressed P-256 point.');
  }
  return bytes;
}

function decompressOrThrow (bytes: Uint8Array, limit: number = DEFAULT_DECOMPRESSED_LIMIT): Uint8Array {
  try {
    return gunzipWithLimit(bytes, limit);
  } catch (error) {
    throw new VaultCryptoError('VAULT_BAD_INPUT', 'The compressed payload could not be read.', { cause: error });
  }
}

export interface GrantHeader {
  blog: string;
  rkt: string;
  period: string;
  tier: string;
  expires: string;
  [key: string]: unknown;
}

export interface WrappedRingKey {
  alg: typeof VAULT_WRAP_ALG;
  epk: string;
  iv: string;
  ct: string;
}

/** §9.2 ring-key wrap. Produces a fresh ephemeral key and 12-byte IV. */
export async function wrapRingKey (
  ringKeyB64: string,
  readerPublicKey: string,
  header: GrantHeader
): Promise<WrappedRingKey> {
  const ringBytes = rawKeyBytes(ringKeyB64, 'ring key');
  const readerKey = await importP256PublicKey(readerPublicKey);
  const readerBytes = await exportPublicKeyBytes(readerKey);

  let ephemeral: CryptoKeyPair;
  try {
    ephemeral = await subtle().generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']) as CryptoKeyPair;
  } catch (error) {
    throw new VaultCryptoError('VAULT_BAD_KEY', 'The ephemeral wrapping key could not be generated.', { cause: error });
  }
  const epkBytes = new Uint8Array(await subtle().exportKey('raw', ephemeral.publicKey));

  let secret: Uint8Array;
  try {
    const bits = await subtle().deriveBits({ name: 'ECDH', public: readerKey }, ephemeral.privateKey, 256);
    secret = new Uint8Array(bits);
  } catch (error) {
    throw new VaultCryptoError('VAULT_BAD_KEY', 'ECDH key agreement failed.', { cause: error });
  }

  const kek = await hkdfWrapKey(secret, readerBytes, epkBytes, header);
  const iv = randomBytes(GCM_IV_BYTES);
  const ct = await aesGcmEncrypt(kek, ringBytes, iv, utf8(canonicalJson(header)));
  return {
    alg: VAULT_WRAP_ALG,
    epk: base64UrlEncode(epkBytes),
    iv: base64UrlEncode(iv),
    ct: base64UrlEncode(ct)
  };
}

/** §9.2 reverse direction, used by the integration test reader. */
export async function unwrapRingKey (
  entry: WrappedRingKey,
  readerPrivateKey: CryptoKey,
  header: GrantHeader,
  readerPublicKey: string
): Promise<string> {
  if (entry.alg !== VAULT_WRAP_ALG && entry.alg !== VAULT_ALG) {
    throw new VaultCryptoError('VAULT_BAD_INPUT', `Unsupported ring key wrap algorithm: ${entry.alg}`);
  }
  const readerKey = await importP256PublicKey(readerPublicKey);
  const readerBytes = await exportPublicKeyBytes(readerKey);
  const epkBytes = normalizeEpk(entry.epk);
  const epkKey = await importP256PublicKey(epkBytes);
  const bits = await subtle().deriveBits({ name: 'ECDH', public: epkKey }, readerPrivateKey, 256);
  const kek = await hkdfWrapKey(new Uint8Array(bits), readerBytes, epkBytes, header);
  const iv = base64UrlDecode(entry.iv);
  if (iv.length !== GCM_IV_BYTES) throw new VaultCryptoError('VAULT_BAD_INPUT', 'The wrapping IV must be 12 bytes.');
  const ring = await aesGcmDecrypt(kek, base64UrlDecode(entry.ct), iv, utf8(canonicalJson(header)));
  if (ring.length !== AES_KEY_BYTES) throw new VaultCryptoError('VAULT_BAD_KEY', 'The unwrapped ring key is not 32 bytes.');
  return base64UrlEncode(ring);
}

/** §9.3 keyring seal. AAD is `banksia.vault.keyring.v1|blog|period[|tier]`. */
export async function sealKeyring (
  keyring: Record<string, string>,
  ringKeyB64: string,
  context: { blog: string; period: string; tier?: string }
): Promise<{ alg: typeof VAULT_ALG; comp?: typeof COMPRESSION_GZIP; iv: string; ct: string }> {
  if (!isPlainObject(keyring)) throw new VaultCryptoError('VAULT_BAD_INPUT', 'The keyring must be an object.');
  const key = await importAesKey(ringKeyB64, 'ring key');
  const iv = randomBytes(GCM_IV_BYTES);
  const aad = utf8(keyringAad(context));
  const packed = gzipIfSmaller(utf8(canonicalJson(keyring)));
  const ct = await aesGcmEncrypt(key, packed.bytes, iv, aad);
  return {
    alg: VAULT_ALG,
    ...(packed.comp ? { comp: packed.comp } : {}),
    iv: base64UrlEncode(iv),
    ct: base64UrlEncode(ct)
  };
}

/**
 * `member` keeps the two-field AAD so legacy bulletins stay readable. A named
 * tier appends its id, which stops a tier blob being moved into another tier or
 * the member slot.
 */
function keyringAad (context: { blog: string; period: string; tier?: string }): string {
  const tier = typeof context.tier === 'string' ? context.tier.trim() : '';
  if (tier && tier !== 'member') {
    return `${KEYRING_AAD_PREFIX}|${context.blog}|${context.period}|${tier}`;
  }
  return `${KEYRING_AAD_PREFIX}|${context.blog}|${context.period}`;
}

export async function openKeyring (
  sealed: { alg?: string; comp?: string; iv: string; ct: string },
  ringKeyB64: string,
  context: { blog: string; period: string; tier?: string }
): Promise<Record<string, string>> {
  if (sealed.alg !== undefined && sealed.alg !== VAULT_ALG) {
    throw new VaultCryptoError('VAULT_BAD_INPUT', `Unsupported keyring algorithm: ${sealed.alg}`);
  }
  const key = await importAesKey(ringKeyB64, 'ring key');
  const iv = base64UrlDecode(sealed.iv);
  if (iv.length !== GCM_IV_BYTES) throw new VaultCryptoError('VAULT_BAD_INPUT', 'The keyring IV must be 12 bytes.');
  const aad = utf8(keyringAad(context));
  let plain = await aesGcmDecrypt(key, base64UrlDecode(sealed.ct), iv, aad);
  if (sealed.comp !== undefined && sealed.comp !== null) {
    if (sealed.comp !== COMPRESSION_GZIP) {
      throw new VaultCryptoError('VAULT_BAD_INPUT', `Unsupported keyring compression: ${sealed.comp}`);
    }
    plain = decompressOrThrow(plain);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain));
  } catch (error) {
    throw new VaultCryptoError('VAULT_BAD_INPUT', 'The keyring could not be parsed.', { cause: error });
  }
  if (!isPlainObject(parsed)) throw new VaultCryptoError('VAULT_BAD_INPUT', 'The keyring must decode to an object.');
  return parsed as Record<string, string>;
}

/** §9.4 content encryption (used for vectors and integration tests). */
export async function encryptContent (
  plaintext: string,
  contentKeyB64: string,
  header: { blog: string; permlink: string; kid: string; mode: string },
  options: { iv?: Uint8Array; compress?: boolean } = {}
): Promise<{
  alg: typeof VAULT_ALG;
  comp?: typeof COMPRESSION_GZIP;
  iv: string;
  ct: string;
  bytes: number;
  cbytes?: number;
  hash: string;
}> {
  const key = await importAesKey(contentKeyB64, 'content key');
  const iv = options.iv ?? randomBytes(GCM_IV_BYTES);
  const plaintextBytes = utf8(plaintext);
  const packed = options.compress === true
    ? gzipIfSmaller(plaintextBytes)
    : { bytes: plaintextBytes, comp: null };
  const aad = utf8(`${CONTENT_AAD_PREFIX}|${header.blog}|${header.permlink}|${header.kid}|${header.mode}`);
  const ct = await aesGcmEncrypt(key, packed.bytes, iv, aad);
  return {
    alg: VAULT_ALG,
    ...(packed.comp ? { comp: packed.comp } : {}),
    iv: base64UrlEncode(iv),
    ct: base64UrlEncode(ct),
    bytes: plaintextBytes.length,
    ...(packed.comp ? { cbytes: packed.bytes.length } : {}),
    hash: `sha256:${await sha256Hex(plaintext)}`
  };
}

export async function decryptContent (
  payload: { alg?: string; comp?: string; cbytes?: number; bytes?: number; iv: string; ct: string },
  contentKeyB64: string,
  header: { blog: string; permlink: string; kid: string; mode: string },
  options: { maxBytes?: number } = {}
): Promise<string> {
  if (payload.alg !== undefined && payload.alg !== VAULT_ALG) {
    throw new VaultCryptoError('VAULT_BAD_INPUT', `Unsupported payload algorithm: ${payload.alg}`);
  }
  const key = await importAesKey(contentKeyB64, 'content key');
  const iv = base64UrlDecode(payload.iv);
  if (iv.length !== GCM_IV_BYTES) throw new VaultCryptoError('VAULT_BAD_INPUT', 'The payload IV must be 12 bytes.');
  const aad = utf8(`${CONTENT_AAD_PREFIX}|${header.blog}|${header.permlink}|${header.kid}|${header.mode}`);
  let plain = await aesGcmDecrypt(key, base64UrlDecode(payload.ct), iv, aad);

  if (payload.cbytes !== undefined) {
    if (payload.comp === undefined || payload.comp === null) {
      throw new VaultCryptoError('VAULT_BAD_INPUT', 'The payload cbytes value requires comp.');
    }
    if (!Number.isInteger(payload.cbytes) || payload.cbytes < 0) {
      throw new VaultCryptoError('VAULT_BAD_INPUT', 'The payload cbytes value must be a non-negative integer.');
    }
    if (plain.length !== payload.cbytes) {
      throw new VaultCryptoError('VAULT_HASH', 'The decrypted payload does not match its compressed length.');
    }
  }

  if (payload.comp !== undefined && payload.comp !== null) {
    if (payload.comp !== COMPRESSION_GZIP) {
      throw new VaultCryptoError('VAULT_BAD_INPUT', `Unsupported payload compression: ${payload.comp}`);
    }
    plain = decompressOrThrow(plain, options.maxBytes ?? DEFAULT_DECOMPRESSED_LIMIT);
  }

  if (payload.bytes !== undefined) {
    if (!Number.isInteger(payload.bytes) || payload.bytes < 0) {
      throw new VaultCryptoError('VAULT_BAD_INPUT', 'The payload bytes value must be a non-negative integer.');
    }
    if (plain.length !== payload.bytes) {
      throw new VaultCryptoError('VAULT_HASH', 'The decrypted payload does not match its byte length.');
    }
  }

  return new TextDecoder('utf-8', { fatal: true }).decode(plain);
}

/** SHA-256 over canonical JSON, with the protocol's `sha256:<hex>` label. */
export async function canonicalHash (value: unknown): Promise<string> {
  return `sha256:${await sha256Hex(canonicalJson(value))}`;
}

export function normalizeSha256 (value: unknown): string | null {
  if (typeof value !== 'string') return null;
  const text = value.trim();
  if (text.startsWith('sha256:')) {
    const hex = text.slice('sha256:'.length).toLowerCase();
    return HEX_64_RE.test(hex) ? hex : null;
  }
  try {
    const bytes = base64UrlDecode(text);
    return bytes.length === 32 ? bytesToHex(bytes) : null;
  } catch {
    return null;
  }
}

/** Derive the PBKDF2 key used by relay bundle and creator envelopes. */
async function derivePassphraseKey (passphrase: string, salt: Uint8Array, iterations: number): Promise<CryptoKey> {
  try {
    const material = await subtle().importKey('raw', utf8(passphrase), 'PBKDF2', false, ['deriveKey']);
    return await subtle().deriveKey(
      { name: 'PBKDF2', salt, iterations, hash: 'SHA-256' },
      material,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt', 'decrypt']
    );
  } catch (error) {
    throw new VaultCryptoError('VAULT_BAD_PASSPHRASE', 'The bundle key could not be derived.', { cause: error });
  }
}

export interface PassphraseEnvelope {
  alg: 'PBKDF2-SHA256-A256GCM';
  comp?: typeof COMPRESSION_GZIP;
  kdf: { name: 'PBKDF2'; hash: 'SHA-256'; iterations: number; salt: string };
  iv: string;
  ct: string;
}

export async function sealWithPassphrase (
  payload: unknown,
  passphrase: string,
  aadText: string,
  options: { iterations?: number; salt?: Uint8Array; iv?: Uint8Array } = {}
): Promise<PassphraseEnvelope> {
  if (typeof passphrase !== 'string' || !passphrase) {
    throw new VaultCryptoError('VAULT_BAD_INPUT', 'A passphrase is required.');
  }
  const iterations = options.iterations ?? PBKDF2_ITERATIONS;
  const salt = options.salt ?? randomBytes(PBKDF2_SALT_BYTES);
  const iv = options.iv ?? randomBytes(GCM_IV_BYTES);
  const key = await derivePassphraseKey(passphrase, salt, iterations);
  const packed = gzipIfSmaller(utf8(canonicalJson(payload)));
  const ct = await aesGcmEncrypt(key, packed.bytes, iv, utf8(aadText));
  return {
    alg: 'PBKDF2-SHA256-A256GCM',
    ...(packed.comp ? { comp: packed.comp } : {}),
    kdf: { name: 'PBKDF2', hash: 'SHA-256', iterations, salt: base64UrlEncode(salt) },
    iv: base64UrlEncode(iv),
    ct: base64UrlEncode(ct)
  };
}

export async function openWithPassphrase (
  envelope: PassphraseEnvelope,
  passphrase: string,
  aadText: string
): Promise<unknown> {
  if (!isPlainObject(envelope) || envelope.alg !== 'PBKDF2-SHA256-A256GCM') {
    throw new VaultCryptoError('VAULT_BAD_INPUT', 'Unsupported passphrase envelope.');
  }
  const kdf = envelope.kdf;
  if (!isPlainObject(kdf) || kdf.name !== 'PBKDF2' || kdf.hash !== 'SHA-256') {
    throw new VaultCryptoError('VAULT_BAD_INPUT', 'The KDF parameters are invalid.');
  }
  const iterations = Number(kdf.iterations);
  if (!Number.isInteger(iterations) || iterations < 10_000 || iterations > 5_000_000) {
    throw new VaultCryptoError('VAULT_BAD_INPUT', 'The KDF iteration count is out of range.');
  }
  const salt = base64UrlDecode(String(kdf.salt || ''));
  const iv = base64UrlDecode(envelope.iv);
  if (iv.length !== GCM_IV_BYTES) throw new VaultCryptoError('VAULT_BAD_INPUT', 'The IV must be 12 bytes.');
  const key = await derivePassphraseKey(passphrase, salt, iterations);
  let plain: Uint8Array;
  try {
    plain = await aesGcmDecrypt(key, base64UrlDecode(envelope.ct), iv, utf8(aadText));
  } catch (error) {
    throw new VaultCryptoError('VAULT_BAD_PASSPHRASE', 'The passphrase is incorrect or the bundle is corrupted.', { cause: error });
  }

  if (envelope.comp !== undefined && envelope.comp !== null) {
    if (envelope.comp !== COMPRESSION_GZIP) {
      throw new VaultCryptoError('VAULT_BAD_INPUT', `Unsupported envelope compression: ${envelope.comp}`);
    }
    plain = decompressOrThrow(plain);
  }

  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(plain));
  } catch (error) {
    throw new VaultCryptoError('VAULT_BAD_INPUT', 'The decrypted bundle is not valid JSON.', { cause: error });
  }
}

/** Best-effort zeroization for mutable key buffers held by the relay. */
export function zeroBytes (value: Uint8Array | null | undefined): void {
  if (value) value.fill(0);
}
