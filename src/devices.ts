// Reader device registry (`banksia.io.reader.devices`).
//
// The latest Banksia reader records multiple P-256 public keys under the
// reader's own account metadata. A relay that only reads the payment memo reader
// key would drop a member's other devices when it issues the next bulletin, so
// active subscriber accounts are queried in batches and their registered keys
// are included with the account's subscription expiry.

import { isPlainObject } from './crypto.js';
import { normalizeAccount } from './payments.js';

export const MAX_DEVICES_PER_BLOG = 8;
export const MAX_REVOKED_PER_BLOG = 32;
const P256_RE = /^p256:[A-Za-z0-9_-]{40,120}$/;

function metadataOf (account: unknown): Record<string, unknown> | null {
  const source = account as { posting_json_metadata?: unknown } | null;
  let metadata = source?.posting_json_metadata;
  if (typeof metadata === 'string') {
    try { metadata = JSON.parse(metadata); } catch { return null; }
  }
  return isPlainObject(metadata) ? metadata : null;
}

function readerSectionOf (account: unknown): Record<string, unknown> | null {
  const metadata = metadataOf(account);
  if (!metadata) return null;
  const namespace = isPlainObject(metadata['banksia.io'])
    ? metadata['banksia.io']
    : isPlainObject(metadata.banksia_io)
        ? metadata.banksia_io
        : null;
  return namespace && isPlainObject(namespace.reader) ? namespace.reader : null;
}

function keysForBlog (reader: Record<string, unknown> | null, field: 'devices' | 'revoked', blog: string, limit: number): string[] {
  const map = reader && isPlainObject(reader[field]) ? reader[field] : null;
  const keys = map ? map[normalizeAccount(blog)] : null;
  if (!Array.isArray(keys)) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const value of keys) {
    const key = typeof value === 'string' ? value.trim() : '';
    if (!P256_RE.test(key) || seen.has(key)) continue;
    seen.add(key);
    out.push(key);
    if (out.length >= limit) break;
  }
  return out;
}

/** Public reader keys the account has explicitly revoked for one creator blog. */
export function revokedReaderDevicesForAccount (account: unknown, blog: string): string[] {
  return keysForBlog(readerSectionOf(account), 'revoked', blog, MAX_REVOKED_PER_BLOG);
}

/** Public reader keys registered by one account for one creator blog. */
export function readerDevicesForAccount (account: unknown, blog: string): string[] {
  const revoked = new Set(revokedReaderDevicesForAccount(account, blog));
  return keysForBlog(readerSectionOf(account), 'devices', blog, MAX_DEVICES_PER_BLOG)
    .filter(key => !revoked.has(key));
}
