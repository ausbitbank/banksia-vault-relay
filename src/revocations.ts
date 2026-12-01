// Creator-signed revocation list (`banksia.io.blog.vault.revoked`).
//
// The list is public advertising metadata written by the blog account with
// posting authority. The relay must omit these Hive accounts from every grant,
// including device keys registered by the reader, so a creator's revocation is
// durable across devices and while the creator is offline.
//
// The app currently caps the list at 30 entries to stay inside the 1,200-byte
// vault object budget. The relay reads up to 1,000 so it does not need a deploy
// when that cap grows or a signed comment-based list replaces it.

import { isPlainObject } from './crypto.js';
import { normalizeAccount } from './payments.js';

export const MAX_REVOKED_ACCOUNTS = 1_000;
const ACCOUNT_RE = /^[a-z][a-z0-9.-]{2,15}$/;

function metadataOf (account: unknown): Record<string, unknown> | null {
  const source = account as { posting_json_metadata?: unknown } | null;
  let metadata = source?.posting_json_metadata;
  if (typeof metadata === 'string') {
    try { metadata = JSON.parse(metadata); } catch { return null; }
  }
  return isPlainObject(metadata) ? metadata : null;
}

/** Revoked accounts declared by one blog account. */
export function revokedAccountsForBlog (account: unknown): string[] {
  const metadata = metadataOf(account);
  if (!metadata) return [];
  const namespace = isPlainObject(metadata['banksia.io'])
    ? metadata['banksia.io']
    : isPlainObject(metadata.banksia_io)
        ? metadata.banksia_io
        : null;
  const blog = namespace && isPlainObject(namespace.blog) ? namespace.blog : null;
  const vault = blog && isPlainObject(blog.vault) ? blog.vault : null;
  const list = vault && Array.isArray(vault.revoked) ? vault.revoked : [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const value of list) {
    const name = normalizeAccount(typeof value === 'string' ? value : '');
    if (!ACCOUNT_RE.test(name) || seen.has(name)) continue;
    seen.add(name);
    out.push(name);
    if (out.length >= MAX_REVOKED_ACCOUNTS) break;
  }
  return out;
}

export function isRevokedAccount (account: unknown, revoked: Set<string>): boolean {
  return revoked.has(normalizeAccount((account as { name?: unknown } | null)?.name));
}
