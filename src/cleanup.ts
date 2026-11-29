// Obsolete relay comment cleanup.
//
// The relay publishes one delegated bulletin per issuance. v2 reuses unchanged
// shards, but the manifest and every changed shard are new comments; old
// manifests/shards stay in the container thread. Delete the relay's own
// superseded comments once a newer manifest is published.
//
// Safety rules:
// - current period only (old periods keep the archive keyring/grants);
// - relay-authored comments only;
// - never the current manifest or a current part/shard;
// - no replies and no votes, because Hive refuses or weakens those deletes;
// - optional grace window for reader caches.

import { isPlainObject } from './crypto.js';
import { shardPermlink } from './bulletin.js';
import { normalizeAccount } from './payments.js';
import type { HiveContent } from './hive.js';

const PERIOD_RE = /^\d{4}-(?:0[1-9]|1[0-2])$/;
const PERMLINK_RE = /^[a-z0-9][a-z0-9._-]{0,255}$/;
/**
 * Hive removes the cashout object after seven days, and `delete_comment` is
 * rejected once it is gone. Leave such comments in place instead of failing
 * the whole cleanup transaction on a permanent protocol error.
 */
const DELETABLE_AGE_MS = 7 * 24 * 60 * 60 * 1000 - 60_000;

export type CleanupKind = 'bulletin' | 'part' | 'shard';

export interface CleanupDeletion {
  permlink: string;
  kind: CleanupKind;
  reason: string;
}

export interface CleanupPlan {
  deletions: CleanupDeletion[];
  counts: Partial<Record<CleanupKind, number>>;
}

export interface ReplyBulletin {
  bulletin: Record<string, unknown>;
  permlink: string;
  seq: number;
}

/** Newest signed bulletin in a container reply list for one period. */
export function newestReplyBulletin (
  replies: HiveContent[],
  period: string,
  allowedSigners: string[] = []
): ReplyBulletin | null {
  const allowed = new Set(allowedSigners.map(value => normalizeAccount(value)).filter(Boolean));
  let best: ReplyBulletin | null = null;
  for (const reply of Array.isArray(replies) ? replies : []) {
    const meta = parseMetadata(reply);
    const bulletin = meta && isPlainObject(meta.banksia_vault_bulletin)
      ? meta.banksia_vault_bulletin
      : null;
    if (!isPlainObject(bulletin)) continue;
    if (String(bulletin.period || '') !== period) continue;
    // The comment author and the signed signer must agree, and only the blog
    // or the relay account may be considered. A third-party comment cannot
    // fake a high sequence to make the relay delete its own grants.
    const signer = normalizeAccount(bulletin.signer);
    if (!signer || normalizeAccount(reply.author) !== signer) continue;
    if (allowed.size && !allowed.has(signer)) continue;
    const seq = Number(bulletin.seq);
    if (!Number.isInteger(seq) || seq < 1) continue;
    if (!best || seq > best.seq) {
      best = {
        bulletin,
        permlink: String(reply.permlink || '').trim().toLowerCase(),
        seq
      };
    }
  }
  return best;
}

function parseMetadata (reply: HiveContent): Record<string, unknown> | null {
  let root = reply.json_metadata;
  if (typeof root === 'string') {
    try {
      root = JSON.parse(root) as Record<string, unknown>;
    } catch {
      return null;
    }
  }
  return isPlainObject(root) ? root : null;
}

function voteCount (reply: HiveContent): number {
  const votes = (reply as Record<string, unknown>).active_votes;
  if (Array.isArray(votes)) return votes.length;
  return Math.max(0, Number((reply as Record<string, unknown>).net_votes) || 0);
}

function createdMs (reply: HiveContent): number {
  const row = reply as Record<string, unknown>;
  const text = String(row.created || row.last_update || '').trim();
  if (!text) return 0;
  // Hive returns zone-less UTC timestamps; Date.parse would otherwise apply
  // the host timezone and distort the grace/age checks.
  const value = Date.parse(/[zZ]|[+-]\d{2}:?\d{2}$/.test(text) ? text : `${text}Z`);
  return Number.isFinite(value) ? value : 0;
}

/**
 * Identify relay-authored comments that a newer manifest has superseded.
 */
export function planRelayCleanup ({
  replies,
  current,
  currentPermlink = '',
  blog,
  period,
  signer,
  keepPermlinks = [],
  minAgeMs = 0,
  now = Date.now()
}: {
  replies: HiveContent[];
  current: unknown;
  currentPermlink?: string;
  blog: string;
  period: string;
  signer: string;
  keepPermlinks?: string[];
  minAgeMs?: number;
  now?: number;
}): CleanupPlan {
  const owner = normalizeAccount(blog);
  const deleter = normalizeAccount(signer);
  const activePeriod = String(period || '').trim();
  const manifest = isPlainObject(current) ? current : null;
  const currentSeq = Number(manifest?.seq);
  if (!owner || !deleter || !PERIOD_RE.test(activePeriod) ||
    !Number.isInteger(currentSeq) || currentSeq < 1) {
    return { deletions: [], counts: {} };
  }

  const currentManifest = String(currentPermlink || '').trim().toLowerCase();
  const currentParts = new Set(
    (Array.isArray(manifest?.parts) ? manifest.parts : [])
      .map(value => (isPlainObject(value) ? value.permlink : value))
      .map(value => String(value || '').trim().toLowerCase())
      .filter(Boolean)
  );
  const currentShards = new Set<string>();
  if (manifest?.v === 2 && Array.isArray(manifest.shards)) {
    for (const descriptor of manifest.shards) {
      if (!Array.isArray(descriptor)) continue;
      const permlink = shardPermlink(activePeriod, Number(descriptor[0]), Number(descriptor[1]));
      if (permlink) currentShards.add(permlink);
    }
  }
  const keep = new Set(
    [...keepPermlinks, currentManifest]
      .map(value => String(value || '').trim().toLowerCase())
      .filter(Boolean)
  );

  const cutoff = Number.isFinite(Number(minAgeMs)) && Number(minAgeMs) > 0
    ? Number(now) - Number(minAgeMs)
    : 0;
  const deletions: CleanupDeletion[] = [];
  const seen = new Set<string>();
  const push = (reply: HiveContent, kind: CleanupKind, reason: string): void => {
    const permlink = String(reply.permlink || '').trim().toLowerCase();
    if (!permlink || seen.has(permlink)) return;
    seen.add(permlink);
    deletions.push({ permlink, kind, reason });
  };

  for (const reply of Array.isArray(replies) ? replies : []) {
    if (!isPlainObject(reply)) continue;
    if (normalizeAccount(reply.author) !== deleter) continue;
    const permlink = String(reply.permlink || '').trim().toLowerCase();
    if (!PERMLINK_RE.test(permlink)) continue;
    const row = reply as Record<string, unknown>;
    if (row.deleted === true) continue;
    if (keep.has(permlink)) continue;
    if (currentParts.has(permlink) || currentShards.has(permlink)) continue;
    if (Number(row.children) > 0) continue;
    if (voteCount(reply) > 0) continue;
    const created = createdMs(reply);
    // Unknown age is not safe to delete, and a paid-out comment cannot be
    // deleted at all.
    if (!created || Number(now) - created >= DELETABLE_AGE_MS) continue;
    if (cutoff > 0 && created > cutoff) continue;

    const meta = parseMetadata(reply);
    if (!meta) continue;

    const bulletin = meta.banksia_vault_bulletin;
    if (isPlainObject(bulletin) && normalizeAccount(bulletin.blog) === owner) {
      if (String(bulletin.period || '') !== activePeriod) continue;
      const seq = Number(bulletin.seq);
      if (Number.isInteger(seq) && seq < currentSeq) {
        push(reply, 'bulletin', 'older bulletin sequence');
      }
      continue;
    }

    const part = meta.banksia_vault_bulletin_part;
    if (isPlainObject(part) && normalizeAccount(part.blog) === owner) {
      if (String(part.period || '') !== activePeriod) continue;
      const seq = Number(part.seq);
      if (Number.isInteger(seq) && seq < currentSeq) {
        push(reply, 'part', 'older bulletin part');
      }
      continue;
    }

    const shard = meta.banksia_vault_shard;
    if (isPlainObject(shard) && normalizeAccount(shard.blog) === owner) {
      if (String(shard.period || '') !== activePeriod) continue;
      push(reply, 'shard', 'unreferenced shard revision');
    }
  }

  const order: Record<CleanupKind, number> = { bulletin: 0, shard: 1, part: 2 };
  deletions.sort((left, right) => {
    return (order[left.kind] - order[right.kind]) || left.permlink.localeCompare(right.permlink);
  });
  const counts = deletions.reduce<Partial<Record<CleanupKind, number>>>((out, item) => {
    out[item.kind] = (out[item.kind] || 0) + 1;
    return out;
  }, {});

  return { deletions, counts };
}
