import { describe, expect, it } from 'vitest';
import { newestReplyBulletin, planRelayCleanup, type HiveContent } from '../src/index.js';

const BLOG = 'alice';
const RELAY = 'alice-relay';
const PERIOD = '2026-11';
const NOW = Date.parse('2026-11-29T12:00:00Z');

function reply ({
  author = RELAY,
  permlink,
  kind = 'bulletin',
  seq = 1,
  part = 1,
  parts = 1,
  shard = 0,
  rev = 1,
  period = PERIOD,
  children = 0,
  votes = 0,
  created = '2026-11-27T12:00:00Z',
  deleted = false
}: {
  author?: string;
  permlink: string;
  kind?: 'bulletin' | 'part' | 'shard';
  seq?: number;
  part?: number;
  parts?: number;
  shard?: number;
  rev?: number;
  period?: string;
  children?: number;
  votes?: number;
  created?: string;
  deleted?: boolean;
}): HiveContent {
  const body = kind === 'bulletin'
    ? { v: 1, blog: BLOG, period, seq, signer: author }
    : kind === 'part'
      ? { v: 1, blog: BLOG, period, seq, part, parts, entries: [] }
      : { v: 2, blog: BLOG, period, shard, rev, entries: [] };
  const jsonMetadata = kind === 'bulletin'
    ? { banksia_vault_bulletin: body }
    : kind === 'part'
      ? { banksia_vault_bulletin_part: body }
      : { banksia_vault_shard: body };
  return {
    author,
    permlink,
    children,
    net_votes: votes,
    active_votes: votes ? Array.from({ length: votes }, () => ({})) : [],
    created,
    deleted,
    json_metadata: jsonMetadata
  } as HiveContent;
}

describe('relay comment cleanup', () => {
  it('plans older relay bulletins and parts but keeps the current objects', () => {
    const current = { v: 1, seq: 3, parts: ['vault-2026-11-3-1'] };
    const plan = planRelayCleanup({
      replies: [
        reply({ permlink: 'vault-2026-11-1', seq: 1 }),
        reply({ permlink: 'vault-2026-11-2', seq: 2 }),
        reply({ permlink: 'vault-2026-11-3', seq: 3 }),
        reply({ permlink: 'vault-2026-11-2-1', kind: 'part', seq: 2 }),
        reply({ permlink: 'vault-2026-11-3-1', kind: 'part', seq: 3 }),
        reply({ permlink: 'vault-2026-11-4', seq: 1, children: 1 }),
        reply({ permlink: 'vault-2026-11-5', seq: 1, votes: 2 }),
        reply({ permlink: 'vault-2026-10-1', seq: 1, period: '2026-10' }),
        reply({ permlink: 'vault-2026-11-6', seq: 1, author: BLOG })
      ],
      current,
      currentPermlink: 'vault-2026-11-3',
      blog: BLOG,
      period: PERIOD,
      signer: RELAY,
      now: NOW
    });

    expect(plan.deletions.map(item => item.permlink).sort())
      .toEqual(['vault-2026-11-1', 'vault-2026-11-2', 'vault-2026-11-2-1']);
    expect(plan.counts).toEqual({ bulletin: 2, part: 1 });
  });

  it('keeps current v2 shard revisions and a grace window', () => {
    const current = { v: 2, seq: 5, shards: [[0, 2, 'a'], [1, 1, 'b']] };
    const plan = planRelayCleanup({
      replies: [
        reply({ permlink: 'vault-2026-11-4', seq: 4 }),
        reply({ permlink: 'vault-2026-11-s0-r1', kind: 'shard', shard: 0, rev: 1 }),
        reply({ permlink: 'vault-2026-11-s0-r2', kind: 'shard', shard: 0, rev: 2 }),
        reply({ permlink: 'vault-2026-11-s1-r1', kind: 'shard', shard: 1, rev: 1 }),
        reply({ permlink: 'vault-2026-11-s2-r1', kind: 'shard', shard: 2, rev: 1 })
      ],
      current,
      currentPermlink: 'vault-2026-11-5',
      blog: BLOG,
      period: PERIOD,
      signer: RELAY,
      now: NOW
    });

    expect(plan.deletions.map(item => item.permlink).sort())
      .toEqual(['vault-2026-11-4', 'vault-2026-11-s0-r1', 'vault-2026-11-s2-r1']);
    expect(plan.counts).toEqual({ bulletin: 1, shard: 2 });
  });

  it('keeps comments past the seven-day deletable window', () => {
    const plan = planRelayCleanup({
      replies: [
        reply({ permlink: 'vault-2026-11-1', seq: 1, created: '2026-11-20T12:00:00Z' })
      ],
      current: { v: 1, seq: 2 },
      currentPermlink: 'vault-2026-11-2',
      blog: BLOG,
      period: PERIOD,
      signer: RELAY,
      now: NOW
    });
    expect(plan.deletions).toEqual([]);
  });

  it('finds the newest manifest even when a reused permlink has an old suffix', () => {
    const newest = newestReplyBulletin([
      reply({ permlink: 'vault-2026-11-1', seq: 1 }),
      reply({ permlink: 'vault-2026-11-1', seq: 7, author: BLOG }),
      reply({ permlink: 'vault-2026-11-3', seq: 3 })
    ], PERIOD);
    expect(newest).toMatchObject({ seq: 7, permlink: 'vault-2026-11-1' });
    expect(newestReplyBulletin([], PERIOD)).toBeNull();
  });

  it('does nothing without a published current sequence', () => {
    expect(planRelayCleanup({
      replies: [reply({ permlink: 'vault-2026-11-1' })],
      current: {},
      blog: BLOG,
      period: PERIOD,
      signer: RELAY
    }).deletions).toEqual([]);
  });
});
