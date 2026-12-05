import { describe, expect, it } from 'vitest';
import {
  BULLETIN_SHARD_ALG_LEGACY,
  BULLETIN_SHARD_ALG_WIDE,
  buildRelayBulletinBundle,
  buildRelayShardedBulletin,
  bulletinPermlink,
  compactShardEntry,
  expandShardEntry,
  mergeVerifiedParts,
  planShardUpdates,
  shardCountForEntries,
  shardIndexForRkt,
  verifyRelayBulletin,
  type BulletinEntry,
  type ShardDescriptor,
  type ShardTuple
} from '../src/bulletin.js';
import {
  base64UrlEncode,
  openKeyring,
  randomBytes,
  readerKeyThumbprint,
  unwrapRingKey,
  wrapRingKey
} from '../src/crypto.js';
import { signPostingPayload } from '../src/signing.js';
import { BLOG, makeCertificate, makeReaderKeyPair, RELAY } from './helpers.js';

async function entriesFor (count: number, period: string): Promise<{ entries: BulletinEntry[]; readers: Awaited<ReturnType<typeof makeReaderKeyPair>>[] }> {
  const readers: Awaited<ReturnType<typeof makeReaderKeyPair>>[] = [];
  const entries: BulletinEntry[] = [];
  for (let i = 0; i < count; i++) {
    const reader = await makeReaderKeyPair();
    const rkt = await readerKeyThumbprint(reader.publicKey);
    const expires = new Date(Date.now() + (i + 1) * 86_400_000).toISOString();
    const header = { blog: BLOG, rkt, period, tier: 'member', expires };
    const wrapped = await wrapRingKey(base64UrlEncode(randomBytes(32)), reader.publicKey, header);
    readers.push(reader);
    entries.push({ rkt, ...wrapped, tier: 'member', expires });
  }
  return { entries, readers };
}

describe('v2 shard entry tiers', () => {
  it('carries a non-member tier and expands legacy five-element tuples as member', () => {
    const entry: BulletinEntry = {
      rkt: 'a'.repeat(16),
      epk: 'epk',
      iv: 'iv',
      ct: 'ct',
      tier: 'patron',
      expires: '2026-12-27T00:00:00Z'
    };
    const tuple = compactShardEntry(entry);
    expect(tuple).toHaveLength(6);
    expect(tuple?.[5]).toBe('patron');
    expect(expandShardEntry(tuple)).toMatchObject({ tier: 'patron' });
    expect(expandShardEntry(tuple?.slice(0, 5))).toMatchObject({ tier: 'member' });
  });
});

describe('v2 shard scaling', () => {
  function syntheticTuples (count: number): ShardTuple[] {
    return Array.from({ length: count }, (_, i) => {
      const bytes = Uint8Array.from([
        i & 0xff,
        (i >> 16) & 0xff,
        (i >> 8) & 0xff,
        i & 0xff,
        0, 0, 0, 0
      ]);
      return [base64UrlEncode(bytes), 'A'.repeat(87), 'A'.repeat(16), 'A'.repeat(64), 1_790_000_000];
    });
  }

  it('plots readers across every shard above 256', () => {
    const rkts = Array.from({ length: 4096 }, (_, i) => [
      i & 0xff,
      (i >> 16) & 0xff,
      (i >> 8) & 0xff,
      i & 0xff,
      0, 0, 0, 0
    ].map(byte => byte.toString(16).padStart(2, '0')).join(''));
    expect(new Set(rkts.map(rkt => shardIndexForRkt(rkt, 512, BULLETIN_SHARD_ALG_LEGACY))).size).toBe(256);
    expect(new Set(rkts.map(rkt => shardIndexForRkt(rkt, 512, BULLETIN_SHARD_ALG_WIDE))).size).toBe(512);
  });

  it('caps planning at 512 shards and keeps every shard inside the budget', async () => {
    expect(shardCountForEntries(102_400)).toBe(512);
    expect(shardCountForEntries(300_000)).toBe(512);

    const plan = await planShardUpdates({
      blog: BLOG,
      period: '2026-11',
      shardCount: 512,
      entries: syntheticTuples(60_000)
    });
    expect(plan.shardAlg).toBe(BULLETIN_SHARD_ALG_WIDE);
    expect(plan.shards).toHaveLength(512);
    expect(Math.max(...plan.shards.map(shard => shard.entries.length))).toBeLessThanOrEqual(200);
    for (const shard of plan.shards) {
      const bytes = Buffer.byteLength(JSON.stringify({
        app: 'banksia.io',
        banksia_vault_shard: shard.object
      }));
      expect(bytes).toBeLessThan(60_000);
    }
  });

  it('signs and verifies a 512-shard wide-index manifest', async () => {
    const fixture = await makeCertificate();
    const period = '2026-11';
    const descriptors = Array.from({ length: 512 }, (_, i) => [i, 1, 'A'.repeat(43)] as ShardDescriptor);
    const manifest = await buildRelayShardedBulletin({
      blog: BLOG,
      period,
      seq: 1,
      keyring: { [period]: base64UrlEncode(randomBytes(32)) },
      ringKey: base64UrlEncode(randomBytes(32)),
      tierKeyrings: {
        patron: {
          keyring: { [period]: base64UrlEncode(randomBytes(32)) },
          ringKey: base64UrlEncode(randomBytes(32))
        }
      },
      shardCount: 512,
      descriptors,
      shardAlg: BULLETIN_SHARD_ALG_WIDE,
      signer: RELAY,
      certificate: fixture.cert,
      issued: '2026-11-28T12:00:00Z',
      sign: payload => signPostingPayload(payload, fixture.relayWif)
    });
    expect(manifest.shardAlg).toBe(BULLETIN_SHARD_ALG_WIDE);
    expect(manifest.tierKeyrings?.patron).toBeDefined();
    expect(manifest.tierKeyrings?.patron.alg).toBeUndefined();
    expect(Buffer.byteLength(JSON.stringify({
      app: 'banksia.io',
      banksia_vault_bulletin: manifest
    }))).toBeLessThan(60_000);

    const verified = await verifyRelayBulletin(manifest, {
      certificate: fixture.cert,
      certHash: fixture.certHash,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey
    });
    expect(verified.ok).toBe(true);
  });
});

describe('relay-authored bulletins', () => {
  it('signs, verifies and decrypts a single bulletin', async () => {
    const fixture = await makeCertificate();
    const period = '2026-11';
    const ringKey = base64UrlEncode(randomBytes(32));
    const keyring = { [period]: base64UrlEncode(randomBytes(32)) };
    const { entries, readers } = await entriesFor(1, period);
    // Replace the random wrapped ring key with one for our known ringKey.
    const rkt = await readerKeyThumbprint(readers[0]!.publicKey);
    const header = { blog: BLOG, rkt, period, tier: 'member', expires: entries[0]!.expires };
    const wrapped = await wrapRingKey(ringKey, readers[0]!.publicKey, header);
    entries[0] = { rkt, ...wrapped, tier: 'member', expires: entries[0]!.expires };

    const bundle = await buildRelayBulletinBundle({
      blog: BLOG,
      period,
      seq: 1,
      keyring,
      ringKey,
      entries,
      signer: RELAY,
      certificate: fixture.cert,
      issued: '2026-11-28T12:00:00Z',
      sign: payload => signPostingPayload(payload, fixture.relayWif)
    });

    const verified = await verifyRelayBulletin(bundle.bulletin, {
      certificate: fixture.cert,
      certHash: fixture.certHash,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey
    });
    expect(verified.ok).toBe(true);

    const entry = bundle.bulletin.entries[0]!;
    const unwrapped = await unwrapRingKey(entry, readers[0]!.privateKey, header, readers[0]!.publicKey);
    expect(unwrapped).toBe(ringKey);
    expect(await openKeyring(bundle.bulletin.keyring, unwrapped, { blog: BLOG, period })).toEqual(keyring);
    expect(bundle.parts).toHaveLength(0);
  });

  it('seals named-tier keyrings with a tier-bound AAD and signs them', async () => {
    const fixture = await makeCertificate();
    const period = '2026-11';
    const ringKey = base64UrlEncode(randomBytes(32));
    const keyring = { [period]: base64UrlEncode(randomBytes(32)) };
    const patronRingKey = base64UrlEncode(randomBytes(32));
    const patronKeyring = { [period]: base64UrlEncode(randomBytes(32)) };
    const { entries } = await entriesFor(1, period);

    const bundle = await buildRelayBulletinBundle({
      blog: BLOG,
      period,
      seq: 2,
      keyring,
      ringKey,
      tierKeyrings: { patron: { keyring: patronKeyring, ringKey: patronRingKey } },
      entries,
      signer: RELAY,
      certificate: fixture.cert,
      sign: payload => signPostingPayload(payload, fixture.relayWif)
    });

    const sealed = bundle.bulletin.tierKeyrings?.patron;
    expect(sealed).toBeDefined();
    expect(await openKeyring(sealed!, patronRingKey, { blog: BLOG, period, tier: 'patron' })).toEqual(patronKeyring);
    await expect(openKeyring(sealed!, patronRingKey, { blog: BLOG, period })).rejects.toThrow();
    await expect(openKeyring(sealed!, ringKey, { blog: BLOG, period, tier: 'patron' })).rejects.toThrow();

    const verified = await verifyRelayBulletin(bundle.bulletin, {
      certificate: fixture.cert,
      certHash: fixture.certHash,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey
    });
    expect(verified.ok).toBe(true);

    const moved = { ...bundle.bulletin, tierKeyrings: { supporter: sealed! } };
    const tampered = await verifyRelayBulletin(moved, {
      certificate: fixture.cert,
      certHash: fixture.certHash,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey
    });
    expect(tampered.ok).toBe(false);
  });

  it('splits large entry lists into signed parts and fails closed on tampering', async () => {
    const fixture = await makeCertificate();
    const period = '2026-11';
    const ringKey = base64UrlEncode(randomBytes(32));
    const keyring = { [period]: base64UrlEncode(randomBytes(32)) };
    const { entries } = await entriesFor(5, period);
    const bundle = await buildRelayBulletinBundle({
      blog: BLOG,
      period,
      seq: 3,
      keyring,
      ringKey,
      entries,
      signer: RELAY,
      certificate: fixture.cert,
      maxEntries: 2,
      sign: payload => signPostingPayload(payload, fixture.relayWif)
    });
    expect(bundle.parts).toHaveLength(3);
    expect(bundle.bulletin.entries).toHaveLength(0);
    expect(bundle.bulletin.parts).toHaveLength(3);

    const verified = await verifyRelayBulletin(bundle.bulletin, {
      certificate: fixture.cert,
      certHash: fixture.certHash,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey
    });
    expect(verified.ok).toBe(true);

    const byPermlink = new Map(bundle.parts.map(part => [part.permlink, part.part]));
    const merged = await mergeVerifiedParts(bundle.bulletin, async permlink => byPermlink.get(permlink));
    expect(merged?.entries).toHaveLength(5);
    expect(merged?.entries.map(entry => entry.rkt)).toEqual(entries.map(entry => entry.rkt));

    const tampered = new Map(byPermlink);
    const first = structuredClone(byPermlink.get(bundle.parts[0]!.permlink)!);
    (first.entries[0] as BulletinEntry).ct = 'tampered';
    tampered.set(bundle.parts[0]!.permlink, first);
    expect(await mergeVerifiedParts(bundle.bulletin, async permlink => tampered.get(permlink))).toBeNull();

    expect(await mergeVerifiedParts(bundle.bulletin, async permlink =>
      permlink === bundle.parts[1]!.permlink ? null : byPermlink.get(permlink))).toBeNull();
  });

  it('rejects a wrong signer, wrong cert hash and tampered entry', async () => {
    const fixture = await makeCertificate();
    const period = '2026-11';
    const keyring = { [period]: base64UrlEncode(randomBytes(32)) };
    const { entries } = await entriesFor(1, period);
    const bundle = await buildRelayBulletinBundle({
      blog: BLOG,
      period,
      seq: 1,
      keyring,
      ringKey: base64UrlEncode(randomBytes(32)),
      entries,
      signer: RELAY,
      certificate: fixture.cert,
      sign: payload => signPostingPayload(payload, fixture.relayWif)
    });
    const base = {
      certificate: fixture.cert,
      certHash: fixture.certHash,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey
    };
    expect((await verifyRelayBulletin({ ...bundle.bulletin, signer: 'mallory' }, base)).reason).toBe('signer');
    expect((await verifyRelayBulletin(bundle.bulletin, { ...base, certHash: 'sha256:' + '0'.repeat(64) })).reason).toBe('cert-hash');
    const tampered = structuredClone(bundle.bulletin);
    tampered.entries[0]!.ct = 'changed';
    expect((await verifyRelayBulletin(tampered, base)).reason).toBe('signature');
  });

  it('uses deterministic permlinks', () => {
    expect(bulletinPermlink('2026-11', 3)).toBe('vault-2026-11-3');
    expect(bulletinPermlink('2026-11', 3, 2)).toBe('vault-2026-11-3-2');
  });
});
