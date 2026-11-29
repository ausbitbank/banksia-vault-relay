import { describe, expect, it } from 'vitest';
import {
  buildRelayBulletinBundle,
  createRelayBundle,
  normalizeConfig,
  openKeyring,
  openRelayBundle,
  parseRelayCertificate,
  Relay,
  relayCertificateFromAccount,
  RelayDatabase,
  unwrapRingKey,
  verifyRelayBulletin,
  mergeVerifiedShards,
  shardCountForEntries,
  shardIndexForRkt,
  type HiveClient
} from '../src/index.js';
import { base64UrlEncode, randomBytes } from '../src/crypto.js';
import { Logger } from '../src/logger.js';
import {
  accountWithMetadata,
  BLOG,
  makeCertificate,
  makeReaderKeyPair,
  paymentRow,
  productPost,
  RELAY
} from './helpers.js';

class MockHive {
  accounts = new Map<string, Record<string, unknown>>();
  posts = new Map<string, Record<string, unknown>>();
  history: unknown[] = [];
  broadcasts: Array<{ ops: Array<[string, Record<string, unknown>]>; wif: string }> = [];
  failBroadcastOnce = false;
  failAllBroadcasts = false;
  headBlock = 100;
  irreversibleBlock = 100;
  transactionBlock = 10;

  async getAccount (name: string): Promise<Record<string, unknown> | null> {
    return this.accounts.get(name) ?? null;
  }

  async getAccounts (names: string[]): Promise<Record<string, unknown>[]> {
    return names.map(name => this.accounts.get(name)).filter(Boolean) as Record<string, unknown>[];
  }

  async getContent (author: string, permlink: string): Promise<Record<string, unknown> | null> {
    if (author === BLOG && permlink === 'membership') return productPost();
    if (author === BLOG && permlink === 'banksia-vault') {
      return { author: BLOG, permlink, json_metadata: JSON.stringify({ banksia_vault_container: true }) };
    }
    return this.posts.get(`${author}/${permlink}`) ?? null;
  }

  async getContentReplies (author: string, permlink: string): Promise<Record<string, unknown>[]> {
    return [...this.posts.values()].filter(post =>
      post.parent_author === author && post.parent_permlink === permlink);
  }

  async getAccountHistoryFiltered (): Promise<unknown[]> {
    return this.history;
  }

  async getDynamicGlobalProperties (): Promise<Record<string, unknown>> {
    return {
      head_block_number: this.headBlock,
      last_irreversible_block_num: this.irreversibleBlock
    };
  }

  async getTransaction (): Promise<Record<string, unknown> | null> {
    return { block_num: this.transactionBlock };
  }

  async getConfig (): Promise<Record<string, unknown>> {
    return { HIVE_CHAIN_ID: 'beeab0de00000000000000000000000000000000000000000000000000000000' };
  }

  async findRcAccounts (): Promise<Record<string, unknown>[]> {
    return [{ rc_manabar: { current_mana: 1000, max_mana: 1000 } }];
  }

  async broadcastOperations (ops: Array<[string, Record<string, unknown>]>, wif: string): Promise<Record<string, unknown>> {
    if (this.failAllBroadcasts) throw new Error('node unavailable');
    if (this.failBroadcastOnce) {
      this.failBroadcastOnce = false;
      throw new Error('simulated crash between commit and broadcast');
    }
    this.broadcasts.push({ ops, wif });
    for (const [name, body] of ops) {
      if (name === 'comment') {
        this.posts.set(`${body.author}/${body.permlink}`, {
          author: body.author,
          permlink: body.permlink,
          parent_author: body.parent_author,
          parent_permlink: body.parent_permlink,
          json_metadata: body.json_metadata
        });
      }
    }
    return { id: 'tx' };
  }
}

async function setup (options: { failOnce?: boolean; period?: string } = {}): Promise<{
  relay: Relay;
  db: RelayDatabase;
  hive: MockHive;
  fixture: Awaited<ReturnType<typeof makeCertificate>>;
  reader: Awaited<ReturnType<typeof makeReaderKeyPair>>;
  config: ReturnType<typeof normalizeConfig>;
  plaintext: Awaited<ReturnType<typeof createRelayBundle>> extends never ? never : Awaited<ReturnType<typeof openRelayBundle>>['plaintext'];
  bundleText: string;
}> {
  const fixture = await makeCertificate();
  const period = options.period || new Date().toISOString().slice(0, 7);
  const plaintext = {
    keyring: { [period]: base64UrlEncode(randomBytes(32)) },
    ringKid: period,
    ringKey: base64UrlEncode(randomBytes(32)),
    period,
    createdAt: new Date().toISOString()
  };
  const bundle = await createRelayBundle(plaintext, 'bundle-pass', {
    blog: BLOG,
    relayAccount: RELAY,
    iterations: 10_000
  });
  const bundleText = JSON.stringify(bundle);
  const reader = await makeReaderKeyPair();
  const hive = new MockHive();
  hive.accounts.set(BLOG, accountWithMetadata(BLOG, fixture.creatorPublicKey, fixture.cert));
  hive.accounts.set(RELAY, accountWithMetadata(RELAY, fixture.relayPublicKey));
  hive.history = [paymentRow({ readerKey: reader.publicKey, txid: 'c'.repeat(40) })];
  hive.failBroadcastOnce = Boolean(options.failOnce);

  const config = normalizeConfig({
    v: 1,
    blog: BLOG,
    product: `${BLOG}/membership`,
    container: 'banksia-vault',
    relayAccount: RELAY,
    hive: {
      nodes: ['https://api.hive.blog'],
      pollIntervalMs: 30_000,
      historyPages: 2,
      historyLimit: 1000
    }
  }, '/tmp');
  config.bundleFile = '/virtual/bundle.json';
  config.dataDir = '/tmp';
  config.secretFile = '/tmp/secrets.env';
  const db = new RelayDatabase(':memory:');
  const logger = new Logger({ level: 'error', sink: () => {} });
  const relay = new Relay({
    config,
    secrets: {
      postingWif: fixture.relayWif,
      bundlePassphrase: 'bundle-pass',
      adminToken: 'A'.repeat(32)
    },
    hive: hive as unknown as HiveClient,
    db,
    logger,
    readFile: () => bundleText
  });
  await relay.unlockBundle();
  return { relay, db, hive, fixture, reader, config, plaintext, bundleText };
}

describe('mocked Hive integration', () => {
  it('turns a verified payment into a delegated manifest and decryptable grant', async () => {
    const { relay, db, hive, fixture, reader, plaintext } = await setup();
    const result = await relay.cycle();
    expect(result.payment.inserted).toBe(1);
    expect(result.issue.issued).toBe(true);
    expect(hive.broadcasts).toHaveLength(1);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);

    const comment = hive.broadcasts[0]!.ops[0]![1];
    const metadata = JSON.parse(String(comment.json_metadata));
    const bulletin = metadata.banksia_vault_bulletin;
    expect(comment.author).toBe(RELAY);
    expect(comment.parent_author).toBe(BLOG);
    expect(bulletin.signer).toBe(RELAY);
    expect(bulletin.delegation.certHash).toBe(fixture.certHash);

    const verified = await verifyRelayBulletin(bulletin, {
      certificate: fixture.cert,
      certHash: fixture.certHash,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey
    });
    expect(verified.ok).toBe(true);

    const entry = bulletin.entries[0];
    expect(entry.rkt).toHaveLength(16);
    const period = plaintext.period;
    const header = { blog: BLOG, rkt: entry.rkt, period, tier: entry.tier, expires: entry.expires };
    const ringKey = await unwrapRingKey(entry, reader.privateKey, header, reader.publicKey);
    expect(await openKeyring(bulletin.keyring, ringKey, { blog: BLOG, period })).toEqual(plaintext.keyring);
  });

  it('does not create a second grant for a replayed txid', async () => {
    const { relay, db, hive } = await setup();
    await relay.cycle();
    const firstBroadcasts = hive.broadcasts.length;
    await relay.cycle();
    expect(hive.broadcasts).toHaveLength(firstBroadcasts);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);
  });

  it('retries after a crash between DB commit and broadcast without double-granting', async () => {
    const first = await setup({ failOnce: true });
    const firstCycle = await first.relay.cycle();
    expect(firstCycle.issue.issued).toBe(true);
    expect(first.hive.broadcasts).toHaveLength(0);
    expect(first.db.statusCounts(BLOG).queuedGrants).toBe(1);
    expect(first.db.unfinishedBulletin(BLOG)).not.toBeNull();

    const second = new Relay({
      config: first.config,
      secrets: { postingWif: first.fixture.relayWif, bundlePassphrase: 'bundle-pass', adminToken: 'A'.repeat(32) },
      hive: first.hive as unknown as HiveClient,
      db: first.db,
      logger: new Logger({ level: 'error', sink: () => {} }),
      readFile: () => first.bundleText
    });
    await second.unlockBundle();
    await second.cycle();
    expect(first.hive.broadcasts).toHaveLength(1);
    expect(first.db.statusCounts(BLOG).queuedGrants).toBe(0);
    expect(first.db.statusCounts(BLOG).grantedGrants).toBe(1);
    expect(first.db.unfinishedBulletin(BLOG)).toBeNull();
  });

  it('stops issuance when the certificate is absent, revoked or has the wrong relay key', async () => {
    const revoked = await setup();
    revoked.hive.accounts.set(BLOG, accountWithMetadata(BLOG, revoked.fixture.creatorPublicKey));
    const result = await revoked.relay.cycle();
    expect(result.issue.issued).toBe(false);
    expect(revoked.hive.broadcasts).toHaveLength(0);
    expect(revoked.db.statusCounts(BLOG).pendingGrants).toBe(1);

    const wrongKey = await setup();
    wrongKey.hive.accounts.set(RELAY, accountWithMetadata(RELAY, (await makeCertificate()).relayPublicKey));
    const wrong = await wrongKey.relay.cycle();
    expect(wrong.issue.issued).toBe(false);
    expect(wrongKey.hive.broadcasts).toHaveLength(0);
  });

  it('dry-run builds a sample bulletin but writes and broadcasts nothing', async () => {
    const { relay, db, hive } = await setup();
    const result = await relay.dryRunCycle();
    expect(result.payments).toHaveLength(1);
    expect(result.entries).toBe(1);
    expect(result.operations).toBe(1);
    expect(hive.broadcasts).toHaveLength(0);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(0);
    expect(db.pendingGrants(BLOG)).toHaveLength(0);
  });

  it('waits for the configured confirmation depth before granting', async () => {
    const { relay, db, hive, config } = await setup();
    config.hive.confirmations = 20;
    hive.transactionBlock = 99;
    const early = await relay.cycle();
    expect(early.payment.inserted).toBe(0);
    expect(db.pendingGrants(BLOG)).toHaveLength(0);

    hive.transactionBlock = 10;
    const confirmed = await relay.cycle();
    expect(confirmed.payment.inserted).toBe(1);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);
  });

  it('grants after one block without waiting for irreversibility by default', async () => {
    const { relay, db, hive } = await setup();
    hive.transactionBlock = 99;
    hive.irreversibleBlock = 90;
    const result = await relay.cycle();
    expect(result.payment.inserted).toBe(1);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);
  });

  it('can require irreversibility for stricter deployments', async () => {
    const { relay, db, hive, config } = await setup();
    config.hive.requireIrreversible = true;
    hive.transactionBlock = 99;
    hive.irreversibleBlock = 90;
    const early = await relay.cycle();
    expect(early.payment.inserted).toBe(0);

    hive.irreversibleBlock = 100;
    const confirmed = await relay.cycle();
    expect(confirmed.payment.inserted).toBe(1);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);
  });

  it('pauses payments and issuance when the bundle period is stale', async () => {
    const { relay, db, hive } = await setup({ period: '2026-10' });
    const result = await relay.cycle();
    expect(result.payment.inserted).toBe(0);
    expect(result.issue.issued).toBe(false);
    expect(hive.broadcasts).toHaveLength(0);
    expect(db.pendingGrants(BLOG)).toHaveLength(0);
    expect(relay.status()).toMatchObject({ ok: false, bundleCurrent: false, period: '2026-10' });
    expect(relay.status().warnings).toContain('bundle-period-stale');
  });

  it('rejects a payment with the wrong amount and issues nothing', async () => {
    const { relay, db, hive, reader } = await setup();
    hive.history = [paymentRow({ readerKey: reader.publicKey, amount: '1.000 HBD' })];
    const result = await relay.cycle();
    expect(result.payment.inserted).toBe(0);
    expect(hive.broadcasts).toHaveLength(0);
    expect(db.pendingGrants(BLOG)).toHaveLength(0);
  });

  it('publishes a v2 sharded manifest and reuses unchanged shard revisions', async () => {
    const { relay, db, hive, fixture, reader } = await setup();
    relay['config'].bulletin.shardThreshold = 0;
    relay['config'].bulletin.v2 = true;
    const first = await relay.cycle();
    expect(first.issue.issued).toBe(true);
    expect(hive.broadcasts).toHaveLength(2); // one shard + manifest

    const shardBroadcast = hive.broadcasts[0]!;
    const manifestBroadcast = hive.broadcasts[1]!;
    const shard = JSON.parse(String(shardBroadcast.ops[0]![1].json_metadata)).banksia_vault_shard;
    const manifest = JSON.parse(String(manifestBroadcast.ops[0]![1].json_metadata)).banksia_vault_bulletin;
    expect(manifest.v).toBe(2);
    expect(manifest.shardCount).toBe(8);
    expect(manifest.shards).toHaveLength(1);
    expect(manifest.shards[0][1]).toBe(1);
    expect(manifest.shards[0][2]).toBe(await (await import('../src/index.js')).shardHash(shard));
    expect(shard.entries[0][0]).toHaveLength(11);

    const verified = await verifyRelayBulletin(manifest, {
      certificate: fixture.cert,
      certHash: fixture.certHash,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey
    });
    expect(verified.ok).toBe(true);

    const merged = await mergeVerifiedShards(manifest, async permlink => {
      return hive.posts.get(`${RELAY}/${permlink}`) ?? null;
    });
    expect(merged?.entries).toHaveLength(1);
    expect(merged?.entries?.[0]?.rkt).toBe(await (await import('../src/index.js')).readerKeyThumbprint(reader.publicKey));

    // A newer payment for the same reader changes the same shard, so its
    // revision must advance while the manifest sequence advances too.
    const later = new Date(Date.now() + 60_000).toISOString();
    db.insertGrant({
      txid: 'd'.repeat(40),
      blog: BLOG,
      account: 'bob',
      readerKey: reader.publicKey,
      sub: 'subscription-id-123456',
      period: manifest.period,
      expires: new Date(Date.parse(later) + 30 * 86_400_000).toISOString(),
      payment: {}
    });
    const second = await relay.cycle();
    expect(second.issue.issued).toBe(true);
    const secondManifest = JSON.parse(String(hive.broadcasts[hive.broadcasts.length - 1]!.ops[0]![1].json_metadata)).banksia_vault_bulletin;
    expect(secondManifest.shards[0][1]).toBe(2);
    expect(secondManifest.shards[0][2]).not.toBe(manifest.shards[0][2]);
    expect(relay.status().lastBulletin).toMatchObject({ version: 2, shards: 1, parts: 0 });
  });

  it('reuses the relay manifest permlink for a later issuance', async () => {
    const { relay, db, hive, reader } = await setup();
    const first = await relay.cycle();
    expect(first.issue.issued).toBe(true);

    const firstManifestBroadcast = hive.broadcasts.find(broadcast => {
      try {
        return Boolean(JSON.parse(String(broadcast.ops[0]?.[1]?.json_metadata)).banksia_vault_bulletin);
      } catch {
        return false;
      }
    })!;
    const firstPermlink = String(firstManifestBroadcast.ops[0]![1].permlink);
    const firstBulletin = JSON.parse(String(firstManifestBroadcast.ops[0]![1].json_metadata)).banksia_vault_bulletin;
    expect(firstBulletin.seq).toBe(1);

    const later = new Date(Date.now() + 60_000).toISOString();
    db.insertGrant({
      txid: 'e'.repeat(40),
      blog: BLOG,
      account: 'bob',
      readerKey: reader.publicKey,
      sub: 'subscription-id-123456',
      period: firstBulletin.period,
      expires: new Date(Date.parse(later) + 30 * 86_400_000).toISOString(),
      payment: {}
    });

    const second = await relay.cycle();
    expect(second.issue.issued).toBe(true);
    expect(second.issue.permlink).toBe(firstPermlink);

    const secondManifestBroadcast = [...hive.broadcasts].reverse().find(broadcast => {
      try {
        return Boolean(JSON.parse(String(broadcast.ops[0]?.[1]?.json_metadata)).banksia_vault_bulletin);
      } catch {
        return false;
      }
    })!;
    expect(String(secondManifestBroadcast.ops[0]![1].permlink)).toBe(firstPermlink);
    const secondBulletin = JSON.parse(String(secondManifestBroadcast.ops[0]![1].json_metadata)).banksia_vault_bulletin;
    expect(secondBulletin.seq).toBe(2);
  });

  it('includes reader device keys registered for an active subscriber account', async () => {
    const { relay, hive, reader } = await setup();
    const extra = await makeReaderKeyPair();
    hive.accounts.set('bob', {
      name: 'bob',
      posting_json_metadata: JSON.stringify({
        'banksia.io': { reader: { v: 1, devices: { [BLOG]: [reader.publicKey, extra.publicKey] } } }
      })
    });
    const result = await relay.cycle();
    expect(result.issue.issued).toBe(true);
    const manifest = JSON.parse(String(hive.broadcasts[hive.broadcasts.length - 1]!.ops[0]![1].json_metadata)).banksia_vault_bulletin;
    expect(manifest.entries).toHaveLength(2);
    const rkts = await Promise.all([reader.publicKey, extra.publicKey].map(key => import('../src/index.js').then(m => m.readerKeyThumbprint(key))));
    expect(manifest.entries.map((entry: { rkt: string }) => entry.rkt).sort()).toEqual(rkts.sort());
  });

  it('publishes a signed manifest with parts when the entry list is large', async () => {
    const { relay, db, hive } = await setup();
    // Add four more readers so the configured 2-entry cap forces parts.
    relay['config'].bulletin.maxEntries = 2;
    for (let i = 0; i < 4; i++) {
      const reader = await makeReaderKeyPair();
      const txid = String(i).repeat(40);
      const expires = new Date(Date.now() + 10 * 86_400_000).toISOString();
      db.insertGrant({
        txid,
        blog: BLOG,
        readerKey: reader.publicKey,
        sub: `sub-${i}`.padEnd(16, 'x'),
        period: new Date().toISOString().slice(0, 7),
        expires,
        payment: {}
      });
    }
    const result = await relay.cycle();
    expect(result.issue.issued).toBe(true);
    expect(result.issue.parts).toBe(3);
    expect(hive.broadcasts).toHaveLength(4); // 3 parts, then the manifest
    const last = hive.broadcasts[hive.broadcasts.length - 1]!;
    const first = hive.broadcasts[0]!;
    const manifest = JSON.parse(String(last.ops[0]![1].json_metadata)).banksia_vault_bulletin;
    const part = JSON.parse(String(first.ops[0]![1].json_metadata)).banksia_vault_bulletin_part;
    expect(part.part).toBe(1);
    expect(manifest.parts).toHaveLength(3);
    expect(manifest.entries).toHaveLength(0);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(5);
  });
});
