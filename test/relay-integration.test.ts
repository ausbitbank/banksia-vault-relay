import { describe, expect, it } from 'vitest';
import {
  buildRelayBulletinBundle,
  createRelayBundle,
  normalizeConfig,
  openKeyring,
  openRelayBundle,
  parseRelayCertificate,
  pollDelayMs,
  readerKeyThumbprint,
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
  historyCalls: Array<{ from: number; limit: number }> = [];
  accountCalls: string[][] = [];
  rcCalls = 0;
  transactionCalls = 0;
  failBroadcastOnce = false;
  failAllBroadcasts = false;
  failAccountsOnce = false;
  headBlock = 100;
  irreversibleBlock = 100;
  transactionBlock = 10;
  productAvailable = true;
  productTier = '';

  async getAccount (name: string): Promise<Record<string, unknown> | null> {
    this.accountCalls.push([name]);
    return this.accounts.get(name) ?? null;
  }

  async getAccounts (names: string[]): Promise<Record<string, unknown>[]> {
    this.accountCalls.push(names);
    if (this.failAccountsOnce) {
      this.failAccountsOnce = false;
      throw new Error('account node unavailable');
    }
    return names.map(name => this.accounts.get(name)).filter(Boolean) as Record<string, unknown>[];
  }

  async getContent (author: string, permlink: string): Promise<Record<string, unknown> | null> {
    if (author === BLOG && permlink === 'membership') {
      return this.productAvailable
        ? productPost({}, this.productTier ? { tier: this.productTier } : {})
        : null;
    }
    if (author === BLOG && permlink === 'banksia-vault') {
      return { author: BLOG, permlink, json_metadata: JSON.stringify({ banksia_vault_container: true }) };
    }
    return this.posts.get(`${author}/${permlink}`) ?? null;
  }

  async getContentReplies (author: string, permlink: string): Promise<Record<string, unknown>[]> {
    return [...this.posts.values()].filter(post =>
      post.parent_author === author && post.parent_permlink === permlink);
  }

  async getAccountHistoryFiltered (account: string, from: number, limit: number): Promise<unknown[]> {
    void account;
    this.historyCalls.push({ from, limit });
    // Hive returns the newest matching window in ascending index order.
    const rows = [...this.history]
      .filter(row => Array.isArray(row))
      .sort((left, right) => Number((left as unknown[])[0]) - Number((right as unknown[])[0]))
      .filter(row => from < 0 || Number((row as unknown[])[0]) <= from);
    return rows.slice(-Math.max(0, limit));
  }

  async getDynamicGlobalProperties (): Promise<Record<string, unknown>> {
    return {
      head_block_number: this.headBlock,
      last_irreversible_block_num: this.irreversibleBlock
    };
  }

  async getTransaction (): Promise<Record<string, unknown> | null> {
    this.transactionCalls++;
    return { block_num: this.transactionBlock };
  }

  async getConfig (): Promise<Record<string, unknown>> {
    return { HIVE_CHAIN_ID: 'beeab0de00000000000000000000000000000000000000000000000000000000' };
  }

  async findRcAccounts (): Promise<Record<string, unknown>[]> {
    this.rcCalls++;
    // Real rc_api shape: current mana in the manabar, max_rc at row level.
    return [{ rc_manabar: { current_mana: 1000 }, max_rc: 1000 }];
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

async function setup (options: { failOnce?: boolean; period?: string; tier?: string; includeTierKeys?: boolean } = {}): Promise<{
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
  const tier = options.tier && options.tier !== 'member' ? options.tier : '';
  const plaintext = {
    keyring: { [period]: base64UrlEncode(randomBytes(32)) },
    ringKid: period,
    ringKey: base64UrlEncode(randomBytes(32)),
    period,
    createdAt: new Date().toISOString(),
    ...(tier && options.includeTierKeys !== false
      ? {
          tierKeys: {
            [tier]: {
              kid: period,
              ringKid: period,
              ringKey: base64UrlEncode(randomBytes(32)),
              ringId: `${tier}-ring`,
              keyring: { [period]: base64UrlEncode(randomBytes(32)) }
            }
          }
        }
      : {})
  };
  const bundle = await createRelayBundle(plaintext, 'bundle-pass', {
    blog: BLOG,
    relayAccount: RELAY,
    iterations: 10_000
  });
  const bundleText = JSON.stringify(bundle);
  const reader = await makeReaderKeyPair();
  const hive = new MockHive();
  hive.productTier = tier;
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

function giftRow (options: {
  readerKey: string;
  giftFor?: string;
  txid?: string;
}): unknown[] {
  const row = paymentRow({
    readerKey: options.readerKey,
    txid: options.txid ?? 'd'.repeat(40)
  });
  const body = (row[1] as { op: [string, { memo: string }] }).op[1];
  const memo = JSON.parse(body.memo);
  memo.banksia.gift_for = options.giftFor ?? 'bob';
  body.memo = JSON.stringify(memo);
  return row;
}

function recipientAccount (name: string, keys: string[]): Record<string, unknown> {
  return {
    name,
    posting_json_metadata: JSON.stringify({
      'banksia.io': { reader: { v: 1, devices: { [BLOG]: keys } } }
    })
  };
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

  it('uses the weekly product recurrence for a one-time payment expiry', async () => {
    const { relay, hive, config, reader } = await setup();
    config.products.push(`${BLOG}/weekly`);
    const weekly = productPost({ permlink: 'weekly' });
    const metadata = JSON.parse(String(weekly.json_metadata)) as Record<string, unknown>;
    metadata.subscription_recurrence = 168;
    weekly.json_metadata = JSON.stringify(metadata);
    hive.posts.set(`${BLOG}/weekly`, weekly);
    const paid = new Date(Date.now() - 2 * 86_400_000).toISOString();
    hive.history = [paymentRow({
      readerKey: reader.publicKey,
      txid: '7'.repeat(40),
      product: `${BLOG}/weekly`,
      timestamp: paid
    })];

    const result = await relay.cycle();
    expect(result.payment.inserted).toBe(1);
    expect(result.issue.issued).toBe(true);

    const comment = hive.broadcasts[0]!.ops[0]![1];
    const bulletin = JSON.parse(String(comment.json_metadata)).banksia_vault_bulletin;
    expect(bulletin.entries).toHaveLength(1);
    expect(bulletin.entries[0].expires).toBe(
      new Date(Date.parse(paid) + (168 + 24) * 3_600_000).toISOString()
    );
  });

  it('issues a named-tier grant from the bundle tier key set', async () => {
    const { relay, hive, fixture, reader, plaintext } = await setup({ tier: 'patron' });
    const result = await relay.cycle();
    expect(result.issue.issued).toBe(true);

    const comment = hive.broadcasts[0]!.ops[0]![1];
    const bulletin = JSON.parse(String(comment.json_metadata)).banksia_vault_bulletin;
    expect(bulletin.tierKeyrings).toHaveProperty('patron');
    expect(bulletin.entries[0].tier).toBe('patron');

    const verified = await verifyRelayBulletin(bulletin, {
      certificate: fixture.cert,
      certHash: fixture.certHash,
      relayAccount: RELAY,
      relayPublicKey: fixture.relayPublicKey
    });
    expect(verified.ok).toBe(true);

    const entry = bulletin.entries[0];
    const period = plaintext.period;
    const header = { blog: BLOG, rkt: entry.rkt, period, tier: 'patron', expires: entry.expires };
    const ringKey = await unwrapRingKey(entry, reader.privateKey, header, reader.publicKey);
    expect(ringKey).toBe(plaintext.tierKeys!.patron.ringKey);
    expect(await openKeyring(bulletin.tierKeyrings.patron, ringKey, {
      blog: BLOG, period, tier: 'patron'
    })).toEqual(plaintext.tierKeys!.patron.keyring);
  });

  it('stops issuance when the product tier is absent from the bundle', async () => {
    const { relay } = await setup({ tier: 'patron', includeTierKeys: false });
    await expect(relay.cycle()).rejects.toThrow('no key set for tier "patron"');
  });

  it('verifies payments from several support levels into one shared bulletin', async () => {
    const { relay, db, hive, reader, config } = await setup();
    config.products.push(`${BLOG}/membership-patron`);
    const patron = productPost({ permlink: 'membership-patron' });
    const metadata = JSON.parse(String(patron.json_metadata)) as Record<string, unknown>;
    const extension = metadata.banksia_vault_product as Record<string, unknown>;
    extension.plan = 'patron';
    extension.tier = 'member';
    patron.json_metadata = JSON.stringify(metadata);
    hive.posts.set(`${BLOG}/membership-patron`, patron);
    hive.history = [paymentRow({
      readerKey: reader.publicKey,
      txid: '2'.repeat(40),
      product: `${BLOG}/membership-patron`
    })];

    const result = await relay.cycle();
    expect(result.payment.inserted).toBe(1);
    expect(result.issue.issued).toBe(true);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);

    const comment = hive.broadcasts[0]!.ops[0]![1];
    expect(comment.parent_permlink).toBe('banksia-vault');
    const bulletin = JSON.parse(String(comment.json_metadata)).banksia_vault_bulletin;
    expect(bulletin.entries).toHaveLength(1);
    expect(bulletin.entries[0].tier).toBe('member');
  });

  it('issues inherited lower-tier entries for a higher-tier purchase', async () => {
    const { relay, hive, reader, config } = await setup({ tier: 'patron' });
    // setup({ tier: 'patron' }) creates the patron key set; keep the default
    // product on member so the relay watches one product per tier.
    hive.productTier = '';
    config.products.push(`${BLOG}/membership-patron`);
    const patron = productPost({ permlink: 'membership-patron' }, {
      plan: 'patron',
      tier: 'patron',
      inherits: ['member']
    });
    hive.posts.set(`${BLOG}/membership-patron`, patron);
    hive.history = [paymentRow({
      readerKey: reader.publicKey,
      txid: '5'.repeat(40),
      product: `${BLOG}/membership-patron`
    })];

    const result = await relay.cycle();
    expect(result.payment.inserted).toBe(1);
    expect(result.issue.issued).toBe(true);

    const comment = hive.broadcasts[0]!.ops[0]![1];
    const bulletin = JSON.parse(String(comment.json_metadata)).banksia_vault_bulletin;
    expect(bulletin.entries).toHaveLength(2);
    expect(new Set(bulletin.entries.map((entry: { tier: string }) => entry.tier))).toEqual(new Set(['member', 'patron']));
  });

  it('keeps issuing for usable levels when another product is temporarily missing', async () => {
    const { relay, hive, reader, config } = await setup();
    config.products.push(`${BLOG}/membership-patron`);
    hive.history = [paymentRow({ readerKey: reader.publicKey, txid: '3'.repeat(40) })];

    const result = await relay.cycle();
    expect(result.payment.inserted).toBe(1);
    expect(result.issue.issued).toBe(true);
  });

  it('defers payments for a configured level until its product is usable', async () => {
    const { relay, db, hive, reader, config } = await setup();
    config.products.push(`${BLOG}/membership-patron`);
    hive.history = [paymentRow({
      readerKey: reader.publicKey,
      txid: '4'.repeat(40),
      product: `${BLOG}/membership-patron`
    })];

    const early = await relay.cycle();
    expect(early.payment.inserted).toBe(0);
    expect(db.statusCounts(BLOG).pendingGrants).toBe(0);

    const patron = productPost({ permlink: 'membership-patron' });
    const metadata = JSON.parse(String(patron.json_metadata)) as Record<string, unknown>;
    const extension = metadata.banksia_vault_product as Record<string, unknown>;
    extension.plan = 'patron';
    extension.tier = 'member';
    patron.json_metadata = JSON.stringify(metadata);
    hive.posts.set(`${BLOG}/membership-patron`, patron);
    await relay.getPlans(true);

    const later = await relay.cycle();
    expect(later.payment.inserted).toBe(1);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);
  });

  it('requires products to share one container but allows different tiers', async () => {
    const { relay, hive, config } = await setup();
    config.products.push(`${BLOG}/membership-patron`);
    const patron = productPost({ permlink: 'membership-patron' });
    const metadata = JSON.parse(String(patron.json_metadata)) as Record<string, unknown>;
    const extension = metadata.banksia_vault_product as Record<string, unknown>;
    extension.plan = 'patron';
    extension.tier = 'patron';
    extension.container = 'banksia-vault-patron';
    patron.json_metadata = JSON.stringify(metadata);
    hive.posts.set(`${BLOG}/membership-patron`, patron);

    await expect(relay.getPlans(true)).rejects.toThrow(/must share the container/);

    extension.container = 'banksia-vault';
    patron.json_metadata = JSON.stringify(metadata);
    hive.posts.set(`${BLOG}/membership-patron`, patron);
    const plans = await relay.getPlans(true);
    expect(plans.map(plan => plan.tier)).toEqual(['member', 'patron']);
  });

  it('issues a gift grant to the recipient registered device keys', async () => {
    const { relay, db, hive, plaintext } = await setup();
    const payer = await makeReaderKeyPair();
    const recipient = await makeReaderKeyPair();
    hive.accounts.set('bob', recipientAccount('bob', [recipient.publicKey]));
    hive.history = [giftRow({ readerKey: payer.publicKey, giftFor: 'bob', txid: 'd'.repeat(40) })];

    const result = await relay.cycle();
    expect(result.payment.inserted).toBe(1);
    expect(result.issue.issued).toBe(true);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);

    const comment = hive.broadcasts[0]!.ops[0]![1];
    const bulletin = JSON.parse(String(comment.json_metadata)).banksia_vault_bulletin;
    const entry = bulletin.entries[0];
    const header = {
      blog: BLOG,
      rkt: entry.rkt,
      period: plaintext.period,
      tier: entry.tier,
      expires: entry.expires
    };
    const ringKey = await unwrapRingKey(entry, recipient.privateKey, header, recipient.publicKey);
    expect(await openKeyring(bulletin.keyring, ringKey, { blog: BLOG, period: plaintext.period }))
      .toEqual(plaintext.keyring);
  });

  it('holds a gift until the recipient registers a device, then issues it', async () => {
    const { relay, db, hive } = await setup();
    const payer = await makeReaderKeyPair();
    const recipient = await makeReaderKeyPair();
    hive.accounts.set('bob', { name: 'bob', posting_json_metadata: '{}' });
    hive.history = [giftRow({ readerKey: payer.publicKey, giftFor: 'bob', txid: 'e'.repeat(40) })];

    const first = await relay.cycle();
    expect(first.payment.inserted).toBe(1);
    expect(first.issue.issued).toBe(false);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(0);
    expect(db.pendingGiftPayments(BLOG, new Date(Date.now() + 60_000).toISOString()))
      .toHaveLength(1);

    hive.accounts.set('bob', recipientAccount('bob', [recipient.publicKey]));
    (relay as unknown as { deviceCache: Map<string, unknown> }).deviceCache.clear();

    const second = await relay.cycle();
    expect(second.issue.issued).toBe(true);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);
    expect(db.pendingGiftPayments(BLOG, new Date(Date.now() + 60_000).toISOString()))
      .toHaveLength(0);
  });

  it('queues grants inserted under an earlier bundle period', async () => {
    const { relay, db, hive, reader } = await setup();
    hive.history = [];
    db.insertGrant({
      txid: '9'.repeat(40),
      blog: BLOG,
      account: 'bob',
      readerKey: reader.publicKey,
      sub: 'subscription-id-123456',
      period: '2026-10',
      expires: new Date(Date.now() + 10 * 86_400_000).toISOString(),
      payment: {}
    });

    const result = await relay.cycle();
    expect(result.issue.issued).toBe(true);
    expect(db.statusCounts(BLOG).pendingGrants).toBe(0);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);
  });

  it('reissues grants from an unfinished bulletin signed for an earlier bundle period', async () => {
    const { relay, db, hive, reader, plaintext } = await setup();
    hive.history = [];
    db.insertGrant({
      txid: '8'.repeat(40),
      blog: BLOG,
      account: 'bob',
      readerKey: reader.publicKey,
      sub: 'subscription-id-123456',
      period: '2026-10',
      expires: new Date(Date.now() + 10 * 86_400_000).toISOString(),
      payment: {}
    });
    const oldId = db.createBulletin({
      blog: BLOG,
      period: '2026-10',
      seq: 1,
      manifest: { v: 1, blog: BLOG, period: '2026-10', seq: 1, entries: [] },
      manifestPermlink: 'vault-2026-10-1',
      parts: [],
      ops: [{
        kind: 'manifest',
        permlink: 'vault-2026-10-1',
        body: { author: RELAY, permlink: 'vault-2026-10-1', json_metadata: '{}' }
      }]
    });

    const result = await relay.cycle();
    expect(result.issue.issued).toBe(true);
    expect(db.getBulletin(oldId)?.state).toBe('failed');
    expect(db.statusCounts(BLOG).pendingGrants).toBe(0);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);
    expect(db.latestBulletin(BLOG, plaintext.period)?.state).toBe('published');
  });

  it('reissues grants from an unfinished bulletin sealed with an earlier ring', async () => {
    const { relay, db, hive, reader, plaintext } = await setup();
    hive.history = [];
    db.insertGrant({
      txid: '7'.repeat(40),
      blog: BLOG,
      account: 'bob',
      readerKey: reader.publicKey,
      sub: 'subscription-id-123456',
      period: plaintext.period,
      expires: new Date(Date.now() + 10 * 86_400_000).toISOString(),
      payment: {}
    });
    const oldId = db.createBulletin({
      blog: BLOG,
      period: plaintext.period,
      seq: 1,
      manifest: { v: 1, blog: BLOG, period: plaintext.period, seq: 1, entries: [] },
      manifestPermlink: `vault-${plaintext.period}-1`,
      ringId: 'old-ring',
      parts: [],
      ops: [{
        kind: 'manifest',
        permlink: `vault-${plaintext.period}-1`,
        body: { author: RELAY, permlink: `vault-${plaintext.period}-1`, json_metadata: '{}' }
      }]
    });

    const result = await relay.cycle();
    expect(result.issue.issued).toBe(true);
    expect(db.getBulletin(oldId)?.state).toBe('failed');
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);
    expect(db.latestBulletin(BLOG, plaintext.period)).toMatchObject({ state: 'published', seq: 2 });
  });

  it('reissues grants when the unfinished manifest used an earlier certificate', async () => {
    const { relay, db, hive, reader, plaintext } = await setup();
    hive.history = [];
    db.insertGrant({
      txid: '6'.repeat(40),
      blog: BLOG,
      account: 'bob',
      readerKey: reader.publicKey,
      sub: 'subscription-id-123456',
      period: plaintext.period,
      expires: new Date(Date.now() + 10 * 86_400_000).toISOString(),
      payment: {}
    });
    const oldId = db.createBulletin({
      blog: BLOG,
      period: plaintext.period,
      seq: 1,
      manifest: {
        v: 1,
        blog: BLOG,
        period: plaintext.period,
        seq: 1,
        entries: [],
        delegation: { certHash: 'sha256:old', delegate_account: RELAY, delegate: 'STMold' }
      },
      manifestPermlink: `vault-${plaintext.period}-1`,
      ringId: relay['ringId'],
      parts: [],
      ops: [{
        kind: 'manifest',
        permlink: `vault-${plaintext.period}-1`,
        body: { author: RELAY, permlink: `vault-${plaintext.period}-1`, json_metadata: '{}' }
      }]
    });

    const result = await relay.cycle();
    expect(result.issue.issued).toBe(true);
    expect(db.getBulletin(oldId)?.state).toBe('failed');
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);
    expect(db.latestBulletin(BLOG, plaintext.period)).toMatchObject({ state: 'published', seq: 2 });
  });

  it('retires a pending grant whose access window already elapsed', async () => {
    const { relay, db, hive, reader } = await setup();
    hive.history = [];
    db.insertGrant({
      txid: '5'.repeat(40),
      blog: BLOG,
      account: 'bob',
      readerKey: reader.publicKey,
      sub: 'subscription-id-123456',
      period: new Date().toISOString().slice(0, 7),
      expires: new Date(Date.now() - 1_000).toISOString(),
      payment: {}
    });

    const result = await relay.cycle();
    expect(result.issue.issued).toBe(false);
    expect(db.pendingGrants(BLOG)).toHaveLength(0);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(0);
    expect(db.statusCounts(BLOG).failedGrants).toBe(1);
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
    relay['config'].dryRun = true;
    const result = await relay.dryRunCycle();
    expect(result.payments).toHaveLength(1);
    expect(result.entries).toBe(1);
    expect(result.operations).toBe(1);
    expect(hive.broadcasts).toHaveLength(0);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(0);
    expect(db.pendingGrants(BLOG)).toHaveLength(0);
    expect(db.getCertificate(BLOG)).toBeNull();
    expect(db.getMeta('lastBlock')).toBeNull();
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

  it('fails closed when irreversibility is required but LIB is unknown', async () => {
    const { relay, db, hive, config } = await setup();
    config.hive.requireIrreversible = true;
    hive.irreversibleBlock = 0;
    hive.transactionBlock = 10;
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

  it('reissues for a device rotation and drops a revoked payment key', async () => {
    const { relay, hive, reader } = await setup();
    const first = await relay.cycle();
    expect(first.issue.issued).toBe(true);

    const extra = await makeReaderKeyPair();
    hive.accounts.set('bob', {
      name: 'bob',
      posting_json_metadata: JSON.stringify({
        'banksia.io': { reader: { v: 1, devices: { [BLOG]: [reader.publicKey, extra.publicKey] } } }
      })
    });
    (relay as unknown as { deviceCache: Map<string, unknown> }).deviceCache.clear();

    const second = await relay.cycle();
    expect(second.issue.issued).toBe(true);
    const secondManifest = JSON.parse(String(hive.broadcasts[hive.broadcasts.length - 1]!.ops[0]![1].json_metadata)).banksia_vault_bulletin;
    expect(secondManifest.entries).toHaveLength(2);

    hive.accounts.set('bob', {
      name: 'bob',
      posting_json_metadata: JSON.stringify({
        'banksia.io': {
          reader: {
            v: 1,
            devices: { [BLOG]: [extra.publicKey] },
            revoked: { [BLOG]: [reader.publicKey] }
          }
        }
      })
    });
    (relay as unknown as { deviceCache: Map<string, unknown> }).deviceCache.clear();

    const third = await relay.cycle();
    expect(third.issue.issued).toBe(true);
    const thirdManifest = JSON.parse(String(hive.broadcasts[hive.broadcasts.length - 1]!.ops[0]![1].json_metadata)).banksia_vault_bulletin;
    expect(thirdManifest.entries).toHaveLength(1);
    expect(thirdManifest.entries[0].rkt).toBe(await readerKeyThumbprint(extra.publicKey));
  });

  it('keeps the last known devices when an account lookup fails', async () => {
    const { relay, hive, reader } = await setup();
    await relay.cycle();
    const extra = await makeReaderKeyPair();
    hive.accounts.set('bob', {
      name: 'bob',
      posting_json_metadata: JSON.stringify({
        'banksia.io': { reader: { v: 1, devices: { [BLOG]: [reader.publicKey, extra.publicKey] } } }
      })
    });
    const cache = (relay as unknown as {
      deviceCache: Map<string, { expires: number; keys: string[]; revoked: string[] }>
    }).deviceCache;
    cache.set('bob', { expires: 0, keys: [reader.publicKey], revoked: [] });
    hive.failAccountsOnce = true;

    const failed = await relay.cycle();
    expect(failed.issue.issued).toBe(false);

    cache.set('bob', { expires: 0, keys: [reader.publicKey], revoked: [] });
    const retried = await relay.cycle();
    expect(retried.issue.issued).toBe(true);
    const manifest = JSON.parse(String(hive.broadcasts[hive.broadcasts.length - 1]!.ops[0]![1].json_metadata)).banksia_vault_bulletin;
    expect(manifest.entries).toHaveLength(2);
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

  it('probes with one history row when idle instead of re-reading a full page', async () => {
    const { relay, hive } = await setup();
    await relay.cycle();
    expect(hive.rcCalls).toBe(1);
    expect(relay.status().relayRc).toEqual({ rc: 1000, maxRc: 1000 });
    // Probe first, then a capped active page rather than the full 1,000-row limit.
    expect(hive.historyCalls).toEqual([{ from: -1, limit: 1 }, { from: -1, limit: 100 }]);

    hive.historyCalls.length = 0;
    const result = await relay.cycle();
    expect(result.payment.inserted).toBe(0);
    expect(hive.historyCalls).toEqual([{ from: -1, limit: 1 }]);
    // RC is advisory; it is refreshed at most once per five minutes, not every
    // five-second cycle.
    expect(hive.rcCalls).toBe(1);
  });

  it('does not require the product post for unrelated inbound transfers', async () => {
    const { relay, hive, reader, db } = await setup();
    hive.productAvailable = false;
    const row = paymentRow({ readerKey: reader.publicKey, txid: 'f'.repeat(40) });
    (row[1] as { op: [string, { memo: string }] }).op[1].memo = 'thanks for the post';
    hive.history = [row];

    const result = await relay.cycle();
    expect(result.payment.inserted).toBe(0);
    expect(db.statusCounts(BLOG).pendingGrants).toBe(0);
  });

  it('confirms from the history block without a transaction lookup', async () => {
    const { relay, db, hive } = await setup();
    (hive.history[0] as [number, Record<string, unknown>])[1].block = 99;
    // If the relay falls back to getTransaction this value would defer forever.
    hive.transactionBlock = 1;

    const result = await relay.cycle();
    expect(result.payment.inserted).toBe(1);
    expect(hive.transactionCalls).toBe(0);
    expect(db.statusCounts(BLOG).grantedGrants).toBe(1);
  });

  it('defers a shallow history block and grants when the head advances', async () => {
    const { relay, hive } = await setup();
    (hive.history[0] as [number, Record<string, unknown>])[1].block = 100;

    const early = await relay.cycle();
    expect(early.payment.inserted).toBe(0);
    expect(hive.transactionCalls).toBe(0);

    hive.headBlock = 101;
    const later = await relay.cycle();
    expect(later.payment.inserted).toBe(1);
    expect(hive.transactionCalls).toBe(0);
  });

  it('batches the creator and relay account read and coalesces forced checks', async () => {
    const { relay, hive } = await setup();
    hive.accountCalls.length = 0;

    await expect(relay.checkCertificate(true)).resolves.toBe(true);
    expect(hive.accountCalls).toEqual([[BLOG, RELAY]]);

    await expect(relay.checkCertificate(true)).resolves.toBe(true);
    expect(hive.accountCalls).toHaveLength(1);
  });

  it('backs off exponentially with jitter and a ceiling', () => {
    expect(pollDelayMs(0, 5_000, 60_000, () => 0.5)).toBe(5_000);
    expect(pollDelayMs(1, 5_000, 60_000, () => 0.5)).toBe(10_000);
    expect(pollDelayMs(4, 5_000, 60_000, () => 0.5)).toBe(60_000);
    expect(pollDelayMs(0, 5_000, 60_000, () => 0)).toBe(4_500);
  });
});
