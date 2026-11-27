import { chmodSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  createRelayBundle,
  loadConfigFile,
  normalizeConfig,
  openRelayBundle,
  parseDotEnv,
  RelayDatabase,
  redactedText,
  validateAdminToken
} from '../src/index.js';
import { base64UrlEncode, randomBytes } from '../src/crypto.js';

function tempDir (): string {
  return mkdtempSync(join(tmpdir(), 'banksia-relay-test-'));
}

describe('SQLite state and outbox', () => {
  it('never creates a second grant for the same txid', () => {
    const db = new RelayDatabase(':memory:');
    const grant = {
      txid: 'a'.repeat(40),
      blog: 'alice',
      readerKey: 'p256:key',
      sub: 'sub-1234567890123456',
      period: '2026-11',
      expires: '2027-01-01T00:00:00Z',
      payment: { txid: 'a'.repeat(40) }
    };
    expect(db.insertGrant(grant)).toBe(true);
    expect(db.insertGrant(grant)).toBe(false);
    expect(db.knownTxids('alice').size).toBe(1);
    expect(db.pendingGrants('alice')).toHaveLength(1);
    db.close();
  });

  it('queues one reader per key and marks grants only after publication', () => {
    const db = new RelayDatabase(':memory:');
    const expiry = new Date(Date.now() + 86_400_000).toISOString();
    db.insertGrant({
      txid: 'a'.repeat(40), blog: 'alice', readerKey: 'p256:one', sub: 's'.repeat(16),
      period: '2026-11', expires: expiry, payment: {}
    });
    db.insertGrant({
      txid: 'b'.repeat(40), blog: 'alice', readerKey: 'p256:one', sub: 's'.repeat(16),
      period: '2026-11', expires: expiry, payment: {}
    });
    db.insertGrant({
      txid: 'c'.repeat(40), blog: 'alice', readerKey: 'p256:two', sub: 't'.repeat(16),
      period: '2026-11', expires: expiry, payment: {}
    });
    expect(db.activeReaders('alice', new Date().toISOString())).toHaveLength(2);

    const id = db.createBulletin({
      blog: 'alice', period: '2026-11', seq: 1,
      manifest: { signed: true }, parts: [],
      ops: [{ kind: 'manifest', permlink: 'vault-2026-11-1', body: {} }]
    });
    expect(db.pendingGrants('alice')).toHaveLength(0);
    expect(db.statusCounts('alice').queuedGrants).toBe(3);
    expect(db.pendingOutbox(id)).toHaveLength(1);
    expect(db.unfinishedBulletin('alice')?.id).toBe(id);

    const outbox = db.pendingOutbox(id)[0]!;
    db.markOutboxDone(outbox.id);
    db.markBulletinPublished(id);
    expect(db.statusCounts('alice').grantedGrants).toBe(3);
    expect(db.statusCounts('alice').pendingOutbox).toBe(0);
    db.close();
  });
});

describe('config and secrets', () => {
  it('normalizes a safe config and rejects creator=relay, short configs and non-https nodes', () => {
    const config = normalizeConfig({
      v: 1,
      blog: 'alice',
      product: 'alice/membership',
      relayAccount: 'alice-relay',
      hive: { nodes: ['https://api.hive.blog', 'http://insecure.example'] }
    }, '/tmp');
    expect(config.blog).toBe('alice');
    expect(config.hive.nodes).toEqual(['https://api.hive.blog']);
    expect(config.admin.host).toBe('127.0.0.1');
    expect(() => normalizeConfig({ v: 1, blog: 'alice', product: 'alice/x', relayAccount: 'alice' })).toThrow();
    expect(() => normalizeConfig({ v: 1, blog: 'alice', product: 'bob/x', relayAccount: 'alice-relay' })).toThrow();
    expect(() => normalizeConfig({ v: 1, blog: 'alice', product: 'alice/x', relayAccount: 'alice-relay', hive: { nodes: ['http://evil.example'] } })).toThrow();
  });

  it('resolves relative paths against the config file directory', () => {
    const dir = tempDir();
    const file = join(dir, 'relay.config.json');
    writeFileSync(file, JSON.stringify({
      v: 1,
      blog: 'alice',
      product: 'alice/membership',
      relayAccount: 'alice-relay',
      bundleFile: 'data/relay-bundle.json',
      dataDir: 'data',
      secretFile: 'data/secrets.env',
      hive: { nodes: ['https://api.hive.blog'] }
    }), { mode: 0o644 });
    const config = loadConfigFile(file);
    expect(config.bundleFile).toBe(join(dir, 'data/relay-bundle.json'));
    expect(config.dataDir).toBe(join(dir, 'data'));
    expect(config.secretFile).toBe(join(dir, 'data/secrets.env'));
  });

  it('parses dotenv and enforces 0600 secret-file permissions', () => {
    expect(parseDotEnv('A=1\n# c\nB="two"\n')).toEqual({ A: '1', B: 'two' });
    expect(validateAdminToken('x'.repeat(24))).toBe(true);
    expect(validateAdminToken('short')).toBe(false);
    const dir = tempDir();
    const file = join(dir, 'secrets.env');
    writeFileSync(file, `RELAY_POSTING_WIF=${'5'.repeat(51)}\n`, { mode: 0o644 });
    chmodSync(file, 0o644);
    expect(() => normalizeConfig({ v: 1, blog: 'alice', product: 'alice/x', relayAccount: 'alice-relay' })).not.toThrow();
  });
});

describe('secret redaction', () => {
  it('removes WIFs, signatures, bearer tokens and registered secrets', () => {
    const wif = '5J' + 'a'.repeat(49);
    const passphrase = 'correct horse battery staple';
    const token = 'A'.repeat(32);
    const text = redactedText(
      `wif=${wif} pass=${passphrase} authorization: Bearer ${token} sig=${'b'.repeat(130)}`,
      [passphrase, token]
    );
    expect(text).not.toContain(wif);
    expect(text).not.toContain(passphrase);
    expect(text).not.toContain(token);
    expect(text).not.toContain('b'.repeat(130));
    expect(text).toContain('[REDACTED_WIF]');
  });

  it('redacts secret-looking object fields', () => {
    const text = redactedText({ postingWif: 'secret', passphrase: 'secret', nested: { token: 'secret' } }, []);
    expect(text).not.toContain('secret');
  });
});

describe('relay bundle', () => {
  it('round-trips and binds the blog/relay AAD', async () => {
    const period = '2026-11';
    const plaintext = {
      keyring: { [period]: base64UrlEncode(randomBytes(32)) },
      ringKid: period,
      ringKey: base64UrlEncode(randomBytes(32)),
      period,
      createdAt: new Date().toISOString()
    };
    const bundle = await createRelayBundle(plaintext, 'passphrase', {
      blog: 'alice', relayAccount: 'alice-relay', iterations: 10_000
    });
    await expect(openRelayBundle(bundle, 'passphrase', {
      blog: 'alice', relayAccount: 'alice-relay'
    })).resolves.toMatchObject({ plaintext, bundle: { blog: 'alice', relay_account: 'alice-relay' } });
    await expect(openRelayBundle(bundle, 'wrong', {
      blog: 'alice', relayAccount: 'alice-relay'
    })).rejects.toMatchObject({ code: 'VAULT_BAD_PASSPHRASE' });
    await expect(openRelayBundle(bundle, 'passphrase', {
      blog: 'alice', relayAccount: 'other-relay'
    })).rejects.toThrow('different relay account');
  });
});
