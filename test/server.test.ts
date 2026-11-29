import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { normalizeConfig, type RelayConfig } from '../src/config.js';
import { Logger } from '../src/logger.js';
import { createAdminServer, prometheusText, prometheusTextRelays, type AdminServerOptions } from '../src/server.js';
import type { Relay, RelayStatus } from '../src/relay.js';
import type { Server } from 'node:http';

const TOKEN = 'A'.repeat(32);

const status: RelayStatus = {
  ok: true,
  id: 'alice',
  blog: 'alice',
  relayAccount: 'alice-relay',
  period: '2026-11',
  bundleCurrent: true,
  relayPublicKey: 'STM1111111111111111111111111111111111111111',
  certificate: {
    valid: true,
    reason: 'ok',
    hash: 'sha256:' + 'a'.repeat(64),
    notAfter: '2027-01-01T00:00:00.000Z',
    checkedAt: '2026-11-28T00:00:00.000Z'
  },
  lastBlock: 100,
  lastPaymentAt: '2026-11-28T00:00:00.000Z',
  lastBulletin: { seq: 1, permlink: 'vault-2026-11-1', publishedAt: '2026-11-28T00:00:00.000Z', state: 'published', version: 1, parts: 0, shards: 0 },
  pendingGrants: 2,
  queuedGrants: 0,
  grantedGrants: 5,
  failedGrants: 1,
  pendingOutbox: 0,
  errors: 1,
  warnings: [],
  lastError: 'test',
  lastErrorAt: '2026-11-28T00:00:00.000Z',
  relayRc: { rc: 100, maxRc: 200 },
  dryRun: false,
  startedAt: '2026-11-28T00:00:00.000Z',
  lastPollAt: '2026-11-28T00:00:00.000Z'
};

let server: Server;
let base = '';
let config: RelayConfig;
const relayMock = { status: () => status } as unknown as Relay;

beforeAll(async () => {
  config = normalizeConfig({
    v: 1,
    blog: 'alice',
    product: 'alice/membership',
    relayAccount: 'alice-relay',
    hive: { nodes: ['https://api.hive.blog'] }
  }, '/tmp');
  const options: AdminServerOptions = {
    config,
    relays: [relayMock],
    token: TOKEN,
    logger: new Logger({ level: 'error', sink: () => {} })
  };
  server = createAdminServer(options);
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  if (!address || typeof address === 'string') throw new Error('no address');
  base = `http://127.0.0.1:${address.port}`;
});

afterAll(async () => {
  await new Promise<void>(resolve => server.close(() => resolve()));
});

describe('admin HTTP surface', () => {
  it('serves a minimal unauthenticated health response', async () => {
    const response = await fetch(base + '/health');
    expect(response.status).toBe(200);
    const body = await response.json() as Record<string, unknown>;
    expect(body.ok).toBe(true);
    expect(body.service).toBe('banksia-vault-relay');
    expect(body.bundleCurrent).toBe(true);
    expect(response.headers.get('content-security-policy')).toContain("default-src 'none'");
    expect(response.headers.get('x-frame-options')).toBe('DENY');
  });

  it('requires a bearer token for status and metrics', async () => {
    expect((await fetch(base + '/status')).status).toBe(401);
    expect((await fetch(base + '/status', { headers: { authorization: 'Bearer wrong' } })).status).toBe(401);
    const authorized = await fetch(base + '/status', { headers: { authorization: `Bearer ${TOKEN}` } });
    expect(authorized.status).toBe(200);
    const body = await authorized.json() as Record<string, unknown>;
    expect(body.pendingGrants).toBe(2);
    expect(body.relayRc).toEqual({ rc: 100, maxRc: 200 });

    const metrics = await fetch(base + '/metrics', { headers: { authorization: `Bearer ${TOKEN}` } });
    expect(metrics.status).toBe(200);
    const text = await metrics.text();
    expect(text).toContain('banksia_relay_pending_grants 2');
    expect(text).toContain('banksia_relay_failed_grants 1');
    expect(text).toContain('banksia_relay_certificate_valid 1');
    expect(text).toContain('banksia_relay_warnings 0');
  });

  it('has no CORS and no write endpoints', async () => {
    const post = await fetch(base + '/status', { method: 'POST', headers: { authorization: `Bearer ${TOKEN}` } });
    expect(post.status).toBe(405);
    expect(post.headers.get('access-control-allow-origin')).toBeNull();
    expect((await fetch(base + '/missing')).status).toBe(404);
  });

  it('renders Prometheus text without secrets', () => {
    const text = prometheusText(status, 12);
    expect(text).toContain('banksia_relay_up 1');
    expect(text).toContain('banksia_relay_uptime_seconds 12');
  });

  it('aggregates multiple relays for health, status and metrics', async () => {
    const second = { ...status, id: 'bob', blog: 'bob', relayAccount: 'bob-relay', pendingGrants: 1 };
    const secondServer = createAdminServer({
      config,
      relays: [relayMock, { status: () => second } as unknown as Relay],
      token: TOKEN,
      logger: new Logger({ level: 'error', sink: () => {} })
    });
    await new Promise<void>(resolve => secondServer.listen(0, '127.0.0.1', () => resolve()));
    const address = secondServer.address();
    if (!address || typeof address === 'string') throw new Error('no address');
    const url = `http://127.0.0.1:${address.port}`;
    try {
      const health = await fetch(url + '/health').then(response => response.json()) as { relays: unknown[] };
      expect(health.relays).toHaveLength(2);
      const combined = await fetch(url + '/status', { headers: { authorization: `Bearer ${TOKEN}` } })
        .then(response => response.json()) as { relays: unknown[]; totals: { pendingGrants: number } };
      expect(combined.relays).toHaveLength(2);
      expect(combined.totals.pendingGrants).toBe(3);
      const metrics = await fetch(url + '/metrics', { headers: { authorization: `Bearer ${TOKEN}` } }).then(response => response.text());
      expect(metrics).toContain('relay="alice"');
      expect(metrics).toContain('relay="bob"');
    } finally {
      await new Promise<void>(resolve => secondServer.close(() => resolve()));
    }
    expect(prometheusTextRelays([status, second], 1)).toContain('banksia_relay_up 1');
  });
});
