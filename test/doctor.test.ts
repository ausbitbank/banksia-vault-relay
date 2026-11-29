import { describe, expect, it } from 'vitest';
import { runSuiteDoctor } from '../src/index.js';
import { makeCertificate } from './helpers.js';

describe('zero-tenant managed suite doctor', () => {
  it('checks connectivity, relay authority, RC, portal and admin token', async () => {
    const fixture = await makeCertificate({ blog: 'alice', relayAccount: 'alice-relay' });
    const hive = {
      getDynamicGlobalProperties: async () => ({ head_block_number: 100, last_irreversible_block_num: 90 }),
      getAccount: async () => ({
        name: 'alice-relay',
        posting: { key_auths: [[fixture.relayPublicKey, 1]], account_auths: [] }
      }),
      findRcAccounts: async () => [{ rc_manabar: { current_mana: 100 }, max_rc: 1_000 }]
    };
    const result = await runSuiteDoctor({
      suite: {
        relayAccount: 'alice-relay',
        portal: 'https://relay.example.com',
        admin: { host: '127.0.0.1', port: 8787, enabled: true }
      },
      secrets: { postingWif: fixture.relayWif, adminToken: 'A'.repeat(32) },
      hive: hive as never
    });
    expect(result.ok).toBe(true);
    expect(result.checks.map(check => check.name)).toEqual([
      'hive-connectivity',
      'relay-account-name',
      'relay-account',
      'relay-posting-key',
      'relay-rc',
      'relay-portal',
      'admin-token'
    ]);
  });

  it('fails closed when the posting key or portal is missing', async () => {
    const fixture = await makeCertificate({ blog: 'alice', relayAccount: 'alice-relay' });
    const other = await makeCertificate({ blog: 'alice', relayAccount: 'alice-relay' });
    const hive = {
      getDynamicGlobalProperties: async () => ({ head_block_number: 100 }),
      getAccount: async () => ({
        name: 'alice-relay',
        posting: { key_auths: [[other.relayPublicKey, 1]], account_auths: [] }
      }),
      findRcAccounts: async () => [{ rc_manabar: { current_mana: 1 }, max_rc: 1_000 }]
    };
    const result = await runSuiteDoctor({
      suite: {
        relayAccount: 'alice-relay',
        portal: '',
        admin: { host: '127.0.0.1', port: 8787, enabled: true }
      },
      secrets: { postingWif: fixture.relayWif, adminToken: 'short' },
      hive: hive as never
    });
    expect(result.ok).toBe(false);
    const failed = result.checks.filter(check => !check.ok).map(check => check.name);
    expect(failed).toContain('relay-posting-key');
    expect(failed).toContain('relay-portal');
    expect(failed).toContain('admin-token');
    expect(failed).toContain('relay-rc');
  });
});
