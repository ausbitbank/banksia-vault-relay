import { describe, expect, it, vi } from 'vitest';
import {
  buildStatusPayload,
  estimateCapacity,
  hpFromAccount,
  publishStatusIfChanged,
  readRelayCapacity
} from '../src/status.js';

describe('relay account status metadata', () => {
  it('derives HP from vesting shares and the chain ratio', () => {
    const hp = hpFromAccount(
      { vesting_shares: '1.000000 VESTS', received_vesting_shares: '80050.000000 VESTS' },
      { total_vesting_fund_hive: '219909479.496 HIVE', total_vesting_shares: '352077631422.833900 VESTS' }
    );
    expect(hp).toBeGreaterThan(49);
    expect(hp).toBeLessThan(51);
  });

  it('raises tenant capacity as stake or delegations raise max RC', () => {
    const small = estimateCapacity({ hp: 50, maxRc: 85_000_000_000 });
    const large = estimateCapacity({ hp: 500, maxRc: 850_000_000_000 });
    expect(large.max_tenants).toBeGreaterThan(small.max_tenants);
    expect(small.max_tenants).toBeGreaterThan(0);
    expect(small.rc_per_day).toBe(Math.round(85_000_000_000 / 5));
  });

  it('keeps a status snapshot possible when the node has no rc_api', async () => {
    const hive = {
      getAccounts: async () => [{
        name: 'ausbit-relay',
        vesting_shares: '1.000000 VESTS',
        received_vesting_shares: '0.000000 VESTS',
        delegated_vesting_shares: '0.000000 VESTS'
      }],
      getDynamicGlobalProperties: async () => ({
        total_vesting_fund_hive: '1.000 HIVE',
        total_vesting_shares: '1.000000 VESTS'
      }),
      rpc: async () => { throw new Error('rc_api unavailable'); },
      findRcAccounts: async () => { throw new Error('rc_api unavailable'); }
    };
    const capacity = await readRelayCapacity(hive as never, 'ausbit-relay');
    expect(capacity.hp).toBe(1);
    expect(capacity.max_rc).toBe(0);
    expect(capacity.max_tenants).toBe(0);
  });

  it('writes the snapshot under banksia.io.vault_relay and keeps other keys', async () => {
    const broadcast = vi.fn(async () => ({}));
    const hive = {
      getAccount: async () => ({
        name: 'ausbit-relay',
        posting_json_metadata: JSON.stringify({
          profile: { name: 'Relay' },
          'banksia.io': { blog: { vault: { enabled: false } } }
        })
      }),
      broadcastOperations: broadcast
    };
    const status = buildStatusPayload({
      relayAccount: 'ausbit-relay',
      portal: 'https://relay.ausbit.dev',
      tenants: 3,
      capacity: estimateCapacity({ hp: 50, maxRc: 85_000_000_000 }),
      relays: [],
      startedAt: Date.now() - 60_000
    });
    const result = await publishStatusIfChanged({ hive: hive as never, account: 'ausbit-relay', wif: '5H-test', status });
    expect(result.published).toBe(true);
    expect(broadcast).toHaveBeenCalledTimes(1);
    const [operations, wif] = broadcast.mock.calls[0]!;
    expect(wif).toBe('5H-test');
    const [name, body] = (operations as Array<[string, Record<string, unknown>]>)[0]!;
    expect(name).toBe('account_update2');
    expect(body.json_metadata).toBe('');
    const metadata = JSON.parse(String(body.posting_json_metadata));
    expect(metadata.profile.name).toBe('Relay');
    expect(metadata['banksia.io'].blog.vault.enabled).toBe(false);
    expect(metadata['banksia.io'].vault_relay).toMatchObject({
      v: 1,
      relay_account: 'ausbit-relay',
      portal: 'https://relay.ausbit.dev',
      tenants: 3
    });
  });

  it('skips the broadcast when the meaningful state is unchanged', async () => {
    const status = buildStatusPayload({
      relayAccount: 'ausbit-relay',
      portal: 'https://relay.ausbit.dev',
      tenants: 2,
      capacity: estimateCapacity({ hp: 50, maxRc: 85_000_000_000 }),
      relays: [],
      startedAt: Date.parse('2026-11-29T00:00:00.000Z')
    });
    const stored = {
      ...status,
      updated_at: '2026-11-29T01:00:00.000Z',
      uptime_seconds: 3600
    };
    const broadcast = vi.fn(async () => ({}));
    const hive = {
      getAccount: async () => ({
        name: 'ausbit-relay',
        posting_json_metadata: JSON.stringify({ 'banksia.io': { vault_relay: stored } })
      }),
      broadcastOperations: broadcast
    };
    const result = await publishStatusIfChanged({
      hive: hive as never,
      account: 'ausbit-relay',
      wif: '5H-test',
      status: { ...status, updated_at: '2026-11-29T02:00:00.000Z', uptime_seconds: 7200 }
    });
    expect(result).toEqual({ published: false, reason: 'unchanged' });
    expect(broadcast).not.toHaveBeenCalled();
  });
});
