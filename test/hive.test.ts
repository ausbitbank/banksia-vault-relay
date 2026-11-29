import { afterEach, describe, expect, it, vi } from 'vitest';
import { HiveClient, HiveRpcError } from '../src/hive.js';

const CHAIN_ID = 'beeab0de00000000000000000000000000000000000000000000000000000000';

function client (): HiveClient {
  return new HiveClient({ nodes: ['https://api.hive.blog'], timeoutMs: 1_000, chainId: CHAIN_ID });
}

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe('Hive client', () => {
  it('coalesces concurrent head reads within the cache window', async () => {
    const hive = client();
    const rpc = vi.spyOn(hive, 'rpc').mockResolvedValue({ head_block_number: 100 });
    const first = await hive.getDynamicGlobalProperties();
    const second = await hive.getDynamicGlobalProperties();
    expect(rpc).toHaveBeenCalledTimes(1);
    expect(second).toBe(first);
  });

  it('refreshes the head after the cache window', async () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date('2026-01-01T00:00:00.000Z'));
    const hive = client();
    const rpc = vi.spyOn(hive, 'rpc').mockResolvedValue({ head_block_number: 100 });
    await hive.getDynamicGlobalProperties();
    vi.setSystemTime(new Date('2026-01-01T00:00:02.000Z'));
    await hive.getDynamicGlobalProperties();
    expect(rpc).toHaveBeenCalledTimes(2);
  });

  it('does not replay an application-rejected broadcast on other nodes', async () => {
    const hive = new HiveClient({
      nodes: ['https://api.hive.blog', 'https://api.deathwing.me'],
      timeoutMs: 1_000,
      chainId: CHAIN_ID
    });
    const callNode = vi.spyOn(hive as unknown as {
      callNode: (node: string, method: string, params: unknown) => Promise<unknown>;
    }, 'callNode');
    callNode.mockRejectedValueOnce(new HiveRpcError('duplicate transaction', 'https://api.hive.blog', true));

    await expect(hive.rpc('condenser_api.broadcast_transaction_synchronous', [], {
      retryApplicationErrors: false
    })).rejects.toBeInstanceOf(HiveRpcError);
    expect(callNode).toHaveBeenCalledTimes(1);
  });

  it('still fails over to another node on application errors for reads', async () => {
    const hive = new HiveClient({
      nodes: ['https://api.hive.blog', 'https://api.deathwing.me'],
      timeoutMs: 1_000,
      chainId: CHAIN_ID
    });
    const callNode = vi.spyOn(hive as unknown as {
      callNode: (node: string, method: string, params: unknown) => Promise<unknown>;
    }, 'callNode');
    callNode
      .mockRejectedValueOnce(new HiveRpcError('method not found', 'https://api.hive.blog', true))
      .mockResolvedValueOnce('ok');

    await expect(hive.rpc('some.read')).resolves.toBe('ok');
    expect(callNode).toHaveBeenCalledTimes(2);
  });
});
