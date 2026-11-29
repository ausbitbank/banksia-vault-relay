// One pinned Hive client with TLS-only nodes, timeouts, bounded responses and
// failover. Reads use JSON-RPC directly so the relay controls response limits;
// writes use hive-tx only to build/sign the transaction, then broadcast through
// the same controlled RPC client.

import { Transaction, config as hiveTxConfig } from 'hive-tx';
import type { HiveNodesConfig } from './config.js';

export interface HiveAccount {
  name?: string;
  posting?: { key_auths?: Array<[string, number]>; account_auths?: Array<[string, number]> };
  posting_json_metadata?: string | Record<string, unknown>;
  reward_rc?: number;
  [key: string]: unknown;
}

export interface HiveContent {
  author?: string;
  permlink?: string;
  parent_author?: string;
  parent_permlink?: string;
  json_metadata?: string | Record<string, unknown>;
  [key: string]: unknown;
}

export class HiveRpcError extends Error {
  constructor (
    message: string,
    readonly node?: string,
    /** True when the node answered with a JSON-RPC application error. */
    readonly application = false
  ) {
    super(message);
    this.name = 'HiveRpcError';
  }
}

const MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
/** Relay cycles in one suite start together; share one head read for this long. */
const HEAD_CACHE_MS = 1_000;

export class HiveClient {
  private nodes: string[];
  private timeoutMs: number;
  private chainId: string;
  private index = 0;
  private lastNode = '';
  private headCache: { value: Record<string, unknown>; at: number } | null = null;

  constructor (config: Pick<HiveNodesConfig, 'nodes' | 'timeoutMs' | 'chainId'>) {
    this.nodes = config.nodes.slice();
    this.timeoutMs = config.timeoutMs;
    this.chainId = config.chainId;
    if (!this.nodes.length) throw new Error('No Hive RPC nodes configured.');
    this.applyHiveTxConfig();
  }

  /** hive-tx keeps process-global settings; re-assert ours before signing. */
  private applyHiveTxConfig (): void {
    hiveTxConfig.nodes = this.nodes;
    hiveTxConfig.chain_id = this.chainId;
    hiveTxConfig.timeout = this.timeoutMs;
  }

  get node (): string {
    return this.nodes[this.index] || '';
  }

  get nodeCount (): number {
    return this.nodes.length;
  }

  private async callNode<T> (node: string, method: string, params: unknown[] | Record<string, unknown>): Promise<T> {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);
    try {
      const response = await fetch(node, {
        method: 'POST',
        headers: { 'content-type': 'application/json', accept: 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
        signal: controller.signal,
        redirect: 'error'
      });
      if (!response.ok) throw new HiveRpcError(`HTTP ${response.status} from Hive node`, node);
      const buffer = await response.arrayBuffer();
      if (buffer.byteLength > MAX_RESPONSE_BYTES) throw new HiveRpcError('Hive response exceeded the size limit', node);
      const payload = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer)) as {
        result?: T; error?: { message?: string; code?: number; data?: unknown };
      };
      if (payload.error) {
        throw new HiveRpcError(payload.error.message || 'Hive RPC error', node, true);
      }
      if (!('result' in payload)) throw new HiveRpcError('Hive RPC response has no result', node);
      return payload.result as T;
    } catch (error) {
      if (error instanceof HiveRpcError) throw error;
      const name = (error as Error)?.name === 'AbortError' ? 'timed out' : (error as Error)?.message || 'request failed';
      throw new HiveRpcError(`Hive RPC ${method} ${name}`, node);
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Try each configured node once, starting at the last known good node.
   * Broadcasts opt out of application-error failover: a rejected transaction
   * is deterministic, and replaying it against every node only adds delay.
   */
  async rpc<T> (
    method: string,
    params: unknown[] | Record<string, unknown> = [],
    options: { retryApplicationErrors?: boolean } = {}
  ): Promise<T> {
    let lastError: unknown;
    for (let attempt = 0; attempt < this.nodes.length; attempt++) {
      const position = (this.index + attempt) % this.nodes.length;
      const node = this.nodes[position]!;
      try {
        const result = await this.callNode<T>(node, method, params);
        this.index = position;
        this.lastNode = node;
        return result;
      } catch (error) {
        lastError = error;
        if (options.retryApplicationErrors === false &&
          error instanceof HiveRpcError && error.application) {
          throw error;
        }
      }
    }
    const message = lastError instanceof Error ? lastError.message : 'all Hive nodes failed';
    throw new HiveRpcError(message, this.lastNode);
  }

  getAccounts (names: string[]): Promise<HiveAccount[]> {
    return this.rpc<HiveAccount[]>('condenser_api.get_accounts', [names]);
  }

  getAccount (name: string): Promise<HiveAccount | null> {
    return this.getAccounts([name]).then(accounts => Array.isArray(accounts) && accounts.length ? accounts[0]! : null);
  }

  getContent (author: string, permlink: string): Promise<HiveContent | null> {
    return this.rpc<HiveContent | null>('condenser_api.get_content', [author, permlink]);
  }

  getContentReplies (author: string, permlink: string): Promise<HiveContent[]> {
    return this.rpc<HiveContent[]>('condenser_api.get_content_replies', [author, permlink])
      .then(replies => Array.isArray(replies) ? replies : []);
  }

  getAccountHistoryFiltered (account: string, from: number, limit: number, low: number, high: number): Promise<unknown[]> {
    return this.rpc<unknown[]>('condenser_api.get_account_history', [account, from, limit, low, high])
      .then(rows => Array.isArray(rows) ? rows : []);
  }

  async getDynamicGlobalProperties (): Promise<Record<string, unknown>> {
    const now = Date.now();
    if (this.headCache && now - this.headCache.at < HEAD_CACHE_MS) {
      return this.headCache.value;
    }
    const value = await this.rpc<Record<string, unknown>>('condenser_api.get_dynamic_global_properties', []);
    this.headCache = { value, at: Date.now() };
    return value;
  }

  getTransaction (txid: string): Promise<Record<string, unknown> | null> {
    return this.rpc<Record<string, unknown> | null>('condenser_api.get_transaction', [txid]);
  }

  getConfig (): Promise<Record<string, unknown>> {
    return this.rpc<Record<string, unknown>>('condenser_api.get_config', []);
  }

  findRcAccounts (accounts: string[]): Promise<Record<string, unknown>[]> {
    return this.rpc<Record<string, unknown>[] | { rc_accounts?: Record<string, unknown>[] }>(
      'rc_api.find_rc_accounts',
      { accounts }
    ).then(result => {
      if (Array.isArray(result)) return result;
      return Array.isArray(result?.rc_accounts) ? result.rc_accounts : [];
    });
  }

  /**
   * Build, sign and broadcast one transaction. Returns the RPC result.
   * hive-tx uses the same controlled node list for its dynamic-properties read.
   */
  async broadcastOperations (operations: Array<[string, Record<string, unknown>]>, wif: string): Promise<Record<string, unknown>> {
    this.applyHiveTxConfig();
    const tx = new Transaction();
    for (const [name, body] of operations) {
      await tx.addOperation(name as never, body as never);
    }
    const { PrivateKey } = await import('hive-tx');
    tx.sign(PrivateKey.from(wif));
    if (!tx.transaction) throw new HiveRpcError('The transaction was not built.');
    return this.rpc<Record<string, unknown>>(
      'condenser_api.broadcast_transaction_synchronous',
      [tx.transaction],
      { retryApplicationErrors: false }
    );
  }
}
