// Publish a small, public status snapshot into the relay account's
// posting_json_metadata. Readers (the Banksia app) take the relay account from
// the provider listing and read this metadata directly from chain; nothing has
// to poll an arbitrary URL.

import type { HiveClient } from './hive.js';
import { VERSION } from './server.js';

export const STATUS_KEY = 'vault_relay';
export const RC_REGEN_DAYS = 5;
export const DEFAULT_COMMENT_COST = 1_150_000_000;
export const BULLETIN_OVERHEAD = 1.4;
export const SAFETY_FACTOR = 1.5;
export const DEFAULT_STATUS_PUBLISH_MS = 6 * 60 * 60 * 1000;

export interface RelayAccountStatus {
  v: 1;
  service: 'banksia-vault-relay';
  relay_account: string;
  portal: string;
  version: string;
  started_at: string;
  updated_at: string;
  uptime_seconds: number;
  tenants: number;
  capacity: {
    max_tenants: number;
    hp: number;
    max_rc: number;
    rc_per_day: number;
    bulletin_cost: number;
  };
  relays: Array<{
    blog: string;
    ok: boolean;
    certificate: boolean;
    period: string;
    pending: number;
    last_block: number;
  }>;
}

function isPlainObject (value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function numeric (value: unknown): number {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : 0;
}

function parseMetadata (value: unknown): Record<string, unknown> {
  if (isPlainObject(value)) return { ...value };
  if (typeof value !== 'string' || !value.trim()) return {};
  try {
    const parsed = JSON.parse(value);
    return isPlainObject(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

/** HP from a vesting-shares string and the chain's vesting fund ratio. */
export function hpFromAccount (account: Record<string, unknown>, globals: Record<string, unknown>): number {
  const owned = numeric(String(account.vesting_shares || '').split(' ')[0]);
  const received = numeric(String(account.received_vesting_shares || '').split(' ')[0]);
  const delegated = numeric(String(account.delegated_vesting_shares || '').split(' ')[0]);
  const vests = Math.max(0, owned + received - delegated);
  const fund = numeric(String(globals.total_vesting_fund_hive || '').split(' ')[0]);
  const shares = numeric(String(globals.total_vesting_shares || '').split(' ')[0]);
  if (!vests || !fund || !shares) return 0;
  return vests * (fund / shares);
}

/**
 * Estimate how many blogs the relay account can sustain at one bulletin per
 * blog per day. RC capacity follows stake and delegations automatically.
 */
export function estimateCapacity ({
  hp = 0,
  maxRc = 0,
  commentCost = DEFAULT_COMMENT_COST,
  shards = 1,
  statusPublishMs = DEFAULT_STATUS_PUBLISH_MS,
  safety = SAFETY_FACTOR,
  bulletinsPerTenantPerDay = 1
}: {
  hp?: number;
  maxRc?: number;
  commentCost?: number;
  shards?: number;
  statusPublishMs?: number;
  safety?: number;
  bulletinsPerTenantPerDay?: number;
}): RelayAccountStatus['capacity'] {
  const sustainable = Math.max(0, maxRc) / RC_REGEN_DAYS;
  const perBulletin = Math.max(1, commentCost) * (1 + Math.max(0, shards) + BULLETIN_OVERHEAD);
  const heartbeatCost = Math.max(1, commentCost) *
    Math.max(0, 86_400_000 / Math.max(900_000, statusPublishMs));
  const budget = Math.max(0, sustainable - heartbeatCost);
  const perTenant = Math.max(1, perBulletin) * Math.max(1, bulletinsPerTenantPerDay) * Math.max(1, safety);
  return {
    max_tenants: Math.floor(budget / perTenant),
    hp: Math.round(hp * 10) / 10,
    max_rc: Math.round(maxRc),
    rc_per_day: Math.round(sustainable),
    bulletin_cost: Math.round(perBulletin)
  };
}

export async function readRelayCapacity (
  hive: HiveClient,
  account: string,
  options: { statusPublishMs?: number; shards?: number } = {}
): Promise<RelayAccountStatus['capacity']> {
  const [rows, globals, stats] = await Promise.all([
    hive.getAccounts([account]),
    hive.getDynamicGlobalProperties(),
    hive.rpc<{ rc_stats?: { comment?: number } }>('rc_api.get_rc_stats', {})
  ]);
  const row = rows[0] || {};
  const rc = await hive.findRcAccounts([account]);
  const rcRow = (rc[0] || {}) as Record<string, unknown>;
  const commentCost = numeric(stats?.rc_stats?.comment) || DEFAULT_COMMENT_COST;
  return estimateCapacity({
    hp: hpFromAccount(row as Record<string, unknown>, globals),
    maxRc: numeric(rcRow.max_rc),
    commentCost,
    shards: options.shards ?? 1,
    statusPublishMs: options.statusPublishMs ?? DEFAULT_STATUS_PUBLISH_MS
  });
}

export function buildStatusPayload ({
  relayAccount,
  portal,
  tenants,
  capacity,
  relays,
  startedAt,
  now = Date.now()
}: {
  relayAccount: string;
  portal: string;
  tenants: number;
  capacity: RelayAccountStatus['capacity'];
  relays: RelayAccountStatus['relays'];
  startedAt: number;
  now?: number;
}): RelayAccountStatus {
  return {
    v: 1,
    service: 'banksia-vault-relay',
    relay_account: relayAccount,
    portal,
    version: VERSION,
    started_at: new Date(startedAt).toISOString(),
    updated_at: new Date(now).toISOString(),
    uptime_seconds: Math.max(0, Math.floor((now - startedAt) / 1000)),
    tenants: Math.max(0, tenants),
    capacity,
    relays
  };
}

/**
 * Write the snapshot to `posting_json_metadata["banksia.io"].vault_relay`,
 * preserving every other key. `account_update2` with an empty legacy
 * `json_metadata` stays at posting authority.
 */
export async function publishStatus ({
  hive,
  account,
  wif,
  status
}: {
  hive: HiveClient;
  account: string;
  wif: string;
  status: RelayAccountStatus;
}): Promise<void> {
  const current = await hive.getAccount(account);
  const metadata = parseMetadata(current?.posting_json_metadata);
  const banksia = isPlainObject(metadata['banksia.io']) ? { ...metadata['banksia.io'] } : {};
  banksia[STATUS_KEY] = status;
  const next = { ...metadata, 'banksia.io': banksia };
  await hive.broadcastOperations([['account_update2', {
    account,
    json_metadata: '',
    posting_json_metadata: JSON.stringify(next),
    extensions: []
  }]], wif);
}
