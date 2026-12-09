// Independent v1 payment verification.
//
// The product post authored by the blog is the only source of truth for the
// recipient, amount, currency and recurrence. `blog.vault.price` is never read.
// Amounts are compared as exact chain labels, never as floats.

import { importP256PublicKey, isPlainObject } from './crypto.js';

const AMOUNT_RE = /^(\d+\.\d{3}) (HBD|HIVE)$/;
const READER_KEY_RE = /^p256:[A-Za-z0-9_-]{40,120}$/;
const SUB_RE = /^[A-Za-z0-9_-]{16,64}$/;
const PLAN_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const PERMLINK_RE = /^[a-z0-9][a-z0-9._-]{0,255}$/;
const HIVE_ACCOUNT_RE = /^[a-z][a-z0-9.-]{2,15}$/;
const TRANSFER_WINDOW_MS = 40 * 24 * 60 * 60 * 1000;
const FUTURE_SKEW_MS = 5 * 60 * 1000;

export interface PaymentPlan {
  author: string;
  product: string;
  productKey: string;
  amount: string;
  amountNumber: number;
  recurrence: number;
  executions: number;
  container: string;
  plan: string;
  /** Entitlement tier bound into the grant header; defaults to the plan id. */
  tier: string;
  /** Lower tiers this purchase also unlocks, in inheritance order. */
  inherits: string[];
  archive: string;
  status: number;
}

export interface VerifiedPayment {
  ok: boolean;
  code: string;
  reason: string;
  txid: string;
  timestamp: string;
  /** Block that included the payment, when the history row carries it. */
  block: number | null;
  readerKey: string;
  rkt?: string;
  sub: string;
  plan: string;
  giftFor: string | null;
  from: string;
  to: string;
  amount: string;
  type: 'transfer' | 'fill_recurrent_transfer' | '';
  recurrence: number;
  remainingExecutions: number | null;
}

export function normalizeAccount (value: unknown): string {
  return String(value || '').trim().replace(/^@/, '').toLowerCase();
}

export function isHiveAccount (value: unknown): boolean {
  return HIVE_ACCOUNT_RE.test(normalizeAccount(value));
}

export function parseAmount (value: unknown): { label: string; value: string; number: number; currency: 'HBD' | 'HIVE' } | null {
  if (typeof value !== 'string') return null;
  const match = value.trim().match(AMOUNT_RE);
  if (!match) return null;
  return {
    value: match[1]!,
    currency: match[2] as 'HBD' | 'HIVE',
    label: `${match[1]} ${match[2]}`,
    number: Number(match[1])
  };
}

export function formatHbd (value: unknown): string | null {
  const number = Number(value);
  if (!Number.isFinite(number) || number <= 0) return null;
  const milli = Math.round(number * 1000);
  if (Math.abs(number * 1000 - milli) > 1e-6) return null;
  return `${Math.floor(milli / 1000)}.${String(milli % 1000).padStart(3, '0')} HBD`;
}

function hasSubscription (value: unknown): boolean {
  return value === 1 || value === true || String(value) === '1';
}

// The app's product parser trims and lowercases these ids before validating
// them. Mirror that so a product the app displays cannot resolve to a different
// (or default) plan/container on the relay.
function cleanPlan (value: unknown, fallback = 'member'): string {
  if (typeof value !== 'string') return fallback;
  const plan = value.trim().toLowerCase();
  return PLAN_RE.test(plan) ? plan : fallback;
}

function cleanPermlink (value: unknown, fallback: string): string {
  if (typeof value !== 'string') return fallback;
  const slug = value.trim().toLowerCase();
  return PERMLINK_RE.test(slug) ? slug : fallback;
}

function productTags (value: unknown): string[] {
  if (!Array.isArray(value)) return [];
  const tags: string[] = [];
  for (const item of value) {
    if (typeof item !== 'string') continue;
    const tag = item.trim().toLowerCase();
    if (tag && !tags.includes(tag)) tags.push(tag);
  }
  return tags;
}

function tierInherits (value: unknown, tier: string): string[] {
  if (!Array.isArray(value)) return [];
  const out: string[] = [];
  for (const item of value) {
    if (typeof item !== 'string') continue;
    const name = item.trim().toLowerCase();
    if (!PLAN_RE.test(name) || name === tier || out.includes(name)) continue;
    out.push(name);
    if (out.length >= 8) break;
  }
  return out;
}

function parseMetadata (value: unknown): Record<string, unknown> | null {
  let metadata = value;
  if (typeof metadata === 'string') {
    try { metadata = JSON.parse(metadata); } catch { return null; }
  }
  if (!isPlainObject(metadata)) return null;
  if (typeof metadata.json_metadata === 'string') {
    try { return JSON.parse(metadata.json_metadata) as Record<string, unknown>; } catch { return null; }
  }
  if (isPlainObject(metadata.json_metadata)) return metadata.json_metadata;
  return metadata;
}

export function productRef (author: string, permlink: string): string {
  return `${normalizeAccount(author)}/${String(permlink || '').trim().toLowerCase()}`;
}

export function parseProductRef (value: unknown): { author: string; permlink: string } | null {
  if (typeof value !== 'string') return null;
  const [author, permlink] = value.trim().toLowerCase().split('/');
  if (!author || !permlink) return null;
  if (!HIVE_ACCOUNT_RE.test(author) || !PERMLINK_RE.test(permlink)) return null;
  return { author, permlink };
}

/**
 * Derive a payment plan from the on-chain HOM product post.
 * Never falls back to blog metadata or URL/request input.
 */
export function parseProductPost (post: unknown, expected?: { author?: string; permlink?: string }): { ok: true; plan: PaymentPlan } | { ok: false; reason: string } {
  if (!isPlainObject(post)) return { ok: false, reason: 'product-missing' };
  const author = normalizeAccount(post.author);
  const permlink = String(post.permlink || '').trim().toLowerCase();
  if (!isHiveAccount(author) || !PERMLINK_RE.test(permlink)) return { ok: false, reason: 'product-missing' };
  if (expected?.author && author !== normalizeAccount(expected.author)) return { ok: false, reason: 'product-author' };
  if (expected?.permlink && permlink !== expected.permlink) return { ok: false, reason: 'product-ref' };

  const metadata = parseMetadata(post);
  if (!metadata) return { ok: false, reason: 'product-metadata' };
  if (String(metadata.content_type || '').toLowerCase() !== 'product') return { ok: false, reason: 'product-type' };
  if (String(metadata.currency || '').toUpperCase() !== 'HIVE:HBD') return { ok: false, reason: 'product-currency' };
  if (!hasSubscription(metadata.subscription)) return { ok: false, reason: 'product-not-subscription' };
  // The relay only issues for an active product. The app may still display a
  // paused/sold-out product (status 2/3) but the subscribe flow requires 1.
  // HOM defaults an absent status to available, and the app parser does too.
  const status = metadata.status === undefined ? 1 : Number(metadata.status);
  if (status !== 1) return { ok: false, reason: 'product-inactive' };
  const recurrence = Number(metadata.subscription_recurrence);
  if (!Number.isInteger(recurrence) || recurrence < 24 || recurrence > 8760) {
    return { ok: false, reason: 'product-recurrence' };
  }
  const amount = formatHbd(metadata.price);
  if (!amount) return { ok: false, reason: 'product-price' };

  const rawExtension = metadata.banksia_vault_product;
  if (rawExtension !== undefined && rawExtension !== null && !isPlainObject(rawExtension)) {
    return { ok: false, reason: 'product-vault' };
  }
  const extension = isPlainObject(rawExtension) ? rawExtension : {};
  if (extension.v !== undefined && extension.v !== 1) return { ok: false, reason: 'product-vault' };
  const vaultMarked = isPlainObject(rawExtension) ||
    productTags(metadata.tags).some(tag => tag === 'membership' || tag === 'vault');
  if (!vaultMarked) return { ok: false, reason: 'product-vault' };
  const plan = cleanPlan(extension.plan);
  const tier = cleanPlan(extension.tier, plan);
  const inherits = tierInherits(extension.inherits, tier);
  const container = cleanPermlink(extension.container, 'banksia-vault');
  const archive = extension.archive === 'current' ? 'current' : 'all';
  const executions = Number.isInteger(extension.executions) && Number(extension.executions) >= 2 && Number(extension.executions) <= 120
    ? Number(extension.executions)
    : 12;

  return {
    ok: true,
    plan: {
      author,
      product: productRef(author, permlink),
      productKey: productRef(author, permlink),
      amount,
      amountNumber: Number(amount.split(' ')[0]),
      recurrence,
      executions,
      container,
      plan,
      tier,
      inherits,
      archive,
      status
    }
  };
}

export interface VaultMemo {
  product: { author: string; permlink: string };
  quantity: number;
  banksia: { v: 1; plan: string; reader_key: string; sub: string; gift_for: string | null };
}

export function parseVaultMemo (memo: unknown): VaultMemo | null {
  if (typeof memo !== 'string' || !memo.trim()) return null;
  let parsed: unknown;
  try { parsed = JSON.parse(memo); } catch { return null; }
  if (!isPlainObject(parsed)) return null;
  const product = parseProductRef(parsed.product);
  if (!product) return null;
  if (!Number.isInteger(parsed.quantity) || Number(parsed.quantity) < 1) return null;
  const banksia = parsed.banksia;
  if (!isPlainObject(banksia) || banksia.v !== 1) return null;
  const plan = typeof banksia.plan === 'string' ? banksia.plan.trim().toLowerCase() : '';
  if (!PLAN_RE.test(plan)) return null;
  if (typeof banksia.reader_key !== 'string' || !READER_KEY_RE.test(banksia.reader_key)) return null;
  if (typeof banksia.sub !== 'string' || !SUB_RE.test(banksia.sub)) return null;
  let giftFor: string | null = null;
  if (banksia.gift_for !== undefined && banksia.gift_for !== null && banksia.gift_for !== '') {
    const name = normalizeAccount(banksia.gift_for);
    if (!isHiveAccount(name)) return null;
    giftFor = name;
  }
  return {
    product,
    quantity: Number(parsed.quantity),
    banksia: {
      v: 1,
      plan,
      reader_key: banksia.reader_key,
      sub: banksia.sub,
      gift_for: giftFor
    }
  };
}

export interface HistoryRecord {
  op: [string, Record<string, unknown>];
  timestamp: string;
  txid: string;
  index?: number;
  block?: number;
}

const ZERO_TXID_RE = /^0+$/;

/**
 * Stable payment identity for a history row.
 *
 * `fill_recurrent_transfer` is a virtual operation: Hive reports its trx_id as
 * all zeros, so using it as a key makes every fill look like the first one and
 * silently drops later subscribers. Derive a unique id from the block and
 * operation position instead, and keep the real txid for normal transfers.
 */
function historyTxid (record: Record<string, unknown>, fallback = ''): string {
  const raw = String(record.trx_id || record.trxId || fallback || '');
  if (raw && !ZERO_TXID_RE.test(raw)) return raw;
  const block = Number(record.block);
  const op = Number(record.op_in_trx);
  if (Number.isInteger(block) && block > 0 && Number.isInteger(op) && op >= 0) {
    return `virtual:${block}:${op}`;
  }
  return '';
}

function blockNumber (record: Record<string, unknown>): number | undefined {
  const block = Number(record.block);
  return Number.isInteger(block) && block > 0 ? block : undefined;
}

export function historyRecord (row: unknown, extra: { timestamp?: string; trx_id?: string } = {}): HistoryRecord | null {
  if (Array.isArray(row) && row.length >= 2 && isPlainObject(row[1]) && Array.isArray(row[1].op)) {
    const record = row[1] as Record<string, unknown>;
    const op = record.op as unknown[];
    return {
      op: [String(op[0] || ''), (op[1] || {}) as Record<string, unknown>],
      timestamp: String(record.timestamp || ''),
      txid: historyTxid(record),
      index: Number.isInteger(row[0]) ? Number(row[0]) : undefined,
      block: blockNumber(record)
    };
  }
  if (Array.isArray(row) && typeof row[0] === 'string' && isPlainObject(row[1])) {
    return {
      op: [row[0], row[1] as Record<string, unknown>],
      timestamp: String(extra.timestamp || ''),
      txid: historyTxid({}, extra.trx_id)
    };
  }
  if (isPlainObject(row) && Array.isArray(row.op)) {
    return {
      op: [String(row.op[0] || ''), (row.op[1] || {}) as Record<string, unknown>],
      timestamp: String(row.timestamp || ''),
      txid: historyTxid(row),
      block: blockNumber(row)
    };
  }
  return null;
}

function timestampMs (value: unknown): number {
  const text = String(value || '').trim();
  if (!text) return 0;
  const time = Date.parse(/[zZ]|[+-]\d{2}:?\d{2}$/.test(text) ? text : `${text}Z`);
  return Number.isFinite(time) ? time : 0;
}

function empty (record: HistoryRecord | null): VerifiedPayment {
  return {
    ok: false,
    code: '',
    reason: '',
    txid: record?.txid || '',
    timestamp: record?.timestamp || '',
    block: record?.block ?? null,
    readerKey: '',
    sub: '',
    plan: '',
    giftFor: null,
    from: '',
    to: '',
    amount: '',
    type: (record?.op[0] as VerifiedPayment['type']) || '',
    recurrence: 0,
    remainingExecutions: null
  };
}

export interface VerifyPaymentOptions {
  now?: number;
  seenTxids?: Set<string> | string[] | null;
  product?: { author?: string; permlink?: string } | null;
  validatePoint?: boolean;
}

/** Verify one transfer or fill_recurrent_transfer against the chain product plan. */
export async function verifyPayment (
  row: unknown,
  plan: PaymentPlan,
  options: VerifyPaymentOptions = {}
): Promise<VerifiedPayment> {
  const record = historyRecord(row);
  const fail = (code: string, reason: string): VerifiedPayment => ({ ...empty(record), code, reason });
  if (!record) return { ...empty(null), code: 'malformed', reason: 'Payment must be a history row or op envelope.' };
  const [name, body] = record.op;
  if (name === 'recurrent_transfer') {
    return fail('not-payment', 'An open recurrent_transfer is a plan, not a payment; wait for a fill.');
  }
  if (name !== 'transfer' && name !== 'fill_recurrent_transfer') {
    return fail('unsupported', `Unsupported operation: ${name}`);
  }

  const from = normalizeAccount(body.from);
  const to = normalizeAccount(body.to);
  if (!isHiveAccount(from)) return fail('from', 'Payment sender is not a valid Hive account.');
  if (to !== normalizeAccount(plan.author)) return fail('recipient', 'Payment recipient does not match the product author.');

  const amount = parseAmount(body.amount);
  if (!amount) return fail('amount', 'Payment amount is malformed.');
  if (amount.currency !== 'HBD') return fail('amount', 'Vault memberships are paid in HBD.');
  if (amount.label !== plan.amount) return fail('amount', `Payment amount ${amount.label} does not match ${plan.amount}.`);

  const memo = parseVaultMemo(body.memo);
  if (!memo) return fail('memo', 'Payment memo is not a valid Vault purchase memo.');
  if (productRef(memo.product.author, memo.product.permlink) !== plan.productKey) {
    return fail('product', 'Memo product does not match the chain product.');
  }
  if (options.product) {
    const expected = productRef(options.product.author || '', options.product.permlink || '');
    if (expected !== plan.productKey) return fail('product', 'Expected product does not match the plan.');
  }

  const txid = record.txid;
  if (!txid) return fail('txid', 'Payment transaction id is missing.');
  const seen = options.seenTxids;
  if (seen && (typeof (seen as Set<string>).has === 'function'
    ? (seen as Set<string>).has(txid)
    : (seen as string[]).includes(txid))) {
    return fail('duplicate', 'This transaction has already been used for a grant.');
  }

  const now = Number.isFinite(options.now) ? Number(options.now) : Date.now();
  const time = timestampMs(record.timestamp);
  if (!time) return fail('timestamp', 'Payment timestamp is missing or invalid.');
  if (time - now > FUTURE_SKEW_MS) return fail('future', 'Payment timestamp is in the future.');
  if (name === 'transfer' && now - time > TRANSFER_WINDOW_MS) {
    return fail('expired', 'One-time payment is older than the 40-day window.');
  }

  let remaining: number | null = null;
  if (name === 'fill_recurrent_transfer') {
    remaining = Number(body.remaining_executions);
    if (!Number.isFinite(remaining) || remaining < 0) {
      return fail('recurrence', 'fill_recurrent_transfer needs remaining_executions >= 0.');
    }
    remaining = Math.trunc(remaining);
  }

  if (options.validatePoint !== false) {
    try {
      await importP256PublicKey(memo.banksia.reader_key);
    } catch {
      return fail('reader-key', 'Payment reader key is not a valid P-256 point.');
    }
  }

  return {
    ok: true,
    code: 'ok',
    reason: '',
    txid,
    // Normalise Hive's zone-less timestamp once so every later Date.parse
    // (confirmations, lastPaymentAt, expiry) uses the same UTC instant.
    timestamp: new Date(time).toISOString(),
    block: record.block ?? null,
    readerKey: memo.banksia.reader_key,
    sub: memo.banksia.sub,
    plan: memo.banksia.plan,
    giftFor: memo.banksia.gift_for,
    from,
    to,
    amount: amount.label,
    type: name,
    recurrence: plan.recurrence,
    remainingExecutions: remaining
  };
}

/**
 * ISO expiry matching the app issuer policy: the plan recurrence plus a 24h
 * grace window for both one-time transfers and recurring fills. Only a legacy
 * payment with no recurrence keeps the 31-day fallback. A one-time payment must
 * buy the same period as one recurrence (a weekly plan buys a week), never a
 * fixed month.
 */
export function grantExpiry (payment: VerifiedPayment, plan: PaymentPlan): string {
  const time = timestampMs(payment.timestamp);
  if (!time) return '';
  const recurrence = plan.recurrence || payment.recurrence;
  if (!recurrence) {
    return payment.type === 'transfer'
      ? new Date(time + 31 * 24 * 60 * 60 * 1000).toISOString()
      : '';
  }
  return new Date(time + recurrence * 60 * 60 * 1000 + 24 * 60 * 60 * 1000).toISOString();
}

export function periodFor (value: string | number | Date): string {
  const time = value instanceof Date ? value.getTime() : typeof value === 'number' ? value : timestampMs(value);
  return Number.isFinite(time) && time ? new Date(time).toISOString().slice(0, 7) : '';
}

export function currentPeriod (now = Date.now()): string {
  return new Date(now).toISOString().slice(0, 7);
}
