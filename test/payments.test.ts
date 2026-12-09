import { beforeEach, describe, expect, it } from 'vitest';
import {
  grantExpiry,
  historyRecord,
  parseProductPost,
  verifyPayment,
  type PaymentPlan
} from '../src/payments.js';
import { BLOG, makeReaderKeyPair, paymentRow, productPost } from './helpers.js';

let plan: PaymentPlan;
let readerKey: string;

beforeEach(async () => {
  const parsed = parseProductPost(productPost(), { author: BLOG, permlink: 'membership' });
  if (!parsed.ok) throw new Error(parsed.reason);
  plan = parsed.plan;
  readerKey = (await makeReaderKeyPair()).publicKey;
});

describe('product plan derivation', () => {
  it('derives amount, recipient, recurrence and plan from the product post', () => {
    expect(plan).toMatchObject({
      author: BLOG,
      product: 'alice/membership',
      amount: '5.000 HBD',
      recurrence: 730,
      executions: 12,
      container: 'banksia-vault',
      plan: 'member'
    });
  });

  it('rejects inactive, non-HBD, non-subscription and differently-authored products', () => {
    const inactive = productPost({
      json_metadata: JSON.stringify({ ...JSON.parse(String(productPost().json_metadata)), status: 2 })
    });
    expect(parseProductPost(inactive).ok).toBe(false);
    const hbd = productPost({
      json_metadata: JSON.stringify({ ...JSON.parse(String(productPost().json_metadata)), currency: 'HIVE:HIVE' })
    });
    expect(parseProductPost(hbd).ok).toBe(false);
    const foreign = productPost({ author: 'mallory' });
    expect(parseProductPost(foreign, { author: BLOG, permlink: 'membership' }).ok).toBe(false);
  });

  it('requires the same Vault marker and subscription flag as the app', () => {
    const base = JSON.parse(String(productPost().json_metadata));
    const untagged = productPost({
      json_metadata: JSON.stringify({ ...base, tags: ['writing'], banksia_vault_product: undefined })
    });
    expect(parseProductPost(untagged).ok).toBe(false);
    const tagged = productPost({
      json_metadata: JSON.stringify({ ...base, tags: ['vault'], banksia_vault_product: undefined })
    });
    expect(parseProductPost(tagged).ok).toBe(true);
    const badSubscription = productPost({
      json_metadata: JSON.stringify({ ...base, subscription: '0' })
    });
    expect(parseProductPost(badSubscription).ok).toBe(false);
    const normalised = productPost({
      json_metadata: JSON.stringify({ ...base, content_type: 'Product', currency: 'hive:hbd' })
    });
    expect(parseProductPost(normalised).ok).toBe(true);
  });

  it('normalises product plan, tier and container ids like the app', () => {
    const base = JSON.parse(String(productPost().json_metadata));
    const normalized = productPost({
      json_metadata: JSON.stringify({
        ...base,
        banksia_vault_product: {
          ...base.banksia_vault_product,
          plan: ' Patron ',
          tier: ' Gold ',
          container: ' Membership-Vault '
        }
      })
    });
    const parsed = parseProductPost(normalized);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) {
      expect(parsed.plan).toMatchObject({
        plan: 'patron',
        tier: 'gold',
        container: 'membership-vault'
      });
    }
  });

  it('defaults an omitted product status to active like the app', () => {
    const base = JSON.parse(String(productPost().json_metadata));
    delete base.status;
    const parsed = parseProductPost(productPost({ json_metadata: JSON.stringify(base) }));
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.plan.status).toBe(1);
  });

  it('reads inherited lower tiers from the product extension', () => {
    const base = JSON.parse(String(productPost().json_metadata));
    const tiered = productPost({
      json_metadata: JSON.stringify({
        ...base,
        banksia_vault_product: {
          ...base.banksia_vault_product,
          plan: 'founder',
          tier: 'founder',
          inherits: ['member', 'patron', 'founder', 'bad id']
        }
      })
    });
    const parsed = parseProductPost(tiered);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.plan.inherits).toEqual(['member', 'patron']);
  });

  it('reads the grant tier from the product extension, defaulting to the plan id', () => {
    const base = JSON.parse(String(productPost().json_metadata));
    const tiered = productPost({
      json_metadata: JSON.stringify({
        ...base,
        banksia_vault_product: { ...base.banksia_vault_product, plan: 'patron', tier: 'gold' }
      })
    });
    const parsed = parseProductPost(tiered);
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.plan).toMatchObject({ plan: 'patron', tier: 'gold' });

    const defaultTier = parseProductPost(productPost());
    expect(defaultTier.ok).toBe(true);
    if (defaultTier.ok) expect(defaultTier.plan.tier).toBe('member');
  });
});

describe('payment verification', () => {
  it('gives a one-time transfer the plan period plus 24h grace', async () => {
    const result = await verifyPayment(paymentRow({ readerKey }), plan);
    expect(result.ok).toBe(true);
    expect(result.readerKey).toBe(readerKey);
    expect(result.amount).toBe('5.000 HBD');
    expect(grantExpiry(result, plan)).toBe(new Date(Date.parse(result.timestamp) + (730 + 24) * 3_600_000).toISOString());
  });

  it('gives a one-time transfer the actual plan recurrence, not a fixed month', async () => {
    const weekly = { ...plan, recurrence: 168 };
    const result = await verifyPayment(paymentRow({ readerKey }), weekly);
    expect(result.ok).toBe(true);
    expect(grantExpiry(result, weekly)).toBe(new Date(Date.parse(result.timestamp) + (168 + 24) * 3_600_000).toISOString());
  });

  it('keeps the 31-day fallback only for a legacy transfer with no recurrence', () => {
    const legacy = { ...plan, recurrence: 0 };
    const payment = {
      type: 'transfer' as const,
      timestamp: '2026-11-29T14:58:24.000Z',
      recurrence: 0
    } as Parameters<typeof grantExpiry>[0];
    expect(grantExpiry(payment, legacy)).toBe(new Date(Date.parse(payment.timestamp) + 31 * 86_400_000).toISOString());
    const fill = { ...payment, type: 'fill_recurrent_transfer' as const };
    expect(grantExpiry(fill, legacy)).toBe('');
  });

  it('trims whitespace from the memo plan like the app', async () => {
    const row = paymentRow({ readerKey });
    const body = (row[1] as { op: [string, { memo: string }] }).op[1];
    const memo = JSON.parse(body.memo);
    memo.banksia.plan = '  member  ';
    body.memo = JSON.stringify(memo);
    const result = await verifyPayment(row, plan);
    expect(result.ok).toBe(true);
    expect(result.plan).toBe('member');
  });

  it('normalises zone-less Hive timestamps to UTC', async () => {
    const raw = new Date(Date.now() - 60_000).toISOString().slice(0, 19);
    const result = await verifyPayment(paymentRow({ readerKey, timestamp: raw }), plan);
    expect(result.ok).toBe(true);
    expect(result.timestamp).toBe(`${raw}.000Z`);
  });

  it('accepts a recurrent fill and derives recurrence + 24h grace', async () => {
    const result = await verifyPayment(paymentRow({ readerKey, type: 'fill_recurrent_transfer', remaining: 11 }), plan);
    expect(result.ok).toBe(true);
    expect(result.remainingExecutions).toBe(11);
    expect(grantExpiry(result, plan)).toBe(new Date(Date.parse(result.timestamp) + (730 + 24) * 3_600_000).toISOString());
  });

  it('keeps the history block for confirmation without a transaction lookup', async () => {
    const row = paymentRow({ readerKey });
    (row[1] as Record<string, unknown>).block = 112084353;
    const record = historyRecord(row);
    expect(record?.block).toBe(112084353);
    const result = await verifyPayment(row, plan);
    expect(result.ok).toBe(true);
    expect(result.block).toBe(112084353);
  });

  it('gives virtual recurring fills a unique id from block and op position', async () => {
    const firstRow = paymentRow({ readerKey, type: 'fill_recurrent_transfer', remaining: 11, txid: '0'.repeat(40) });
    const firstRecord = firstRow[1] as Record<string, unknown>;
    firstRecord.block = 112084353;
    firstRecord.op_in_trx = 2;
    const first = await verifyPayment(firstRow, plan);
    expect(first.ok).toBe(true);
    expect(first.txid).toBe('virtual:112084353:2');

    const secondRow = paymentRow({ readerKey, type: 'fill_recurrent_transfer', remaining: 50, txid: '0'.repeat(40) });
    const secondRecord = secondRow[1] as Record<string, unknown>;
    secondRecord.block = 112084400;
    secondRecord.op_in_trx = 1;
    const second = await verifyPayment(secondRow, plan, { seenTxids: new Set([first.txid]) });
    expect(second.ok).toBe(true);
    expect(second.txid).toBe('virtual:112084400:1');

    await expect(verifyPayment(firstRow, plan, { seenTxids: new Set([first.txid]) }))
      .resolves.toMatchObject({ code: 'duplicate' });
  });

  it('rejects wrong recipient, amount, product, memo and duplicate txid', async () => {
    await expect(verifyPayment(paymentRow({ readerKey, to: 'mallory' }), plan)).resolves.toMatchObject({ code: 'recipient' });
    await expect(verifyPayment(paymentRow({ readerKey, amount: '4.000 HBD' }), plan)).resolves.toMatchObject({ code: 'amount' });
    await expect(verifyPayment(paymentRow({ readerKey, product: 'alice/other' }), plan)).resolves.toMatchObject({ code: 'product' });
    await expect(verifyPayment(paymentRow({ readerKey, txid: 'b'.repeat(40) }), plan, {
      seenTxids: new Set(['b'.repeat(40)])
    })).resolves.toMatchObject({ code: 'duplicate' });
    const badMemo = paymentRow({ readerKey });
    (badMemo[1] as { op: [string, { memo: string }] }).op[1].memo = '{}';
    await expect(verifyPayment(badMemo, plan)).resolves.toMatchObject({ code: 'memo' });
  });

  it('rejects stale one-time payments, future payments and invalid remaining executions', async () => {
    const old = new Date(Date.now() - 41 * 86_400_000).toISOString();
    await expect(verifyPayment(paymentRow({ readerKey, timestamp: old }), plan)).resolves.toMatchObject({ code: 'expired' });
    const future = new Date(Date.now() + 10 * 60_000).toISOString();
    await expect(verifyPayment(paymentRow({ readerKey, timestamp: future }), plan)).resolves.toMatchObject({ code: 'future' });
    await expect(verifyPayment(paymentRow({ readerKey, type: 'fill_recurrent_transfer', remaining: -1 }), plan))
      .resolves.toMatchObject({ code: 'recurrence' });
  });

  it('rejects an off-curve reader key and an open recurrent transfer', async () => {
    const fake = 'p256:' + Buffer.concat([Buffer.from([4]), Buffer.alloc(64, 7)]).toString('base64url');
    await expect(verifyPayment(paymentRow({ readerKey: fake }), plan)).resolves.toMatchObject({ code: 'reader-key' });
    await expect(verifyPayment(paymentRow({ readerKey, type: 'recurrent_transfer' }), plan))
      .resolves.toMatchObject({ code: 'not-payment' });
  });

  it('uses the product post price, never the blog.vault display hint', () => {
    const parsed = parseProductPost(productPost());
    expect(parsed.ok).toBe(true);
    if (parsed.ok) expect(parsed.plan.amount).toBe('5.000 HBD');
  });
});
