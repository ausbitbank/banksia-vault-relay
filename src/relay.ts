// Relay orchestrator: certificate → product → filtered payments → idempotent
// outbox → signed delegated bulletin. Every chain write happens after the SQLite
// transaction that owns it, so a crash is reconciled on the next start.

import { readFileSync } from 'node:fs';
import {
  canonicalJson,
  isPlainObject,
  readerKeyThumbprint,
  sha256Hex,
  wrapRingKey
} from './crypto.js';
import {
  certificateHash,
  delegationMatchesCertificate,
  parseRelayCertificate,
  relayCertificateFromAccount,
  verifyRelayCertificate,
  type RelayCertificate
} from './certificate.js';
import {
  bulletinPermlink,
  buildRelayBulletinBundle,
  buildRelayShardedBulletin,
  expandRkt,
  mergeVerifiedParts,
  planShardUpdates,
  shardCountForEntries,
  verifyRelayBulletin,
  type BulletinEntry,
  type PlannedShard,
  type ShardTuple
} from './bulletin.js';
import { openRelayBundle, zeroBundlePlaintext, type RelayBundlePlaintext } from './bundle.js';
import { newestReplyBulletin, planRelayCleanup } from './cleanup.js';
import { readerDevicesForAccount, revokedReaderDevicesForAccount } from './devices.js';
import { revokedAccountsForBlog } from './revocations.js';
import type { RelayConfig, RelaySecrets } from './config.js';
import type { BulletinRow, RelayDatabase } from './db.js';
import type { HiveAccount, HiveClient } from './hive.js';
import type { Logger } from './logger.js';
import {
  currentPeriod,
  formatHbd,
  grantExpiry,
  historyRecord,
  isHiveAccount,
  normalizeAccount,
  parseProductPost,
  parseVaultMemo,
  productRef,
  verifyPayment,
  type PaymentPlan,
  type VerifiedPayment
} from './payments.js';
import { isHivePublicKey, publicKeyForWif, signPostingPayload, verifyPostingSignature } from './signing.js';

const HISTORY_LOW = 2 ** 2 + 2 ** 49;
const HISTORY_HIGH = 2 ** 19 + 2 ** 20;
const PRODUCT_CACHE_MS = 60_000;
const DEVICE_CACHE_MS = 5 * 60_000;
const ACCOUNT_BATCH = 100;
/** One-row probe keeps idle polls tiny; a full page is fetched only on activity. */
const HISTORY_PROBE_LIMIT = 1;
/** Cap the first active page so a single payment does not pull a 1,000-row page. */
const HISTORY_ACTIVE_LIMIT = 100;
/** A forced certificate check is coalesced for this long within one issuance. */
const CERTIFICATE_FORCE_CHECK_MS = 5_000;
/** RC is advisory in status; no need to ask a node every cycle. */
const RC_CHECK_MS = 5 * 60_000;
/** lastBlock/lastPollAt are useful across restarts but not worth a write per poll. */
const META_PERSIST_MS = 60_000;
const MAX_BACKOFF_MS = 60_000;

export interface RelayClock {
  now(): number;
}

export interface RelayDependencies {
  config: RelayConfig;
  secrets: RelaySecrets;
  hive: HiveClient;
  db: RelayDatabase;
  logger: Logger;
  clock?: RelayClock;
  readFile?: (path: string) => string;
  sign?: (payload: string, wif: string) => Promise<string>;
  verify?: (payload: string, signature: string, publicKey: string) => Promise<boolean>;
}

export interface RelayStatus {
  ok: boolean;
  id: string;
  blog: string;
  relayAccount: string;
  period: string;
  bundleCurrent: boolean;
  relayPublicKey: string;
  certificate: { valid: boolean; reason: string; hash: string; notAfter: string; checkedAt: string };
  lastBlock: number;
  lastPaymentAt: string;
  lastBulletin: {
    seq: number;
    permlink: string;
    publishedAt: string;
    state: string;
    version: number;
    parts: number;
    shards: number;
  } | null;
  pendingGrants: number;
  queuedGrants: number;
  grantedGrants: number;
  failedGrants: number;
  pendingOutbox: number;
  errors: number;
  warnings: string[];
  lastError: string;
  lastErrorAt: string;
  relayRc: { rc: number | null; maxRc: number | null };
  dryRun: boolean;
  startedAt: string;
  lastPollAt: string;
}

interface ProductCache {
  plans: Map<string, PaymentPlan>;
  failures: string[];
  expires: number;
}

export class Relay {
  private config: RelayConfig;
  private secrets: RelaySecrets;
  private hive: HiveClient;
  private db: RelayDatabase;
  private logger: Logger;
  private clock: RelayClock;
  private readFile: (path: string) => string;
  private sign: (payload: string, wif: string) => Promise<string>;
  private verify: (payload: string, signature: string, publicKey: string) => Promise<boolean>;

  private bundle: RelayBundlePlaintext | null = null;
  private certificate: RelayCertificate | null = null;
  private certificateHashValue = '';
  private certificateReason = 'not-checked';
  private certificateCheckedAt = 0;
  private lastCertificateFetchAt = 0;
  private lastRcCheckAt = 0;
  private lastMetaPersist = new Map<string, number>();
  private productCache: ProductCache | null = null;
  private deviceCache = new Map<string, { expires: number; keys: string[]; revoked: string[] }>();
  private deviceFetchFailed = false;
  private revokedCache: { expires: number; accounts: Set<string> } = { expires: 0, accounts: new Set() };
  private relayPublicKey = '';
  private ringId = '';
  private stopped = true;
  private timer: NodeJS.Timeout | null = null;
  private stoppingResolve: (() => void) | null = null;
  private startedAt = '';
  private lastBlock = 0;
  private lastIrreversibleBlock = 0;
  private lastPaymentAt = '';
  private lastPollAt = '';
  private errors = 0;
  private lastError = '';
  private lastErrorAt = '';
  private lastCleanupAt = 0;
  private relayRc = { rc: null as number | null, maxRc: null as number | null };

  constructor (deps: RelayDependencies) {
    this.config = deps.config;
    this.secrets = deps.secrets;
    this.hive = deps.hive;
    this.db = deps.db;
    this.logger = deps.logger;
    this.clock = deps.clock ?? { now: () => Date.now() };
    this.readFile = deps.readFile ?? ((path: string) => readFileSync(path, 'utf8'));
    this.sign = deps.sign ?? signPostingPayload;
    this.verify = deps.verify ?? verifyPostingSignature;
    if (this.secrets.postingWif) {
      try {
        this.relayPublicKey = publicKeyForWif(this.secrets.postingWif);
      } catch {
        // Keep construction usable so doctor can report the key as a failed
        // check; run() re-derives it and refuses to start.
        this.relayPublicKey = '';
      }
    }
  }

  /** Decrypt the relay bundle into memory. Called by run/doctor and tests. */
  async unlockBundle (): Promise<RelayBundlePlaintext> {
    let text: string;
    try {
      text = this.readFile(this.config.bundleFile);
    } catch {
      throw new Error(`The relay bundle could not be read at ${this.config.bundleFile}.`);
    }
    const opened = await openRelayBundle(text, this.secrets.bundlePassphrase, {
      blog: this.config.blog,
      relayAccount: this.config.relayAccount
    });
    this.bundle = opened.plaintext;
    this.ringId = opened.plaintext.ringId || await sha256Hex(opened.plaintext.ringKey);
    if (opened.plaintext.period !== currentPeriod(this.clock.now())) {
      this.logger.warn('Relay bundle period is not the current UTC month.', {
        bundlePeriod: opened.plaintext.period,
        currentPeriod: currentPeriod(this.clock.now())
      });
    }
    return opened.plaintext;
  }

  get bundlePeriod (): string {
    return this.bundle?.period || '';
  }

  get certificateState (): {
    valid: boolean;
    reason: string;
    hash: string;
    notAfter: string;
    checkedAt: string;
    certificate: RelayCertificate | null;
  } {
    return {
      valid: this.certificateReason === 'ok',
      reason: this.certificateReason,
      hash: this.certificateHashValue,
      notAfter: this.certificate?.notAfter || '',
      checkedAt: this.certificateCheckedAt ? new Date(this.certificateCheckedAt).toISOString() : '',
      certificate: this.certificate
    };
  }

  /** Fetch and verify the current creator certificate. Fails closed. */
  async checkCertificate (force = false): Promise<boolean> {
    const now = this.clock.now();
    if (!force && this.certificateCheckedAt && now - this.certificateCheckedAt < this.config.bulletin.certificateCheckMs) {
      return this.certificateReason === 'ok';
    }
    // A forced check is a revocation gate. Coalesce repeated gates inside one
    // issuance so a multi-part bulletin does not turn into one account lookup
    // per signature, while still revalidating every few seconds.
    if (force && this.lastCertificateFetchAt && now - this.lastCertificateFetchAt < CERTIFICATE_FORCE_CHECK_MS) {
      return this.certificateReason === 'ok';
    }
    this.certificateCheckedAt = now;
    this.lastCertificateFetchAt = now;
    try {
      // One request for both accounts instead of two sequential round trips.
      const rows = await this.hive.getAccounts([this.config.blog, this.config.relayAccount]);
      const byName = new Map<string, HiveAccount>();
      for (const row of Array.isArray(rows) ? rows : []) {
        const name = normalizeAccount(row?.name);
        if (name) byName.set(name, row);
      }
      const creator = byName.get(normalizeAccount(this.config.blog)) ?? null;
      const relayAccount = byName.get(normalizeAccount(this.config.relayAccount)) ?? null;
      if (!creator) {
        this.setCertificateFailure('creator-missing', null);
        return false;
      }
      if (!relayAccount) {
        this.setCertificateFailure('relay-account-missing', null);
        return false;
      }
      const cert = relayCertificateFromAccount(creator);
      if (!cert) {
        this.setCertificateFailure('no-certificate', null);
        return false;
      }
      const result = await verifyRelayCertificate(cert, {
        blog: this.config.blog,
        relayAccount: this.config.relayAccount,
        relayPublicKey: this.relayPublicKey,
        creatorAccount: creator,
        relayAccountObject: relayAccount,
        now,
        verify: this.verify
      });
      if (!result.ok) {
        this.setCertificateFailure(result.reason, result.certificate ?? null, result.hash);
        if (!this.config.dryRun) {
          this.db.cacheCertificate(this.config.blog, cert, result.hash || '', false, result.reason, new Date(now));
        }
        return false;
      }
      this.certificate = result.certificate!;
      this.certificateHashValue = result.hash!;
      this.certificateReason = 'ok';
      if (!this.config.dryRun) {
        this.db.cacheCertificate(this.config.blog, cert, result.hash!, true, '', new Date(now));
      }
      return true;
    } catch (error) {
      this.recordError(error);
      this.setCertificateFailure('check-failed', null);
      return false;
    }
  }

  private bundleIsCurrent (): boolean {
    if (!this.bundle) return false;
    if (this.config.bulletin.allowStaleBundle) return true;
    return this.bundle.period === currentPeriod(this.clock.now());
  }

  private bundlePeriodIsCurrent (): boolean {
    return Boolean(this.bundle && this.bundle.period === currentPeriod(this.clock.now()));
  }

  private setCertificateFailure (reason: string, cert: RelayCertificate | null, hash = ''): void {
    const changed = this.certificateReason !== reason;
    this.certificateReason = reason;
    this.certificate = cert;
    this.certificateHashValue = hash;
    if (changed) this.logger.warn('Relay certificate is not usable; issuance is stopped.', { reason });
  }

  /** Usable plans currently cached, in config order. */
  private cachedPlans (): PaymentPlan[] {
    if (!this.productCache) return [];
    return this.config.products
      .map(ref => this.productCache!.plans.get(ref))
      .filter((plan): plan is PaymentPlan => Boolean(plan));
  }

  /** Container the products declare; readers follow this, not relay config. */
  private container (): string {
    return this.cachedPlans()[0]?.container || this.config.container;
  }

  /** Tiers a purchase unlocks: its own tier plus every inherited lower tier. */
  private planTiers (plan: PaymentPlan): string[] {
    const tier = String(plan?.tier || plan?.plan || 'member').trim() || 'member';
    const tiers = [tier];
    for (const inherited of plan?.inherits || []) {
      const name = String(inherited || '').trim();
      if (name && !tiers.includes(name)) tiers.push(name);
    }
    return tiers;
  }

  /** Parse a stored `tiers_json` list, falling back to the payment plan tier. */
  private grantTiers (tiersJson: string, paymentJson = ''): string[] {
    let tiers: string[] = [];
    try {
      const value = JSON.parse(tiersJson || '[]');
      if (Array.isArray(value)) tiers = value.filter(item => typeof item === 'string' && item.trim()).map(item => item.trim());
    } catch {
      // Older rows have no tiers_json.
    }
    if (!tiers.length && paymentJson) {
      try {
        const payment = JSON.parse(paymentJson) as { plan?: unknown };
        if (typeof payment.plan === 'string' && payment.plan.trim()) tiers = [payment.plan.trim()];
      } catch {
        // Ignore malformed historical payment JSON.
      }
    }
    return tiers.length ? [...new Set(tiers)] : ['member'];
  }

  /**
   * Raw key set for one entitlement tier. `member` lives in the bundle's
   * top-level fields; a named tier must be present in `tierKeys`, otherwise
   * issuance fails closed instead of wrapping the wrong ring key.
   */
  private tierKeySet (tier: string): { keyring: Record<string, string>; ringKey: string } {
    if (!this.bundle) throw new Error('The relay bundle is locked.');
    const name = String(tier || 'member').trim() || 'member';
    if (name === 'member') return { keyring: this.bundle.keyring, ringKey: this.bundle.ringKey };
    const set = this.bundle.tierKeys?.[name];
    if (!set) {
      throw new Error(`The relay bundle has no key set for tier "${name}". Export a bundle that includes that tier.`);
    }
    return { keyring: set.keyring, ringKey: set.ringKey };
  }

  /** Sealed named-tier inputs for the bulletin; `member` stays separate. */
  private tierKeyrings (): Record<string, { keyring: Record<string, string>; ringKey: string }> | undefined {
    const tiers = this.bundle?.tierKeys;
    if (!tiers || !Object.keys(tiers).length) return undefined;
    return Object.fromEntries(
      Object.entries(tiers).map(([tier, set]) => [tier, { keyring: set.keyring, ringKey: set.ringKey }])
    );
  }

  /**
   * Fetch and parse every configured chain product, with a short TTL.
   *
   * Multiple products on one relay must share one container, because readers
   * follow one bulletin. Their tiers may differ: each payment unlocks its own
   * tier plus the product's declared `inherits` list. A temporarily
   * missing/inactive product is kept out of the usable set and retried on the
   * next TTL; the other levels keep working.
   */
  private async loadPlans (force = false): Promise<Map<string, PaymentPlan>> {
    const now = this.clock.now();
    if (!force && this.productCache && this.productCache.expires > now) return this.productCache.plans;

    const plans = new Map<string, PaymentPlan>();
    const failures: string[] = [];
    for (const ref of this.config.products) {
      const [author, permlink] = ref.split('/');
      try {
        const post = await this.hive.getContent(author!, permlink!);
        const parsed = parseProductPost(post, { author, permlink });
        if (!parsed.ok) {
          failures.push(`${ref}: ${parsed.reason}`);
          continue;
        }
        if (parsed.plan.author !== this.config.blog) {
          failures.push(`${ref}: product author does not match the blog`);
          continue;
        }
        plans.set(parsed.plan.productKey, parsed.plan);
      } catch (error) {
        failures.push(`${ref}: ${(error as Error)?.message || 'could not be read'}`);
      }
    }

    const usable = [...plans.values()];
    if (usable.length) {
      const expectedContainer = usable[0]!.container;
      for (const plan of usable) {
        if (plan.container !== expectedContainer) {
          throw new Error(
            `All products on one relay must share the container ${expectedContainer}; ${plan.product} declares ${plan.container}.`
          );
        }
      }
      if (expectedContainer !== this.config.container) {
        this.logger.warn('Product container differs from config; using the product value.', {
          productContainer: expectedContainer,
          configured: this.config.container
        });
      }
    }

    this.productCache = { plans, failures, expires: now + PRODUCT_CACHE_MS };
    if (failures.length) {
      this.logger.warn('Some configured products are not usable this cycle.', { failures });
    }
    return plans;
  }

  /** Every usable product, in config order. */
  async getPlans (force = false): Promise<PaymentPlan[]> {
    const plans = await this.loadPlans(force);
    const ordered = this.config.products
      .map(ref => plans.get(ref))
      .filter((plan): plan is PaymentPlan => Boolean(plan));
    if (!ordered.length) {
      const failures = this.productCache?.failures?.join('; ') || 'no products configured';
      throw new Error(`The chain products are not usable: ${failures}`);
    }
    return ordered;
  }

  /** The first usable product, preferring the legacy default product. */
  async getPlan (force = false): Promise<PaymentPlan> {
    const plans = await this.getPlans(force);
    return plans.find(plan => plan.productKey === this.config.product) || plans[0]!;
  }

  /** The plan named by a payment memo, or null when it is not configured. */
  async getPlanFor (productKey: string, force = false): Promise<PaymentPlan | null> {
    const key = String(productKey || '').trim().toLowerCase();
    if (!key) return null;
    const plans = await this.loadPlans(force);
    return plans.get(key) || null;
  }

  private async refreshHead (): Promise<void> {
    try {
      const props = await this.hive.getDynamicGlobalProperties();
      const head = Number(props.head_block_number ?? props.last_irreversible_block_num);
      const lib = Number(props.last_irreversible_block_num);
      if (Number.isFinite(head) && head > 0) {
        this.lastBlock = head;
        this.persistMeta('lastBlock', String(head));
      }
      if (Number.isFinite(lib) && lib > 0) this.lastIrreversibleBlock = lib;
    } catch {
      // Health reports the stale value; polling continues with the stored one.
    }
  }

  private async refreshRelayRc (): Promise<void> {
    const now = this.clock.now();
    if (this.lastRcCheckAt && now - this.lastRcCheckAt < RC_CHECK_MS) return;
    this.lastRcCheckAt = now;
    try {
      const rows = await this.hive.findRcAccounts([this.config.relayAccount]);
      const row = rows[0];
      if (!row) return;
      const rc = Number((row.rc_manabar as { current_mana?: unknown } | undefined)?.current_mana ?? row.rc_current_mana ?? NaN);
      // rc_api returns `max_rc` at the row level; some older nodes also expose
      // `max_mana` inside the manabar. Accept both rather than silently losing
      // the low-RC warning.
      const maxRc = Number(
        (row.rc_manabar as { max_mana?: unknown } | undefined)?.max_mana ?? row.max_rc ?? row.rc_max_mana ?? NaN
      );
      this.relayRc = {
        rc: Number.isFinite(rc) ? rc : null,
        maxRc: Number.isFinite(maxRc) ? maxRc : null
      };
    } catch {
      // RC is advisory in status; absence is not a stop condition.
    }
  }

  /** Persist advisory state at most once per interval to avoid a write per poll. */
  private persistMeta (key: string, value: string, minIntervalMs = META_PERSIST_MS): void {
    const now = this.clock.now();
    const last = this.lastMetaPersist.get(key) ?? 0;
    if (last && now >= last && now - last < minIntervalMs) return;
    this.lastMetaPersist.set(key, now);
    if (this.config.dryRun) return;
    this.db.setMeta(key, value);
  }

  private setCursor (value: number): void {
    this.db.setMeta(`historyCursor:${this.config.blog}`, String(value));
  }

  private getCursor (): number {
    const stored = this.db.getMeta(`historyCursor:${this.config.blog}`);
    if (stored === null) return -1;
    const raw = Number(stored);
    return Number.isInteger(raw) && raw >= -1 ? raw : -1;
  }

  /**
   * Require the configured confirmation depth and, when opted in, the node's
   * irreversible block. Account history rows carry their block, so the common
   * path needs no extra transaction lookup; the lookup is only a fallback for
   * rows that omit it. Older transactions whose block lookup is no longer
   * available are accepted only after a conservative age fallback.
   */
  private async isConfirmed (payment: Pick<VerifiedPayment, 'txid' | 'timestamp' | 'block'>): Promise<boolean> {
    const checkDepth = (block: number): boolean => {
      if (this.lastBlock <= 0) return false;
      const depth = this.lastBlock - block;
      if (depth < this.config.hive.confirmations) return false;
      if (this.config.hive.requireIrreversible) {
        // Fail closed: without a current last-irreversible block we cannot
        // prove finality.
        if (this.lastIrreversibleBlock <= 0 || block > this.lastIrreversibleBlock) return false;
      }
      return true;
    };

    // History rows already tell us which block included the operation. Virtual
    // recurring fills also encode that block in the synthetic id.
    const virtual = /^virtual:(\d+):(\d+)$/.exec(payment.txid);
    const knownBlock = payment.block ?? (virtual ? Number(virtual[1]) : 0);
    if (Number.isInteger(knownBlock) && knownBlock > 0 && this.lastBlock > 0) {
      return checkDepth(knownBlock);
    }

    if (this.lastBlock > 0) {
      try {
        const transaction = await this.hive.getTransaction(payment.txid);
        const block = Number(transaction?.block_num);
        if (Number.isFinite(block) && block > 0) return checkDepth(block);
      } catch {
        // Fall through to the age fallback; the node may not retain old txids.
      }
    }
    const time = Date.parse(payment.timestamp);
    if (!Number.isFinite(time)) return false;
    const minimumAge = Math.max(
      10 * 60_000,
      this.config.hive.confirmations * 3_000 + 5 * 60_000
    );
    return this.clock.now() - time >= minimumAge;
  }

  private notePoll (): void {
    this.lastPollAt = new Date(this.clock.now()).toISOString();
    this.persistMeta(`lastPollAt:${this.config.blog}`, this.lastPollAt);
  }

  /**
   * Poll filtered account history. A one-row probe first asks whether any new
   * matching history exists at all, so an idle relay transfers a single row
   * per cycle instead of a full page. Older pages are only marked consumed
   * when every new row in them has been examined; a page-cap stop leaves the
   * cursor just above the oldest fetched row and bounds the scan for the cycle.
   */
  async pollPayments (): Promise<{ inserted: number; scanned: number; truncated: boolean }> {
    const cursor = this.getCursor();

    // The newest matching row is all we need to prove there is nothing new.
    // Positive history indexes only move forward, so an index at or below the
    // cursor means no matching operation has arrived since the last cycle.
    const probe = await this.hive.getAccountHistoryFiltered(
      this.config.blog, -1, HISTORY_PROBE_LIMIT, HISTORY_LOW, HISTORY_HIGH
    );
    const probeIndex = Array.isArray(probe[0]) ? Number(probe[0][0]) : NaN;
    if (!probe.length || (Number.isInteger(probeIndex) && probeIndex <= cursor)) {
      this.notePoll();
      return { inserted: 0, scanned: 0, truncated: false };
    }

    // The products are only needed for a row that looks like a Vault payment.
    let from = -1;
    let oldestFetched = Number.POSITIVE_INFINITY;
    let maxIndex = cursor;
    let scanned = 0;
    let complete = false;
    let inserted = 0;
    let deferredIndex = Number.POSITIVE_INFINITY;
    // Only this cycle's txids need replay protection; the grants table is the
    // durable guard and loading every historical txid on every poll does not
    // scale with subscriber count.
    const known = new Set<string>();

    const firstPageLimit = Math.min(this.config.hive.historyLimit, HISTORY_ACTIVE_LIMIT);
    for (let page = 0; page < this.config.hive.historyPages; page++) {
      const limit = page === 0 ? firstPageLimit : this.config.hive.historyLimit;
      const rows = await this.hive.getAccountHistoryFiltered(
        this.config.blog,
        from,
        limit,
        HISTORY_LOW,
        HISTORY_HIGH
      );
      if (!rows.length) {
        complete = true;
        break;
      }
      scanned += rows.length;
      for (const row of rows) {
        const index = Array.isArray(row) ? Number(row[0]) : NaN;
        if (Number.isInteger(index)) {
          oldestFetched = Math.min(oldestFetched, index);
          maxIndex = Math.max(maxIndex, index);
          if (index <= cursor) continue;
        }
        const record = historyRecord(row);
        if (!record) continue;
        if (record.op[0] !== 'transfer' && record.op[0] !== 'fill_recurrent_transfer') continue;
        // Cheap local filters first: an unrelated inbound transfer must not
        // require the chain product post (or stall polling if it is missing).
        if (normalizeAccount(record.op[1].to) !== this.config.blog) continue;
        const memo = parseVaultMemo(record.op[1].memo);
        if (!memo) continue;
        const productKey = productRef(memo.product.author, memo.product.permlink);
        const plan = await this.getPlanFor(productKey);
        if (!plan) {
          if (this.config.products.includes(productKey)) {
            // The product is configured but temporarily missing/inactive. Do
            // not advance the cursor past this payment or it would be lost when
            // the level comes back.
            const index = Array.isArray(row) ? Number(row[0]) : NaN;
            if (!Number.isInteger(index)) {
              throw new Error(`Cannot defer a payment for unusable product ${productKey} without a history index.`);
            }
            deferredIndex = Math.min(deferredIndex, index);
            this.logger.debug('Payment product is not usable yet.', { product: productKey });
          } else {
            this.logger.debug('Payment product is not configured.', { product: productKey });
          }
          continue;
        }
        const payment = await verifyPayment(row, plan, { seenTxids: known, now: this.clock.now() });
        if (!payment.ok) {
          if (payment.code !== 'duplicate' && payment.code !== 'not-payment') {
            this.logger.debug('Payment rejected.', { code: payment.code, txid: payment.txid });
          }
          continue;
        }
        if (normalizeAccount(payment.from) === this.config.blog) {
          this.logger.debug('Creator self-payment skipped.', { txid: payment.txid });
          continue;
        }
        if (!(await this.isConfirmed(payment))) {
          const index = Array.isArray(row) ? Number(row[0]) : NaN;
          if (Number.isInteger(index)) deferredIndex = Math.min(deferredIndex, index);
          this.logger.debug('Payment is waiting for confirmations.', { txid: payment.txid });
          continue;
        }
        const expires = grantExpiry(payment, plan);
        if (!expires || Date.parse(expires) <= this.clock.now()) continue;
        if (payment.giftFor) {
          // The recipient's reader key is not in the memo. Hold the payment
          // until a device key is registered for this blog, then issue grants
          // to every registered device.
          const isNewGift = this.db.insertGiftPayment({
            txid: payment.txid,
            blog: this.config.blog,
            account: payment.giftFor,
            sub: payment.sub,
            period: this.bundle?.period || currentPeriod(this.clock.now()),
            expires,
            payment,
            tiers: this.planTiers(plan)
          }, new Date(this.clock.now()));
          known.add(payment.txid);
          if (isNewGift) {
            inserted++;
            this.lastPaymentAt = new Date(payment.timestamp).toISOString();
            this.db.setMeta(`lastPaymentAt:${this.config.blog}`, this.lastPaymentAt);
            this.logger.info('Gift payment held for a recipient device.', {
              txid: payment.txid,
              account: payment.giftFor,
              expires
            });
          }
          continue;
        }
        const isNew = this.db.insertGrant({
          txid: payment.txid,
          blog: this.config.blog,
          account: payment.from,
          readerKey: payment.readerKey,
          sub: payment.sub,
          period: this.bundle?.period || currentPeriod(this.clock.now()),
          expires,
          payment,
          tiers: this.planTiers(plan)
        }, new Date(this.clock.now()));
        known.add(payment.txid);
        if (isNew) {
          inserted++;
          this.lastPaymentAt = new Date(payment.timestamp).toISOString();
          this.db.setMeta(`lastPaymentAt:${this.config.blog}`, this.lastPaymentAt);
          this.logger.info('Verified payment queued.', { txid: payment.txid, type: payment.type, expires });
        }
      }
      if (rows.length < limit) {
        complete = true;
        break;
      }
      if (!Number.isFinite(oldestFetched) || oldestFetched <= 0) {
        complete = true;
        break;
      }
      if (oldestFetched <= cursor + 1) {
        complete = true;
        break;
      }
      from = oldestFetched - 1;
    }

    if (Number.isFinite(deferredIndex)) {
      this.setCursor(Math.max(cursor, deferredIndex - 1));
    } else if (complete) {
      this.setCursor(maxIndex);
    } else if (Number.isFinite(oldestFetched) && oldestFetched > 0) {
      this.setCursor(oldestFetched - 1);
    }

    this.notePoll();
    return { inserted, scanned, truncated: !complete };
  }

  private async nextSeq (period: string): Promise<number> {
    let onChain = 0;
    try {
      const replies = await this.hive.getContentReplies(this.config.blog, this.container());
      for (const reply of replies) {
        // A reused manifest keeps its old permlink while the signed sequence
        // inside advances, so prefer the metadata sequence over the suffix.
        let metadata = reply?.json_metadata;
        if (typeof metadata === 'string') {
          try { metadata = JSON.parse(metadata) as Record<string, unknown>; } catch { metadata = undefined; }
        }
        const bulletin = isPlainObject(metadata) && isPlainObject(metadata.banksia_vault_bulletin)
          ? metadata.banksia_vault_bulletin
          : (isPlainObject(metadata) && metadata.v !== undefined ? metadata : null);
        if (isPlainObject(bulletin) && String(bulletin.period || '') === period && Number.isInteger(Number(bulletin.seq))) {
          onChain = Math.max(onChain, Number(bulletin.seq));
        }
        const permlink = String(reply?.permlink || '');
        const match = permlink.match(/^vault-(\d{4}-\d{2})-(\d+)(?:-\d+)?$/);
        if (match && match[1] === period) onChain = Math.max(onChain, Number(match[2]));
      }
    } catch (error) {
      this.recordError(error);
      // DB sequencing still works; a duplicate permlink is detected on publish.
    }
    return Math.max(this.db.maxSeq(this.config.blog, period), onChain) + 1;
  }

  /** Cached creator-signed revocation list. */
  private async revokedAccounts (): Promise<Set<string>> {
    const now = this.clock.now();
    if (this.revokedCache.expires > now) return this.revokedCache.accounts;
    try {
      const account = await this.hive.getAccount(this.config.blog);
      const list = revokedAccountsForBlog(account);
      this.revokedCache = { expires: now + 60_000, accounts: new Set(list) };
      return this.revokedCache.accounts;
    } catch (error) {
      this.recordError(error);
      return this.revokedCache.accounts;
    }
  }

  /** Cached reader device keys and revocations for active subscriber accounts. */
  private async registeredDevices (accounts: string[], { force = false } = {}): Promise<Map<string, { keys: string[]; revoked: string[] }>> {
    this.deviceFetchFailed = false;
    const now = this.clock.now();
    if (this.deviceCache.size > 2_000) {
      for (const [account, entry] of this.deviceCache) {
        if (entry.expires <= now) this.deviceCache.delete(account);
      }
    }
    const out = new Map<string, { keys: string[]; revoked: string[] }>();
    const missing: string[] = [];
    for (const account of accounts) {
      const cached = this.deviceCache.get(account);
      if (!force && cached && cached.expires > now) out.set(account, { keys: cached.keys, revoked: cached.revoked });
      else missing.push(account);
    }
    for (let offset = 0; offset < missing.length; offset += ACCOUNT_BATCH) {
      const batch = missing.slice(offset, offset + ACCOUNT_BATCH);
      let accountsResult: unknown[] = [];
      try {
        accountsResult = await this.hive.getAccounts(batch);
      } catch (error) {
        this.deviceFetchFailed = true;
        this.recordError(error);
        for (const account of batch) {
          // Keep the last known registry on a transient RPC failure. Emptying
          // it would drop a member's second device from the next bulletin.
          const cached = this.deviceCache.get(account);
          out.set(account, cached
            ? { keys: cached.keys, revoked: cached.revoked }
            : { keys: [], revoked: [] });
        }
        continue;
      }
      const byName = new Map<string, unknown>();
      for (const account of accountsResult) {
        const name = normalizeAccount((account as { name?: unknown } | null)?.name);
        if (name) byName.set(name, account);
      }
      for (const account of batch) {
        const keys = readerDevicesForAccount(byName.get(account), this.config.blog);
        const revoked = revokedReaderDevicesForAccount(byName.get(account), this.config.blog);
        this.deviceCache.set(account, { expires: now + DEVICE_CACHE_MS, keys, revoked });
        out.set(account, { keys, revoked });
      }
    }
    return out;
  }

  /**
   * Issue grants for gift payments once the recipient has a registered reader
   * device. A gift can arrive before the recipient has ever opened the blog, so
   * the payment stays in `gift_payments` and is retried every cycle until it
   * expires or a device key appears.
   */
  private async issueGiftGrants (): Promise<number> {
    const now = new Date(this.clock.now());
    const expired = this.db.expireGiftPayments(this.config.blog, now.toISOString());
    if (expired) this.logger.info('Retired expired gift payments.', { count: expired });

    const pending = this.db.pendingGiftPayments(this.config.blog, now.toISOString());
    if (!pending.length) return 0;
    const accounts = [...new Set(
      pending.map(gift => normalizeAccount(gift.account)).filter(name => isHiveAccount(name))
    )];
    if (!accounts.length) return 0;
    const revoked = await this.revokedAccounts();
    const allowed = accounts.filter(account => !revoked.has(account));
    if (!allowed.length) return 0;
    // Bypass the device cache: a recipient may have registered a key since the
    // last cycle, and the gift is waiting on exactly that signal.
    const devices = await this.registeredDevices(allowed, { force: true });
    let issued = 0;
    for (const gift of pending) {
      if (revoked.has(normalizeAccount(gift.account))) continue;
      const keys = devices.get(normalizeAccount(gift.account))?.keys || [];
      if (!keys.length) continue;
      let payment: unknown = {};
      try {
        payment = JSON.parse(gift.payment_json);
      } catch {
        continue;
      }
      let created = 0;
      let present = false;
      for (const readerKey of keys) {
        const rkt = await readerKeyThumbprint(readerKey);
        const txid = `gift:${gift.txid}:${rkt}`;
        const insertedGrant = this.db.insertGrant({
          txid,
          blog: this.config.blog,
          account: gift.account,
          readerKey,
          sub: gift.sub,
          period: gift.period,
          expires: gift.expires,
          payment,
          tiers: this.grantTiers(gift.tiers_json, gift.payment_json)
        }, now);
        if (insertedGrant) created++;
        else if (this.db.hasTxid(txid)) present = true;
      }
      if (created || present) {
        this.db.markGiftIssued(gift.txid, now);
        issued += created;
        this.logger.info('Gift grant queued.', {
          txid: gift.txid,
          account: gift.account,
          grants: created
        });
      }
    }
    return issued;
  }

  /** Existing wrapped entries that may be reused for this ring key. */
  private reusableEntries (): Map<string, BulletinEntry> {
    const reuse = new Map<string, BulletinEntry>();
    if (!this.bundle) return reuse;
    const latest = this.db.latestBulletin(this.config.blog, this.bundle.period);
    if (!latest || latest.ring_id !== this.ringId) return reuse;
    for (const row of this.db.getShards(this.config.blog, this.bundle.period)) {
      try {
        const shard = JSON.parse(row.object_json) as { entries?: ShardTuple[] };
        for (const tuple of shard.entries || []) {
          const rkt = typeof tuple?.[0] === 'string' ? expandRkt(tuple[0]) : '';
          if (!/^[0-9a-f]{16}$/.test(rkt) || typeof tuple[1] !== 'string' || typeof tuple[2] !== 'string' ||
            typeof tuple[3] !== 'string' || !Number.isInteger(tuple[4])) continue;
          const tier = typeof tuple[5] === 'string' && tuple[5].trim() ? tuple[5].trim() : 'member';
          reuse.set(`${tier}:${rkt}`, {
            rkt,
            alg: 'P256-HKDF-SHA256-A256GCM',
            epk: tuple[1],
            iv: tuple[2],
            ct: tuple[3],
            tier,
            expires: new Date(tuple[4] * 1000).toISOString()
          });
        }
      } catch {
        // A corrupt historical shard is not reusable; it will be rewritten.
      }
    }
    return reuse;
  }

  /** Wrap every tier's ring key for every reader in the supplied map. */
  private async buildReaderEntries (
    readers: Map<string, { expires: string; tiers: Set<string> }>
  ): Promise<BulletinEntry[]> {
    if (!this.bundle) throw new Error('The relay bundle is locked.');
    const reuse = this.reusableEntries();
    const entries: BulletinEntry[] = [];
    const seen = new Set<string>();
    for (const [readerKey, reader] of readers) {
      const rkt = await readerKeyThumbprint(readerKey);
      const expires = new Date(reader.expires).toISOString();
      for (const tier of reader.tiers) {
        const key = `${tier}:${rkt}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const existing = reuse.get(key);
        if (existing && Date.parse(existing.expires) === Date.parse(expires)) {
          entries.push(existing);
          continue;
        }
        const keySet = this.tierKeySet(tier);
        const header = {
          blog: this.config.blog,
          rkt,
          period: this.bundle.period,
          tier,
          expires
        };
        const wrapped = await wrapRingKey(keySet.ringKey, readerKey, header);
        entries.push({ rkt, ...wrapped, tier, expires });
      }
    }
    return entries;
  }

  /**
   * The desired reader set for the current active payments and registered
   * devices. Used both to build bulletin entries and to detect a device
   * registry change that needs a forced reissue.
   */
  private async desiredReaders (nowIso: string): Promise<Map<string, { expires: string; tiers: Set<string> }>> {
    const rows = this.db.activeReaderGrants(this.config.blog, nowIso);
    const revoked = await this.revokedAccounts();
    const readers = new Map<string, { expires: string; tiers: Set<string> }>();
    const revokedReaderKeys = new Set<string>();
    const add = (key: string, expires: string, tiers: string[]): void => {
      if (!key) return;
      let entry = readers.get(key);
      if (!entry) {
        entry = { expires, tiers: new Set() };
        readers.set(key, entry);
      }
      if (Date.parse(expires) > Date.parse(entry.expires)) entry.expires = expires;
      for (const tier of tiers) entry.tiers.add(tier);
    };
    const accounts = [...new Set(rows.map(row => row.account).filter(Boolean))];
    const devices = accounts.length
      ? await this.registeredDevices(accounts)
      : new Map<string, { keys: string[]; revoked: string[] }>();
    for (const row of rows) {
      if (revoked.has(normalizeAccount(row.account))) {
        revokedReaderKeys.add(row.reader_key);
        continue;
      }
      const tiers = this.grantTiers(row.tiers_json, row.payment_json);
      const registration = devices.get(row.account);
      const revokedKeys = new Set(registration?.revoked || []);
      if (!revokedKeys.has(row.reader_key)) add(row.reader_key, row.expires, tiers);
      for (const key of registration?.keys || []) {
        if (!revokedKeys.has(key)) add(key, row.expires, tiers);
      }
    }
    for (const key of revokedReaderKeys) readers.delete(key);
    return readers;
  }

  /** Build entries from active payments plus registered reader devices. */
  private async buildEntries (nowMs = this.clock.now()): Promise<BulletinEntry[]> {
    return this.buildReaderEntries(await this.desiredReaders(new Date(nowMs).toISOString()));
  }

  /**
   * Stable fingerprint of the reader set the next bulletin should contain.
   *
   * A reader can add or remove a device without a new payment, so grant
   * issuance alone is not enough to notice a rotation. Compare this value with
   * the last issued fingerprint and force one bulletin when it changes.
   */
  private async entriesFingerprint (nowMs = this.clock.now()): Promise<string> {
    this.deviceFetchFailed = false;
    const readers = await this.desiredReaders(new Date(nowMs).toISOString());
    return [...readers.entries()]
      .sort(([left], [right]) => left.localeCompare(right))
      .map(([key, entry]) => key + '|' + entry.expires + '|' + [...entry.tiers].sort().join(','))
      .join('\n');
  }

  private commentOperation (permlink: string, metadata: Record<string, unknown>, body: string): [string, Record<string, unknown>] {
    return ['comment', {
      parent_author: this.config.blog,
      parent_permlink: this.container(),
      author: this.config.relayAccount,
      permlink,
      title: '',
      body,
      json_metadata: JSON.stringify(metadata)
    }];
  }

  /**
   * Build, persist and publish one bulletin.
   *
   * `force` issues even when no payment is pending, which is how a reader
   * device add/remove (rotation) reaches the next bulletin. The reader set is
   * still rebuilt from active grants and the current device registry.
   */
  async issuePending ({ force = false }: { force?: boolean } = {}): Promise<{
    issued: boolean;
    seq?: number;
    permlink?: string;
    entries?: number;
    parts?: number;
    shards?: number;
    updatedShards?: number;
  }> {
    if (!this.bundle) throw new Error('The relay bundle is locked.');
    if (!this.bundleIsCurrent()) return { issued: false };
    if (this.db.unfinishedBulletin(this.config.blog)) return { issued: false };
    // Retire grants whose access window elapsed while waiting for confirmation
    // or a stalled outbox; otherwise they would trigger a bulletin every cycle.
    const now = new Date(this.clock.now());
    const expired = this.db.expirePendingGrants(this.config.blog, now.toISOString());
    if (expired) {
      this.logger.info('Retired expired pending grants.', { count: expired });
    }
    const pending = this.db.pendingGrants(this.config.blog);
    if (!pending.length && !force) return { issued: false };
    if (!(await this.checkCertificate(true))) return { issued: false };

    const period = this.bundle.period;
    const seq = await this.nextSeq(period);
    // Use the same instant as expirePendingGrants so a grant cannot fall
    // between "still active" and "included in the bulletin".
    const entries = await this.buildEntries(now.getTime());
    const latest = this.db.latestBulletin(this.config.blog, period);
    let latestManifest: Record<string, unknown> | null = null;
    if (latest) {
      try { latestManifest = JSON.parse(latest.manifest_json) as Record<string, unknown>; } catch { latestManifest = null; }
    }
    const useShards = this.config.bulletin.v2 &&
      (latestManifest?.v === 2 || entries.length > this.config.bulletin.shardThreshold);
    const sign = async (payload: string): Promise<string> => {
      // Final certificate gate immediately before signing; revocation during a
      // long wrap loop cannot slip through.
      if (!(await this.checkCertificate(true))) {
        throw new Error(`Certificate became unusable before signing: ${this.certificateReason}`);
      }
      return this.sign(payload, this.secrets.postingWif);
    };

    // Reuse the relay's current manifest comment when it is still live. The
    // signed `seq` advances inside that same permlink; a new comment is only
    // needed when there is no prior relay manifest or it was deleted.
    const previousPermlink = latest && latest.state === 'published'
      ? (latest.manifest_permlink || bulletinPermlink(period, latest.seq))
      : '';
    const reusePermlink = previousPermlink && (await this.commentIsLive(previousPermlink))
      ? previousPermlink
      : '';
    const base = reusePermlink || bulletinPermlink(period, seq);
    const ops: Array<{ kind: 'manifest' | 'part'; permlink: string; body: unknown }> = [];
    let manifest: unknown;
    let parts: Array<{ permlink: string; hash: string; entries: number; part: unknown }> = [];
    let plannedShards: PlannedShard[] = [];

    if (useShards) {
      const existingShards = this.db.getShards(this.config.blog, period).flatMap(row => {
        try {
          const object = JSON.parse(row.object_json) as { entries?: ShardTuple[] };
          if (!Array.isArray(object.entries)) return [];
          return [{ index: row.shard, rev: row.rev, hash: row.hash, entries: object.entries }];
        } catch {
          return [];
        }
      });
      const shardCount = shardCountForEntries(entries.length);
      const plan = await planShardUpdates({
        blog: this.config.blog,
        period,
        shardCount,
        entries,
        existingShards
      });
      plannedShards = plan.shards;
      for (const shard of plan.shards) {
        if (!shard.changed) continue;
        ops.push({
          kind: 'part',
          permlink: shard.permlink,
          body: this.commentOperation(shard.permlink, {
            app: 'banksia.io',
            banksia_vault_shard: shard.object
          }, 'Vault grant shard.')[1]
        });
      }
      manifest = await buildRelayShardedBulletin({
        blog: this.config.blog,
        period,
        seq,
        keyring: this.bundle.keyring,
        ringKey: this.bundle.ringKey,
        tierKeyrings: this.tierKeyrings(),
        shardCount,
        descriptors: plan.descriptors,
        shardAlg: plan.shardAlg,
        signer: this.config.relayAccount,
        certificate: this.certificate!,
        ringId: this.ringId,
        sign
      });
      ops.push({
        kind: 'manifest',
        permlink: base,
        body: this.commentOperation(base, {
          app: 'banksia.io',
          banksia_vault_bulletin: manifest
        }, 'Vault grant bulletin.')[1]
      });
    } else {
      const bundle = await buildRelayBulletinBundle({
        blog: this.config.blog,
        period,
        seq,
        keyring: this.bundle.keyring,
        ringKey: this.bundle.ringKey,
        tierKeyrings: this.tierKeyrings(),
        entries,
        signer: this.config.relayAccount,
        certificate: this.certificate!,
        ringId: this.ringId,
        sign,
        maxEntries: this.config.bulletin.maxEntries,
        maxBytes: this.config.bulletin.maxBytes
      });
      manifest = bundle.bulletin;
      parts = bundle.parts;
      // Parts/shard comments must exist before the manifest points at them.
      for (const part of bundle.parts) {
        ops.push({
          kind: 'part',
          permlink: part.permlink,
          body: this.commentOperation(part.permlink, {
            app: 'banksia.io',
            banksia_vault_bulletin_part: part.part
          }, 'Vault grant bulletin part.')[1]
        });
      }
      ops.push({
        kind: 'manifest',
        permlink: base,
        body: this.commentOperation(base, {
          app: 'banksia.io',
          banksia_vault_bulletin: manifest
        }, 'Vault grant bulletin.')[1]
      });
    }

    const bulletinId = this.db.createBulletin({
      blog: this.config.blog,
      period,
      seq,
      manifest,
      manifestPermlink: base,
      ringId: this.ringId,
      parts,
      shards: plannedShards.map(shard => ({
        index: shard.index,
        rev: shard.rev,
        hash: shard.hash,
        permlink: shard.permlink,
        object: shard.object
      })),
      ops
    }, now);
    this.logger.info('Signed delegated bulletin queued.', {
      seq,
      permlink: base,
      entries: entries.length,
      v: useShards ? 2 : 1,
      parts: parts.length,
      shards: plannedShards.length,
      updatedShards: plannedShards.filter(shard => shard.changed).length,
      bulletinId
    });
    await this.publishBulletin(bulletinId);
    return {
      issued: true,
      seq,
      permlink: base,
      entries: entries.length,
      parts: parts.length,
      shards: plannedShards.length,
      updatedShards: plannedShards.filter(shard => shard.changed).length
    };
  }

  private async commentIsLive (permlink: string): Promise<boolean> {
    try {
      const post = await this.hive.getContent(this.config.relayAccount, permlink);
      return Boolean(post &&
        String(post.author || '').toLowerCase() === this.config.relayAccount &&
        String(post.permlink || '') === permlink &&
        (post as Record<string, unknown>).deleted !== true);
    } catch {
      return false;
    }
  }

  /**
   * True when the on-chain comment already carries the exact intended payload.
   *
   * A reused manifest permlink exists before the new sequence is published, so
   * existence alone is not enough: an edit must still be broadcast. Comparing
   * canonical metadata makes retries idempotent without skipping a real edit.
   */
  private async commentMatches (permlink: string, body: Record<string, unknown>): Promise<boolean> {
    try {
      const post = await this.hive.getContent(this.config.relayAccount, permlink);
      if (!post ||
        String(post.author || '').toLowerCase() !== this.config.relayAccount ||
        String(post.permlink || '') !== permlink ||
        (post as Record<string, unknown>).deleted === true) {
        return false;
      }
      let existing = post.json_metadata;
      let intended = body.json_metadata;
      if (typeof existing === 'string') {
        try { existing = JSON.parse(existing) as Record<string, unknown>; } catch { return false; }
      }
      if (typeof intended === 'string') {
        try { intended = JSON.parse(intended) as Record<string, unknown>; } catch { return false; }
      }
      if (!isPlainObject(existing) || !isPlainObject(intended)) return false;
      return canonicalJson(existing) === canonicalJson(intended);
    } catch {
      return false;
    }
  }

  /**
   * Delete relay-authored comments superseded by the latest published manifest.
   *
   * A 15-minute grace window keeps the previous manifest/shard available while
   * readers with a five-minute bulletin cache refresh. Only the current period
   * is touched; old periods stay for the archive.
   */
  async cleanupOldComments (period: string, { minAgeMs = 15 * 60 * 1000 } = {}): Promise<number> {
    const latest = this.db.latestBulletin(this.config.blog, period);
    if (!latest || latest.state !== 'published') return 0;
    let manifest: unknown;
    try {
      manifest = JSON.parse(latest.manifest_json);
    } catch {
      return 0;
    }
    const replies = await this.hive.getContentReplies(this.config.blog, this.container());
    const newest = newestReplyBulletin(replies, period, [this.config.blog, this.config.relayAccount]);
    const dbSeq = isPlainObject(manifest) ? Number(manifest.seq) : 0;
    // If the creator (or another run) has published a newer manifest, delete
    // the relay's own comments as superseded even if the relay's DB row is the
    // latest row it knows about.
    const useNewest = Boolean(newest && newest.seq > dbSeq && newest.permlink);
    const plan = planRelayCleanup({
      replies,
      current: useNewest && newest ? newest.bulletin : manifest,
      currentPermlink: useNewest && newest
        ? newest.permlink
        : (latest.manifest_permlink || bulletinPermlink(period, latest.seq)),
      blog: this.config.blog,
      period,
      signer: this.config.relayAccount,
      minAgeMs,
      now: this.clock.now()
    });
    if (!plan.deletions.length) return 0;
    const operations = plan.deletions.map(item => ['delete_comment', {
      author: this.config.relayAccount,
      permlink: item.permlink
    }] as [string, Record<string, unknown>]);
    await this.hive.broadcastOperations(operations, this.secrets.postingWif);
    this.logger.info('Deleted superseded relay bulletin comments.', {
      count: operations.length,
      period,
      kinds: plan.counts
    });
    return operations.length;
  }

  /** Reconcile/publish all outbox rows for one bulletin, idempotently. */
  async publishBulletin (bulletinId: number): Promise<boolean> {
    const row = this.db.getBulletin(bulletinId);
    if (!row) throw new Error('The bulletin row is missing.');
    if (row.state === 'published') return true;
    this.db.markBulletinPublishing(bulletinId);

    for (const item of this.db.pendingOutbox(bulletinId)) {
      const body = JSON.parse(item.body_json) as Record<string, unknown>;
      try {
        if (await this.commentMatches(item.permlink, body)) {
          this.db.markOutboxDone(item.id, new Date(this.clock.now()));
          this.logger.info('Outbox item already on chain; marked done.', { permlink: item.permlink });
          continue;
        }
        await this.hive.broadcastOperations([['comment', body]], this.secrets.postingWif);
        this.db.markOutboxDone(item.id, new Date(this.clock.now()));
        this.logger.info('Bulletin comment broadcast.', { permlink: item.permlink, kind: item.kind });
      } catch (error) {
        const message = (error as Error)?.message || 'broadcast failed';
        if (await this.commentMatches(item.permlink, body)) {
          this.db.markOutboxDone(item.id, new Date(this.clock.now()));
          continue;
        }
        this.db.resetOutboxRetry(item.id, message, new Date(this.clock.now()));
        this.recordError(error);
        this.logger.warn('Bulletin comment broadcast is uncertain; will retry.', { permlink: item.permlink });
        return false;
      }
    }

    if (this.db.pendingOutbox(bulletinId).length === 0) {
      this.db.markBulletinPublished(bulletinId, new Date(this.clock.now()));
      this.logger.info('Delegated bulletin published.', {
        seq: row.seq,
        permlink: row.manifest_permlink || bulletinPermlink(row.period, row.seq)
      });
      try {
        await this.cleanupOldComments(row.period);
      } catch (error) {
        this.recordError(error);
        this.logger.warn('Relay comment cleanup failed; old comments remain.', {
          error: (error as Error)?.message || String(error)
        });
      }
      return true;
    }
    return false;
  }

  /** Reconcile an unfinished bulletin from a previous process. */
  async reconcile (): Promise<void> {
    const unfinished = this.db.unfinishedBulletin(this.config.blog);
    if (!unfinished) return;
    if (this.bundle && (unfinished.period !== this.bundle.period ||
      (unfinished.ring_id && unfinished.ring_id !== this.ringId))) {
      // The manifest was sealed with an older ring/period. Publishing it would
      // grant access to the wrong content key, so requeue its grants for a
      // fresh bulletin.
      this.db.failAndRequeueBulletin(
        unfinished.id,
        `bundle changed (period ${unfinished.period} -> ${this.bundle.period}, ring ${unfinished.ring_id || '?'} -> ${this.ringId})`,
        new Date(this.clock.now())
      );
      this.logger.warn('Discarded an unfinished bulletin signed for an earlier bundle; grants will be reissued.', {
        id: unfinished.id,
        seq: unfinished.seq,
        bulletinPeriod: unfinished.period,
        bundlePeriod: this.bundle.period,
        bulletinRing: unfinished.ring_id,
        bundleRing: this.ringId
      });
      return;
    }
    // Never mark grants granted with a manifest signed by a revoked/expired
    // delegation: readers would reject it. Wait for a usable certificate, and
    // discard the manifest if the certificate itself changed.
    if (!(await this.checkCertificate(true))) {
      this.logger.warn('Unfinished bulletin left queued until the certificate is usable.', {
        id: unfinished.id,
        reason: this.certificateReason
      });
      return;
    }
    let manifest: Record<string, unknown> | null = null;
    try { manifest = JSON.parse(unfinished.manifest_json) as Record<string, unknown>; } catch { manifest = null; }
    const certHash = isPlainObject(manifest?.delegation) ? String(manifest.delegation.certHash || '') : '';
    if (certHash && this.certificateHashValue && certHash !== this.certificateHashValue) {
      this.db.failAndRequeueBulletin(
        unfinished.id,
        `certificate changed (${certHash} -> ${this.certificateHashValue})`,
        new Date(this.clock.now())
      );
      this.logger.warn('Discarded an unfinished bulletin signed for an earlier certificate; grants will be reissued.', {
        id: unfinished.id,
        seq: unfinished.seq
      });
      return;
    }
    this.logger.info('Reconciling unfinished bulletin.', { id: unfinished.id, seq: unfinished.seq, state: unfinished.state });
    await this.publishBulletin(unfinished.id);
  }

  /** One full cycle. Returns a summary suitable for logs/tests. */
  async cycle (): Promise<{ payment: Awaited<ReturnType<Relay['pollPayments']>>; issue: Awaited<ReturnType<Relay['issuePending']>> }> {
    // Head and certificate are independent reads; overlap them.
    await Promise.all([this.refreshHead(), this.checkCertificate()]);
    await this.reconcile();
    if (!this.bundleIsCurrent()) {
      this.logger.warn('Relay bundle period is stale; payments and issuance are paused.', {
        bundlePeriod: this.bundle?.period || '',
        currentPeriod: currentPeriod(this.clock.now())
      });
      this.notePoll();
      return {
        payment: { inserted: 0, scanned: 0, truncated: false },
        issue: { issued: false }
      };
    }
    const payment = await this.pollPayments();
    const giftGrants = await this.issueGiftGrants();
    if (giftGrants) this.logger.info('Gift grants ready for the next bulletin.', { count: giftGrants });
    const fingerprintKey = `entriesFingerprint:${this.config.blog}`;
    const fingerprint = await this.entriesFingerprint(this.clock.now());
    const forceIssue = Boolean(fingerprint) &&
      fingerprint !== this.db.getMeta(fingerprintKey) &&
      !this.deviceFetchFailed;
    const issue = await this.issuePending({ force: forceIssue });
    if (issue.issued) this.db.setMeta(fingerprintKey, fingerprint);
    const now = this.clock.now();
    if (now - this.lastCleanupAt >= 60 * 60 * 1000) {
      this.lastCleanupAt = now;
      try {
        // Follow the period the relay actually issues under; with
        // allowStaleBundle that can differ from the calendar month.
        await this.cleanupOldComments(this.bundle?.period || currentPeriod(now));
      } catch (error) {
        this.recordError(error);
        this.logger.warn('Relay comment cleanup failed.', {
          error: (error as Error)?.message || String(error)
        });
      }
    }
    await this.refreshRelayRc();
    return { payment, issue };
  }

  /**
   * Dry run: read product/history, verify payments and build a sample bulletin
   * entirely in memory. No DB write, no broadcast.
   */
  async dryRunCycle (): Promise<{
    plan: PaymentPlan;
    payments: VerifiedPayment[];
    entries: number;
    seq: number;
    permlink: string;
    version: 1 | 2;
    parts: number;
    shards: number;
    updatedShards: number;
    certificate: string;
    operations: number;
  }> {
    if (!this.bundle) await this.unlockBundle();
    if (!this.bundleIsCurrent()) {
      throw new Error(`The relay bundle period ${this.bundle?.period || '?'} is not the current UTC month.`);
    }
    await this.refreshHead();
    const plans = await this.getPlans(true);
    const plan = plans.find(item => item.productKey === this.config.product) || plans[0]!;
    if (!(await this.checkCertificate(true))) throw new Error(`Certificate is not usable: ${this.certificateReason}`);
    const cursor = this.getCursor();
    const probe = await this.hive.getAccountHistoryFiltered(
      this.config.blog, -1, HISTORY_PROBE_LIMIT, HISTORY_LOW, HISTORY_HIGH
    );
    const probeIndex = Array.isArray(probe[0]) ? Number(probe[0][0]) : NaN;
    const hasNewRows = probe.length > 0 && (!Number.isInteger(probeIndex) || probeIndex > cursor);
    const rows = hasNewRows
      ? await this.hive.getAccountHistoryFiltered(
        this.config.blog,
        -1,
        Math.min(this.config.hive.historyLimit, HISTORY_ACTIVE_LIMIT),
        HISTORY_LOW,
        HISTORY_HIGH
      )
      : [];
    const known = new Set<string>();
    const payments: VerifiedPayment[] = [];
    const giftPayments: VerifiedPayment[] = [];
    const giftPlans = new Map<string, PaymentPlan>();
    const seenReaders = new Map<string, { expires: string; tiers: Set<string> }>();
    const addReader = (key: string, expires: string, tiers: string[]): void => {
      if (!key) return;
      let entry = seenReaders.get(key);
      if (!entry) {
        entry = { expires, tiers: new Set() };
        seenReaders.set(key, entry);
      }
      if (Date.parse(expires) > Date.parse(entry.expires)) entry.expires = expires;
      for (const tier of tiers) entry.tiers.add(tier);
    };
    for (const row of rows) {
      const index = Array.isArray(row) ? Number(row[0]) : NaN;
      if (Number.isInteger(index) && index <= cursor) continue;
      const record = historyRecord(row);
      if (!record) continue;
      if (record.op[0] !== 'transfer' && record.op[0] !== 'fill_recurrent_transfer') continue;
      if (normalizeAccount(record.op[1].to) !== this.config.blog) continue;
      const memo = parseVaultMemo(record.op[1].memo);
      if (!memo) continue;
      const rowPlan = await this.getPlanFor(productRef(memo.product.author, memo.product.permlink));
      if (!rowPlan) continue;
      const payment = await verifyPayment(row, rowPlan, { seenTxids: known, now: this.clock.now() });
      if (!payment.ok) continue;
      if (!(await this.isConfirmed(payment))) continue;
      const expires = grantExpiry(payment, rowPlan);
      if (!expires || Date.parse(expires) <= this.clock.now()) continue;
      // Dry run starts from the same cursor as a real cycle; skip anything the
      // durable grants or gift queue already owns without loading all history.
      if (this.db.hasTxid(payment.txid)) continue;
      known.add(payment.txid);
      payments.push(payment);
      if (payment.giftFor) {
        giftPayments.push(payment);
        giftPlans.set(payment.txid, rowPlan);
        continue;
      }
      addReader(payment.readerKey, expires, this.planTiers(rowPlan));
    }

    if (giftPayments.length) {
      const giftAccounts = [...new Set(
        giftPayments.map(payment => normalizeAccount(payment.giftFor)).filter(name => isHiveAccount(name))
      )];
      const devices = giftAccounts.length
        ? await this.registeredDevices(giftAccounts)
        : new Map<string, { keys: string[]; revoked: string[] }>();
      for (const payment of giftPayments) {
        const giftPlan = giftPlans.get(payment.txid) || plan;
        const expires = grantExpiry(payment, giftPlan);
        if (!expires) continue;
        for (const key of devices.get(normalizeAccount(payment.giftFor))?.keys || []) {
          addReader(key, expires, this.planTiers(giftPlan));
        }
      }
    }

    const entries = await this.buildReaderEntries(seenReaders);
    const period = this.bundle!.period;
    const seq = await this.nextSeq(period);
    const latest = this.db.latestBulletin(this.config.blog, period);
    let latestManifest: Record<string, unknown> | null = null;
    if (latest) {
      try { latestManifest = JSON.parse(latest.manifest_json) as Record<string, unknown>; } catch { latestManifest = null; }
    }
    const useShards = this.config.bulletin.v2 &&
      (latestManifest?.v === 2 || entries.length > this.config.bulletin.shardThreshold);
    const sign = async (payload: string): Promise<string> => {
      if (!(await this.checkCertificate(true))) {
        throw new Error(`Certificate became unusable before signing: ${this.certificateReason}`);
      }
      return this.sign(payload, this.secrets.postingWif);
    };

    if (useShards) {
      const existingShards = this.db.getShards(this.config.blog, period).flatMap(row => {
        try {
          const object = JSON.parse(row.object_json) as { entries?: ShardTuple[] };
          if (!Array.isArray(object.entries)) return [];
          return [{ index: row.shard, rev: row.rev, hash: row.hash, entries: object.entries }];
        } catch {
          return [];
        }
      });
      const shardCount = shardCountForEntries(entries.length);
      const planned = await planShardUpdates({
        blog: this.config.blog,
        period,
        shardCount,
        entries,
        existingShards
      });
      await buildRelayShardedBulletin({
        blog: this.config.blog,
        period,
        seq,
        keyring: this.bundle!.keyring,
        ringKey: this.bundle!.ringKey,
        tierKeyrings: this.tierKeyrings(),
        shardCount,
        descriptors: planned.descriptors,
        shardAlg: planned.shardAlg,
        signer: this.config.relayAccount,
        certificate: this.certificate!,
        ringId: this.ringId,
        sign
      });
      const updated = planned.shards.filter(shard => shard.changed).length;
      return {
        plan,
        payments,
        entries: entries.length,
        seq,
        permlink: bulletinPermlink(period, seq),
        version: 2,
        parts: 0,
        shards: planned.shards.length,
        updatedShards: updated,
        certificate: this.certificateHashValue,
        operations: 1 + updated
      };
    }

    const bundle = await buildRelayBulletinBundle({
      blog: this.config.blog,
      period,
      seq,
      keyring: this.bundle!.keyring,
      ringKey: this.bundle!.ringKey,
      tierKeyrings: this.tierKeyrings(),
      entries,
      signer: this.config.relayAccount,
      certificate: this.certificate!,
      ringId: this.ringId,
      sign,
      maxEntries: this.config.bulletin.maxEntries,
      maxBytes: this.config.bulletin.maxBytes
    });
    return {
      plan,
      payments,
      entries: entries.length,
      seq,
      permlink: bulletinPermlink(period, seq),
      version: 1,
      parts: bundle.parts.length,
      shards: 0,
      updatedShards: 0,
      certificate: this.certificateHashValue,
      operations: 1 + bundle.parts.length
    };
  }

  private recordError (error: unknown): void {
    this.errors++;
    this.lastError = this.logger.redact((error as Error)?.message || 'unknown error').slice(0, 500);
    this.lastErrorAt = new Date(this.clock.now()).toISOString();
  }

  status (): RelayStatus {
    const counts = this.db.statusCounts(this.config.blog);
    const last = counts.lastBulletin as BulletinRow | null;
    const cached = this.db.getCertificate(this.config.blog);
    let manifest: Record<string, unknown> | null = null;
    if (last) {
      try { manifest = JSON.parse(last.manifest_json) as Record<string, unknown>; } catch { manifest = null; }
    }
    const fallbackCertificate = cached ? {
      valid: cached.valid,
      reason: cached.valid ? 'ok' : (cached.reason || 'cached-invalid'),
      hash: cached.hash,
      notAfter: this.certificate?.notAfter ||
        (isPlainObject(cached.cert) ? String(cached.cert.notAfter || '') : ''),
      checkedAt: cached.checkedAt
    } : this.certificateState;
    const bundleCurrent = this.bundleIsCurrent();
    const bundlePeriodCurrent = this.bundlePeriodIsCurrent();
    const certificateValid = (this.certificateReason === 'ok') ||
      (!this.certificateCheckedAt && Boolean(cached?.valid));
    const warnings: string[] = [];
    if (!bundlePeriodCurrent) {
      warnings.push(this.config.bulletin.allowStaleBundle ? 'bundle-period-old' : 'bundle-period-stale');
    }
    if (!certificateValid) warnings.push(`certificate-invalid:${this.certificateReason || cached?.reason || 'unknown'}`);
    if (certificateValid && this.certificate?.notAfter) {
      const remaining = Date.parse(this.certificate.notAfter) - this.clock.now();
      if (Number.isFinite(remaining) && remaining < 14 * 86_400_000) warnings.push('certificate-expires-soon');
    }
    if (this.relayRc.maxRc && this.relayRc.rc !== null && this.relayRc.rc / this.relayRc.maxRc < 0.05) {
      warnings.push('relay-rc-low');
    }
    if (counts.pendingOutbox > 0) warnings.push('outbox-pending');
    if (bundleCurrent && certificateValid && this.lastPollAt) {
      const age = this.clock.now() - Date.parse(this.lastPollAt);
      const staleAfter = Math.max(60_000, this.config.hive.pollIntervalMs * 6);
      if (Number.isFinite(age) && age > staleAfter) warnings.push('poll-stalled');
    }
    return {
      ok: certificateValid && bundleCurrent,
      id: this.config.id,
      blog: this.config.blog,
      relayAccount: this.config.relayAccount,
      period: this.bundle?.period || '',
      bundleCurrent,
      relayPublicKey: this.relayPublicKey,
      certificate: this.certificateCheckedAt ? this.certificateState : fallbackCertificate,
      lastBlock: this.lastBlock || Number(this.db.getMeta('lastBlock') || 0),
      lastPaymentAt: this.lastPaymentAt || this.db.getMeta(`lastPaymentAt:${this.config.blog}`) || this.db.getMeta('lastPaymentAt') || '',
      lastBulletin: last ? {
        seq: last.seq,
        permlink: last.manifest_permlink || bulletinPermlink(last.period, last.seq),
        publishedAt: last.published_at || '',
        state: last.state,
        version: Number(manifest?.v || 1),
        parts: Array.isArray(manifest?.parts) ? manifest.parts.length : 0,
        shards: Array.isArray(manifest?.shards) ? manifest.shards.length : 0
      } : null,
      pendingGrants: counts.pendingGrants,
      queuedGrants: counts.queuedGrants,
      grantedGrants: counts.grantedGrants,
      failedGrants: counts.failedGrants,
      pendingOutbox: counts.pendingOutbox,
      errors: this.errors,
      warnings,
      lastError: this.lastError,
      lastErrorAt: this.lastErrorAt,
      relayRc: this.relayRc,
      dryRun: this.config.dryRun,
      startedAt: this.startedAt,
      lastPollAt: this.lastPollAt || this.db.getMeta(`lastPollAt:${this.config.blog}`) || this.db.getMeta('lastPollAt') || ''
    };
  }

  /** Run until stop(); failures back off and never busy-loop. */
  async run (): Promise<void> {
    if (!this.bundle) await this.unlockBundle();
    if (!this.relayPublicKey) this.relayPublicKey = publicKeyForWif(this.secrets.postingWif);
    this.stopped = false;
    this.startedAt = new Date(this.clock.now()).toISOString();
    this.logger.info('Relay starting.', { blog: this.config.blog, relayAccount: this.config.relayAccount, dryRun: this.config.dryRun });

    const wait = (ms: number): Promise<void> => new Promise(resolve => {
      if (this.stopped) {
        resolve();
        return;
      }
      this.stoppingResolve = resolve;
      this.timer = setTimeout(() => {
        this.timer = null;
        this.stoppingResolve = null;
        resolve();
      }, ms);
    });
    let failures = 0;

    // Spread the first polls of a multi-tenant suite instead of hitting a shared
    // node with every tenant at once. The steady-state jitter then keeps them
    // desynchronised.
    const initialJitter = Math.floor(Math.random() * Math.min(this.config.hive.pollIntervalMs, 5_000));
    if (initialJitter > 0) {
      await wait(initialJitter);
      if (this.stopped) return;
    }

    while (!this.stopped) {
      let delay = pollDelayMs(0, this.config.hive.pollIntervalMs);
      try {
        if (this.config.dryRun) {
          const result = await this.dryRunCycle();
          this.logger.info('Dry run complete: no chain writes.', {
            payments: result.payments.length,
            entries: result.entries,
            permlink: result.permlink,
            parts: result.parts,
            operations: result.operations
          });
        } else {
          const result = await this.cycle();
          if (result.payment.inserted || result.issue.issued) {
            this.logger.info('Relay cycle complete.', {
              inserted: result.payment.inserted,
              scanned: result.payment.scanned,
              issued: result.issue.issued,
              seq: result.issue.seq,
              permlink: result.issue.permlink
            });
          }
        }
        failures = 0;
      } catch (error) {
        failures++;
        delay = pollDelayMs(failures, this.config.hive.pollIntervalMs);
        this.recordError(error);
        this.logger.error('Relay cycle failed; backing off.', {
          error: (error as Error)?.message || 'unknown',
          failures,
          delayMs: delay
        });
      }
      if (this.stopped) break;
      await wait(delay);
    }
  }

  stop (): void {
    this.stopped = true;
    if (this.timer) clearTimeout(this.timer);
    this.timer = null;
    const resolve = this.stoppingResolve;
    this.stoppingResolve = null;
    resolve?.();
  }

  shutdown (): void {
    this.stop();
    // Flush the last throttled advisory values so a quick restart starts from
    // the most recent known head/poll time.
    try {
      if (this.lastBlock > 0) this.db.setMeta('lastBlock', String(this.lastBlock));
      if (this.lastPollAt) this.db.setMeta(`lastPollAt:${this.config.blog}`, this.lastPollAt);
    } catch {
      // Shutdown is best effort; the database may already be closing.
    }
    zeroBundlePlaintext(this.bundle);
    this.bundle = null;
    this.certificate = null;
  }
}

/** Capped exponential backoff with jitter, also used to desynchronise polls. */
export function pollDelayMs (
  failures: number,
  baseMs: number,
  maxMs = MAX_BACKOFF_MS,
  random: () => number = Math.random
): number {
  const base = Math.max(1, Number(baseMs) || 1_000);
  if (failures <= 0) return Math.round(base * (0.9 + random() * 0.2));
  const exponential = base * 2 ** Math.min(failures, 6);
  const capped = Math.min(Math.max(base, maxMs), exponential);
  return Math.round(capped * (0.85 + random() * 0.3));
}

/** Compare a fetched bulletin with the relay's own signed manifest (test helper). */
export async function verifyOwnBulletin (
  row: BulletinRow,
  config: RelayConfig,
  certificate: RelayCertificate,
  relayPublicKey: string,
  verify = verifyPostingSignature
): Promise<boolean> {
  const manifest = JSON.parse(row.manifest_json) as unknown;
  const result = await verifyRelayBulletin(manifest, {
    certificate,
    certHash: await certificateHash(certificate),
    relayAccount: config.relayAccount,
    relayPublicKey,
    verify
  });
  if (!result.ok) return false;
  const parts = JSON.parse(row.parts_json) as Array<{ permlink: string; part: unknown; hash: string }>;
  const byPermlink = new Map(parts.map(part => [part.permlink, part.part]));
  const merged = await mergeVerifiedParts(result.bulletin!, async permlink => byPermlink.get(permlink) ?? null);
  return Boolean(merged);
}

export { canonicalJson, delegationMatchesCertificate, formatHbd, isHiveAccount, isHivePublicKey, parseRelayCertificate, sha256Hex };
