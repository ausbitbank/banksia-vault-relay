// Durable SQLite state.
//
// Node's built-in `node:sqlite` is used instead of a native addon: there is no
// node-gyp/prebuild step in the Docker image, the same database file works on
// Node 22/24, and the repository layer keeps SQL out of the relay logic.
// WAL, busy timeout and synchronous=NORMAL are set per connection.

import { chmodSync, existsSync, mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { bulletinPermlink } from './bulletin.js';

export type GrantState = 'pending' | 'queued' | 'granted' | 'failed';
export type BulletinState = 'signed' | 'publishing' | 'published' | 'failed';
export type OutboxState = 'pending' | 'done' | 'failed';

export interface GrantRow {
  txid: string;
  blog: string;
  reader_key: string;
  sub: string;
  period: string;
  seq: number | null;
  state: GrantState;
  expires: string;
  payment_json: string;
  bulletin_id: number | null;
  created_at: string;
  updated_at: string;
}

export interface BulletinRow {
  id: number;
  blog: string;
  period: string;
  seq: number;
  state: BulletinState;
  manifest_json: string;
  /** Permlink actually used for the manifest; stable across in-place reuse. */
  manifest_permlink: string;
  parts_json: string;
  ring_id: string;
  error: string;
  created_at: string;
  updated_at: string;
  published_at: string | null;
}

export interface OutboxRow {
  id: number;
  bulletin_id: number;
  kind: 'manifest' | 'part';
  permlink: string;
  body_json: string;
  state: OutboxState;
  attempts: number;
  last_error: string;
  created_at: string;
  updated_at: string;
}

export interface ReaderRow {
  reader_key: string;
  expires: string;
}

export interface ReaderGrantRow {
  account: string;
  reader_key: string;
  expires: string;
  tiers_json: string;
  payment_json: string;
}

export interface NewGrant {
  txid: string;
  blog: string;
  account?: string;
  readerKey: string;
  sub: string;
  period: string;
  expires: string;
  payment: unknown;
  /** Entitlement tiers this purchase unlocks, including the purchased tier. */
  tiers?: string[];
}

export interface GiftRow {
  txid: string;
  blog: string;
  account: string;
  sub: string;
  period: string;
  expires: string;
  payment_json: string;
  tiers_json: string;
  state: 'pending' | 'issued' | 'expired';
  created_at: string;
  updated_at: string;
}

export interface NewGiftPayment {
  txid: string;
  blog: string;
  account: string;
  sub: string;
  period: string;
  expires: string;
  payment: unknown;
  tiers?: string[];
}

export interface NewBulletin {
  blog: string;
  period: string;
  seq: number;
  manifest: unknown;
  /** Reused manifest permlink; defaults to the seq-derived permlink. */
  manifestPermlink?: string;
  ringId?: string;
  parts: Array<{ permlink: string; hash: string; entries: number; part: unknown }>;
  shards?: Array<{
    index: number;
    rev: number;
    hash: string;
    permlink: string;
    object?: unknown;
  }>;
  ops: Array<{ kind: 'manifest' | 'part'; permlink: string; body: unknown }>;
}

export interface ShardRow {
  blog: string;
  period: string;
  shard: number;
  rev: number;
  hash: string;
  permlink: string;
  object_json: string;
  ring_id: string;
  updated_at: string;
}

export class RelayDatabase {
  readonly db: DatabaseSync;

  constructor (path: string) {
    if (path !== ':memory:') mkdirSync(dirname(path), { recursive: true });
    this.db = new DatabaseSync(path);
    this.db.exec(`
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = NORMAL;
      PRAGMA foreign_keys = ON;
      PRAGMA busy_timeout = 5000;
      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS grants (
        txid TEXT PRIMARY KEY,
        blog TEXT NOT NULL,
        reader_key TEXT NOT NULL,
        sub TEXT NOT NULL,
        period TEXT NOT NULL,
        seq INTEGER,
        state TEXT NOT NULL CHECK (state IN ('pending','queued','granted','failed')),
        expires TEXT NOT NULL,
        payment_json TEXT NOT NULL,
        tiers_json TEXT NOT NULL DEFAULT '',
        bulletin_id INTEGER,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_grants_blog_reader ON grants(blog, reader_key);
      CREATE INDEX IF NOT EXISTS idx_grants_period_seq ON grants(period, seq);
      CREATE INDEX IF NOT EXISTS idx_grants_state_created ON grants(state, created_at);
      CREATE INDEX IF NOT EXISTS idx_grants_blog_state_created ON grants(blog, state, created_at);
      CREATE INDEX IF NOT EXISTS idx_grants_blog_state_expires ON grants(blog, state, expires);
      CREATE TABLE IF NOT EXISTS gift_payments (
        txid TEXT PRIMARY KEY,
        blog TEXT NOT NULL,
        account TEXT NOT NULL,
        sub TEXT NOT NULL,
        period TEXT NOT NULL,
        expires TEXT NOT NULL,
        payment_json TEXT NOT NULL,
        tiers_json TEXT NOT NULL DEFAULT '',
        state TEXT NOT NULL CHECK (state IN ('pending','issued','expired')),
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_gift_payments_blog_state ON gift_payments(blog, state, expires);
      CREATE TABLE IF NOT EXISTS bulletins (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        blog TEXT NOT NULL,
        period TEXT NOT NULL,
        seq INTEGER NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('signed','publishing','published','failed')),
        manifest_json TEXT NOT NULL,
        manifest_permlink TEXT NOT NULL DEFAULT '',
        parts_json TEXT NOT NULL,
        error TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        published_at TEXT,
        UNIQUE (blog, period, seq)
      );
      CREATE INDEX IF NOT EXISTS idx_bulletins_state ON bulletins(state, id);
      CREATE INDEX IF NOT EXISTS idx_bulletins_blog_state ON bulletins(blog, state, id);
      CREATE TABLE IF NOT EXISTS outbox (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        bulletin_id INTEGER NOT NULL REFERENCES bulletins(id),
        kind TEXT NOT NULL CHECK (kind IN ('manifest','part')),
        permlink TEXT NOT NULL,
        body_json TEXT NOT NULL,
        state TEXT NOT NULL CHECK (state IN ('pending','done','failed')),
        attempts INTEGER NOT NULL DEFAULT 0,
        last_error TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        UNIQUE (bulletin_id, permlink)
      );
      CREATE INDEX IF NOT EXISTS idx_outbox_state ON outbox(state, id);
      CREATE TABLE IF NOT EXISTS certificates (
        blog TEXT PRIMARY KEY,
        cert_json TEXT NOT NULL,
        hash TEXT NOT NULL,
        checked_at TEXT NOT NULL,
        valid INTEGER NOT NULL,
        reason TEXT NOT NULL DEFAULT ''
      );
      CREATE TABLE IF NOT EXISTS shards (
        blog TEXT NOT NULL,
        period TEXT NOT NULL,
        shard INTEGER NOT NULL,
        rev INTEGER NOT NULL,
        hash TEXT NOT NULL,
        permlink TEXT NOT NULL,
        object_json TEXT NOT NULL,
        ring_id TEXT NOT NULL DEFAULT '',
        updated_at TEXT NOT NULL,
        PRIMARY KEY (blog, period, shard)
      );
      CREATE INDEX IF NOT EXISTS idx_shards_period ON shards(blog, period);
    `);
    this.ensureColumn('grants', 'account', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('grants', 'tiers_json', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('gift_payments', 'tiers_json', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('bulletins', 'ring_id', "TEXT NOT NULL DEFAULT ''");
    this.ensureColumn('bulletins', 'manifest_permlink', "TEXT NOT NULL DEFAULT ''");
  }

  private ensureColumn (table: string, column: string, definition: string): void {
    const columns = this.db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name?: string }>;
    if (!columns.some(item => item.name === column)) {
      this.db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`);
    }
  }

  close (): void {
    this.db.close();
  }

  /** Consistent online backup using SQLite VACUUM INTO. Refuses to overwrite. */
  backupTo (target: string): void {
    if (existsSync(target)) throw new Error(`The backup target already exists: ${target}`);
    mkdirSync(dirname(target), { recursive: true, mode: 0o700 });
    this.db.prepare('VACUUM INTO ?').run(target);
    try { chmodSync(target, 0o600); } catch { /* best effort */ }
  }

  private transaction<T> (fn: () => T): T {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (error) {
      try { this.db.exec('ROLLBACK'); } catch { /* ignore */ }
      throw error;
    }
  }

  getMeta (key: string): string | null {
    const row = this.db.prepare('SELECT value FROM meta WHERE key = ?').get(key) as { value?: string } | undefined;
    return row?.value ?? null;
  }

  setMeta (key: string, value: string): void {
    this.db.prepare('INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value')
      .run(key, value);
  }

  /** Returns false for a replay. The txid primary key is the replay guard. */
  insertGrant (grant: NewGrant, now = new Date()): boolean {
    const stamp = now.toISOString();
    const result = this.db.prepare(`
      INSERT OR IGNORE INTO grants
        (txid, blog, account, reader_key, sub, period, seq, state, expires, payment_json, tiers_json, bulletin_id, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, NULL, 'pending', ?, ?, ?, NULL, ?, ?)
    `).run(
      grant.txid,
      grant.blog,
      grant.account || '',
      grant.readerKey,
      grant.sub,
      grant.period,
      grant.expires,
      JSON.stringify(grant.payment),
      JSON.stringify(Array.isArray(grant.tiers) ? grant.tiers : []),
      stamp,
      stamp
    ) as { changes: number };
    return Number(result.changes) > 0;
  }

  knownTxids (blog: string): Set<string> {
    const rows = this.db.prepare(`
      SELECT txid FROM grants WHERE blog = ?
      UNION
      SELECT txid FROM gift_payments WHERE blog = ?
    `).all(blog, blog) as Array<{ txid: string }>;
    return new Set(rows.map(row => row.txid));
  }

  /** Point lookup for a payment that is already granted or queued as a gift. */
  hasTxid (txid: string): boolean {
    return Boolean(this.db.prepare(`
      SELECT 1 AS found FROM grants WHERE txid = ?
      UNION ALL
      SELECT 1 AS found FROM gift_payments WHERE txid = ?
      LIMIT 1
    `).get(txid, txid));
  }

  /**
   * Record a gift payment. A recipient may not have registered a reader key
   * yet, so the payment is held until a device appears or the grant expires.
   */
  insertGiftPayment (gift: NewGiftPayment, now = new Date()): boolean {
    const stamp = now.toISOString();
    const result = this.db.prepare(`
      INSERT OR IGNORE INTO gift_payments
        (txid, blog, account, sub, period, expires, payment_json, tiers_json, state, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?)
    `).run(
      gift.txid,
      gift.blog,
      gift.account,
      gift.sub,
      gift.period,
      gift.expires,
      JSON.stringify(gift.payment),
      JSON.stringify(Array.isArray(gift.tiers) ? gift.tiers : []),
      stamp,
      stamp
    ) as { changes: number };
    return Number(result.changes) > 0;
  }

  pendingGiftPayments (blog: string, nowIso: string): GiftRow[] {
    return this.db.prepare(`
      SELECT * FROM gift_payments
      WHERE blog = ? AND state = 'pending' AND expires > ?
      ORDER BY created_at, txid
    `).all(blog, nowIso) as unknown as GiftRow[];
  }

  expireGiftPayments (blog: string, nowIso: string): number {
    const result = this.db.prepare(`
      UPDATE gift_payments SET state = 'expired', updated_at = ?
      WHERE blog = ? AND state = 'pending' AND expires <= ?
    `).run(nowIso, blog, nowIso) as { changes: number };
    return Number(result.changes) || 0;
  }

  markGiftIssued (txid: string, now = new Date()): void {
    this.db.prepare(`
      UPDATE gift_payments SET state = 'issued', updated_at = ?
      WHERE txid = ? AND state = 'pending'
    `).run(now.toISOString(), txid);
  }

  pendingGrants (blog: string): GrantRow[] {
    return this.db.prepare("SELECT * FROM grants WHERE blog = ? AND state = 'pending' ORDER BY created_at, txid")
      .all(blog) as unknown as GrantRow[];
  }

  /** Retire pending grants whose access window already elapsed. */
  expirePendingGrants (blog: string, nowIso: string): number {
    const result = this.db.prepare(`
      UPDATE grants SET state = 'failed', updated_at = ?
      WHERE blog = ? AND state = 'pending' AND expires <= ?
    `).run(nowIso, blog, nowIso) as { changes: number };
    return Number(result.changes) || 0;
  }

  /** One row per reader key, newest (latest expiry) wins. */
  activeReaders (blog: string, nowIso: string): ReaderRow[] {
    return this.db.prepare(`
      SELECT reader_key, MAX(expires) AS expires
      FROM grants
      WHERE blog = ? AND state IN ('pending','queued','granted') AND expires > ?
      GROUP BY reader_key
      ORDER BY reader_key
    `).all(blog, nowIso) as unknown as ReaderRow[];
  }

  /** One row per reader key with its subscriber account and latest expiry. */
  activeReaderAccounts (blog: string, nowIso: string): Array<{ account: string; reader_key: string; expires: string }> {
    return this.db.prepare(`
      SELECT account, reader_key, MAX(expires) AS expires
      FROM grants
      WHERE blog = ? AND state IN ('pending','queued','granted') AND expires > ?
      GROUP BY account, reader_key
      ORDER BY account, reader_key
    `).all(blog, nowIso) as unknown as Array<{ account: string; reader_key: string; expires: string }>;
  }

  /** Active grants with the tier set each purchase unlocks. */
  activeReaderGrants (blog: string, nowIso: string): ReaderGrantRow[] {
    return this.db.prepare(`
      SELECT account, reader_key, expires, tiers_json, payment_json
      FROM grants
      WHERE blog = ? AND state IN ('pending','queued','granted') AND expires > ?
      ORDER BY reader_key, expires
    `).all(blog, nowIso) as unknown as ReaderGrantRow[];
  }

  /** Active subscriber accounts and their newest expiry. */
  activeSubscribers (blog: string, nowIso: string): Array<{ account: string; expires: string }> {
    return this.db.prepare(`
      SELECT account, MAX(expires) AS expires
      FROM grants
      WHERE blog = ? AND account != '' AND state IN ('pending','queued','granted') AND expires > ?
      GROUP BY account
      ORDER BY account
    `).all(blog, nowIso) as unknown as Array<{ account: string; expires: string }>;
  }

  latestBulletin (blog: string, period: string): BulletinRow | null {
    const row = this.db.prepare('SELECT * FROM bulletins WHERE blog = ? AND period = ? ORDER BY id DESC LIMIT 1')
      .get(blog, period) as unknown as BulletinRow | undefined;
    return row ?? null;
  }

  getShards (blog: string, period: string): ShardRow[] {
    return this.db.prepare('SELECT * FROM shards WHERE blog = ? AND period = ? ORDER BY shard')
      .all(blog, period) as unknown as ShardRow[];
  }

  maxSeq (blog: string, period: string): number {
    const row = this.db.prepare('SELECT MAX(seq) AS seq FROM bulletins WHERE blog = ? AND period = ?')
      .get(blog, period) as { seq?: number | null } | undefined;
    return Number(row?.seq || 0);
  }

  unfinishedBulletin (blog: string): BulletinRow | null {
    const row = this.db.prepare("SELECT * FROM bulletins WHERE blog = ? AND state IN ('signed','publishing') ORDER BY id LIMIT 1")
      .get(blog) as unknown as BulletinRow | undefined;
    return row ?? null;
  }

  /**
   * Persist a signed bulletin and its outbox atomically, then queue the pending
   * grants. If this throws, no chain write happens.
   */
  createBulletin (input: NewBulletin, now = new Date()): number {
    const stamp = now.toISOString();
    return this.transaction(() => {
      const manifestPermlink = input.manifestPermlink || bulletinPermlink(input.period, input.seq);
      const result = this.db.prepare(`
        INSERT INTO bulletins (blog, period, seq, state, manifest_json, manifest_permlink, parts_json, ring_id, error, created_at, updated_at, published_at)
        VALUES (?, ?, ?, 'signed', ?, ?, ?, ?, '', ?, ?, NULL)
      `).run(
        input.blog,
        input.period,
        input.seq,
        JSON.stringify(input.manifest),
        manifestPermlink,
        JSON.stringify(input.parts),
        input.ringId || '',
        stamp,
        stamp
      ) as { lastInsertRowid: number | bigint };
      const bulletinId = Number(result.lastInsertRowid);
      for (const op of input.ops) {
        this.db.prepare(`
          INSERT INTO outbox (bulletin_id, kind, permlink, body_json, state, attempts, last_error, created_at, updated_at)
          VALUES (?, ?, ?, ?, 'pending', 0, '', ?, ?)
        `).run(bulletinId, op.kind, op.permlink, JSON.stringify(op.body), stamp, stamp);
      }
      for (const shard of input.shards || []) {
        this.db.prepare(`
          INSERT INTO shards (blog, period, shard, rev, hash, permlink, object_json, ring_id, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(blog, period, shard) DO UPDATE SET
            rev = excluded.rev, hash = excluded.hash, permlink = excluded.permlink,
            object_json = CASE WHEN excluded.object_json = '' THEN shards.object_json ELSE excluded.object_json END,
            ring_id = excluded.ring_id, updated_at = excluded.updated_at
        `).run(
          input.blog,
          input.period,
          shard.index,
          shard.rev,
          shard.hash,
          shard.permlink,
          shard.object === undefined ? '' : JSON.stringify(shard.object),
          input.ringId || '',
          stamp
        );
      }
      // Queue every pending grant for this blog, not only rows inserted under
      // the current bundle period. A payment verified just before a bundle
      // rotation must still ride the next bulletin instead of staying pending
      // forever and forcing a duplicate bulletin every cycle.
      this.db.prepare(`
        UPDATE grants SET state = 'queued', bulletin_id = ?, seq = ?, period = ?, updated_at = ?
        WHERE blog = ? AND state = 'pending' AND expires > ?
      `).run(bulletinId, input.seq, input.period, stamp, input.blog, stamp);
      return bulletinId;
    });
  }

  outboxForBulletin (bulletinId: number): OutboxRow[] {
    return this.db.prepare('SELECT * FROM outbox WHERE bulletin_id = ? ORDER BY id')
      .all(bulletinId) as unknown as OutboxRow[];
  }

  pendingOutbox (bulletinId: number): OutboxRow[] {
    return this.db.prepare("SELECT * FROM outbox WHERE bulletin_id = ? AND state = 'pending' ORDER BY id")
      .all(bulletinId) as unknown as OutboxRow[];
  }

  markBulletinPublishing (bulletinId: number, now = new Date()): void {
    this.db.prepare("UPDATE bulletins SET state = 'publishing', updated_at = ? WHERE id = ? AND state = 'signed'")
      .run(now.toISOString(), bulletinId);
  }

  markOutboxDone (id: number, now = new Date()): void {
    this.db.prepare("UPDATE outbox SET state = 'done', attempts = attempts + 1, last_error = '', updated_at = ? WHERE id = ?")
      .run(now.toISOString(), id);
  }

  markOutboxFailed (id: number, error: string, now = new Date()): void {
    this.db.prepare("UPDATE outbox SET state = 'failed', attempts = attempts + 1, last_error = ?, updated_at = ? WHERE id = ?")
      .run(String(error).slice(0, 500), now.toISOString(), id);
  }

  resetOutboxRetry (id: number, error: string, now = new Date()): void {
    this.db.prepare("UPDATE outbox SET attempts = attempts + 1, last_error = ?, updated_at = ? WHERE id = ?")
      .run(String(error).slice(0, 500), now.toISOString(), id);
  }

  markBulletinPublished (bulletinId: number, now = new Date()): void {
    const stamp = now.toISOString();
    this.transaction(() => {
      this.db.prepare("UPDATE bulletins SET state = 'published', published_at = ?, updated_at = ? WHERE id = ?")
        .run(stamp, stamp, bulletinId);
      this.db.prepare("UPDATE grants SET state = 'granted', updated_at = ? WHERE bulletin_id = ? AND state = 'queued'")
        .run(stamp, bulletinId);
    });
  }

  markBulletinFailed (bulletinId: number, error: string, now = new Date()): void {
    this.db.prepare("UPDATE bulletins SET state = 'failed', error = ?, updated_at = ? WHERE id = ?")
      .run(String(error).slice(0, 1_000), now.toISOString(), bulletinId);
  }

  /**
   * Abandon an unfinished bulletin and put its grants back in the pending
   * queue. Used when a bundle period rotates before an in-flight bulletin is
   * broadcast: the old manifest was sealed with the old ring and must be
   * replaced, not published.
   */
  failAndRequeueBulletin (bulletinId: number, error: string, now = new Date()): void {
    const stamp = now.toISOString();
    const message = String(error).slice(0, 1_000);
    this.transaction(() => {
      this.db.prepare(`
        UPDATE bulletins SET state = 'failed', error = ?, updated_at = ?
        WHERE id = ? AND state IN ('signed','publishing')
      `).run(message, stamp, bulletinId);
      this.db.prepare(`
        UPDATE grants SET state = 'pending', bulletin_id = NULL, seq = NULL, updated_at = ?
        WHERE bulletin_id = ? AND state = 'queued'
      `).run(stamp, bulletinId);
      this.db.prepare(`
        UPDATE outbox SET state = 'failed', last_error = ?, updated_at = ?
        WHERE bulletin_id = ? AND state = 'pending'
      `).run(message, stamp, bulletinId);
    });
  }

  getBulletin (id: number): BulletinRow | null {
    return (this.db.prepare('SELECT * FROM bulletins WHERE id = ?').get(id) as unknown as BulletinRow | undefined) ?? null;
  }

  getCertificate (blog: string): { cert: unknown; hash: string; checkedAt: string; valid: boolean; reason: string } | null {
    const row = this.db.prepare('SELECT cert_json, hash, checked_at, valid, reason FROM certificates WHERE blog = ?')
      .get(blog) as { cert_json?: string; hash?: string; checked_at?: string; valid?: number; reason?: string } | undefined;
    if (!row) return null;
    let cert: unknown = null;
    try { cert = JSON.parse(row.cert_json || 'null'); } catch { cert = null; }
    return {
      cert,
      hash: row.hash || '',
      checkedAt: row.checked_at || '',
      valid: Boolean(row.valid),
      reason: row.reason || ''
    };
  }

  cacheCertificate (blog: string, cert: unknown, hash: string, valid: boolean, reason: string, now = new Date()): void {
    this.db.prepare(`
      INSERT INTO certificates (blog, cert_json, hash, checked_at, valid, reason)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(blog) DO UPDATE SET cert_json = excluded.cert_json, hash = excluded.hash,
        checked_at = excluded.checked_at, valid = excluded.valid, reason = excluded.reason
    `).run(blog, JSON.stringify(cert), hash, now.toISOString(), valid ? 1 : 0, reason);
  }

  statusCounts (blog: string): {
    pendingGrants: number;
    queuedGrants: number;
    grantedGrants: number;
    failedGrants: number;
    pendingOutbox: number;
    lastBulletin: BulletinRow | null;
  } {
    const count = (sql: string): number => {
      const row = this.db.prepare(sql).get(blog) as { n?: number } | undefined;
      return Number(row?.n || 0);
    };
    const lastBulletin = this.db.prepare('SELECT * FROM bulletins WHERE blog = ? ORDER BY id DESC LIMIT 1')
      .get(blog) as unknown as BulletinRow | undefined;
    return {
      pendingGrants: count("SELECT COUNT(*) AS n FROM grants WHERE blog = ? AND state = 'pending'"),
      queuedGrants: count("SELECT COUNT(*) AS n FROM grants WHERE blog = ? AND state = 'queued'"),
      grantedGrants: count("SELECT COUNT(*) AS n FROM grants WHERE blog = ? AND state = 'granted'"),
      failedGrants: count("SELECT COUNT(*) AS n FROM grants WHERE blog = ? AND state = 'failed'"),
      pendingOutbox: count(`
        SELECT COUNT(*) AS n FROM outbox o JOIN bulletins b ON b.id = o.bulletin_id
        WHERE b.blog = ? AND o.state = 'pending'
      `),
      lastBulletin: lastBulletin ?? null
    };
  }

  replayAllTxids (): Set<string> {
    const rows = this.db.prepare('SELECT txid FROM grants').all() as Array<{ txid: string }>;
    return new Set(rows.map(row => row.txid));
  }
}
