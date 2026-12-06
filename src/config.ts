// Configuration and secret loading.
//
// Non-secret configuration is JSON. The posting WIF, bundle passphrase and
// admin token come from the process environment or a 0600 file and are never
// written to config.json, logs or SQLite.

import { readFileSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { isPlainObject } from './crypto.js';
import { parseProductRef } from './payments.js';

export interface HiveNodesConfig {
  nodes: string[];
  timeoutMs: number;
  pollIntervalMs: number;
  confirmations: number;
  requireIrreversible: boolean;
  historyPages: number;
  historyLimit: number;
  allowInsecureLocalhost: boolean;
  chainId: string;
}

export interface RelayConfig {
  v: 1;
  id: string;
  blog: string;
  /**
   * The first configured product. Kept for configs and callers written before
   * multiple support levels; always equal to `products[0]`.
   */
  product: string;
  /** Every product this relay verifies. All share one container and one tier. */
  products: string[];
  container: string;
  relayAccount: string;
  bundleFile: string;
  dataDir: string;
  secretFile: string;
  hive: HiveNodesConfig;
  bulletin: { maxEntries: number; maxBytes: number; certificateCheckMs: number; v2: boolean; shardThreshold: number; allowStaleBundle: boolean };
  admin: { host: string; port: number; enabled: boolean };
  dryRun: boolean;
  portal: string;
}

export interface RelaySuiteConfig {
  v: 2;
  dataDir: string;
  secretFile: string;
  hive: HiveNodesConfig;
  bulletin: RelayConfig['bulletin'];
  admin: RelayConfig['admin'];
  dryRun: boolean;
  portal: string;
  /** How often the relay re-checks HP/RC and publishes a changed status. 0 disables it. */
  statusCheckMs: number;
  /** Relay account for an empty managed suite, before the first tenant. */
  relayAccount: string;
  relays: RelayConfig[];
}

export interface RelaySuiteSecrets {
  adminToken: string;
  postingWif: string;
  relays: Map<string, RelaySecrets>;
}

export interface RelaySecrets {
  postingWif: string;
  bundlePassphrase: string;
  adminToken: string;
}

export const DEFAULT_NODES = [
  'https://api.hive.blog',
  'https://api.deathwing.me',
  'https://api.openhive.network'
];

const MAINNET_CHAIN_ID = 'beeab0de00000000000000000000000000000000000000000000000000000000';
const WIF_RE = /^5[HJK][1-9A-HJ-NP-Za-km-z]{49}$/;
const TOKEN_RE = /^[A-Za-z0-9_-]{24,256}$/;
const HIVE_ACCOUNT_RE = /^[a-z][a-z0-9.-]{2,15}$/;
const PERMLINK_RE = /^[a-z0-9][a-z0-9._-]{0,255}$/;
const RELAY_ID_RE = /^[a-z0-9][a-z0-9._-]{0,31}$/;
const DEFAULT_STATUS_CHECK_MS = 15 * 60 * 1000;

function statusCheckInterval (value: unknown): number {
  if (Number(value) === 0) return 0;
  return positiveInt(value, DEFAULT_STATUS_CHECK_MS, 60 * 1000, 60 * 60 * 1000);
}

function positiveInt (value: unknown, fallback: number, min: number, max: number): number {
  const number = Number(value);
  if (!Number.isInteger(number) || number < min || number > max) return fallback;
  return number;
}

function boolean (value: unknown, fallback: boolean): boolean {
  return typeof value === 'boolean' ? value : fallback;
}

function stringValue (value: unknown, fallback = ''): string {
  return typeof value === 'string' ? value.trim() : fallback;
}

function validPortal (value: unknown): string {
  if (typeof value !== 'string' || !value.trim()) return '';
  try {
    const url = new URL(value.trim());
    if (url.protocol !== 'https:' || url.username || url.password) return '';
    return url.toString().replace(/\/$/, '');
  } catch {
    return '';
  }
}

function validNode (value: unknown, allowInsecureLocalhost: boolean): string | null {
  if (typeof value !== 'string' || !value.trim()) return null;
  try {
    const url = new URL(value.trim());
    if (url.username || url.password) return null;
    if (url.protocol === 'https:') return url.toString().replace(/\/$/, '');
    if (url.protocol === 'http:' && allowInsecureLocalhost &&
      (url.hostname === 'localhost' || url.hostname === '127.0.0.1' || url.hostname === '[::1]')) {
      return url.toString().replace(/\/$/, '');
    }
    return null;
  } catch {
    return null;
  }
}

/** Validate and normalize a config object. Throws with a safe, actionable message. */
export function normalizeConfig (raw: unknown, baseDir = process.cwd()): RelayConfig {
  if (!isPlainObject(raw)) throw new Error('The relay config must be a JSON object.');
  if (raw.v !== 1) throw new Error('Unsupported relay config version.');
  const blog = String(raw.blog || '').trim().toLowerCase();
  const id = String(raw.id || blog).trim().toLowerCase();
  if (!RELAY_ID_RE.test(id)) throw new Error('relay id must be 1-32 characters: a-z, 0-9, ., _ or -');
  if (!HIVE_ACCOUNT_RE.test(blog)) throw new Error('blog must be a valid Hive account.');
  const relayAccount = String(raw.relayAccount || raw.relay_account || '').trim().toLowerCase();
  if (!HIVE_ACCOUNT_RE.test(relayAccount)) throw new Error('relayAccount must be a valid Hive account.');
  if (blog === relayAccount) throw new Error('The relay account must be separate from the creator blog.');

  const configuredProducts: unknown[] = Array.isArray(raw.products)
    ? raw.products.filter(value => String(value || '').trim())
    : (typeof raw.products === 'string'
        ? raw.products.split(',').map(value => value.trim()).filter(Boolean)
        : []);
  const productValues = configuredProducts.length ? configuredProducts : [raw.product];
  const products: string[] = [];
  for (const value of productValues) {
    const productRef = parseProductRef(String(value || '').trim().toLowerCase());
    if (!productRef || productRef.author !== blog) throw new Error('product must be <blog>/<permlink>.');
    const ref = `${productRef.author}/${productRef.permlink}`;
    if (!products.includes(ref)) products.push(ref);
  }
  if (!products.length) throw new Error('product must be <blog>/<permlink>.');
  const container = String(raw.container || 'banksia-vault').trim().toLowerCase();
  if (!PERMLINK_RE.test(container)) throw new Error('container must be a valid permlink.');

  const dataDir = resolve(baseDir, stringValue(raw.dataDir, './data'));
  const bundleFile = resolve(baseDir, stringValue(raw.bundleFile || raw.bundle_file, './data/relay-bundle.json'));
  const secretFile = resolve(baseDir, stringValue(raw.secretFile || raw.secret_file, './data/secrets.env'));

  const hiveRaw = isPlainObject(raw.hive) ? raw.hive : {};
  const allowInsecureLocalhost = boolean(hiveRaw.allowInsecureLocalhost, false);
  const nodeList = Array.isArray(hiveRaw.nodes) ? hiveRaw.nodes : DEFAULT_NODES;
  const nodes = [...new Set(nodeList.map(node => validNode(node, allowInsecureLocalhost)).filter((node): node is string => Boolean(node)))];
  if (!nodes.length) throw new Error('At least one https Hive RPC node is required.');

  const adminRaw = isPlainObject(raw.admin) ? raw.admin : {};
  const bulletinRaw = isPlainObject(raw.bulletin) ? raw.bulletin : {};
  const host = stringValue(adminRaw.host, '127.0.0.1');
  if (host !== '127.0.0.1' && host !== '::1' && host !== 'localhost') {
    // Binding beyond loopback is deliberately an explicit, conspicuous choice.
    if (!/^[a-zA-Z0-9.:[\]-]+$/.test(host)) throw new Error('admin.host is invalid.');
  }

  return {
    v: 1,
    id,
    blog,
    product: products[0]!,
    products,
    container,
    relayAccount,
    bundleFile,
    dataDir,
    secretFile,
    hive: {
      nodes,
      timeoutMs: positiveInt(hiveRaw.timeoutMs, 10_000, 1_000, 120_000),
      pollIntervalMs: positiveInt(hiveRaw.pollIntervalMs, 5_000, 1_000, 3_600_000),
      confirmations: positiveInt(hiveRaw.confirmations, 1, 1, 10_000),
      requireIrreversible: boolean(hiveRaw.requireIrreversible ?? hiveRaw.require_irreversible, false),
      historyPages: positiveInt(hiveRaw.historyPages, 10, 1, 50),
      historyLimit: positiveInt(hiveRaw.historyLimit, 1_000, 1, 1_000),
      allowInsecureLocalhost,
      chainId: stringValue(hiveRaw.chainId, MAINNET_CHAIN_ID)
    },
    bulletin: {
      maxEntries: positiveInt(bulletinRaw.maxEntries, 300, 1, 300),
      maxBytes: positiveInt(bulletinRaw.maxBytes, 60_000, 1_000, 100_000),
      certificateCheckMs: positiveInt(bulletinRaw.certificateCheckMs, 60_000, 10_000, 3_600_000),
      v2: boolean(bulletinRaw.v2, true),
      shardThreshold: positiveInt(bulletinRaw.shardThreshold, 300, 1, 100_000),
      // A managed service can keep a creator-approved bundle until the creator
      // rotates it. The relay still warns in status, but does not pause.
      allowStaleBundle: boolean(bulletinRaw.allowStaleBundle, false)
    },
    admin: {
      host,
      port: positiveInt(adminRaw.port, 8787, 1, 65_535),
      enabled: boolean(adminRaw.enabled, true)
    },
    dryRun: boolean(raw.dryRun, false),
    portal: validPortal(raw.portal)
  };
}

/** Normalize a v1 single-relay config or a v2 multi-relay suite. */
export function normalizeSuiteConfig (raw: unknown, baseDir = process.cwd()): RelaySuiteConfig {
  if (!isPlainObject(raw)) throw new Error('The relay config must be a JSON object.');
  if (raw.v === 1) {
    const relay = normalizeConfig(raw, baseDir);
    return {
      v: 2,
      dataDir: relay.dataDir,
      secretFile: relay.secretFile,
      hive: relay.hive,
      bulletin: relay.bulletin,
      admin: relay.admin,
      dryRun: relay.dryRun,
      portal: relay.portal,
      statusCheckMs: statusCheckInterval(raw.statusCheckMs ?? raw.statusPublishMs),
      relayAccount: relay.relayAccount,
      relays: [relay]
    };
  }
  if (raw.v !== 2) throw new Error('Unsupported relay config version.');
  if (!Array.isArray(raw.relays)) {
    throw new Error('relays must be an array.');
  }
  const relays: RelayConfig[] = [];
  const ids = new Set<string>();
  const blogs = new Set<string>();
  for (const entry of raw.relays) {
    if (!isPlainObject(entry)) throw new Error('Every relays[] entry must be an object.');
    const id = String(entry.id || entry.blog || '').trim().toLowerCase();
    if (!RELAY_ID_RE.test(id)) throw new Error('relay id must be 1-32 characters: a-z, 0-9, ., _ or -');
    if (ids.has(id)) throw new Error(`Duplicate relay id: ${id}`);
    const merged = {
      ...raw,
      ...entry,
      v: 1,
      id,
      dataDir: raw.dataDir,
      admin: raw.admin,
      dryRun: raw.dryRun,
      hive: entry.hive ?? raw.hive,
      bulletin: entry.bulletin ?? raw.bulletin,
      secretFile: entry.secretFile || `data/secrets/${id}.env`,
      bundleFile: entry.bundleFile || `data/relays/${id}/bundle.json`
    };
    const relay = normalizeConfig(merged, baseDir);
    if (blogs.has(relay.blog)) throw new Error(`Duplicate blog in relays: ${relay.blog}`);
    blogs.add(relay.blog);
    ids.add(relay.id);
    relays.push(relay);
  }
  if (relays.length === 0) {
    // A managed host starts with no tenants and lets the upload worker add
    // them. Normalize the suite-level settings through a throwaway relay so
    // hive/admin defaults stay identical to a populated config.
    const emptyRelayAccount = String(raw.relayAccount || raw.relay_account || '').trim().toLowerCase();
    if (emptyRelayAccount && !HIVE_ACCOUNT_RE.test(emptyRelayAccount)) {
      throw new Error('The suite relayAccount must be a valid Hive account.');
    }
    const defaults = normalizeConfig({
      ...raw,
      v: 1,
      blog: 'relay-bootstrap',
      product: 'relay-bootstrap/relay',
      relayAccount: 'relay-node',
      container: 'banksia-vault',
      bundleFile: 'data/relay-bundle.json',
      secretFile: raw.secretFile,
      dataDir: raw.dataDir,
      admin: raw.admin,
      dryRun: raw.dryRun,
      hive: raw.hive,
      bulletin: raw.bulletin
    }, baseDir);
    return {
      v: 2,
      dataDir: defaults.dataDir,
      secretFile: resolve(baseDir, stringValue(raw.secretFile, './data/secrets.env')),
      hive: defaults.hive,
      bulletin: defaults.bulletin,
      admin: defaults.admin,
      dryRun: defaults.dryRun,
      portal: validPortal(raw.portal),
      statusCheckMs: statusCheckInterval(raw.statusCheckMs ?? raw.statusPublishMs),
      relayAccount: emptyRelayAccount,
      relays
    };
  }
  const first = relays[0]!;
  // A managed host may bootstrap with a provider relay account and later add
  // tenants that use their own relay accounts. Keep the suite-level account so
  // its public status snapshot keeps being maintained, and fall back to the
  // first tenant for an ordinary single-relay config.
  const declaredRelayAccount = String(raw.relayAccount || raw.relay_account || '').trim().toLowerCase();
  if (declaredRelayAccount && !HIVE_ACCOUNT_RE.test(declaredRelayAccount)) {
    throw new Error('The suite relayAccount must be a valid Hive account.');
  }
  if (declaredRelayAccount && blogs.has(declaredRelayAccount)) {
    throw new Error('The suite relayAccount must not be a creator blog.');
  }
  return {
    v: 2,
    dataDir: first.dataDir,
    secretFile: resolve(baseDir, stringValue(raw.secretFile, './data/secrets.env')),
    hive: first.hive,
    bulletin: first.bulletin,
    admin: first.admin,
    dryRun: first.dryRun,
    portal: validPortal(raw.portal) || first.portal,
    statusCheckMs: statusCheckInterval(raw.statusCheckMs ?? raw.statusPublishMs),
    relayAccount: declaredRelayAccount || first.relayAccount,
    relays
  };
}

export function loadConfigFile (path: string): RelayConfig {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new Error(`The relay config could not be read: ${(error as Error).message}`);
  }
  return normalizeConfig(raw, dirname(path));
}

export function loadSuiteConfigFile (path: string): RelaySuiteConfig {
  let raw: unknown;
  try {
    raw = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new Error(`The relay config could not be read: ${(error as Error).message}`);
  }
  return normalizeSuiteConfig(raw, dirname(path));
}

export function parseDotEnv (text: string): Record<string, string> {
  const values: Record<string, string> = {};
  for (const line of String(text || '').split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const match = trimmed.match(/^([A-Z0-9_]+)=(.*)$/);
    if (!match) continue;
    let value = match[2]!.trim();
    if ((value.startsWith('"') && value.endsWith('"')) || (value.startsWith("'") && value.endsWith("'"))) {
      value = value.slice(1, -1);
    }
    values[match[1]!] = value;
  }
  return values;
}

function readSecretFile (path: string): Record<string, string> {
  let stats;
  try {
    stats = statSync(path);
  } catch {
    return {};
  }
  if ((stats.mode & 0o077) !== 0) {
    throw new Error(`The secret file ${path} must be mode 0600 (no group/world access).`);
  }
  return parseDotEnv(readFileSync(path, 'utf8'));
}

export interface LoadSecretsOptions {
  env?: NodeJS.ProcessEnv;
  require?: boolean;
  adminEnabled?: boolean;
}

/** Load secrets from env first, then the 0600 secret file. */
export function loadSecrets (config: Pick<RelayConfig, 'secretFile'>, options: LoadSecretsOptions = {}): RelaySecrets {
  const env = options.env ?? process.env;
  let fileValues: Record<string, string> = {};
  try {
    fileValues = readSecretFile(config.secretFile);
  } catch (error) {
    // A container may receive secrets through env_file while the mounted file
    // is owned by a different host UID. Missing/unreadable files are fine only
    // when the environment supplies the required values; validation below still
    // fails closed if anything is missing.
    const code = (error as NodeJS.ErrnoException)?.code;
    if (options.require && code !== 'EACCES') throw error;
  }
  const postingWif = String(env.RELAY_POSTING_WIF || fileValues.RELAY_POSTING_WIF || '').trim();
  const bundlePassphrase = String(env.RELAY_BUNDLE_PASSPHRASE || fileValues.RELAY_BUNDLE_PASSPHRASE || '');
  const adminToken = String(env.RELAY_ADMIN_TOKEN || fileValues.RELAY_ADMIN_TOKEN || '').trim();
  if (options.require) {
    if (!WIF_RE.test(postingWif)) throw new Error('RELAY_POSTING_WIF is missing or not a WIF.');
    if (!bundlePassphrase) throw new Error('RELAY_BUNDLE_PASSPHRASE is missing.');
    if (options.adminEnabled !== false && !TOKEN_RE.test(adminToken)) {
      throw new Error('RELAY_ADMIN_TOKEN is missing or too short.');
    }
  }
  return { postingWif, bundlePassphrase, adminToken };
}

export function hasRequiredSecrets (secrets: RelaySecrets, adminEnabled = true): boolean {
  return WIF_RE.test(secrets.postingWif) &&
    Boolean(secrets.bundlePassphrase) &&
    (!adminEnabled || TOKEN_RE.test(secrets.adminToken));
}

export function validateAdminToken (token: string): boolean {
  return TOKEN_RE.test(String(token || '').trim());
}

/** Load the shared admin token plus one secret set per relay. */
export function loadSuiteSecrets (suite: RelaySuiteConfig, options: LoadSecretsOptions = {}): RelaySuiteSecrets {
  const env = options.env ?? process.env;
  const suiteSecrets = loadSecrets({ secretFile: suite.secretFile }, {
    env,
    require: false,
    adminEnabled: false
  });
  const multi = suite.relays.length > 1;
  const relays = new Map<string, RelaySecrets>();
  for (const relay of suite.relays) {
    // Generic process env can only unambiguously serve a single relay; a suite
    // reads each relay's own 0600 secret file instead.
    const relaySecrets = loadSecrets(relay, {
      env: multi ? {} : env,
      require: options.require,
      adminEnabled: false
    });
    relays.set(relay.id, { ...relaySecrets, adminToken: suiteSecrets.adminToken });
  }
  if (options.require) {
    if (suite.admin.enabled && !TOKEN_RE.test(suiteSecrets.adminToken)) {
      throw new Error('RELAY_ADMIN_TOKEN is missing or too short.');
    }
    for (const [id, secrets] of relays) {
      if (!WIF_RE.test(secrets.postingWif)) throw new Error(`Relay ${id}: RELAY_POSTING_WIF is missing or not a WIF.`);
      if (!secrets.bundlePassphrase) throw new Error(`Relay ${id}: RELAY_BUNDLE_PASSPHRASE is missing.`);
    }
  }
  return { adminToken: suiteSecrets.adminToken, postingWif: suiteSecrets.postingWif, relays };
}

export { MAINNET_CHAIN_ID, WIF_RE, TOKEN_RE };
