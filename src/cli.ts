#!/usr/bin/env node
// Command line entry point: init, doctor, run, status.

import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { stdin, stdout } from 'node:process';
import { fileURLToPath } from 'node:url';
import {
  DEFAULT_NODES,
  loadSuiteConfigFile,
  loadSuiteSecrets,
  normalizeConfig,
  normalizeSuiteConfig,
  validateAdminToken,
  type RelayConfig,
  type RelaySuiteConfig,
  type RelaySecrets
} from './config.js';
import { createRelayBundle, openRelayBundle } from './bundle.js';
import { RelayDatabase } from './db.js';
import { runDoctor, runSuiteDoctor } from './doctor.js';
import { HiveClient } from './hive.js';
import { Logger } from './logger.js';
import { Relay } from './relay.js';
import { startAdminServer } from './server.js';
import { publicKeyForWif } from './signing.js';
import { buildStatusPayload, publishStatusIfChanged, readRelayCapacity } from './status.js';
import { currentPeriod } from './payments.js';
import { VERSION } from './server.js';
import { base64UrlEncode, randomBytes } from './crypto.js';

interface ParsedArgs {
  command: string;
  positionals: string[];
  flags: Map<string, string | true>;
  /** Every value supplied for a flag, in order. */
  multiFlags: Map<string, string[]>;
}

function parseArgs (argv: string[]): ParsedArgs {
  const [command = 'help', ...rest] = argv;
  const positionals: string[] = [];
  const flags = new Map<string, string | true>();
  const multiFlags = new Map<string, string[]>();
  const record = (key: string, value: string): void => {
    const values = multiFlags.get(key) ?? [];
    values.push(value);
    multiFlags.set(key, values);
  };
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
    if (!arg.startsWith('--')) {
      positionals.push(arg);
      continue;
    }
    const eq = arg.indexOf('=');
    if (eq > 2) {
      flags.set(arg.slice(2, eq), arg.slice(eq + 1));
      record(arg.slice(2, eq), arg.slice(eq + 1));
      continue;
    }
    const key = arg.slice(2);
    const next = rest[i + 1];
    if (next && !next.startsWith('--')) {
      flags.set(key, next);
      record(key, next);
      i++;
    } else {
      flags.set(key, true);
    }
  }
  return { command, positionals, flags, multiFlags };
}

function flag (args: ParsedArgs, name: string): string | undefined {
  const value = args.flags.get(name);
  return typeof value === 'string' ? value : undefined;
}

function boolFlag (args: ParsedArgs, name: string): boolean {
  return args.flags.has(name);
}

/** Repeatable `--product` plus a comma-separated `--products`, deduplicated. */
function productFlags (args: ParsedArgs): string[] {
  const values = [...(args.multiFlags.get('product') || [])];
  const plural = flag(args, 'products');
  if (plural) values.push(...plural.split(','));
  const products: string[] = [];
  for (const value of values) {
    const ref = String(value || '').trim().toLowerCase();
    if (ref && !products.includes(ref)) products.push(ref);
  }
  return products;
}

function configPath (args: ParsedArgs): string {
  return resolve(process.cwd(), flag(args, 'config') || 'relay.config.json');
}

function usage (): string {
  return `banksia-vault-relay v${VERSION}

Usage:
  banksia-vault-relay bootstrap [options]
  banksia-vault-relay init [options]
  banksia-vault-relay add [options]
  banksia-vault-relay list [--config <path>]
  banksia-vault-relay doctor [--config <path>]
  banksia-vault-relay run [--config <path>] [--dry-run]
  banksia-vault-relay status [--config <path>]
  banksia-vault-relay cleanup [--config <path>]
  banksia-vault-relay backup [--config <path>] [--to <path>]

Bootstrap options (managed hosts: start with no tenants):
  --relay-account <account>   dedicated relay Hive account
  --portal-url <url>          public upload portal (required to run)
  --nodes <url,url>           comma-separated https Hive RPC nodes
  --poll-ms <number>          polling interval (default 5000)
  --confirmations <number>    block depth before granting (default 1)
  --require-irreversible      also wait for the last irreversible block
  --require-current-bundle    pause when the bundle period rolls over
                              (default: keep using a creator-approved bundle)
  --admin-port <number>       admin port (default 8787)
  --admin-host <host>         admin bind host (default 127.0.0.1)
  --force                     overwrite an existing config

Init options:
  --blog <account>            creator blog account
  --product <author/permlink> membership product post; repeat for levels
  --products <a/b,c/d>        comma-separated products (alternative to repeat)
  --container <permlink>      shared hidden grant container (default banksia-vault)
  --relay-account <account>   dedicated relay Hive account
  --bundle <path>             creator-exported encrypted relay bundle
  --portal-url <url>          public upload portal (required to run)
  --nodes <url,url>           comma-separated https Hive RPC nodes
  --poll-ms <number>          polling interval (default 5000)
  --confirmations <number>    block depth before granting (default 1)
  --require-irreversible      also wait for the last irreversible block
                              (slower; Hive's LIB trails the head by ~20 blocks)
  --admin-port <number>       admin port (default 8787)
  --admin-host <host>         admin bind host (default 127.0.0.1)
  --allow-stale-bundle        keep using a bundle after its period changes
                              (recommended for managed hosts; rotation stays manual)
  --force                     overwrite an existing config

Add options (adds a blog/relay pair to an existing setup):
  --id <slug>                 stable relay id (default: blog slug)
  --blog <account>            creator blog account
  --product <author/permlink> membership product post; repeat for levels
  --products <a/b,c/d>        comma-separated products (alternative to repeat)
  --container <permlink>      shared hidden grant container (default banksia-vault)
  --relay-account <account>   dedicated relay Hive account
  --bundle <path>             creator-exported encrypted relay bundle

Secrets are read from RELAY_POSTING_WIF, RELAY_BUNDLE_PASSPHRASE and
RELAY_ADMIN_TOKEN, or from the 0600 secret file written by init.
`;
}

function requireInteractive (label: string): boolean {
  if (!stdin.isTTY) throw new Error(`${label} is required in non-interactive mode.`);
  return true;
}

async function ask (rl: ReturnType<typeof createInterface>, question: string, fallback = ''): Promise<string> {
  const suffix = fallback ? ` [${fallback}]` : '';
  const answer = (await rl.question(`${question}${suffix}: `)).trim();
  return answer || fallback;
}

async function askSecret (rl: ReturnType<typeof createInterface>, question: string, envValue: string): Promise<string> {
  if (envValue) return envValue;
  requireInteractive(question);
  process.stderr.write('(input is visible; prefer the environment variable for production)\n');
  const answer = (await rl.question(`${question}: `)).trim();
  return answer;
}

function token (): string {
  return base64UrlEncode(randomBytes(32));
}

function suiteToRaw (suite: RelaySuiteConfig, baseDir: string): Record<string, unknown> {
  return {
    v: 2,
    dataDir: relative(baseDir, suite.dataDir) || 'data',
    secretFile: relative(baseDir, suite.secretFile) || 'data/secrets.env',
    hive: suite.hive,
    bulletin: suite.bulletin,
    admin: suite.admin,
    dryRun: suite.dryRun,
    relays: suite.relays.map(relay => ({
      id: relay.id,
      blog: relay.blog,
      product: relay.product,
      products: relay.products,
      container: relay.container,
      relayAccount: relay.relayAccount,
      bundleFile: relative(baseDir, relay.bundleFile),
      secretFile: relative(baseDir, relay.secretFile),
      hive: relay.hive,
      bulletin: relay.bulletin
    })),
    portal: suite.portal,
    statusCheckMs: suite.statusCheckMs,
    relayAccount: suite.relayAccount
  };
}

function relayId (value: string): string {
  return String(value || '').toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^[._-]+|[._-]+$/g, '').slice(0, 32) || 'relay';
}

function writePrivateFile (path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content, { encoding: 'utf8', mode: 0o600 });
  try { chmodSync(path, 0o600); } catch { /* best effort */ }
}

async function listCommand (args: ParsedArgs): Promise<number> {
  const path = configPath(args);
  const suite = loadSuiteConfigFile(path);
  const baseDir = dirname(path);
  process.stdout.write(`Relay suite: ${suite.relays.length} blog${suite.relays.length === 1 ? '' : 's'}\n`);
  for (const relay of suite.relays) {
    process.stdout.write(
      `- ${relay.id}: @${relay.blog} -> @${relay.relayAccount} | ${relay.products.join(', ')} | ` +
      `bundle ${relative(baseDir, relay.bundleFile)} | secrets ${relative(baseDir, relay.secretFile)}\n`
    );
  }
  return 0;
}

async function addCommand (args: ParsedArgs): Promise<number> {
  const target = configPath(args);
  if (!existsSync(target)) throw new Error(`${target} does not exist; run init first.`);
  const baseDir = dirname(target);
  const suite = loadSuiteConfigFile(target);
  const rl = createInterface({ input: stdin, output: stdout });
  try {
    const blog = (flag(args, 'blog') || await ask(rl, 'Creator blog account')).toLowerCase();
    if (suite.relays.some(relay => relay.blog === blog)) {
      throw new Error(`@${blog} is already configured as relay ${suite.relays.find(relay => relay.blog === blog)!.id}.`);
    }
    const products = productFlags(args);
    if (!products.length) {
      const answer = await ask(rl, 'Membership product(s), comma-separated (author/permlink)');
      products.push(...answer.split(',').map(item => item.trim().toLowerCase()).filter(Boolean));
    }
    const container = flag(args, 'container') || await ask(rl, 'Shared hidden grant container permlink', 'banksia-vault');
    const relayAccount = (flag(args, 'relay-account') || await ask(rl, 'Dedicated relay Hive account')).toLowerCase();
    const id = relayId(flag(args, 'id') || blog);
    if (suite.relays.some(relay => relay.id === id)) throw new Error(`Relay id ${id} already exists.`);
    const bundleSource = resolve(process.cwd(), flag(args, 'bundle') || await ask(rl, 'Encrypted relay bundle path'));
    if (!existsSync(bundleSource)) throw new Error('The relay bundle file does not exist.');

    const postingWif = await askSecret(rl, 'Relay posting WIF', String(process.env.RELAY_POSTING_WIF || ''));
    const passphrase = await askSecret(rl, 'Relay bundle passphrase', String(process.env.RELAY_BUNDLE_PASSPHRASE || ''));
    if (!postingWif) throw new Error('A relay posting WIF is required.');
    if (!passphrase) throw new Error('A relay bundle passphrase is required.');
    const opened = await openRelayBundle(readFileSync(bundleSource, 'utf8'), passphrase, {
      blog,
      relayAccount
    });

    const bundleTarget = join(baseDir, 'data', 'relays', id, 'bundle.json');
    mkdirSync(dirname(bundleTarget), { recursive: true, mode: 0o700 });
    copyFileSync(bundleSource, bundleTarget);
    chmodSync(bundleTarget, 0o600);
    const secretTarget = join(baseDir, 'data', 'secrets', `${id}.env`);
    writePrivateFile(secretTarget, [
      `# Relay ${id} secrets. Mode 0600. Never commit this file.`,
      `RELAY_POSTING_WIF=${postingWif}`,
      `RELAY_BUNDLE_PASSPHRASE=${passphrase}`,
      ''
    ].join('\n'));

    const raw = suiteToRaw(suite, baseDir);
    (raw.relays as unknown[]).push({
      id,
      blog,
      product: products[0],
      products,
      container,
      relayAccount,
      bundleFile: relative(baseDir, bundleTarget),
      secretFile: relative(baseDir, secretTarget)
    });
    normalizeSuiteConfig(raw, baseDir); // validate before writing
    writeFileSync(target, JSON.stringify(raw, null, 2) + '\n', { encoding: 'utf8', mode: 0o644 });
    process.stdout.write(
      `Added relay ${id}: @${blog} -> @${relayAccount}, period ${opened.plaintext.period}.\n` +
      `Bundle: ${relative(baseDir, bundleTarget)}\nSecrets: ${relative(baseDir, secretTarget)}\n` +
      'Restart the relay process to start the new blog. Run `relay doctor` first.\n'
    );
    return 0;
  } finally {
    rl.close();
  }
}

function requirePortalUrl (value: string): string {
  const url = String(value || '').trim().replace(/\/$/, '');
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    throw new Error('A public portal URL is required: pass --portal-url https://relay.example.com.');
  }
  if (parsed.protocol !== 'https:') {
    throw new Error('The portal URL must use HTTPS.');
  }
  return url;
}

async function bootstrapCommand (args: ParsedArgs): Promise<number> {
  const target = configPath(args);
  // A zero-byte placeholder is what the old runbook created before init.
  if (existsSync(target) && readFileSync(target, 'utf8').trim().length > 0 && !boolFlag(args, 'force')) {
    throw new Error(`${target} already exists; pass --force to replace it.`);
  }
  const rl = createInterface({ input: stdin, output: stdout });
  try {
    const relayAccount = (flag(args, 'relay-account') || await ask(rl, 'Dedicated relay Hive account')).toLowerCase();
    if (!relayAccount) throw new Error('A relay Hive account is required.');
    const portalUrl = requirePortalUrl(flag(args, 'portal-url') || String(process.env.PORTAL_URL || ''));
    const postingWif = await askSecret(rl, 'Relay posting WIF', String(process.env.RELAY_POSTING_WIF || ''));
    if (!postingWif) throw new Error('A relay posting WIF is required.');
    const adminToken = String(process.env.RELAY_ADMIN_TOKEN || flag(args, 'admin-token') || token());
    if (!validateAdminToken(adminToken)) throw new Error('The admin token must be 24-256 URL-safe characters.');
    const relayPublicKey = publicKeyForWif(postingWif);

    const nodes = (flag(args, 'nodes') || DEFAULT_NODES.join(','))
      .split(',').map(item => item.trim()).filter(Boolean);
    const rawConfig = {
      v: 2,
      dataDir: 'data',
      secretFile: 'data/secrets.env',
      hive: {
        nodes,
        timeoutMs: 10_000,
        pollIntervalMs: Number(flag(args, 'poll-ms') || 5_000),
        confirmations: Number(flag(args, 'confirmations') || 1),
        requireIrreversible: boolFlag(args, 'require-irreversible'),
        historyPages: 10,
        historyLimit: 1000,
        allowInsecureLocalhost: false
      },
      bulletin: {
        maxEntries: 300,
        maxBytes: 60_000,
        certificateCheckMs: 60_000,
        allowStaleBundle: !boolFlag(args, 'require-current-bundle'),
        v2: true,
        shardThreshold: 300
      },
      admin: {
        host: flag(args, 'admin-host') || '127.0.0.1',
        port: Number(flag(args, 'admin-port') || 8787),
        enabled: true
      },
      dryRun: false,
      portal: portalUrl,
      statusCheckMs: 15 * 60 * 1000,
      relayAccount,
      relays: []
    };
    const config = normalizeSuiteConfig(rawConfig, dirname(target));
    const baseDir = dirname(target);
    const dataDir = join(baseDir, 'data');
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    writeFileSync(target, JSON.stringify(rawConfig, null, 2) + '\n', { encoding: 'utf8', mode: 0o644 });
    writePrivateFile(resolve(baseDir, config.secretFile), [
      '# Banksia Vault relay secrets. Mode 0600. Never commit this file.',
      `RELAY_POSTING_WIF=${postingWif}`,
      `RELAY_ADMIN_TOKEN=${adminToken}`,
      ''
    ].join('\n'));

    stdout.write(`\nRelay config written to ${target}\n`);
    stdout.write(`Relay account @${relayAccount}, posting key ${relayPublicKey}.\n`);
    stdout.write('Tenants: 0. The upload worker adds each creator after their bundle arrives.\n');
    stdout.write('Next: start the relay, then open the provider portal and onboard creators.\n');
    return 0;
  } finally {
    rl.close();
  }
}

async function initCommand (args: ParsedArgs): Promise<number> {
  const target = configPath(args);
  if (existsSync(target) && readFileSync(target, 'utf8').trim().length > 0 && !boolFlag(args, 'force')) {
    throw new Error(`${target} already exists; pass --force to replace it.`);
  }
  const rl = createInterface({ input: stdin, output: stdout });
  try {
    const blog = (flag(args, 'blog') || await ask(rl, 'Creator blog account')).toLowerCase();
    const products = productFlags(args);
    if (!products.length) {
      const answer = await ask(rl, 'Membership product(s), comma-separated (author/permlink)');
      products.push(...answer.split(',').map(item => item.trim().toLowerCase()).filter(Boolean));
    }
    const container = flag(args, 'container') || await ask(rl, 'Shared hidden grant container permlink', 'banksia-vault');
    const relayAccount = (flag(args, 'relay-account') || await ask(rl, 'Dedicated relay Hive account')).toLowerCase();
    const portalUrl = requirePortalUrl(flag(args, 'portal-url') || String(process.env.PORTAL_URL || ''));
    const bundleSource = resolve(process.cwd(), flag(args, 'bundle') || await ask(rl, 'Encrypted relay bundle path'));
    if (!existsSync(bundleSource)) throw new Error('The relay bundle file does not exist.');

    const postingWif = await askSecret(rl, 'Relay posting WIF', String(process.env.RELAY_POSTING_WIF || ''));
    const passphrase = await askSecret(rl, 'Relay bundle passphrase', String(process.env.RELAY_BUNDLE_PASSPHRASE || ''));
    if (!postingWif) throw new Error('A relay posting WIF is required.');
    if (!passphrase) throw new Error('A relay bundle passphrase is required.');
    const adminToken = String(process.env.RELAY_ADMIN_TOKEN || flag(args, 'admin-token') || token());
    if (!validateAdminToken(adminToken)) throw new Error('The admin token must be 24-256 URL-safe characters.');

    const bundleText = readFileSync(bundleSource, 'utf8');
    const opened = await openRelayBundle(bundleText, passphrase, { blog, relayAccount });
    if (opened.bundle.blog !== blog || opened.bundle.relay_account !== relayAccount) {
      throw new Error('The bundle blog/relay account does not match the supplied values.');
    }
    const relayPublicKey = publicKeyForWif(postingWif);

    const baseDir = dirname(target);
    const dataDir = join(baseDir, 'data');
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    const bundleTarget = join(dataDir, 'relay-bundle.json');
    if (resolve(bundleTarget) !== bundleSource) {
      copyFileSync(bundleSource, bundleTarget);
      chmodSync(bundleTarget, 0o600);
    }

    const nodes = (flag(args, 'nodes') || DEFAULT_NODES.join(','))
      .split(',').map(item => item.trim()).filter(Boolean);
    const rawConfig = {
      v: 1,
      blog,
      product: products[0],
      products,
      container,
      relayAccount,
      portal: portalUrl,
      bundleFile: 'data/relay-bundle.json',
      dataDir: 'data',
      secretFile: 'data/secrets.env',
      hive: {
        nodes,
        timeoutMs: 10_000,
        pollIntervalMs: Number(flag(args, 'poll-ms') || 5_000),
        confirmations: Number(flag(args, 'confirmations') || 1),
        requireIrreversible: boolFlag(args, 'require-irreversible'),
        historyPages: 10,
        historyLimit: 1000,
        allowInsecureLocalhost: false
      },
      bulletin: {
        maxEntries: 300,
        maxBytes: 60_000,
        certificateCheckMs: 60_000,
        allowStaleBundle: boolFlag(args, 'allow-stale-bundle')
      },
      admin: {
        host: flag(args, 'admin-host') || '127.0.0.1',
        port: Number(flag(args, 'admin-port') || 8787),
        enabled: true
      },
      dryRun: false
    };
    const config = normalizeConfig(rawConfig, baseDir);
    // Keep paths relative so the same config works on the host and when the
    // directory is mounted at /app inside the container.
    config.bundleFile = 'data/relay-bundle.json';
    config.dataDir = 'data';
    config.secretFile = 'data/secrets.env';
    const secretTarget = join(baseDir, config.secretFile);
    mkdirSync(dataDir, { recursive: true, mode: 0o700 });
    // The config contains no secrets; 0644 lets a non-root container UID read it.
    writeFileSync(target, JSON.stringify(config, null, 2) + '\n', { encoding: 'utf8', mode: 0o644 });
    writePrivateFile(secretTarget, [
      '# Banksia Vault relay secrets. Mode 0600. Never commit this file.',
      `RELAY_POSTING_WIF=${postingWif}`,
      `RELAY_BUNDLE_PASSPHRASE=${passphrase}`,
      `RELAY_ADMIN_TOKEN=${adminToken}`,
      ''
    ].join('\n'));

    stdout.write(`\nRelay config written to ${target}\n`);
    stdout.write(`Bundle imported for @${blog} / @${relayAccount}, period ${opened.plaintext.period}.\n`);
    stdout.write(`Relay posting public key: ${relayPublicKey}\n`);
    stdout.write('Next: run `banksia-vault-relay doctor`, then `banksia-vault-relay run`.\n');
    stdout.write('Admin: GET /health; authenticated GET /status and /metrics on the configured bind.\n');
    return 0;
  } finally {
    rl.close();
  }
}

function openDatabase (config: Pick<RelayConfig, 'dataDir'>): RelayDatabase {
  mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  return new RelayDatabase(join(config.dataDir, 'relay.sqlite'));
}

async function backupCommand (args: ParsedArgs): Promise<number> {
  const suite = loadSuiteConfigFile(configPath(args));
  const source = join(suite.dataDir, 'relay.sqlite');
  if (!existsSync(source)) throw new Error(`The relay database does not exist yet: ${source}`);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const target = resolve(process.cwd(), flag(args, 'to') || args.positionals[0] || `relay-backup-${stamp}.sqlite`);
  const db = openDatabase(suite);
  try {
    db.backupTo(target);
  } finally {
    db.close();
  }
  process.stdout.write(`Backup written to ${target} (mode 0600).\n`);
  return 0;
}

function loggerFor (secrets?: RelaySecrets, dryRun = false): Logger {
  return new Logger({
    level: dryRun ? 'debug' : 'info',
    secrets: secrets ? [secrets.postingWif, secrets.bundlePassphrase, secrets.adminToken] : []
  });
}

async function doctorCommand (args: ParsedArgs): Promise<number> {
  const suite = loadSuiteConfigFile(configPath(args));
  const secrets = loadSuiteSecrets(suite, { require: true });
  const db = openDatabase(suite);
  const multi = suite.relays.length > 1;
  let ok = true;
  try {
    if (!suite.relays.length) {
      const result = await runSuiteDoctor({ suite, secrets, hive: new HiveClient(suite.hive) });
      for (const check of result.checks) {
        const mark = check.ok ? (check.warning ? 'WARN' : ' OK ') : 'FAIL';
        process.stdout.write(`${mark} ${check.name}: ${check.detail}\n`);
      }
      process.stdout.write(`\nDoctor ${result.ok ? 'passed' : 'failed'} ` +
        `(${result.checks.filter(check => check.ok).length}/${result.checks.length} checks; 0 tenants).\n`);
      return result.ok ? 0 : 1;
    }
    for (const config of suite.relays) {
      const relaySecrets = secrets.relays.get(config.id)!;
      const logger = loggerFor(relaySecrets, config.dryRun);
      const hive = new HiveClient(config.hive);
      const result = await runDoctor({ config, secrets: relaySecrets, hive, db, logger });
      const prefix = multi ? `[${config.id}] ` : '';
      for (const check of result.checks) {
        const mark = check.ok ? (check.warning ? 'WARN' : ' OK ') : 'FAIL';
        process.stdout.write(`${mark} ${prefix}${check.name}: ${check.detail}\n`);
      }
      process.stdout.write(`\nDoctor ${prefix}${result.ok ? 'passed' : 'failed'} ` +
        `(${result.checks.filter(check => check.ok).length}/${result.checks.length} checks).\n`);
      ok = ok && result.ok;
    }
    return ok ? 0 : 1;
  } finally {
    db.close();
  }
}

async function statusCommand (args: ParsedArgs): Promise<number> {
  const suite = loadSuiteConfigFile(configPath(args));
  const db = openDatabase(suite);
  try {
    const secrets = loadSuiteSecrets(suite, { require: false });
    const statuses = await Promise.all(suite.relays.map(async config => {
      const relaySecrets = secrets.relays.get(config.id)!;
      const relay = new Relay({
        config,
        secrets: relaySecrets,
        hive: new HiveClient(config.hive),
        db,
        logger: loggerFor(relaySecrets, config.dryRun)
      });
      // Best effort: show the real bundle period when the secret file is
      // readable. Status never needs to broadcast or touch funds.
      try { await relay.unlockBundle(); } catch { /* report locked/unknown */ }
      return relay.status();
    }));
    const output = statuses.length === 1
      ? { ...statuses[0], relays: statuses }
      : {
          ok: statuses.every(status => status.ok),
          relays: statuses,
          totals: {
            pendingGrants: statuses.reduce((sum, status) => sum + status.pendingGrants, 0),
            queuedGrants: statuses.reduce((sum, status) => sum + status.queuedGrants, 0),
            grantedGrants: statuses.reduce((sum, status) => sum + status.grantedGrants, 0),
            failedGrants: statuses.reduce((sum, status) => sum + status.failedGrants, 0),
            pendingOutbox: statuses.reduce((sum, status) => sum + status.pendingOutbox, 0),
            errors: statuses.reduce((sum, status) => sum + status.errors, 0),
            warnings: statuses.reduce((sum, status) => sum + status.warnings.length, 0)
          }
        };
    process.stdout.write(JSON.stringify(output, null, 2) + '\n');
    return 0;
  } finally {
    db.close();
  }
}

async function cleanupCommand (args: ParsedArgs): Promise<number> {
  const suite = loadSuiteConfigFile(configPath(args));
  const secrets = loadSuiteSecrets(suite, { require: true });
  const db = openDatabase(suite);
  let total = 0;
  try {
    for (const config of suite.relays) {
      const relaySecrets = secrets.relays.get(config.id)!;
      const relay = new Relay({
        config,
        secrets: relaySecrets,
        hive: new HiveClient(config.hive),
        db,
        logger: loggerFor(relaySecrets, config.dryRun)
      });
      await relay.unlockBundle();
      const period = relay.bundlePeriod || currentPeriod();
      const count = await relay.cleanupOldComments(period, { minAgeMs: 0 });
      total += count;
      process.stdout.write(`${config.id}: deleted ${count} superseded relay comment(s).\n`);
    }
    if (!total) process.stdout.write('No superseded relay comments found.\n');
    return 0;
  } finally {
    db.close();
  }
}

async function runCommand (args: ParsedArgs): Promise<number> {
  const suite = loadSuiteConfigFile(configPath(args));
  if (boolFlag(args, 'dry-run')) {
    for (const config of suite.relays) config.dryRun = true;
  }
  const secrets = loadSuiteSecrets(suite, { require: true });
  const allSecrets = [...secrets.relays.values()].flatMap(relaySecrets => [
    relaySecrets.postingWif,
    relaySecrets.bundlePassphrase
  ]);
  allSecrets.push(secrets.adminToken, secrets.postingWif);
  const logger = new Logger({ level: suite.dryRun || suite.relays.some(relay => relay.dryRun) ? 'debug' : 'info', secrets: allSecrets });
  const db = openDatabase(suite);
  // Suites commonly point every tenant at the same nodes. Share one client so
  // head reads coalesce instead of one dynamic-global-properties call per
  // tenant per cycle.
  const clients = new Map<string, HiveClient>();
  const hiveFor = (hiveConfig: RelayConfig['hive']): HiveClient => {
    const key = `${hiveConfig.nodes.join(',')}|${hiveConfig.timeoutMs}|${hiveConfig.chainId}`;
    let client = clients.get(key);
    if (!client) {
      client = new HiveClient(hiveConfig);
      clients.set(key, client);
    }
    return client;
  };
  const relays = suite.relays.map(config => new Relay({
    config,
    secrets: secrets.relays.get(config.id)!,
    hive: hiveFor(config.hive),
    db,
    logger
  }));
  // A dry run is a single diagnostic sample per relay, not a long-lived loop.
  // It never starts the admin server or the status publisher.
  if (boolFlag(args, 'dry-run') || suite.dryRun || suite.relays.some(config => config.dryRun)) {
    try {
      if (!relays.length) process.stdout.write('No relays configured; nothing to dry-run.\n');
      for (let index = 0; index < relays.length; index++) {
        const relay = relays[index]!;
        const config = suite.relays[index]!;
        const result = await relay.dryRunCycle();
        process.stdout.write(
          `${config.id}: ${result.payments.length} payment(s), ${result.entries} entries, ` +
          `${result.operations} operation(s) would be broadcast; permlink ${result.permlink}. Nothing written.\n`
        );
      }
      return 0;
    } finally {
      for (const relay of relays) relay.shutdown();
      try { db.close(); } catch { /* ignore */ }
    }
  }
  if (!suite.relayAccount) {
    throw new Error('Set "relayAccount" to the provider relay Hive account in relay.config.json before running.');
  }
  if (!suite.portal) {
    throw new Error('Set "portal" to your public upload URL in relay.config.json before running (https://...).');
  }
  if (suite.statusCheckMs > 0 && !secrets.postingWif &&
    !suite.relays.some(config => config.relayAccount === suite.relayAccount)) {
    logger.warn('No posting WIF for the suite relay account; its status metadata will not be published.', {
      account: suite.relayAccount
    });
  }
  let server: Awaited<ReturnType<typeof startAdminServer>> | null = null;
  let statusTimer: ReturnType<typeof setInterval> | null = null;
  let publishing = false;
  let publishingPromise: Promise<void> | null = null;
  const statusSoon: Array<ReturnType<typeof setTimeout>> = [];
  const startedAt = Date.now();

  const publish = async (): Promise<void> => {
    if (!suite.statusCheckMs) return;
    interface Group { account: string; wif: string; hive: HiveClient; relays: Relay[] }
    const groups = new Map<string, Group>();
    // The suite-level account is the managed provider's public face even after
    // tenants with their own relay accounts are added.
    if (suite.relayAccount && secrets.postingWif) {
      groups.set(suite.relayAccount, {
        account: suite.relayAccount,
        wif: secrets.postingWif,
        hive: hiveFor(suite.hive),
        relays: []
      });
    }
    for (let index = 0; index < suite.relays.length; index++) {
      const config = suite.relays[index]!;
      const relaySecrets = secrets.relays.get(config.id);
      if (!relaySecrets?.postingWif) continue;
      const existing = groups.get(config.relayAccount);
      if (existing) {
        existing.relays.push(relays[index]!);
        // A tenant secret is authoritative for the account it actually uses.
        existing.wif = relaySecrets.postingWif;
        existing.hive = hiveFor(config.hive);
        continue;
      }
      groups.set(config.relayAccount, {
        account: config.relayAccount,
        wif: relaySecrets.postingWif,
        hive: hiveFor(config.hive),
        relays: [relays[index]!]
      });
    }

    for (const group of groups.values()) {
      try {
        const capacity = await readRelayCapacity(group.hive, group.account, { shards: 1 });
        // Snapshot each relay once: status() reads SQLite and this runs on a timer.
        const statuses = group.relays.map(relay => relay.status());
        const payload = buildStatusPayload({
          relayAccount: group.account,
          portal: suite.portal,
          tenants: statuses.length,
          capacity,
          ok: statuses.every(status => status.ok),
          relays: statuses.map(status => ({
            blog: status.blog,
            ok: status.ok,
            certificate: status.certificate.valid,
            period: status.period,
            pending: status.pendingGrants,
            last_block: status.lastBlock
          })),
          startedAt
        });
        const result = await publishStatusIfChanged({
          hive: group.hive,
          account: group.account,
          wif: group.wif,
          status: payload
        });
        if (result.published) {
          logger.info('Published relay status metadata.', {
            account: group.account,
            tenants: payload.tenants,
            capacity: payload.capacity.max_tenants,
            reason: result.reason
          });
        } else {
          logger.debug('Relay status unchanged.', { account: group.account });
        }
      } catch (error) {
        // One relay account must not stop the others from publishing.
        logger.warn('Relay status publish failed.', {
          account: group.account,
          error: (error as Error)?.message || 'unknown'
        });
      }
    }
  };

  let running: Promise<void> | null = null;
  let stopping = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (stopping) return;
    stopping = true;
    if (statusTimer) clearInterval(statusTimer);
    for (const timer of statusSoon.splice(0)) clearTimeout(timer);
    logger.info('Shutting down.', { signal, relays: relays.length });
    // Let an in-flight broadcast/cycle finish so the outbox and grants table
    // agree, then flush and close. Reconciliation still covers a hard kill.
    for (const relay of relays) relay.stop();
    if (running) {
      let timeout: ReturnType<typeof setTimeout> | null = null;
      await Promise.race([
        running.catch(() => {}),
        new Promise<void>(resolve => {
          timeout = setTimeout(resolve, 25_000);
          timeout.unref?.();
        })
      ]);
      if (timeout) clearTimeout(timeout);
    }
    // Do not pull the database out from under a status publish that is already
    // on the wire.
    const pendingPublish = publishingPromise;
    if (pendingPublish) {
      let timeout: ReturnType<typeof setTimeout> | null = null;
      await Promise.race([
        pendingPublish.catch(() => {}),
        new Promise<void>(resolve => {
          timeout = setTimeout(resolve, 5_000);
          timeout.unref?.();
        })
      ]);
      if (timeout) clearTimeout(timeout);
    }
    for (const relay of relays) relay.shutdown();
    if (server) {
      await new Promise<void>(resolve => {
        server!.close(() => resolve());
        server!.closeIdleConnections?.();
      });
    }
    try { db.close(); } catch { /* ignore */ }
    process.exitCode = 0;
  };
  process.once('SIGINT', () => { void shutdown('SIGINT'); });
  process.once('SIGTERM', () => { void shutdown('SIGTERM'); });

  try {
    await Promise.all(relays.map(relay => relay.unlockBundle()));
    if (stopping) {
      // A signal arrived during startup; do not leave a freshly unlocked bundle
      // or half-initialised process behind.
      for (const relay of relays) relay.shutdown();
      try { db.close(); } catch { /* ignore */ }
      return 0;
    }
    if (suite.admin.enabled) {
      server = await startAdminServer({
        config: suite.relays[0] ?? ({ admin: suite.admin } as unknown as RelayConfig),
        relays,
        token: secrets.adminToken,
        logger
      });
      logger.info('Admin server listening.', { host: suite.admin.host, port: suite.admin.port, relays: relays.length });
      if (stopping) {
        await new Promise<void>(resolve => {
          server!.close(() => resolve());
          server!.closeIdleConnections?.();
        });
        return 0;
      }
    }
    if (suite.statusCheckMs > 0) {
      const tick = (): void => {
        // A slow node or broadcast must not stack overlapping publishes, and a
        // stopping process should not start a new one.
        if (stopping || publishing) return;
        publishing = true;
        publishingPromise = publish()
          .catch(error => logger.warn('Relay status publish failed.', {
            error: (error as Error)?.message || 'unknown'
          }))
          .finally(() => {
            publishing = false;
            publishingPromise = null;
          });
      };
      tick();
      // A fresh process publishes before the first certificate check has
      // completed. Re-check shortly after so the public status does not stay
      // stale until the next full interval.
      statusSoon.push(setTimeout(tick, 30_000), setTimeout(tick, 120_000));
      statusTimer = setInterval(tick, suite.statusCheckMs);
    }
    if (stopping) return 0;
    // With zero tenants this resolves immediately; the admin server and status
    // timer keep the managed host alive until a tenant is added.
    running = Promise.all(relays.map(relay => relay.run())).then(() => {});
    await running;
    return 0;
  } catch (error) {
    logger.error('Relay stopped with an error.', { error: (error as Error)?.message || 'unknown' });
    if (server) server.close();
    try { db.close(); } catch { /* ignore */ }
    return 1;
  }
}

/** Test/fixture helper exposed through the CLI module. */
export async function makeRelayBundleFixture (options: {
  blog: string;
  relayAccount: string;
  passphrase: string;
  period?: string;
}): Promise<{ bundle: unknown; plaintext: { keyring: Record<string, string>; ringKid: string; ringKey: string; period: string; createdAt: string } }> {
  const period = options.period || new Date().toISOString().slice(0, 7);
  const plaintext = {
    keyring: { [period]: base64UrlEncode(randomBytes(32)) },
    ringKid: period,
    ringKey: base64UrlEncode(randomBytes(32)),
    period,
    createdAt: new Date().toISOString()
  };
  const bundle = await createRelayBundle(plaintext, options.passphrase, {
    blog: options.blog,
    relayAccount: options.relayAccount
  });
  return { bundle, plaintext };
}

export async function main (argv = process.argv.slice(2)): Promise<number> {
  const args = parseArgs(argv);
  if (args.command === 'help' || args.command === '--help' || args.command === '-h') {
    process.stdout.write(usage());
    return 0;
  }
  if (args.command === 'version' || args.command === '--version' || args.command === '-v') {
    process.stdout.write(VERSION + '\n');
    return 0;
  }
  try {
    switch (args.command) {
      case 'bootstrap': return await bootstrapCommand(args);
      case 'init': return await initCommand(args);
      case 'add': return await addCommand(args);
      case 'list': return await listCommand(args);
      case 'doctor': return await doctorCommand(args);
      case 'run': return await runCommand(args);
      case 'status': return await statusCommand(args);
      case 'cleanup': return await cleanupCommand(args);
      case 'backup': return await backupCommand(args);
      default:
        process.stderr.write(`Unknown command: ${args.command}\n\n${usage()}`);
        return 2;
    }
  } catch (error) {
    process.stderr.write(`Error: ${(error as Error)?.message || 'unknown error'}\n`);
    return 1;
  }
}

function isInvokedDirectly (): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    // npm bin shims and symlinks usually keep the symlink path in argv[1];
    // compare resolved paths so the installed CLI still runs.
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return /cli\.(?:ts|js)$/.test(entry);
  }
}

if (isInvokedDirectly()) {
  main().then(code => { process.exitCode = code; }).catch(error => {
    process.stderr.write(`Error: ${(error as Error)?.message || 'unknown error'}\n`);
    process.exitCode = 1;
  });
}
