#!/usr/bin/env node
// Command line entry point: init, doctor, run, status.

import { chmodSync, copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { stdin, stdout } from 'node:process';
import {
  DEFAULT_NODES,
  loadConfigFile,
  loadSecrets,
  normalizeConfig,
  validateAdminToken,
  type RelayConfig,
  type RelaySecrets
} from './config.js';
import { randomBytes } from './crypto.js';
import { openRelayBundle } from './bundle.js';
import { RelayDatabase } from './db.js';
import { runDoctor } from './doctor.js';
import { HiveClient } from './hive.js';
import { Logger } from './logger.js';
import { Relay } from './relay.js';
import { startAdminServer } from './server.js';
import { publicKeyForWif } from './signing.js';
import { VERSION } from './server.js';
import { createRelayBundle } from './bundle.js';
import { base64UrlEncode } from './crypto.js';

interface ParsedArgs {
  command: string;
  positionals: string[];
  flags: Map<string, string | true>;
}

function parseArgs (argv: string[]): ParsedArgs {
  const [command = 'help', ...rest] = argv;
  const positionals: string[] = [];
  const flags = new Map<string, string | true>();
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i]!;
    if (!arg.startsWith('--')) {
      positionals.push(arg);
      continue;
    }
    const eq = arg.indexOf('=');
    if (eq > 2) {
      flags.set(arg.slice(2, eq), arg.slice(eq + 1));
      continue;
    }
    const key = arg.slice(2);
    const next = rest[i + 1];
    if (next && !next.startsWith('--')) {
      flags.set(key, next);
      i++;
    } else {
      flags.set(key, true);
    }
  }
  return { command, positionals, flags };
}

function flag (args: ParsedArgs, name: string): string | undefined {
  const value = args.flags.get(name);
  return typeof value === 'string' ? value : undefined;
}

function boolFlag (args: ParsedArgs, name: string): boolean {
  return args.flags.has(name);
}

function configPath (args: ParsedArgs): string {
  return resolve(process.cwd(), flag(args, 'config') || 'relay.config.json');
}

function usage (): string {
  return `banksia-vault-relay v${VERSION}

Usage:
  banksia-vault-relay init [options]
  banksia-vault-relay doctor [--config <path>]
  banksia-vault-relay run [--config <path>] [--dry-run]
  banksia-vault-relay status [--config <path>]
  banksia-vault-relay backup [--config <path>] [--to <path>]

Init options:
  --blog <account>            creator blog account
  --product <author/permlink> membership product post
  --container <permlink>      hidden grant container (default banksia-vault)
  --relay-account <account>   dedicated relay Hive account
  --bundle <path>             creator-exported encrypted relay bundle
  --nodes <url,url>           comma-separated https Hive RPC nodes
  --poll-ms <number>          polling interval (default 30000)
  --confirmations <number>    irreversibility confirmations (default 20)
  --admin-port <number>       admin port (default 8787)
  --admin-host <host>         admin bind host (default 127.0.0.1)
  --force                     overwrite an existing config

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

function writePrivateFile (path: string, content: string): void {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, content, { encoding: 'utf8', mode: 0o600 });
  try { chmodSync(path, 0o600); } catch { /* best effort */ }
}

async function initCommand (args: ParsedArgs): Promise<number> {
  const target = configPath(args);
  if (existsSync(target) && !boolFlag(args, 'force')) {
    throw new Error(`${target} already exists; pass --force to replace it.`);
  }
  const rl = createInterface({ input: stdin, output: stdout });
  try {
    const blog = (flag(args, 'blog') || await ask(rl, 'Creator blog account')).toLowerCase();
    const product = flag(args, 'product') || await ask(rl, 'Membership product (author/permlink)');
    const container = flag(args, 'container') || await ask(rl, 'Hidden grant container permlink', 'banksia-vault');
    const relayAccount = (flag(args, 'relay-account') || await ask(rl, 'Dedicated relay Hive account')).toLowerCase();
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
      product,
      container,
      relayAccount,
      bundleFile: 'data/relay-bundle.json',
      dataDir: 'data',
      secretFile: 'data/secrets.env',
      hive: {
        nodes,
        timeoutMs: 10_000,
        pollIntervalMs: Number(flag(args, 'poll-ms') || 30_000),
        confirmations: Number(flag(args, 'confirmations') || 20),
        historyPages: 10,
        historyLimit: 1000,
        allowInsecureLocalhost: false
      },
      bulletin: { maxEntries: 300, maxBytes: 60_000, certificateCheckMs: 60_000 },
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

function openDatabase (config: RelayConfig): RelayDatabase {
  mkdirSync(config.dataDir, { recursive: true, mode: 0o700 });
  return new RelayDatabase(join(config.dataDir, 'relay.sqlite'));
}

async function backupCommand (args: ParsedArgs): Promise<number> {
  const config = loadConfigFile(configPath(args));
  const source = join(config.dataDir, 'relay.sqlite');
  if (!existsSync(source)) throw new Error(`The relay database does not exist yet: ${source}`);
  const stamp = new Date().toISOString().replace(/[:.]/g, '-');
  const target = resolve(process.cwd(), flag(args, 'to') || args.positionals[0] || `relay-backup-${stamp}.sqlite`);
  const db = openDatabase(config);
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
  const config = loadConfigFile(configPath(args));
  const secrets = loadSecrets(config, { require: true, adminEnabled: config.admin.enabled });
  const logger = loggerFor(secrets);
  const hive = new HiveClient(config.hive);
  const db = openDatabase(config);
  try {
    const result = await runDoctor({ config, secrets, hive, db, logger });
    for (const check of result.checks) {
      const mark = check.ok ? (check.warning ? 'WARN' : ' OK ') : 'FAIL';
      process.stdout.write(`${mark} ${check.name}: ${check.detail}\n`);
    }
    process.stdout.write(`\nDoctor ${result.ok ? 'passed' : 'failed'} (${result.checks.filter(check => check.ok).length}/${result.checks.length} checks).\n`);
    return result.ok ? 0 : 1;
  } finally {
    db.close();
  }
}

async function statusCommand (args: ParsedArgs): Promise<number> {
  const config = loadConfigFile(configPath(args));
  const db = openDatabase(config);
  try {
    const secrets = loadSecrets(config, { require: false });
    const logger = loggerFor(secrets);
    const relay = new Relay({
      config,
      secrets,
      hive: new HiveClient(config.hive),
      db,
      logger
    });
    process.stdout.write(JSON.stringify(relay.status(), null, 2) + '\n');
    return 0;
  } finally {
    db.close();
  }
}

async function runCommand (args: ParsedArgs): Promise<number> {
  const config = loadConfigFile(configPath(args));
  if (boolFlag(args, 'dry-run')) config.dryRun = true;
  const secrets = loadSecrets(config, { require: true, adminEnabled: config.admin.enabled });
  const logger = loggerFor(secrets, config.dryRun);
  const hive = new HiveClient(config.hive);
  const db = openDatabase(config);
  const relay = new Relay({ config, secrets, hive, db, logger });
  let server: Awaited<ReturnType<typeof startAdminServer>> | null = null;

  const shutdown = (signal: string): void => {
    logger.info('Shutting down.', { signal });
    relay.shutdown();
    if (server) server.close();
    try { db.close(); } catch { /* ignore */ }
    process.exitCode = 0;
  };
  process.once('SIGINT', () => { shutdown('SIGINT'); setTimeout(() => process.exit(0), 50); });
  process.once('SIGTERM', () => { shutdown('SIGTERM'); setTimeout(() => process.exit(0), 50); });

  try {
    await relay.unlockBundle();
    if (config.admin.enabled) {
      server = await startAdminServer({ config: config as RelayConfig, relay, token: secrets.adminToken, logger });
      logger.info('Admin server listening.', { host: config.admin.host, port: config.admin.port });
    }
    await relay.run();
    return 0;
  } catch (error) {
    logger.error('Relay stopped with an error.', { error: (error as Error)?.message || 'unknown' });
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
      case 'init': return await initCommand(args);
      case 'doctor': return await doctorCommand(args);
      case 'run': return await runCommand(args);
      case 'status': return await statusCommand(args);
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

const invokedDirectly = process.argv[1] && /cli\.(?:ts|js)$/.test(process.argv[1]);
if (invokedDirectly) {
  main().then(code => { process.exitCode = code; }).catch(error => {
    process.stderr.write(`Error: ${(error as Error)?.message || 'unknown error'}\n`);
    process.exitCode = 1;
  });
}
