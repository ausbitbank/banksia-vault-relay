// `relay doctor`: fail-fast operational checks before a live run.

import { readFileSync } from 'node:fs';
import {
  validateAdminToken,
  type RelayConfig,
  type RelaySecrets,
  type RelaySuiteConfig,
  type RelaySuiteSecrets
} from './config.js';
import { openRelayBundle } from './bundle.js';
import type { RelayDatabase } from './db.js';
import type { HiveClient } from './hive.js';
import type { Logger } from './logger.js';
import { normalizeAccount, parseProductPost, type PaymentPlan } from './payments.js';
import { Relay } from './relay.js';
import { postingKeysFromAccount, publicKeyForWif } from './signing.js';

export interface DoctorCheck {
  name: string;
  ok: boolean;
  detail: string;
  warning?: boolean;
}

export interface DoctorResult {
  ok: boolean;
  checks: DoctorCheck[];
}

export interface DoctorOptions {
  config: RelayConfig;
  secrets: RelaySecrets;
  hive: HiveClient;
  db: RelayDatabase;
  logger: Logger;
  relay?: Relay;
}

function safeDetail (error: unknown): string {
  return String((error as Error)?.message || 'unknown error').slice(0, 300);
}

export async function runDoctor (options: DoctorOptions): Promise<DoctorResult> {
  const checks: DoctorCheck[] = [];
  const add = (name: string, ok: boolean, detail: string, warning = false): void => {
    checks.push({ name, ok, detail, warning });
  };

  let creator: Awaited<ReturnType<HiveClient['getAccount']>> = null;
  let relayAccount: Awaited<ReturnType<HiveClient['getAccount']>> = null;
  let head = 0;

  try {
    const props = await options.hive.getDynamicGlobalProperties();
    head = Number(props.head_block_number ?? props.last_irreversible_block_num ?? 0);
    add('hive-connectivity', head > 0, head > 0 ? `head block ${head}` : 'no head block returned');
  } catch (error) {
    add('hive-connectivity', false, safeDetail(error));
  }

  try {
    const chainConfig = await options.hive.getConfig();
    const reported = String(chainConfig.HIVE_CHAIN_ID || chainConfig.CHAIN_ID || chainConfig.chain_id || '');
    if (reported) {
      const ok = reported.toLowerCase() === options.config.hive.chainId.toLowerCase();
      add('hive-chain-id', ok, ok ? 'chain id matches config' : 'chain id does not match config');
    } else {
      add('hive-chain-id', true, 'node does not expose a chain id; configured chain id used for signing', true);
    }
  } catch (error) {
    add('hive-chain-id', true, 'chain id check unavailable: ' + safeDetail(error), true);
  }

  try {
    creator = await options.hive.getAccount(options.config.blog);
    add('creator-account', Boolean(creator), creator ? `@${options.config.blog} exists` : 'creator account not found');
  } catch (error) {
    add('creator-account', false, safeDetail(error));
  }

  try {
    relayAccount = await options.hive.getAccount(options.config.relayAccount);
    add('relay-account', Boolean(relayAccount), relayAccount ? `@${options.config.relayAccount} exists` : 'relay account not found');
  } catch (error) {
    add('relay-account', false, safeDetail(error));
  }

  try {
    const derived = publicKeyForWif(options.secrets.postingWif);
    const keys = postingKeysFromAccount(relayAccount);
    const ok = keys.includes(derived);
    add('relay-posting-key', ok, ok ? 'posting WIF matches relay authority' : 'posting WIF is not in the relay posting authority');
  } catch (error) {
    add('relay-posting-key', false, safeDetail(error));
  }

  try {
    const rcRows = await options.hive.findRcAccounts([options.config.relayAccount]);
    const row = rcRows[0];
    if (!row) {
      add('relay-rc', true, 'RC endpoint returned no row; RC is advisory', true);
    } else {
      const mana = row.rc_manabar as { current_mana?: unknown; max_mana?: unknown } | undefined;
      const current = Number(mana?.current_mana ?? row.rc_current_mana ?? 0);
      const max = Number(mana?.max_mana ?? row.max_rc ?? row.rc_max_mana ?? 0);
      const ok = !max || current > max * 0.02;
      add('relay-rc', ok, ok ? 'relay account has RC headroom' : 'relay account RC is below 2%');
    }
  } catch (error) {
    add('relay-rc', true, 'RC check unavailable: ' + safeDetail(error), true);
  }

  add('relay-portal', Boolean(options.config.portal),
    options.config.portal
      ? `portal ${options.config.portal}`
      : 'set "portal" to the public upload URL; run refuses without it');

  const relay = options.relay ?? new Relay({
    config: options.config,
    secrets: options.secrets,
    hive: options.hive,
    db: options.db,
    logger: options.logger
  });

  try {
    const ok = await relay.checkCertificate(true);
    const state = relay.certificateState;
    add('creator-certificate', ok, ok
      ? `valid until ${state.notAfter} (${state.hash.slice(0, 18)}…)`
      : `invalid: ${state.reason}`);
  } catch (error) {
    add('creator-certificate', false, safeDetail(error));
  }

  let bundleOk = false;
  let bundlePlaintext: Awaited<ReturnType<typeof openRelayBundle>>['plaintext'] | null = null;
  try {
    const text = readFileSync(options.config.bundleFile, 'utf8');
    const opened = await openRelayBundle(text, options.secrets.bundlePassphrase, {
      blog: options.config.blog,
      relayAccount: options.config.relayAccount
    });
    bundleOk = true;
    bundlePlaintext = opened.plaintext;
    const current = new Date().toISOString().slice(0, 7);
    add('relay-bundle', true, `decrypts for @${opened.bundle.blog}/${opened.bundle.relay_account}, period ${opened.plaintext.period}, ${Object.keys(opened.plaintext.tierKeys || {}).length} named tier(s)`);
    const bundleCurrent = opened.plaintext.period === current;
    const staleAllowed = options.config.bulletin.allowStaleBundle;
    add('bundle-period', bundleCurrent || staleAllowed,
      bundleCurrent
        ? 'bundle period is current'
        : (staleAllowed
            ? `bundle period ${opened.plaintext.period} is older than ${current}; allowStaleBundle is on`
            : `bundle period ${opened.plaintext.period} is not ${current}; export a fresh bundle before running`));
  } catch (error) {
    add('relay-bundle', false, safeDetail(error));
  }

  let productOk = false;
  let productContainer = options.config.container;
  const requiredTiers = new Set<string>();
  const productPlans: Array<{ ref: string; plan: PaymentPlan }> = [];
  for (const ref of options.config.products) {
    try {
      const [author, permlink] = ref.split('/');
      const post = await options.hive.getContent(author!, permlink!);
      const parsed = parseProductPost(post, { author, permlink });
      if (!parsed.ok) {
        add(`product-post ${ref}`, false, parsed.reason);
      } else {
        productPlans.push({ ref, plan: parsed.plan });
        const tier = parsed.plan.tier || parsed.plan.plan || 'member';
        requiredTiers.add(tier);
        for (const inherited of parsed.plan.inherits || []) requiredTiers.add(inherited);
        add(`product-post ${ref}`, true,
          `active: ${parsed.plan.amount} every ${parsed.plan.recurrence}h, ${parsed.plan.executions} payments, tier ${tier}` +
          (parsed.plan.inherits?.length ? `, inherits ${parsed.plan.inherits.join(', ')}` : ''));
      }
    } catch (error) {
      add(`product-post ${ref}`, false, safeDetail(error));
    }
  }
  if (productPlans.length) {
    productOk = productPlans.length === options.config.products.length;
    productContainer = productPlans[0]!.plan.container;
    for (const { ref, plan } of productPlans) {
      if (plan.container !== productContainer) {
        productOk = false;
        add('container-config', false,
          `${ref} declares ${plan.container}; every level must share ${productContainer}`);
      }
    }
    if (productContainer !== options.config.container) {
      add('container-config', true,
        `products use ${productContainer}; relay config says ${options.config.container}`, true);
    }
  }

  if (bundleOk && productOk) {
    const missing = [...requiredTiers].filter(tier => tier !== 'member' && !bundlePlaintext?.tierKeys?.[tier]);
    add('bundle-tier', missing.length === 0, missing.length === 0
      ? `bundle provides every product tier (${[...requiredTiers].join(', ')})`
      : `bundle has no tierKeys for ${missing.join(', ')}; export a bundle that includes those tiers`);
    const unused = Object.keys(bundlePlaintext?.tierKeys || {}).filter(tier => !requiredTiers.has(tier));
    if (unused.length) {
      add('bundle-tiers', true,
        `bundle also exports ${unused.join(', ')}; this relay does not issue those products here`, true);
    }
  }

  try {
    const container = await options.hive.getContent(options.config.blog, productContainer);
    const exists = Boolean(container && normalizeAccount(container.author) === options.config.blog);
    add('container', exists, exists ? `container ${productContainer} is reachable` : 'container post not found');
  } catch (error) {
    add('container', false, safeDetail(error));
  }

  if (bundleOk && productOk) {
    const missing = [...requiredTiers].filter(tier => tier !== 'member' && !bundlePlaintext?.tierKeys?.[tier]);
    add('bundle-tier', missing.length === 0, missing.length === 0
      ? `bundle provides every product tier (${[...requiredTiers].join(', ')})`
      : `bundle has no tierKeys for ${missing.join(', ')}; export a bundle that includes those tiers`);
    const unused = Object.keys(bundlePlaintext?.tierKeys || {}).filter(tier => !requiredTiers.has(tier));
    if (unused.length) {
      add('bundle-tiers', true,
        `bundle also exports ${unused.join(', ')}; this relay does not issue those products here`, true);
    }
  }

  if (bundleOk && productOk) {
    try {
      await relay.unlockBundle();
      const sample = await relay.dryRunCycle();
      add('dry-run-bulletin', true,
        `${sample.entries} entries, ${sample.parts} parts, ${sample.operations} operations; nothing broadcast`);
    } catch (error) {
      add('dry-run-bulletin', false, safeDetail(error));
    }
  } else {
    add('dry-run-bulletin', false, 'skipped because the bundle or product check failed');
  }

  const ok = checks.every(check => check.ok || check.warning);
  return { ok, checks };
}

export interface SuiteDoctorOptions {
  suite: Pick<RelaySuiteConfig, 'relayAccount' | 'portal' | 'admin'>;
  secrets: Pick<RelaySuiteSecrets, 'postingWif' | 'adminToken'>;
  hive: HiveClient;
}

/**
 * Checks for a managed suite that has no tenants yet. Without this, `doctor`
 * would pass vacuously until the first creator arrives.
 */
export async function runSuiteDoctor (options: SuiteDoctorOptions): Promise<DoctorResult> {
  const checks: DoctorCheck[] = [];
  const add = (name: string, ok: boolean, detail: string, warning = false): void => {
    checks.push({ name, ok, detail, warning });
  };
  const account = String(options.suite.relayAccount || '').trim().toLowerCase();

  try {
    const props = await options.hive.getDynamicGlobalProperties();
    const head = Number(props.head_block_number ?? props.last_irreversible_block_num ?? 0);
    add('hive-connectivity', head > 0, head > 0 ? `head block ${head}` : 'no head block returned');
  } catch (error) {
    add('hive-connectivity', false, safeDetail(error));
  }

  add('relay-account-name', Boolean(account),
    account ? `@${account}` : 'set "relayAccount" in relay.config.json');

  let relayAccount: Awaited<ReturnType<HiveClient['getAccount']>> = null;
  if (account) {
    try {
      relayAccount = await options.hive.getAccount(account);
      add('relay-account', Boolean(relayAccount), relayAccount ? `@${account} exists` : 'relay account not found');
    } catch (error) {
      add('relay-account', false, safeDetail(error));
    }
  }

  try {
    const derived = publicKeyForWif(options.secrets.postingWif);
    const keys = postingKeysFromAccount(relayAccount);
    const ok = keys.includes(derived);
    add('relay-posting-key', ok, ok ? 'posting WIF matches relay authority' : 'posting WIF is not in the relay posting authority');
  } catch (error) {
    add('relay-posting-key', false, safeDetail(error));
  }

  if (account) {
    try {
      const rows = await options.hive.findRcAccounts([account]);
      const row = rows[0];
      if (!row) {
        add('relay-rc', true, 'RC endpoint returned no row; RC is advisory', true);
      } else {
        const mana = row.rc_manabar as { current_mana?: unknown; max_mana?: unknown } | undefined;
        const current = Number(mana?.current_mana ?? row.rc_current_mana ?? 0);
        const max = Number(mana?.max_mana ?? row.max_rc ?? row.rc_max_mana ?? 0);
        const ok = !max || current > max * 0.02;
        add('relay-rc', ok, ok ? 'relay account has RC headroom' : 'relay account RC is below 2%');
      }
    } catch (error) {
      add('relay-rc', true, 'RC check unavailable: ' + safeDetail(error), true);
    }
  }

  add('relay-portal', Boolean(options.suite.portal),
    options.suite.portal
      ? `portal ${options.suite.portal}`
      : 'set "portal" to the public upload URL; run refuses without it');

  const adminEnabled = options.suite.admin.enabled !== false;
  const adminTokenOk = !adminEnabled || validateAdminToken(options.secrets.adminToken);
  add('admin-token', adminTokenOk,
    !adminEnabled
      ? 'admin surface is disabled'
      : (adminTokenOk ? 'admin token is present' : 'RELAY_ADMIN_TOKEN is missing or too short'));

  return { ok: checks.every(check => check.ok || check.warning), checks };
}
