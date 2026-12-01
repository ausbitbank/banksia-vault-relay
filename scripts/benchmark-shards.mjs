// Local shard-plan benchmark. This does not measure Hive RC or network writes.
// Usage: npm run bench:shards -- [entries]
import { performance } from 'node:perf_hooks';
import { planShardUpdates, shardCountForEntries } from '../dist/bulletin.js';
import { base64UrlEncode, randomBytes } from '../dist/crypto.js';

const total = Math.max(1, Number(process.argv[2] || process.env.ENTRIES || 10000));
const period = new Date().toISOString().slice(0, 7);
const expires = Math.floor(Date.now() / 1000) + 86_400;
const entries = Array.from({ length: total }, () => [
  base64UrlEncode(randomBytes(8)),
  'epk',
  'iv',
  'ct',
  expires
]);

const shardCount = shardCountForEntries(entries.length);
const started = performance.now();
const plan = await planShardUpdates({
  blog: 'alice',
  period,
  shardCount,
  entries
});
const planMs = performance.now() - started;
const bytes = plan.shards.reduce((sum, shard) => sum + JSON.stringify({
  app: 'banksia.io',
  banksia_vault_shard: shard.object
}).length, 0);

console.log(JSON.stringify({
  entries: entries.length,
  shardCount,
  shardAlg: plan.shardAlg,
  shards: plan.shards.length,
  changed: plan.shards.filter(shard => shard.changed).length,
  planMs: Number(planMs.toFixed(1)),
  approxShardJsonBytes: bytes,
  rssMb: Number((process.memoryUsage().rss / 1_048_576).toFixed(1))
}, null, 2));
