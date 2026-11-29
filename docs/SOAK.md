# Soak and drills

Purpose: prove the relay behaves for days, not just for one mocked cycle.

## Minimum soak

- 7 days for a pilot blog.
- 30 days before calling the service mainstream-ready.
- At least one real subscription, renewal and cancellation during the window.

## Daily checks

```bash
curl -fsS http://127.0.0.1:8787/health
curl -fsS -H "Authorization: Bearer $RELAY_ADMIN_TOKEN" \
  http://127.0.0.1:8787/status
curl -fsS -H "Authorization: Bearer $RELAY_ADMIN_TOKEN" \
  http://127.0.0.1:8787/metrics
node dist/cli.js backup --to /secure/relay-$(date -u +%F).sqlite
```

Record:

- `ok`, `warnings`, certificate expiry and bundle period;
- `lastBlock`, `lastPollAt`, `lastPaymentAt`;
- pending/queued/granted grants and pending outbox;
- relay RC;
- errors and any retry messages;
- backup path/size and restore result;
- process restarts and why.

## Pass criteria

- no duplicate or missing grant for a txid;
- no unexplained `pendingOutbox` older than one poll/confirmation window;
- no stale bundle or certificate warning left unaddressed at the end of a day;
- `/metrics` shows the expected payment/bulletin progression;
- at least one restart during an unfinished bulletin reconciles cleanly;
- one restored backup opens and passes `doctor`/`status`;
- no secret appears in logs, SQLite or backups.

## Failure criteria

- a replayed payment produces a second grant;
- a broadcast retry publishes a different permlink for the same logical item;
- a stale/revoked certificate still produces a new bulletin;
- the process busy-loops on a Hive/RC/network failure;
- an operator cannot tell from `/status` why issuance stopped.

## Load check

The design target is 10,000 active reader keys per period. Before a large
tenant, run a local shard-plan benchmark with the production build and record:

- entries and shard count;
- plan time and memory;
- manifest/shard comment sizes;
- Hive RC estimate on the test blog.

A local planning benchmark is reproducible with:

```bash
npm run bench:shards -- 10000
```

On 2026-11-29 the local v2 planner produced 64 shards for 10,000 tuples in
~64 ms with ~77 MB RSS on the development host. That is planning only: shard
comments, Hive RC, broadcast latency and reader fetch costs still need a staged
real-network test. Do not claim 10k support from this number alone.

## Drills

Run each deliberately and log start/end time, command, observed result and
follow-up:

1. **Backup restore:** backup, stop, restore to a fresh directory, `doctor`,
   `status`, start.
2. **Relay key rotation:** add a new posting key, publish a new certificate,
   restart with the new WIF, confirm old certificate/process stops signing.
3. **Certificate revocation:** write `blog.vault` without `relay`, confirm
   issuance stops and the paywall remains.
4. **Bundle rotation:** import the next period bundle, confirm the stale-period
   pause clears and old pending grants are handled as expected.
5. **RC pressure:** reduce/observe RC, confirm warnings/backoff rather than
   busy-looping.
6. **Node failover:** block the primary RPC node, confirm failover and bounded
   timeouts.
7. **Crash window:** stop between DB commit and broadcast, restart, confirm the
   same permlink is retried and no duplicate grant appears.
