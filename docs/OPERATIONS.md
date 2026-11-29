# Operations guide

## First run

```bash
# On the creator's machine: export the relay bundle from the Vault dashboard.
# On the relay host:
npm ci
npm run build
node dist/cli.js init \
  --blog alice \
  --product alice/membership \
  --relay-account alice-relay \
  --bundle ./relay-bundle.json
node dist/cli.js doctor
node dist/cli.js run --dry-run    # optional: one no-write sample cycle
node dist/cli.js run
```

`init` writes:

- `relay.config.json` (non-secret, mode 0600)
- `data/relay-bundle.json` (encrypted, mode 0600)
- `data/secrets.env` (posting WIF, bundle passphrase, admin token; mode 0600)

Never commit these files. The WIF is the relay account's **posting** key only.

## Multiple blogs / relay accounts

A new setup starts with one relay. Add another blog/relay pair without rebuilding
the database or moving existing secrets:

```bash
node dist/cli.js add \
  --blog bob \
  --product bob/membership \
  --relay-account bob-relay \
  --bundle ./bob-bundle.json
node dist/cli.js list
node dist/cli.js doctor
```

`add` converts the config to the v2 suite shape, writes
`data/secrets/<id>.env` (0600), copies the bundle to
`data/relays/<id>/bundle.json`, preserves the existing admin token, and validates
the whole config. Restart `run` to start the new blog. Existing relays keep
running from the same SQLite file; all tables are keyed by blog.

The v2 shape is documented in `relay.config.multi.example.json`. Each relay can
override `hive` or `bulletin`; otherwise it inherits the suite settings. In a
multi-relay suite, posting WIFs and bundle passphrases are read from the
per-relay secret files (not the generic environment variables). The suite-level
`secretFile` supplies `RELAY_ADMIN_TOKEN`.

`/status` returns a combined object for multiple relays:

```json
{ "ok": true, "relays": [ ... ], "totals": { "pendingGrants": 2, ... } }
```

`/health` returns `ok: true` only when every configured relay is ready.

## Comment cleanup

The relay reuses its current manifest comment and unchanged v2 shards; only
changed shard revisions are new comments. After a newer manifest is published it
deletes its own superseded comments for the current period:

```bash
node dist/cli.js cleanup
```

The command has no grace window. Automatic cleanup runs after a publish and on
an hourly cycle with a 15-minute age grace. It keeps other periods, the current
manifest/parts/shards, and any comment with replies or votes. The creator's
dashboard has its own **Delete old bulletin comments** action for
creator-authored comments; a relay cannot delete those.

## Docker

```bash
node dist/cli.js init ...             # produces relay.config.json and data/
docker compose build
docker compose up -d
docker compose exec relay node dist/cli.js status
curl -fsS http://127.0.0.1:8787/health
curl -fsS -H "Authorization: Bearer $RELAY_ADMIN_TOKEN" http://127.0.0.1:8787/status
curl -fsS -H "Authorization: Bearer $RELAY_ADMIN_TOKEN" http://127.0.0.1:8787/metrics
```

The container runs as UID/GID 10001, read-only root filesystem, all caps
dropped, `no-new-privileges`, and only `/app/data` plus `/tmp` writable.

Set `admin.host` to `0.0.0.0` in the config for Docker (compose still publishes
only `127.0.0.1:8787`). Ensure the data volume is owned by UID 10001:

```bash
sudo chown -R 10001:10001 data
chmod 644 relay.config.json
```

Secrets are passed with `env_file`; the mounted `data/secrets.env` can remain
0600 on the host even when the container UID cannot read it, as long as the env
variables are present. The encrypted bundle itself must be readable by UID
10001 (0600 after `chown`).

## Admin surface

| Route | Auth | Purpose |
| --- | --- | --- |
| `GET /health` | none | liveness/readiness JSON: `ok` is false when the certificate or bundle period is invalid; the Docker healthcheck reads `ok` |
| `GET /status` | bearer token | last block, last payment, last bulletin, pending/queued, errors, RC, certificate expiry |
| `GET /metrics` | bearer token | Prometheus text |

Binds to `127.0.0.1` by default. There are no write endpoints. CORS is absent.

## Polling and confirmations

`hive.pollIntervalMs` controls the cycle interval (default 5 s).
`hive.confirmations` (default 1) is the minimum block depth before a payment can
be granted. By default the relay accepts a payment as soon as it is one block
deep, so a small membership grant follows the Hive block time rather than the
~20-block last-irreversible window. Set `hive.requireIrreversible: true` (or
`--require-irreversible`) to also wait for the node's last irreversible block;
that is slower by about a minute but rejects every head-block reorg. If a node
no longer retains an old transaction, the relay accepts a payment only after a
conservative age fallback of at least 10 minutes (longer for high confirmation
settings).

History is filtered to `transfer`, `recurrent_transfer`,
`fill_recurrent_transfer` and `failed_recurrent_transfer`, paginated backwards,
and capped by `hive.historyPages` × `hive.historyLimit`. A page-cap stop keeps
the cursor just above the oldest fetched row so the next cycle continues.

## v2 shards and reader devices

`bulletin.v2` defaults to `true`. Above `bulletin.shardThreshold` (default 300)
active reader keys, or after the period's latest bulletin is already v2, the
relay publishes a signed v2 sharded manifest. Unchanged shards keep their
revision and are not re-broadcast. Set `bulletin.v2: false` to force v1 parts
when the reader population has not adopted v2.

Registered reader devices are read in batches from
`posting_json_metadata["banksia.io"].reader.devices["<blog>"]` for active
subscriber accounts and cached for five minutes. A payment's memo reader key is
always included even when no registry entry exists.

## Outbox and crash recovery

1. Verified payment → `grants` row (`pending`) in SQLite. `txid` is the primary
   key; a replay is ignored.
2. Signed bulletin → `bulletins` row + `outbox` rows in one transaction, grants
   move to `queued`.
3. Broadcast manifest and parts. Before each broadcast the relay checks whether
   the deterministic comment already exists; a crash between DB commit and
   broadcast is retried with the same permlink. Grants become `granted` only
   after every outbox row is done.
4. On startup the relay reconciles the unfinished bulletin before polling again.

## Stale bundle period

The relay bundle carries one period/ring key. If the bundle period is not the
current UTC month, `run` pauses payment ingestion and issuance, `/health` reports
`ok: false` with `bundleCurrent: false`, and `doctor` fails the `bundle-period`
check. Export a fresh bundle from the dashboard and restart/import it. This
prevents grants being queued against an old period when a new month starts.

## Certificate checks

Every cycle and before every issuance the relay reads the creator account,
validates the certificate signature/time/scope/hash, and confirms the relay
account still controls the named posting key. Revocation or expiry stops new
grants immediately. Existing bulletins remain on chain but readers hide them.

## Status JSON

`relay status` prints the same object as `GET /status`. Useful fields:

- `certificate.valid`, `certificate.reason`, `certificate.notAfter`
- `period`, `bundleCurrent`, `lastBlock`, `lastPaymentAt`, `lastBulletin`
- `lastBulletin.version`, `.parts`, `.shards`
- `pendingGrants`, `queuedGrants`, `grantedGrants`, `pendingOutbox`
- `errors`, `warnings`, `lastError`, `relayRc`
- warnings include `bundle-period-stale`, `certificate-invalid:*`,
  `certificate-expires-soon` (under 14 days), `relay-rc-low` (under 5%) and
  `outbox-pending`
- `dryRun`, `startedAt`, `lastPollAt`

## Graceful shutdown

`SIGINT`/`SIGTERM` stop the loop, close the admin server and SQLite, and clear the
in-memory bundle reference. A broadcast already in flight is reconciled on the
next start.

## Backup and restore

Take an online, consistent backup without stopping the relay:

```bash
node dist/cli.js backup --config relay.config.json --to /secure/relay-2026-11.sqlite
```

The backup uses SQLite `VACUUM INTO`, writes mode 0600 and refuses to overwrite
an existing file. Restore by stopping the relay and replacing
`data/relay.sqlite` with the backup (remove stale `-wal`/`-shm` files first), then
run `doctor` before starting.

## Upgrades

1. Stop the container.
2. Run `relay backup --to <path>` or stop and copy the database.
3. Build the new image and run `doctor`.
4. Start. Old outbox rows are retried idempotently.

## Incident checklist

- **Certificate leak/abuse:** revoke by rewriting `blog.vault` without `relay`,
  rotate the relay posting key, then issue a new certificate.
- **Relay host compromise:** revoke, rotate the relay key, export a fresh relay
  bundle with a new passphrase/ring key, and assume the held keyring leaked.
- **RC exhaustion:** fund the relay account with RC or reduce the poll/part
  frequency; status exposes RC when the node supports `rc_api`.
- **Stale pointer:** expected. Readers fall back to container replies; the relay
  never writes creator metadata.
