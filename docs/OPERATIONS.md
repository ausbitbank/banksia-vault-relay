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

For membership levels, repeat `--product` for every active level product. All
level products must declare the same container; tiers may differ and a product
can inherit lower tiers (Banksia's default levels use `banksia-vault`):

```bash
node dist/cli.js init \
  --blog alice \
  --product alice/membership \
  --product alice/membership-patron \
  --container banksia-vault \
  --relay-account alice-relay \
  --bundle ./relay-bundle.json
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
`secretFile` supplies `RELAY_ADMIN_TOKEN` and, when a provider `relayAccount` is
configured, its `RELAY_POSTING_WIF` for the public status snapshot.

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
manifest/parts/shards, any comment with replies or votes, and comments older
than Hive's seven-day deletable window (the chain rejects those deletes). The
creator's dashboard has its own **Delete old bulletin comments** action for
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

`hive.pollIntervalMs` controls the idle delay between cycles (default 5 s). The
delay is jittered slightly so multiple tenants do not poll in lockstep. A failed
cycle uses capped exponential backoff (up to 60 s) with jitter and resets on the
next success.

Each cycle first asks for the **newest matching history row only** (limit 1). If
that row's index is at or below the stored cursor, nothing can have arrived and
the relay stops there — an idle tenant downloads one row instead of a full page.
When activity is detected, a capped 100-row active page is fetched; deeper
catch-up pages use `hive.historyLimit`. The product post is only read when a row
actually carries a Vault payment memo for the blog. In a multi-tenant suite that
shares Hive nodes, one client is shared per node set and the head-block read is
coalesced for 1 s.

History is filtered to `transfer`, `recurrent_transfer`,
`fill_recurrent_transfer` and `failed_recurrent_transfer`, paginated backwards,
and capped by `hive.historyPages` × `hive.historyLimit` per cycle. An account
whose 40-day transfer history exceeds that bound needs higher settings (or a
HAF/indexer); this is the pagination limit noted in `docs/SECURITY.md`.

`hive.confirmations` (default 1) is the minimum block depth before a payment can
be granted. Account-history rows include their block, so depth is checked
directly; `get_transaction` is only a fallback for a row that omits it. By
default the relay accepts a payment as soon as it is one block deep, so a small
membership grant follows the Hive block time rather than the ~20-block
last-irreversible window. Set `hive.requireIrreversible: true` (or
`--require-irreversible`) to also wait for the node's last irreversible block;
that is slower by about a minute but rejects every head-block reorg. If a node
no longer retains an old transaction, the relay accepts a payment only after a
conservative age fallback of at least 10 minutes (longer for high confirmation
settings).

The cycle's RC snapshot is refreshed at most once every five minutes; the
status publisher reads capacity on its own `statusCheckMs` timer. RC is
advisory and does not gate issuance. Forced certificate checks (before signing
and broadcasting) are coalesced to at most one account read every five seconds,
so a large multi-part bulletin does not turn into one account lookup per
signature. Both Hive accounts needed by a certificate check are fetched in one
request.

Polling cost is roughly one tiny history probe per tenant per cycle plus the
shared head read. For a large suite, raise `hive.pollIntervalMs` (for example
10–15 s) and/or point the suite at a Hive node you operate; Hive does not offer
a multi-account history subscription that would replace the per-tenant probe.

## v2 shards and reader devices

`bulletin.v2` defaults to `true`. Above `bulletin.shardThreshold` (default 300)
active reader keys, or after the period's latest bulletin is already v2, the
relay publishes a signed v2 sharded manifest. Unchanged shards keep their
revision and are not re-broadcast. Set `bulletin.v2: false` to force v1 parts
when the reader population has not adopted v2.

Shard count is capped at 512. Above 256 shards the manifest carries
`shardAlg: 2` and readers are plotted from 32 bits of the thumbprint; legacy
manifests keep the first-byte plot. With 200 grants per shard this covers about
100,000 members at target density and ~140,000 before a shard reaches the 60 KB
comment limit. A 512-shard manifest with a long archive keyring stays around
34 KB, so the signed manifest is not the bottleneck.

Registered reader devices are read in batches from
`posting_json_metadata["banksia.io"].reader.devices["<blog>"]` for active
subscriber accounts and cached for five minutes. A payment's memo reader key is
always included even when no registry entry exists. Keys in
`banksia.io.reader.revoked["<blog>"]` are excluded even if they are the payment
memo key; rotation relies on that to retire the old device. A changed device
list forces one bulletin even when no payment is pending.

## Creator revocation list

The creator can revoke a member from the Banksia dashboard. The app writes the
account into the public, creator-signed
`posting_json_metadata["banksia.io"].blog.vault.revoked` array and queues a new
bulletin without that member's keys.

The relay reads this list (cached for 60 seconds) before every issuance. It
omits revoked accounts and every reader key registered for them, and it also
skips a revoked gift recipient. The list is public metadata, contains no key
material, and is capped at 30 accounts by the app to fit the vault object's
1,200-byte budget. The relay accepts up to 1,000 entries for forward
compatibility if a signed comment-based list replaces it.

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
   If that bulletin was signed for an earlier bundle period or ring (for example
   a rotation between the DB commit and broadcast), it is marked failed and its
   grants return to `pending` so they are reissued with the current bundle.

## Stale bundle period

The relay bundle carries one period with a member ring key and any named-tier
ring keys. If the bundle period is not the
current UTC month, `run` pauses payment ingestion and issuance, `/health` reports
`ok: false` with `bundleCurrent: false`, and `doctor` fails the `bundle-period`
check. Export a fresh bundle from the dashboard and restart/import it. This
prevents grants being queued against an old period when a new month starts.
A bundle exported from a vault with named tiers must include the product tier;
otherwise `doctor` fails `bundle-tier` and issuance stops instead of using the
member key. A bundle exported before the dashboard added `tierKeys` is still a
valid member bundle, but it cannot serve a named product tier: update the app,
re-export the bundle, and re-run `doctor`.

## Certificate checks

Every cycle and before every issuance the relay reads the creator account,
validates the certificate signature/time/scope/hash, and confirms the relay
account still controls the named posting key. Revocation or expiry stops new
grants immediately. Existing bulletins remain on chain but readers hide them.

## Status JSON

With several relay accounts, each account's `posting_json_metadata` receives a
snapshot for the tenants it serves. `relay status` prints the same object as
`GET /status`. Useful fields:

- `certificate.valid`, `certificate.reason`, `certificate.notAfter`
- `period`, `bundleCurrent`, `lastBlock`, `lastPaymentAt`, `lastBulletin`
- `lastBulletin.version`, `.parts`, `.shards`
- `pendingGrants`, `queuedGrants`, `grantedGrants`, `failedGrants`,
  `pendingOutbox`
- `errors`, `warnings`, `lastError`, `relayRc`
- warnings include `bundle-period-stale`, `certificate-invalid:*`,
  `certificate-expires-soon` (under 14 days), `relay-rc-low` (under 5%),
  `outbox-pending` and `poll-stalled` (no successful poll for six intervals)
- `dryRun`, `startedAt`, `lastPollAt`

## Graceful shutdown

`SIGINT`/`SIGTERM` stop the loop and allow an in-flight cycle to finish (up to
25 s), then flush the throttled head/poll timestamps, close the admin server and
SQLite, and clear the in-memory bundle reference. The compose file sets
`stop_grace_period: 40s` so Docker does not send `SIGKILL` first. A broadcast
that is still uncertain is reconciled on the next start.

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

### Release channels

| Tag | Moves when |
| --- | --- |
| `latest`, `stable` | non-prerelease `v*` tags only; promoted after Cosign verification |
| `rc` | every prerelease tag such as `v0.2.0-rc.15` |
| `edge` | every successful push to `main`; amd64-only test build, signed by `edge.yml` |
| `vX.Y.Z` | never; use it to pin a deployment or roll back |

`latest` and `stable` point at the same signed digest for a stable release.
Prerelease tags do not move `latest`/`stable`. Until the first stable release
after channel promotion exists, `stable` may be absent; use `latest` or pin the
current `vX.Y.Z` tag until then.

`edge` deliberately moves on every successful `main` build and is intended for
test nodes, not production membership traffic. It is amd64-only, reports its
source SHA in `/health`, and is signed by the `edge.yml` workflow.

### Automatic updates (Docker)

Choose **one** mechanism. A test node that should follow the newest `main` build
sets `RELAY_IMAGE_TAG=edge`; the verified script also needs
`RELAY_COSIGN_IDENTITY='^https://github\.com/ausbitbank/banksia-vault-relay/\.github/workflows/edge\.yml@refs/heads/main$'`.

**Watchtower profile (simple, no signature check).** This uses the maintained
`nickfedor/watchtower` fork, pinned in compose. Copy `.env.example` to
`.env` (or add these keys to an existing `.env`), set
`RELAY_IMAGE_TAG=stable` and `COMPOSE_PROFILES=auto-update`, then:

```bash
docker compose up -d
```

The sidecar checks every `RELAY_UPDATE_INTERVAL` seconds (default 900) and
recreates only the labelled relay container when its image digest changes. It
needs a writable Docker socket, which is root-equivalent on the host. It trusts
the release workflow and registry; it does not run `cosign verify`. To disable
it, stop the updater and remove `COMPOSE_PROFILES`:

```bash
docker stop banksia-vault-relay-updater
docker rm banksia-vault-relay-updater
```

**Verified host timer (recommended).** The script pulls the configured channel,
verifies the pulled image digest against the keyless Cosign release identity,
recreates only the relay, and waits for health:

```bash
# install cosign: https://docs.sigstore.dev/cosign/installation/
sudo cp deploy/systemd/banksia-vault-relay-update.* /etc/systemd/system/
sudoedit /etc/systemd/system/banksia-vault-relay-update.service  # WorkingDirectory
sudo systemctl daemon-reload
sudo systemctl enable --now banksia-vault-relay-update.timer
journalctl -u banksia-vault-relay-update.service -f
```

The systemd units run every 15 minutes after a 5-minute boot delay. If the GHCR
package is private, give root Docker credentials (`sudo docker login ghcr.io`).
The script expects a pulled registry image; set `RELAY_UPDATE_SKIP_VERIFY=1`
only when another signature/authorisation check is in place. Disable with
`sudo systemctl disable --now banksia-vault-relay-update.timer`. Do not enable
Watchtower at the same time.

Automatic updates apply a new image but do not roll back a bad release. If the
health wait fails, pin the previous version:

```bash
# .env
RELAY_IMAGE_TAG=v0.2.0
docker compose up -d relay
```

### Manual upgrade

1. Run `relay backup --to <path>` or stop and copy the database.
2. Pull or build the new image and run `doctor`.
3. Start. Old outbox rows are retried idempotently.

## Incident checklist

- **Certificate leak/abuse:** revoke by rewriting `blog.vault` without `relay`,
  rotate the relay posting key, then issue a new certificate.
- **Relay host compromise:** revoke, rotate the relay key, export a fresh relay
  bundle with a new passphrase/ring key, and assume the held keyring leaked.
- **RC exhaustion:** fund the relay account with RC or reduce the poll/part
  frequency; status exposes RC when the node supports `rc_api`.
- **Stale pointer:** expected. Readers fall back to container replies; the relay
  never writes creator metadata.
