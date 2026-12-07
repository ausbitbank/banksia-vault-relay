# Banksia Vault relay

An optional, self-hosted relay for **Banksia Vault** (`banksia.vault@1`). It
watches verified HBD subscription payments for one creator blog and publishes
signed delegated grant bulletins while the creator is offline.

- The relay posts from its **own** Hive account with its own posting key.
- It never receives the creator's posting/active key and never moves funds.
- The main Banksia app remains fully usable, and unchanged in its
  self-sovereign path, without a relay.
- Content-key custody is the trust boundary: a compromised relay can leak
  content or issue free grants, but cannot post as the creator or move funds.
- A bundle can carry named-tier key sets; the relay seals `tierKeyrings` and
  issues the product's declared tier. A missing tier stops issuance.
- One relay can verify several product posts for the same blog. This is how
  Banksia membership levels work: every level is a separate HOM product, all
  products on one relay share one container, and a product may inherit lower
  tiers.

Base spec: [`banksia.vault@1`](https://github.com/ausbitbank/banksia.io/blob/master/docs/integrations/vault-protocol.md).
Relay spec: [`docs/PROTOCOL-RELAY.md`](docs/PROTOCOL-RELAY.md). Operations:
[`docs/OPERATIONS.md`](docs/OPERATIONS.md). Threat model:
[`docs/SECURITY.md`](docs/SECURITY.md). Companion main-app changes:
[`docs/INTEGRATION.md`](docs/INTEGRATION.md).

Before a production/paying deployment: [`docs/OPERATOR-GATES.md`](docs/OPERATOR-GATES.md),
[`docs/LIVE-SMOKE.md`](docs/LIVE-SMOKE.md), [`docs/AUDIT-PACKET.md`](docs/AUDIT-PACKET.md),
[`docs/SOAK.md`](docs/SOAK.md) and [`docs/RELEASE-PROCESS.md`](docs/RELEASE-PROCESS.md).

## Quickstart (under 10 minutes)

Requirements: Node 22.22+ or 24.15+, npm, a dedicated Hive relay account, and a
creator-exported relay bundle (dashboard → Vault → Relay → Export bundle).

```bash
git clone https://github.com/ausbitbank/banksia-vault-relay.git
cd banksia-vault-relay
npm ci
npm run build

# Interactive; pass --blog/--product/--relay-account/--bundle/--portal-url to
# skip prompts. Repeat --product for membership levels. Levels share one
# container and may inherit lower tiers. The portal URL is required to run.
node dist/cli.js init

node dist/cli.js doctor
node dist/cli.js run --dry-run      # one sample cycle: no DB write, no broadcast
node dist/cli.js run

# Add another blog/relay pair to the same setup at any time:
node dist/cli.js add --blog bob --product bob/membership --relay-account bob-relay --bundle ./bob-bundle.json
node dist/cli.js list
node dist/cli.js doctor

```

`init` creates `relay.config.json`, `data/relay-bundle.json` and a 0600
`data/secrets.env` containing the relay posting WIF, bundle passphrase and admin
token. Never commit them.

### Managed hosting (start empty, add tenants from the app)

A managed provider does not need a bundle before starting. `bootstrap` writes an
empty v2 suite and the relay serves `/health` with `relays: []` until a tenant
arrives:

```bash
node dist/cli.js bootstrap \
  --relay-account <relay-account> \
  --portal-url https://relay.example.com \
  --admin-host 0.0.0.0 --admin-port 8787
node dist/cli.js doctor   # passes with zero tenants
node dist/cli.js run
```

The relay checks each relay account's HP/RC every 15 minutes (`statusCheckMs`)
and writes a status snapshot to that account's `posting_json_metadata`
(`banksia.io.vault_relay`) only when something meaningful changes: version,
restart, tenant count, capacity or relay health. Suites with several relay
accounts publish one snapshot per account, and the suite-level `relayAccount`
from `bootstrap` keeps its snapshot even when tenants use their own accounts.
Set `"statusCheckMs": 0` to disable it. Readers use the relay account as the
source of truth instead of polling a URL.

Every relay must name its public upload portal. `run` refuses to start without
`portal` in `relay.config.json`; `doctor` reports it as a failed check.

`bootstrap` enables `bulletin.allowStaleBundle` by default: a creator-approved
bundle keeps working across UTC month boundaries and `/health` warns with
`bundle-period-old` instead of pausing. Pass `--require-current-bundle` to keep
the strict per-month behaviour. The upload worker (see the Banksia repo
`deploy/relay-portal/`) adds each tenant with `add`-equivalent files and restarts
the relay.

The bundle is period-specific. At the start of a new month, export a fresh bundle
from the dashboard; without `allowStaleBundle`, `run` pauses and `/health` turns
unhealthy while the bundle period is stale.

Admin (loopback by default):

```bash
curl -fsS http://127.0.0.1:8787/health
curl -fsS -H "Authorization: Bearer $RELAY_ADMIN_TOKEN" http://127.0.0.1:8787/status
curl -fsS -H "Authorization: Bearer $RELAY_ADMIN_TOKEN" http://127.0.0.1:8787/metrics
```

## Docker

```bash
docker compose build
docker compose up -d
docker compose ps
docker compose exec relay node dist/cli.js status
```

The image is multi-stage, runs as non-root UID 10001, uses a read-only root
filesystem, drops all capabilities, mounts `./data` and expects
`./relay.config.json` plus `./data/secrets.env`.

For a container, set `admin.host` to `0.0.0.0` in `relay.config.json`; compose
publishes it only on host loopback (`127.0.0.1:8787`). Make the mounted data
readable/writable by UID 10001:

```bash
sudo chown -R 10001:10001 data
chmod 644 relay.config.json
```

### Automatic updates (opt-in)

`latest`/`stable` only move on non-prerelease tags; prerelease tags move `rc`.
To let the node follow the stable channel:

```bash
cp .env.example .env
# set RELAY_IMAGE_TAG=stable and COMPOSE_PROFILES=auto-update
docker compose up -d
```

`stable` exists after the first non-prerelease release; until then use `latest`
(also stable-only after channel promotion) or pin the current version tag.
Test nodes can set `RELAY_IMAGE_TAG=edge` to follow every successful `main`
build. The Watchtower profile recreates only the relay when a new image appears.
It requires a writable Docker socket. For signature-verified updates, use the
host systemd timer in [`docs/OPERATIONS.md`](docs/OPERATIONS.md) instead.

## CLI

| Command | Purpose |
| --- | --- |
| `bootstrap` | empty managed-host setup, no bundle, writes 0600 secrets |
| `init` | interactive/flag setup, imports the encrypted bundle, writes 0600 secrets |
| `doctor` | Hive connectivity, chain id, relay key/authority/RC, certificate, bundle, every product, shared container/tier, no-broadcast sample bulletin |
| `run` | run all configured blogs plus one admin server; `--dry-run` writes/broadcasts nothing |
| `add` | add a blog/relay account to an existing setup, create its secret file and import its bundle |
| `list` | list configured blog/relay pairs and their bundle/secret files |
| `status` | print the status JSON from SQLite |
| `cleanup` | delete superseded relay-authored bulletin/shard/part comments for the current period |
| `backup` | consistent online SQLite backup (`--to <path>`), mode 0600, never overwrites |

## Comment cleanup

The relay deletes its own superseded same-period bulletin, part and shard
comments after a newer manifest is published. It keeps other periods, the
current manifest/parts/shards, any comment with replies or votes, and comments
past Hive's seven-day deletable window. Automatic cleanup runs with a 15-minute
grace window; `node dist/cli.js cleanup` performs an immediate
operator-triggered pass.

## How it works

1. Decrypt the relay bundle into memory.
2. Verify the current creator certificate from `blog.vault.relay` (signature,
   blog, delegate account/key, scope, window, hash, relay posting authority).
3. Read each configured HOM product post; derive recipient, HBD amount and
   recurrence from the chain — never from `blog.vault.price` or a URL. Products
   for one blog must share one container. Their tiers may differ; each product
   can inherit lower tiers.
4. Poll filtered account history, paginate backwards and wait for the configured
   confirmation depth (one block by default; optional irreversible-block gate).
   A one-row probe skips full pages while idle, and confirmation reads the block
   carried by the history row instead of doing a transaction lookup per payment.
5. Verify recipient, amount, product, reader key, `sub`, one-time 40-day window,
   recurrence and txid uniqueness.
6. Persist the grant (`txid` primary key) before any chain write.
7. Include reader device keys registered under each active subscriber account,
   so a member's other authorized devices keep access. Revoked keys are excluded
   even when they are the payment memo key, and a device-list change forces one
   bulletin without waiting for a new payment.
8. Build a signed manifest and comments, persist the outbox atomically, then
   broadcast parts/shards before the manifest. A crash is reconciled with the
   same deterministic permlinks.
9. Use v2 sharded bulletins above the configured threshold (default 300 entries)
   or after a blog has adopted v2. Unchanged shards keep their revision/hash;
   only changed shards are republished. Shard count is capped at 512; above
   256 shards the manifest sets `shardAlg: 2` so every shard is reachable.
10. Mark grants only after every outbox item is on chain.
11. Re-check the certificate every 60 s and before every issuance; revocation
    stops new grants immediately.

## Limits

- A single process can serve one blog (v1 config) or many (`v2` `relays[]`);
  SQLite state is keyed by blog and shared by the suite.
- Text-only Vault; media URLs remain public.
- No hosting, payment custody, platform balance, relay hot wallet or creator
  active key.
- SQLite is single-process; do not run two instances on one database file.
- Readers must use a Banksia build with the companion relay-aware change.

## Test

```bash
npm test
npm run typecheck
```

The suite covers v1 crypto vectors, payment verification, certificate
validation/expiry/scope/revocation, bulletin signatures, multi-part hashes,
idempotency/replay, crash reconciliation, dry-run, config/secrets, idle-history
probing, block-based confirmation, backoff and a mocked-Hive end-to-end path. A
live smoke requires an operator-approved test blog and a small real payment.

## License

Public domain (Unlicense).
