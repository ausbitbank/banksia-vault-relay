# Independent review packet

This is the starting scope for an external security review of the optional
Banksia Vault relay. The relay has automated tests but **has not been
independently audited**.

## Artifacts to give the reviewer

- Repository and exact commit/tag.
- `docs/PROTOCOL-RELAY.md`, `docs/SECURITY.md`, `docs/OPERATIONS.md`.
- Main protocol `docs/integrations/vault-protocol.md` §7.4–§7.6 and §9.
- Main app companion: `docs/integrations/vault-relay.md`,
  `src/services/vaultRelay.js`, `src/services/vaultUnlock.js`.
- Test suite, typecheck output, Dockerfile/compose and CI configuration.
- A redacted sample config, bundle envelope (no passphrase), v1 part bulletin and
  v2 sharded bulletin.
- Live-smoke evidence when available.

## Highest-risk invariants

1. **Certificate authority.** A relay cannot issue unless the current creator
   certificate verifies against the creator posting authority, names the relay
   account and posting key, includes both scopes, is inside its time window, and
   the relay account still controls the named posting key.
2. **Signed bytes.** Certificate hash and signature verification use the exact
   published certificate without `sig`; timestamps are not re-normalised.
3. **Payment truth.** Recipient, amount, currency, product, plan and recurrence
   come from the chain product post, never `blog.vault.price`, a URL or a request.
4. **Replay.** `grants.txid` is unique; a replay cannot create a second grant or
   a second outbox row.
5. **Confirmation.** A payment is not granted before the configured depth and the
   irreversible block (with a conservative age fallback where a node no longer
   retains the tx).
6. **Outbox crash safety.** Bulletin/parts/shards and outbox rows commit
   atomically; broadcast is idempotent by deterministic permlink; grants become
   granted only after every comment is on chain.
7. **Content-key custody.** The bundle is encrypted at rest; plaintext keys are
   only in memory; logs and SQLite never contain the bundle passphrase, posting
   WIF or plaintext keyrings (member or named tiers).
8. **Reader fail-closed.** Missing, expired, revoked, wrong-blog, wrong-scope,
   wrong-key or tampered certificates/shard/part hashes never yield plaintext.
9. **Admin boundary.** Only loopback by default, bearer token on `/status` and
   `/metrics`, no CORS, no write routes, strict headers, bounded RPC responses.
10. **Multi-tenant isolation.** All state is blog-keyed; one relay cannot read or
    sign another tenant's bundle/certificate; admin status does not cross-leak
    secrets.
11. **Path traversal / file handling.** Config, bundle and secret paths are
    constrained; generated backups cannot overwrite arbitrary files.
12. **DoS.** History pagination, response size, part/shard count, shard width and
    comment sizes are bounded; malformed chain objects do not crash the loop.

## Suggested review tasks

- Reimplement the v1 crypto vectors and one v2 shard/reader round-trip
  independently.
- Attempt certificate substitution, relay-account rotation, expired/revoked
  certificates, wrong scope and replayed certificate hashes.
- Attempt payment replay, wrong recipient/amount/product, memo confusion,
  off-curve reader keys, future timestamps and a payment seen before
  irreversibility.
- Kill the process at each outbox transition and verify no duplicate/lost grants.
- Inspect SQLite for secret material after a crash.
- Fuzz `canonicalJson`, base64url, bundle envelopes, shard tuples and v1/v2
  manifests.
- Review the Dockerfile, compose and admin server for privilege/network issues.
- Review multi-relay secret loading and status aggregation for cross-tenant
  leakage.
- Check the main-app delegated reader path, stale-pointer fallback and device
  registry inclusion.

## Out of scope

- Hive consensus, the Hive RPC nodes, the creator/reader browsers and wallets.
- The HBD payment rail itself.
- Banksia's hosting/billing control plane (not built).
- DRM or prevention of subscriber re-sharing.
- Recovery of a lost creator vault or reader private key.

## Deliverable

Ask for:

- a written report with severity and reproduction;
- an explicit statement on each highest-risk invariant;
- fixes or accepted-risk notes;
- a retest of every high/critical finding;
- permission to publish a summary and the commit tested.
