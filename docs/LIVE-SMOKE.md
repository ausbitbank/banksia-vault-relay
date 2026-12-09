# Live smoke runbook

A real-chain smoke on a small test blog. This is the gate that proves the
payment, grant, reader and cancellation loop end to end.

## Preconditions

- Operator approval to spend a small amount of HBD.
- A test blog and HOM product (for example `alice-test/membership`, 0.100–1.000
  HBD, 24-hour recurrence, `executions: 2`) authored by the test blog account.
- A dedicated relay Hive account with posting key and RC.
- A creator test vault, certificate and relay bundle for the current period.
- A dedicated reader Hive account with enough HBD and its active key available.
- A test post with a small members-only section and one public teaser.

Do not use a production creator, production member, or anyone else's reader key.

## 1. Start the relay

```bash
node dist/cli.js init ...        # or `add` for an existing suite
node dist/cli.js doctor
node dist/cli.js run --dry-run   # one sample bulletin, no writes/broadcast
node dist/cli.js run
```

In another terminal:

```bash
curl -fsS http://127.0.0.1:8787/health
curl -fsS -H "Authorization: Bearer $RELAY_ADMIN_TOKEN" \
  http://127.0.0.1:8787/status
```

Record the health JSON, `certificate.notAfter`, `period`, relay account and
relay posting public key.

## 2. Subscribe with the test reader

Use Banksia's subscribe flow on the test product. Prefer a one-time `transfer`
first because it has no pair matching. The grant expiry follows the product's
`subscription_recurrence` plus 24 hours of grace; the legacy 31-day fallback
applies only to a payment with no recurrence. Then repeat with a recurrent
transfer for the cancel step.

Copy from the payment confirmation:

- txid
- amount and recipient
- memo product, reader key and `sub`

## 3. Confirm the grant

Within one poll + confirmation window:

```bash
node dist/cli.js status
```

Expected:

- `pendingGrants` returns to zero;
- `queuedGrants` returns to zero;
- `grantedGrants` increases by one;
- `lastBulletin` shows the expected `vault-<period>-<seq>` and the new version.

Find the bulletin under the creator's container. Confirm:

- comment author is the relay account;
- `json_metadata.banksia_vault_bulletin` has `signer` = relay account;
- `delegation.certHash` matches the current certificate;
- v1 parts or v2 shards referenced by the manifest exist on chain.

## 4. Reader unlock

Open the premium post in the same browser where the test reader key was created.
Expected:

- the teaser remains public;
- the member section unlocks;
- the network response contains the bulletin and ciphertext, not plaintext;
- a reload while signed in still unlocks;
- logout + reload returns the paywall and leaves no plaintext.

If the reader has a second device, register it and confirm the next relay
bulletin includes both device keys.

## 5. Restart and replay safety

Stop the relay after a payment is visible but before the bulletin is published
or while it is queued:

```bash
# Ctrl-C or docker compose stop
node dist/cli.js status
node dist/cli.js run
```

Expected:

- the unfinished bulletin is reconciled with the same permlink;
- no second grant is created for the same txid;
- `grantedGrants` increases once;
- restarting a second time changes nothing.

## 6. Cancel and expiry

For the recurrent plan, cancel with the Hive wallet/recurrent-payment UI or the
existing Banksia cancel flow. Confirm the chain shows no further fills.
Access must continue until the signed grant `expires` and then show:

> Your membership ended. Renew to keep reading.

A new bulletin should omit the expired entry when a later grant is issued.

Grants issued before the recurrence fix may still carry the old 31-day expiry.
Reissue them through the normal grant path; do not hand-edit a bulletin.

## 7. Relay-offline fallback

Stop the relay and revoke the certificate on the test blog (write `blog.vault`
without `relay`) or let a short test certificate expire.

Expected:

- the relay refuses new issuance;
- a reader with an existing unexpired grant still reads (until expiry);
- a reader without a grant sees the normal paywall;
- the creator's self-signed dashboard issuance still works;
- re-enabling a valid certificate restarts delegated issuance.

## 8. Record the evidence

Keep:

- relay commit/tag and image digest;
- config summary (redact secrets);
- `/health` and `/status` before/after;
- payment txids and amounts;
- bulletin permlinks and versions;
- reader unlock/cancel screenshots or timestamps;
- restart and fallback observations;
- any errors and the resulting issue links.

Pass the smoke only when every step is accounted for. A skipped cancel or
fallback step is a failed smoke, not a partial pass.
