# Operator gates

The relay is ready for operator-supervised testing. These are the remaining
gates before mainstream use. None of them can be completed by the repository
alone; each needs an operator decision, funds, or an independent reviewer.

| Gate | Owner | Blocking? | Evidence to keep |
| --- | --- | --- | --- |
| Live payment smoke | Operator + creator | Yes | txids, relay status, bulletin permlink, reader unlock, cancel |
| Independent security review | External auditor | Yes for paid/mainstream | report, findings, fixes, retest |
| Registry image + signature | Operator | Yes for deployment | digest, `cosign verify`, SBOM, provenance |
| 7–30 day soak | Operator | Yes for mainstream | daily `/metrics`, warnings, backup restore |
| Backup/rotation/revocation drills | Operator | Yes | drill log and timestamps |
| Main-app deploy approval | Operator | Yes | deploy record and rollback plan |

## 1. Live smoke

Follow [`LIVE-SMOKE.md`](LIVE-SMOKE.md). Use a **test product** with a small HBD
price and a dedicated reader account. Do not use a production creator or a real
member's key.

Pass criteria:

- payment is queued, then granted exactly once;
- the reader unlocks with the test reader key;
- the relay restart does not double-grant;
- cancellation stops the renewal and access ends at the signed expiry;
- with the relay stopped or certificate revoked, a new reader sees the paywall
  and self-signed creator issuance still works.

## 2. Independent review

Use [`AUDIT-PACKET.md`](AUDIT-PACKET.md) as the scope. Ask the auditor to focus on
certificate/authority binding, replay/idempotency, content-key custody, outbox
crash recovery, admin auth and multi-tenant isolation. Publish a short summary
even if the full report is private.

Do not describe the relay as audited until the report and retest are complete.

## 3. Signed registry image

Tag `vX.Y.Z` only after the live smoke and review gates pass. The
[`release` workflow](../.github/workflows/release.yml) builds multi-arch images,
pushes to GHCR, signs keylessly with Cosign, attaches an SBOM attestation and
publishes build provenance.

Verify:

```bash
cosign verify ghcr.io/ausbitbank/banksia-vault-relay@sha256:<digest>
cosign verify-attestation --type spdxjson \
  ghcr.io/ausbitbank/banksia-vault-relay@sha256:<digest>
```

Record the digest in the GitHub release and in `docs/RELEASE-<version>.md`.

## 4. Soak

Follow [`SOAK.md`](SOAK.md). A short smoke proves the path; a soak proves the
operator notices stale bundles, expiring certificates, RC pressure, backup
failures and outbox retries before a paying creator does.

## 5. Drills

Run these once on a test suite and log the result:

1. `relay backup --to /secure/test.sqlite`; restore into a fresh data directory;
   confirm `doctor` and `status` still work.
2. Rotate a relay posting key; publish a new certificate; confirm the old relay
   process stops signing and the new one starts.
3. Revoke `blog.vault.relay`; confirm issuance stops and readers fall back to
   the paywall.
4. Import the next period bundle; confirm the stale-period pause clears.
5. Drain relay RC in a test account; confirm `/health` warns rather than
   busy-looping.
6. Kill the process between outbox commit and broadcast; confirm the same
   permlink is retried, not duplicated.

## 6. Deployment approval

The main-app companion is merged, but do not deploy it or the relay image to
production without the operator's explicit written approval. Keep the
self-sovereign path available and test the rollback: revoke the relay
certificate and confirm readers stay on the normal paywall/manual issuance path.
