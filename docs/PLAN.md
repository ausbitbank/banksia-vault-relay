# W90 implementation plan and locked-decision check

## Locked decisions (verified before coding)

| Decision | Verification |
| --- | --- |
| Self-hosted relay first | No hosted service, platform account, multi-tenant control plane or central queue exists. One process/one SQLite file. |
| Dedicated Hive relay account | Config requires `relayAccount !== blog`; the relay holds only that account's posting WIF. |
| No creator keys / no funds | No code path reads or stores a creator posting/active key, balance, wallet or transfer operation. |
| Content-key custody is the boundary | The encrypted relay bundle contains `keyring` + `ringKey`; SECURITY.md states the compromise model. |
| Optional | The main app keeps strict `signer === blog` defaults; the companion opts in with `allowRelay`/`allowDelegation`. No relay means the paywall/manual issue path. |
| No new crypto dependency | Only Node WebCrypto for AES-256-GCM, P-256 ECDH, HKDF-SHA256, PBKDF2-SHA256, SHA-256. `hive-tx` is used only for Hive posting signatures/transactions. |
| One blog per process | Every table is keyed by blog; the config has exactly one blog. Multi-blog remains additive. |
| Idempotent/fail-closed | `grants.txid` primary key; `(blog, period, seq)` bulletin uniqueness; outbox retried with deterministic permlinks; certificate must verify before every issuance. |

## Build order used

1. Protocol extension + certificate/bulletin/bundle schemas (`docs/PROTOCOL-RELAY.md`).
2. WebCrypto primitives and v1 vectors; independent payment/product verification.
3. Certificate validation, relay signing, parts, SQLite repository/outbox.
4. Relay loop, confirmations, reconciliation, dry-run, admin surface.
5. CLI/init/doctor/status, Docker, CI, docs.
6. Companion main-app reader/dashboard PR (separate repository/PR).

## Tests completed

- Unit: canonical JSON, base64url, SHA-256, AES-GCM, ring wrap, keyring seal,
  bulletin payload, payment plan/verification, certificate, replay/idempotency,
  parts, revocation, config, secrets, redaction, admin auth/metrics.
- Integration: mocked Hive payment → manifest/parts → reader decrypt; duplicate
  txid; confirmation wait; expired/wrong-key certificate; crash between commit
  and broadcast; dry-run; multi-part publish.
- Operational: Docker build, read-only non-root run, health/auth/headers.
- Main app: full suite and lint in the companion PR.

## Operator-gated

- Live HBD payment, grant, reader unlock, cancel and relay-offline fallback on a
  small test blog.
- Registry image publish and any main-app deployment. Neither is performed here.
