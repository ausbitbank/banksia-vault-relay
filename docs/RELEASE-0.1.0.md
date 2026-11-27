# v0.1.0 — first relay release

Optional self-hosted Banksia Vault relay. No hosted service, no payment custody,
no creator keys.

## Artifact

- Source commit: tagged `v0.1.0`.
- Local multi-stage image built from this commit:
  `banksia-vault-relay:0.1.0`
- Image manifest digest:
  `sha256:768698a5bbdc4acb8dbaa6cd781bceb832af27c5165cf9a10e52bfab62e1a970`
- Runtime: Node 24.15.0 bookworm-slim, non-root UID/GID 10001, read-only root
  filesystem, all caps dropped.

A registry-pushed digest is recorded in the GitHub release when an operator
publishes the image. The digest above is the exact local image used for the
Docker smoke.

## Included

- Node 22/24 TypeScript service, built-in SQLite (`node:sqlite`), no native
  addon; WAL and an idempotent outbox.
- CLI: `init`, `doctor`, `run`, `status`; mandatory `--dry-run`.
- `banksia.vault.relay@1` certificate, delegated bulletin and encrypted bundle.
- Independent WebCrypto v1 crypto/payment verification.
- Filtered paginated history, confirmation depth + irreversible-block check.
- Multi-part bulletins, certificate re-check before every issuance.
- Admin `/health`, authenticated `/status` and `/metrics`, strict headers.
- Docker/compose, non-root/read-only runtime, CI with SBOM and dependency audit.
- Unit + mocked-Hive integration tests; full main-app companion tests.

## Verification

- Relay: `45` tests / `7` files pass; `npm run typecheck` clean; `npm audit`
  reports 0 vulnerabilities.
- Main app companion: full suite `2108` tests / `220` files pass in the companion
  branch; `eslint .` clean.
- Docker smoke: image builds, runs read-only as UID 10001, `/health` 200,
  unauthenticated `/status` 401, authenticated `/status` 200, strict headers.
- Live smoke: **not run**; requires operator approval, a test blog and a small
  real HBD payment.

## Known limitations

- One blog per process; no multi-blog admin UI.
- Text-only Vault; media URLs remain public.
- The relay holds the keyring and can issue free grants if compromised. Short
  certificate windows and revocation are the controls.
- SQLite is single-process.
- A live payment/reader/cancel smoke and registry publish remain operator-gated.
- Delegated bulletins require the companion main-app change; old Banksia builds
  keep rejecting them and remain on the self-sovereign path.

## Rollback

Stop the relay, revoke the certificate by rewriting `blog.vault` without
`relay`, and leave the main app on the self-sovereign path. No funds or creator
keys are held by the relay.
