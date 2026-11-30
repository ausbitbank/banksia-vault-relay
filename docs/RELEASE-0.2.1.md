# v0.2.1

Patch release on top of v0.2.0.

## Fixes

- One-time transfers now receive the product's subscription recurrence plus the
  24-hour grace window, matching the app issuer policy. The 31-day legacy expiry
  remains only when the product has no recurrence.
- Product validation now matches the app: case-insensitive content type and
  currency, boolean/numeric subscription flags, and the product-declared Vault
  container.
- Vault memo plans are trimmed before validation.
- Release verification now uses hard-kill timeouts and a documented
  transparency-log fallback so a Sigstore network stall cannot consume the
  entire release job.

## Image

- Tag: `v0.2.1`
- Channels: `latest`, `stable` (same signed digest)
- Digest: `sha256:72c6287d6bec2e6ab82d3c582f8fb30076e13b22c692c48c8234b3c88285ed0b`

Verify:

```bash
IMAGE=ghcr.io/ausbitbank/banksia-vault-relay
ID='^https://github.com/ausbitbank/banksia-vault-relay/.github/workflows/release.yml@refs/tags/'
cosign verify --certificate-identity-regexp "$ID" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$IMAGE:stable"
cosign verify-attestation --type spdxjson \
  --certificate-identity-regexp "$ID" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$IMAGE:stable"
```

## Verification

- CI tests: 100 passing across 11 files.
- `npm run typecheck`, `npm test`, `npm run build`.
- Compose validated with and without the `auto-update` profile.
- Release image signed and attested.
- The published digest was independently verified with Cosign (signature,
  transparency-log inclusion and SPDX attestation) before `latest`/`stable` were
  promoted. The GitHub-hosted post-signature verification stalled again; the
  explicit promotion workflow was used after the independent verification.

## Upgrade

```bash
docker compose pull relay
docker compose up -d relay
docker compose exec relay node dist/cli.js status
```

## Rollback

Pin the previous stable image (`v0.2.0`) or a prior digest and recreate the
relay.

## Operator gates

This patch does not complete the independent review, live payment smoke or
7–30 day soak in `docs/OPERATOR-GATES.md`. Record operator-specific evidence
separately.
