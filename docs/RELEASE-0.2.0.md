# v0.2.0

Stable release of the optional Banksia Vault relay.

## Highlights

- **Idle-cheap polling:** a one-row history probe skips full pages while idle;
  active pages are capped before normal catch-up pagination.
- **Fewer RPCs per payment:** confirmation uses the block carried by the history
  row; certificate account reads are batched and forced checks are coalesced.
- **Faster subscriber databases:** targeted SQLite indexes and no per-poll scan
  of every historical txid.
- **Safer recovery:** pending grants survive bundle-period changes, expired
  grants are retired, and unfinished bulletins signed for an old ring, period or
  certificate are reissued rather than published.
- **Cleaner chain writes:** cleanup skips comments past Hive's seven-day
  deletable window, and broadcast application errors are not replayed across
  nodes.
- **Operator tooling:** opt-in auto-update profiles, stable/rc release channels,
  zero-tenant `doctor` checks, per-account status metadata, `failedGrants`
  metrics, and one-shot no-write `run --dry-run`.

## Image

- Tag: `v0.2.0`
- Channels: `latest`, `stable` (same signed digest)
- Digest: `sha256:2307ae8c97163b56cd03c554ecbec853c60144a81d7104b1cf168fa385187c8f`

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

- CI tests: 96 passing across 11 files.
- `npm run typecheck`, `npm test`, `npm run build`.
- Compose validated with and without the `auto-update` profile.
- Release workflow built and signed the image, attached the SPDX SBOM
  attestation and buildx provenance.
- The published digest was independently verified with Cosign (signature,
  transparency-log inclusion and SPDX attestation) before `latest`/`stable`
  were promoted. The GitHub-hosted post-signature verification step hit the
  runner timeout, so promotion used the explicit recovery path after the local
  verification above.

## Upgrade

Pinned deployment:

```bash
docker compose pull relay
docker compose up -d relay
docker compose exec relay node dist/cli.js status
```

Auto-update is opt-in; see `docs/OPERATIONS.md`. Stable operators can follow
`latest`/`stable`; prerelease testers can follow `rc`.

## Rollback

Pin the previous image tag/digest and recreate the relay. On relay.ausbit.dev the
pre-upgrade SQLite backup and previous compose file are retained under `data/`
and `docker-compose.yml.bak-*`.

## Operator gates

This release is not a claim that the independent review, live payment smoke or
7–30 day soak in `docs/OPERATOR-GATES.md` are complete. Record operator-specific
evidence separately before treating the deployment as audited or mainstream.
