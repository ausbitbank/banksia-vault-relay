# Release process

## Preconditions

- Live smoke passed on the tested commit.
- Independent review findings closed or explicitly accepted.
- Soak criteria met for the intended audience.
- Main-app companion deployed/tested where the relay will be used.
- Operator approves the tag and image publication.

## Tag and publish

```bash
git checkout main
git pull --ff-only
npm ci
npm run typecheck
npm test
npm run build
git tag -a v0.2.0 -m "Banksia Vault relay v0.2.0"
git push origin v0.2.0
```

The `release` workflow builds `linux/amd64` + `linux/arm64`, pushes the immutable
version tag to GHCR, signs the digest keylessly with Cosign, attaches an SPDX
SBOM attestation and publishes build provenance. Registry verification runs with
a two-minute timeout so a flaky transparency-log/network call cannot hang the
release indefinitely; the same commands can always be run manually.

Channel tags are promoted **only after verification**:

- stable tag (`v0.2.0`): `latest` and `stable` point at the signed digest;
- prerelease tag (`v0.2.0-rc.15`): `rc` moves, `latest`/`stable` stay put.

This keeps operator auto-updates on stable releases by default.

## Verify

```bash
IMAGE=ghcr.io/ausbitbank/banksia-vault-relay
DIGEST=sha256:...
ID=https://github.com/ausbitbank/banksia-vault-relay/.github/workflows/release.yml@refs/tags/v0.2.0-rc.2
cosign verify --certificate-identity "$ID" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$IMAGE@$DIGEST"
cosign verify-attestation --type spdxjson --certificate-identity "$ID" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com "$IMAGE@$DIGEST"
# Channel tags resolve to the same signed digest:
cosign verify --certificate-identity-regexp \
  '^https://github.com/ausbitbank/banksia-vault-relay/.github/workflows/release.yml@refs/tags/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  "$IMAGE:stable"
docker pull "$IMAGE@$DIGEST"
docker run --rm --read-only --cap-drop ALL \
  --security-opt no-new-privileges "$IMAGE@$DIGEST" --version
```

Record in the GitHub release:

- source commit and tag;
- image digest;
- `cosign verify` output or a link to the workflow run;
- source tarball checksum;
- test counts and CI run;
- live-smoke and soak evidence;
- known limitations and rollback instructions.

## Rollback

Stop the container, deploy the previous signed digest or the self-hosted source
tag, and revoke the current relay certificate if the image/key may be suspect.
The main app remains on the self-sovereign path when no relay cert is present.
