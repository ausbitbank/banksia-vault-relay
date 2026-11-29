# v0.2.0-rc.2 — multi-relay test candidate

Release candidate for operator-supervised testing. Not audited; not for
mainstream/paid production use.

## Highlights

- v2 sharded, incremental bulletins with `banksia.vault.bulletin.v2`.
- Reader-device registry inclusion across multiple devices.
- Multi-blog/relay suite: one process, one SQLite DB, per-relay bundle/secrets.
- `relay add` / `relay list` for onboarding another blog without rebuilding.
- Relay-bundle `ringId` reuse with the main dashboard.
- Stale bundle period pauses ingestion/issuance and fails readiness.
- `relay backup` using SQLite `VACUUM INTO`.
- Operational warnings for stale bundle, expiring/invalid certificate, low RC
  and pending outbox.
- Docker healthcheck follows relay readiness.
- Signed multi-arch GHCR release workflow with Cosign, SBOM and provenance.

## Tests

- 55 relay tests across crypto vectors, payments, certificates, replay,
  outbox, v2 shards, devices, multi-config, backup and admin.
- Main-app full suite passed with delegated v2 coverage.
- Local Docker build/run verified non-root/read-only.

## Gates still open

- Live payment smoke (`docs/LIVE-SMOKE.md`).
- Independent review (`docs/AUDIT-PACKET.md`).
- 7–30 day soak (`docs/SOAK.md`).
- Operator backup/rotation/revocation drills.

## Image

```text
ghcr.io/ausbitbank/banksia-vault-relay:v0.2.0-rc.2
ghcr.io/ausbitbank/banksia-vault-relay@sha256:5148c2208478d9d46903e8b59880e8fecf2113d4409fd84d4e7558c67881e657
```

The multi-arch image is signed keylessly with Cosign and carries an SPDX SBOM
attestation. The GitHub release workflow hung in its inline `cosign verify` step;
the same verification was run manually against the published digest and passed
(identity `.../release.yml@refs/tags/v0.2.0-rc.2`, issuer
`https://token.actions.githubusercontent.com`). Build provenance is attached by
`docker/build-push-action` (`provenance: mode=max`). The workflow now has a
two-minute verification timeout for future tags.

Verify:

```bash
cosign verify \
  --certificate-identity "https://github.com/ausbitbank/banksia-vault-relay/.github/workflows/release.yml@refs/tags/v0.2.0-rc.2" \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  ghcr.io/ausbitbank/banksia-vault-relay@sha256:5148c2208478d9d46903e8b59880e8fecf2113d4409fd84d4e7558c67881e657
```

