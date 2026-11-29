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

The image digest is recorded by the `release` workflow and the GitHub release.
