# Companion integration in the main Banksia app

This is the companion PR described by W90. It is additive and optional: the
self-sovereign v1 path is unchanged, and no relay code runs when
`blog.vault.relay` is absent.

## Files changed

| File | Change |
| --- | --- |
| `src/services/vaultRelay.js` | **new**: certificate build/sign/parse/verify, delegated-bulletin verification, encrypted relay-bundle export/import helpers |
| `src/services/vaultSettings.js` | accepts and validates `vault.relay`; a malformed certificate is ignored with a warning so the base paywall stays enabled |
| `src/services/vaultUnlock.js` | opt-in `allowRelay`/`allowDelegation` verification, relay-authored container replies, newest-valid fallback |
| `src/stores/vault.js` | reader flow enables relay-aware resolution and verification |
| `src/pages/subscribe.vue` | grant polling enables relay-aware verification |
| `src/pages/blogVault.vue` | Relay dashboard: create/re-issue/revoke certificate, export bundle, status |
| `tests/unit/vault-relay.spec.js` | **new**: certificate, bundle, delegated bulletin, stale-pointer fallback |
| `tests/unit/vault-settings.spec.js` | the pre-relay “relay is unknown” assertion now validates a malformed relay certificate |

## Certificate write

The dashboard reads `blog.vault.relay`, shows `valid`/`expired`/`none`, the relay
account, its posting key and the latest delegated bulletin. “Create certificate”:

1. fetch the relay account and take its first posting key from on-chain
   authority (the creator never types a private key);
2. `buildRelayCertificate({ blog, delegateAccount, delegatePublicKey, days: 90 })`;
3. sign with the creator's posting key via `signVaultPayload`;
4. verify locally against the creator account and relay authority;
5. `updateBlog(..., { vault: { ...vaultSettings, relay: signed } })` and queue the
   posting `account_update2`.

“Revoke relay” writes the same `vault` object without `relay`. Revocation is
immediate for readers and the relay stops at its next certificate check.

## Bundle export

With the vault unlocked, the dashboard calls `createRelayBundle` with the
current `keyring`, `ringKey`, `ringKid`, `period` and `ringId`, the vault's
optional `tierKeys`, plus an operator-chosen 12+ character passphrase. It
downloads `banksia-relay-<blog>-<period>.json`. `ringId` lets the relay reuse
existing wrapped entries and shard revisions when issuers switch; the relay
falls back to a hash of `ringKey` for older bundles. The passphrase is never
included and is not stored.

`tierKeys` carries the creator vault's named tiers as
`{ kid, keyring, ringKid, ringKey, ringId? }`; `member` stays in the top-level
fields. The relay seals the member keyring as `keyring` and each named tier as
`tierKeyrings[tier]` with AAD `banksia.vault.keyring.v1|<blog>|<period>|<tier>`.
It wraps grants for the product's declared tier with that tier's ring key and
fails closed when the bundle lacks it. A bundle without `tierKeys` remains a
single-tier (member) bundle.

The bundle envelope and the sealed keyring may include `comp: "gzip"`. Both the
website and the relay gzip before AES-GCM, write `comp` only when it is strictly
smaller, and decompress with the same 1 MiB bound before parsing. `bytes` and
`hash` in content payloads always describe the uncompressed text.

## Reader verification

`resolveBulletin` and `verifyBulletin` keep their old strict defaults. The app
opts in with `{ allowRelay: true }` / `{ allowDelegation: true }`:

1. Collect pointer + container-reply candidates.
2. A creator-authored bulletin must still be `signer === blog`.
3. A relay-authored bulletin is accepted only when `signer === comment author`,
   `delegation` is present, and the current creator certificate verifies.
4. Verify `delegation.certHash` against the canonical certificate without `sig`.
5. Verify the bulletin with exactly `delegation.delegate`.
6. Try candidates newest-first and choose the newest **valid** one. A stale
   creator pointer or an invalid higher-sequence relay comment cannot shadow a
   valid bulletin.
7. Continue with the unchanged v1 expiry/unwrap/keyring/decrypt path.

If the certificate is absent, expired, wrong-blog, wrong-scope, wrong-key or
revoked, delegated bulletins are ignored and the normal paywall remains.

## Multiple membership levels

Membership levels can be support levels or content tiers. The app publishes one
HOM product per level; every level uses the same container, and each product
declares its own `tier` plus an optional `inherits` list. The relay accepts
`products: [...]` (or repeated `--product`), verifies each payment against the
product named in its memo, and publishes one shared bulletin with an entry for
the purchased tier and every inherited lower tier. Products with different
containers fail closed in `doctor` and at runtime; missing tier key sets stop
issuance.

## Deliberately unchanged

- Self-signed `signer === blog` verification and all v1 crypto/payment rules.
- The dashboard/auto-issue path, product publishing, reader keys, unlock path,
  paywall copy and CSP.
- No relay is required to configure, read, subscribe or cancel.
- The main app never receives the relay posting WIF and does not run relay
  watching.

## Deployment

The companion PR is not deployed automatically. Merge/deploy only with operator
approval after the main app gate and a test-blog smoke.
