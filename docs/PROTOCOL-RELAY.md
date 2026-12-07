# Banksia Vault relay extension — `banksia.vault.relay@1`

Status: **v0.2.2-dev, optional extension.** The base protocol remains
`banksia.vault@1`; a deployment without a relay must behave exactly as before.
The relay-bundle `tierKeys` and bulletin `tierKeyrings` fields are a compatible
addition to v0.2.x.

- **Normative base protocol:** [`banksia.vault@1`](https://github.com/ausbitbank/banksia.io/blob/master/docs/integrations/vault-protocol.md)
- **App-side companion:** [`vault-relay.md`](https://github.com/ausbitbank/banksia.io/blob/master/docs/integrations/vault-relay.md)
- **Hosting design:** [`vault-relay-hosting.md`](https://github.com/ausbitbank/banksia.io/blob/master/docs/integrations/vault-relay-hosting.md)

The relay is a dedicated Hive account that watches verified HBD payments for one
creator blog and publishes delegated grant bulletins while the creator is
offline. It never receives the creator's posting/active key, never moves funds,
and never holds a platform balance.

## 1. Roles

| Actor | Authority | Can do |
| --- | --- | --- |
| Creator | posting key | write `blog.vault.relay`, sign the delegation certificate, revoke by rewriting `blog.vault` without `relay` |
| Relay | its own posting key | publish bulletin manifests/parts under the creator's container |
| Reader | none for reading; active key to pay | verify the creator certificate, then the relay bulletin |

`delegate` is the relay account's **posting public key**, not a P-256 key. W90
deliberately avoids a second delegated signing scheme for the MVP.

## 2. Certificate in blog metadata

`posting_json_metadata["banksia.io"].blog.vault.relay`:

```json
{
  "v": 1,
  "id": "banksia.vault.delegate",
  "blog": "alice",
  "delegate_account": "alice-relay",
  "delegate": "STM...",
  "scope": ["grant", "bulletin"],
  "notBefore": "2026-11-28T00:00:00Z",
  "notAfter": "2027-02-28T00:00:00Z",
  "nonce": "128-bit-random-base64url",
  "sig": "<creator posting signature>"
}
```

- `sig` covers `banksia.vault.delegation.v1|canonicalJson(certificate without sig)`.
- `notBefore`/`notAfter` are required ISO timestamps. A 90-day window is the
  recommended default.
- `scope` MUST include both `grant` and `bulletin` for this extension.
- A new `blog.vault` write **without** `relay` revokes the certificate. There is
  no separate on-chain delete.
- The relay MUST also confirm that the relay account's current posting authority
  contains `delegate`; a rotated relay key invalidates issuance.

### Certificate hash

`certHash = "sha256:" + lowercaseHex(SHA-256(UTF8(canonicalJson(cert without sig))))`.

## 3. Delegated bulletin

The bulletin stays `json_metadata.banksia_vault_bulletin` with the v1 shape and
these relay fields:

```json
{
  "v": 1,
  "blog": "alice",
  "period": "2026-11",
  "seq": 3,
  "issued": "2026-11-28T12:00:00Z",
  "keyring": { "alg": "A256GCM", "comp": "gzip", "iv": "...", "ct": "..." },
  "tierKeyrings": {
    "patron": { "alg": "A256GCM", "iv": "...", "ct": "..." }
  },
  "entries": [],
  "parts": [],
  "claims": [],
  "signer": "alice-relay",
  "delegation": {
    "certHash": "sha256:<hex>",
    "delegate_account": "alice-relay",
    "delegate": "STM..."
  },
  "sig": "<relay posting signature>"
}
```

Rules:

0. `keyring.comp` is optional and may only be `"gzip"`. When present, the
   decrypted keyring blob is gzip and is decompressed with a bounded output
   before JSON parsing. The relay applies the same rule to the relay bundle
   envelope. Unknown `comp` values fail closed.
1. `tierKeyrings` is optional and carries one sealed keyring per named tier.
   `member` stays in `keyring`. Each named tier is sealed with AAD
   `banksia.vault.keyring.v1|blog|period|tier`, exactly as §9.3 of the base
   protocol; the member keyring keeps the two-field AAD. A verifier MUST reject
   a `member` entry inside `tierKeyrings`, an unknown `alg`/`comp`, or a
   malformed blob. The field is covered by the manifest signature.
2. The comment author is `delegate_account`; it is parented under the creator's
   `blog.vault.container`.
3. `signer === delegate_account`.
4. `sig` covers
   `banksia.vault.bulletin.v1|canonicalJson(bulletin without sig, keyringHash recomputed)`.
   The v1 keyring hash rule is unchanged.
5. `delegation.certHash` MUST equal the canonical hash of the current creator
   certificate, and `delegation.delegate_account`/`delegate` MUST equal the
   certificate.
6. The reader fetches the current certificate from the creator's blog metadata,
   verifies the creator posting signature and time window, checks blog/scope/key,
   then verifies the bulletin with `delegation.delegate`.
7. The relay MUST stop before signing if the certificate is absent, expired,
   not yet valid, has the wrong blog/scope/key, has a changed hash, or the relay
   account no longer controls `delegate`.
8. The relay cannot write the creator's `blog.vault.bulletin` pointer. Readers
   MUST fall back to container replies and choose the newest valid delegated
   bulletin when the pointer is stale, missing or self-signed.
9. Multi-part bulletins use the v1 manifest/parts format. Manifest and parts are
   both authored by the relay account. Part hashes are signed by the manifest.

### 3.1 v2 sharded bulletins

The relay implements the v2 sharded-bulletin extension. Above
`bulletin.shardThreshold` entries (default 300), or once the latest bulletin for
the period is already `v: 2`, the relay publishes a sharded manifest:

- `v: 2`, no `entries`, `shardCount` is a power of two from 8 to 512, and
  `shards` is `[index, revision, sha256Base64Url(canonicalJson(shard))]`.
  Verifiers still accept legacy manifests with up to 1024 shards.
- `shardAlg: 2` is present when `shardCount` is above 256. It plots a reader
  from the first 32 bits of the thumbprint so every shard is reachable; absent
  `shardAlg` means the legacy first-byte plot. The field is covered by the
  manifest signature.
- The signature prefix is `banksia.vault.bulletin.v2|`; the keyring hash and all
  descriptors are covered.
- Shard comments are authored by the relay account, parented under the creator's
  container, and named `vault-<period>-s<index>-r<revision>`.
- Shard tuples are `[rktB64u, epk, iv, ct, expiresEpochSeconds]` or
  `[rktB64u, epk, iv, ct, expiresEpochSeconds, tier]`, sorted by `rktB64u`
  before hashing. The sixth element is written for a non-`member` tier; it is
  part of the grant header and must not be dropped.
- Shards are broadcast before the manifest, so a reader never sees a signed
  pointer to a missing shard.
- Unchanged shards keep their revision/hash/permlink. A changed shard gets
  `previous revision + 1`. A new ring key rewraps every entry and advances each
  changed shard.
- `ringId` is the bundle's optional opaque id, falling back to
  `sha256(ringKey)`. It is used only to decide whether previously wrapped
  entries can be reused; readers ignore it. The dashboard exports
  `vault.ringId` when available, so switching between dashboard and relay
  issuers keeps shard revisions stable.
- Set `bulletin.v2` to `false` to force the v1 part format for older readers.

### 3.1.1 Reuse and cleanup

The relay reuses its current manifest permlink: each issuance advances the inner
`seq` and edits that comment. It falls back to a new permlink only when its
previous manifest was deleted or never existed. A creator dashboard does the same
for creator-authored manifests. Readers MUST rank by the inner sequence, not the
permlink suffix.

After a newer manifest is published, the relay deletes **its own** superseded
comments for the current period: older manifests, older parts, and shard
revisions not listed by the current manifest. It keeps other periods, the
current manifest/parts/shards, and any comment with replies or votes.
`node dist/cli.js cleanup` runs this immediately; automatic cleanup runs after a
publish and hourly with a 15-minute age grace. A relay never deletes comments
authored by the creator blog.

### 3.2 Reader devices

Active subscriber accounts are fetched in batches of 100 and their
`banksia.io.reader.devices["<blog>"]` keys are included with that account's
subscription expiry. A payment memo reader key is always included even if the
registry is missing. This keeps multi-device readers working when the relay, not
the dashboard, issues the bulletin.

A key in `banksia.io.reader.revoked["<blog>"]` is excluded from the next
bulletin even if it is the payment memo key. Rotation writes the old key there,
so the old device stops receiving new grants; removing a key from `devices`
alone is not enough to retire a payment key.

The relay detects a device add/remove without a new payment by comparing a
fingerprint of the desired reader set with the last issued one, and forces one
bulletin when it changes. The device cache is five minutes, so a rotation can
take one cache window to appear.

### 3.3 Gift payments

A payment whose memo has `gift_for: "<account>"` belongs to the recipient, not
the payer. The relay cannot know the recipient's reader key from the memo, so it
holds the payment in `gift_payments` and waits for the recipient to register a
device key in `banksia.io.reader.devices["<blog>"]`. On each cycle it retries
pending gifts; once at least one device key exists, it creates one grant per
registered key for the remaining paid period and the next bulletin carries the
entries. A gift with no device is retired when its paid period expires.

`gift_payments` is also part of the transaction replay guard: a gift txid is
known even before any grant exists.

### 3.4 Grant tiers

The product extension may set `tier` (defaults to the plan id). A relay uses the
configured product tier for every grant it issues:

- `member` uses the bundle's top-level `keyring`/`ringKey`.
- A named tier uses `tierKeys[tier]` from the bundle.
- The bulletin carries the member keyring in `keyring` and every bundle tier in
  `tierKeyrings`; readers must not need a special relay path.
- A product tier absent from the bundle is a hard error. The relay must not fall
  back to the member ring key or it would issue a grant that opens the wrong
  content.
- The relay tags v1 entries and the optional sixth v2 tuple element with the
  tier. The premium post's `banksia_vault.tier` must match; readers use the entry
  tier for the HKDF info and AES-GCM AAD.
- A relay still watches one product and publishes entries for one tier. A
  multi-product blog must not point one relay at a subset of its tiers: the
  relay's newer bulletin would supersede the creator bulletin and omit the other
  tiers' entries. Multi-product relay support is a separate follow-up.

### 3.5 Relay bundle

The relay imports `banksia.vault.relay@1` from the creator dashboard. The
plaintext is:

```json
{
  "keyring": { "2026-11": "<32-byte base64url>" },
  "ringKid": "2026-11",
  "ringKey": "<32-byte base64url>",
  "period": "2026-11",
  "createdAt": "2026-11-28T12:00:00Z",
  "ringId": "opaque-reuse-id",
  "tierKeys": {
    "patron": {
      "kid": "2026-11",
      "keyring": { "2026-11": "<32-byte base64url>" },
      "ringKid": "2026-11",
      "ringKey": "<32-byte base64url>",
      "ringId": "opaque-tier-reuse-id"
    }
  }
}
```

- `keyring`/`ringKey` are the member key set. `member` MUST NOT also appear in
  `tierKeys`.
- `tierKeys` is optional; its absence means a single-tier (member) bundle.
- Every tier id matches `^[a-z][a-z0-9_-]{0,31}$`; every `kid`/`ringKid` is
  `YYYY-MM`; every ring key and content key is 32 raw bytes.
- `ringId`/`tierKeys[tier].ringId` are opaque reuse hints. They are not secret
  and are not needed to decrypt.
- The envelope is PBKDF2-SHA256 310k + AES-256-GCM with AAD
  `banksia.vault.relay@1|blog|relay_account`. The relay holds the ciphertext at
  rest and decrypts into memory only.
- A bundle carries every tier the creator exports. Treat the relay as trusted
  for all of those tiers' plaintext.

### 3.5 Multiple products for one blog

A relay returns one signed bulletin and one container per blog. It MAY watch
several HOM product posts for that blog (for example membership levels such as
`alice/membership` and `alice/membership-patron`) when all of them declare the
**same** `banksia_vault_product.container`.

- `relay.config.json` accepts `products: ["alice/membership", ...]`. The legacy
  single `product` field remains valid and normalizes to a one-item list.
- Each payment memo names its product. The relay verifies the payment against
  that product's amount and recurrence.
- A product declares its own `tier`. It may also declare
  `inherits: ["member", ...]`, the lower tiers the purchase unlocks. The relay
  wraps one entry for every tier in `[tier, ...inherits]` using that tier's ring
  key. Every required tier key set must be present in the bundle, or issuance
  fails closed.
- A product that is temporarily missing or inactive is skipped and retried; the
  other products keep issuing. Mixed containers fail closed.
- The relay refuses to guess: a creator changing a level's container or tier
  must republish the product and re-export the bundle if key sets changed.

## 4. Reader verification order

1. Resolve the creator's current `blog.vault.relay` certificate.
2. Reject a missing/expired/wrong-blog/wrong-scope certificate.
3. Verify the creator posting signature over the canonical certificate.
4. If the bulletin is relay-authored, require `signer === delegate_account`,
   non-null `delegation`, matching `certHash`, and matching delegate key.
5. Verify the bulletin signature with the delegate posting key.
6. If the pointer is stale, scan the container replies from both the creator and
   the certified relay; choose the newest **valid** `(period, seq)`.
7. Continue with the unchanged v1 entry/expiry/unwrap/keyring/decrypt path.

A failure at any step falls back to the normal paywall. Delegated bulletins are
additive: a self-signed creator bulletin always remains valid.

## 5. Revocation and rotation

- **Revoke now:** write `blog.vault` without `relay`, or shorten `notAfter`.
  Readers hide delegated bulletins immediately; already-unwrapped content cannot
  be recalled.
- **Rotate relay key:** move the new posting key into the relay account, publish
  a new certificate naming it, and restart the relay with the new WIF. Old
  certificates fail the relay-authority check.
- **Rotate content keys:** export a new relay bundle with a new period/ring key.
  Old wrapped ring keys remain readable by readers who already have them.
- **Compromise:** revoke the certificate, rotate the relay posting key, export a
  fresh bundle and treat the old bundle passphrase/keyring as exposed.

## 6. Scope of trust

The relay is trusted for **availability and content-key custody**, not for
identity or money. A fully compromised relay can leak every keyring in its
bundle (member and any named tiers) and issue free grants, but cannot post as
the creator, change the creator's pointer, or move funds.
