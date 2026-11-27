# Banksia Vault relay extension — `banksia.vault.relay@1`

Status: **v0.1.0, optional extension.** The base protocol remains
`banksia.vault@1`; a deployment without a relay must behave exactly as before.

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
  "keyring": { "alg": "A256GCM", "iv": "...", "ct": "..." },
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

1. The comment author is `delegate_account`; it is parented under the creator's
   `blog.vault.container`.
2. `signer === delegate_account`.
3. `sig` covers
   `banksia.vault.bulletin.v1|canonicalJson(bulletin without sig, keyringHash recomputed)`.
   The v1 keyring hash rule is unchanged.
4. `delegation.certHash` MUST equal the canonical hash of the current creator
   certificate, and `delegation.delegate_account`/`delegate` MUST equal the
   certificate.
5. The reader fetches the current certificate from the creator's blog metadata,
   verifies the creator posting signature and time window, checks blog/scope/key,
   then verifies the bulletin with `delegation.delegate`.
6. The relay MUST stop before signing if the certificate is absent, expired,
   not yet valid, has the wrong blog/scope/key, has a changed hash, or the relay
   account no longer controls `delegate`.
7. The relay cannot write the creator's `blog.vault.bulletin` pointer. Readers
   MUST fall back to container replies and choose the newest valid delegated
   bulletin when the pointer is stale, missing or self-signed.
8. Multi-part bulletins use the v1 manifest/parts format. Manifest and parts are
   both authored by the relay account. Part hashes are signed by the manifest.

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
identity or money. A fully compromised relay can leak the keyring it holds and
issue free grants, but cannot post as the creator, change the creator's pointer,
or move funds.
