# Security model and threat model

## Trust boundary

The relay is **optional** and never required for the base product. It holds:

- the dedicated relay account's **posting** WIF;
- the encrypted relay bundle (the member keyring + ring key and every exported
  named-tier keyring + ring key) and its passphrase;
- SQLite state: txids, reader public keys, subscription ids, payment metadata.

It never holds or requests:

- the creator's posting or active key;
- the creator's account password;
- reader private keys;
- funds, a hot wallet or a platform balance.

A compromised relay can decrypt/leak content and issue free grants while its
certificate is valid. It cannot post as the creator or move funds. Revoke the
certificate and rotate the relay key/bundle after a compromise.

## Controls implemented

- WebCrypto only: AES-256-GCM, P-256 ECDH, HKDF-SHA256, PBKDF2-SHA256, SHA-256.
  No new crypto dependency.
- Relay bundle encrypted at rest with PBKDF2-SHA256 (310k) + AES-256-GCM and
  AAD `banksia.vault.relay@1|<blog>|<relay_account>`.
- Named-tier keyrings are sealed with AAD
  `banksia.vault.keyring.v1|<blog>|<period>|<tier>`; a blob moved to another
  tier or the member slot fails the tag check. Issuance fails closed when the
  product tier is absent from the bundle.
- Dedicated relay account; certificate names its posting public key.
- Certificate signature, blog, delegate account/key, scope, time window, hash
  and current relay authority checked before every issuance.
- Certificate checked every 60 s; absence (`blog.vault.relay` removed) revokes.
- Payments verified from the chain product: recipient, exact HBD label, product,
  reader key (on-curve), sub, txid uniqueness, 40-day window, recurrence and
  `remaining_executions`.
- SQLite `txid` primary key and `(blog, reader_key)` / `(period, seq)` indexes.
- Irreversibility floor before insertion; configurable depth and LIB check.
- Signed manifest + parts; deterministic permlinks; outbox retried idempotently.
- `--dry-run` performs no DB writes and broadcasts nothing.
- Admin binds to `127.0.0.1`, requires a bearer token for `/status` and
  `/metrics`, sends strict security headers, has no CORS and no write routes.
- HTTP client: TLS only (http only for explicit localhost tests), node
  allowlist, timeouts, bounded 8 MiB responses, no redirects.
- Structured logs redact WIF-shaped strings, 130-char signatures, bearer headers
  and every registered secret. Secret files must be mode 0600.
- Docker: non-root UID 10001, read-only root FS, `cap_drop: ALL`,
  `no-new-privileges`, mounted data volume, healthcheck.
- No secrets or generated bundles in git; `.gitignore` covers them.

## Threat model

| Threat | Impact | Mitigation / residual risk |
| --- | --- | --- |
| Relay host compromise | Keyring leak, free grants | Content-key custody is the boundary for every tier in the bundle; export only tiers the relay should serve. Revoke cert, rotate relay key and bundle. Already-issued grants cannot be recalled. |
| Relay posting WIF leak | Attacker can post as relay | Revoke certificate (rewrite blog metadata) and rotate posting key. Attacker cannot post as creator. |
| Bundle passphrase brute force | Keyring leak | PBKDF2 310k + high-entropy passphrase; host compromise is easier than offline guessing for a good passphrase. |
| Stolen creator posting key | Full identity compromise | Out of scope for the relay; it never asks for the key. |
| Malicious payment memo | Free grant | Recipient/amount/product/reader key/sub/txid/time verified against the chain product; URL input is never trusted. |
| Replay / duplicate txid | Double grant | SQLite primary key + outbox; replay ignored. |
| Certificate replay after revocation | Stale relay issuance | Relay fetches current metadata before each issuance; readers also require the current cert. |
| Relay key rotation | Old certificate stops working | Relay authority check fails if `delegate` is no longer in posting authority. |
| Stale creator pointer | Reader misses new grants | Readers fall back to container replies and choose newest valid bulletin. |
| Reversible payment | Grant before finality | Confirmation depth + LIB check; age fallback for pruned tx lookups. |
| Malicious RPC node | Wrong product/history | Node allowlist; v1 signatures and chain product parse; fail closed. TLS only. |
| Log leak | WIF/passphrase exposure | Redaction at logger boundary; secrets never stored in SQLite/config. |
| Admin token leak | Status/metrics disclosure | Loopback bind, short-lived rotation, no write endpoints. |
| Docker escape | Host compromise | Non-root, read-only root, no caps, no-new-privileges. |
| Free grants by compromised relay | Creator revenue loss | Inherent to relaying; short certificate windows and monitoring are the controls. |

## Residual risks

- A relay can issue valid free grants while its certificate is live. Short
  validity windows and fast revocation are the only mitigations.
- A compromised relay holds the keyring; rotating content keys forward does not
  revoke already-decrypted content.
- Text-only encryption does not protect media URLs.
- A subscriber can share decrypted text; Vault is not DRM.
- Hive history pagination is bounded. Extreme accounts need deeper pagination or
  a HAF index.
- Transaction block lookup may be pruned on some nodes; the conservative age
  fallback is a practical, not cryptographic, finality proof.
- SQLite is single-process. Do not run two relay instances against the same
  database file.
- No hosted service, multi-blog tenancy UI, payment custody or creator key
  support is provided.

## Reporting

Open a private security report with the repository maintainers. Do not include
live WIFs, passphrases, bundles or reader private keys in a report.
