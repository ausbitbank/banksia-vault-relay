# Security policy

Banksia Vault relay is security-sensitive infrastructure: it holds an encrypted
content keyring and a dedicated relay posting key. Please report suspected
vulnerabilities privately to the repository maintainers before public disclosure.

Do not include live WIFs, passphrases, relay bundles, reader private keys or
production database files in a report. Use redacted reproductions.

The threat model, controls and residual risks are documented in
[`docs/SECURITY.md`](docs/SECURITY.md).

Supported releases receive fixes on the latest `0.1.x` line.
