# Security Policy

## Supported Versions

| Version / Branch | Supported |
| :--- | :--- |
| `main` / latest `v1.x` tag | Yes |
| Older snapshots | No |

## Security Model & Scope (`cra-attest-action`)

- **Client-Side Only Cryptography**: Key generation (`keygen`), DSSEv1 PAE Ed25519 signing (`sign`), and signature verification (`verify`) run exclusively inside your local Node.js runtime or CI runner using Node.js built-in `crypto`. Private keys are never transmitted to or stored by any HadayaLab server.
- **PII & Credential Scrubbing**: Lockfile ingestion strips local paths, usernames, git emails, and embedded registry credentials before emitting CycloneDX 1.6 JSON.
- **Read-Only Threat Feeds**: Optional `--live-kev` / `--live-osv` lookups perform read-only queries against public CISA KEV and OSV.dev endpoints and never auto-file regulatory notifications.

## Reporting a Vulnerability

Please **do not** disclose security vulnerabilities in public GitHub issues or pull requests.

Email **`contact@hadayalab.com`** with:
- Affected version/commit hash and Node.js runtime version
- Minimal reproduction steps or fixture (scrubbed of real secrets/PII)
- Expected vs. observed behavior and potential impact

We aim to acknowledge all reports within **1–2 business days (UTC+9)** and coordinate a fix before public disclosure.

## Canonical References

- **RFC 9116 `security.txt`**: <https://hadayalab.com/.well-known/security.txt>
- **Ed25519 Public Key Set (`hadayalab-attest-2026-ed25519-k2`)**: <https://hadayalab.com/.well-known/hadayalab-attestation-keys.json>
- **Attestation Verification Gateway**: <https://hadayalab.com/verify/>
