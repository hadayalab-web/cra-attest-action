# CRA Attest (`core-oss`, MIT)

> **Free 3-Second Browser Checker (Zero Uploads, Zero Private Keys):** [https://craattest.com/#checker](https://craattest.com/#checker) *(pre-launch placeholder domain)*

Zero-dependency Node.js (>=20) CLI, library, and GitHub Action for **EU Cyber Resilience Act (Regulation (EU) 2024/2847)** technical evidence preparation:

- **Deterministic Lockfile Ingestion**: `package-lock.json` (npm v2/v3, plus v1 fallback), `requirements.txt` (PyPI), `go.mod` (Go modules), `Cargo.lock` (Rust Cargo), and existing `CycloneDX 1.6` JSON.
- **Automatic PII Scrubbing**: Strips local filesystem paths (`/Users/...`, `/home/...`, `C:\...`, `file://`), OS usernames, git committer emails, author emails, and embedded registry credentials before emitting CycloneDX 1.6 JSON.
- **Client-Side Only Signing (`DSSEv1 PAE Ed25519`)**: Generate keys, sign, and verify entirely inside your local machine or CI runner using Node.js built-in `crypto`. Private keys are never transmitted to or stored by any server.
- **Article 14 / Annex VII Gap Scoring**: Evaluates SBOM format version, `purl` coverage, exact version pinning, supplier attribution, cryptographic hashes, SPDX licenses, Ed25519 attestation validity, VEX vulnerability analysis, and the **10-year retention requirement (Article 13(13))**.
- **Read-Only KEV & OSV.dev 24h Diff Triage**: Checks against **CISA KEV** (U.S. Public Domain) and **OSV.dev** batch API (**CC-BY 4.0**) and generates human-review **ENISA 24h Early-Warning drafts** (`human_review_required: true`, `auto_filed: false`).

## Legal & Scope Notice

This tool is an automated, deterministic software utility. It is **not** legal advice, a conformity assessment, a Notified Body, or an Article 18 Authorised Representative. ENISA notifications are **never** auto-submitted; every draft must be reviewed and filed manually via the **ENISA Single Reporting Platform (SRP)** using EU Login.

## Quick Start (Zero Install After Clone)

```bash
# Run unit tests (Node.js >= 20, zero npm dependencies)
node --test test/*.test.mjs

# 1. Generate a PII-scrubbed CycloneDX 1.6 SBOM
node bin/cra-attest.mjs generate --input package-lock.json --name billing-api --out sbom.cdx.json

# 2. Generate a local Ed25519 keypair (store private JWK ONLY in GitHub Secrets / local HSM)
node bin/cra-attest.mjs keygen --out-dir ./local-keys --key-id billing-api-2026-k1

# 3. Sign inside CI / local machine (DSSEv1 PAE Ed25519)
node bin/cra-attest.mjs sign --input sbom.cdx.json --key ./local-keys/private.jwk.json --out sbom.signed.cdx.json

# 4. Verify signature against a pinned public JWK (exits non-zero on tampering)
node bin/cra-attest.mjs verify --input sbom.signed.cdx.json --pub-key ./local-keys/public.jwk.json

# 5. Score EU CRA Article 14 / Annex VII readiness against the pinned public key
node bin/cra-attest.mjs score --input sbom.signed.cdx.json --pub-key ./local-keys/public.jwk.json --out cra-gap-report.json

# 6. Diff CISA KEV / OSV.dev feeds (offline fixtures or explicit --live-kev / --live-osv)
node bin/cra-attest.mjs check-feeds \
  --input sbom.signed.cdx.json \
  --live-kev \
  --live-osv \
  --out-draft-json enisa-draft.json \
  --out-draft-md enisa-draft.md
```

## GitHub Action Example

```yaml
name: cra-evidence
on:
  release:
    types: [published]
permissions:
  contents: read
jobs:
  sbom-attest:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: hadayalab-web/cra-attest-action@v1.0.0
        with:
          input: package-lock.json
          app-name: my-eu-product
          private-jwk: ${{ secrets.CRA_ED25519_PRIVATE_JWK }}
          key-id: prod-2026-k1
          live-kev: "true"
          live-osv: "true"
          output-draft-md: enisa-early-warning-draft.md
```

## Data Source Attribution

- **CISA Known Exploited Vulnerabilities (KEV) Catalog**: U.S. Cybersecurity and Infrastructure Security Agency (public domain).
- **OSV.dev Vulnerability Database**: Open Source Vulnerabilities batch API (`https://api.osv.dev/v1/querybatch`), attributed under **CC-BY 4.0**.

## License

MIT License | Copyright (c) 2026 AIO Media LLC.
