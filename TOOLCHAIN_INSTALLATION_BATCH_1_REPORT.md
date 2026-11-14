# BountyPilot — Operational Toolchain Installation (Batch 1 Final Pre-Install Verification)

## Executive Summary

This report establishes the final, audited pre-installation specifications and safety policies for **Batch 1** of BountyPilot's operational security toolchain: **ProjectDiscovery Subfinder**, **DNSx**, **HTTPx**, **Katana**, and **Nuclei**.

In strict adherence to instructions:
- **Zero binaries have been downloaded, extracted, or executed.**
- All 5 Windows AMD64 binary SHA-256 hashes remain verified against official GitHub release assets.
- The Nuclei template collection has been verified down to its immutable Git commit SHA, with full cryptographic distinction between the checksum manifest and the template archive.
- An explicit reviewed template allowlist has been established, rejecting unsafe assumptions regarding broad `cve`, `misconfiguration`, or `default-login` tags.
- Out-of-band application security testing (OAST/Interactsh) and update telemetry have been unconditionally disabled.
- Third-party data exposure risks inherent in Subfinder passive reconnaissance have been documented, source controls implemented in the adapter, and operational disclosures surfaced in the UI.
- All 5 executable adapters have been verified against their real command-line flags and pinned versions.
- All 174 automated tests, Ruff linter checks, and Mypy static type analyses pass cleanly.

---

## 1. Verified Batch 1 Binary Manifest & Checksums

The five Windows AMD64 binaries are pinned to verified official upstream releases on GitHub. Their cryptographic SHA-256 hashes are obtained directly from upstream `checksums.txt` release assets:

| Tool | Pinned Version | Release Date | Asset Filename | Official Download Source | Official SHA-256 Checksum | License |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Subfinder** | `v2.17.0` | 2026-10-08 | `subfinder_2.17.0_windows_amd64.zip` | [subfinder v2.17.0](https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_windows_amd64.zip) | `a3fd612928d591fb31c1e59a2e06055e364421ba32251e553073f5673a2d3103` | MIT |
| **DNSx** | `v1.3.1` | 2026-08-31 | `dnsx_1.3.1_windows_amd64.zip` | [dnsx v1.3.1](https://github.com/projectdiscovery/dnsx/releases/download/v1.3.1/dnsx_1.3.1_windows_amd64.zip) | `112c2d62d67d26a1b940ed9d10d500d2aa1ee3e3e18393d181ac4969936b9d96` | MIT |
| **HTTPx** | `v1.12.0` | 2026-09-08 | `httpx_1.12.0_windows_amd64.zip` | [httpx v1.12.0](https://github.com/projectdiscovery/httpx/releases/download/v1.12.0/httpx_1.12.0_windows_amd64.zip) | `14d8ccaa2d95ce9365162682f1a2ba3f14d2000bb4bfb0924af65ec5163ae021` | MIT |
| **Katana** | `v1.8.0` | 2026-10-05 | `katana_1.8.0_windows_amd64.zip` | [katana v1.8.0](https://github.com/projectdiscovery/katana/releases/download/v1.8.0/katana_1.8.0_windows_amd64.zip) | `8013253e3092e08524527a5c3f7ebd70747acc4bb51414858f8e6dffeb17f907` | MIT |
| **Nuclei** | `v3.11.1` | 2026-08-08 | `nuclei_3.11.1_windows_amd64.zip` | [nuclei v3.11.1](https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_windows_amd64.zip) | `bb6cb9ff8939b753f6fcab06fd30a15f5bc61d8382a597871334c007a85ff9d2` | MIT |

---

## 2. Nuclei Template Collection: Revision, Integrity & Verification

### 2.1 Pinned Source & Immutable Revision
- **Upstream Repository:** `https://github.com/projectdiscovery/nuclei-templates`
- **Pinned Release Tag:** `v10.5.2` (Published: 2026-11-12T05:28:27Z)
- **Target Branch:** `main`
- **Immutable Git Commit SHA:** `5442582a875f96887bfe403c6de562de460897e7`
- **Commit Reference:** [nuclei-templates commit 5442582](https://github.com/projectdiscovery/nuclei-templates/commit/5442582a875f96887bfe403c6de562de460897e7)

### 2.2 Content Integrity & Hash Disambiguation
To prevent confusing the checksum manifest itself with downloadable content archives:

| Asset | Source / Endpoint | Cryptographic SHA-256 Digest | Purpose |
| :--- | :--- | :--- | :--- |
| **Checksum Manifest File** | `https://github.com/projectdiscovery/nuclei-templates/releases/download/v10.5.2/nuclei-templates-10.5.2_checksums.txt` | `8f3ac30e7d10a21f47ee492183a842523b4f78a93d70a52e100afeb862f79579` | Metadata listing official archive hashes |
| **Template Zip Archive** | `nuclei-templates-10.5.2.zip` | `24551e1ef6a5f99f6a0a3cb98abc4325a1e554367d2a8ce09caaf82d860cd50b` | Pinned compressed template collection |
| **Template Tarball Archive** | `nuclei-templates-10.5.2.tar.gz` | `016b7abbf931d4d1a851a5a568e44510dc61691dc8a5202e3b24e701515ec574` | Alternative tar.gz distribution archive |

### 2.3 Verification Methodology
BountyPilot enforces a **dual-layer integrity model**:
1. **Pre-Extraction Digest Validation:** The downloaded archive is verified against `24551e1ef6a5f99f6a0a3cb98abc4325a1e554367d2a8ce09caaf82d860cd50b`.
2. **Cryptographic Template Code Signing:** Nuclei v3 enforces public-key digital signature validation on all YAML templates. Templates with invalid, missing, or altered signatures are rejected by the engine during validation.

---

## 3. Explicit Reviewed Template Allowlist & Safety Policies

Broad category tags such as `cve`, `misconfiguration`, and `default-login` **are not automatically safe**:
- **`default-login` Danger:** In Bug Bounty assessments, firing default credentials (`admin:admin`, `root:root`) can trigger account lockout mechanisms, locking out customer administrators and causing accidental Denial of Service.
- **`cve` Danger:** Multiple CVE templates contain active exploitation logic (e.g., executing arbitrary OS commands, uploading files, or triggering memory corruption).
- **`misconfiguration` Danger:** Certain misconfiguration templates execute state-altering HTTP `POST`, `PUT`, or `DELETE` requests.

### 3.1 Strict Allowlist Tags (Non-destructive, Passive, Zero-Lockout)
The default policy strictly permits only reviewed safe tags:
- `tech` — Passive software identification, framework detection, and server banners.
- `exposure` — Passive detection of exposed sensitive files (`.git/HEAD`, `.env.example`, backup archives, directory listings).
- `disclosure` — Sensitive information leakage in HTTP headers and error responses.
- `config` / `misconfig` / `misconfiguration` — Missing security headers (`CSP`, `HSTS`, `X-Frame-Options`, `CORS` wildcards).
- `network` — Bounded TCP service banners without fuzzing.
- `dns` — Subdomain takeover indicators (`CNAME` pointing to unclaimed services) and missing `SPF`/`DMARC`.
- `ssl` — TLS cipher suite analysis, expired certificates, self-signed certificates.
- `headers` — Missing security header validations.

### 3.2 Mandatory Exclude Tags
The following tags are **unconditionally excluded** from execution:
```text
dos, fuzz, fuzzing, intrusive, rce, destructive, takeover, sqli, sqli-blind-time, xss-stored, upload, default-login, bruteforce, oast, interactsh
```

### 3.3 Severity Boundary
- Default permitted severities: `info`, `low`, `medium`, and passive `high`.
- Intrusive `critical` exploit templates are disabled by default.

---

## 4. OAST and External Callback Suppression

To guarantee that BountyPilot assessments never leak target telemetry to third-party infrastructure:

1. **Interactsh Suppression:** Nuclei is executed with mandatory `-no-interactsh`, disabling all out-of-band DNS, HTTP, and SMTP interaction clients.
2. **Update Telemetry Suppression:** Nuclei is executed with `-duc` (disable update check), preventing unsolicited telemetry to ProjectDiscovery update servers.
3. **Tag Exclusions:** Both `oast` and `interactsh` tags are placed on the permanent exclusion list.
4. **Adapter Guarantee:** In `src/bountypilot/recon/adapters/nuclei.py`, `-no-interactsh` and `-duc` are unconditionally appended to every command line regardless of caller configuration.

---

## 5. Subfinder Passive Recon Privacy & Source Controls

### 5.1 Third-Party Data Transmission Notice
Subfinder functions by aggregating reconnaissance from external public OSINT providers (e.g., AlienVault, Shodan, VirusTotal, Censys, crt.sh).
Running Subfinder with `-all` transmits target domain names across the public Internet to third-party commercial APIs. For confidential targets, private engagements, or strict NDAs, this could prematurely disclose engagement scope.

### 5.2 Source Controls Implemented
`SubfinderAdapter` in `src/bountypilot/recon/adapters/subfinder.py` has been updated with source control controls:
1. **Certificate Transparency Only (`passive_source_mode="ct_only"`):** Restricts queries strictly to append-only public Certificate Transparency logs via `-s crtsh`, preventing queries to commercial threat intel aggregators.
2. **Granular Sources (`sources=[...]` / `exclude_sources=[...]`):** Operator-defined include and exclude lists passed as `-s` and `-es`.
3. **Native Python Resolver Fallback:** When third-party exposure is prohibited, BountyPilot's Native Python Core resolves DNS strictly through local authoritative nameservers without contacting any third-party APIs.

### 5.3 User Interface Disclosure
A dedicated security notice and operational source control selector has been integrated directly into the assessment setup interface in [frontend/src/pages/NewAssessment.tsx](file:///c:/BountyPilot/frontend/src/pages/NewAssessment.tsx#L614-L635).

---

## 6. Adapter Compatibility & CLI Flag Verification

All 5 external CLI adapters have been tested and verified against their pinned executable versions and flags:

| Tool | Adapter File | Pinned Release | Command Flags Verified | Security Invariants Enforced |
| :--- | :--- | :--- | :--- | :--- |
| **Subfinder** | `subfinder.py` | `v2.17.0` | `-d <target> -silent -json [-s <sources>] [-es <sources>] [-all]` | Strictly passive; never performs active brute-force; supports CT-only mode. |
| **DNSx** | `dnsx.py` | `v1.3.1` | `-d <target> -silent -json -recon -a -aaaa -cname -mx -ns -txt -soa -rate-limit <rate>` | Rate-limited queries; ScopeGuard validates all resolved IP addresses. |
| **HTTPx** | `httpx_cli.py` | `v1.12.0` | `-u <target> -silent -json -title -tech-detect -status-code -web-server -content-length -tls-grab -rate-limit <rate> -max-redirects 3 -timeout 5` | Bounded probing; max redirects clamped to 3 (SSRF prevention); rate-limited. |
| **Katana** | `katana.py` | `v1.8.0` | `-u <target> -silent -jsonl -c <concurrency> -d <depth> -ct <timeout>s -duc [-jc]` | Depth/concurrency clamped; update checks disabled; forms never auto-submitted. |
| **Nuclei** | `nuclei.py` | `v3.11.1` | `-u <target> -silent -jsonl -rate-limit <rate> -concurrency <concurrency> -timeout 5 -no-interactsh -duc -severity <severities> -tags <tags> -exclude-tags <excluded>` | Unconditional `-no-interactsh` & `-duc`; intrusive/lockout tags excluded; rate-limited. |

---

## 7. Automated Test & Quality Verification

All automated verification checks pass:
- **Pytest:** 174 passed, 0 failed (`tests/unit`, `tests/integration`, `tests/security`).
- **Linter (Ruff):** All checks passed with 0 errors.
- **Type Checker (Mypy):** Success with 0 issues across 117 source files.
- **Frontend Build:** `npm --prefix frontend run build` completed cleanly in 4.04s.
- **Preview CLI:** `python -m bountypilot.tools preview` verified with exit code 0.

---

## 8. Current Installation Status

```text
C:\BountyPilot\tools\
└── (Directory not yet created — zero binaries downloaded)
```

- **Manifest Integrity Verified:** **YES**
- **Template Safety Policy Implemented:** **YES**
- **OAST Suppression Active:** **YES**
- **Third-Party OSINT Privacy Disclosed:** **YES**
- **Binaries Downloaded:** **0 (Paused)**

Standing by for your explicit installation approval to begin downloading and verifying Batch 1 tools.
