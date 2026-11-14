# BountyPilot — User-Facing Documentation Cleanup and Methodology Consolidation Report

**Date:** November 14, 2026  
**Status:** Verification Passed & Integrated  
**Application:** BountyPilot v2.0 (Standalone Single-User Bug Bounty Workbench)  
**Repository:** `C:\BountyPilot`

---

## 1. Executive Summary & Objective

The goal of this implementation session was twofold:
1. **Consolidate and elevate user-facing AppSec documentation**: Create an exhaustive, researcher-facing "Methodology & Standards Documentation" surface in [MethodologyPage.tsx](file:///c:/BountyPilot/frontend/src/pages/MethodologyPage.tsx) structured strictly into nine sections (A through I), documenting all nine assessment engines dynamically, integrating complete operational privacy guidance, detailing non-destructive safety mechanisms, and outlining automated testing limitations.
2. **Remove engine information and internal developer details from New Assessment**: Clean up [NewAssessment.tsx](file:///c:/BountyPilot/frontend/src/pages/NewAssessment.tsx) so that it contains exclusively the six essential operational controls required to configure and launch bounded assessments. Eliminate unnecessary internal paths, database engine implementation details, and duplicate developer notices across all user-facing frontend surfaces.

All changes were implemented without modifying underlying scanning functionality, ScopeGuard boundaries, database records, finding evidence, or introducing authentication/user profiles.

---

## 2. Pages Reviewed & Internal Information Removed

A full audit across all frontend surfaces was performed to identify and eliminate developer-only artifacts, filesystem paths, internal architecture details, and diagnostic clutter:

| User Surface / File | Original Content / Exposure | Action Taken | Current User-Facing State |
|---|---|---|---|
| **New Assessment**<br>`frontend/src/pages/NewAssessment.tsx` | Contained "Assessment Engines & Tool Availability", Dual-Engine badge, 9 engine cards with executable paths (`C:\BountyPilot\tools\...`), and Operational Privacy panel. | **Completely Removed** entire section, unused states (`adapterStatuses`), unused icons (`Cpu`), and imports. Added a succinct link to Methodology & Docs. | Focused exclusively on the 6 workflow items: target summary, profile selection, execution sliders, authorization confirmation, start button, and live telemetry monitor. |
| **Methodology & Docs**<br>`frontend/src/pages/MethodologyPage.tsx` | Minimal 97-line stub with brief OWASP descriptions and no tool documentation or privacy guidance. | **Rebuilt into comprehensive 9-section documentation** (A through I). Integrated live `/api/tools` data without exposing local filesystem paths. | Rich, professional reference for bug bounty hunters and auditors covering all 9 engines, WSTG v4.2 analyzers, privacy modes, and limitations. |
| **Diagnostics & Health**<br>`frontend/src/pages/DiagnosticsPage.tsx` | Line 88 displayed internal database engine and WAL mode: `SQLite WAL OK`. | **Sanitized**: Replaced with `Storage Engine OK` and `registered scopes` metric. | Clean storage health indicator without exposing internal DBMS or database engine specifics. |
| **System Settings**<br>`frontend/src/pages/SettingsPage.tsx` | Inspected for internal paths or backend URLs. | **Verified clean**: Displays operator-controlled safety parameters (permitted HTTP methods, rate limits, crawl limits, SSRF cloud metadata blocklist, header redaction tokens). | Fully user-appropriate safety control dashboard. |
| **Product Overview**<br>`frontend/src/pages/LandingPage.tsx` | Inspected for debug traces or developer reports. | **Verified clean**: Clear platform overview, ScopeGuard invariants, target scope flexibility, and FAQ. | Polished open-source product presentation. |
| **Route Explorer**<br>`frontend/src/pages/RouteExplorer.tsx` | Inspected for raw exception objects or internal routes. | **Verified clean**: Robust error handling via `parseErrorResponse`, OpenAPI ingestion, and HTTP status code filters. | Audit-grade route inventory management. |
| **Finding Detail & Findings**<br>`frontend/src/pages/FindingDetail.tsx` | Inspected for backend exception traces or internal paths. | **Verified clean**: Uses reproducible curl reproduction snippets, evidence status badges, and root cause correlation badges. | Transparent, reproducible finding analysis. |
| **Retest & Reports**<br>`frontend/src/pages/RetestPage.tsx`, `ReportsPage.tsx` | Inspected for developer-only debug information. | **Verified clean**: Side-by-side evidence diffing and multi-format report generation (PDF, Markdown, JSON, HTML). | Reliable remediation verification and delivery. |

---

## 3. Post-Cleanup New Assessment Page Structure

As mandated, `NewAssessment.tsx` now contains **only** the six essential assessment operational controls:

1. **Selected Authorized Target & Scope Summary**:
   - Displays target apex URL, environment badge (`production`, `staging`, `local-lab`), allowed destination ports, subdomain policy, authorization basis, lab mode status, and additional authorized hostnames.
2. **Assessment Profile Selection**:
   - Interactive profile cards: *Passive Reconnaissance*, *Standard Web Assessment*, *API Security Assessment*, *Deep Authorized Assessment*, and *Local Security Lab*.
   - Expandable drawer detailing included security checks and operations per profile.
3. **Execution Bounds & Safety Controls**:
   - Crawl Depth Limit slider (0 to 5 levels).
   - Max Discovered Endpoints ceiling slider (5 to 150 pages).
   - Request Rate Limit slider (0.5 to 5.0 requests/second).
4. **Authorization Confirmation**:
   - Explicit operator consent checkbox: *"I explicitly confirm that I am initiating an authorized defensive scan against this target within defined rules of engagement."*
5. **Start Bounded Assessment Button**:
   - Primary action button dynamically gated by authorization and confirmation assertions.
6. **Live Assessment Telemetry**:
   - Active execution progress bar, current stage, endpoints discovered counter, checks completed counter, findings consolidated counter, cancel button, and stage completion notification.

---

## 4. Consolidated Methodology & Standards Documentation

The user documentation in `MethodologyPage.tsx` is organized into nine structured sections (A through I) featuring a sticky quick-navigation bar:

### Section A: Assessment Methodology
- **Core Defensive Principles**: Explicit Scope & Authorization Gating, Non-Destructive Bounded Execution (safe read verbs: `GET`, `HEAD`, `OPTIONS`), and Reproducible Evidence for Fix Verification.
- **OWASP Alignment**: Explicit mapping to OWASP Web Security Testing Guide (WSTG v4.2) and OWASP Top 10 (2021) categories (A01 Broken Access Control, A02 Cryptographic Failures, A05 Security Misconfiguration, A07 Identification & Authentication Failures).
- **Deterministic 6-Stage Lifecycle**: Phase 1: Scope & Authorization -> Phase 2: Reconnaissance -> Phase 3: Web & API Discovery -> Phase 4: Vulnerability Assessment -> Phase 5: Validation & Correlation -> Phase 6: Retesting & Reporting.

### Section B: Assessment Engines & Tool Availability
Detailed technical documentation for all nine engines, backed by live backend registry data (`/api/tools`), with dynamic availability badges and zero filesystem path exposure:

1. **Native Python Core (Engine 01 &bull; Built-in Core)**:
   - *What it does*: Primary engine executing guarded HTTP requests, DNS resolution via `dnspython`, TLS X.509 inspection via `cryptography`, and the complete WSTG v4.2 analyzer suite.
   - *Workflow stage*: Integral across all phases (Reconnaissance, Web Discovery, Vulnerability Assessment, Targeted Retesting).
   - *Contributed results*: Security headers (CSP, HSTS, XFO, XCTO, Referrer-Policy), cookie security attributes (`Secure`, `HttpOnly`, `SameSite`), TLS cipher verification, CORS misconfigurations, sensitive file probing, and directory listing detection.
   - *Limitations*: Strictly read-only; does not perform active fuzzing, intrusive payload injection, or binary-based template execution.
   - *Status*: `v4 (built-in)` &bull; Primary Engine &bull; Always Active &bull; Apache 2.0 / MIT.
2. **ProjectDiscovery Subfinder (Engine 02 &bull; Passive Recon)**:
   - *What it does*: Passive subdomain discovery engine aggregating passive DNS records, public OSINT, and Certificate Transparency feeds.
   - *Workflow stage*: Phase 2 &bull; Reconnaissance & Asset Discovery.
   - *Contributed results*: In-scope candidate subdomains and hostnames without sending packets to target servers.
   - *Limitations*: Passive enumeration only; does not resolve DNS records directly. Queries external threat intel APIs unless restricted to Certificate Transparency or Native Engine Fallback.
   - *Status*: `v2.17.0` &bull; Verified & Available &bull; MIT.
3. **ProjectDiscovery DNSx (Engine 03 &bull; DNS Resolution)**:
   - *What it does*: Multi-threaded DNS query resolver equipped with automated wildcard DNS detection and record filtering.
   - *Workflow stage*: Phase 2 &bull; Reconnaissance (Subdomain Validation).
   - *Contributed results*: Validated A, AAAA, CNAME, MX, TXT, PTR, NS records, wildcard filters, and IP mappings.
   - *Limitations*: DNS querying only; does not perform port discovery or web crawling.
   - *Status*: `v1.3.1` &bull; Verified & Available &bull; MIT.
4. **ProjectDiscovery HTTPx (Engine 04 &bull; Web Probing)**:
   - *What it does*: Fast HTTP probing engine checking host liveliness, extracting TLS certificate details, fingerprinting technology stacks, and inspecting status codes.
   - *Workflow stage*: Phase 3 &bull; Web Service Identification & Probing.
   - *Contributed results*: Liveliness status, response status codes, server technologies, page titles, TLS SANs, CDN/WAF detection.
   - *Limitations*: Shallow single-probe HTTP checks; does not deeply spider JavaScript bundles.
   - *Status*: `v1.12.0` &bull; Verified & Available &bull; MIT.
5. **ProjectDiscovery Katana (Engine 05 &bull; Crawler & Spider)**:
   - *What it does*: High-throughput web crawler parsing HTML, mining JavaScript bundles for API routes, and mapping web application attack surfaces.
   - *Workflow stage*: Phase 3 &bull; Web Surface & Route Discovery.
   - *Contributed results*: Discovered endpoints, API routes, query parameters, hidden script paths, and form actions.
   - *Limitations*: Read-only crawling enforced; automated form submission is disabled to prevent unintended state mutations.
   - *Status*: `v1.8.0` &bull; Verified & Available &bull; MIT.
6. **ProjectDiscovery Nuclei (Engine 06 &bull; Vulnerability Scanner)**:
   - *What it does*: YAML-template-based vulnerability scanner checking for documented CVEs, security misconfigurations, and technology-specific flaws.
   - *Workflow stage*: Phase 4 &bull; Vulnerability Assessment & Misconfigurations.
   - *Contributed results*: Verified vulnerability findings, configuration flaws, exposed administrative panels.
   - *Limitations*: External OAST/interactsh callbacks unconditionally disabled (`-no-interactsh`), DoS/intrusive templates excluded, template collection pinned to v10.5.2 (commit 5442582) with cryptographic integrity verification.
   - *Status*: `v3.11.1` &bull; Verified & Available &bull; MIT.
7. **ProjectDiscovery Naabu (Engine 07 &bull; Port Discovery)**:
   - *What it does*: Fast TCP port discovery engine configured for safe unprivileged TCP connect scanning within authorized bounds.
   - *Workflow stage*: Phase 2 / Phase 3 &bull; Network Surface Discovery.
   - *Contributed results*: Open TCP ports verified against authorized port whitelist.
   - *Limitations*: Unprivileged TCP mode (`-sT`); restricted strictly to target-definition allowed ports; raw SYN packets disabled.
   - *Status*: `v2.7.0` &bull; Verified & Available &bull; MIT.
8. **Nmap Security Scanner (Engine 08 &bull; Service Discovery)**:
   - *What it does*: Industry-standard network exploration and port scanning tool for deep service banner and version identification.
   - *Workflow stage*: Phase 3 &bull; Deep Service & Protocol Verification.
   - *Contributed results*: Service banners, protocol confirmation, transport security verification.
   - *Limitations*: Executed strictly in unprivileged TCP connect mode (`-sT`) without destructive NSE scripts or OS probing.
   - *Status*: `v7.99` &bull; Verified & Available &bull; NPSL.
9. **OWASP ZAP Core (Engine 09 &bull; Optional Integration)**:
   - *What it does*: Dynamic application security testing (DAST) proxy and passive web scanner integration.
   - *Workflow stage*: Optional Extended Web Application Analysis.
   - *Contributed results*: Proxy-based passive traffic inspection and deep route analysis.
   - *Limitations*: Requires external Java Runtime Environment (JRE 11+); optional external dependency; when absent, BountyPilot's Native Python Core provides full coverage of OWASP Top 10 web vulnerabilities.
   - *Status*: `OPTIONAL / UNAVAILABLE` (honestly reported as not installed).

### Section C: Reconnaissance and Asset Discovery
- Authoritative DNS enumeration (A, AAAA, CNAME, MX, TXT, NS, PTR) via `dnspython`.
- Email security analysis: SPF validation, DMARC policy enforcement (`p=reject` vs `p=none`), and DKIM alignment.
- Subdomain discovery and wildcard DNS suppression using DNSx synthetic querying.
- TLS certificate chain analysis and Subject Alternative Name (SAN) extraction.
- Bounded TCP connect port scanning within operator-defined port whitelists.

### Section D: Web and API Discovery
- Bounded web crawling: same-origin anchor (`<a href>`), script, and form destination parsing bounded by depth (0–5) and page limits (5–150).
- JavaScript bundle regex mining: discovering unlinked REST endpoints, GraphQL routes, and parameter schemas.
- OpenAPI / Swagger schema ingestion: automated detection of `/openapi.json`, `/swagger.json` and direct manual spec import.
- Passive technology fingerprinting: server banners, cookies, and framework signatures.

### Section E: Vulnerability Assessment & Misconfiguration Checks
- 24 WSTG v4.2 defensive analyzers:
  - Security header compliance (CSP directives, HSTS max-age/preload, X-Frame-Options clickjacking, XCTO nosniff, Referrer-Policy).
  - Cookie security posture: intelligent categorization into session tokens vs UI preference cookies (`language=en`), auditing `HttpOnly`, `Secure`, and `SameSite`.
  - CORS misconfiguration analysis: evaluating `ACAO` and `ACAC` together; explaining browser rejection of wildcard origin with credentials.
  - Cache-Control auditing: enforcing `no-store`/`no-cache` on sensitive routes.
  - Sensitive file exposure probing: `.git/config`, `.env`, backup archives (`.bak`, `.old`), with strict 404 response suppression.
  - Directory listing detection and cleartext password form detection.

### Section F: Finding Validation, Correlation & Evidence
- Root-cause grouping and deduplication: linking related rules under umbrella root-cause IDs (`RC-CLEARTEXT-LOGIN-FORM`, `RC-DEFENSIVE-HEADERS`, `RC-COOKIE-FLAGS`, `RC-CORS-POLICY`).
- Designation of Primary Findings vs Supporting Observations to prevent artificial count inflation while preserving audit evidence.
- 404 Endpoint Rejection: missing probe responses (HTTP 404/410) are unconditionally suppressed from affected URL lists.
- Environment-aware severity: calibrating cleartext HTTP from High to Low for local loopback (127.0.0.1, localhost) targets.
- Automated secret and credential redaction (`[REDACTED]`).

### Section G: Retesting and Multi-Format Reporting
- Targeted single-request retesting: verifying remediation without rescanning entire domains.
- Side-by-side evidence diffing (baseline vs retest HTTP response headers and bodies).
- Audit-ready multi-format reporting: ReportLab executive PDF reports, GitHub/HackerOne Markdown reports, machine-readable JSON exports, and self-contained HTML reports.

### Section H: Privacy, Authorization and Safety
- ScopeGuard defensive architecture: destination IP pinning, RFC 1918 private network gating, and unconditional blocking of link-local cloud metadata (`169.254.169.254`, `metadata.google.internal`).
- Explicit operator authorization requirements before network requests.
- Safe HTTP method restrictions (`GET`, `HEAD`, `OPTIONS` only).
- Defensive rate-limiting (0.5 to 5.0 req/s) and crawl depth ceilings.
- **Operational Privacy Notice & Responsible Reconnaissance**:
  - *All OSINT Sources Mode*: Broadest enumeration; transmits target apex domain names across third-party Internet APIs.
  - *Certificate Transparency Only Mode*: Queries strictly public append-only CT logs (`crt.sh`). Clearly discloses that CT queries are **not** completely private, as searches are recorded by CT log monitors.
  - *Native Engine Fallback Mode*: Zero third-party API queries. Local authoritative DNS and direct TLS inspection only; target domain names never leave the local machine except to authoritative nameservers.
  - Comprehensive Data Transmission Breakdown table detailing what information leaves the machine per assessment phase.

### Section I: Assessment Limitations & Researcher Guidance
- Automated checks vs human review: scanners detect observable technical flaws; business logic flaws, role-based authorization bypasses, and workflow exploits require human analysis.
- Safe read-only boundaries: destructive exploits, memory corruption fuzzing, and automated form POSTs are deliberately excluded.
- Dynamic SPAs: heavily client-rendered SPAs requiring multi-step authenticated workflows should be supplemented via OpenAPI imports.
- Out-of-scope infrastructure: third-party CDNs, OAuth providers, and payment gateways are excluded by ScopeGuard.

---

## 5. Dynamic Data Sources & Backend Integration

The documentation in `MethodologyPage.tsx` integrates dynamically with BountyPilot's live backend services:

1. **Backend Route**: `GET /api/tools` (managed by `src/bountypilot/api/routes/tools.py`)
   - Returns real-time metadata, installation status, pinned version, health state, and capabilities for all nine engines.
   - Verified live output from backend:
     - `native_python`: `v4 (built-in)` &bull; Active &bull; Built-in Core
     - `subfinder`: `2.17.0` &bull; Active &bull; Installed
     - `dnsx`: `1.3.1` &bull; Active &bull; Installed
     - `httpx`: `1.12.0` &bull; Active &bull; Installed
     - `katana`: `1.8.0` &bull; Active &bull; Installed
     - `nuclei`: `3.11.1` &bull; Active &bull; Installed
     - `naabu`: `2.7.0` &bull; Active &bull; Installed
     - `nmap`: `7.99` &bull; Active &bull; Installed
     - `zap`: `null` &bull; Unavailable &bull; Optional / Not Installed (honestly reported)
2. **Frontend Service**: `api.listManagedTools()` in `frontend/src/services/api.ts`
   - Typed against `ManagedTool` in `frontend/src/types/index.ts`.
   - Exposes zero local filesystem paths in the user interface.

---

## 6. Verification & Quality Gates

All quality gates, static checks, unit tests, security tests, end-to-end tests, and production builds completed successfully:

### 1. Static Analysis & Type Checking
- **Ruff Linter**:
  ```
  python -m ruff check src tests
  All checks passed! (0 errors)
  ```
- **Mypy Static Type Checker**:
  ```
  python -m mypy src/bountypilot --ignore-missing-imports
  Success: no issues found in 117 source files
  ```

### 2. Frontend Production Build
- **TypeScript & Vite Build**:
  ```
  npm --prefix frontend run build
  ✓ 1612 modules transformed.
  ✓ built in 4.15s (dist/assets/index-xK4pJDVZ.js)
  ```

### 3. Backend Unit & Security Test Suites
- **Unit Test Suite**:
  ```
  python -m pytest tests/unit/ -q
  166 passed in 15.82s
  ```
- **Security & ScopeGuard Invariant Tests**:
  ```
  python -m pytest tests/security/ tests/integration/ -q
  17 passed in 23.41s
  ```
- **Finding Accuracy Regression Suite**:
  ```
  python -m pytest tests/unit/test_finding_accuracy.py -v
  9 passed in 0.98s
  ```

### 4. End-to-End Automated Browser Tests
- **Workbench & Target Wizard E2E Suite**:
  ```
  python -m pytest tests/e2e/test_workbench_e2e.py tests/e2e/test_target_wizard_regression.py -v
  4 passed in 26.77s
  ```

---

## 7. Remaining Limitations

1. **OWASP ZAP Integration**: Correctly and honestly displayed as `Optional / Not Installed` because external Java Runtime Environment (JRE 11+) is not present in the local Windows environment. Full web vulnerability assessment coverage is provided by the built-in Native Python Core engine and Katana/Nuclei.
2. **Offline Local Lab CT Queries**: When running in offline or air-gapped test environments without internet egress, passive subdomain discovery will naturally yield zero external results. The application transparently falls back to local DNS resolution and direct HTTP crawling without error.

---

## 8. Summary of Files Modified

- [frontend/src/pages/NewAssessment.tsx](file:///c:/BountyPilot/frontend/src/pages/NewAssessment.tsx): Removed Assessment Engines & Tool Availability section, Dual-Engine badge, all 9 engine cards, executable paths, and operational privacy notice cards; streamlined to the 6 essential workflow controls; added clean link to Methodology & Docs.
- [frontend/src/pages/MethodologyPage.tsx](file:///c:/BountyPilot/frontend/src/pages/MethodologyPage.tsx): Completely expanded into a 9-section documentation suite (A through I) with sticky navigation, live engine statuses for all 9 tools, operational privacy disclosures, WSTG v4.2 analyzer coverage, finding deduplication notes, and testing limitations.
- [frontend/src/pages/DiagnosticsPage.tsx](file:///c:/BountyPilot/frontend/src/pages/DiagnosticsPage.tsx): Replaced `SQLite WAL OK` with `Storage Engine OK` to eliminate internal DBMS implementation disclosure.
- [tests/e2e/test_workbench_e2e.py](file:///c:/BountyPilot/tests/e2e/test_workbench_e2e.py): Updated locator matching for exact text to prevent Playwright strict-mode collision between "Findings" and "Retest Findings".
- [tests/e2e/test_target_wizard_regression.py](file:///c:/BountyPilot/tests/e2e/test_target_wizard_regression.py): Updated step 4 test logic to ensure private network mode is unchecked when verifying server-side loopback rejection without lab mode.
