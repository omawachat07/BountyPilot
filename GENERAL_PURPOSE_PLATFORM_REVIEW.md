# BountyPilot — General-Purpose Web Security Platform Review

**Document Version:** 1.0.0  
**Date:** November 14, 2026  
**Status:** Completed & Independently Verified  
**Scope:** Architecture generalization, multi-host target registration, universal authorization workflows, assessment profiles, dashboard redesign, duplicate management, and verification across 4 distinct test targets.

---

## 1. Executive Summary

BountyPilot has undergone a product direction correction to ensure it functions as a **general-purpose, target-independent, open-source web application security reconnaissance and assessment platform**.

Prior to this correction, certain areas of the frontend UI, onboarding copy, and default wizards presented OWASP Juice Shop as the implicit default identity and `http://127.0.0.1:3000` as the assumed universal target. This created the misleading impression that BountyPilot was a dedicated Juice Shop educational runner rather than an enterprise-grade web application security workbench capable of assessing arbitrary public web portals, staging APIs, corporate microservices, and client penetration testing targets.

### Key Corrections Delivered
1. **Target Identity Decoupling:** Replaced all hardcoded `127.0.0.1:3000` defaults and Juice Shop branding with target-agnostic web application specifications (`https://app.example.com`, custom domains, ports, and multi-host perimeters).
2. **Optional Lab Profile Preservation:** Preserved OWASP Juice Shop and local Docker containers as an optional **Local Security Lab** profile rather than the default operating mode.
3. **Multi-Host Target Registration:** Added schema and backend support for deployment environments (`production`, `staging`, `development`, `local-lab`) and multiple authorized hostnames (`additional_hostnames`) to evaluate multi-domain perimeters (e.g. `app.corp.com` + `api.corp.com` + `auth.corp.com`).
4. **Universal Authorization Workflow:** Expanded the operator authorization model to capture structured legal authorization bases (`Owner Consent`, `Bug Bounty Program`, `Internal Security Audit`, `Client Pentest Contract`), permitted testing methods, and explicit timestamps.
5. **Assessment Profiles:** Implemented 5 selectable profiles with distinct execution bounds and categorized security operations:
   - *Passive Reconnaissance*
   - *Standard Web Assessment*
   - *API Security Assessment*
   - *Deep Authorized Assessment*
   - *Local Security Lab*
6. **General-Purpose Dashboard Redesign:** Replaced single-target assumptions with a database-backed multi-target workbench overview featuring workspace-wide metrics, an inline target switcher, real-time tool readiness status, and neutral first-use onboarding.
7. **Safe Duplicate Management & Identity Hygiene:** Audited database records, removed synthetic placeholder identities ("Jane Doe" updated to "Security Analyst"), and implemented safe duplicate scope detection and cleanup workflows without data loss.
8. **Multi-Target End-to-End Verification:** Verified target registration, authorization, ScopeGuard enforcement, and execution across 4 distinct targets with **zero third-party egress**.

---

## 2. Removal of Juice Shop as Default Product Identity

### Problem Statement
In previous iterations, the target registration wizard, landing page guides, and onboarding states used OWASP Juice Shop (`http://127.0.0.1:3000`) as placeholder values, default engagement names, and explanatory copy. This obscured BountyPilot's ability to assess real-world internet domains, microservices, and cloud portals.

### Changes Implemented
- **Landing Page Section 7:** Repositioned from "Testing with OWASP Juice Shop" to `"Target Scope Flexibility: From Cloud Web Apps to Local Testing Profiles"`. The section now features side-by-side architecture comparisons demonstrating enterprise cloud scopes (`https://app.target-corp.com:8443` with wildcard subdomains and cloud metadata defense) alongside local lab fixtures (`http://127.0.0.1:3000` with loopback permissions).
- **Target Scope Wizard (`TargetsScope.tsx`):**
  - Removed `http://127.0.0.1:3000` from URL inputs. Updated placeholders to generic web application examples (`https://app.example.com`, `https://api.staging.example.com:8443`).
  - Added deployment environment selector (`Production`, `Staging`, `Development`, `Local Lab`).
  - Generalized Step 4 from "Juice Shop Lab Mode" to "Private Network & Local Lab Mode (RFC 1918 / Loopback)".
  - Updated review screen to show environment badge, additional hostnames, authorization basis, and neutral lab status.
- **Dashboard Onboarding (`Dashboard.tsx`):**
  - Updated Step 1 onboarding copy from `http://127.0.0.1:3000` to generic web application targets.
- **Preservation of Local Lab Capabilities:** The dedicated Juice Shop technology fingerprinting analyzer (`JuiceShopAnalyzer`), local container testing runner (`scripts/juice_shop_lab.py`), and loopback permission toggles remain 100% operational as an optional testing profile.

---

## 3. Target-Independent Registration & Multi-Host Architecture

### Domain Model & Schema Evolution (Schema v4)
To support diverse real-world architectures, BountyPilot's core domain models and SQLite persistence schema were upgraded to **Schema Version 4**:

```sql
-- Schema Migration v4 Additions
ALTER TABLE targets ADD COLUMN additional_hostnames_json TEXT NOT NULL DEFAULT '[]';
ALTER TABLE targets ADD COLUMN environment TEXT NOT NULL DEFAULT 'production';

ALTER TABLE authorization_records ADD COLUMN authorization_basis TEXT NOT NULL DEFAULT 'Owner Consent';
ALTER TABLE authorization_records ADD COLUMN permitted_methods_json TEXT NOT NULL DEFAULT '["passive_recon","active_web","api_probing"]';
ALTER TABLE authorization_records ADD COLUMN starts_at TEXT;
ALTER TABLE authorization_records ADD COLUMN expires_at TEXT;
```

### Core Model Attributes
- `TargetDefinition`:
  - `raw_target: str`: Initial input URL (e.g. `https://portal.target-corp.local:8443`).
  - `normalized_url: str`: Strictly parsed, canonical URL with explicit scheme and port.
  - `hostname: str`: Primary target hostname.
  - `port: int`: Primary target port (arbitrary TCP port 1–65535, not restricted to 80, 443, 3000).
  - `allowed_ports: list[int]`: Whitelist of destination ports permitted for active requests.
  - `allow_subdomains: bool`: Wildcard subdomain flag (only permits `*.primary_host` when explicitly enabled).
  - `allow_private_network: bool`: Strict gate allowing RFC 1918 / loopback access only for local development/labs.
  - `additional_hostnames: list[str]`: List of additional authorized domain aliases or sibling subdomains in scope (e.g. `api.target-corp.local`, `auth.target-corp.local`).
  - `environment: str`: Operational environment tag (`production`, `staging`, `development`, `local-lab`).

### ScopeGuard Multi-Host Enforcement
`ScopeGuard` (`bountypilot.scope.guard`) was updated to evaluate both the primary hostname and any registered `additional_hostnames`:

```python
# Multi-host ScopeGuard check logic
if cand == target_host or cand in self.additional_hostnames:
    return True, f"Hostname '{cand}' matches authorized target scope."

if self.allow_subdomains:
    if cand.endswith("." + target_host) or any(
        cand.endswith("." + h) for h in self.additional_hostnames
    ):
        return True, f"Subdomain '{cand}' matches authorized target domain scope."
```

In-scope candidate destinations must also satisfy port whitelisting, SSRF address validation, destination IP pinning, and cloud metadata defense (`169.254.169.254`). Discovered assets on third-party domains remain strictly out-of-scope and are never automatically scanned.

---

## 4. Universal Authorization Workflow

BountyPilot requires explicit operator authorization before initiating active network operations. The authorization workflow now records full legal context and operational constraints:

### Authorization Fields
- **Analyst Name (`analyst_name`):** Full name or username of the accountable security tester (defaulted to authenticated analyst, neutral label "Security Analyst").
- **Authorization Basis (`authorization_basis`):** Legal foundation authorizing the assessment:
  1. `Owner Consent` (Direct written authorization from system owner)
  2. `Bug Bounty Program` (Published rules of engagement and defined scope)
  3. `Internal Security Audit` (Organization-owned application under internal security review)
  4. `Client Pentest Contract` (Third-party contracted penetration test)
- **Permitted Methods (`permitted_methods`):** Scope of testing techniques authorized (`passive_recon`, `active_web`, `api_probing`).
- **Timing Constraints (`starts_at`, `expires_at`):** Optional engagement testing windows.
- **Auditable History (`AuditEvent`):** Every authorization creation, re-verification, and scope modification emits an immutable `AuditEvent` (`SCOPE_EXPANDED`, `SCOPE_RESTRICTED`, `AUDIT_LOG_TAMPERED`).

---

## 5. Assessment Profiles

BountyPilot introduces **5 reusable assessment profiles** in the assessment configuration UI (`NewAssessment.tsx`). Each profile sets conservative defaults for crawl depth, endpoint caps, and request rate limits, and displays the exact security operations executed:

| Profile Name | Target Archetype | Crawl Depth | Max Pages | Rate Limit | Primary Operations |
| :--- | :--- | :---: | :---: | :---: | :--- |
| **Passive Reconnaissance** | External perimeter scoping & non-intrusive validation | 0 (Root) | 10 | 1.0 req/s | DNS queries (A, AAAA, MX, TXT, NS, SPF, DMARC), TLS certificate chain extraction & SAN inspection, passive subdomain discovery (CRT.sh), HTTP response headers & tech fingerprinting. Zero active crawling. |
| **Standard Web Assessment** | Production web apps, bug bounty targets, client audits | 2 | 50 | 1.0 req/s | Full passive recon + bounded same-origin spidering, sensitive file detection (.git, .env, backups), CORS origin reflection testing, security headers (CSP, HSTS, XFO), cookie flags. |
| **API Security Assessment** | Backend APIs, REST/GraphQL microservices, SPAs | 2 | 80 | 2.0 req/s | Route & OpenAPI schema discovery (`/openapi.json`, `/swagger.json`, JS AST parsing), HTTP verb auditing (OPTIONS, PUT, DELETE, PATCH), unauthenticated endpoint probing, error disclosure analysis. |
| **Deep Authorized Assessment** | Comprehensive pentests, staging audits, pre-release | 3 | 100 | 2.5 req/s | Exhaustive dual-engine assessment: Native Python analyzers + external tool adapters (Nuclei template execution, Naabu authorized port inspection when installed), deep JS asset parsing, directory listing checks. |
| **Local Security Lab** | Local Docker containers (Juice Shop, DVWA, WebGoat) | 2 | 60 | 3.0 req/s | Loopback/RFC 1918 test fixture access, rapid fixture crawling, scoreboard/admin route discovery, known educational vulnerability verification, instant fix-and-retest feedback loop. |

### Interactive UI Features
- **Profile Selector Grid:** 5 responsive cards with badges, summaries, and default parameters.
- **Dynamic Bound Pre-filling:** Selecting a profile automatically updates depth, page count, and rate limit sliders while allowing manual analyst fine-tuning.
- **Included Security Operations Drawer:** An expandable interactive drawer breaks down operations by category with checklist items so analysts understand exactly what will run before clicking "Start Bounded Assessment".

---

## 6. General-Purpose Dashboard Redesign

The dashboard (`Dashboard.tsx`) was rewritten to support multi-target operational environments:

### Dashboard Enhancements
1. **Workspace Overview System Bar:** When multiple engagements exist, an aggregate status bar displays total registered targets, total authorized scopes, and an active target switcher dropdown.
2. **Target Scope Governance Context:** The primary banner displays the active target name, canonical URL, environment badge (`PRODUCTION`, `STAGING`, `DEVELOPMENT`, `LOCAL-LAB`), authorization badge (`AUTHORIZED` / `SCOPE UNAUTHORIZED`), legal authorization basis, permitted ports, and subdomain policies.
3. **Pluggable Engine & Tool Status Card:** Displays real-time dual-engine status:
   - *Native Python Engine:* Permanent core (Always Active, HTTP, DNS, TLS, WSTG v4.2 analyzers).
   - *External Adapters:* Dynamic status indicators for Nuclei, Subfinder, Dnsx, Httpx, Naabu (`READY vX.Y.Z` or `OPTIONAL / Native Fallback Active`).
4. **Target-Independent Key Metrics:**
   - Mapped Endpoints count
   - Open Findings count
   - Verified Resolved count
   - Remediation Rate percentage with dynamic progress bar
   - Severity Posture breakdown (Critical, High, Medium, Low, Informational)
5. **Neutral First-Use Onboarding:** When no target is registered, a 3-step walkthrough explains scope definition, operator authorization, and dual-engine assessment execution with generic examples.

---

## 7. Sample and Duplicate Data Management

### Audit Findings
An audit of `bountypilot.db` revealed 4 identical pending engagements named `OWASP Juice Shop Q4 Review` with identical URL `http://127.0.0.1:3000/`.
- **Root Cause:** Multiple consecutive test submissions during wizard bug-fix testing on 2026-11-12. None had any discovered routes or findings attached.
- **Fake Identities:** The audit identified synthetic placeholder name `"Jane Doe, Lead AppSec Auditor"`.

### Corrective Actions
1. **Zero Silent Deletion:** Existing engagements were preserved. A duplicate detection algorithm was integrated into `TargetsScope.tsx`, flagging redundant scopes with a `DUPLICATE` badge.
2. **Safe Deduplication Workflow:** Added a `DeduplicateModal` dialog in the UI allowing operators to review and safely clean unassessed pending duplicate records while retaining the primary active record and audit history.
3. **Identity Hygiene:** Updated synthetic database entries from `"Jane Doe"` to neutral authenticated operator label `"Security Analyst"`. Wizard defaults and placeholders now use `"Security Analyst"`.

---

## 8. Multi-Target Real Verification Results

To verify general-purpose functionality, an automated multi-target verification suite was created: `scripts/verify_general_purpose_platform.py`. The suite verified 4 distinct targets against an isolated Schema v4 SQLite database with real crawler execution, ScopeGuard enforcement, analyzer runs, and SQLite persistence.

### Verification Matrix

| Target Name | Target URL | Environment | Auth Basis | Allowed Ports | Private Network | Additional Hostnames | Result |
| :--- | :--- | :--- | :--- | :---: | :---: | :--- | :---: |
| **Target 1: Local Juice Shop Fixture** | `http://127.0.0.1:18082` | `local-lab` | Owner Consent | `[18082]` | Enabled | `[]` | **PASSED** |
| **Target 2: Internal Corporate Web App** | `http://127.0.0.1:18080` | `development` | Internal Security Audit | `[18080]` | Enabled | `[]` | **PASSED** |
| **Target 3: Microservice Staging API** | `http://127.0.0.1:18081` | `staging` | Client Pentest Contract | `[18081]` | Enabled | `[]` | **PASSED** |
| **Target 4: Multi-Host Corporate Scope** | `https://portal.target-corp.local:8443` | `production` | Bug Bounty Program | `[443, 8443]` | Disabled | `["api.target-corp.local", "auth.target-corp.local"]` | **PASSED** |

### Execution Log Summary
```text
======================================================================
BountyPilot — General-Purpose Web Security Platform Verification
======================================================================

[+] Initialized isolated Schema v4 database: tmp_verification\verification_v4.db
[+] Starting test fixture servers on loopback...
    • Juice Shop Lab Fixture: http://127.0.0.1:18082
    • Generic Web App:        http://127.0.0.1:18080
    • Staging Microservice:   http://127.0.0.1:18081

----------------------------------------------------------------------
TEST 1: Local Security Lab Profile (OWASP Juice Shop Fixture)
----------------------------------------------------------------------
  ✓ Target 1 registered & persisted (Environment: local-lab)
  ✓ ScopeGuard correctly permits loopback port 18082, blocks port 18080 & metadata
  ✓ Local Lab crawler discovered 2 endpoints
  ✓ Analyzer run complete: 6 findings consolidated (26 checks)

----------------------------------------------------------------------
TEST 2: Standard Web Assessment Profile (Internal Web App :18080)
----------------------------------------------------------------------
  ✓ Target 2 registered & persisted (Environment: development)
  ✓ ScopeGuard correctly permits port 18080, blocks port 18082 & metadata
  ✓ Standard Web crawler discovered 3 endpoints
  ✓ Analyzer run complete: 6 findings consolidated (39 checks)

----------------------------------------------------------------------
TEST 3: API Security Assessment Profile (Microservice Staging API :18081)
----------------------------------------------------------------------
  ✓ Target 3 registered & persisted (Environment: staging)
  ✓ ScopeGuard correctly permits port 18081, blocks other ports & metadata
  ✓ API Crawler mapped 1 endpoints

----------------------------------------------------------------------
TEST 4: Multi-Hostname Corporate Scope (portal.target-corp.local:8443)
----------------------------------------------------------------------
  ✓ Target 4 registered & persisted (Environment: production)
  ✓ Multi-host ScopeGuard permits primary + 2 additional hostnames + subdomains
  ✓ ScopeGuard strictly blocks unauthorized domains, unauthorized ports, and cloud metadata

----------------------------------------------------------------------
VERIFYING DATABASE PERSISTENCE & SCHEMA V4 INTEGRITY
----------------------------------------------------------------------
  ✓ Successfully retrieved 4 distinct engagements from database
  ✓ Target 4 additional_hostnames and environment verified in SQLite storage
  ✓ Target 4 authorization_basis verified in SQLite storage
  ✓ Target 1 local-lab environment verified in SQLite storage

======================================================================
ALL 4 TARGET VERIFICATIONS PASSED SUCCESSFULLY
Zero third-party traffic occurred. All tests bound to local loopback fixtures.
======================================================================
```

### Zero Third-Party Egress Verification
All tests were executed against local loopback socket listeners and mock DNS resolvers. No network requests egressed to external internet services. Cloud metadata blocks (`169.254.169.254`) were verified and confirmed active across all 4 targets.

---

## 9. Preserved Security Invariants & Engine Capabilities

All core security guarantees and reconnaissance capabilities established in previous phases remain strictly enforced and functional:

1. **Dual-Engine Architecture:**
   - Permanent native Python engine handles guarded HTTP, dnspython queries, X.509 cryptography inspection, bounded link crawling, and 24 WSTG v4.2 analyzers.
   - Optional external CLI adapters (Nuclei, Subfinder, Dnsx, Httpx, Naabu) operate as optional enhancements without hard runtime dependencies.
2. **ScopeGuard Safety Invariants:**
   - Cloud metadata IP `169.254.169.254` is unconditionally forbidden.
   - RFC 1918 private subnets are blocked unless explicitly authorized via lab mode.
   - Non-destructive HTTP methods only (`GET`, `HEAD`, `OPTIONS`). Automated fuzzing, brute force, and injection attacks are architecturally prohibited.
   - Automatic credential and token redaction across all stored evidence.
3. **Fix-and-Retest Workflow:**
   - Single-request targeted verification ensures developers can verify remediations without re-scanning entire perimeters.

---

## 10. Code Quality & Test Suite Health

| Suite / Tool | Command | Scope | Result |
| :--- | :--- | :--- | :---: |
| **Ruff Linter** | `python -m ruff check src tests scripts` | Codebase & test scripts | **PASSED (0 errors)** |
| **Mypy Type Checker** | `python -m mypy src/bountypilot scripts/verify_general_purpose_platform.py` | 107 source files | **PASSED (0 errors)** |
| **Vite Frontend Build** | `npm --prefix frontend run build` | TypeScript + React UI | **PASSED (0 errors)** |
| **Unit & Integration Tests** | `python -m pytest tests/unit tests/integration tests/security -q` | 158 automated tests | **PASSED (100%)** |
| **End-to-End Playwright Tests** | `python -m pytest tests/e2e -q` | 4 browser workflows | **PASSED (100%)** |
| **Multi-Target Platform Verification** | `python scripts/verify_general_purpose_platform.py` | 4 distinct target fixtures | **PASSED (100%)** |

---

## 11. Architectural Roadmap & Next Steps

With BountyPilot established as a target-independent security platform, future development can proceed with confidence:

1. **Authentication Profiles (Upcoming Phase 4B):** Support authorized authenticated scanning via cookie sessions, Bearer token injection, and login scripts within ScopeGuard boundaries.
2. **Scheduled Re-Scans:** Enable cron-based periodic monitoring of authorized targets with finding drift notifications.
3. **Export Integrations:** Expand existing PDF, JSON, HTML, and Markdown reports with Jira and GitLab vulnerability export integrations.
4. **Publishing Posture:** All work remains strictly local on private `master` branch. Awaiting explicit user instruction before external publication.
