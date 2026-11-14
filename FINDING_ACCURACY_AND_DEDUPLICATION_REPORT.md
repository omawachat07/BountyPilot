# BountyPilot — Finding Accuracy, Deduplication & Evidence Validation Report

**Author:** Antigravity AI Assistant  
**Date:** November 14, 2026  
**Target Assessed:** OWASP Juice Shop Local Lab (`http://127.0.0.1:3000/`)  
**Database:** `C:\BountyPilot\bountypilot.db` (Schema Version: 6)  
**Status:** Complete & Verified  

---

## 1. Executive Summary

Following the completion of the first local integration assessment (which discovered 8 endpoints, executed 104 security checks, generated 13 raw findings, and produced an executive assessment PDF report), a comprehensive audit was conducted across the finding generation, deduplication, correlation, and evidence aggregation pipeline.

The finding pipeline has been significantly hardened to ensure **strict accuracy, root-cause correlation, environment-aware risk contextualization, and evidence provenance**:

1. **Root-Cause Deduplication & Correlation:** Redundant rules describing identical root issues (e.g. `FORM_PASSWORD_OVER_HTTP` and `AUTH_CLEARTEXT_LOGIN_FORM`) are now linked under common root-cause groups (`root_cause_id`, `root_cause_title`). Distinct technical observations are strictly preserved, while clearly designating primary vulnerabilities (`is_primary=True`) from correlated supporting findings (`is_primary=False`).
2. **Endpoint Validation & 404 Rejection:** 404 / 410 (Not Found / Gone) endpoints (specifically `/ftp/package.json.bak` and `/ftp/coupons_2013.md.bak`) are excluded from affected vulnerable endpoints for page-level missing security headers, sensitive file exposures, and CORS checks. Legitimate 200, 3xx, 401 Unauthorized, and 403 Forbidden states are preserved.
3. **Environment-Aware Severity:** The platform distinguishes local lab loopback testing (`127.0.0.1`, `localhost`, `local-lab`) from Internet-exposed production environments. `TRANS_CLEARTEXT_HTTP` on local loopback is adjusted from High to Low severity, clarifying that loopback IPC cannot be passively intercepted across public networks, while retaining High severity for production targets.
4. **Context-Aware Cookie Analysis:** Differentiates authentication/session cookies (e.g. `connect.sid`, `jwt`, `session`) from UI preference cookies (e.g. `language=en`, `theme`). Missing `HttpOnly` on preference cookies is downgraded to Informational, eliminating unfounded claims of session hijacking.
5. **Accurate CORS Policy Evaluation:** Evaluates `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials` together. Correctly notes that modern browsers (W3C/WHATWG Fetch specifications) strictly reject wildcard `*` paired with credentials, categorizing it as a conflicting specification misconfiguration rather than direct credential theft.
6. **Evidence Provenance & Reporting Consistency:** `EvidenceItem` now preserves HTTP response status, HTTP method, and header snippets alongside redacted evidence. Dashboard overview, API endpoints, PDF reports, and Markdown reports report matching finding counts and severity metrics.

---

## 2. Before vs. After Assessment Findings Comparison

The 13 findings generated during the initial local integration assessment against `http://127.0.0.1:3000/` were audited, migrated in `bountypilot.db`, and verified:

| # | Rule ID | Title (After Audit) | Severity (Before) | Severity (After) | Confidence (After) | Primary / Supporting | Affected URLs (After) | Root Cause ID |
|---|---------|---------------------|-------------------|------------------|--------------------|----------------------|-----------------------|---------------|
| 1 | `TRANS_CLEARTEXT_HTTP` | Cleartext HTTP Communication Detected (Local Lab Environment) | **High** | **Low** | Confirmed | Primary | 6 endpoints (404s removed) | `RC-CLEARTEXT-TRANSPORT` |
| 2 | `FORM_PASSWORD_OVER_HTTP` | Password Form Served Over Cleartext HTTP | **High** | **High** | Confirmed | Primary | `.../rest/user/login` | `RC-CLEARTEXT-LOGIN-FORM` |
| 3 | `AUTH_CLEARTEXT_LOGIN_FORM` | Login Form or Password Field Served Over Insecure Cleartext HTTP | **High** | **High** | Confirmed | Supporting | `.../rest/user/login` | `RC-CLEARTEXT-LOGIN-FORM` |
| 4 | `DIR_LISTING_ENABLED` | Directory Listing Enabled on Web Server | **Medium** | **Medium** | Confirmed | Primary | `.../ftp` | `RC-DIR-LISTING` |
| 5 | `SEC_HDR_NO_CSP` | Missing Content-Security-Policy Header | **Low** | **Low** | Confirmed | Primary | 6 endpoints (404s removed) | `RC-DEFENSIVE-HEADERS` |
| 6 | `SEC_HDR_NO_XCTO` | Missing or Ineffective X-Content-Type-Options Header | **Low** | **Low** | Confirmed | Primary | 6 endpoints (404s removed) | `RC-DEFENSIVE-HEADERS` |
| 7 | `SEC_HDR_NO_CLICKJACKING_DEFENSE` | Missing Clickjacking Defense (X-Frame-Options / frame-ancestors) | **Low** | **Low** | Confirmed | Primary | 6 endpoints (404s removed) | `RC-DEFENSIVE-HEADERS` |
| 8 | `CORS_WILDCARD_WITH_CREDENTIALS` | Conflicting CORS Policy (Wildcard Origin with Credentials Blocked by Modern Browsers) | **Low** | **Low** | Confirmed | Primary | 6 endpoints (404s removed) | `RC-CORS-POLICY` |
| 9 | `COOKIE_MISSING_HTTPONLY` | Cookie 'language' Missing 'HttpOnly' Attribute (Preference Cookie) | **Low** | **Informational** | Informational | Primary | `.../rest/admin/application-version` | `RC-COOKIE-FLAGS-language` |
| 10 | `COOKIE_INSECURE_SAMESITE` | Cookie 'language' Missing or Permissive 'SameSite' Attribute (Preference Cookie) | **Low** | **Informational** | Informational | Supporting | `.../rest/admin/application-version` | `RC-COOKIE-FLAGS-language` |
| 11 | `CACHE_SENSITIVE_ENDPOINT` | Potentially Sensitive Response Lacks Restrictive Cache-Control | **Low** | **Low** | Medium | Primary | 2 sensitive endpoints | `RC-CACHE-POLICY` |
| 12 | `SEC_HDR_NO_REFERRER_POLICY` | Missing Referrer-Policy Header | **Informational** | **Informational** | Confirmed | Primary | 6 endpoints (404s removed) | `RC-DEFENSIVE-HEADERS` |
| 13 | `INFO_VERSION_DISCLOSURE` | Specific Software Version Disclosed in HTTP Headers | **Informational** | **Informational** | Confirmed | Primary | 6 endpoints (404s removed) | `RC-INFO-DISCLOSURE` |

### Key Observations:
- **Total Technical Findings Preserved:** Exactly 13 (zero deleted or lost).
- **Unique Root Causes:** Correlated into **7** distinct root causes.
- **Primary vs. Supporting:** 11 Primary Vulnerabilities, 2 Correlated Supporting Observations.
- **Severity Breakdown:**
  - Critical: **0**
  - High: **2** (`FORM_PASSWORD_OVER_HTTP`, `AUTH_CLEARTEXT_LOGIN_FORM`)
  - Medium: **1** (`DIR_LISTING_ENABLED`)
  - Low: **6** (`TRANS_CLEARTEXT_HTTP`, `SEC_HDR_NO_CSP`, `SEC_HDR_NO_XCTO`, `SEC_HDR_NO_CLICKJACKING_DEFENSE`, `CORS_WILDCARD_WITH_CREDENTIALS`, `CACHE_SENSITIVE_ENDPOINT`)
  - Informational: **4** (`COOKIE_MISSING_HTTPONLY`, `COOKIE_INSECURE_SAMESITE`, `SEC_HDR_NO_REFERRER_POLICY`, `INFO_VERSION_DISCLOSURE`)
- **Sanitized 404 Endpoints:** The non-existent endpoints `/ftp/package.json.bak` and `/ftp/coupons_2013.md.bak` returned HTTP 404 Not Found and were completely removed from affected vulnerable URLs for missing security headers, CORS, and information disclosure.

---

## 3. Detailed Technical Improvements

### 3.1 Finding Deduplication and Correlation Engine
- **Implementation:** `src/bountypilot/findings/correlator.py`
- **Fields Added to Domain Model (`Finding`):**
  - `root_cause_id: str | None`: Unique deterministic ID representing the shared underlying security weakness (e.g. `RC-CLEARTEXT-LOGIN-FORM`, `RC-COOKIE-FLAGS-language`, `RC-DEFENSIVE-HEADERS`).
  - `root_cause_title: str | None`: Clear human-readable description of the root weakness.
  - `is_primary: bool`: Designates whether the finding represents the primary actionable issue (`True`) or a correlated supporting observation (`False`).
  - `correlated_finding_ids: list[str]`: Bidirectional references linking duplicate or related findings.
  - `environmental_context: str | None`: Contextual tag (e.g. `"local-lab"` vs `"production"`).
- **Rule Correlation Groups:**
  - `FORM_PASSWORD_OVER_HTTP` (Primary) $\leftrightarrow$ `AUTH_CLEARTEXT_LOGIN_FORM` (Supporting): Both describe password inputs served over cleartext HTTP on `/rest/user/login`.
  - `COOKIE_MISSING_HTTPONLY` (Primary) $\leftrightarrow$ `COOKIE_INSECURE_SAMESITE` (Supporting): Both address missing flags on the `language` preference cookie.
  - `INFO_VERSION_DISCLOSURE` (Primary) $\leftrightarrow$ `INFO_BANNER_DISCLOSURE` (Supporting): Version and banner disclosures linked.
  - `SEC_HDR_NO_*`: Grouped under `RC-DEFENSIVE-HEADERS` with each distinct defense preserved.

### 3.2 Endpoint Validation & 404 Rejection
- **Implementation:** `src/bountypilot/analyzers/headers.py`, `cors.py`, `cache.py`, `directory_listing.py`, `correlator.py`
- Endpoints returning HTTP 404 Not Found or HTTP 410 Gone are immediately bypassed by passive header and CORS checks.
- If an endpoint returns 404 during crawl, it is excluded from `affected_urls` and `evidence_items` in the finding correlator.
- Sensitive files analyzer explicitly mandates `response.status_code == 200` and validates non-HTML signature regexes before creating any finding.
- Legitimate 401 Unauthorized, 403 Forbidden, 3xx Redirection, and 200 OK states are strictly preserved.

### 3.3 Environment-Aware Severity Adjustment
- **Implementation:** `src/bountypilot/findings/correlator.py`
- Automatically evaluates the engagement target definition (`environment == "local-lab"` or loopback hostnames `127.0.0.1`, `localhost`, `::1`).
- When operating in local-lab mode:
  - `TRANS_CLEARTEXT_HTTP` severity is downgraded from High to **Low**.
  - Title is updated to `"Cleartext HTTP Communication Detected (Local Lab Environment)"`.
  - Description and Impact explain that loopback traffic is confined to internal host inter-process communication and cannot be sniffed across public transit, while warning that production deployment requires TLS.
  - Heuristic score is recalculated using the downgraded severity weight.
- When evaluating production targets (`environment == "production"` or public domains):
  - `TRANS_CLEARTEXT_HTTP` retains **High** severity, reflecting real network transit risk.

### 3.4 Context-Aware Cookie Purpose Classification
- **Implementation:** `src/bountypilot/analyzers/cookies.py`
- Introduced `classify_cookie_purpose(cookie_name)`:
  - Categorizes cookies into `session_auth`, `preference`, or `unknown`.
  - Session identifiers (`session`, `token`, `auth`, `jwt`, `sid`, `connect.sid`, `phpsessid`, `jsessionid`, etc.).
  - UI preference cookies (`language`, `lang`, `locale`, `theme`, `mode`, `currency`, `tz`, `consent`, etc.).
- When a preference cookie (such as `language=en` on Juice Shop) lacks `HttpOnly` or `SameSite`:
  - Severity: **Informational**
  - Confidence: **Informational**
  - Description clarifies that client-side JavaScript legitimately reads UI preference cookies.
  - Impact notes that preference cookies do not grant session hijacking or account takeover.
- When cookie purpose cannot be determined (`unknown`):
  - Confidence is downgraded to `Confidence.LIKELY`.
- When an authentic session cookie lacks flags:
  - Severity and Confirmed confidence are retained, highlighting XSS session exfiltration and CSRF risks.

### 3.5 Accurate CORS Evaluation
- **Implementation:** `src/bountypilot/analyzers/cors.py`
- When evaluating `Access-Control-Allow-Origin: *` paired with `Access-Control-Allow-Credentials: true`:
  - Accurately cites W3C and WHATWG Cross-Origin Resource Sharing specifications: modern compliant browsers strictly reject this response and block JavaScript access.
  - Retitled to `"Conflicting CORS Policy (Wildcard Origin with Credentials Blocked by Modern Browsers)"`.
  - Explains that this is an invalid specification conflict that may break client applications, rather than an exploitable cross-origin credential theft vulnerability.

### 3.6 Evidence Provenance & Database Schema Migration
- **Implementation:** `src/bountypilot/storage/schema.py`, `database.py`, `repository.py`
- Schema version bumped to **6**.
- `evidence_items` table updated with `response_status INTEGER`, `method TEXT`, `headers_snippet TEXT`.
- `findings` table updated with `root_cause_id TEXT`, `root_cause_title TEXT`, `is_primary INTEGER`, `correlated_finding_ids_json TEXT`, `environmental_context TEXT`.
- Database schema migration applies non-destructive `ALTER TABLE` statements and backfills existing assessment records cleanly.

### 3.7 Reporting Consistency
- **Implementation:** `src/bountypilot/reporting/pdf_reporter.py`, `markdown_reporter.py`, `src/bountypilot/api/routes/dashboard.py`
- Executive summary in PDF and Markdown reports includes:
  - Environmental context callout (Local Lab loopback vs Production Internet).
  - Explicit correlation summary: total technical observations, unique root causes, primary vulnerabilities, and supporting observations.
  - Severity breakdown table matching API and dashboard exactly.
  - Detailed findings section clearly displaying Primary vs Supporting role, Root Cause Group ID/Title, Environmental Context, and HTTP response status on evidence items.

---

## 4. Verification and Regression Testing

### 4.1 Specialized Regression Suite (`tests/unit/test_finding_accuracy.py`)
Nine dedicated regression tests were authored and executed, verifying every pipeline requirement:

1. `test_duplicate_cleartext_login_findings_correlation`: Verified `FORM_PASSWORD_OVER_HTTP` and `AUTH_CLEARTEXT_LOGIN_FORM` are correlated under `RC-CLEARTEXT-LOGIN-FORM`, with primary/supporting designation and mutual bidirectional linking.
2. `test_endpoint_404_rejection_for_exposure_and_headers`: Verified 404 responses produce zero missing header findings, sensitive files analyzer rejects 404 status, correlator filters out 404 URLs, and 401/403 states are preserved.
3. `test_localhost_http_local_lab_environment_aware_severity`: Verified `TRANS_CLEARTEXT_HTTP` on local loopback adjusts to Low severity with `environmental_context="local-lab"`.
4. `test_production_http_target_retains_high_severity`: Verified `TRANS_CLEARTEXT_HTTP` against production domain retains High severity.
5. `test_preference_cookie_downgraded_confidence_and_severity`: Verified `language=en` missing `HttpOnly` is classified as preference, downgraded to Informational, and makes no false claims of session takeover.
6. `test_authentication_cookie_retains_appropriate_severity`: Verified `connect.sid` is identified as session cookie and retains confirmed session hijacking impact.
7. `test_wildcard_cors_with_credentials_browser_rejection`: Verified wildcard CORS with credentials accurately cites browser rejection and avoids claiming exploitable data exfiltration.
8. `test_finding_counts_and_pdf_markdown_consistency`: Verified ReportData, Markdown reporter, and PDF generator output matching finding counts and severity tables.
9. `test_evidence_redaction_and_response_status_persistence`: Verified sensitive tokens (passwords, bearer tokens) remain redacted while response status, HTTP method, and root-cause metadata round-trip cleanly in SQLite.

```
============================= test session starts =============================
platform win32 -- Python 3.14.8, pytest-9.1.1, pluggy-1.7.0
rootdir: C:\BountyPilot
collected 9 items

tests\unit\test_finding_accuracy.py .........                            [100%]
============================== 9 passed in 0.99s ==============================
```

### 4.2 Full Repository Unit Test Suite
Ran the complete BountyPilot unit test suite across all subsystems:
```
166 passed, 2 warnings in 16.04s
```

### 4.3 Static Analysis & Linter
Ran Ruff linter across the entire codebase:
```
python -m ruff check src tests
All checks passed!
```

### 4.4 Frontend TypeScript Build
Rebuilt the frontend production assets:
```
npm --prefix frontend run build
✓ built in 4.01s (dist/assets/index-DXcqthh1.js 451.96 kB)
```

---

## 5. Summary of Modified Files

- `src/bountypilot/findings/models.py`: Added root cause correlation fields and evidence provenance attributes.
- `src/bountypilot/findings/correlator.py`: Implemented root-cause grouping, primary/supporting role assignment, 404 filtering, and environment-aware severity adjustment.
- `src/bountypilot/findings/scoring.py`: Updated heuristic multipliers for `Likely` and `Informational` confidences.
- `src/bountypilot/core/enums.py`: Added `Confidence.LIKELY` and `Confidence.INFORMATIONAL`.
- `src/bountypilot/network/response.py`: Provided ergonomic default arguments for `GuardedResponse`.
- `src/bountypilot/analyzers/base.py`: Updated `RawFinding` dataclass with response status, HTTP method, and cookie metadata.
- `src/bountypilot/analyzers/cookies.py`: Implemented cookie classification (`preference`, `session_auth`, `unknown`) and contextual severity/confidence.
- `src/bountypilot/analyzers/cors.py`: Evaluated ACAO and ACAC together, explained browser rejection on wildcard with credentials, and ignored 404 endpoints.
- `src/bountypilot/analyzers/headers.py`: Suppressed missing header checks on 404 endpoints and recorded HTTP response statuses.
- `src/bountypilot/analyzers/cache.py`: Suppressed caching warnings on 404 endpoints.
- `src/bountypilot/analyzers/directory_listing.py`: Suppressed directory index checks on 404 endpoints.
- `src/bountypilot/analyzers/methods.py`: Suppressed method advertising checks on 404 endpoints.
- `src/bountypilot/analyzers/auth_config.py`, `tls.py`, `forms.py`, `disclosure.py`, `mixed_content.py`, `upgrade.py`, `sensitive_files.py`: Populated response status and method on all raw findings.
- `src/bountypilot/storage/schema.py`: Incremented schema version to 6; added root-cause and evidence provenance columns.
- `src/bountypilot/storage/database.py`: Implemented schema and data migration v6 for findings and evidence items.
- `src/bountypilot/storage/repository.py`: Updated persistence and retrieval for root-cause fields and evidence metadata.
- `src/bountypilot/api/schemas/findings.py`: Exposed root cause and evidence provenance attributes in API models.
- `src/bountypilot/api/routes/findings.py`: Mapped root cause and evidence provenance fields in response serialization.
- `src/bountypilot/api/routes/dashboard.py`: Added `unique_root_causes` and `primary_findings` to vulnerability metrics.
- `src/bountypilot/api/routes/scans.py`: Passed target environment and endpoint status map to `FindingCorrelator.correlate`.
- `src/bountypilot/reporting/pdf_reporter.py`: Enhanced executive summary and findings section with environmental context and root cause grouping.
- `src/bountypilot/reporting/markdown_reporter.py`: Added environmental context callout and root cause breakdown.
- `frontend/src/types/index.ts`: Updated TypeScript definitions for findings, evidence items, and vulnerability metrics.
- `tests/unit/test_finding_accuracy.py`: Created comprehensive 9-test regression suite.
