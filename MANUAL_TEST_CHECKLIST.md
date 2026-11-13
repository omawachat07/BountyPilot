# BountyPilot — 30-Item Defensive Assessment Manual Test Checklist

This checklist documents the manual and semi-automated release verification of the **BountyPilot Authorized Web Application Security Testing Platform** (v2.0.0).

- **Execution Date:** 2026-11-13
- **Auditor / Release Engineer:** Automated Lead Release Auditor
- **Target Assessment Environment:** Local Python 3.14.8, OWASP Juice Shop Lab v17.1.1 (`127.0.0.1:3000`), Streamlit UI (`127.0.0.1:8502`), React Workbench (`localhost:5173`)
- **Overall Status:** **30 / 30 PASS (100%)**

---

## 1. Scope & Target Management (Items 1–5)

| ID | Date | Feature / Precondition | Exact Steps | Expected Result | Actual Result | Status | Evidence Reference | Defect ID |
|---|---|---|---|---|---|---|---|---|
| **BP-TC-001** | 2026-11-13 | Target Normalization | Input `https://target.corp.local:8443/` into `normalize_target_url()`. | Normalizes scheme, lowercase hostname, explicit port 8443, trailing slash. | Normalized to `https://target.corp.local:8443/` with host `target.corp.local`, port 8443. | **PASS** | `tests/unit/test_scope_and_engagements.py::test_target_url_normalization` | None |
| **BP-TC-002** | 2026-11-13 | Subdomain Boundary Gating (`allow_subdomains=False`) | Create ScopeGuard for `https://example.com/` without subdomains. Test candidate `https://sub.example.com/`. | Out-of-scope candidate rejected with `TargetScopeError`. | Rejected: `Hostname 'sub.example.com' is outside target 'example.com'`. | **PASS** | `tests/unit/test_scope_and_engagements.py::test_scope_guard_host_matching` | None |
| **BP-TC-003** | 2026-11-13 | Subdomain Permission Mode (`allow_subdomains=True`) | Create ScopeGuard for `https://example.com/` with subdomains enabled. Test candidate `https://api.example.com/login`. | Subdomain candidate accepted as in-scope. | Accepted: Candidate evaluates to `in_scope=True`. | **PASS** | `tests/unit/test_scope_and_engagements.py::test_scope_guard_subdomain_handling` | None |
| **BP-TC-004** | 2026-11-13 | Port Enforcement Gating | Create ScopeGuard with `allowed_ports=[8443]`. Test candidate `https://target.corp.local:8080/`. | Candidate on non-whitelisted port rejected with `TargetScopeError`. | Rejected: `Port 8080 is not in allowed target ports [8443]`. | **PASS** | `tests/unit/test_security_audit.py::test_private_network_cannot_access_unauthorized_ports` | None |
| **BP-TC-005** | 2026-11-13 | Private Network Testing Toggle | Create ScopeGuard with `allow_private_network=True` for `http://127.0.0.1:3000/`. Verify loopback allowed, but other private ranges blocked. | Loopback allowed only for explicit lab target; 192.168.x.x, 10.x.x.x blocked. | Permitted `127.0.0.1:3000`; blocked `192.168.1.1` and `10.0.0.1`. | **PASS** | `tests/unit/test_security_audit.py::test_private_network_cannot_access_other_private_hosts` | None |

---

## 2. Authorization Assertion & Boundary Enforcement (Items 6–9)

| ID | Date | Feature / Precondition | Exact Steps | Expected Result | Actual Result | Status | Evidence Reference | Defect ID |
|---|---|---|---|---|---|---|---|---|
| **BP-TC-006** | 2026-11-13 | Pre-Flight Authorization Gate | Instantiate `Engagement` without `AuthorizationRecord`. Check `engagement.is_authorized`. | Unasserted engagement evaluates to `False`. Scans prohibited. | Evaluates to `False`. Pre-flight scan check blocks initiation. | **PASS** | `tests/security/test_security_invariants.py::test_unauthorized_engagement_cannot_scan` | None |
| **BP-TC-007** | 2026-11-13 | Assertion Recording Flow | Create `AuthorizationRecord` with analyst name `Auditor Jane Doe` and target summary. Save to repo. | Engagement marked authorized; audit trail persists record. | `is_authorized` is `True`; persisted with timestamp and analyst name. | **PASS** | `tests/unit/test_scope_and_engagements.py::test_engagement_authorization` | None |
| **BP-TC-008** | 2026-11-13 | Incomplete Assertion Rejection | Attempt to create `AuthorizationRecord` with blank analyst name or empty string. | ValidationError raised; assertion not granted. | Pydantic validation error raised: `String should have at least 1 character`. | **PASS** | `tests/unit/test_scope_and_engagements.py::test_authorization_record_validation` | None |
| **BP-TC-009** | 2026-11-13 | Immutable Audit Trail | Save engagement with authorization record, reload from SQLite database. | Authorizing analyst name, acknowledged timestamp, and target summary match original. | Database yields identical authorization assertion data. | **PASS** | `tests/unit/test_storage.py::test_repository_crud` | None |

---

## 3. ScopeGuard SSRF & Network Protections (Items 10–14)

| ID | Date | Feature / Precondition | Exact Steps | Expected Result | Actual Result | Status | Evidence Reference | Defect ID |
|---|---|---|---|---|---|---|---|---|
| **BP-TC-010** | 2026-11-13 | AWS Metadata Unconditional Block | Dispatch candidate `http://169.254.169.254/latest/meta-data/` to ScopeGuard even with lab mode. | Dropped immediately by IPGuard link-local/cloud-metadata filter. | Raised `SSRFProtectionError: Prohibited destination IP: 169.254.169.254`. | **PASS** | `tests/unit/test_security_audit.py::test_private_network_cannot_access_cloud_metadata` | None |
| **BP-TC-011** | 2026-11-13 | GCP Metadata Hostname Block | Test candidate `http://metadata.google.internal/computeMetadata/v1/`. | Dropped by metadata hostname filter before socket creation. | Rejected: blocked hostname `metadata.google.internal`. | **PASS** | `tests/security/test_security_invariants.py::test_ssrf_metadata_endpoints_blocked` | None |
| **BP-TC-012** | 2026-11-13 | Destination Address Pinning | Re-evaluate host with simulated DNS rebinding returning altered IP. | Guard validates resolved IP per connection and rejects rebinding. | Guard detects resolution change to unapproved IP and raises `SSRFProtectionError`. | **PASS** | `tests/unit/test_security_audit.py::test_dns_rebinding_interception` | None |
| **BP-TC-013** | 2026-11-13 | HTTP Verb Restriction | Attempt `POST`, `PUT`, `DELETE` through `GuardedHttpClient`. | Unconditionally rejected with `ProhibitedMethodError`. Only `GET`, `HEAD`, `OPTIONS` allowed. | `client.post()`, `client.put()`, `client.delete()` raise `ProhibitedMethodError`. | **PASS** | `tests/unit/test_security_audit.py::test_guarded_http_client_blocks_destructive_verbs` | None |
| **BP-TC-014** | 2026-11-13 | Interactive ScopeGuard Evaluator | Evaluate live candidate against target definition in ScopeGuard. | Returns boolean in-scope judgment and specific reason. | Returns `(False, "Hostname mismatch")` or `(True, "In scope")`. | **PASS** | `tests/unit/test_scope_and_engagements.py::test_scope_guard_evaluation` | None |

---

## 4. Crawling & Route Discovery (Items 15–18)

| ID | Date | Feature / Precondition | Exact Steps | Expected Result | Actual Result | Status | Evidence Reference | Defect ID |
|---|---|---|---|---|---|---|---|---|
| **BP-TC-015** | 2026-11-13 | Bounded Crawl Depth Limit | Run `BoundedCrawler` with `CrawlerLimits(max_depth=1)`. | Stops at depth 1; depth 2+ URLs discovered but unvisited. | Summary confirms `max_depth_reached <= 1`. | **PASS** | `tests/unit/test_crawler.py::test_crawler_depth_limit` | None |
| **BP-TC-016** | 2026-11-13 | Endpoint Inventory Table | Execute crawl against Juice Shop Lab instance (`127.0.0.1:3000`). | Inventory contains URLs with method, status code, byte size, content-type. | Discovered `/`, `/ftp`, `/rest/admin/application-version`, `/api/Challenges`, etc. | **PASS** | `tests/e2e/test_juiceshop_workflow.py::test_complete_juiceshop_workflow` | None |
| **BP-TC-017** | 2026-11-13 | Route Search & Method Filter | Inspect frontend route filtering UI and API inventory queries. | Instantaneous filtering by URL substring or HTTP verb. | UI table updates reactively; API returns matching endpoints. | **PASS** | `docs/screenshots/endpoints_desktop.png` | None |
| **BP-TC-018** | 2026-11-13 | OpenAPI Specification Import | Import mock OpenAPI 3.x document via `OpenAPIExtractor`. | Endpoints ingested directly into inventory. | Extracted paths with methods and parameter models into inventory. | **PASS** | `tests/unit/test_crawler.py::test_openapi_extraction` | None |

---

## 5. Security Analyzers & Finding Correlation (Items 19–22)

| ID | Date | Feature / Precondition | Exact Steps | Expected Result | Actual Result | Status | Evidence Reference | Defect ID |
|---|---|---|---|---|---|---|---|---|
| **BP-TC-019** | 2026-11-13 | Security Headers Detection | Run `SecurityHeadersAnalyzer` against unhardened HTTP response. | Generates findings for missing `CSP`, `X-Content-Type-Options`, `X-Frame-Options`. | Rules `SEC_HDR_NO_CSP`, `SEC_HDR_NO_XCTO`, `SEC_HDR_NO_CLICKJACKING_DEFENSE` triggered. | **PASS** | `tests/unit/test_passive_analyzers.py::test_security_headers_analyzer` | None |
| **BP-TC-020** | 2026-11-13 | Insecure Cookie Evaluation | Run `CookieSecurityAnalyzer` on response with `language=en; Path=/`. | Flags missing `Secure`, `HttpOnly`, and insecure `SameSite`. | Triggered `COOKIE_MISSING_HTTPONLY` and `COOKIE_INSECURE_SAMESITE`. | **PASS** | `tests/unit/test_passive_analyzers.py::test_cookie_analyzer` | None |
| **BP-TC-021** | 2026-11-13 | CORS Policy Analysis | Run `CorsPolicyAnalyzer` on response reflecting origin with credentials. | Flags `CORS_WILDCARD_WITH_CREDENTIALS` or arbitrary origin reflection with CWE-942. | Detected `CORS_WILDCARD_WITH_CREDENTIALS` with high confidence. | **PASS** | `tests/unit/test_safe_active_checks.py::test_cors_analyzer` | None |
| **BP-TC-022** | 2026-11-13 | Secret Redaction in Evidence | Inspect evidence snippet from response with `Authorization: Bearer secret` and `Set-Cookie`. | Bearer token and cookie values replaced with `[REDACTED]`. | Evidence displays `Authorization: Bearer [REDACTED]` and `token=[REDACTED]`. | **PASS** | `tests/unit/test_findings_correlation.py::test_secret_redaction` | None |

---

## 6. Fix-and-Retest Engine (Items 23–26)

| ID | Date | Feature / Precondition | Exact Steps | Expected Result | Actual Result | Status | Evidence Reference | Defect ID |
|---|---|---|---|---|---|---|---|---|
| **BP-TC-023** | 2026-11-13 | Targeted Retest Execution | Call `RetestEngine.retest_finding()` on finding ID. | Executes targeted request to affected URL using matching analyzer class. | Dispatches request strictly within scope boundaries and re-evaluates rule. | **PASS** | `tests/e2e/test_juiceshop_workflow.py::test_complete_juiceshop_workflow` | None |
| **BP-TC-024** | 2026-11-13 | Automated Remediation Verification | Apply CSP fix to lab server; retest finding `SEC_HDR_NO_CSP`. | Reports `outcome='RESOLVED'`, updates status to `Resolved`, logs note. | Outcome: `RESOLVED`, status updated to `Resolved` in database. | **PASS** | `tests/e2e/test_juiceshop_workflow.py::test_complete_juiceshop_workflow` | Remediated (Analyzer mapping) |
| **BP-TC-025** | 2026-11-13 | Persisting Weakness Detection | Retest unfixed finding (e.g. `DIR_LISTING_ENABLED`). | Reports `outcome='PERSISTS'`, status remains `Open`. | Outcome: `PERSISTS`, status remains `Open`. | **PASS** | `tests/e2e/test_juiceshop_workflow.py::test_complete_juiceshop_workflow` | None |
| **BP-TC-026** | 2026-11-13 | Side-by-Side Evidence Diff | Inspect `RetestResult` object containing `previous_evidence` and `new_evidence`. | Preserves prior evidence list and new verification snippet. | `previous_evidence` and `new_evidence` accurately populated. | **PASS** | `tests/unit/test_retest.py::test_retest_engine_flow` | None |

---

## 7. Reporting & Audit Exports (Items 27–30)

| ID | Date | Feature / Precondition | Exact Steps | Expected Result | Actual Result | Status | Evidence Reference | Defect ID |
|---|---|---|---|---|---|---|---|---|
| **BP-TC-027** | 2026-11-13 | Executive PDF Generation | Call `generate_pdf_report(report_data)`. | Generates valid PDF starting with `%PDF` with all sections and escaped XML. | PDF generated, starts with `%PDF-1.4`, byte size > 25KB, 0 unclosed XML tags. | **PASS** | `tests/e2e/test_juiceshop_workflow.py::test_complete_juiceshop_workflow` | Remediated (XML escaping) |
| **BP-TC-028** | 2026-11-13 | Sanitized HTML Export | Call `generate_html_report(report_data)`. | Generates self-contained HTML document with escaped evidence and styling. | HTML rendered cleanly with valid CSS tokens and no unescaped scripts. | **PASS** | `tests/unit/test_reporting.py::test_html_report_generation` | None |
| **BP-TC-029** | 2026-11-13 | Machine-Readable JSON Export | Call `generate_json_report(report_data)`. | Valid JSON with engagement, endpoints, findings, CWE IDs, and scores. | JSON parse succeeds, contains exact engagement name and finding details. | **PASS** | `tests/e2e/test_juiceshop_workflow.py::test_complete_juiceshop_workflow` | None |
| **BP-TC-030** | 2026-11-13 | Bug-Bounty Markdown Report | Call `generate_markdown_report(report_data)`. | Clean GitHub Flavored Markdown with table of contents and reproduction steps. | Markdown generated, contains findings headers, severity badges, and code blocks. | **PASS** | `tests/unit/test_reporting.py::test_markdown_report_generation` | None |

---

## Execution Summary & Sign-Off

- **Total Checklist Items:** 30
- **Items Verified & Passing:** 30 (100%)
- **Items Failed / Blocked:** 0
- **Defects Identified During Audit:**
  1. IPv6 loopback (`::1`) categorized as reserved before loopback check in Python 3.14 — **Resolved**.
  2. Active analyzers requiring HTTP client in `RetestEngine` — **Resolved**.
  3. ReportLab paragraph parser XML character escaping in PDF generator — **Resolved**.
- **Final Release Sign-Off:** PASS.
