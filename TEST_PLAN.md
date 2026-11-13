# BountyPilot — Comprehensive Test Plan & Verification Strategy

**Version:** 2.0.0  
**Target Architecture:** FastAPI Backend + React/TypeScript/Tailwind Frontend + SQLite WAL Storage  
**Compliance Standard:** Defensive Web Application Security Assessment Standards  

---

## 1. Test Architecture & Scope

BountyPilot employs a four-tier testing hierarchy to validate functional correctness, defensive perimeter boundaries, and user interface responsiveness:

```mermaid
graph TD
    A[Test Pyramid] --> B[Unit Tests - Analyzers, ScopeGuard, Resolver]
    A --> C[API Integration Tests - FastAPI TestClient & Routers]
    A --> D[Fix-and-Retest Engine Verification]
    A --> E[Playwright End-to-End Browser Tests]
    A --> F[30-Item Manual Verification Checklist]
```

---

## 2. Automated Test Suites

### 2.1 Unit Testing Layer (`tests/unit/`)
- **ScopeGuard & Normalizer (`test_scope_guard.py`, `test_normalizer.py`):**
  - Hostname boundary matching (exact host vs subdomain wildcard).
  - Port restrictions and forbidden port blocking.
  - Private network gating (loopback, RFC 1918).
  - Cloud metadata blocklist (169.254.169.254, metadata.google.internal).
  - DNS resolution pinning and rebinding interception.
- **Analyzers (`test_analyzers.py`, `test_headers.py`, `test_cookies.py`, etc.):**
  - Missing security headers (CSP, HSTS, XFO, XCTO, Referrer-Policy, Permissions-Policy).
  - Insecure cookies (missing Secure, HttpOnly, SameSite).
  - Permissive CORS policies (wildcard origins with credentials).
  - Sensitive information disclosures and stack traces.
- **Fix-and-Retest Engine (`test_retest.py`):**
  - Automated targeted verification of remediated findings.
  - State transitions (`OPEN` -> `RESOLVED` or `PERSISTS`).

### 2.2 API Integration Testing Layer (`tests/unit/test_api.py`)
- Health and status endpoints (`/api/health`).
- Analyst session authentication (`/api/auth/login`, `/api/auth/me`).
- Target registration and mandatory pre-flight authorization assertion (`/api/targets`).
- Bounded scan execution and live telemetry reporting (`/api/scans`).
- Route inventory discovery and OpenAPI 3.x specification importer (`/api/routes`).
- Findings catalog and lifecycle triage status update (`/api/findings`).
- Report generation across all 4 formats: PDF, HTML, JSON, Markdown (`/api/reports`).
- Live ScopeGuard diagnostic evaluator (`/api/diagnostics/scope-check`).
- Active safety settings and limits reflection (`/api/settings`).

### 2.3 End-to-End Browser Testing Layer (`tests/e2e/test_workbench_e2e.py`)
- Headless Chromium browser automation via Playwright.
- Validates single-page application hydration, IBM Plex typography, and brand assets.
- Verifies smooth navigation across:
  - Public Product Website (`LandingPage.tsx`)
  - AppSec Workbench (`Dashboard.tsx`, `TargetsScope.tsx`, `NewAssessment.tsx`, `RouteExplorer.tsx`, `FindingsPage.tsx`, `RetestPage.tsx`, `ReportsPage.tsx`, `ScanHistory.tsx`, `DiagnosticsPage.tsx`, `SettingsPage.tsx`).
- Executes interactive ScopeGuard testing form in real browser context.
- Captures automated verification screenshot.

---

## 3. Test Execution Commands

To execute the test suite locally:

```powershell
# 1. Run all unit and integration tests
python -m pytest -q

# 2. Run Playwright End-to-End tests
python -m pytest tests/e2e/ -v

# 3. Static type analysis (Mypy)
python -m mypy src/bountypilot

# 4. Code quality & linting (Ruff)
python -m ruff check .

# 5. Formatting verification (Ruff)
python -m ruff format --check .

# 6. Frontend TypeScript build verification
cd frontend; npm run build
```

---

## 4. Safety Guard Regression Matrix

| Defense Vector | Implementation Mechanism | Test Assertion |
|---|---|---|
| **Unauthorized Requests** | Pre-flight authorization check | HTTP 403 Forbidden on unasserted scans |
| **SSRF to Cloud Metadata** | `ip_guard.is_cloud_metadata_hostname` | Unconditional connection drop |
| **DNS Rebinding** | `ScopeGuard._pinned_destinations` | Rebound IP raises `DNSRebindingError` |
| **Destructive HTTP Verbs** | `GuardedHttpClient` verb whitelist | Only `GET`, `HEAD`, `OPTIONS` permitted |
| **Denial of Service** | `NetworkLimits` token bucket | Polite rate limiting (0.5 – 5.0 req/sec) |
| **Information Leakage** | `EvidenceSanitizer` token masking | Secret redaction (`[REDACTED]`) in reports |
