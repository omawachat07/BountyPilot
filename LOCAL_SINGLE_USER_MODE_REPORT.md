# BountyPilot — Local Single-User Mode Report

## Executive Summary

BountyPilot has been refactored into a focused, standalone bug bounty hunting desktop application. All unnecessary multi-user SaaS identity UI, enterprise analyst profiles, and login friction have been removed from the frontend while preserving 100% of the platform's core security controls, ScopeGuard boundaries, SSRF protections, and target authorization workflows.

Operators can immediately launch and operate the application locally without creating accounts, managing passwords, or signing in, while all defensive boundary guarantees and audit logs remain strictly enforced.

---

## 1. Interface Simplification & Removals

### Top Navigation Bar
The top navigation bar has been stripped of enterprise multi-user identity elements:
- **Removed:** `SCOPEGUARD ENFORCED` badge from the header (ScopeGuard status remains visible in settings, target definitions, and audit logs).
- **Removed:** `AP` avatar circle and initials icon.
- **Removed:** `Security Analyst` and `Signed-in User` labels.
- **Removed:** Analyst Account / User Profile dropdown menu and session management options.
- **Simplified Structure:** The header now contains only:
  1. **BountyPilot Brand Logo** (navigates to Dashboard).
  2. **Essential Navigation:** `Security Workbench` and `Product Overview`.
  3. **Application Settings Button:** Quick access to security settings and testing methodology.

### Terminology Alignment for Bug Bounty Workflows
- **Retest Findings:** Replaced portfolio-specific "Fix-and-Retest Engine" terminology across the sidebar (`Sidebar.tsx`), dedicated retest page (`RetestPage.tsx`), and landing page (`LandingPage.tsx`) with clear, generic bug bounty terminology: **Retest Findings**.
- **Review & Triage:** Replaced "Analyst Review & Triage" in finding details (`FindingDetail.tsx`) with **Review & Triage**.
- **Target Authorization:** In the target scope wizard (`TargetsScope.tsx`), replaced "Authorizing Analyst Name" (defaulting to "Security Analyst") with **Authorizing Operator Name** (defaulting to `Operator`), allowing researchers to sign audit assertions with their handle or local name without enterprise SOC assumptions.

---

## 2. Backend Local Security Model

BountyPilot operates under a dedicated single-user local deployment model:

### Localhost Isolation
- The application binds by default strictly to loopback (`127.0.0.1:8000`), never exposing API endpoints to external networks or public interfaces (`0.0.0.0`).
- The Vite frontend reverse-proxies `/api/*` directly to `127.0.0.1:8000`.

### Zero-Friction Local Authentication
- **No User Accounts:** Users are not required to register, store passwords, or create local accounts.
- **No Login Barrier:** The dashboard and all API endpoints load directly without an authentication redirect.
- **Session Resolution:** `get_current_analyst` in `src/bountypilot/api/security.py` seamlessly resolves requests in local mode to a standard local operator context:
  ```python
  UserResponse(
      username="Operator",
      role="Local Operator",
      token="bp_local_session",
      authenticated=True,
  )
  ```
- **Backward Compatibility:** All downstream route handlers and repository methods that associate engagements or audit events with an `owner_id` continue to function seamlessly without database migrations.
- **Administrative Privileges:** `require_admin_analyst` grants full local workbench privileges for system diagnostics and diagnostics pages.
- **Production Guardrail:** If `BOUNTYPILOT_ENV=production` is explicitly passed (e.g., when hosted on a shared network), strict Bearer session token authentication is enforced to prevent unauthenticated remote exposure.

---

## 3. ScopeGuard & Defensive Controls Preservation

ScopeGuard is completely independent of user login functionality and remains 100% active:

1. **Target Authorization:**
   - Assessments cannot be launched against unauthorized targets.
   - Operators must explicitly declare authorization basis (e.g. `Bug Bounty Program` or `Owner Consent`) and confirm scope boundaries before execution.
2. **Boundary Gating:**
   - Candidate URLs, wildcards (`*.domain.com`), and IP CIDR subnets (`192.0.2.0/24`) are evaluated before socket creation.
   - Explicit exclusions (`!exclusion`, `out-of-scope: path`) take strict precedence over wildcards.
3. **SSRF & Metadata Shield:**
   - Unroutable cloud metadata endpoints (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`, `metadata.google.internal`) remain unconditionally blocked across all environments.
4. **DNS Rebinding Protection:**
   - Host resolutions are pinned upon initial DNS lookup; destination shifts to private or unverified IPs immediately raise `DNSRebindingError`.
5. **Non-Destructive Testing Invariants:**
   - Crawlers and active scans only dispatch idempotent HTTP verbs (`GET`, `HEAD`, `OPTIONS`).
   - Automated HTML/JS form submissions (POST/PUT/DELETE) are disabled.
6. **Audit Trails:**
   - Target registrations, scope authorizations, revocations, and scan executions record immutable audit entries.

---

## 4. Verification Evidence

### Automated Test Suite
- **Pytest:** **172 passed**, 0 failed (`tests/unit`, `tests/integration`, `tests/security`).
- **Ruff:** **All checks passed!** (0 errors).
- **Mypy:** **Success: no issues found in 116 source files.**
- **Frontend Build:** `tsc && vite build` completed cleanly (1612 modules transformed, 0 errors, built in 5.31s).

### Live Service Verification
- **Backend Service:** Active on `http://127.0.0.1:8000` (Health check returns `{"status":"ok","app":"BountyPilot","version":"2.0.0"}`).
- **Frontend Service:** Active on `http://localhost:5173` (HTTP 200).
- **API Proxy:** `/api/dashboard/overview`, `/api/programs`, `/api/targets`, `/api/tools` all return **HTTP 200 OK** without requiring authentication headers.
- **Browser Health:** Zero console errors, clean neutral UI rendering.

---

## 5. Operational Limitations & Security Guidance

1. **Localhost Binding:** The single-user unauthenticated model is designed strictly for local desktop operation (`127.0.0.1`). If BountyPilot is ever deployed to a shared server, a reverse proxy with TLS and basic/OIDC authentication must be placed in front, or `BOUNTYPILOT_ENV=production` must be enabled.
2. **Scope Responsibility:** Operators are responsible for verifying bug bounty policy rules and adding explicit exclusions for third-party widgets, out-of-scope microservices, or destructive API endpoints before initiating scans.
