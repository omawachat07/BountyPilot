# BountyPilot — Full Platform Capability Audit & Phased Implementation Roadmap

**Document Version:** 1.0.0  
**Audit Date:** November 13, 2026  
**Audited Target:** `C:\BountyPilot` (Branch: `master`)  
**Core Mission:** Correct the product direction from a simulated dashboard/fixed-check demo to a genuinely functional, extensible, open-source web application security reconnaissance and assessment platform.

---

## 1. Executive Summary

BountyPilot was originally conceived as a defensive web application security testing workbench. While the application possesses a functional, high-integrity security foundation (**ScopeGuard**, rate limiting, request budgets, and a deterministic SQLite storage model), its active assessment capabilities are currently constrained to a minimal set of basic HTTP header, cookie, and heuristic checks. It lacks true reconnaissance capabilities: no DNS reconnaissance, no asset discovery, no TLS certificate parsing, minimal technology identification, and no crawler support for modern single-page applications (SPAs) or JavaScript endpoints.

To transform BountyPilot into a **real, extensible, open-source web security reconnaissance and assessment platform**, we must:
1. **Preserve What Works:** Maintain the rock-solid ScopeGuard perimeter, the non-destructive request engine, the evidence redaction pipeline, and the database/reporting framework.
2. **Build Real Reconnaissance:** Add active & passive DNS reconnaissance (`dnspython`), subdomain discovery (passive Certificate Transparency logs + user-supplied lists), authorized port/service discovery, TLS certificate inspection (`cryptography`), and modern web crawling (HTML forms, JS route extraction, OpenAPI).
3. **Expand Security Assessment:** Transition beyond static header matching to real response-driven checks aligned with the OWASP Web Security Testing Guide (WSTG v4.2), including sensitive endpoint exposure, directory listing detection, CORS exploitation testing, cache controls, and safe access-control checks.
4. **Architect an Extensible Engine:** Implement a dual-engine architecture featuring **Native Python Engines** (zero external binary dependencies, running on Windows/Linux out of the box) alongside **Pluggable Tool Adapters** for ProjectDiscovery tools (`subfinder`, `dnsx`, `httpx`, `naabu`, `katana`, `nuclei`) when available.

---

## 2. Codebase Capability Audit & Classification Matrix

Each capability in `C:\BountyPilot` has been audited and classified according to the following criteria:
- **A. Fully implemented and verified with actual execution:** Works with real network requests or actual database/filesystem operations, covered by automated tests.
- **B. Implemented but only partially verified:** Core logic exists but lacks edge-case testing, advanced protocols, or deep inspection.
- **C. UI/API exists, but functionality is simulated or incomplete:** The endpoint or UI implies a capability that is either hardcoded, trivial, or placeholder.
- **D. Not implemented:** The capability is defined in specifications or requested in product direction, but does not exist in code.

### Detailed Capability Matrix

| Capability Area | Specific Capability | Class | Implementation Location (Files & Functions) | Audit Findings & Real State |
| :--- | :--- | :---: | :--- | :--- |
| **Scope & Boundaries** | Target URL Normalization & Validation | **A** | `src/bountypilot/scope/normalizer.py` (`normalize_target_url`) | Validates URL schemes (HTTP/HTTPS), canonicalizes hostnames, default ports, strips fragments. Fully verified. |
| | Hostname & Subdomain Scope Enforcement | **A** | `src/bountypilot/scope/guard.py` (`_is_hostname_in_scope`, `validate_url`) | Enforces exact match or subdomain matching (`allow_subdomains`). Drops cloud metadata. Fully verified. |
| | Port Boundary Enforcement | **A** | `src/bountypilot/scope/guard.py` (`_is_port_in_scope`) | Restricts requests strictly to authorized port set. Rejects unauthorized ports before connection. Verified. |
| | Pre-Socket SSRF IP Validation | **A** | `src/bountypilot/scope/resolver.py` (`validate_resolved_addresses`), `ip_guard.py` | Resolves DNS and blocks loopback (unless lab mode enabled), RFC 1918 private subnets, cloud metadata (`169.254.169.254`, `fd00:ec2::254`). Verified. |
| | DNS Rebinding Detection & Pinning | **A** | `src/bountypilot/scope/guard.py` (`validate_url`) | Caches `(hostname, port) -> verified_ip`. Raises `DNSRebindingError` if resolution shifts to an unverified address. |
| | Per-Hop Redirect Scope Validation | **A** | `src/bountypilot/network/client.py` (`request`), `guard.py` (`validate_redirect`) | Disables automatic HTTP client redirect following; manually validates `Location` header before each hop. Verified. |
| **Network Engine** | Safe HTTP Request Execution | **A** | `src/bountypilot/network/client.py` (`GuardedHttpClient.request`) | Executes real network requests via `httpx.Client`. Enforces non-destructive methods (`GET`, `HEAD`, `OPTIONS`). Verified. |
| | Polite Rate Limiting | **A** | `src/bountypilot/network/rate_limiter.py` (`RateLimiter.acquire`) | Token bucket / sleep pacing enforcing configurable requests-per-second (`requests_per_second`). Verified. |
| | Request Budget Consumption | **A** | `src/bountypilot/network/budget.py` (`RequestBudget.consume`) | Strictly caps maximum requests per engagement to prevent runaway executions. Verified. |
| | Streaming Response Size Capping | **A** | `src/bountypilot/network/client.py` (`request`) | Checks `Content-Length` and streams chunks up to `max_response_bytes` (10 MB default) to prevent memory exhaustion. |
| | Sensitive Header & Token Redaction | **A** | `src/bountypilot/evidence/redactor.py` (`redact_headers`, `sanitize_text_snippet`) | Regex masks authorization tokens, bearer tokens, API keys, cookies, session IDs before storage. Verified. |
| **DNS Reconnaissance** | A / AAAA / CNAME / MX / NS / TXT Lookups | **D** | *None* (only basic `socket.getaddrinfo` for SSRF checks in `resolver.py`) | **Not implemented.** No DNS record enumeration, no zone transfer checks, no DNS inventory table. |
| | DNS Misconfiguration & SPF/DMARC | **D** | *None* | **Not implemented.** No checks for missing SPF, DMARC, dangling CNAME records, or subdomain takeover vectors. |
| **Domain & Asset Recon** | Passive Subdomain Discovery | **D** | *None* | **Not implemented.** Does not query Certificate Transparency logs (crt.sh) or passive OSINT sources. |
| | User-Supplied Asset List Ingestion | **D** | *None* | **Not implemented.** Target creation only supports a single root URL per engagement. |
| **Port & Service Recon** | Port Scanning & Service Discovery | **D** | *None* | **Not implemented.** The platform only tests the exact port specified in the target URL. |
| **HTTP & TLS Recon** | HTTP Header & Status Capture | **A** | `src/bountypilot/network/client.py` (`GuardedResponse`) | Captures status code, headers, content-type, byte size, response time for every request. |
| | TLS Certificate Inspection | **C** | `src/bountypilot/analyzers/tls.py` (`TlsHttpsAnalyzer`) | **Incomplete / Minimal.** Only checks `url.startswith("http://")`. Does NOT inspect X.509 certs, expiry, SANs, or ciphers. |
| | Web Technology Fingerprinting | **B** | `src/bountypilot/analyzers/disclosure.py` (`InformationDisclosureAnalyzer`) | **Partially implemented.** Only checks regex on `Server` and `X-Powered-By` headers. No framework or CMS detection. |
| **Web Crawling** | HTML Link & Form Extraction | **B** | `src/bountypilot/crawler/parser.py` (`LinkExtractor`), `crawler.py` (`BoundedCrawler`) | Extracts `<a>`, `<link>`, `<form action>`, `<frame>`, `<script src>`. Bounded by depth and page limits. |
| | JavaScript Route & Endpoint Discovery | **D** | *None* | **Not implemented.** Scripts are recorded as asset URLs but never parsed for embedded API routes or endpoints. |
| | SPA / Dynamic Client Crawling | **D** | *None* | **Not implemented.** Relies strictly on static HTML regex/parser. Client-rendered SPAs (React/Vue/Angular) are not rendered. |
| | OpenAPI / Swagger Spec Ingestion | **B** | `src/bountypilot/api/routes/routes.py` (`import_openapi`) | **Partially implemented.** Parses JSON `paths` and generates `EndpointRecord`, but does not validate parameters or probe endpoints. |
| **Security Assessment** | Security Headers Inspection | **A** | `src/bountypilot/analyzers/headers.py` (`SecurityHeadersAnalyzer`) | Evaluates CSP, HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy. Real execution. |
| | Cookie Security Flags | **A** | `src/bountypilot/analyzers/cookies.py` (`CookieSecurityAnalyzer`) | Real passive analysis of `Set-Cookie` for `Secure`, `HttpOnly`, `SameSite` flags. Verified. |
| | CORS Misconfiguration Probing | **A** | `src/bountypilot/analyzers/cors.py` (`CorsPolicyAnalyzer`) | Sends real `OPTIONS` / `GET` requests with benign sentinel origin; checks reflected origins and credentials. Verified. |
| | HTTP Methods & TRACE Probing | **A** | `src/bountypilot/analyzers/methods.py` (`HttpMethodsAnalyzer`) | Analyzes `Allow` header or sends real safe `OPTIONS` request to detect dangerous advertised methods. Verified. |
| | HTTPS Upgrade Enforcement | **A** | `src/bountypilot/analyzers/upgrade.py` (`HttpUpgradeAnalyzer`) | Verifies whether HTTP requests properly upgrade to HTTPS via 301/302 redirects. Verified. |
| | Directory Listing Exposure | **A** | `src/bountypilot/analyzers/directory_listing.py` (`DirectoryListingAnalyzer`) | Scans HTML body of visited endpoints for Apache/Nginx directory indexing markers. Verified. |
| | Sensitive Cache Behavior | **A** | `src/bountypilot/analyzers/cache.py` (`CacheBehaviorAnalyzer`) | Verifies `Cache-Control: no-store` on authenticated/sensitive paths. Verified. |
| | Cleartext Form Actions & Password Fields | **A** | `src/bountypilot/analyzers/forms.py` (`HtmlFormAnalyzer`) | Analyzes HTML forms for HTTP action targets and cleartext password inputs. Verified. |
| | Sensitive Endpoint Discovery (Admin, Git, Env) | **D** | *None* | **Not implemented.** No active probing for sensitive configuration files (`/.git/HEAD`, `/.env`, `/admin`, `/actuator`). |
| | Authentication Configuration Observations | **D** | *None* | **Not implemented.** No inspection of login forms, Basic auth over cleartext, or session token entropy. |
| | Safe Access-Control Testing (Role A vs B) | **D** | *None* | **Not implemented.** Platform only scans unauthenticated endpoints; no multi-role access control validation. |
| **Data, Reporting & Retest** | Evidence Capture & Persistence | **A** | `src/bountypilot/storage/repository.py` (`save_findings`), `schema.py` | Stores findings, affected URLs, and sanitized snippets in SQLite `findings` and `evidence_items` tables. |
| | Fix-and-Retest Engine | **A** | `src/bountypilot/findings/retest.py` (`RetestEngine.retest_finding`) | Dispatches real targeted HTTP request to affected URL, re-executes analyzer, compares evidence, updates status. |
| | Multi-Format Report Generation | **A** | `src/bountypilot/reporting/` (PDF, HTML, JSON, Markdown) | Generates audit-ready reports populated from real database models. Tested and verified. |
| | Extensible Assessment Profiles | **D** | *None* | **Not implemented.** Scans execute a hardcoded set of all 11 analyzers with no profile selection (e.g. passive-only vs active). |

---

## 3. Deep-Dive Inspection of Existing Subsystems

### 3.1 ScopeGuard & Perimeter Security (`src/bountypilot/scope/`)
- **Strengths:** 
  - Comprehensive, non-negotiable gatekeeper (`ScopeGuard.assert_in_scope`).
  - True pre-socket DNS resolution prevents SSRF attacks against AWS/GCP/Azure cloud metadata (`169.254.169.254`, `metadata.google.internal`) and internal RFC 1918 subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`).
  - Destination pinning prevents DNS rebinding attacks (`_pinned_destinations`).
  - Redirect hops are intercepted and validated individually (`validate_redirect`).
- **Deficiencies:**
  - Designed for a single target origin. If an engagement authorizes multiple subdomains or apex domains (e.g., `api.example.com` and `auth.example.com`), ScopeGuard currently requires creating separate engagements or relying entirely on wildcard `allow_subdomains`.

### 3.2 Network Request Engine (`src/bountypilot/network/`)
- **Strengths:**
  - `GuardedHttpClient` wraps `httpx.Client` with strict constraints.
  - Hardcoded method lock to `GET`, `HEAD`, `OPTIONS` prevents accidental destructive operations (no `DELETE`, `PUT`, `POST` payloads).
  - Rate limiting via token bucket and hard request budgets prevent Denial of Service.
- **Deficiencies:**
  - Lacks HTTP/2 and HTTP/3 protocol negotiation inspection.
  - Does not support sending custom authentication headers (Bearer tokens, API keys, session cookies) for authorized authenticated scanning.
  - Does not capture raw TLS socket handshakes or cipher suites.

### 3.3 Web Crawler (`src/bountypilot/crawler/`)
- **Strengths:**
  - Scriptless, resilient `LinkExtractor` based on Python's `html.parser`.
  - Normalizes relative links, ignores fragments, skips binary files (`.png`, `.pdf`, `.zip`, etc.).
  - Queue depth and page limits prevent infinite loops.
- **Deficiencies:**
  - **No JavaScript Route Mining:** Does not inspect the content of `.js` files for internal API endpoints, GraphQL endpoints, or URL strings.
  - **No SPA Support:** Cannot crawl applications that render purely client-side without initial server-side HTML links.
  - **No Standard Discovery Files:** Does not automatically request `/robots.txt`, `/sitemap.xml`, or `/.well-known/security.txt`.

### 3.4 Security Analyzers (`src/bountypilot/analyzers/`)
- **The "24 Checks" Reality:**
  - The codebase currently implements **11 analyzer classes** producing approximately 24 distinct rule IDs (e.g., `SEC_HDR_NO_CSP`, `COOKIE_MISSING_SECURE`, `CORS_ORIGIN_REFLECTION_WITH_CREDENTIALS`, `HTTP_METHOD_TRACE_ADVERTISED`).
  - While these 11 analyzers execute genuine checks against real HTTP responses, they represent only a tiny fraction of a true web application security assessment.
  - There are zero checks for exposed sensitive files, zero checks for administrative interface exposure, zero checks for API authentication flaws, and zero checks for TLS configuration weaknesses.

### 3.5 Storage, Reports & Retest (`src/bountypilot/storage/`, `reporting/`, `findings/retest.py`)
- **Strengths:**
  - SQLite with Write-Ahead Logging (WAL) and foreign keys enabled.
  - Finding correlator deduplicates raw occurrences by `rule_id` and aggregates affected URLs.
  - Reports (PDF via ReportLab, HTML, JSON, Markdown) pull strictly from database records.
  - Retesting engine dispatches real network probes and compares evidence before toggling finding status.
- **Deficiencies:**
  - Database schema lacks tables for DNS records, subdomains, port/service scans, or technology fingerprints.
  - Retesting only works for HTTP endpoints; no retesting mechanism exists for DNS or network configurations.

---

## 4. Architectural Gaps & Technical Debt

1. **Target Monoculture:** The initial project design heavily favored a single local target (`http://127.0.0.1:3000` / OWASP Juice Shop). The data model and UI assume every assessment targets a single web root rather than a domain asset inventory.
2. **Missing Reconnaissance Pipeline:** The workflow jumps directly from "Target URL" to "Web Crawl". In real AppSec assessments, reconnaissance begins with DNS discovery, subdomain enumeration, port discovery, and technology fingerprinting *before* crawling.
3. **No Authenticated Assessment Capabilities:** BountyPilot cannot accept session tokens or test credentials. It cannot test access controls, authenticated API routes, or privilege separation.
4. **Hardcoded Assessment Execution:** `AnalysisOrchestrator.create_default()` instantiates all analyzers in a fixed list. There is no concept of scan profiles (e.g. *Passive Recon*, *Fast Discovery*, *Full Web Audit*, *API Inspection*).

---

## 5. Tool Integration Analysis & Adapter Architecture

To build a world-class platform, BountyPilot should leverage industry-standard open-source security tools (ProjectDiscovery suite and OWASP standards) while maintaining independence and security.

### 5.1 Environment Realities & Constraints
- **Current Runtime Environment:** Windows (x64), Python 3.14.8, Git 2.52.0.
- **Tools NOT in PATH:** Go is not installed. None of the ProjectDiscovery binaries (`subfinder`, `dnsx`, `httpx`, `naabu`, `katana`, `nuclei`) are currently present.
- **Installed Python Libraries:** `dnspython 2.9.1`, `cryptography 50.0.2`, `httpx 0.28.1`, `playwright 1.64.1`, `mmh3 5.3.1`, `tldextract 5.4.0`.

### 5.2 The "Dual-Engine" Solution: Native Engine + Pluggable Binary Adapters
BountyPilot must never fail or crash because a third-party binary is missing. We will architect a **Dual-Engine Model**:
1. **First-Class Native Python Engine:** Implement full reconnaissance and assessment capabilities using existing Python libraries (`dnspython`, `cryptography`, `httpx`, `playwright`). This guarantees 100% out-of-the-box functionality across any operating system without installing Go or downloading binaries.
2. **Pluggable Tool Adapters:** Provide modular wrapper adapters that detect external binaries if installed in PATH or configured in settings. If available, the user can toggle the external tool for high-throughput operations.

```
                      ┌────────────────────────────────────────┐
                      │        BountyPilot Core Engine         │
                      │       (ScopeGuard Enforcement)         │
                      └──────────────────┬─────────────────────┘
                                         │
                 ┌───────────────────────┴───────────────────────┐
                 ▼                                               ▼
   ┌───────────────────────────┐                   ┌───────────────────────────┐
   │   Native Python Engines   │                   │ Pluggable Tool Adapters   │
   │ (dnspython, cryptography) │                   │  (Subfinder, Katana, etc.)│
   └─────────────┬─────────────┘                   └─────────────┬─────────────┘
                 │                                               │
                 └───────────────────────┬───────────────────────┘
                                         ▼
                      ┌────────────────────────────────────────┐
                      │    Unified Security Evidence Model     │
                      │   (SQLite Persistence & Correlation)   │
                      └────────────────────────────────────────┘
```

### 5.3 Evaluation of Target Integration Tools

| Tool | Capability Provided | License | Native Python Equivalent | Integration Strategy |
| :--- | :--- | :--- | :--- | :--- |
| **ProjectDiscovery Subfinder** | Passive subdomain enumeration via OSINT sources (crt.sh, AlienVault, HackerTarget) | MIT | Native Python `crt.sh` & passive API client using `httpx` and `tldextract`. | **Passive only.** Query CT logs directly in Python. Provide `SubfinderAdapter` for users who install the binary. All discovered subdomains must pass ScopeGuard before storage. |
| **ProjectDiscovery dnsx** | DNS record enumeration (A, AAAA, CNAME, MX, NS, TXT) & wildcard filtering | MIT | Native Python `DnsReconEngine` built on `dnspython 2.9.1`. | Fully implement natively in Python using `dnspython`. Provide `DnsxAdapter` for high-volume CLI users. Record results in `dns_records` table. |
| **ProjectDiscovery httpx** | Fast HTTP probing, title extraction, status codes, favicon hashing, TLS certs | MIT | Native Python `HttpReconEngine` using `httpx`, `cryptography`, and `mmh3`. | Enhance `GuardedHttpClient` to parse TLS certificates, calculate favicon MurmurHash3, and capture server headers. |
| **ProjectDiscovery Naabu** | Fast port scanning & service discovery | MIT | Native Python `PortScanEngine` using non-blocking TCP connect (`asyncio` / `socket`). | Restricted strictly to authorized hostnames and approved port ranges (e.g. top 100 web ports). Provide `NaabuAdapter` for raw SYN scanning where permitted. |
| **ProjectDiscovery Katana** | Web crawling, JavaScript endpoint parsing, headless dynamic spidering | MIT | Enhanced `BoundedCrawler` with JS regex extraction + optional `Playwright` headless crawl. | Implement static JS route mining in Python. Use installed `playwright` for dynamic client-rendered apps. Provide `KatanaAdapter` as alternate runner. |
| **ProjectDiscovery Nuclei** | Template-based security scanning (CVEs, misconfigurations, exposures) | MIT | Native Python `ExposureScanner` (sensitive files, admin paths, config leaks). | Implement native WSTG sensitive endpoint checks in Python. Provide `NucleiAdapter` restricted strictly to non-destructive tags (`tags: ["exposure", "misconfig", "ssl"]`). |
| **OWASP WSTG v4.2** | Standardized Web Security Testing Guide methodology | Open | Direct mapping of analyzer rule IDs to WSTG identifiers. | Map all findings to OWASP Top 10 (2021) and WSTG v4.2 IDs in finding metadata and report outputs. |

---

## 6. Database Schema Evolution & Required Tables

To support genuine reconnaissance and assessment, the SQLite database schema must be expanded via migration:

```sql
-- 1. DNS Reconnaissance Records
CREATE TABLE IF NOT EXISTS dns_records (
    record_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    record_type TEXT NOT NULL,  -- A, AAAA, CNAME, MX, NS, TXT, SOA
    value TEXT NOT NULL,
    ttl INTEGER,
    discovered_at TEXT NOT NULL,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

-- 2. Discovered Assets & Subdomains
CREATE TABLE IF NOT EXISTS discovered_assets (
    asset_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    source TEXT NOT NULL,       -- passive_ct, dns_bruteforce, crawl, manual
    ip_addresses_json TEXT NOT NULL DEFAULT '[]',
    is_in_scope INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL,       -- PENDING_VERIFICATION, IN_SCOPE, OUT_OF_SCOPE
    discovered_at TEXT NOT NULL,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

-- 3. Port & Service Discovery
CREATE TABLE IF NOT EXISTS port_services (
    service_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,     -- tcp, udp
    state TEXT NOT NULL,        -- open, closed, filtered
    service_name TEXT,          -- http, https, ssh, etc.
    banner TEXT,
    tls_enabled INTEGER NOT NULL DEFAULT 0,
    discovered_at TEXT NOT NULL,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

-- 4. TLS Certificate Telemetry
CREATE TABLE IF NOT EXISTS tls_certificates (
    cert_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    hostname TEXT NOT NULL,
    port INTEGER NOT NULL,
    subject_cn TEXT NOT NULL,
    issuer_cn TEXT NOT NULL,
    san_list_json TEXT NOT NULL DEFAULT '[]',
    valid_from TEXT NOT NULL,
    valid_to TEXT NOT NULL,
    is_expired INTEGER NOT NULL DEFAULT 0,
    cipher_suite TEXT,
    tls_version TEXT,
    inspected_at TEXT NOT NULL,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

-- 5. Technology Fingerprints
CREATE TABLE IF NOT EXISTS technology_fingerprints (
    fingerprint_id TEXT PRIMARY KEY,
    engagement_id TEXT NOT NULL,
    endpoint_url TEXT NOT NULL,
    technology_name TEXT NOT NULL,  -- React, Angular, Django, Nginx, etc.
    category TEXT NOT NULL,         -- Framework, Web Server, CMS, Analytics
    version TEXT,
    confidence TEXT NOT NULL,       -- CONFIRMED, HIGH, MEDIUM
    detected_via TEXT NOT NULL,     -- header, meta_tag, script_path, cookie
    discovered_at TEXT NOT NULL,
    FOREIGN KEY(engagement_id) REFERENCES engagements(engagement_id) ON DELETE CASCADE
);

-- 6. Assessment Profiles
CREATE TABLE IF NOT EXISTS assessment_profiles (
    profile_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL,
    modules_json TEXT NOT NULL,     -- list of enabled analyzer IDs
    rate_limit_rps REAL NOT NULL DEFAULT 1.0,
    max_depth INTEGER NOT NULL DEFAULT 2,
    max_pages INTEGER NOT NULL DEFAULT 50,
    timeout_seconds INTEGER NOT NULL DEFAULT 10,
    is_system_default INTEGER NOT NULL DEFAULT 0
);
```

---

## 7. Security Risks, Attack Surface & Guardrail Enforcement

Building real reconnaissance and assessment capabilities introduces operational and legal risks that must be safeguarded:

1. **Subdomain Scope Creep:**
   - *Risk:* Passive subdomain discovery (e.g. from Certificate Transparency) may discover third-party cloud services or out-of-scope customer domains.
   - *Mitigation:* **Zero Automatic Scanning.** Every discovered hostname is recorded as `PENDING_VERIFICATION`. It is NEVER probed or scanned unless ScopeGuard confirms it strictly matches the authorized target domain and `allow_subdomains` is enabled.
2. **SSRF via Discovered Redirects & DNS Resolution:**
   - *Risk:* Crawled links or redirect headers could point to internal cloud metadata (`169.254.169.254`) or loopback services.
   - *Mitigation:* ScopeGuard validates every candidate URL and its resolved IP address *before* connection initiation. Redirects are never followed automatically by the HTTP client.
3. **Port Scanning Over-Privilege:**
   - *Risk:* Port scanning against non-authorized ports or sweeping internal subnets.
   - *Mitigation:* Port reconnaissance is strictly gated by the engagement's `allowed_ports` list. If the user authorizes port 443 only, the scanner will NEVER probe port 22 or port 8080.
4. **Credential & Evidence Exposure:**
   - *Risk:* Response bodies, auth headers, or cookies captured during scanning could leak into reports or frontend API responses.
   - *Mitigation:* Automated regex redactor (`redact_headers`, `sanitize_text_snippet`) runs on all evidence prior to database persistence.
5. **Non-Destructive Invariant:**
   - *Risk:* Automated security checks triggering data loss or service disruption.
   - *Mitigation:* Platform policy forbids automated SQL injection exploitation, denial of service, memory corruption, and high-frequency fuzzing. All checks remain bounded to non-destructive inspection (safe GET/HEAD/OPTIONS probes and configuration analysis).

---

## 8. Module-by-Module Implementation Matrix

| Module | Category | Description | Dependencies | Complexity |
| :--- | :--- | :--- | :--- | :---: |
| `bountypilot.recon.dns` | Reconnaissance | Native DNS query engine (A, AAAA, CNAME, MX, NS, TXT) and SPF/DMARC checks | `dnspython` | Medium |
| `bountypilot.recon.subdomains` | Reconnaissance | Passive Certificate Transparency log queries (`crt.sh`) with strict ScopeGuard filtering | `httpx`, `tldextract` | Medium |
| `bountypilot.recon.ports` | Reconnaissance | Scope-bounded TCP connect scanner with banner grabbing | `asyncio`, `socket` | Medium |
| `bountypilot.recon.tls` | Reconnaissance | Real X.509 certificate parser, SAN extraction, expiration, and cipher auditing | `cryptography`, `ssl` | Medium |
| `bountypilot.recon.tech` | Reconnaissance | Technology signature matcher (meta tags, script paths, cookies, headers, favicon hash) | `mmh3`, `httpx` | Medium |
| `bountypilot.crawler.js_miner` | Crawling | Regex & AST parser extracting API routes and endpoint paths from JavaScript bundles | Python stdlib `re` | Medium |
| `bountypilot.analyzers.sensitive_files` | Assessment | Probes for exposed `/.git/`, `/.env`, `/backup`, `/admin`, `/swagger.json` | `GuardedHttpClient` | Low |
| `bountypilot.analyzers.auth_config` | Assessment | Inspects cleartext login forms, basic auth over HTTP, insecure authentication headers | `GuardedHttpClient` | Low |
| `bountypilot.analyzers.cors_advanced` | Assessment | Tests null origin, wildcard reflection, and trusted origin parsing flaws | `GuardedHttpClient` | Low |
| `bountypilot.core.profiles` | Architecture | Extensible assessment profiles (Passive Recon, Web Standard, API Focus, Full Audit) | Pydantic, SQLite | Low |
| `bountypilot.adapters.*` | Architecture | Modular CLI adapters for Subfinder, Naabu, Katana, Nuclei (when installed) | `subprocess` | Medium |
| `frontend` Recon Views | UI / UX | Dedicated UI panels for DNS Records, Asset Inventory, Port Services, Tech Stack | React, Floating UI | Medium |

---

## 9. Phased Implementation Roadmap

### Phase 1: Platform Capability Audit (Current Phase)
- [x] Complete exhaustive audit of all backend, frontend, database, and network modules.
- [x] Classify existing capabilities into Verified (A), Partial (B), Simulated (C), Missing (D).
- [x] Document tool integration strategy for ProjectDiscovery and OWASP standards.
- [x] Formulate architecture requirements, database schema migrations, and security invariants.
- [x] Produce `BOUNTYPILOT_FULL_PLATFORM_AUDIT.md`.
- [x] **STOP and await user review & approval before modifying architecture.**

### Phase 2: Real Reconnaissance Engine (Native + Pluggable)
- **Milestone 2.1:** Implement `bountypilot.recon.dns` using `dnspython`:
  - Query A, AAAA, CNAME, MX, NS, TXT records for target hostname.
  - Evaluate SPF, DMARC, and DNS misconfiguration observations.
  - Store records in SQLite `dns_records` table.
- **Milestone 2.2:** Implement `bountypilot.recon.subdomains`:
  - Query Certificate Transparency logs (`crt.sh`) via passive HTTPS requests.
  - Filter every discovered hostname through `ScopeGuard.validate_url`.
  - Store verified assets in `discovered_assets`.
- **Milestone 2.3:** Implement `bountypilot.recon.tls`:
  - Open TLS socket, extract raw X.509 certificate using `cryptography`.
  - Inspect subject CN, SANs, validity window, issuer, cipher suite, and TLS protocol version.
  - Store telemetry in `tls_certificates` table.
- **Milestone 2.4:** Implement `bountypilot.recon.ports`:
  - Bounded TCP connect scanner strictly limited to authorized ports and rate limits.
  - Record open/closed states and protocol identification in `port_services`.
- **Milestone 2.5:** Implement `bountypilot.recon.tech`:
  - Technology signature matcher checking HTTP headers, meta tags, cookies, script names, and favicon MurmurHash3.
  - Store identified technologies in `technology_fingerprints`.

### Phase 3: Advanced Web Security Assessment Modules
- **Milestone 3.1:** Implement `bountypilot.analyzers.sensitive_files`:
  - Safe, polite checks for exposed sensitive endpoints (`/.git/HEAD`, `/.env`, `/.well-known/security.txt`, `/robots.txt`, `/sitemap.xml`).
  - Verify responses using content signatures (not just status 200).
- **Milestone 3.2:** Implement `bountypilot.crawler.js_miner`:
  - Extract candidate API routes and endpoints from referenced `.js` files using pattern matching.
  - Enqueue discovered in-scope endpoints into the assessment inventory.
- **Milestone 3.3:** Implement `bountypilot.analyzers.auth_config`:
  - Identify unencrypted credential transport, Basic authentication headers, and missing form protections.
- **Milestone 3.4:** Map all findings to OWASP Top 10 (2021) and OWASP WSTG v4.2 identifiers.

### Phase 4: Extensible Assessment Engine & Profiles
- **Milestone 4.1:** Assessment Profile Architecture:
  - Define profiles: *Passive Reconnaissance*, *Standard Web Audit*, *API Audit*, *Comprehensive Defensive*.
  - Enable analysts to select individual modules, rate limits, request budgets, and crawl depths.
- **Milestone 4.2:** Tool Adapter Framework:
  - Abstract runner interface (`ToolAdapter`) with concrete adapters for `SubfinderAdapter`, `DnsxAdapter`, `NaabuAdapter`, `KatanaAdapter`, `NucleiAdapter`.
  - Gracefully fallback to Native Python engines when binaries are not installed.

### Phase 5: Multi-Target Support & API Ingestion
- **Milestone 5.1:** Multi-Asset Inventory Management:
  - Support multiple authorized hostnames, staging URLs, and production domains within an engagement.
  - ScopeGuard validation across asset groups.
- **Milestone 5.2:** Enhanced OpenAPI / Swagger Spec Ingestion:
  - Ingest OpenAPI 3.0 / Swagger 2.0 JSON or YAML.
  - Parse path parameters, query parameters, and expected response codes.

### Phase 6: Fix-and-Retest Engine Expansion
- **Milestone 6.1:** Extend `RetestEngine` to verify DNS, TLS, and sensitive endpoint findings.
- **Milestone 6.2:** Before/After evidence diffing for TLS certificate renewals and header fixes.

### Phase 7: UI & Reporting Polish
- **Milestone 7.1:** Frontend Reconnaissance Views:
  - Dedicated interactive tabs in Workbench: *DNS Records*, *Subdomain Assets*, *Port & Service Map*, *Tech Stack*.
- **Milestone 7.2:** Report Generation Update:
  - Update PDF, HTML, JSON, and Markdown reports to include reconnaissance data, DNS inventory, TLS posture, and WSTG mappings.

---

## 10. Testing Strategy

1. **Deterministic Local Lab Fixtures:**
   - Expand `tests/fixtures/local_lab_server.py` to serve mock TLS certificates, mock DNS responses, simulated exposed files (`/.git/HEAD`, `/.env`), and client-side JavaScript bundles.
2. **Unit Test Suite:**
   - Complete unit tests for DNS record parsing, CT log response handling, TLS X.509 extraction, JS regex mining, and signature matching.
3. **Security Invariant Verification:**
   - Automated tests ensuring ScopeGuard drops out-of-scope subdomains discovered during passive CT searches.
   - Tests verifying that port scanning cannot be triggered against unapproved ports.
   - SSRF and loopback boundary regression tests.
4. **End-to-End Playwright Automation:**
   - E2E tests verifying the complete workflow: Target creation $\to$ DNS & asset recon $\to$ Crawling $\to$ Security checks $\to$ Retest $\to$ Report generation.

---

## 11. Estimated Implementation Complexity

| Phase | Description | Estimated Modules | Complexity | Primary Dependencies |
| :---: | :--- | :---: | :---: | :--- |
| **Phase 2** | Real Reconnaissance Engine (DNS, TLS, Subdomains, Ports, Tech) | 5 modules | **High** | `dnspython`, `cryptography`, `httpx`, `mmh3` |
| **Phase 3** | Real Web Security Assessment (Sensitive files, JS mining, Auth) | 4 modules | **Medium** | `GuardedHttpClient`, Python stdlib |
| **Phase 4** | Extensible Engine, Profiles & Tool Adapters | 3 modules | **Medium** | Pydantic, SQLite, `subprocess` |
| **Phase 5** | Multi-Target Support & OpenAPI Ingestion | 2 modules | **Low** | Pydantic, `tldextract` |
| **Phase 6** | Expanded Fix-and-Retest Verification | 1 module | **Low** | `RetestEngine` |
| **Phase 7** | Frontend UI Recon Panels & Reports Integration | 4 components | **Medium** | React, Tailwind, Floating UI |

---

## 12. Verification & Next Steps

This document represents the complete, factual capability audit of the BountyPilot codebase.

> [!IMPORTANT]
> **STOP RULE OBSERVED:** As instructed, implementation of new modules and architectural refactoring has **NOT** begun. We await your review of this capability audit and approval of the phased roadmap before beginning Phase 2.
