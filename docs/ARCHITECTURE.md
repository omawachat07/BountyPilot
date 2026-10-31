# BountyPilot Architecture

## 1. Overview and Core Philosophy

**BountyPilot** is an independent, defensive web application security assessment platform built in Python. Its goal is to provide disciplined, reproducible, and strictly bounded security evaluations of explicitly authorized web targets.

BountyPilot is designed around defensive principles:
- **Zero Automated Exploitation**: No SQL injection payloads, no XSS triggers, no authentication bypass, no fuzzing, and no directory brute-forcing.
- **Safe Methods Only**: Only `GET`, `HEAD`, and `OPTIONS` requests are permitted. State-changing methods (`POST`, `PUT`, `DELETE`, `PATCH`, `TRACE`, `CONNECT`) are strictly forbidden by the network engine.
- **Strict Centralized Scope Enforcement**: All outbound requests and redirects must pass through a centralized `ScopeGuard`. No module can independently initiate network activity.
- **SSRF and Rebinding Defenses**: Hostnames are resolved and destination IPs are strictly validated prior to request transmission. Cloud metadata endpoints, link-local ranges, and reserved IP spaces are blocked by default. Loopback and private addresses require explicit analyst opt-in for local laboratory exercises.
- **Conservative Hard Caps**: Hard caps on request budgets, timeouts, response sizes, crawl depth, and discovered pages prevent runaway execution or Denial of Service conditions.
- **Offline-First & Local Persistence**: SQLite-backed audit trails, finding correlation, and report exports with zero external telemetry or cloud dependencies.

---

## 2. Component Structure

The application follows a modular `src/bountypilot` layout:

```text
src/bountypilot/
├── core/           # Configuration models, enums, exception hierarchy, base types
├── engagements/    # Engagement lifecycle, authorization records, audit logging
├── scope/          # Central ScopeGuard, URL normalization, DNS & IP validation
├── network/        # Guarded HTTP engine, rate limiting, budgets, redirect guards
├── crawler/        # Bounded in-scope link discovery and endpoint inventory
├── analyzers/      # Passive and safe active configuration checks
├── findings/       # Finding correlation, deduplication, heuristic scoring
├── evidence/       # Evidence sanitization, secret redaction, provenance
├── storage/        # SQLite persistence, schema migrations, repository layer
├── reporting/      # JSON, Markdown, and sanitized HTML report generation
├── cli/            # Command-line interface
└── ui/             # Streamlit analyst interface (implemented in M8)
```

---

## 3. Data Flow

1. **Engagement Initialization**: Analyst creates an engagement, specifies an exact target URL and scope boundaries (subdomains allowed/forbidden, private IP opt-in), and records an explicit authorization assertion.
2. **Target Ingestion & Validation**: The target URL is normalized (scheme, hostname, port, path). The host's DNS is queried and verified against SSRF blocklists.
3. **Bounded Crawling**: The crawler performs low-frequency, bounded `GET` requests to discover in-scope pages up to the configured depth and page count limit.
4. **Assessment & Analysis**:
   - **Passive Analyzers**: Inspect response headers, cookies, TLS certificates, form attributes, caching directives, and information disclosure indicators.
   - **Safe Active Checks**: Perform benign `OPTIONS` method inquiries and harmless sentinel-origin `CORS` evaluations.
5. **Correlation & Risk Classification**: Raw analyzer observations are deduplicated, correlated, mapped to defensible CWEs, assigned BountyPilot heuristic scores, and enriched with remediation steps and sanitized evidence.
6. **Persistence & Reporting**: All engagement data, endpoint inventory, audit records, and findings are persisted to SQLite and exportable to JSON, Markdown, and sanitized HTML.
