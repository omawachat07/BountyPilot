# BountyPilot Threat Model

## 1. System Overview and Trust Boundaries

BountyPilot runs locally on an analyst's workstation and interacts with remote or local web applications. Because BountyPilot receives untrusted input from scanned web servers and third-party links, it must treat **all network responses, redirect headers, discovered URLs, and page content as untrusted**.

```
[ Analyst / CLI / Streamlit UI ]
       │
       ▼ (Config & Scope Definition)
[ ScopeGuard & Authorization Boundary ]  <--- CRITICAL SECURITY PERIMETER
       │
       ▼ (Validated Destinations)
[ Guarded Network Engine ]              <--- METHOD & BUDGET ENFORCEMENT
       │
       ▼ HTTP GET / HEAD / OPTIONS
[ Untrusted Remote / Local Web Target ]
       │
       ▼ HTML / Headers / Cookies (Untrusted Input)
[ Parsers & Analyzers ]                 <--- INPUT SANITIZATION & REDACTION
       │
       ▼
[ SQLite Storage & Report Generators ]  <--- ESCAPED OUTPUT (HTML/MD/JSON)
```

---

## 2. Identified Threats & Mitigations

### 2.1 Server-Side Request Forgery (SSRF) and Cloud Metadata Access
- **Threat**: A target server redirects BountyPilot to cloud metadata endpoints (e.g., `http://169.254.169.254/latest/meta-data/`) or private internal resources (`http://10.0.0.1/admin`).
- **Mitigation**: `ScopeGuard` validates every URL and every redirect hop. Pre-flight DNS resolution validates that target IPs do not resolve to link-local, loopback, or private ranges (unless private lab opt-in is explicitly enabled). Cloud metadata IP `169.254.169.254` and `metadata.google.internal` are unconditionally blocked.

### 2.2 DNS Rebinding
- **Threat**: An attacker's domain resolves to an authorized public IP during initial scope validation, but subsequent requests resolve to `127.0.0.1` or internal hosts.
- **Mitigation**: DNS resolution occurs prior to connection, and the actual destination IP is re-verified immediately before socket establishment. If the IP changes to a prohibited address, the request is terminated with `DNSRebindingError`.

### 2.3 Denial of Service Against Target (Accidental Runaway Crawl)
- **Threat**: The crawler enters an infinite loop (e.g. calendar pagination) or floods the target with high-concurrency requests.
- **Mitigation**: Strict hard caps are enforced at the core model level (max crawl depth: 5, max discovered pages: 200, max requests per engagement: 500, request rate cap: 5 req/sec). Concurrency is bounded to 2 workers.

### 2.4 Stored Cross-Site Scripting (XSS) in Generated Reports
- **Threat**: A target page contains malicious JavaScript in its `<title>`, headers, or body. If rendered unescaped in HTML reports or Streamlit UI, analyst workstations could be compromised.
- **Mitigation**: All target-derived data (URLs, headers, server banners, page titles) is sanitized and HTML-escaped using standard library html escaping (`html.escape`) before inclusion in HTML reports or Markdown documents.

### 2.5 Sensitive Data Leakage in Logs and Evidence
- **Threat**: Session tokens, passwords, API keys, or personal cookies collected during assessment are written to disk or logs in plain text.
- **Mitigation**: All `Set-Cookie` and `Cookie` values are redacted at capture time (e.g., `session=REDACTED; HttpOnly; Secure`). Form inputs do not record user values. Authorization headers are never recorded unredacted.

### 2.6 Unauthorized Target Assessment
- **Threat**: An analyst accidentally scans an unauthorized external production service.
- **Mitigation**: Every assessment requires an explicit authorization assertion and target confirmation. Subdomain expansion is disabled by default.
