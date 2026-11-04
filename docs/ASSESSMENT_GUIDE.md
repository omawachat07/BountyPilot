# BountyPilot Assessment Guide

## 1. Engagement Lifecycle Workflow

BountyPilot enforces a disciplined 5-stage lifecycle for web application security assessments:

```
[ 1. Define Scope ] ➔ [ 2. Authorize ] ➔ [ 3. Crawl & Catalog ] ➔ [ 4. Analyze & Correlate ] ➔ [ 5. Report ]
```

### Stage 1: Scope Definition
- Specify the primary target URL (e.g. `https://example.com:8443/app`).
- The target URL is normalized (scheme lowercase, IDNA encoding, default ports mapped).
- Configure subdomain boundaries (`--subdomains` enabled or disabled).
- If assessing an intentionally configured local training lab on localhost/LAN, explicitly enable private network opt-in (`--private`).

### Stage 2: Explicit Authorization Assertion
Before any network activity can begin, the analyst must record an explicit authorization assertion:
- Analyst full name.
- Explicit confirmation of permission to assess the target application.
- Timestamped audit event logged in SQLite.

### Stage 3: Bounded Crawling
- Bounded crawl depth (default 2, hard cap 5).
- Maximum page count limit (default 50, hard cap 200).
- Rate-limited requests (default 1.0 req/sec, hard cap 5.0 req/sec).
- Link discovery via HTML anchor and resource parsing (zero JavaScript execution).
- Non-HTML media and binary file extensions (`.zip`, `.exe`, `.pdf`, `.png`) are automatically skipped.

### Stage 4: Passive & Safe Active Assessment
- **Passive Analyzers**: Evaluates security headers, cookie flags, TLS transport, mixed content, caching directives, form transmission, technology disclosure, and directory listing indicators.
- **Safe Active Probes**: Non-destructive `OPTIONS` method inquiry and harmless sentinel-origin `CORS` evaluations.

### Stage 5: Reporting & Remediation
- Export reports in **JSON**, **Markdown**, and **Sanitized HTML**.
- Manage finding statuses (`Open`, `Accepted Risk`, `Resolved`, `False Positive`) with audit trail notes.

---

## 2. CLI Walkthrough

### 1. Create an Engagement
```bash
bountypilot engagement create --name "Q4 Portal Audit" --target "https://example.com"
```

### 2. Record Authorization
```bash
bountypilot engagement authorize --id "<ENGAGEMENT_ID>" --analyst "Jane Doe"
```

### 3. Run the Assessment
```bash
bountypilot scan --engagement "<ENGAGEMENT_ID>" --depth 2 --pages 50 --rps 1.0
```

### 4. Review Findings
```bash
bountypilot findings list --engagement "<ENGAGEMENT_ID>"
```

### 5. Export Report
```bash
bountypilot report --engagement "<ENGAGEMENT_ID>" --format html --output report.html
```

---

## 3. Streamlit Interface Walkthrough

Launch the web interface locally:
```bash
streamlit run src/bountypilot/ui/app.py
```
By default, the application binds to `127.0.0.1` and operates in an offline-first local mode.
