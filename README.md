<p align="center">
  <img src="frontend/public/logo.svg" alt="BountyPilot logo" width="220">
</p>

# BountyPilot — Web Application Security Assessment

**BountyPilot** — A defensive assessment platform for authorized web applications, focused on security configuration review, evidence collection, and reporting.

---

## 1. Safety & Defensive Core Principles

BountyPilot is **not an automated exploitation framework**. It is designed around strict defensive constraints:

- **Centralized ScopeGuard Perimeter**: Validates every target URL and redirect hop against strict authorization boundaries.
- **SSRF & Cloud Metadata Defense**: Unconditionally blocks cloud metadata (`169.254.169.254`, `metadata.google.internal`), link-local, and reserved IP ranges. Loopback and private networks require explicit analyst opt-in.
- **Safe Methods Only**: Employs only `GET`, `HEAD`, and `OPTIONS`. Automated state-changing verbs (`POST`, `PUT`, `DELETE`, `TRACE`, `PATCH`) and form submissions are blocked by the network engine.
- **Evidence Sanitization**: Automatically redacts session tokens, sensitive cookies, and credentials from captured evidence and exported reports.
- **Conservative Hard Caps**: Hard boundaries on crawl depth, page discovery count, request budget, and timeouts prevent runaway execution or Denial of Service conditions.
- **Zero Third-Party Telemetry**: Local SQLite-backed audit trails, finding correlation, and report exports with zero external telemetry or cloud dependencies.

---

## 2. Architecture & Module Structure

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
└── ui/             # Streamlit analyst interface
```

---

## 3. Quick Start

### Installation

```bash
# Clone or navigate to the repository
cd "C:\BountyPilot"

# Install in editable mode with development and UI dependencies
pip install -e ".[dev,ui]"
```

### Command-Line Usage

```bash
# Check version and safety defaults
bountypilot version
bountypilot config

# 1. Create an engagement
bountypilot engagement create --name "Q4 Portal Audit" --target "https://example.com"

# 2. Record explicit authorization assertion
bountypilot engagement authorize --id "<ENGAGEMENT_ID>" --analyst "Jane Doe"

# 3. Test URL scope validation
bountypilot scope validate --target "https://example.com" --url "https://example.com/api"

# 4. Run bounded assessment
bountypilot scan --engagement "<ENGAGEMENT_ID>" --depth 2 --pages 50 --rps 1.0

# 5. Review findings
bountypilot findings list --engagement "<ENGAGEMENT_ID>"

# 6. Export report
bountypilot report --engagement "<ENGAGEMENT_ID>" --format html --output report.html
```

### BountyPilot Web Platform & Security Workbench (FastAPI + React SPA)

Launch the unified modern workbench and REST API:
```bash
# Start backend API (serving both the API and the React SPA on port 8000)
python -m uvicorn bountypilot.api.app:app --host 127.0.0.1 --port 8000

# Or launch with Docker Compose alongside OWASP Juice Shop lab:
docker compose up -d
```

The Web Application Workbench provides:
- **Public Product Website**: Comprehensive overview of defensive security model, capabilities, methodology, Juice Shop guide, limitations, and privacy.
- **Dashboard**: Posture metrics, vulnerability risk counts, active scope boundaries, and quick actions.
- **Targets & Scope**: Subdomain permissions, allowed ports, private network lab testing toggle, and explicit analyst authorization assertion recording.
- **New Assessment**: Pre-flight boundary review, bounded crawl depth limits (0-5), max pages cap, rate limiting (0.5-5.0 req/s), and real-time execution telemetry.
- **Route Explorer**: In-scope attack surface inventory with HTTP methods, status codes, content types, byte sizes, and OpenAPI 3.x / Swagger import.
- **Findings Catalog**: Vulnerability catalog with filters by severity (Critical, High, Medium, Low, Info), status, CWE tags, and search.
- **Finding Detail & Evidence Viewer**: Technical descriptions, sanitized request/response evidence with secret redaction, and status triage controls.
- **Fix-and-Retest Engine**: Automated one-click verification of remediated findings with side-by-side evidence diff.
- **Multi-Format Reports**: Export audit-ready documentation in Executive PDF, Sanitized HTML, Machine-readable JSON, and Bug-bounty Markdown.
- **Scan History**: Timeline audit trail of past assessment runs and endpoint discovery coverage.
- **Engine Diagnostics**: Interactive ScopeGuard URL boundary evaluator, SSRF defense checker, and DNS rebinding destination pinning telemetry.
- **Settings**: Active system limits, HTTP verb constraints, and blocked cloud metadata IP list.

### Streamlit Interface (Alternative Local Interface)

Launch the legacy Streamlit UI:
```bash
python -m streamlit run src/bountypilot/ui/app.py --server.port 8502
```

---

## 4. Running the Verification Suite

```bash
# Run complete test suite with coverage
python -m pytest --cov=bountypilot --cov-report=term-missing

# Lint and format checks
python -m ruff check .
python -m ruff format --check .

# Type checking (Strict Mode)
python -m mypy src/bountypilot

# Dependency vulnerability audit
python -m pip_audit
```

---

## 5. Documentation Links

- [Architecture Guide](docs/ARCHITECTURE.md)
- [Threat Model](docs/THREAT_MODEL.md)
- [Security Policy & Defenses](docs/SECURITY.md)
- [Assessment Guide](docs/ASSESSMENT_GUIDE.md)
- [Findings Methodology](docs/FINDINGS_METHODOLOGY.md)
- [Known Limitations](docs/LIMITATIONS.md)

---

## 6. Repository Synchronization

BountyPilot is maintained with automated synchronization to its private GitHub repository:
- **Remote**: `https://github.com/omawachat07/BountyPilot.git`
- **Visibility**: Private
- **Sync Mechanism**: Local Git `post-commit` hook automatically pushes every committed change to `origin` while preserving strict local boundary controls.

## License

This project is proprietary. All rights are reserved by Om Awachat. Copying, redistribution, modification, reuse, commercial use, and creating or publishing derivative projects require prior express written permission from the copyright owner. Third-party components remain subject to their own licenses. See [LICENSE](LICENSE) for details.
