# BountyPilot

**Defensive Web Application Security Assessment Platform**

BountyPilot is a local, offline-first Python cybersecurity platform designed to inspect explicitly authorized web applications, identify security configuration weaknesses, preserve evidence, and produce audit-ready reports.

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

### Streamlit Interface

Launch the interactive UI:
```bash
streamlit run src/bountypilot/ui/app.py
```
The Streamlit application provides:
- **Overview**: Dashboard metrics, recent assessments, and findings summaries.
- **Engagements**: Create targets, configure subdomains/private lab opt-in, and record authorization.
- **Assessment**: Select target, review scope, confirm authorization, and initiate bounded assessment.
- **Endpoint Inventory**: Filterable table of discovered in-scope pages.
- **Findings**: Detailed evidence inspector, remediation guidance, and finding status updater.
- **Reports**: Generate and download JSON, Markdown, and sanitized HTML reports.
- **History & Settings**: Full audit event trail and safe engagement deletion.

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
