# BountyPilot

**Defensive Web Application Security Assessment Platform**

BountyPilot is a local, offline-first Python platform designed to inspect explicitly authorized web applications, identify security configuration weaknesses, preserve evidence, and produce audit-ready reports.

## Safety and Non-Destructive Principles

BountyPilot is **not an automated exploitation framework**. It adheres to strict defensive safety constraints:
- **Centralized ScopeGuard**: Validates every target URL and redirect hop against strict authorization boundaries.
- **SSRF & Metadata Defense**: Blocks cloud metadata (`169.254.169.254`, `metadata.google.internal`), link-local, and private ranges by default.
- **Safe Methods Only**: Employs only `GET`, `HEAD`, and `OPTIONS`. Automated state-changing verbs (`POST`, `PUT`, `DELETE`, `TRACE`) and form submissions are blocked.
- **Evidence Sanitization**: Automatically redacts session tokens and sensitive credentials from captured evidence and exported reports.
- **Conservative Hard Caps**: Hard boundaries on crawl depth, page discovery count, request budget, and timeouts prevent Denial of Service.

## Architecture

- `bountypilot.core`: Configuration, enums, exceptions, and foundational domain models.
- `bountypilot.scope`: Centralized ScopeGuard, target normalization, and SSRF/DNS validator.
- `bountypilot.network`: Guarded HTTP client with rate limiting, timeouts, and redirect validation.
- `bountypilot.crawler`: Bounded in-scope link discovery and endpoint inventory.
- `bountypilot.analyzers`: Passive configuration checks and safe active probes.
- `bountypilot.findings`: Finding correlation, deduplication, and heuristic risk scoring.
- `bountypilot.evidence`: Evidence capture, provenance tracking, and secret redaction.
- `bountypilot.storage`: Parameterized SQLite persistence layer.
- `bountypilot.reporting`: Sanitized JSON, Markdown, and HTML report generators.
- `bountypilot.cli`: Command-line interface.
- `bountypilot.ui`: Interactive Streamlit application.

## Quick Start

### Installation

```bash
pip install -e ".[dev,ui]"
```

### CLI Usage

```bash
# Verify version and safety configuration
bountypilot version
bountypilot config
```

## Running Tests

```bash
pytest --cov=bountypilot
ruff check .
ruff format --check .
mypy src/bountypilot
```
