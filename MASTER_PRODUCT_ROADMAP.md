# BOUNTYPILOT — MASTER PRODUCT ROADMAP

**Product:** BountyPilot (Defensive Bug Bounty & Web AppSec Assessment Workbench)  
**Current Release:** v2.0.0 (General-Purpose Production-Ready Local Workbench)  
**Architecture:** Single-User Hardened Local Architecture (FastAPI + React/Vite + SQLite)

---

## 1. Vision & Core Philosophy

BountyPilot is built for security researchers, bug bounty hunters, application security engineers, and internal audit teams. Its guiding philosophy centers on:

1. **Non-Destructive Defensive Execution:** Polite, bounded, authenticated assessment without automated denial of service, destructive parameter tampering, or brute force.
2. **Deterministic Toolchain & Native Depth:** Deep integration with premier ProjectDiscovery tools (Subfinder, DNSx, HTTPx, Katana, Nuclei, Naabu) and Nmap, paired with an advanced native Python assessment engine.
3. **Strict Code-Level Guardrails:** Code-enforced `ScopeGuard` guaranteeing zero unauthorized out-of-scope requests or private network leakage without explicit analyst opt-in.
4. **Honest Telemetry & False-Positive Mitigation:** Clear separation between tool-derived telemetry, behavioral endpoint evidence, and optional AI-assisted triage advice.
5. **Seamless Interoperability:** Clean bidirectional data exchange with Burp Suite Scanner, Burp Proxy HTTP history, OWASP ZAP, and defect tracking systems.

---

## 2. Product Evolutionary Phases

```mermaid
flowchart LR
    P1["Phase 1: Foundation\n(Completed v1.0)"] --> P2["Phase 2: Network & Toolchain\n(Completed v1.5)"]
    P2 --> P3["Phase 3: Finding Accuracy & Deduplication\n(Completed v1.8)"]
    P3 --> P4["Phase 4: Advanced AppSec & AI\n(Current v2.0)"]
    P4 --> P5["Phase 5: Collaborative Workspaces\n(Planned v2.5)"]
    P5 --> P6["Phase 6: Enterprise Red Team Mode\n(Future v3.0)"]
```

### Phase 1: Core Workbench Foundation (v1.0 — Completed)
- [x] Hardened single-user local architecture removing enterprise login/profile friction.
- [x] Streamlined 6-step Target & Scope wizard with real-time domain parsing.
- [x] Complete SQLite repository with transactional integrity and audit logging.
- [x] Bounded crawler with DOM link extraction, JavaScript endpoint mining, and binary suppression.
- [x] Executive and technical reporting pipeline (PDF, Markdown, HTML, JSON).

### Phase 2: Toolchain & Network Integration (v1.5 — Completed)
- [x] Pinned binary management for Windows AMD64 binaries (`tools/` directory).
- [x] ProjectDiscovery Subfinder v2.17.0 (passive subdomain discovery with provider privacy notice).
- [x] ProjectDiscovery DNSx v1.3.1 (A, AAAA, CNAME, MX, NS, TXT, SOA resolution).
- [x] ProjectDiscovery HTTPx v1.12.0 (TLS and HTTP probing with technology fingerprinting).
- [x] ProjectDiscovery Katana v1.8.0 (headless crawling and JS AST mining).
- [x] ProjectDiscovery Nuclei v3.11.1 with pinned v10.5.2 templates, disabled OAST, and strict template allowlists.
- [x] ProjectDiscovery Naabu v2.7.0 for authorized TCP port scanning.
- [x] Nmap v7.99 for service and version identification.
- [x] Java 22 detection and OWASP ZAP fallback architecture.

### Phase 3: Finding Accuracy & Correlation (v1.8 — Completed)
- [x] Root-cause correlation engine grouping redundant alerts into unified vulnerability records.
- [x] Strict 404 suppression rejecting non-existent endpoints as confirmed exposures.
- [x] Environment-aware loopback calibration (suppressing false positive cookies/TLS alerts on 127.0.0.1).
- [x] Cookie classification distinguishing session/auth tokens from functional cookies.
- [x] Exact before/after HTTP request/response evidence diffing for the Fix-and-Retest engine.

### Phase 4: Advanced AppSec Analyzers & AI Intelligence (v2.0 — Current Release)
- [x] **Input Testing Analyzer:** Traversal indicators, privileged parameter tampering, unhandled 500 exceptions.
- [x] **Safe Injection Analyzer:** SQL syntax error pattern matching across 10 DBMSs, command execution shell errors, reflected XSS, SSRF parameters.
- [x] **API Security Analyzer:** OpenAPI/Swagger schema parsing, GraphQL discovery, unauthenticated sensitive API routes, rate-limit headers.
- [x] **Access Control Analyzer:** Credentials in query strings, IDOR/BOLA path patterns (`/users/{id}`), IDOR query parameters.
- [x] **Business Logic Analyzer:** Client-supplied price parameters, quantity tampering, workflow state transition parameters with manual verification scenarios.
- [x] **CVE Intelligence Service:** Publication/modification dates, CVSS scores, strict rule prohibiting CVE claims solely on version banners without corroborating evidence.
- [x] **Burp Suite Interoperability:** XML issue import, proxy traffic history import, Burp XML export, JSON defect export.
- [x] **Dedicated AI Intelligence Module:** Finding analysis, false-positive detection, priority calibration, multi-framework remediation code, responsible disclosure drafter.
- [x] **Specialized AI AppSec Analyzer:** OWASP Top 10 for LLM (prompt injection, system prompt leakage, insecure output handling, excessive agency).
- [x] **Streamlined UI:** 6-control New Assessment view, dedicated AI Intelligence page, consolidated Methodology & Docs.

### Phase 5: Collaborative Workspaces & Cloud Synchronization (v2.5 — Planned)
- [ ] Multi-analyst workspace sync using encrypted SQLite replication.
- [ ] Program synchronization via HackerOne and Bugcrowd API adapters.
- [ ] Automated Git-based remediation pull-request generator for popular frameworks.
- [ ] Webhook notifications for Slack, Discord, and Microsoft Teams.

### Phase 6: Internal Red Team Mode (v3.0 — Future Specification)
- [ ] Cryptographic dual-custody authorization keys for internal exercises.
- [ ] MITRE ATT&CK adversary emulation framework.
- [ ] Dedicated internal deconfliction API for corporate SOC teams.
- [ ] Emergency global stop button and cryptographic audit chain.

---

## 3. Maintenance & Support Lifecycle

| Component | Upstream Source | Support Policy | Update Cadence |
|---|---|---|---|
| ProjectDiscovery Tools | Official GitHub Releases | Pinned SHA-256 verified binaries | Bi-annual verification batch |
| Nmap | Official Nmap Project | Host-installed (v7.80 - v7.99+) | Maintained with host updates |
| OWASP/WSTG Rules | OWASP Foundation v4.2 | Curated internal catalog | Quarterly review |
| Nuclei Templates | ProjectDiscovery Templates | Pinned commit (v10.5.2 allowlist) | Manual audit & pin |
| Python Core & FastAPI | PyPI / Python 3.12+ | Hardened dependencies | Routine security patches |
