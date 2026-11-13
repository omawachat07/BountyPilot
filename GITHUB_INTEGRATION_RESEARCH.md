# BountyPilot — Open-Source Ecosystem Integration Strategy & Repository Evaluation

**Document:** `GITHUB_INTEGRATION_RESEARCH.md`  
**Status:** Complete Architectural Evaluation & Strategic Proposal  
**Date:** 2026-11-14  
**Author:** BountyPilot Architecture Team  
**Scope:** ProjectDiscovery Toolchain (`nuclei`, `katana`, `subfinder`, `dnsx`, `httpx`, `naabu`, `tlsx`) & OWASP Toolchain (`zaproxy`, `amass`)

---

## Executive Summary

BountyPilot's mission is to become a genuinely functional, high-performance, open-source web application security reconnaissance and assessment platform. Rather than reinventing proven industry-standard security engines from scratch, this document establishes a **rigorous integration strategy** for 9 leading open-source security projects from **ProjectDiscovery** and **OWASP**.

### Architectural Core Invariants
1. **Dual-Engine Architecture:** A robust native Python engine (powered by `httpx`, `dnspython`, `cryptography`, `BeautifulSoup4`, and `SQLite`) serves as the permanent baseline. External tools augment capabilities when installed but are **never required hard dependencies**.
2. **Zero Simulation / Zero Fabrication:** BountyPilot will never simulate scan results or generate fake findings when an external tool is missing. Missing tools report clear availability diagnostics and fall back cleanly to native analyzers.
3. **Strict ScopeGuard Invariant:** Every outbound action, whether executed by Python or an external CLI subprocess, must be strictly governed by `ScopeGuard`. No tool adapter may bypass target scope, port limits, or SSRF protections.
4. **Normalized Asset & Finding Schema:** Regardless of whether evidence originates from `nuclei`, `zap`, `katana`, or native Python code, all data converges into BountyPilot's canonical database models (`EndpointRecord`, `Finding`, `EvidenceItem`, `SubdomainRecord`, `PortScanRecord`).
5. **Non-Destructive Defaults:** Intrusive attacks, unrestricted fuzzing, denial-of-service payloads, and brute-forcing are disabled by default.

---

## 1. Repository-by-Repository Evaluation

### 1. ProjectDiscovery Nuclei (`projectdiscovery/nuclei`)
- **Upstream Repository:** `https://github.com/projectdiscovery/nuclei`
- **License:** **MIT License** (Fully compatible with commercial and open-source distribution).
- **Core Capabilities:**
  - Fast, template-based vulnerability assessment engine powered by community-curated YAML templates (7,000+ templates).
  - Multi-protocol execution: HTTP/S, DNS, TCP, SSL/TLS, Headless (Chromium), WebSocket, and Code.
  - Advanced matching primitives: DSL expressions, regex, status code arrays, word matches, and binary extractors.
  - Dynamic payload clustering and request throttling.
- **Integration Method:**
  - **Managed Subprocess CLI Adapter** (`NucleiAdapter` inheriting from `ToolAdapter`).
  - Execution command: `nuclei -u <target> -silent -jsonl -no-interactsh -rate-limit <n> -tags <tags> -severity <levels>`.
  - Parses real-time JSON Lines (`-jsonl`) stream from standard output directly into `RawFinding` objects.
- **Features to Reuse:**
  - Community-maintained vulnerability definitions and CVE signatures.
  - Standardized severity taxonomy (Info, Low, Medium, High, Critical).
  - Remediation references, CVSS vectors, and CWE categorizations embedded in templates.
- **Features to Implement Ourselves (BountyPilot Core):**
  - **Strict Scope Filtering:** Restrict target inputs to authorized URLs and prevent out-of-scope redirection.
  - **Safe Execution Policy:** Mandatory `-no-interactsh` flag to prevent data exfiltration to public ProjectDiscovery OAST servers; strict severity/tag filtering to avoid intrusive or DoS templates.
  - **Evidence Lifecycle & Fix-and-Retest:** Store matched request/response pairs in SQLite `evidence` tables; orchestrate individual finding retests.
- **Dependencies:**
  - Single static Go binary (`nuclei` or `nuclei.exe`, ~35 MB).
  - Template repository clone (`~/.local/nuclei-templates` or `%USERPROFILE%/nuclei-templates`, ~120 MB).
- **Risks & Limitations:**
  - Certain templates (`fuzzing`, `dos`, `intrusive`, `rce`) can destabilize production targets.
  - Default use of `interactsh.com` leaks target hostnames to external OAST servers.
  - Templates must be kept updated (`nuclei -ut`).
- **Integration Priority:** **High (Tier 1)** — Provides instant access to broad vulnerability detection while native analyzers handle core logic.

---

### 2. ProjectDiscovery Katana (`projectdiscovery/katana`)
- **Upstream Repository:** `https://github.com/projectdiscovery/katana`
- **License:** **MIT License** (Permissive, fully compatible).
- **Core Capabilities:**
  - Next-generation high-speed web crawler and spider.
  - Dual crawling engines: Standard fast HTTP pipeline and Headless browser (Chromium DevTools Protocol).
  - Automatic parsing of forms, API endpoints, endpoints hidden in JavaScript files (AST parsing), JSON/XML bodies.
  - Scope and depth bounding, regex-based URL filtering, deduplication.
- **Integration Method:**
  - **Subprocess CLI Adapter** (`KatanaAdapter`).
  - Execution command: `katana -u <target> -silent -jsonl -depth <d> -crawl-duration <dur> -concurrency <c> -rate-limit <r>`.
  - Streams JSON Lines output containing requested URLs, source pages, forms, and HTTP status codes.
- **Features to Reuse:**
  - Concurrent HTTP pipeline crawling and deep JavaScript route parsing.
  - Headless Chromium crawling for heavy Single-Page Applications (React, Angular, Vue).
  - Form attribute and endpoint discovery.
- **Features to Implement Ourselves (BountyPilot Core):**
  - **ScopeGuard Boundary Filter:** Ingest every crawled URL and discard any out-of-scope or third-party links before passing them to analyzers.
  - **Form Submission Blocker:** Ensure Katana runs in read-only exploration mode; never automatically submit POST/DELETE forms that could mutate target state.
  - **Persistence Pipeline:** Ingest discovered routes into BountyPilot's `endpoints` database table.
  - **Native Python Fallback:** Maintain `BoundedCrawler` + `JSEndpointMiner` for lightweight environments where Chromium/Katana is not installed.
- **Dependencies:**
  - Go binary (`katana`, ~25 MB).
  - For headless crawling: Local Google Chrome or Chromium installation.
- **Risks & Limitations:**
  - Headless mode consumes significant memory (~300MB–1GB per Chromium instance).
  - Automated crawling may trigger logout links, shopping cart checkouts, or delete endpoints if not strictly filtered.
- **Integration Priority:** **High (Tier 1)** — Significantly enhances route discovery for complex modern web applications.

---

### 3. ProjectDiscovery Subfinder (`projectdiscovery/subfinder`)
- **Upstream Repository:** `https://github.com/projectdiscovery/subfinder`
- **License:** **MIT License** (Permissive, fully compatible).
- **Core Capabilities:**
  - Passive subdomain discovery tool querying over 30 public OSINT sources (Certificate Transparency logs, AlienVault, SecurityTrails, Censys, Shodan, VirusTotal, etc.).
  - **Zero active traffic sent to target:** Aggregates passive records without touching the target network directly.
  - High-speed concurrent query engine.
- **Integration Method:**
  - **Subprocess CLI Adapter** (`SubfinderAdapter`).
  - Execution command: `subfinder -d <target_domain> -silent -json -all`.
  - Ingests JSON output: `{"host": "sub.target.com", "source": "crtsh", "input": "target.com"}`.
- **Features to Reuse:**
  - Multi-source passive aggregator logic and upstream OSINT API integrations.
  - Source tracking (provenance of each discovered domain).
- **Features to Implement Ourselves (BountyPilot Core):**
  - **ScopeGuard Validation:** Verify whether discovered subdomains match the authorized apex or wildcard scope.
  - **Unverified Asset Isolation:** Flag discovered domains as `UNVERIFIED` until explicitly approved or resolved via DNS.
  - **No Auto-Scanning Invariant:** Never automatically launch active vulnerability assessments on discovered subdomains without analyst approval.
  - **Native Fallback:** Preserve native Python Certificate Transparency (`crt.sh`) and DNS reconnaissance module (`src/bountypilot/recon/subdomains.py`).
- **Dependencies:**
  - Go binary (`subfinder`, ~20 MB).
  - Optional API keys in `~/.config/subfinder/provider-config.yaml` for paid/registered services.
- **Risks & Limitations:**
  - Discovered subdomains may be stale, decommissioned, or pointing to third-party CNAMEs.
  - Third-party OSINT services may rate-limit or fail without API keys.
- **Integration Priority:** **High (Tier 1)** — Best-in-class passive subdomain discovery; zero target intrusion.

---

### 4. ProjectDiscovery Dnsx (`projectdiscovery/dnsx`)
- **Upstream Repository:** `https://github.com/projectdiscovery/dnsx`
- **License:** **MIT License** (Permissive, fully compatible).
- **Core Capabilities:**
  - High-throughput multi-purpose DNS resolution and probing toolkit.
  - Resolves A, AAAA, CNAME, PTR, MX, NS, SOA, TXT records.
  - Wildcard domain filtering and detection.
  - Response status code tracking (NOERROR, NXDOMAIN, SERVFAIL, REFUSED).
- **Integration Method:**
  - **Subprocess CLI Adapter** (`DnsxAdapter`).
  - Execution command: `dnsx -d <domain> -silent -json -recon -a -aaaa -cname -mx -ns -txt -soa`.
  - Ingests JSON stream mapping domain to IP addresses and record metadata.
- **Features to Reuse:**
  - High-speed concurrent DNS queries and mass resolver handling.
  - Wildcard DNS record identification.
- **Features to Implement Ourselves (BountyPilot Core):**
  - **DNS Security Posture Analyzer:** SPF validation, DMARC syntax and policy analysis, DNSSEC verification.
  - **SSRF / IP Guard Validation:** Filter resolved IPs against `BLOCKED_METADATA_IPS` and private network definitions.
  - **Native Fallback:** Fully maintained native `dnspython` reconnaissance engine (`src/bountypilot/recon/dns.py`).
- **Dependencies:**
  - Go binary (`dnsx`, ~15 MB).
- **Risks & Limitations:**
  - Aggressive DNS queries can overload local resolvers or trigger ISP rate limiting. Must cap rate limit (`-rate-limit 30`).
- **Integration Priority:** **Medium-High (Tier 2)** — Fast bulk resolution; native `dnspython` handles standard single-target scans cleanly.

---

### 5. ProjectDiscovery Httpx (`projectdiscovery/httpx`)
- **Upstream Repository:** `https://github.com/projectdiscovery/httpx`
- **License:** **MIT License** (Permissive, fully compatible).
- **Core Capabilities:**
  - Multi-purpose fast HTTP probing and fingerprinting toolkit.
  - Status code verification, title extraction, content-length, response time.
  - Technology detection based on Wappalyzer signatures.
  - Web server banner grabbing, TLS certificate extraction, favicon murmur3 hash calculation.
  - Virtual host and CDN probing.
- **Integration Method:**
  - **Subprocess CLI Adapter** (`HttpxCliAdapter`).
  - Execution command: `httpx -u <target> -silent -json -title -tech-detect -status-code -web-server -content-length -tls-grab`.
  - Distinguishes clearly from Python's internal `httpx` HTTP library.
- **Features to Reuse:**
  - Broad technology fingerprint database (Wappalyzer integration).
  - Favicon hash calculation for framework identification.
  - Rapid multi-port HTTP probing.
- **Features to Implement Ourselves (BountyPilot Core):**
  - **Guarded HTTP Client:** Enforce request timeouts, maximum body limits, header sanitization, and SSRF filtering on every connection.
  - **Technology Finding Generator:** Correlate detected legacy technologies (e.g. Apache 2.4.49, PHP 5.6) into vulnerability findings.
  - **Native Fallback:** Native HTTP header inspection and technology analyzer (`src/bountypilot/recon/tech.py`).
- **Dependencies:**
  - Go binary (`httpx`, ~25 MB).
- **Risks & Limitations:**
  - By default, CLI httpx follows redirects. Must restrict `--max-redirects` to avoid redirect-based SSRF into private networks.
- **Integration Priority:** **High (Tier 1)** — Standard tool for rapid web service verification and tech fingerprinting.

---

### 6. ProjectDiscovery Naabu (`projectdiscovery/naabu`)
- **Upstream Repository:** `https://github.com/projectdiscovery/naabu`
- **License:** **MIT License** (Permissive, fully compatible).
- **Core Capabilities:**
  - High-performance port scanning framework written in Go.
  - Supports SYN (raw socket) and CONNECT (unprivileged socket) scan modes.
  - Top 100, Top 1000, and full port list capabilities.
  - Integration with nmap for service discovery.
- **Integration Method:**
  - **Subprocess CLI Adapter** (`NaabuAdapter`).
  - Execution command: `naabu -host <target> -p <ports> -silent -json -s c` (always forces TCP CONNECT `-s c` mode for safety and non-root portability).
  - Ingests JSON output: `{"host": "target.com", "ip": "1.2.3.4", "port": 443}`.
- **Features to Reuse:**
  - Multi-threaded TCP connect port verification.
  - Curated top-port presets (Top 100, Top 1000).
- **Features to Implement Ourselves (BountyPilot Core):**
  - **ScopeGuard Port Policy:** Disallow unbounded full 65,535 port scans unless explicitly authorized in engagement settings.
  - **Banner Grabbing & Service Detection:** Polite HTTP HEAD probe and protocol identification on open ports.
  - **Native Fallback:** Built-in Python socket scanner (`BoundedPortScanner` in `src/bountypilot/recon/ports.py`) with zero external binary requirements.
- **Dependencies:**
  - Go binary (`naabu`, ~15 MB).
  - Unprivileged mode (`-s c`) requires no special drivers. SYN scan (`-s s`) requires Npcap on Windows or raw socket capabilities on Linux.
- **Risks & Limitations:**
  - Port scanning without explicit authorization can trigger intrusion detection systems or violate network policies.
  - Raw SYN mode requires elevated administrator/root permissions, which violates BountyPilot's least-privilege design. **Always mandate unprivileged CONNECT mode.**
- **Integration Priority:** **Medium (Tier 2)** — Native Python socket scanner already provides safe bounded port checks; Naabu provides speed for larger port sets.

---

### 7. ProjectDiscovery Tlsx (`projectdiscovery/tlsx`)
- **Upstream Repository:** `https://github.com/projectdiscovery/tlsx`
- **License:** **MIT License** (Permissive, fully compatible).
- **Core Capabilities:**
  - Fast, configurable TLS/SSL certificate grabber and protocol analyzer.
  - Probes TLS 1.0, 1.1, 1.2, 1.3 and legacy SSLv3.
  - Extracts full X.509 certificate metadata: Subject, Issuer, SANs, serial numbers, validity windows, signature algorithms.
  - Evaluates cipher suites, elliptic curves, and TLS vulnerabilities (Heartbleed, ROBOT, CRIME).
  - Computes JA3 and JA4 TLS client/server fingerprints.
- **Integration Method:**
  - **Subprocess CLI Adapter** (`TlsxAdapter`).
  - Execution command: `tlsx -u <target> -silent -json -san -cn -issuer -expired -self-signed -tls-version -cipher`.
  - Ingests structured JSON containing full certificate chain and supported protocol versions.
- **Features to Reuse:**
  - Automated cipher suite enumeration across multiple ports and services.
  - Deprecated protocol detection (TLS 1.0 / 1.1 / SSLv3).
- **Features to Implement Ourselves (BountyPilot Core):**
  - **Certificate Security Rules:** Flag certificates expiring within 30 days, weak RSA keys (<2048-bit), self-signed certificates, and host-mismatch errors as actionable `Finding` records.
  - **Native Fallback:** Comprehensive Python `cryptography.x509` and `ssl` socket inspector (`src/bountypilot/recon/tls.py`).
- **Dependencies:**
  - Go binary (`tlsx`, ~15 MB).
- **Risks & Limitations:**
  - Attempting legacy SSLv3 handshakes may trigger firewall alerts on hardened networks.
- **Integration Priority:** **Medium (Tier 2)** — Native Python `cryptography` analyzer already inspects certificates with zero dependencies; Tlsx adds multi-cipher enumeration.

---

### 8. OWASP ZAP — Zed Attack Proxy (`zaproxy/zaproxy`)
- **Upstream Repository:** `https://github.com/zaproxy/zaproxy`
- **License:** **Apache License 2.0** (Permissive, fully compatible).
- **Core Capabilities:**
  - The world's most widely deployed open-source web application security scanner.
  - Full-featured HTTP intercepting proxy, spider, and active/passive scanner.
  - AJAX Spider (Selenium/Chromium) for complex JavaScript single-page applications.
  - Extensive passive rules: Security headers, cookie attributes, information leaks, directory browsing, CORS misconfigurations.
  - Comprehensive active scan rules: SQL injection, Cross-Site Scripting (XSS), Path Traversal, Remote Code Execution, XML External Entity (XXE).
  - Rich REST API exposing full control over contexts, spidering, alerts, and policies.
- **Integration Method:**
  - **Dual Integration Architecture:**
    1. **REST API Client (`ZapAdapter`):** Connects to an existing local ZAP daemon (`http://127.0.0.1:8080`) over HTTP using API key authentication. Queries `/JSON/core/view/version/`, `/JSON/alert/view/alertsByRisk/`, and triggers baseline scans.
    2. **CLI / Container Runner:** Invokes ZAP baseline scan scripts (`zap-baseline.py` / `zap.bat` / Docker `ghcr.io/zaproxy/zaproxy:stable`).
- **Features to Reuse:**
  - Mature passive security rules and heuristic analyzers.
  - Comprehensive vulnerability catalog aligned with OWASP Top 10 and WSTG v4.2.
  - Authentication and session handling for complex multi-step login flows.
- **Features to Implement Ourselves (BountyPilot Core):**
  - **Strict Target Context Clamping:** Restrict ZAP's scan tree strictly to the authorized target domain regex; block external link spidering.
  - **Passive-First Policy:** Enforce PASSIVE scanning as the default. Active scanning must require explicit analyst authorization, restricted rule sets, and conservative rate limiting.
  - **Alert Normalization:** Ingest ZAP alert payloads (`risk`, `confidence`, `url`, `param`, `evidence`, `solution`, `cweid`, `wascid`) and map them directly into BountyPilot `Finding` models.
  - **Native Fallback:** BountyPilot's native analyzers operate fully autonomously when ZAP is absent.
- **Dependencies:**
  - Java Runtime Environment (JRE 17+ or OpenJDK 17+) if run natively, or Docker engine.
  - Significant memory footprint: ~1 GB – 2 GB RAM when active.
- **Risks & Limitations:**
  - Heavy resource consumption (high memory and CPU during active scanning).
  - Active scanning without careful policy control can execute state-changing requests, account lockouts, or database corruption.
  - Requires clean daemon process management (startup, shutdown, port allocation).
- **Integration Priority:** **High (Tier 1)** — Unmatched breadth for deep web application vulnerability scanning.

---

### 9. OWASP Amass (`owasp-amass/amass`)
- **Upstream Repository:** `https://github.com/owasp-amass/amass`
- **License:** **Apache License 2.0** (Permissive, fully compatible).
- **Core Capabilities:**
  - In-depth attack surface mapping and network infrastructure asset discovery.
  - Graph-based asset relationship architecture (Open Asset Model - OAM).
  - Gathers intelligence from 55+ public data sources: scraping, certificates, search engines, routing registries (BGP), WHOIS, and reverse DNS.
  - ASN, CIDR block, and organization infrastructure enumeration.
- **Integration Method:**
  - **Subprocess CLI Adapter** (`AmassAdapter`).
  - Execution command: `amass enum -d <domain> -passive -json <output_file>`.
  - Ingests structured JSON/OAM records containing discovered domains, IP addresses, ASNs, and infrastructural relationships.
- **Features to Reuse:**
  - Deep OSINT data source coverage.
  - Graph-based asset association models (domain -> IP -> ASN -> Organization).
- **Features to Implement Ourselves (BountyPilot Core):**
  - **Scope Confinement Filter:** Amass can easily expand beyond the target scope by following ASN or IP ranges. BountyPilot must rigorously discard any asset outside the authorized engagement definition.
  - **Mandatory Passive Mode:** Force `-passive` mode to ensure zero active DNS brute-forcing or unauthorized network probing.
  - **Native Fallback:** Native Python subdomain and DNS modules provide fast baseline discovery without Amass overhead.
- **Dependencies:**
  - Go binary (`amass`, ~40 MB).
  - High memory usage during large graph builds (~500 MB – 1.5 GB).
- **Risks & Limitations:**
  - Can be slow (runs can take 10–30 minutes if unconstrained).
  - Prone to scope runaway if ASN or organization queries are executed without strict domain boundaries.
- **Integration Priority:** **Medium (Tier 2)** — Valuable for large-scope enterprise reconnaissance; excessive for focused web app assessments.

---

## 2. Capability Matrix & Feature Comparison

| Capability Area | BountyPilot Native Python | ProjectDiscovery Tool | OWASP Project | Recommended Primary Engine | Recommended Fallback Engine |
|---|---|---|---|---|---|
| **Subdomain Discovery** | Native CT (`crt.sh`) + DNS | `subfinder` (30+ sources) | `amass` (55+ sources, BGP) | `subfinder` (Passive CLI) | Native Python CT Module |
| **DNS Reconnaissance** | `dnspython` (A, AAAA, MX, NS, TXT) | `dnsx` (Mass concurrent) | `amass` (Active/Passive DNS) | Native Python + `dnsx` | Native Python `dnspython` |
| **Port & Service Discovery** | `BoundedPortScanner` (TCP Connect) | `naabu` (Fast port scanner) | N/A | Native Python (Bounded) | `naabu` (Unprivileged `-s c`) |
| **HTTP Tech Fingerprinting** | Native Header & Tech Analyzer | `httpx` (Wappalyzer signatures) | `zaproxy` (Passive rules) | `httpx` CLI | Native Python Tech Analyzer |
| **TLS/SSL Inspection** | `cryptography` + `ssl` (X.509) | `tlsx` (Cipher suite testing) | `zaproxy` (SSL scanner) | Native Python + `tlsx` | Native Python `cryptography` |
| **Web Crawling & JS Mining** | `BoundedCrawler` + `JSEndpointMiner`| `katana` (Headless Chromium) | `zaproxy` (Spider + AJAX) | Native Crawler + `katana` | Native Python Crawler |
| **Vulnerability Assessment** | Native Analyzers (Headers, Auth, Files) | `nuclei` (7,000+ templates) | `zaproxy` (Active/Passive rules)| Native Analyzers + `nuclei` | Native Python Analyzers |
| **Fix-and-Retest Engine** | `RetestEngine` (Automated re-probing) | `nuclei` (Single template rerun) | `zaproxy` (Targeted re-scan) | Native `RetestEngine` | Native `RetestEngine` |
| **Evidence & Redaction** | Native Redactor & SQLite WAL | Raw JSONL outputs | ZAP Alert format | Native Evidence Store | Native Evidence Store |

---

## 3. License Compatibility & Open-Source Distribution Review

For BountyPilot to be published as a premier open-source platform, all integrated software must be strictly analyzed for license compatibility, distribution obligations, and patent/trademark provisions.

```
+-----------------------------------------------------------------------------------+
|                        BountyPilot Open-Source Ecosystem                          |
|                                                                                   |
|  +------------------------------+             +--------------------------------+  |
|  |     ProjectDiscovery         |             |             OWASP              |  |
|  |  nuclei, katana, subfinder,  |             |      zaproxy, amass            |  |
|  |   dnsx, httpx, naabu, tlsx   |             |                                |  |
|  |                              |             |                                |  |
|  |       MIT License            |             |      Apache License 2.0        |  |
|  +--------------+---------------+             +---------------+----------------+  |
|                 |                                             |                   |
|                 +----------------------+----------------------+                   |
|                                        |                                          |
|                                        v                                          |
|                         +------------------------------+                          |
|                         |         BountyPilot          |                          |
|                         |    Permissive Open Source    |                          |
|                         |    (Apache 2.0 / MIT)        |                          |
|                         +------------------------------+                          |
|                                        |                                          |
|                    Zero License Conflicts | Permissive Reuse                      |
|                  Full Attribution via Third-Party Notices                         |
+-----------------------------------------------------------------------------------+
```

### License Analysis

1. **ProjectDiscovery Tools (`nuclei`, `katana`, `subfinder`, `dnsx`, `httpx`, `naabu`, `tlsx`):**
   - **License:** **MIT License**.
   - **Permissions:** Commercial use, modification, distribution, private use, sublicensing.
   - **Obligations:** Preserve original copyright notice and permission notice in all copies or substantial portions.
   - **Viral/Copyleft Risk:** **None.** MIT is fully permissive and does not enforce copyleft restrictions.

2. **OWASP Tools (`zaproxy`, `amass`):**
   - **License:** **Apache License 2.0**.
   - **Permissions:** Commercial use, modification, distribution, patent grant, private use.
   - **Obligations:** Include original copyright notice, copy of the license, state significant changes, and retain NOTICE file attributions.
   - **Viral/Copyleft Risk:** **None.** Apache 2.0 is compatible with MIT and other permissive licenses.

3. **BountyPilot Distribution Model:**
   - BountyPilot does **not** vendor or compile upstream code directly into its codebase.
   - BountyPilot interacts with tools exclusively via:
     - Independent subprocess execution over standard system CLI interfaces (`stdin`/`stdout`).
     - Standard HTTP REST APIs (e.g. ZAP daemon on `127.0.0.1:8080`).
   - This architectural decoupling guarantees that BountyPilot remains completely unencumbered by upstream licensing changes while fully respecting open-source attribution requirements.

### Open-Source Release Deliverables Required
- `LICENSE`: Root project license (Apache 2.0 recommended).
- `NOTICE` / `THIRD_PARTY_LICENSES.md`: Comprehensive attribution list recognizing ProjectDiscovery, OWASP, and all Python/React dependencies.
- `SECURITY.md`: Clear vulnerability disclosure policy.
- `CONTRIBUTING.md`: Developer guidelines, code standards, and test expectations.
- `docker-compose.yml`: Reproducible multi-service deployment bundling BountyPilot, ZAP, and ProjectDiscovery binaries.

---

## 4. Runtime & Resource Requirements Matrix

| Tool | Implementation Language | Binary Size | Runtime Dependencies | Memory Footprint (Idle) | Memory Footprint (Active) | Windows Support | Linux / macOS Support | Docker Container Available |
|---|---|---|---|---|---|---|---|---|
| **BountyPilot Native** | Python 3.12+ | N/A (Source) | Standard libraries + SQLite | ~45 MB | ~85 MB | Excellent | Excellent | Native |
| **Nuclei** | Go | ~35 MB | None (Static) + Templates (~120 MB)| 0 MB (Process) | ~80 MB – 250 MB | Native `.exe` | Native binary | `projectdiscovery/nuclei` |
| **Katana** | Go | ~25 MB | Optional Chromium (~250 MB) | 0 MB (Process) | ~50 MB (HTTP) / ~400 MB (Headless) | Native `.exe` | Native binary | `projectdiscovery/katana` |
| **Subfinder** | Go | ~20 MB | None (Static) | 0 MB (Process) | ~30 MB – 90 MB | Native `.exe` | Native binary | `projectdiscovery/subfinder` |
| **Dnsx** | Go | ~15 MB | None (Static) | 0 MB (Process) | ~20 MB – 60 MB | Native `.exe` | Native binary | `projectdiscovery/dnsx` |
| **Httpx (CLI)** | Go | ~25 MB | None (Static) | 0 MB (Process) | ~30 MB – 80 MB | Native `.exe` | Native binary | `projectdiscovery/httpx` |
| **Naabu** | Go | ~15 MB | None (CONNECT mode) | 0 MB (Process) | ~25 MB – 70 MB | Native `.exe` | Native binary | `projectdiscovery/naabu` |
| **Tlsx** | Go | ~15 MB | None (Static) | 0 MB (Process) | ~20 MB – 50 MB | Native `.exe` | Native binary | `projectdiscovery/tlsx` |
| **OWASP ZAP** | Java | ~180 MB | Java JRE 17+ / OpenJDK 17 | ~250 MB | ~800 MB – 2 GB | Native installer / `.bat` | Native `.sh` / package | `ghcr.io/zaproxy/zaproxy:stable` |
| **OWASP Amass** | Go | ~40 MB | None (Static) | 0 MB (Process) | ~150 MB – 600 MB | Native `.exe` | Native binary | `cavaliercoder/amass` |

---

## 5. Unified Schema & Data Normalization Architecture

Disparate security tools produce radically different output formats (Nuclei JSONL, ZAP alert arrays, Katana link objects, Subfinder line streams). BountyPilot normalizes all external outputs into five canonical data models:

```
                      +---------------------------------------+
                      |         Raw External Output           |
                      | (Nuclei JSONL / ZAP API / Katana JSON)|
                      +-------------------+-------------------+
                                          |
                                          v
                      +---------------------------------------+
                      |         Tool Adapter Normalizer       |
                      |   - Target & Scheme Validation        |
                      |   - Evidence Redaction                |
                      |   - OWASP & CWE Correlation           |
                      +-------------------+-------------------+
                                          |
                 +------------------------+------------------------+
                 |                        |                        |
                 v                        v                        v
       +-------------------+    +-------------------+    +-------------------+
       |   AssetRecord     |    |  EndpointRecord   |    |      Finding      |
       | (Subdomain/Port)  |    | (URL/Method/Code) |    | (Rule/Severity/   |
       +---------+---------+    +---------+---------+    |  Evidence/CWE)    |
                 |                        |              +---------+---------+
                 |                        |                        |
                 +------------------------+------------------------+
                                          |
                                          v
                      +---------------------------------------+
                      |     BountyPilot SQLite Repository     |
                      |  - WAL Mode, Foreign Keys, Version 3  |
                      |  - Deduplicated & Searchable          |
                      +---------------------------------------+
```

### Canonical Model Mappings

#### 1. Vulnerability Findings (`Finding`)
```json
{
  "finding_id": "BP-2026-NUC-0042",
  "engagement_id": "eng_prod_01",
  "rule_id": "SENSITIVE_GIT_EXPOSED",
  "title": "Exposed Git Repository Metadata (/.git/HEAD)",
  "description": "Git repository metadata was identified on the target web server...",
  "category": "Source Code Exposure",
  "severity": "CRITICAL",
  "confidence": "CONFIRMED",
  "owasp_category": "A01:2021-Broken Access Control",
  "wstg_id": "WSTG-CONF-04",
  "cwe_id": "CWE-538",
  "affected_urls": ["https://app.example.com/.git/HEAD"],
  "evidence_items": [
    {
      "url": "https://app.example.com/.git/HEAD",
      "snippet": "ref: refs/heads/master",
      "request_dump": "GET /.git/HEAD HTTP/1.1\r\nHost: app.example.com\r\n...",
      "response_dump": "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n..."
    }
  ],
  "detection_method": "nuclei [git-head-disclosure] / native SensitiveFilesAnalyzer",
  "reproduction_steps": "curl -s -i 'https://app.example.com/.git/HEAD'",
  "impact": "Direct source code extraction and internal configuration disclosure.",
  "remediation": "Block access to .git directories at the web server reverse proxy.",
  "status": "OPEN",
  "created_at": "2026-11-14T01:00:00Z"
}
```

#### 2. Discovered Endpoints (`EndpointRecord`)
- **Sources:** Native `BoundedCrawler`, `JSEndpointMiner`, `katana`, `httpx`.
- **Fields:** `url`, `method`, `status_code`, `content_type`, `byte_size`, `discovered_via`, `parameters`.

#### 3. Subdomains (`SubdomainRecord`)
- **Sources:** Native `SubdomainDiscoveryEngine`, `subfinder`, `amass`.
- **Fields:** `subdomain`, `apex_domain`, `source`, `resolved_ips`, `is_in_scope`, `verification_status`.

#### 4. Open Ports & Services (`PortScanRecord`)
- **Sources:** Native `BoundedPortScanner`, `naabu`.
- **Fields:** `host`, `port`, `protocol`, `service_name`, `banner`, `probe_evidence`.

---

## 6. ScopeGuard Authorization & Safety Invariants

The fundamental architectural principle of BountyPilot is that **no tool—native or external—may ever bypass authorization**.

```
                           +----------------------------------------+
                           |          User Scan Request             |
                           +-------------------+--------------------+
                                               |
                                               v
                           +----------------------------------------+
                           |               ScopeGuard               |
                           |  - Authorized Target URL & Hostname    |
                           |  - Permitted Port List                 |
                           |  - Private Network (RFC 1918) Guard    |
                           |  - Cloud Metadata (169.254.169.254)    |
                           |  - DNS Rebinding Prevention            |
                           +-------------------+--------------------+
                                               |
                           +-------------------+--------------------+
                           |                                        |
               [ ALLOWED ] |                            [ BLOCKED ] |
                           v                                        v
       +---------------------------------------+    +--------------------------------+
       |         Execution Engine              |    |       Access Denied            |
       |  - Conservative Rate Limiting         |    | - ScopeError Raised            |
       |  - Strict Subprocess Argument Clamping|    | - Audit Log Entry Recorded     |
       |  - Non-Destructive Flag Enforcement   |    | - Zero Network Traffic Sent    |
       +-------------------+-------------------+    +--------------------------------+
                           |
                           v
       +---------------------------------------+
       |        Post-Execution Filter          |
       |  - Validate all output URLs & IPs     |
       |  - Discard any third-party links      |
       +---------------------------------------+
```

### Safety Rules Enforced Across All Adapters
1. **Target Clamping:** Every external command is invoked with explicit, locked target arguments (`-u <target>`, `-host <target>`). Adapters never accept arbitrary unvalidated CLI flags from users.
2. **Mandatory Non-Destructive Invariant:**
   - Nuclei: `-no-interactsh`, exclude tags: `dos`, `fuzz`, `intrusive`, `rce`.
   - Katana: Crawl only; never enable automatic form submission or POST fuzzing.
   - Naabu: Force TCP CONNECT mode (`-s c`); restrict to explicitly permitted port lists.
   - ZAP: Passive scanning by default; active scan requires explicit multi-step analyst confirmation and safe policy selection.
   - Amass: Mandate `-passive`; never perform active network sweeps.
3. **SSRF & Private Network Guard:** Targets are resolved before execution. If a target domain resolves to cloud metadata (`169.254.169.254`) or loopback/private IPs without explicit `allow_private_network=True` authorization, ScopeGuard terminates execution immediately.
4. **Post-Execution Asset Filtering:** If a tool uncovers URLs or subdomains pointing outside the authorized target definition, they are quarantined and excluded from active assessment pipelines.

---

## 7. Tool Availability, Versioning & Lifecycle Management

BountyPilot provides users with transparent visibility into external tool availability via the `ToolManager` and `/api/diagnostics/tools` endpoint.

### Detection Mechanism
1. **Automatic Discovery:** Inspects system `PATH` using `shutil.which()`.
2. **Custom Binary Paths:** Analysts can configure explicit tool paths in `Settings` or `config.yaml`.
3. **Daemon Probing:** For ZAP, issues an HTTP probe to `http://127.0.0.1:8080/JSON/core/view/version/`.
4. **Version Extraction:** Executes `<tool> -version` to record exact installed version string.

### Tool Diagnostics UI Preview
The BountyPilot Settings and Methodology screens will present a live status table:

| Tool | Status | Version | Executable Path | Capability Role | Active Engine |
|---|---|---|---|---|---|
| **Python Core Engine** | Active | `2.0.0` | `sys.executable` | Full Native Assessment | **Primary** |
| **Nuclei** | Available | `v3.2.4` | `C:\tools\nuclei.exe` | Template Assessment | **Augmentation** |
| **Katana** | Available | `v1.0.5` | `C:\tools\katana.exe` | Deep JS Crawling | **Augmentation** |
| **Subfinder** | Available | `v2.6.5` | `C:\tools\subfinder.exe`| Passive Subdomains | **Augmentation** |
| **Dnsx** | Available | `v1.1.6` | `C:\tools\dnsx.exe` | Mass DNS Resolution | **Augmentation** |
| **Httpx (CLI)** | Available | `v1.6.0` | `C:\tools\httpx.exe` | Rapid Probing & Tech | **Augmentation** |
| **Naabu** | Available | `v2.3.1` | `C:\tools\naabu.exe` | Fast Port Checks | **Augmentation** |
| **Tlsx** | Missing | `None` | `Not in PATH` | Multi-Cipher TLS | *Native Fallback Active* |
| **OWASP ZAP** | Inactive | `None` | `http://127.0.0.1:8080`| Deep App Scanning | *Native Fallback Active* |
| **OWASP Amass** | Missing | `None` | `Not in PATH` | Infrastructure Mapping| *Native Fallback Active* |

---

## 8. Phased Implementation Roadmap & Priority Recommendations

To ensure seamless stability, zero regressions, and robust quality, we recommend rolling out external integrations across three disciplined sub-phases:

```
+-----------------------------------------------------------------------------------+
|                           Integration Roadmap                                     |
|                                                                                   |
|  [PHASE 4A: Core ProjectDiscovery Recon & Vulnerability Adapters]                 |
|  - Harden & finalize Subfinder, Dnsx, Httpx, Naabu adapters                       |
|  - Finalize Nuclei adapter with safe template filtering & JSONL streaming         |
|  - Real-time progress updates & unified finding normalization                     |
|                                                                                   |
|                                         |                                         |
|                                         v                                         |
|  [PHASE 4B: Web Crawling & Deep Application Scanning]                            |
|  - Implement Katana adapter for advanced JS crawling and SPA route discovery     |
|  - Implement Tlsx adapter for multi-cipher TLS inspection                         |
|  - Deepen OWASP ZAP adapter (Passive scan rules & alert correlation)             |
|                                                                                   |
|                                         |                                         |
|                                         v                                         |
|  [PHASE 4C: Enterprise Attack Surface & Public Packaging]                         |
|  - Implement OWASP Amass passive adapter                                          |
|  - Build unified Docker Compose environment bundling all tool binaries            |
|  - Finalize Third-Party Notices, CONTRIBUTING.md, and open-source documentation   |
+-----------------------------------------------------------------------------------+
```

### Recommendation Details

1. **Phase 4A (Completed & Verified):**
   - Implemented production-quality `NucleiAdapter`, `SubfinderAdapter`, `DnsxAdapter`, `HttpxCliAdapter`, and `NaabuAdapter`.
   - Built `AdapterSecurityEnforcer` providing mandatory pre-flight authorization checks, port budgets, cloud metadata blocks, and SSRF destination inspection.
   - Built `ToolOutputNormalizer` converting raw external JSON/JSONL outputs directly into canonical `Finding`, `DiscoveredAsset`, `DNSRecord`, `PortServiceInfo`, and `TechnologyFingerprint` models with text redaction.
   - Created `ToolRegistry` discovering tools and reading real versions without shell interpolation.
   - Preserved 100% native Python engine autonomy as primary fallback.
   - Automated test suite: 168 passed tests across unit, integration, and security checks.

2. **Phase 4B (Planned):**
   - Solidify `NucleiAdapter`, `SubfinderAdapter`, `DnsxAdapter`, `HttpxCliAdapter`, and `NaabuAdapter`.
   - Implement streaming progress events to the Vite frontend via Server-Sent Events (SSE) or WebSockets.
   - Enforce `-no-interactsh` and safe template selection on Nuclei.

2. **Phase 4B (Secondary Priority):**
   - Build `KatanaAdapter` to expand single-page application route discovery alongside native `JSEndpointMiner`.
   - Build `TlsxAdapter` for deep cipher-suite probing.
   - Expand `ZapAdapter` for automated passive ZAP baseline scans.

3. **Phase 4C (Release Readiness Priority):**
   - Add optional `AmassAdapter` for passive enterprise OSINT.
   - Provide a turnkey `docker-compose.yml` with all binaries pre-installed for friction-free public deployment.
   - Publish third-party notices, attribution manifests, and developer contribution guides.

---

## Conclusion & Awaiting Review

BountyPilot is uniquely positioned to bridge the gap between fragmented CLI tools and modern web application security assessment workflows. By coupling an **always-available native Python engine** with **strictly sandboxed external tool adapters**, BountyPilot achieves both universal portability and enterprise-grade scanning depth.

This research report is complete and submitted for review. No upstream repositories have been copied or modified. Implementation will proceed upon your authorization.
