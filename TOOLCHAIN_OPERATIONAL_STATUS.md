# BOUNTYPILOT — TOOLCHAIN OPERATIONAL STATUS REPORT

**Verification Date:** November 14, 2026  
**Managed Tools Directory:** `C:\BountyPilot\tools\`  
**Platform Architecture:** Windows AMD64  
**Policy Invariant:** Pinned versions only; zero floating `latest` tags; SHA-256 integrity verification before execution; no global PATH modification.

---

## 1. Operational Security Tool Registry

| Tool | Status | Pinned Version | Execution Binary Path | Verified SHA-256 Hash |
|---|---|---|---|---|
| **Subfinder** | **ACTIVE** | `v2.17.0` | `C:\BountyPilot\tools\subfinder.exe` | `82df6d8d64117e3f885f8f533a18a56a683935db31ff1b5d5cfc5c93cb523276` |
| **DNSx** | **ACTIVE** | `v1.3.1` | `C:\BountyPilot\tools\dnsx.exe` | `b99e7104b2a8a8aa1f1bf405e3f7c32bfd1847e6fe84666d9c636f3458cbfebf` |
| **HTTPx** | **ACTIVE** | `v1.12.0` | `C:\BountyPilot\tools\httpx.exe` | `f6ff8d7e63bda6c30e9d6d2ec0560b37f401bb22f87db9bcfce76dc2da5bbd5c` |
| **Katana** | **ACTIVE** | `v1.8.0` | `C:\BountyPilot\tools\katana.exe` | `3aa49ee9fa49842a5efbc3e790a184511a3db4272183204786d5258e7a08b53e` |
| **Nuclei** | **ACTIVE** | `v3.11.1` | `C:\BountyPilot\tools\nuclei.exe` | `cbbd67718029bfb66b26cf8d80f8e91823136270bca5368a07c3f3a9a139a061` |
| **Naabu** | **ACTIVE** | `v2.7.0` | `C:\BountyPilot\tools\naabu.exe` | `5c13e9a7e67175fe51926cbe073c66cf17f763bf45fa5cb9c20499e90600bc4c` |
| **Nmap** | **ACTIVE** | `v7.99` | `C:\Program Files (x86)\Nmap\nmap.exe` | Host Installed & Verified (`nmap -V` -> 7.99) |
| **Java** | **ACTIVE** | `v22` | Host Environment PATH | `java version "22"` (OpenType / Oracle) |
| **OWASP ZAP** | **STANDBY** | `v2.12.0+` | `N/A` (Clean Fallback) | Host binary not present; Native Core used |

---

## 2. Tool Execution & Adapter Details

### 2.1 ProjectDiscovery Subfinder v2.17.0
- **License:** MIT License.
- **Role:** Bounded passive subdomain discovery.
- **Privacy & Safety Notice:** Subfinder queries external passive data sources (e.g. AlienVault, Censys, CertSpotter). Disclosed to analysts in the UI with source controls to prevent unintended third-party data transmission.
- **Execution Flags:** `-d <domain> -silent -json -o <out_file>`.

### 2.2 ProjectDiscovery DNSx v1.3.1
- **License:** MIT License.
- **Role:** High-throughput DNS resolution and record mapping.
- **Execution Flags:** `-silent -json -a -aaaa -cname -mx -ns -txt -soa -resp`.
- **Scope Safeguard:** Validates resolved IP addresses through `ScopeGuard` to prevent private network pivoting.

### 2.3 ProjectDiscovery HTTPx v1.12.0
- **License:** MIT License.
- **Role:** Web probing, technology fingerprinting, response status, and TLS metadata.
- **Execution Flags:** `-silent -json -title -tech-detect -status-code -content-length -follow-redirects -max-redirects 5`.

### 2.4 ProjectDiscovery Katana v1.8.0
- **License:** MIT License.
- **Role:** Web crawling, DOM endpoint mining, and JavaScript AST analysis.
- **Execution Flags:** `-silent -jsonl -depth 2 -c 5 -timeout 10 -automatic-form-fill=false`.
- **Safety Invariant:** Scope-bounded to target URL; automatic form submission and destructive actions are disabled.

### 2.5 ProjectDiscovery Nuclei v3.11.1
- **License:** MIT License.
- **Role:** Bounded vulnerability evaluation against curated templates.
- **Pinned Templates:** Nuclei Templates collection pinned at revision `v10.5.2` in `C:\BountyPilot\tools\nuclei-templates`.
- **Strict Safety Controls:**
  - `-no-interactsh`: External callbacks (OAST) are disabled by default.
  - `-tags cve,misconfiguration,exposure`: Restricted to non-destructive auditing templates.
  - Dangerous templates (`dos`, `fuzzing`, `takeover`) are strictly excluded.

### 2.6 ProjectDiscovery Naabu v2.7.0
- **License:** MIT License.
- **Role:** Authorized TCP port discovery.
- **Execution Model:** Unprivileged TCP connect scanning (`-s c`). Global PATH is not modified and Administrator privileges are not required.

### 2.7 Nmap v7.99
- **License:** Nmap Public Source License (NPSL).
- **Location:** Host installation at `C:\Program Files (x86)\Nmap\nmap.exe`.
- **Pinned Version:** Aligned and verified at `v7.99`. Supports standard service detection (`-sV`) and port discovery (`-sT`) within authorized target scopes.

### 2.8 OWASP ZAP & Java Runtime
- **Java Runtime:** Java 22 is active and verified on the host system.
- **ZAP Binary Status:** The ZAP executable (`zap.bat`) is not installed on the host system.
- **Honest Adapter Behavior:** `ZapAdapter` queries loopback API `http://127.0.0.1:8080` and scans for binary availability. Because neither is active, it reports `available=False` and cleanly delegates assessment to BountyPilot's native Python engine without fabricating scan results.
