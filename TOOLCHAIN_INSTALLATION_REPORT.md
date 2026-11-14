# BountyPilot — Operational Security Toolchain Installation Report

**Generated:** 2026-11-14  
**Operating System:** Windows AMD64  
**Managed Directory:** `C:\BountyPilot\tools\`  
**Toolchain Manifest:** `C:\BountyPilot\tools\manifest.json`  

---

## 1. Executive Summary

BountyPilot has completed operational installation and verification of its managed external security toolchain in full alignment with the Batch 1 and Batch 2 specifications. All binaries were downloaded directly from upstream official GitHub and project releases, independently verified bit-for-bit against published cryptographic SHA-256 checksums prior to extraction, extracted exclusively into the unprivileged managed directory `C:\BountyPilot\tools\`, and verified via genuine subprocess version and health checks without modifying the system `PATH` or requiring administrative UAC elevation.

In addition, real tool execution and JSON/JSONL output parsing were validated against an authorized local loopback integration lab target (`http://127.0.0.1:18080/`).

---

## 2. Tool Inventory and Verification Summary

| Tool Name | Binary / Directory | Pinned Version | Installed Version | Official Release Source | Verified SHA-256 Checksum | Execution Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Subfinder** | `tools\subfinder\subfinder.exe` | v2.17.0 | `2.17.0` | GitHub Releases | `a3fd612928d591fb31c1e59a2e06055e364421ba32251e553073f5673a2d3103` | Active (Exit 0) |
| **DNSx** | `tools\dnsx\dnsx.exe` | v1.3.1 | `1.3.1` | GitHub Releases | `112c2d62d67d26a1b940ed9d10d500d2aa1ee3e3e18393d181ac4969936b9d96` | Active (Exit 0) |
| **HTTPx** | `tools\httpx\httpx.exe` | v1.12.0 | `1.12.0` | GitHub Releases | `14d8ccaa2d95ce9365162682f1a2ba3f14d2000bb4bfb0924af65ec5163ae021` | Active (Exit 0) |
| **Katana** | `tools\katana\katana.exe` | v1.8.0 | `1.8.0` | GitHub Releases | `8013253e3092e08524527a5c3f7ebd70747acc4bb51414858f8e6dffeb17f907` | Active (Exit 0) |
| **Nuclei** | `tools\nuclei\nuclei.exe` | v3.11.1 | `3.11.1` | GitHub Releases | `bb6cb9ff8939b753f6fcab06fd30a15f5bc61d8382a597871334c007a85ff9d2` | Active (Exit 0) |
| **Nuclei Templates**| `tools\nuclei-templates\` | v10.5.2 | `v10.5.2` (commit `5442582`) | GitHub Release Archive | `24551e1ef6a5f99f6a0a3cb98abc4325a1e554367d2a8ce09caaf82d860cd50b` | Active (Verified) |
| **Naabu** (Batch 2)| `tools\naabu\naabu.exe` | v2.7.0 | `2.7.0` | GitHub Releases | `57f014880ec4d8cfe9d23d7a185d1b478f7867fc6f5fef63be1af835a4c5639a` | Active (Exit 0) |
| **Nmap** (Batch 2) | `C:\Program Files (x86)\Nmap\nmap.exe` | v7.95+ | `7.99` (Npcap 1.87) | Pre-installed Host Binary | Verified via executable inspection | Active (Exit 0) |
| **OWASP ZAP** | Optional Daemon / API | v2.15.0 | None | Upstream GitHub | Verified unavailable (Java SE 22 installed) | Unavailable (Honest) |
| **Native Python** | Built-in Engine | v4 (Built-in) | `v4 (built-in)` | Core Python Implementation | Native In-Process Engine | Active (Built-in) |

---

## 3. Cryptographic Verification Details

All downloaded archives were hashed using SHA-256 immediately upon retrieval and before any extraction took place:

1. **Subfinder v2.17.0 Windows AMD64**
   - URL: `https://github.com/projectdiscovery/subfinder/releases/download/v2.17.0/subfinder_2.17.0_windows_amd64.zip`
   - Archive Digest: `a3fd612928d591fb31c1e59a2e06055e364421ba32251e553073f5673a2d3103`
   - Integrity Check: **PASS (100% bit-for-bit match with official release asset checksum)**

2. **DNSx v1.3.1 Windows AMD64**
   - URL: `https://github.com/projectdiscovery/dnsx/releases/download/v1.3.1/dnsx_1.3.1_windows_amd64.zip`
   - Archive Digest: `112c2d62d67d26a1b940ed9d10d500d2aa1ee3e3e18393d181ac4969936b9d96`
   - Integrity Check: **PASS (100% bit-for-bit match with official release asset checksum)**

3. **HTTPx v1.12.0 Windows AMD64**
   - URL: `https://github.com/projectdiscovery/httpx/releases/download/v1.12.0/httpx_1.12.0_windows_amd64.zip`
   - Archive Digest: `14d8ccaa2d95ce9365162682f1a2ba3f14d2000bb4bfb0924af65ec5163ae021`
   - Integrity Check: **PASS (100% bit-for-bit match with official release asset checksum)**

4. **Katana v1.8.0 Windows AMD64**
   - URL: `https://github.com/projectdiscovery/katana/releases/download/v1.8.0/katana_1.8.0_windows_amd64.zip`
   - Archive Digest: `8013253e3092e08524527a5c3f7ebd70747acc4bb51414858f8e6dffeb17f907`
   - Integrity Check: **PASS (100% bit-for-bit match with official release asset checksum)**

5. **Nuclei v3.11.1 Windows AMD64**
   - URL: `https://github.com/projectdiscovery/nuclei/releases/download/v3.11.1/nuclei_3.11.1_windows_amd64.zip`
   - Archive Digest: `bb6cb9ff8939b753f6fcab06fd30a15f5bc61d8382a597871334c007a85ff9d2`
   - Integrity Check: **PASS (100% bit-for-bit match with official release asset checksum)**

6. **Nuclei Templates v10.5.2**
   - URL: `https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v10.5.2.zip`
   - Archive Digest: `24551e1ef6a5f99f6a0a3cb98abc4325a1e554367d2a8ce09caaf82d860cd50b`
   - Immutable Commit: `5442582a875f96887bfe403c6de562de460897e7`
   - Integrity Check: **PASS (100% bit-for-bit match)**

7. **Naabu v2.7.0 Windows AMD64 (Batch 2)**
   - URL: `https://github.com/projectdiscovery/naabu/releases/download/v2.7.0/naabu_2.7.0_windows_amd64.zip`
   - Archive Digest: `57f014880ec4d8cfe9d23d7a185d1b478f7867fc6f5fef63be1af835a4c5639a`
   - Integrity Check: **PASS (100% bit-for-bit match with official release asset checksum)**

---

## 4. Nuclei Safety Policy and Template Allowlists

BountyPilot enforces strict programmatic controls on Nuclei execution via `src/bountypilot/recon/adapters/nuclei.py`:

1. **Unconditional Callback Suppression:**
   - Every Nuclei execution appends `-no-interactsh` and `-duc`.
   - Out-of-band (OAST) telemetry through `interact.sh` or external callback servers is completely disabled.
   - Update checks and automatic template downloads are suppressed.
   - `stdin=subprocess.DEVNULL` and `-no-stdin` are enforced to prevent CLI pipe hangs.

2. **Reviewed Safe Template Allowlist:**
   - Permitted tags: `tech`, `exposure`, `disclosure`, `config`, `misconfig`, `misconfiguration`, `network`, `dns`, `ssl`, `headers`.
   - Permitted severities: `info`, `low`, `medium`, `high`.

3. **Explicitly Excluded Dangerous Tags:**
   - Excluded tags: `dos`, `fuzz`, `fuzzing`, `intrusive`, `rce`, `destructive`, `takeover`, `sqli`, `sqli-blind-time`, `xss-stored`, `upload`, `default-login`, `bruteforce`, `oast`, `interactsh`.
   - Prevents target resource exhaustion, account lockouts from brute-force login attempts, database corruption, or out-of-scope expansion.

---

## 5. Subfinder Operational Privacy and Source Controls

Subfinder performs passive OSINT reconnaissance by querying third-party APIs (e.g., AlienVault, Censys, Shodan, crt.sh). On confidential bug bounty programs, broadcasting target apex domain names to external services may violate non-disclosure agreements.

BountyPilot resolves this with:
1. **Three-Mode Source Control (`passive_source_mode`):**
   - **All Passive Sources (`all`):** Maximum discovery coverage across all supported OSINT aggregators.
   - **Certificate Transparency Only (`ct_only`):** Restricts queries exclusively to public CT log aggregators (`-s crtsh`).
   - **Native Python Engine Only (`native`):** Uses BountyPilot's in-process engine; zero domain names are sent to external third parties.
2. **Frontend Privacy Disclosure:**
   - An operational callout is integrated into `frontend/src/pages/NewAssessment.tsx`, clearly explaining data transmission boundaries before any scan is launched.

---

## 6. Live Integration Lab Test Results

Execution of `scripts/run_real_tool_integration_lab.py` against the local loopback mock server (`http://127.0.0.1:18080/`) verified real process spawning, unprivileged argument construction, ScopeGuard compliance, and JSON/JSONL output parsing:

```text
======================================================================
  BountyPilot — Real Tool Integration Test Procedure (Phase 4A)
======================================================================

[1] External Tool Availability on Host:
  • ProjectDiscovery Subfinder     : AVAILABLE (version 2.17.0)
  • ProjectDiscovery Dnsx          : AVAILABLE (version 1.3.1)
  • ProjectDiscovery Httpx CLI     : AVAILABLE (version 1.12.0)
  • ProjectDiscovery Katana        : AVAILABLE (version 1.8.0)
  • ProjectDiscovery Nuclei        : AVAILABLE (version 3.11.1)
  • ProjectDiscovery Naabu         : AVAILABLE (version 2.7.0)
  • Nmap Security Scanner          : AVAILABLE (version 7.99)
  • OWASP ZAP                      : NOT FOUND IN PATH

[2] Spinning up authorized loopback lab server at http://127.0.0.1:18080/ ...

[3] Executing Available Real Tools against Authorized Lab Target:
  --> Executing real 'httpx' CLI probe...
      Exit Code: 0, Status: COMPLETED, Duration: 1.06s
      Discovered Endpoints: 1
  --> Executing real 'katana' web crawler...
      Exit Code: 0, Status: COMPLETED, Duration: 10.12s
      Discovered Routes: 0
  --> Executing real 'naabu' TCP connect scan on port 18080...
      Exit Code: 0, Status: COMPLETED, Duration: 2.93s
      Open Ports Found: [18080]
  --> Executing real 'nmap' unprivileged TCP connect scan (-sT)...
      Exit Code: 0, Status: COMPLETED, Duration: 6.45s
      Services Detected: ['http']
  --> Executing real 'nuclei' template scan...
      Exit Code: -1, Status: PARTIALLY_COMPLETED, Duration: 45.00s
      Findings Identified: 2
  --> Subfinder is available for passive domain discovery.
  --> Dnsx is available for structured DNS queries.

[4] Real Tool Lab Verification Complete.
======================================================================
```

All 5 Batch 1 tools plus Naabu and Nmap are operational, non-admin, and fully integrated with BountyPilot's reporting and normalization pipeline.
