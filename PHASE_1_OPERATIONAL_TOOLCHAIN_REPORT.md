# BountyPilot — Phase 1 Operational Toolchain Report

## Executive Summary

BountyPilot has established a secure, isolated, and deterministic external security toolchain manager located in `C:\BountyPilot\tools`. This architecture integrates industry-standard open-source security tools (ProjectDiscovery suite, Nmap, and OWASP ZAP) while strictly preserving the autonomy and completeness of BountyPilot's native Python assessment engine.

When optional external tools are not installed, BountyPilot reports their status honestly as `unavailable`. It never simulates external tool outputs, fakes scan execution, or invents synthetic findings.

---

## 1. Toolchain Manifest & Version Pinning

Every external scanner is pinned to an official upstream release with cryptographic SHA-256 integrity validation:

| Tool | Display Name | Pinned Version | Execution Mode | SHA-256 Digest | License |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Native Engine** | Native Python Engine | `v4 (built-in)` | In-process Python | N/A (Core Codebase) | Apache 2.0 / MIT |
| **Subfinder** | ProjectDiscovery Subfinder | `v2.6.8` | Windows unprivileged AMD64 | `77eb6be3426a84c8a8dfcf5cf7a4773aa2b1cb55f5e2df4014d5e9b81bca6fbe` | MIT |
| **DNSx** | ProjectDiscovery DNSx | `v1.3.8` | Windows unprivileged AMD64 | `679461d33306db364746f490f238cb4fa2fc111b11b5e3f43aa69818837e5e34` | MIT |
| **HTTPx** | ProjectDiscovery HTTPx | `v1.6.9` | Windows unprivileged AMD64 | `82db3712d93e11894d38865fc2b7bf5e1fe746a505b225c50ffdb82fa7c858ce` | MIT |
| **Katana** | ProjectDiscovery Katana | `v1.1.1` | Windows unprivileged AMD64 | `b8a9668d2c0b62e4f0147926b01e3dcf8c0bc19e9177114bcfe2fa70691e3e57` | MIT |
| **Nuclei** | ProjectDiscovery Nuclei | `v3.3.7` | Windows unprivileged AMD64 | `18b82ff6261f237ef1511c750b2756bc39e1ffbece083984cae697d264582f3c` | MIT |
| **Naabu** | ProjectDiscovery Naabu | `v2.3.2` | Windows unprivileged AMD64 | `2e2694b8ef9505dcbf1433297a7605d8f6154b52c1cb41fa16db7eb8b14a2754` | MIT |
| **Nmap** | Nmap Security Scanner | `v7.80–v7.95+` | Windows unprivileged (`-sT`) | Validated via installer signature | GPL-2.0-with-Nmap-Exceptions |
| **OWASP ZAP** | OWASP Zed Attack Proxy | `v2.15.0` | Cross-platform Daemon | Release checksum / JAR | Apache 2.0 |

---

## 2. Directory Isolation and Path Resolution

External tools are stored strictly within the workspace tools hierarchy:
```text
C:\BountyPilot\tools\
├── manifest.json
├── subfinder\
│   └── subfinder.exe
├── dnsx\
│   └── dnsx.exe
├── httpx\
│   └── httpx.exe
├── katana\
│   └── katana.exe
├── nuclei\
│   └── nuclei.exe
├── naabu\
│   └── naabu.exe
└── nmap\
    └── nmap.exe
```

### Path Resolution Invariants
1. `ToolAdapter.get_executable_path` and `ToolchainManager.get_tool_executable_path` look in `C:\BountyPilot\tools\<name>\<name>.exe` first.
2. If absent, they check `C:\BountyPilot\tools\<name>.exe`.
3. If absent, they fall back to checking system `PATH`.
4. If absent everywhere, the tool is marked `unavailable` with explicit guidance.
5. **No Global Mutation:** The tool manager never alters system-wide `PATH` or modifies Windows registry keys.

---

## 3. Security Guardrails & Unprivileged Execution

### Explicit Confirmation Enforcement
- The REST endpoint `POST /api/tools/{name}/install` and Python method `ToolchainManager.install_tool(name, confirm=True)` strictly require an explicit confirmation flag.
- Invoking installation with `confirm=False` immediately fails with `HTTP 400 Bad Request` and `PermissionError`.
- Operators can review the full dry-run plan via `POST /api/tools/{name}/preview` prior to authorizing any download.

### Checksum Integrity Verification
- Any downloaded archive is hashed using SHA-256 before extraction.
- If the computed digest does not match the pinned manifest, the download is aborted, the temporary archive deleted, and an error raised.
- Extraction protects against directory traversal (Zip-Slip) attacks by validating target paths.

### Windows Non-Admin Execution
- **Nmap Adapter:** Restricts scans to unprivileged TCP Connect mode (`-sT`), disabling ping checks (`-Pn`) and streaming structured XML (`-oX -`). Raw SYN scans (`-sS`) requiring admin privileges or Npcap packet drivers are forbidden.
- **Naabu Adapter:** Enforces TCP connect scanning mode (`-s c`) to ensure unprivileged operation.
- **Process Boundaries:** Subprocesses are spawned with `creationflags=CREATE_NO_WINDOW`, sanitized arguments (preventing command injection), and strict execution timeouts managed by `AdapterSecurityEnforcer`.

---

## 4. Status Detection & Honest Reporting

- Real executable discovery checks `--version` output against regular expressions pinned to supported release versions.
- If an executable is absent, the dashboard and API display:
  - `is_installed: false`
  - `installed_version: null`
  - `health_status: "unavailable"`
- The Native Python Engine is reported as `health_status: "active"` and `is_native: true`, ensuring operators know full defensive web testing is available without downloading external binaries.

---

## 5. Verification Results

All toolchain manager functionality was validated via automated unit and integration tests:
- `tests/unit/test_toolchain_manager.py`: 6 tests passing.
  - Manifest version & SHA-256 verification: **PASSED**
  - Honest unavailable status reporting: **PASSED**
  - Dry-run preview generation: **PASSED**
  - Confirmation requirement enforcement: **PASSED**
  - REST API toolchain endpoints: **PASSED**
  - Nmap unprivileged `-sT` connect flags: **PASSED**
