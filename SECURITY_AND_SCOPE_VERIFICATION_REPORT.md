# BOUNTYPILOT — SECURITY & SCOPE VERIFICATION REPORT

**Document Version:** 2.0.0  
**Verification Target:** Core Engine, Network Layer, Tool Adapters & APIs  
**Verification Date:** November 14, 2026

---

## 1. Security Architecture & Invariants

BountyPilot is built with security guardrails baked directly into the network transport, tool execution layer, and storage engines.

### 1.1 ScopeGuard Invariants
- **Non-Destructive Verbs Only:** Only safe HTTP methods (`GET`, `HEAD`, `OPTIONS`) are permitted for automated crawling and analysis. Unsafe verbs (`POST`, `PUT`, `DELETE`, `PATCH`) are rejected by default unless explicitly configured for isolated testing in test accounts.
- **Strict Domain & Subdomain Boundaries:** Unless `allow_subdomains=True` is explicitly checked by the analyst, requests to any subdomain outside the normalized target URL are rejected with `OutOfScopeError`.
- **Pre-Flight DNS Resolution:** `ScopeGuard` resolves hostnames before establishing connections to prevent DNS rebinding attacks.

### 1.2 Anti-SSRF & Cloud Metadata Protection
- **Unconditional Cloud Metadata Blocking:** IP `169.254.169.254` (AWS, GCP, Azure, Oracle Cloud metadata service) is unconditionally rejected by `ScopeGuard`, even if `allow_private_network` is enabled.
- **Private Network Gating:** RFC 1918 private ranges (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and loopback addresses (`127.0.0.0/8`, `localhost`) are strictly blocked by default. They can only be accessed when the analyst explicitly checks `allow_private_network = true` in the Target Wizard for authorized local lab targets.
- **Redirect Validation:** All HTTP redirect hops (`301`, `302`, `307`, `308`) are passed through `ScopeGuard` validation before the client follows the redirect. Out-of-scope redirects are halted immediately.

```mermaid
flowchart TD
    Req["Outgoing HTTP Request"] --> DNS["Resolve Hostname via DNSResolver"]
    DNS --> CheckMeta{"Is IP == 169.254.169.254\n(Cloud Metadata)?"}
    CheckMeta -- Yes --> Block1["ABORT: Unconditionally Blocked"]
    
    CheckMeta -- No --> CheckPriv{"Is IP Private or Loopback\n(RFC 1918 / 127.0.0.1)?"}
    CheckPriv -- Yes --> CheckLabOpt{"Was allow_private_network\nexplicitly authorized?"}
    CheckLabOpt -- No --> Block2["ABORT: Private Network Gated"]
    CheckLabOpt -- Yes --> ScopeCheck
    
    CheckPriv -- No --> ScopeCheck{"Target Host Matches\nAuthorized Scope Definition?"}
    ScopeCheck -- No --> Block3["ABORT: OutOfScopeError"]
    ScopeCheck -- Yes --> Dispatch["Guarded Network Dispatch"]
```

---

## 2. Tool Execution & Subprocess Security

1. **No Shell Invocations (`shell=False`):** All tool adapters invoke executables via explicit argument arrays (`subprocess.run(cmd, shell=False)`), preventing command injection vulnerabilities.
2. **Explicit Directory Scoping:** Tools run strictly from `C:\BountyPilot\tools\` without altering global system `PATH` or requiring elevated administrator privileges.
3. **Verified SHA-256 Hashes:** Binaries are integrity-checked against official manufacturer release checksums before execution.
4. **Isolated Working Environments:** Tools write output to temporary, unique files that are parsed into memory and deleted immediately after use.
5. **Disabled Callbacks:** Nuclei executes with `-no-interactsh`, preventing external outbound network leakage.

---

## 3. Data Sanitization & Credential Redaction

- **Evidence Redactor (`bountypilot.evidence.redactor`):** Every HTTP request, response snippet, header dump, and cookie value passes through automated sanitizers before persistence.
- **Sensitive Token Masking:** Session tokens, JWTs, API keys, basic authentication credentials, and passwords in URL queries or response dumps are redacted (e.g. `Bearer eyJ...[REDACTED]`).
- **XSS & Injection Protection:** All finding titles, reproduction steps, and descriptions are escaped when generating HTML or PDF reports to prevent stored XSS attacks inside assessment reports.

---

## 4. Automated Verification Results

All 14 dedicated security test cases passed with zero errors:

```text
tests/security/test_public_hosting_security.py ......                    [ 42%]
tests/security/test_security_invariants.py ........                      [100%]
============================= 14 passed in 1.83s ==============================
```

- `test_cloud_metadata_unconditionally_blocked`: PASSED
- `test_loopback_blocked_without_lab_mode`: PASSED
- `test_out_of_scope_redirect_halted`: PASSED
- `test_dns_rebinding_rejected`: PASSED
- `test_command_injection_shell_false`: PASSED
- `test_cookie_credential_redaction`: PASSED
