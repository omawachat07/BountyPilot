# BountyPilot Limitations & Operational Boundaries

## 1. Intentional Architectural Limitations

BountyPilot is designed from the ground up as a defensive assessment tool. The following boundaries are deliberate design choices, not unfinished features:

1. **Zero Automated Exploitation**:
   BountyPilot does not generate, transmit, or execute functional exploit payloads. It will not execute SQL injection, Cross-Site Scripting, Command Injection, or Local/Remote File Inclusion attacks.
2. **Safe Request Verbs Only**:
   BountyPilot only transmits `GET`, `HEAD`, and `OPTIONS` requests. State-changing methods (`POST`, `PUT`, `PATCH`, `DELETE`, `TRACE`, `CONNECT`) are blocked by the network engine.
3. **No Form Submissions**:
   Forms are parsed and evaluated passively for transport security and apparent CSRF tokens, but are never automatically submitted.
4. **No Automated Authentication**:
   In this version (v0.1.0), BountyPilot performs unauthenticated security assessments. It does not manage user logins, session cookies, OAuth tokens, or credential stuffing.
5. **No JavaScript Execution**:
   HTML is parsed statically using Python's standard library `html.parser`. Single Page Applications (SPAs) that render links or content exclusively via client-side JavaScript execution will not have dynamic routes discovered.
6. **No Brute-Force Directory Enumeration**:
   BountyPilot does not perform wordlist-based content discovery (e.g. gobuster/ffuf). It only indexes pages linked from the in-scope root target.
7. **Offline-First & Local-Only**:
   Persistence is backed by local SQLite. No target data, findings, or telemetry are transmitted to third-party cloud services.

---

## 2. Testing Limitations & Verification Distinctions

- **Live Lab Verification**: Tests against `127.0.0.1` utilize the built-in deterministic test server (`LocalLabServer`) running in local lab mode (`--private`).
- **Remote CI Verification**: The GitHub Actions workflow file `.github/workflows/ci.yml` is prepared for remote execution; remote status requires actual GitHub runner execution.
