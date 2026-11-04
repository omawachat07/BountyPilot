# BountyPilot Security Policy & Non-Destructive Principles

## 1. Defensive Philosophy and Operational Scope

BountyPilot is an independent defensive web security assessment platform. It is engineered specifically for defensive configuration analysis, evidence collection, and security auditing of **explicitly authorized** targets.

**BountyPilot is not an exploitation framework.**

BountyPilot strictly adheres to the following core safety principles:

### 1.1 Method Restrictions
Only safe, non-destructive HTTP methods are permitted:
- `GET`
- `HEAD`
- `OPTIONS`

The network engine explicitly rejects:
- `POST`
- `PUT`
- `PATCH`
- `DELETE`
- `TRACE`
- `CONNECT`

BountyPilot does not submit forms, upload files, execute SQL injection or XSS payloads, attempt password guessing, or conduct denial-of-service tests.

### 1.2 Centralized Scope Perimeter
All outbound requests and redirects must pass through a centralized `ScopeGuard`. No analyzer or crawler component can initiate network activity without prior scope authorization.

### 1.3 SSRF & Metadata Protections
- Cloud metadata IP addresses (`169.254.169.254`, `100.100.100.200`, `fd00:ec2::254`) and metadata hostnames (`metadata.google.internal`) are unconditionally blocked.
- Link-local and reserved IP ranges are blocked by default.
- Loopback (`127.0.0.0/8`) and private RFC1918 networks require explicit analyst opt-in (`allow_private_network=True`) for local laboratory testing.

### 1.4 Evidence Sanitization and Redaction
- Captured cookies have their sensitive session values redacted at capture time (e.g. `sessionid=[REDACTED]; Path=/; Secure; HttpOnly`).
- Authorization headers (`Authorization`, `Proxy-Authorization`, `X-Api-Key`, `X-Auth-Token`) are redacted before evidence persistence or report generation.
- Generated HTML reports escape all untrusted target data using standard HTML entity escaping to prevent Stored Cross-Site Scripting (XSS).

---

## 2. Reporting Vulnerabilities in BountyPilot

If you identify a security issue, vulnerability, or scope escape in BountyPilot itself:
1. Please do not open a public issue.
2. Contact the maintainers privately with reproduction steps and scope details.
