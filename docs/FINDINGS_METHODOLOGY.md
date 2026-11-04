# BountyPilot Finding Methodology & Risk Scoring

## 1. Finding Model Overview

Every finding produced by BountyPilot is evidence-driven, reproducible, and classified by:
- **Title and Description**: Clear technical summary of the observed weakness.
- **Severity**: Severity level (`Critical`, `High`, `Medium`, `Low`, `Informational`).
- **Confidence**: Level of certainty (`Confirmed`, `High`, `Medium`, `Low`, `Needs Manual Verification`).
- **Affected Endpoints**: Consolidated list of URLs exhibiting the identical issue.
- **Sanitized Evidence**: Exact header values or HTML snippets with all session secrets and credentials redacted.
- **Reproduction Steps**: Non-destructive, safe steps to replicate the observation.
- **Impact & Remediation**: Practical business/security impact and corrective guidance.
- **CWE Mapping**: Formally mapped only when defensible.

---

## 2. Severity Classification Guidelines

- **Critical (9.0 - 10.0)**: Severe security failure immediately threatening system integrity or data privacy (e.g. unauthenticated administrative data exposure, remote command execution conditions).
- **High (7.0 - 8.9)**: Significant weakness directly compromising sensitive information or session integrity (e.g. CORS arbitrary origin reflection with credentials, cleartext HTTP transport for authentication).
- **Medium (4.0 - 6.9)**: Important security deficiency requiring specific network or user conditions to exploit (e.g. missing HSTS, missing Secure cookie attribute, directory indexing enabled, advertised HTTP TRACE).
- **Low (2.0 - 3.9)**: Defense-in-depth weakness or configuration hardening opportunity (e.g. missing Content-Security-Policy, missing X-Content-Type-Options, missing clickjacking frame-ancestors).
- **Informational (0.0 - 1.9)**: Security observation or minor technology disclosure (e.g. web server banner version disclosure, missing Referrer-Policy).

---

## 3. BountyPilot Heuristic Scoring (Not CVSS)

> **Important**: BountyPilot heuristic scores are internal priority metrics (0.0 – 10.0) based on severity, confidence, and endpoint prevalence. They are **NOT** CVSS v3.1/v4.0 scores and should not be represented as such.

### Formula:
$$\text{Score} = \min\left(10.0, (\text{Base Severity Weight} \times \text{Confidence Multiplier}) + \text{Endpoint Spread Adjustment}\right)$$

#### Base Severity Weights:
- Critical: `9.5`
- High: `7.5`
- Medium: `5.0`
- Low: `2.5`
- Informational: `1.0`

#### Confidence Multipliers:
- Confirmed: `1.0`
- High: `0.95`
- Medium: `0.85`
- Low: `0.70`
- Needs Manual Verification: `0.80`

#### Endpoint Spread Adjustment:
$$\text{Spread Adjustment} = \min\left(0.5, \max(0, \text{Endpoint Count} - 1) \times 0.1\right)$$

Broad, systemic misconfigurations affecting multiple endpoints receive a slight priority elevation (up to `+0.5`).

---

## 4. Defensible CWE Mappings

| Rule ID | Finding Title | CWE ID | Description |
| :--- | :--- | :--- | :--- |
| `SEC_HDR_NO_CSP` | Missing Content-Security-Policy | CWE-693 | Protection Mechanism Failure |
| `SEC_HDR_NO_HSTS` | Missing Strict-Transport-Security | CWE-319 | Cleartext Transmission of Sensitive Information |
| `SEC_HDR_NO_XCTO` | Missing X-Content-Type-Options | CWE-693 | Protection Mechanism Failure |
| `SEC_HDR_NO_CLICKJACKING_DEFENSE` | Missing Clickjacking Defense | CWE-1021 | Improper Restriction of Rendered UI Layers or Frames |
| `COOKIE_MISSING_SECURE` | Cookie Missing Secure Flag | CWE-614 | Sensitive Cookie in HTTPS Without Secure Flag |
| `COOKIE_MISSING_HTTPONLY` | Cookie Missing HttpOnly Flag | CWE-1004 | Sensitive Cookie Without HttpOnly |
| `CORS_ORIGIN_REFLECTION_WITH_CREDENTIALS` | CORS Origin Reflection with Credentials | CWE-942 | Permissive Cross-Origin Resource Sharing Policy |
| `HTTP_METHOD_TRACE_ADVERTISED` | HTTP TRACE Method Advertised | CWE-200 | Exposure of Sensitive Information |
| `DIR_LISTING_ENABLED` | Directory Listing Enabled | CWE-548 | Exposure of Information Through Directory Listing |
| `FORM_MISSING_APPARENT_CSRF` | Form Missing Apparent CSRF Token | CWE-352 | Cross-Site Request Forgery (Manual Review) |
