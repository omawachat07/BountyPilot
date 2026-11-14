# BOUNTYPILOT — AI MODULE IMPLEMENTATION REPORT

**Module Path:** `bountypilot.ai`  
**API Endpoints:** `/api/ai/*`  
**Frontend Route:** `/ai` (`AIPage.tsx`)  
**Design Invariant:** Completely optional, decoupled from core scanning, 100% operational offline without external API keys, never fabricates evidence or alters findings without explicit tool telemetry.

---

## 1. Architectural Design & Offline Guarantees

The BountyPilot AI Intelligence Module provides expert-level assistance for finding triage, false-positive filtering, priority calibration, and remediation engineering.

```mermaid
flowchart TD
    A["Analyst Requests AI Triage"] --> B{"AI API Key Configured?\n(GEMINI, OPENAI, ANTHROPIC)"}
    B -- Yes --> C["Active External LLM Provider\n(Structured Defensive Prompting)"]
    B -- No --> D["Built-in Deterministic Heuristic Engine\n(Offline OWASP & WSTG Intelligence)"]
    
    C --> E["AI Analysis Output (Explicitly Labeled)"]
    D --> E
    
    E --> F1["Technical Explanation & Threat Model"]
    E --> F2["False-Positive Anomaly Assessment"]
    E --> F3["Missing Evidence Recommendations"]
    E --> F4["Multi-Framework Remediation Code"]
    E --> F5["Contextual Priority Calibration"]
```

### Core Invariants:
1. **Zero Evidence Fabrication:** AI advice is strictly advisory and marked `is_ai_generated: true`. Raw tool telemetry and HTTP request/response evidence are never modified.
2. **Offline Completeness:** When no external API key is configured, the platform falls back to an internal heuristic rules engine mapping findings against the OWASP Top 10 and WSTG v4.2 catalog.
3. **No Automated Weaponization:** The AI module is strictly defensive. It will not generate active exploit payloads or execute unconfirmed attack steps.

---

## 2. Key Capabilities & API Methods

### 2.1 Finding Explanation & Threat Context (`POST /api/ai/analyze-finding/{id}`)
Translates raw tool observations and HTTP snippets into clear technical explanations, real-world impact analyses, and safe verification steps.

### 2.2 False-Positive Triage & Anomaly Detection (`POST /api/ai/false-positive/{id}`)
Assesses finding attributes to detect testing artifacts:
- Checks if detection was based on generic parameter naming rather than actual server reflection or database errors.
- Flags environment anomalies (e.g. cookies missing `Secure` flags on loopback `127.0.0.1` addresses).
- Highlights **missing evidence** that an analyst must gather before claiming confirmed status.
- Computes an anomaly confidence score and issues an analyst action recommendation.

### 2.3 Multi-Framework Remediation Guidance (`POST /api/ai/remediation/{id}`)
Generates concrete, copy-pasteable code and configuration snippets across multiple frameworks:
- **Nginx / Web Servers:** Hardening directives for CSP, HSTS, XFO, and X-Content-Type-Options.
- **Python / FastAPI / Django:** Middleware and parameterized query implementations.
- **Node.js / Express:** `helmet()` integration and prepared database queries.
- **Verification Commands:** Guarded `curl` checks for verifying remediation.

### 2.4 Contextual Priority Calibration (`POST /api/ai/priority/{id}`)
Adjusts finding priority according to real-world asset criticality (Mission Critical vs Public Static vs Internal Staging) and exploitability factors.

### 2.5 Responsible Disclosure Executive Summary Drafter (`POST /api/ai/draft-report-summary`)
Generates formal, non-destructive bug bounty report summaries documenting ScopeGuard compliance, non-destructive methodologies, and sanitized evidence diffs.

---

## 3. Specialized AI Application Security Analyzer (`AIAppSecAnalyzer`)

A dedicated analyzer (`bountypilot.analyzers.ai_appsec`) audits AI-backed web applications against the **OWASP Top 10 for Large Language Models (LLM)**:

1. **BP-LLM-001: Prompt Injection Attack Surface (LLM01:2025):**
   - Identifies prompt input channels via query parameters (`prompt`, `message`, `query`) and AI routes (`/api/chat`, `/api/generate`, `/api/llm`).
   - Flags lack of delimiter validation or boundary controls.
2. **BP-LLM-002: System Prompt & Instruction Disclosure (LLM06:2025):**
   - Detects leaks of internal system prompts, developer instructions, or delimiter sequences (`<<SYS>>`, `<|im_start|>system`).
3. **BP-LLM-003: Insecure Output Handling (LLM02:2025):**
   - Identifies AI completions generating unescaped script tags (`<script>`) or executable JavaScript directives, leading to client-side XSS.
4. **BP-LLM-004: Excessive Agency & Unvalidated Tool Execution (LLM08:2025):**
   - Identifies raw function calling or tool execution structures (`tool_calls`, `execute_command`, `sql_query`) exposed to client responses without authorization boundaries.

---

## 4. Dedicated Frontend User Interface (`AIPage.tsx`)

Accessible via the main navigation sidebar under **ANALYSIS & AUDIT -> AI Intelligence**:
- **Provider Status Indicator:** Live visual indicator showing whether Gemini, OpenAI, Anthropic, or the Built-in Offline Engine is active.
- **Triage & False-Positive Analyzer:** Interactive selector to inspect any finding, view technical threat modeling, examine anomaly indicators, inspect missing evidence, and toggle multi-language remediation code snippets.
- **OWASP Top 10 for LLM Assessment:** Dedicated catalog filtering and displaying all AI-specific vulnerabilities identified on the active target.
- **Disclosure Summary Drafter:** Generates professional markdown disclosure summaries with one-click clipboard copying.
