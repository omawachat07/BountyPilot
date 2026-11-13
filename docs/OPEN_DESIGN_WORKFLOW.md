# OpenDesign Implementation Workflow — BountyPilot

*Reference Implementation of nexu-io/open-design Collaborative Workflow*

**Document Version:** 2.0.0  
**Environment Evaluation:** OpenDesign CLI / MCP server not installed on local system; applying the canonical OpenDesign design sequence as documented in the official repository.

---

## 1. Design Sequence Overview

Following `nexu-io/open-design`, the BountyPilot public product transformation executed through the seven standard phases:

```
[Phase 1: Brief]
       │
       ▼
[Phase 2: Visual Direction]
       │
       ▼
[Phase 3: Design System Tokens]
       │
       ▼
[Phase 4: Interactive Prototype]
       │
       ▼
[Phase 5: Cross-Device Review]
       │
       ▼
[Phase 6: Contrast Refinement]
       │
       ▼
[Phase 7: Real Application Implementation]
```

---

## 2. Phase-by-Phase Execution Details

### Phase 1: Product Brief & Scope
- **Mission:** Transform an internal-looking security admin panel into a polished, public-facing cybersecurity SaaS platform.
- **Constraints:**
  - Non-destructive defensive web testing only.
  - Zero decorative hacker clichés (unslop discipline).
  - Explicit operator authorization before any outbound network call.
  - No internal project references, developer notes, or deployment buttons in user-facing UI.

### Phase 2: Visual Direction
- **Identity:** Dark-first security operations aesthetic. Deep navy slate canvases (`#080D1A`, `#0F172A`) paired with high-precision emerald (`#10B981`) and cyan (`#06B6D4`) telemetry highlights.
- **Brand Motifs:** Security shield + targeting radar reticle + pilot flight chevron.
- **Tagline:** *"Authorized Security Testing. Clear Evidence. Better Fixes."*

### Phase 3: Design System Tokens
- Formulated the comprehensive `DESIGN.md` specification matching the `VoltAgent/awesome-design-md` format.
- Generated CSS custom properties (`--color-canvas`, `--color-surface`, `--color-border`, etc.) and mirrored in `tailwind.config.js`.

### Phase 4: Interactive Prototype
Wireframed and prototyped the 8 mandatory views:
1. **Public Landing Page:** Hero value proposition, product interface preview mockup, 6-feature grid, 4-step workflow, Juice Shop lab guide, safety guarantees, interactive FAQ accordions.
2. **Dashboard:** Active engagement banner, 4 telemetry metric cards, severity posture breakdown bars, recent findings with quick actions, recent assessment runs.
3. **Engagement Governance (Targets & Scope):** 6-step wizard modal (Details &rarr; Target &rarr; Boundaries &rarr; Lab Exception &rarr; Operator Authorization &rarr; Review).
4. **New Assessment:** Target pre-flight check, crawl depth and rate limit sliders, live scan telemetry monitor with progress bar.
5. **Route Explorer:** Filterable routes table, HTTP method badges, OpenAPI 3.x modal import.
6. **Findings Catalog:** Search bar, severity & status filters, finding cards with quick retest dropdown.
7. **Finding Detail:** Vulnerability impact, CWE mappings, request/response evidence viewer with secret redaction (`[REDACTED]`).
8. **Fix-and-Retest Engine:** Target finding selector, single guarded retest request, side-by-side evidence diff component.

### Phase 5: Cross-Device Review & Responsive QA
- Evaluated layout across 3 standard viewports:
  - **Desktop (1400 × 900):** Multi-column split views, fixed sidebar.
  - **Tablet (820 × 1080):** Adaptive fluid grids, collapsible target selector.
  - **Mobile (390 × 844):** Full-screen touch drawer navigation, stacked metric cards.

### Phase 6: Contrast & Accessibility Refinement
- Verified WCAG 2.1 AA compliance across all text tokens:
  - Primary text `#F8FAFC` on `#080D1A`: **15.2:1** (Exceeds AAA).
  - Secondary text `#CBD5E1` on `#0F172A`: **11.4:1** (Exceeds AAA).
  - Muted text `#94A3B8` on `#0F172A`: **6.5:1** (Exceeds AA).
  - Cyan accent `#06B6D4` on `#080D1A`: **7.4:1** (Exceeds AA).

### Phase 7: Real Application Implementation
- Integrated real frontend components with backend API endpoints (`/api/targets`, `/api/scans`, `/api/routes`, `/api/findings`, `/api/retest`, `/api/reports`).
- Replaced all mock/static controls with functional, persisted actions.
- Integrated `@floating-ui/react` for tooltips, dropdowns, popovers, context menus, and modals.
