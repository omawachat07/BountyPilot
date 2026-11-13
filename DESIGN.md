# BountyPilot — Design System Specification (DESIGN.md)
*Modeled after VoltAgent/awesome-design-md and nexu-io/open-design specifications*

**Version:** 2.0.0  
**Status:** Canonical Visual & Interaction Contract  
**Platform Target:** React 19 + TypeScript + Tailwind CSS + Floating UI  
**Design Philosophy:** Dark-First Defensive Security Operations • Unslop Discipline • Verifiable Telemetry  

---

## 1. Brand Identity & Product Mission

BountyPilot is an authorized web application security testing workbench for security engineers, bug bounty researchers, and DevSecOps practitioners. It replaces noisy, uncontrolled scanners with bounded, reproducible, and verifiable testing workflows.

### 1.1 Brand Positioning
- **Primary Tagline:** *"Authorized Security Testing. Clear Evidence. Better Fixes."*
- **Aesthetic Direction:** Premium Cybersecurity SaaS. Dark navy slate canvases, high-contrast typography, emerald-cyan telemetry accents, and restrained severity indicators.
- **Brand Motifs:**
  - **Security Shield:** Outer boundary of protection, containment, and defensive governance.
  - **Targeting Reticle / Radar:** Explicit scope enforcement, port gating, and bounded route discovery.
  - **Pilot Chevron Wing:** Guided assessment navigation, operator control, and remediation velocity.
- **Unslop Discipline:** Zero decorative AI clichés. No glowing skull icons, no neon green terminal rain, no animated threat globes, and no decorative fake progress meters. Every pixel corresponds to genuine target state.

---

## 2. Color Palette & Semantic Token Architecture

All colors are defined as CSS custom properties in `:root` and mapped directly to Tailwind utility tokens.

### 2.1 Neutral & Surface Tokens

| Token | CSS Variable | Hex Value | Semantic Role | Contrast (on Canvas) |
|---|---|---|---|---|
| `canvas-base` | `--color-canvas` | `#080D1A` | Root application backdrop | 1:1 |
| `surface-base` | `--color-surface` | `#0F172A` | Standard card surface, sidebars, headers | 1.1:1 |
| `surface-raised`| `--color-surface-raised` | `#1E293B` | Raised cards, popovers, table rows | 1.3:1 |
| `surface-overlay`| `--color-surface-overlay`| `#162032` | Modal dialog backdrops, floating panels | 1.2:1 |
| `surface-hover` | `--color-surface-hover` | `#273549` | Interactive hover state for rows and cards | 1.6:1 |
| `border-subtle` | `--color-border-subtle` | `#1E293B` | Section dividers, non-essential borders | 1.3:1 |
| `border-default`| `--color-border-default`| `#334155` | Form inputs, card borders, table dividers | 2.5:1 |
| `border-focus` | `--color-border-focus` | `#06B6D4` | Focused controls, active route indicators | 5.2:1 |

### 2.2 Brand & Telemetry Accents

| Token | CSS Variable | Hex Value | Semantic Role | Contrast (on Surface) |
|---|---|---|---|---|
| `brand-emerald` | `--color-emerald` | `#10B981` | Positive states, verified fixes, authorized scope | 6.8:1 |
| `brand-cyan` | `--color-cyan` | `#06B6D4` | Primary active accent, telemetry markers, logo | 7.4:1 |
| `brand-sky` | `--color-sky` | `#38BDF8` | Links, low severity indicators, info pills | 8.2:1 |
| `brand-blue` | `--color-blue` | `#3B82F6` | Informational badges, secondary highlights | 4.8:1 |

### 2.3 Typography & Readability Tokens

| Token | CSS Variable | Hex Value | Semantic Role | WCAG Compliance |
|---|---|---|---|---|
| `text-primary` | `--color-text-primary` | `#F8FAFC` | Headings, critical metrics, modal titles | 15.2:1 (AAA) |
| `text-secondary`| `--color-text-secondary`| `#CBD5E1` | Body copy, card descriptions, form labels | 11.4:1 (AAA) |
| `text-muted` | `--color-text-muted` | `#94A3B8` | Subtitles, column headers, metadata hints | 6.5:1 (AA) |
| `text-subtle` | `--color-text-subtle` | `#64748B` | Footers, disabled timestamps, rule prefixes | 4.8:1 (AA) |

### 2.4 Severity & Finding Posture Tokens

| Severity | Accent Hex | Surface Tint | Border Hex | Semantic Severity Tier |
|---|---|---|---|---|
| **Critical** | `#EF4444` | `rgba(239, 68, 68, 0.12)` | `#EF4444` | Direct compromise, authentication bypass (P1) |
| **High** | `#F97316` | `rgba(249, 115, 22, 0.12)` | `#F97316` | Privilege escalation, CSRF, session hijack (P2) |
| **Medium** | `#F59E0B` | `rgba(245, 158, 11, 0.12)` | `#F59E0B` | Cookie flags absent, CORS wildcard (P3) |
| **Low** | `#38BDF8` | `rgba(56, 189, 248, 0.12)` | `#38BDF8` | Hardening omissions (CSP, HSTS, XFO) (P4) |
| **Info** | `#94A3B8` | `rgba(148, 163, 184, 0.10)`| `#64748B` | Technology disclosure, method options (P5) |
| **Resolved** | `#10B981` | `rgba(16, 185, 129, 0.12)`| `#10B981` | Remediated finding verified via targeted retest |

---

## 3. Typography & Monospace Rules

### 3.1 Typefaces
- **Primary UI Sans:** `'IBM Plex Sans'`, `-apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif`
  - Weights: `400` (Regular), `500` (Medium), `600` (SemiBold), `700` (Bold)
- **Technical Monospace:** `'IBM Plex Mono'`, `ui-monospace, SFMono-Regular, Menlo, monospace`
  - Weights: `400` (Regular), `600` (SemiBold)
  - **Mandatory Usage:** Target URLs, IP addresses, HTTP methods (`GET`, `POST`), Status codes (`200`, `403`), Rule IDs (`SEC_HDR_NO_CSP`), Finding identifiers (`BP-XXXX`), CWE mappings, headers, raw response evidence snippets.

### 3.2 Hierarchy Scale

| Level | Size (rem / px) | Weight | Line Height | Tracking | Usage |
|---|---|---|---|---|---|
| `display` | `3.75rem / 60px` | 800 Bold | `1.1` | `-0.025em` | Hero landing title |
| `h1` | `1.5rem / 24px` | 700 Bold | `1.25` | `-0.02em` | View titles, main headings |
| `h2` | `1.125rem / 18px` | 600 SemiBold | `1.35` | `-0.01em` | Section headers, card titles |
| `h3` | `0.875rem / 14px` | 600 SemiBold | `1.4` | `0` | Card subheads, modal headers |
| `body` | `0.8125rem / 13px`| 400 Regular | `1.5` | `0` | Primary prose and descriptions |
| `mono-code` | `0.75rem / 12px` | 400 Regular | `1.4` | `0` | Evidence blocks, parameters, URLs |
| `label` | `0.6875rem / 11px`| 600 SemiBold | `1.2` | `0.05em uppercase` | Status pills, column titles |

---

## 4. Spacing, Layout & Responsive Grid

- **Base Unit:** 4px spacing scale (`4px`, `8px`, `12px`, `16px`, `24px`, `32px`, `48px`, `64px`).
- **Sidebar Dimensions:** 260px desktop fixed width; drawer overlay on mobile (`< 768px`).
- **Main Viewport:** Fluid maximum `1280px` centered container with responsive padding:
  - Mobile (`390px` to `640px`): `16px` padding
  - Tablet (`640px` to `1024px`): `24px` padding
  - Desktop (`1024px` to `1440px`): `32px` padding
- **Breakpoints:**
  - `sm`: 640px
  - `md`: 768px (Sidebar switches to desktop layout)
  - `lg`: 1024px (Split-pane findings and dashboards)
  - `xl`: 1280px (Full-width telemetry grid)

---

## 5. Floating UI Interaction Architecture

BountyPilot uses `@floating-ui/react` (v0.26+) as the canonical positioning and interaction engine for all floating surfaces.

### 5.1 Component Inventory

1. **`Tooltip` (`frontend/src/components/floating/Tooltip.tsx`):**
   - Middleware: `offset(8)`, `flip({ fallbackAxisSideDirection: 'start' })`, `shift({ padding: 8 })`, `arrow()`.
   - Interactions: `useHover({ delay: { open: 200, close: 100 } })`, `useFocus`, `useDismiss`, `useRole("tooltip")`.
   - FloatingPortal integration with dark backdrop blur and micro-arrow.

2. **`DropdownMenu` (`frontend/src/components/floating/DropdownMenu.tsx`):**
   - Middleware: `offset(6)`, `flip()`, `shift({ padding: 8 })`.
   - Interactions: `useClick`, `useDismiss`, `useRole("menu")`, `useListNavigation` for ArrowUp/ArrowDown traversing.
   - `FloatingFocusManager` modal trapping, shortcut keys, separator bars, danger states.

3. **`Popover` (`frontend/src/components/floating/Popover.tsx`):**
   - Middleware: `offset(8)`, `flip()`, `shift({ padding: 12 })`.
   - Interactions: `useClick`, `useDismiss`, `useRole("dialog")`.
   - Focus restoration, interactive forms, close buttons.

4. **`ContextMenu` (`frontend/src/components/floating/ContextMenu.tsx`):**
   - Virtual element reference via `refs.setPositionReference({ getBoundingClientRect: (e) => ... })`.
   - Intercepts `onContextMenu` across Target and Finding rows.

5. **`SelectMenu` (`frontend/src/components/floating/SelectMenu.tsx`):**
   - Middleware: `offset(4)`, `flip()`, `shift()`, `size()`.
   - Searchable filtering, checkmark on active item, ARIA `listbox` and `option` semantics.

6. **`ModalDialog` (`frontend/src/components/floating/ModalDialog.tsx`):**
   - `FloatingPortal` + `FloatingOverlay` with `lockScroll` and `backdrop-blur-sm`.
   - Focus trap via `FloatingFocusManager`, escape key dismissal, accessible heading references (`aria-labelledby`).

7. **`FloatingActionMenu` (`frontend/src/components/floating/FloatingActionMenu.tsx`):**
   - Fixed bottom-right FAB with Floating UI `offset(16)` positioning for rapid execution of scans, targets, and reports.

---

## 6. OpenDesign Workflow Integration

BountyPilot adopts the 7-phase design workflow modeled after `nexu-io/open-design`:

```mermaid
flowchart LR
    A["1. Product Brief"] --> B["2. Visual Direction"]
    B --> C["3. Design System Tokens"]
    C --> D["4. Interactive Prototype"]
    D --> E["5. Cross-Device Review"]
    E --> F["6. Contrast Refinement"]
    F --> G["7. Real App Implementation"]
```

### 6.1 Prototype Stage Matrix
- **Public Landing:** Hero value proposition, live preview mockup, Juice Shop lab quickstart, safety model, interactive FAQ.
- **Dashboard:** Real-time scope indicator, 4-metric overview cards, severity bars, recent findings with quick actions, recent assessment history.
- **Engagement Governance:** 6-step creation wizard (Details &rarr; Target &rarr; Boundaries &rarr; Lab Mode &rarr; Authorization &rarr; Review).
- **Assessment Workflow:** Target pre-flight check, crawl depth limits, rate pacing slider, live telemetry stream.
- **Route Inventory:** Filterable route table, HTTP method badges, OpenAPI 3.x modal ingestion.
- **Findings Explorer:** Search toolbar, severity select, quick retest dropdown.
- **Finding Detail:** Vulnerability impact, CWE mappings, request/response evidence viewer with secret redaction.
- **Fix-and-Retest:** Target finding selector, single guarded GET re-check, side-by-side evidence diff component.
- **Reports:** Executive PDF, JSON, HTML, and Markdown generator.

---

## 7. Component Style Specifications

### 7.1 Buttons
- **Primary Action:** `bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-bold shadow-lg shadow-emerald-950/30`.
- **Secondary Action:** `bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700`.
- **Danger Action:** `bg-rose-950/80 hover:bg-rose-900 border border-rose-800 text-rose-300`.
- **Disabled State:** `opacity-40 cursor-not-allowed pointer-events-none`.
- **Focus Rings:** `focus:outline-none focus:ring-2 focus:ring-cyan-500/40`.

### 7.2 Form Controls
- Dark slate-950 wells with `border-slate-700/80`, focus transition to `border-cyan-500`, placeholder in `text-slate-500`.

### 7.3 Evidence Diff Viewer
- Split-pane code block:
  - Left: `[Prior Assessment Evidence]` in `#450A0A` border with red header.
  - Right: `[Current Retest Evaluation]` in `#064E3B` border with emerald header.
  - Sanitized text with `[REDACTED]` tokens highlighted.

---

## 8. Accessibility & Compliance Verification

- **Color Contrast:** All text tokens exceed WCAG 2.1 AA (≥ 4.5:1 for normal text, ≥ 3.0:1 for large text).
- **Keyboard Navigation:** Every interactive element has visible `:focus-visible` rings. Dropdowns and selects support arrow keys and Escape dismissal.
- **Screen Reader Support:** ARIA attributes (`aria-expanded`, `aria-haspopup`, `aria-controls`, `role="menu"`, `role="tooltip"`, `role="listbox"`) applied on all Floating UI elements.
- **Motion Reduction:** All transitions adhere to `@media (prefers-reduced-motion: reduce)`.
