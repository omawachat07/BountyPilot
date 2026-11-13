import React, { useState } from 'react';
import {
  ShieldCheck,
  Terminal,
  Lock,
  ArrowRight,
  CheckCircle2,
  AlertTriangle,
  RotateCcw,
  FileText,
  Server,
  Zap,
  EyeOff,
  Compass,
  ChevronDown,
  Layers,
  Database,
  Cpu,
  Search,
  Check,
  ExternalLink,
} from 'lucide-react';
import { BrandLogo } from '../components/BrandLogo';
import { Tooltip } from '../components/floating';

interface LandingPageProps {
  onLaunchWorkbench: () => void;
}

export const LandingPage: React.FC<LandingPageProps> = ({ onLaunchWorkbench }) => {
  const [openFaq, setOpenFaq] = useState<number | null>(0);

  const faqs = [
    {
      q: 'How does BountyPilot ensure assessments remain strictly authorized?',
      a: 'BountyPilot employs ScopeGuard, an immutable server-side gatekeeper. Before any request is dispatched, ScopeGuard verifies the target domain, port whitelist, subdomain policy, and signed analyst authorization record. Requests targeting unapproved hosts, private network segments, or cloud metadata endpoints (169.254.169.254) are unconditionally dropped before socket creation.',
    },
    {
      q: 'Is BountyPilot safe to run against production web applications?',
      a: 'Yes. BountyPilot is strictly a defensive, non-destructive platform. It only performs safe inspection requests using GET, HEAD, and OPTIONS verbs. It never executes automated SQL injection, memory corruption, denial-of-service, or brute-force exploits.',
    },
    {
      q: 'How does the Fix-and-Retest Engine work?',
      a: 'When an engineer applies a remediation (e.g. enabling a Content-Security-Policy or setting cookie security flags), you can initiate a targeted retest for that specific finding. BountyPilot dispatches a single guarded request, re-evaluates the vulnerability rule, compares new evidence against historical baseline, and automatically updates the status to Resolved or Persists.',
    },
    {
      q: 'Can I test OWASP Juice Shop or local lab containers?',
      a: 'Yes. BountyPilot features an explicit "Private / Lab Mode" toggle that safely enables testing against local loopback containers (such as OWASP Juice Shop on http://localhost:3000) while maintaining strict isolation against all other internal corporate subnets (10.x.x.x, 192.168.x.x).',
    },
    {
      q: 'What report formats are supported for client and executive delivery?',
      a: 'BountyPilot generates four export formats: audit-ready PDF reports via ReportLab, machine-readable JSON exports with CWE mappings and CVSS-compatible heuristic scores, responsive self-contained HTML reports, and GitHub/HackerOne-compatible Markdown reports.',
    },
  ];

  return (
    <div className="min-h-screen bg-canvas text-slate-100 flex flex-col font-sans">
      {/* 1. Header Navigation */}
      <header className="border-b border-slate-800/80 bg-slate-900/80 backdrop-blur-md sticky top-0 z-40 px-4 md:px-8 py-3.5 flex items-center justify-between">
        <BrandLogo size="md" showTagline={false} onClick={onLaunchWorkbench} />

        <nav className="hidden lg:flex items-center gap-6 text-xs font-medium text-slate-300">
          <a href="#features" className="hover:text-cyan-400 transition-colors">Platform Capabilities</a>
          <a href="#how-it-works" className="hover:text-cyan-400 transition-colors">How It Works</a>
          <a href="#scope-guard" className="hover:text-cyan-400 transition-colors">Scope & Safety</a>
          <a href="#retest" className="hover:text-cyan-400 transition-colors">Fix & Retest</a>
          <a href="#juice-shop" className="hover:text-cyan-400 transition-colors">Juice Shop Lab</a>
          <a href="#faq" className="hover:text-cyan-400 transition-colors">FAQ</a>
        </nav>

        <div className="flex items-center gap-3">
          <button
            onClick={onLaunchWorkbench}
            className="px-4 py-2 bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-semibold rounded-lg text-xs shadow-lg shadow-emerald-950/40 flex items-center gap-2 transition-all cursor-pointer"
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>Launch Security Workbench</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>
      </header>

      {/* 2. Hero Section */}
      <section className="relative overflow-hidden border-b border-slate-800/80 py-20 lg:py-28 px-4 md:px-8">
        <div className="absolute inset-0 bg-[radial-gradient(ellipse_80%_80%_at_50%_-20%,rgba(6,182,212,0.15),rgba(255,255,255,0))]"></div>
        <div className="absolute inset-0 bg-[linear-gradient(to_right,#1e293b12_1px,transparent_1px),linear-gradient(to_bottom,#1e293b12_1px,transparent_1px)] bg-[size:36px_36px]"></div>

        <div className="relative max-w-5xl mx-auto text-center">
          <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-slate-900 border border-slate-700/80 text-xs font-mono text-cyan-400 mb-6 shadow-sm">
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
            OPEN-SOURCE DEFENSIVE APPSEC PLATFORM &bull; RELEASE v2.0
          </div>

          <h1 className="text-4xl sm:text-5xl lg:text-6xl font-extrabold tracking-tight text-slate-100 mb-6 leading-tight">
            Authorized Security Testing.<br />
            <span className="bg-gradient-to-r from-emerald-400 via-cyan-400 to-sky-400 bg-clip-text text-transparent">
              Clear Evidence. Better Fixes.
            </span>
          </h1>

          <p className="text-base sm:text-lg text-slate-300 max-w-3xl mx-auto font-normal leading-relaxed mb-10">
            BountyPilot is the purpose-built web application security testing workbench for AppSec teams, security engineers, and authorized ethical hackers. Precision endpoint discovery, automated rule checks, and verifiable fix-and-retest workflows.
          </p>

          <div className="flex flex-col sm:flex-row items-center justify-center gap-4">
            <button
              onClick={onLaunchWorkbench}
              className="w-full sm:w-auto px-8 py-3.5 bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-bold rounded-xl shadow-xl shadow-emerald-500/10 flex items-center justify-center gap-2.5 transition-all text-sm cursor-pointer"
            >
              <Terminal className="w-4 h-4" />
              <span>Launch Security Workbench</span>
              <ArrowRight className="w-4 h-4" />
            </button>
            <a
              href="#juice-shop"
              className="w-full sm:w-auto px-6 py-3.5 bg-slate-900 hover:bg-slate-800 text-slate-200 border border-slate-700 rounded-xl flex items-center justify-center gap-2 transition-all text-sm font-medium"
            >
              <Server className="w-4 h-4 text-cyan-400" />
              <span>OWASP Juice Shop Lab</span>
            </a>
          </div>

          {/* 4. Product Interface Preview Mockup */}
          <div className="mt-16 max-w-4xl mx-auto rounded-2xl border border-slate-700/80 bg-slate-950/90 shadow-2xl p-2.5 sm:p-4 backdrop-blur-xl">
            <div className="flex items-center justify-between pb-3 px-2 border-b border-slate-800 text-xs text-slate-400 font-mono">
              <div className="flex items-center gap-2">
                <span className="w-3 h-3 rounded-full bg-rose-500/80"></span>
                <span className="w-3 h-3 rounded-full bg-amber-500/80"></span>
                <span className="w-3 h-3 rounded-full bg-emerald-500/80"></span>
                <span className="ml-2 text-slate-300 font-semibold">BountyPilot Security Workbench</span>
              </div>
              <div className="flex items-center gap-2 text-[11px] text-emerald-400">
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse"></span>
                SCOPEGUARD: 127.0.0.1:3000 (IN-SCOPE)
              </div>
            </div>

            {/* Mockup Dashboard Content */}
            <div className="grid grid-cols-1 sm:grid-cols-4 gap-3 p-3 text-left">
              <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
                <div className="text-[10px] font-mono text-slate-400 uppercase">Target App</div>
                <div className="text-sm font-bold text-slate-100 truncate">OWASP Juice Shop</div>
                <div className="text-[11px] text-cyan-400 font-mono">http://127.0.0.1:3000</div>
              </div>
              <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
                <div className="text-[10px] font-mono text-slate-400 uppercase">Routes Discovered</div>
                <div className="text-sm font-bold text-slate-100">8 Endpoints</div>
                <div className="text-[11px] text-emerald-400 font-mono">100% In-Scope</div>
              </div>
              <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
                <div className="text-[10px] font-mono text-slate-400 uppercase">Analyzers Run</div>
                <div className="text-sm font-bold text-slate-100">24 Defense Checks</div>
                <div className="text-[11px] text-cyan-400 font-mono">Safe HTTP Verbs</div>
              </div>
              <div className="bg-slate-900/80 border border-slate-800 rounded-lg p-3">
                <div className="text-[10px] font-mono text-slate-400 uppercase">Remediation Status</div>
                <div className="text-sm font-bold text-emerald-400">Verified Resolved</div>
                <div className="text-[11px] text-slate-400 font-mono">Evidence Diff Logged</div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 5. Feature Overview Grid */}
      <section id="features" className="py-20 px-4 md:px-8 max-w-6xl mx-auto">
        <div className="text-center max-w-2xl mx-auto mb-16">
          <div className="inline-block px-3 py-1 rounded-full bg-cyan-950/40 border border-cyan-800/50 text-cyan-400 text-xs font-mono mb-3">
            BUILT FOR PURPOSE
          </div>
          <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100 mb-3">
            Complete Security Assessment Lifecycle
          </h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            Every feature in BountyPilot is engineered for defensive rigor, non-destructive safety, and audit-grade reproducibility.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-6">
          {/* Card 1 */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 hover:border-slate-700 transition-all hover:shadow-xl">
            <div className="w-10 h-10 rounded-lg bg-emerald-950/60 border border-emerald-800/60 flex items-center justify-center text-emerald-400 mb-4">
              <Lock className="w-5 h-5" />
            </div>
            <h3 className="text-base font-semibold text-slate-100 mb-2">ScopeGuard Authorization</h3>
            <p className="text-xs text-slate-400 leading-relaxed mb-4">
              Enforces strict hostname, port, and subdomain boundaries before every request. Includes unconditional link-local cloud metadata (169.254.169.254) and DNS rebinding protections.
            </p>
            <div className="text-[11px] font-mono text-emerald-400 flex items-center gap-1.5">
              <Check className="w-3.5 h-3.5" /> Pre-Flight Boundary Verification
            </div>
          </div>

          {/* Card 2 */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 hover:border-slate-700 transition-all hover:shadow-xl">
            <div className="w-10 h-10 rounded-lg bg-cyan-950/60 border border-cyan-800/60 flex items-center justify-center text-cyan-400 mb-4">
              <Search className="w-5 h-5" />
            </div>
            <h3 className="text-base font-semibold text-slate-100 mb-2">Bounded Route Discovery</h3>
            <p className="text-xs text-slate-400 leading-relaxed mb-4">
              Carefully bounded crawling with configurable depth budgets and rate limiting. Ingests HTML anchor tags, forms, API links, and OpenAPI / Swagger 3.x specifications into route inventory.
            </p>
            <div className="text-[11px] font-mono text-cyan-400 flex items-center gap-1.5">
              <Check className="w-3.5 h-3.5" /> OpenAPI & Live Crawl Aggregation
            </div>
          </div>

          {/* Card 3 */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 hover:border-slate-700 transition-all hover:shadow-xl">
            <div className="w-10 h-10 rounded-lg bg-sky-950/60 border border-sky-800/60 flex items-center justify-center text-sky-400 mb-4">
              <Zap className="w-5 h-5" />
            </div>
            <h3 className="text-base font-semibold text-slate-100 mb-2">24 Vulnerability Analyzers</h3>
            <p className="text-xs text-slate-400 leading-relaxed mb-4">
              Covers missing security headers (CSP, HSTS, X-Frame-Options), insecure cookies, CORS wildcard with credentials, cleartext HTTP, directory listing, and sensitive cache disclosures.
            </p>
            <div className="text-[11px] font-mono text-sky-400 flex items-center gap-1.5">
              <Check className="w-3.5 h-3.5" /> OWASP Top 10 & CWE Alignment
            </div>
          </div>

          {/* Card 4 */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 hover:border-slate-700 transition-all hover:shadow-xl">
            <div className="w-10 h-10 rounded-lg bg-indigo-950/60 border border-indigo-800/60 flex items-center justify-center text-indigo-400 mb-4">
              <EyeOff className="w-5 h-5" />
            </div>
            <h3 className="text-base font-semibold text-slate-100 mb-2">Automated Secret Redaction</h3>
            <p className="text-xs text-slate-400 leading-relaxed mb-4">
              Bearer tokens, authorization headers, passwords, and sensitive cookies are automatically scrubbed and replaced with <code>[REDACTED]</code> before persisting to database or reports.
            </p>
            <div className="text-[11px] font-mono text-indigo-400 flex items-center gap-1.5">
              <Check className="w-3.5 h-3.5" /> Zero Token Leakage in Reports
            </div>
          </div>

          {/* Card 5 */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 hover:border-slate-700 transition-all hover:shadow-xl">
            <div className="w-10 h-10 rounded-lg bg-emerald-950/60 border border-emerald-800/60 flex items-center justify-center text-emerald-400 mb-4">
              <RotateCcw className="w-5 h-5" />
            </div>
            <h3 className="text-base font-semibold text-slate-100 mb-2">Fix-and-Retest Engine</h3>
            <p className="text-xs text-slate-400 leading-relaxed mb-4">
              One-click re-evaluation of resolved vulnerabilities. Captures targeted request/response diffs, verifies fix efficacy, and records immutable auditor sign-off timestamps.
            </p>
            <div className="text-[11px] font-mono text-emerald-400 flex items-center gap-1.5">
              <Check className="w-3.5 h-3.5" /> Side-by-Side Evidence Diff
            </div>
          </div>

          {/* Card 6 */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 hover:border-slate-700 transition-all hover:shadow-xl">
            <div className="w-10 h-10 rounded-lg bg-cyan-950/60 border border-cyan-800/60 flex items-center justify-center text-cyan-400 mb-4">
              <FileText className="w-5 h-5" />
            </div>
            <h3 className="text-base font-semibold text-slate-100 mb-2">Multi-Format Audit Reports</h3>
            <p className="text-xs text-slate-400 leading-relaxed mb-4">
              Generates executive PDF reports, machine-readable JSON, self-contained HTML exports, and bug bounty Markdown documentation with reproduction steps.
            </p>
            <div className="text-[11px] font-mono text-cyan-400 flex items-center gap-1.5">
              <Check className="w-3.5 h-3.5" /> PDF, JSON, HTML, and Markdown
            </div>
          </div>
        </div>
      </section>

      {/* 6. How It Works (Step-by-Step) */}
      <section id="how-it-works" className="py-20 px-4 md:px-8 border-t border-slate-800 bg-slate-950/40">
        <div className="max-w-5xl mx-auto">
          <div className="text-center max-w-2xl mx-auto mb-16">
            <div className="inline-block px-3 py-1 rounded-full bg-emerald-950/40 border border-emerald-800/50 text-emerald-400 text-xs font-mono mb-3">
              ASSESSMENT METHODOLOGY
            </div>
            <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100 mb-3">
              Four Steps to Actionable Verification
            </h2>
            <p className="text-sm text-slate-400">
              From scope authorization to remediation verification, BountyPilot provides a structured workflow.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-4 gap-6">
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 relative">
              <div className="w-8 h-8 rounded-full bg-slate-800 text-emerald-400 font-mono font-bold text-xs flex items-center justify-center mb-4 border border-slate-700">
                01
              </div>
              <h4 className="text-sm font-semibold text-slate-100 mb-2">Define Scope & Authorize</h4>
              <p className="text-xs text-slate-400 leading-relaxed">
                Register authorized target URL, port boundaries, subdomain policy, and sign the operator assertion record.
              </p>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 relative">
              <div className="w-8 h-8 rounded-full bg-slate-800 text-cyan-400 font-mono font-bold text-xs flex items-center justify-center mb-4 border border-slate-700">
                02
              </div>
              <h4 className="text-sm font-semibold text-slate-100 mb-2">Bounded Discovery</h4>
              <p className="text-xs text-slate-400 leading-relaxed">
                Crawler navigates in-scope routes, discovers endpoints, checks status codes, and maps attack surface.
              </p>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 relative">
              <div className="w-8 h-8 rounded-full bg-slate-800 text-sky-400 font-mono font-bold text-xs flex items-center justify-center mb-4 border border-slate-700">
                03
              </div>
              <h4 className="text-sm font-semibold text-slate-100 mb-2">Analyze & Correlate</h4>
              <p className="text-xs text-slate-400 leading-relaxed">
                24 vulnerability analyzers evaluate headers, cookies, CORS, and disclosures with evidence sanitization.
              </p>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 relative">
              <div className="w-8 h-8 rounded-full bg-slate-800 text-emerald-400 font-mono font-bold text-xs flex items-center justify-center mb-4 border border-slate-700">
                04
              </div>
              <h4 className="text-sm font-semibold text-slate-100 mb-2">Fix & Retest</h4>
              <p className="text-xs text-slate-400 leading-relaxed">
                Developers apply code remedies; analysts retest with single targeted requests to confirm resolution.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* 7. Target Scope Flexibility: Cloud Web Apps to Local Testing Profiles */}
      <section id="target-flexibility" className="py-20 px-4 md:px-8 border-t border-slate-800">
        <div className="max-w-5xl mx-auto space-y-8">
          <div className="text-center max-w-2xl mx-auto space-y-3">
            <div className="inline-block px-3 py-1 rounded-full bg-cyan-950/40 border border-cyan-800/50 text-cyan-400 text-xs font-mono">
              TARGET AGNOSTIC ARCHITECTURE
            </div>
            <h2 className="text-2xl sm:text-3xl font-bold text-slate-100">
              Target Scope Flexibility: From Cloud Web Apps to Local Testing Profiles
            </h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              BountyPilot evaluates any authorized web target — production customer portals, staging APIs, microservices, or offline educational fixtures like OWASP Juice Shop — governed by explicit ScopeGuard policies.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            {/* Card 1: Cloud & Production Targets */}
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono font-bold text-cyan-400 bg-cyan-950/80 border border-cyan-800 px-2.5 py-1 rounded">
                  ENTERPRISE & CLOUD SCOPE
                </span>
                <span className="text-xs font-mono text-slate-400">Environment: Production / Staging</span>
              </div>

              <h3 className="text-base font-bold text-slate-100">
                Production Web Portals & Microservices
              </h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Configure authorized internet-facing hostnames, multiple domain aliases, custom HTTPS ports, and wildcard subdomain allowances. ScopeGuard blocks cloud metadata egress (<code>169.254.169.254</code>) and throttles request rates to protect production stability.
              </p>

              <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800/80 font-mono text-[11px] text-slate-300 space-y-1">
                <div>&bull; <strong>Target URL:</strong> <code className="text-cyan-400">https://app.target-corp.com:8443</code></div>
                <div>&bull; <strong>Additional Hosts:</strong> <code className="text-slate-200">api.target-corp.com, auth.target-corp.com</code></div>
                <div>&bull; <strong>Allowed Ports:</strong> <code className="text-cyan-400">443, 8443</code></div>
                <div>&bull; <strong>Subdomain Policy:</strong> Permitted (*.target-corp.com)</div>
                <div>&bull; <strong>Profiles:</strong> Passive Recon, Standard Web, API Security, Deep Authorized</div>
              </div>
            </div>

            {/* Card 2: Local Security Labs & Fixtures */}
            <div className="bg-slate-900 border border-slate-800 rounded-2xl p-6 space-y-4">
              <div className="flex items-center justify-between">
                <span className="text-xs font-mono font-bold text-emerald-400 bg-emerald-950/80 border border-emerald-800 px-2.5 py-1 rounded">
                  OPTIONAL LOCAL LAB PROFILE
                </span>
                <span className="text-xs font-mono text-slate-400">Environment: Local Lab / Dev</span>
              </div>

              <h3 className="text-base font-bold text-slate-100">
                Local Training Fixtures (e.g. OWASP Juice Shop)
              </h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Security students and researchers can evaluate local Docker containers or testbeds (Juice Shop, DVWA, WebGoat) using the dedicated Local Security Lab profile with explicit private loopback permissions.
              </p>

              <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800/80 font-mono text-[11px] text-slate-300 space-y-1">
                <div>&bull; <strong>Target URL:</strong> <code className="text-emerald-400">http://127.0.0.1:3000</code></div>
                <div>&bull; <strong>Private Network Exception:</strong> <span className="text-emerald-400 font-bold">Enabled</span> (Loopback permitted)</div>
                <div>&bull; <strong>Allowed Ports:</strong> <code className="text-emerald-400">3000, 8080, 18080</code></div>
                <div>&bull; <strong>Docker Runner:</strong> <code className="text-slate-400">docker run --rm -p 3000:3000 bkimminich/juice-shop</code></div>
                <div>&bull; <strong>Profiles:</strong> Local Security Lab, Fast Fixture Crawl, Immediate Retest</div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* 8. Scope & Safety Model */}
      <section id="scope-guard" className="py-20 px-4 md:px-8 border-t border-slate-800 bg-slate-950/40">
        <div className="max-w-4xl mx-auto">
          <div className="text-center max-w-2xl mx-auto mb-12">
            <h2 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100 mb-3">
              Defensive Guarantees & Scope Invariants
            </h2>
            <p className="text-sm text-slate-400">
              BountyPilot operates under strict, code-enforced boundary conditions to ensure safe execution.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-6 text-xs text-slate-300">
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
              <div className="font-semibold text-emerald-400 flex items-center gap-2 text-sm">
                <CheckCircle2 className="w-4 h-4" /> Platform Invariants
              </div>
              <p>&bull; Explicit operator authorization required before any network operation.</p>
              <p>&bull; Strictly restricted to non-destructive HTTP verbs (<code>GET</code>, <code>HEAD</code>, <code>OPTIONS</code>).</p>
              <p>&bull; Automatic scrubbing of session tokens, passwords, and Authorization headers.</p>
              <p>&bull; Destination IP pinning to prevent DNS rebinding attacks.</p>
              <p>&bull; Rate-limited outbound requests to respect target web server stability.</p>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
              <div className="font-semibold text-rose-400 flex items-center gap-2 text-sm">
                <EyeOff className="w-4 h-4" /> Prohibited Behaviors
              </div>
              <p>&bull; Never performs automated SQL injection, command injection, or memory fuzzing.</p>
              <p>&bull; Never attempts credential brute-forcing or credential stuffing.</p>
              <p>&bull; Never accesses AWS / GCP / Azure metadata services (<code>169.254.169.254</code>).</p>
              <p>&bull; Never scans unauthorized third-party domains or out-of-scope subdomains.</p>
              <p>&bull; Never transmits assessment telemetry to external cloud servers.</p>
            </div>
          </div>
        </div>
      </section>

      {/* 9. FAQ Section */}
      <section id="faq" className="py-20 px-4 md:px-8 border-t border-slate-800 max-w-4xl mx-auto">
        <div className="text-center max-w-xl mx-auto mb-12">
          <h2 className="text-2xl sm:text-3xl font-bold text-slate-100 mb-3">Frequently Asked Questions</h2>
          <p className="text-sm text-slate-400">Common questions regarding scope controls, testing, and reports.</p>
        </div>

        <div className="space-y-3">
          {faqs.map((faq, index) => {
            const isOpen = openFaq === index;
            return (
              <div
                key={index}
                className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden transition-colors"
              >
                <button
                  onClick={() => setOpenFaq(isOpen ? null : index)}
                  className="w-full flex items-center justify-between p-4 sm:p-5 text-left text-sm font-semibold text-slate-200 hover:text-slate-100"
                >
                  <span>{faq.q}</span>
                  <ChevronDown
                    className={`w-4 h-4 text-cyan-400 transition-transform duration-200 shrink-0 ml-4 ${
                      isOpen ? 'transform rotate-180' : ''
                    }`}
                  />
                </button>
                {isOpen && (
                  <div className="px-5 pb-5 text-xs text-slate-400 leading-relaxed border-t border-slate-800/60 pt-3">
                    {faq.a}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>

      {/* 10. Call to Action */}
      <section className="py-20 px-4 md:px-8 border-t border-slate-800 bg-gradient-to-b from-slate-900 to-canvas text-center">
        <div className="max-w-3xl mx-auto space-y-6">
          <BrandLogo size="lg" showTagline={true} />
          <h2 className="text-2xl sm:text-3xl font-bold text-slate-100">
            Ready to Begin Your Authorized Assessment?
          </h2>
          <p className="text-sm text-slate-400 max-w-xl mx-auto">
            Launch the workbench, register your authorized scope, and run verifiable defensive assessments in minutes.
          </p>
          <div className="pt-2">
            <button
              onClick={onLaunchWorkbench}
              className="px-8 py-3.5 bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-bold rounded-xl shadow-xl flex items-center justify-center gap-2 mx-auto text-sm cursor-pointer"
            >
              <Terminal className="w-4 h-4" />
              <span>Enter Security Workbench</span>
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      </section>

      {/* 11. Professional Footer */}
      <footer className="border-t border-slate-800 py-8 px-4 md:px-8 text-xs font-mono text-slate-500 flex flex-col sm:flex-row items-center justify-between gap-4 max-w-6xl mx-auto w-full">
        <div className="flex items-center gap-3">
          <BrandLogo size="mark-only" />
          <span>BountyPilot &bull; Authorized Web Application Security Workbench &bull; v2.0.0</span>
        </div>
        <div className="flex items-center gap-6">
          <button onClick={onLaunchWorkbench} className="hover:text-cyan-400 transition-colors">Workbench</button>
          <a href="#scope-guard" className="hover:text-cyan-400 transition-colors">ScopeGuard</a>
          <a href="#target-flexibility" className="hover:text-cyan-400 transition-colors">Target Scope Flexibility</a>
          <a href="#faq" className="hover:text-cyan-400 transition-colors">FAQ</a>
        </div>
      </footer>
    </div>
  );
};
