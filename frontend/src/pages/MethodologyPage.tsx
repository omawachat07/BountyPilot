import React, { useState, useEffect } from 'react';
import {
  BookOpen,
  ShieldCheck,
  CheckCircle2,
  AlertTriangle,
  Lock,
  Cpu,
  Globe,
  Search,
  Layers,
  Server,
  FileText,
  RotateCcw,
  EyeOff,
  Terminal,
  Compass,
  ArrowRight,
  ShieldAlert,
  Check,
  Zap,
  RefreshCw,
  Sliders,
  ExternalLink,
  ChevronRight,
  Network,
  Download,
} from 'lucide-react';
import { ManagedTool } from '../types';
import { api } from '../services/api';
import { ModalDialog } from '../components/floating';

export const MethodologyPage: React.FC = () => {
  const [tools, setTools] = useState<ManagedTool[]>([]);
  const [loadingTools, setLoadingTools] = useState(true);
  const [activeSection, setActiveSection] = useState<string>('engines');
  const [selectedToolPreview, setSelectedToolPreview] = useState<any | null>(null);

  const handlePreviewTool = async (toolName: string) => {
    try {
      const preview = await api.previewToolInstall(toolName);
      setSelectedToolPreview(preview);
    } catch (err: any) {
      alert(err.message || 'Preview failed');
    }
  };

  useEffect(() => {
    const fetchTools = async () => {
      try {
        const data = await api.listManagedTools();
        setTools(data);
      } catch (err) {
        console.error('Failed to load toolchain data', err);
      } finally {
        setLoadingTools(false);
      }
    };
    fetchTools();
  }, []);

  const getToolInfo = (key: string) => {
    return tools.find((t) => t.name.toLowerCase() === key.toLowerCase());
  };

  const navItems = [
    { id: 'methodology', label: 'A. Assessment Methodology', icon: BookOpen },
    { id: 'engines', label: 'B. Assessment Engines & Toolchain', icon: Cpu },
    { id: 'recon', label: 'C. Reconnaissance & Discovery', icon: Globe },
    { id: 'discovery', label: 'D. Web & API Discovery', icon: Search },
    { id: 'vulnerability', label: 'E. Vulnerability Assessment', icon: Zap },
    { id: 'validation', label: 'F. Finding Validation & Evidence', icon: CheckCircle2 },
    { id: 'retesting', label: 'G. Retesting & Reporting', icon: FileText },
    { id: 'safety', label: 'H. Privacy, Authorization & Safety', icon: ShieldCheck },
    { id: 'limitations', label: 'I. Assessment Limitations', icon: AlertTriangle },
  ];

  const scrollToSection = (id: string) => {
    setActiveSection(id);
    const element = document.getElementById(id);
    if (element) {
      element.scrollIntoView({ behavior: 'smooth', block: 'start' });
    }
  };

  return (
    <div className="w-full max-w-[1500px] mx-auto space-y-8 pb-16">
      {/* Page Header */}
      <div className="pb-4 border-b border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2.5">
            <BookOpen className="w-6 h-6 text-emerald-400" />
            <span>Assessment Methodology &amp; Standards</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Defensive AppSec assessment standards, live engine capabilities, privacy controls, and operational safety boundaries.
          </p>
        </div>

        <div className="flex items-center gap-2 text-xs font-mono">
          <span className="px-2.5 py-1 rounded bg-slate-900 border border-slate-800 text-slate-400">
            WSTG v4.2 Aligned
          </span>
          <span className="px-2.5 py-1 rounded bg-emerald-950/60 border border-emerald-800/80 text-emerald-400 font-bold">
            Zero Destructive Fuzzing
          </span>
        </div>
      </div>

      {/* Sticky Table of Contents Navigation Bar */}
      <div className="sticky top-0 z-30 bg-slate-950/90 backdrop-blur border border-slate-800 rounded-xl p-2 shadow-lg overflow-x-auto">
        <div className="flex items-center gap-1.5 min-w-max">
          {navItems.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                onClick={() => scrollToSection(item.id)}
                className={`px-3 py-1.5 rounded-lg text-xs font-medium transition-all flex items-center gap-1.5 cursor-pointer ${
                  isActive
                    ? 'bg-emerald-500/15 text-emerald-400 border border-emerald-500/40 font-semibold shadow-sm'
                    : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </div>
      </div>

      {/* SECTION A: Assessment Methodology */}
      <section id="methodology" className="space-y-4 pt-2">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800">
          <h2 className="text-sm font-mono uppercase font-bold text-slate-200 tracking-wider flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-emerald-400" />
            Section A &bull; Assessment Methodology
          </h2>
          <span className="text-[10px] font-mono text-cyan-400 bg-cyan-950/60 border border-cyan-800 px-2 py-0.5 rounded">
            Defensive Rigor
          </span>
        </div>

        <p className="text-xs text-slate-300 leading-relaxed">
          BountyPilot is engineered exclusively for authorized bug bounty hunters, application security engineers, and defensive auditors. The platform enforces an audit-grade, reproducible methodology based on the <strong>OWASP Web Security Testing Guide (WSTG v4.2)</strong> and the <strong>OWASP Top 10 (2021)</strong> standards. Every assessment proceeds through six deterministic phases:
        </p>

        {/* 6 Lifecycle Steps */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3 text-xs">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
            <div className="text-[10px] font-mono font-bold text-emerald-400 uppercase">Phase 1 &bull; Scope &amp; Authorization</div>
            <h4 className="text-xs font-bold text-slate-100">Boundary &amp; Operator Assertion</h4>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Target apex URL, port boundaries, subdomain allowance, and signed operator consent are validated and recorded prior to initiating network operations.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
            <div className="text-[10px] font-mono font-bold text-cyan-400 uppercase">Phase 2 &bull; Reconnaissance</div>
            <h4 className="text-xs font-bold text-slate-100">DNS &amp; Asset Enumeration</h4>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Authoritative DNS records, mail security headers (SPF/DMARC), passive Certificate Transparency logs, and authorized open port discovery are performed.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
            <div className="text-[10px] font-mono font-bold text-sky-400 uppercase">Phase 3 &bull; Web &amp; API Discovery</div>
            <h4 className="text-xs font-bold text-slate-100">Surface Mapping &amp; Spidering</h4>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Polite same-origin web crawling, JavaScript endpoint regex mining, OpenAPI specification parsing, and technology stack fingerprinting.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
            <div className="text-[10px] font-mono font-bold text-amber-400 uppercase">Phase 4 &bull; Vulnerability Assessment</div>
            <h4 className="text-xs font-bold text-slate-100">WSTG v4.2 Security Analyzers</h4>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Targeted non-destructive rules audit defensive headers (CSP, HSTS, XFO), cookie security attributes, CORS misconfigurations, and sensitive files.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
            <div className="text-[10px] font-mono font-bold text-purple-400 uppercase">Phase 5 &bull; Validation &amp; Correlation</div>
            <h4 className="text-xs font-bold text-slate-100">Root Cause Deduplication</h4>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Findings are grouped by underlying root cause, 404 responses are purged from exposed resource lists, and environment context calibrates severities.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
            <div className="text-[10px] font-mono font-bold text-rose-400 uppercase">Phase 6 &bull; Retesting &amp; Reporting</div>
            <h4 className="text-xs font-bold text-slate-100">Verification &amp; Audit Delivery</h4>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Targeted single-request retesting verifies developer remedies with evidence diffing, followed by generation of executive PDF and Markdown reports.
            </p>
          </div>
        </div>

        {/* Core Principles */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-1">
          <div className="bg-slate-950 p-3.5 rounded-lg border border-emerald-800/60">
            <div className="text-xs font-bold text-emerald-400 font-mono mb-1 flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5" /> 1. Explicit Scope &amp; Gating
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Every request is governed by ScopeGuard. Unapproved hostnames, private corporate subnets, and cloud metadata services are unconditionally dropped.
            </p>
          </div>

          <div className="bg-slate-950 p-3.5 rounded-lg border border-cyan-800/60">
            <div className="text-xs font-bold text-cyan-400 font-mono mb-1 flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5" /> 2. Non-Destructive Operations
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Strictly restricted to safe read methods (GET, HEAD, OPTIONS). No automated exploits, fuzzing bombs, SQL injection payloads, or server load spikes.
            </p>
          </div>

          <div className="bg-slate-950 p-3.5 rounded-lg border border-blue-800/60">
            <div className="text-xs font-bold text-blue-400 font-mono mb-1 flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5" /> 3. Reproducible Fix Verification
            </div>
            <p className="text-[11px] text-slate-400 leading-relaxed">
              Discovered weaknesses capture complete HTTP response evidence and deterministic curl reproduction steps, enabling rapid retesting once remediated.
            </p>
          </div>
        </div>
      </section>

      {/* SECTION B: Assessment Engines & Toolchain */}
      <section id="engines" className="space-y-4 pt-2">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 border-b border-slate-800">
          <div>
            <h2 className="text-sm font-mono uppercase font-bold text-slate-200 tracking-wider flex items-center gap-2">
              <Cpu className="w-4 h-4 text-cyan-400" />
              Section B &bull; Assessment Engines &amp; Toolchain
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              Live toolchain telemetry, architectural integration points, contributed results, and execution bounds.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/60 border border-emerald-800 px-2 py-0.5 rounded">
              Live Registry Connected
            </span>
            <span className="text-[10px] font-mono text-slate-400 bg-slate-900 border border-slate-800 px-2 py-0.5 rounded">
              {tools.filter((t) => t.is_installed || t.is_native).length} / {tools.length} Available
            </span>
          </div>
        </div>

        {/* Live Engine Architecture Summary Banner */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 text-xs text-slate-300 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-2">
            <span className="font-bold text-slate-100 flex items-center gap-2">
              <Layers className="w-4 h-4 text-emerald-400" />
              Dual-Engine Architecture: Permanent Native Core + Verified Pluggable Toolchain
            </span>
            <span className="text-[11px] font-mono text-slate-400">
              {loadingTools ? (
                <span className="flex items-center gap-1.5 text-cyan-400">
                  <RefreshCw className="w-3 h-3 animate-spin" /> Querying registry...
                </span>
              ) : (
                <span>
                  {tools.filter((t) => t.is_installed || t.is_native).length} of {tools.length} Engines Active
                </span>
              )}
            </span>
          </div>
          <p className="text-[11px] text-slate-400 leading-relaxed">
            BountyPilot operates a <strong>permanent, built-in Native Python Core</strong> that executes all primary HTTP transport, DNS analysis, TLS verification, route discovery, and WSTG v4.2 analyzers without requiring external software. Pluggable tools enhance assessment depth across passive reconnaissance, high-speed spidering, and template matching when verified on the host. If an external tool is absent, BountyPilot operates seamlessly using native fallbacks.
          </p>
        </div>

        {/* The 9 Engines Cards Grid */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {/* 1. Native Python Core */}
          {(() => {
            const tool = getToolInfo('native_python');
            return (
              <div className="bg-slate-900 border border-emerald-800/80 rounded-xl p-4 flex flex-col justify-between space-y-3 shadow-sm relative">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="text-[10px] font-mono font-bold text-emerald-400 uppercase tracking-wider block">
                        Engine 01 &bull; Built-in Core
                      </span>
                      <h3 className="text-sm font-bold text-slate-100 mt-0.5">Native Python Core</h3>
                    </div>
                    <span className="text-[9px] font-mono font-bold px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800">
                      {tool?.installed_version || 'v4 (built-in)'}
                    </span>
                  </div>

                  <p className="text-[11px] text-slate-300 leading-relaxed">
                    Guarded HTTP client, dnspython resolver, cryptography TLS inspection, and OWASP WSTG v4.2 vulnerability analyzer suite.
                  </p>

                  {tool?.capabilities && tool.capabilities.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {tool.capabilities.slice(0, 3).map((cap) => (
                        <span key={cap} className="text-[9px] font-mono bg-slate-950 text-slate-400 border border-slate-800 px-1.5 py-0.5 rounded">
                          {cap.replace(/_/g, ' ')}
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="space-y-1.5 text-[11px] pt-1 border-t border-slate-800 font-mono">
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Workflow Stage</span>
                      <span className="text-slate-300 font-sans">Integral across all phases (Recon, Discovery, Analysis, Retest)</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Contributed Results</span>
                      <span className="text-slate-300 font-sans">Security headers, cookies, TLS ciphers, CORS, sensitive files, dir listings</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Important Limitations</span>
                      <span className="text-amber-400/90 font-sans">Strictly read-only; no active payload fuzzing or binary template execution</span>
                    </div>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-[10px] font-mono">
                  <span className="text-emerald-400 flex items-center gap-1 font-bold">
                    <CheckCircle2 className="w-3.5 h-3.5" /> Primary Engine &bull; Always Active
                  </span>
                  <span className="text-slate-500">{tool?.license || 'Apache 2.0 / MIT'}</span>
                </div>
              </div>
            );
          })()}

          {/* 2. ProjectDiscovery Subfinder */}
          {(() => {
            const tool = getToolInfo('subfinder');
            const isInstalled = tool?.is_installed ?? true;
            return (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-3 shadow-sm">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="text-[10px] font-mono font-bold text-cyan-400 uppercase tracking-wider block">
                        Engine 02 &bull; Passive Recon
                      </span>
                      <h3 className="text-sm font-bold text-slate-100 mt-0.5">ProjectDiscovery Subfinder</h3>
                    </div>
                    <span className={`text-[9px] font-mono font-bold px-2 py-0.5 rounded ${
                      isInstalled
                        ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                        : 'bg-slate-950 text-slate-400 border border-slate-800'
                    }`}>
                      {isInstalled ? (tool?.installed_version ? `v${tool.installed_version}` : 'READY') : 'UNAVAILABLE'}
                    </span>
                  </div>

                  <p className="text-[11px] text-slate-300 leading-relaxed">
                    Passive subdomain discovery engine aggregating passive DNS records, public OSINT, and Certificate Transparency feeds.
                  </p>

                  {tool?.capabilities && tool.capabilities.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {tool.capabilities.slice(0, 3).map((cap) => (
                        <span key={cap} className="text-[9px] font-mono bg-slate-950 text-slate-400 border border-slate-800 px-1.5 py-0.5 rounded">
                          {cap.replace(/_/g, ' ')}
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="space-y-1.5 text-[11px] pt-1 border-t border-slate-800 font-mono">
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Workflow Stage</span>
                      <span className="text-slate-300 font-sans">Phase 2 &bull; Reconnaissance &amp; Asset Discovery</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Contributed Results</span>
                      <span className="text-slate-300 font-sans">Passive in-scope hostnames and subdomain inventories</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Important Limitations</span>
                      <span className="text-amber-400/90 font-sans">Passive only (no direct resolution); queries third-party OSINT APIs</span>
                    </div>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-[10px] font-mono">
                  <span className={isInstalled ? 'text-emerald-400 flex items-center gap-1' : 'text-slate-500 flex items-center gap-1'}>
                    {isInstalled ? <CheckCircle2 className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
                    {isInstalled ? 'Verified & Available' : 'Native CT Fallback Active'}
                  </span>
                  <span className="text-slate-500">{tool?.license || 'MIT'}</span>
                </div>
              </div>
            );
          })()}

          {/* 3. ProjectDiscovery DNSx */}
          {(() => {
            const tool = getToolInfo('dnsx');
            const isInstalled = tool?.is_installed ?? true;
            return (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-3 shadow-sm">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="text-[10px] font-mono font-bold text-cyan-400 uppercase tracking-wider block">
                        Engine 03 &bull; DNS Resolution
                      </span>
                      <h3 className="text-sm font-bold text-slate-100 mt-0.5">ProjectDiscovery DNSx</h3>
                    </div>
                    <span className={`text-[9px] font-mono font-bold px-2 py-0.5 rounded ${
                      isInstalled
                        ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                        : 'bg-slate-950 text-slate-400 border border-slate-800'
                    }`}>
                      {isInstalled ? (tool?.installed_version ? `v${tool.installed_version}` : 'READY') : 'UNAVAILABLE'}
                    </span>
                  </div>

                  <p className="text-[11px] text-slate-300 leading-relaxed">
                    High-throughput, multi-record DNS query engine and resolver equipped with automated wildcard DNS detection.
                  </p>

                  {tool?.capabilities && tool.capabilities.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {tool.capabilities.slice(0, 3).map((cap) => (
                        <span key={cap} className="text-[9px] font-mono bg-slate-950 text-slate-400 border border-slate-800 px-1.5 py-0.5 rounded">
                          {cap.replace(/_/g, ' ')}
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="space-y-1.5 text-[11px] pt-1 border-t border-slate-800 font-mono">
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Workflow Stage</span>
                      <span className="text-slate-300 font-sans">Phase 2 &bull; Reconnaissance (Subdomain Validation)</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Contributed Results</span>
                      <span className="text-slate-300 font-sans">Validated A, AAAA, CNAME, MX, TXT, PTR, NS records, wildcard filters</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Important Limitations</span>
                      <span className="text-amber-400/90 font-sans">DNS querying only; does not perform port discovery or web crawling</span>
                    </div>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-[10px] font-mono">
                  <span className={isInstalled ? 'text-emerald-400 flex items-center gap-1' : 'text-slate-500 flex items-center gap-1'}>
                    {isInstalled ? <CheckCircle2 className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
                    {isInstalled ? 'Verified & Available' : 'Native dnspython Fallback'}
                  </span>
                  <span className="text-slate-500">{tool?.license || 'MIT'}</span>
                </div>
              </div>
            );
          })()}

          {/* 4. ProjectDiscovery HTTPx */}
          {(() => {
            const tool = getToolInfo('httpx');
            const isInstalled = tool?.is_installed ?? true;
            return (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-3 shadow-sm">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="text-[10px] font-mono font-bold text-sky-400 uppercase tracking-wider block">
                        Engine 04 &bull; Web Probing
                      </span>
                      <h3 className="text-sm font-bold text-slate-100 mt-0.5">ProjectDiscovery HTTPx</h3>
                    </div>
                    <span className={`text-[9px] font-mono font-bold px-2 py-0.5 rounded ${
                      isInstalled
                        ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                        : 'bg-slate-950 text-slate-400 border border-slate-800'
                    }`}>
                      {isInstalled ? (tool?.installed_version ? `v${tool.installed_version}` : 'READY') : 'UNAVAILABLE'}
                    </span>
                  </div>

                  <p className="text-[11px] text-slate-300 leading-relaxed">
                    Fast HTTP probing engine that verifies host liveness, extracts TLS certificate details, and fingerprints technology stacks.
                  </p>

                  {tool?.capabilities && tool.capabilities.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {tool.capabilities.slice(0, 3).map((cap) => (
                        <span key={cap} className="text-[9px] font-mono bg-slate-950 text-slate-400 border border-slate-800 px-1.5 py-0.5 rounded">
                          {cap.replace(/_/g, ' ')}
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="space-y-1.5 text-[11px] pt-1 border-t border-slate-800 font-mono">
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Workflow Stage</span>
                      <span className="text-slate-300 font-sans">Phase 3 &bull; Web Service Identification &amp; Probing</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Contributed Results</span>
                      <span className="text-slate-300 font-sans">Liveness status, response codes, server tech, page titles, TLS SANs</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Important Limitations</span>
                      <span className="text-amber-400/90 font-sans">Performs shallow probing; does not deeply spider JavaScript bundles</span>
                    </div>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-[10px] font-mono">
                  <span className={isInstalled ? 'text-emerald-400 flex items-center gap-1' : 'text-slate-500 flex items-center gap-1'}>
                    {isInstalled ? <CheckCircle2 className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
                    {isInstalled ? 'Verified & Available' : 'Native HTTP Probe Active'}
                  </span>
                  <span className="text-slate-500">{tool?.license || 'MIT'}</span>
                </div>
              </div>
            );
          })()}

          {/* 5. ProjectDiscovery Katana */}
          {(() => {
            const tool = getToolInfo('katana');
            const isInstalled = tool?.is_installed ?? true;
            return (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-3 shadow-sm">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="text-[10px] font-mono font-bold text-sky-400 uppercase tracking-wider block">
                        Engine 05 &bull; Crawler &amp; Spider
                      </span>
                      <h3 className="text-sm font-bold text-slate-100 mt-0.5">ProjectDiscovery Katana</h3>
                    </div>
                    <span className={`text-[9px] font-mono font-bold px-2 py-0.5 rounded ${
                      isInstalled
                        ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                        : 'bg-slate-950 text-slate-400 border border-slate-800'
                    }`}>
                      {isInstalled ? (tool?.installed_version ? `v${tool.installed_version}` : 'READY') : 'UNAVAILABLE'}
                    </span>
                  </div>

                  <p className="text-[11px] text-slate-300 leading-relaxed">
                    Next-generation web crawler that parses HTML, mines JavaScript bundles for endpoints, and maps web application surfaces.
                  </p>

                  {tool?.capabilities && tool.capabilities.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {tool.capabilities.slice(0, 3).map((cap) => (
                        <span key={cap} className="text-[9px] font-mono bg-slate-950 text-slate-400 border border-slate-800 px-1.5 py-0.5 rounded">
                          {cap.replace(/_/g, ' ')}
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="space-y-1.5 text-[11px] pt-1 border-t border-slate-800 font-mono">
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Workflow Stage</span>
                      <span className="text-slate-300 font-sans">Phase 3 &bull; Web Surface &amp; Route Discovery</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Contributed Results</span>
                      <span className="text-slate-300 font-sans">Discovered endpoints, API routes, query parameters, hidden script paths</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Important Limitations</span>
                      <span className="text-amber-400/90 font-sans">Read-only mode enforced; automated form submission is disabled</span>
                    </div>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-[10px] font-mono">
                  <span className={isInstalled ? 'text-emerald-400 flex items-center gap-1' : 'text-slate-500 flex items-center gap-1'}>
                    {isInstalled ? <CheckCircle2 className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
                    {isInstalled ? 'Verified & Available' : 'Native Crawler Active'}
                  </span>
                  <span className="text-slate-500">{tool?.license || 'MIT'}</span>
                </div>
              </div>
            );
          })()}

          {/* 6. ProjectDiscovery Nuclei */}
          {(() => {
            const tool = getToolInfo('nuclei');
            const isInstalled = tool?.is_installed ?? true;
            return (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-3 shadow-sm">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="text-[10px] font-mono font-bold text-amber-400 uppercase tracking-wider block">
                        Engine 06 &bull; Vulnerability Scanner
                      </span>
                      <h3 className="text-sm font-bold text-slate-100 mt-0.5">ProjectDiscovery Nuclei</h3>
                    </div>
                    <span className={`text-[9px] font-mono font-bold px-2 py-0.5 rounded ${
                      isInstalled
                        ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                        : 'bg-slate-950 text-slate-400 border border-slate-800'
                    }`}>
                      {isInstalled ? (tool?.installed_version ? `v${tool.installed_version}` : 'READY') : 'UNAVAILABLE'}
                    </span>
                  </div>

                  <p className="text-[11px] text-slate-300 leading-relaxed">
                    YAML-template-based vulnerability scanner for documented CVEs, security misconfigurations, and technology-specific flaws.
                  </p>

                  {tool?.capabilities && tool.capabilities.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {tool.capabilities.slice(0, 3).map((cap) => (
                        <span key={cap} className="text-[9px] font-mono bg-slate-950 text-slate-400 border border-slate-800 px-1.5 py-0.5 rounded">
                          {cap.replace(/_/g, ' ')}
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="space-y-1.5 text-[11px] pt-1 border-t border-slate-800 font-mono">
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Workflow Stage</span>
                      <span className="text-slate-300 font-sans">Phase 4 &bull; Vulnerability Assessment &amp; Misconfigurations</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Contributed Results</span>
                      <span className="text-slate-300 font-sans">Verified vulnerability findings, config flaws, exposed panels</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Important Limitations</span>
                      <span className="text-amber-400/90 font-sans">OAST disabled (-no-interactsh); safe allowlist only; DoS/brute excluded</span>
                    </div>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-[10px] font-mono">
                  <span className={isInstalled ? 'text-emerald-400 flex items-center gap-1' : 'text-slate-500 flex items-center gap-1'}>
                    {isInstalled ? <CheckCircle2 className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
                    {isInstalled ? 'Verified & Available' : 'Native Analyzers Active'}
                  </span>
                  <span className="text-slate-500">{tool?.license || 'MIT'}</span>
                </div>
              </div>
            );
          })()}

          {/* 7. ProjectDiscovery Naabu */}
          {(() => {
            const tool = getToolInfo('naabu');
            const isInstalled = tool?.is_installed ?? true;
            return (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-3 shadow-sm">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="text-[10px] font-mono font-bold text-cyan-400 uppercase tracking-wider block">
                        Engine 07 &bull; Port Discovery
                      </span>
                      <h3 className="text-sm font-bold text-slate-100 mt-0.5">ProjectDiscovery Naabu</h3>
                    </div>
                    <span className={`text-[9px] font-mono font-bold px-2 py-0.5 rounded ${
                      isInstalled
                        ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                        : 'bg-slate-950 text-slate-400 border border-slate-800'
                    }`}>
                      {isInstalled ? (tool?.installed_version ? `v${tool.installed_version}` : 'READY') : 'UNAVAILABLE'}
                    </span>
                  </div>

                  <p className="text-[11px] text-slate-300 leading-relaxed">
                    Fast and lightweight port discovery engine configured for safe unprivileged TCP connect scanning within authorized bounds.
                  </p>

                  {tool?.capabilities && tool.capabilities.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {tool.capabilities.slice(0, 3).map((cap) => (
                        <span key={cap} className="text-[9px] font-mono bg-slate-950 text-slate-400 border border-slate-800 px-1.5 py-0.5 rounded">
                          {cap.replace(/_/g, ' ')}
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="space-y-1.5 text-[11px] pt-1 border-t border-slate-800 font-mono">
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Workflow Stage</span>
                      <span className="text-slate-300 font-sans">Phase 2 / Phase 3 &bull; Network Surface Discovery</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Contributed Results</span>
                      <span className="text-slate-300 font-sans">Open TCP ports verified against authorized port whitelist</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Important Limitations</span>
                      <span className="text-amber-400/90 font-sans">Unprivileged TCP mode (-sT); restricted strictly to target-allowed ports</span>
                    </div>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-[10px] font-mono">
                  <span className={isInstalled ? 'text-emerald-400 flex items-center gap-1' : 'text-slate-500 flex items-center gap-1'}>
                    {isInstalled ? <CheckCircle2 className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
                    {isInstalled ? 'Verified & Available' : 'Native Socket Fallback'}
                  </span>
                  <span className="text-slate-500">{tool?.license || 'MIT'}</span>
                </div>
              </div>
            );
          })()}

          {/* 8. Nmap */}
          {(() => {
            const tool = getToolInfo('nmap');
            const isInstalled = tool?.is_installed ?? true;
            return (
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-3 shadow-sm">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="text-[10px] font-mono font-bold text-cyan-400 uppercase tracking-wider block">
                        Engine 08 &bull; Service Discovery
                      </span>
                      <h3 className="text-sm font-bold text-slate-100 mt-0.5">Nmap Security Scanner</h3>
                    </div>
                    <span className={`text-[9px] font-mono font-bold px-2 py-0.5 rounded ${
                      isInstalled
                        ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                        : 'bg-slate-950 text-slate-400 border border-slate-800'
                    }`}>
                      {isInstalled ? (tool?.installed_version ? `v${tool.installed_version}` : 'READY') : 'UNAVAILABLE'}
                    </span>
                  </div>

                  <p className="text-[11px] text-slate-300 leading-relaxed">
                    Network service discovery and banner verification engine for identifying service protocols and listening versions.
                  </p>

                  {tool?.capabilities && tool.capabilities.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {tool.capabilities.slice(0, 3).map((cap) => (
                        <span key={cap} className="text-[9px] font-mono bg-slate-950 text-slate-400 border border-slate-800 px-1.5 py-0.5 rounded">
                          {cap.replace(/_/g, ' ')}
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="space-y-1.5 text-[11px] pt-1 border-t border-slate-800 font-mono">
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Workflow Stage</span>
                      <span className="text-slate-300 font-sans">Phase 3 &bull; Deep Service &amp; Protocol Verification</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Contributed Results</span>
                      <span className="text-slate-300 font-sans">Accurate service banners, protocol confirmation, transport security</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Important Limitations</span>
                      <span className="text-amber-400/90 font-sans">Executed in unprivileged TCP connect mode (-sT); no destructive NSE scripts</span>
                    </div>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-[10px] font-mono">
                  <span className={isInstalled ? 'text-emerald-400 flex items-center gap-1' : 'text-slate-500 flex items-center gap-1'}>
                    {isInstalled ? <CheckCircle2 className="w-3.5 h-3.5" /> : <AlertTriangle className="w-3.5 h-3.5" />}
                    {isInstalled ? 'Verified & Available' : 'Native Service Probing'}
                  </span>
                  <span className="text-slate-500">{tool?.license || 'NPSL'}</span>
                </div>
              </div>
            );
          })()}

          {/* 9. OWASP ZAP Core */}
          {(() => {
            const tool = getToolInfo('zap');
            const isInstalled = tool?.is_installed ?? false;
            return (
              <div className="bg-slate-900 border border-slate-800/80 rounded-xl p-4 flex flex-col justify-between space-y-3 shadow-sm bg-slate-950/40">
                <div className="space-y-2.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <span className="text-[10px] font-mono font-bold text-slate-400 uppercase tracking-wider block">
                        Engine 09 &bull; Optional Integration
                      </span>
                      <h3 className="text-sm font-bold text-slate-200 mt-0.5">OWASP ZAP Core</h3>
                    </div>
                    <span className="text-[9px] font-mono font-bold px-2 py-0.5 rounded bg-slate-900 text-slate-400 border border-slate-700">
                      OPTIONAL / STANDBY
                    </span>
                  </div>

                  <p className="text-[11px] text-slate-400 leading-relaxed">
                    Optional dynamic application security testing (DAST) proxy and passive web scanner integration.
                  </p>

                  {tool?.capabilities && tool.capabilities.length > 0 && (
                    <div className="flex flex-wrap gap-1">
                      {tool.capabilities.slice(0, 3).map((cap) => (
                        <span key={cap} className="text-[9px] font-mono bg-slate-950 text-slate-400 border border-slate-800 px-1.5 py-0.5 rounded">
                          {cap.replace(/_/g, ' ')}
                        </span>
                      ))}
                    </div>
                  )}

                  <div className="space-y-1.5 text-[11px] pt-1 border-t border-slate-800 font-mono">
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Workflow Stage</span>
                      <span className="text-slate-400 font-sans">Optional Extended Web Application Analysis</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Contributed Results</span>
                      <span className="text-slate-400 font-sans">Proxy-based passive traffic inspection and deep route analysis</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block text-[10px] uppercase">Important Limitations</span>
                      <span className="text-amber-400/90 font-sans">Requires external JRE 11+ runtime; fully covered by Native Core when absent</span>
                    </div>
                  </div>
                </div>

                <div className="pt-2 border-t border-slate-800 flex items-center justify-between text-[10px] font-mono">
                  <span className="text-slate-500 flex items-center gap-1">
                    &bull; Clean Standby &bull; Native Core Active
                  </span>
                  <div className="flex items-center gap-2.5">
                    <button
                      onClick={() => handlePreviewTool('zap')}
                      className="text-cyan-400 hover:text-cyan-300 font-sans font-semibold hover:underline flex items-center gap-1 cursor-pointer"
                    >
                      <Download className="w-3 h-3" />
                      <span>Install Preview</span>
                    </button>
                    <span className="text-slate-500">{tool?.license || 'Apache 2.0'}</span>
                  </div>
                </div>
              </div>
            );
          })()}
        </div>
      </section>

      {/* SECTION C: Reconnaissance and Asset Discovery */}
      <section id="recon" className="space-y-4 pt-2">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800">
          <h2 className="text-sm font-mono uppercase font-bold text-slate-200 tracking-wider flex items-center gap-2">
            <Globe className="w-4 h-4 text-emerald-400" />
            Section C &bull; Reconnaissance and Asset Discovery
          </h2>
          <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/60 border border-emerald-800 px-2 py-0.5 rounded">
            Asset Inventory
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-bold text-slate-100 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-emerald-400" />
              Authoritative DNS &amp; Mail Defense Auditing
            </h3>
            <p className="text-slate-400 leading-relaxed text-[11px]">
              BountyPilot queries configured DNS nameservers for canonical resource records: <code>A</code> (IPv4), <code>AAAA</code> (IPv6), <code>CNAME</code> (aliases), <code>MX</code> (mail routing), <code>TXT</code> (verification records), <code>NS</code> (authoritative delegators), and <code>PTR</code>.
            </p>
            <p className="text-slate-400 leading-relaxed text-[11px]">
              SPF (Sender Policy Framework) and DMARC (Domain-based Message Authentication, Reporting, and Conformance) records are parsed to evaluate email spoofing resilience and alignment policies (<code>p=reject</code> vs <code>p=none</code>).
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-bold text-slate-100 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-cyan-400" />
              Subdomain Discovery &amp; Wildcard Filtering
            </h3>
            <p className="text-slate-400 leading-relaxed text-[11px]">
              Passive subdomain discovery discovers candidate hostnames without interacting with target web servers. DNSx performs high-throughput validation to eliminate stale records.
            </p>
            <p className="text-slate-400 leading-relaxed text-[11px]">
              Wildcard DNS resolution is identified automatically by querying synthetic, randomized subdomains (e.g., <code>rand123xyz.target.com</code>). If wildcards are present, DNSx suppresses false-positive resolutions to maintain an accurate inventory.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-bold text-slate-100 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-sky-400" />
              TLS Certificate Chain Inspection
            </h3>
            <p className="text-slate-400 leading-relaxed text-[11px]">
              The native engine establishes safe TLS handshakes with in-scope endpoints, retrieving the complete X.509 certificate chain.
            </p>
            <p className="text-slate-400 leading-relaxed text-[11px]">
              Subject Alternative Names (SANs) are extracted to identify additional authorized target domain aliases. Validity windows, signature algorithms (e.g., SHA-256 with RSA/ECDSA), and certificate authority trust are verified.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-bold text-slate-100 flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 text-amber-400" />
              Authorized Port Discovery
            </h3>
            <p className="text-slate-400 leading-relaxed text-[11px]">
              Naabu verifies open TCP ports strictly within operator-defined boundary whitelists (e.g., 80, 443, 8080, 8443).
            </p>
            <p className="text-slate-400 leading-relaxed text-[11px]">
              To guarantee stability and avoid requiring administrative driver privileges on the host system, port discovery runs in unprivileged TCP connect mode (<code>-sT</code>). Non-permitted ports are dropped before connection attempts.
            </p>
          </div>
        </div>
      </section>

      {/* SECTION D: Web and API Discovery */}
      <section id="discovery" className="space-y-4 pt-2">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800">
          <h2 className="text-sm font-mono uppercase font-bold text-slate-200 tracking-wider flex items-center gap-2">
            <Search className="w-4 h-4 text-cyan-400" />
            Section D &bull; Web and API Discovery
          </h2>
          <span className="text-[10px] font-mono text-cyan-400 bg-cyan-950/60 border border-cyan-800 px-2 py-0.5 rounded">
            Route Surface
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <div className="text-[10px] font-mono font-bold text-emerald-400 uppercase">Bounded Web Crawling</div>
            <h3 className="text-xs font-bold text-slate-100">Polite Anchor &amp; Form Extraction</h3>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Crawlers parse HTML response bodies to extract same-origin links (<code>&lt;a href&gt;</code>), form action destinations, and script sources. Crawling depth is bounded by operator limits (0 to 5 levels) with an absolute page ceiling (5 to 150 pages) to prevent infinite loops.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <div className="text-[10px] font-mono font-bold text-cyan-400 uppercase">JavaScript Mining</div>
            <h3 className="text-xs font-bold text-slate-100">Client Script Route Extraction</h3>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Katana and the native engine scan client-side JavaScript bundles using specialized regex patterns. Discovers unlinked REST API paths (e.g., <code>/api/v1/users</code>), URL query parameters, GraphQL endpoints, and external integration webhooks.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <div className="text-[10px] font-mono font-bold text-purple-400 uppercase">API &amp; Schema Ingestion</div>
            <h3 className="text-xs font-bold text-slate-100">OpenAPI &amp; Swagger Parsing</h3>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Automatically checks for standard schema endpoints (<code>/openapi.json</code>, <code>/swagger.json</code>). Researchers can also import OpenAPI specifications directly in the Route Explorer to immediately populate the target inventory with all documented routes and HTTP methods.
            </p>
          </div>
        </div>
      </section>

      {/* SECTION E: Vulnerability Assessment */}
      <section id="vulnerability" className="space-y-4 pt-2">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800">
          <h2 className="text-sm font-mono uppercase font-bold text-slate-200 tracking-wider flex items-center gap-2">
            <Zap className="w-4 h-4 text-amber-400" />
            Section E &bull; Vulnerability Assessment &amp; Misconfiguration Checks
          </h2>
          <span className="text-[10px] font-mono text-amber-400 bg-amber-950/60 border border-amber-800 px-2 py-0.5 rounded">
            24 WSTG Analyzers
          </span>
        </div>

        <p className="text-xs text-slate-300 leading-relaxed">
          BountyPilot’s vulnerability assessment engine evaluates discovered endpoints against 24 targeted analyzers aligned with WSTG v4.2. All checks are executed without modifying application state:
        </p>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
            <div className="font-bold text-slate-100 flex items-center justify-between">
              <span>Security Header Compliance</span>
              <span className="text-[10px] font-mono text-emerald-400">WSTG-CONF-07</span>
            </div>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Audits <code>Content-Security-Policy</code> (missing or permissive directives like <code>unsafe-inline</code>), <code>Strict-Transport-Security</code> (HSTS max-age and preload), <code>X-Frame-Options</code> clickjacking defenses, <code>X-Content-Type-Options: nosniff</code>, and <code>Referrer-Policy</code>.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
            <div className="font-bold text-slate-100 flex items-center justify-between">
              <span>Cookie Security Posture</span>
              <span className="text-[10px] font-mono text-emerald-400">WSTG-SESS-02</span>
            </div>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Classifies cookies into authentication/session tokens vs. UI preference cookies (such as <code>language=en</code>). Flags missing <code>HttpOnly</code>, missing <code>Secure</code> flags over HTTPS, and lax or missing <code>SameSite</code> protections on session identifiers.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
            <div className="font-bold text-slate-100 flex items-center justify-between">
              <span>CORS Misconfiguration Analysis</span>
              <span className="text-[10px] font-mono text-cyan-400">WSTG-CONF-08</span>
            </div>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Evaluates <code>Access-Control-Allow-Origin</code> and <code>Access-Control-Allow-Credentials</code> together. Identifies reflected origins, null origins, and conflicting wildcard configurations, noting that modern web browsers reject wildcard origins when credentials mode is enabled.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
            <div className="font-bold text-slate-100 flex items-center justify-between">
              <span>Cache-Control on Sensitive Endpoints</span>
              <span className="text-[10px] font-mono text-cyan-400">WSTG-CONF-06</span>
            </div>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Checks whether sensitive routes (e.g. <code>/api/user</code>, <code>/account</code>, <code>/admin</code>) enforce <code>no-store</code> or <code>no-cache</code> directives, preventing shared proxy caching and browser history exposure of sensitive records.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
            <div className="font-bold text-slate-100 flex items-center justify-between">
              <span>Sensitive File Probing &amp; 404 Rejection</span>
              <span className="text-[10px] font-mono text-amber-400">WSTG-CONF-05</span>
            </div>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Safely probes for exposed version control systems (<code>.git/config</code>), environment files (<code>.env</code>), backup files (<code>.bak</code>), and internal configurations. Endpoints returning HTTP 404 or 410 are strictly rejected and never flagged as exposures.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
            <div className="font-bold text-slate-100 flex items-center justify-between">
              <span>Directory Listing &amp; Cleartext Logins</span>
              <span className="text-[10px] font-mono text-amber-400">WSTG-INFO-04</span>
            </div>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Detects enabled web server index directory listings exposing filesystems. Audits login forms and password fields submitted over cleartext HTTP without TLS encapsulation, preventing credential interception.
            </p>
          </div>
        </div>
      </section>

      {/* SECTION F: Finding Validation and Evidence */}
      <section id="validation" className="space-y-4 pt-2">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800">
          <h2 className="text-sm font-mono uppercase font-bold text-slate-200 tracking-wider flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
            Section F &bull; Finding Validation, Correlation &amp; Evidence
          </h2>
          <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/60 border border-emerald-800 px-2 py-0.5 rounded">
            Audit Quality
          </span>
        </div>

        <div className="space-y-3 text-xs text-slate-300">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-bold text-slate-100 flex items-center gap-2">
              <Layers className="w-4 h-4 text-emerald-400" />
              Root-Cause Grouping &amp; Finding Deduplication
            </h3>
            <p className="text-slate-400 leading-relaxed text-[11px]">
              Security assessments often trigger multiple distinct rules that describe the same underlying root cause (for example, <code>FORM_PASSWORD_OVER_HTTP</code> and <code>AUTH_CLEARTEXT_LOGIN_FORM</code>). Rather than inflating vulnerability counts or arbitrarily deleting findings, BountyPilot links related observations under an umbrella <strong>Root Cause ID</strong> (e.g. <code>RC-CLEARTEXT-LOGIN-FORM</code>, <code>RC-DEFENSIVE-HEADERS</code>, <code>RC-COOKIE-FLAGS-language</code>).
            </p>
            <p className="text-slate-400 leading-relaxed text-[11px]">
              Each group designates a <strong>Primary Finding</strong> (the main actionable remediation) alongside <strong>Supporting Observations</strong>. This ensures consistent severity metrics across the Dashboard, API, and PDF reports while preserving full technical audit evidence.
            </p>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1">
              <span className="font-bold text-emerald-400 font-mono text-[11px] block">1. 404 Endpoint Rejection</span>
              <p className="text-[10px] text-slate-400 leading-relaxed">
                An endpoint returning HTTP 404 or 410 is strictly rejected as an affected URL. Missing resources are never reported as confirmed exposures or vulnerable surfaces.
              </p>
            </div>

            <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1">
              <span className="font-bold text-cyan-400 font-mono text-[11px] block">2. Environment-Aware Severity</span>
              <p className="text-[10px] text-slate-400 leading-relaxed">
                Cleartext HTTP transport on local development loopback addresses (127.0.0.1, localhost) is calibrated to Low severity with clear explanations that loopback traffic does not traverse untrusted public networks.
              </p>
            </div>

            <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1">
              <span className="font-bold text-amber-400 font-mono text-[11px] block">3. Automated Secret Redaction</span>
              <p className="text-[10px] text-slate-400 leading-relaxed">
                Authorization bearer tokens, passwords, cookies, and sensitive headers matching security patterns are masked with <code>[REDACTED]</code> prior to database storage or export.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION G: Retesting and Reporting */}
      <section id="retesting" className="space-y-4 pt-2">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800">
          <h2 className="text-sm font-mono uppercase font-bold text-slate-200 tracking-wider flex items-center gap-2">
            <FileText className="w-4 h-4 text-emerald-400" />
            Section G &bull; Retesting and Multi-Format Reporting
          </h2>
          <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/60 border border-emerald-800 px-2 py-0.5 rounded">
            Remediation Loop
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-bold text-slate-100 flex items-center gap-2">
              <RotateCcw className="w-4 h-4 text-emerald-400" />
              Targeted Retesting &amp; Evidence Diffing
            </h3>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Remediation verification does not require re-crawling or rescanning entire target architectures. Researchers initiate a targeted retest for any specific finding. BountyPilot dispatches a single guarded request against the affected endpoint, re-evaluates the vulnerability rule, and presents a side-by-side evidence diff.
            </p>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              If the security header or fix is detected, the status transitions to <strong>Resolved</strong> with timestamped verification. If the weakness persists, detailed status notes are recorded.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-bold text-slate-100 flex items-center gap-2">
              <FileText className="w-4 h-4 text-cyan-400" />
              Audit-Ready Report Generation
            </h3>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              BountyPilot generates consistent, professional documentation across four standardized formats:
            </p>
            <ul className="text-[11px] text-slate-400 space-y-1 list-disc list-inside">
              <li><strong>Executive &amp; Technical PDF Reports:</strong> Professional multi-page documents generated with ReportLab, featuring executive summaries, root cause correlation, evidence logs, and remediation guidance.</li>
              <li><strong>Bug Bounty Markdown Reports:</strong> HackerOne and GitHub issue compatible formats containing full reproduction curl commands.</li>
              <li><strong>Machine-Readable JSON:</strong> Complete structured export with CWE taxonomy mappings and heuristic scores.</li>
              <li><strong>Responsive HTML Reports:</strong> Standalone browser-friendly deliverables.</li>
            </ul>
          </div>
        </div>
      </section>

      {/* SECTION H: Privacy, Authorization and Safety */}
      <section id="safety" className="space-y-4 pt-2">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800">
          <h2 className="text-sm font-mono uppercase font-bold text-slate-200 tracking-wider flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            Section H &bull; Privacy, Authorization and Safety
          </h2>
          <span className="text-[10px] font-mono text-rose-400 bg-rose-950/60 border border-rose-800 px-2 py-0.5 rounded">
            Zero Unauthorized Traffic
          </span>
        </div>

        {/* ScopeGuard Safeguards */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 text-xs text-slate-300">
          <h3 className="font-bold text-slate-100 text-xs font-mono uppercase tracking-wider flex items-center gap-2">
            <Lock className="w-4 h-4 text-emerald-400" />
            ScopeGuard Defensive Invariants
          </h3>

          <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-4 gap-3 text-[11px]">
            <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
              <span className="font-bold text-emerald-400 block font-mono">Explicit Operator Consent</span>
              <p className="text-slate-400 text-[10px]">No packets are dispatched without a recorded authorization assertion.</p>
            </div>
            <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
              <span className="font-bold text-red-400 block font-mono">Cloud Metadata Blocked</span>
              <p className="text-slate-400 text-[10px]">169.254.169.254 and cloud provider metadata IPs are unconditionally dropped.</p>
            </div>
            <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
              <span className="font-bold text-cyan-400 block font-mono">Private Network Gated</span>
              <p className="text-slate-400 text-[10px]">RFC 1918 subnets require explicit Local Lab Mode authorization to access.</p>
            </div>
            <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
              <span className="font-bold text-amber-400 block font-mono">Safe HTTP Verbs Only</span>
              <p className="text-slate-400 text-[10px]">Strictly restricted to GET, HEAD, and OPTIONS. No destructive write requests.</p>
            </div>
          </div>
        </div>

        {/* Operational Privacy & OSINT Disclosure */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 text-xs">
          <div className="flex items-center gap-2 text-amber-400 font-semibold text-xs">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            <span>Operational Privacy Notice: Passive Reconnaissance &amp; Third-Party Transmission</span>
          </div>

          <p className="text-slate-300 leading-relaxed text-[11px]">
            Passive reconnaissance techniques query public Internet data providers rather than sending traffic directly to the target host. Researchers should understand what information leaves the local machine and choose the appropriate privacy mode for their assessment:
          </p>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-bold text-slate-100 font-mono text-xs">All OSINT Sources Mode</span>
                <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-blue-950 text-blue-300 border border-blue-800 font-bold">
                  BROAD
                </span>
              </div>
              <p className="text-slate-400 text-[11px] leading-relaxed">
                Queries external public threat intelligence providers (such as AlienVault, Shodan, VirusTotal, Censys, and crt.sh).
              </p>
              <div className="text-[10px] text-slate-500 pt-1 border-t border-slate-800 font-mono">
                <strong className="text-slate-300">Data Transmitted:</strong> Target apex domain name is sent to external API endpoints. No payloads or credentials.
              </div>
            </div>

            <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-bold text-cyan-300 font-mono text-xs">Certificate Transparency Mode</span>
                <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800 font-bold">
                  RESTRICTED
                </span>
              </div>
              <p className="text-slate-400 text-[11px] leading-relaxed">
                Restricts external queries strictly to append-only public Certificate Transparency logs (crt.sh).
              </p>
              <div className="text-[10px] text-slate-500 pt-1 border-t border-slate-800 font-mono">
                <strong className="text-slate-300">Privacy Notice:</strong> CT queries are NOT completely private. Search requests are visible over HTTPS and logged by public CT monitor operators.
              </div>
            </div>

            <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-2">
              <div className="flex items-center justify-between">
                <span className="font-bold text-emerald-300 font-mono text-xs">Native Engine Fallback Mode</span>
                <span className="text-[9px] font-mono px-1.5 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800 font-bold">
                  ISOLATED
                </span>
              </div>
              <p className="text-slate-400 text-[11px] leading-relaxed">
                Zero third-party API queries. Operates exclusively via local authoritative DNS queries and direct TLS connections to target infrastructure.
              </p>
              <div className="text-[10px] text-slate-500 pt-1 border-t border-slate-800 font-mono">
                <strong className="text-slate-300">Data Transmitted:</strong> Nothing is transmitted to external providers. Recommended for confidential engagements.
              </div>
            </div>
          </div>

          {/* Privacy Data Transmission Breakdown Table */}
          <div className="pt-2">
            <h4 className="text-[11px] font-mono uppercase font-bold text-slate-300 mb-2">
              Data Transmission Breakdown by Assessment Operation
            </h4>
            <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950">
              <table className="w-full text-[11px] text-left">
                <thead className="bg-slate-900/80 text-slate-400 font-mono text-[10px] uppercase border-b border-slate-800">
                  <tr>
                    <th className="py-2.5 px-3">Operation</th>
                    <th className="py-2.5 px-3">Information Sent Outside Local Machine</th>
                    <th className="py-2.5 px-3">External Recipients</th>
                    <th className="py-2.5 px-3">Can Run 100% Locally?</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 text-slate-300">
                  <tr>
                    <td className="py-2.5 px-3 font-semibold text-slate-200">Passive Subdomain Recon</td>
                    <td className="py-2.5 px-3 text-slate-400">Target apex domain name only</td>
                    <td className="py-2.5 px-3 text-slate-400">crt.sh, public OSINT providers</td>
                    <td className="py-2.5 px-3 text-emerald-400 font-mono font-bold">Yes (Native Fallback)</td>
                  </tr>
                  <tr>
                    <td className="py-2.5 px-3 font-semibold text-slate-200">DNS Resolution &amp; Wildcards</td>
                    <td className="py-2.5 px-3 text-slate-400">DNS query hostname</td>
                    <td className="py-2.5 px-3 text-slate-400">Target authoritative / configured DNS resolvers</td>
                    <td className="py-2.5 px-3 text-emerald-400 font-mono font-bold">Yes (Local Resolver)</td>
                  </tr>
                  <tr>
                    <td className="py-2.5 px-3 font-semibold text-slate-200">Web Crawling &amp; Route Discovery</td>
                    <td className="py-2.5 px-3 text-slate-400">Standard HTTP GET request headers</td>
                    <td className="py-2.5 px-3 text-slate-400">Target authorized server only</td>
                    <td className="py-2.5 px-3 text-emerald-400 font-mono font-bold">Yes (Direct to Target)</td>
                  </tr>
                  <tr>
                    <td className="py-2.5 px-3 font-semibold text-slate-200">WSTG Vulnerability Analyzers</td>
                    <td className="py-2.5 px-3 text-slate-400">Target endpoint URLs and test headers</td>
                    <td className="py-2.5 px-3 text-slate-400">Target authorized server only</td>
                    <td className="py-2.5 px-3 text-emerald-400 font-mono font-bold">Yes (Direct to Target)</td>
                  </tr>
                  <tr>
                    <td className="py-2.5 px-3 font-semibold text-slate-200">Local Lab / Docker Testing</td>
                    <td className="py-2.5 px-3 text-slate-400">None (traffic stays within loopback 127.0.0.1)</td>
                    <td className="py-2.5 px-3 text-slate-400">Local loopback socket only</td>
                    <td className="py-2.5 px-3 text-emerald-400 font-mono font-bold">Yes (Completely Offline)</td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION I: Assessment Limitations */}
      <section id="limitations" className="space-y-4 pt-2">
        <div className="flex items-center justify-between pb-2 border-b border-slate-800">
          <h2 className="text-sm font-mono uppercase font-bold text-slate-200 tracking-wider flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400" />
            Section I &bull; Assessment Limitations &amp; Researcher Guidance
          </h2>
          <span className="text-[10px] font-mono text-slate-400 bg-slate-900 border border-slate-700 px-2 py-0.5 rounded">
            Scope Boundaries
          </span>
        </div>

        <p className="text-xs text-slate-300 leading-relaxed">
          While BountyPilot automates high-fidelity reconnaissance, endpoint discovery, and defensive configuration analysis, automated tools have fundamental operational boundaries:
        </p>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-bold text-slate-100 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-amber-400" />
              Automated Scans vs. Business Logic Review
            </h3>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Automated analyzers evaluate observable technical misconfigurations (headers, cookies, CORS, sensitive paths). They cannot understand custom application business rules, multi-step transaction authorization bypasses, or horizontal privilege escalation across tenant roles. Human researcher review remains essential for logical flaws.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-bold text-slate-100 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-cyan-400" />
              Safe Read-Only Boundary Constraints
            </h3>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              To guarantee zero production disruption, BountyPilot does not perform destructive payloads, memory corruption fuzzing, or automated form data submission. Vulnerabilities that require deep state mutation or intrusive exploitation are intentionally out of scope.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-bold text-slate-100 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-sky-400" />
              Dynamic Single-Page Applications (SPAs)
            </h3>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Web applications heavily reliant on dynamic client-side JavaScript state machines or authenticated session flows may conceal routes that static spidering cannot discover. Researchers should use the Route Explorer’s OpenAPI import feature to supplement crawl coverage.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-2">
            <h3 className="font-bold text-slate-100 flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-rose-400" />
              Out-of-Scope Infrastructure Exclusion
            </h3>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              ScopeGuard rigorously excludes third-party identity providers (e.g., Google/GitHub OAuth), CDNs (Cloudflare, Akamai), and external payment gateways. Vulnerabilities located on third-party provider infrastructure must be reported through those vendors' dedicated bug bounty programs.
            </p>
          </div>
        </div>
      </section>

      {/* Modal: Tool Installation Preview (Dry-run review) */}
      {selectedToolPreview && (
        <ModalDialog
          isOpen={!!selectedToolPreview}
          onClose={() => setSelectedToolPreview(null)}
          title={`Toolchain Verification Preview: ${selectedToolPreview.display_name}`}
        >
          <div className="space-y-4 text-xs">
            <p className="text-slate-300">
              You are inspecting the managed release manifest for <strong>{selectedToolPreview.display_name}</strong>.
              BountyPilot pins official upstream releases, validates SHA-256 signatures, and targets installation strictly into{' '}
              <code>{selectedToolPreview.target_directory}</code> without modifying system PATH or requiring administrator privileges.
            </p>

            <div className="bg-slate-950 p-3.5 rounded-lg border border-slate-800 space-y-1.5 font-mono text-[11px] text-slate-300">
              <div>Version to Install: <span className="text-cyan-400">{selectedToolPreview.version_to_install}</span></div>
              <div>Official Source: <span className="text-slate-400 break-all">{selectedToolPreview.download_url}</span></div>
              <div>Official SHA-256: <span className="text-slate-400 break-all">{selectedToolPreview.expected_sha256}</span></div>
              <div>Target Executable: <span className="text-emerald-400">{selectedToolPreview.target_executable}</span></div>
              <div>License: <span className="text-slate-300">{selectedToolPreview.license}</span></div>
              {selectedToolPreview.dependencies?.length > 0 && (
                <div>Dependencies: <span className="text-amber-400">{selectedToolPreview.dependencies.join(', ')}</span></div>
              )}
            </div>

            <div className="p-3 bg-amber-950/40 border border-amber-800/60 rounded-lg text-amber-200 text-[11px]">
              <strong>Note:</strong> ZAP is an optional external tool requiring a Java Runtime Environment (JRE 11+). All required assessment checks are fully covered by BountyPilot&apos;s built-in Native Python Core.
            </div>

            <div className="flex justify-end pt-2">
              <button
                type="button"
                onClick={() => setSelectedToolPreview(null)}
                className="px-4 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs cursor-pointer font-medium"
              >
                Close Preview
              </button>
            </div>
          </div>
        </ModalDialog>
      )}
    </div>
  );
};
