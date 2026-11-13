import React from 'react';
import { BookOpen, ShieldCheck, CheckCircle2, AlertTriangle, Lock } from 'lucide-react';

export const MethodologyPage: React.FC = () => {
  return (
    <div className="w-full max-w-[1400px] mx-auto space-y-6">
      {/* Header */}
      <div className="pb-4 border-b border-slate-800">
        <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2.5">
          <BookOpen className="w-6 h-6 text-emerald-400" />
          <span>Assessment Methodology & Standards</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Defensive security assessment standards, OWASP Top 10 alignment, and responsible disclosure practices.
        </p>
      </div>

      {/* Philosophy Card */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
        <h2 className="text-sm font-bold text-slate-200 uppercase font-mono tracking-wider">
          Core Defensive Principles
        </h2>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs text-slate-300">
          <div className="bg-slate-950 p-3.5 rounded border border-slate-800 space-y-1.5">
            <div className="font-bold text-emerald-400 font-mono">1. Explicit Scope</div>
            <p className="text-slate-400 leading-relaxed">
              No network requests are ever dispatched without an explicit, recorded authorization assertion linking the tester to the target.
            </p>
          </div>

          <div className="bg-slate-950 p-3.5 rounded border border-slate-800 space-y-1.5">
            <div className="font-bold text-cyan-400 font-mono">2. Non-Destructive</div>
            <p className="text-slate-400 leading-relaxed">
              Assessments are strictly bounded to safe read operations (GET, HEAD, OPTIONS). No automated exploits, fuzzing, or fuzz bombs.
            </p>
          </div>

          <div className="bg-slate-950 p-3.5 rounded border border-slate-800 space-y-1.5">
            <div className="font-bold text-blue-400 font-mono">3. Verifiable Fixes</div>
            <p className="text-slate-400 leading-relaxed">
              Every weakness discovered can be independently retested to verify remediation before closing issues or publishing reports.
            </p>
          </div>
        </div>
      </div>

      {/* OWASP Mapping */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <h2 className="text-sm font-bold text-slate-200 uppercase font-mono tracking-wider">
          OWASP Top 10 Coverage
        </h2>

        <div className="space-y-3 text-xs font-mono">
          <div className="bg-slate-950 p-3.5 rounded border border-slate-800 space-y-1">
            <div className="flex items-center justify-between">
              <span className="text-emerald-400 font-bold">A01:2021 — Broken Access Control</span>
              <span className="text-slate-500">CWE-200, CWE-548</span>
            </div>
            <p className="text-slate-400 font-sans text-xs">
              Detects exposed directory listings, unrestricted HTTP verb permissions, and internal route disclosure.
            </p>
          </div>

          <div className="bg-slate-950 p-3.5 rounded border border-slate-800 space-y-1">
            <div className="flex items-center justify-between">
              <span className="text-emerald-400 font-bold">A02:2021 — Cryptographic Failures</span>
              <span className="text-slate-500">CWE-319, CWE-614</span>
            </div>
            <p className="text-slate-400 font-sans text-xs">
              Verifies TLS enforcement, HTTP Strict Transport Security (HSTS) headers, and Secure cookie flags over transport.
            </p>
          </div>

          <div className="bg-slate-950 p-3.5 rounded border border-slate-800 space-y-1">
            <div className="flex items-center justify-between">
              <span className="text-emerald-400 font-bold">A05:2021 — Security Misconfiguration</span>
              <span className="text-slate-500">CWE-16, CWE-1021, CWE-942</span>
            </div>
            <p className="text-slate-400 font-sans text-xs">
              Evaluates Content-Security-Policy (CSP), X-Frame-Options clickjacking defense, X-Content-Type-Options, Referrer-Policy, and permissive CORS origins.
            </p>
          </div>

          <div className="bg-slate-950 p-3.5 rounded border border-slate-800 space-y-1">
            <div className="flex items-center justify-between">
              <span className="text-emerald-400 font-bold">A07:2021 — Identification & Authentication Failures</span>
              <span className="text-slate-500">CWE-1004, CWE-1275</span>
            </div>
            <p className="text-slate-400 font-sans text-xs">
              Examines session cookies for missing HttpOnly flags, missing or lax SameSite attributes, and forms submitting passwords over plain HTTP.
            </p>
          </div>
        </div>
      </div>
    </div>
  );
};
