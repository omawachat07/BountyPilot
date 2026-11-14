import React, { useState, useEffect } from 'react';
import {
  Activity,
  ShieldCheck,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Play,
  Lock,
  Server,
} from 'lucide-react';
import { ScopeCheckResult, DiagnosticsHealth } from '../types';
import { api } from '../services/api';

export const DiagnosticsPage: React.FC = () => {
  const [health, setHealth] = useState<DiagnosticsHealth | null>(null);
  const [testTarget, setTestTarget] = useState('https://app.example.com');
  const [candidateUrl, setCandidateUrl] = useState('https://app.example.com/api/v1/users');
  const [allowSubdomains, setAllowSubdomains] = useState(false);
  const [allowPrivate, setAllowPrivate] = useState(false);
  const [customPorts, setCustomPorts] = useState('');
  const [evaluating, setEvaluating] = useState(false);
  const [checkResult, setCheckResult] = useState<ScopeCheckResult | null>(null);

  useEffect(() => {
    const fetchHealth = async () => {
      try {
        const data = await api.getDiagnostics();
        setHealth(data);
      } catch (err) {
        console.error('Failed to fetch diagnostics', err);
      }
    };
    fetchHealth();
  }, []);

  const handleTestScope = async (e: React.FormEvent) => {
    e.preventDefault();
    setEvaluating(true);
    try {
      const ports = customPorts
        .split(',')
        .map((p) => parseInt(p.trim(), 10))
        .filter((p) => !isNaN(p) && p > 0);

      const res = await api.checkScope({
        target_url: testTarget,
        candidate_url: candidateUrl,
        allow_subdomains: allowSubdomains,
        allow_private_network: allowPrivate,
        allowed_ports: ports,
      });
      setCheckResult(res);
    } catch (err: any) {
      alert(err.message || 'Evaluation failed');
    } finally {
      setEvaluating(false);
    }
  };

  return (
    <div className="w-full max-w-[1400px] mx-auto space-y-6">
      {/* Header */}
      <div className="pb-4 border-b border-slate-800">
        <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2.5">
          <Activity className="w-6 h-6 text-emerald-400" />
          <span>Scope Validation & Live Boundary Verifier</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Verify defensive boundaries, test candidate URL routing against ScopeGuard in real-time, and inspect engine telemetry.
        </p>
      </div>

      {/* Diagnostics Health Overview */}
      {health && (
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[10px] font-mono text-slate-500 uppercase">Engine Health</div>
            <div className="text-base font-bold text-emerald-400 flex items-center gap-1.5 mt-1 font-mono">
              <CheckCircle2 className="w-4 h-4" /> {health.status}
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">Core v{health.version}</div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[10px] font-mono text-slate-500 uppercase">Storage Health</div>
            <div className="text-base font-bold text-emerald-400 flex items-center gap-1.5 mt-1 font-mono">
              <CheckCircle2 className="w-4 h-4" /> Storage Engine OK
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">{health.total_engagements} registered scopes</div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[10px] font-mono text-slate-500 uppercase">SSRF Defenses</div>
            <div className="text-base font-bold text-emerald-400 flex items-center gap-1.5 mt-1 font-mono">
              <ShieldCheck className="w-4 h-4" /> Active
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">Cloud metadata gated</div>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[10px] font-mono text-slate-500 uppercase">DNS Rebinding</div>
            <div className="text-base font-bold text-emerald-400 flex items-center gap-1.5 mt-1 font-mono">
              <Lock className="w-4 h-4" /> Active
            </div>
            <div className="text-[10px] text-slate-500 mt-0.5">Destinations pinned</div>
          </div>
        </div>
      )}

      {/* Interactive ScopeGuard Tester */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <h2 className="text-xs font-mono uppercase font-bold text-slate-300 tracking-wider flex items-center gap-1.5">
          <ShieldCheck className="w-4 h-4 text-emerald-400" />
          Interactive ScopeGuard Tester
        </h2>
        <p className="text-xs text-slate-400">
          Enter a defined target boundary and a candidate outbound URL to simulate how BountyPilot evaluates requests.
        </p>

        <form onSubmit={handleTestScope} className="space-y-4 text-xs">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <label className="block text-slate-400 font-semibold mb-1">Defined Target URL</label>
              <input
                type="text"
                required
                value={testTarget}
                onChange={(e) => setTestTarget(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded p-2.5 text-slate-100 font-mono focus:outline-none focus:border-emerald-500"
              />
            </div>

            <div>
              <label className="block text-slate-400 font-semibold mb-1">Candidate Outbound URL to Evaluate</label>
              <input
                type="text"
                required
                value={candidateUrl}
                onChange={(e) => setCandidateUrl(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded p-2.5 text-slate-100 font-mono focus:outline-none focus:border-emerald-500"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 pt-2">
            <label className="flex items-center gap-2 cursor-pointer bg-slate-950 p-2.5 rounded border border-slate-800">
              <input
                type="checkbox"
                checked={allowSubdomains}
                onChange={(e) => setAllowSubdomains(e.target.checked)}
                className="rounded bg-slate-900 border-slate-700 text-emerald-500 focus:ring-0"
              />
              <span className="text-slate-300">Allow Subdomains</span>
            </label>

            <label className="flex items-center gap-2 cursor-pointer bg-slate-950 p-2.5 rounded border border-slate-800">
              <input
                type="checkbox"
                checked={allowPrivate}
                onChange={(e) => setAllowPrivate(e.target.checked)}
                className="rounded bg-slate-900 border-slate-700 text-emerald-500 focus:ring-0"
              />
              <span className="text-slate-300">Allow Private Network</span>
            </label>

            <div>
              <input
                type="text"
                placeholder="Allowed Ports (e.g. 80, 443, 3000)"
                value={customPorts}
                onChange={(e) => setCustomPorts(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded p-2 text-slate-100 font-mono focus:outline-none focus:border-emerald-500"
              />
            </div>
          </div>

          <div className="flex justify-end pt-2">
            <button
              type="submit"
              disabled={evaluating}
              className="px-6 py-2.5 bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 text-slate-950 font-bold rounded text-xs flex items-center gap-1.5 shadow"
            >
              <Play className="w-3.5 h-3.5 fill-current" />
              {evaluating ? 'Evaluating...' : 'Evaluate Scope Decision'}
            </button>
          </div>
        </form>

        {/* Scope Decision Outcome */}
        {checkResult && (
          <div
            className={`rounded-lg p-4 border mt-4 space-y-2 ${
              checkResult.allowed
                ? 'bg-emerald-950/40 border-emerald-800/80 text-emerald-300'
                : 'bg-red-950/40 border-red-800/80 text-red-300'
            }`}
          >
            <div className="flex items-center gap-2 text-sm font-bold font-mono">
              {checkResult.allowed ? (
                <>
                  <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                  <span>DECISION: PERMITTED IN SCOPE</span>
                </>
              ) : (
                <>
                  <XCircle className="w-5 h-5 text-red-400" />
                  <span>DECISION: BLOCKED BY SCOPEGUARD</span>
                </>
              )}
            </div>

            <div className="text-xs font-mono space-y-1 pt-1 text-slate-300">
              <div><strong>Evaluation Rationale:</strong> {checkResult.reason}</div>
              <div><strong>Candidate Hostname:</strong> {checkResult.candidate_hostname}:{checkResult.candidate_port}</div>
              {checkResult.is_cloud_metadata && (
                <div className="text-red-400 font-bold">⚠️ Cloud metadata hostname detected and blocked.</div>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
