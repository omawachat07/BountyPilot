import React, { useState } from 'react';
import {
  RotateCcw,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  PlaySquare,
  ShieldCheck,
  ArrowRight,
  Clock,
  Sparkles,
} from 'lucide-react';
import { Finding, Engagement, RetestResult } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { EvidenceDiff } from '../components/EvidenceDiff';
import { SelectMenu, SelectOption, Tooltip } from '../components/floating';
import { api } from '../services/api';

interface RetestPageProps {
  findings: Finding[];
  engagement: Engagement | null;
  selectedFinding: Finding | null;
  onRefresh: () => void;
  onNavigate: (view: string) => void;
}

export const RetestPage: React.FC<RetestPageProps> = ({
  findings,
  engagement,
  selectedFinding,
  onRefresh,
  onNavigate,
}) => {
  const [activeFindingId, setActiveFindingId] = useState<string>(
    selectedFinding?.finding_id || (findings.length > 0 ? findings[0].finding_id : '')
  );
  const [analystNote, setAnalystNote] = useState('');
  const [retesting, setRetesting] = useState(false);
  const [retestResult, setRetestResult] = useState<RetestResult | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const activeFinding = findings.find((f) => f.finding_id === activeFindingId);

  const findingOptions: SelectOption[] = findings.map((f) => ({
    value: f.finding_id,
    label: `${f.title} (${f.severity})`,
    description: `Rule: ${f.rule_id} • Status: ${f.status}`,
    badge: f.severity.toUpperCase(),
  }));

  const handleRetest = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeFindingId) return;
    setRetesting(true);
    setErrorMsg(null);
    setRetestResult(null);

    try {
      const result = await api.retestFinding(activeFindingId, analystNote);
      setRetestResult(result);
      onRefresh();
    } catch (err: any) {
      setErrorMsg(err.message || 'Retest execution failed');
    } finally {
      setRetesting(false);
    }
  };

  return (
    <div className="w-full max-w-[1600px] mx-auto space-y-6">
      {/* Header */}
      <div className="pb-4 border-b border-slate-800">
        <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2.5">
          <RotateCcw className="w-6 h-6 text-emerald-400" />
          <span>Retest Findings</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Perform targeted safe checks against specific finding endpoints to independently verify whether reported vulnerabilities persist or are resolved.
        </p>
      </div>

      {errorMsg && (
        <div className="p-3.5 bg-rose-950/80 border border-rose-800 text-xs text-rose-300 rounded-lg">
          {errorMsg}
        </div>
      )}

      {/* Retest Selection & Form */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 md:p-6 shadow-sm space-y-5">
        <h2 className="text-xs font-mono uppercase font-bold text-slate-300 tracking-wider">
          Target Finding Verification
        </h2>

        {findings.length === 0 ? (
          <div className="text-xs text-slate-500 italic py-6 text-center">
            No findings available to retest. Run an assessment scan against an authorized target first.
          </div>
        ) : (
          <form onSubmit={handleRetest} className="space-y-4">
            <div>
              <label className="block text-xs font-semibold text-slate-200 mb-1.5">
                Select Finding to Re-Evaluate
              </label>
              <SelectMenu
                options={findingOptions}
                value={activeFindingId}
                onChange={(val) => {
                  setActiveFindingId(val);
                  setRetestResult(null);
                }}
                placeholder="Choose finding to retest..."
                searchable={findingOptions.length > 3}
              />
            </div>

            {activeFinding && (
              <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-4 text-xs space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800/80 pb-2">
                  <div className="flex items-center gap-2">
                    <SeverityBadge severity={activeFinding.severity} size="sm" />
                    <span className="font-semibold text-slate-200">{activeFinding.title}</span>
                  </div>
                  <span className="font-mono text-cyan-400 text-[11px] bg-slate-900 px-2 py-0.5 rounded border border-slate-800">
                    {activeFinding.rule_id}
                  </span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] font-mono text-slate-400 pt-1">
                  <div>
                    Affected URL: <code className="text-slate-200">{activeFinding.affected_urls[0] || 'Target Root'}</code>
                  </div>
                  <div>
                    Current Status: <strong className="text-slate-200">{activeFinding.status}</strong>
                  </div>
                </div>
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-slate-200 mb-1">
                Analyst Remediation Note (Optional)
              </label>
              <input
                type="text"
                value={analystNote}
                onChange={(e) => setAnalystNote(e.target.value)}
                placeholder="e.g. Developer deployed CSP header and tightened frame-ancestors directive..."
                className="w-full px-3 py-2 text-xs bg-slate-950 border border-slate-700 rounded-lg text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <div className="flex items-center justify-between pt-2">
              <div className="text-[11px] text-slate-400 font-mono flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                Guarded single HTTP request within scope
              </div>

              <button
                type="submit"
                disabled={retesting || !activeFindingId}
                className="px-5 py-2.5 bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 disabled:opacity-40 text-slate-950 font-bold rounded-lg text-xs flex items-center gap-2 shadow-lg shadow-emerald-950/40 cursor-pointer"
              >
                <RotateCcw className={`w-4 h-4 ${retesting ? 'animate-spin' : ''}`} />
                <span>{retesting ? 'Executing Retest...' : 'Execute Targeted Retest'}</span>
              </button>
            </div>
          </form>
        )}
      </div>

      {/* Retest Result Card with Evidence Diff */}
      {retestResult && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 md:p-6 shadow-xl space-y-5 animate-in fade-in-0 duration-200">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <h3 className="text-xs font-mono uppercase font-bold text-slate-200 tracking-wider flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-cyan-400" />
              Retest Verification Telemetry
            </h3>

            {/* Outcome Badge */}
            {retestResult.outcome === 'RESOLVED' ? (
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-mono font-bold bg-emerald-950/70 border border-emerald-800 text-emerald-400">
                <CheckCircle2 className="w-4 h-4" /> REMEDIATION VERIFIED (RESOLVED)
              </span>
            ) : retestResult.outcome === 'PERSISTS' ? (
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-mono font-bold bg-rose-950/70 border border-rose-800 text-rose-400">
                <XCircle className="w-4 h-4" /> VULNERABILITY PERSISTS (STILL PRESENT)
              </span>
            ) : (
              <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-mono font-bold bg-amber-950/70 border border-amber-800 text-amber-400">
                <AlertTriangle className="w-4 h-4" /> INCONCLUSIVE RESULT
              </span>
            )}
          </div>

          {/* Details Bar */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono bg-slate-950 p-3 rounded-lg border border-slate-800">
            <div>
              <span className="text-slate-400">Target Endpoint: </span>
              <span className="text-cyan-300 truncate block">{retestResult.endpoint_url}</span>
            </div>
            <div>
              <span className="text-slate-400">Previous Status: </span>
              <span className="text-slate-200">{retestResult.previous_status}</span>
            </div>
            <div>
              <span className="text-slate-400">Updated Status: </span>
              <span className="text-emerald-400 font-bold">{retestResult.new_status}</span>
            </div>
          </div>

          {/* Side-by-Side Evidence Diff Component */}
          <div>
            <h4 className="text-xs font-semibold text-slate-300 uppercase tracking-wider mb-2 font-mono">
              Side-by-Side Evidence Verification Diff
            </h4>
            <EvidenceDiff
              previousEvidence={retestResult.previous_evidence}
              newEvidence={retestResult.new_evidence}
              outcome={retestResult.outcome}
            />
          </div>
        </div>
      )}
    </div>
  );
};
