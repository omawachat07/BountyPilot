import React, { useState } from 'react';
import {
  ArrowLeft,
  RotateCcw,
  CheckCircle2,
  AlertTriangle,
  FileCode,
  ShieldAlert,
  Save,
} from 'lucide-react';
import { Finding } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { api } from '../services/api';

interface FindingDetailProps {
  finding: Finding | null;
  onBack: () => void;
  onRetest: (finding: Finding) => void;
  onRefresh: () => void;
}

export const FindingDetail: React.FC<FindingDetailProps> = ({
  finding,
  onBack,
  onRetest,
  onRefresh,
}) => {
  const [currentFinding, setCurrentFinding] = useState<Finding | null>(finding);
  const [selectedStatus, setSelectedStatus] = useState<string>(finding?.status || 'Open');
  const [statusNote, setStatusNote] = useState<string>(finding?.status_notes || '');
  const [saving, setSaving] = useState(false);
  const [saveSuccess, setSaveSuccess] = useState(false);

  if (!currentFinding) {
    return (
      <div className="p-8 text-center text-slate-400">
        Finding not found.
        <button onClick={onBack} className="block mx-auto mt-2 text-xs text-emerald-400">
          Back to findings
        </button>
      </div>
    );
  }

  const handleUpdateStatus = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setSaveSuccess(false);
    try {
      const updated = await api.updateFindingStatus(
        currentFinding.finding_id,
        selectedStatus,
        statusNote
      );
      setCurrentFinding(updated);
      setSaveSuccess(true);
      onRefresh();
      setTimeout(() => setSaveSuccess(false), 3000);
    } catch (err: any) {
      alert(err.message || 'Status update failed');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="w-full max-w-[1600px] mx-auto space-y-6">
      {/* Navigation & Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <button
          onClick={onBack}
          className="text-xs font-mono text-slate-400 hover:text-slate-200 flex items-center gap-1.5 transition-colors cursor-pointer self-start sm:self-auto"
        >
          <ArrowLeft className="w-4 h-4" /> Back to Findings Catalog
        </button>

        <div className="flex items-center gap-2.5">
          <button
            onClick={() => onRetest(currentFinding)}
            className="px-4 py-2 bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-bold rounded-lg text-xs flex items-center gap-1.5 shadow transition-all cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" /> Retest Remediation
          </button>
        </div>
      </div>

      {/* Main 3-Column Split */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left 2 Columns: Core Finding Details & Evidence */}
        <div className="lg:col-span-2 space-y-6">
          {/* Main Title Card */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 md:p-6 space-y-4 shadow-sm">
            <div className="flex flex-wrap items-center gap-2.5">
              <SeverityBadge severity={currentFinding.severity} size="md" />
              <span
                className={`text-xs font-mono px-2.5 py-1 rounded border font-semibold ${
                  currentFinding.status === 'Resolved'
                    ? 'bg-emerald-950/70 text-emerald-400 border-emerald-800'
                    : 'bg-slate-800 text-slate-300 border-slate-700'
                }`}
              >
                {currentFinding.status}
              </span>
              <span className="text-xs font-mono text-slate-400 bg-slate-950 px-2.5 py-1 rounded border border-slate-800">
                ID: {currentFinding.finding_id.slice(0, 12)}
              </span>
              <span className="text-xs font-mono text-slate-400 bg-slate-950 px-2.5 py-1 rounded border border-slate-800">
                Rule: {currentFinding.rule_id}
              </span>
              {currentFinding.cwe_id && (
                <span className="text-xs font-mono text-cyan-400 bg-cyan-950/60 px-2.5 py-1 rounded border border-cyan-800">
                  {currentFinding.cwe_id}
                </span>
              )}
            </div>

            <h1 className="text-xl sm:text-2xl font-bold text-slate-100">{currentFinding.title}</h1>
            <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">{currentFinding.description}</p>

            {/* Technical Metadata Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-3 border-t border-slate-800 text-xs font-mono">
              <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                <span className="text-slate-500 block text-[10px] uppercase">Category</span>
                <span className="text-slate-200 truncate block">{currentFinding.category}</span>
              </div>
              <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                <span className="text-slate-500 block text-[10px] uppercase">Confidence</span>
                <span className="text-slate-200 block">{currentFinding.confidence}</span>
              </div>
              <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                <span className="text-slate-500 block text-[10px] uppercase">Heuristic Score</span>
                <span className="text-emerald-400 font-bold block">{currentFinding.heuristic_score} / 10.0</span>
              </div>
              <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                <span className="text-slate-500 block text-[10px] uppercase">Detection Method</span>
                <span className="text-slate-200 block truncate">{currentFinding.detection_method}</span>
              </div>
            </div>
          </div>

          {/* Impact & Reproduction */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-2">
              <h3 className="text-xs font-mono uppercase font-bold text-slate-300 tracking-wider">
                Security & Business Impact
              </h3>
              <p className="text-xs text-slate-300 leading-relaxed">{currentFinding.impact}</p>
            </div>

            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-2">
              <h3 className="text-xs font-mono uppercase font-bold text-slate-300 tracking-wider">
                Reproduction Steps
              </h3>
              <p className="text-xs text-slate-300 font-mono bg-slate-950 p-3 rounded-lg border border-slate-800 whitespace-pre-wrap break-all">
                {currentFinding.reproduction_steps}
              </p>
            </div>
          </div>

          {/* Affected Endpoints */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-2">
            <h3 className="text-xs font-mono uppercase font-bold text-slate-300 tracking-wider">
              Affected In-Scope Endpoints ({currentFinding.affected_urls.length})
            </h3>
            <div className="space-y-1.5 font-mono text-xs">
              {currentFinding.affected_urls.map((u, i) => (
                <div key={i} className="bg-slate-950 p-2.5 rounded-lg border border-slate-800 text-slate-200 break-all">
                  {u}
                </div>
              ))}
            </div>
          </div>

          {/* Sanitized Evidence Viewer */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-mono uppercase font-bold text-slate-300 tracking-wider flex items-center gap-1.5">
                <FileCode className="w-4 h-4 text-emerald-400" />
                Sanitized Request / Response Evidence ({currentFinding.evidence_items.length})
              </h3>
              <span className="text-[10px] font-mono text-slate-500">Sensitive headers & tokens redacted</span>
            </div>

            <div className="space-y-3">
              {currentFinding.evidence_items.map((ev) => (
                <div key={ev.evidence_id} className="bg-slate-950 rounded-lg p-3.5 border border-slate-800 space-y-2">
                  <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 border-b border-slate-800/80 pb-1.5">
                    <span className="text-emerald-400 truncate">{ev.url}</span>
                    <span className="text-slate-500 shrink-0">{new Date(ev.recorded_at).toLocaleTimeString()}</span>
                  </div>
                  <pre className="text-xs font-mono text-slate-300 whitespace-pre-wrap break-all bg-black/50 p-2.5 rounded border border-slate-800/50">
                    {ev.snippet}
                  </pre>
                </div>
              ))}
            </div>
          </div>

          {/* Remediation Guidance */}
          <div className="bg-emerald-950/20 border border-emerald-800/50 rounded-xl p-5 space-y-2">
            <h3 className="text-xs font-mono uppercase font-bold text-emerald-400 tracking-wider flex items-center gap-1.5">
              <CheckCircle2 className="w-4 h-4" /> Remediation Guidance
            </h3>
            <p className="text-xs text-slate-200 leading-relaxed whitespace-pre-wrap font-sans">
              {currentFinding.remediation}
            </p>
          </div>
        </div>

        {/* Right 1 Column: Analyst Triage & Actions */}
        <div className="space-y-6">
          {/* Lifecycle Status & Triage Form */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 shadow-sm">
            <h3 className="text-xs font-mono uppercase font-bold text-slate-300 tracking-wider pb-2 border-b border-slate-800">
              Analyst Review & Triage
            </h3>

            {saveSuccess && (
              <div className="p-2.5 bg-emerald-950 border border-emerald-800 text-xs text-emerald-300 rounded-lg">
                Finding status and notes updated successfully.
              </div>
            )}

            <form onSubmit={handleUpdateStatus} className="space-y-4 text-xs">
              <div>
                <label className="block text-slate-400 font-semibold mb-1.5">Lifecycle Status</label>
                <select
                  value={selectedStatus}
                  onChange={(e) => setSelectedStatus(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2.5 text-slate-100 font-mono focus:outline-none focus:border-cyan-500 cursor-pointer"
                >
                  <option value="Open">Open (Unresolved)</option>
                  <option value="Resolved">Resolved (Remediated)</option>
                  <option value="Accepted Risk">Accepted Risk</option>
                  <option value="False Positive">False Positive</option>
                </select>
              </div>

              <div>
                <label className="block text-slate-400 font-semibold mb-1.5">Transition Rationale / Review Note</label>
                <textarea
                  placeholder="e.g. Patch verified on dev cluster; header added to ingress proxy..."
                  value={statusNote}
                  onChange={(e) => setStatusNote(e.target.value)}
                  rows={3}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg p-2.5 text-slate-100 focus:outline-none focus:border-cyan-500 text-xs"
                />
              </div>

              <button
                type="submit"
                disabled={saving}
                className="w-full py-2.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
              >
                <Save className="w-3.5 h-3.5 text-emerald-400" />
                {saving ? 'Saving...' : 'Update Status'}
              </button>
            </form>
          </div>

          {/* Quick Retest Card */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3 text-xs">
            <h3 className="font-mono text-[11px] uppercase tracking-wider font-bold text-slate-300">
              Fix Verification
            </h3>
            <p className="text-slate-400 text-[11px] leading-relaxed">
              Once engineering deploys a code fix, use the Retest Engine to dispatch a single targeted request and compare before/after evidence.
            </p>
            <button
              onClick={() => onRetest(currentFinding)}
              className="w-full py-2.5 bg-emerald-500/10 hover:bg-emerald-500/20 text-emerald-300 border border-emerald-500/30 rounded-lg font-mono text-xs font-semibold flex items-center justify-center gap-2 transition-colors cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Launch Targeted Retest</span>
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
