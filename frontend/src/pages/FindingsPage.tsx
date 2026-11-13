import React, { useState } from 'react';
import {
  AlertTriangle,
  Search,
  ArrowRight,
  RotateCcw,
  ExternalLink,
  ShieldAlert,
  MoreVertical,
  Copy,
  Check,
} from 'lucide-react';
import { Finding, Engagement } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { SelectMenu, SelectOption, DropdownMenu, DropdownMenuItem, Tooltip } from '../components/floating';

interface FindingsPageProps {
  findings: Finding[];
  engagement: Engagement | null;
  onNavigate: (view: string) => void;
  onSelectFinding: (finding: Finding) => void;
  onRetestFinding: (finding: Finding) => void;
}

export const FindingsPage: React.FC<FindingsPageProps> = ({
  findings,
  engagement,
  onNavigate,
  onSelectFinding,
  onRetestFinding,
}) => {
  const [search, setSearch] = useState('');
  const [severityFilter, setSeverityFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const severityOptions: SelectOption[] = [
    { value: '', label: 'All Severities' },
    { value: 'Critical', label: 'Critical Severity', badge: 'P1' },
    { value: 'High', label: 'High Severity', badge: 'P2' },
    { value: 'Medium', label: 'Medium Severity', badge: 'P3' },
    { value: 'Low', label: 'Low Severity', badge: 'P4' },
    { value: 'Informational', label: 'Informational', badge: 'P5' },
  ];

  const statusOptions: SelectOption[] = [
    { value: '', label: 'All Lifecycle Statuses' },
    { value: 'Open', label: 'Open (Unresolved)' },
    { value: 'Resolved', label: 'Resolved (Remediated)' },
    { value: 'Accepted Risk', label: 'Accepted Risk' },
    { value: 'False Positive', label: 'False Positive' },
  ];

  const filteredFindings = findings.filter((f) => {
    if (severityFilter && f.severity !== severityFilter) return false;
    if (statusFilter && f.status !== statusFilter) return false;
    if (search) {
      const q = search.toLowerCase();
      return (
        f.title.toLowerCase().includes(q) ||
        f.description.toLowerCase().includes(q) ||
        f.rule_id.toLowerCase().includes(q) ||
        (f.cwe_id && f.cwe_id.toLowerCase().includes(q))
      );
    }
    return true;
  });

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  return (
    <div className="w-full max-w-[1600px] mx-auto space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2.5">
            <AlertTriangle className="w-6 h-6 text-amber-400" />
            <span>Security Findings & Vulnerability Catalog</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Consolidated weaknesses discovered across in-scope endpoints with CWE mapping and sanitized evidence.
          </p>
        </div>
      </div>

      {/* Filter Toolbar (Powered by Floating UI SelectMenu) */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div className="relative">
          <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            placeholder="Search finding title, rule ID, or CWE..."
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="w-full bg-slate-900 border border-slate-700/80 rounded-lg pl-9 pr-4 py-2.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <SelectMenu
          options={severityOptions}
          value={severityFilter}
          onChange={setSeverityFilter}
          placeholder="Filter by severity..."
        />

        <SelectMenu
          options={statusOptions}
          value={statusFilter}
          onChange={setStatusFilter}
          placeholder="Filter by status..."
        />
      </div>

      {/* Results Count & Badges */}
      <div className="flex items-center justify-between text-xs text-slate-400 font-mono">
        <span>Showing {filteredFindings.length} of {findings.length} findings</span>
        {(severityFilter || statusFilter || search) && (
          <button
            onClick={() => {
              setSearch('');
              setSeverityFilter('');
              setStatusFilter('');
            }}
            className="text-cyan-400 hover:underline"
          >
            Clear active filters
          </button>
        )}
      </div>

      {/* Findings List */}
      {filteredFindings.length === 0 ? (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-12 text-center text-slate-500 text-xs italic">
          No security findings match your filter criteria.
        </div>
      ) : (
        <div className="space-y-3">
          {filteredFindings.map((f) => {
            const rowActions: DropdownMenuItem[] = [
              {
                id: 'detail',
                label: 'Inspect Details & Evidence',
                icon: <ArrowRight className="w-3.5 h-3.5" />,
                onClick: () => {
                  onSelectFinding(f);
                  onNavigate('finding-detail');
                },
              },
              {
                id: 'retest',
                label: 'Trigger Targeted Retest',
                icon: <RotateCcw className="w-3.5 h-3.5 text-emerald-400" />,
                onClick: () => {
                  onRetestFinding(f);
                  onNavigate('retesting');
                },
              },
              {
                id: 'sep',
                label: '',
                separator: true,
              },
              {
                id: 'copy-rule',
                label: copiedId === f.rule_id ? 'Rule Copied!' : 'Copy Rule ID',
                icon: <Copy className="w-3.5 h-3.5 text-slate-400" />,
                onClick: () => handleCopy(f.rule_id, f.rule_id),
              },
            ];

            return (
              <div
                key={f.finding_id}
                className="bg-slate-900 border border-slate-800/90 hover:border-slate-700 rounded-xl p-4 transition-all shadow-sm flex flex-col md:flex-row md:items-center justify-between gap-4"
              >
                <div
                  onClick={() => {
                    onSelectFinding(f);
                    onNavigate('finding-detail');
                  }}
                  className="space-y-1.5 flex-1 cursor-pointer min-w-0"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={f.severity} size="sm" />
                    <span className="text-xs font-bold text-slate-100 hover:text-cyan-300 transition-colors truncate">
                      {f.title}
                    </span>
                    <span className="text-[10px] font-mono text-slate-400 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                      {f.rule_id}
                    </span>
                    {f.cwe_id && (
                      <span className="text-[10px] font-mono text-cyan-400 bg-cyan-950/40 px-2 py-0.5 rounded border border-cyan-800/40">
                        {f.cwe_id}
                      </span>
                    )}
                  </div>

                  <p className="text-xs text-slate-400 line-clamp-1">{f.description}</p>

                  <div className="flex items-center gap-3 text-[11px] font-mono text-slate-500 pt-0.5">
                    <span className="truncate">
                      Affected: <code className="text-slate-300">{f.affected_urls[0] || 'Target Root'}</code>
                      {f.affected_urls.length > 1 && ` (+${f.affected_urls.length - 1} more)`}
                    </span>
                    <span>&bull;</span>
                    <span>Score: <strong className="text-slate-300">{f.heuristic_score}/10.0</strong></span>
                  </div>
                </div>

                {/* Status Badge & Actions */}
                <div className="flex items-center gap-3 shrink-0 self-end md:self-center">
                  <span
                    className={`text-[10px] font-mono px-2.5 py-1 rounded-md border font-semibold ${
                      f.status === 'Resolved'
                        ? 'bg-emerald-950/60 text-emerald-400 border-emerald-800/80'
                        : 'bg-slate-800/80 text-slate-300 border-slate-700'
                    }`}
                  >
                    {f.status}
                  </span>

                  <button
                    onClick={() => {
                      onRetestFinding(f);
                      onNavigate('retesting');
                    }}
                    className="p-1.5 text-slate-400 hover:text-emerald-400 hover:bg-slate-800 rounded-lg transition-colors"
                    title="Retest finding"
                  >
                    <RotateCcw className="w-4 h-4" />
                  </button>

                  <DropdownMenu
                    trigger={
                      <button
                        className="p-1.5 text-slate-400 hover:text-slate-100 hover:bg-slate-800 rounded-lg transition-colors focus:outline-none"
                        aria-label="Finding options"
                      >
                        <MoreVertical className="w-4 h-4" />
                      </button>
                    }
                    items={rowActions}
                    placement="bottom-end"
                  />
                </div>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
};
