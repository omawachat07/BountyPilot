import React, { useState, useEffect } from 'react';
import {
  ShieldCheck,
  AlertTriangle,
  PlaySquare,
  RotateCcw,
  FileText,
  Network,
  Crosshair,
  ArrowUpRight,
  CheckCircle2,
  Clock,
  Layers,
  Sparkles,
  ExternalLink,
  ChevronRight,
  Plus,
  Cpu,
  ChevronDown,
  Globe,
  Compass,
} from 'lucide-react';
import { Engagement, Finding, EndpointRecord, AdapterStatus } from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { Tooltip, DropdownMenu } from '../components/floating';
import { BrandLogo } from '../components/BrandLogo';
import { api } from '../services/api';

interface DashboardProps {
  engagement: Engagement | null;
  engagements?: Engagement[];
  onSelectEngagement?: (id: string) => void;
  findings: Finding[];
  onNavigate: (view: string) => void;
  onSelectFinding: (finding: Finding) => void;
}

export const Dashboard: React.FC<DashboardProps> = ({
  engagement,
  engagements = [],
  onSelectEngagement,
  findings,
  onNavigate,
  onSelectFinding,
}) => {
  const [endpoints, setEndpoints] = useState<EndpointRecord[]>([]);
  const [scanHistory, setScanHistory] = useState<any[]>([]);
  const [loadingExtras, setLoadingExtras] = useState(false);
  const [adapterStatuses, setAdapterStatuses] = useState<AdapterStatus[]>([]);

  useEffect(() => {
    api.getAdapterStatuses().then(setAdapterStatuses).catch((e) => console.error(e));
  }, []);

  useEffect(() => {
    if (!engagement) return;
    let isMounted = true;
    setLoadingExtras(true);

    Promise.all([
      api.getRoutes(engagement.engagement_id).catch(() => []),
      api.getScanHistory(engagement.engagement_id).catch(() => []),
    ]).then(([routes, history]) => {
      if (isMounted) {
        setEndpoints(routes);
        setScanHistory(history);
        setLoadingExtras(false);
      }
    });

    return () => {
      isMounted = false;
    };
  }, [engagement?.engagement_id]);

  // Compute metrics from actual backend data
  const totalFindings = findings.length;
  const resolvedFindings = findings.filter((f) => f.status === 'Resolved').length;
  const openFindings = totalFindings - resolvedFindings;
  const resolutionRate = totalFindings > 0 ? Math.round((resolvedFindings / totalFindings) * 100) : 0;

  const sevCounts = {
    Critical: findings.filter((f) => f.severity === 'Critical').length,
    High: findings.filter((f) => f.severity === 'High').length,
    Medium: findings.filter((f) => f.severity === 'Medium').length,
    Low: findings.filter((f) => f.severity === 'Low').length,
    Info: findings.filter((f) => f.severity === 'Informational').length,
  };

  const idSnippet = engagement?.engagement_id ? engagement.engagement_id.slice(0, 8) : '';
  const formattedDate = engagement?.created_at
    ? new Date(engagement.created_at).toLocaleDateString(undefined, {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      })
    : '';

  const totalRegisteredEngagements = engagements.length;
  const authorizedEngagementsCount = engagements.filter((e) => e.is_authorized).length;

  // If no target exists at all, display a designed onboarding walkthrough
  if (!engagement) {
    return (
      <div className="w-full max-w-[1200px] mx-auto py-12 px-4 text-center space-y-8">
        <div className="flex justify-center mb-1">
          <BrandLogo size="lg" showTagline={true} />
        </div>

        <div className="space-y-3">
          <h2 className="text-2xl font-bold text-slate-100">Welcome to BountyPilot Security Workbench</h2>
          <p className="text-sm text-slate-400 max-w-lg mx-auto">
            No authorized security target is currently registered. Configure your first target scope to unlock route discovery, vulnerability checks, and fix-and-retest workflows.
          </p>
        </div>

        {/* 3-Step Onboarding Grid */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-left pt-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
            <div className="text-xs font-mono text-cyan-400 font-bold mb-2">STEP 1</div>
            <h4 className="text-sm font-semibold text-slate-200 mb-1">Define Target Scope</h4>
            <p className="text-xs text-slate-400">
              Provide any authorized target URL (e.g. <code>https://app.example.com</code> or local lab profile), port boundaries, and subdomain permissions.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
            <div className="text-xs font-mono text-emerald-400 font-bold mb-2">STEP 2</div>
            <h4 className="text-sm font-semibold text-slate-200 mb-1">Operator Authorization</h4>
            <p className="text-xs text-slate-400">
              Sign the operator assertion record with your analyst credentials and legal authorization basis to unlock ScopeGuard request dispatch.
            </p>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
            <div className="text-xs font-mono text-sky-400 font-bold mb-2">STEP 3</div>
            <h4 className="text-sm font-semibold text-slate-200 mb-1">Execute Assessment</h4>
            <p className="text-xs text-slate-400">
              Run dual-engine bounded crawling and 24 defense analyzers to capture verified findings and sanitized evidence diffs.
            </p>
          </div>
        </div>

        <div className="pt-4">
          <button
            onClick={() => onNavigate('targets')}
            className="px-6 py-3 bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-bold rounded-xl text-sm shadow-xl flex items-center gap-2 mx-auto cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            <span>Register First Target Scope</span>
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="w-full max-w-[1600px] mx-auto space-y-6">
      {/* Cross-Engagement System Bar */}
      {totalRegisteredEngagements > 1 && (
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 bg-slate-900/90 border border-slate-800 rounded-xl text-xs font-mono">
          <div className="flex items-center gap-3 text-slate-400">
            <span className="flex items-center gap-1.5 text-slate-300">
              <Globe className="w-3.5 h-3.5 text-cyan-400" />
              <span>Workspace Overview:</span>
            </span>
            <span>
              <strong>{totalRegisteredEngagements}</strong> Targets Registered
            </span>
            <span>&bull;</span>
            <span className="text-emerald-400">
              <strong>{authorizedEngagementsCount}</strong> Authorized
            </span>
          </div>

          {/* Target Switcher Dropdown */}
          {onSelectEngagement && (
            <div className="flex items-center gap-2">
              <span className="text-slate-400">Switch Target:</span>
              <select
                value={engagement.engagement_id}
                onChange={(e) => onSelectEngagement(e.target.value)}
                className="bg-slate-950 border border-slate-700 text-slate-200 text-xs rounded px-2.5 py-1 focus:ring-1 focus:ring-cyan-500 cursor-pointer"
              >
                {engagements.map((eng) => (
                  <option key={eng.engagement_id} value={eng.engagement_id}>
                    {eng.name} ({eng.target_definition.hostname})
                  </option>
                ))}
              </select>
            </div>
          )}
        </div>
      )}

      {/* 1. Scope Context Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 md:p-6 shadow-xl flex flex-col md:flex-row md:items-center justify-between gap-5">
        <div className="space-y-1.5 min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <BrandLogo size="mark-only" />
            <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400 font-semibold">
              SELECTED ASSESSMENT TARGET
            </span>
            <span className={`inline-flex items-center text-[10px] font-mono px-2 py-0.5 rounded border uppercase font-bold ${
              (engagement.target_definition.environment || 'production') === 'production'
                ? 'bg-rose-950/60 text-rose-300 border-rose-800/80'
                : (engagement.target_definition.environment || 'production') === 'staging'
                ? 'bg-amber-950/60 text-amber-300 border-amber-800/80'
                : (engagement.target_definition.environment || 'production') === 'local-lab'
                ? 'bg-cyan-950/60 text-cyan-300 border-cyan-800/80'
                : 'bg-blue-950/60 text-blue-300 border-blue-800/80'
            }`}>
              {engagement.target_definition.environment || 'production'}
            </span>
            {engagement.is_authorized ? (
              <span className="inline-flex items-center gap-1 text-[11px] font-mono font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-2.5 py-0.5 rounded-full">
                <CheckCircle2 className="w-3 h-3" /> AUTHORIZED
              </span>
            ) : (
              <span className="inline-flex items-center gap-1 text-[11px] font-mono font-semibold text-rose-400 bg-rose-950/60 border border-rose-800/80 px-2.5 py-0.5 rounded-full">
                <AlertTriangle className="w-3 h-3" /> SCOPE UNAUTHORIZED
              </span>
            )}
            {idSnippet && (
              <span className="text-[11px] font-mono text-slate-500 bg-slate-950 px-2 py-0.5 rounded border border-slate-800">
                #{idSnippet}
              </span>
            )}
            {formattedDate && (
              <span className="text-[11px] font-mono text-slate-500 hidden sm:inline">
                Created {formattedDate}
              </span>
            )}
          </div>

          <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-3 truncate">
            <span className="truncate">{engagement.name}</span>
            <code className="text-xs font-mono text-cyan-300 bg-slate-950 px-2.5 py-1 rounded-md border border-slate-800 font-normal shrink-0">
              {engagement.target_definition.normalized_url}
            </code>
          </h1>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-slate-400 pt-1 font-mono">
            <span>
              Subdomains: <strong className="text-slate-300">{engagement.target_definition.allow_subdomains ? 'Permitted' : 'Strict'}</strong>
            </span>
            <span>&bull;</span>
            <span>
              Ports: <strong className="text-slate-300">{engagement.target_definition.allowed_ports.join(', ')}</strong>
            </span>
            <span>&bull;</span>
            <span>
              Basis: <strong className="text-slate-300">{engagement.authorization?.authorization_basis || 'Owner Consent'}</strong>
            </span>
            <span>&bull;</span>
            <span>
              Lab Mode: <strong className={engagement.target_definition.allow_private_network ? 'text-emerald-400' : 'text-slate-300'}>
                {engagement.target_definition.allow_private_network ? 'Enabled (Local Loopback)' : 'Disabled'}
              </strong>
            </span>
            {engagement.target_definition.additional_hostnames && engagement.target_definition.additional_hostnames.length > 0 && (
              <>
                <span>&bull;</span>
                <span>
                  Additional Hosts: <strong className="text-slate-300">{engagement.target_definition.additional_hostnames.join(', ')}</strong>
                </span>
              </>
            )}
          </div>
        </div>

        <div className="flex items-center gap-2.5 shrink-0">
          <Tooltip content="Launch bounded crawl and defense analyzers against authorized scope">
            <button
              onClick={() => onNavigate('assessment')}
              disabled={!engagement.is_authorized}
              className="px-4 py-2.5 bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 disabled:opacity-40 disabled:cursor-not-allowed text-slate-950 font-bold rounded-lg text-xs flex items-center gap-2 shadow-lg shadow-emerald-950/30 transition-all cursor-pointer"
            >
              <PlaySquare className="w-4 h-4" />
              <span>Start Security Assessment</span>
            </button>
          </Tooltip>

          <Tooltip content="Verify remediations using single targeted requests">
            <button
              onClick={() => onNavigate('retesting')}
              className="px-4 py-2.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-medium flex items-center gap-2 transition-colors cursor-pointer"
            >
              <RotateCcw className="w-4 h-4 text-emerald-400" />
              <span>Fix & Retest</span>
            </button>
          </Tooltip>
        </div>
      </div>

      {/* 2. Key Metrics Row */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
        {/* Metric 1 */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[11px] font-mono uppercase tracking-wider font-semibold">Mapped Endpoints</span>
            <Network className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-slate-100">{endpoints.length}</div>
          <div className="text-[11px] text-slate-500 mt-1">Discovered in authorized scope</div>
        </div>

        {/* Metric 2 */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[11px] font-mono uppercase tracking-wider font-semibold">Open Findings</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-amber-400">{openFindings}</div>
          <div className="text-[11px] text-slate-500 mt-1">Awaiting developer fix</div>
        </div>

        {/* Metric 3 */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[11px] font-mono uppercase tracking-wider font-semibold">Verified Resolved</span>
            <CheckCircle2 className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold font-mono text-emerald-400">{resolvedFindings}</div>
          <div className="text-[11px] text-slate-500 mt-1">Confirmed via targeted retest</div>
        </div>

        {/* Metric 4 */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-sm">
          <div className="flex items-center justify-between text-slate-400 mb-1">
            <span className="text-[11px] font-mono uppercase tracking-wider font-semibold">Remediation Rate</span>
            <Sparkles className="w-4 h-4 text-sky-400" />
          </div>
          <div className="flex items-baseline justify-between">
            <div className="text-2xl font-bold font-mono text-sky-300">{resolutionRate}%</div>
            <div className="text-[11px] font-mono text-slate-500">{resolvedFindings}/{totalFindings} fixed</div>
          </div>
          <div className="w-full bg-slate-950 rounded-full h-1.5 mt-2 overflow-hidden border border-slate-800">
            <div
              className="bg-gradient-to-r from-emerald-500 to-sky-400 h-full transition-all duration-500"
              style={{ width: `${resolutionRate}%` }}
            />
          </div>
        </div>
      </div>

      {/* 3. Severity Posture Breakdown */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-sm space-y-3">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-mono uppercase font-bold text-slate-300 tracking-wider">
            Findings Posture by Severity
          </h3>
          <span className="text-xs font-mono text-slate-400">Total: {totalFindings}</span>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-5 gap-3">
          <div className="bg-slate-950/60 border border-rose-900/40 rounded-lg p-3">
            <div className="text-[10px] font-mono uppercase text-rose-400 font-bold">Critical</div>
            <div className="text-xl font-bold font-mono text-rose-300 mt-0.5">{sevCounts.Critical}</div>
          </div>
          <div className="bg-slate-950/60 border border-orange-900/40 rounded-lg p-3">
            <div className="text-[10px] font-mono uppercase text-orange-400 font-bold">High</div>
            <div className="text-xl font-bold font-mono text-orange-300 mt-0.5">{sevCounts.High}</div>
          </div>
          <div className="bg-slate-950/60 border border-amber-900/40 rounded-lg p-3">
            <div className="text-[10px] font-mono uppercase text-amber-400 font-bold">Medium</div>
            <div className="text-xl font-bold font-mono text-amber-300 mt-0.5">{sevCounts.Medium}</div>
          </div>
          <div className="bg-slate-950/60 border border-sky-900/40 rounded-lg p-3">
            <div className="text-[10px] font-mono uppercase text-sky-400 font-bold">Low</div>
            <div className="text-xl font-bold font-mono text-sky-300 mt-0.5">{sevCounts.Low}</div>
          </div>
          <div className="bg-slate-950/60 border border-slate-800 rounded-lg p-3 col-span-2 sm:col-span-1">
            <div className="text-[10px] font-mono uppercase text-slate-400 font-bold">Informational</div>
            <div className="text-xl font-bold font-mono text-slate-300 mt-0.5">{sevCounts.Info}</div>
          </div>
        </div>
      </div>

      {/* 4. Main Split: Recent Findings Catalog & Assessment History */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Recent Findings (2 Cols) */}
        <div className="lg:col-span-2 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <h3 className="text-xs font-mono uppercase font-bold text-slate-200 tracking-wider">
              Identified Weaknesses ({findings.length})
            </h3>
            <button
              onClick={() => onNavigate('findings')}
              className="text-xs text-cyan-400 hover:underline flex items-center gap-1 font-medium"
            >
              <span>View Full Catalog</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>

          {findings.length === 0 ? (
            <div className="text-center py-12 text-slate-500 text-xs italic">
              No vulnerabilities identified yet. Run a new assessment scan to analyze target routes.
            </div>
          ) : (
            <div className="space-y-2.5">
              {findings.slice(0, 6).map((f) => (
                <div
                  key={f.finding_id}
                  onClick={() => {
                    onSelectFinding(f);
                    onNavigate('finding-detail');
                  }}
                  className="bg-slate-950/60 hover:bg-slate-800/60 border border-slate-800/80 rounded-lg p-3.5 cursor-pointer transition-all flex items-center justify-between gap-3 group"
                >
                  <div className="space-y-1 min-w-0">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={f.severity} size="sm" />
                      <span className="text-xs font-semibold text-slate-200 group-hover:text-cyan-300 transition-colors truncate">
                        {f.title}
                      </span>
                      <span className="text-[10px] font-mono text-slate-500 hidden sm:inline">[{f.rule_id}]</span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 truncate">
                      {f.affected_urls[0] || engagement.target_definition.normalized_url}
                    </div>
                  </div>

                  <div className="flex items-center gap-2.5 shrink-0">
                    <span
                      className={`text-[10px] font-mono px-2 py-0.5 rounded border font-medium ${
                        f.status === 'Resolved'
                          ? 'bg-emerald-950/60 text-emerald-400 border-emerald-800/80'
                          : 'bg-slate-800 text-slate-300 border-slate-700'
                      }`}
                    >
                      {f.status}
                    </span>
                    <ArrowUpRight className="w-4 h-4 text-slate-500 group-hover:text-slate-300 transition-colors" />
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Right Col: Assessment Activity & Quick Links */}
        <div className="space-y-5">
          {/* Quick Workflows Card */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <h3 className="text-xs font-mono uppercase font-bold text-slate-200 tracking-wider">
              Quick Security Operations
            </h3>

            <div className="space-y-2">
              <button
                onClick={() => onNavigate('routes')}
                className="w-full flex items-center justify-between p-3 rounded-lg bg-slate-950/60 hover:bg-slate-800 text-xs text-slate-200 border border-slate-800 transition-colors text-left"
              >
                <div className="flex items-center gap-2.5">
                  <Network className="w-4 h-4 text-cyan-400" />
                  <div>
                    <div className="font-semibold text-slate-200">Route Inventory & OpenAPI</div>
                    <div className="text-[10px] text-slate-500">Inspect discovered paths and methods</div>
                  </div>
                </div>
                <ArrowUpRight className="w-4 h-4 text-slate-500" />
              </button>

              <button
                onClick={() => onNavigate('reports')}
                className="w-full flex items-center justify-between p-3 rounded-lg bg-slate-950/60 hover:bg-slate-800 text-xs text-slate-200 border border-slate-800 transition-colors text-left"
              >
                <div className="flex items-center gap-2.5">
                  <FileText className="w-4 h-4 text-emerald-400" />
                  <div>
                    <div className="font-semibold text-slate-200">Export Security Reports</div>
                    <div className="text-[10px] text-slate-500">Download PDF, JSON, HTML, Markdown</div>
                  </div>
                </div>
                <ArrowUpRight className="w-4 h-4 text-slate-500" />
              </button>

              <button
                onClick={() => onNavigate('diagnostics')}
                className="w-full flex items-center justify-between p-3 rounded-lg bg-slate-950/60 hover:bg-slate-800 text-xs text-slate-200 border border-slate-800 transition-colors text-left"
              >
                <div className="flex items-center gap-2.5">
                  <ShieldCheck className="w-4 h-4 text-cyan-400" />
                  <div>
                    <div className="font-semibold text-slate-200">Scope Validation</div>
                    <div className="text-[10px] text-slate-500">Test candidate URLs against active scope boundaries</div>
                  </div>
                </div>
                <ArrowUpRight className="w-4 h-4 text-slate-500" />
              </button>
            </div>
          </div>

          {/* Recent Runs Card */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between">
              <h3 className="text-xs font-mono uppercase font-bold text-slate-200 tracking-wider flex items-center gap-2">
                <Clock className="w-4 h-4 text-cyan-400" />
                Recent Runs
              </h3>
              <button
                onClick={() => onNavigate('history')}
                className="text-xs text-cyan-400 hover:underline"
              >
                Full History
              </button>
            </div>

            {scanHistory.length === 0 ? (
              <div className="text-xs text-slate-500 italic py-2">No historical assessment runs recorded yet.</div>
            ) : (
              <div className="space-y-2">
                {scanHistory.slice(0, 3).map((run, i) => (
                  <div
                    key={run.assessment_id || i}
                    className="p-2.5 bg-slate-950/60 border border-slate-800 rounded-lg text-xs flex items-center justify-between"
                  >
                    <div>
                      <div className="font-mono text-[11px] text-slate-300">
                        {run.started_at ? new Date(run.started_at).toLocaleDateString() : 'Recent Scan'}
                      </div>
                      <div className="text-[10px] text-slate-500">
                        Status: <span className="text-emerald-400 font-mono">Completed</span>
                      </div>
                    </div>
                    <span className="font-mono text-xs text-cyan-300">
                      {run.findings_count ?? findings.length} findings
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Engine & Pluggable Tool Status Card */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-xs font-mono uppercase font-bold text-slate-200 tracking-wider flex items-center gap-2">
                <Cpu className="w-4 h-4 text-emerald-400" />
                Assessment Engines
              </h3>
              <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/60 border border-emerald-800 px-1.5 py-0.5 rounded font-bold">
                Dual-Engine
              </span>
            </div>

            <div className="space-y-2">
              <div className="p-2.5 bg-slate-950/80 border border-emerald-800/60 rounded-lg text-xs flex items-center justify-between">
                <div>
                  <div className="font-semibold text-slate-200 text-[11px]">Native Python Engine</div>
                  <div className="text-[10px] text-slate-500">HTTP, DNS, TLS, WSTG v4.2</div>
                </div>
                <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950 border border-emerald-800 px-1.5 py-0.5 rounded font-bold">
                  ACTIVE
                </span>
              </div>

              {adapterStatuses.map((adapter) => (
                <div
                  key={adapter.name}
                  className="p-2 bg-slate-950/40 border border-slate-800/80 rounded-lg text-xs flex items-center justify-between"
                >
                  <div className="text-[11px] text-slate-300 font-medium">{adapter.display_name}</div>
                  <span
                    className={`text-[9px] font-mono px-1.5 py-0.5 rounded border ${
                      adapter.available
                        ? 'bg-emerald-950/60 text-emerald-400 border-emerald-800/80 font-bold'
                        : 'bg-slate-900 text-slate-400 border-slate-800'
                    }`}
                  >
                    {adapter.available ? (adapter.version ? `v${adapter.version}` : 'READY') : 'FALLBACK'}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
