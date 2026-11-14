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
  BookOpen,
  ChevronDown,
  Globe,
  Compass,
  Radio,
  Download,
  Terminal,
  Server,
  FolderOpen,
  Info,
  X,
  FileCheck,
} from 'lucide-react';
import {
  Engagement,
  Finding,
  EndpointRecord,
  DashboardOverview,
  Program,
} from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { Tooltip, ModalDialog } from '../components/floating';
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
  const [overview, setOverview] = useState<DashboardOverview | null>(null);
  const [programs, setPrograms] = useState<Program[]>([]);
  const [loading, setLoading] = useState(true);

  // Program Creation Modal
  const [showProgramModal, setShowProgramModal] = useState(false);
  const [newProgramName, setNewProgramName] = useState('');
  const [newProgramPlatform, setNewProgramPlatform] = useState('HackerOne');
  const [newProgramDesc, setNewProgramDesc] = useState('');
  const [creatingProgram, setCreatingProgram] = useState(false);

  const fetchDashboardData = async () => {
    try {
      setLoading(true);
      const [overviewData, programsData] = await Promise.all([
        api.getDashboardOverview().catch(() => null),
        api.listPrograms().catch(() => []),
      ]);
      setOverview(overviewData);
      setPrograms(programsData);
    } catch (err) {
      console.error('Failed to load dashboard telemetry:', err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDashboardData();
  }, [engagement?.engagement_id]);

  const handleCreateProgram = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newProgramName.trim()) return;
    try {
      setCreatingProgram(true);
      await api.createProgram({
        name: newProgramName.trim(),
        platform: newProgramPlatform,
        description: newProgramDesc.trim(),
      });
      setShowProgramModal(false);
      setNewProgramName('');
      setNewProgramDesc('');
      await fetchDashboardData();
    } catch (err: any) {
      alert(err.message || 'Failed to create program');
    } finally {
      setCreatingProgram(false);
    }
  };

  const isEmpty = overview ? overview.is_empty_workspace : engagements.length === 0;

  // Empty state rendering
  if (isEmpty) {
    return (
      <div className="w-full max-w-[1200px] mx-auto py-12 px-4 text-center space-y-8">
        <div className="flex justify-center mb-1">
          <BrandLogo size="lg" showTagline={true} />
        </div>

        <div className="space-y-3">
          <div className="inline-flex items-center gap-2 px-3 py-1 rounded-full bg-slate-900 border border-slate-800 text-xs font-mono text-cyan-400">
            <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
            <span>OPERATIONAL WORKSPACE READY</span>
          </div>
          <h2 className="text-2xl font-bold text-slate-100">Bug Bounty & AppSec Assessment Workbench</h2>
          <p className="text-sm text-slate-400 max-w-lg mx-auto">
            No authorized bug bounty programs or targets are currently registered. Register an authorized program or configure a target scope to initiate automated reconnaissance and vulnerability assessment.
          </p>
        </div>

        {/* 3 Action Options */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-5 text-left pt-2 max-w-4xl mx-auto">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 hover:border-cyan-500/50 transition-all flex flex-col justify-between">
            <div className="space-y-2">
              <div className="w-8 h-8 rounded-lg bg-cyan-950 border border-cyan-800/80 flex items-center justify-center text-cyan-400">
                <FolderOpen className="w-4 h-4" />
              </div>
              <h4 className="text-sm font-semibold text-slate-200">Register Bug Bounty Program</h4>
              <p className="text-xs text-slate-400 leading-relaxed">
                Add programs from platforms such as HackerOne, Bugcrowd, Intigriti, or direct private disclosure agreements.
              </p>
            </div>
            <button
              onClick={() => setShowProgramModal(true)}
              className="mt-4 px-3 py-2 bg-slate-800 hover:bg-slate-700 text-cyan-300 font-medium rounded-lg text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Create Program</span>
            </button>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 hover:border-emerald-500/50 transition-all flex flex-col justify-between">
            <div className="space-y-2">
              <div className="w-8 h-8 rounded-lg bg-emerald-950 border border-emerald-800/80 flex items-center justify-center text-emerald-400">
                <Crosshair className="w-4 h-4" />
              </div>
              <h4 className="text-sm font-semibold text-slate-200">Add Authorized Target</h4>
              <p className="text-xs text-slate-400 leading-relaxed">
                Register an in-scope URL, allowed ports, and subdomain boundaries protected by ScopeGuard.
              </p>
            </div>
            <button
              onClick={() => onNavigate('targets')}
              className="mt-4 px-3 py-2 bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-semibold rounded-lg text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Target Scope</span>
            </button>
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 hover:border-sky-500/50 transition-all flex flex-col justify-between">
            <div className="space-y-2">
              <div className="w-8 h-8 rounded-lg bg-sky-950 border border-sky-800/80 flex items-center justify-center text-sky-400">
                <BookOpen className="w-4 h-4" />
              </div>
              <h4 className="text-sm font-semibold text-slate-200">Assessment Methodology &amp; Docs</h4>
              <p className="text-xs text-slate-400 leading-relaxed">
                Review defensive WSTG v4.2 testing standards, live engine capabilities, and ScopeGuard rules.
              </p>
            </div>
            <button
              onClick={() => onNavigate('methodology')}
              className="mt-4 px-3 py-2 bg-slate-800 hover:bg-slate-700 text-sky-300 font-medium rounded-lg text-xs flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
            >
              <BookOpen className="w-3.5 h-3.5" />
              <span>View Methodology &amp; Docs</span>
            </button>
          </div>
        </div>

        {/* Modal: New Program */}
        {showProgramModal && (
          <ModalDialog
            isOpen={showProgramModal}
            onClose={() => setShowProgramModal(false)}
            title="Register Bug Bounty Program"
          >
            <form onSubmit={handleCreateProgram} className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Program Name *</label>
                <input
                  type="text"
                  required
                  placeholder="e.g. Acme Corp Public Bug Bounty"
                  value={newProgramName}
                  onChange={(e) => setNewProgramName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:ring-1 focus:ring-cyan-500"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Platform</label>
                <select
                  value={newProgramPlatform}
                  onChange={(e) => setNewProgramPlatform(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
                >
                  <option value="HackerOne">HackerOne</option>
                  <option value="Bugcrowd">Bugcrowd</option>
                  <option value="Intigriti">Intigriti</option>
                  <option value="Direct / Private">Direct / Private VDP</option>
                  <option value="Client Pentest">Client Pentest Contract</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Description / Rules</label>
                <textarea
                  rows={3}
                  placeholder="Optional scope description or rules of engagement..."
                  value={newProgramDesc}
                  onChange={(e) => setNewProgramDesc(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:ring-1 focus:ring-cyan-500"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2">
                <button
                  type="button"
                  onClick={() => setShowProgramModal(false)}
                  className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creatingProgram || !newProgramName.trim()}
                  className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-slate-950 font-bold rounded-lg text-xs"
                >
                  {creatingProgram ? 'Saving...' : 'Register Program'}
                </button>
              </div>
            </form>
          </ModalDialog>
        )}
      </div>
    );
  }

  // Active dashboard view
  const ws = overview?.workspace || {
    registered_programs: programs.length,
    authorized_targets: engagements.filter((e) => e.is_authorized).length,
    pending_scope_verification: engagements.filter((e) => !e.is_authorized).length,
    discovered_assets: 0,
    active_assessments: 0,
  };

  const recon = overview?.reconnaissance || {
    subdomains_discovered: 0,
    dns_records: 0,
    live_hosts: 0,
    open_ports: 0,
    technologies_detected: 0,
    discovered_endpoints: 0,
  };

  const vuln = overview?.vulnerability_assessment || {
    assessments_running: 0,
    assessments_completed: 0,
    assessments_failed: 0,
    total_findings: findings.length,
    findings_by_severity: {
      Critical: findings.filter((f) => f.severity === 'Critical').length,
      High: findings.filter((f) => f.severity === 'High').length,
      Medium: findings.filter((f) => f.severity === 'Medium').length,
      Low: findings.filter((f) => f.severity === 'Low').length,
      Informational: findings.filter((f) => f.severity === 'Informational').length,
    },
    findings_awaiting_verification: findings.filter((f) => f.status === 'Open').length,
    confirmed_findings: 0,
    resolved_findings: findings.filter((f) => f.status === 'Resolved').length,
  };

  return (
    <div className="w-full max-w-[1500px] mx-auto space-y-4 sm:space-y-4.5 pb-6">
      {/* Target Selector & Top Cross-Engagement Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 px-3.5 py-2.5 bg-slate-900 border border-slate-800 rounded-xl text-xs font-mono">
        <div className="flex flex-wrap items-center gap-2.5 text-slate-400">
          <span className="flex items-center gap-1.5 text-slate-200 font-semibold">
            <Globe className="w-4 h-4 text-cyan-400" />
            <span>Bug Bounty Operations:</span>
          </span>
          <span>
            <strong className="text-slate-200">{ws.registered_programs}</strong> Programs
          </span>
          <span className="hidden sm:inline text-slate-600">&bull;</span>
          <span>
            <strong className="text-slate-200">{engagements.length}</strong> Targets
          </span>
          <span className="hidden sm:inline text-slate-600">&bull;</span>
          <span className="text-emerald-400">
            <strong>{ws.authorized_targets}</strong> Authorized
          </span>
        </div>

        <div className="flex items-center gap-2">
          {engagements.length > 0 && onSelectEngagement && (
            <div className="flex items-center gap-2">
              <span className="text-slate-400 hidden sm:inline">Active Scope:</span>
              <select
                value={engagement?.engagement_id || ''}
                onChange={(e) => onSelectEngagement(e.target.value)}
                className="bg-slate-950 border border-slate-700 text-slate-200 text-xs rounded px-2.5 py-1 focus:ring-1 focus:ring-cyan-500 cursor-pointer max-w-[200px] sm:max-w-[300px] truncate"
              >
                {engagements.map((eng) => (
                  <option key={eng.engagement_id} value={eng.engagement_id}>
                    {eng.name} ({eng.target_definition.hostname}) [{eng.target_definition.environment || 'local-lab'}]
                  </option>
                ))}
              </select>
            </div>
          )}

          <button
            onClick={() => onNavigate('targets')}
            className="px-2.5 py-1 bg-cyan-950/80 hover:bg-cyan-900 text-cyan-300 border border-cyan-800 rounded text-xs flex items-center gap-1 font-sans cursor-pointer shrink-0"
          >
            <Plus className="w-3 h-3" />
            <span>Add Target</span>
          </button>
        </div>
      </div>

      {/* Operations Bar */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 flex flex-wrap items-center justify-between gap-2.5 shadow-sm">
        <div className="flex flex-wrap items-center gap-2">
          <button
            onClick={() => setShowProgramModal(true)}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400" />
            <span>Register Program</span>
          </button>

          <button
            onClick={() => onNavigate('targets')}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <Crosshair className="w-3.5 h-3.5 text-emerald-400" />
            <span>Add Target</span>
          </button>

          <button
            onClick={() => onNavigate('diagnostics')}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <ShieldCheck className="w-3.5 h-3.5 text-sky-400" />
            <span>Validate Scope</span>
          </button>

          <button
            onClick={() => onNavigate('findings')}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <Layers className="w-3.5 h-3.5 text-amber-400" />
            <span>Review Findings</span>
          </button>

          <button
            onClick={() => onNavigate('retesting')}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5 text-emerald-400" />
            <span>Retest Findings</span>
          </button>

          <button
            onClick={() => onNavigate('reports')}
            className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5 text-purple-400" />
            <span>Generate Report</span>
          </button>
        </div>

        <button
          onClick={() => onNavigate('assessment')}
          disabled={!engagement?.is_authorized}
          className="px-4 py-2 bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 disabled:opacity-40 text-slate-950 font-bold rounded-lg text-xs flex items-center gap-2 shadow-lg shadow-emerald-950/40 cursor-pointer shrink-0"
        >
          <PlaySquare className="w-4 h-4" />
          <span>Start Assessment</span>
        </button>
      </div>

      {/* 1. Workspace Overview Grid */}
      <section className="space-y-2">
        <h3 className="text-xs font-mono uppercase font-bold text-slate-400 tracking-wider flex items-center gap-2">
          <FolderOpen className="w-3.5 h-3.5 text-cyan-400" />
          <span>Workspace Overview</span>
        </h3>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 sm:p-4">
            <div className="text-[10px] font-mono uppercase text-slate-400 font-semibold">Registered Programs</div>
            <div className="text-2xl font-bold font-mono text-cyan-400 mt-1">{ws.registered_programs}</div>
            <div className="text-[10px] text-slate-500 mt-0.5 truncate">Bug bounty &amp; VDP profiles</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 sm:p-4">
            <div className="text-[10px] font-mono uppercase text-slate-400 font-semibold">Authorized Targets</div>
            <div className="text-2xl font-bold font-mono text-emerald-400 mt-1">{ws.authorized_targets}</div>
            <div className="text-[10px] text-slate-500 mt-0.5 truncate">Permitted for testing</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 sm:p-4">
            <div className="text-[10px] font-mono uppercase text-slate-400 font-semibold">Pending Authorization</div>
            <div className="text-2xl font-bold font-mono text-amber-400 mt-1">{ws.pending_scope_verification}</div>
            <div className="text-[10px] text-slate-500 mt-0.5 truncate">Awaiting operator sign-off</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 sm:p-4">
            <div className="text-[10px] font-mono uppercase text-slate-400 font-semibold">Discovered Assets</div>
            <div className="text-2xl font-bold font-mono text-slate-200 mt-1">{ws.discovered_assets}</div>
            <div className="text-[10px] text-slate-500 mt-0.5 truncate">Subdomains &amp; host items</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3.5 sm:p-4 col-span-2 sm:col-span-1">
            <div className="text-[10px] font-mono uppercase text-slate-400 font-semibold">Active Assessments</div>
            <div className="text-2xl font-bold font-mono text-sky-400 mt-1">{ws.active_assessments}</div>
            <div className="text-[10px] text-slate-500 mt-0.5 truncate">{ws.active_assessments > 0 ? 'Scanning currently active' : 'Engines idle'}</div>
          </div>
        </div>
      </section>

      {/* 2. Reconnaissance Grid */}
      <section className="space-y-2">
        <h3 className="text-xs font-mono uppercase font-bold text-slate-400 tracking-wider flex items-center gap-2">
          <Compass className="w-3.5 h-3.5 text-emerald-400" />
          <span>Reconnaissance Telemetry</span>
        </h3>
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 sm:p-3.5">
            <div className="text-[10px] font-mono uppercase text-slate-400">Subdomains</div>
            <div className="text-xl font-bold font-mono text-slate-100 mt-0.5">{recon.subdomains_discovered}</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 sm:p-3.5">
            <div className="text-[10px] font-mono uppercase text-slate-400">DNS Records</div>
            <div className="text-xl font-bold font-mono text-slate-100 mt-0.5">{recon.dns_records}</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 sm:p-3.5">
            <div className="text-[10px] font-mono uppercase text-slate-400">Live Hosts</div>
            <div className="text-xl font-bold font-mono text-slate-100 mt-0.5">{recon.live_hosts}</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 sm:p-3.5">
            <div className="text-[10px] font-mono uppercase text-slate-400">Open Ports</div>
            <div className="text-xl font-bold font-mono text-slate-100 mt-0.5">{recon.open_ports}</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 sm:p-3.5">
            <div className="text-[10px] font-mono uppercase text-slate-400">Technologies</div>
            <div className="text-xl font-bold font-mono text-slate-100 mt-0.5">{recon.technologies_detected}</div>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 sm:p-3.5">
            <div className="text-[10px] font-mono uppercase text-slate-400">Endpoints</div>
            <div className="text-xl font-bold font-mono text-slate-100 mt-0.5">{recon.discovered_endpoints}</div>
          </div>
        </div>
      </section>

      {/* 3. Vulnerability Assessment Posture */}
      <section className="space-y-2">
        <h3 className="text-xs font-mono uppercase font-bold text-slate-400 tracking-wider flex items-center gap-2">
          <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
          <span>Vulnerability Assessment Posture</span>
        </h3>

        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
          <div className="bg-slate-950/80 border border-rose-900/40 rounded-xl p-3 sm:p-3.5">
            <div className="text-[10px] font-mono uppercase text-rose-400 font-bold">Critical</div>
            <div className="text-2xl font-bold font-mono text-rose-300 mt-0.5">{vuln.findings_by_severity.Critical || 0}</div>
          </div>
          <div className="bg-slate-950/80 border border-orange-900/40 rounded-xl p-3 sm:p-3.5">
            <div className="text-[10px] font-mono uppercase text-orange-400 font-bold">High</div>
            <div className="text-2xl font-bold font-mono text-orange-300 mt-0.5">{vuln.findings_by_severity.High || 0}</div>
          </div>
          <div className="bg-slate-950/80 border border-amber-900/40 rounded-xl p-3 sm:p-3.5">
            <div className="text-[10px] font-mono uppercase text-amber-400 font-bold">Medium</div>
            <div className="text-2xl font-bold font-mono text-amber-300 mt-0.5">{vuln.findings_by_severity.Medium || 0}</div>
          </div>
          <div className="bg-slate-950/80 border border-sky-900/40 rounded-xl p-3 sm:p-3.5">
            <div className="text-[10px] font-mono uppercase text-sky-400 font-bold">Low</div>
            <div className="text-2xl font-bold font-mono text-sky-300 mt-0.5">{vuln.findings_by_severity.Low || 0}</div>
          </div>
          <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-3 sm:p-3.5 col-span-2 sm:col-span-1">
            <div className="text-[10px] font-mono uppercase text-slate-400 font-bold">Informational</div>
            <div className="text-2xl font-bold font-mono text-slate-300 mt-0.5">{vuln.findings_by_severity.Informational || 0}</div>
          </div>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 pt-0.5">
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 text-xs flex justify-between items-center">
            <span className="text-slate-400">Awaiting Verification:</span>
            <span className="font-mono font-bold text-amber-400">{vuln.findings_awaiting_verification}</span>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 text-xs flex justify-between items-center">
            <span className="text-slate-400">Confirmed Issues:</span>
            <span className="font-mono font-bold text-emerald-400">{vuln.confirmed_findings}</span>
          </div>
          <div className="bg-slate-900 border border-slate-800 rounded-lg p-3 text-xs flex justify-between items-center">
            <span className="text-slate-400">Verified Resolved:</span>
            <span className="font-mono font-bold text-sky-400">{vuln.resolved_findings}</span>
          </div>
        </div>
      </section>

      {/* Modal: New Program */}
      {showProgramModal && (
        <ModalDialog
          isOpen={showProgramModal}
          onClose={() => setShowProgramModal(false)}
          title="Register Bug Bounty Program"
        >
          <form onSubmit={handleCreateProgram} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Program Name *</label>
              <input
                type="text"
                required
                placeholder="e.g. Acme Corp Public Bug Bounty"
                value={newProgramName}
                onChange={(e) => setNewProgramName(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:ring-1 focus:ring-cyan-500"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Platform</label>
              <select
                value={newProgramPlatform}
                onChange={(e) => setNewProgramPlatform(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
              >
                <option value="HackerOne">HackerOne</option>
                <option value="Bugcrowd">Bugcrowd</option>
                <option value="Intigriti">Intigriti</option>
                <option value="Direct / Private">Direct / Private VDP</option>
                <option value="Client Pentest">Client Pentest Contract</option>
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-slate-300 mb-1">Description / Rules</label>
              <textarea
                rows={3}
                placeholder="Optional scope description or rules of engagement..."
                value={newProgramDesc}
                onChange={(e) => setNewProgramDesc(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:ring-1 focus:ring-cyan-500"
              />
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowProgramModal(false)}
                className="px-3 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={creatingProgram || !newProgramName.trim()}
                className="px-4 py-1.5 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-slate-950 font-bold rounded-lg text-xs"
              >
                {creatingProgram ? 'Saving...' : 'Register Program'}
              </button>
            </div>
          </form>
        </ModalDialog>
      )}
    </div>
  );
};
