import React, { useState, useMemo } from 'react';
import {
  Crosshair,
  Plus,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  Trash2,
  ExternalLink,
  Lock,
  ArrowRight,
  ArrowLeft,
  Server,
  Activity,
  Check,
  FileCheck,
  Globe,
  Radio,
} from 'lucide-react';
import { Engagement } from '../types';
import { api } from '../services/api';
import { ModalDialog, Tooltip, ContextMenu, DropdownMenuItem } from '../components/floating';
import { formatErrorMessage } from '../utils/errorParser';

interface TargetsScopeProps {
  engagements: Engagement[];
  onRefresh: () => void;
  onSelectEngagement: (id: string) => void;
  selectedEngagementId?: string | null;
}

interface ParsedUrlResult {
  hostname: string;
  port: number;
  pathname: string;
  isLoopback: boolean;
  isCloudMetadata: boolean;
  isValid: boolean;
  error?: string;
}

interface ParsedPortsResult {
  ports: number[];
  isValid: boolean;
  error?: string;
}

function parseTargetUrl(rawUrl: string): ParsedUrlResult {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    return {
      hostname: '',
      port: 80,
      pathname: '/',
      isLoopback: false,
      isCloudMetadata: false,
      isValid: false,
      error: 'Target URL cannot be empty.',
    };
  }

  if (!/^https?:\/\//i.test(trimmed)) {
    return {
      hostname: '',
      port: 80,
      pathname: '/',
      isLoopback: false,
      isCloudMetadata: false,
      isValid: false,
      error: 'Target URL must begin with http:// or https://',
    };
  }

  if (trimmed.includes('@')) {
    return {
      hostname: '',
      port: 80,
      pathname: '/',
      isLoopback: false,
      isCloudMetadata: false,
      isValid: false,
      error: 'User credentials (userinfo) in target URLs are strictly forbidden by ScopeGuard.',
    };
  }

  try {
    const parsed = new URL(trimmed);
    const host = parsed.hostname.toLowerCase();
    const port = parsed.port
      ? parseInt(parsed.port, 10)
      : parsed.protocol === 'https:'
      ? 443
      : 80;

    const isLoopback =
      host === 'localhost' ||
      host === '127.0.0.1' ||
      host === '::1' ||
      host.startsWith('127.');

    const isCloudMetadata =
      host === '169.254.169.254' ||
      host === '100.100.100.200' ||
      host === 'fd00:ec2::254' ||
      host === 'metadata.google.internal' ||
      host.endsWith('.metadata.google.internal');

    return {
      hostname: host,
      port,
      pathname: parsed.pathname || '/',
      isLoopback,
      isCloudMetadata,
      isValid: true,
      error: isCloudMetadata
        ? 'Target matches cloud metadata service and is unconditionally blocked.'
        : undefined,
    };
  } catch {
    return {
      hostname: '',
      port: 80,
      pathname: '/',
      isLoopback: false,
      isCloudMetadata: false,
      isValid: false,
      error: 'Malformed URL format. Ensure valid host and port syntax.',
    };
  }
}

function parseAndValidatePorts(portsStr: string, primaryPort?: number): ParsedPortsResult {
  if (!portsStr.trim()) {
    const fallback = primaryPort ? [primaryPort] : [80, 443];
    return { ports: fallback, isValid: true };
  }

  const parts = portsStr
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);

  const ports: number[] = [];
  for (const part of parts) {
    const num = parseInt(part, 10);
    if (isNaN(num) || num < 1 || num > 65535 || String(num) !== part) {
      return {
        ports: [],
        isValid: false,
        error: `Port "${part}" is invalid. Destination ports must be integers between 1 and 65535.`,
      };
    }
    ports.push(num);
  }

  if (primaryPort && !ports.includes(primaryPort)) {
    ports.push(primaryPort);
  }

  return {
    ports: Array.from(new Set(ports)).sort((a, b) => a - b),
    isValid: true,
  };
}

export const TargetsScope: React.FC<TargetsScopeProps> = ({
  engagements,
  onRefresh,
  onSelectEngagement,
  selectedEngagementId,
}) => {
  const [showWizardModal, setShowWizardModal] = useState(false);
  const [wizardStep, setWizardStep] = useState(1);
  const [authorizingEng, setAuthorizingEng] = useState<Engagement | null>(null);
  const [analystName, setAnalystName] = useState('Operator');
  const [authBasis, setAuthBasis] = useState('Owner Consent');
  const [authConfirmed, setAuthConfirmed] = useState(false);
  const [deleteConfirmEng, setDeleteConfirmEng] = useState<Engagement | null>(null);
  const [showDeduplicateModal, setShowDeduplicateModal] = useState(false);
  const [cleaningDuplicates, setCleaningDuplicates] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  // Group engagements by normalized_url to detect duplicate scopes
  const duplicatesByUrl = useMemo(() => {
    const counts: Record<string, number> = {};
    for (const eng of engagements) {
      const url = (eng.target_definition?.normalized_url || '').toLowerCase();
      if (url) counts[url] = (counts[url] || 0) + 1;
    }
    return counts;
  }, [engagements]);

  const hasDuplicateScopes = Object.values(duplicatesByUrl).some((count) => count > 1);

  // Identify redundant pending duplicate engagements for safe cleanup
  const duplicatePendingEngagements = useMemo(() => {
    const urlGroups: Record<string, Engagement[]> = {};
    for (const eng of engagements) {
      const url = (eng.target_definition?.normalized_url || '').toLowerCase();
      if (!urlGroups[url]) urlGroups[url] = [];
      urlGroups[url].push(eng);
    }
    const toClean: Engagement[] = [];
    for (const [, list] of Object.entries(urlGroups)) {
      if (list.length > 1) {
        // Keep completed first, then latest created
        const sorted = [...list].sort((a, b) => {
          if (a.status === 'Completed' && b.status !== 'Completed') return -1;
          if (b.status === 'Completed' && a.status !== 'Completed') return 1;
          return new Date(b.created_at).getTime() - new Date(a.created_at).getTime();
        });
        // The first one is kept as primary; redundant pending entries can be cleaned
        const redundant = sorted.slice(1).filter((e) => e.status === 'Pending');
        toClean.push(...redundant);
      }
    }
    return toClean;
  }, [engagements]);

  const formatCardDate = (dateStr?: string) => {
    if (!dateStr) return '';
    try {
      const d = new Date(dateStr);
      return d.toLocaleDateString(undefined, {
        month: 'short',
        day: 'numeric',
        year: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      });
    } catch {
      return '';
    }
  };

  // 6-Step Wizard Form State (Target-independent & clean defaults)
  const [formData, setFormData] = useState({
    name: '',
    description: '',
    environment: 'production',
    raw_target: '',
    additional_hostnames: '',
    allow_subdomains: false,
    allow_private_network: false,
    custom_ports: '',
    analyst_name: 'Operator',
    authorization_basis: 'Owner Consent',
    permitted_methods: ['passive_recon', 'active_web', 'api_probing'],
    auth_declaration: false,
  });

  const resetWizard = () => {
    setWizardStep(1);
    setFormData({
      name: '',
      description: '',
      environment: 'production',
      raw_target: '',
      additional_hostnames: '',
      allow_subdomains: false,
      allow_private_network: false,
      custom_ports: '',
      analyst_name: 'Operator',
      authorization_basis: 'Owner Consent',
      permitted_methods: ['passive_recon', 'active_web', 'api_probing'],
      auth_declaration: false,
    });
    setErrorMsg(null);
  };

  const urlValidation = parseTargetUrl(formData.raw_target);
  const portValidation = parseAndValidatePorts(formData.custom_ports, urlValidation.isValid ? urlValidation.port : undefined);

  const isStepValid = (step: number): boolean => {
    switch (step) {
      case 1:
        return (
          formData.name.trim().length >= 2 &&
          formData.name.length <= 120 &&
          formData.description.length <= 500
        );
      case 2:
        return urlValidation.isValid && !urlValidation.isCloudMetadata;
      case 3:
        return portValidation.isValid;
      case 4:
        return true;
      case 5:
        return formData.analyst_name.trim().length >= 2 && formData.auth_declaration;
      case 6:
        return (
          formData.name.trim().length >= 2 &&
          urlValidation.isValid &&
          !urlValidation.isCloudMetadata &&
          portValidation.isValid &&
          formData.auth_declaration
        );
      default:
        return true;
    }
  };

  const handleCreateTarget = async () => {
    setErrorMsg(null);
    setLoading(true);

    try {
      if (!portValidation.isValid) {
        throw new Error(portValidation.error || 'Invalid destination port configuration.');
      }

      const additionalHosts = formData.additional_hostnames
        .split(',')
        .map((h) => h.trim().toLowerCase())
        .filter(Boolean);

      await api.createTarget({
        name: formData.name.trim(),
        description: formData.description.trim(),
        raw_target: formData.raw_target.trim(),
        allow_subdomains: formData.allow_subdomains,
        allow_private_network: formData.allow_private_network,
        allowed_ports: portValidation.ports,
        additional_hostnames: additionalHosts,
        environment: formData.environment,
        analyst_name: formData.analyst_name.trim() || undefined,
        authorization_basis: formData.authorization_basis,
        permitted_methods: formData.permitted_methods,
      });

      setShowWizardModal(false);
      resetWizard();
      onRefresh();
    } catch (err: unknown) {
      const msg = formatErrorMessage(err, 'Failed to create target engagement. Please check your inputs.');
      setErrorMsg(msg);
      console.error('[TargetScope] Registration error:', msg);
    } finally {
      setLoading(false);
    }
  };

  const handleAuthorize = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authorizingEng || !analystName.trim() || !authConfirmed) return;
    setLoading(true);
    try {
      await api.authorizeTarget(
        authorizingEng.engagement_id,
        analystName.trim(),
        authBasis,
        ['passive_recon', 'active_web', 'api_probing']
      );
      setAuthorizingEng(null);
      setAnalystName('Operator');
      setAuthConfirmed(false);
      onRefresh();
    } catch (err: unknown) {
      const msg = formatErrorMessage(err, 'Authorization acknowledgement failed.');
      setErrorMsg(msg);
      console.error('[TargetScope] Authorization error:', msg);
    } finally {
      setLoading(false);
    }
  };

  const handleCleanDuplicates = async () => {
    setCleaningDuplicates(true);
    try {
      for (const eng of duplicatePendingEngagements) {
        await api.deleteTarget(eng.engagement_id);
      }
      setShowDeduplicateModal(false);
      onRefresh();
    } catch (err: unknown) {
      const msg = formatErrorMessage(err, 'Failed to clean duplicate target scopes.');
      setErrorMsg(msg);
      console.error('[TargetScope] Deduplication error:', msg);
    } finally {
      setCleaningDuplicates(false);
    }
  };

  const handleDeleteTarget = async (eng: Engagement) => {
    setLoading(true);
    try {
      await api.deleteTarget(eng.engagement_id);
      setDeleteConfirmEng(null);
      onRefresh();
    } catch (err: unknown) {
      const msg = formatErrorMessage(err, 'Deletion failed.');
      setErrorMsg(msg);
      console.error('[TargetScope] Deletion error:', msg);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6 w-full max-w-[1600px] mx-auto">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2.5">
            <Crosshair className="w-6 h-6 text-cyan-400" />
            <span>Target Engagements & Scope Governance</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Server-side ScopeGuard boundary definitions. Dispatches are strictly gated to explicitly authorized web targets.
          </p>
        </div>

        <button
          data-testid="register-target-scope-btn"
          onClick={() => {
            resetWizard();
            setShowWizardModal(true);
          }}
          className="px-4 py-2.5 bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-bold rounded-lg text-xs flex items-center gap-2 shadow-lg shadow-emerald-950/30 transition-all cursor-pointer shrink-0"
        >
          <Plus className="w-4 h-4" />
          <span>Register Target Scope</span>
        </button>
      </div>

      {/* Duplicate Target Scope Awareness Banner */}
      {hasDuplicateScopes && (
        <div className="p-4 bg-amber-950/40 border border-amber-800/70 rounded-xl text-xs text-amber-200 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <AlertTriangle className="w-5 h-5 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-1">
              <div className="font-semibold text-amber-300 flex items-center gap-2">
                <span>Duplicate Target Scopes Detected</span>
                <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-amber-900/60 border border-amber-700/60">
                  ACTION RECOMMENDED
                </span>
              </div>
              <p className="text-amber-200/90 leading-relaxed">
                Multiple registered engagements share identical destination URLs. Each entry maintains separate audit trails. You can review and safely clean unassessed redundant duplicates.
              </p>
            </div>
          </div>
          {duplicatePendingEngagements.length > 0 && (
            <button
              onClick={() => setShowDeduplicateModal(true)}
              className="px-3.5 py-2 bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold rounded-lg text-xs shrink-0 cursor-pointer shadow transition-all flex items-center gap-1.5"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Clean Redundant Pending ({duplicatePendingEngagements.length})</span>
            </button>
          )}
        </div>
      )}

      {/* Target Engagement Cards Grid */}
      {engagements.length === 0 ? (
        <div className="bg-slate-900 border border-slate-800 rounded-2xl p-12 text-center max-w-md mx-auto space-y-4">
          <div className="w-12 h-12 rounded-xl bg-slate-800 flex items-center justify-center text-slate-400 mx-auto">
            <Crosshair className="w-6 h-6" />
          </div>
          <h3 className="text-sm font-semibold text-slate-200">No Target Engagements Registered</h3>
          <p className="text-xs text-slate-400">
            Define your authorized target boundaries to begin automated crawl discovery and vulnerability checks.
          </p>
          <button
            data-testid="register-target-scope-btn"
            onClick={() => {
              resetWizard();
              setShowWizardModal(true);
            }}
            className="px-4 py-2 bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold rounded-lg text-xs cursor-pointer"
          >
            Register Target Scope
          </button>
        </div>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-5">
          {engagements.map((eng) => {
            const isSelected = selectedEngagementId === eng.engagement_id;
            const isDuplicate = (duplicatesByUrl[eng.target_definition.normalized_url.toLowerCase()] || 0) > 1;

            const contextItems: DropdownMenuItem[] = [
              {
                id: 'select',
                label: 'Set as Active Target',
                icon: <Check className="w-3.5 h-3.5 text-emerald-400" />,
                onClick: () => onSelectEngagement(eng.engagement_id),
              },
              {
                id: 'authorize',
                label: eng.is_authorized ? 'Re-verify Authorization' : 'Authorize Target',
                icon: <FileCheck className="w-3.5 h-3.5 text-cyan-400" />,
                onClick: () => setAuthorizingEng(eng),
              },
              {
                id: 'sep',
                label: '',
                separator: true,
              },
              {
                id: 'delete',
                label: 'Delete Engagement',
                icon: <Trash2 className="w-3.5 h-3.5 text-rose-400" />,
                danger: true,
                onClick: () => setDeleteConfirmEng(eng),
              },
            ];

            return (
              <ContextMenu key={eng.engagement_id} items={contextItems}>
                <div
                  className={`bg-slate-900 border ${
                    isSelected
                      ? 'border-emerald-500/80 ring-1 ring-emerald-500/50 shadow-lg shadow-emerald-950/20'
                      : 'border-slate-800 hover:border-slate-700/80'
                  } rounded-xl p-5 shadow-sm space-y-4 transition-all`}
                >
                  {/* Top line */}
                  <div className="flex items-start justify-between gap-3">
                    <div className="space-y-1 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-1.5">
                        <h3 className="text-sm font-bold text-slate-100 truncate">{eng.name}</h3>
                        {isSelected && (
                          <span className="inline-flex items-center gap-1 text-[10px] font-mono text-emerald-400 bg-emerald-950/80 border border-emerald-800 px-2 py-0.5 rounded font-bold">
                            <Check className="w-2.5 h-2.5" /> ACTIVE
                          </span>
                        )}
                        <span className={`inline-flex items-center text-[10px] font-mono px-2 py-0.5 rounded border uppercase font-semibold ${
                          (eng.target_definition.environment || 'production') === 'production'
                            ? 'bg-rose-950/60 text-rose-300 border-rose-800/80'
                            : (eng.target_definition.environment || 'production') === 'staging'
                            ? 'bg-amber-950/60 text-amber-300 border-amber-800/80'
                            : (eng.target_definition.environment || 'production') === 'local-lab'
                            ? 'bg-cyan-950/60 text-cyan-300 border-cyan-800/80'
                            : 'bg-blue-950/60 text-blue-300 border-blue-800/80'
                        }`}>
                          {eng.target_definition.environment || 'production'}
                        </span>
                        {eng.is_authorized ? (
                          <span className="inline-flex items-center gap-1 text-[10px] font-mono text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-2 py-0.5 rounded font-semibold">
                            AUTHORIZED
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-[10px] font-mono text-rose-400 bg-rose-950/60 border border-rose-800/80 px-2 py-0.5 rounded font-semibold">
                            UNAUTHORIZED
                          </span>
                        )}
                        {isDuplicate && (
                          <span className="inline-flex items-center gap-1 text-[10px] font-mono text-amber-400 bg-amber-950/80 border border-amber-800/80 px-2 py-0.5 rounded font-semibold">
                            DUPLICATE
                          </span>
                        )}
                      </div>
                      <code className="text-xs font-mono text-cyan-300 block truncate">
                        {eng.target_definition.normalized_url}
                      </code>
                    </div>

                    <div className="flex items-center gap-1.5 shrink-0">
                      {!eng.is_authorized && (
                        <button
                          onClick={() => setAuthorizingEng(eng)}
                          className="px-2.5 py-1 text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 text-slate-950 rounded transition-colors"
                        >
                          Authorize
                        </button>
                      )}
                      <button
                        onClick={() => setDeleteConfirmEng(eng)}
                        className="p-1.5 text-slate-400 hover:text-rose-400 hover:bg-slate-800 rounded transition-colors"
                        aria-label="Delete engagement"
                        title="Delete engagement scope"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>

                  {/* Creation Meta & ID */}
                  <div className="flex items-center justify-between text-[10px] font-mono text-slate-500 pb-1 border-b border-slate-800/70">
                    <span>Created: {formatCardDate(eng.created_at)}</span>
                    <span className="text-slate-400 font-semibold">ID: #{eng.engagement_id.slice(0, 8)}</span>
                  </div>

                  {/* Description */}
                  {eng.description && (
                    <p className="text-xs text-slate-400 line-clamp-2 break-words">{eng.description}</p>
                  )}

                  {/* Scope Governance Metadata */}
                  <div className="grid grid-cols-2 gap-2 text-[11px] font-mono bg-slate-950/60 p-3 rounded-lg border border-slate-800/80">
                    <div>
                      <span className="text-slate-400">Subdomains: </span>
                      <span className="text-slate-200">
                        {eng.target_definition.allow_subdomains ? 'Permitted (*)' : 'Strict'}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-400">Allowed Ports: </span>
                      <span className="text-cyan-300">
                        {eng.target_definition.allowed_ports.join(', ')}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-400">Basis: </span>
                      <span className="text-slate-200">
                        {eng.authorization?.authorization_basis || 'Consent Verified'}
                      </span>
                    </div>
                    <div>
                      <span className="text-slate-400">Lab Exception: </span>
                      <span className={eng.target_definition.allow_private_network ? 'text-emerald-400 font-bold' : 'text-slate-200'}>
                        {eng.target_definition.allow_private_network ? 'Enabled (Loopback)' : 'Disabled'}
                      </span>
                    </div>
                  </div>

                  {eng.target_definition.additional_hostnames && eng.target_definition.additional_hostnames.length > 0 && (
                    <div className="text-[10px] font-mono bg-slate-950/40 p-2 rounded border border-slate-800 text-slate-400">
                      <span className="text-slate-500 uppercase font-semibold">Additional Hosts: </span>
                      <span className="text-slate-300">{eng.target_definition.additional_hostnames.join(', ')}</span>
                    </div>
                  )}

                  {/* Card Actions */}
                  <div className="flex items-center justify-between pt-1">
                    {isSelected ? (
                      <span className="text-xs font-mono font-semibold text-emerald-400 flex items-center gap-1.5">
                        <Check className="w-3.5 h-3.5" /> Active Target Scope
                      </span>
                    ) : (
                      <button
                        onClick={() => onSelectEngagement(eng.engagement_id)}
                        className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 flex items-center gap-1 cursor-pointer"
                      >
                        <span>Set as Active Target</span>
                        <ArrowRight className="w-3.5 h-3.5" />
                      </button>
                    )}

                    {eng.authorization && (
                      <span className="text-[10px] font-mono text-slate-400">
                        Authorized by: {eng.authorization.analyst_name}
                      </span>
                    )}
                  </div>
                </div>
              </ContextMenu>
            );
          })}
        </div>
      )}

      {/* 6-Step Target Creation Wizard (Floating UI ModalDialog) */}
      <ModalDialog
        isOpen={showWizardModal}
        onClose={() => setShowWizardModal(false)}
        title={`Register Target Scope — Step ${wizardStep} of 6`}
        subtitle="Follow the structured governance sequence to define and authorize web assessment boundaries."
        maxWidth="xl"
        footer={
          <div className="flex items-center justify-between w-full">
            <div>
              {wizardStep > 1 && (
                <button
                  data-testid="wizard-prev-btn"
                  onClick={() => setWizardStep(wizardStep - 1)}
                  disabled={loading}
                  className="px-3.5 py-2 text-xs font-medium text-slate-300 hover:text-slate-100 hover:bg-slate-800 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                >
                  <ArrowLeft className="w-3.5 h-3.5" />
                  <span>Previous</span>
                </button>
              )}
            </div>

            <div className="flex items-center gap-2">
              <button
                onClick={() => setShowWizardModal(false)}
                className="px-3.5 py-2 text-xs font-medium text-slate-400 hover:text-slate-200 rounded-lg cursor-pointer"
              >
                Cancel
              </button>

              {wizardStep < 6 ? (
                <button
                  data-testid="wizard-next-btn"
                  onClick={() => setWizardStep(wizardStep + 1)}
                  disabled={!isStepValid(wizardStep)}
                  className="px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 rounded-lg flex items-center gap-1.5 transition-colors cursor-pointer"
                >
                  <span>Next Step</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              ) : (
                <button
                  data-testid="wizard-submit-btn"
                  onClick={handleCreateTarget}
                  disabled={loading || !isStepValid(6)}
                  className="px-5 py-2 text-xs font-bold bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 rounded-lg flex items-center gap-1.5 shadow-lg shadow-emerald-950/40 cursor-pointer"
                >
                  <Check className="w-4 h-4" />
                  <span>{loading ? 'Creating...' : 'Create & Enforce Target Scope'}</span>
                </button>
              )}
            </div>
          </div>
        }
      >
        <div className="space-y-4">
          {/* Step Progress Bar */}
          <div className="grid grid-cols-6 gap-1 mb-5">
            {[1, 2, 3, 4, 5, 6].map((step) => (
              <div
                key={step}
                className={`h-1.5 rounded-full transition-colors ${
                  wizardStep >= step ? 'bg-gradient-to-r from-emerald-500 to-cyan-500' : 'bg-slate-800'
                }`}
              />
            ))}
          </div>

          {errorMsg && (
            <div data-testid="wizard-error-banner" className="p-3 rounded-lg bg-rose-950/70 border border-rose-800/90 text-rose-300 text-xs flex items-start gap-2 animate-in fade-in">
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
              <div className="flex-1 break-words leading-relaxed font-sans">{errorMsg}</div>
            </div>
          )}

          {/* Step 1: Engagement Details */}
          {wizardStep === 1 && (
            <div className="space-y-4 animate-in fade-in duration-150">
              <div className="text-xs font-semibold uppercase text-cyan-400 tracking-wider font-mono">
                Step 1: Engagement Details & Environment
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-xs font-medium text-slate-200">
                    Engagement Name <span className="text-rose-400">*</span>
                  </label>
                  <span
                    className={`text-[11px] font-mono ${
                      formData.name.length > 120
                        ? 'text-rose-400 font-bold'
                        : formData.name.length > 100
                        ? 'text-amber-400'
                        : 'text-slate-500'
                    }`}
                  >
                    {formData.name.length} / 120
                  </span>
                </div>
                <input
                  type="text"
                  maxLength={120}
                  data-testid="wizard-name-input"
                  value={formData.name}
                  onChange={(e) => setFormData({ ...formData, name: e.target.value })}
                  placeholder="e.g. Production Web Portal — Acme Cloud"
                  className={`w-full px-3 py-2 text-xs bg-slate-950 border ${
                    formData.name.trim().length > 0 && formData.name.trim().length < 2
                      ? 'border-amber-500'
                      : 'border-slate-700'
                  } rounded-lg text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500`}
                  autoFocus
                />
                <p className="text-[11px] text-slate-400 mt-1">
                  Enter a concise title (2–120 characters) identifying this authorized testing scope.
                </p>
                {formData.name.trim().length > 0 && formData.name.trim().length < 2 && (
                  <p className="text-[11px] text-amber-400 mt-1">
                    Engagement name must be at least 2 characters.
                  </p>
                )}
              </div>

              {/* Environment Selection */}
              <div>
                <label className="block text-xs font-medium text-slate-200 mb-1.5">
                  Deployment Environment <span className="text-rose-400">*</span>
                </label>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
                  {[
                    { id: 'production', label: 'Production', desc: 'Live external web app' },
                    { id: 'staging', label: 'Staging', desc: 'Pre-production test tier' },
                    { id: 'development', label: 'Development', desc: 'Internal dev / QA tier' },
                    { id: 'local-lab', label: 'Local Lab', desc: 'Offline container testbed' },
                  ].map((env) => (
                    <button
                      key={env.id}
                      type="button"
                      onClick={() => setFormData({ ...formData, environment: env.id })}
                      className={`p-2.5 rounded-lg border text-left transition-all cursor-pointer ${
                        formData.environment === env.id
                          ? 'border-cyan-500 bg-cyan-950/40 text-cyan-200 ring-1 ring-cyan-500'
                          : 'border-slate-800 bg-slate-950/60 text-slate-300 hover:border-slate-700'
                      }`}
                    >
                      <div className="text-xs font-semibold">{env.label}</div>
                      <div className="text-[10px] text-slate-400 mt-0.5">{env.desc}</div>
                    </button>
                  ))}
                </div>
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-xs font-medium text-slate-200">
                    Assessment Purpose / Description
                  </label>
                  <span
                    className={`text-[11px] font-mono ${
                      formData.description.length > 500
                        ? 'text-rose-400 font-bold'
                        : formData.description.length > 450
                        ? 'text-amber-400'
                        : 'text-slate-500'
                    }`}
                  >
                    {formData.description.length} / 500
                  </span>
                </div>
                <textarea
                  maxLength={500}
                  data-testid="wizard-description-input"
                  value={formData.description}
                  onChange={(e) => setFormData({ ...formData, description: e.target.value })}
                  placeholder="e.g. Authorized defensive posture assessment against primary customer-facing portal and API routes..."
                  rows={2}
                  className="w-full px-3 py-2 text-xs bg-slate-950 border border-slate-700 rounded-lg text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500 resize-none"
                />
                <p className="text-[11px] text-slate-400 mt-1">
                  Optional notes, compliance frameworks, or scope guidelines (max 500 characters).
                </p>
              </div>
            </div>
          )}

          {/* Step 2: Authorized Target URL */}
          {wizardStep === 2 && (
            <div className="space-y-4 animate-in fade-in duration-150">
              <div className="text-xs font-semibold uppercase text-cyan-400 tracking-wider font-mono">
                Step 2: Target Endpoint URL
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-200 mb-1">
                  Target Root URL <span className="text-rose-400">*</span>
                </label>
                <input
                  type="text"
                  data-testid="wizard-target-input"
                  value={formData.raw_target}
                  onChange={(e) => {
                    const val = e.target.value;
                    const parsed = parseTargetUrl(val);
                    setFormData((prev) => {
                      let nextPorts = prev.custom_ports;
                      if (!prev.custom_ports || prev.custom_ports === '3000' || prev.custom_ports === '80, 443' || prev.custom_ports === '80' || prev.custom_ports === '443') {
                        if (parsed.isValid && parsed.port) {
                          nextPorts = String(parsed.port);
                        }
                      }
                      let nextEnv = prev.environment;
                      let nextAllowPrivate = prev.allow_private_network;
                      if (parsed.isValid && parsed.isLoopback && prev.environment === 'production') {
                        nextEnv = 'local-lab';
                        nextAllowPrivate = true;
                      }
                      return {
                        ...prev,
                        raw_target: val,
                        custom_ports: nextPorts,
                        environment: nextEnv,
                        allow_private_network: nextAllowPrivate,
                      };
                    });
                  }}
                  placeholder="https://app.example.com/ or https://api.staging.example.com:8443/"
                  className={`w-full px-3 py-2 text-xs font-mono bg-slate-950 border ${
                    !urlValidation.isValid && formData.raw_target.trim()
                      ? 'border-rose-500'
                      : 'border-slate-700'
                  } rounded-lg text-cyan-300 placeholder-slate-500 focus:outline-none focus:border-cyan-500`}
                  autoFocus
                />
                {!urlValidation.isValid && formData.raw_target.trim() && (
                  <p className="text-[11px] text-rose-400 mt-1 font-mono">
                    {urlValidation.error}
                  </p>
                )}
                {urlValidation.isValid && urlValidation.isLoopback && (
                  <div className="mt-2.5 p-2.5 rounded-lg bg-amber-950/40 border border-amber-800/60 text-amber-300 text-xs flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold">Local Lab / Loopback Detected</div>
                      <div className="text-[11px] text-amber-300/80 mt-0.5">
                        Target points to local loopback (<code>{urlValidation.hostname}</code>). Ensure you enable Private-Network / Lab Mode in Step 4 for container or test service testing.
                      </div>
                    </div>
                  </div>
                )}
                {urlValidation.isValid && (
                  (() => {
                    const duplicateMatch = engagements.find((e) => {
                      try {
                        const u1 = new URL(e.target_definition.normalized_url);
                        const u2 = new URL(formData.raw_target);
                        return u1.origin === u2.origin;
                      } catch {
                        return false;
                      }
                    });
                    if (!duplicateMatch) return null;
                    return (
                      <div className="mt-2.5 p-2.5 rounded-lg bg-amber-950/30 border border-amber-800/50 text-amber-300 text-xs flex items-start gap-2">
                        <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                        <div>
                          <div className="font-semibold">Existing Scope Notice</div>
                          <div className="text-[11px] text-amber-300/80 mt-0.5">
                            Target <strong>{duplicateMatch.name}</strong> (#{duplicateMatch.engagement_id.slice(0, 8)}) is already configured for this origin. Proceeding creates a distinct scope record.
                          </div>
                        </div>
                      </div>
                    );
                  })()
                )}
                {urlValidation.isValid && urlValidation.isCloudMetadata && (
                  <div className="mt-2.5 p-2.5 rounded-lg bg-rose-950/60 border border-rose-800/80 text-rose-300 text-xs flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold">Cloud Metadata Target Forbidden</div>
                      <div className="text-[11px] text-rose-300/80 mt-0.5">
                        ScopeGuard unconditionally blocks access to cloud metadata services (<code>{urlValidation.hostname}</code>).
                      </div>
                    </div>
                  </div>
                )}
                <p className="text-[11px] text-slate-400 mt-1.5">
                  ScopeGuard will normalize this URL, extract the canonical hostname, scheme, and destination port.
                </p>
              </div>

              <div className="bg-slate-950/80 p-3.5 rounded-lg border border-slate-800 text-xs space-y-1.5 font-mono">
                <div className="text-slate-400">// Supported Target Examples:</div>
                <div className="text-cyan-400">https://app.example.com/ (Production Web App)</div>
                <div className="text-sky-400">https://api.example.com:8443/ (Staging API / Custom Port)</div>
                <div className="text-emerald-400">http://127.0.0.1:8080/ (Local Container Lab)</div>
              </div>
            </div>
          )}

          {/* Step 3: Scope Boundaries */}
          {wizardStep === 3 && (
            <div className="space-y-4 animate-in fade-in duration-150">
              <div className="text-xs font-semibold uppercase text-cyan-400 tracking-wider font-mono">
                Step 3: Scope Boundaries, Ports & Multiple Hosts
              </div>

              <div className="space-y-3 bg-slate-950/60 p-4 rounded-xl border border-slate-800">
                <label className="flex items-start gap-3 cursor-pointer">
                  <input
                    type="checkbox"
                    data-testid="wizard-subdomains-checkbox"
                    checked={formData.allow_subdomains}
                    onChange={(e) => setFormData({ ...formData, allow_subdomains: e.target.checked })}
                    className="mt-0.5 rounded border-slate-700 text-cyan-500 focus:ring-0 bg-slate-900"
                  />
                  <div>
                    <div className="text-xs font-semibold text-slate-200">Include All Subdomains (*.domain.com)</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      When enabled, any child host under the canonical domain is considered in-scope. When disabled, only the exact host is evaluated.
                    </div>
                  </div>
                </label>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-200 mb-1">
                  Additional Authorized Hostnames (Optional, comma-separated)
                </label>
                <input
                  type="text"
                  data-testid="wizard-additional-hosts-input"
                  value={formData.additional_hostnames}
                  onChange={(e) => setFormData({ ...formData, additional_hostnames: e.target.value })}
                  placeholder="e.g. api.example.com, auth.example.com, cdn.example.com"
                  className="w-full px-3 py-2 text-xs font-mono bg-slate-950 border border-slate-700 rounded-lg text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
                <p className="text-[11px] text-slate-400 mt-1">
                  Authorize additional specific hostnames or API gateways belonging to this same engagement scope.
                </p>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-200 mb-1">
                  Allowed Destination Ports (comma-separated)
                </label>
                <input
                  type="text"
                  data-testid="wizard-ports-input"
                  value={formData.custom_ports || (urlValidation.isValid ? String(urlValidation.port) : '80, 443')}
                  onChange={(e) => setFormData({ ...formData, custom_ports: e.target.value })}
                  placeholder="e.g. 443, 8443 or 80, 443, 8080"
                  className={`w-full px-3 py-2 text-xs font-mono bg-slate-950 border ${
                    !portValidation.isValid ? 'border-rose-500' : 'border-slate-700'
                  } rounded-lg text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500`}
                />
                {!portValidation.isValid && (
                  <p className="text-[11px] text-rose-400 mt-1 font-mono">
                    {portValidation.error}
                  </p>
                )}
                <p className="text-[11px] text-slate-400 mt-1">
                  Requests targeting any TCP port outside this whitelist are immediately dropped by ScopeGuard.
                </p>
              </div>
            </div>
          )}

          {/* Step 4: Safety Restrictions & Lab Mode */}
          {wizardStep === 4 && (
            <div className="space-y-4 animate-in fade-in duration-150">
              <div className="text-xs font-semibold uppercase text-cyan-400 tracking-wider font-mono">
                Step 4: Safety Restrictions & Lab Mode
              </div>

              <div className="bg-slate-950/60 p-4 rounded-xl border border-slate-800 space-y-3">
                <label className="flex items-start gap-3 cursor-pointer">
                  <input
                    type="checkbox"
                    data-testid="wizard-private-net-checkbox"
                    checked={formData.allow_private_network}
                    onChange={(e) => setFormData({ ...formData, allow_private_network: e.target.checked })}
                    className="mt-0.5 rounded border-slate-700 text-cyan-500 focus:ring-0 bg-slate-900"
                  />
                  <div>
                    <div className="text-xs font-semibold text-slate-200 flex items-center gap-2">
                      <span>Enable Private-Network / Lab Mode</span>
                      <span className="text-[10px] font-mono text-cyan-400 bg-cyan-950 px-1.5 py-0.5 rounded border border-cyan-800/60">
                        LAB TESTING
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                      Permits connections to local loopback (<code>127.0.0.1</code> / <code>localhost</code>) and authorized private subnets for local testing containers (e.g. Juice Shop, DVWA, local microservices). All unroutable cloud metadata (<code>169.254.169.254</code>) remains unconditionally blocked.
                    </div>
                  </div>
                </label>
              </div>

              <div className="bg-emerald-950/30 border border-emerald-800/50 rounded-lg p-3 text-xs text-emerald-300 space-y-1">
                <div className="font-semibold flex items-center gap-1.5">
                  <ShieldCheck className="w-4 h-4 text-emerald-400" />
                  Code-Enforced Invariants Active
                </div>
                <div className="text-[11px] text-emerald-400/80">
                  HTTP verb constraints (GET, HEAD, OPTIONS only) and automated secret redaction are always active.
                </div>
              </div>
            </div>
          )}

          {/* Step 5: Operator Authorization Declaration */}
          {wizardStep === 5 && (
            <div className="space-y-4 animate-in fade-in duration-150">
              <div className="text-xs font-semibold uppercase text-cyan-400 tracking-wider font-mono">
                Step 5: Operator Authorization & Legal Basis
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-200 mb-1">
                  Authorizing Operator Name <span className="text-rose-400">*</span>
                </label>
                <input
                  type="text"
                  data-testid="wizard-analyst-input"
                  value={formData.analyst_name}
                  onChange={(e) => setFormData({ ...formData, analyst_name: e.target.value })}
                  placeholder="e.g. Local Operator or Bug Hunter handle"
                  className="w-full px-3 py-2 text-xs bg-slate-950 border border-slate-700 rounded-lg text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-200 mb-1">
                  Authorization Basis / Scope Agreement <span className="text-rose-400">*</span>
                </label>
                <select
                  value={formData.authorization_basis}
                  onChange={(e) => setFormData({ ...formData, authorization_basis: e.target.value })}
                  className="w-full px-3 py-2 text-xs bg-slate-950 border border-slate-700 rounded-lg text-slate-100 focus:outline-none focus:border-cyan-500 cursor-pointer"
                >
                  <option value="Owner Consent">Owner Consent (Direct Written Consent)</option>
                  <option value="Bug Bounty Program">Bug Bounty Program (Public / Private Scope Agreement)</option>
                  <option value="Internal Security Audit">Internal Security Audit (Organization-Owned Application)</option>
                  <option value="Client Pentest Contract">Client Pentest Contract (Third-Party Assessment)</option>
                </select>
                <p className="text-[11px] text-slate-400 mt-1">
                  Records the legal and organizational basis authorizing active defensive security testing.
                </p>
              </div>

              <div className="bg-slate-950/80 p-4 rounded-xl border border-slate-800 space-y-3">
                <label className="flex items-start gap-3 cursor-pointer">
                  <input
                    type="checkbox"
                    data-testid="wizard-auth-decl-checkbox"
                    checked={formData.auth_declaration}
                    onChange={(e) => setFormData({ ...formData, auth_declaration: e.target.checked })}
                    className="mt-0.5 rounded border-slate-700 text-cyan-500 focus:ring-0 bg-slate-900"
                  />
                  <div className="text-xs text-slate-300 leading-relaxed">
                    I declare and certify that I hold explicit legal authorization and written consent from the application owner or authorized bug bounty program to perform defensive security assessments against this target URL.
                  </div>
                </label>
              </div>
            </div>
          )}

          {/* Step 6: Review Scope Boundaries & Final Confirmation */}
          {wizardStep === 6 && (
            <div className="space-y-3.5 animate-in fade-in duration-150">
              <div className="flex items-center justify-between pb-2 border-b border-slate-800">
                <div className="text-xs font-semibold uppercase text-cyan-400 tracking-wider font-mono">
                  Step 6: Review Scope Boundaries & Final Confirmation
                </div>
                <div className="text-[11px] text-emerald-400 font-mono flex items-center gap-1">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>PRE-FLIGHT VALIDATED</span>
                </div>
              </div>

              {/* Scroll-contained structured summary */}
              <div data-testid="wizard-step6-review" className="max-h-[50vh] overflow-y-auto space-y-2.5 pr-1 text-xs">
                {/* 1. Engagement Name & Environment */}
                <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 flex items-center justify-between">
                  <div>
                    <div className="text-[10px] uppercase font-mono text-slate-500">Engagement Name</div>
                    <div className="text-sm font-bold text-slate-100 break-words mt-0.5">{formData.name}</div>
                  </div>
                  <span className="text-[10px] font-mono font-bold uppercase px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800">
                    {formData.environment}
                  </span>
                </div>

                {/* 2. Assessment Description */}
                <div className="bg-slate-950 p-3 rounded-lg border border-slate-800">
                  <div className="text-[10px] uppercase font-mono text-slate-500">Assessment Purpose / Scope Notes</div>
                  <div className="text-xs text-slate-300 break-words max-h-24 overflow-y-auto mt-0.5 whitespace-pre-wrap leading-relaxed">
                    {formData.description ? (
                      formData.description
                    ) : (
                      <span className="text-slate-600 italic">No description provided</span>
                    )}
                  </div>
                </div>

                {/* 3. Target URL & Authorized Hostname */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800">
                    <div className="text-[10px] uppercase font-mono text-slate-500">Target Root URL</div>
                    <code className="text-xs font-mono text-cyan-300 break-all block mt-0.5">
                      {formData.raw_target}
                    </code>
                  </div>
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800">
                    <div className="text-[10px] uppercase font-mono text-slate-500">Authorized Hostname</div>
                    <div className="text-xs font-mono text-emerald-400 font-semibold truncate mt-0.5">
                      {urlValidation.hostname || 'Canonical Host'}
                    </div>
                  </div>
                </div>

                {/* 3b. Additional Hostnames if present */}
                {formData.additional_hostnames.trim() && (
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800">
                    <div className="text-[10px] uppercase font-mono text-slate-500">Additional Authorized Hostnames</div>
                    <div className="text-xs font-mono text-sky-300 break-all mt-0.5">
                      {formData.additional_hostnames}
                    </div>
                  </div>
                )}

                {/* 4. Ports & Paths */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800">
                    <div className="text-[10px] uppercase font-mono text-slate-500">Permitted TCP Ports</div>
                    <div className="text-xs font-mono text-cyan-300 font-semibold mt-0.5">
                      {portValidation.ports.join(', ')}
                    </div>
                  </div>
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800">
                    <div className="text-[10px] uppercase font-mono text-slate-500">Path Scope</div>
                    <div className="text-xs font-mono text-slate-200 mt-0.5">
                      {urlValidation.pathname === '/'
                        ? '/ (Recursive In-Scope Routes)'
                        : `${urlValidation.pathname} (and subpaths)`}
                    </div>
                  </div>
                </div>

                {/* 5. Allowed Verbs & Subdomain Policy */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800">
                    <div className="text-[10px] uppercase font-mono text-slate-500">Permitted HTTP Methods</div>
                    <div className="text-xs font-mono text-emerald-400 font-bold mt-0.5">
                      GET, HEAD, OPTIONS <span className="text-[10px] text-slate-400 font-normal">(Safe Read-Only)</span>
                    </div>
                  </div>
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800">
                    <div className="text-[10px] uppercase font-mono text-slate-500">Subdomain Policy</div>
                    <div className="text-xs font-mono text-slate-200 mt-0.5">
                      {formData.allow_subdomains ? (
                        <span className="text-cyan-400 font-semibold">Permitted (*.child domains)</span>
                      ) : (
                        <span className="text-slate-300">Strict Host Only (Exact match)</span>
                      )}
                    </div>
                  </div>
                </div>

                {/* 6. Private-Network & Operator Authorization */}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800">
                    <div className="text-[10px] uppercase font-mono text-slate-500">Private-Network / Lab Mode</div>
                    <div className="text-xs font-mono mt-0.5">
                      {formData.allow_private_network ? (
                        <span className="text-emerald-400 font-bold">Authorized (Local Loopback / Private Lab Mode)</span>
                      ) : (
                        <span className="text-slate-400">Prohibited (RFC 1918 Blocked)</span>
                      )}
                    </div>
                  </div>
                  <div className="bg-slate-950 p-3 rounded-lg border border-slate-800">
                    <div className="text-[10px] uppercase font-mono text-slate-500">Operator Authorization</div>
                    <div className="text-xs font-mono text-emerald-400 font-semibold flex items-center gap-1.5 mt-0.5">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                      <span className="truncate">{formData.analyst_name} ({formData.authorization_basis})</span>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>
      </ModalDialog>

      {/* Target Authorization Modal */}
      <ModalDialog
        isOpen={Boolean(authorizingEng)}
        onClose={() => setAuthorizingEng(null)}
        title="Sign Scope Authorization Record"
        subtitle={authorizingEng?.name}
        maxWidth="md"
        footer={
          <div className="flex items-center justify-end gap-2 w-full">
            <button
              onClick={() => setAuthorizingEng(null)}
              className="px-3.5 py-2 text-xs font-medium text-slate-400 hover:text-slate-200 rounded-lg cursor-pointer"
            >
              Cancel
            </button>
            <button
              onClick={handleAuthorize}
              disabled={loading || !analystName.trim() || !authConfirmed}
              className="px-4 py-2 text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 rounded-lg transition-colors cursor-pointer"
            >
              {loading ? 'Signing...' : 'Sign & Authorize'}
            </button>
          </div>
        }
      >
        <div className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-200 mb-1">
              Operator Name <span className="text-rose-400">*</span>
            </label>
            <input
              type="text"
              value={analystName}
              onChange={(e) => setAnalystName(e.target.value)}
              placeholder="e.g. Local Operator or Bug Hunter handle"
              className="w-full px-3 py-2 text-xs bg-slate-950 border border-slate-700 rounded-lg text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              autoFocus
            />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-200 mb-1">
              Authorization Basis / Scope Agreement
            </label>
            <select
              value={authBasis}
              onChange={(e) => setAuthBasis(e.target.value)}
              className="w-full px-3 py-2 text-xs bg-slate-950 border border-slate-700 rounded-lg text-slate-100 focus:outline-none focus:border-cyan-500 cursor-pointer"
            >
              <option value="Owner Consent">Owner Consent (Direct Written Consent)</option>
              <option value="Bug Bounty Program">Bug Bounty Program (Public / Private Scope Agreement)</option>
              <option value="Internal Security Audit">Internal Security Audit (Organization-Owned Application)</option>
              <option value="Client Pentest Contract">Client Pentest Contract (Third-Party Assessment)</option>
            </select>
          </div>

          <label className="flex items-start gap-3 p-3 bg-slate-950/60 rounded-lg border border-slate-800 cursor-pointer">
            <input
              type="checkbox"
              checked={authConfirmed}
              onChange={(e) => setAuthConfirmed(e.target.checked)}
              className="mt-0.5 rounded border-slate-700 text-cyan-500 focus:ring-0 bg-slate-900"
            />
            <span className="text-xs text-slate-300 leading-relaxed">
              I certify that this target scope has been authorized for defensive security testing under the selected legal basis.
            </span>
          </label>
        </div>
      </ModalDialog>

      {/* Deduplication Confirmation Modal */}
      <ModalDialog
        isOpen={showDeduplicateModal}
        onClose={() => setShowDeduplicateModal(false)}
        title="Deduplicate Redundant Target Scopes"
        subtitle="Clean un-assessed pending duplicate targets while preserving primary assessment records."
        maxWidth="lg"
        footer={
          <div className="flex items-center justify-end gap-2 w-full">
            <button
              onClick={() => setShowDeduplicateModal(false)}
              className="px-3.5 py-2 text-xs font-medium text-slate-400 hover:text-slate-200 rounded-lg cursor-pointer"
            >
              Cancel
            </button>
            <button
              onClick={handleCleanDuplicates}
              disabled={cleaningDuplicates || duplicatePendingEngagements.length === 0}
              className="px-4 py-2 text-xs font-bold bg-amber-500 hover:bg-amber-400 disabled:opacity-50 text-slate-950 rounded-lg transition-colors cursor-pointer flex items-center gap-1.5"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>{cleaningDuplicates ? 'Cleaning...' : `Clean ${duplicatePendingEngagements.length} Pending Duplicates`}</span>
            </button>
          </div>
        }
      >
        <div className="space-y-3 text-xs text-slate-300">
          <p className="leading-relaxed">
            The following <strong className="text-amber-300">{duplicatePendingEngagements.length}</strong> engagement(s) share identical destination URLs with existing primary records and are currently in <strong className="text-slate-200">Pending</strong> status with no historical findings:
          </p>

          <div className="max-h-48 overflow-y-auto space-y-1.5 pr-1">
            {duplicatePendingEngagements.map((eng) => (
              <div
                key={eng.engagement_id}
                className="p-2.5 bg-slate-950/80 border border-slate-800 rounded-lg flex items-center justify-between text-xs"
              >
                <div>
                  <div className="font-semibold text-slate-200">{eng.name}</div>
                  <div className="text-[10px] font-mono text-slate-400">
                    {eng.target_definition.normalized_url} • Created {formatCardDate(eng.created_at)}
                  </div>
                </div>
                <span className="text-[10px] font-mono text-amber-400 bg-amber-950/60 px-1.5 py-0.5 rounded border border-amber-800/60">
                  #{eng.engagement_id.slice(0, 8)}
                </span>
              </div>
            ))}
          </div>

          <p className="text-[11px] text-slate-400 italic">
            Cleaning will safely remove these redundant pending records while retaining your primary active engagement and audit history.
          </p>
        </div>
      </ModalDialog>

      {/* Deletion Confirmation Modal */}
      <ModalDialog
        isOpen={Boolean(deleteConfirmEng)}
        onClose={() => setDeleteConfirmEng(null)}
        title="Confirm Target Deletion"
        subtitle="This action permanently removes the target engagement and historical route inventories."
        maxWidth="md"
        footer={
          <div className="flex items-center justify-end gap-2 w-full">
            <button
              onClick={() => setDeleteConfirmEng(null)}
              className="px-3.5 py-2 text-xs font-medium text-slate-400 hover:text-slate-200 rounded-lg cursor-pointer"
            >
              Cancel
            </button>
            <button
              onClick={() => deleteConfirmEng && handleDeleteTarget(deleteConfirmEng)}
              disabled={loading}
              className="px-4 py-2 text-xs font-semibold bg-rose-500 hover:bg-rose-400 disabled:opacity-50 text-white rounded-lg transition-colors cursor-pointer"
            >
              {loading ? 'Deleting...' : 'Delete Target'}
            </button>
          </div>
        }
      >
        <p className="text-xs text-slate-300 leading-relaxed">
          Are you sure you want to delete engagement{' '}
          <strong className="text-rose-400">{deleteConfirmEng?.name}</strong>? All associated route records and assessment findings will be removed.
        </p>
      </ModalDialog>
    </div>
  );
};

