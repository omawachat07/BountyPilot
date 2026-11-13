import React, { useState, useEffect } from 'react';
import {
  PlaySquare,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  Sliders,
  RotateCcw,
  StopCircle,
  Network,
  ArrowRight,
  Cpu,
  Layers,
  ChevronDown,
  ChevronUp,
  Globe,
  FileCode,
  Check,
  Compass,
} from 'lucide-react';
import { Engagement, LiveScanStatus, AdapterStatus } from '../types';
import { api } from '../services/api';

interface AssessmentProfile {
  id: string;
  name: string;
  badge: string;
  badgeClass: string;
  description: string;
  recommendedFor: string;
  defaultMaxDepth: number;
  defaultMaxPages: number;
  defaultRateLimitRps: number;
  operations: {
    category: string;
    items: string[];
  }[];
}

const ASSESSMENT_PROFILES: AssessmentProfile[] = [
  {
    id: 'passive-recon',
    name: 'Passive Reconnaissance',
    badge: 'NON-INTRUSIVE',
    badgeClass: 'text-blue-400 bg-blue-950/60 border-blue-800',
    description: 'Inspect public DNS, certificates, and response headers without crawler spidering or active fuzzing.',
    recommendedFor: 'Initial target reconnaissance & external asset validation',
    defaultMaxDepth: 0,
    defaultMaxPages: 10,
    defaultRateLimitRps: 1.0,
    operations: [
      {
        category: 'DNS Reconnaissance',
        items: ['Query A, AAAA, CNAME, MX, TXT, NS records via dnspython', 'Evaluate SPF and DMARC mail authentication posture'],
      },
      {
        category: 'TLS Certificate Inspection',
        items: ['Extract X.509 certificate chain, Subject Alternative Names (SANs)', 'Verify validity dates, issuer trust, and cryptographic fingerprints'],
      },
      {
        category: 'Passive Subdomain Discovery',
        items: ['Query crt.sh and Certificate Transparency logs for in-scope hosts'],
      },
      {
        category: 'Technology Fingerprinting',
        items: ['Inspect HTTP response headers, server banners, cookies, and meta tags'],
      },
    ],
  },
  {
    id: 'standard-web',
    name: 'Standard Web Assessment',
    badge: 'RECOMMENDED',
    badgeClass: 'text-emerald-400 bg-emerald-950/60 border-emerald-800',
    description: 'Balanced security review combining passive recon, polite crawling, sensitive exposures, and WSTG v4.2 analyzers.',
    recommendedFor: 'Production web applications, client assessments, bug bounty scopes',
    defaultMaxDepth: 2,
    defaultMaxPages: 50,
    defaultRateLimitRps: 1.0,
    operations: [
      {
        category: 'All Passive Reconnaissance Operations',
        items: ['DNS records, TLS chain, SAN discovery, tech fingerprinting'],
      },
      {
        category: 'Bounded Web Crawler',
        items: ['Extract same-origin anchors and scripts up to Depth 2 (max 50 endpoints)'],
      },
      {
        category: 'Sensitive Exposure Detection',
        items: ['Probe for .git, .env, backup archives, DS_Store, and source leakage'],
      },
      {
        category: 'Security Header Compliance',
        items: ['Audit HSTS, Content-Security-Policy, X-Frame-Options, Cookie security flags'],
      },
      {
        category: 'CORS & Cache Misconfigurations',
        items: ['Test origin reflection, null origin allowance, credentialed wildcards, Cache-Control'],
      },
    ],
  },
  {
    id: 'api-security',
    name: 'API Security Assessment',
    badge: 'SPECIALIZED',
    badgeClass: 'text-purple-400 bg-purple-950/60 border-purple-800',
    description: 'Specialized for REST and GraphQL APIs. Discovers OpenAPI schemas, audits HTTP verbs, and flags auth leaks.',
    recommendedFor: 'Backend APIs, microservices, SPA backends, mobile API endpoints',
    defaultMaxDepth: 2,
    defaultMaxPages: 80,
    defaultRateLimitRps: 2.0,
    operations: [
      {
        category: 'API Route & Schema Discovery',
        items: ['Extract API routes from JS bundles, locate OpenAPI / Swagger specs (/openapi.json, /swagger.json)'],
      },
      {
        category: 'HTTP Verb Auditing',
        items: ['Audit OPTIONS, PUT, DELETE, PATCH method allowances on discovered endpoints'],
      },
      {
        category: 'Unauthenticated Route Detection',
        items: ['Test discovered sensitive routes for missing authentication tokens or unauthenticated access'],
      },
      {
        category: 'Information Leakage & Error Handling',
        items: ['Audit error responses for stack traces, debug headers, internal IP disclosures'],
      },
    ],
  },
  {
    id: 'deep-authorized',
    name: 'Deep Authorized Assessment',
    badge: 'FULL AUDIT',
    badgeClass: 'text-amber-400 bg-amber-950/60 border-amber-800',
    description: 'Comprehensive dual-engine assessment executing full crawler depth, extended route mapping, and external adapters.',
    recommendedFor: 'Explicitly authorized pentests, staging audits, pre-release sign-offs',
    defaultMaxDepth: 3,
    defaultMaxPages: 100,
    defaultRateLimitRps: 2.5,
    operations: [
      {
        category: 'Full Dual-Engine Execution',
        items: ['Native Python analyzers + ProjectDiscovery Nuclei & Naabu (when available)'],
      },
      {
        category: 'Deep Route & Endpoint Mapping',
        items: ['Exhaustive crawler depth 3 up to 100 pages, regex endpoint discovery across all JS assets'],
      },
      {
        category: 'Full Vulnerability Analyzer Suite',
        items: ['Directory listings, sensitive file probing, full OWASP Top 10 header & cookie checks'],
      },
      {
        category: 'Comprehensive Port & Service Verification',
        items: ['Authorized port connectivity verification with Naabu / native socket fallback'],
      },
    ],
  },
  {
    id: 'local-lab',
    name: 'Local Security Lab',
    badge: 'LAB TESTING',
    badgeClass: 'text-cyan-400 bg-cyan-950/60 border-cyan-800',
    description: 'Preconfigured for local training fixtures (OWASP Juice Shop, DVWA, WebGoat) with loopback permissions.',
    recommendedFor: 'Local Docker containers, offline security practice, verification testbeds',
    defaultMaxDepth: 2,
    defaultMaxPages: 60,
    defaultRateLimitRps: 3.0,
    operations: [
      {
        category: 'Loopback & Private Network Access',
        items: ['Authorized access to 127.0.0.1, localhost, and RFC 1918 test containers'],
      },
      {
        category: 'Fast Fixture Crawling & Route Mapping',
        items: ['Rapid crawl of lab endpoints, scoreboards, and administration panels'],
      },
      {
        category: 'Known Security Flaw Verification',
        items: ['Verify common lab misconfigurations, missing security headers, sensitive file exposures'],
      },
      {
        category: 'Instant Fix & Retest Sandbox',
        items: ['Immediate retest verification loop against editable local source code'],
      },
    ],
  },
];

interface NewAssessmentProps {
  engagement: Engagement | null;
  onNavigate: (view: string) => void;
  onAssessmentCompleted: () => void;
}

export const NewAssessment: React.FC<NewAssessmentProps> = ({
  engagement,
  onNavigate,
  onAssessmentCompleted,
}) => {
  // Initial profile based on target environment
  const initialProfileId =
    engagement?.target_definition.environment === 'local-lab' ||
    engagement?.target_definition.allow_private_network
      ? 'local-lab'
      : 'standard-web';

  const [selectedProfileId, setSelectedProfileId] = useState<string>(initialProfileId);
  const [showOperations, setShowOperations] = useState(false);
  const [maxDepth, setMaxDepth] = useState(2);
  const [maxPages, setMaxPages] = useState(50);
  const [rateLimitRps, setRateLimitRps] = useState(1.0);
  const [confirmedAuth, setConfirmedAuth] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [adapterStatuses, setAdapterStatuses] = useState<AdapterStatus[]>([]);

  useEffect(() => {
    api.getAdapterStatuses().then(setAdapterStatuses).catch((e) => console.error(e));
  }, []);

  const selectedProfile =
    ASSESSMENT_PROFILES.find((p) => p.id === selectedProfileId) || ASSESSMENT_PROFILES[1];

  const handleSelectProfile = (profile: AssessmentProfile) => {
    setSelectedProfileId(profile.id);
    setMaxDepth(profile.defaultMaxDepth);
    setMaxPages(profile.defaultMaxPages);
    setRateLimitRps(profile.defaultRateLimitRps);
  };

  const [scanStatus, setScanStatus] = useState<LiveScanStatus>({
    is_running: false,
    engagement_id: null,
    stage: 'IDLE',
    progress_percent: 0,
    endpoints_discovered: 0,
    checks_completed: 0,
    findings_count: 0,
    current_url: null,
    error_message: null,
  });

  // Polling for live scan status
  useEffect(() => {
    let interval: any;
    if (scanStatus.is_running) {
      interval = setInterval(async () => {
        try {
          const status = await api.getLiveScanStatus();
          setScanStatus(status);
          if (!status.is_running && status.stage === 'FINISHED') {
            onAssessmentCompleted();
          }
        } catch (err) {
          console.error('Failed to poll scan status', err);
        }
      }, 1000);
    }
    return () => clearInterval(interval);
  }, [scanStatus.is_running, onAssessmentCompleted]);

  const handleStartScan = async () => {
    if (!engagement) return;
    setErrorMsg(null);

    try {
      const status = await api.startScan({
        engagement_id: engagement.engagement_id,
        max_depth: maxDepth,
        max_pages: maxPages,
        rate_limit_rps: rateLimitRps,
        confirmed_authorized: confirmedAuth,
      });
      setScanStatus(status);
    } catch (err: any) {
      setErrorMsg(err.message || 'Failed to start scan');
    }
  };

  const handleCancelScan = async () => {
    try {
      const status = await api.cancelScan();
      setScanStatus(status);
    } catch (err: any) {
      console.error('Cancel failed', err);
    }
  };

  if (!engagement) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center space-y-3">
        <AlertTriangle className="w-8 h-8 text-amber-400 mx-auto" />
        <h2 className="text-base font-bold text-slate-200">No Target Engagement Selected</h2>
        <p className="text-xs text-slate-400 max-w-md mx-auto">
          Please select or register a target in the Targets & Scope section before launching an assessment.
        </p>
        <button
          onClick={() => onNavigate('targets')}
          className="px-4 py-2 bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold rounded text-xs inline-flex items-center gap-1.5"
        >
          Go to Targets & Scope
        </button>
      </div>
    );
  }

  const isAuthorized = engagement.is_authorized;

  return (
    <div className="w-full max-w-[1600px] mx-auto space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2.5">
            <PlaySquare className="w-6 h-6 text-emerald-400" />
            <span>Start Security Assessment</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Review scope limits, configure execution bounds, and trigger non-destructive security checks.
          </p>
        </div>

        {isAuthorized ? (
          <span className="inline-flex items-center gap-1.5 text-xs font-mono font-semibold text-emerald-400 bg-emerald-950/60 border border-emerald-800/80 px-3 py-1.5 rounded-lg self-start sm:self-auto">
            <CheckCircle2 className="w-4 h-4" /> Scope Authorized
          </span>
        ) : (
          <span className="inline-flex items-center gap-1.5 text-xs font-mono font-semibold text-rose-400 bg-rose-950/60 border border-rose-800/80 px-3 py-1.5 rounded-lg self-start sm:self-auto">
            <AlertTriangle className="w-4 h-4" /> Scope Unauthorized
          </span>
        )}
      </div>

      {errorMsg && (
        <div className="p-3.5 bg-red-950/80 border border-red-800 text-xs text-red-300 rounded-lg">
          {errorMsg}
        </div>
      )}

      {/* Main 3-Column Responsive Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Left Column: Controls and Live Monitor (2 cols) */}
        <div className="lg:col-span-2 space-y-6">
          {/* Assessment Profiles Selector */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 md:p-6 space-y-4 shadow-sm">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 border-b border-slate-800">
              <h2 className="text-xs font-mono uppercase font-bold text-slate-300 tracking-wider flex items-center gap-2">
                <Compass className="w-4 h-4 text-emerald-400" />
                Select Assessment Profile
              </h2>
              <span className="text-[10px] font-mono text-slate-400">
                Active: <strong className="text-cyan-400">{selectedProfile.name}</strong>
              </span>
            </div>

            <p className="text-xs text-slate-400">
              Select a predefined assessment strategy tailored to your target scope, environment, and authorization boundaries.
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3 pt-1">
              {ASSESSMENT_PROFILES.map((profile) => {
                const isSelected = profile.id === selectedProfileId;
                return (
                  <button
                    key={profile.id}
                    type="button"
                    onClick={() => handleSelectProfile(profile)}
                    disabled={scanStatus.is_running}
                    className={`p-3.5 rounded-xl border text-left transition-all relative flex flex-col justify-between ${
                      isSelected
                        ? 'bg-slate-950 border-emerald-500/80 ring-1 ring-emerald-500/50 shadow-md shadow-emerald-950/20'
                        : 'bg-slate-950/60 border-slate-800 hover:border-slate-700 hover:bg-slate-950'
                    }`}
                  >
                    <div>
                      <div className="flex items-center justify-between gap-1.5 mb-1.5">
                        <span className={`text-[9px] font-mono font-bold px-1.5 py-0.5 rounded border uppercase ${profile.badgeClass}`}>
                          {profile.badge}
                        </span>
                        {isSelected && (
                          <span className="w-4 h-4 rounded-full bg-emerald-500/20 text-emerald-400 flex items-center justify-center">
                            <Check className="w-3 h-3 stroke-[3]" />
                          </span>
                        )}
                      </div>
                      <h4 className="text-xs font-bold text-slate-200">{profile.name}</h4>
                      <p className="text-[11px] text-slate-400 mt-1 line-clamp-2 leading-relaxed">
                        {profile.description}
                      </p>
                    </div>

                    <div className="mt-3 pt-2 border-t border-slate-800/80 flex items-center justify-between text-[10px] font-mono text-slate-500">
                      <span>Depth: {profile.defaultMaxDepth}</span>
                      <span>Max: {profile.defaultMaxPages}</span>
                      <span>{profile.defaultRateLimitRps} rps</span>
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Expandable Operations Drawer */}
            <div className="pt-2 border-t border-slate-800">
              <button
                type="button"
                onClick={() => setShowOperations(!showOperations)}
                className="w-full flex items-center justify-between py-2 text-xs font-mono text-cyan-400 hover:text-cyan-300 transition-colors"
              >
                <span className="flex items-center gap-1.5">
                  <Layers className="w-3.5 h-3.5" />
                  <span>
                    {showOperations ? 'Hide' : 'View'} Included Security Operations ({selectedProfile.name})
                  </span>
                </span>
                {showOperations ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
              </button>

              {showOperations && (
                <div className="mt-2.5 p-4 bg-slate-950/80 rounded-xl border border-slate-800/80 space-y-3">
                  <div className="text-[10px] font-mono uppercase text-slate-500 tracking-wider">
                    Recommended Target Type: <span className="text-slate-300 font-semibold">{selectedProfile.recommendedFor}</span>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                    {selectedProfile.operations.map((cat, idx) => (
                      <div key={idx} className="bg-slate-900/80 p-3 rounded-lg border border-slate-800 space-y-1.5">
                        <div className="text-xs font-bold text-slate-200 flex items-center gap-1.5">
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                          <span>{cat.category}</span>
                        </div>
                        <ul className="text-[11px] text-slate-400 space-y-1 pl-5 list-disc">
                          {cat.items.map((item, i) => (
                            <li key={i}>{item}</li>
                          ))}
                        </ul>
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>

          {/* Execution Limits & Sliders */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 md:p-6 space-y-5 shadow-sm">
            <h2 className="text-xs font-mono uppercase font-bold text-slate-300 tracking-wider flex items-center gap-2">
              <Sliders className="w-4 h-4 text-emerald-400" />
              Execution Bounds & Safety Controls
            </h2>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-6 text-xs">
              <div className="bg-slate-950/60 p-4 rounded-xl border border-slate-800 space-y-2">
                <div className="flex justify-between font-semibold text-slate-300">
                  <span>Crawl Depth Limit</span>
                  <span className="font-mono text-emerald-400 font-bold">{maxDepth}</span>
                </div>
                <input
                  type="range"
                  min="0"
                  max="5"
                  step="1"
                  value={maxDepth}
                  disabled={scanStatus.is_running}
                  onChange={(e) => setMaxDepth(parseInt(e.target.value, 10))}
                  className="w-full accent-emerald-500 bg-slate-800 cursor-pointer"
                />
                <span className="text-[10px] text-slate-500 block">0 = root only; 2 = standard web app depth.</span>
              </div>

              <div className="bg-slate-950/60 p-4 rounded-xl border border-slate-800 space-y-2">
                <div className="flex justify-between font-semibold text-slate-300">
                  <span>Max Discovered Endpoints</span>
                  <span className="font-mono text-emerald-400 font-bold">{maxPages}</span>
                </div>
                <input
                  type="range"
                  min="5"
                  max="150"
                  step="5"
                  value={maxPages}
                  disabled={scanStatus.is_running}
                  onChange={(e) => setMaxPages(parseInt(e.target.value, 10))}
                  className="w-full accent-emerald-500 bg-slate-800 cursor-pointer"
                />
                <span className="text-[10px] text-slate-500 block">Ceiling cap to prevent infinite loop crawling.</span>
              </div>

              <div className="bg-slate-950/60 p-4 rounded-xl border border-slate-800 space-y-2">
                <div className="flex justify-between font-semibold text-slate-300">
                  <span>Request Rate Limit</span>
                  <span className="font-mono text-emerald-400 font-bold">{rateLimitRps} req/s</span>
                </div>
                <input
                  type="range"
                  min="0.5"
                  max="5.0"
                  step="0.5"
                  value={rateLimitRps}
                  disabled={scanStatus.is_running}
                  onChange={(e) => setRateLimitRps(parseFloat(e.target.value))}
                  className="w-full accent-emerald-500 bg-slate-800 cursor-pointer"
                />
                <span className="text-[10px] text-slate-500 block">Enforces polite defensive pacing.</span>
              </div>
            </div>

            {/* Confirmation Checkbox */}
            <div className="pt-2 border-t border-slate-800">
              <label className="flex items-start gap-3 cursor-pointer bg-slate-950 p-3.5 rounded-xl border border-slate-800 hover:border-slate-700 transition-colors">
                <input
                  type="checkbox"
                  checked={confirmedAuth}
                  disabled={scanStatus.is_running || !isAuthorized}
                  onChange={(e) => setConfirmedAuth(e.target.checked)}
                  className="mt-0.5 rounded bg-slate-900 border-slate-700 text-emerald-500 focus:ring-0 cursor-pointer"
                />
                <span className="text-xs text-slate-300 leading-relaxed">
                  I explicitly confirm that I am initiating an authorized defensive scan against this target within defined rules of engagement.
                </span>
              </label>
            </div>

            {/* Action Button */}
            <div className="flex justify-end pt-1">
              <button
                onClick={handleStartScan}
                disabled={!isAuthorized || !confirmedAuth || scanStatus.is_running}
                className="px-6 py-3 bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 disabled:opacity-40 disabled:cursor-not-allowed text-slate-950 font-bold rounded-xl text-xs flex items-center gap-2 shadow-lg shadow-emerald-950/30 transition-all cursor-pointer"
              >
                <PlaySquare className="w-4 h-4" />
                <span>Start Bounded Assessment</span>
              </button>
            </div>
          </div>

          {/* Engine & Pluggable Tool Status (Phase 4A) */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 md:p-6 space-y-4 shadow-sm">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h2 className="text-xs font-mono uppercase font-bold text-slate-300 tracking-wider flex items-center gap-2">
                <Cpu className="w-4 h-4 text-cyan-400" />
                Assessment Engines & Tool Availability
              </h2>
              <span className="text-[10px] font-mono text-emerald-400 bg-emerald-950/60 border border-emerald-800 px-2 py-0.5 rounded">
                Dual-Engine Mode Active
              </span>
            </div>

            <p className="text-xs text-slate-400 leading-relaxed">
              BountyPilot operates a <strong>permanent native Python assessment engine</strong> (HTTP transport, DNS, TLS, route analysis, and WSTG v4.2 vulnerability checks). External tools are optional plugins that enhance assessment depth when present.
            </p>

            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3 pt-1">
              {/* Native Engine Tile */}
              <div className="bg-slate-950/80 p-3 rounded-lg border border-emerald-800/60 flex flex-col justify-between">
                <div>
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-bold text-slate-200">Native Python Core</span>
                    <span className="text-[10px] font-mono bg-emerald-950 text-emerald-400 border border-emerald-800 px-1.5 py-0.5 rounded font-bold">
                      PRIMARY
                    </span>
                  </div>
                  <p className="text-[10px] text-slate-400 mt-1">Guarded HTTP, dnspython, cryptography, WSTG analyzers.</p>
                </div>
                <div className="text-[10px] font-mono text-emerald-400 mt-2 flex items-center gap-1">
                  <CheckCircle2 className="w-3 h-3" /> Always Active
                </div>
              </div>

              {/* External Adapters */}
              {adapterStatuses.map((adapter) => (
                <div
                  key={adapter.name}
                  className={`p-3 rounded-lg border flex flex-col justify-between ${
                    adapter.available
                      ? 'bg-slate-950/80 border-emerald-800/60'
                      : 'bg-slate-950/40 border-slate-800/80'
                  }`}
                >
                  <div>
                    <div className="flex items-center justify-between">
                      <span className="text-xs font-bold text-slate-200">{adapter.display_name}</span>
                      {adapter.available ? (
                        <span className="text-[10px] font-mono bg-emerald-950 text-emerald-400 border border-emerald-800 px-1.5 py-0.5 rounded font-bold">
                          {adapter.version ? `v${adapter.version}` : 'READY'}
                        </span>
                      ) : (
                        <span className="text-[10px] font-mono bg-slate-900 text-slate-400 border border-slate-700 px-1.5 py-0.5 rounded">
                          OPTIONAL
                        </span>
                      )}
                    </div>
                    <p className="text-[10px] text-slate-400 mt-1">
                      {adapter.available
                        ? `CLI installed at ${adapter.path || 'PATH'}.`
                        : 'Not on PATH. Native Python fallback active.'}
                    </p>
                  </div>
                  <div className="text-[10px] font-mono mt-2">
                    {adapter.available ? (
                      <span className="text-emerald-400 flex items-center gap-1">
                        <CheckCircle2 className="w-3 h-3" /> External Engine Ready
                      </span>
                    ) : (
                      <span className="text-slate-500 flex items-center gap-1">
                        • Native Fallback Active
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Live Scan Telemetry Monitor */}
          {scanStatus.is_running || scanStatus.stage !== 'IDLE' ? (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 md:p-6 space-y-4 shadow-sm">
              <div className="flex items-center justify-between pb-3 border-b border-slate-800">
                <div className="flex items-center gap-2.5">
                  <span className={`w-2.5 h-2.5 rounded-full ${scanStatus.is_running ? 'bg-emerald-400 animate-ping' : 'bg-slate-500'}`}></span>
                  <h2 className="text-xs font-mono uppercase font-bold text-slate-200">
                    Live Assessment Telemetry • Stage: <span className="text-emerald-400">{scanStatus.stage}</span>
                  </h2>
                </div>
                {scanStatus.is_running && (
                  <button
                    onClick={handleCancelScan}
                    className="px-3 py-1 bg-red-950 hover:bg-red-900 border border-red-800 text-red-300 rounded text-xs flex items-center gap-1 font-mono cursor-pointer"
                  >
                    <StopCircle className="w-3.5 h-3.5" /> Cancel Scan
                  </button>
                )}
              </div>

              {/* Progress Bar */}
              <div>
                <div className="flex justify-between text-xs font-mono text-slate-400 mb-1.5">
                  <span>Execution Progress</span>
                  <span>{scanStatus.progress_percent}%</span>
                </div>
                <div className="w-full h-2.5 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                  <div
                    className="h-full bg-gradient-to-r from-emerald-500 to-cyan-500 transition-all duration-300"
                    style={{ width: `${scanStatus.progress_percent}%` }}
                  ></div>
                </div>
              </div>

              {/* Metrics Counters */}
              <div className="grid grid-cols-3 gap-3 text-center">
                <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 font-mono">
                  <div className="text-[10px] text-slate-500 uppercase">Endpoints Discovered</div>
                  <div className="text-2xl font-bold text-cyan-400 mt-0.5">{scanStatus.endpoints_discovered}</div>
                </div>
                <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 font-mono">
                  <div className="text-[10px] text-slate-500 uppercase">Checks Executed</div>
                  <div className="text-2xl font-bold text-slate-200 mt-0.5">{scanStatus.checks_completed}</div>
                </div>
                <div className="bg-slate-950 p-3.5 rounded-xl border border-slate-800 font-mono">
                  <div className="text-[10px] text-slate-500 uppercase">Findings Consolidated</div>
                  <div className="text-2xl font-bold text-amber-400 mt-0.5">{scanStatus.findings_count}</div>
                </div>
              </div>

              {/* Stage Completion Notification */}
              {!scanStatus.is_running && scanStatus.stage === 'FINISHED' && (
                <div className="p-4 bg-emerald-950/40 border border-emerald-800/80 rounded-xl flex items-center justify-between gap-4">
                  <div className="flex items-center gap-2.5 text-xs text-emerald-300">
                    <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
                    <span>
                      Assessment successfully concluded! Discovered <strong>{scanStatus.endpoints_discovered}</strong> endpoints and consolidated <strong>{scanStatus.findings_count}</strong> findings.
                    </span>
                  </div>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      onClick={() => onNavigate('findings')}
                      className="px-3.5 py-1.5 bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold rounded-lg text-xs cursor-pointer"
                    >
                      View Findings
                    </button>
                    <button
                      onClick={() => onNavigate('reports')}
                      className="px-3.5 py-1.5 bg-slate-800 hover:bg-slate-700 text-slate-200 rounded-lg text-xs border border-slate-700 cursor-pointer"
                    >
                      Export Report
                    </button>
                  </div>
                </div>
              )}
            </div>
          ) : null}
        </div>

        {/* Right Column: Pre-Flight Scope Boundaries & Live Guardrails (1 col) */}
        <div className="space-y-6">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 md:p-6 space-y-4 shadow-sm">
            <h2 className="text-xs font-mono uppercase font-bold text-slate-300 tracking-wider pb-3 border-b border-slate-800 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              Pre-Flight Scope Boundaries
            </h2>

            <div className="space-y-3 text-xs font-mono">
              <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 space-y-1">
                <div className="flex items-center justify-between">
                  <span className="text-[10px] text-slate-500 uppercase block">Target Origin</span>
                  <span className={`text-[9px] font-mono px-1.5 py-0.5 rounded border uppercase font-bold ${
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
                </div>
                <span className="text-emerald-400 font-bold break-all block">{engagement.target_definition.normalized_url}</span>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase block">Allowed Ports</span>
                  <span className="text-slate-200 font-semibold">{engagement.target_definition.allowed_ports.join(', ')}</span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase block">Subdomains</span>
                  <span className={engagement.target_definition.allow_subdomains ? 'text-emerald-400' : 'text-slate-300'}>
                    {engagement.target_definition.allow_subdomains ? 'Permitted' : 'Strict'}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2">
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase block">Auth Basis</span>
                  <span className="text-cyan-400 font-semibold truncate block">
                    {engagement.authorization?.authorization_basis || 'Owner Consent'}
                  </span>
                </div>
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                  <span className="text-[10px] text-slate-500 uppercase block">Lab Mode</span>
                  <span className={engagement.target_definition.allow_private_network ? 'text-emerald-400' : 'text-slate-400'}>
                    {engagement.target_definition.allow_private_network ? 'Enabled (Loopback)' : 'Disabled'}
                  </span>
                </div>
              </div>

              {engagement.target_definition.additional_hostnames && engagement.target_definition.additional_hostnames.length > 0 && (
                <div className="bg-slate-950 p-2.5 rounded-lg border border-slate-800 space-y-1">
                  <span className="text-[10px] text-slate-500 uppercase block">Additional Authorized Hosts</span>
                  <span className="text-slate-300 text-[11px] break-all block">
                    {engagement.target_definition.additional_hostnames.join(', ')}
                  </span>
                </div>
              )}
            </div>

            {!isAuthorized && (
              <div className="p-3 bg-red-950/60 border border-red-800/80 rounded-lg text-xs text-red-300 space-y-2">
                <p>An operator authorization assertion must be recorded before network requests can initiate.</p>
                <button
                  onClick={() => onNavigate('targets')}
                  className="w-full py-2 bg-red-900 hover:bg-red-800 text-slate-100 rounded-lg text-xs font-semibold cursor-pointer"
                >
                  Authorize Target
                </button>
              </div>
            )}
          </div>

          {/* Safety Policy Card */}
          <div className="bg-slate-900/60 border border-slate-800/80 rounded-xl p-5 space-y-3 text-xs">
            <h3 className="font-mono text-[11px] uppercase tracking-wider font-bold text-slate-300">
              ScopeGuard Defensive Safety
            </h3>
            <ul className="space-y-2 text-slate-400 text-[11px] list-disc list-inside">
              <li>Strictly non-destructive, read-only requests.</li>
              <li>Cloud metadata endpoints unconditionally blocked.</li>
              <li>RFC 1918 subnets gated by explicit lab authorization.</li>
              <li>Automated secret redaction in all evidence logs.</li>
            </ul>
          </div>
        </div>
      </div>
    </div>
  );
};
