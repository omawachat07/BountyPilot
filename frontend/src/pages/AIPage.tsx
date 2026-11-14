import React, { useState, useEffect } from 'react';
import {
  Sparkles,
  Bot,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Copy,
  Check,
  Code2,
  FileText,
  Brain,
  Sliders,
  Terminal,
  Info,
} from 'lucide-react';
import {
  Finding,
  Engagement,
  AIStatus,
  AIAnalysis,
  AIFalsePositiveAssessment,
  AIRemediation,
  AIPriority,
} from '../types';
import { SeverityBadge } from '../components/SeverityBadge';
import { SelectMenu, SelectOption, Tooltip } from '../components/floating';
import { api } from '../services/api';

interface AIPageProps {
  engagement: Engagement | null;
  findings: Finding[];
}

export const AIPage: React.FC<AIPageProps> = ({ engagement, findings }) => {
  const [activeTab, setActiveTab] = useState<'triage' | 'llm_appsec' | 'disclosure'>('triage');
  const [aiStatus, setAiStatus] = useState<AIStatus | null>(null);
  const [selectedFindingId, setSelectedFindingId] = useState<string>(
    findings.length > 0 ? findings[0].finding_id : ''
  );
  const [loading, setLoading] = useState(false);
  const [copied, setCopied] = useState(false);

  // Analysis state
  const [analysis, setAnalysis] = useState<AIAnalysis | null>(null);
  const [fpAssessment, setFpAssessment] = useState<AIFalsePositiveAssessment | null>(null);
  const [remediation, setRemediation] = useState<AIRemediation | null>(null);
  const [priority, setPriority] = useState<AIPriority | null>(null);
  const [assetCriticality, setAssetCriticality] = useState<string>('high');
  const [selectedFramework, setSelectedFramework] = useState<string>('');

  // Disclosure Summary state
  const [summaryText, setSummaryText] = useState<string>('');
  const [summaryLoading, setSummaryLoading] = useState(false);

  useEffect(() => {
    const fetchStatus = async () => {
      try {
        const status = await api.getAIStatus();
        setAiStatus(status);
      } catch (err) {
        console.error('Failed to fetch AI status', err);
      }
    };
    fetchStatus();
  }, []);

  const activeFinding = findings.find((f) => f.finding_id === selectedFindingId);

  const findingOptions: SelectOption[] = findings.map((f) => ({
    value: f.finding_id,
    label: `${f.title} (${f.severity})`,
    description: `Rule: ${f.rule_id} • ${f.affected_urls?.[0] || 'Target'}`,
    badge: f.severity.toUpperCase(),
  }));

  const handleRunFullTriage = async () => {
    if (!selectedFindingId) return;
    setLoading(true);
    setAnalysis(null);
    setFpAssessment(null);
    setRemediation(null);
    setPriority(null);

    try {
      const [an, fp, rem, prio] = await Promise.all([
        api.analyzeFindingAI(selectedFindingId),
        api.assessFalsePositiveAI(selectedFindingId),
        api.getRemediationAI(selectedFindingId),
        api.assessPriorityAI(selectedFindingId, assetCriticality),
      ]);
      setAnalysis(an);
      setFpAssessment(fp);
      setRemediation(rem);
      setPriority(prio);

      const fwKeys = Object.keys(rem.framework_recommendations);
      if (fwKeys.length > 0) {
        setSelectedFramework(fwKeys[0]);
      }
    } catch (err) {
      console.error('AI Triage failed', err);
    } finally {
      setLoading(false);
    }
  };

  const handleGenerateSummary = async () => {
    setSummaryLoading(true);
    try {
      const res = await api.draftReportSummaryAI({
        program_name: engagement?.name || 'Authorized Assessment Target',
        target_url: engagement?.target_definition.normalized_url || 'http://127.0.0.1:3000',
        findings_count: findings.length,
        critical_count: findings.filter((f) => f.severity === 'Critical').length,
        high_count: findings.filter((f) => f.severity === 'High').length,
      });
      setSummaryText(res.summary);
    } catch (err) {
      console.error('Failed to draft summary', err);
    } finally {
      setSummaryLoading(false);
    }
  };

  const copyToClipboard = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  // Filter findings for OWASP LLM
  const llmFindings = findings.filter(
    (f) =>
      f.rule_id.startsWith('BP-LLM') ||
      (f.owasp_category && f.owasp_category.includes('LLM')) ||
      f.category === 'AI Security'
  );

  return (
    <div className="space-y-6 max-w-7xl mx-auto">
      {/* Top Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-4 border-b border-slate-800 pb-5">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="p-2 bg-cyan-950/60 border border-cyan-800/60 rounded-lg text-cyan-400">
              <Sparkles className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
                AI Intelligence & Triage Workbench
              </h1>
              <p className="text-xs text-slate-400">
                AI-assisted finding explanation, false-positive detection, priority calibration, and OWASP Top 10 for LLM auditing.
              </p>
            </div>
          </div>
        </div>

        {/* AI Provider Status Badge */}
        <div className="flex items-center gap-2 bg-slate-900 border border-slate-800 px-3.5 py-2 rounded-lg text-xs font-mono">
          <Bot className="w-4 h-4 text-cyan-400" />
          <span className="text-slate-400">Provider:</span>
          {aiStatus?.is_available ? (
            <span className="text-emerald-400 font-semibold flex items-center gap-1.5">
              <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
              {aiStatus.active_provider}
            </span>
          ) : (
            <span className="text-cyan-400 font-medium">Built-in Heuristic Engine (Offline)</span>
          )}
        </div>
      </div>

      {/* Tabs */}
      <div className="flex gap-2 border-b border-slate-800">
        <button
          onClick={() => setActiveTab('triage')}
          className={`flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition-all ${
            activeTab === 'triage'
              ? 'border-cyan-400 text-cyan-400 bg-slate-900/60'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <Brain className="w-4 h-4" />
          Finding Triage & False-Positive Analyzer
        </button>
        <button
          onClick={() => setActiveTab('llm_appsec')}
          className={`flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition-all ${
            activeTab === 'llm_appsec'
              ? 'border-cyan-400 text-cyan-400 bg-slate-900/60'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <ShieldCheck className="w-4 h-4" />
          OWASP Top 10 for LLM Assessment ({llmFindings.length})
        </button>
        <button
          onClick={() => setActiveTab('disclosure')}
          className={`flex items-center gap-2 px-4 py-2.5 text-xs font-semibold border-b-2 transition-all ${
            activeTab === 'disclosure'
              ? 'border-cyan-400 text-cyan-400 bg-slate-900/60'
              : 'border-transparent text-slate-400 hover:text-slate-200'
          }`}
        >
          <FileText className="w-4 h-4" />
          Disclosure Summary Drafter
        </button>
      </div>

      {/* TAB 1: TRIAGE & FALSE-POSITIVE */}
      {activeTab === 'triage' && (
        <div className="space-y-6">
          {/* Finding Selector & Controls */}
          <div className="p-4 bg-slate-900/90 border border-slate-800 rounded-xl space-y-4">
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 items-end">
              <div className="md:col-span-2">
                <label className="block text-xs font-mono uppercase text-slate-400 mb-1.5">
                  Select Finding to Analyze
                </label>
                {findings.length === 0 ? (
                  <div className="text-xs text-slate-500 italic p-2 bg-slate-950/60 rounded border border-slate-800">
                    No findings recorded for this target yet. Run an assessment first.
                  </div>
                ) : (
                  <SelectMenu
                    options={findingOptions}
                    value={selectedFindingId}
                    onChange={(val) => {
                      setSelectedFindingId(val);
                      setAnalysis(null);
                      setFpAssessment(null);
                      setRemediation(null);
                      setPriority(null);
                    }}
                    placeholder="Choose finding to analyze..."
                    searchable={findings.length > 3}
                  />
                )}
              </div>

              <div>
                <label className="block text-xs font-mono uppercase text-slate-400 mb-1.5">
                  Asset Criticality Context
                </label>
                <select
                  value={assetCriticality}
                  onChange={(e) => setAssetCriticality(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  <option value="high">High (Production Customer Data)</option>
                  <option value="mission_critical">Mission Critical (Core Auth / Financial)</option>
                  <option value="internal">Internal / Staging Lab</option>
                  <option value="low">Low (Public Static Content)</option>
                </select>
              </div>
            </div>

            <div className="flex justify-end pt-2 border-t border-slate-800/80">
              <button
                onClick={handleRunFullTriage}
                disabled={!selectedFindingId || loading}
                className="flex items-center gap-2 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-slate-950 font-semibold px-4 py-2 rounded-lg text-xs transition-colors shadow-sm"
              >
                {loading ? (
                  <>
                    <span className="w-3.5 h-3.5 border-2 border-slate-950 border-t-transparent rounded-full animate-spin" />
                    <span>Running Analysis...</span>
                  </>
                ) : (
                  <>
                    <Sparkles className="w-4 h-4" />
                    <span>Run AI Triage & False-Positive Verification</span>
                  </>
                )}
              </button>
            </div>
          </div>

          {/* Results Grid */}
          {activeFinding && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
              {/* Card 1: Technical & Impact Explanation */}
              <div className="p-5 bg-slate-900 border border-slate-800 rounded-xl space-y-4">
                <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
                  <h3 className="text-xs font-mono uppercase text-cyan-400 font-bold flex items-center gap-2">
                    <Info className="w-4 h-4" />
                    Technical Explanation & Impact
                  </h3>
                  <SeverityBadge severity={activeFinding.severity} />
                </div>

                <div className="space-y-3 text-xs leading-relaxed">
                  <div>
                    <span className="text-slate-400 font-mono">Rule ID:</span>{' '}
                    <span className="text-slate-200 font-mono font-semibold">{activeFinding.rule_id}</span>
                  </div>
                  <div>
                    <span className="text-slate-400 font-mono">OWASP Category:</span>{' '}
                    <span className="text-slate-200">{activeFinding.owasp_category || 'A05:2021'}</span>
                  </div>

                  <div className="p-3 bg-slate-950/70 border border-slate-800/80 rounded-lg text-slate-300">
                    {analysis ? analysis.technical_explanation : activeFinding.description}
                  </div>

                  <div>
                    <span className="text-slate-400 font-mono font-semibold block mb-1">Impact Analysis:</span>
                    <p className="text-slate-300">
                      {analysis ? analysis.impact_analysis : activeFinding.impact}
                    </p>
                  </div>

                  {analysis && (
                    <div>
                      <span className="text-slate-400 font-mono font-semibold block mb-1">
                        Safe Verification Steps:
                      </span>
                      <ul className="space-y-1 text-slate-300 list-disc list-inside">
                        {analysis.safe_verification_steps.map((step, idx) => (
                          <li key={idx}>{step}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                </div>
              </div>

              {/* Card 2: False Positive Triage & Anomaly Assessment */}
              <div className="p-5 bg-slate-900 border border-slate-800 rounded-xl space-y-4">
                <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
                  <h3 className="text-xs font-mono uppercase text-cyan-400 font-bold flex items-center gap-2">
                    <AlertTriangle className="w-4 h-4" />
                    False-Positive Triage & Anomaly Assessment
                  </h3>
                  {fpAssessment && (
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold uppercase ${
                        fpAssessment.is_likely_false_positive
                          ? 'bg-amber-950/70 text-amber-400 border border-amber-800/60'
                          : 'bg-emerald-950/70 text-emerald-400 border border-emerald-800/60'
                      }`}
                    >
                      {fpAssessment.is_likely_false_positive ? 'POTENTIAL FALSE POSITIVE' : 'CONFIRMED VULNERABILITY'}
                    </span>
                  )}
                </div>

                {fpAssessment ? (
                  <div className="space-y-4 text-xs">
                    <div className="p-3 bg-slate-950/70 border border-slate-800 rounded-lg">
                      <div className="font-semibold text-slate-200 mb-1">
                        {fpAssessment.triage_verdict}
                      </div>
                      <div className="text-slate-400">{fpAssessment.analyst_action_recommendation}</div>
                    </div>

                    <div>
                      <span className="text-slate-400 font-mono block mb-1 font-semibold">
                        False Positive Indicators Observed:
                      </span>
                      <ul className="space-y-1 text-slate-300">
                        {fpAssessment.false_positive_indicators.map((ind, i) => (
                          <li key={i} className="flex items-start gap-1.5">
                            <span className="text-amber-400">•</span>
                            <span>{ind}</span>
                          </li>
                        ))}
                      </ul>
                    </div>

                    <div>
                      <span className="text-slate-400 font-mono block mb-1 font-semibold">
                        Missing Evidence Needed for Certainty:
                      </span>
                      <ul className="space-y-1 text-slate-300">
                        {fpAssessment.missing_evidence.map((ev, i) => (
                          <li key={i} className="flex items-start gap-1.5">
                            <span className="text-cyan-400">→</span>
                            <span>{ev}</span>
                          </li>
                        ))}
                      </ul>
                    </div>
                  </div>
                ) : (
                  <div className="text-slate-500 text-xs italic py-6 text-center">
                    Click "Run AI Triage" above to compute false-positive probability and missing evidence recommendations.
                  </div>
                )}
              </div>

              {/* Card 3: Priority Calibration */}
              {priority && (
                <div className="p-5 bg-slate-900 border border-slate-800 rounded-xl space-y-4">
                  <h3 className="text-xs font-mono uppercase text-cyan-400 font-bold flex items-center gap-2 border-b border-slate-800/80 pb-3">
                    <Sliders className="w-4 h-4" />
                    Priority & Asset Calibration
                  </h3>

                  <div className="grid grid-cols-2 gap-4 text-xs">
                    <div className="p-3 bg-slate-950/70 border border-slate-800 rounded-lg">
                      <span className="text-slate-400 font-mono block text-[10px]">BASE SEVERITY</span>
                      <span className="text-base font-bold text-slate-200">{priority.original_severity}</span>
                    </div>
                    <div className="p-3 bg-slate-950/70 border border-slate-800 rounded-lg">
                      <span className="text-slate-400 font-mono block text-[10px]">CALIBRATED PRIORITY</span>
                      <span className="text-base font-bold text-cyan-400">{priority.recommended_priority}</span>
                    </div>
                  </div>

                  <div className="text-xs space-y-2">
                    <div>
                      <span className="text-slate-400 font-mono font-semibold">Exploitability Context:</span>
                      <p className="text-slate-300">{priority.exploitability_context}</p>
                    </div>
                    <div>
                      <span className="text-slate-400 font-mono font-semibold">Calibration Justification:</span>
                      <p className="text-slate-300">{priority.justification}</p>
                    </div>
                  </div>
                </div>
              )}

              {/* Card 4: Multi-Framework Remediation Code */}
              {remediation && (
                <div className="p-5 bg-slate-900 border border-slate-800 rounded-xl space-y-4">
                  <div className="flex items-center justify-between border-b border-slate-800/80 pb-3">
                    <h3 className="text-xs font-mono uppercase text-cyan-400 font-bold flex items-center gap-2">
                      <Code2 className="w-4 h-4" />
                      Defensive Remediation Code
                    </h3>

                    {/* Framework Selector Pills */}
                    <div className="flex gap-1.5">
                      {Object.keys(remediation.framework_recommendations).map((fw) => (
                        <button
                          key={fw}
                          onClick={() => setSelectedFramework(fw)}
                          className={`px-2 py-1 rounded text-[10px] font-mono transition-colors ${
                            selectedFramework === fw
                              ? 'bg-cyan-950 text-cyan-400 border border-cyan-700 font-bold'
                              : 'bg-slate-800 text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {fw}
                        </button>
                      ))}
                    </div>
                  </div>

                  {selectedFramework && remediation.framework_recommendations[selectedFramework] && (
                    <div className="relative">
                      <pre className="p-3.5 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono text-emerald-400 overflow-x-auto">
                        <code>{remediation.framework_recommendations[selectedFramework]}</code>
                      </pre>
                      <button
                        onClick={() => copyToClipboard(remediation.framework_recommendations[selectedFramework])}
                        className="absolute top-2 right-2 p-1.5 bg-slate-800 hover:bg-slate-700 rounded text-slate-300"
                        title="Copy code"
                      >
                        {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                      </button>
                    </div>
                  )}

                  <div>
                    <span className="text-slate-400 font-mono text-xs block mb-1.5 font-semibold">
                      Implementation Steps:
                    </span>
                    <ul className="space-y-1 text-xs text-slate-300">
                      {remediation.configuration_steps.map((step, idx) => (
                        <li key={idx} className="flex items-start gap-1.5">
                          <span className="text-cyan-400">✓</span>
                          <span>{step}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: OWASP TOP 10 FOR LLM */}
      {activeTab === 'llm_appsec' && (
        <div className="space-y-6">
          <div className="p-4 bg-slate-900 border border-slate-800 rounded-xl space-y-2">
            <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-cyan-400" />
              OWASP Top 10 for Large Language Models & Generative AI Applications
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              BountyPilot continuously scans discovered endpoints for Generative AI vulnerabilities, including Prompt Injection (LLM01),
              Insecure Output Handling (LLM02), Denial of Service (LLM04), Sensitive Information Disclosure (LLM06), and Excessive Agency (LLM08).
            </p>
          </div>

          {llmFindings.length === 0 ? (
            <div className="p-8 bg-slate-900/60 border border-slate-800 rounded-xl text-center space-y-3">
              <CheckCircle2 className="w-8 h-8 text-emerald-400 mx-auto" />
              <div className="text-sm font-semibold text-slate-200">Zero AI / LLM Vulnerabilities Identified</div>
              <p className="text-xs text-slate-400 max-w-md mx-auto">
                No prompt injection surfaces, system prompt leaks, or unvalidated tool execution interfaces were observed on this target.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {llmFindings.map((f) => (
                <div key={f.finding_id} className="p-4 bg-slate-900 border border-slate-800 rounded-xl space-y-3">
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950/80 text-cyan-400 border border-cyan-800/50">
                      {f.owasp_category || 'LLM Security'}
                    </span>
                    <SeverityBadge severity={f.severity} />
                  </div>

                  <h3 className="text-xs font-semibold text-slate-100">{f.title}</h3>
                  <p className="text-xs text-slate-400 line-clamp-3">{f.description}</p>

                  <div className="text-[11px] font-mono text-slate-400 bg-slate-950/60 p-2 rounded border border-slate-800 truncate">
                    {f.affected_urls?.[0]}
                  </div>

                  <div className="text-xs text-slate-300 bg-slate-950/40 p-2.5 rounded border border-slate-800/80">
                    <span className="text-slate-400 font-semibold block mb-1">Recommended Remediation:</span>
                    {f.remediation}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 3: DISCLOSURE SUMMARY DRAFTER */}
      {activeTab === 'disclosure' && (
        <div className="space-y-6">
          <div className="p-5 bg-slate-900 border border-slate-800 rounded-xl space-y-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-100 mb-1">
                Executive Responsible Disclosure Summary
              </h2>
              <p className="text-xs text-slate-400">
                Draft a professional bug bounty submission executive summary detailing ScopeGuard compliance, non-destructive methodologies, and verification diffs.
              </p>
            </div>

            <div className="flex justify-end">
              <button
                onClick={handleGenerateSummary}
                disabled={summaryLoading}
                className="flex items-center gap-2 bg-cyan-600 hover:bg-cyan-500 disabled:opacity-50 text-slate-950 font-semibold px-4 py-2 rounded-lg text-xs transition-colors"
              >
                {summaryLoading ? (
                  <>
                    <span className="w-3.5 h-3.5 border-2 border-slate-950 border-t-transparent rounded-full animate-spin" />
                    <span>Drafting Summary...</span>
                  </>
                ) : (
                  <>
                    <FileText className="w-4 h-4" />
                    <span>Generate Disclosure Summary</span>
                  </>
                )}
              </button>
            </div>

            {summaryText && (
              <div className="relative mt-4">
                <pre className="p-4 bg-slate-950 border border-slate-800 rounded-xl text-xs font-mono text-slate-200 whitespace-pre-wrap leading-relaxed">
                  {summaryText}
                </pre>
                <button
                  onClick={() => copyToClipboard(summaryText)}
                  className="absolute top-3 right-3 flex items-center gap-1.5 px-3 py-1.5 bg-slate-800 hover:bg-slate-700 rounded-lg text-xs font-medium text-slate-200 shadow-sm"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copied ? 'Copied' : 'Copy Summary'}</span>
                </button>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
