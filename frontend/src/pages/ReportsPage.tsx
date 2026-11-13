import React, { useState, useEffect } from 'react';
import {
  FileText,
  Download,
  FileCode,
  FileSpreadsheet,
  ExternalLink,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Check,
  Shield,
  Layers,
} from 'lucide-react';
import { Engagement } from '../types';
import { api } from '../services/api';

interface ReportsPageProps {
  engagement: Engagement | null;
}

export const ReportsPage: React.FC<ReportsPageProps> = ({ engagement }) => {
  const [markdownContent, setMarkdownContent] = useState<string>('');
  const [jsonContent, setJsonContent] = useState<string>('');
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [activeTab, setActiveTab] = useState<'summary' | 'markdown' | 'json' | 'html'>('summary');
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    if (!engagement) return;
    const fetchPreview = async () => {
      setLoadingPreview(true);
      try {
        const [mdRes, jsonRes] = await Promise.all([
          fetch(api.getReportUrl(engagement.engagement_id, 'markdown')).catch(() => null),
          fetch(api.getReportUrl(engagement.engagement_id, 'json')).catch(() => null),
        ]);

        if (mdRes && mdRes.ok) {
          const text = await mdRes.text();
          setMarkdownContent(text);
        }
        if (jsonRes && jsonRes.ok) {
          const data = await jsonRes.json();
          setJsonContent(JSON.stringify(data, null, 2));
        }
      } catch (err) {
        console.error('Failed to load report previews', err);
      } finally {
        setLoadingPreview(false);
      }
    };
    fetchPreview();
  }, [engagement]);

  const handleCopy = (content: string) => {
    navigator.clipboard.writeText(content);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  if (!engagement) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center space-y-3 max-w-md mx-auto">
        <AlertTriangle className="w-8 h-8 text-amber-400 mx-auto" />
        <h2 className="text-base font-bold text-slate-200">No Target Selected</h2>
        <p className="text-xs text-slate-400">Please select an engagement to export assessment reports.</p>
      </div>
    );
  }

  const pdfUrl = api.getReportUrl(engagement.engagement_id, 'pdf');
  const htmlUrl = api.getReportUrl(engagement.engagement_id, 'html');
  const jsonUrl = api.getReportUrl(engagement.engagement_id, 'json');
  const mdUrl = api.getReportUrl(engagement.engagement_id, 'markdown');

  return (
    <div className="w-full max-w-[1600px] mx-auto space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2.5">
            <FileText className="w-6 h-6 text-emerald-400" />
            <span>Assessment Reports & Audit Documentation</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Export executive summaries, sanitized evidence, and technical remediation guidance in audit-ready formats.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-xs font-mono text-slate-400 bg-slate-900 border border-slate-800 px-3 py-1.5 rounded-lg flex items-center gap-1.5">
            <Shield className="w-3.5 h-3.5 text-emerald-400" />
            Evidence Redacted
          </span>
        </div>
      </div>

      {/* Download Cards Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {/* PDF Card */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-3 hover:border-slate-700 transition-colors">
          <div>
            <div className="w-9 h-9 rounded-lg bg-red-950/60 border border-red-800/80 flex items-center justify-center text-red-400 mb-3 font-mono text-xs font-bold">
              PDF
            </div>
            <h3 className="text-sm font-bold text-slate-200">Executive PDF Report</h3>
            <p className="text-xs text-slate-400 mt-1">
              Audit-ready document with scope summary, finding risk matrix, and technical reproduction steps.
            </p>
          </div>
          <a
            href={pdfUrl}
            target="_blank"
            rel="noopener noreferrer"
            download={`bountypilot_report_${engagement.engagement_id}.pdf`}
            className="w-full py-2.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-red-400" /> Download PDF
          </a>
        </div>

        {/* HTML Card */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-3 hover:border-slate-700 transition-colors">
          <div>
            <div className="w-9 h-9 rounded-lg bg-cyan-950/60 border border-cyan-800/80 flex items-center justify-center text-cyan-400 mb-3 font-mono text-xs font-bold">
              HTML
            </div>
            <h3 className="text-sm font-bold text-slate-200">Sanitized HTML Report</h3>
            <p className="text-xs text-slate-400 mt-1">
              Self-contained responsive report for sharing with engineering teams or attaching to tickets.
            </p>
          </div>
          <a
            href={htmlUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="w-full py-2.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
          >
            <ExternalLink className="w-3.5 h-3.5 text-cyan-400" /> Open HTML Report
          </a>
        </div>

        {/* JSON Card */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-3 hover:border-slate-700 transition-colors">
          <div>
            <div className="w-9 h-9 rounded-lg bg-amber-950/60 border border-amber-800/80 flex items-center justify-center text-amber-400 mb-3 font-mono text-xs font-bold">
              JSON
            </div>
            <h3 className="text-sm font-bold text-slate-200">Machine-Readable JSON</h3>
            <p className="text-xs text-slate-400 mt-1">
              Structured finding data with CWE tags, endpoints, and timestamps for CI/CD pipeline integration.
            </p>
          </div>
          <a
            href={jsonUrl}
            target="_blank"
            rel="noopener noreferrer"
            download={`bountypilot_report_${engagement.engagement_id}.json`}
            className="w-full py-2.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-amber-400" /> Export JSON
          </a>
        </div>

        {/* Markdown Card */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-3 hover:border-slate-700 transition-colors">
          <div>
            <div className="w-9 h-9 rounded-lg bg-emerald-950/60 border border-emerald-800/80 flex items-center justify-center text-emerald-400 mb-3 font-mono text-xs font-bold">
              MD
            </div>
            <h3 className="text-sm font-bold text-slate-200">Bug-Bounty Markdown</h3>
            <p className="text-xs text-slate-400 mt-1">
              Formatted Markdown ready to paste directly into HackerOne, Bugcrowd, or GitHub Issues.
            </p>
          </div>
          <a
            href={mdUrl}
            target="_blank"
            rel="noopener noreferrer"
            download={`bountypilot_report_${engagement.engagement_id}.md`}
            className="w-full py-2.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-emerald-400" /> Download MD
          </a>
        </div>
      </div>

      {/* Interactive Multi-Format Preview Window */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
        {/* Tab Controls Bar */}
        <div className="px-5 py-3 border-b border-slate-800 bg-slate-950 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-1.5">
            <button
              onClick={() => setActiveTab('summary')}
              className={`px-3 py-1.5 rounded-lg font-mono text-xs font-semibold transition-colors cursor-pointer ${
                activeTab === 'summary'
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Executive Summary
            </button>
            <button
              onClick={() => setActiveTab('markdown')}
              className={`px-3 py-1.5 rounded-lg font-mono text-xs font-semibold transition-colors cursor-pointer ${
                activeTab === 'markdown'
                  ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Markdown Preview
            </button>
            <button
              onClick={() => setActiveTab('json')}
              className={`px-3 py-1.5 rounded-lg font-mono text-xs font-semibold transition-colors cursor-pointer ${
                activeTab === 'json'
                  ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Machine JSON
            </button>
            <button
              onClick={() => setActiveTab('html')}
              className={`px-3 py-1.5 rounded-lg font-mono text-xs font-semibold transition-colors cursor-pointer ${
                activeTab === 'html'
                  ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              HTML Live View
            </button>
          </div>

          <div className="flex items-center gap-3">
            {loadingPreview && <span className="text-slate-400 animate-pulse text-[11px] font-mono">Loading data...</span>}

            {(activeTab === 'markdown' || activeTab === 'json') && (
              <button
                onClick={() => handleCopy(activeTab === 'markdown' ? markdownContent : jsonContent)}
                className="px-3 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-mono flex items-center gap-1.5 transition-colors cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copied ? 'Copied' : 'Copy Raw'}</span>
              </button>
            )}
          </div>
        </div>

        {/* Tab Content Display */}
        <div className="p-6">
          {activeTab === 'summary' && (
            <div className="space-y-5">
              <div className="bg-slate-950/70 border border-slate-800 rounded-xl p-5 space-y-4">
                <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800/80 pb-3">
                  <div>
                    <span className="text-[10px] font-mono uppercase tracking-wider text-slate-500 font-semibold block">
                      ENGAGEMENT
                    </span>
                    <h3 className="text-lg font-bold text-slate-100">{engagement.name}</h3>
                  </div>
                  <div className="text-right">
                    <span className="text-[10px] font-mono uppercase tracking-wider text-slate-500 font-semibold block">
                      TARGET ORIGIN
                    </span>
                    <code className="text-xs font-mono text-cyan-300">{engagement.target_definition.normalized_url}</code>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs font-mono pt-1">
                  <div className="bg-slate-900/60 p-3 rounded-lg border border-slate-800">
                    <span className="text-slate-500 block text-[10px] uppercase">Scope Authorization</span>
                    <span className="text-emerald-400 font-semibold">
                      {engagement.is_authorized ? 'Verified & Signed' : 'Unauthorized'}
                    </span>
                  </div>
                  <div className="bg-slate-900/60 p-3 rounded-lg border border-slate-800">
                    <span className="text-slate-500 block text-[10px] uppercase">Allowed Ports</span>
                    <span className="text-slate-200">{engagement.target_definition.allowed_ports.join(', ')}</span>
                  </div>
                  <div className="bg-slate-900/60 p-3 rounded-lg border border-slate-800">
                    <span className="text-slate-500 block text-[10px] uppercase">Subdomain Policy</span>
                    <span className="text-slate-200">
                      {engagement.target_definition.allow_subdomains ? 'Permitted' : 'Strict (Exact host)'}
                    </span>
                  </div>
                </div>

                <div className="pt-2 text-xs text-slate-300 leading-relaxed space-y-2">
                  <p>
                    This assessment was conducted using BountyPilot’s non-destructive defensive ruleset (read-only safe HTTP methods: GET, HEAD, OPTIONS). All network requests were evaluated by ScopeGuard prior to dispatch.
                  </p>
                  <p className="text-slate-400 text-[11px]">
                    Evidence payloads, session headers, and credential parameters were sanitized using automated masking rules prior to report compilation.
                  </p>
                </div>
              </div>
            </div>
          )}

          {activeTab === 'markdown' && (
            <div className="overflow-x-auto max-h-[550px] bg-slate-950 p-4 rounded-xl border border-slate-800">
              <pre className="text-xs font-mono text-slate-300 whitespace-pre-wrap break-all">
                {markdownContent || 'Loading markdown report...'}
              </pre>
            </div>
          )}

          {activeTab === 'json' && (
            <div className="overflow-x-auto max-h-[550px] bg-slate-950 p-4 rounded-xl border border-slate-800">
              <pre className="text-xs font-mono text-amber-300/90 whitespace-pre-wrap break-all">
                {jsonContent || 'Loading machine JSON report...'}
              </pre>
            </div>
          )}

          {activeTab === 'html' && (
            <div className="rounded-xl overflow-hidden border border-slate-800 bg-white">
              <iframe
                src={htmlUrl}
                title="Sanitized HTML Report Preview"
                className="w-full h-[600px] border-0"
                sandbox="allow-same-origin allow-scripts"
              />
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
