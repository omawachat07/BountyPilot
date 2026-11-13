import React, { useState, useEffect } from 'react';
import { Settings, Shield, Lock, EyeOff, Server, Database } from 'lucide-react';
import { SystemSettings } from '../types';
import { api } from '../services/api';

export const SettingsPage: React.FC = () => {
  const [settings, setSettings] = useState<SystemSettings | null>(null);

  useEffect(() => {
    const fetchSettings = async () => {
      try {
        const data = await api.getSettings();
        setSettings(data);
      } catch (err) {
        console.error('Failed to load settings', err);
      }
    };
    fetchSettings();
  }, []);

  return (
    <div className="w-full max-w-[1400px] mx-auto space-y-6">
      {/* Header */}
      <div className="pb-4 border-b border-slate-800">
        <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2.5">
          <Settings className="w-6 h-6 text-emerald-400" />
          <span>System Settings & Active Safety Controls</span>
        </h1>
        <p className="text-xs text-slate-400 mt-1">
          Review engine boundaries, non-negotiable defensive constraints, and secret redaction rules.
        </p>
      </div>

      {settings && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 text-xs font-mono">
          {/* Active Constraints */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 shadow-sm lg:col-span-2">
            <h2 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <Shield className="w-4 h-4 text-emerald-400" />
              Network Protocol & Execution Limits
            </h2>

            <div className="grid grid-cols-1 sm:grid-cols-2 md:grid-cols-3 gap-3">
              <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 flex justify-between">
                <span className="text-slate-500">Permitted HTTP Methods:</span>
                <span className="text-emerald-400 font-bold">{settings.permitted_http_methods.join(', ')}</span>
              </div>
              <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 flex justify-between">
                <span className="text-slate-500">Default Rate Limit:</span>
                <span className="text-slate-200">{settings.default_rate_limit_rps} req/sec</span>
              </div>
              <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 flex justify-between">
                <span className="text-slate-500">Default Crawl Depth:</span>
                <span className="text-slate-200">{settings.default_max_depth} levels</span>
              </div>
              <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 flex justify-between">
                <span className="text-slate-500">Max Discovered Pages:</span>
                <span className="text-slate-200">{settings.default_max_pages} pages</span>
              </div>
              <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 flex justify-between">
                <span className="text-slate-500">Request Timeout:</span>
                <span className="text-slate-200">{settings.timeout_seconds}s</span>
              </div>
              <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 flex justify-between">
                <span className="text-slate-500">Max Response Size:</span>
                <span className="text-slate-200">{(settings.max_response_bytes / (1024 * 1024)).toFixed(1)} MB</span>
              </div>
            </div>
          </div>

          {/* Blocked Cloud Metadata IPs */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3 shadow-sm">
            <h2 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <Lock className="w-4 h-4 text-red-400" />
              SSRF Cloud Metadata Unconditional Blocklist
            </h2>
            <p className="text-slate-400 text-xs font-sans">
              These addresses are unconditionally dropped by ScopeGuard before DNS resolution or socket creation:
            </p>
            <div className="flex flex-wrap gap-2 pt-1">
              {settings.cloud_metadata_blocked.map((host, i) => (
                <span
                  key={i}
                  className="px-2.5 py-1 rounded bg-red-950/60 border border-red-800/80 text-red-300 text-xs"
                >
                  {host}
                </span>
              ))}
            </div>
          </div>

          {/* Redacted Headers & Secrets */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3 shadow-sm">
            <h2 className="text-xs font-bold text-slate-200 uppercase tracking-wider flex items-center gap-2">
              <EyeOff className="w-4 h-4 text-amber-400" />
              Automated Evidence Redaction Rules
            </h2>
            <p className="text-slate-400 text-xs font-sans">
              All headers matching these tokens are masked with <code>[REDACTED]</code> prior to database storage or report generation:
            </p>
            <div className="flex flex-wrap gap-2 pt-1">
              {settings.redacted_headers.map((hdr, i) => (
                <span
                  key={i}
                  className="px-2.5 py-1 rounded bg-slate-950 border border-slate-800 text-slate-300 text-xs"
                >
                  {hdr}
                </span>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
