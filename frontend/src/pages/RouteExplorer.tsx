import React, { useState, useEffect } from 'react';
import {
  Network,
  Search,
  UploadCloud,
  FileCode,
  CheckCircle2,
  AlertTriangle,
  ExternalLink,
  Info,
  Copy,
  Check,
} from 'lucide-react';
import { EndpointRecord, Engagement } from '../types';
import { api } from '../services/api';
import { SelectMenu, SelectOption, ModalDialog, Popover, Tooltip } from '../components/floating';

interface RouteExplorerProps {
  engagement: Engagement | null;
  onNavigate: (view: string) => void;
}

export const RouteExplorer: React.FC<RouteExplorerProps> = ({
  engagement,
  onNavigate,
}) => {
  const [routes, setRoutes] = useState<EndpointRecord[]>([]);
  const [search, setSearch] = useState('');
  const [methodFilter, setMethodFilter] = useState('');
  const [statusCodeFilter, setStatusCodeFilter] = useState<string>('all');
  const [copiedUrl, setCopiedUrl] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [showImportModal, setShowImportModal] = useState(false);
  const [openapiJson, setOpenapiJson] = useState('');
  const [importStatus, setImportStatus] = useState<string | null>(null);

  const methodOptions: SelectOption[] = [
    { value: '', label: 'All HTTP Methods' },
    { value: 'GET', label: 'GET', badge: 'Safe' },
    { value: 'HEAD', label: 'HEAD', badge: 'Safe' },
    { value: 'OPTIONS', label: 'OPTIONS', badge: 'Safe' },
    { value: 'POST', label: 'POST' },
    { value: 'PUT', label: 'PUT' },
    { value: 'DELETE', label: 'DELETE' },
  ];

  const fetchRoutes = async () => {
    if (!engagement) return;
    setLoading(true);
    try {
      const data = await api.getRoutes(
        engagement.engagement_id,
        search || undefined,
        methodFilter || undefined
      );
      setRoutes(data);
    } catch (err) {
      console.error(err);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchRoutes();
  }, [engagement?.engagement_id, search, methodFilter]);

  const handleCopyUrl = (url: string) => {
    navigator.clipboard.writeText(url);
    setCopiedUrl(url);
    setTimeout(() => setCopiedUrl(null), 2000);
  };

  const filteredRoutes = routes.filter((rt) => {
    if (statusCodeFilter === '2xx') return rt.status_code >= 200 && rt.status_code < 300;
    if (statusCodeFilter === '3xx') return rt.status_code >= 300 && rt.status_code < 400;
    if (statusCodeFilter === '4xx') return rt.status_code >= 400 && rt.status_code < 500;
    if (statusCodeFilter === '5xx') return rt.status_code >= 500;
    return true;
  });

  const count2xx = routes.filter((r) => r.status_code >= 200 && r.status_code < 300).length;
  const count3xx = routes.filter((r) => r.status_code >= 300 && r.status_code < 400).length;
  const count4xx = routes.filter((r) => r.status_code >= 400 && r.status_code < 500).length;
  const count5xx = routes.filter((r) => r.status_code >= 500).length;

  const handleImportOpenApi = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!engagement || !openapiJson.trim()) return;
    try {
      const res = await api.importOpenApi(engagement.engagement_id, openapiJson);
      setImportStatus(res.message);
      setShowImportModal(false);
      setOpenapiJson('');
      fetchRoutes();
      setTimeout(() => setImportStatus(null), 4000);
    } catch (err: any) {
      alert(err.message || 'Import failed');
    }
  };

  if (!engagement) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-12 text-center max-w-md mx-auto space-y-3">
        <AlertTriangle className="w-8 h-8 text-amber-400 mx-auto" />
        <h2 className="text-sm font-bold text-slate-200">No Target Scope Selected</h2>
        <p className="text-xs text-slate-400">Please select an engagement in the sidebar to view its discovered endpoint inventory.</p>
        <button
          onClick={() => onNavigate('targets')}
          className="px-4 py-2 bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold rounded text-xs cursor-pointer"
        >
          Manage Targets
        </button>
      </div>
    );
  }

  return (
    <div className="w-full max-w-[1600px] mx-auto space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2.5">
            <Network className="w-6 h-6 text-cyan-400" />
            <span>Route Explorer & Endpoint Inventory</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            In-scope attack surface structure, discovered HTTP routes, response codes, and OpenAPI imports.
          </p>
        </div>

        <button
          onClick={() => setShowImportModal(true)}
          className="px-4 py-2.5 bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 rounded-lg text-xs font-semibold flex items-center gap-2 transition-colors self-start sm:self-auto cursor-pointer"
        >
          <UploadCloud className="w-4 h-4 text-cyan-400" />
          <span>Import OpenAPI / Swagger</span>
        </button>
      </div>

      {importStatus && (
        <div className="p-3 bg-emerald-950/60 border border-emerald-800 text-xs text-emerald-300 rounded-lg flex items-center justify-between">
          <span>{importStatus}</span>
          <button onClick={() => setImportStatus(null)} className="text-emerald-400 font-bold ml-2 cursor-pointer">&times;</button>
        </div>
      )}

      {/* Filter Toolbar (Powered by Floating UI SelectMenu) */}
      <div className="space-y-3">
        <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
          <div className="relative sm:col-span-2">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              placeholder="Search discovered routes, paths, or content types..."
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              className="w-full bg-slate-900 border border-slate-700/80 rounded-lg pl-9 pr-4 py-2.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>

          <SelectMenu
            options={methodOptions}
            value={methodFilter}
            onChange={setMethodFilter}
            placeholder="Filter by HTTP method..."
          />
        </div>

        {/* Status Code Filter Pills */}
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <span className="text-[11px] font-mono text-slate-500 uppercase font-semibold mr-1">Status Code:</span>
          <button
            onClick={() => setStatusCodeFilter('all')}
            className={`px-3 py-1 rounded-md font-mono text-xs font-medium transition-colors cursor-pointer ${
              statusCodeFilter === 'all'
                ? 'bg-cyan-500/20 text-cyan-300 border border-cyan-500/50'
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            All ({routes.length})
          </button>
          <button
            onClick={() => setStatusCodeFilter('2xx')}
            className={`px-3 py-1 rounded-md font-mono text-xs font-medium transition-colors cursor-pointer ${
              statusCodeFilter === '2xx'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/50'
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            2xx Success ({count2xx})
          </button>
          <button
            onClick={() => setStatusCodeFilter('3xx')}
            className={`px-3 py-1 rounded-md font-mono text-xs font-medium transition-colors cursor-pointer ${
              statusCodeFilter === '3xx'
                ? 'bg-sky-500/20 text-sky-300 border border-sky-500/50'
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            3xx Redirect ({count3xx})
          </button>
          <button
            onClick={() => setStatusCodeFilter('4xx')}
            className={`px-3 py-1 rounded-md font-mono text-xs font-medium transition-colors cursor-pointer ${
              statusCodeFilter === '4xx'
                ? 'bg-amber-500/20 text-amber-300 border border-amber-500/50'
                : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
            }`}
          >
            4xx Client Error ({count4xx})
          </button>
          {count5xx > 0 && (
            <button
              onClick={() => setStatusCodeFilter('5xx')}
              className={`px-3 py-1 rounded-md font-mono text-xs font-medium transition-colors cursor-pointer ${
                statusCodeFilter === '5xx'
                  ? 'bg-rose-500/20 text-rose-300 border border-rose-500/50'
                  : 'bg-slate-900 text-slate-400 hover:text-slate-200 border border-slate-800'
              }`}
            >
              5xx Server Error ({count5xx})
            </button>
          )}
        </div>
      </div>

      {/* Routes Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-sm">
        <div className="px-5 py-3 border-b border-slate-800 flex items-center justify-between text-xs text-slate-400 font-mono">
          <span>Showing {filteredRoutes.length} of {routes.length} discovered endpoints</span>
          {loading && <span className="text-cyan-400">Loading...</span>}
        </div>

        {filteredRoutes.length === 0 ? (
          <div className="p-12 text-center text-slate-500 text-xs italic">
            {routes.length === 0
              ? 'No routes discovered yet for this engagement. Launch an assessment or import an OpenAPI spec.'
              : 'No routes match the selected status code or search criteria.'}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950/80 text-[10px] uppercase text-slate-400 border-b border-slate-800 tracking-wider">
                <tr>
                  <th className="py-3 px-4">Method</th>
                  <th className="py-3 px-4">Status</th>
                  <th className="py-3 px-4">Scope</th>
                  <th className="py-3 px-4">Endpoint Path / URL</th>
                  <th className="py-3 px-4">Content-Type</th>
                  <th className="py-3 px-4 text-right">Size</th>
                  <th className="py-3 px-4 text-center">Depth</th>
                  <th className="py-3 px-4 text-center">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {filteredRoutes.map((rt, i) => (
                  <tr key={`${rt.url}-${rt.method}-${i}`} className="hover:bg-slate-800/40 transition-colors">
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                          rt.method === 'GET'
                            ? 'bg-emerald-950/70 text-emerald-400 border border-emerald-800/60'
                            : rt.method === 'POST'
                            ? 'bg-blue-950/70 text-blue-400 border border-blue-800/60'
                            : rt.method === 'OPTIONS'
                            ? 'bg-purple-950/70 text-purple-400 border border-purple-800/60'
                            : 'bg-slate-800 text-slate-300'
                        }`}
                      >
                        {rt.method}
                      </span>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span
                        className={`text-xs font-bold ${
                          rt.status_code >= 200 && rt.status_code < 300
                            ? 'text-emerald-400'
                            : rt.status_code >= 300 && rt.status_code < 400
                            ? 'text-cyan-400'
                            : rt.status_code >= 400 && rt.status_code < 500
                            ? 'text-amber-400'
                            : 'text-rose-400'
                        }`}
                      >
                        {rt.status_code}
                      </span>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap">
                      <span className="px-2 py-0.5 rounded text-[10px] font-semibold bg-emerald-950/50 text-emerald-400 border border-emerald-800/50">
                        IN-SCOPE
                      </span>
                    </td>
                    <td className="py-3 px-4 text-slate-200 break-all min-w-[280px]">
                      <span className="hover:text-cyan-300 transition-colors font-mono">{rt.url}</span>
                    </td>
                    <td className="py-3 px-4 text-slate-400 text-[11px] truncate max-w-xs">
                      {rt.content_type || 'application/octet-stream'}
                    </td>
                    <td className="py-3 px-4 text-right text-slate-400 text-[11px] whitespace-nowrap">
                      {rt.byte_size.toLocaleString()} B
                    </td>
                    <td className="py-3 px-4 text-center text-slate-400 text-[11px] whitespace-nowrap">
                      {rt.depth}
                    </td>
                    <td className="py-3 px-4 text-center whitespace-nowrap">
                      <Tooltip content={copiedUrl === rt.url ? 'Copied to clipboard!' : 'Copy full URL'}>
                        <button
                          onClick={() => handleCopyUrl(rt.url)}
                          className="p-1.5 text-slate-400 hover:text-cyan-300 hover:bg-slate-800 rounded transition-colors cursor-pointer"
                        >
                          {copiedUrl === rt.url ? (
                            <Check className="w-3.5 h-3.5 text-emerald-400" />
                          ) : (
                            <Copy className="w-3.5 h-3.5" />
                          )}
                        </button>
                      </Tooltip>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* OpenAPI Import Modal (Floating UI ModalDialog) */}
      <ModalDialog
        isOpen={showImportModal}
        onClose={() => setShowImportModal(false)}
        title="Import OpenAPI / Swagger Specification"
        subtitle="Ingest routes, methods, and parameters directly into the in-scope inventory."
        maxWidth="lg"
        footer={
          <div className="flex items-center justify-end gap-2 w-full">
            <button
              onClick={() => setShowImportModal(false)}
              className="px-3.5 py-2 text-xs font-medium text-slate-400 hover:text-slate-200 rounded-lg"
            >
              Cancel
            </button>
            <button
              onClick={handleImportOpenApi}
              disabled={!openapiJson.trim()}
              className="px-4 py-2 text-xs font-semibold bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 rounded-lg transition-colors cursor-pointer"
            >
              Import Specification
            </button>
          </div>
        }
      >
        <div className="space-y-3">
          <label className="block text-xs font-medium text-slate-200">
            Paste OpenAPI 3.x / Swagger 2.0 (JSON format)
          </label>
          <textarea
            value={openapiJson}
            onChange={(e) => setOpenapiJson(e.target.value)}
            placeholder='{"openapi": "3.0.0", "info": {"title": "Target API"}, "paths": {...}}'
            rows={10}
            className="w-full p-3 font-mono text-xs bg-slate-950 border border-slate-700 rounded-lg text-slate-100 placeholder-slate-600 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </ModalDialog>
    </div>
  );
};
