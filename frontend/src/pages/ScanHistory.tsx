import React, { useState, useEffect } from 'react';
import { History, CheckCircle2, Clock, PlaySquare, AlertTriangle } from 'lucide-react';
import { Engagement } from '../types';
import { api } from '../services/api';

interface ScanHistoryProps {
  engagement: Engagement | null;
  onNavigate: (view: string) => void;
}

export const ScanHistory: React.FC<ScanHistoryProps> = ({
  engagement,
  onNavigate,
}) => {
  const [runs, setRuns] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!engagement) return;
    const fetchHistory = async () => {
      setLoading(true);
      try {
        const data = await api.getScanHistory(engagement.engagement_id);
        setRuns(data);
      } catch (err) {
        console.error(err);
      } finally {
        setLoading(false);
      }
    };
    fetchHistory();
  }, [engagement]);

  if (!engagement) {
    return (
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center space-y-3">
        <AlertTriangle className="w-8 h-8 text-amber-400 mx-auto" />
        <h2 className="text-base font-bold text-slate-200">No Target Selected</h2>
        <p className="text-xs text-slate-400">Please select an engagement to view its scan history.</p>
      </div>
    );
  }

  return (
    <div className="w-full max-w-[1600px] mx-auto space-y-6">
      {/* Header */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2.5">
            <History className="w-6 h-6 text-emerald-400" />
            <span>Assessment Run History</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">
            Historical audit log of executed crawls, analyzer checks, and endpoint coverage over time.
          </p>
        </div>

        <button
          onClick={() => onNavigate('assessment')}
          className="px-4 py-2.5 bg-gradient-to-r from-emerald-500 to-cyan-500 hover:from-emerald-400 hover:to-cyan-400 text-slate-950 font-bold rounded-lg text-xs flex items-center gap-2 shadow cursor-pointer self-start sm:self-auto"
        >
          <PlaySquare className="w-4 h-4" />
          <span>Start Security Assessment</span>
        </button>
      </div>

      {/* History Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="p-4 border-b border-slate-800 flex items-center justify-between">
          <span className="text-xs font-mono uppercase font-bold text-slate-400">
            Recorded Runs ({runs.length})
          </span>
          {loading && <span className="text-xs font-mono text-emerald-400 animate-pulse">Loading history...</span>}
        </div>

        {runs.length === 0 ? (
          <div className="p-12 text-center text-slate-500 text-xs italic">
            No assessment runs recorded for this engagement yet.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs font-mono">
              <thead className="bg-slate-950 text-slate-400 border-b border-slate-800 uppercase text-[10px]">
                <tr>
                  <th className="py-2.5 px-4">Run ID</th>
                  <th className="py-2.5 px-4">Started At</th>
                  <th className="py-2.5 px-4">Endpoints</th>
                  <th className="py-2.5 px-4">Checks Executed</th>
                  <th className="py-2.5 px-4">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60">
                {runs.map((r) => (
                  <tr key={r.assessment_id} className="hover:bg-slate-850 transition-colors">
                    <td className="py-2.5 px-4 text-emerald-400 font-semibold">
                      {r.assessment_id.slice(0, 16)}...
                    </td>
                    <td className="py-2.5 px-4 text-slate-300">
                      {new Date(r.started_at).toLocaleString()}
                    </td>
                    <td className="py-2.5 px-4 text-cyan-400 font-bold">
                      {r.total_endpoints}
                    </td>
                    <td className="py-2.5 px-4 text-slate-300">
                      {r.total_checks_executed}
                    </td>
                    <td className="py-2.5 px-4">
                      <span className="inline-flex items-center gap-1 text-[10px] font-mono font-medium text-emerald-400 bg-emerald-950/60 border border-emerald-800 px-2 py-0.5 rounded">
                        <CheckCircle2 className="w-3 h-3" /> COMPLETED
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
};
