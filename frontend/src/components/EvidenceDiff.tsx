import React from 'react';
import { CheckCircle2, XCircle, ArrowRight } from 'lucide-react';

interface EvidenceDiffProps {
  originalSnippet?: string;
  previousEvidence?: string[] | string;
  newEvidence: string;
  outcome: 'RESOLVED' | 'PERSISTS' | 'CANNOT_VERIFY' | string;
}

export const EvidenceDiff: React.FC<EvidenceDiffProps> = ({
  originalSnippet,
  previousEvidence,
  newEvidence,
  outcome,
}) => {
  const isResolved = outcome === 'RESOLVED';
  const priorText = Array.isArray(previousEvidence)
    ? previousEvidence.join('\n\n')
    : (previousEvidence || originalSnippet || 'No prior snippet recorded');

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-lg p-4 my-3">
      <div className="flex items-center justify-between pb-3 mb-3 border-b border-slate-800">
        <div className="flex items-center gap-2">
          {isResolved ? (
            <span className="flex items-center gap-1.5 text-emerald-400 text-sm font-semibold">
              <CheckCircle2 className="w-4 h-4" /> Remediation Verified (Resolved)
            </span>
          ) : (
            <span className="flex items-center gap-1.5 text-amber-400 text-sm font-semibold">
              <XCircle className="w-4 h-4" /> Weakness Persists or Cannot Verify
            </span>
          )}
        </div>
        <span className="text-xs font-mono text-slate-400">Automated Retest Verification</span>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        {/* Original Evidence */}
        <div className="bg-slate-950 border border-red-900/30 rounded p-3">
          <div className="text-xs uppercase font-mono font-bold text-red-400 mb-1.5 flex items-center gap-1">
            <span>[Prior Assessment Evidence]</span>
          </div>
          <pre className="text-xs font-mono text-slate-300 whitespace-pre-wrap break-all bg-black/40 p-2 rounded">
            {priorText}
          </pre>
        </div>

        {/* Retest Output */}
        <div className={`bg-slate-950 border ${isResolved ? 'border-emerald-800/40' : 'border-amber-800/40'} rounded p-3`}>
          <div className="text-xs uppercase font-mono font-bold text-emerald-400 mb-1.5 flex items-center justify-between">
            <span className="flex items-center gap-1">
              <ArrowRight className="w-3.5 h-3.5 text-slate-500" />
              <span>[Current Retest Evaluation]</span>
            </span>
          </div>
          <pre className={`text-xs font-mono ${isResolved ? 'text-emerald-300' : 'text-amber-300'} whitespace-pre-wrap break-all bg-black/40 p-2 rounded`}>
            {newEvidence || 'No retest evidence returned'}
          </pre>
        </div>
      </div>
    </div>
  );
};
