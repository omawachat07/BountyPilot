import React from 'react';

interface SeverityBadgeProps {
  severity: 'Critical' | 'High' | 'Medium' | 'Low' | 'Informational' | string;
  size?: 'sm' | 'md' | 'lg';
}

export const SeverityBadge: React.FC<SeverityBadgeProps> = ({ severity, size = 'md' }) => {
  const norm = severity.toLowerCase();

  let styles = 'bg-slate-800 text-slate-300 border-slate-700';
  if (norm.includes('critical')) {
    styles = 'bg-red-950/80 text-red-400 border-red-800/80 font-bold';
  } else if (norm.includes('high')) {
    styles = 'bg-orange-950/80 text-orange-400 border-orange-800/80 font-semibold';
  } else if (norm.includes('medium')) {
    styles = 'bg-amber-950/80 text-amber-400 border-amber-800/80 font-medium';
  } else if (norm.includes('low')) {
    styles = 'bg-sky-950/80 text-sky-400 border-sky-800/80';
  } else if (norm.includes('info')) {
    styles = 'bg-slate-800 text-slate-400 border-slate-700';
  } else if (norm.includes('resolved')) {
    styles = 'bg-emerald-950/80 text-emerald-400 border-emerald-800/80 font-medium';
  }

  const sizeClasses = {
    sm: 'text-[10px] px-1.5 py-0.5 tracking-wider',
    md: 'text-xs px-2.5 py-1 tracking-wide',
    lg: 'text-sm px-3 py-1.5',
  }[size];

  return (
    <span
      className={`inline-flex items-center justify-center rounded uppercase border ${sizeClasses} ${styles} font-mono`}
    >
      {severity}
    </span>
  );
};
