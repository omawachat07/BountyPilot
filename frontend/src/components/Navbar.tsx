import React from 'react';
import { Terminal } from 'lucide-react';
import { BrandLogo } from './BrandLogo';

interface NavbarProps {
  currentView: string;
  onNavigate: (view: string) => void;
}

export const Navbar: React.FC<NavbarProps> = ({ currentView, onNavigate }) => {
  return (
    <header className="h-16 border-b border-slate-800 bg-slate-900/90 backdrop-blur sticky top-0 z-40 px-4 md:px-6 flex items-center justify-between">
      {/* Brand Logo & Navigation */}
      <div className="flex items-center gap-6">
        <BrandLogo
          size="md"
          onClick={() => onNavigate('dashboard')}
          className="cursor-pointer"
        />

        <nav className="hidden md:flex items-center gap-1 bg-slate-950/60 p-1 rounded-lg border border-slate-800">
          <button
            onClick={() => onNavigate('dashboard')}
            className={`px-3 py-1.5 rounded text-xs font-medium transition-colors flex items-center gap-1.5 cursor-pointer ${
              currentView !== 'landing'
                ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 font-semibold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            Security Workbench
          </button>
          <button
            onClick={() => onNavigate('landing')}
            className={`px-3 py-1.5 rounded text-xs font-medium transition-colors cursor-pointer ${
              currentView === 'landing'
                ? 'bg-slate-800 text-emerald-400 font-semibold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Product Overview
          </button>
        </nav>
      </div>

      {/* Top Bar Right: Operator Status */}
      <div className="flex items-center gap-2 text-xs font-mono">
        <div className="flex items-center gap-1.5 px-2.5 py-1 bg-slate-950/60 border border-slate-800 rounded-lg text-slate-300">
          <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
          <span className="text-[11px] text-slate-400">Single-User Mode</span>
        </div>
      </div>
    </header>
  );
};
