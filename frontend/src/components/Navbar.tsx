import React from 'react';
import { ShieldCheck, Terminal, User, Settings, Activity, BookOpen, Bell, CheckCircle2 } from 'lucide-react';
import { Tooltip, DropdownMenu, Popover, DropdownMenuItem } from './floating';
import { BrandLogo } from './BrandLogo';

interface NavbarProps {
  currentView: string;
  onNavigate: (view: string) => void;
}

export const Navbar: React.FC<NavbarProps> = ({ currentView, onNavigate }) => {
  const userMenuItems: DropdownMenuItem[] = [
    {
      id: 'settings',
      label: 'Security Settings',
      icon: <Settings className="w-3.5 h-3.5" />,
      onClick: () => onNavigate('settings'),
    },
    {
      id: 'methodology',
      label: 'Testing Methodology',
      icon: <BookOpen className="w-3.5 h-3.5" />,
      onClick: () => onNavigate('methodology'),
    },
    {
      id: 'sep-1',
      label: '',
      separator: true,
    },
    {
      id: 'switch-overview',
      label: 'Public Overview',
      icon: <Terminal className="w-3.5 h-3.5" />,
      onClick: () => onNavigate('landing'),
    },
  ];

  return (
    <header className="h-16 border-b border-slate-800 bg-slate-900/90 backdrop-blur sticky top-0 z-40 px-4 md:px-6 flex items-center justify-between">
      {/* Brand Logo & Switcher */}
      <div className="flex items-center gap-6">
        <BrandLogo
          size="md"
          onClick={() => onNavigate('landing')}
          className="cursor-pointer"
        />

        <nav className="hidden md:flex items-center gap-1 bg-slate-950/60 p-1 rounded-lg border border-slate-800">
          <button
            onClick={() => onNavigate('landing')}
            className={`px-3 py-1.5 rounded text-xs font-medium transition-colors ${
              currentView === 'landing'
                ? 'bg-slate-800 text-emerald-400 font-semibold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Product Overview
          </button>
          <button
            onClick={() => onNavigate('dashboard')}
            className={`px-3 py-1.5 rounded text-xs font-medium transition-colors flex items-center gap-1.5 ${
              currentView !== 'landing'
                ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/30 font-semibold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Terminal className="w-3.5 h-3.5" />
            Security Workbench
          </button>
        </nav>
      </div>

      {/* Safety Status & Analyst Profile */}
      <div className="flex items-center gap-3">
        {/* ScopeGuard Active Popover */}
        <Popover
          title="ScopeGuard Engine Status"
          trigger={
            <button className="flex items-center gap-2 px-2.5 py-1 rounded-full bg-emerald-950/40 border border-emerald-800/40 text-[11px] font-mono text-emerald-400 hover:bg-emerald-900/30 transition-colors cursor-pointer">
              <span className="w-2 h-2 rounded-full bg-emerald-500 animate-pulse"></span>
              <span className="hidden sm:inline">SCOPEGUARD ENFORCED</span>
              <span className="sm:hidden">ENFORCED</span>
            </button>
          }
          content={({ close }) => (
            <div className="space-y-2.5">
              <div className="flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-slate-200">Pre-Flight Boundary Gating</div>
                  <div className="text-[11px] text-slate-400">All outbound assessment requests are strictly constrained to authorized domains and ports.</div>
                </div>
              </div>
              <div className="flex items-start gap-2">
                <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
                <div>
                  <div className="font-semibold text-slate-200">Cloud Metadata & SSRF Shield</div>
                  <div className="text-[11px] text-slate-400">AWS (169.254.169.254) and GCP internal metadata unconditionally blocked.</div>
                </div>
              </div>
              <div className="pt-2 border-t border-slate-800 flex justify-end">
                <button
                  onClick={() => {
                    close();
                    onNavigate('settings');
                  }}
                  className="text-xs text-cyan-400 hover:underline font-medium"
                >
                  Review Safety Controls &rarr;
                </button>
              </div>
            </div>
          )}
        />

        {/* User Profile Dropdown Menu */}
        <div className="pl-2 border-l border-slate-800">
          <DropdownMenu
            trigger={
              <button
                className="flex items-center gap-2 p-1 rounded-lg hover:bg-slate-800/80 transition-colors focus:outline-none"
                aria-label="Analyst Account Menu"
              >
                <div className="w-8 h-8 rounded-full bg-gradient-to-tr from-emerald-500/20 to-cyan-500/20 border border-cyan-500/40 flex items-center justify-center text-cyan-300 font-semibold text-xs">
                  AP
                </div>
                <div className="hidden lg:block text-left pr-1">
                  <div className="text-xs font-semibold text-slate-200">Security Analyst</div>
                  <div className="text-[10px] font-mono text-emerald-400">Signed-in User</div>
                </div>
              </button>
            }
            items={userMenuItems}
            placement="bottom-end"
          />
        </div>
      </div>
    </header>
  );
};
