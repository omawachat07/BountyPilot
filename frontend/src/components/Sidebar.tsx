import React from 'react';
import {
  LayoutDashboard,
  Crosshair,
  PlaySquare,
  Network,
  AlertTriangle,
  RotateCcw,
  FileText,
  History,
  BookOpen,
  ChevronRight,
  Sparkles,
  X,
} from 'lucide-react';
import { Engagement } from '../types';
import { BrandLogo } from './BrandLogo';

interface SidebarProps {
  currentView: string;
  onNavigate: (view: string) => void;
  engagements?: Engagement[];
  selectedEngagementId?: string | null;
  onSelectEngagement?: (id: string) => void;
  mobileOpen?: boolean;
  onToggleMobile?: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentView,
  onNavigate,
  mobileOpen = false,
  onToggleMobile,
}) => {
  const navSections = [
    {
      title: 'TARGETS & RUNS',
      items: [
        { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
        { id: 'targets', label: 'Targets & Scope', icon: Crosshair },
        { id: 'assessment', label: 'New Assessment', icon: PlaySquare },
      ],
    },
    {
      title: 'ANALYSIS & AUDIT',
      items: [
        { id: 'routes', label: 'Route Explorer', icon: Network },
        { id: 'findings', label: 'Findings', icon: AlertTriangle },
        { id: 'retesting', label: 'Retest Findings', icon: RotateCcw },
        { id: 'ai', label: 'AI Intelligence', icon: Sparkles },
      ],
    },
    {
      title: 'REPORTING & TELEMETRY',
      items: [
        { id: 'reports', label: 'Reports', icon: FileText },
        { id: 'history', label: 'Scan History', icon: History },
      ],
    },
    {
      title: 'PLATFORM',
      items: [
        { id: 'methodology', label: 'Methodology & Docs', icon: BookOpen },
      ],
    },
  ];

  const sidebarContent = (
    <div className="flex flex-col h-full bg-slate-900 border-r border-slate-800">
      {/* Brand Header */}
      <div className="p-3.5 border-b border-slate-800 flex items-center justify-between bg-slate-950/70">
        <BrandLogo
          size="sm"
          onClick={() => onNavigate('landing')}
          className="cursor-pointer"
        />
        {onToggleMobile && (
          <button
            onClick={onToggleMobile}
            className="md:hidden p-1 text-slate-400 hover:text-slate-100 rounded cursor-pointer"
            aria-label="Close navigation"
          >
            <X className="w-5 h-5" />
          </button>
        )}
      </div>

      {/* Navigation Sections */}
      <nav className="flex-1 overflow-y-auto p-3 space-y-4">
        {navSections.map((sec) => (
          <div key={sec.title} className="space-y-1">
            <div className="px-3 py-1 text-[10px] font-mono uppercase tracking-wider text-slate-400 font-bold">
              {sec.title}
            </div>
            {sec.items.map((item) => {
              const Icon = item.icon;
              const isActive = currentView === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => {
                    onNavigate(item.id);
                  }}
                  className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all cursor-pointer ${
                    isActive
                      ? 'bg-slate-800 text-cyan-400 border border-slate-700/90 font-semibold shadow-sm'
                      : 'text-slate-400 hover:text-slate-100 hover:bg-slate-800/40'
                  }`}
                >
                  <div className="flex items-center gap-2.5">
                    <Icon className={`w-4 h-4 ${isActive ? 'text-cyan-400' : 'text-slate-400'}`} />
                    <span>{item.label}</span>
                  </div>
                  {isActive && <ChevronRight className="w-3.5 h-3.5 text-cyan-400" />}
                </button>
              );
            })}
          </div>
        ))}
      </nav>

      {/* Footer Info */}
      <div className="p-3 border-t border-slate-800/80 bg-slate-950/60 text-[11px] font-mono text-slate-400 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <BrandLogo size="mark-only" />
          <span>v2.0.0</span>
        </div>
        <span className="text-cyan-400 font-semibold text-[10px] bg-cyan-950/60 border border-cyan-800/60 px-1.5 py-0.5 rounded">
          OPEN SOURCE
        </span>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop Sidebar */}
      <aside className="hidden md:flex w-60 shrink-0 h-[calc(100vh-4rem)]">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer Backdrop & Container */}
      {mobileOpen && (
        <div className="md:hidden fixed inset-0 z-50 flex">
          <div
            className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm transition-opacity"
            onClick={onToggleMobile}
          />
          <div className="relative w-64 max-w-[85vw] h-full shadow-2xl z-10 animate-in slide-in-from-left duration-200">
            {sidebarContent}
          </div>
        </div>
      )}
    </>
  );
};
