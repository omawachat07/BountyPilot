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
  Activity,
  BookOpen,
  Settings,
  ChevronRight,
  Shield,
  Menu,
  X,
} from 'lucide-react';
import { Engagement } from '../types';
import { SelectMenu, SelectOption, Tooltip } from './floating';
import { BrandLogo } from './BrandLogo';

interface SidebarProps {
  currentView: string;
  onNavigate: (view: string) => void;
  engagements: Engagement[];
  selectedEngagementId: string | null;
  onSelectEngagement: (id: string) => void;
  mobileOpen?: boolean;
  onToggleMobile?: () => void;
}

export const Sidebar: React.FC<SidebarProps> = ({
  currentView,
  onNavigate,
  engagements,
  selectedEngagementId,
  onSelectEngagement,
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
        { id: 'retesting', label: 'Retesting Engine', icon: RotateCcw },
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
        { id: 'settings', label: 'Settings', icon: Settings },
      ],
    },
  ];

  const formatTargetDate = (dateStr?: string) => {
    if (!dateStr) return '';
    try {
      const d = new Date(dateStr);
      return d.toLocaleDateString(undefined, {
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
      });
    } catch {
      return '';
    }
  };

  const targetOptions: SelectOption[] = engagements.map((eng) => {
    const formattedDate = formatTargetDate(eng.created_at);
    const idSnippet = eng.engagement_id ? `#${eng.engagement_id.slice(0, 8)}` : '';
    const metaParts = [eng.target_definition.normalized_url];
    if (formattedDate) metaParts.push(formattedDate);
    if (idSnippet) metaParts.push(idSnippet);

    return {
      value: eng.engagement_id,
      label: eng.name,
      description: metaParts.join(' • '),
      icon: <Shield className="w-3.5 h-3.5 text-cyan-400" />,
      badge: eng.is_authorized ? 'AUTHORIZED' : 'UNAUTHORIZED',
    };
  });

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
            className="md:hidden p-1 text-slate-400 hover:text-slate-100 rounded"
            aria-label="Close navigation"
          >
            <X className="w-5 h-5" />
          </button>
        )}
      </div>

      {/* Target Scope Selector (Floating UI SelectMenu) */}
      <div className="p-3.5 border-b border-slate-800 bg-slate-950/40">
        <div className="flex items-center justify-between mb-1.5">
          <label className="text-[10px] font-mono uppercase text-slate-400 font-semibold tracking-wider">
            Selected Assessment
          </label>
          <span className="text-[10px] text-cyan-400 font-mono">
            {engagements.length} {engagements.length === 1 ? 'Target' : 'Targets'}
          </span>
        </div>

        {engagements.length === 0 ? (
          <div className="text-xs text-slate-500 italic py-1.5 px-2 bg-slate-900/50 rounded border border-slate-800/80">
            No targets configured
          </div>
        ) : (
          <SelectMenu
            options={targetOptions}
            value={selectedEngagementId || ''}
            onChange={(val) => onSelectEngagement(val)}
            placeholder="Select assessment target..."
            searchable={engagements.length > 2}
          />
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
                  className={`w-full flex items-center justify-between px-3 py-2 rounded-lg text-xs font-medium transition-all ${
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
        <span className="text-cyan-400 font-semibold text-[10px] bg-cyan-950/60 border border-cyan-800/60 px-1.5 py-0.5 rounded">OPEN SOURCE</span>
      </div>
    </div>
  );

  return (
    <>
      {/* Desktop Sidebar */}
      <aside className="hidden md:flex w-64 shrink-0 h-[calc(100vh-4rem)]">
        {sidebarContent}
      </aside>

      {/* Mobile Drawer Backdrop & Container */}
      {mobileOpen && (
        <div className="md:hidden fixed inset-0 z-50 flex">
          <div
            className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm transition-opacity"
            onClick={onToggleMobile}
          />
          <div className="relative w-72 max-w-[85vw] h-full shadow-2xl z-10 animate-in slide-in-from-left duration-200">
            {sidebarContent}
          </div>
        </div>
      )}
    </>
  );
};
