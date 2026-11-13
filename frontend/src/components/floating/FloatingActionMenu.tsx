import React, { useState } from 'react';
import {
  useFloating,
  autoUpdate,
  offset,
  shift,
  useClick,
  useDismiss,
  useRole,
  useInteractions,
  FloatingPortal,
  FloatingFocusManager,
} from '@floating-ui/react';
import { Plus, Shield, Play, FileText, Activity } from 'lucide-react';
import { Tooltip } from './Tooltip';

interface ActionItem {
  id: string;
  label: string;
  icon: React.ReactNode;
  onClick: () => void;
  color?: string;
}

interface FloatingActionMenuProps {
  onNavigate: (view: string) => void;
}

export const FloatingActionMenu: React.FC<FloatingActionMenuProps> = ({ onNavigate }) => {
  const [isOpen, setIsOpen] = useState(false);

  const { refs, floatingStyles, context } = useFloating({
    open: isOpen,
    onOpenChange: setIsOpen,
    placement: 'top-end',
    whileElementsMounted: autoUpdate,
    middleware: [offset(16), shift({ padding: 16 })],
  });

  const click = useClick(context);
  const dismiss = useDismiss(context);
  const role = useRole(context, { role: 'menu' });

  const { getReferenceProps, getFloatingProps } = useInteractions([
    click,
    dismiss,
    role,
  ]);

  const actions: ActionItem[] = [
    {
      id: 'new-scan',
      label: 'Run Assessment Scan',
      icon: <Play className="w-4 h-4 text-emerald-400" />,
      onClick: () => {
        onNavigate('assessment');
        setIsOpen(false);
      },
    },
    {
      id: 'new-target',
      label: 'Manage Scope & Targets',
      icon: <Shield className="w-4 h-4 text-cyan-400" />,
      onClick: () => {
        onNavigate('targets');
        setIsOpen(false);
      },
    },
    {
      id: 'reports',
      label: 'Export Security Reports',
      icon: <FileText className="w-4 h-4 text-sky-400" />,
      onClick: () => {
        onNavigate('reports');
        setIsOpen(false);
      },
    },
    {
      id: 'diagnostics',
      label: 'ScopeGuard Live Diagnostics',
      icon: <Activity className="w-4 h-4 text-amber-400" />,
      onClick: () => {
        onNavigate('diagnostics');
        setIsOpen(false);
      },
    },
  ];

  return (
    <>
      <div className="fixed bottom-6 right-6 z-40">
        <Tooltip content={isOpen ? 'Close Quick Actions' : 'BountyPilot Quick Actions'} placement="left">
          <button
            ref={refs.setReference}
            aria-label="Quick Actions Menu"
            {...getReferenceProps()}
            className={`w-12 h-12 rounded-full shadow-2xl flex items-center justify-center transition-all duration-200 border ${
              isOpen
                ? 'bg-slate-800 text-slate-100 border-slate-600 rotate-45'
                : 'bg-gradient-to-r from-emerald-500 to-cyan-500 text-slate-950 border-emerald-400/40 hover:scale-105 shadow-emerald-500/20'
            }`}
          >
            <Plus className="w-6 h-6 stroke-[2.5]" />
          </button>
        </Tooltip>
      </div>

      {isOpen && (
        <FloatingPortal>
          <FloatingFocusManager context={context} modal={false}>
            <div
              ref={refs.setFloating}
              style={floatingStyles}
              {...getFloatingProps()}
              className="z-50 min-w-[220px] bg-slate-900/95 border border-slate-700/80 rounded-xl shadow-2xl p-2 focus:outline-none backdrop-blur-xl animate-in fade-in-0 zoom-in-95 duration-150 space-y-1"
            >
              <div className="px-3 py-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400 border-b border-slate-800 mb-1">
                Quick Security Actions
              </div>
              {actions.map((act) => (
                <button
                  key={act.id}
                  onClick={act.onClick}
                  className="w-full flex items-center gap-3 px-3 py-2 text-xs font-medium text-slate-200 hover:text-slate-100 hover:bg-slate-800/80 rounded-lg transition-colors text-left"
                >
                  <span className="p-1 bg-slate-950/80 rounded border border-slate-800">
                    {act.icon}
                  </span>
                  <span>{act.label}</span>
                </button>
              ))}
            </div>
          </FloatingFocusManager>
        </FloatingPortal>
      )}
    </>
  );
};
