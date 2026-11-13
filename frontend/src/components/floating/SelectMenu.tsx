import React, { useState, useRef, useId } from 'react';
import {
  useFloating,
  autoUpdate,
  offset,
  flip,
  shift,
  size,
  useClick,
  useDismiss,
  useRole,
  useListNavigation,
  useInteractions,
  FloatingPortal,
  FloatingFocusManager,
  Placement,
} from '@floating-ui/react';
import { Check, ChevronDown, Search } from 'lucide-react';

export interface SelectOption {
  value: string;
  label: string;
  description?: string;
  icon?: React.ReactNode;
  badge?: string;
  disabled?: boolean;
}

interface SelectMenuProps {
  options: SelectOption[];
  value: string;
  onChange: (value: string) => void;
  placeholder?: string;
  searchable?: boolean;
  placement?: Placement;
  className?: string;
  buttonClassName?: string;
  disabled?: boolean;
}

export const SelectMenu: React.FC<SelectMenuProps> = ({
  options,
  value,
  onChange,
  placeholder = 'Select an option...',
  searchable = false,
  placement = 'bottom-start',
  className = '',
  buttonClassName = '',
  disabled = false,
}) => {
  const [isOpen, setIsOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState<number | null>(null);
  const [searchQuery, setSearchQuery] = useState('');

  const elementsRef = useRef<(HTMLButtonElement | null)[]>([]);
  const listboxId = useId();

  const { refs, floatingStyles, context } = useFloating({
    open: isOpen,
    onOpenChange: setIsOpen,
    placement,
    whileElementsMounted: autoUpdate,
    middleware: [
      offset(4),
      flip(),
      shift({ padding: 8 }),
      size({
        apply({ rects, elements }) {
          Object.assign(elements.floating.style, {
            minWidth: `${rects.reference.width}px`,
            maxWidth: '420px',
          });
        },
      }),
    ],
  });

  const click = useClick(context, { enabled: !disabled });
  const dismiss = useDismiss(context);
  const role = useRole(context, { role: 'listbox' });
  const listNav = useListNavigation(context, {
    listRef: elementsRef,
    activeIndex,
    onNavigate: setActiveIndex,
    loop: true,
  });

  const { getReferenceProps, getFloatingProps, getItemProps } = useInteractions([
    click,
    dismiss,
    role,
    listNav,
  ]);

  const filteredOptions = searchable
    ? options.filter(
        (opt) =>
          opt.label.toLowerCase().includes(searchQuery.toLowerCase()) ||
          opt.description?.toLowerCase().includes(searchQuery.toLowerCase())
      )
    : options;

  const selectedOption = options.find((opt) => opt.value === value);

  const handleSelect = (optVal: string) => {
    onChange(optVal);
    setIsOpen(false);
    setSearchQuery('');
  };

  return (
    <div className={`relative inline-block w-full ${className}`}>
      <button
        ref={refs.setReference}
        disabled={disabled}
        aria-haspopup="listbox"
        aria-expanded={isOpen}
        aria-controls={listboxId}
        {...getReferenceProps()}
        className={`w-full flex items-center justify-between px-3.5 py-2.5 text-xs font-medium bg-slate-900 border border-slate-700/80 rounded-lg text-slate-200 hover:border-slate-600 focus:outline-none focus:ring-2 focus:ring-cyan-500/40 transition-all ${
          disabled ? 'opacity-50 cursor-not-allowed bg-slate-950' : 'cursor-pointer'
        } ${buttonClassName}`}
      >
        <div className="flex items-center gap-2 truncate">
          {selectedOption?.icon && <span className="text-slate-400">{selectedOption.icon}</span>}
          <span className={selectedOption ? 'text-slate-100' : 'text-slate-500'}>
            {selectedOption ? selectedOption.label : placeholder}
          </span>
          {selectedOption?.badge && (
            <span className="px-1.5 py-0.5 text-[10px] bg-slate-800 text-cyan-400 rounded border border-slate-700/50">
              {selectedOption.badge}
            </span>
          )}
        </div>
        <ChevronDown
          className={`w-4 h-4 text-slate-400 transition-transform duration-150 ${
            isOpen ? 'transform rotate-180 text-cyan-400' : ''
          }`}
        />
      </button>

      {isOpen && (
        <FloatingPortal>
          <FloatingFocusManager context={context} modal={false}>
            <div
              id={listboxId}
              ref={refs.setFloating}
              style={floatingStyles}
              {...getFloatingProps()}
              className="z-[9999] bg-slate-900 border border-slate-700/90 rounded-lg shadow-2xl overflow-hidden focus:outline-none backdrop-blur-xl animate-in fade-in-0 zoom-in-95 duration-100"
            >
              {searchable && (
                <div className="p-2 border-b border-slate-800">
                  <div className="relative">
                    <Search className="w-3.5 h-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 text-slate-500" />
                    <input
                      type="text"
                      value={searchQuery}
                      onChange={(e) => setSearchQuery(e.target.value)}
                      placeholder="Search options..."
                      className="w-full pl-8 pr-3 py-1.5 text-xs bg-slate-950 border border-slate-800 rounded text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                      autoFocus
                    />
                  </div>
                </div>
              )}

              <div className="max-h-60 overflow-y-auto p-1.5 space-y-0.5">
                {filteredOptions.length === 0 ? (
                  <div className="px-3 py-4 text-center text-xs text-slate-500">
                    No matching options
                  </div>
                ) : (
                  filteredOptions.map((opt, index) => {
                    const isSelected = opt.value === value;
                    const isActive = activeIndex === index;

                    return (
                      <button
                        key={opt.value}
                        ref={(node) => {
                          elementsRef.current[index] = node;
                        }}
                        role="option"
                        aria-selected={isSelected}
                        disabled={opt.disabled}
                        tabIndex={isActive ? 0 : -1}
                        {...getItemProps({
                          onClick: () => !opt.disabled && handleSelect(opt.value),
                          onKeyDown: (e) => {
                            if (e.key === 'Enter' || e.key === ' ') {
                              e.preventDefault();
                              if (!opt.disabled) handleSelect(opt.value);
                            }
                          },
                        })}
                        className={`w-full flex items-center justify-between px-3 py-2 text-xs rounded-md transition-colors text-left ${
                          opt.disabled
                            ? 'opacity-40 cursor-not-allowed text-slate-500'
                            : isActive
                            ? 'bg-cyan-500/15 text-cyan-200'
                            : isSelected
                            ? 'bg-slate-800/80 text-slate-100'
                            : 'text-slate-300 hover:bg-slate-800/50 hover:text-slate-100'
                        }`}
                      >
                        <div className="flex items-center gap-2 truncate pr-2">
                          {opt.icon && <span className="text-slate-400">{opt.icon}</span>}
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <span className="font-medium text-slate-200 truncate">{opt.label}</span>
                              {opt.badge && (
                                <span className={`px-1.5 py-0.2 text-[9px] font-mono rounded border uppercase font-semibold ${
                                  opt.badge.includes('AUTH') && !opt.badge.includes('UN')
                                    ? 'bg-emerald-950/70 text-emerald-400 border-emerald-800/80'
                                    : 'bg-rose-950/70 text-rose-400 border-rose-800/80'
                                }`}>
                                  {opt.badge}
                                </span>
                              )}
                            </div>
                            {opt.description && (
                              <div className="text-[11px] text-slate-400 truncate">{opt.description}</div>
                            )}
                          </div>
                        </div>
                        {isSelected && <Check className="w-4 h-4 text-cyan-400 shrink-0" />}
                      </button>
                    );
                  })
                )}
              </div>
            </div>
          </FloatingFocusManager>
        </FloatingPortal>
      )}
    </div>
  );
};
