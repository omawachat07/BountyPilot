import React, { useState, useRef } from 'react';
import {
  useFloating,
  autoUpdate,
  shift,
  flip,
  useDismiss,
  useRole,
  useListNavigation,
  useInteractions,
  FloatingPortal,
  FloatingFocusManager,
} from '@floating-ui/react';
import { DropdownMenuItem } from './DropdownMenu';

interface ContextMenuProps {
  children: React.ReactNode;
  items: DropdownMenuItem[];
  onSelect?: (item: DropdownMenuItem) => void;
  className?: string;
}

export const ContextMenu: React.FC<ContextMenuProps> = ({
  children,
  items,
  onSelect,
  className = '',
}) => {
  const [isOpen, setIsOpen] = useState(false);
  const [activeIndex, setActiveIndex] = useState<number | null>(null);
  const elementsRef = useRef<(HTMLButtonElement | null)[]>([]);

  const { refs, floatingStyles, context } = useFloating({
    open: isOpen,
    onOpenChange: setIsOpen,
    whileElementsMounted: autoUpdate,
    middleware: [flip(), shift({ padding: 10 })],
  });

  const dismiss = useDismiss(context);
  const role = useRole(context, { role: 'menu' });
  const listNav = useListNavigation(context, {
    listRef: elementsRef,
    activeIndex,
    onNavigate: setActiveIndex,
    loop: true,
  });

  const { getFloatingProps, getItemProps } = useInteractions([
    dismiss,
    role,
    listNav,
  ]);

  const handleContextMenu = (e: React.MouseEvent) => {
    e.preventDefault();
    refs.setPositionReference({
      getBoundingClientRect() {
        return {
          width: 0,
          height: 0,
          x: e.clientX,
          y: e.clientY,
          top: e.clientY,
          right: e.clientX,
          bottom: e.clientY,
          left: e.clientX,
        };
      },
    });
    setIsOpen(true);
  };

  const handleItemClick = (item: DropdownMenuItem) => {
    if (item.disabled || item.separator) return;
    item.onClick?.();
    onSelect?.(item);
    setIsOpen(false);
  };

  return (
    <div onContextMenu={handleContextMenu} className="w-full">
      {children}
      {isOpen && (
        <FloatingPortal>
          <FloatingFocusManager context={context} modal={false}>
            <div
              ref={refs.setFloating}
              style={floatingStyles}
              {...getFloatingProps()}
              className={`z-50 min-w-[210px] bg-slate-900 border border-slate-700/90 rounded-lg shadow-2xl p-1.5 focus:outline-none backdrop-blur-md ${className}`}
            >
              {items.map((item, index) => {
                if (item.separator) {
                  return (
                    <div
                      key={`sep-${index}`}
                      className="my-1 border-t border-slate-800"
                      role="separator"
                    />
                  );
                }

                const isActive = activeIndex === index;

                return (
                  <button
                    key={item.id}
                    ref={(node) => {
                      elementsRef.current[index] = node;
                    }}
                    role="menuitem"
                    tabIndex={isActive ? 0 : -1}
                    disabled={item.disabled}
                    {...getItemProps({
                      onClick: () => handleItemClick(item),
                      onKeyDown: (e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          handleItemClick(item);
                        }
                      },
                    })}
                    className={`w-full flex items-center justify-between px-3 py-2 text-xs font-medium rounded-md transition-colors text-left ${
                      item.disabled
                        ? 'text-slate-500 cursor-not-allowed opacity-50'
                        : item.danger
                        ? isActive
                          ? 'bg-rose-500/20 text-rose-300'
                          : 'text-rose-400 hover:bg-rose-500/10'
                        : isActive
                        ? 'bg-cyan-500/20 text-cyan-300'
                        : 'text-slate-300 hover:bg-slate-800/80 hover:text-slate-100'
                    }`}
                  >
                    <div className="flex items-center gap-2">
                      {item.icon && <span className="w-4 h-4 text-slate-400">{item.icon}</span>}
                      <span>{item.label}</span>
                    </div>
                    {item.shortcut && (
                      <kbd className="text-[10px] text-slate-500 font-mono bg-slate-800/60 px-1.5 py-0.5 rounded border border-slate-700/40">
                        {item.shortcut}
                      </kbd>
                    )}
                  </button>
                );
              })}
            </div>
          </FloatingFocusManager>
        </FloatingPortal>
      )}
    </div>
  );
};
