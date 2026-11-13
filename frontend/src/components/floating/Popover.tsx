import React, { useState } from 'react';
import {
  useFloating,
  autoUpdate,
  offset,
  flip,
  shift,
  useClick,
  useDismiss,
  useRole,
  useInteractions,
  FloatingPortal,
  FloatingFocusManager,
  Placement,
} from '@floating-ui/react';
import { X } from 'lucide-react';

interface PopoverProps {
  trigger: React.ReactElement;
  title?: string;
  content: React.ReactNode | ((props: { close: () => void }) => React.ReactNode);
  placement?: Placement;
  width?: string;
  className?: string;
}

export const Popover: React.FC<PopoverProps> = ({
  trigger,
  title,
  content,
  placement = 'bottom-start',
  width = 'w-80',
  className = '',
}) => {
  const [isOpen, setIsOpen] = useState(false);

  const { refs, floatingStyles, context } = useFloating({
    open: isOpen,
    onOpenChange: setIsOpen,
    placement,
    whileElementsMounted: autoUpdate,
    middleware: [offset(8), flip(), shift({ padding: 12 })],
  });

  const click = useClick(context);
  const dismiss = useDismiss(context);
  const role = useRole(context, { role: 'dialog' });

  const { getReferenceProps, getFloatingProps } = useInteractions([
    click,
    dismiss,
    role,
  ]);

  const close = () => setIsOpen(false);

  return (
    <>
      {React.cloneElement(trigger, {
        ref: refs.setReference,
        ...getReferenceProps(),
      })}
      {isOpen && (
        <FloatingPortal>
          <FloatingFocusManager context={context} modal={false}>
            <div
              ref={refs.setFloating}
              style={floatingStyles}
              {...getFloatingProps()}
              className={`z-50 ${width} bg-slate-900 border border-slate-700/80 rounded-xl shadow-2xl p-4 focus:outline-none backdrop-blur-xl animate-in fade-in-0 zoom-in-95 duration-150 ${className}`}
            >
              <div className="flex items-center justify-between pb-2 mb-3 border-b border-slate-800">
                {title && <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">{title}</h4>}
                <button
                  onClick={close}
                  className="p-1 text-slate-400 hover:text-slate-100 hover:bg-slate-800 rounded transition-colors ml-auto"
                  aria-label="Close popover"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
              <div className="text-xs text-slate-300">
                {typeof content === 'function' ? content({ close }) : content}
              </div>
            </div>
          </FloatingFocusManager>
        </FloatingPortal>
      )}
    </>
  );
};
