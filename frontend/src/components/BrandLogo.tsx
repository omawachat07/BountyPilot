import React from 'react';

interface BrandLogoProps {
  size?: 'sm' | 'md' | 'lg' | 'mark-only';
  showTagline?: boolean;
  tagline?: string;
  className?: string;
  onClick?: () => void;
}

export const BrandLogo: React.FC<BrandLogoProps> = ({
  size = 'md',
  showTagline = false,
  tagline = 'Open-Source Web Application Security Testing Platform',
  className = '',
  onClick,
}) => {
  const isClickable = Boolean(onClick);

  if (size === 'mark-only') {
    return (
      <div
        role="img"
        aria-label="BountyPilot Logo"
        onClick={onClick}
        className={`inline-flex items-center ${isClickable ? 'cursor-pointer hover:opacity-90' : ''} ${className}`}
      >
        <img
          src="/logo-mark.svg"
          alt="BountyPilot Logo"
          className="h-7 w-7 shrink-0"
        />
      </div>
    );
  }

  const dimensions = {
    sm: { height: 'h-7', text: 'text-base', sub: 'text-[10px]' },
    md: { height: 'h-9', text: 'text-xl', sub: 'text-[11px]' },
    lg: { height: 'h-14', text: 'text-3xl', sub: 'text-xs' },
  }[size];

  return (
    <div
      role="img"
      aria-label="BountyPilot Logo"
      onClick={onClick}
      className={`inline-flex items-center gap-2.5 select-none ${
        isClickable ? 'cursor-pointer hover:opacity-95 transition-opacity' : ''
      } ${className}`}
    >
      <img
        src="/logo.svg"
        alt="BountyPilot Logo"
        className={`${dimensions.height} w-auto shrink-0 transition-transform group-hover:scale-[1.02]`}
      />
      {showTagline && (
        <span className={`text-slate-400 font-mono tracking-wider uppercase mt-1 ${dimensions.sub}`}>
          {tagline}
        </span>
      )}
    </div>
  );
};
