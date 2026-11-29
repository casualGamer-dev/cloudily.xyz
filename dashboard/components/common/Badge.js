'use client';

export function Badge({ children, variant = 'default', size = 'md', className = '' }) {
  const baseClasses = 'badge inline-flex items-center';
  const sizeClasses = {
    sm: 'text-xs px-2 py-1',
    md: 'text-sm px-3 py-1.5',
    lg: 'text-base px-4 py-2',
  };
  const variantClasses = {
    default: 'bg-rule text-ink border-rule-strong',
    critical: 'badge-critical',
    high: 'badge-high',
    medium: 'badge-medium',
    low: 'badge-low',
    safe: 'badge-safe',
    info: 'bg-tide/15 text-tide border border-tide/40',
  };

  return (
    <div className={`${baseClasses} ${sizeClasses[size]} ${variantClasses[variant]} ${className}`}>
      {children}
    </div>
  );
}

export function BadgeIcon({ children, icon: Icon, className = '' }) {
  return (
    <div className={`flex items-center gap-2 ${className}`}>
      {Icon && <Icon className="w-4 h-4" />}
      {children}
    </div>
  );
}
