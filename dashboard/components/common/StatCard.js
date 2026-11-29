'use client';

// A figure in a summary band: small-cap label, one number. Figures sit side by side in a band separated by hairlines (see StatBand), not in separate cards.
export function StatCard({ label, value, unit = '', note, tone, loading = false, className = '' }) {
  return (
    <div className={`px-5 py-4 ${className}`}>
      <p className="text-xs font-semibold uppercase tracking-wider text-ink-dim">{label}</p>
      <p className="mt-1 flex items-baseline gap-1.5">
        {loading ? <span className="skeleton inline-block h-7 w-16" /> : <span className={`text-2xl font-semibold ${tone === 'caution' ? 'text-caution' : tone === 'danger' ? 'text-danger' : 'text-ink'}`}>{value}</span>}
        {unit && <span className="text-sm text-ink-dim">{unit}</span>}
      </p>
      {note && <p className="mt-0.5 text-xs text-ink-dim">{note}</p>}
    </div>
  );
}

export function StatBand({ children, className = '' }) {
  return <div className={`card grid grid-cols-2 lg:grid-cols-4 divide-rule lg:divide-x [&>*:nth-child(2n)]:border-l [&>*:nth-child(2n)]:border-rule lg:[&>*:nth-child(2n)]:border-l-0 [&>*:nth-child(n+3)]:border-t [&>*:nth-child(n+3)]:border-rule lg:[&>*:nth-child(n+3)]:border-t-0 ${className}`}>{children}</div>;
}
