'use client';

import { usePoll } from '@/lib/hooks';

// The signature move: a node's last 24 hours read like a sounding profile. The filled contour is how many detections each hour held; the
// "isolated danger" mark (a circled cross, the chart symbol for a hazard) sits on the hours that stood out; amber ticks are agent updates.
const HOURS = 24;

export function summarize(events, nowSec = Date.now() / 1000) {
  const counts = Array(HOURS).fill(0);
  const updates = [];
  for (const e of events || []) {
    const age = nowSec - (e.ts || e.timestamp || 0);
    if (age < 0 || age >= HOURS * 3600) continue;
    const slot = HOURS - 1 - Math.floor(age / 3600);
    if (e.type === 'attack') counts[slot] += 1;
    else if (e.type === 'system' && /update confirmed/i.test(e.message || '')) updates.push(slot);
  }
  const sorted = [...counts].sort((a, b) => a - b);
  const median = sorted[Math.floor(HOURS / 2)];
  const floor = Math.max(5, 2 * median);
  const marks = counts.map((c, i) => [c, i]).filter(([c]) => c >= floor).sort((a, b) => b[0] - a[0]).slice(0, 3).map(([, i]) => i);
  return { counts, updates, marks, total: counts.reduce((a, b) => a + b, 0), peak: Math.max(...counts) };
}

export function Profile({ events, height = 40, width = 220, label }) {
  const { counts, updates, marks, total, peak } = summarize(events);
  const pad = 6;
  const base = height - 4;
  const top = pad + 6;
  const step = (width - 2 * pad) / (HOURS - 1);
  const y = (c) => (peak ? base - Math.sqrt(c / peak) * (base - top) : base);
  const pts = counts.map((c, i) => [pad + i * step, y(c)]);
  const line = pts.map(([px, py], i) => `${i ? 'L' : 'M'}${px.toFixed(1)} ${py.toFixed(1)}`).join(' ');
  const area = `${line} L${pts[HOURS - 1][0].toFixed(1)} ${base} L${pts[0][0].toFixed(1)} ${base} Z`;
  const hh = (i) => new Date((Math.floor(Date.now() / 3600000) - (HOURS - 1 - i)) * 3600000).getHours().toString().padStart(2, '0') + ':00';
  const desc = total ? `${total} detections in the last 24 hours, busiest hour ${hh(counts.indexOf(peak))} with ${peak}` : 'no detections in the last 24 hours';
  return (
    <svg viewBox={`0 0 ${width} ${height}`} width="100%" style={{ maxWidth: width }} role="img" aria-label={`${label ? label + ': ' : ''}${desc}`}>
      <title>{desc}</title>
      <line x1={pad} x2={width - pad} y1={base} y2={base} strokeWidth="1" style={{ stroke: 'rgb(var(--c-rule-strong))' }} />
      {total > 0 && <path d={area} fillOpacity="0.45" style={{ fill: 'rgb(var(--c-contour-1))' }} />}
      {total > 0 && <path d={line} strokeWidth="1.5" fill="none" strokeLinejoin="round" style={{ stroke: 'rgb(var(--c-contour-3))' }} />}
      {updates.map((s, i) => <line key={`u${i}`} x1={pad + s * step} x2={pad + s * step} y1={base} y2={base + 3} strokeWidth="2" style={{ stroke: 'rgb(var(--c-caution))' }} />)}
      {marks.map((s) => {
        const [cx, cy] = pts[s];
        const my = Math.max(cy - 7, 6);
        return (
          <g key={`m${s}`} className="danger-mark" strokeWidth="1.5" fill="none" style={{ stroke: 'rgb(var(--c-danger))' }}>
            <circle cx={cx} cy={my} r="4.5" />
            <path d={`M${cx - 2.5} ${my} H${cx + 2.5} M${cx} ${my - 2.5} V${my + 2.5}`} />
          </g>
        );
      })}
    </svg>
  );
}

// One node's profile, fetched on its own so the Fleet table renders at once and each row fills in.
export function NodeProfile({ id, name, height, width }) {
  const { data } = usePoll(`/v1/nodes/${id}/events?limit=500`, 30000);
  return <Profile events={data} label={name} height={height} width={width} />;
}
