'use client';

import { useMemo, useState } from 'react';

// Model-healing history: each accepted fine-tune is a before->after pair (attack recall, benign false-positive rate).
// Driven by the node's own event feed (already polled live elsewhere on the page), so this updates in real time as
// the agent learns -- no extra backend call. Rejected attempts (the guard refusing a bad update) are marked too.

function healingEvents(events) {
  return (events || [])
    .filter((e) => e.type === 'model_update')
    .map((e, i) => ({ i, ts: e.ts, version: e.version, samples: e.samples, rejected: !!e.rejected, before: e.before, after: e.after, message: e.message }))
    .reverse(); // oldest -> newest, left to right
}

export function HealingChart({ events, height = 160, width = 640 }) {
  const items = useMemo(() => healingEvents(events), [events]);
  const [sel, setSel] = useState(null);
  const accepted = items.filter((e) => !e.rejected);

  if (!items.length) {
    return <p className="text-dimmed text-sm">No model updates yet. This fills in the first time the agent learns from an attack.</p>;
  }

  const pad = { l: 36, r: 12, t: 10, b: 24 };
  const plotW = width - pad.l - pad.r;
  const plotH = height - pad.t - pad.b;
  const n = Math.max(items.length - 1, 1);
  const x = (i) => pad.l + (i / n) * plotW;
  const y = (v) => pad.t + (1 - v) * plotH; // v in [0,1]

  const recallPts = accepted.map((e) => [x(e.i), y(e.after.attack_recall)]);
  const recallLine = recallPts.map(([px, py], k) => `${k ? 'L' : 'M'}${px.toFixed(1)} ${py.toFixed(1)}`).join(' ');
  const fprPts = accepted.map((e) => [x(e.i), y(e.after.benign_fpr)]);
  const fprLine = fprPts.map(([px, py], k) => `${k ? 'L' : 'M'}${px.toFixed(1)} ${py.toFixed(1)}`).join(' ');

  const active = sel != null ? items[sel] : items[items.length - 1];

  return (
    <div>
      <svg viewBox={`0 0 ${width} ${height}`} width="100%" style={{ maxWidth: width }} role="img" aria-label="Model healing history: attack recall and false-positive rate after each learning event">
        {[0, 0.25, 0.5, 0.75, 1].map((v) => (
          <g key={v}>
            <line x1={pad.l} x2={width - pad.r} y1={y(v)} y2={y(v)} strokeWidth="1" style={{ stroke: 'rgb(var(--c-rule))' }} />
            <text x={pad.l - 6} y={y(v) + 3} textAnchor="end" fontSize="9" style={{ fill: 'rgb(var(--c-dimmed))' }}>{Math.round(v * 100)}%</text>
          </g>
        ))}

        {/* before -> after jump for every accepted update: a short vertical tick, so the lift per event is visible, not just the trend */}
        {accepted.map((e) => (
          <line key={`jump${e.i}`} x1={x(e.i)} x2={x(e.i)} y1={y(e.before.attack_recall)} y2={y(e.after.attack_recall)} strokeWidth="2" opacity="0.35" style={{ stroke: 'rgb(var(--c-contour-3))' }} />
        ))}

        {accepted.length > 1 && <path d={recallLine} fill="none" strokeWidth="2" style={{ stroke: 'rgb(var(--c-contour-3))' }} />}
        {accepted.length > 1 && <path d={fprLine} fill="none" strokeWidth="1.5" strokeDasharray="3 2" style={{ stroke: 'rgb(var(--c-caution))' }} />}

        {items.map((e) => {
          const isSel = sel === e.i || (sel == null && e === items[items.length - 1]);
          if (e.rejected) {
            return (
              <g key={e.i} className="cursor-pointer" onClick={() => setSel(e.i)}>
                <title>{`v${e.version ?? '?'} update rejected: ${e.message}`}</title>
                <path d={`M${x(e.i) - 4} ${pad.t + plotH - 4} L${x(e.i) + 4} ${pad.t + plotH + 4} M${x(e.i) - 4} ${pad.t + plotH + 4} L${x(e.i) + 4} ${pad.t + plotH - 4}`}
                      strokeWidth="2" style={{ stroke: 'rgb(var(--c-danger))' }} />
              </g>
            );
          }
          return (
            <g key={e.i} className="cursor-pointer" onClick={() => setSel(e.i)}>
              <title>{`v${e.version}: recall ${(e.before.attack_recall * 100).toFixed(0)}% -> ${(e.after.attack_recall * 100).toFixed(0)}%, FPR ${(e.before.benign_fpr * 100).toFixed(1)}% -> ${(e.after.benign_fpr * 100).toFixed(1)}% (${e.samples} samples)`}</title>
              <circle cx={x(e.i)} cy={y(e.after.attack_recall)} r={isSel ? 5 : 3.5} style={{ fill: 'rgb(var(--c-contour-3))' }} />
              <circle cx={x(e.i)} cy={y(e.after.benign_fpr)} r={isSel ? 4 : 2.5} style={{ fill: 'rgb(var(--c-caution))' }} />
            </g>
          );
        })}
      </svg>

      <div className="flex items-center gap-4 text-xs text-dimmed mt-1">
        <span className="flex items-center gap-1"><span className="inline-block w-2 h-2 rounded-full" style={{ background: 'rgb(var(--c-contour-3))' }} />attack recall</span>
        <span className="flex items-center gap-1"><span className="inline-block w-2 h-2 rounded-full" style={{ background: 'rgb(var(--c-caution))' }} />benign false-positive rate</span>
        <span className="flex items-center gap-1"><span style={{ color: 'rgb(var(--c-danger))' }}>✕</span>update rejected by the guard</span>
      </div>

      {active && (
        <div className="mt-2 text-sm border-t border-rule pt-2">
          {active.rejected ? (
            <p><span className="text-danger font-medium">Rejected</span> — {active.message}</p>
          ) : (
            <p>
              <span className="font-medium">v{active.version}</span> learned from {active.samples} samples: attack recall{' '}
              <b>{(active.before.attack_recall * 100).toFixed(0)}%</b> → <b>{(active.after.attack_recall * 100).toFixed(0)}%</b>, benign FPR{' '}
              <b>{(active.before.benign_fpr * 100).toFixed(1)}%</b> → <b>{(active.after.benign_fpr * 100).toFixed(1)}%</b>
            </p>
          )}
          <p className="text-dimmed text-xs">{new Date(active.ts * 1000).toLocaleString()}</p>
        </div>
      )}
    </div>
  );
}
