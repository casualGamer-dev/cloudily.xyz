'use client';

import { useMemo } from 'react';

// Live counterpart to demo/model_report.html (scripts/make_demo_report.py): same confusion-matrix visual language
// (row = actual, column = predicted, teal = good, red = bad), but driven by this node's own live model_update events
// instead of an offline held-out test set. The full ROC/PR curves and exact confusion counts in that report need a
// held-out dataset the production backend does not have -- this card is the part of it that CAN be live: the node's
// own before/after recall and false-positive rate each time it actually learns something, updating as new events arrive.

function healingEvents(events) {
  return (events || []).filter((e) => e.type === 'model_update');
}

function Cell({ value, fmt, good }) {
  return (
    <td className={`text-center px-3 py-2 border border-rule ${good ? 'bg-safe/10' : 'bg-danger/10'}`}>
      <b className="block text-lg tabular-nums" style={{ color: good ? 'rgb(var(--c-safe))' : 'rgb(var(--c-danger))' }}>{fmt(value)}</b>
    </td>
  );
}

export function ModelStatsLive({ events, modelVersion }) {
  const items = useMemo(() => healingEvents(events), [events]);
  const accepted = items.filter((e) => !e.rejected);
  const latest = accepted[0]; // events arrive newest-first from the API
  const pct = (v) => `${(v * 100).toFixed(1)}%`;

  return (
    <div className="space-y-3">
      <div className="card grid sm:grid-cols-4 divide-rule sm:divide-x text-sm">
        <div className="p-3"><span className="text-dimmed text-xs uppercase tracking-wide">Model</span><b className="block text-lg">{modelVersion ? `v${modelVersion}` : '-'}</b></div>
        <div className="p-3"><span className="text-dimmed text-xs uppercase tracking-wide">Self-updates</span><b className="block text-lg">{accepted.length}</b></div>
        <div className="p-3"><span className="text-dimmed text-xs uppercase tracking-wide">Last learned</span><b className="block text-lg">{latest ? new Date(latest.ts * 1000).toLocaleTimeString() : '-'}</b></div>
        <div className="p-3"><span className="text-dimmed text-xs uppercase tracking-wide">Guard rejections</span><b className="block text-lg">{items.length - accepted.length}</b></div>
      </div>

      {latest ? (
        <div className="card p-3">
          <p className="text-dimmed text-xs mb-2">Most recent learning event: before vs. after, measured on this node's own held-out flows (same guard as `agent-rs/src/learn.rs`).</p>
          <table className="text-sm" style={{ borderCollapse: 'collapse' }}>
            <thead>
              <tr>
                <th></th>
                <th className="text-xs uppercase tracking-wide text-dimmed px-3 py-1">attack recall</th>
                <th className="text-xs uppercase tracking-wide text-dimmed px-3 py-1">benign false-positive rate</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <th className="text-xs text-dimmed text-left pr-3">before</th>
                <Cell value={latest.before.attack_recall} fmt={pct} good={false} />
                <Cell value={latest.before.benign_fpr} fmt={pct} good={true} />
              </tr>
              <tr>
                <th className="text-xs text-dimmed text-left pr-3">after</th>
                <Cell value={latest.after.attack_recall} fmt={pct} good={latest.after.attack_recall >= latest.before.attack_recall} />
                <Cell value={latest.after.benign_fpr} fmt={pct} good={latest.after.benign_fpr <= latest.before.benign_fpr} />
              </tr>
            </tbody>
          </table>
          <p className="text-dimmed text-xs mt-2">{latest.samples} samples · {latest.message}</p>
        </div>
      ) : (
        <p className="text-dimmed text-sm">No learning event yet. This fills in the first time the node's guard accepts a fine-tune.</p>
      )}

      <p className="text-xs text-dimmed">
        This is the node's own live signal, not a benchmark. For the full confusion matrix, ROC/PR curves and per-family recall against the held-out
        CIC-DDoS2019 test set, see the{' '}
        <a href="/model_report.html" target="_blank" rel="noopener" className="underline">offline model report</a>
        {' '}(regenerate with <code>python scripts/make_demo_report.py</code>).
      </p>
    </div>
  );
}
