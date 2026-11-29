'use client';

// Full offline benchmark (confusion matrices, metrics, ROC/PR curves, per-family recall) against the held-out
// CIC-DDoS2019 test set -- the same numbers as demo/model_report.html / dashboard/public/model_report.html, but
// read live from GET /v1/model-stats and redrawn in React so the page updates whenever a fresh report is published,
// with no redeploy. The backend never computes this itself (it has no labelled test set): it only serves whatever
// `python scripts/make_demo_report.py --publish-to <backend storage dir>` last wrote. Plug and play: once that
// script is run anywhere with access to the data and the backend's storage dir, this section fills in on its own.
import { usePoll } from '@/lib/hooks';

const COLORS = ['var(--c-contour-3, #7cb8e0)', 'var(--c-caution, #e0a030)', 'var(--c-tide, #5aa3d0)'];
const METRICS = [
  ['Accuracy', 'accuracy', (v) => pct(v), 'share of all flows classified correctly'],
  ['Balanced accuracy', 'balanced_accuracy', pct, 'average of recall and specificity'],
  ['Precision', 'precision', pct, 'of the flows flagged, how many were really attacks'],
  ['Recall', 'recall', pct, 'of the real attacks, how many were flagged'],
  ['Specificity', 'specificity', pct, 'of the normal flows, how many were left alone'],
  ['False positive rate', 'fpr', (v) => pct(v, 3), 'normal flows wrongly flagged'],
  ['F1 score', 'f1', (v) => v.toFixed(3), 'balance of precision and recall'],
  ['Matthews correlation', 'mcc', (v) => v.toFixed(3), '1 is perfect, 0 is chance'],
  ['ROC AUC', 'auc', (v) => v.toFixed(4), 'ranking quality at every threshold'],
  ['Average precision', 'ap', (v) => v.toFixed(4), 'area under the precision-recall curve'],
];

function pct(v, d = 2) { return `${(v * 100).toFixed(d)}%`; }

function Matrix({ label, color, st }) {
  const nAtt = st.tp + st.fn, nBen = st.fp + st.tn;
  const cell = (v, row, good) => (
    <td className={`text-center border border-rule px-3 py-2 ${good ? 'bg-safe/10' : 'bg-danger/10'}`}>
      <b className="block text-lg tabular-nums" style={{ color: good ? 'rgb(var(--c-safe))' : 'rgb(var(--c-danger))' }}>{v.toLocaleString()}</b>
      <span className="text-xs text-dimmed">{(100 * v / row).toFixed(2)}% of row</span>
    </td>
  );
  return (
    <div>
      <h4 className="text-sm font-semibold mb-2" style={{ color }}>{label}</h4>
      <table className="text-sm"><thead><tr><th></th><th className="text-xs text-dimmed font-normal px-2">predicted attack</th><th className="text-xs text-dimmed font-normal px-2">predicted normal</th></tr></thead>
        <tbody>
          <tr><th className="text-xs text-dimmed text-left pr-2">actual attack ({nAtt.toLocaleString()})</th>{cell(st.tp, nAtt, true)}{cell(st.fn, nAtt, false)}</tr>
          <tr><th className="text-xs text-dimmed text-left pr-2">actual normal ({nBen.toLocaleString()})</th>{cell(st.fp, nBen, false)}{cell(st.tn, nBen, true)}</tr>
        </tbody>
      </table>
    </div>
  );
}

// Direct port of scripts/make_demo_report.py:curve_svg -- same coordinate transforms, same log-scale ROC x-axis,
// so this draws identically to the offline report; only the color source and container markup differ.
function Curve({ kind, models, w = 420, h = 300 }) {
  const L = 46, B = 34, T = 10, R = 12;
  const pw = w - L - R, ph = h - T - B, lo = 1e-4;
  const X = kind === 'roc' ? (v) => L + pw * (Math.log10(Math.max(v, lo)) - Math.log10(lo)) / -Math.log10(lo) : (v) => L + pw * v;
  const Y = (v) => T + ph * (1 - v);
  const ticks = kind === 'roc' ? [1e-4, 1e-3, 1e-2, 1e-1, 1] : [0, 0.25, 0.5, 0.75, 1];
  return (
    <svg viewBox={`0 0 ${w} ${h}`} className="w-full h-auto max-w-[420px]" role="img" aria-label={`${kind} curves`}>
      {[0, 0.25, 0.5, 0.75, 1].map((v) => (
        <g key={v}>
          <line x1={L} x2={w - R} y1={Y(v)} y2={Y(v)} stroke="rgb(var(--c-rule))" strokeWidth="1" />
          <text x={L - 6} y={Y(v) + 4} textAnchor="end" fontSize="10" fill="rgb(var(--c-ink-dim))">{v}</text>
        </g>
      ))}
      {ticks.map((v) => <text key={v} x={X(v)} y={h - 14} textAnchor="middle" fontSize="10" fill="rgb(var(--c-ink-dim))">{v}</text>)}
      <text x={L + pw / 2} y={h - 1} textAnchor="middle" fontSize="10" fill="rgb(var(--c-ink-dim))">{kind === 'roc' ? 'false positive rate (log scale)' : 'recall'}</text>
      <text x={10} y={T + ph / 2} textAnchor="middle" fontSize="10" fill="rgb(var(--c-ink-dim))" transform={`rotate(-90 10 ${T + ph / 2})`}>{kind === 'roc' ? 'recall' : 'precision'}</text>
      {models.map((m) => {
        const c = m.curves[kind];
        const pts = c.x.map((xv, i) => `${X(xv).toFixed(1)},${Y(c.y[i]).toFixed(1)}`).join(' ');
        return (
          <g key={m.key}>
            <polyline points={pts} fill="none" stroke={m.color.startsWith('var') ? undefined : m.color} style={m.color.startsWith('var') ? { stroke: m.color } : undefined} strokeWidth="2" />
            <circle cx={X(c.op[0])} cy={Y(c.op[1])} r="4" style={{ fill: m.color }} />
          </g>
        );
      })}
    </svg>
  );
}

export function ModelBenchmark() {
  const { data } = usePoll('/v1/model-stats', 60000);
  if (!data || !data.generated_at) {
    return (
      <p className="text-dimmed text-sm">
        No benchmark published yet. Run <code>python scripts/make_demo_report.py --publish-to &lt;backend storage dir&gt;</code> once a
        labelled test set is available, and this fills in -- no redeploy needed.
      </p>
    );
  }
  const models = data.models.map((m, i) => ({ ...m, color: COLORS[i % COLORS.length] }));
  return (
    <div className="space-y-4">
      <p className="text-dimmed text-xs">Generated {new Date(data.generated_at * 1000).toLocaleString()} from {data.meta.n.toLocaleString()} test flows
        ({data.meta.n_attack.toLocaleString()} attack / {data.meta.n_benign.toLocaleString()} normal). Refreshes automatically when a new report is published.</p>

      <div className="card grid sm:grid-cols-4 divide-rule sm:divide-x text-sm">
        <div className="p-3"><span className="text-dimmed text-xs uppercase tracking-wide">Test flows</span><b className="block text-lg">{data.meta.n.toLocaleString()}</b></div>
        <div className="p-3"><span className="text-dimmed text-xs uppercase tracking-wide">Inputs</span><b className="block text-lg">{data.meta.n_in}</b></div>
        <div className="p-3"><span className="text-dimmed text-xs uppercase tracking-wide">Layers</span><b className="block text-lg">{data.meta.layers.join(' → ')}</b></div>
        <div className="p-3"><span className="text-dimmed text-xs uppercase tracking-wide">Parameters</span><b className="block text-lg">{data.meta.params.toLocaleString()}</b></div>
      </div>

      <div className="card p-4">
        <h3 className="font-semibold text-sm mb-3">Confusion matrices</h3>
        <div className="grid sm:grid-cols-2 gap-6">{models.map((m) => <Matrix key={m.key} label={m.label} color={m.color} st={m.stats} />)}</div>
      </div>

      <div className="card p-4 overflow-x-auto">
        <h3 className="font-semibold text-sm mb-3">Metrics</h3>
        <table className="text-sm w-full">
          <thead><tr><th className="text-left text-xs text-dimmed font-normal pb-2">Metric</th>{models.map((m) => <th key={m.key} className="text-right text-xs font-normal pb-2" style={{ color: m.color }}>{m.label}</th>)}</tr></thead>
          <tbody>
            {METRICS.map(([label, key, fmt, note]) => (
              <tr key={key} className="border-t border-rule">
                <td className="py-1.5"><span>{label}</span><span className="block text-xs text-dimmed">{note}</span></td>
                {models.map((m) => <td key={m.key} className="text-right tabular-nums py-1.5">{fmt(m.stats[key])}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card p-4">
        <h3 className="font-semibold text-sm mb-3">Curves</h3>
        <div className="flex gap-3 text-xs mb-2">{models.map((m) => <span key={m.key} className="flex items-center gap-1"><span className="inline-block w-2.5 h-2.5 rounded-sm" style={{ background: m.color }} />{m.label}</span>)}</div>
        <div className="grid sm:grid-cols-2 gap-6">
          <div><h4 className="text-xs text-dimmed mb-1">ROC curve</h4><Curve kind="roc" models={models} /></div>
          <div><h4 className="text-xs text-dimmed mb-1">Precision-recall curve</h4><Curve kind="pr" models={models} /></div>
        </div>
      </div>

      <div className="card p-4 overflow-x-auto">
        <h3 className="font-semibold text-sm mb-3">Recall by attack family</h3>
        <table className="text-sm w-full">
          <thead><tr><th className="text-left text-xs text-dimmed font-normal pb-2">Family</th><th className="text-right text-xs text-dimmed font-normal pb-2">Flows</th>{models.map((m) => <th key={m.key} className="text-right text-xs font-normal pb-2" style={{ color: m.color }}>{m.label}</th>)}</tr></thead>
          <tbody>
            {data.families.map((f) => (
              <tr key={f.name} className="border-t border-rule">
                <td className="py-1.5">{f.name}</td>
                <td className="text-right tabular-nums py-1.5">{f.flows.toLocaleString()}</td>
                {models.map((m) => <td key={m.key} className="text-right tabular-nums py-1.5">{pct(f.recall[m.key])}</td>)}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
