'use client';

// Attack demo: one button replays a recorded DDoS on a node, then the page follows it step by step to a second node.
// Uses only the existing API: the signed `simulate_attack` command and the status both nodes already report.
import { useEffect, useRef, useState } from 'react';
import { Card, CardBody, CardHeader } from '@/components/common/Card';
import { Badge } from '@/components/common/Badge';
import { api } from '@/lib/api';
import { usePoll } from '@/lib/hooks';

const FAMILIES = ['', 'Syn', 'UDP', 'UDP-lag', 'WebDDoS'];
const snap = (n) => {
  const s = n?.status || {};
  return { attacks: s.stats?.attacks || 0, published: s.stats?.published || 0, learned: s.stats?.learned || 0, blocked: s.blocked_count || 0, pending: s.pending_count || 0, fees: s.chain?.fees_stroops || 0 };
};
const modeOf = (n) => n?.status?.control_mode || n?.status?.mode || 'off';

function Side({ title, node, now, base }) {
  const d = (k) => (base ? now[k] - base[k] : 0);
  const rows = [['Attacks flagged', 'attacks'], ['Blocked now', 'blocked'], ['Reports published', 'published'], ['Learned from peers', 'learned']];
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between gap-2">
          <h2 className="font-semibold truncate">{title}: {node?.name || '-'}</h2>
          <span className="flex gap-2">
            <Badge size="sm" variant={node?.online ? 'safe' : 'medium'}>{node?.online ? 'online' : 'offline'}</Badge>
            <Badge size="sm" variant="info">mode {modeOf(node)}</Badge>
          </span>
        </div>
      </CardHeader>
      <CardBody>
        <dl className="grid grid-cols-2 gap-x-6 gap-y-3 text-sm">
          {rows.map(([label, k]) => (
            <div key={k}>
              <dt className="text-ink-dim">{label}</dt>
              <dd className="text-2xl font-semibold tabular-nums">
                {now[k].toLocaleString()}
                {d(k) > 0 && <span className="ml-2 text-sm text-tide">+{d(k)}</span>}
              </dd>
            </div>
          ))}
        </dl>
      </CardBody>
    </Card>
  );
}

export default function Demo() {
  const { data: nodes } = usePoll('/v1/nodes', 10000);
  const [pickA, setPickA] = useState('');
  const [pickB, setPickB] = useState('');
  const [family, setFamily] = useState('');
  const list = nodes || [];
  const A = pickA || (list.find((n) => /demo|docker/i.test(n.name)) || list[0])?.id || '';
  const B = pickB || (list.find((n) => n.id !== A) || {}).id || '';
  const { data: a } = usePoll(A ? `/v1/nodes/${A}` : '', 1500);
  const { data: b } = usePoll(B ? `/v1/nodes/${B}` : '', 1500);
  const [run, setRun] = useState(null); // { t0, a: baseline, b: baseline }
  const [err, setErr] = useState('');
  const times = useRef({});
  const [, tick] = useState(0);

  const na = A && a && !Array.isArray(a) ? a : null;
  const nb = B && b && !Array.isArray(b) ? b : null;
  const ca = snap(na), cb = snap(nb);

  const steps = run && [
    { k: 's1', text: `Attack traffic reaches ${na?.name}, the model flags the attacker`, done: ca.attacks > run.a.attacks },
    { k: 's2', text: `${na?.name} ${modeOf(na) === 'approve' ? 'proposes a block and waits for approval' : modeOf(na) === 'auto' ? 'blocks the attacker in its firewall' : 'is in detection-only mode: nothing is blocked'}`, done: modeOf(na) === 'off' ? false : ca.blocked > run.a.blocked || ca.pending > run.a.pending, skip: modeOf(na) === 'off' },
    { k: 's3', text: 'Signed report published to the shared ledger (Stellar testnet)', done: ca.published > run.a.published },
    { k: 's4', text: `${nb?.name} reads the ledger and learns the attacker`, done: cb.learned > run.b.learned },
    { k: 's5', text: `${nb?.name} blocks it before it ever reaches that server`, done: cb.blocked > run.b.blocked, skip: modeOf(nb) === 'off' },
  ];
  useEffect(() => {
    if (!run) return;
    steps.forEach((s) => { if (s.done && times.current[s.k] == null) times.current[s.k] = (Date.now() - run.t0) / 1000; });
  });
  useEffect(() => { if (!run) return undefined; const t = setInterval(() => tick((x) => x + 1), 500); return () => clearInterval(t); }, [run]);

  const start = async () => {
    setErr('');
    try {
      const params = family ? { family, flows: 50 } : { flows: 50 };
      await api(`/v1/nodes/${A}/commands`, { method: 'POST', body: { kind: 'simulate_attack', params } });
      times.current = {};
      setRun({ t0: Date.now(), a: ca, b: cb });
    } catch (e) { setErr(e.message); }
  };
  const elapsed = run ? ((Date.now() - run.t0) / 1000).toFixed(0) : 0;

  return (
    <div className="p-4 md:p-6 space-y-6 max-w-6xl">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Attack demo</h1>
          <p className="text-dimmed text-sm mt-1">Replays a recorded real-world DDoS (CIC-DDoS2019 flows) through the node's detector, then follows the alert to a second node through the shared ledger.</p>
        </div>
        <div className="flex flex-wrap items-center gap-2 text-sm">
          <select className="input" aria-label="Attacked node" value={A} onChange={(e) => setPickA(e.target.value)}>{list.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}</select>
          <span className="text-ink-dim">then</span>
          <select className="input" aria-label="Observer node" value={B} onChange={(e) => setPickB(e.target.value)}>{list.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}</select>
          <select className="input" aria-label="Attack type" value={family} onChange={(e) => setFamily(e.target.value)}>{FAMILIES.map((f) => <option key={f} value={f}>{f || 'any attack type'}</option>)}</select>
          <button className="btn-primary" onClick={start} disabled={!na?.online || !A || A === B}>{run ? 'Simulate again' : 'Simulate DDoS attack'}</button>
        </div>
      </div>
      {err && <p role="alert" className="text-sm text-danger">{err}</p>}
      {nodes && list.length < 2 && <Card><CardBody className="text-sm text-ink-dim">The demo needs two enrolled nodes: the node that gets attacked and the one that learns from it.</CardBody></Card>}

      <div className="grid md:grid-cols-2 gap-4">
        <Side title="Attacked" node={na} now={ca} base={run?.a} />
        <Side title="Observer" node={nb} now={cb} base={run?.b} />
      </div>

      <Card>
        <CardHeader><div className="flex items-baseline justify-between"><h2 className="font-semibold">What happens</h2>{run && <span className="text-sm text-ink-dim tabular-nums">{elapsed}s since the button</span>}</div></CardHeader>
        {steps ? (
          <ol className="divide-y divide-rule">
            {steps.map((s, i) => (
              <li key={s.k} className="px-4 py-3 flex items-center gap-3 text-sm">
                <span className={`w-6 h-6 rounded-full grid place-items-center text-xs shrink-0 ${s.done ? 'bg-tide text-night' : 'border border-rule text-ink-dim'}`} aria-hidden>{s.done ? '✓' : i + 1}</span>
                <span className={s.done ? '' : 'text-ink-dim'}>{s.text}</span>
                <span className="ml-auto text-ink-dim tabular-nums whitespace-nowrap">{s.done ? `${times.current[s.k]?.toFixed(1) ?? '0.0'} s` : s.skip ? 'not in this mode' : 'waiting'}</span>
              </li>
            ))}
          </ol>
        ) : (
          <CardBody className="text-sm text-ink-dim">Press the button. The signed command reaches the node within a few seconds; fees on the ledger are about {(0.036).toFixed(3)} XLM per report.</CardBody>
        )}
      </Card>
    </div>
  );
}
