'use client';

// Live view of one node for a demo screen: figures and rates update every 2 seconds, the newest detections slide in at the top.
// Uses only what the node already reports (status every ~5 s, events when the tenant stores them): no new agent or backend code.
import { useEffect, useMemo, useRef, useState } from 'react';
import { Card, CardBody, CardHeader } from '@/components/common/Card';
import { Badge } from '@/components/common/Badge';
import { StatCard, StatBand } from '@/components/common/StatCard';
import { usePoll } from '@/lib/hooks';
import { ModelStatsLive } from '@/components/common/ModelStatsLive';

const KEEP = 90; // samples kept per chart (about 3 minutes)
const fmt = (n) => (n == null ? '-' : Number(n).toLocaleString());
const rate = (n) => (n == null ? '-' : n >= 100 ? Math.round(n).toLocaleString() : n.toFixed(1));

function Spark({ values, label, color = 'var(--tide, #4cc2c4)' }) {
  const w = 320, h = 64, max = Math.max(1, ...values);
  const pts = values.map((v, i) => `${(i / Math.max(1, KEEP - 1)) * w},${h - 4 - (v / max) * (h - 8)}`);
  return (
    <svg viewBox={`0 0 ${w} ${h}`} role="img" aria-label={`${label}: latest ${values.at(-1) ?? 0}, peak ${max}`} className="w-full h-16">
      <line x1="0" x2={w} y1={h - 3} y2={h - 3} stroke="currentColor" opacity="0.15" />
      {pts.length > 0 && <circle cx={pts.at(-1).split(',')[0]} cy={pts.at(-1).split(',')[1]} r="3" fill={color} />}
      {pts.length > 1 && <polyline points={pts.join(' ')} fill="none" stroke={color} strokeWidth="2" strokeLinejoin="round" />}
    </svg>
  );
}

function Chart({ title, values, unit, color }) {
  return (
    <Card>
      <CardHeader>
        <div className="flex items-baseline justify-between gap-2">
          <h2 className="text-sm font-semibold">{title}</h2>
          <span className="text-sm text-ink-dim">{rate(values.at(-1))} {unit}</span>
        </div>
      </CardHeader>
      <CardBody><Spark values={values} label={title} color={color} /></CardBody>
    </Card>
  );
}

export default function Live() {
  const { data: nodes } = usePoll('/v1/nodes', 15000);
  const [pick, setPick] = useState('');
  const node = pick || nodes?.[0]?.id || '';
  const { data: n } = usePoll(node ? `/v1/nodes/${node}` : '/v1/nodes', 2000);
  const { data: rawEvents } = usePoll(node ? `/v1/nodes/${node}/events?limit=40` : '/v1/nodes', 2500);
  const events = rawEvents && Array.isArray(rawEvents) ? rawEvents.filter((e) => e.ts) : null; // until a node is picked, the poll returns the node list: ignore it
  const cur = n && !Array.isArray(n) ? n : null;
  const st = cur?.status || {};

  // rates from the difference between two readings of the node's counters
  const prev = useRef(null);
  const [series, setSeries] = useState({ flows: [], attacks: [], packets: [], cpu: [] });
  useEffect(() => {
    setSeries({ flows: [], attacks: [], packets: [], cpu: [] });
    prev.current = null;
  }, [node]);
  useEffect(() => {
    if (!cur?.status?.stats) return;
    const now = Date.now() / 1000;
    const s = { flows: st.stats.flows, attacks: st.stats.attacks, packets: st.capture?.packets ?? null, up: st.uptime_sec };
    const p = prev.current;
    if (p && s.up === p.up) return;           // the node has not reported again yet: do not add a flat sample
    prev.current = { ...s, t: now };
    if (!p || s.flows < p.flows) return;      // first reading, or the agent restarted
    const dt = Math.max(0.5, (s.up ?? 0) - (p.up ?? 0)) || now - p.t;
    const per = (a, b) => (a == null || b == null ? 0 : Math.max(0, (a - b) / dt));
    setSeries((q) => ({
      flows: [...q.flows, per(s.flows, p.flows)].slice(-KEEP),
      attacks: [...q.attacks, per(s.attacks, p.attacks) * 60].slice(-KEEP),   // per minute: attacks are rare
      packets: [...q.packets, per(s.packets, p.packets)].slice(-KEEP),
      cpu: [...q.cpu, st.cpu ?? 0].slice(-KEEP),
    }));
  }, [cur]); // eslint-disable-line react-hooks/exhaustive-deps

  // which events are new since the page opened, so they can flash
  const seen = useRef(null);
  const fresh = useMemo(() => {
    const ids = new Set((events || []).map((e) => `${e.ts}|${e.message}`));
    if (seen.current === null && events) { seen.current = ids; return new Set(); }
    const f = new Set([...ids].filter((i) => !seen.current?.has(i)));
    return f;
  }, [events]);
  useEffect(() => { if (events && seen.current) seen.current = new Set((events || []).map((e) => `${e.ts}|${e.message}`)); }, [events]);

  const online = !!cur?.online;
  return (
    <div className="p-4 md:p-6 space-y-6 max-w-6xl">
      <div className="flex flex-wrap items-end justify-between gap-3">
        <div>
          <h1 className="text-2xl font-semibold">Live</h1>
          <p className="text-dimmed text-sm mt-1">What the node is doing right now: traffic it scores, attacks it flags, what it blocks. The node reports about every 5 seconds.</p>
        </div>
        <div className="flex items-center gap-3 text-sm">
          {cur && <Badge size="sm" variant={online ? 'safe' : 'medium'}>{online ? 'reporting' : 'quiet'}</Badge>}
          {(nodes || []).length > 1 && (
            <select className="input" aria-label="Node" value={node} onChange={(e) => setPick(e.target.value)}>
              {nodes.map((x) => <option key={x.id} value={x.id}>{x.name}</option>)}
            </select>
          )}
        </div>
      </div>

      {nodes && !nodes.length && <Card><CardBody className="text-sm text-ink-dim">No node is enrolled yet. Enrol one from Settings and this page fills in within seconds.</CardBody></Card>}

      <StatBand>
        <StatCard label="Model" value={st.model ? `v${st.model.version}` : '-'} note={st.model ? `${fmt(st.model.updates)} self-updates since start` : ''} loading={!cur} />
        <StatCard label="Flows scored" value={fmt(st.stats?.flows)} note={`${rate(series.flows.at(-1))} per second now`} loading={!cur} />
        <StatCard label="Attacks flagged" value={fmt(st.stats?.attacks)} tone={st.stats?.attacks ? 'caution' : undefined} note={`${rate(series.attacks.at(-1))} per minute now`} loading={!cur} />
        <StatCard label="Blocked right now" value={fmt(st.blocked_count)} note={st.pending_count ? `${st.pending_count} waiting for approval` : `mode: ${st.control_mode || st.mode || '-'}`} loading={!cur} />
      </StatBand>

      <div className="grid md:grid-cols-3 gap-4">
        <Chart title="Flows scored" values={series.flows} unit="/s" />
        <Chart title="Packets seen" values={series.packets} unit="/s" color="var(--caution, #e0a030)" />
        <Chart title="CPU" values={series.cpu} unit="%" color="var(--danger, #ff6044)" />
      </div>

      <StatBand>
        <StatCard label="Log lines read" value={fmt(st.l7?.lines)} note={`${fmt(st.l7?.detections)} rule detections`} loading={!cur} />
        <StatCard label="Reported to the shared ledger" value={fmt(st.stats?.published)} note={`${fmt(st.stats?.learned)} learned from peers`} loading={!cur} />
        <StatCard label="Memory" value={st.ram_percent != null ? Math.round(st.ram_percent) : '-'} unit="%" loading={!cur} />
        <StatCard label="Agent" value={st.update?.version || st.agent_version || '-'} note={st.uptime_sec != null ? `up ${Math.floor(st.uptime_sec / 3600)}h ${Math.floor((st.uptime_sec % 3600) / 60)}m` : ''} loading={!cur} />
      </StatBand>

      <Card>
        <CardHeader><h2 className="font-semibold">Model statistics</h2><p className="text-xs text-ink-dim mt-1">Updates live as the node learns. Full offline benchmark linked below.</p></CardHeader>
        <CardBody><ModelStatsLive events={events} modelVersion={st.model?.version} /></CardBody>
      </Card>

      <Card>
        <CardHeader><h2 className="font-semibold">Latest events</h2><p className="text-xs text-ink-dim mt-1">Newest first. New rows are highlighted for a few seconds.</p></CardHeader>
        {events && events.length ? (
          <ul className="divide-y divide-rule">
            {events.slice(0, 15).map((e, i) => {
              const isNew = fresh.has(`${e.ts}|${e.message}`);
              return (
                <li key={`${e.ts}-${i}`} className={`px-4 py-2.5 text-sm flex flex-wrap items-baseline gap-x-3 gap-y-1 ${isNew ? 'bg-tide/10' : ''}`}>
                  <time className="text-ink-dim tabular-nums whitespace-nowrap" dateTime={new Date(e.ts * 1000).toISOString()}>{new Date(e.ts * 1000).toLocaleTimeString()}</time>
                  <Badge size="sm" variant={e.severity === 'high' || e.severity === 'critical' ? 'high' : e.type === 'attack' ? 'medium' : 'info'}>{(e.type || 'event').replace(/_/g, ' ')}</Badge>
                  <span className="min-w-0 break-words">{e.message}</span>
                  {e.score != null && <span className="text-ink-dim font-mono text-xs">score {Number(e.score).toFixed(2)}</span>}
                </li>
              );
            })}
          </ul>
        ) : (
          <CardBody className="text-sm text-ink-dim">
            {events ? 'No events yet. The figures above are live; to see each detection here, turn on event history in Settings (it stores attacker addresses, so it is off by default).' : 'Loading...'}
          </CardBody>
        )}
      </Card>
    </div>
  );
}
