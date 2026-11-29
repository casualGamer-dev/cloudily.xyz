'use client';

import { useMemo, useState } from 'react';
import { Card, CardBody, CardHeader } from '@/components/common/Card';
import { Badge } from '@/components/common/Badge';
import { StatCard, StatBand } from '@/components/common/StatCard';
import { api } from '@/lib/api';
import { ago, usePoll } from '@/lib/hooks';

// Rate-limit templates: a starting point a person can edit before creating.
const TEMPLATES = {
  'ssh-guard': { name: 'ssh-guard', match: 'syn', port: 22, rate: 5, burst: 10, label: 'SSH brute-force guard (new SSH connections per source)' },
  'web-new': { name: 'web-new', match: 'new', port: 443, rate: 100, burst: 200, label: 'HTTPS new-connection limit per source' },
  'syn-all': { name: 'syn-flood', match: 'syn', rate: 200, burst: 400, label: 'SYN flood guard (all ports)' },
  'udp-all': { name: 'udp-flood', match: 'udp', rate: 500, burst: 1000, label: 'UDP flood guard (all ports)' },
  icmp: { name: 'icmp-cap', match: 'icmp', rate: 20, burst: 40, label: 'ICMP (ping) limit' },
  conn: { name: 'conn-cap', match: 'conn', port: 443, max: 200, label: 'Concurrent connections per source (HTTPS)' },
};

const STATE_VARIANT = { pending: 'medium', active: 'safe', disabled: 'info', revoked: 'default', rejected: 'default', expired: 'default' };

function describe(r) {
  if (r.kind === 'block') return r.target;
  const p = r.params || {};
  const what = { syn: 'SYN packets', new: 'new connections', udp: 'UDP packets', icmp: 'ICMP packets', conn: 'concurrent connections' }[p.match] || p.match;
  const limit = p.match === 'conn' ? `max ${p.max}` : `${p.rate}/s (burst ${p.burst})`;
  return `${r.target}: ${what}${p.port ? ` on port ${p.port}` : ''}, ${limit} per source`;
}

function Row({ r, nodeName, act, onEdit }) {
  const [editing, setEditing] = useState(false);
  const [ttl, setTtl] = useState(r.ttl_sec);
  const [p, setP] = useState(r.params || {});
  const save = async () => {
    const body = { ttl_sec: Number(ttl) };
    if (r.kind === 'ratelimit') body.params = Object.fromEntries(Object.entries(p).filter(([, v]) => v !== '' && v != null).map(([k, v]) => [k, k === 'match' ? v : Number(v)]));
    await onEdit(r.id, body);
    setEditing(false);
  };
  const live = ['pending', 'active', 'disabled'].includes(r.state);
  const by = r.decided_by ? (r.decided_by.startsWith('node:') ? 'the node' : 'you') : null;
  return (
    <>
      <tr className="align-top">
        <td><Badge size="sm" variant={STATE_VARIANT[r.state]}>{r.state}</Badge></td>
        <td className="min-w-[220px]">
          <p className="font-mono text-sm break-words">{describe(r)}</p>
          {r.reason && <p className="text-xs text-ink-dim mt-0.5">{r.reason}</p>}
        </td>
        <td className="whitespace-nowrap">{nodeName}</td>
        <td className="text-ink-dim whitespace-nowrap">
          <p>{r.source}</p>
          {by && <p className="text-xs">by {by}</p>}
        </td>
        <td className="text-ink-dim whitespace-nowrap">
          <p>{r.state === 'pending' ? `proposed ${ago(r.created)}` : `updated ${ago(r.updated)}`}</p>
          {r.state === 'active' && r.expires ? <p className="text-xs">ends {new Date(r.expires * 1000).toLocaleString()}</p> : null}
        </td>
        <td className="whitespace-nowrap">
          <div className="flex gap-2 justify-end">
            {r.state === 'pending' && <><button className="btn-primary !py-1" onClick={act(r.id, 'approve')}>Approve</button><button className="btn-secondary !py-1" onClick={act(r.id, 'reject')}>Reject</button></>}
            {r.state === 'active' && <button className="btn-secondary !py-1" onClick={act(r.id, 'disable')}>Disable</button>}
            {r.state === 'disabled' && <button className="btn-primary !py-1" onClick={act(r.id, 'enable')}>Enable</button>}
            {['active', 'disabled'].includes(r.state) && <button className="btn-ghost !py-1 !text-danger" onClick={act(r.id, 'revoke', 'Revoke this rule for good?')}>Revoke</button>}
            {live && <button className="btn-ghost !py-1" onClick={() => setEditing(!editing)}>{editing ? 'Cancel' : 'Edit'}</button>}
          </div>
        </td>
      </tr>
      {editing && (
        <tr>
          <td colSpan={6} className="bg-ground-deep">
            <div className="flex items-end gap-3 flex-wrap text-sm">
              <label className="space-y-1 block"><span className="text-dimmed">Lasts (seconds)</span>
                <input className="input block w-32" type="number" min={60} value={ttl} onChange={(e) => setTtl(e.target.value)} /></label>
              {r.kind === 'ratelimit' && ['port', 'rate', 'burst', 'max'].filter((k) => k in p || (k === 'rate' && p.match !== 'conn') || (k === 'max' && p.match === 'conn')).map((k) => (
                <label key={k} className="space-y-1 block"><span className="text-dimmed">{k}</span>
                  <input className="input block w-28" type="number" min={1} value={p[k] ?? ''} onChange={(e) => setP({ ...p, [k]: e.target.value })} /></label>
              ))}
              <button className="btn-primary" onClick={save}>Save</button>
            </div>
          </td>
        </tr>
      )}
    </>
  );
}

const PAGE = 10;

function Section({ title, hint, rows, nodeName, act, onEdit, attention = false, collapsed: startCollapsed = false, total }) {
  const [open, setOpen] = useState(!startCollapsed);
  const [shown, setShown] = useState(PAGE);
  if (!total) return null;
  const visible = rows.slice(0, shown);
  return (
    <Card className={attention ? '!border-caution/60' : ''}>
      <CardHeader>
        <div className="flex items-center gap-2 flex-wrap">
          <h2>{title}</h2>
          <Badge size="sm" variant={attention ? 'medium' : 'default'}>{rows.length === total ? total : `${rows.length} of ${total}`}</Badge>
          {startCollapsed && <button data-read className="btn-ghost !py-0.5 ml-auto" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? 'Hide' : 'Show'}</button>}
        </div>
        {hint && <p className="text-xs text-ink-dim mt-1">{hint}</p>}
      </CardHeader>
      {open && (rows.length ? (
        <>
          <div className="overflow-x-auto">
            <table className="chart-table">
              <thead><tr>{['State', 'Rule', 'Node', 'Source', 'When', ''].map((h, i) => <th key={i} scope="col">{h}</th>)}</tr></thead>
              <tbody>{visible.map((r) => <Row key={r.id} r={r} nodeName={nodeName(r.node_id)} act={act} onEdit={onEdit} />)}</tbody>
            </table>
          </div>
          {rows.length > PAGE && (
            <div className="flex items-center gap-3 px-4 py-3 text-sm text-ink-dim">
              <span>Showing {visible.length} of {rows.length}</span>
              {visible.length < rows.length && <button data-read className="btn-secondary !py-1" onClick={() => setShown(shown + PAGE * 4)}>Show {Math.min(PAGE * 4, rows.length - visible.length)} more</button>}
              {shown > PAGE && <button data-read className="btn-ghost !py-1" onClick={() => setShown(PAGE)}>Show fewer</button>}
            </div>
          )}
        </>
      ) : <CardBody><p className="text-sm text-ink-dim">Nothing matches the filter.</p></CardBody>)}
    </Card>
  );
}

function Create({ nodes, onCreate }) {
  const [open, setOpen] = useState(false);
  const [node, setNode] = useState('');
  const [kind, setKind] = useState('block');
  const [target, setTarget] = useState('');
  const [tpl, setTpl] = useState('');
  const [p, setP] = useState({});
  const pick = (k) => {
    setTpl(k);
    if (k) { const { label, name, ...rest } = TEMPLATES[k]; setTarget(name); setP(rest); }
  };
  const submit = async () => {
    const params = kind === 'ratelimit' ? Object.fromEntries(Object.entries(p).filter(([, v]) => v !== '' && v != null).map(([k, v]) => [k, k === 'match' ? v : Number(v)])) : {};
    await onCreate({ node: node || nodes[0]?.id, kind, target: target.trim(), params });
    setTarget(''); setTpl(''); setP({});
  };
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center gap-2"><h2 className="font-semibold">Add a rule by hand</h2><button className="btn-ghost !py-0.5 ml-auto" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? 'Hide' : 'Show'}</button></div>
        <p className="text-xs text-dimmed mt-1">Rules you create apply at once, in every mode. They appear in the lists and can be disabled or revoked.</p>
      </CardHeader>
      {open && <CardBody className="space-y-3 text-sm">
        <div className="flex flex-wrap gap-3 items-end">
          <label className="space-y-1 block"><span className="text-dimmed">Node</span>
            <select className="input block" value={node || nodes[0]?.id || ''} onChange={(e) => setNode(e.target.value)}>{nodes.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}</select></label>
          <label className="space-y-1 block"><span className="text-dimmed">Type</span>
            <select className="input block" value={kind} onChange={(e) => { setKind(e.target.value); setTarget(''); setTpl(''); setP({}); }}>
              <option value="block">Block an address or network</option><option value="ratelimit">Rate limit</option></select></label>
          {kind === 'ratelimit' && (
            <label className="space-y-1 block"><span className="text-dimmed">Start from a template</span>
              <select className="input block" value={tpl} onChange={(e) => pick(e.target.value)}><option value="">choose…</option>{Object.entries(TEMPLATES).map(([k, t]) => <option key={k} value={k}>{t.label}</option>)}</select></label>
          )}
          <label className="space-y-1 block"><span className="text-dimmed">{kind === 'block' ? 'Address or network (203.0.113.9 or 198.51.100.0/24)' : 'Name'}</span>
            <input className="input block w-64" value={target} onChange={(e) => setTarget(e.target.value)} placeholder={kind === 'block' ? '203.0.113.9' : 'ssh-guard'} /></label>
        </div>
        {kind === 'ratelimit' && tpl && (
          <div className="flex flex-wrap gap-3 items-end">
            {['port', p.match === 'conn' ? 'max' : 'rate', ...(p.match === 'conn' ? [] : ['burst'])].map((k) => (
              <label key={k} className="space-y-1 block"><span className="text-dimmed">{k === 'rate' ? 'rate per second, per source' : k === 'max' ? 'max concurrent, per source' : k}</span>
                <input className="input block w-32" type="number" min={1} value={p[k] ?? ''} onChange={(e) => setP({ ...p, [k]: e.target.value })} /></label>
            ))}
          </div>
        )}
        <button className="btn-primary" disabled={!target || !nodes.length || (kind === 'ratelimit' && !tpl)} onClick={submit}>Create rule</button>
      </CardBody>}
    </Card>
  );
}

export default function Rules() {
  const { data: rules, error, reload } = usePoll('/v1/rules?limit=500', 4000);
  const { data: nodes } = usePoll('/v1/nodes', 15000);
  const [msg, setMsg] = useState(null);
  const [q, setQ] = useState('');
  const [nodeF, setNodeF] = useState('');
  const names = useMemo(() => Object.fromEntries((nodes || []).map((n) => [n.id, n.name])), [nodes]);
  const flash = (m) => { setMsg(m); setTimeout(() => setMsg(null), 5000); };
  const guard = async (fn) => { try { await fn(); reload(); } catch (e) { flash(e.message); } };
  const act = (rid, action, confirm) => () => guard(async () => {
    if (confirm && !window.confirm(confirm)) return;
    await api(`/v1/rules/${rid}/action`, { method: 'POST', body: { action } });
  });
  const onEdit = (rid, body) => guard(() => api(`/v1/rules/${rid}`, { method: 'PATCH', body }));
  const onCreate = ({ node, kind, target, params }) => guard(async () => {
    await api(`/v1/nodes/${node}/rules`, { method: 'POST', body: { kind, target, params } });
    flash('Rule created. The node applies it within seconds.');
  });
  const needle = q.trim().toLowerCase();
  const match = (r) => (!nodeF || r.node_id === nodeF) && (!needle || `${describe(r)} ${r.reason || ''} ${r.source || ''}`.toLowerCase().includes(needle));
  const sorted = (rs) => [...rs].sort((a, b) => (b.updated || b.created || 0) - (a.updated || a.created || 0));
  const all = (st) => (rules || []).filter((r) => st.includes(r.state)); // unfiltered: the counts at the top
  const by = (st) => sorted(all(st).filter(match));
  const sec = (st) => ({ rows: by(st), total: all(st).length });
  const nodeName = (id) => names[id] || id;
  return (
    <div className="p-4 md:p-6 space-y-6 max-w-6xl">
      <div>
        <h1 className="text-2xl font-semibold">Firewall rules</h1>
        <p className="text-dimmed text-sm mt-1">Every block and rate limit on your nodes. Nodes in <b>approve</b> mode wait here for you; in <b>auto</b> mode they enforce at once and you can still disable or revoke anything.</p>
      </div>
      {error && <p className="text-danger text-sm">{error}</p>}
      {msg && <p role="status" className="text-sm text-tide">{msg}</p>}
      <StatBand>
        <StatCard label="Waiting for you" value={all(['pending']).length} tone={all(['pending']).length ? 'caution' : undefined} note="nothing is blocked until you approve" loading={!rules} />
        <StatCard label="Active" value={all(['active']).length} note="in force on a node now" loading={!rules} />
        <StatCard label="Disabled" value={all(['disabled']).length} note="kept, not enforced" loading={!rules} />
        <StatCard label="History" value={all(['revoked', 'rejected', 'expired']).length} note="kept for 7 days" loading={!rules} />
      </StatBand>
      {rules && !rules.length && (
        <Card><CardBody className="space-y-2 text-sm">
          <p className="font-semibold">No rules yet.</p>
          <p className="text-ink-dim max-w-2xl">Nodes start in <b>off</b> mode: they detect and log, and propose nothing. Set a node to <b>approve</b> and every block it wants appears here for you to approve or reject; set it to <b>auto</b> and blocks apply at once, still listed here to disable or revoke. You can also add a rule by hand below.</p>
        </CardBody></Card>
      )}
      {rules?.length > PAGE && (
        <div className="flex flex-wrap gap-3 items-end text-sm">
          <label className="space-y-1 block"><span className="text-dimmed">Filter</span>
            <input className="input block w-64" type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="address, rule or reason" /></label>
          {(nodes || []).length > 1 && (
            <label className="space-y-1 block"><span className="text-dimmed">Node</span>
              <select className="input block" value={nodeF} onChange={(e) => setNodeF(e.target.value)}><option value="">all nodes</option>{nodes.map((n) => <option key={n.id} value={n.id}>{n.name}</option>)}</select></label>
          )}
        </div>
      )}
      <Section attention title="Waiting for your approval" hint="Nothing is blocked until you approve. A proposal nobody answers lapses after 24 hours." {...sec(['pending'])} nodeName={nodeName} act={act} onEdit={onEdit} />
      <Section title="Active" {...sec(['active'])} nodeName={nodeName} act={act} onEdit={onEdit} />
      <Section title="Disabled" hint="Not enforced. Enable to put it back." {...sec(['disabled'])} nodeName={nodeName} act={act} onEdit={onEdit} />
      <Section title="History" hint="Kept for 7 days. Hidden until you open it." collapsed {...sec(['revoked', 'rejected', 'expired'])} nodeName={nodeName} act={act} onEdit={onEdit} />
      <Create nodes={nodes || []} onCreate={onCreate} />
    </div>
  );
}
