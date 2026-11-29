'use client';

import { use, useEffect, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { Card, CardBody, CardHeader } from '@/components/common/Card';
import { Badge } from '@/components/common/Badge';
import { Profile } from '@/components/common/Profile';
import { HealingChart } from '@/components/common/HealingChart';
import { StatCard } from '@/components/common/StatCard';
import { api } from '@/lib/api';
import { ago, usePoll } from '@/lib/hooks';
import { attacksTotal, flaggedPercent, flowsTotal, newestFor, nodeVersion, updateAvailable } from '@/lib/versions';

const FIELDS = [
  ['min_confirmations', 'Peer confirmations before blocking', 1, 20, 1],
  ['min_severity', 'Minimum severity of a peer report (0-100)', 0, 100, 1],
  ['block_ttl_sec', 'Block duration (seconds)', 60, 604800, 60],
  ['malicious_threshold', 'Detection threshold (0-1)', 0.05, 0.95, 0.05],
  ['block_min_hits', 'Flagged flows from one source before it is blocked', 1, 100, 1],
  ['hit_window_sec', 'Window for counting those flows (seconds)', 10, 3600, 10],
];
const DEFAULTS = { min_confirmations: 2, min_severity: 60, block_ttl_sec: 3600, malicious_threshold: 0.5, block_min_hits: 3, hit_window_sec: 60 };
const L7_FIELDS = [
  ['scan_paths', 'Different probe paths (/.env, /.git, /phpmyadmin ...) before a source is flagged', 3],
  ['inject_hits', 'Injection-style requests (SQL, script, ../) within a minute', 2],
  ['login_fails', 'Failed logins (401/403 on login paths) within a minute', 10],
  ['bad_requests', '404/400 answers within a minute (most of its requests)', 20],
  ['rate_per_10s', 'Requests within 10 seconds (flood)', 300],
  ['ssh_fails', 'Failed SSH logins within 10 minutes (from auth.log)', 5],
  ['ssh_fails_day', 'Failed SSH logins within 24 hours (slow guessers)', 10],
  ['ssh_fails_week', 'Failed SSH logins within 7 days (patient guessers)', 20],
  ['scan_ports', 'Different destination ports from one source within a minute (port scan)', 15],
  ['scan_silent', 'Unanswered connection attempts from one source within a minute (SYN scan)', 10],
];
const L7_RULES = [
  ['ssh-bruteforce', 'SSH password guessing'],
  ['port-scan', 'Port scan (many ports)'],
  ['syn-scan', 'SYN scan (unanswered connections)'],
  ['scanner', 'Web probe paths (/.env, /.git ...)'],
  ['scanner-ua', 'Scanner user agents (sqlmap, zgrab ...)'],
  ['injection', 'Injection attempts'],
  ['bruteforce', 'Login brute force'],
  ['probing', 'Mostly 404/400 answers'],
  ['flood', 'Request floods'],
];
const MODES = [
  ['off', 'Off', 'Detect and log only. Nothing is blocked or proposed. Rules you create by hand still apply.'],
  ['approve', 'Approve', 'The agent proposes blocks and waits. Nothing is enforced until you approve it on the Firewall rules page.'],
  ['auto', 'Auto', 'Blocks apply at once. Every block is listed on the Firewall rules page and can be disabled, edited or revoked.'],
];

export default function NodePage({ params }) {
  const { id } = use(params);
  const router = useRouter();
  const { data: node, error, reload } = usePoll(`/v1/nodes/${id}`, 4000);
  const { data: events } = usePoll(`/v1/nodes/${id}/events?limit=500`, 6000);
  const { data: rules } = usePoll(`/v1/rules?node_id=${id}&limit=100`, 5000);
  const { data: releases } = usePoll('/v1/releases', 30000);
  const { data: wallets, reload: reloadWallets } = usePoll('/v1/wallets', 60000);
  const [cfg, setCfg] = useState(null);
  const [msg, setMsg] = useState(null);
  const [ip, setIp] = useState('');
  const [family, setFamily] = useState('');

  useEffect(() => {
    if (node && cfg === null) setCfg(node.config);
  }, [node, cfg]);

  const flash = (m) => {
    setMsg(m);
    setTimeout(() => setMsg(null), 4000);
  };
  const run = (fn) => async () => {
    try {
      await fn();
      reload();
    } catch (e) {
      flash(e.message);
    }
  };

  if (error) return <p className="p-6 text-danger">{error}</p>;
  if (!node || !cfg) return <p className="p-6 text-dimmed">Loading…</p>;
  const s = node.status || {};

  const save = run(async () => {
    const body = Object.fromEntries(FIELDS.filter(([k]) => cfg[k] !== '' && cfg[k] != null).map(([k]) => [k, Number(cfg[k])]));
    await api(`/v1/nodes/${id}/config`, { method: 'PATCH', body });
    flash('Saved. The node picks it up within seconds.');
  });
  const l7 = { enabled: true, ...Object.fromEntries(L7_FIELDS.map(([k, , d]) => [k, d])), ...(cfg.l7 || {}) };
  const saveL7 = run(async () => {
    const body = { enabled: !!l7.enabled, disabled: l7.disabled || [], ...Object.fromEntries(L7_FIELDS.filter(([k]) => l7[k] !== '' && l7[k] != null).map(([k]) => [k, Number(l7[k])])) };
    await api(`/v1/nodes/${id}/config`, { method: 'PATCH', body: { l7: body } });
    flash('Log detection saved.');
  });
  const upd = { mode: 'manual', channel: 'stable', ...(cfg.update || {}) };
  const setUpdate = (patch) => run(async () => {
    await api(`/v1/nodes/${id}/config`, { method: 'PATCH', body: { update: patch } });
    setCfg({ ...cfg, update: { ...upd, ...patch } });
    flash('Update policy saved.');
  });
  const mode = cfg.mode || (cfg.enforce ? 'auto' : 'off');
  const setMode = (m) => run(async () => {
    if (m === 'auto' && !window.confirm('Auto mode lets this node change the firewall on its server and block real addresses at once. You can disable or revoke every rule, and the emergency stop removes them all. Continue?')) return;
    await api(`/v1/nodes/${id}/config`, { method: 'PATCH', body: { mode: m } });
    setCfg({ ...cfg, mode: m, enforce: m === 'auto' });
    flash(`Mode is now ${m}.`);
  });
  const command = (kind, params) => run(async () => {
    await api(`/v1/nodes/${id}/commands`, { method: 'POST', body: { kind, params } });
    flash('Signed command queued. The node runs it on its next check-in.');
  });
  const wallet = wallets?.[id];
  const topUp = run(async () => {
    await api(`/v1/nodes/${id}/wallet/fund`, { method: 'POST' });
    flash('Wallet funded on the test network.');
    reloadWallets();
  });
  const revoke = run(async () => {
    if (!window.confirm(`Revoke ${node.name}? Its key stops working immediately.`)) return;
    await api(`/v1/nodes/${id}`, { method: 'DELETE' });
    router.push('/');
  });

  return (
    <div className="p-4 md:p-6 space-y-6 max-w-6xl">
      <div className="flex items-center gap-3 flex-wrap">
        <h1 className="text-2xl font-semibold">{node.name}</h1>
        <Badge variant={node.online ? 'safe' : 'medium'}>{node.online ? 'online' : `offline · ${ago(node.last_seen)}`}</Badge>
        <Badge variant={s.kill ? 'critical' : s.control_mode === 'auto' ? 'high' : s.control_mode === 'approve' ? 'medium' : 'info'}>{s.kill ? 'KILL SWITCH' : s.control_mode || s.mode || 'unknown'}</Badge>
      </div>
      <div className="flex items-center gap-3 flex-wrap text-xs">
        <span className="text-dimmed font-mono break-all">Wallet {node.address}</span>
        {wallet && (wallet.exists === null
          ? <Badge variant="default">balance unknown</Badge>
          : wallet.exists === false
            ? <Badge variant="medium">not funded</Badge>
            : <Badge variant={wallet.low ? 'medium' : 'safe'}>{wallet.xlm.toLocaleString(undefined, { maximumFractionDigits: 2 })} XLM{wallet.low ? ' · low' : ''}</Badge>)}
        {wallet && (wallet.exists === false || wallet.low) && <button className="btn-secondary !py-1 !px-2 text-xs" onClick={topUp}>Top up (test network)</button>}
      </div>
      {msg && <p role="status" className="text-sm text-tide">{msg}</p>}

      <Card>
        <CardHeader>
          <h2>Last 24 hours</h2>
          <p className="text-xs text-ink-dim mt-0.5">Detections per hour. A circled cross marks an hour that stood out; an amber tick is an agent update.</p>
        </CardHeader>
        <CardBody><Profile events={events} height={110} width={960} label={node.name} /></CardBody>
      </Card>

      <div className="card grid grid-cols-2 sm:grid-cols-3 gap-px bg-rule overflow-hidden">
        {[['Flows analysed (all time)', flowsTotal(node)], ['Attacks detected (all time)', attacksTotal(node)], ['Reports published', s.stats?.published], ['Flagged share of flows', flaggedPercent(node) == null ? '-' : `${flaggedPercent(node).toFixed(1)}%`],
          ['Threats learned from peers', s.stats?.learned], ['Model version', s.model?.version], ['Model updates', s.model?.updates],
          ['Active blocks', s.blocked_count], ['CPU / RAM', s.cpu != null ? `${s.cpu}% / ${s.ram_percent}%` : '-']].map(([k, v]) => (
          <StatCard key={k} label={k} value={v ?? 0} className="bg-ground-raised" />
        ))}
      </div>

      <Card>
        <CardHeader><h2 className="font-semibold">Mode</h2></CardHeader>
        <CardBody className="space-y-3">
          <div className="grid md:grid-cols-3 gap-3">
            {MODES.map(([m, name, text]) => (
              <button key={m} onClick={mode === m ? undefined : setMode(m)} aria-pressed={mode === m}
                className={`text-left rounded-lg border p-4 space-y-1 transition-colors ${mode === m ? 'border-tide bg-tide/10' : 'border-rule hover:bg-ink/5'}`}>
                <p className="font-semibold">{name}{mode === m ? ' (current)' : ''}</p>
                <p className="text-xs text-dimmed">{text}</p>
              </button>
            ))}
          </div>
          <p className="text-xs text-dimmed">Rate limits and web-log detection follow the same mode. The emergency stop at the top of every page overrides all of this.</p>
        </CardBody>
      </Card>

      <Card>
        <CardHeader><h2 className="font-semibold">Policy</h2></CardHeader>
        <CardBody className="space-y-4">
          <div className="grid md:grid-cols-2 gap-4">
            {FIELDS.map(([k, label, min, max, step]) => (
              <label key={k} className="text-sm space-y-1 block">
                <span className="text-dimmed">{label}</span>
                <input className="input w-full" type="number" min={min} max={max} step={step} placeholder={String(DEFAULTS[k])} value={cfg[k] ?? ''} onChange={(e) => setCfg({ ...cfg, [k]: e.target.value })} />
              </label>
            ))}
          </div>
          <button className="btn-primary" onClick={save}>Save policy</button>
        </CardBody>
      </Card>

      <Card>
        <CardHeader><h2 className="font-semibold">Agent updates</h2></CardHeader>
        <CardBody className="space-y-4 text-sm">
          {(() => {
            const cur = nodeVersion(node);
            const avail = updateAvailable({ ...node, config: { ...node.config, update: upd } }, releases);
            const newest = newestFor({ config: { update: upd } }, releases);
            const u = s.update || {};
            return (
              <>
                <p>Running <b>{cur || 'unknown'}</b>. {avail ? <span className="text-tide">Version <b>{avail.version}</b> is available on the {upd.channel} channel ({avail.rollout_percent}% of nodes are offered it automatically).</span> : newest ? 'This is the newest release on its channel.' : 'No release has been published on this channel.'}</p>
                {u.self_update === false && <p className="text-dimmed">Self-update is off on this node: it is on when the agent was installed with install.sh under systemd. Containers and manual installs are updated by replacing the binary or image.</p>}
                {u.state === 'staged' && <p>An update was downloaded and verified; the agent is restarting to install it.</p>}
                {u.state === 'rolled_back' && <p className="text-danger">A release did not stay healthy here and was rolled back{u.rolled_back?.length ? ` (${u.rolled_back.join(', ')} will not be tried again on this node)` : ''}.</p>}
                {u.last_error && <p className="text-danger">Last update problem: {u.last_error}</p>}
                <div className="grid md:grid-cols-3 gap-3">
                  {[['manual', 'Manual', 'You decide: press Update now when you want a release.'], ['auto', 'Automatic', 'Follows the channel. New releases reach nodes in stages, and a halted release is never offered.'], ['pinned', 'Pinned', 'Never updates by itself. Update now still works.']].map(([m, name, text]) => (
                    <button key={m} aria-pressed={upd.mode === m} onClick={upd.mode === m ? undefined : setUpdate({ mode: m })}
                      className={`text-left rounded-lg border p-3 space-y-1 transition-colors ${upd.mode === m ? 'border-tide bg-tide/10' : 'border-rule hover:bg-ink/5'}`}>
                      <p className="font-semibold">{name}{upd.mode === m ? ' (current)' : ''}</p><p className="text-xs text-dimmed">{text}</p>
                    </button>
                  ))}
                </div>
                <div className="flex flex-wrap items-end gap-3">
                  <label className="space-y-1 block"><span className="text-dimmed">Channel</span>
                    <select className="input block" value={upd.channel} onChange={(e) => setUpdate({ channel: e.target.value })()}><option value="stable">stable</option><option value="beta">beta</option></select></label>
                  {avail && <button className="btn-primary" onClick={command('update', { version: avail.version })}>Update now to {avail.version}</button>}
                </div>
              </>
            );
          })()}
        </CardBody>
      </Card>

      <Card>
        <CardHeader><h2 className="font-semibold">Log detection (web and SSH)</h2></CardHeader>
        <CardBody className="space-y-4">
          <p className="text-sm text-dimmed max-w-2xl">The agent reads the logs on that server (the files named in <code>CLOUDILY_LOGS</code> in <code>/etc/cloudily/agent.env</code>: web access logs and the SSH log <code>auth.log</code>) and finds scanners, injection attempts, login brute force, SSH password guessing and floods. A successful login clears an address's failed-SSH count. It opens no port. Behind a CDN or load balancer, add its address ranges to the allowlist in Settings, or this would flag the proxy.</p>
          {(() => {
            const seen = s.l7 || {};
            const rules = Object.entries(seen.by_rule || {}).sort((a, b) => b[1] - a[1]);
            return <p className="text-sm"><span className="text-dimmed">Since the agent started:</span> {seen.lines ?? 0} log lines read, {seen.detections ?? 0} detections{rules.length ? ` (${rules.map(([r, n]) => `${r} ${n}`).join(', ')})` : ''}.</p>;
          })()}
          <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={!!l7.enabled} onChange={(e) => setCfg({ ...cfg, l7: { ...l7, enabled: e.target.checked } })} /> Detect attacks in logs</label>
          <div className="text-sm space-y-2">
            <span className="text-dimmed">Rules (untick one that is noisy on this server; the others keep working)</span>
            <div className="grid sm:grid-cols-2 lg:grid-cols-3 gap-x-4 gap-y-1">
              {L7_RULES.map(([k, label]) => {
                const off = (l7.disabled || []).includes(k);
                const n = (s.l7?.by_rule || {})[k];
                return (
                  <label key={k} className="flex items-center gap-2"><input type="checkbox" checked={!off} onChange={(e) => setCfg({ ...cfg, l7: { ...l7, disabled: e.target.checked ? (l7.disabled || []).filter((r) => r !== k) : [...(l7.disabled || []), k] } })} />
                    <span>{label}</span>{n ? <span className="text-dimmed">({n} since start)</span> : null}</label>
                );
              })}
            </div>
          </div>
          <details className="group">
            <summary className="cursor-pointer text-sm font-semibold text-tide hover:underline select-none">Thresholds ({L7_FIELDS.length}): when a source counts as an attacker</summary>
          <div className="grid md:grid-cols-2 gap-4 mt-4">
            {L7_FIELDS.map(([k, label, d]) => (
              <label key={k} className="text-sm space-y-1 block"><span className="text-dimmed">{label}</span>
                <input className="input w-full" type="number" min={1} placeholder={String(d)} value={l7[k] ?? ''} onChange={(e) => setCfg({ ...cfg, l7: { ...l7, [k]: e.target.value } })} /></label>
            ))}
          </div>
          </details>
          <button className="btn-primary" onClick={saveL7}>Save log detection</button>
        </CardBody>
      </Card>

      <Card>
        <CardHeader><h2 className="font-semibold">Firewall rules on this node</h2></CardHeader>
        <CardBody className="space-y-2 text-sm">
          {(() => {
            const n = (st) => (rules || []).filter((r) => r.state === st).length;
            return <p>{n('pending')} waiting for approval · {n('active')} active · {n('disabled')} disabled. <Link className="text-tide underline" href="/rules">Manage rules</Link></p>;
          })()}
        </CardBody>
      </Card>

      <Card>
        <CardHeader><h2 className="font-semibold">Actions</h2></CardHeader>
        <CardBody className="space-y-5 text-sm">
          <div className="flex flex-wrap items-end gap-3">
            <label className="space-y-1 block"><span className="text-dimmed">Unblock an address (false positive)</span>
              <input className="input block" placeholder="203.0.113.9" value={ip} onChange={(e) => setIp(e.target.value)} /></label>
            <button className="btn-secondary" disabled={!ip} onClick={command('unblock', { ip: ip.trim() })}>Unblock</button>
          </div>
          <div className="flex flex-wrap items-end gap-3">
            <label className="space-y-1 block"><span className="text-dimmed">Test attack family (blank = random)</span>
              <input className="input block" placeholder="Syn" value={family} onChange={(e) => setFamily(e.target.value)} /></label>
            <button className="btn-secondary" onClick={command('simulate_attack', family ? { family, flows: 50 } : { flows: 50 })}>Replay a test attack</button>
          </div>
        </CardBody>
      </Card>

      <Card>
        <CardHeader><h2 className="font-semibold">Model healing</h2></CardHeader>
        <CardBody>
          <p className="text-dimmed text-sm mb-3">Each point is a local fine-tune on an attack this node saw (its own or shared by a peer). Click a point for details. Updates here as the agent learns.</p>
          <HealingChart events={events} />
        </CardBody>
      </Card>

      <Card>
        <CardHeader><h2 className="font-semibold">Recent events</h2></CardHeader>
        <CardBody>
          {events?.length ? (
            <ul className="space-y-1 text-sm font-mono">
              {events.slice(0, 50).map((e, i) => <li key={i}><span className="text-dimmed">{new Date(e.ts * 1000).toLocaleTimeString()}</span> {e.message || e.type}</li>)}
            </ul>
          ) : (
            <p className="text-dimmed text-sm">No event history is kept. Event history includes attacker IP addresses, so it is off by default. You can turn it on in Settings.</p>
          )}
        </CardBody>
      </Card>

      <button className="btn-ghost text-danger" onClick={revoke}>Revoke this node</button>
    </div>
  );
}
