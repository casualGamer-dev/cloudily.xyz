'use client';

import { useState } from 'react';
import Link from 'next/link';
import { Plus } from 'lucide-react';
import { Card, CardBody, CardHeader } from '@/components/common/Card';
import { Badge } from '@/components/common/Badge';
import { StatCard, StatBand } from '@/components/common/StatCard';
import { NodeProfile } from '@/components/common/Profile';
import { api } from '@/lib/api';
import { ago, usePoll } from '@/lib/hooks';
import { attacksTotal, flaggedPercent, flowsTotal, nodeVersion, updateAvailable } from '@/lib/versions';

const sum = (nodes, f) => nodes.reduce((a, n) => a + (f(n) || 0), 0);

function AddNode() {
  const [info, setInfo] = useState(null);
  const [error, setError] = useState(null);
  const make = async () => {
    try {
      setError(null);
      setInfo(await api('/v1/enrollment-tokens', { method: 'POST' }));
    } catch (e) {
      setError(e.message);
    }
  };
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center justify-between">
          <h2 className="font-semibold">Add a node</h2>
          <button className="btn-primary" onClick={make}>
            <Plus className="w-4 h-4 mr-2" /> New enrollment token
          </button>
        </div>
      </CardHeader>
      <CardBody>
        {error && <p className="text-danger text-sm">{error}</p>}
        {!info && !error && <p className="text-dimmed text-sm">Install the agent on a server, then enroll it with a one-time token. Nodes start in dry-run mode: they report what they would block and block nothing until you enable enforcement.</p>}
        {info && (
          <div className="space-y-3 text-sm">
            <p className="text-dimmed">Run on the server (token is single-use and expires in 24 hours):</p>
            <pre className="bg-ground-deep border border-rule rounded-lg p-3 overflow-x-auto font-mono text-xs select-all">
{`curl -fsSL ${info.backend_url}/install.sh | sudo sh -s -- --token ${info.token}`}
            </pre>
            <p className="text-dimmed">Or manually: <code className="font-mono">python -m cloudboot.agent enroll --token {info.token} --backend {info.backend_url}</code> then <code className="font-mono">python -m cloudboot.agent run</code></p>
          </div>
        )}
      </CardBody>
    </Card>
  );
}

export default function Fleet() {
  const { data: nodes, error, loading } = usePoll('/v1/nodes', 4000);
  const { data: releases } = usePoll('/v1/releases', 30000);
  const { data: wallets } = usePoll('/v1/wallets', 60000);
  const list = nodes || [];
  const lowWallets = Object.values(wallets || {}).filter((w) => w.exists === false || w.low).length;
  return (
    <div className="p-4 md:p-6 space-y-6">
      <div>
        <h1 className="text-2xl font-semibold">Fleet</h1>
        <p className="text-dimmed text-sm">Your nodes, as they report in. Nodes call us; nothing connects to your servers.</p>
      </div>
      {error && <p className="text-danger text-sm">Could not load the fleet: {error}</p>}
      <StatBand>
        <StatCard label="Nodes online" value={`${list.filter((n) => n.online).length} / ${list.length}`} loading={loading} />
        <StatCard label="Attacks detected" value={sum(list, attacksTotal)} note="all time, kept across restarts" loading={loading} />
        <StatCard label="Active blocks" value={sum(list, (n) => n.status?.blocked_count)} loading={loading} />
        <StatCard label="Chain fees paid" value={(sum(list, (n) => n.status?.chain?.fees_stroops) / 1e7).toFixed(4)} unit="XLM" note={lowWallets ? `${lowWallets} wallet${lowWallets > 1 ? 's' : ''} low or not funded` : undefined} loading={loading} />
      </StatBand>
      <Card>
        <CardHeader>
          <h2>Nodes</h2>
          <p className="text-xs text-ink-dim mt-0.5">Last 24 hours per node: the contour is detections per hour, a circled cross marks an hour that stood out, an amber tick is an agent update.</p>
        </CardHeader>
        <div className="overflow-x-auto">
          <table className="chart-table">
            <thead>
              <tr>{['Node', 'Last 24 hours', 'Status', 'Mode', 'Agent', 'Model', 'Flows', 'Attacks', 'Flagged', 'Blocked', 'Last seen'].map((h) => <th key={h} scope="col">{h}</th>)}</tr>
            </thead>
            <tbody>
              {list.map((n) => (
                <tr key={n.id}>
                  <td><Link className="text-tide font-semibold hover:underline" href={`/nodes/${n.id}`}>{n.name}</Link></td>
                  <td className="min-w-[220px]"><NodeProfile id={n.id} name={n.name} /></td>
                  <td><Badge variant={n.online ? 'safe' : 'medium'} size="sm">{n.online ? 'online' : 'offline'}</Badge></td>
                  <td><Badge variant={n.status?.kill ? 'critical' : n.status?.mode === 'auto' ? 'medium' : n.status?.mode === 'approve' ? 'info' : 'default'} size="sm">{n.status?.kill ? 'killed' : n.status?.mode || '-'}</Badge></td>
                  <td>{nodeVersion(n) || '-'}{updateAvailable(n, releases) && <Badge variant="info" size="sm" className="ml-2">{updateAvailable(n, releases).version} available</Badge>}{n.status?.update?.state === 'rolled_back' && <Badge variant="critical" size="sm" className="ml-2">rolled back</Badge>}</td>
                  <td>v{n.status?.model?.version ?? '-'}</td>
                  <td>{flowsTotal(n)}</td>
                  <td>{attacksTotal(n)}</td>
                  <td title="Share of scored flows flagged as attacks. On a node that sees only normal traffic this is its false-positive rate.">{flaggedPercent(n) == null ? '-' : `${flaggedPercent(n).toFixed(1)}%`}</td>
                  <td>{n.status?.blocked_count ?? 0}</td>
                  <td>{ago(n.last_seen)}</td>
                </tr>
              ))}
              {!loading && list.length === 0 && (
                <tr><td colSpan={11} className="py-8 text-center text-dimmed">No nodes yet. Add your first one below.</td></tr>
              )}
            </tbody>
          </table>
        </div>
      </Card>
      <AddNode />
    </div>
  );
}
