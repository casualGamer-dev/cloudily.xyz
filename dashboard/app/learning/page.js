'use client';

import { Card, CardBody, CardHeader } from '@/components/common/Card';
import { Badge } from '@/components/common/Badge';
import { StatCard } from '@/components/common/StatCard';
import { ago, usePoll } from '@/lib/hooks';
import { ModelBenchmark } from '@/components/common/ModelBenchmark';

export default function Learning() {
  const { data, error } = usePoll('/v1/fl', 10000);
  const subs = data?.submissions || [];
  const cur = data?.current_model;
  return (
    <div className="p-4 md:p-6 space-y-6 max-w-6xl">
      <div>
        <h1 className="text-2xl font-semibold">Cloud Brain</h1>
        <p className="text-dimmed text-sm">Nodes that learn a new attack send their updated model; each round the models are averaged into one global model that every node can adopt. Only model weights are shared, never your traffic.</p>
      </div>
      {error && <p className="text-danger text-sm">{error}</p>}
      <div className="card grid sm:grid-cols-3 divide-rule sm:divide-x">
        <StatCard label="Open round" value={data?.round ?? '-'} />
        <StatCard label="Submissions this round" value={subs.length} note={`${subs.filter((s) => s.mine).length} from your nodes`} />
        <StatCard label="Ledger synced" value={data ? ago(data.updated) : '…'} />
      </div>
      <Card>
        <CardHeader><h2 className="font-semibold">Current global model</h2></CardHeader>
        <CardBody>
          {cur ? (
            <div className="space-y-2 text-sm">
              <p>Committed for round <b>{cur.round}</b> <Badge variant="safe" size="sm">signed by the contract admin</Badge></p>
              <p className="font-mono text-xs break-all text-dimmed">sha256 {cur.hash}</p>
              <p className="text-dimmed">Nodes only adopt a model whose signature comes from the contract admin and whose bytes match this hash.</p>
            </div>
          ) : <p className="text-dimmed text-sm">No global model committed yet.</p>}
        </CardBody>
      </Card>
      <Card>
        <CardHeader><h2 className="font-semibold">Submissions in the open round</h2></CardHeader>
        <CardBody>
          {subs.length ? (
            <ul className="space-y-2 text-sm">
              {subs.map((s, i) => <li key={i} className="flex items-center gap-3"><span>Node {i + 1}</span><span className="text-dimmed">{s.samples} attack samples</span>{s.mine && <Badge variant="info" size="sm">yours</Badge>}</li>)}
            </ul>
          ) : <p className="text-dimmed text-sm">Waiting for nodes to submit.</p>}
        </CardBody>
      </Card>
      <Card>
        <CardHeader>
          <h2 className="font-semibold">Model benchmark</h2>
          <p className="text-dimmed text-sm mt-1">Confusion matrices, metrics and curves against the held-out CIC-DDoS2019 test set. Updates live when a new report is published, see <a href="/model_report.html" target="_blank" rel="noopener" className="underline">the standalone report</a> for the last offline snapshot.</p>
        </CardHeader>
        <CardBody><ModelBenchmark /></CardBody>
      </Card>
    </div>
  );
}
