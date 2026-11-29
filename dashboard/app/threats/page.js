'use client';

import { Card, CardHeader } from '@/components/common/Card';
import { Badge } from '@/components/common/Badge';
import { ago, usePoll } from '@/lib/hooks';

const sev = (n) => (n >= 90 ? 'critical' : n >= 75 ? 'high' : n >= 60 ? 'medium' : 'low');

export default function Threats() {
  const { data, error, loading } = usePoll('/v1/threats', 10000);
  const rows = [...(data?.threats || [])].reverse();
  return (
    <div className="p-4 md:p-6 space-y-6">
      <div>
        <h1 className="text-2xl font-semibold">Threats</h1>
        <p className="text-dimmed text-sm">Attackers published to the shared ledger by all participating nodes. We show how many nodes reported each one, and which were yours; other customers stay anonymous.</p>
      </div>
      {error && <p className="text-danger text-sm">{error}</p>}
      <Card>
        <CardHeader><span className="text-dimmed text-sm">{rows.length} threats · ledger synced {data ? ago(data.updated) : '…'}</span></CardHeader>
        <div className="overflow-x-auto">
          <table className="chart-table">
            <thead><tr>{['Address', 'Severity', 'Reported by', 'First seen', ''].map((h) => <th key={h} scope="col">{h}</th>)}</tr></thead>
            <tbody>
              {rows.map((t) => (
                <tr key={t.indicator}>
                  <td className="font-mono">{t.indicator}</td>
                  <td><Badge variant={sev(t.severity)} size="sm"><span title="severity 0 to 100">{t.severity}</span></Badge></td>
                  <td>{t.reporters} node{t.reporters === 1 ? '' : 's'}</td>
                  <td className="text-dimmed">{ago(t.first_seen)}</td>
                  <td>{t.mine && <Badge variant="info" size="sm">your node</Badge>}</td>
                </tr>
              ))}
              {!loading && rows.length === 0 && <tr><td colSpan={5} className="py-8 text-center text-dimmed">No threats on the ledger yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
