'use client';

import { Card } from '@/components/common/Card';
import { usePoll } from '@/lib/hooks';

export default function Audit() {
  const { data, error, loading } = usePoll('/v1/audit?limit=200', 10000);
  return (
    <div className="p-4 md:p-6 space-y-6">
      <div>
        <h1 className="text-2xl font-semibold">Audit log</h1>
        <p className="text-dimmed text-sm">Every change made to your account and every time a node wallet signed something. Append-only.</p>
      </div>
      {error && <p className="text-danger text-sm">{error}</p>}
      <Card>
        <div className="overflow-x-auto">
          <table className="chart-table">
            <thead><tr>{['Time', 'Who', 'Action', 'Detail'].map((h) => <th key={h} scope="col">{h}</th>)}</tr></thead>
            <tbody>
              {(data || []).map((a, i) => (
                <tr key={i} className="align-top">
                  <td className="whitespace-nowrap text-dimmed">{new Date(a.ts * 1000).toLocaleString()}</td>
                  <td className="font-mono text-xs text-ink-dim break-all max-w-[240px]" title={a.actor}>{a.actor}</td>
                  <td className="font-mono">{a.action}</td>
                  <td className="font-mono text-xs text-dimmed break-all">{JSON.stringify(a.detail)}</td>
                </tr>
              ))}
              {!loading && !data?.length && <tr><td colSpan={4} className="py-8 text-center text-dimmed">Nothing yet.</td></tr>}
            </tbody>
          </table>
        </div>
      </Card>
    </div>
  );
}
