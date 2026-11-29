'use client';

import { useState } from 'react';
import { OctagonX, ShieldCheck } from 'lucide-react';
import { api } from '@/lib/api';
import { usePoll } from '@/lib/hooks';

// The emergency control: always one click away. On: every node removes every block and rate limit and stops enforcing, within one config poll.
export function KillBanner() {
  const { data } = usePoll('/v1/tenant/control', 4000);
  if (!data?.kill_switch) return null;
  return (
    <div role="alert" className="bg-danger text-on-fill text-sm px-4 py-2 flex items-center justify-between gap-3 flex-wrap font-medium">
      <span><b>KILL SWITCH ON.</b> All firewall rules and rate limits are removed on every node and nothing is enforced until you release it.</span>
      <ReleaseButton />
    </div>
  );
}

function ReleaseButton() {
  const { reload } = usePoll('/v1/tenant/control', 0);
  const release = async () => {
    await api('/v1/tenant/control', { method: 'PUT', body: { kill_switch: false } });
    reload();
    window.location.reload();
  };
  return <button className="btn bg-ground-deep text-ink hover:bg-ground !py-1" onClick={release}>Release</button>;
}

export default function KillSwitch() {
  const { data, reload } = usePoll('/v1/tenant/control', 4000);
  const [err, setErr] = useState(null);
  const set = async (on) => {
    if (on && !window.confirm('EMERGENCY STOP: remove every firewall block and rate limit on ALL your nodes and stop enforcing until you release it. Continue?')) return;
    try {
      await api('/v1/tenant/control', { method: 'PUT', body: { kill_switch: on } });
      setErr(null);
      reload();
    } catch (e) {
      setErr(e.message);
    }
  };
  if (!data) return null;
  return data.kill_switch ? (
    <button className="btn-secondary flex items-center" title={err || ''} onClick={() => set(false)}><ShieldCheck className="w-4 h-4 mr-2" strokeWidth={1.75} /> Release kill switch</button>
  ) : (
    <button className="btn-danger flex items-center" title={err || 'Remove every block and rate limit on every node'} onClick={() => set(true)}>
      <OctagonX className="w-4 h-4 mr-2" strokeWidth={2} /> Emergency stop
    </button>
  );
}
