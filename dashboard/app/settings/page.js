'use client';

import { useState } from 'react';
import { Card, CardBody, CardHeader } from '@/components/common/Card';
import { api } from '@/lib/api';
import { usePoll } from '@/lib/hooks';

function Toggle({ label, checked, onChange, children, locked }) {
  return (
    <div className="flex items-start justify-between gap-6 py-4 border-t border-rule first:border-0">
      <div className="space-y-1">
        <p className="font-medium">{label}</p>
        <p className="text-sm text-dimmed max-w-xl">{children}</p>
      </div>
      <button
        role="switch"
        aria-checked={checked}
        aria-label={label}
        disabled={locked}
        title={locked ? 'Only an owner can change this' : undefined}
        onClick={() => onChange(!checked)}
        className={`relative w-12 h-7 rounded-full transition-colors flex-shrink-0 ${checked ? 'bg-tide' : 'bg-rule'} ${locked ? 'opacity-50 cursor-not-allowed' : ''}`}
      >
        <span className={`absolute top-1 w-5 h-5 rounded-full bg-ink transition-all ${checked ? 'left-6' : 'left-1'}`} />
      </button>
    </div>
  );
}

function Allowlist({ flash }) {
  const { data, reload } = usePoll('/v1/tenant/control', 0);
  const [text, setText] = useState(null);
  if (!data) return null;
  const shown = text ?? (data.allowlist || []).join('\n');
  const save = async () => {
    try {
      await api('/v1/tenant/control', { method: 'PUT', body: { allowlist: shown.split(/[\s,]+/).filter(Boolean) } });
      setText(null);
      reload();
      flash('Allowlist saved. Every node picks it up within seconds.');
    } catch (e) {
      flash(e.message);
    }
  };
  return (
    <Card>
      <CardHeader><h2 className="font-semibold">Never block these addresses</h2></CardHeader>
      <CardBody className="space-y-3 text-sm">
        <p className="text-dimmed max-w-2xl">Addresses and networks (one per line, like <code>203.0.113.9</code> or <code>198.51.100.0/24</code>) that no node will ever block or rate limit, whatever the detector says: your office, your monitoring, your CDN or load-balancer ranges. Private ranges, each node's own addresses and public DNS resolvers are always protected on top of this list.</p>
        <textarea className="input w-full font-mono" rows={5} value={shown} onChange={(e) => setText(e.target.value)} placeholder="203.0.113.9" />
        <button className="btn-primary" disabled={text === null} onClick={save}>Save allowlist</button>
      </CardBody>
    </Card>
  );
}

function Team({ role, flash }) {
  const me = usePoll('/v1/me', 0);
  const members = usePoll('/v1/members', 0);
  const invites = usePoll(role === 'viewer' ? '/v1/me' : '/v1/invites', 0);
  const [inviteRole, setInviteRole] = useState('viewer');
  const [link, setLink] = useState(null);
  const canInvite = role === 'owner' || role === 'admin';
  const act = (path, method, body, ok) => async () => {
    try {
      const r = await api(path, { method, body });
      if (r.token) setLink(`${window.location.origin}/accept?token=${r.token}`);   // the dashboard hosts the accept page
      members.reload(); invites.reload();
      flash(ok);
    } catch (e) { flash(e.message); }
  };
  return (
    <Card>
      <CardHeader><h2 className="font-semibold">Team</h2></CardHeader>
      <CardBody className="space-y-4 text-sm">
        <p className="text-dimmed max-w-2xl">Owners manage the team and settings. Admins manage nodes and rules and can invite. Viewers can look but not change anything.</p>
        <ul className="divide-y divide-rule">
          {(members.data || []).map((m) => (
            <li key={m.id} className="flex items-center justify-between gap-3 py-2">
              <span className="font-mono truncate">{m.id.replace(/^dev:/, '')}{m.id === me.data?.user && ' (you)'}</span>
              {role === 'owner' ? (
                <span className="flex items-center gap-2">
                  <select className="input" aria-label={`Role of ${m.id}`} value={m.role} onChange={(e) => act(`/v1/members/${encodeURIComponent(m.id)}`, 'PATCH', { role: e.target.value }, 'Role changed.')()}>
                    <option>owner</option><option>admin</option><option>viewer</option>
                  </select>
                  <button className="btn" onClick={() => window.confirm(`Remove ${m.id} from the team?`) && act(`/v1/members/${encodeURIComponent(m.id)}`, 'DELETE', undefined, 'Member removed.')()}>Remove</button>
                </span>
              ) : <span className="text-dimmed">{m.role}</span>}
            </li>
          ))}
        </ul>
        {canInvite && (
          <div className="space-y-2">
            <div className="flex items-center gap-2">
              <select className="input" aria-label="Role for the invitation" value={inviteRole} onChange={(e) => setInviteRole(e.target.value)}>
                <option>viewer</option><option>admin</option>{role === 'owner' && <option>owner</option>}
              </select>
              <button className="btn-primary" onClick={act('/v1/invites', 'POST', { role: inviteRole }, 'Invitation created. Copy the link below; it works once for 7 days.')}>Create invitation link</button>
            </div>
            {link && <input className="input w-full font-mono" readOnly value={link} onFocus={(e) => e.target.select()} aria-label="Invitation link" />}
            {Array.isArray(invites.data) && invites.data.length > 0 && (
              <ul className="divide-y divide-rule">
                {invites.data.map((i) => (
                  <li key={i.id} className="flex items-center justify-between py-2">
                    <span>Pending {i.role} invitation, expires {new Date(i.expires * 1000).toLocaleDateString()}</span>
                    <button className="btn" onClick={act(`/v1/invites/${i.id}`, 'DELETE', undefined, 'Invitation revoked.')}>Revoke</button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </CardBody>
    </Card>
  );
}

export default function Settings() {
  const { data, error, reload } = usePoll('/v1/me', 0);
  const [msg, setMsg] = useState(null);
  const flash = (m) => { setMsg(m); setTimeout(() => setMsg(null), 5000); };
  const set = (patch) => async (v) => {
    try {
      await api('/v1/tenant', { method: 'PATCH', body: Object.fromEntries(Object.keys(patch).map((k) => [k, v])) });
      setMsg('Saved.');
      reload();
    } catch (e) {
      setMsg(e.message);
    }
  };
  const t = data?.tenant;
  return (
    <div className="p-4 md:p-6 space-y-6 max-w-3xl">
      <h1 className="text-2xl font-semibold">Settings</h1>
      {error && <p className="text-danger text-sm">{error}</p>}
      {msg && <p role="status" className="text-sm text-tide">{msg}</p>}
      {t && (
        <Card>
          <CardHeader><h2 className="font-semibold">Data and sharing</h2></CardHeader>
          <CardBody>
            <Toggle locked={data.role !== 'owner'} label="Share threats with other customers" checked={t.sharing} onChange={set({ sharing: 1 })}>
              Your nodes publish attackers they detect (the attacker address plus up to 30 flows of numeric traffic statistics, no payloads, no
              destination addresses) and learn from other customers' reports. Off by default: nodes then work on their own. A wrongly flagged visitor's
              address would also be shared, and the public ledger entry cannot be deleted.
            </Toggle>
            <Toggle locked={data.role !== 'owner'} label="Keep event history" checked={t.store_events} onChange={set({ store_events: 1 })}>
              Stores your nodes' alerts, including attacker IP addresses, for 7 days so you can browse them here. Off by default.
            </Toggle>
          </CardBody>
        </Card>
      )}
      <Card>
        <CardHeader><h2 className="font-semibold">What we store</h2></CardHeader>
        <CardBody className="text-sm text-dimmed space-y-2">
          <p>Always: your account, your nodes (name, wallet address, last check-in time, counts and versions), your settings, and an audit log.</p>
          <p>Only with sharing on: the threat reports your nodes publish (kept 30 days) and model updates.</p>
          <p>Never: packet contents, your servers' own addresses, your firewall rules, or your nodes' IP addresses.</p>
        </CardBody>
      </Card>
      {data && <Team role={data.role} flash={flash} />}
      <Allowlist flash={flash} />
    </div>
  );
}
