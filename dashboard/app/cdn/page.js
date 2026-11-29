'use client';

import { useState } from 'react';
import { Card, CardBody, CardHeader } from '@/components/common/Card';
import { StatBand, StatCard } from '@/components/common/StatCard';
import { api } from '@/lib/api';
import { usePoll } from '@/lib/hooks';

const bytes = (n) => (n >= 1e9 ? `${(n / 1e9).toFixed(1)} GB` : n >= 1e6 ? `${(n / 1e6).toFixed(1)} MB` : n >= 1e3 ? `${(n / 1e3).toFixed(0)} KB` : `${n} B`);

function Copy({ label, text }) {
  const [done, setDone] = useState(false);
  return (
    <div className="space-y-1">
      <div className="flex items-center gap-2">
        <span className="text-dimmed">{label}</span>
        <button data-read className="btn-ghost !py-0.5" onClick={() => { navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 2000); }}>{done ? 'Copied' : 'Copy'}</button>
      </div>
      <pre className="bg-ground-deep rounded-md p-3 overflow-x-auto text-xs">{text}</pre>
    </div>
  );
}

// nginx found by an agent on one of your nodes: install or remove the Accelerator there (the node's root helper tests the config and undoes a failed change)
function NginxHere({ site, nodes, flash }) {
  const here = (nodes || []).map((n) => ({ n, web: n.status?.web })).filter(({ web }) => web?.installed && web.sites?.includes(site.domain));
  if (!here.length) return null;
  const run = async (n, kind) => {
    const verb = kind === 'nginx_apply' ? `Edit nginx on ${n.name || n.id} to add the Accelerator for ${site.domain}? nginx is tested first and the change is undone if the test fails.` : `Remove the Accelerator for ${site.domain} from nginx on ${n.name || n.id}?`;
    if (!window.confirm(verb)) return;
    try { await api(`/v1/nodes/${n.id}/commands`, { method: 'POST', body: { kind, params: { key: site.key, domain: site.domain } } }); flash('Sent. The node picks it up within a few seconds and reports back here.'); } catch (e) { flash(e.message); }
  };
  return (
    <div className="space-y-2">
      <h3 className="font-semibold">nginx found on your nodes</h3>
      {here.map(({ n, web }) => {
        const on = web.managed?.includes(site.key), r = web.result?.key === site.key ? web.result : null;
        return (
          <div key={n.id} className="flex flex-wrap items-center gap-3">
            <span>{n.name || n.id}</span>
            <span className={on ? 'text-tide' : 'text-dimmed'}>{on ? 'Accelerator installed' : 'not installed'}</span>
            {web.sub_filter === false
              ? <span className="text-dimmed">this nginx was built without sub_filter (Ubuntu's nginx-light). Install nginx-full or nginx-extras, or use the two steps below.</span>
              : web.helper
              ? <button className="btn-primary !py-0.5" onClick={() => run(n, on ? 'nginx_remove' : 'nginx_apply')}>{on ? 'Remove from nginx' : 'Install on nginx'}</button>
              : <span className="text-dimmed">its installer predates this feature: run the install command on that machine again</span>}
            {r && <span className={r.ok ? 'text-dimmed' : 'text-danger'}>last {r.action}: {r.ok ? 'done' : 'failed'} - {r.detail}</span>}
          </div>
        );
      })}
    </div>
  );
}

function Site({ site, nodes, flash, onDelete }) {
  const [open, setOpen] = useState(false);
  const total = site.origin_bytes + site.peer_bytes;
  const saved = total ? Math.round((100 * site.peer_bytes) / total) : 0;
  return (
    <Card>
      <CardHeader>
        <div className="flex items-center gap-3 flex-wrap">
          <h2 className="font-semibold">{site.domain}</h2>
          <span className="text-sm text-dimmed">{total ? `${saved}% of file bytes came from other visitors` : 'no visits reported yet'}</span>
          <button data-read className="btn-ghost !py-0.5 ml-auto" aria-expanded={open} onClick={() => setOpen(!open)}>{open ? 'Hide setup' : 'Show setup'}</button>
          <button className="btn-ghost !py-0.5 !text-danger" onClick={() => onDelete(site)}>Remove</button>
        </div>
      </CardHeader>
      <StatBand className="!rounded-none !border-x-0">
        <StatCard label="From visitors" value={bytes(site.peer_bytes)} note={`${site.peer_files} files, saved your server`} />
        <StatCard label="From your server" value={bytes(site.origin_bytes)} note={`${site.origin_files} files`} />
        <StatCard label="Saved" value={`${saved}%`} note="of file traffic" />
        <StatCard label="Files delivered" value={site.origin_files + site.peer_files} note="counted by visitors' browsers" />
      </StatBand>
      {open && (
        <CardBody className="space-y-4 text-sm">
          <p className="text-dimmed max-w-2xl">Two steps, and nothing runs on your server. Visitors' browsers then share your larger images, scripts and stylesheets with each other, check every file against a list we sign, and fall back to your server whenever a file is not available from another visitor. Visitors see a small icon in the bottom-left corner that explains this and lets them switch sharing off. Add <code>data-consent="opt-in"</code> to the script tag if sharing should stay off until they switch it on.</p>
          <NginxHere site={site} nodes={nodes} flash={flash} />
          <Copy label="1. Add this inside <head> of your pages" text={site.snippet} />
          <Copy label="2. Save this one line as a file named cdn-sw.js at the root of your site, so it is served at /cdn-sw.js" text={site.sw_file} />
          <details>
            <summary className="cursor-pointer text-dimmed">Using nginx? Skip both steps with this include instead</summary>
            <div className="mt-2"><Copy label="Adds the script tag to every page and serves /cdn-sw.js for you. Save it as a snippet, include it in this site's server block, run nginx -t, then reload." text={site.nginx} /></div>
          </details>
          <p className="text-dimmed max-w-2xl">Browsers require the second file to come from your own domain; it only loads our worker code. Works on https pages only. Files under 10 KB, other sites' files and anything we cannot read from your home page are left alone.</p>
        </CardBody>
      )}
    </Card>
  );
}

export default function Cdn() {
  const { data: sites, error, reload } = usePoll('/v1/cdn/sites', 15000);
  const { data: nodes } = usePoll('/v1/nodes', 10000);
  const [domain, setDomain] = useState('');
  const [msg, setMsg] = useState(null);
  const flash = (m) => { setMsg(m); setTimeout(() => setMsg(null), 6000); };
  const add = async () => {
    try {
      await api('/v1/cdn/sites', { method: 'POST', body: { domain } });
      setDomain('');
      reload();
    } catch (e) { flash(e.message); }
  };
  const remove = async (site) => {
    if (!window.confirm(`Remove ${site.domain}? Its script tag will stop working.`)) return;
    try { await api(`/v1/cdn/sites/${site.id}`, { method: 'DELETE' }); reload(); } catch (e) { flash(e.message); }
  };
  return (
    <div className="p-4 md:p-6 space-y-6 max-w-6xl">
      <div>
        <h1 className="text-2xl font-semibold">Accelerator</h1>
        <p className="text-dimmed text-sm mt-1">Let your visitors' browsers share your static files with each other, so your server sends fewer bytes. You add one script tag and one small file; nothing is installed on your server.</p>
      </div>
      {error && <p className="text-danger text-sm">{error}</p>}
      {msg && <p role="status" className="text-sm text-tide">{msg}</p>}
      <Card>
        <CardHeader><h2 className="font-semibold">Add a site</h2></CardHeader>
        <CardBody className="flex flex-wrap gap-3 items-end text-sm">
          <label className="space-y-1 block"><span className="text-dimmed">Domain of the site</span>
            <input className="input block w-72" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="www.example.com" onKeyDown={(e) => e.key === 'Enter' && domain && add()} /></label>
          <button className="btn-primary" disabled={!domain.trim()} onClick={add}>Add site</button>
        </CardBody>
      </Card>
      {sites && !sites.length && <p className="text-sm text-dimmed">No sites yet.</p>}
      {(sites || []).map((s) => <Site key={s.id} site={s} nodes={nodes} flash={flash} onDelete={remove} />)}
    </div>
  );
}
