// Release versions are "major.minor.patch". Anything else is never "newer".
const parse = (v) => {
  const m = /^(\d+)\.(\d+)\.(\d+)/.exec(v || '');
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
};

export function isNewer(candidate, current) {
  const a = parse(candidate);
  const b = parse(current);
  if (!a || !b) return false;
  for (let i = 0; i < 3; i += 1) if (a[i] !== b[i]) return a[i] > b[i];
  return false;
}

// Share of scored flows the detector flagged: on a node that sees only normal traffic this IS its false-positive rate, so it is the number that says whether blocking is safe.
export function flaggedPercent(node) {
  const flows = node?.status?.stats?.flows || 0;
  return flows >= 20 ? (100 * (node.status.stats.attacks || 0)) / flows : null;
}

// What a node is running: the version the agent reports (the "-rust" suffix is only a label).
export const nodeVersion = (n) => n?.status?.update?.version || (n?.status?.agent_version || '').replace(/-rust$/, '') || null;

// The newest release a node on its channel could be offered (halted releases never count).
export function newestFor(node, releases) {
  const channel = node?.config?.update?.channel || 'stable';
  const rows = (releases || []).filter((r) => r.channel === channel && !r.halted);
  return rows.reduce((best, r) => (!best || isNewer(r.version, best.version) ? r : best), null);
}

export function updateAvailable(node, releases) {
  const best = newestFor(node, releases);
  return best && isNewer(best.version, nodeVersion(node)) ? best : null;
}

// All-time totals kept by the backend (they survive agent restarts and updates); a node reporting for the first time falls back to what its agent counted.
export const attacksTotal = (node) => {
  const l = node?.status?.lifetime;
  return l ? (l.attacks ?? 0) + (l.detections ?? 0) : (node?.status?.stats?.attacks ?? 0) + (node?.status?.l7?.detections ?? 0);
};
export const flowsTotal = (node) => node?.status?.lifetime?.flows ?? node?.status?.stats?.flows ?? 0;
