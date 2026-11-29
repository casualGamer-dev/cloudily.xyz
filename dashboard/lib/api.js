// The dashboard talks ONLY to the cloudily.xyz backend (never to a customer's node: nodes host no API).
export const API_URL = process.env.NEXT_PUBLIC_API_URL || 'http://localhost:9000';

let authHeaders = async () => ({});
export function setAuthHeaders(fn) {
  authHeaders = fn;
}

export async function api(path, { method = 'GET', body } = {}) {
  const res = await fetch(API_URL + path, {
    method,
    headers: { 'Content-Type': 'application/json', ...(await authHeaders()) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (!res.ok) {
    let detail = res.statusText;
    try {
      const j = await res.json();
      detail = typeof j.detail === 'string' ? j.detail : JSON.stringify(j.detail);
    } catch {}
    throw new Error(`${res.status}: ${detail}`);
  }
  return res.json();
}
