'use client';

import { useCallback, useEffect, useRef, useState } from 'react';
import { api } from '@/lib/api';
import { useAuth } from '@/lib/auth';

// Poll a backend path. Returns { data, error, loading, reload }.
export function usePoll(path, ms = 5000) {
  const { authenticated } = useAuth();
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const alive = useRef(true);

  const load = useCallback(async () => {
    try {
      const data = await api(path);
      if (alive.current) setState({ data, error: null, loading: false });
    } catch (e) {
      if (alive.current) setState((s) => ({ ...s, error: e.message, loading: false }));
    }
  }, [path]);

  useEffect(() => {
    alive.current = true;
    if (!authenticated) return undefined;
    load();
    const t = ms ? setInterval(load, ms) : null;
    return () => {
      alive.current = false;
      if (t) clearInterval(t);
    };
  }, [authenticated, load, ms]);

  return { ...state, reload: load };
}

export const ago = (ts) => {
  if (!ts) return 'never';
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : s < 86400 ? `${Math.round(s / 3600)}h ago` : `${Math.round(s / 86400)}d ago`;
};
