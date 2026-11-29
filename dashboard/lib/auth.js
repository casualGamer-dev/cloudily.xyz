'use client';

// Login. With NEXT_PUBLIC_PRIVY_APP_ID set, users sign in through Privy and the backend verifies the Privy token.
// Without it (local development only) a name is stored locally and sent as X-Dev-User; the backend accepts that only in dev mode.
import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { PrivyProvider, usePrivy } from '@privy-io/react-auth';
import { setAuthHeaders } from '@/lib/api';

const PRIVY_APP_ID = process.env.NEXT_PUBLIC_PRIVY_APP_ID;
const Ctx = createContext({ ready: false, authenticated: false });
export const useAuth = () => useContext(Ctx);

function Provide({ value, children }) {
  // Registered during render (not in an effect): child effects run first and would fire their first request without it.
  setAuthHeaders(value.headers);
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

function PrivyAuth({ children }) {
  const { ready, authenticated, login, logout, getAccessToken, user } = usePrivy();
  const headers = useCallback(async () => ({ Authorization: `Bearer ${await getAccessToken()}` }), [getAccessToken]);
  const value = useMemo(
    () => ({ ready, authenticated, login, logout, headers, label: user?.email?.address || user?.id || '' }),
    [ready, authenticated, login, logout, headers, user],
  );
  return <Provide value={value}>{children}</Provide>;
}

function DevAuth({ children }) {
  const [name, setName] = useState(null);
  const [ready, setReady] = useState(false);
  useEffect(() => {
    setName(localStorage.getItem('devUser'));
    setReady(true);
  }, []);
  const headers = useCallback(async () => (name ? { 'X-Dev-User': name } : {}), [name]);
  const value = useMemo(
    () => ({
      ready,
      authenticated: !!name,
      login: () => {
        const n = window.prompt('Dev login (local development only): choose a name');
        if (n) {
          localStorage.setItem('devUser', n);
          setName(n);
        }
      },
      logout: () => {
        localStorage.removeItem('devUser');
        setName(null);
      },
      headers,
      label: name || '',
    }),
    [ready, name, headers],
  );
  return <Provide value={value}>{children}</Provide>;
}

export function AuthProvider({ children }) {
  if (!PRIVY_APP_ID) return <DevAuth>{children}</DevAuth>;
  return (
    <PrivyProvider
      appId={PRIVY_APP_ID}
      config={{ loginMethods: ['email', 'google'], appearance: { theme: 'dark', accentColor: '#ff6044' } }}
    >
      <PrivyAuth>{children}</PrivyAuth>
    </PrivyProvider>
  );
}
