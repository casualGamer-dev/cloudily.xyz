'use client';

import { useEffect, useState } from 'react';
import { Card, CardBody, CardHeader } from '@/components/common/Card';
import { api } from '@/lib/api';
import { useAuth } from '@/lib/auth';

// /accept?token=inv_...: joins the signed-in user to the inviting team (one click, never automatic).
export default function Accept() {
  const { authenticated } = useAuth();
  const [token, setToken] = useState(null);
  const [state, setState] = useState({ done: false, error: null });
  useEffect(() => setToken(new URLSearchParams(window.location.search).get('token')), []);
  const join = async () => {
    try {
      const r = await api('/v1/invites/accept', { method: 'POST', body: { token } });
      setState({ done: true, error: null, role: r.role });
    } catch (e) {
      setState({ done: false, error: e.message });
    }
  };
  return (
    <div className="p-4 md:p-6 max-w-xl">
      <Card>
        <CardHeader><h1 className="font-semibold">Join a team</h1></CardHeader>
        <CardBody className="space-y-3 text-sm">
          {!token && <p>This link has no invitation in it.</p>}
          {token && !state.done && (
            <>
              <p className="text-dimmed">You were invited to a team. Joining moves your account into it; you will see its nodes and settings with the role you were given.</p>
              <button className="btn-primary" disabled={!authenticated} onClick={join}>Join the team</button>
            </>
          )}
          {state.error && <p role="alert" className="text-danger">{state.error}</p>}
          {state.done && <p role="status" className="text-tide">You joined as {state.role}. <a href="/" className="underline">Open the fleet</a></p>}
        </CardBody>
      </Card>
    </div>
  );
}
