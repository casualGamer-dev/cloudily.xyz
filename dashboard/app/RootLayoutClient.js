'use client';

import { useState, useCallback } from 'react';
import { AuthProvider, useAuth } from '@/lib/auth';
import { usePoll } from '@/lib/hooks';
import MobileMenu from '@/components/layout/MobileMenu';
import Sidebar from '@/components/layout/Sidebar';
import Header from '@/components/layout/Header';
import { KillBanner } from '@/components/layout/KillSwitch';
import Mark from '@/components/common/Mark';

export default function RootLayoutClient({ children }) {
  return (
    <AuthProvider>
      <Shell>{children}</Shell>
    </AuthProvider>
  );
}

function Shell({ children }) {
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const { ready, authenticated, login } = useAuth();
  const role = usePoll('/v1/me', 0).data?.role;   // viewers get every write button disabled (see globals.css); the backend refuses their writes anyway
  const toggleSidebar = useCallback(() => setSidebarOpen((p) => !p), []);
  const closeSidebar = useCallback(() => setSidebarOpen(false), []);

  if (!ready) return <div className="h-screen flex items-center justify-center text-dimmed" role="status">Loading…</div>;
  if (!authenticated) {
    return (
      <div className="h-screen flex items-center justify-center">
        <div className="card p-8 w-full max-w-sm space-y-5">
          <div className="flex items-center gap-3">
            <Mark className="w-9 h-9" />
            <div className="leading-tight">
              <h1 className="text-xl font-semibold">cloudily.xyz</h1>
              <p className="text-xs text-ink-dim">Network immune system</p>
            </div>
          </div>
          <p className="text-sm text-ink-dim">Your fleet, what it flagged, and the controls to approve, revoke or stop everything. Agents only call out: nothing connects to your servers.</p>
          <button className="btn-primary w-full" onClick={login}>Sign in</button>
        </div>
      </div>
    );
  }

  return (
    <div className="flex h-screen bg-ground text-ink overflow-hidden" data-role={role}>
      <aside className="hidden md:flex md:w-sidebar-width md:flex-col border-r border-rule bg-ground-deep">
        <Sidebar />
      </aside>
      {sidebarOpen && <div className="fixed inset-0 z-40 bg-black/50 md:hidden" onClick={closeSidebar} aria-hidden="true" />}
      <MobileMenu open={sidebarOpen} onClose={closeSidebar} />
      <div className="flex-1 flex flex-col overflow-hidden">
        <KillBanner />
        <Header onMenuClick={toggleSidebar} sidebarOpen={sidebarOpen} role={role} />
        <main className="flex-1 overflow-y-auto">
          <div className="min-h-full">{children}</div>
        </main>
      </div>
    </div>
  );
}
