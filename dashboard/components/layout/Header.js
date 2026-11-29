'use client';

import { Menu, X, LogOut } from 'lucide-react';
import { useAuth } from '@/lib/auth';
import KillSwitch from '@/components/layout/KillSwitch';
import ThemeToggle from '@/components/layout/ThemeToggle';
import Mark from '@/components/common/Mark';

export default function Header({ onMenuClick, sidebarOpen, role }) {
  const { label, logout } = useAuth();
  return (
    <header className="h-header-height border-b border-rule bg-ground-deep">
      <div className="h-full px-4 md:px-6 flex items-center justify-between">
        <div className="flex items-center gap-3 flex-1">
          <button
            data-read
            onClick={onMenuClick}
            className="md:hidden p-2 hover:bg-ink/5 rounded-lg transition-colors text-ink"
            aria-label="Toggle menu"
            aria-pressed={sidebarOpen}
          >
            {sidebarOpen ? <X className="w-6 h-6 text-tide" /> : <Menu className="w-6 h-6" />}
          </button>
          <div className="flex items-center gap-2 md:hidden">
            <Mark className="w-6 h-6" />
            <h1 className="text-base font-semibold">cloudily.xyz</h1>
          </div>
        </div>
        <div className="flex items-center gap-3 text-sm">
          <KillSwitch />
          <ThemeToggle />
          <span className="text-ink-dim hidden lg:inline truncate max-w-[220px] font-mono text-xs" title={label}>{label}</span>
          {role && <span className="text-xs uppercase tracking-wide text-ink-dim" title="Your role in this team">{role}</span>}
          <button data-read className="btn-ghost" onClick={logout} aria-label="Sign out">
            <LogOut className="w-4 h-4 mr-2" strokeWidth={1.75} /> Sign out
          </button>
        </div>
      </div>
    </header>
  );
}
