'use client';

import { usePathname } from 'next/navigation';
import Link from 'next/link';
import { Server, ShieldAlert, Brain, Settings, ScrollText, ListChecks, Share2, Activity, Zap } from 'lucide-react';
import { usePoll } from '@/lib/hooks';
import Mark from '@/components/common/Mark';

const NAV_ITEMS = [
  { label: 'Fleet', href: '/', icon: Server },
  { label: 'Live', href: '/live', icon: Activity },
  { label: 'Attack demo', href: '/demo', icon: Zap },
  { label: 'Firewall rules', href: '/rules', icon: ListChecks },
  { label: 'Threats', href: '/threats', icon: ShieldAlert },
  { label: 'Cloud Brain', href: '/learning', icon: Brain },
  { label: 'Accelerator', href: '/cdn', icon: Share2 },
  { label: 'Audit log', href: '/audit', icon: ScrollText },
  { label: 'Settings', href: '/settings', icon: Settings },
];

export default function Sidebar() {
  const pathname = usePathname();
  const { data: pending } = usePoll('/v1/rules?state=pending&limit=500', 5000);
  const waiting = pending?.length || 0;
  return (
    <nav className="h-full flex flex-col overflow-hidden" aria-label="Main">
      <div className="hidden md:flex h-header-height items-center gap-3 px-5 border-b border-rule">
        <Mark />
        <div className="leading-tight">
          <h2 className="text-base font-semibold text-ink">cloudily.xyz</h2>
          <p className="text-xs text-ink-dim">Network immune system</p>
        </div>
      </div>
      <div className="flex-1 overflow-y-auto py-3 px-3">
        <ul className="space-y-0.5">
          {NAV_ITEMS.map((item) => {
            const active = item.href === '/' ? pathname === '/' || pathname.startsWith('/nodes') : pathname.startsWith(item.href);
            const Icon = item.icon;
            return (
              <li key={item.href}>
                <Link
                  href={item.href}
                  aria-current={active ? 'page' : undefined}
                  className={`flex items-center gap-3 px-3 py-2 rounded-lg text-sm font-medium transition-colors duration-150 ${
                    active ? 'bg-ground-raised text-ink ring-1 ring-rule-strong' : 'text-ink-dim hover:text-ink hover:bg-ink/5'
                  }`}
                >
                  <Icon className={`w-[18px] h-[18px] flex-shrink-0 ${active ? 'text-tide' : ''}`} strokeWidth={1.75} />
                  <span className="whitespace-nowrap">{item.label}</span>
                  {item.href === '/rules' && waiting > 0 && (
                    <span className="ml-auto min-w-[1.5rem] text-center text-xs font-semibold rounded-md bg-caution text-on-fill px-1.5 py-0.5" title="proposals waiting for your approval" aria-label={`${waiting} waiting for your approval`}>{waiting}</span>
                  )}
                </Link>
              </li>
            );
          })}
        </ul>
      </div>
    </nav>
  );
}
