'use client';

import { useEffect, useState } from 'react';
import { Moon, Sun } from 'lucide-react';

// Night is the default; the choice is remembered in this browser. The inline script in layout.js applies it before first paint.
export default function ThemeToggle() {
  const [theme, setTheme] = useState('night');
  useEffect(() => setTheme(document.documentElement.dataset.theme === 'day' ? 'day' : 'night'), []);
  const flip = () => {
    const next = theme === 'day' ? 'night' : 'day';
    document.documentElement.dataset.theme = next;
    try { localStorage.setItem('theme', next); } catch { /* private mode: the choice just is not remembered */ }
    setTheme(next);
  };
  const Icon = theme === 'day' ? Moon : Sun;
  return (
    <button data-read className="btn-ghost !px-2" onClick={flip} aria-label={theme === 'day' ? 'Switch to the night chart' : 'Switch to the day chart'} title={theme === 'day' ? 'Night chart' : 'Day chart'}>
      <Icon className="w-[18px] h-[18px]" strokeWidth={1.75} />
    </button>
  );
}
