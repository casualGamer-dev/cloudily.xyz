'use client';

import { useEffect } from 'react';
import Sidebar from './Sidebar';

export default function MobileMenu({ open, onClose }) {
  useEffect(() => {
    if (open) {
      document.body.style.overflow = 'hidden';
    } else {
      document.body.style.overflow = '';
    }

    return () => {
      document.body.style.overflow = '';
    };
  }, [open]);

  return (
    <div
      className={`fixed inset-0 z-50 transform transition-transform duration-300 ease-out md:hidden ${
        open ? 'translate-x-0' : '-translate-x-full'
      }`}
    >
      <div className="absolute inset-0 left-auto w-80 bg-ground-deep border-r border-rule overflow-auto">
        <div className="pt-header-height">
          <Sidebar />
        </div>
      </div>
    </div>
  );
}
