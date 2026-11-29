// The cloudily mark: three depth contours, shallow to deep. Drawn once, used in the rail, the sign-in panel and the favicon.
export default function Mark({ className = 'w-7 h-7' }) {
  return (
    <svg viewBox="0 0 32 32" className={className} fill="none" strokeLinecap="round" aria-hidden="true">
      <path d="M3 21c4-9 9-14 15-14 5 0 9 3 11 8" strokeWidth="2" style={{ stroke: 'rgb(var(--c-contour-3))' }} />
      <path d="M3 26c4-7 9-11 14-11 4 0 8 2 12 7" strokeWidth="2" style={{ stroke: 'rgb(var(--c-contour-2))' }} />
      <path d="M3 30c4-5 8-8 13-8 4 0 8 1 13 5" strokeWidth="2" style={{ stroke: 'rgb(var(--c-contour-1))' }} />
    </svg>
  );
}
