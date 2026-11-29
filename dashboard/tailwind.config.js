/** @type {import('tailwindcss').Config} */
const v = (n) => `rgb(var(--c-${n}) / <alpha-value>)`;

// Night chart: the colour table of a sea chart at night. Magenta (danger) is reserved for things that need a decision.
module.exports = {
  content: [
    './app/**/*.{js,ts,jsx,tsx}',
    './components/**/*.{js,ts,jsx,tsx}',
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        // values live in app/globals.css (night is the default, [data-theme=day] the sea chart by day)
        ground: v('ground'),          // the chart
        'ground-raised': v('ground-raised'), // panels
        'ground-deep': v('ground-deep'),   // rail, top bar, wells
        rule: v('rule'),            // hairlines
        'rule-strong': v('rule-strong'),
        ink: v('ink'),              // lettering
        'ink-dim': v('ink-dim'),
        'on-fill': v('on-fill'),    // lettering on a solid tide, caution, safe or danger fill
        tide: v('tide'),            // primary action, links, selection
        'tide-deep': v('tide-deep'),
        contour: { 1: v('contour-1'), 2: v('contour-2'), 3: v('contour-3') }, // data series, shallow to deep
        caution: v('caution'),
        safe: v('safe'),
        danger: v('danger'),        // chart magenta: attacks, emergency stop, killed, revoked
      },
      spacing: {
        'sidebar-width': '232px',
        'header-height': '60px',
      },
      fontSize: {
        xs: ['0.75rem', { lineHeight: '1.05rem' }],
        sm: ['0.875rem', { lineHeight: '1.3rem' }],
        base: ['1rem', { lineHeight: '1.5rem' }],
        lg: ['1.125rem', { lineHeight: '1.65rem' }],
        xl: ['1.375rem', { lineHeight: '1.75rem' }],
        '2xl': ['1.75rem', { lineHeight: '2.1rem' }],
      },
      fontFamily: {
        sans: ['"Atkinson Hyperlegible Next"', 'system-ui', 'sans-serif'],
        mono: ['"Atkinson Hyperlegible Mono"', 'ui-monospace', 'monospace'],
      },
      borderRadius: { lg: '6px', md: '4px' },
    },
  },
  plugins: [],
}
