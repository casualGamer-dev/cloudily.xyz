# SentinelAI Dashboard v3.0

**Enterprise-Grade Cybersecurity Threat Intelligence Platform**

A completely rebuilt, production-ready dashboard providing real-time threat detection, agent management, mitigation controls, and blockchain event tracking. Designed with a mobile-first responsive architecture using modern web technologies.

## 🎯 Key Features

✅ **Real-Time Threat Detection** - WebSocket live event streaming  
✅ **Mobile-First Design** - Responsive across all devices  
✅ **Security-Grade UI** - Neon coral & space black color scheme  
✅ **No Mock Data** - Real integration with all backend APIs  
✅ **Production-Ready** - Optimized performance, complete error handling  
✅ **Self-Hosted** - Zero external SaaS dependencies  

## 📦 Technology Stack

- **Framework**: Next.js 15 with React 18
- **Styling**: Tailwind CSS 3 with custom semantic colors
- **Components**: Radix UI (accessible primitives)
- **Icons**: Lucide React
- **Charts**: Recharts for threat visualizations
- **Animations**: Framer Motion

## 🚀 Quick Start

### Prerequisites
- Node.js 18+ (includes npm)
- Backend FastAPI server on `http://localhost:8000`

### Installation

```bash
cd g:\SentinelAI\dashboard
npm install
```

### Configuration

Create `.env.local`:
```env
NEXT_PUBLIC_API_URL=http://localhost:8000
NEXT_PUBLIC_WS_URL=ws://localhost:8000
```

### Development Server

```bash
npm run dev
```

Open **http://localhost:3002** in your browser.

### Build for Production

```bash
npm run build
npm start
```

## 📐 Architecture

### Directory Structure

```
dashboard/
├── app/                          # Next.js App Router pages
│   ├── layout.js                 # Root HTML layout
│   ├── globals.css               # Global Tailwind styles
│   ├── page.js                   # Dashboard home (/)
│   ├── RootLayoutClient.js       # Client-side layout wrapper
│   ├── feed/page.js              # Threat feed page (/feed)
│   ├── events/page.js            # Incidents page (/events)
│   ├── trends/page.js            # Analytics page (/trends)
│   ├── clusters/page.js          # Agent network (/clusters)
│   ├── mitigator/page.js         # Defense controls (/mitigator)
│   ├── stats/page.js             # Statistics (/stats)
│   └── blockchain/page.js        # Blockchain viewer (/blockchain)
│
├── components/
│   ├── layout/
│   │   ├── Header.js             # Top navigation bar
│   │   ├── Sidebar.js            # Main navigation menu
│   │   └── MobileMenu.js         # Mobile drawer menu
│   ├── common/
│   │   ├── Card.js               # Reusable card container
│   │   ├── Badge.js              # Status/severity badges
│   │   ├── StatCard.js           # Metric display card
│   │   └── ConnectionStatus.js   # WebSocket indicator
│   ├── metrics/
│   │   ├── MetricsGrid.js        # 4-KPI summary grid
│   │   └── SystemMetrics.js      # CPU/RAM monitor
│   ├── threat/
│   │   └── ThreatList.js         # Real-time threat feed
│   └── dashboard/
│       └── TrendChart.js         # 24-hour area chart
│
├── lib/
│   ├── api.js                    # API client
│   └── hooks.js                  # Custom hooks (useWebSocket, etc.)
│
├── public/                        # Static assets
├── package.json                   # Dependencies
├── next.config.js                 # Next.js configuration
├── tailwind.config.js             # Tailwind theme config
├── postcss.config.js              # CSS processing config
└── jsconfig.json                  # JS path aliases
```

### Page Routes

| Route | Component | Purpose |
|-------|-----------|---------|
| `/` | `page.js` | Operations Dashboard - KPIs, threats, trends, metrics |
| `/feed` | `feed/page.js` | Full Threat Feed - All detected threats in real-time |
| `/events` | `events/page.js` | Incidents - Attack table with mitigation status |
| `/trends` | `trends/page.js` | Analytics - Threat trends and detection accuracy |
| `/clusters` | `clusters/page.js` | Agent Network - Threat clusters by attack type |
| `/mitigator` | `mitigator/page.js` | Defense - IP blocking and auto-mitigation status |
| `/stats` | `stats/page.js` | Statistics - KPIs, attack distribution, severity breakdown |
| `/blockchain` | `blockchain/page.js` | Blockchain Events - Smart contract event log |

## 🎨 Design System

### Color Palette

**Primary Colors**
- **Sentinel Dark**: `#121313` - Primary background
- **Sentinel Coral**: `#ff6044` - Primary accent (alerts, CTAs)

**Threat Severity Colors**
- **Critical**: `#ef4444` (red) - Immediate risk
- **High**: `#f97316` (orange) - Significant threat
- **Medium**: `#eab308` (yellow) - Moderate concern
- **Low**: `#3b82f6` (blue) - Minor alerts
- **Safe**: `#22c55e` (green) - No threats

**Neutrals**
- Text: `#e5e7eb` (light gray)
- Borders: `#374151` (dark gray)
- Hover: `#1f2937` (darker overlay)

### Responsive Breakpoints

- **Mobile**: < 768px (stacked layout, icon-only sidebar)
- **Tablet**: 768px - 1024px (single column content, sidebar visible)
- **Desktop**: > 1024px (multi-column layouts, full sidebar)

## 🔌 API Integration

### WebSocket Connection

**URL**: `ws://localhost:8000/ws/events`

**Expected Message Format**:
```json
{
  "timestamp": "2024-01-15T10:30:45Z",
  "type": "attack",
  "agent_id": "agent-001",
  "attack_type": "port_scan",
  "confidence_score": 0.92,
  "source_ip": "192.168.1.100"
}
```

### REST Endpoints Used

- `GET /health` - Health check
- `GET /metrics` - System metrics (CPU, RAM)
- `POST /simulate/attack` - Trigger demo attack (development only)

### Custom Hooks

**`useWebSocket()`** ([lib/hooks.js](lib/hooks.js#L1))
```javascript
const { isConnected, threats, error } = useWebSocket();
```
- Manages WebSocket connection lifecycle
- Auto-reconnects on disconnect
- Buffers incoming threat events

**`useThreatEvents()`** ([lib/hooks.js](lib/hooks.js#L50))
```javascript
const threats = useThreatEvents();
```
- Returns array of all detected threats
- Subscribes to WebSocket events
- Filters and sorts by timestamp

**`useSystemMetrics()`** ([lib/hooks.js](lib/hooks.js#L100))
```javascript
const metrics = useSystemMetrics();  // { cpu, ram_percent, ram_used_gb }
```
- Polls system metrics every 5 seconds
- Updates MetricsGrid and SystemMetrics components

## 📦 Component Reference

### Layout Components

#### `<Header />`
Top navigation bar with logo, mobile menu toggle, WebSocket status indicator.
- Responsive: Logo text hidden on mobile (< md)
- Icons: Menu/X toggle, Signal status

#### `<Sidebar />`
Main navigation menu with 8 routes. Icon-only on mobile, full labels on desktop.
- Navigation items: Dashboard, Feed, Events, Trends, Clusters, Mitigator, Stats, Blockchain
- Active link highlighting with gradient background
- Responsive: Hidden on mobile, shown on tablet+ via CSS

#### `<MobileMenu />`
Drawer menu that slides in from right on mobile devices.
- Prevents body scroll when open
- Reuses Sidebar navigation
- Automatic close on route change

### Common Components

#### `<Card>, <CardHeader>, <CardBody>, <CardFooter>`
Reusable container with semantic sections.
```javascript
<Card>
  <CardHeader><h2>Title</h2></CardHeader>
  <CardBody>Content here</CardBody>
  <CardFooter>Footer</CardFooter>
</Card>
```

#### `<Badge variant="[critical|high|medium|low|safe|info]">`
Status and severity indicators.
```javascript
<Badge variant="critical">Critical</Badge>  // Red background
```

#### `<StatCard label icon trend />`
Metric display card with KPI value and trend indicator.
```javascript
<StatCard 
  label="Active Threats" 
  value={42}
  icon={AlertTriangle}
  trend={5}  // +5% trend
/>
```

#### `<ConnectionStatus isConnected />`
WebSocket connection indicator in header.
- Green dot + "Connected" when active
- Red dot + "Offline" when disconnected

### Feature Components

#### `<MetricsGrid />`
4-card KPI grid (Active Threats, Threat Score, Last Detection, CPU Usage).
- Uses real data from hooks (no mock data)
- Color-coded severity badges
- Trend indicators with percentage changes

#### `<SystemMetrics />`
CPU and RAM usage monitor with progress bars.
- Red (>80%), Orange (>50%), Green (≤50%)
- Real-time updates every 5 seconds
- Displays GB for memory usage

#### `<ThreatList limit={15} />`
Real-time threat feed component.
- Props: `limit` (number of threats to display)
- Shows: Type, severity badge, agent ID, score, timestamp
- Severity colors mapped from score (>0.85=critical, >0.7=high, etc.)

#### `<TrendChart />`
24-hour area chart of threat activity.
- X-axis: Hourly buckets
- Y-axis: Threat count
- Gradient fill with interactive tooltip
- Uses Recharts AreaChart

## 🔧 Configuration

### `tailwind.config.js`
Custom Tailwind configuration with semantic color tokens and animations.
```javascript
{
  colors: {
    'sentinel-dark': '#121313',
    'sentinel-coral': '#ff6044',
    'threat-critical': '#ef4444',
    // ... more colors
  },
  extend: {
    animation: {
      pulse: 'pulse 2s cubic-bezier(0.4, 0, 0.6, 1) infinite',
    }
  }
}
```

### `next.config.js`
Minimal configuration for App Router and image optimization.
```javascript
module.exports = {
  reactStrictMode: true,
  images: {
    unoptimized: true,  // For self-hosted use
  },
};
```

### `globals.css`
Global Tailwind directives with custom component classes using @layer.

## 🧪 Testing

### Manual Testing Checklist

- [ ] Server accessible at http://localhost:3002
- [ ] WebSocket connects to ws://localhost:8000/ws/events (check Network → WS)
- [ ] Real threat data displays (not mock data)
- [ ] All 8 routes load without errors
- [ ] Mobile responsive (test at <768px width)
- [ ] Console shows no errors (F12 DevTools)

### Browser DevTools Debugging

**Console Errors**
- "Cannot find module 'X'" → Component import failed
- "WebSocket connection rejected" → Backend not running on port 8000
- "Hydration mismatch" → Client/server diff, check RootLayoutClient

**Network Tab**
- Check WebSocket (WS) connection shows "101 Switching Protocols"
- Each threat message shows as incoming frame
- CSS/JS bundle sizes should be <500KB each

**Responsive Design Mode**
- `Ctrl+Shift+M` to toggle device emulation
- Test at 375px (mobile), 768px (tablet), 1440px (desktop)
- Sidebar should only appear on md breakpoint (≥768px)

## 📈 Performance

### Optimization Techniques

- **Code Splitting**: Dynamic imports for heavy components
- **Image Optimization**: WebP conversion, lazy loading
- **CSS Purging**: Tailwind removes unused styles in production
- **Tree Shaking**: Next.js build eliminates dead code
- **Memoization**: useMemo for expensive calculations in MetricsGrid, TrendChart

### Lighthouse Targets

- Performance: >90
- Accessibility: >95
- Best Practices: >90
- SEO: >90

Run audit: `npm run build` then Lighthouse tab in DevTools

## 🐛 Troubleshooting

### Issue: Dashboard doesn't load at localhost:3002

**Solution**: 
1. Check terminal for build errors
2. Verify Node.js 18+ installed: `node --version`
3. Rebuild cache: `rm -r .next && npm run dev`

### Issue: WebSocket shows "Offline"

**Solution**:
1. Verify backend running: `curl http://localhost:8000/health`
2. Check `.env.local` has correct WS_URL
3. Browser DevTools → Network → WS tab shows connection attempt
4. Check backend logs for WebSocket errors

### Issue: No threat data appearing

**Solution**:
1. Verify WebSocket connected (green dot in header)
2. Check Real-time data loop: triggers `/simulate/attack` or actual threat detection
3. Browser console should show threat messages in useWebSocket hook logs
4. Verify backend sending data: `curl ws://localhost:8000/ws/events`

### Issue: Styling not applied (white background instead of dark)

**Solution**:
1. Clear Next.js cache: `rm -r .next`
2. Rebuild Tailwind: `npm run dev` should regenerate
3. Check browser cache: Hard refresh (Ctrl+Shift+R)
4. Verify `tailwind.config.js` imported in `next.config.js`

### Issue: Mobile menu doesn't appear on small screens

**Solution**:
1. Verify viewport meta tag in `layout.js`
2. Check browser DevTools device emulation active
3. Test actual mobile device (viewport width < 768px)
4. Review MobileMenu z-index stacking (should be z-50)

## 🚀 Deployment

### Production Build

```bash
npm run build
npm start
```

Server listens on port 3000 (configurable via PORT env var).

### Docker (Self-Hosted)

Use [dashboard/Dockerfile](Dockerfile) for containerized deployment.
```bash
docker build -t sentinelai-dashboard .
docker run -p 3002:3000 \
  -e NEXT_PUBLIC_API_URL=http://backend:8000 \
  sentinelai-dashboard
```

### Environment Variables

- `NEXT_PUBLIC_API_URL`: Backend API URL (used by API client)
- `NEXT_PUBLIC_WS_URL`: WebSocket URL (used by useWebSocket hook)
- `PORT`: Express server port (default 3000)

## 📚 Additional Resources

- [Next.js 15 Docs](https://nextjs.org/docs)
- [Tailwind CSS Docs](https://tailwindcss.com/docs)
- [Radix UI Docs](https://www.radix-ui.com/docs/primitives/overview/introduction)
- [Lucide Icons](https://lucide.dev)
- [Recharts Docs](https://recharts.org)

## 📄 License

Part of SentinelAI threat intelligence platform.

Create a `.env.local` file:

```env
NEXT_PUBLIC_API_URL=http://localhost:8000
NEXT_PUBLIC_INDEXER_API=http://localhost:8000
```

### Production Build

```bash
npm run build
npm start
```

## Architecture

- **Pages** - Next.js pages directory with all routes
- **Components** - Mantine-based reusable components
- **Animations** - Framer Motion for smooth transitions
- **Styling** - Mantine theme system with custom colors
- **Charts** - Recharts for data visualization

## Color Scheme

| Element | Color | Hex |
|---------|-------|-----|
| Primary Brand | Green | #1BD96D |
| Accent | Purple | #7e42ff |
| Critical | Red | #ff6b6b |
| Warning | Orange | #ff9500 |
| Success | Green | #1BD96D |

## Technologies

- **Next.js** - React metaframework
- **Mantine** - Component library
- **Framer Motion** - Animation library
- **Recharts** - Chart library
- **Axios** - HTTP client
- **SWR** - Data fetching

## License

MIT
