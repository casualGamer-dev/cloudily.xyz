# Design system: night chart

The dashboard reads like a sea chart at night. Normal traffic is depth contour; one colour, chart magenta, appears only where something needs a decision. Tokens live in `dashboard/tailwind.config.js`, component classes in `dashboard/app/globals.css`.

## Colour

| Role | Token | Value |
|---|---|---|
| Page ground | `ground` | #0a1420 |
| Panels | `ground-raised` | #0f1c2b |
| Rail, top bar, wells, inputs | `ground-deep` | #070e17 |
| Hairlines | `rule` / `rule-strong` | #1f3347 / #2c4760 |
| Primary text (buff) | `ink` | #e8dfc8 |
| Secondary text | `ink-dim` | #9fb0be |
| Primary action, links, selection | `tide` (`tide-deep`) | #5aa3d0 (#3d86b4) |
| Data series, shallow to deep | `contour-1..3` | #2f6f9f #4a93c4 #7cb8e0 |
| Needs a look, pending, enforcing | `caution` | #e0a030 |
| Healthy, rule in force | `safe` | #4fb39a |
| Danger: attacks, emergency stop, killed, revoked | `danger` | #e0409a |

Day chart: `[data-theme='day']` swaps every value (pale buff ground #f3f0e5, panels #fcfaf3, navy ink #0f2236, tide #1c6899, caution #965a00, safe #186e58, danger #b0166a, white on fills). Colours are CSS variables (`--c-*`, r g b) read by Tailwind, so components never change. Night is the default; the toggle in the top bar remembers the choice in this browser, applied before first paint.

Rules: danger is never decoration. Text on tide, safe, caution or danger fills is `on-fill` (dark in night, white in day). State never rides on colour alone: badges carry a word.

## Type

Atkinson Hyperlegible Next for everything; Atkinson Hyperlegible Mono only for addresses, versions, wallet keys and commands. Scale: xs 12, sm 14 (tables, forms), base 16, lg 18 (section heads), xl 22, 2xl 28 (page title and figures). Table heads are small caps (xs, semibold, wide tracking). Tabular figures only inside `.chart-table`.

## Shape and depth

6px radius (4px for chips), 1px hairlines, panels one step lighter than the ground, no gradients, no shadows except one soft lift on `card-elevated`.

## Components

- Shell: left rail (232px) with the six pages and an amber "N waiting" count on Firewall rules; 60px top bar with the Emergency stop (`btn-danger`, always top right) and the account.
- Figures: `StatBand` of `StatCard` cells separated by hairlines (no icon tiles, no accent bars).
- Tables: `.chart-table`, hover tint of tide at 6%.
- Buttons: `btn-primary` (tide fill), `btn-secondary` (hairline outline), `btn-ghost`, `btn-danger`.
- Badges: critical (danger), high/medium (caution), low/info (tide), safe, default.
- Inputs: ground-deep fill, tide border and ring on focus.

## Signature move: the sounding profile

`components/common/Profile.js`. A node's last 24 hours as a filled contour of detections per hour, a circled cross (the chart's isolated-danger symbol) on up to three hours that stood out (at least 5 detections and at least twice the median), amber ticks on the baseline for agent updates. Used at 220px per row on Fleet and 960px on the node page. The mark settles in once (0.5s ease-out); reduced motion disables it.

## Motion

Short exponential ease-out (150-350ms) on state changes; the danger mark is the only authored moment.
