---
version: 1
slug: "dashboard"
primary_target: "dashboard"
related_targets: []
---

# Surface brief: dashboard (all pages)

Mode: Operate. Audience: hackathon judges first (a live demo on a projector, about two minutes to understand it), then a server owner on call. Task: see the fleet, understand what the system did and why, approve or revoke a rule, stop everything in an emergency.

Locked direction: night chart (assigned). Navigation and controls stay standard (left rail, top bar, tables, tabs, switches, buttons). The world lends type, palette, density and one signature move.

## Direction contract

THESIS: A nautical chart's night colour table turned into an operations screen: the fleet is read like a sea chart, where depth contours show normal traffic and a single danger colour appears only where something needs a decision. It refuses the category default of neutral grey cards with one coloured accent and gradient chrome.

OWN-WORLD: ground deep chart blue (#0a1420), raised panels a step lighter, hairline rules in contour blue, primary ink buff (#e8dfc8) with cool grey-blue secondary, data in three contour blues, caution amber for things that need a look, safe-water teal for healthy, and chart magenta reserved for danger (emergency stop, attacks, killed, revoked). Type: Atkinson Hyperlegible Next for everything, tabular numerals, small caps for column heads, Atkinson Hyperlegible Mono only for addresses, versions and commands. Dense rows, 1px rules, 6px corner radius, no gradients, no shadows beyond one soft panel lift.

STORY: In the first seconds the visitor sees a fleet at a glance (nodes online, what was flagged, what is blocked), reads a node's last 24 hours as a sounding profile with attack marks at their onset, and sees that danger is rare and human-controlled: the Emergency stop is always top right in magenta.

FIRST VIEWPORT: Left rail with the six pages and the pending-approvals count. Top bar: page title left, Emergency stop (magenta) and account at right. Content: one summary band of four figures (nodes online, attacks in 24 h, active blocks, chain fees) separated by hairlines, not cards; below it the nodes table whose first data column after the name is the 24-hour sounding profile (SVG, contour fill, magenta danger mark at spikes, amber ticks for updates); then "Add a node". Signature move: the sounding profile with onset marks, on the Fleet table and large at the top of each node page.

FORM: assigned direction 4 of 7 on my ordered list (night chart); seed: seed:4af39962586b5570.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance
