# Cairnwall design system

A live gallery of every component is in the app at **Documentation → Design system** (`#/docs?tab=design`).

## Foundations

- **Tokens** (`css/tokens.css`):
  - Surfaces, borders and text inks.
  - Accent, AI and status colours, each with `-soft` and `-ink` variants.
  - Eight categorical chart series `--s1…--s8` and a sequential ramp `--q1…--q7`.
  - Spacing (`--sp-*`, 4 px grid), radii, shadows and motion durations.
- **Themes:** `data-theme="light|dark"` on `<html>`. Dark values are selected separately, not inverted. The theme is applied before first paint to avoid a flash, and **System** follows `prefers-color-scheme`.
- **Density:** `data-density="comfortable|compact"`.

## Components (`js/ui/components.js`)

| Component | Notes |
|---|---|
| Buttons | `primary`, default, `ghost`, `danger`, `ai`; sizes `sm`, `xs`; disabled-with-reason tooltip for RBAC |
| Badges, severity marks, status dots | Colour is always paired with a text label or icon |
| AI block / AI tag / Confirmed tag | **AI suggestions:** violet dashed border, sparkle icon, confidence meter. **Confirmed findings:** solid green check with analyst attribution |
| KPI tile | Label, value, delta (good/bad direction aware), sparkline, help tooltip |
| DataTable | Sort, search, pagination, expandable rows, multi-select with bulk actions, empty state, row click |
| Tabs, segmented control, toggle, chips | Keyboard focusable; ARIA roles |
| Modal, drawer, confirm dialog | Focus trap, `Esc` to close, return focus to the trigger; confirm supports typed confirmation and comments |
| Popover/menu, toasts, tooltips | Toasts can carry an action ("Open Tuning") |
| Empty, error, loading (skeleton) states | Used by every page and the router |
| Timeline, stepper, key-value list, code/diff | Incident timelines, approval diffs, raw HTTP |

## Data visualisation (`js/ui/charts.js`)

Hand-built SVG charts that follow these rules:

- **One y-axis per chart.** Measures with different magnitudes (total requests vs blocked) get separate charts.
- Categorical colours are assigned **in fixed order, and follow the entity**, so filtering never repaints the remaining series.
- Status colours are reserved for state and never used as series colours.
- Line charts use 2 px strokes. Bars have 4 px rounded data ends and a 2 px surface gap between stacked segments.
- The grid and axes are recessive.
- Line and area charts get a crosshair and tooltip on hover; bars and map bubbles get per-mark tooltips.
- A legend appears whenever there are 2 or more series.
- Chart types: time series (line/area), bar (grouped/stacked), donut, sparkline, score ring, dot-matrix world map, heat matrix.

## Accessibility

- Text and interactive elements target WCAG 2.1 AA contrast in both themes.
- Visible focus rings, a skip link, landmarks, and `aria-current` on navigation.
- The keyboard can reach everything. Shortcuts: `Ctrl K`, `/`, `?`, `[`, `Esc`.
- `prefers-reduced-motion` disables animation. `forced-colors` mode keeps borders and status visible.
- Status is never conveyed by colour alone.

## Content rules

- Label anything simulated (`Simulated` tag, banner in Integrations and Docs).
- Separate **AI suggestion** from **confirmed finding** everywhere.
- Every enforcement change shows a diff, a justification, the risk and the approver before it takes effect.
