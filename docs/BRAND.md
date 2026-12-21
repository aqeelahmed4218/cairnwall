# Cairnwall brand

## Name

**Cairnwall** joins two words:

- A **cairn** is a stack of stones that marks a safe route across difficult terrain.
- A **wall** stops what shouldn't pass.

A WAF does both: it lets legitimate traffic follow a known path and holds the line against everything else. The name is two syllables, easy to say in most languages and easy to spell once heard. It also avoids the crowded vocabulary of the category (shield, guard, sentinel, fortress, armor).

- **Tagline:** *Mark the path. Hold the line.*
- **AI assistant:** **Waymark**, the marker that shows you which way to go. It is advisory by design: it points, and people decide.

### Candidates considered

| Candidate | Outcome | Reason |
|---|---|---|
| Corvane | Rejected | `corvane.com`, `.io`, `.ai` and `getcorvane.com` all registered |
| Tessaral | Rejected | Too close to the existing security/identity brands Tesseral, Tesserent and Tessian |
| Helmvane | Rejected | `helmvane.com` registered in 2026 and in active use by a technology advisory business |
| Veridane | Rejected | Too close to Verdane, a growth-equity investor active in software |
| Kyveil | Rejected | Available, but the meaning is weak and the pronunciation unclear |
| **Cairnwall** | **Selected** | No conflicting product found; clear meaning; most domains available |

### Preliminary availability findings (checked 21 Dec 2026)

- **Web search:** no software, security or technology company or product named "Cairnwall" was found. The nearest results were geographic, such as [The Cairnwell](https://en.wikipedia.org/wiki/The_Cairnwell), a mountain in Scotland.
- **Domains (RDAP/DNS lookups):**
  - `cairnwall.com`: **registered**, created 13 Dec 2026 at a registrar and parked with a redirect. No associated business was found. Verify at <https://rdap.verisign.com/com/v1/domain/cairnwall.com>.
  - `cairnwall.io`, `cairnwall.ai`, `cairnwall.security`: no registration records found at the time of checking.
  - Practical options: `cairnwall.io`, `cairnwall.security`, `getcairnwall.com`, or a purchase approach for `.com`.
- **Trademark: no clearance has been performed and none is claimed.** Before commercial use:
  1. Search USPTO (TESS successor), EUIPO eSearch and WIPO Global Brand Database in Nice classes 9 and 42.
  2. Check for phonetic similarity to existing marks such as "Cairn" (several software marks exist).
  3. Get a clearance opinion from a qualified trademark attorney.

## Logo

Three rounded stones form a cairn. Each stone is narrower than the one below, which also reads as stacked inspection layers where traffic thins out as it passes through. A small dot at the top right is the **waymark**, the only accent-coloured element. It stands for guidance and intelligence.

- There is no shield, no padlock and no circuitry.
- Built from three filled shapes, the mark stays legible at 16 px (see `assets/favicon.svg`).
- The mark is defined once in `js/ui/icons.js` → `logoMark()`.
- Clear space equals the height of the top stone on every side. The minimum size is 16 px.
- Variants: granite on light, mist on dark, and white on lichen (the accent colour).

## Colour

| Token | Light | Dark | Use |
|---|---|---|---|
| Granite (text / mark) | `#161a21`–`#555d6c` | `#d9dde4` | Text, the mark, neutrals |
| Lichen (accent) | `#1f7a6d` | `#3fb8a5` | Primary actions, selection, brand |
| Waymark violet (AI) | `#6a4ce2` | `#9887ef` | **Reserved for AI output only** |
| Good / Warning / Serious / Critical | `#0aac23` / `#fbb315` / `#f18a59` / `#dc3c3d` | Dark-mode steps | Status, always paired with an icon and label |

The palette is mineral and calm. There is no neon and there are no gradients. Dark mode uses its own selected values rather than inverting the light ones.

## Typography

- **UI:** Inter, falling back to Segoe UI Variable, SF Pro and system-ui. Sizes run from 11 to 34 px on a 4 px spacing grid.
- **Code, IPs, rule IDs:** Cascadia Code, JetBrains Mono or SF Mono.
- **Tables and KPIs** use tabular figures.

## Voice

Precise, calm and evidence-first. Every message should answer three questions: what happened, how sure we are, and what to do next.

- Avoid fear-based language and "hacker" imagery.
- Expand every acronym on first use in the UI's help tooltips.
- AI output is always labelled as a suggestion with a confidence score. It never reads as a confirmed finding.
