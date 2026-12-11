---
name: Repo Trojan Checker
description: Check a GitHub repo before you download it, read like a severe-weather warning.
colors:
  service-navy: "#13293f"
  action-navy: "#1b3a5c"
  signal-blue: "#1d4f91"
  cool-paper: "#f3f5f8"
  mist-surface: "#e6ebf1"
  rule-grey: "#c9d2dd"
  ink: "#15202d"
  ink-muted: "#4a5a6c"
  band-subtext: "#c3d1e0"
  warning-red: "#b42318"
  warning-amber: "#f79009"
  amber-ink: "#1f1300"
  amber-text: "#b54708"
  yellow-text: "#8a6100"
  no-warning-slate: "#dfe5ec"
typography:
  headline:
    fontFamily: "Public Sans, sans-serif"
    fontSize: "1.75rem"
    fontWeight: 700
    lineHeight: 1.2
    letterSpacing: "-0.015em"
  title:
    fontFamily: "Public Sans, sans-serif"
    fontSize: "1.5rem"
    fontWeight: 700
    letterSpacing: "-0.01em"
  section:
    fontFamily: "Public Sans, sans-serif"
    fontSize: "1.125rem"
    fontWeight: 700
  body:
    fontFamily: "Public Sans, sans-serif"
    fontSize: "1rem"
    fontWeight: 400
    lineHeight: 1.5
  label:
    fontFamily: "Public Sans, sans-serif"
    fontSize: "0.875rem"
    fontWeight: 600
    fontFeature: "\"tnum\" 1"
rounded:
  sm: "4px"
spacing:
  xs: "8px"
  row: "12px"
  sm: "16px"
  md: "24px"
  lg: "32px"
  xl: "48px"
  xxl: "64px"
components:
  service-band:
    backgroundColor: "{colors.service-navy}"
    textColor: "#ffffff"
    padding: "24px 16px"
  button-primary:
    backgroundColor: "{colors.action-navy}"
    textColor: "#ffffff"
    rounded: "{rounded.sm}"
  input-link:
    backgroundColor: "{colors.mist-surface}"
    textColor: "{colors.ink}"
    rounded: "{rounded.sm}"
  warning-band-red:
    backgroundColor: "{colors.warning-red}"
    textColor: "#ffffff"
    rounded: "{rounded.sm}"
    padding: "24px"
  warning-band-amber:
    backgroundColor: "{colors.warning-amber}"
    textColor: "{colors.amber-ink}"
    rounded: "{rounded.sm}"
    padding: "24px"
  warning-band-none:
    backgroundColor: "{colors.no-warning-slate}"
    textColor: "{colors.ink}"
    rounded: "{rounded.sm}"
    padding: "24px"
  found-row:
    textColor: "{colors.ink}"
    padding: "12px 0"
---

# Design System: Repo Trojan Checker

<!-- Provenance: recorded 2026-12-11 by the Impeccable documenter from the shipped build (app.py custom CSS and inline SVG, .streamlit/config.toml theme), after the finish review returned "fix" and its material fixes were applied. World: Severe-Weather Warning, seed:343fcc24565eb6b3 (rolled in this session; the CLI's --check-seed cannot confirm it because the key was never stored). Direction contract: .impeccable/surfaces/app-py.md. Captures: .impeccable/review/ (the amber pair, 18:13, matches the shipped code; the red and no-warnings pairs, 18:10, predate the fixes and still show the old amber-triangle mark and footer). Where the contract and the build differ, this file follows the build. -->

## Overview

**Creative North Star: "The Civic Warning Service"**

A scan result is issued like a severe-weather warning: one level, one plain sentence of what to do, and an "issued" line saying what was checked and when. The screen is a public notice, not a dashboard. There are no severity counters, score dials or badge grids. The level is the headline, and everything below it supports that headline.

The page is a cool paper ground under a deep navy service band, set in Public Sans throughout. It is calm and administrative until a warning is issued. Then one full-width band in the level's colour carries the level's drawn shape, the verdict, the advice and the issued line. Below it are the plain "What we found" rows, then technical details for developers. Density is moderate, in a single 1072-px column, with hierarchy built from weight and a few sizes rather than from decoration.

The product is honest about its limits, and that is part of the visual system. No-warnings is a neutral slate band with an information mark. It is never green, and it never uses a tick or the word "safe".

**Key Characteristics:**
- A warning band in the level colour is the single focal element after a scan.
- Each level owns a colour and a drawn shape: Red is a filled triangle, Amber a filled diamond, Yellow an outlined circle.
- Navy service band, cool paper ground, one family (Public Sans), one 4-px radius.
- Flat page. The warning band is the only lifted surface.
- Repo-quoted text never passes through an HTML or markdown renderer.

## Colors

A cool civic palette of navy and paper, with three warning colours that only appear when a warning is issued.

### Primary
- **Service Navy** (service-navy): the full-bleed header band. It frames the service and keeps the light page from glaring.
- **Action Navy** (action-navy): the primary button ("Check repo") and the theme's primary colour (selection highlight, active pills).
- **Signal Blue** (signal-blue): links and the 3-px focus ring.

### Warning levels
- **Warning Red** (warning-red): Red band fill, with white text. Also the Red level's icon and label in list rows.
- **Warning Amber** (warning-amber): Amber band fill only, always with **Amber Ink** (amber-ink) text and shape. It is too light for text on paper.
- **Amber Text** (amber-text): the Amber level's icon and label on paper.
- **Yellow Text** (yellow-text): the Yellow level's icon and label on paper. There is no yellow band.
- **No-Warning Slate** (no-warning-slate): the no-warnings band. It is neutral on purpose.

### Neutral
- **Cool Paper** (cool-paper): page ground.
- **Mist Surface** (mist-surface): input fill, table header, theme secondary background.
- **Rule Grey** (rule-grey): 1-px hairlines between rows, above the footer and on widget borders.
- **Ink** (ink): body text, headings and the footer status words.
- **Ink Muted** (ink-muted): counts, notes, footer body and the no-warnings information mark.
- **Band Subtext** (band-subtext): the one-line promise on the navy band.

### Named Rules
**The Level Owns Its Colour Rule.** Red, amber and yellow mean warning levels and nothing else. Never use them for decoration, brand accents or status that is not a finding level. Footer status ("GitHub login on", "Virus check off") is set in ink only.

**The Yellow Is Text Rule.** Yellow appears only as text and as the outlined-circle icon on paper (yellow-text). It never fills a surface, because minor notes never issue a band.

**The No Green Rule.** No green and no tick anywhere. A clean result is slate, because "nothing found" is not "safe".

## Typography

**Display Font:** Public Sans (fallback sans-serif), weights 400 / 500 / 600 / 700, loaded through the Streamlit theme
**Body Font:** Public Sans
**Label/Mono Font:** none. The build has no mono face (see Components, Technical details table).

**Character:** a civic workhorse, the voice of a government notice. It is plain, even and legible at every weight, and it is set with tight negative tracking only on the two largest sizes.

### Hierarchy
- **Headline** (700, 1.75rem, 1.2, -0.015em; 1.375rem at 640 px and below): the warning verdict, such as "Red warning: do not run this repo". Only one per screen.
- **Title** (700, 1.5rem, -0.01em; 1.25rem on mobile): the product name in the service band.
- **Section** (700, 1.125rem): "What we found" and "Technical details".
- **Body** (400 to 500, 1rem, 1.5): the link field, row labels (500) and table cells. The advice sentence sits one step up at 1.05rem with a 68ch limit.
- **Label** (600, 0.875rem, tabular figures): level names in rows, finding counts, the issued line and the youth note.

### Named Rules
**The Weight Before Size Rule.** Hierarchy comes from weight (400 / 500 / 600 / 700) and a few sizes. Do not add display sizes. The verdict headline is the largest text on the page.

**The Tabular Facts Rule.** Counts, dates, times and star totals use tabular figures so the issued line and count column stay aligned.

## Layout

There is one centred column, 1072 px wide with 16-px side gutters. The service band bleeds full width, but its contents share the body's 1072-px edge, so the shield mark, the input and the warning band all start on the same line. The column ends with 64 px of bottom padding, and Streamlit's own header, sidebar and top padding are hidden.

Spacing follows an 8-px grid (8 / 16 / 24 / 32 / 48 / 64), with 12 px used only for list-row padding and the mobile band gap. The order on screen is: band, then 32 px, then the input row (5:1 field-to-button split, bottom-aligned), then the warning band (8 px above, 32 px below), then sections (24 px above a heading, 8 px below), then the footer (48 px above a hairline, two equal columns 32 px apart).

At 640 px and below, the warning band stacks its shape above the text and drops to 16-px padding. List rows shrink to 20 / 56 px icon and level columns, but **the level word always stays visible** beside its shape. The footer becomes one column, and the input row stacks.

## Elevation & Depth

The page is flat and depth is tonal: navy band, paper ground, mist inputs and hairline rules. The warning band is the one lifted surface, with a soft ambient shadow so the issued notice sits slightly above the page.

### Shadow Vocabulary
- **Notice lift** (`box-shadow: 0 2px 8px rgba(19,41,63,.10)`): warning bands only.

### Named Rules
**The One Notice Rule.** Only the warning band casts a shadow. Rows, inputs, tables and the footer stay flat.

## Shapes

All corners use one gentle 4-px radius (rounded.sm): bands, inputs, buttons and the table. The filter pills are the exception and keep Streamlit's own fully rounded pill. Lists are divided by 1-px rule-grey hairlines, never boxed. The recurring forms are the level shapes, drawn as inline SVG in a 24-unit box: a filled triangle (Red), a filled diamond (Amber) and a 3-px outlined circle (Yellow). There is also an outlined circle with an "i" (no warnings, ink-muted) and the white outlined shield (product mark, 40 px, or 32 px on mobile).

**The Shape Carries the Level Rule.** A level is never shown by colour alone. Every occurrence pairs its colour with its drawn shape and its name (Red / Amber / Yellow).

## Components

### Service band (header)
- **Character:** an official masthead, quiet and authoritative.
- Full-bleed service navy with 24 px vertical padding (16 px on mobile). It holds a 40-px white outlined shield, the product name (Title, white) and a one-line promise in band-subtext, limited to 62ch.
- The mark is neutral (a white shield). It must never borrow a warning shape or colour, because a warning shape in the header would read as an issued warning. The tab icon matches it (`:material/shield:`).

### Warning band (signature)
- **Character:** the issued notice, the one loud thing on the page.
- 4-px radius, 24-px padding, two-column grid (56-px shape, then text, 16-px gap), notice-lift shadow, `role="status"`.
- **Red:** warning-red fill, white text, white filled triangle. **Amber:** warning-amber fill, amber-ink text and diamond. **No warnings:** slate fill, ink text, ink-muted information mark.
- Contents in order: Headline verdict ("[Level] warning: [action]"), the advice sentence, the issued line (repo @ ref, stars, created, last push, files read, checked time, separated by " · "), then an optional youth note for young repos with few stars.

### Buttons
- **Shape:** gently squared (4px).
- **Primary:** action-navy fill, white text, full width of its column ("Check repo").
- **Secondary:** the Streamlit default on mist and rule-grey ("Download report (.txt)"). **Tertiary:** text-only ("Quit app", desktop launcher only).
- **Focus:** 3-px signal-blue outline, 2-px offset, on every focusable element.

### Inputs / Fields
- **Style:** mist-surface fill, rule-grey border, 4px radius, with the visible label "GitHub link". Streamlit's "Press Enter" hint is hidden.
- **Error:** Streamlit's error alert with a plain recovery sentence, such as "Paste a GitHub link first, for example ...".

### What we found rows
- **Character:** a plain list of grouped findings in everyday words.
- Unboxed list, no inset, with hairlines above and between rows. Each row is a 4-column grid (24-px shape, 88-px level name, label, count), 12 px vertical padding, 8-px gap.
- The level name uses the level's text colour (warning-red, amber-text) at Label weight. The label is Body 500 in ink, and the count is Label in ink-muted.
- Only Red and Amber get rows. Yellow is summarised in one ink-muted note ("Plus N minor notes (yellow) ...").

### Chips (filter pills)
- Streamlit multi-select pills labelled Red / Amber / Yellow, all selected by default. They use the theme's selection colour and are fully rounded.

### Technical details table
- Streamlit's dataframe with a mist-surface header. The columns are Level, Location (file:line), Finding and, for GitHub scans, Source, shown as an "Open on GitHub" link column.
- **Streamlit adaptations:** the contract wanted file:line cells linked to the exact GitHub line, set in mono. A dataframe cannot link a text cell or set a per-column font, so the link is a separate column and the table uses Public Sans.

### Footer (about)
- A hairline, then two equal columns, "What it checks" and "This session", in ink-muted at 0.925rem with ink headings. The status words ("GitHub login on", "Virus check off") are ink at 600. They are never green, amber or red.

## Do's and Don'ts

### Do:
- **Do** give every warning level both its colour and its drawn shape, plus its name in words.
- **Do** keep the verdict first: the warning band comes directly under the input, and it is the only element with a shadow.
- **Do** send any text quoted from a scanned repo through `html.escape()` or a dataframe cell. It is never rendered as HTML or markdown.
- **Do** describe a clean result as "No warnings: no known red flags" and pair it with the limit ("a pattern check, not a guarantee").
- **Do** keep the header contents and the body on the same 1072-px edge.
- **Do** use tabular figures for counts, dates and times.

### Don't:
- **Don't** write "safe", "secure", "clean" or "verified", and don't make any detection-rate or accuracy claim, anywhere in the UI or the report.
- **Don't** fill a surface with yellow. Yellow is text and outline only.
- **Don't** use green or ticks for any state.
- **Don't** put a warning shape or colour in the header, footer or any chrome.
- **Don't** add severity counters, score dials or badge grids. The level and the plain sentence are the summary.
- **Don't** inset list rows or box them in cards. Rows are separated by hairlines.
