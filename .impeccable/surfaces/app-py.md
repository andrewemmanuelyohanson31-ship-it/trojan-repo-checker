---
version: 1
slug: "app-py"
primary_target: "app.py"
related_targets: []
---

## Scope

The Streamlit app screen (app.py): link input, verdict, plain summary, technical findings. Mode: Operate.

## Audience and task

Plain-first: a gamer or student checking a repo before downloading it; a developer wanting file/line detail one step deeper. Task: paste link, read verdict, know what to do next. States: empty (first visit), scanning, error (bad link / rate limit), red / amber / no-warning results, filter with zero rows.

## Direction contract

THESIS: A verdict is a weather warning: a level and one plain sentence of what to do. Refuses the category default of a dashboard of severity counters and badges.

OWN-WORLD: Civic warning service. Cool paper ground, deep navy service header band, Public Sans throughout (civic workhorse), mono only for file paths. Warning levels own their colour: red, amber, yellow, plus a neutral slate "no warnings". Each level also has its own drawn shape (filled triangle, filled diamond, outlined circle) so colour is never alone.

STORY: The visitor reads the warning level first, then the advice, then the plain "what we found" lines grouped by risk, and opens technical details only if they want file and line.

FIRST VIEWPORT: Navy header band with product name and one-line promise. Input row (link field and Scan button) directly below. After a scan, a full-width warning band in the level colour carries the shape icon, "Red warning: do not run this repo", the advice sentence, and an "issued" line (repo@ref, time, files read). Under it, grouped plain findings, then a "Technical details" section with the filterable table whose file:line cells link to GitHub.

FORM: Severe-Weather Warning, my top-ranked grounded candidate (1 of 7), chosen as IMPECCABLE’S PICK. seed:343fcc24565eb6b3. Raises kept: severity by shape not colour alone; file:line links to the exact GitHub line; one 8-px spacing grid; one body size, hierarchy by weight.

FINISH: unreviewed and undocumented is unfinished; this build ends with the finish review, the verdict, DESIGN.md, and every shipping raster carrying its provenance

## Constraints

Never render scanned repo text as markdown/HTML (table cells only; escape anything interpolated into custom HTML). Never say "safe". No accuracy claims. Local folder input only when TROJANCHECK_LOCAL=1.

## Light or dark

Scene: someone at a home desk deciding whether to trust a download, reading a notice carefully, often by monitor light in the evening. Light ground: warning colours carry their civic meaning on paper, and the navy header keeps the screen from glaring.
