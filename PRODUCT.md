# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users
Two audiences, plain language first (user confirmed 2026-12-11):
- **Non-technical people** (gamers, students) who found a GitHub repo of mods, configs or tools and want to know "is this safe to download and run?" before touching it.
- **Developers** who want the full technical findings (file, line, rule) to review a repo or their own projects.
The screen leads with a plain verdict and explanation; technical detail is one step deeper.

## Product Purpose
Paste a GitHub link and get a safety verdict before downloading anything. The repo is read through the GitHub API into memory: nothing is saved to disk and none of its code runs. Success: the visitor knows in seconds whether to stop, review, or go ahead, and why.

## Positioning
Checks a repo from its link alone, without cloning or running it, and covers attacks ordinary antivirus ignores: hidden instructions for AI coding tools (prompt injection), auto-run hooks, malicious dependencies and disguised executables in release downloads.

## Operating Context
- Runs as a desktop app (Streamlit opened in a Chrome/Edge app window via launch.py), as the `trojancheck <link>` command, and as a GitHub Action. A hosted website (Streamlit Community Cloud) is planned.
- Optional keys: GITHUB_TOKEN (rate limit, the desktop launcher supplies it from `gh`), VT_API_KEY (VirusTotal virus check).
- Scans take seconds for small repos, minutes with the VirusTotal check.

## Capabilities and Constraints
- Verdict levels: DO NOT RUN (any HIGH), REVIEW (any MEDIUM), no known red flags. Findings are HIGH / MEDIUM / LOW with file, line and message.
- Heuristic rules plus OSV.dev and VirusTotal lookups. It is not a full antivirus; "no red flags" must never read as "guaranteed safe".
- Detection rate on real malware has not been measured yet: no accuracy claims anywhere.
- Finding text can quote the scanned repo, so it must never be rendered as markdown or HTML.
- Local folder scanning only in the desktop app (TROJANCHECK_LOCAL=1), never on a hosted site.
- Stack: Streamlit (user chose to stay on it 2026-12-11); styling via custom CSS within Streamlit.
- Open decision: whether the hosted website is public or invite-only.

## Evidence on Hand
- Real scans: psf/requests (REVIEW, 0 high), anthropics/claude-code (REVIEW, 0 high), Sqooky-configs-or-Optimizationlock (REVIEW, 0 high).
- 8 automated tests (scanner + UI). No testimonials, users or benchmark numbers exist; do not invent them.

## Product Principles
1. The verdict comes first and is unambiguous; everything else supports it.
2. Plain words for everyone, technical precision one step deeper.
3. Honest about limits: never overstate safety or accuracy.
4. Never execute or render untrusted repo content.

## Accessibility & Inclusion
Severity must never rely on color alone (text label + icon). WCAG AA contrast.
