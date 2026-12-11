"""Web UI for the trojan checker. Run: streamlit run app.py  (or double-click via launch.py --install)

Works the same on this PC and hosted as a website. Local folder scanning is only allowed when the
launcher starts it (TROJANCHECK_LOCAL=1): on a public site visitors must not scan the server's disk.

Security: finding text can quote the scanned repo. It only ever goes into st.dataframe cells or through
html.escape(); it is never rendered as markdown or raw HTML.
"""
import html
import os
import re
import time
from datetime import datetime, timezone

import streamlit as st

import trojan_check as tc

LOCAL = os.environ.get("TROJANCHECK_LOCAL") == "1"

# Warning levels: each owns a colour AND a drawn shape, so colour is never the only signal.
LEVELS = {
    "HIGH": {"name": "Red", "fg": "#b42318", "shape": '<path d="M12 2.5 22.5 21h-21z" fill="currentColor"/>'},
    "MEDIUM": {"name": "Amber", "fg": "#b54708", "shape": '<path d="M12 1.5 22.5 12 12 22.5 1.5 12z" fill="currentColor"/>'},
    "LOW": {"name": "Yellow", "fg": "#8a6100",
            "shape": '<circle cx="12" cy="12" r="8.5" fill="none" stroke="currentColor" stroke-width="3"/>'},
}

# Plain-language groups for the "what we found" list, checked in order against each finding's message.
GROUPS = [
    ("Flagged by antivirus engines", r"VIRUS|antivirus"),
    ("Risky or malicious dependencies", r"MALICIOUS package|vulnerabilit|installs from a URL"),
    ("Behaves like malware: stealing data, remote control or mining",
     r"stealer|webhook|Telegram|reverse shell|miner|Defender|persistence"),
    ("Hidden instructions for AI coding tools",
     r"\bAI\b|prompt-injection|Unicode tag|MCP server|Claude Code"),
    ("Runs commands on your computer automatically",
     r"runs on install|auto-runs|setup\.py|devcontainer|auto-approve|install time"),
    ("Downloads and runs things from the internet", r"download-and-run|file-host|raw IP"),
    ("Hidden or disguised code",
     r"obfuscat|decoded data|base64|very long line|bidi|zero-width|off-screen|encoded PowerShell"),
    ("Program files or disguised files", r"executable|program in release|double extension|symlink"),
    ("Leaked passwords or API keys", r"secret|\.env file"),
    ("Workflow and configuration risks", r"workflow|submodule|fork"),
]
OTHER = "Other things to check"


def icon(level, size=20):
    return (f'<svg class="lvl" width="{size}" height="{size}" viewBox="0 0 24 24" aria-hidden="true" '
            f'style="color:{LEVELS[level]["fg"]}">{LEVELS[level]["shape"]}</svg>')


def group_of(msg):
    return next((name for name, rx in GROUPS if re.search(rx, msg, re.I)), OTHER)


def github_link(info, file, line):
    if not info or file.startswith("("):
        return None
    return f"https://github.com/{info['full_name']}/blob/{info['sha']}/{file}" + (f"#L{line}" if line else "")


st.set_page_config(page_title="Repo Trojan Checker", page_icon=":material/shield:", layout="wide",
                   initial_sidebar_state="collapsed")

st.markdown("""<style>
:root { --ink:#15202d; --ink-2:#4a5a6c; --navy:#13293f; --paper:#f3f5f8; --rule:#c9d2dd;
        --red:#b42318; --amber:#f79009; --none:#dfe5ec; }
[data-testid="stHeader"] { display: none; }
[data-testid="stMain"] { overflow-x: clip; }
[data-testid="InputInstructions"] { display: none; }
[data-testid="stSidebar"], [data-testid="stSidebarCollapsedControl"] { display: none; }
[data-testid="stMainBlockContainer"] { max-width: 1072px; padding: 0 16px 64px !important; }
[data-testid="stAppViewContainer"], [data-testid="stMain"] { padding-top: 0 !important; }
::selection { background: #1b3a5c; color: #fff; }
* { scrollbar-color: #9aa8b8 transparent; }
:focus-visible { outline: 3px solid #1d4f91; outline-offset: 2px; }
.mast { margin: 0 calc(50% - 50vw) 32px; background: var(--navy); color: #fff; }
.mast-in { max-width: 1072px; margin: 0 auto; padding: 24px 16px 24px; display: flex; align-items: center; gap: 16px; }
.mast-mark { width: 40px; height: 40px; flex: none; }
.mast h1 { font-size: 1.5rem; font-weight: 700; margin: 0; padding: 0; color: #fff; letter-spacing: -0.01em; }
.mast p { margin: 0; color: #c3d1e0; font-size: 0.95rem; max-width: 62ch; text-wrap: pretty; }
.warn { border-radius: 4px; padding: 24px; display: grid; grid-template-columns: 56px 1fr; gap: 16px;
        margin: 8px 0 32px; box-shadow: 0 2px 8px rgba(19,41,63,.10); }
.warn.HIGH { background: var(--red); color: #fff; }
.warn.MEDIUM { background: var(--amber); color: #1f1300; }
.warn.NONE { background: var(--none); color: var(--ink); }
.warn .badge { width: 56px; height: 56px; }
.warn h2 { font-size: 1.75rem; line-height: 1.2; font-weight: 700; margin: 0 0 8px; padding: 0; color: inherit; letter-spacing: -0.015em; }
.warn .advice { font-size: 1.05rem; line-height: 1.5; margin: 0 0 16px; max-width: 68ch; }
.warn .issued { font-size: 0.875rem; margin: 0; opacity: .92; font-variant-numeric: tabular-nums; overflow-wrap: anywhere; }
.warn .issued b { font-weight: 600; }
.warn .youth { margin: 8px 0 0; font-size: 0.875rem; font-weight: 600; }
h3.sec { font-size: 1.125rem; font-weight: 700; margin: 24px 0 8px; padding: 0; }
.found { list-style: none; margin: 0 0 8px; padding: 0; border-top: 1px solid var(--rule); }
.found li { margin: 0; display: grid; grid-template-columns: 24px 88px 1fr auto; gap: 8px; align-items: center;
            padding: 12px 0; border-bottom: 1px solid var(--rule); }
.found .lvl-name { font-weight: 600; font-size: 0.875rem; }
.found .what { font-weight: 500; }
.found .n { color: var(--ink-2); font-variant-numeric: tabular-nums; font-size: 0.875rem; white-space: nowrap; }
.note { color: var(--ink-2); font-size: 0.9rem; margin: 8px 0 8px; }
.about { display: grid; grid-template-columns: 1fr 1fr; gap: 32px; margin-top: 48px; padding-top: 24px;
         border-top: 1px solid var(--rule); color: var(--ink-2); font-size: 0.925rem; }
.about h4 { color: var(--ink); font-size: 0.95rem; font-weight: 700; margin: 0 0 8px; padding: 0; }
.about ul { margin: 0; padding-left: 18px; }
.about li { margin: 4px 0; }
.ok, .off { color: var(--ink); font-weight: 600; }
.levels { display: grid; grid-template-columns: repeat(3, 1fr); gap: 24px; margin: 0 0 8px; padding-top: 16px;
          border-top: 1px solid var(--rule); }
.levels h4 { display: flex; align-items: center; gap: 8px; font-size: 1rem; font-weight: 700; margin: 0 0 4px; padding: 0; }
.levels .means { margin: 0 0 8px; color: var(--ink); font-size: 1rem; }
.levels h4 svg { margin-right: 8px; vertical-align: -3px; }
.levels ul { margin: 0; padding-left: 18px; color: var(--ink-2); font-size: 0.875rem; }
.levels li { margin: 4px 0; }
@media (max-width: 640px) {
  .mast-in { align-items: flex-start; padding: 16px; gap: 12px; } .mast-mark { width: 32px; height: 32px; margin-top: 2px; }
  .mast h1 { font-size: 1.25rem; } .mast p { font-size: 0.875rem; }
  .warn { grid-template-columns: 1fr; padding: 16px; gap: 8px; } .warn .badge { width: 40px; height: 40px; }
  .warn h2 { font-size: 1.375rem; }
  .found li { grid-template-columns: 20px 56px minmax(0, 1fr) auto; }
  .about, .levels { grid-template-columns: 1fr; }
}
</style>"""
    # Same call as the masthead: a separate element would add a row gap above the band.
    '<header class="mast"><div class="mast-in">'
    '<svg class="mast-mark" viewBox="0 0 40 40" aria-hidden="true"><path d="M20 3 34 8v11c0 9-6 15.5-14 18'
    '-8-2.5-14-9-14-18V8z" fill="none" stroke="#fff" stroke-width="2.5" stroke-linejoin="round"/>'
    '<path d="M20 13v14" stroke="#fff" stroke-width="2.5" stroke-linecap="round"/></svg>'
    '<div><h1>Repo Trojan Checker</h1>'
    '<p>Check a GitHub repo before you download it. It is read straight from GitHub: nothing is saved '
    'to your computer and none of its code runs.</p></div></div></header>',
    unsafe_allow_html=True)

with st.form("scan", border=False):
    hint = "https://github.com/owner/repo" + (" or a folder on this PC" if LOCAL else "")
    c1, c2 = st.columns([5, 1], vertical_alignment="bottom")
    target = c1.text_input("GitHub link", placeholder=hint).strip()
    go = c2.form_submit_button("Check repo", type="primary", width="stretch")

if go and not target:
    st.error("Paste a GitHub link first, for example https://github.com/psf/requests")
elif go:
    with st.spinner("Reading the repo from GitHub. Big repos and the virus check can take a few minutes."):
        try:
            st.session_state.result = (target, *tc.scan(target, allow_local=LOCAL), time.time())
        except SystemExit as e:  # the scanner reports bad links / GitHub errors this way
            st.session_state.pop("result", None)
            st.error(str(e.code))
        except Exception as e:  # noqa: BLE001 - show it instead of a stack trace
            st.session_state.pop("result", None)
            st.error(f"The check could not finish: {e}. Try again in a minute.")

if "result" in st.session_state:
    target, findings, collected, counts, checked_at = st.session_state.result
    info = collected.get("info")
    worst = "HIGH" if counts["HIGH"] else "MEDIUM" if counts["MEDIUM"] else "NONE"

    if worst == "HIGH":
        head = "Red warning: do not run this repo"
        advice = (f"We found {counts['HIGH']} high-risk problem{'s' if counts['HIGH'] != 1 else ''}. Don't download, "
                  "install or open it with an AI coding tool until you have read them below.")
    elif worst == "MEDIUM":
        head = "Amber warning: review before running"
        advice = (f"Nothing clearly malicious, but {counts['MEDIUM']} thing{'s' if counts['MEDIUM'] != 1 else ''} "
                  "need a look before you install it, run it or open it with an AI coding tool.")
    else:
        head = "No warnings: no known red flags"
        advice = ("Nothing obvious was found. This is a pattern check, not a guarantee, so still only run code "
                  "from people you trust.")
    badge = ('<svg class="badge" viewBox="0 0 24 24" aria-hidden="true">'
             + (LEVELS[worst]["shape"].replace("currentColor", "#fff" if worst == "HIGH" else "#1f1300")
                if worst != "NONE" else
                '<circle cx="12" cy="12" r="9" fill="none" stroke="#4a5a6c" stroke-width="2.5"/>'
                '<path d="M12 11v6M12 7.5v.5" stroke="#4a5a6c" stroke-width="2.5" stroke-linecap="round"/>')
             + "</svg>")

    when = datetime.fromtimestamp(checked_at).strftime("%H:%M")
    if info:
        parts = [f"<b>{html.escape(info['full_name'])}</b> @ {html.escape(info['ref'])}",
                 f"{info.get('stargazers_count', 0):,} stars",
                 f"created {html.escape((info.get('created_at') or '?')[:10])}",
                 f"last push {html.escape((info.get('pushed_at') or '?')[:10])}"]
        if collected.get("files"):
            parts.append(f"{collected['files']:,} file{'s' if collected['files'] != 1 else ''} read")
    else:
        parts = [f"<b>{html.escape(target)}</b>"]
    issued = " · ".join(parts + [f"checked {when}"])
    youth = ""
    if info and info.get("created_at"):
        age_days = (datetime.now(timezone.utc)
                    - datetime.fromisoformat(info["created_at"].replace("Z", "+00:00"))).days
        if age_days < 90 and info.get("stargazers_count", 0) < 50:
            youth = ('<p class="youth">This repo is under 3 months old with few stars. New repos with few '
                     'stars are a common sign of a fake.</p>')

    st.markdown(f'<section class="warn {worst}" role="status"><div>{badge}</div><div>'
                f'<h2>{head}</h2><p class="advice">{advice}</p><p class="issued">{issued}</p>{youth}'
                '</div></section>', unsafe_allow_html=True)

    # Plain summary: red and amber findings grouped into everyday words.
    serious = [f for f in findings if f[0] in ("HIGH", "MEDIUM")]
    if serious:
        groups = {}
        for sev, _, _, msg in serious:
            key = (sev, group_of(msg))
            groups[key] = groups.get(key, 0) + 1
        rows = "".join(
            f'<li>{icon(sev)}<span class="lvl-name" style="color:{LEVELS[sev]["fg"]}">{LEVELS[sev]["name"]}</span>'
            f'<span class="what">{html.escape(name)}</span><span class="n">{n} finding{"s" if n != 1 else ""}</span></li>'
            for (sev, name), n in sorted(groups.items(), key=lambda kv: (kv[0][0] != "HIGH", -kv[1])))
        st.markdown(f'<h3 class="sec">What we found</h3><ul class="found">{rows}</ul>', unsafe_allow_html=True)
    if counts["LOW"]:
        st.markdown(f'<p class="note">Plus {counts["LOW"]} minor note{"s" if counts["LOW"] != 1 else ""} (yellow), '
                    'listed in the technical details.</p>', unsafe_allow_html=True)

    if findings:
        st.markdown('<h3 class="sec">Technical details</h3>', unsafe_allow_html=True)
        names = {LEVELS[s]["name"]: s for s in LEVELS}
        picked = st.pills("Filter by level", list(names), selection_mode="multi", default=list(names))
        shown = [f for f in findings if LEVELS[f[0]]["name"] in (picked or [])]
        if shown:
            # A table, not markdown: finding text can quote the scanned repo, so it must never be rendered.
            st.dataframe(
                [{"Level": LEVELS[s]["name"], "Location": f + (f":{line}" if line else ""), "Finding": msg,
                  **({"Source": github_link(info, f, line) or ""} if info else {})}
                 for s, f, line, msg in shown],
                hide_index=True, width="stretch",
                column_config={
                    "Level": st.column_config.TextColumn(width="small"),
                    "Location": st.column_config.TextColumn(width="large"),
                    "Finding": st.column_config.TextColumn(width="large"),
                    "Source": st.column_config.LinkColumn("Source", display_text="Open on GitHub", width="medium"),
                })
        else:
            st.caption("No findings at the selected levels. Pick a level above to show them.")
        st.download_button("Download report (.txt)", file_name="trojan-check-report.txt",
                           data=f"Scan of {target}\n{counts['HIGH']} high, {counts['MEDIUM']} medium, "
                                f"{counts['LOW']} low\nVERDICT: {tc.verdict_for(counts)}\n\n"
                                + "\n".join(f"[{s}] {f}{':' + str(line) if line else ''}  {msg}"
                                            for s, f, line, msg in findings))

# What each level means and which issues land there. Keep in step with the severities in trojan_check.py.
LEVEL_GUIDE = [
    ("HIGH", "do not run it", "Strong signs of malware, or code that runs by itself the moment you install or open it.", [
        "A file that antivirus engines flag as a virus",
        "A dependency known to be a malicious package",
        "Stealing passwords or crypto wallets, remote control (reverse shell), crypto mining, "
        "sending data to Discord or Telegram",
        "Downloading and running code from the internet, encoded PowerShell, running hidden decoded code",
        "Invisible text that AI coding tools read but you can't see, or risky commands in AI tool hooks",
        "Programs in disguise, like invoice.pdf.exe or a Windows program under a different file type",
        "Code that runs on install or when you open the folder (setup.py, VS Code auto-run tasks)",
    ]),
    ("MEDIUM", "review before running", "Could be harmless, could be hiding something. Read these before you run it.", [
        "Leaked passwords or API keys, or a committed .env file",
        "Scripts (.bat, .ps1, .sh) and programs in release downloads",
        "Dependencies with known security holes, or installed straight from a URL",
        "Install scripts, or AI tool settings that auto-approve commands",
        "Phrases aimed at AI tools, hidden characters, text pushed off-screen, long encoded blobs",
        "Turning off Windows Defender, or making itself start with Windows",
        "Risky GitHub workflows, and links that can point outside the repo",
        "Red-level patterns that appear only in docs or tests, where they don't run by themselves",
    ]),
    ("LOW", "good to know", "Rarely a problem on its own and doesn't change the verdict, but worth a glance.", [
        "Links to raw IP addresses or file-sharing sites",
        "Instruction files for AI coding tools: read them yourself before letting an AI follow them",
        "Parts the check couldn't fully cover: big files, submodules, files not virus-checked, very big repos",
        "The repo is a fork, so check the original instead",
        "Setup commands in a dev container",
    ]),
]
st.markdown(
    '<h3 class="sec">What the levels mean</h3><section class="levels">'
    + "".join(
        f'<div><h4>{icon(lvl)}<span style="color:{LEVELS[lvl]["fg"]}">{LEVELS[lvl]["name"]}</span>: {head}</h4>'
        f'<p class="means">{means}</p><ul>' + "".join(f"<li>{html.escape(t)}</li>" for t in items) + "</ul></div>"
        for lvl, head, means, items in LEVEL_GUIDE)
    + '</section><p class="note">No warnings means no red or amber findings. Yellow notes can still be listed.</p>',
    unsafe_allow_html=True)

gh, vt = bool(os.environ.get("GITHUB_TOKEN")), bool(os.environ.get("VT_API_KEY"))
st.markdown(
    '<footer class="about"><div><h4>What it checks</h4><ul>'
    '<li>Trojans: code that runs on install, hidden payloads, password stealers, miners, remote control</li>'
    '<li>Programs disguised as other files, in the repo and its release downloads</li>'
    '<li>Hidden instructions aimed at AI coding tools</li>'
    '<li>Dependencies known to be malicious or vulnerable (OSV.dev)</li>'
    '<li>Leaked passwords and keys, risky GitHub workflows</li></ul></div>'
    '<div><h4>This session</h4><ul>'
    + (f'<li><span class="ok">GitHub login on</span>: plenty of checks per hour</li>' if gh else
       '<li><span class="off">No GitHub login</span>: about 30 checks per hour</li>')
    + (f'<li><span class="ok">Virus check on</span> (VirusTotal)</li>' if vt else
       '<li><span class="off">Virus check off</span>: needs a free VirusTotal key</li>')
    + '<li>A pattern check, not a full antivirus. "No warnings" means nothing obvious was found, '
      'not that the repo is free of malware.</li></ul></div></footer>',
    unsafe_allow_html=True)

if os.environ.get("TROJANCHECK_LAUNCHER") == "1" and st.button("Quit app", type="tertiary"):
    st.write("Closed. You can close this window.")
    os._exit(0)
