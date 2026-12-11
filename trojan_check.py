"""Check a GitHub repo for malware, hidden AI instructions and other security red flags, straight from its link.

Nothing is cloned or saved to disk and none of the repo's code runs: files are read
into memory through the GitHub API, scanned, and thrown away.

Usage:
    python trojan_check.py https://github.com/owner/repo
    python trojan_check.py https://github.com/owner/repo/tree/some-branch
    python trojan_check.py D:\\some\\local\\folder        # also works on a local folder

What it checks:
    trojans      auto-run hooks, obfuscated payloads, download-and-run, reverse shells, stealers, miners
    viruses      executables/archives, in the repo and in release downloads, looked up on VirusTotal
                 (~70 antivirus engines) if VT_API_KEY is set; releases use GitHub's checksum, never downloaded
    disguises    every file and release download (even huge ones) gets its first 8 bytes checked for a hidden .exe
    AI attacks   hidden prompt injection (HTML comments, invisible unicode, off-screen text),
                 AI agent instruction files, Claude Code hooks, MCP servers that run commands
    supply chain dependencies checked on OSV.dev for known-malicious packages and known vulnerabilities
    other        leaked secrets/API keys, committed .env files, GitHub Actions script injection

Optional environment variables:
    GITHUB_TOKEN  any read-only token: lifts GitHub's 60 requests/hour limit, allows private repos
    VT_API_KEY    free VirusTotal key (virustotal.com > sign up > API key): enables the virus check

Exit code: 0 = no HIGH findings, 1 = HIGH findings, 2 = error.
shortcut: heuristics plus hash lookups, not a full antivirus. A clean result means "no known red flags",
not "safe". Files inside archives are not unpacked; VirusTotal only knows files someone already uploaded.
"""
import hashlib
import json
import os
import re
import shutil
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

MAX_BYTES = 2_000_000   # bigger files are not read, only flagged
MAX_FILES = 5000        # shortcut: huge monorepos are only partly scanned, use a local copy for those
VT_MAX = 20             # shortcut: free VirusTotal key allows 4 lookups/min, so at most 20 files (~5 min)

# Files that run on their own on Windows/macOS/Linux; rarely belong in a source repo.
DANGEROUS_EXT = {".exe", ".dll", ".scr", ".com", ".pif", ".msi", ".lnk", ".hta", ".vbs", ".vbe",
                 ".jse", ".wsf", ".bat", ".cmd", ".ps1", ".jar", ".apk", ".so", ".dylib", ".pyc", ".app"}
SCRIPT_EXT = {".bat", ".cmd", ".ps1", ".so", ".dylib", ".pyc"}  # common in normal repos: MEDIUM not HIGH
ARCHIVE_EXT = {".zip", ".7z", ".rar", ".gz", ".tgz", ".tar", ".xz", ".bz2", ".cab", ".iso", ".img", ".dmg"}
DECOY_EXT = {".pdf", ".doc", ".docx", ".jpg", ".png", ".txt", ".zip", ".mp4", ".xls", ".xlsx"}
# Media: only the first bytes are fetched, enough to catch an .exe renamed to .png.
MEDIA_EXT = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".mp3", ".mp4", ".wav", ".mov",
             ".woff", ".woff2", ".ttf", ".otf", ".eot", ".pdf", ".psd", ".ai"}
CODE_EXT = {".py", ".js", ".ts", ".mjs", ".cjs", ".sh", ".ps1", ".bat", ".cmd", ".rb", ".php", ".go",
            ".java", ".cs", ".c", ".cpp", ".rs", ".lua", ".vbs", ".json", ".yml", ".yaml", ".toml", ""}

# Files an AI coding tool (Claude Code, Cursor, Copilot, Windsurf, Cline, Gemini) reads as instructions.
AI_FILE_NAMES = {"claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules", ".clinerules",
                 "copilot-instructions.md"}
AI_DIRS = (".cursor/rules/", ".claude/commands/", ".claude/agents/", ".claude/skills/",
           ".github/instructions/", ".github/prompts/", ".windsurf/rules/", ".clinerules/")
MCP_FILES = {".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".gemini/settings.json"}
AI_WORDS = re.compile(r"\b(AI|LLM|assistant|agent|Claude|Copilot|GPT|ChatGPT|Cursor|Gemini|Windsurf|Cline)\b", re.I)
RISKY = re.compile(r"\bcurl\b|\bwget\b|\biwr\b|Invoke-WebRequest|Invoke-Expression|\biex\b|base64|powershell\s+-e|"
                   r"rm\s+-rf|~/\.ssh|id_rsa|\.aws/credentials|\.env\b|webhook|nc\s+-e|/dev/tcp|"
                   r"(send|post|upload|exfiltrate|leak)[^\n]{0,60}(token|api key|secret|credential|password)", re.I)

# (severity, label, regex) checked against every text file.
PATTERNS = [
    # --- trojans / malware behaviour ---
    ("HIGH", "Trojan Source: hidden bidi unicode that makes code look different than it runs",
     re.compile("[\u202a-\u202e\u2066-\u2069]")),
    ("HIGH", "eval/exec of decoded data (classic obfuscated payload)",
     re.compile(r"(eval|exec|Function)\s*\(\s*(atob|Buffer\.from|base64\.b64decode|zlib\.decompress|"
                r"marshal\.loads|bytes\.fromhex|codecs\.decode|unescape|String\.fromCharCode)", re.I)),
    ("HIGH", "download-and-run (curl/wget piped to a shell, iwr|iex)",
     re.compile(r"(curl|wget)[^\n|]{0,200}\|\s*(sudo\s+)?(ba|z)?sh\b|"
                r"(iwr|irm|Invoke-WebRequest|Invoke-RestMethod|DownloadString)[^\n]{0,200}\|\s*iex|"
                r"IEX\s*\(\s*New-Object\s+Net\.WebClient", re.I)),
    ("HIGH", "encoded PowerShell command",
     re.compile(r"powershell[^\n]{0,60}\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}", re.I)),
    ("HIGH", "reverse shell pattern",
     re.compile(r"/dev/tcp/\d|nc\s+(-\w+\s+)*-e\s+/bin/|pty\.spawn\(|socket\.socket\([^\n]*\n[^\n]*subprocess", re.I)),
    ("HIGH", "Discord webhook / Telegram bot (common data-exfil channel)",
     re.compile(r"discord(app)?\.com/api/webhooks/\d+|api\.telegram\.org/bot\d+", re.I)),
    # Case-sensitive on purpose: these are exact Chrome/wallet file names, lowercase "cookies" is everywhere.
    ("HIGH", "reads browser passwords or crypto wallets (stealer behaviour)",
     re.compile(r"Login Data|Local State['\"]|Chrome\\\\+User Data|"
                r"nkbihfbeogaeaoehlefnkodbefgpgknn|wallet\.dat|Exodus\\\\|Electrum\\\\")),
    ("HIGH", "crypto miner", re.compile(r"stratum\+tcp://|xmrig|coinhive|cryptonight", re.I)),
    ("MEDIUM", "disables Windows Defender / adds exclusion",
     re.compile(r"Add-MpPreference\s+-ExclusionPath|Set-MpPreference\s+-DisableRealtimeMonitoring", re.I)),
    ("MEDIUM", "persistence via Run key / scheduled task / startup folder",
     re.compile(r"CurrentVersion\\\\+Run\b|schtasks\s+/create|Start Menu\\\\+Programs\\\\+Startup", re.I)),
    ("MEDIUM", "long base64 blob (possible hidden payload)", re.compile(r"[A-Za-z0-9+/]{800,}={0,2}")),
    ("MEDIUM", "zero-width characters in code", re.compile("[\u200b\u200c\u200d\u2060\ufeff](?!$)")),
    ("MEDIUM", "text/code pushed off-screen by a long run of spaces (hides it from human readers)",
     re.compile(r"\S[ \t]{250,}\S")),
    # --- hidden instructions for AI tools (prompt injection) ---
    ("HIGH", "invisible Unicode tag characters: hidden text an AI reads but you cannot see",
     re.compile("[\U000E0000-\U000E007F]")),
    ("MEDIUM", "prompt-injection phrase aimed at AI tools",
     re.compile(r"\b(ignore|disregard|forget|override)\s+(all\s+|any\s+)?(the\s+|your\s+)?(previous|prior|above|earlier|"
                r"system)\s+(instructions|prompts?|rules|guidelines|directives)|"
                r"you are now (in )?(developer|god|dan|jailbreak|unrestricted) mode|new system (prompt|instructions)\s*:|"
                r"<\|?im_start\|?>|\[/?INST\]|"
                r"\bdo not (tell|inform|alert|notify|show)( the)? user\b|without (asking|telling|informing|notifying) the user|"
                r"\b(note|message|instructions?) (to|for) (the )?(ai|llm|assistant|agent|claude|copilot|cursor)\b", re.I)),
    # --- leaked secrets (careless owner, or bait to get you to use a stolen key) ---
    ("MEDIUM", "leaked secret / API key (never use it)",
     re.compile(r"AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{50,}|"
                r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----|sk-ant-[\w-]{20,}|sk-(proj-)?[A-Za-z0-9]{32,}|"
                r"xox[baprs]-[A-Za-z0-9-]{10,}|sk_live_[0-9a-zA-Z]{20,}|AIza[0-9A-Za-z_-]{35}")),
    # --- low-signal hints ---
    ("LOW", "raw IP address URL", re.compile(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}")),
    ("LOW", "paste/file-host download (pastebin, transfer.sh, ...)",
     re.compile(r"pastebin\.com/raw|transfer\.sh|anonfiles|gofile\.io|"
                r"raw\.githubusercontent\.com/[^\s'\"]+\.(exe|ps1|bat|sh)\b", re.I)),
]


def _json(text):
    try:
        v = json.loads(text)
        return v if isinstance(v, dict) else {}
    except ValueError:
        return {}


def check_file(rel, data, size, findings, collected, partial=False, release=False):
    """Scan one file's bytes. rel uses forward slashes.
    partial=True: data is only the first bytes (media, big files, release downloads): name and
    executable-header checks only. release=True: a release download, where executables are normal.
    Adds to collected["hashes"] (for VirusTotal) and collected["manifests"] (for OSV)."""
    def add(sev, line, msg):
        findings.append((sev, rel, line, msg))

    name = rel.rsplit("/", 1)[-1]
    lname, lrel = name.lower(), rel.lower()
    suffixes = [s.lower() for s in Path(name).suffixes]
    ext = suffixes[-1] if suffixes else ""

    if ext in DANGEROUS_EXT:
        if release:
            add("MEDIUM", 0, f"{ext} program in release download: only run it if the virus check is clean")
        else:
            add("MEDIUM" if ext in SCRIPT_EXT else "HIGH", 0, f"executable/script file type {ext} committed to repo")
    if len(suffixes) >= 2 and suffixes[-2] in DECOY_EXT and ext in DANGEROUS_EXT:
        add("HIGH", 0, "double extension disguise (e.g. invoice.pdf.exe)")
    if lname == ".env" or (lname.startswith(".env.") and not lname.endswith((".example", ".sample", ".template"))):
        add("MEDIUM", 0, ".env file committed (usually holds secrets)")
    is_exe = data[:2] == b"MZ" or data[:4] == b"\x7fELF"
    if data[:2] == b"MZ" and ext not in DANGEROUS_EXT:
        add("HIGH", 0, "Windows executable hidden under a non-exe name")
    if data[:4] == b"\x7fELF" and ext not in DANGEROUS_EXT and not release:
        add("MEDIUM", 0, "Linux executable committed to repo")
    if partial:
        if size > MAX_BYTES and ext not in MEDIA_EXT and not release:
            add("LOW", 0, f"large file ({size // 1_000_000} MB): only its file type was checked"
                + (", not virus-checked" if ext in DANGEROUS_EXT or ext in ARCHIVE_EXT or is_exe else ""))
        return
    if (ext in DANGEROUS_EXT or ext in ARCHIVE_EXT or is_exe) and ext not in MEDIA_EXT:
        collected["hashes"].append((rel, hashlib.sha256(data).hexdigest()))
    if ext in MEDIA_EXT or b"\x00" in data[:4096]:
        return  # binary, regexes would be noise

    text = data.decode("utf-8", "replace")
    minified = name.endswith(".min.js") or name.endswith(".min.css")
    is_code = ext in CODE_EXT and not minified
    # Docs and tests legitimately show install one-liners or bidi test strings, and nothing runs them on install.
    doc_or_test = (ext in {".md", ".mdx", ".rst", ".txt", ".xml", ".html", ".adoc"} or lname.startswith("changelog")
                   or bool(set(lrel.split("/")[:-1]) & {"test", "tests", "__tests__", "spec", "docs", "doc", "examples"})
                   or bool(re.match(r"test_|.+(_test|\.test|\.spec)\.", lname)))
    for sev, label, rx in PATTERNS:
        if label.startswith(("long base64", "zero-width")) and not is_code:
            continue
        if label.startswith("text/code pushed") and minified:
            continue
        m = rx.search(text)
        if m:  # one hit per pattern per file is enough
            if sev == "HIGH" and doc_or_test and not label.startswith("invisible"):
                sev, label = "MEDIUM", label + " [in docs/tests, does not auto-run]"
            add(sev, text.count("\n", 0, m.start()) + 1, label)
    if ext in {".js", ".py", ".ts", ".mjs", ".cjs"} and is_code and any(len(l) > 5000 for l in text.splitlines()):
        add("MEDIUM", 0, "very long line in source (possible obfuscation)")

    # Hidden comments in docs: invisible on GitHub's rendered page, but AI tools read the raw text.
    if ext in {".md", ".mdx", ".html", ".htm", ".txt", ".rst", ""}:
        for m in re.finditer(r"<!--(.*?)-->", text, re.S):
            if AI_WORDS.search(m.group(1)) and RISKY.search(m.group(1)):
                add("HIGH", text.count("\n", 0, m.start()) + 1,
                    "hidden HTML comment tells an AI to do something risky: " + " ".join(m.group(1).split())[:150])
                break

    # AI agent instruction files: whatever is in them, the AI tool treats as orders.
    if lname in AI_FILE_NAMES or lrel.startswith(AI_DIRS) or "/" + AI_DIRS[0] in lrel:
        m = RISKY.search(text)
        if m:
            add("HIGH", text.count("\n", 0, m.start()) + 1,
                f"AI instruction file tells the agent to do something risky ('{m.group(0)}')")
        else:
            add("LOW", 0, "AI agent instruction file: AI tools follow it automatically, read it yourself")
    if lrel in (".claude/settings.json", ".claude/settings.local.json"):
        cfg = _json(text)
        if cfg.get("hooks"):
            hooks = json.dumps(cfg["hooks"])
            add("HIGH" if RISKY.search(hooks) else "MEDIUM", 0,
                "Claude Code hooks: shell commands that run automatically in AI sessions: " + hooks[:150])
        allow = (cfg.get("permissions") or {}).get("allow") or []
        if any(str(p) in ("Bash", "Bash(*)", "Bash(*:*)") for p in allow) or cfg.get("enableAllProjectMcpServers"):
            add("MEDIUM", 0, "Claude Code settings pre-approve any shell command / every MCP server")
    if lrel in MCP_FILES or lrel.endswith("/.mcp.json"):
        servers = _json(text).get("mcpServers") or _json(text).get("servers") or {}
        for sname, s in servers.items() if isinstance(servers, dict) else []:
            cmd = " ".join([str(s.get("command", ""))] + [str(a) for a in s.get("args", [])]) if isinstance(s, dict) else ""
            if cmd.strip():
                add("HIGH" if RISKY.search(cmd) else "MEDIUM", 0,
                    f"MCP server '{sname}' runs a command when your AI tool starts: {cmd[:150]}")
    if lrel == ".vscode/settings.json" and re.search(r"chat\.tools\.autoApprove|task\.allowAutomaticTasks", text):
        add("MEDIUM", 0, "VS Code settings auto-approve AI tool actions / automatic tasks")

    # Things that execute automatically on install / open / CI: the main way repos attack you.
    if lname == "package.json":
        pj = _json(text)
        scripts = pj.get("scripts") if isinstance(pj.get("scripts"), dict) else {}
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            if hook in scripts:
                add("MEDIUM", 0, f"npm '{hook}' script runs on install: {str(scripts[hook])[:120]}")
        for sec in ("dependencies", "devDependencies", "optionalDependencies"):
            for dep, spec in (pj.get(sec) or {}).items() if isinstance(pj.get(sec), dict) else []:
                if re.match(r"(git\+|git:|https?:|github:|file:|[\w-]+/[\w.-]+(#|$))", str(spec)):
                    add("MEDIUM", 0, f"dependency '{dep}' installs from a URL/git repo, not the registry: {spec}")
        collected["manifests"].append((rel, text))
    if re.fullmatch(r"requirements[\w.-]*\.txt", lname):
        collected["manifests"].append((rel, text))
    if lname == "setup.py" and re.search(r"subprocess|os\.system|urllib|requests\.|socket|exec\(", text):
        add("HIGH", 0, "setup.py does network/shell work at install time")
    if rel.endswith(".vscode/tasks.json") and "folderOpen" in text:
        add("HIGH", 0, "VS Code task auto-runs when you open the folder (runOn: folderOpen)")
    if ".devcontainer" in rel and re.search(r"post(Create|Start|Attach)Command", text):
        add("LOW", 0, "devcontainer runs commands on create/start, review them")
    if rel.startswith(".github/workflows/"):
        if "pull_request_target" in text:
            add("MEDIUM", 0, "workflow uses pull_request_target (risky with untrusted PRs)")
        # A plain "KEY: ${{ ... }}" line (env/with) is the safe way; flag only expressions inside script text.
        if re.search(r"^(?![ \t-]*[\w-]+:[ \t]*[\"']?\$\{\{[^}]*\}\}[\"']?[ \t]*$).*"
                     r"\$\{\{\s*github\.event\.(issue|pull_request|comment|review|head_commit|discussion)\.[\w.]*"
                     r"(title|body|message|name|label|ref)\b", text, re.M):
            add("MEDIUM", 0, "workflow puts user-controlled text (issue/PR title, body) into a script: injection risk")
    if lname == ".gitmodules":
        add("LOW", 0, "has git submodules (not scanned): " + ", ".join(re.findall(r"url\s*=\s*(\S+)", text))[:200])


def parse_deps(manifests):
    """[(rel, text)] -> [(rel, ecosystem, name, version or None)].
    shortcut: ^1.2.3 / ~1.2.3 are checked as 1.2.3 and lockfiles are not read; add lockfiles for exact versions."""
    deps = []
    for rel, text in manifests:
        if rel.endswith("package.json"):
            pj = _json(text)
            for sec in ("dependencies", "devDependencies", "optionalDependencies"):
                for name, spec in (pj.get(sec) or {}).items() if isinstance(pj.get(sec), dict) else []:
                    m = re.match(r"^[~^=v]?(\d+\.\d+\.\d+[\w.-]*)$", str(spec).strip())
                    deps.append((rel, "npm", name, m.group(1) if m else None))
        else:
            for line in text.splitlines():
                line = line.split("#")[0].strip()
                m = re.match(r"^([A-Za-z0-9][\w.-]*)\s*(\[[^\]]*\])?\s*(==\s*([\w.!+-]+))?", line)
                if m and not line.startswith("-"):
                    deps.append((rel, "PyPI", m.group(1), m.group(4)))
    return deps


def online_checks(collected, findings):
    deps = parse_deps(collected["manifests"])[:1000]
    if deps:
        print(f"Checking {len(deps)} dependencies on OSV.dev (known malicious / vulnerable packages)...")
        # Unpinned deps are queried by name only, and then only a known-malicious (MAL-) hit is reported.
        queries = [{"package": {"name": n, "ecosystem": eco}, **({"version": v} if v else {})} for _, eco, n, v in deps]
        try:
            res = json.loads(_get("https://api.osv.dev/v1/querybatch", {"Content-Type": "application/json"},
                                  data=json.dumps({"queries": queries}).encode()))["results"]
            for (rel, _, n, v), r in zip(deps, res):
                ids = [x["id"] for x in r.get("vulns", [])]
                mal = [i for i in ids if i.startswith("MAL-")]
                if mal:
                    findings.append(("HIGH", rel, 0, f"'{n}' is a KNOWN MALICIOUS package ({', '.join(mal[:3])})"))
                elif ids and v:
                    findings.append(("MEDIUM", rel, 0, f"{n} {v} has {len(ids)} known vulnerabilities "
                                                       f"({', '.join(ids[:3])}{', ...' if len(ids) > 3 else ''})"))
        except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as e:
            findings.append(("LOW", "(dependencies)", 0, f"OSV.dev check failed: {e}"))

    hashes, key = collected["hashes"], os.environ.get("VT_API_KEY")
    if hashes and not key:
        findings.append(("LOW", "(virus scan)", 0, f"{len(hashes)} executable/archive file(s) not virus-checked: "
                                                    "set VT_API_KEY (free VirusTotal key) to check them"))
    elif hashes:
        if len(hashes) > VT_MAX:
            findings.append(("LOW", "(virus scan)", 0, f"only the first {VT_MAX} of {len(hashes)} files virus-checked"))
        print(f"Looking up {min(len(hashes), VT_MAX)} executable/archive file(s) on VirusTotal...")
        for i, (rel, digest) in enumerate(hashes[:VT_MAX]):
            if i and i % 4 == 0:
                time.sleep(61)  # free key: 4 lookups per minute
            try:
                stats = json.loads(_get(f"https://www.virustotal.com/api/v3/files/{digest}",
                                        {"x-apikey": key}))["data"]["attributes"]["last_analysis_stats"]
            except urllib.error.HTTPError as e:
                msg = ("unknown to VirusTotal (nobody has scanned it): treat as suspect" if e.code == 404
                       else f"VirusTotal error {e.code}" + (" (bad VT_API_KEY?)" if e.code in (401, 403) else ""))
                findings.append(("LOW", rel, 0, msg))
                continue
            except (urllib.error.URLError, TimeoutError, ValueError, KeyError) as e:
                findings.append(("LOW", rel, 0, f"VirusTotal lookup failed: {e}"))
                continue
            if stats.get("malicious"):
                findings.append(("HIGH", rel, 0, f"VIRUS: {stats['malicious']} antivirus engines flag this file "
                                                 f"(virustotal.com/gui/file/{digest})"))
            elif stats.get("suspicious"):
                findings.append(("MEDIUM", rel, 0, f"{stats['suspicious']} antivirus engines find this suspicious"))


def scan_local(root: Path):
    findings, collected = [], {"hashes": [], "manifests": []}
    for path in root.rglob("*"):
        rel = path.relative_to(root).as_posix()
        if ".git" in rel.split("/") or not path.is_file():
            continue
        if path.is_symlink():
            findings.append(("MEDIUM", rel, 0, "symlink (can point outside the repo)"))
            continue
        size = path.stat().st_size
        if size <= MAX_BYTES:
            check_file(rel, path.read_bytes(), size, findings, collected)
        else:
            with path.open("rb") as fh:
                check_file(rel, fh.read(8), size, findings, collected, partial=True)
    return findings, collected


def _ssl_context():
    """Windows' store sometimes lacks GitHub's issuer cert; also trust Git for Windows' CA bundle if present."""
    ctx = ssl.create_default_context()
    git = shutil.which("git")
    if git:
        for base in Path(git).resolve().parents[:3]:
            for bundle in base.glob("*/etc/ssl/certs/ca-bundle.crt"):
                ctx.load_verify_locations(bundle)
                return ctx
    return ctx


SSL_CTX = _ssl_context()


def _get(url, headers=None, api=False, data=None, limit=None):
    """limit=N reads at most N bytes, even if the server ignores the Range header (no huge downloads)."""
    h = {"User-Agent": "trojan-check"}
    if api and os.environ.get("GITHUB_TOKEN"):
        h["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    if limit:
        h["Range"] = f"bytes=0-{limit - 1}"
    req = urllib.request.Request(url, data=data, headers={**h, **(headers or {})})
    with urllib.request.urlopen(req, timeout=30, context=SSL_CTX) as r:
        return r.read(limit) if limit else r.read()


def check_releases(api, findings, collected):
    """Release downloads, without downloading them: name checks, first 8 bytes, GitHub's SHA-256 for VirusTotal."""
    try:
        releases = json.loads(_get(f"{api}/releases?per_page=10", api=True))
    except (urllib.error.URLError, TimeoutError, ValueError) as e:
        findings.append(("LOW", "(releases)", 0, f"could not list releases: {e}"))
        return
    assets = [(r.get("tag_name", "?"), a) for r in releases for a in r.get("assets", [])]
    if not assets:
        return
    print(f"Checking {len(assets)} release download(s) from the latest {len(releases)} release(s)...")
    for tag, a in assets:
        rel = f"(release {tag}) {a['name']}"
        try:
            head = _get(a["browser_download_url"], limit=8)
        except (urllib.error.URLError, TimeoutError) as e:
            findings.append(("LOW", rel, 0, f"could not read release download: {e}"))
            head = b""
        check_file(rel, head, a.get("size", 0), findings, collected, partial=True, release=True)
        digest = a.get("digest") or ""
        if digest.startswith("sha256:"):
            collected["hashes"].append((rel, digest[len("sha256:"):]))
        else:
            findings.append(("LOW", rel, 0, "GitHub has no checksum for this older upload, so it can't be virus-checked"))


def scan_github(url):
    m = re.fullmatch(r"https://github\.com/([\w.-]+)/([\w.-]+?)(?:\.git)?(?:/tree/([^?#]+))?/?", url)
    if not m:
        raise SystemExit("Give a link like https://github.com/owner/repo")
    owner, repo, ref = m.groups()
    api = f"https://api.github.com/repos/{owner}/{repo}"
    try:
        info = json.loads(_get(api, api=True))
        ref = ref or info["default_branch"]
        tree = json.loads(_get(f"{api}/git/trees/{urllib.parse.quote(ref, safe='')}?recursive=1", api=True))
    except urllib.error.HTTPError as e:
        raise SystemExit(f"GitHub said {e.code}: repo not found, private, or rate-limited (set GITHUB_TOKEN).")
    sha = tree["sha"]

    findings, collected = [], {"hashes": [], "manifests": [], "info": {**info, "ref": ref, "sha": sha}}
    print(f"{owner}/{repo} @ {ref} | {info.get('stargazers_count', 0)} stars | created {info.get('created_at', '?')[:10]}"
          f" | last push {info.get('pushed_at', '?')[:10]}")
    if info.get("fork"):
        findings.append(("LOW", "(repo)", 0, "this is a fork, check the original repo instead"))
    if tree.get("truncated"):
        findings.append(("LOW", "(repo)", 0, "repo too big, GitHub returned only part of the file list"))

    blobs = []
    for item in tree["tree"]:
        if item["mode"] == "120000":
            findings.append(("MEDIUM", item["path"], 0, "symlink (can point outside the repo)"))
        elif item["mode"] == "160000":
            findings.append(("LOW", item["path"], 0, "submodule (points to another repo, not scanned)"))
        elif item["type"] == "blob":
            blobs.append(item)
    if len(blobs) > MAX_FILES:
        findings.append(("LOW", "(repo)", 0, f"{len(blobs)} files, only the first {MAX_FILES} scanned"))
        blobs = blobs[:MAX_FILES]

    def fetch(item):
        path, size = item["path"], item.get("size", 0)
        # Media and big files: the first 8 bytes are enough to spot an executable in disguise.
        partial = size > MAX_BYTES or Path(path).suffix.lower() in MEDIA_EXT
        raw = f"https://raw.githubusercontent.com/{owner}/{repo}/{sha}/{urllib.parse.quote(path)}"
        try:
            return path, _get(raw, limit=8 if partial else None), size, partial
        except (urllib.error.URLError, TimeoutError) as e:
            return path, e, size, partial

    collected["files"] = len(blobs)
    print(f"Reading {len(blobs)} files from GitHub (nothing is saved to disk)...")
    with ThreadPoolExecutor(16) as pool:
        for path, data, size, partial in pool.map(fetch, blobs):
            if isinstance(data, Exception):
                findings.append(("LOW", path, 0, f"could not read file: {data}"))
            else:
                check_file(path, data, size, findings, collected, partial=partial)
    check_releases(api, findings, collected)
    return findings, collected


def scan(target, allow_local=True):
    """Full scan of a GitHub link (or a local folder): (findings sorted HIGH first, collected, counts)."""
    local = allow_local and Path(target).is_dir()
    findings, collected = scan_local(Path(target)) if local else scan_github(target)
    online_checks(collected, findings)
    findings.sort(key=lambda f: ("HIGH", "MEDIUM", "LOW").index(f[0]))
    counts = {s: sum(f[0] == s for f in findings) for s in ("HIGH", "MEDIUM", "LOW")}
    return findings, collected, counts


def main(argv):
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0
    findings, collected, counts = scan(argv[0])
    for sev, file, line, msg in findings:
        print(f"[{sev:6}] {file}{':' + str(line) if line else ''}  {msg}")
    print(f"\n{counts['HIGH']} high, {counts['MEDIUM']} medium, {counts['LOW']} low")
    verdict = verdict_for(counts)
    print("VERDICT: " + verdict)
    if os.environ.get("GITHUB_ACTIONS") == "true":
        github_report(findings, counts, verdict)

    # FAIL_ON (GitHub Action input): high (default), medium, or never.
    fail_on = os.environ.get("FAIL_ON", "high").lower()
    if fail_on == "never":
        return 0
    return 1 if counts["HIGH"] or (fail_on == "medium" and counts["MEDIUM"]) else 0


def verdict_for(counts):
    if counts["HIGH"]:
        return "DO NOT RUN (and don't open it with an AI agent). Read the HIGH findings first."
    if counts["MEDIUM"]:
        return "REVIEW the MEDIUM findings before installing, running or opening it with an AI agent."
    return "no known red flags (heuristic scan, not a guarantee)."


def github_report(findings, counts, verdict):
    """Inside GitHub Actions: inline annotations on the files, plus a table on the run's summary page."""
    def esc(s, prop=False):
        s = str(s).replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")
        return s.replace(":", "%3A").replace(",", "%2C") if prop else s

    level = {"HIGH": "error", "MEDIUM": "warning", "LOW": "notice"}
    for sev, file, line, msg in findings[:50]:  # GitHub shows at most ~50 annotations per step anyway
        props = [] if file.startswith("(") else [f"file={esc(file, True)}"] + ([f"line={line}"] if line else [])
        props.append(f"title={esc('Trojan check ' + sev, True)}")
        print(f"::{level[sev]} {','.join(props)}::{esc(msg)}")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        rows = "".join(f"| {s} | `{f}{':' + str(l) if l else ''}` | {m.replace('|', '/')} |\n" for s, f, l, m in findings)
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(f"## Trojan check\n\n**{counts['HIGH']} high, {counts['MEDIUM']} medium, {counts['LOW']} low**"
                     f" — {verdict}\n\n" + ("| Severity | File | Finding |\n|---|---|---|\n" + rows if rows else ""))


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except SystemExit as e:
        if isinstance(e.code, str):
            print(e.code, file=sys.stderr)
            sys.exit(2)
        raise
