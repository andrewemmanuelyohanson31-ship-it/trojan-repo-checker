# Trojan Repo Checker

Check a GitHub repo for red flags **before** you download or run it. Paste a link and it reads the repo
straight from the GitHub API: nothing is cloned or saved, and none of the repo's code runs.

It looks for:
- trojans: code that runs on install, hidden payloads, password/wallet stealers, reverse shells, miners
- programs disguised as other files, in the repo and its release downloads
- hidden instructions aimed at AI coding tools (prompt injection, invisible Unicode, risky AI tool hooks)
- dependencies known to be malicious or vulnerable (OSV.dev)
- leaked passwords and keys, risky GitHub workflows
- viruses, by file hash on VirusTotal (optional, needs a free `VT_API_KEY`)

Results come as **Red** (do not run), **Amber** (review before running) or **Yellow** (good to know).
It is a pattern check, not a full antivirus: "no warnings" means nothing obvious was found, not that a repo
is free of malware.

## Use it

Command line (Python 3.10+, standard library only):

```
python trojan_check.py https://github.com/owner/repo
```

Exit code 1 means red findings. Set `GITHUB_TOKEN` to lift GitHub's 60 requests/hour limit.

Web app:

```
pip install -r requirements.txt
streamlit run app.py
```

On Windows, `python launch.py --install` adds a desktop shortcut that opens it as an app.

GitHub Action: copy `workflow-template/trojan-check.yml` into `.github/workflows/` of your repo.

## Tests

```
python -m unittest test_trojan_check.py test_app.py
```
