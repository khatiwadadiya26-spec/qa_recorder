# Browser QA Recorder

## Problem statement

I was assigned manual QA testing on a multi-tenant web application with no API documentation. To understand how the app actually works — which network calls each button triggers, how the server tells tenants/branches apart, and where bugs or security issues might be hiding — I had to reconstruct this by hand using browser DevTools, one click at a time. This was slow, easy to miss things in, and left no structured record for reporting bugs or feeding into future automated tests. I knew about the QA testing tool like postman which is much more easier to use than this but i had no clue on it and did this instead. 

**What I built:** a passive browser recorder (Python + Playwright) that opens a real browser for a human tester to click through normally, and records what happens in the background — network requests, console errors, DOM problems, and signs of leaked secrets or security misconfigurations — without ever clicking anything on its own or sending any data. It turns manual exploratory testing into a structured report, spreadsheet-ready CSVs, and evidence screenshots.

**Scope:** this tool detects *candidates* for problems, not confirmed bugs — a human still has to check each finding against expected behaviour. It does not run automated tests, does not modify or create any data, and only runs against explicitly allowed non-production hosts.

## What you need

| Requirement | Notes |
|---|---|
| Python 3.10+ | `python3 --version` to check |
| pip | Comes with Python |
| A desktop with a display | It opens a real visible browser window |
| Linux (Ubuntu) or Windows | Tested on Ubuntu, should also run on Windows |

## Install

```bash
# create and activate a virtual environment (keeps things isolated)
python3 -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate

# install the Python library
pip install -r requirements.txt

# download the actual browser Playwright controls
playwright install chromium

# Ubuntu only, if that previous step complains about missing libraries:
sudo playwright install-deps chromium
```

## Use it

**1. Prove it works first, no real site needed:**

```bash
python3 run.py --selftest
```

This opens a tiny local test page with deliberate bugs built in, clicks through it automatically, and prints a PASS/FAIL list so you know the detectors are working.

**2. Record a real session** (replace with your own staging host — never production):

```bash
python3 run.py --url https://your-staging-host.example.com --allow-host your-staging-host.example.com
```

A browser opens. You log in and click around normally — nothing is automated here. A small panel appears bottom-right of the page:

| Hotkey | Does |
|---|---|
| `Ctrl+Shift+B` | Report a bug (saves screenshot + last 10 network calls + console messages) |
| `Ctrl+Shift+M` | Mark a moment on the timeline (e.g. "switched to branch X") |
| `Ctrl+Shift+N` | Note what you're testing and what you expect to happen |
| `Ctrl+Shift+S` | Run the UI checks right now |

Close the browser, or press `Ctrl+C` in the terminal, to stop and save everything.

## Where the output goes

`~/Desktop/QA_Reports/<timestamp>/`

| File | What's in it |
|---|---|
| `report.md` | Human-readable summary of the whole session |
| `data.json` | Full detail, everything recorded |
| `endpoints.csv` | Every API call seen, as a spreadsheet |
| `bugs_draft.csv` / `issues_draft.csv` | Candidate problems found, ready to review |
| `evidence/` | Screenshots |
| `paste_chunks/` | The same findings, pre-split into small text files for sharing/discussion |

## Safety

- Only runs on hosts you explicitly allow, and refuses to run on anything that looks like production.
- Never writes passwords, cookie values, token values, or full request/response bodies to disk — only shapes and masked samples.
- Emails and phone numbers are masked wherever they'd otherwise appear.
- Optional `--active` mode (off by default) only ever sends read-only GET requests — never anything that creates, changes, or deletes data.
