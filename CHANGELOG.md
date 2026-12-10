# Changelog

## 1.2.4

- Sidebar section headings (Workspace, Project, External pentest, Web app pentest, Extra useful tools) are now the
  same teal accent color as the rest of the theme, instead of plain grey.
- README updated: Extra useful tools, the jwt_tool manual-install step, and the Python 3.14 patch are now documented.

## 1.2.3

**Fix: jwt_tool's "continue anyway?" prescan prompt no longer crashes a live scan**
A live scan mode (Playbook/Forced errors/Fuzz common claims/All tests) can pause mid-scan to ask
whether to continue when it can't tell from the response whether your token is valid, or your
Canary value wasn't found. lasy's terminal only streams output -- it has no way to type a reply --
so this always crashed with `EOFError`. New setting, Settings > jwt_tool > **Auto-continue past
prescan warnings** (on by default): lasy now answers automatically so the scan keeps going; turn
it off and lasy instead fails fast with a specific explanation instead of a crash or a generic
message. Also fixed a related bug where a crashed run could still be reported as "done", because
jwt_tool's own routine status lines were mistaken for a sign the scan had finished.

**Fix: a real sqlmap 1.10.8 bug that silently tested nothing**
On sqlmap 1.10.8 (current on Kali), pasting a request (no separate target URL) could make sqlmap
print `using 'STDIN' for parsing targets list` and exit in under a second, having tested zero
parameters, no error shown -- confirmed as an upstream sqlmap bug (fixed in later sqlmap releases)
where it unconditionally overwrites its own already-correctly-parsed target with whatever stdin
holds, which lasy's terminal leaves empty. lasy now always gives sqlmap its own request's URL on
stdin as a fallback, which the bugged version picks up and newer, already-fixed versions simply
ignore -- so this is safe on any sqlmap version. Verified against the exact 1.10.8 build.

**Also:** `-T`/`--tamper` is now blocked in the jwt_tool "Extra arguments" setting -- it opens an
interactive menu lasy's terminal has no way to answer.

## 1.2.2

- **Extra useful tools in the sidebar.** The project sidebar now has an *Extra useful tools* group (Postman endpoints,
  jwt_tool, sqlmap), same as the other tool groups, with the current page highlighted.
- **Postman table**: the Method column is plain bold text, no coloured badges; the downloaded Excel matches.
- **Fix:** clicking *Extra useful tools* in a page's breadcrumb no longer shows "That page doesn't exist"; it opens the
  project overview, where the section lives.
- Includes everything in 1.2.1 below, plus `scripts/patch_jwt_tool_for_python314.py` (the one-time jwt_tool fix for Python 3.14).

## 1.2.1

**Fix: jwt_tool's first-ever run on a machine is no longer treated as a failed scan**
jwt_tool bootstraps its own config file (`jwtconf.ini`) the first time it's ever run anywhere on a
machine, then deliberately exits without processing the token — a one-time, expected step. Lasy now
detects this and transparently re-runs the same command once the config exists, instead of reporting
the scan as failed. (No setup change needed; this just makes the very first jwt_tool run work the
same as every run after it.)

Separately: on distros that ship a very new Python (3.14+, e.g. current Kali rolling), jwt_tool's own
first-run config bootstrap can crash with `configparser.InvalidWriteError` due to an upstream jwt_tool/
Python 3.14 incompatibility — unrelated to lasy, and it crashes identically whether you run jwt_tool
from lasy or directly from a terminal. If you hit that, run `python3 scripts/patch_jwt_tool_for_python314.py ~/jwt_tool/jwt_tool.py` — it's a one-time fix to jwt_tool.py itself, not to lasy.

## 1.2.0

**New: Extra useful tools**
A new section on the project page, separate from External Pentest and Web App Pentest (its findings never appear on the
Web App PT *All findings* page either). Three tools:
- **Postman endpoint lister** — upload a Postman collection (and, usually, its environment/globals file) and get one
  deduplicated Excel table of every method and URL, with `{{variables}}` resolved. Handles multiple collection files and
  multiple environment files belonging to one project, disabled items, legacy (v1) collections, and `:pathVar`-style URLs.
  Anything that can't be resolved is left as `{{literally this}}` and flagged in Notes rather than guessed.
- **jwt_tool** — decode, attack and crack JSON Web Tokens: Decode only, four live scan modes (Playbook, Forced errors,
  Fuzz common claims, All tests), and Crack the secret. Every mode also tries the token against jwt_tool's own
  common-weak-secrets list; crack mode also takes your own password or dictionary file. Full options in
  Settings → Extra tools → jwt_tool.
- **sqlmap** — paste a full HTTP request (preferred) or a URL, and test it for SQL injection. Shows whether it's
  injectable, the back-end DBMS, and which parameters were confirmed vulnerable; a finding is saved per parameter. Full
  options in Settings → Extra tools → sqlmap.

**Under the hood**
- `lasy restart` installs one new Python package (`python-multipart`, needed for the Postman file upload).
- `lasy doctor` and Settings → System checks now also report jwt_tool and sqlmap.
- The project report (PDF) picks up Extra tools runs automatically, in their own group.

## 1.1.0

**Scans no longer wait for each other**
- Every nmap scan now has its own set of batch slots. A quick scan (for example TCP top 1000) no longer queues behind a
  full-port scan, and you can run any scan on its own at any time.
- *Run all* runs the TCP chain and the UDP chain side by side. Untick *Run TCP and UDP together* (or turn it off in Settings)
  for the old one-after-another order.
- Pause is per scan: the Pause button on a row pauses only that scan. *Pause all* still pauses the whole session.
- *Parallel batches* now means "batches at once per scan".
- New optional setting *Hosts per batch for full scans* (blank by default = unchanged behaviour).

**Clearer pause and progress**
- A bar with one slice per batch (done, running, waiting, interrupted, failed), a short explanation of what pausing would cost
  right now, and the small sloth (when the mascot is on).
- Pause appears after a scan has run for about 20 seconds, or straight away on long scans.

**Results**
- nmap is no longer run with `--open`, so hosts with no open ports appear in the saved result files instead of being left out.
  The results table and its Excel export are unchanged.
- Nameserver lookup: the table and Excel now have *Sl. No*, *Host*, *Nameserver*, with the domain on every row.

**Project report**
- New *Download project report (PDF)* button on the project page: one plain-text PDF with the output of every tool that has
  run in the project. Options for lines per file and maximum PDF size; large reports are split into parts plus a zip.

**Under the hood**
- `lasy restart` installs new Python packages once after an update (new dependency: reportlab).
- `lasy doctor` checks PDF support. Settings > System checks shows the lasy version.
