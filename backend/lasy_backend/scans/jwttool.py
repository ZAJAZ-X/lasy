"""jwt_tool: decode, scan, tamper and crack JSON Web Tokens.

jwt_tool has no apt package, so it is normally a cloned folder run as "python3 jwt_tool.py"; lasy
looks for a "jwt_tool" command on PATH first (for anyone who made a wrapper script) and otherwise
uses the full path set in Settings > jwt_tool. jwt_tool's own config file (~/.jwt_tool/jwtconf.ini)
defaults to routing requests through a proxy at 127.0.0.1:8080 (for Burp); lasy always passes -np
unless "Route requests through a local proxy" is turned on in Settings, so a scan does not simply
fail to connect for everyone who does not have a proxy listening there.

A -M scan mode (playbook / forced errors / common claims / all tests) sends live requests, so it
needs a target URL and where to put the token (jwt_tool itself refuses the mode otherwise); decode
and crack do not need a target at all.
"""
from __future__ import annotations

import re
import time
from datetime import datetime
from pathlib import Path

from .. import commands, config
from ..engine import ScanContext, StageError, ToolMissing
from ..models import Project

MODES = {"decode": "Decode only", "pb": "Playbook scan", "er": "Forced errors scan",
         "cc": "Fuzz common claims", "at": "All tests", "crack": "Crack the secret"}
LIVE_MODES = {"pb", "er", "cc", "at"}
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*$")
# jwt_tool's own prescan step (live modes only) can stop mid-scan and call input() to ask "Do you
# wish to continue anyway?" -- once if a Canary value was given but not found in the base request,
# once more if no Canary was given and the valid/missing-token requests came back identical. lasy's
# terminal only streams output, it has no way to type a reply, so left alone that always crashes
# with EOFError. "Auto-continue past prescan warnings" (on by default) answers Y to both in advance.
PRESCAN_PROMPT = re.compile(r"was not found in base request|Valid and missing token requests return the same Status Code")


def _bool(cfg: dict, key: str, default: str = "1") -> bool:
    return str(cfg.get(key, default)).strip() == "1"


def _binary(cfg: dict) -> list[str]:
    configured = (cfg.get("jwttool_path") or "").strip()
    if configured:
        p = Path(configured).expanduser()
        if not p.is_file():
            raise StageError(f'jwt_tool.py was not found at "{configured}" (Settings > jwt_tool). Check the path.')
        return ["python3", str(p)]
    found = config.find_tool("jwt_tool")
    if not found:
        raise ToolMissing("jwt_tool is not installed, and no jwt_tool.py path is set in Settings > jwt_tool.")
    return ["python3", found] if found.endswith(".py") else [found]


def _run_dir(cfg: dict) -> Path | None:
    """The folder jwt_tool.py lives in. jwt_tool's own playbook/scan modes test the token against
    their bundled jwt-common.txt by opening the literal relative name "jwt-common.txt" -- not
    whatever -d/--dict points to -- so it only finds it when run from that folder (confirmed by
    reading jwt_tool.py's source: it rewrites config['argvals']['keyList'] to that bare filename
    right before the "weak HMAC secret" check in every -M mode). Running jwt_tool from its own
    folder, which is also where any custom .py-based install normally keeps its wordlists, fixes
    that for everyone whose configured path points at the real jwt_tool.py.
    """
    configured = (cfg.get("jwttool_path") or "").strip()
    if configured:
        p = Path(configured).expanduser()
        if p.is_file():
            return p.parent
    found = config.find_tool("jwt_tool")
    if found and found.endswith(".py"):
        return Path(found).resolve().parent
    return None


def _bundled_dict(cfg: dict) -> str:
    """jwt_tool ships jwt-common.txt next to jwt_tool.py; used as the crack dictionary when the
    user gave neither a password nor their own wordlist."""
    d = _run_dir(cfg)
    if d and (d / "jwt-common.txt").is_file():
        return str(d / "jwt-common.txt")
    return ""


def _summarise(lines: list[str]) -> dict:
    blob = "\n".join(lines)
    out: dict = {"header": {}, "payload": {}, "cracked_secret": None, "highlights": []}
    sec = None
    for raw in lines:
        line = raw.strip()
        if line.startswith("Token header values"):
            sec = "header"
            continue
        if line.startswith("Token payload values"):
            sec = "payload"
            continue
        if line.startswith("---") or not line:
            if line.startswith("---"):
                sec = None
            continue
        m = re.match(r"\[\+\]\s+([\w.]+)\s*=\s*\"(.*)\"\s*$", line)
        if m and sec in ("header", "payload"):
            out[sec][m.group(1)] = m.group(2)
        if re.search(r"is the CORRECT key!", line):
            m2 = re.match(r"\[\+\]\s+(.*?)\s+is the CORRECT key!", line)
            out["cracked_secret"] = m2.group(1) if m2 else line
        # "jwttool_<id> Exploit:/Persistence:/Injected:" lines are genuine findings; "jwttool_<id>
        # Prescan: ..." lines are just routine status noise printed for every run (success or
        # failure alike) and must NOT count as a sign the scan completed -- see _crashed below for
        # why that distinction matters.
        if re.search(r"^\[\+\] FOUND|^Exploit:|^jwttool_.*(Exploit|Persistence|Injected)|^Scanning mode completed", line):
            out["highlights"].append(line)
    out["highlights"] = out["highlights"][:300]
    out["not_cracked"] = bool(re.search(r"Key not in dictionary|wasn.t able to crack this token", blob))
    if re.search(r"No target spec[ie]+fied", blob):
        out["error_hint"] = "jwt_tool needs a target URL for this scan mode."
    # An unhandled Python exception (e.g. preScan()'s input() hitting EOF because lasy's terminal
    # can't answer it) must always count as a failure, whatever else happened to print beforehand
    # -- jwt_tool prints the decoded header/payload and prescan status lines unconditionally, up
    # front, before it can possibly crash later on, so those alone are not proof the run finished.
    out["crashed"] = "Traceback (most recent call last):" in blob
    return out


def _succeeded(mode: str, summary: dict) -> bool:
    """jwt_tool's own exit code is not a reliable success/failure signal (crack mode always exits 1,
    whether or not it found the key), so completion is judged from what it actually printed instead."""
    if summary.get("crashed"):
        return False
    if mode == "decode":
        return bool(summary["header"] or summary["payload"])
    if mode == "crack":
        return bool(summary["cracked_secret"]) or summary["not_cracked"]
    return bool(summary["highlights"]) or bool(summary["header"]) or bool(summary["payload"])


def build(project: Project, params: dict, cfg: dict):
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    async def body(ctx: ScanContext) -> None:
        token = (params.get("token") or "").strip()
        if not token:
            raise StageError("Paste a JWT to continue.")
        if not TOKEN_RE.match(token):
            raise StageError("That does not look like a JWT (expected three dot-separated parts: header.payload.signature).")
        mode = params.get("mode") or "decode"
        if mode not in MODES:
            raise StageError(f"Unknown mode: {mode}")
        target_url = (params.get("target_url") or "").strip()
        if mode in LIVE_MODES and not target_url:
            raise StageError(f'"{MODES[mode]}" sends live requests to your application, so a target URL is required.')
        crack_password = (params.get("crack_password") or "").strip()
        crack_dict = (params.get("crack_dict_path") or "").strip()
        if not crack_password and not crack_dict:
            # Best-case default: every mode (not just explicit crack mode) also tries the token
            # against common weak secrets when a dictionary can be found, since that is the one
            # part of jwt_tool's own playbook that needs a dictionary explicitly handed to it.
            crack_dict = _bundled_dict(cfg)
            if mode == "crack" and not crack_dict:
                raise StageError("Crack mode needs either a secret to try or a dictionary file (jwt_tool's own bundled "
                                 "list could not be found automatically; set Settings > jwt_tool.py path, or upload a wordlist).")
        if crack_dict and not Path(crack_dict).is_file():
            raise StageError(f'Dictionary file not found: "{crack_dict}".')

        binary = _binary(cfg)
        folder = Path(project.folder) / "extratools" / f"jwt-{stamp}-{ctx.scan_id}"
        folder.mkdir(parents=True, exist_ok=True)
        argv = commands.jwttool_argv(
            cfg, binary, token, mode, target_url=target_url, placement=params.get("placement", "none"),
            placement_header=(params.get("placement_header") or "").strip(), placement_prefix=params.get("placement_prefix", ""),
            extra_headers=[h for h in (params.get("extra_headers") or []) if h.strip()],
            canary=(params.get("canary") or "").strip(), crack_password=crack_password, crack_dict=crack_dict)

        auto_continue = mode in LIVE_MODES and _bool(cfg, "jwt_auto_continue_prescan")
        prescan_stdin = b"Y\nY\n" if auto_continue else None

        txt, lines = folder / "jwt_tool.txt", []
        t0 = time.monotonic()
        code = await ctx.run(argv, channel="main", result_file=txt, line_sink=lines, cwd=_run_dir(cfg),
                             stdin_data=prescan_stdin, timeout=commands.limit_seconds(cfg, "jwttool_limit", 10))
        if any("Configuration file built" in ln for ln in lines):
            # jwt_tool's very first run on a machine only bootstraps its own config file
            # (jwtconf.ini, next to jwt_tool.py) and then exits without processing the token at
            # all -- a one-time, expected step on a brand new install, not a failure. Re-run the
            # same command now that the config file is in place.
            ctx.emit("jwt_tool created its configuration file on this first run -- re-running now that it's set up...")
            lines = []
            code = await ctx.run(argv, channel="main", result_file=txt, line_sink=lines, cwd=_run_dir(cfg),
                                 stdin_data=prescan_stdin, timeout=commands.limit_seconds(cfg, "jwttool_limit", 10))
        ctx.add_output(txt)
        summary = _summarise(lines)
        summary.update({"mode": mode, "mode_label": MODES[mode], "target_url": target_url,
                        "duration": round(time.monotonic() - t0), "exit_code": code, "folder": folder.name})
        if not _succeeded(mode, summary):
            blob = "\n".join(lines)
            if not auto_continue and PRESCAN_PROMPT.search(blob):
                raise StageError("jwt_tool paused mid-scan to ask whether to continue past an ambiguous prescan "
                                  "result, but lasy's terminal can't answer that live, so the scan stopped here. "
                                  "Turn on \"Auto-continue past prescan warnings\" in Settings > jwt_tool "
                                  "(recommended), or set a Canary value that only appears in the response when the "
                                  "token is actually valid.")
            hint = summary.get("error_hint") or "jwt_tool did not complete. See the terminal output for details."
            raise StageError(hint)
        ctx.store_result(summary)

    return body
