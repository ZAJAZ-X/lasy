"""sqlmap: automatic SQL injection testing from a pasted HTTP request (preferred, so headers,
cookies and a body all come along exactly as captured) or a plain URL.

--batch is always forced on so sqlmap never blocks waiting for a y/n answer it cannot get; the
request is saved to its own file under the project folder (never overwriting anything) and
sqlmap's own --output-dir is pointed at a sibling folder so its log/session files are kept with
everything else. Enumeration flags (--dbs etc.) only do anything once sqlmap has already confirmed
an injection point, so turning that setting on never slows down a target that turns out clean.
"""
from __future__ import annotations

import re
import time
from datetime import datetime
from pathlib import Path

from .. import commands
from ..db import save_findings
from ..engine import ScanContext, StageError, ToolMissing
from ..models import Project
from .. import config
from .webtools import explain  # the same connection/DNS/timeout phrase -> plain-English map every other tool uses

METHOD_RE = re.compile(r"^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS|CONNECT|TRACE)\s+\S+\s+HTTP/\d(\.\d)?\s*$", re.I)
HOST_RE = re.compile(r"^Host\s*:", re.I | re.M)
PARAM_BLOCK = re.compile(
    r"Parameter:\s*(?P<param>\S+)\s*\((?P<method>[^)]+)\)\s*\n(?P<body>(?:^\s{4}.*\n?)+)", re.M)
NOT_INJECTABLE = re.compile(r"all tested parameters (?:do not appear|appear) to be not injectable|"
                            r"not injectable|does not seem to be injectable", re.I)
NO_PARAMS = re.compile(r"does not contain a usable HTTP request|no parameter\(s\) found", re.I)


def validate_request(raw: str) -> str:
    """Raises StageError with a clear reason, otherwise returns the request normalised for sqlmap -r
    (CRLF kept as given; a trailing blank line is ensured, which -r needs for a body-less request)."""
    lines = raw.replace("\r\n", "\n").split("\n")
    if not lines or not METHOD_RE.match(lines[0].strip()):
        raise StageError('The first line must be a request line such as "GET /path HTTP/1.1" or "POST /path HTTP/1.1".')
    if not HOST_RE.search(raw):
        raise StageError('The pasted request needs a "Host:" header line (copy the full request, including headers, from your proxy/browser dev tools).')
    text = raw.rstrip("\n") + "\n\n"
    return text


def _findings(log_text: str, target_label: str) -> list[dict]:
    out = []
    for m in PARAM_BLOCK.finditer(log_text):
        types = sorted(set(re.findall(r"Type:\s*(.+)", m.group("body"))))
        out.append({"severity": "critical", "title": f"SQL injection: parameter '{m.group('param')}' ({m.group('method')})",
                    "target": target_label, "evidence": "; ".join(types) or m.group("body").strip()[:400]})
    return out


def _dbms(log_text: str) -> str:
    m = re.search(r"back-end DBMS:\s*(.+)", log_text)
    return m.group(1).strip() if m else ""


def build(project: Project, params: dict, cfg: dict):
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    async def body(ctx: ScanContext) -> None:
        if not config.find_tool("sqlmap"):
            raise ToolMissing("'sqlmap' is not installed.")
        folder = Path(project.folder) / "extratools" / f"sqlmap-{stamp}-{ctx.scan_id}"
        (folder / "output").mkdir(parents=True, exist_ok=True)
        mode = params.get("mode") or "request"
        force_ssl = bool(params.get("https"))

        stdin_data = None
        if mode == "request":
            raw = (params.get("raw_request") or "").strip("\n")
            if not raw.strip():
                raise StageError("Paste the HTTP request to test.")
            text = validate_request(raw)
            reqf = folder / "request.txt"
            reqf.write_text(text, encoding="utf-8")
            target_argv = ["-r", str(reqf)]
            m = re.search(r"^Host\s*:\s*(\S+)", text, re.I | re.M)
            host = m.group(1) if m else ""
            target_label = (host or "target") + (" (https)" if force_ssl else "")
            # sqlmap <=1.10.8 has a bug: when given -r (no -u), it unconditionally replaces its
            # already-correctly-parsed target with one read from stdin (lib/core/option.py,
            # _setStdinPipeTargets -- the guard there only checks conf.url, not conf.requestFile).
            # With lasy's stdin closed, that silently empties the target list: sqlmap prints
            # "using 'STDIN' for parsing targets list" and exits having tested nothing at all, no
            # error, no findings. Confirmed by reproducing it against the real sqlmap 1.10.8 wheel.
            # Feeding the request's own URL on stdin gives that buggy path a target to pick up
            # (method/body/cookies still come from the real -r-parsed request, untouched); on
            # versions where this is already fixed, -r makes that code return before it ever reads
            # stdin, so the extra input is simply never consumed -- harmless either way.
            if host:
                path_m = re.match(r"^\S+\s+(\S+)\s+HTTP", text)
                path = path_m.group(1) if path_m else "/"
                scheme = "https" if force_ssl else "http"
                stdin_data = f"{scheme}://{host}{path}\n".encode()
        else:
            url = (params.get("url") or "").strip()
            if not url:
                raise StageError("Enter a target URL.")
            target_argv = ["-u", url]
            data = (params.get("data") or "").strip()
            if data:
                target_argv += ["--data", data]
            headers = [h.strip() for h in (params.get("extra_headers") or []) if h.strip()]
            if headers:
                target_argv += ["--headers", "\\n".join(headers)]
            target_label = url
            force_ssl = False   # a full URL already states its scheme

        argv = commands.sqlmap_argv(cfg, target_argv, str(folder / "output"), force_ssl=force_ssl)
        txt, lines = folder / "sqlmap.txt", []
        t0 = time.monotonic()
        code = await ctx.run(argv, channel="main", result_file=txt, line_sink=lines, stdin_data=stdin_data,
                             timeout=commands.limit_seconds(cfg, "sqlmap_limit", 30))
        ctx.add_output(txt)
        log_text = "\n".join(lines)
        findings = _findings(log_text, target_label)
        save_findings(ctx.scan_id, findings)
        if not findings and NO_PARAMS.search(log_text):
            raise StageError("sqlmap found nothing in this request to test (no query string, POST body, or cookie "
                              "parameters). Add a parameter to the request, or mark the injection point with an "
                              "asterisk, e.g. \"id=1*\".")
        clean = not findings and NOT_INJECTABLE.search(log_text)
        if not findings and not clean:
            hint = explain(lines, "sqlmap did not complete (it failed, was stopped, or hit the time limit).")
            raise StageError(hint)
        ctx.store_result({
            "target": target_label, "mode": mode, "injectable": bool(findings), "dbms": _dbms(log_text),
            "findings": [{"param": f["title"], "evidence": f["evidence"]} for f in findings],
            "duration": round(time.monotonic() - t0), "exit_code": code, "folder": folder.name,
        })

    return body
