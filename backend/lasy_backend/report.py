"""Project report: one plain-text evidence PDF for a whole project.

This is the evidence_builder.py workflow built into lasy. A cover page and a table of contents, then for every
tool that was run a heading and its result as plain monospace text. Nothing else is formatted.

The report is built from the files lasy saved in the project's results folder:

    nameserver/   host up / down (hostup/)   subdomain/enum-*   nmap/scan-*   webapt/<tool>-*

The results folder is only ever read. The PDF is written to the project's exports/ folder, which is never
read back into a report. Long outputs are cut after `max_lines` lines per file (0 = keep every line), and the
report is split into parts of roughly `max_size_mb` each, without ever splitting one run across two parts.
"""
from __future__ import annotations

import csv
import io
import json
import re
import textwrap
import xml.dom.minidom
import zipfile
from dataclasses import dataclass, field
from datetime import datetime
from html.parser import HTMLParser
from pathlib import Path
from typing import Callable
from xml.sax.saxutils import escape as xml_escape

APP_TITLE = "Penetration Test Evidence Report"
DEFAULT_MAX_LINES = 500
DEFAULT_MAX_SIZE_MB = 50
MONO_WRAP_WIDTH = 108          # characters per line at 7.5 pt on A4 with 18 mm margins
MAX_PARSE_BYTES = 25 * 1024 * 1024   # larger structured files are treated as plain text
CHUNK_LINES = 200              # lines per PDF text block (keeps layout fast on very long outputs)

GROUP_ORDER = ["Nameserver lookup", "Host up / down", "Subdomain enumeration", "Nmap", "Web app pentest", "Extra tools"]


class ReportError(Exception):
    """A problem the user can act on. `status` is the HTTP status the API should answer with."""

    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #
@dataclass
class Source:
    path: Path
    rel: str            # POSIX path relative to the project folder
    label: str          # heading text
    kind: str           # text | csv | json | xml | html | ffuf
    size: int = 0


@dataclass
class Section:
    group: str
    title: str
    sources: list[Source] = field(default_factory=list)

    @property
    def size(self) -> int:
        return sum(s.size for s in self.sources)


# --------------------------------------------------------------------------- #
# Finding the files
# --------------------------------------------------------------------------- #
_STAMP = re.compile(r"(\d{8})-(\d{6})")


def _when(name: str) -> str:
    m = _STAMP.search(name)
    if not m:
        return ""
    d, t = m.groups()
    return f"{d[:4]}-{d[4:6]}-{d[6:]} {t[:2]}:{t[2:4]}:{t[4:]}"


def _kind_of(path: Path) -> str:
    return {".json": "json", ".jsonl": "text", ".xml": "xml", ".csv": "csv", ".html": "html", ".htm": "html"}.get(
        path.suffix.lower(), "text")


def _src(path: Path, root: Path, label: str, kind: str | None = None) -> Source:
    try:
        size = path.stat().st_size
    except OSError:
        size = 0
    return Source(path=path, rel=path.relative_to(root).as_posix(), label=label, kind=kind or _kind_of(path), size=size)


def _dirs(parent: Path, prefix: str = "") -> list[Path]:
    try:
        return sorted((p for p in parent.iterdir() if p.is_dir() and p.name.startswith(prefix)), key=lambda p: p.name.lower())
    except OSError:
        return []


def _files(parent: Path, suffixes: tuple[str, ...] = ()) -> list[Path]:
    try:
        return sorted((p for p in parent.iterdir() if p.is_file() and not p.name.startswith(".")
                       and (not suffixes or p.suffix.lower() in suffixes)), key=lambda p: p.name.lower())
    except OSError:
        return []


def _collect_simple(root: Path, folder: str, group: str, label: str) -> list[Section]:
    out = []
    for f in _files(root / folder, (".txt", ".log")):
        when = _when(f.name)
        out.append(Section(group, f"{label}" + (f" ({when})" if when else ""), [_src(f, root, "Tool output")]))
    return out


_SUB_NAMES = {"subdomains_merged.txt": "All subdomains found (merged)",
              "subdomains_resolved.csv": "Resolved subdomains and reachability",
              "unique_by_tool.txt": "Subdomains found by only one tool"}


def _collect_subdomain(root: Path) -> list[Section]:
    out = []
    for run in _dirs(root / "subdomain", "enum-"):
        sec = Section("Subdomain enumeration", f"Subdomain enumeration ({_when(run.name) or run.name})")
        for name, label in _SUB_NAMES.items():
            if (run / name).is_file():
                sec.sources.append(_src(run / name, root, label))
        for ddir in _dirs(run):
            for f in _files(ddir, (".txt", ".log")):
                tool = f.stem
                label = f"{ddir.name} - " + {"knockpy_subdomains": "knockpy (full names)", "crtsh": "crt.sh"}.get(tool, tool)
                sec.sources.append(_src(f, root, label))
        if sec.sources:
            out.append(sec)
    return out


def _collect_nmap(root: Path) -> list[Section]:
    from .scans.ept import STAGES      # single source of truth for stage names and folder names
    out = []
    for scan in _dirs(root / "nmap", "scan-"):
        sec = Section("Nmap", f"Nmap scan ({_when(scan.name) or scan.name})")
        disc = scan / "00_discovery"
        if (disc / "discovery.nmap").is_file():
            sec.sources.append(_src(disc / "discovery.nmap", root, "Host discovery (ranges)", "text"))
        if (disc / "live_hosts.txt").is_file():
            sec.sources.append(_src(disc / "live_hosts.txt", root, "Live hosts found in the given ranges"))
        for key, st in sorted(STAGES.items(), key=lambda kv: kv[1]["n"]):
            base = st["dirname"]
            runs: dict[int, tuple[Path | None, Path | None]] = {}
            for d in _dirs(scan, base):
                m = re.fullmatch(re.escape(base) + r"(?:_run(\d+))?", d.name)
                if m:
                    runs[int(m.group(1) or 1)] = (d, None)
            for f in _files(scan, (".txt",)):
                m = re.fullmatch(re.escape(base) + r"(?:_run(\d+))?_results\.txt", f.name)
                if m:
                    n = int(m.group(1) or 1)
                    runs[n] = (runs.get(n, (None, None))[0], f)
            for n in sorted(runs):
                d, combined = runs[n]
                label = st["label"] + (f" (run {n})" if n > 1 else "")
                if combined is not None:
                    sec.sources.append(_src(combined, root, label, "text"))
                elif d is not None:   # the combined file is missing (scan was interrupted): use the per-batch results
                    for f in _files(d, (".nmap",)):
                        sec.sources.append(_src(f, root, f"{label} - {f.stem}", "text"))
        if sec.sources:
            out.append(sec)
    return out


_WEB_FILE = re.compile(r"^(?P<host>.+)_(?P<port>\d+)_(?P<rest>[A-Za-z0-9-]+)\.(?P<ext>txt|json|jsonl|xml)$")


def _collect_web(root: Path) -> list[Section]:
    from .scans.webtools import WEB_TOOLS
    labels = {t["key"]: t["label"] for t in WEB_TOOLS}
    out = []
    for run in sorted(_dirs(root / "webapt"), key=lambda p: (_when(p.name), p.name.lower())):   # in the order they were run
        m = re.fullmatch(r"(.+)-(\d{8}-\d{6})", run.name)
        tool = m.group(1) if m else run.name
        sec = Section("Web app pentest", f"{labels.get(tool, tool)} ({_when(run.name) or run.name})")
        files = _files(run)
        txt_stems = {f.stem for f in files if f.suffix.lower() == ".txt"}
        for f in files:
            ext = f.suffix.lower()
            # prefer the readable .txt; the JSON/JSONL/XML next to it holds the same data for lasy's own parsers
            if ext in (".json", ".jsonl", ".xml") and f.stem in txt_stems:
                continue
            if ext not in (".txt", ".log", ".json", ".xml", ".csv", ".html", ".htm"):
                continue
            fm = _WEB_FILE.match(f.name)
            label = f.name
            if fm:
                label = f"{fm['host']}:{fm['port']}" + (f" - {fm['rest']}" if tool == "nmap_ssl" else "")
            kind = "ffuf" if (tool == "ffuf" and ext == ".json") else None
            sec.sources.append(_src(f, root, label, kind))
        if sec.sources:
            out.append(sec)
    return out


_EXTRA_LABELS = {"postman": "Postman endpoint list", "jwt": "jwt_tool", "sqlmap": "sqlmap"}


def _collect_extra(root: Path) -> list[Section]:
    """The Extra tools section: postman-*/jwt-*/sqlmap-* run folders, one level deep (sqlmap keeps its
    own --output-dir subfolder per host, so files one level further down are picked up too)."""
    out = []
    for run in sorted(_dirs(root / "extratools"), key=lambda p: (_when(p.name), p.name.lower())):
        m = re.fullmatch(r"(postman|jwt|sqlmap)-(\d{8}-\d{6})(?:-\d+)?", run.name)
        tool = m.group(1) if m else run.name
        sec = Section("Extra tools", f"{_EXTRA_LABELS.get(tool, tool)} ({_when(run.name) or run.name})")
        for f in _files(run, (".txt", ".log", ".json", ".csv")):
            sec.sources.append(_src(f, root, f.name))
        for sub in _dirs(run):
            for f in _files(sub, (".txt", ".log", ".json", ".csv")):
                sec.sources.append(_src(f, root, f"{sub.name}/{f.name}"))
        if sec.sources:
            out.append(sec)
    return out


def collect_sections(project_dir: Path) -> list[Section]:
    """Every tool run found in the project folder, grouped and in time order."""
    found: list[Section] = []
    found += _collect_simple(project_dir, "nameserver", "Nameserver lookup", "Nameserver lookup")
    found += _collect_simple(project_dir, "hostup", "Host up / down", "Host up / down")
    found += _collect_subdomain(project_dir)
    found += _collect_nmap(project_dir)
    found += _collect_web(project_dir)
    found += _collect_extra(project_dir)
    order = {g: i for i, g in enumerate(GROUP_ORDER)}
    return sorted(found, key=lambda s: order.get(s.group, 99))   # stable: runs stay in folder (time) order


# --------------------------------------------------------------------------- #
# Reading and cleaning text
# --------------------------------------------------------------------------- #
_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[@-Z\\-_]")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _clean(line: str) -> str:
    line = _ANSI.sub("", line.rstrip("\r\n"))      # a trailing \r (Windows line ending) must not blank the line
    if "\r" in line:
        line = line.rsplit("\r", 1)[-1]
    return _CTRL.sub("", line).expandtabs(4).rstrip()


def _read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def _stream_lines(path: Path, limit: int) -> tuple[list[str], int]:
    """First `limit` cleaned lines (all of them if limit is 0) and the total line count, without loading the file."""
    shown: list[str] = []
    total = 0
    with open(path, "r", encoding="utf-8", errors="replace", newline="") as fh:
        for raw in fh:
            total += 1
            if not limit or len(shown) < limit:
                shown.append(_clean(raw.rstrip("\n")))
    return shown, total


def _extract_json(raw: str) -> list[str]:
    try:
        return json.dumps(json.loads(raw), indent=2, ensure_ascii=False).splitlines()
    except ValueError:
        return raw.splitlines()


def _extract_xml(raw: str) -> list[str]:
    try:
        pretty = xml.dom.minidom.parseString(raw.encode("utf-8", errors="replace")).toprettyxml(indent="  ")
        return [ln for ln in pretty.splitlines() if ln.strip()]
    except Exception:  # noqa: BLE001 - any parser failure falls back to the raw text
        return raw.splitlines()


def _extract_csv(raw: str) -> list[str]:
    try:
        rows = list(csv.reader(io.StringIO(raw)))
    except csv.Error:
        return raw.splitlines()
    if not rows:
        return []
    widths = [0] * max(len(r) for r in rows)
    for r in rows:
        for i, cell in enumerate(r):
            widths[i] = max(widths[i], min(len(cell), 60))
    return [" | ".join(cell.ljust(widths[i]) for i, cell in enumerate(r)).rstrip() for r in rows]


class _HtmlText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in ("script", "style"):
            self._skip += 1

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self._skip:
            self._skip -= 1
        if tag in ("p", "div", "tr", "li", "br", "h1", "h2", "h3", "h4", "table"):
            self.parts.append("\n")

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def _extract_html(raw: str) -> list[str]:
    try:
        p = _HtmlText()
        p.feed(raw)
        return [ln.strip() for ln in "".join(p.parts).splitlines() if ln.strip()]
    except Exception:  # noqa: BLE001
        return raw.splitlines()


def _extract_ffuf(raw: str) -> list[str]:
    """ffuf only saves JSON. Show it as plain lines: status, size, words, lines and the URL."""
    try:
        data = json.loads(raw)
        results = data.get("results") or []
    except (ValueError, AttributeError):
        return raw.splitlines()
    lines: list[str] = []
    if data.get("commandline"):
        lines.append(f"Command: {data['commandline']}")
    if data.get("time"):
        lines.append(f"Time: {data['time']}")
    lines += [f"Results: {len(results)}", "", f"{'STATUS':<7}{'SIZE':>9}{'WORDS':>8}{'LINES':>7}  URL"]
    for r in sorted(results, key=lambda r: (r.get("status", 0), r.get("url", ""))):
        redirect = f"  -> {r['redirectlocation']}" if r.get("redirectlocation") else ""
        lines.append(f"{r.get('status', ''):<7}{r.get('length', ''):>9}{r.get('words', ''):>8}{r.get('lines', ''):>7}  {r.get('url', '')}{redirect}")
    return lines


_EXTRACT: dict[str, Callable[[str], list[str]]] = {
    "json": _extract_json, "xml": _extract_xml, "csv": _extract_csv, "html": _extract_html, "ffuf": _extract_ffuf,
}


def read_lines(src: Source, limit: int) -> tuple[list[str], int, str]:
    """(lines to show, total lines, note). Never raises: a file that cannot be read becomes a one-line note."""
    try:
        if src.size == 0:
            return ["[This file is empty. The tool produced no output.]"], 1, ""
        extractor = _EXTRACT.get(src.kind)
        if extractor is None or src.size > MAX_PARSE_BYTES:
            lines, total = _stream_lines(src.path, limit)
            return lines, total, ""
        lines = [_clean(ln) for ln in extractor(_read_text(src.path))]
        total = len(lines)
        return (lines if not limit or total <= limit else lines[:limit]), total, ""
    except OSError as exc:
        return [f"[Could not read this file: {exc.__class__.__name__}]"], 1, f"{src.rel}: {exc}"


# --------------------------------------------------------------------------- #
# Fonts and text preparation
# --------------------------------------------------------------------------- #
_MONO_CANDIDATES = [
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf", "/usr/share/fonts/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono.ttf", "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
    "/usr/share/fonts/truetype/liberation2/LiberationMono-Regular.ttf", "/usr/share/fonts/liberation/LiberationMono-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSansMono-Regular.ttf",
]


def _mono_font() -> tuple[str, bool]:
    """(font name, supports full Unicode). Uses an installed monospace TrueType font if there is one, else Courier."""
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    for path in _MONO_CANDIDATES:
        if Path(path).is_file():
            try:
                pdfmetrics.registerFont(TTFont("LasyMono", path))
                return "LasyMono", True
            except Exception:  # noqa: BLE001 - a broken font file must not stop the report
                continue
    return "Courier", False


def _latin(text: str) -> str:
    """Courier and Helvetica only cover Latin-1 and Windows-1252: show anything else as '?' instead of a broken glyph."""
    return text.encode("cp1252", "replace").decode("cp1252")


def _esc(value: object) -> str:
    return xml_escape(_latin(str(value)))


def _wrap(lines: list[str], width: int = MONO_WRAP_WIDTH) -> list[str]:
    out: list[str] = []
    for line in lines:
        if len(line) <= width:
            out.append(line)
        else:
            out.extend(textwrap.wrap(line, width=width, break_long_words=True, break_on_hyphens=False,
                                     replace_whitespace=False) or [""])
    return out


# --------------------------------------------------------------------------- #
# Splitting into parts
# --------------------------------------------------------------------------- #
def batch_sections(sections: list[Section], max_bytes: int) -> tuple[list[list[Section]], list[str]]:
    """Group sections into parts without splitting a section. Returns (parts, warnings)."""
    parts: list[list[Section]] = []
    cur: list[Section] = []
    size = 0
    warnings: list[str] = []
    for sec in sections:
        if sec.size > max_bytes:
            warnings.append(f"“{sec.title}” is {sec.size / 1048576:.1f} MB on its own, more than the {max_bytes / 1048576:.0f} MB "
                            "limit per part. It is kept together in one part.")
        if cur and size + sec.size > max_bytes:
            parts.append(cur)
            cur, size = [], 0
        cur.append(sec)
        size += sec.size
    if cur:
        parts.append(cur)
    return parts, warnings


# --------------------------------------------------------------------------- #
# PDF
# --------------------------------------------------------------------------- #
def _build_part(path: Path, project: str, number: int, total: int, sections: list[Section], generated: str,
                limit: int, truncated: list[dict], problems: list[str]) -> int:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (BaseDocTemplate, CondPageBreak, Frame, PageBreak, PageTemplate, Paragraph,
                                    Preformatted, Spacer)
    from reportlab.platypus.tableofcontents import TableOfContents

    mono, _unicode = _mono_font()

    def style(name: str, **kw) -> ParagraphStyle:
        return ParagraphStyle(name=name, **kw)

    S = {
        "title": style("EvCoverTitle", fontName="Helvetica-Bold", fontSize=26, leading=32, alignment=TA_CENTER, spaceAfter=18),
        "sub": style("EvCoverSub", fontName="Helvetica", fontSize=13, leading=18, alignment=TA_CENTER,
                     textColor=colors.HexColor("#444444"), spaceAfter=8),
        "h1": style("EvHeading1", fontName="Helvetica-Bold", fontSize=16, leading=20, spaceBefore=18, spaceAfter=8,
                    textColor=colors.HexColor("#1a1a1a"), keepWithNext=True),
        "h2": style("EvHeading2", fontName="Helvetica-Bold", fontSize=11.5, leading=15, spaceBefore=12, spaceAfter=4,
                    textColor=colors.HexColor("#333333"), keepWithNext=True),
        "meta": style("EvMeta", fontName="Helvetica-Oblique", fontSize=8.5, leading=11, textColor=colors.HexColor("#666666"), spaceAfter=6),
        "mono": style("EvMono", fontName=mono, fontSize=7.5, leading=9, textColor=colors.HexColor("#111111")),
        "omit": style("EvOmitted", fontName="Helvetica-Oblique", fontSize=8.5, leading=12, textColor=colors.HexColor("#b34700"),
                      spaceBefore=4, spaceAfter=10),
    }

    class Doc(BaseDocTemplate):
        def __init__(self, filename, **kw):
            super().__init__(filename, **kw)
            frame = Frame(self.leftMargin, self.bottomMargin, self.width, self.height, id="normal", topPadding=0, bottomPadding=0)
            self.addPageTemplates([PageTemplate(id="evidence", frames=[frame], onPage=self._decorate)])

        def _decorate(self, canvas, doc):
            canvas.saveState()
            w, h = doc.pagesize
            canvas.setFont("Helvetica", 8)
            canvas.setFillColor(colors.HexColor("#555555"))
            canvas.drawString(doc.leftMargin, h - 14 * mm, _latin(f"{project} - Evidence Report (Part {number} of {total})"))
            canvas.drawRightString(w - doc.rightMargin, h - 14 * mm, generated)
            canvas.setStrokeColor(colors.HexColor("#cccccc"))
            canvas.line(doc.leftMargin, h - 15 * mm, w - doc.rightMargin, h - 15 * mm)
            canvas.drawCentredString(w / 2.0, 10 * mm, f"Page {doc.page}")
            canvas.line(doc.leftMargin, 13 * mm, w - doc.rightMargin, 13 * mm)
            canvas.restoreState()

        def afterFlowable(self, flowable):
            if isinstance(flowable, Paragraph):
                n = flowable.style.name
                if n == "EvHeading1":
                    self.notify("TOCEntry", (0, flowable.getPlainText(), self.page))
                elif n == "EvHeading2":
                    self.notify("TOCEntry", (1, flowable.getPlainText(), self.page))

    doc = Doc(str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=22 * mm, bottomMargin=20 * mm,
              title=_latin(f"{project} - Evidence Report - Part {number}"), author="lasy")

    story: list = [Spacer(1, 38 * mm), Paragraph(_esc(APP_TITLE), S["title"]), Paragraph(_esc(project), S["sub"]),
                   Paragraph(f"Part {number} of {total}", S["sub"]), Paragraph(f"Generated: {_esc(generated)}", S["sub"]),
                   Spacer(1, 10 * mm)]
    counts: dict[str, int] = {}
    for sec in sections:
        counts[sec.group] = counts.get(sec.group, 0) + 1
    for g in GROUP_ORDER:
        if g in counts:
            story.append(Paragraph(f"{_esc(g)}: {counts[g]} run{'s' if counts[g] != 1 else ''}", S["sub"]))
    story.append(PageBreak())

    story.append(Paragraph("Table of Contents", S["h1"]))
    toc = TableOfContents()
    toc.levelStyles = [
        ParagraphStyle(name="TOCHeading1", fontName="Helvetica-Bold", fontSize=12, leading=16, spaceBefore=8, leftIndent=0),
        ParagraphStyle(name="TOCHeading2", fontName="Helvetica", fontSize=9.5, leading=13, leftIndent=16, textColor=colors.HexColor("#333333")),
    ]
    story += [toc, PageBreak()]

    last_group = None
    for sec in sections:
        if last_group is not None:
            story.append(PageBreak() if sec.group != last_group else CondPageBreak(70 * mm))
        last_group = sec.group
        story.append(Paragraph(_esc(sec.title), S["h1"]))
        story.append(Paragraph(f"Files: {len(sec.sources)} &nbsp;|&nbsp; Size: {sec.size:,} bytes", S["meta"]))
        for src in sec.sources:
            story.append(Paragraph(_esc(src.label), S["h2"]))
            story.append(Paragraph(f"File: {_esc(src.rel)} &nbsp;|&nbsp; Size: {src.size:,} bytes", S["meta"]))
            lines, total_lines, note = read_lines(src, limit)
            if note:
                problems.append(note)
            if not _unicode:
                lines = [_latin(ln) for ln in lines]
            wrapped = _wrap(lines)
            for i in range(0, len(wrapped), CHUNK_LINES):
                story.append(Preformatted("\n".join(wrapped[i:i + CHUNK_LINES]), S["mono"]))
            omitted = total_lines - len(lines)
            if omitted > 0:
                truncated.append({"file": src.rel, "total_lines": total_lines, "shown_lines": len(lines)})
                story.append(Paragraph(f"... {omitted:,} of {total_lines:,} lines omitted (build the report with the complete "
                                       "output option to include every line) ...", S["omit"]))
            story.append(Spacer(1, 6))
    doc.multiBuild(story)
    return doc.page


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def _safe_name(s: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s).strip("._") or "project"


def build_project_report(project_name: str, slug: str, project_dir: Path, out_dir: Path, *,
                         max_lines: int = DEFAULT_MAX_LINES, max_size_mb: float = DEFAULT_MAX_SIZE_MB) -> dict:
    """Build the report. Blocking (run it in a thread). Returns a summary dict; raises ReportError for problems
    the user can fix (nothing to report yet, PDF library missing)."""
    try:
        import reportlab  # noqa: F401
    except ImportError as exc:
        raise ReportError("PDF support is not installed yet. Close lasy, then type lasy again: it installs the missing "
                          "package on start. Or run: ~/lasy/.venv/bin/pip install reportlab", 503) from exc
    if not project_dir.is_dir():
        raise ReportError("This project's results folder was not found. If your Windows drive is not mounted in WSL, "
                          "mount it or restart WSL, then try again.")
    sections = collect_sections(project_dir)
    if not sections:
        raise ReportError("There are no scan results in this project yet. Run a scan first, then build the report.")

    out_dir.mkdir(parents=True, exist_ok=True)
    parts, warnings = batch_sections(sections, int(max_size_mb * 1024 * 1024))
    generated = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    base = f"Evidence_{_safe_name(slug)}_{stamp}"
    truncated: list[dict] = []
    problems: list[str] = []
    built: list[dict] = []
    errors: list[str] = []
    for i, batch in enumerate(parts, 1):
        name = f"{base}.pdf" if len(parts) == 1 else f"{base}_Part{i:02d}.pdf"
        try:
            pages = _build_part(out_dir / name, project_name, i, len(parts), batch, generated, max_lines, truncated, problems)
            built.append({"name": name, "path": out_dir / name, "size_bytes": (out_dir / name).stat().st_size, "pages": pages,
                          "runs": [s.title for s in batch]})
        except Exception as exc:  # noqa: BLE001 - keep going so one bad part does not lose the others
            errors.append(f"Part {i} could not be built: {exc.__class__.__name__}: {exc}")
            try:
                (out_dir / name).unlink()
            except OSError:
                pass
    if not built:
        raise ReportError("The report could not be built. " + " ".join(errors), 500)
    bundle = None
    if len(built) > 1:
        bundle = f"{base}_AllParts.zip"
        with zipfile.ZipFile(out_dir / bundle, "w", zipfile.ZIP_DEFLATED) as z:
            for p in built:
                z.write(p["path"], p["name"])
    return {
        "generated_at": generated,
        "parts": [{k: v for k, v in p.items() if k != "path"} for p in built],
        "zip": bundle,
        "sections": [{"group": s.group, "title": s.title, "files": len(s.sources)} for s in sections],
        "truncated": truncated,
        "warnings": warnings + problems + errors,
        "limit_lines": max_lines,
    }
