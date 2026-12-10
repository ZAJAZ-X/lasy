"""Postman collection + environment -> a flat, unique list of (method, URL).

No subprocess, no network: this only reads the JSON files the user uploads. The hard part is
real-world Postman exports, which vary a lot:

- A collection's "item" array is a tree: folders nest further "item" arrays; only leaves carry
  a "request". Folders and requests can each be individually disabled.
- A request's "url" is sometimes a plain string and sometimes an object ({raw, protocol, host,
  path, query, variable}); when "raw" is present we trust it (it is what Postman itself shows and
  keeps in sync); otherwise we rebuild it from the parts, including colon-style path variables
  (":id") from the url's own "variable" array.
- "{{double-brace}}" variables can be defined at global, environment, collection or folder scope,
  and the project's whole point is that several collections and several environment files can be
  uploaded together without lasy being told which environment belongs to which collection. We
  resolve every double-brace variable against the union of everything uploaded (environment files
  win over collection/folder scope, matching Postman's own precedence), and if a name is still
  unresolved after that we leave "{{it}}" exactly as written rather than guessing, and flag it.
- Very old (2016-era) "v1" collections use a flat top-level "requests" array instead of "item"/
  "info"; handled as a fallback so an old export does not just fail outright.

Everything that could not be used (a bad file, a disabled item, a request with no URL at all,
an unresolved variable) is reported in "notes" and "warnings" rather than silently dropped or
silently guessed, so the user can see at a glance what needs a second look.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from ..engine import ScanContext, StageError

MAX_ROWS = 20000
VAR_RE = re.compile(r"\{\{\s*([^{}]+?)\s*\}\}")
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "COPY", "LOCK", "UNLOCK",
           "PROPFIND", "PROPPATCH", "MOVE", "MKCOL", "TRACE", "LINK", "UNLINK", "PURGE", "VIEW"}


class PostmanError(ValueError):
    """A file could not be read at all (bad JSON, or not a Postman file)."""


def parse_json_file(name: str, raw: bytes) -> dict:
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        try:
            text = raw.decode("latin-1")
        except Exception as exc:  # noqa: BLE001
            raise PostmanError(f"{name}: could not be read as text ({exc}).") from None
    try:
        doc = json.loads(text)
    except json.JSONDecodeError as exc:
        raise PostmanError(f"{name}: not valid JSON ({exc.msg} at line {exc.lineno}).") from None
    if not isinstance(doc, dict):
        raise PostmanError(f"{name}: not a Postman collection or environment file (top level is not an object).")
    return doc


def classify(doc: dict) -> str:
    """'collection', 'environment', or 'unknown' -- judged by shape, not by which upload box it was dropped in."""
    if isinstance(doc.get("item"), list) and isinstance(doc.get("info"), dict):
        return "collection"
    if isinstance(doc.get("requests"), list) and "item" not in doc:
        return "collection"   # legacy Postman v1 export
    if isinstance(doc.get("values"), list):
        return "environment"
    return "unknown"


def _enabled_values(doc: dict) -> dict[str, str]:
    out: dict[str, str] = {}
    for v in doc.get("values") or []:
        if isinstance(v, dict) and v.get("enabled", True) and v.get("key"):
            out[str(v["key"])] = "" if v.get("value") is None else str(v["value"])
    return out


def _scope_values(var_list) -> dict[str, str]:
    out: dict[str, str] = {}
    for v in var_list or []:
        if isinstance(v, dict) and v.get("enabled", True) and v.get("key"):
            out[str(v["key"])] = "" if v.get("value") is None else str(v["value"])
    return out


def _substitute(text: str, varmap: dict[str, str]) -> tuple[str, set[str]]:
    """Resolve {{vars}}, including a variable whose own value references another one, up to a few
    passes (self-referential variables stop early instead of looping forever)."""
    if not text or "{{" not in text:
        return text, set()
    unresolved: set[str] = set()
    for _ in range(6):
        changed = False

        def repl(m: "re.Match[str]") -> str:
            nonlocal changed
            key = m.group(1).strip()
            if key in varmap:
                changed = True
                return varmap[key]
            unresolved.add(key)
            return m.group(0)

        new_text = VAR_RE.sub(repl, text)
        if new_text == text:
            break
        text = new_text
    # anything left after the passes above is genuinely unresolved
    unresolved = {m.group(1).strip() for m in VAR_RE.finditer(text)}
    return text, unresolved


def _url_string(url_field: Any, varmap: dict[str, str]) -> tuple[str, set[str]]:
    if isinstance(url_field, str):
        return _substitute(url_field, varmap)
    if not isinstance(url_field, dict):
        return "", set()
    raw = url_field.get("raw")
    local_path_vars = {str(v.get("key")): ("" if v.get("value") is None else str(v.get("value")))
                       for v in (url_field.get("variable") or []) if isinstance(v, dict) and v.get("key")}
    merged = {**varmap, **local_path_vars}   # a request's own :pathVar defs win over the general pool

    def _colon_params(text: str) -> str:
        # Postman's OTHER variable syntax: a literal ":name" path segment, defined in this request's
        # own url.variable list. Only replace names we actually have a value for (never a blind
        # ":word" sweep, which would also match a port number such as "host:8080").
        for key, val in local_path_vars.items():
            text = re.sub(rf":{re.escape(key)}\b", val, text)
        return text

    if raw:
        return _substitute(_colon_params(raw), merged)
    protocol = url_field.get("protocol") or "http"
    host = url_field.get("host")
    host_s = ".".join(host) if isinstance(host, list) else (host or "")
    path = url_field.get("path")
    path_s = "/".join(str(p) for p in path) if isinstance(path, list) else (path or "")
    query = [q for q in (url_field.get("query") or []) if isinstance(q, dict) and q.get("enabled", True) and q.get("key")]
    qs = "&".join(f"{q['key']}={q.get('value', '')}" for q in query)
    port = url_field.get("port")
    hostport = f"{host_s}:{port}" if port else host_s
    built = f"{protocol}://{hostport}/{path_s}".rstrip("/") if host_s else path_s
    if qs:
        built += f"?{qs}"
    return _substitute(_colon_params(built), merged)


def _walk(items, vars_stack: list[dict[str, str]], src: str, out: list[dict], stats: dict) -> None:
    for item in items or []:
        if not isinstance(item, dict):
            continue
        if item.get("disabled"):
            stats["skipped_disabled"] += 1
            continue
        name = item.get("name") or "(unnamed)"
        if isinstance(item.get("item"), list):   # a folder: descend, adding its own variable scope
            folder_vars = _scope_values(item.get("variable"))
            _walk(item["item"], vars_stack + [folder_vars] if folder_vars else vars_stack, src, out, stats)
            continue
        req = item.get("request")
        if not isinstance(req, dict):
            if req is not None:   # e.g. a bare request string in very old exports: "request": "https://..."
                stats["skipped_other"] += 1
            continue
        if req.get("disabled"):
            stats["skipped_disabled"] += 1
            continue
        method = str(req.get("method") or "GET").upper()
        if method not in METHODS:
            stats["weird_method"].add(method)
        varmap: dict[str, str] = {}
        for layer in vars_stack:
            varmap.update(layer)
        url, unresolved = _url_string(req.get("url"), varmap)
        if not url:
            stats["skipped_no_url"] += 1
            continue
        out.append({"method": method, "url": url, "source": src, "name": name, "unresolved": sorted(unresolved)})
        if unresolved:
            stats["unresolved_vars"].update(unresolved)


def _walk_legacy_v1(requests, src: str, out: list[dict], stats: dict) -> None:
    for r in requests or []:
        if not isinstance(r, dict):
            continue
        url, unresolved = _substitute(str(r.get("url") or ""), {})
        if not url:
            stats["skipped_no_url"] += 1
            continue
        method = str(r.get("method") or "GET").upper()
        out.append({"method": method, "url": url, "source": src, "name": r.get("name") or "(unnamed)", "unresolved": sorted(unresolved)})
        stats["unresolved_vars"].update(unresolved)


def merge(collections: list[tuple[str, dict]], environments: list[tuple[str, dict]],
          misfiled: list[tuple[str, str, str]]) -> dict:
    """collections/environments: [(filename, parsed_json)], already classified by shape.
    misfiled: [(filename, uploaded_as, detected_as)] for files dropped in the "wrong" box."""
    stats = {"skipped_disabled": 0, "skipped_no_url": 0, "skipped_other": 0,
             "weird_method": set(), "unresolved_vars": set(), "dup_env_keys": []}

    env_vars: dict[str, str] = {}
    env_origin: dict[str, str] = {}
    for fname, doc in environments:
        for k, v in _enabled_values(doc).items():
            if k in env_origin and env_vars.get(k) != v:
                stats["dup_env_keys"].append((k, env_origin[k], fname))
            env_vars[k] = v
            env_origin[k] = fname

    rows: list[dict] = []
    seen: dict[tuple[str, str], int] = {}
    truncated = False
    for fname, doc in collections:
        coll_vars = _scope_values(doc.get("variable"))
        base_stack = [coll_vars, env_vars] if coll_vars else [env_vars]   # environment values override collection ones
        out: list[dict] = []
        if isinstance(doc.get("item"), list):
            _walk(doc["item"], base_stack, fname, out, stats)
        else:
            _walk_legacy_v1(doc.get("requests"), fname, out, stats)
        for r in out:
            key = (r["method"], r["url"])
            if key in seen:
                continue
            if len(rows) >= MAX_ROWS:
                truncated = True
                break
            seen[key] = 1
            rows.append(r)

    lines: list[str] = []
    lines.append(f"{len(collections)} collection file(s), {len(environments)} environment/globals file(s) were read.")
    for fname, uploaded_as, detected_as in misfiled:
        lines.append(f"{fname} was put in the {uploaded_as} box, but looks like a {detected_as} file -- it was read as {detected_as}.")
    if stats["skipped_disabled"]:
        lines.append(f"{stats['skipped_disabled']} request(s)/folder(s) were skipped: disabled in the collection.")
    if stats["skipped_no_url"]:
        lines.append(f"{stats['skipped_no_url']} request(s) had no usable URL and were skipped.")
    if stats["skipped_other"]:
        lines.append(f"{stats['skipped_other']} other item(s) were not recognisable requests and were skipped.")
    if stats["weird_method"]:
        lines.append("Unusual HTTP method(s) kept as-is: " + ", ".join(sorted(stats["weird_method"])) + ".")
    if stats["dup_env_keys"]:
        lines.append(f"{len(stats['dup_env_keys'])} variable(s) were defined with different values in more than one "
                      "environment/globals file; the later file (in upload order) won:")
        for k, first, second in stats["dup_env_keys"][:50]:
            lines.append(f"    {k}: first seen in {first}, overridden by {second}")
    unresolved_rows = [r for r in rows if r["unresolved"]]
    if unresolved_rows:
        names = sorted(stats["unresolved_vars"])
        lines.append(f"{len(unresolved_rows)} endpoint(s) still contain a variable that was not found in any uploaded "
                      f"file, left as \"{{{{name}}}}\" rather than guessed: " + ", ".join(names[:40]) +
                      (f" and {len(names) - 40} more" if len(names) > 40 else "") + ".")
    if truncated:
        lines.append(f"The list was cut at {MAX_ROWS:,} unique endpoints.")
    if not rows:
        lines.append("No requests with a usable URL were found in the uploaded file(s).")

    return {"rows": [{"method": r["method"], "url": r["url"]} for r in rows],
            "notes": {"lines": lines, "unresolved_count": len(unresolved_rows), "misfiled": misfiled},
            "unresolved_count": len(unresolved_rows), "total": len(rows), "truncated": truncated}


def build(project, files: list[tuple[str, str, bytes]]):
    """files: [(filename, uploaded_as, raw_bytes)], uploaded_as is "collection" or "environment"
    (the box it was dropped in -- classify() below decides what it actually is)."""
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")

    async def body(ctx: ScanContext) -> None:
        folder = Path(project.folder) / "extratools" / f"postman-{stamp}-{ctx.scan_id}"
        folder.mkdir(parents=True, exist_ok=True)
        collections, environments, misfiled, bad_files = [], [], [], []
        for name, uploaded_as, raw in files:
            try:
                doc = parse_json_file(name, raw)
            except PostmanError as exc:
                bad_files.append(str(exc))
                continue
            (folder / name).write_bytes(raw)
            kind = classify(doc)
            if kind == "unknown":
                bad_files.append(f"{name}: does not look like a Postman collection or environment file -- skipped.")
                continue
            if kind != uploaded_as:
                misfiled.append((name, uploaded_as, kind))
            (collections if kind == "collection" else environments).append((name, doc))
        if not collections:
            raise StageError("No usable Postman collection file was found. " + (" ".join(bad_files) if bad_files else
                              "Upload at least one collection (.json) exported from Postman."))
        result = merge(collections, environments, misfiled)
        if bad_files:
            result["notes"]["lines"] = bad_files + result["notes"]["lines"]
        endpoints_txt = folder / "endpoints.txt"
        endpoints_txt.write_text("\n".join(f"{r['method']}  {r['url']}" for r in result["rows"]) + "\n", encoding="utf-8")
        ctx.add_output(endpoints_txt)
        ctx.emit(f"Read {len(collections)} collection file(s) and {len(environments)} environment/globals file(s).")
        for line in result["notes"]["lines"]:
            ctx.emit(f"  {line}")
        ctx.emit(f"\n{result['total']} unique endpoint(s) found.")
        ctx.store_result(result)

    return body
