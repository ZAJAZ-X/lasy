#!/usr/bin/env python3
"""
One-time fix for jwt_tool.py crashing on Python 3.14+ with:

    configparser.InvalidWriteError: Cannot write key # To disable the proxy
    option set this value to: False (no quotes). ...; contains delimiter :

Root cause (confirmed by reading jwt_tool's own source, version 2.3.0):
jwt_tool writes a few human-readable comment lines into its config file by
(ab)using configparser dict keys with no value -- e.g. a "key" that is really
just the text "# To disable the proxy option set this value to: False ...".
That trick relied on configparser never checking whether a key contains the
"=" / ":" delimiter characters. Python 3.14 added that check (CPython
gh-65697 / PR #129270, "Prevent configparser from writing keys it cannot
properly read"), so writing those comment-keys now raises instead of
succeeding. This is a jwt_tool/Python-version incompatibility, not a lasy
bug -- it crashes identically whether you run jwt_tool.py directly or lasy
runs it for you.

This script removes the colons from those 3 comment strings only (the real
settings -- proxy, redir, jwksdynamic, etc. -- are untouched; only the
decorative comment text changes). Safe to re-run; if the file is already
patched it just reports 0 replacements made.

Usage:
    python3 patch_jwt_tool_for_python314.py /path/to/jwt_tool.py
    (or with no argument, defaults to ~/jwt_tool/jwt_tool.py)
"""
import sys
import pathlib

REPLACEMENTS = [
    (
        '# To disable the proxy option set this value to: False (no quotes). '
        'For Docker installations with a Windows host OS set this to: '
        '"host.docker.internal:8080"',
        '# To disable the proxy option set this value to False (no quotes). '
        'For Docker installations with a Windows host OS set this to '
        '"host.docker.internal-8080"',
    ),
    (
        '# To disable following redirects set this value to: False (no quotes)',
        '# To disable following redirects set this value to False (no quotes)',
    ),
    (
        '# Set this to the URL you are hosting your custom JWKS file '
        '(jwttool_custom_jwks.json) - your own server, or maybe use this '
        'cheeky reflective URL (https://httpbin.org/base64/{base64-encoded_JWKS_here})',
        '# Set this to the URL you are hosting your custom JWKS file '
        '(jwttool_custom_jwks.json) - your own server, or maybe use this '
        'cheeky reflective URL (https//httpbin.org/base64/{base64-encoded_JWKS_here})',
    ),
]


def main() -> int:
    target = pathlib.Path(sys.argv[1]).expanduser() if len(sys.argv) > 1 else pathlib.Path("~/jwt_tool/jwt_tool.py").expanduser()
    if not target.is_file():
        print(f"Could not find {target} -- pass the path to your jwt_tool.py as an argument.")
        return 1

    src = target.read_text()
    changed = 0
    for old, new in REPLACEMENTS:
        if old in src:
            src = src.replace(old, new)
            changed += 1

    if changed == 0:
        print(f"No matching text found in {target} -- it may already be patched, "
              "or this is a different jwt_tool version than 2.3.0 (the text won't match exactly).")
        return 0

    target.write_text(src)
    print(f"Patched {changed}/3 comment lines in {target}.")
    print("You're set -- run jwt_tool once more (directly, or from lasy) to let it "
          "write its config file; lasy's v1.2.1 update also handles that first run "
          "automatically from now on.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
