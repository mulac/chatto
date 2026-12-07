#!/usr/bin/env python3
"""Check that the karen60 skip-auth and nginx regexes only match the join landing path.

The invite code itself is not in this repo. These tests use fake codes that match the
public charset and length, plus path-traversal and prefix tricks that must not match.
Run: python3 apps/karen60/skip_auth_routes_test.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

YAML = Path(__file__).with_name("karen60.yaml")
SKIP_RE = re.compile(r"^/join/[A-Za-z0-9_-]{16,64}/?$")
NGINX_RE = re.compile(r"^/join/([A-Za-z0-9_-]{16,64})/?$")
CODE = "A" * 24
GOOD = [
    f"/join/{CODE}",
    f"/join/{CODE}/",
    "/join/" + "aZ_-" * 4,  # 16
    "/join/" + "b" * 64,
    "/join/" + "b" * 64 + "/",
]
BAD = [
    "/",
    "/index.html",
    "/assets/style.css",
    "/assets/img/day-fri.jpg",
    "/healthz",
    "/oauth2/start",
    "/oauth2/start?rd=/",
    "/oauth2/callback",
    "/join",
    "/join/",
    "/join/short",
    "/join/" + "x" * 15,
    "/join/" + "x" * 15 + "/",
    "/join/" + "x" * 65,
    f"/join/{CODE}/index.html",
    f"/join/{CODE}/../",
    f"/join/{CODE}/../../etc/passwd",
    f"/join/{CODE}/../../assets/style.css",
    f"/join/{CODE}/%2e%2e/assets/style.css",
    "/join/../../../etc/passwd",
    "/join/..%2f..%2fassets/style.css",
    "/join/%2e%2e/%2e%2e/assets/style.css",
    f"/{CODE}",
    f"/join/{CODE}/extra",
    f"/join/{CODE}/assets/style.css",
    f"//join/{CODE}",
    f"/join//{CODE}",
    f"/JOIN/{CODE}",
    f"/join/{CODE}/.",
    f"/join/./{CODE}",
    "/join/........",
    f"/join/{CODE}%2f..%2fassets/style.css",
    f"/join/{CODE}%2f",
    f"/join/{CODE}?",
    "join/" + CODE,
    f"/join/{CODE} ",
    f"/join/{CODE}/..",
    "/join/" + "../" + ("a" * 16),
    "/foo/join/" + CODE,
]


def patterns_from_yaml(text: str) -> tuple[list[str], str]:
    skip = re.findall(
        r"--skip-auth-routes=(?:GET|HEAD)=(\^/join/\[A-Za-z0-9_-\]\{16,64\}/\?\$)",
        text,
    )
    nginx = re.findall(
        r"location ~ (\^/join/\(\[A-Za-z0-9_-\]\{16,64\}\)/\?\$)",
        text,
    )
    return skip, (nginx[0] if nginx else "")


def main() -> int:
    text = YAML.read_text()
    skip, nginx = patterns_from_yaml(text)
    if len(skip) != 2:
        print(f"expected two skip-auth-routes in yaml, found {len(skip)}: {skip}", file=sys.stderr)
        return 1
    if not nginx:
        print("nginx location regex not found in yaml", file=sys.stderr)
        return 1
    compiled_skip = re.compile(skip[0])
    compiled_nginx = re.compile(nginx)
    if compiled_skip.pattern != SKIP_RE.pattern:
        print("yaml skip-auth regex drifted from test constant", file=sys.stderr)
        return 1
    if compiled_nginx.pattern != NGINX_RE.pattern:
        print("yaml nginx regex drifted from test constant", file=sys.stderr)
        return 1

    failed = 0
    for path in GOOD:
        for name, rx in (("skip", SKIP_RE), ("nginx", NGINX_RE)):
            if not rx.search(path):
                print(f"FAIL {name} should allow {path!r}")
                failed += 1
    for path in BAD:
        for name, rx in (("skip", SKIP_RE), ("nginx", NGINX_RE)):
            if rx.search(path):
                print(f"FAIL {name} should deny {path!r}")
                failed += 1

    # Decoded traversal forms after a proxy has unescaped %2e / %2f must still miss.
    decoded = [
        f"/join/{CODE}/../assets/style.css",
        f"/join/{CODE}/../",
        "/join/../assets/style.css",
    ]
    for path in decoded:
        if SKIP_RE.search(path) or NGINX_RE.search(path):
            print(f"FAIL decoded traversal should deny {path!r}")
            failed += 1

    if failed:
        print(f"{failed} check(s) failed")
        return 1
    print(f"ok: {len(GOOD)} allowed, {len(BAD) + len(decoded)} denied; yaml regexes match")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
