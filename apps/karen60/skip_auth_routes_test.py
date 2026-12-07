#!/usr/bin/env python3
"""Check that the karen60 skip-auth and nginx regexes only match the join landing path.

The invite code itself is not in this repo. These tests use fake codes that match the
public charset and length, plus path-traversal and prefix tricks that must not match.

oauth2-proxy --skip-auth-route is a comma-split stringSlice, so its pattern cannot use
{16,64}. It allows /join/<one-or-more charset chars>. Nginx still enforces 16-64.

Also checks the pod-template annotation lab.mulac/config-sha256 equals the hash of the
karen60-nginx ConfigMap (default.conf + place-join-page.sh), so a config edit always rolls the pod.

Run: python3 apps/karen60/skip_auth_routes_test.py [--update]   (--update rewrites the hash)
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

YAML = Path(__file__).with_name("karen60.yaml")
SKIP_RE = re.compile(r"^/join/[A-Za-z0-9_-]+/?$")
NGINX_RE = re.compile(r"^/join/([A-Za-z0-9_-]{16,64})/?$")
CODE = "A" * 24
GOOD_BOTH = [
    f"/join/{CODE}",
    f"/join/{CODE}/",
    "/join/" + "aZ_-" * 4,  # 16
    "/join/" + "b" * 64,
    "/join/" + "b" * 64 + "/",
]
GOOD_SKIP_ONLY = [
    "/join/short",
    "/join/" + "x" * 15,
    "/join/" + "x" * 15 + "/",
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
    "/join/" + "x" * 65,  # nginx denies; skip-auth + would allow 65, see below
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
# 65-char code: skip-auth (+) allows, nginx (16-64) denies — acceptable (404 after skip).
SKIP_ALLOWS_ALSO = ["/join/" + "x" * 65]


def patterns_from_yaml(text: str) -> tuple[list[str], str]:
    skip = re.findall(
        r"--skip-auth-route=(?:GET|HEAD)=(\^/join/\[A-Za-z0-9_-\]\+/\?\$)",
        text,
    )
    nginx = re.findall(
        r'location ~ "?(\^/join/\(\[A-Za-z0-9_-\]\{16,64\}\)/\?\$)"',
        text,
    )
    return skip, (nginx[0] if nginx else "")


def config_hash(text: str) -> str:
    import yaml

    docs = [d for d in yaml.safe_load_all(text) if d]
    cm = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "karen60-nginx")
    blob = cm["data"]["default.conf"] + "\n---\n" + cm["data"]["place-join-page.sh"]
    return hashlib.sha256(blob.encode()).hexdigest()


def check_config_hash(text: str, update: bool) -> int:
    want = config_hash(text)
    m = re.search(r'lab\.mulac/config-sha256: "([0-9a-f]{64})"', text)
    if not m:
        print("pod-template annotation lab.mulac/config-sha256 missing", file=sys.stderr)
        return 1
    if m.group(1) == want:
        return 0
    if update:
        YAML.write_text(text.replace(m.group(1), want))
        print(f"updated lab.mulac/config-sha256 -> {want}")
        return 0
    print(f"lab.mulac/config-sha256 is stale; expected {want} (run with --update)", file=sys.stderr)
    return 1


def main() -> int:
    text = YAML.read_text()
    rc = check_config_hash(text, "--update" in sys.argv)
    if rc:
        return rc
    text = YAML.read_text()
    skip, nginx = patterns_from_yaml(text)
    if len(skip) != 2:
        print(f"expected two skip-auth-route in yaml, found {len(skip)}: {skip}", file=sys.stderr)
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
    for path in GOOD_BOTH:
        for name, rx in (("skip", SKIP_RE), ("nginx", NGINX_RE)):
            if not rx.search(path):
                print(f"FAIL {name} should allow {path!r}")
                failed += 1
    for path in GOOD_SKIP_ONLY:
        if not SKIP_RE.search(path):
            print(f"FAIL skip should allow {path!r}")
            failed += 1
        if NGINX_RE.search(path):
            print(f"FAIL nginx should deny {path!r}")
            failed += 1
    for path in BAD:
        if path in SKIP_ALLOWS_ALSO:
            if not SKIP_RE.search(path):
                print(f"FAIL skip should allow {path!r}")
                failed += 1
            if NGINX_RE.search(path):
                print(f"FAIL nginx should deny {path!r}")
                failed += 1
            continue
        for name, rx in (("skip", SKIP_RE), ("nginx", NGINX_RE)):
            if rx.search(path):
                print(f"FAIL {name} should deny {path!r}")
                failed += 1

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
    print(
        f"ok: {len(GOOD_BOTH)} allowed by both, {len(GOOD_SKIP_ONLY)} skip-only, "
        f"{len(BAD) + len(decoded)} otherwise denied; yaml regexes match"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
