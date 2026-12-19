#!/usr/bin/env python3
"""Checks the tailnet-only karen60 itinerary manifest.

The site is on the tailnet only at https://karen60.tail1bf2c0.ts.net (Tailscale Ingress,
no Funnel). oauth2-proxy and the /join landing page must be gone. The Ingress object
stays named karen60 (Flux prune is off) and tls.hosts must be karen60 only.

Also checks the pod-template annotation lab.mulac/config-sha256 equals the hash of the
karen60-nginx ConfigMap default.conf, so a config edit always rolls the pod.

Run: python3 apps/karen60/config_test.py [--update]   (--update rewrites the hash)
"""
from __future__ import annotations

import hashlib
import re
import sys
from pathlib import Path

YAML = Path(__file__).with_name("karen60.yaml")
CSP = (
    "default-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "font-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)


def load() -> str:
    return YAML.read_text()


def config_hash(text: str) -> str:
    import yaml

    docs = [d for d in yaml.safe_load_all(text) if d]
    cm = next(d for d in docs if d["kind"] == "ConfigMap" and d["metadata"]["name"] == "karen60-nginx")
    if "place-join-page.sh" in cm.get("data", {}):
        raise SystemExit("karen60-nginx must not still ship place-join-page.sh")
    return hashlib.sha256(cm["data"]["default.conf"].encode()).hexdigest()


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
    text = load()
    rc = check_config_hash(text, "--update" in sys.argv)
    if rc:
        return rc
    text = load()
    import yaml

    docs = [d for d in yaml.safe_load_all(text) if d]
    kinds = {(d["kind"], d["metadata"]["name"]): d for d in docs}

    failed = 0

    def fail(msg: str) -> None:
        nonlocal failed
        print(f"FAIL {msg}", file=sys.stderr)
        failed += 1

    if "oauth2-proxy" in text or "karen60-oauth2-proxy" in text or "skip-auth-route" in text:
        fail("manifest still mentions oauth2-proxy or skip-auth-route")
    if "place-join-page" in text or "join-secret" in text or "join-root" in text or "karen60-join" in text:
        fail("manifest still mentions the /join landing page")
    if re.search(r"listen\s+127\.0\.0\.1", text):
        fail("nginx must not listen on loopback only")

    dep = kinds[("Deployment", "karen60")]
    containers = dep["spec"]["template"]["spec"]["containers"]
    names = [c["name"] for c in containers]
    if names != ["nginx"]:
        fail(f"expected only the nginx container, found {names}")
    nginx = containers[0]
    ports = {(p["name"], p["containerPort"]) for p in nginx.get("ports", [])}
    if ("http", 8080) not in ports:
        fail(f"nginx must expose containerPort 8080 named http, found {ports}")
    inits = dep["spec"]["template"]["spec"].get("initContainers") or []
    if inits:
        fail(f"initContainers should be empty, found {[c['name'] for c in inits]}")
    vol_names = {v["name"] for v in dep["spec"]["template"]["spec"]["volumes"]}
    if vol_names != {"content", "conf", "tmp"}:
        fail(f"unexpected volumes {vol_names}")

    ing = kinds[("Ingress", "karen60")]
    hosts = [h for t in ing["spec"].get("tls") or [] for h in t.get("hosts") or []]
    if hosts != ["karen60"]:
        fail(f"Ingress tls.hosts must be exactly [karen60], found {hosts}")
    if ing["spec"].get("ingressClassName") != "tailscale":
        fail("Ingress ingressClassName must be tailscale")
    anns = ing["metadata"].get("annotations") or {}
    if "tailscale.com/funnel" in anns or "tailscale.com/funnel" in text:
        fail("Ingress must NOT enable tailscale.com/funnel (tailnet only)")
    if "tag:k8s-funnel" in str(anns.get("tailscale.com/tags", "")):
        fail("Ingress must not carry the Funnel tag tag:k8s-funnel")
    if ing["spec"].get("rules"):
        fail("Ingress must use defaultBackend only, found rules")

    svc = kinds[("Service", "karen60")]
    tp = svc["spec"]["ports"][0]["targetPort"]
    if tp != "http":
        fail(f"Service targetPort must stay 'http' (now nginx :8080), found {tp}")

    np_ = kinds[("NetworkPolicy", "karen60-from-tailscale")]
    ports = [p["port"] for rule in np_["spec"]["ingress"] for p in rule.get("ports") or []]
    if ports != [8080]:
        fail(f"NetworkPolicy must allow port 8080 only, found {ports}")

    cm = kinds[("ConfigMap", "karen60-nginx")]
    conf = cm["data"]["default.conf"]
    if CSP not in conf:
        fail("nginx CSP is missing or drifted (need script-src 'self', connect-src 'self', and the existing directives)")
    for needle in (
        "location = /a/script.js",
        "location = /a/recorder.js",
        "location = /a/api/send",
        "location = /a/api/record",
        'location ~ "^/a(/api/websites/',
        "proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
        "absolute_redirect off;",
        "location / { try_files $uri $uri/ =404; }",
        "umami.umami.svc.cluster.local:80",
        "location /friday-dinner/",
        "location /api/friday/",
        "proxy_set_header X-Forwarded-For $http_x_forwarded_for;",
        "proxy_pass http://karen60-friday:8787;",
    ):
        if needle not in conf:
            fail(f"nginx config missing {needle!r}")
    if re.search(r"location\s+/a/\s*\{", conf):
        fail("nginx must not proxy the whole /a/ prefix")
    head, _, _ = conf.partition("server {")
    if "limit_req_zone " not in head:
        fail("limit_req_zone must sit in http context, above server {}")
    for header in (
        'X-Robots-Tag "noindex, nofollow, noarchive, nosnippet"',
        'Referrer-Policy "no-referrer"',
        'X-Content-Type-Options "nosniff"',
        "listen 8080;",
        "location = /healthz",
    ):
        if header not in conf:
            fail(f"nginx config missing {header!r}")
    if "location /join" in conf or 'location ~ "^/join/' in conf:
        fail("nginx still has a /join location")

    pub = Path(__file__).with_name("publish.sh").read_text()
    if "deploy/karen60 -c nginx" not in pub:
        fail("publish.sh must still exec into deploy/karen60 -c nginx")

    if failed:
        print(f"{failed} check(s) failed", file=sys.stderr)
        return 1
    print("ok: tailnet-only nginx manifest, hostname karen60, no Funnel, config hash matches")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
