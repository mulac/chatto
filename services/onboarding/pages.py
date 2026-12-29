"""Serve one configured brand. No directory mounts on the issuer origin."""

import json
from base64 import b64encode
from hashlib import sha256
from pathlib import Path

from fastapi import HTTPException
from fastapi.responses import HTMLResponse, Response

WEB = Path(__file__).with_name("web")


def mount(api, cfg):
    brand = cfg.brand
    config = json.loads((brand / "brand.json").read_text())
    art = config["art"]
    if brand.name != cfg.slug or art not in ("art.webp", "art.png"):
        raise ValueError("Wrong brand")
    script = (WEB / "join.js").read_bytes()
    integrity = "sha256-" + b64encode(sha256(script).digest()).decode()
    assets = {
        "join.js": (script, "text/javascript"),
        "join.css": (
            (WEB / "join.css").read_bytes() + (brand / "brand.css").read_bytes(),
            "text/css",
        ),
        "mark.svg": ((brand / "mark.svg").read_bytes(), "image/svg+xml"),
        art: ((brand / art).read_bytes(), "image/" + art.split(".")[1]),
        "body.woff2": ((brand.parent / "Inter.woff2").read_bytes(), "font/woff2"),
        "display.ttf": (
            (brand.parent / "SpaceGrotesk_700Bold.ttf").read_bytes(),
            "font/ttf",
        ),
    }
    public = {k: config[k] for k in ("name", "intro", "returning")}
    public["signIn"] = cfg.destination + "/auth/start"

    if config.get("continueSession") is True:
        public["continueSession"] = cfg.destination + "/auth/continue"

    @api.head(cfg.root)
    @api.get(cfg.root)
    def page():
        return HTMLResponse(
            f"""<!doctype html><html lang="en-GB"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>Pocket ID</title><link rel="icon" href="assets/mark.svg">
<link rel="stylesheet" href="assets/join.css"></head><body>
<div id="page"><aside aria-hidden="true"><img src="assets/{art}" alt=""></aside>
<section id="panel"><header><img id="mark" alt="" src="assets/mark.svg"><span></span></header>
<main aria-live="polite"><p>Checking access…</p><noscript>Enable JavaScript to continue.</noscript></main>
<footer></footer></section></div>
<script src="assets/join.js" integrity="{integrity}"></script></body></html>""",
            headers={
                "Content-Security-Policy": f"default-src 'none'; script-src '{integrity}'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
                "Permissions-Policy": "publickey-credentials-create=(self), publickey-credentials-get=(self)",
            },
        )

    @api.get(cfg.root + "config")
    def settings():
        return public

    @api.get(cfg.root + "assets/{filename}")
    def asset(filename: str):
        if filename not in assets:
            raise HTTPException(404)
        data, mime = assets[filename]
        return Response(data, media_type=mime)
