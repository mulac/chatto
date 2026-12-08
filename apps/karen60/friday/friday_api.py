#!/usr/bin/env python3
"""Friday dinner order API for karen.wallbridge.dev (Crabtree, Fri 11 Dec 2026).

Standard library only (Python 3.9+). One process, one SQLite file.

Public (family) endpoints, behind the site's normal sign-in:
  GET  /api/friday/status                 cutoff + whether ordering is open
  GET  /api/friday/order?key=<name>       look up an order by first name (+ X-Edit-Token for private notes)
  POST /api/friday/order                  create or replace an order (JSON)

Organiser endpoints, need "Authorization: Bearer <ORGANISER_KEY>":
  GET    /api/friday/admin/orders         full JSON incl. dietary notes
  GET    /api/friday/admin/export.csv     one row per person (kitchen sheet)
  GET    /api/friday/admin/tally.csv      totals per dish, GF counts, sides, dietary notes
  DELETE /api/friday/admin/order?key=<k>  remove an order

Config (environment variables):
  FRIDAY_DB            SQLite path              (default ./friday.db)
  FRIDAY_MENU          path to menu.json        (default ../site/friday-dinner/menu.json)
  FRIDAY_ORGANISER_KEY organiser secret (required for admin endpoints; if unset they return 503)
  FRIDAY_HOST/PORT     bind address             (default 127.0.0.1:8787)
  FRIDAY_STATIC        dev only: also serve this folder (with the production CSP) for local tests
"""
import csv, hashlib, hmac, io, json, os, re, secrets, sqlite3, sys, threading, time, unicodedata
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

HERE = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("FRIDAY_DB", os.path.join(HERE, "friday.db"))
MENU_PATH = os.environ.get("FRIDAY_MENU", os.path.join(HERE, "..", "site", "friday-dinner", "menu.json"))
ORGANISER_KEY = os.environ.get("FRIDAY_ORGANISER_KEY", "")
STATIC_DIR = os.environ.get("FRIDAY_STATIC", "")
MAX_BODY = 32 * 1024
MAX_PEOPLE = 12
API = "/api/friday"

_lock = threading.Lock()
_rate = {}  # ip -> [timestamps]


# ---------- menu ----------
def load_menu():
    with open(MENU_PATH, encoding="utf-8") as f:
        return json.load(f)


def menu_index(menu, kind="adult"):
    """Dish lookup for adults (main menu) or children (kids' menu, 12 and under)."""
    src = menu["kids"]["courses"] if kind == "child" else menu["courses"]
    dishes = {}
    for c in src:
        for d in c["dishes"]:
            dishes[(c["id"], d["id"])] = d
    sides = {s["id"]: s for s in menu["sides"]}
    return dishes, sides


def cutoff_dt(menu):
    return datetime.fromisoformat(menu["cutoff"])


def is_open(menu):
    return datetime.now(timezone.utc) < cutoff_dt(menu)


# ---------- db ----------
def db():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("""CREATE TABLE IF NOT EXISTS orders(
        key TEXT PRIMARY KEY, display_name TEXT NOT NULL, token_hash TEXT NOT NULL,
        payload TEXT NOT NULL, created_at TEXT NOT NULL, updated_at TEXT NOT NULL)""")
    con.execute("""CREATE TABLE IF NOT EXISTS history(
        id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, at TEXT NOT NULL, action TEXT NOT NULL, payload TEXT)""")
    return con


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def norm_key(s):
    s = unicodedata.normalize("NFKD", s or "")
    s = "".join(ch for ch in s if not unicodedata.combining(ch))
    return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()


def clean(s, n):
    s = unicodedata.normalize("NFC", str(s or ""))
    s = "".join(ch for ch in s if ch >= " " and ch != "\x7f")
    return re.sub(r"[ \t]+", " ", s).strip()[:n]


def hash_token(t):
    return hashlib.sha256(t.encode()).hexdigest()


class ApiError(Exception):
    def __init__(self, status, code, message, **extra):
        self.status, self.code, self.message, self.extra = status, code, message, extra


# ---------- validation ----------
def validate(body, menu):
    sides = menu_index(menu)[1]
    name = clean(body.get("name"), 30)
    if not name or not norm_key(name):
        raise ApiError(400, "name_required", "Please enter your first name.")
    people_in = body.get("people")
    if not isinstance(people_in, list) or not 1 <= len(people_in) <= MAX_PEOPLE:
        raise ApiError(400, "people", f"Please add between 1 and {MAX_PEOPLE} people.")
    people, seen = [], set()
    for i, p in enumerate(people_in):
        if not isinstance(p, dict):
            raise ApiError(400, "people", "Bad person entry.")
        kind = "child" if p.get("kind") == "child" else "adult"
        pname = clean(p.get("name"), 30) if kind == "adult" else ""
        if i == 0:
            kind, pname = "adult", name  # first person is always the person ordering
        if kind == "adult":
            if not pname:
                raise ApiError(400, "person_name", "Please give each adult a first name.", index=i)
            if norm_key(pname) in seen:
                raise ApiError(400, "person_dup", f"“{pname}” appears twice in this order.", index=i)
            seen.add(norm_key(pname))
        dishes, _ = menu_index(menu, kind)
        person = {"kind": kind, "name": pname, "courses": {}}
        for c in menu["courses"]:
            sel = (p.get("courses") or {}).get(c["id"]) or {}
            if sel.get("skip") or not sel.get("dish"):
                person["courses"][c["id"]] = {"skip": True}
                continue
            d = dishes.get((c["id"], sel["dish"]))
            if not d:
                raise ApiError(400, "dish", f"Unknown {c['label'].lower()}.", index=i)
            out = {"dish": d["id"], "name": d["name"] + (" (kids)" if kind == "child" else "")}
            if sel.get("gf"):
                if not d.get("gf"):
                    raise ApiError(400, "gf", f"{d['name']} is not available gluten free.", index=i)
                out["gf"] = True
            if d.get("choice"):
                opt = sel.get("choice")
                if opt not in d["choice"]["options"]:
                    raise ApiError(400, "choice", f"Please choose: {d['choice']['label'].lower()} for {d['name']}.", index=i)
                out["choice"] = opt
            if d.get("scoops"):
                fl = sel.get("flavours")
                if (not isinstance(fl, list) or not 1 <= len(fl) <= d["scoops"]["max"]
                        or any(f not in d["scoops"]["flavours"] for f in fl)):
                    raise ApiError(400, "scoops", f"Please choose 1 to {d['scoops']['max']} scoops for {d['name']}.", index=i)
                out["flavours"] = fl
            person["courses"][c["id"]] = out
        person["needs_gf"] = bool(p.get("needs_gf")) and kind == "adult"  # the kids' menu has no gluten-free information
        sides_in = p.get("sides")
        if sides_in is None:
            sides_in = []
        if not isinstance(sides_in, list) or any(not isinstance(x, str) for x in sides_in):
            raise ApiError(400, "side", "Sides must be a list.", index=i)
        picked = []
        for x in sides_in:
            if x not in sides:
                raise ApiError(400, "side", "Unknown side.", index=i)
            if x in picked:
                raise ApiError(400, "side", "The same side was picked twice.", index=i)
            picked.append(x)
        person["sides"] = [x for x in sides if x in picked]  # canonical menu order
        person["dietary"] = clean(p.get("dietary"), 300) if p.get("dietary") is not None else None  # None = keep
        people.append(person)
    return {"name": name, "people": people, "note": clean(body.get("note"), 300) if body.get("note") is not None else None}


def store_order(body, token, menu):
    """Create or replace. Same normalised first name = same order (no duplicates)."""
    data = validate(body, menu)
    key = norm_key(data["name"])
    with _lock, db() as con:
        # an adult named in somebody else's order cannot be ordered for again
        for r in con.execute("SELECT key, payload FROM orders WHERE key != ?", (key,)):
            other = json.loads(r["payload"])
            for op in other["people"]:
                if op["kind"] == "adult":
                    for p in data["people"]:
                        if p["kind"] == "adult" and norm_key(p["name"]) == norm_key(op["name"]):
                            raise ApiError(409, "duplicate_person",
                                           f"{p['name']} already appears in another order. If that was you, use “Already ordered?” and enter your first name to change it.",
                                           person=p["name"])
        row = con.execute("SELECT * FROM orders WHERE key=?", (key,)).fetchone()
        now = now_iso()
        if row:
            old = json.loads(row["payload"])
            # keep earlier private notes when the client sends null (edit from a device without the private view)
            old_adults = {norm_key(o["name"]): o for o in old["people"] if o["kind"] == "adult"}
            old_kids = [o for o in old["people"] if o["kind"] == "child"]
            kid_i = 0
            for p in data["people"]:
                if p["kind"] == "child":
                    prev = old_kids[kid_i] if kid_i < len(old_kids) else None
                    kid_i += 1
                else:
                    prev = old_adults.get(norm_key(p["name"]))
                if p["dietary"] is None:
                    p["dietary"] = prev.get("dietary", "") if prev else ""
            if data["note"] is None:
                data["note"] = old.get("note", "")
            token_ok = bool(token) and hmac.compare_digest(hash_token(token), row["token_hash"])
            # Anyone signed in may change an order by first name, but only the original device (token) can ever read
            # its private notes back. A non-token editor keeps the existing token_hash and receives no token.
            new_token = token if token_ok else None
            con.execute("UPDATE orders SET display_name=?, payload=?, updated_at=? WHERE key=?",
                        (data["name"], json.dumps(data, ensure_ascii=False), now, key))
            action = "update"
        else:
            for p in data["people"]:
                if p["dietary"] is None:
                    p["dietary"] = ""
            if data["note"] is None:
                data["note"] = ""
            new_token = secrets.token_urlsafe(24)
            con.execute("INSERT INTO orders(key,display_name,token_hash,payload,created_at,updated_at) VALUES(?,?,?,?,?,?)",
                        (key, data["name"], hash_token(new_token), json.dumps(data, ensure_ascii=False), now, now))
            action = "create"
        con.execute("INSERT INTO history(key,at,action,payload) VALUES(?,?,?,?)", (key, now, action, json.dumps(data, ensure_ascii=False)))
        row = con.execute("SELECT * FROM orders WHERE key=?", (key,)).fetchone()
    return row, new_token, action


def get_order(key, token):
    with db() as con:
        row = con.execute("SELECT * FROM orders WHERE key=?", (norm_key(key),)).fetchone()
    if not row:
        return None
    ok = bool(token) and hmac.compare_digest(hash_token(token), row["token_hash"])
    p = json.loads(row["payload"])
    if not ok:  # strip private data
        for person in p["people"]:
            person["has_dietary"] = bool(person.get("dietary"))
            person["dietary"] = None
        p["note"] = None
    return {"key": row["key"], "name": row["display_name"], "updated_at": row["updated_at"], "created_at": row["created_at"],
            "order": p, "private": ok}


# ---------- organiser output ----------
def all_orders():
    with db() as con:
        return [dict(r) for r in con.execute("SELECT * FROM orders ORDER BY created_at")]


def course_text(c, menu_d):
    if c.get("skip"):
        return ""
    s = c["name"]
    if c.get("choice"):
        s += f" ({c['choice']})"
    if c.get("flavours"):
        s += " (" + ", ".join(c["flavours"]) + ")"
    return s


class SafeWriter:
    """csv writer that neutralises spreadsheet formula injection (cells starting = + - @)."""
    def __init__(self, f): self.w = csv.writer(f)
    def writerow(self, row):
        self.w.writerow([("'" + c) if isinstance(c, str) and c[:1] in ("=", "+", "-", "@", "\t", "\r") else c for c in row])


def export_csv(menu):
    out = io.StringIO()
    w = SafeWriter(out)
    w.writerow(["household", "person", "type", "starter", "starter_gf", "main", "main_gf", "dessert", "dessert_gf", "sides", "needs_gluten_free", "dietary_or_allergy", "household_note", "updated_at_utc"])
    side_names = {x["id"]: x["name"] for x in menu["sides"]}
    for r in all_orders():
        o = json.loads(r["payload"])
        for i, p in enumerate(o["people"]):
            kids = [q for q in o["people"] if q["kind"] == "child"]
            label = p["name"] if p["kind"] == "adult" else f"Child {kids.index(p) + 1} (of {r['display_name']})"
            row = [r["display_name"], label, p["kind"]]
            for cid in ("starter", "main", "dessert"):
                c = p["courses"].get(cid, {"skip": True})
                row += [course_text(c, None) or "(skipped)", "GF" if c.get("gf") else ""]
            row += ["; ".join(side_names.get(x, x) for x in p.get("sides", [])), "YES" if p.get("needs_gf") else "", p.get("dietary", ""), o.get("note", "") if i == 0 else "", r["updated_at"]]
            w.writerow(row)
    return out.getvalue()


def tally_csv(menu):
    counts = {}
    gf_counts = {}
    dietary = []
    sides_total = {}
    people_total = 0
    for r in all_orders():
        o = json.loads(r["payload"])
        for p in o["people"]:
            people_total += 1
            if p.get("needs_gf"):
                who = p["name"] if p["kind"] == "adult" else f"a child in {r['display_name']}'s party"
                dietary.append((who, "NEEDS GLUTEN FREE"))
            if p.get("dietary"):
                who = p["name"] if p["kind"] == "adult" else f"a child in {r['display_name']}'s party"
                dietary.append((who, p["dietary"]))
            for cid in ("starter", "main", "dessert"):
                c = p["courses"].get(cid, {"skip": True})
                if c.get("skip"):
                    counts[(cid, "(skipped)")] = counts.get((cid, "(skipped)"), 0) + 1
                    continue
                label = course_text(c, None)
                counts[(cid, label)] = counts.get((cid, label), 0) + 1
                if c.get("gf"):
                    gf_counts[(cid, label)] = gf_counts.get((cid, label), 0) + 1
            for sid in p.get("sides", []):
                sides_total[sid] = sides_total.get(sid, 0) + 1
    out = io.StringIO()
    w = SafeWriter(out)
    w.writerow(["course", "dish", "count", "of_which_gluten_free"])
    order = {c["id"]: i for i, c in enumerate(menu["courses"])}
    for (cid, label), n in sorted(counts.items(), key=lambda kv: (order[kv[0][0]], kv[0][1])):
        w.writerow([cid, label, n, gf_counts.get((cid, label), 0)])
    names = {s["id"]: s["name"] for s in menu["sides"]}
    for sid, q in sides_total.items():
        w.writerow(["side", names.get(sid, sid), q, ""])
    w.writerow([])
    w.writerow(["people_total", people_total])
    w.writerow([])
    w.writerow(["dietary_or_allergy_notes"])
    for who, note in dietary:
        w.writerow([who, note])
    # flag sharing boards ordered once
    sharing = [d for c in menu["courses"] for d in c["dishes"] if d.get("sharing")]
    for d in sharing:
        n = sum(v for (cid, l), v in counts.items() if l.startswith(d["name"]))
        if n == 1:
            w.writerow([])
            w.writerow(["CHECK", f"{d['name']} is for 2 or more but only 1 ordered"])
    return out.getvalue()


# ---------- HTTP ----------
CSP = ("default-src 'none'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; font-src 'self'; script-src 'self'; "
       "connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")


class Handler(BaseHTTPRequestHandler):
    server_version = "friday-api"
    sys_version = ""

    def log_message(self, fmt, *a):  # no IPs/bodies in logs
        sys.stderr.write("%s %s\n" % (self.command, urlparse(self.path).path))

    def send(self, status, body, ctype="application/json; charset=utf-8", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False)
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Robots-Tag", "noindex, nofollow")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def same_origin_ok(self):
        sfs = self.headers.get("Sec-Fetch-Site")
        if sfs and sfs not in ("same-origin", "none"):
            return False
        origin = self.headers.get("Origin")
        if origin:
            host = self.headers.get("X-Forwarded-Host") or self.headers.get("Host", "")
            if urlparse(origin).netloc != host:
                return False
        return True

    def rate_ok(self):
        ip = self.headers.get("X-Forwarded-For", self.client_address[0]).split(",")[0].strip()
        t = time.time()
        q = [x for x in _rate.get(ip, []) if t - x < 60]
        q.append(t)
        _rate[ip] = q
        return len(q) <= 60

    def is_admin(self):
        if not ORGANISER_KEY:
            raise ApiError(503, "no_key", "Organiser key not configured.")
        got = self.headers.get("Authorization", "")
        got = got[7:] if got.startswith("Bearer ") else ""
        if not hmac.compare_digest(got.encode(), ORGANISER_KEY.encode()):
            time.sleep(0.5)
            raise ApiError(401, "unauthorised", "Organiser key required.")

    def handle_any(self, method):
        try:
            u = urlparse(self.path)
            path, qs = u.path.rstrip("/") or "/", parse_qs(u.query)
            if not path.startswith(API):
                if STATIC_DIR and method == "GET":
                    return self.static(path)
                raise ApiError(404, "not_found", "Not found.")
            if not self.rate_ok():
                raise ApiError(429, "rate", "Too many requests; wait a minute.")
            if method != "GET" and not self.same_origin_ok():
                raise ApiError(403, "origin", "Cross-site request refused.")
            menu = load_menu()
            sub = path[len(API):]
            token = self.headers.get("X-Edit-Token", "")
            if sub == "/status" and method == "GET":
                return self.send(200, {"open": is_open(menu), "cutoff": menu["cutoff"], "cutoffLabel": menu["cutoffLabel"]})
            if sub == "/order" and method == "GET":
                res = get_order((qs.get("key") or [""])[0], token)
                return self.send(200, {"found": bool(res), "open": is_open(menu), **(res or {})})
            if sub == "/order" and method == "POST":
                if not is_open(menu):
                    raise ApiError(403, "closed", f"Orders closed at {menu['cutoffLabel']}. Please message Calum.")
                if "application/json" not in self.headers.get("Content-Type", ""):
                    raise ApiError(415, "ctype", "JSON only.")
                n = int(self.headers.get("Content-Length", "0") or 0)
                if n <= 0 or n > MAX_BODY:
                    raise ApiError(413, "size", "Request too large.")
                try:
                    body = json.loads(self.rfile.read(n))
                except ValueError:
                    raise ApiError(400, "json", "Bad JSON.")
                if not isinstance(body, dict):
                    raise ApiError(400, "json", "Bad JSON.")
                row, tok, action = store_order(body, token, menu)
                res = get_order(row["key"], tok or "")
                return self.send(200, {"saved": True, "action": action, "token": tok, "open": True, **res})
            if sub.startswith("/admin/"):
                self.is_admin()
                if sub == "/admin/orders" and method == "GET":
                    return self.send(200, [{**{k: r[k] for k in ("key", "display_name", "created_at", "updated_at")}, "order": json.loads(r["payload"])} for r in all_orders()])
                if sub == "/admin/export.csv" and method == "GET":
                    return self.send(200, export_csv(menu), "text/csv; charset=utf-8", {"Content-Disposition": 'attachment; filename="friday-dinner-orders.csv"'})
                if sub == "/admin/tally.csv" and method == "GET":
                    return self.send(200, tally_csv(menu), "text/csv; charset=utf-8", {"Content-Disposition": 'attachment; filename="friday-dinner-tally.csv"'})
                if sub == "/admin/order" and method == "DELETE":
                    k = norm_key((qs.get("key") or [""])[0])
                    with _lock, db() as con:
                        con.execute("INSERT INTO history(key,at,action,payload) SELECT key,?,'delete',payload FROM orders WHERE key=?", (now_iso(), k))
                        cur = con.execute("DELETE FROM orders WHERE key=?", (k,))
                    return self.send(200, {"deleted": cur.rowcount})
            raise ApiError(404, "not_found", "Not found.")
        except ApiError as e:
            return self.send(e.status, {"error": e.code, "message": e.message, **e.extra})
        except Exception as e:  # never leak internals
            sys.stderr.write("ERROR %r\n" % (e,))
            return self.send(500, {"error": "server", "message": "Something went wrong. Please try again."})

    def static(self, path):
        import mimetypes
        if path.endswith("/") or "." not in os.path.basename(path):
            path = path.rstrip("/") + "/index.html"
        fp = os.path.realpath(os.path.join(STATIC_DIR, path.lstrip("/")))
        if not fp.startswith(os.path.realpath(STATIC_DIR)) or not os.path.isfile(fp):
            raise ApiError(404, "not_found", "Not found.")
        ct = mimetypes.guess_type(fp)[0] or "application/octet-stream"
        if ct.startswith("text/") or ct in ("application/json", "application/javascript"):
            ct += "; charset=utf-8"
        with open(fp, "rb") as f:
            self.send(200, f.read(), ct, {"Content-Security-Policy": CSP})

    def do_GET(self): self.handle_any("GET")
    def do_POST(self): self.handle_any("POST")
    def do_DELETE(self): self.handle_any("DELETE")


def main():
    host = os.environ.get("FRIDAY_HOST", "127.0.0.1")
    port = int(os.environ.get("FRIDAY_PORT", "8787"))
    db().close()
    os.chmod(DB_PATH, 0o600)
    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"friday-api on http://{host}:{port}  db={DB_PATH}", file=sys.stderr)
    srv.serve_forever()


if __name__ == "__main__":
    main()
