"""
NitroCommerce ID Generator — Python/Flask Backend
Cross-site user identity without third-party cookies.

Layers:
  1. First-party cookie via /sync redirect
  2. ETag tracking via /pixel.gif
  3. JS fingerprint fuzzy-matching via /api/identify
  4. iframe postMessage (reads server-domain cookie)

Deploy: python server.py  (or gunicorn server:app)
"""

from __future__ import annotations

import os
import re
import uuid
import time
import hashlib
import logging
from dotenv import load_dotenv
from flask import (
    Flask, request, redirect, make_response,
    jsonify, Response
)
from flask_cors import CORS
from werkzeug.middleware.proxy_fix import ProxyFix
from pymongo import MongoClient, DESCENDING

load_dotenv()

# ─── Config ────────────────────────────────────────────────────────────────────
APP_HOST   = os.getenv("APP_HOST", "0.0.0.0")
APP_PORT   = int(os.getenv("APP_PORT", 10100))
PUBLIC_URL = os.getenv("PUBLIC_URL", "")
MONGO_URI  = os.getenv("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB   = os.getenv("MONGO_DB", "nitro_idgen")
PREFIX     = "ntrx_"
COOKIE_KEY = "ntrx_visitor_id"
ETAG_KEY   = "ntrx_etag_id"
COOKIE_MAX_AGE = 60 * 60 * 24 * 365 * 10   # 10 years
SIMILARITY_THRESHOLD = 0.60   # 60% component match → same device

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
CORS(app, supports_credentials=True, origins="*",
     expose_headers=["X-Ntrx-Id", "ETag", "Cache-Control"],
     allow_headers=["Content-Type", "Authorization"])

# ─── Database ──────────────────────────────────────────────────────────────────
_mongo_client = None

def get_db():
    global _mongo_client
    if _mongo_client is None:
        _mongo_client = MongoClient(MONGO_URI)
    return _mongo_client[MONGO_DB]

def init_db():
    col = get_db().visitors
    col.create_index("fp_hash")
    col.create_index("etag")
    col.create_index([("updated_at", DESCENDING)])
    log.info("MongoDB initialised: %s / %s", MONGO_URI, MONGO_DB)

init_db()

# ─── Helpers ───────────────────────────────────────────────────────────────────
def new_id() -> str:
    return PREFIX + uuid.uuid4().hex + uuid.uuid4().hex[:16]   # ntrx_ + 48 hex chars

def set_id_cookie(resp: Response, visitor_id: str):
    """Server-set cookie — bypasses Safari ITP 7-day JS cookie cap."""
    is_secure = request.is_secure or request.headers.get("X-Forwarded-Proto") == "https"
    resp.set_cookie(
        COOKIE_KEY,
        visitor_id,
        max_age=COOKIE_MAX_AGE,
        path="/",
        samesite="None" if is_secure else "Lax",   # needed for cross-site iframe reads
        secure=is_secure,
        httponly=False,    # iframe.html needs to read it via JS postMessage
    )

def get_id_from_cookie() -> str | None:
    v = request.cookies.get(COOKIE_KEY)
    return v if v and v.startswith(PREFIX) else None

def fp_similarity(fp_raw_a: str, fp_raw_b: str) -> float:
    """
    Compare two raw fingerprint strings component by component.
    Format: "key=value||key=value||..."
    Returns 0.0–1.0 similarity score.
    """
    def parse(raw):
        parts = {}
        for chunk in raw.split("||"):
            if "=" in chunk:
                k, _, v = chunk.partition("=")
                parts[k.strip()] = v.strip()
        return parts

    a = parse(fp_raw_a)
    b = parse(fp_raw_b)

    # Weight stable hardware signals higher
    weights = {
        "webgl":   3.0,
        "audio":   2.5,
        "screen":  1.5,
        "hw":      2.0,
        "fonts":   1.5,
        "tz":      1.0,
        "canvas":  1.0,
        "css":     0.5,
        "nav":     0.5,
    }

    total_weight = 0.0
    matched_weight = 0.0

    all_keys = set(a.keys()) | set(b.keys())
    for k in all_keys:
        w = next((v for prefix, v in weights.items() if k.startswith(prefix)), 0.5)
        total_weight += w
        if a.get(k) and b.get(k) and a[k] == b[k]:
            matched_weight += w

    return matched_weight / total_weight if total_weight else 0.0

def find_by_fingerprint(fp_hash: str, fp_raw: str) -> str | None:
    """Exact hash match first, then fuzzy component match."""
    col = get_db().visitors

    # 1. Exact hash
    doc = col.find_one({"fp_hash": fp_hash}, {"_id": 1})
    if doc:
        return doc["_id"]

    # 2. Fuzzy match — compare against recent 500 records
    best_score = 0.0
    best_id = None
    for d in col.find({}, {"_id": 1, "fp_raw": 1}, sort=[("updated_at", DESCENDING)], limit=500):
        if not d.get("fp_raw"):
            continue
        score = fp_similarity(fp_raw, d["fp_raw"])
        if score > best_score:
            best_score = score
            best_id = d["_id"]

    if best_score >= SIMILARITY_THRESHOLD:
        log.info("Fuzzy match score=%.2f id=%s", best_score, best_id)
        return best_id

    return None

def upsert_visitor(visitor_id: str, fp_hash: str, fp_raw: str, etag: str = None):
    now = int(time.time())
    ua  = request.headers.get("User-Agent", "")
    ip  = request.remote_addr or ""
    get_db().visitors.update_one(
        {"_id": visitor_id},
        {
            "$set":         {"fp_hash": fp_hash, "fp_raw": fp_raw, "updated_at": now, "ua": ua, "ip": ip},
            "$setOnInsert": {"created_at": now, "etag": etag},
        },
        upsert=True,
    )

def add_cors_headers(resp: Response) -> Response:
    origin = request.headers.get("Origin", "*")
    resp.headers["Access-Control-Allow-Origin"]      = origin
    resp.headers["Access-Control-Allow-Credentials"] = "true"
    resp.headers["Access-Control-Expose-Headers"]    = "X-Ntrx-Id, ETag"
    return resp

# ─── Routes ────────────────────────────────────────────────────────────────────

@app.route("/health")
def health():
    return jsonify({"status": "ok", "ts": int(time.time())})


# ── Layer 1: Sync redirect ──────────────────────────────────────────────────────
@app.route("/sync")
def sync():
    """
    Called by id-generator.js when no local ID found.
    Sets a server-side HttpOnly cookie (bypasses Safari ITP),
    then redirects back with ?ntrx_id= in the URL.
    """
    ret = request.args.get("ret", "/")

    # Validate redirect target (prevent open redirect)
    if not ret.startswith("http"):
        ret = "/"

    visitor_id = get_id_from_cookie() or new_id()

    # Append ID to return URL
    sep = "&" if "?" in ret else "?"
    redirect_url = f"{ret}{sep}ntrx_id={visitor_id}"

    resp = make_response(redirect(redirect_url, 302))
    set_id_cookie(resp, visitor_id)
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ── Layer 2: ETag pixel ─────────────────────────────────────────────────────────
PIXEL_GIF = (
    b"\x47\x49\x46\x38\x39\x61\x01\x00\x01\x00\x80\x00\x00"
    b"\xff\xff\xff\x00\x00\x00\x21\xf9\x04\x01\x00\x00\x00"
    b"\x00\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02"
    b"\x44\x01\x00\x3b"
)

@app.route("/pixel.gif")
def pixel():
    """
    1×1 transparent GIF. ETag = visitor ID.
    Browser sends If-None-Match on every subsequent request → we return the ID.
    """
    visitor_id = get_id_from_cookie()

    # Check If-None-Match — existing visitor
    inm = request.headers.get("If-None-Match", "")
    if inm and inm.strip('"').startswith(PREFIX):
        etag_id = inm.strip('"')
        if not visitor_id:
            visitor_id = etag_id
        resp = make_response("", 304)
        resp.headers["ETag"]       = f'"{etag_id}"'
        resp.headers["X-Ntrx-Id"] = etag_id
        set_id_cookie(resp, visitor_id)
        return add_cors_headers(resp)

    # New visitor
    if not visitor_id:
        visitor_id = new_id()

    resp = make_response(PIXEL_GIF)
    resp.headers["Content-Type"]  = "image/gif"
    resp.headers["ETag"]          = f'"{visitor_id}"'
    resp.headers["Cache-Control"] = "private, max-age=31536000"
    resp.headers["X-Ntrx-Id"]    = visitor_id
    set_id_cookie(resp, visitor_id)
    return add_cors_headers(resp)


# ── Layer 3: iframe (cross-site first-party cookie read) ────────────────────────
IFRAME_HTML = """<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body>
<script>
(function() {
  var id = document.cookie.match(/(^|;)\\s*ntrx_visitor_id=([^;]+)/);
  if (id && id[2] && id[2].indexOf('ntrx_') === 0) {
    parent.postMessage({ type: 'ntrx_id', id: id[2] }, '*');
  } else {
    parent.postMessage({ type: 'ntrx_id', id: null }, '*');
  }
})();
</script>
</body>
</html>"""

@app.route("/iframe.html")
def iframe():
    resp = make_response(IFRAME_HTML)
    resp.headers["Content-Type"]                   = "text/html"
    resp.headers["Access-Control-Allow-Origin"]    = "*"
    resp.headers["X-Frame-Options"]                = "ALLOWALL"
    resp.headers["Content-Security-Policy"]        = "frame-ancestors *"
    return resp


# ── Layer 4: JS Fingerprint API ─────────────────────────────────────────────────
@app.route("/api/identify", methods=["POST"])
def identify():
    data    = request.get_json(silent=True) or {}
    fp_raw  = data.get("fp_raw", "")
    fp_hash = data.get("fp_hash", "")

    if not fp_raw and not fp_hash:

        return jsonify({"error": "missing fingerprint"}), 400

    # If client sent raw components, compute hash server-side too
    if fp_raw and not fp_hash:
        fp_hash = hashlib.sha256(fp_raw.encode()).hexdigest()

    # Priority: existing cookie > fingerprint match > new ID
    visitor_id = get_id_from_cookie()

    if not visitor_id:
        visitor_id = find_by_fingerprint(fp_hash, fp_raw)

    if not visitor_id:
        visitor_id = new_id()
        log.info("New visitor created: %s", visitor_id)
    else:
        log.info("Returning visitor: %s", visitor_id)

    upsert_visitor(visitor_id, fp_hash, fp_raw)

    resp = make_response(jsonify({"id": visitor_id, "status": "ok"}))
    resp.headers["X-Ntrx-Id"] = visitor_id
    set_id_cookie(resp, visitor_id)
    return add_cors_headers(resp)


# ── Static: id-generator.js ─────────────────────────────────────────────────────
@app.route("/id-generator.js")
def serve_script():
    server = PUBLIC_URL or request.host_url.rstrip("/")
    with open("id-generator.js", "r") as f:
        js = f.read().replace("https://YOUR_SERVER_DOMAIN", server)
    resp = make_response(js, 200)
    resp.headers["Content-Type"] = "application/javascript"
    resp.headers["Cache-Control"] = "public, max-age=300"
    resp.headers["Access-Control-Allow-Origin"] = "*"
    return resp


# ── Demo test page ───────────────────────────────────────────────────────────────
@app.route("/test")
def test_page():
    server = PUBLIC_URL or request.host_url.rstrip("/")
    html = f"""<!DOCTYPE html>
<html>
<head>
  <title>NitroCommerce ID Test</title>
  <style>
    body {{ font-family: monospace; padding: 40px; background: #0d0d0d; color: #00ff88; }}
    h1 {{ color: #fff; }}
    #output {{ background: #111; padding: 20px; border-radius: 8px; min-height: 100px; white-space: pre; }}
  </style>
</head>
<body>
  <h1>NitroCommerce ID Generator — Test</h1>
  <div id="output">Loading...</div>
  <script>var NTRX_SERVER = "{server}";</script>
  <script>
    document.addEventListener('ntrx_ready', function(e) {{
      document.getElementById('output').textContent = 'Visitor ID: ' + e.detail.id;
    }});
  </script>
  <script src="{server}/id-generator.js"></script>
</body>
</html>"""
    return html


if __name__ == "__main__":
    log.info("Starting NitroCommerce ID server on %s:%s", APP_HOST, APP_PORT)
    app.run(host=APP_HOST, port=APP_PORT, debug=False)
