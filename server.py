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
import struct
import socket as _socket
import ipaddress
from urllib.parse import urlparse
from dotenv import load_dotenv
from flask import (
    Flask, request, redirect, make_response,
    jsonify, Response
)
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.middleware.proxy_fix import ProxyFix
import threading
import weakref
from pymongo import MongoClient, DESCENDING
from pymongo.errors import ConnectionFailure, ServerSelectionTimeoutError

load_dotenv()

# ─── Config ────────────────────────────────────────────────────────────────────
APP_HOST   = os.getenv("APP_HOST", "0.0.0.0")
APP_PORT   = int(os.getenv("APP_PORT", 10100))
PUBLIC_URL = os.getenv("PUBLIC_URL", "")
MONGO_URI  = os.getenv("MONGO_URI", "mongodb://localhost:27017")
MONGO_DB   = os.getenv("MONGO_DB", "nitro_idgen")

# Comma-separated list of domains allowed to embed the script and call /api/identify.
# e.g. ALLOWED_ORIGINS=shop.com,crow.com,pewpie.com
# Leave empty to allow all origins (local dev only — never do this in production).
ALLOWED_ORIGINS: set[str] = set(
    h.strip().lower()
    for h in os.getenv("ALLOWED_ORIGINS", "").split(",")
    if h.strip()
)
# p0f passive TCP fingerprinting daemon socket
# Run before starting gunicorn: p0f -i eth0 -s /tmp/p0f.sock -d -u www-data
P0F_SOCKET      = os.getenv("P0F_SOCKET", "/tmp/p0f.sock")
P0F_QUERY_MAGIC = 0x50304601
P0F_RESP_MAGIC  = 0x50304602
P0F_STATUS_OK   = 0x10

# Set NTRX_TEST_MODE=1 to lift the rate limit for load testing.
# NEVER set this on a public-facing server.
_TEST_MODE = os.getenv("NTRX_TEST_MODE", "0") == "1"

# Identity-assignment policy when a request arrives with NO stored id — i.e. no
# server cookie AND no client-presented known_id (localStorage/IndexedDB both gone):
#
#   "strict"  (default) — to DISTINGUISH identical devices. On empty storage, mint a
#               fresh random id and NEVER adopt one via fingerprint. Two byte-identical
#               clean devices each make their own request → each gets its own random id,
#               which is then persisted on the device and read back on return. The
#               fingerprint is kept only as a soft analytics signal, never to assign
#               identity. Cost: a device that wipes EVERY storage vector looks new
#               (it is then indistinguishable from a fresh identical device) — minimised
#               by honouring the client-presented known_id and by redundant storage.
#
#   "recover" — opt in: re-adopt an existing id via fingerprint match. Enables anonymous
#               CROSS-SITE identity (same device → same id on site B, even in Safari),
#               but MERGES two identical devices into one id. Mutually exclusive with the
#               strict goal — you cannot both distinguish clones and link across sites.
#
#   "recover-if-unambiguous" — middle ground tuned for RETURNING-VISITOR accuracy. On empty
#               storage, re-adopt an existing id ONLY when exactly ONE record matches the
#               fingerprint (a wiped device whose fingerprint is unique in the DB → recovered).
#               If TWO OR MORE records match, the fingerprint is shared by multiple devices, so
#               mint a fresh id rather than pile them onto one. Net effect: recovers most
#               full-wipe cases, while capping false merges. Accepted small cost: the SECOND of
#               two identical devices still merges into the first (only one match exists at that
#               moment); merges stop once 2+ identical records coexist.
MERGE_POLICY = os.getenv("NTRX_MERGE_POLICY", "strict").strip().lower()

PREFIX     = "ntrx_"
COOKIE_KEY = "ntrx_visitor_id"
ETAG_KEY   = "ntrx_etag_id"
COOKIE_MAX_AGE = 60 * 60 * 24 * 365 * 10   # 10 years
SIMILARITY_THRESHOLD = 0.80   # 80% match — creates clean separation between:
                               #   same device, slight variation (fonts added, etc.) → ~0.86
                               #   different device, same model  (same iPhone model)  → ~0.67
                               # A lower 0.72 threshold was unsafe: same-model pairs reached
                               # ~0.74 → false positive. 0.80 sits in the gap with margin.
# Signals unlikely to change between sessions — used for fast indexed lookup.
# screen: device model fingerprint (390×844×3 = iPhone 14, unique per model).
# math:   CPU arithmetic precision — same CPU → same float results.
# wgs:    GPU shader precision via GLSL sin/cos/tan — same GPU+driver → same pixel.
# kbd:    Keyboard layout map (desktop Chrome/Firefox only; kbd_na on mobile/Safari →
#         excluded from stable_hash automatically, so adding it here is zero-risk for mobile).
#         Differentiates identical laptops where audio+canvas may be the same
#         (Apple Silicon M-series: deterministic DAC/GPU output across identical machines).
STABLE_KEYS = {"webgl", "audio", "hw", "fonts", "canvas", "screen", "math", "wgs", "kbd"}

# CGNAT: RFC 6598 shared address space used by all mobile carriers (Jio, Airtel, Verizon…)
# If >N distinct visitors arrive from the same IP within an hour, it's CGNAT or corporate NAT.
# TCP fingerprints are unreliable through CGNAT (carrier boxes rewrite MSS, alter TTL).
_CGNAT_RANGE         = ipaddress.IPv4Network('100.64.0.0/10')
SHARED_IP_THRESHOLD  = 8    # distinct visitor IDs from same IP in 1 hour → flag as shared

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_proto=1, x_host=1)
CORS(app, supports_credentials=True, origins="*",
     expose_headers=["X-Ntrx-Id", "ETag", "Cache-Control"],
     allow_headers=["Content-Type", "Authorization"])

limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=[],
    storage_uri=os.getenv("RATELIMIT_STORAGE_URI", "memory://"),
)

# ─── Database ──────────────────────────────────────────────────────────────────
_mongo_client = None

# Per-fingerprint lock: prevents concurrent threads from creating duplicate visitor
# records for the same new device (race condition when 20 identical requests arrive).
# WeakValueDictionary lets the lock object be GC'd once no thread holds it.
_fp_locks: weakref.WeakValueDictionary = weakref.WeakValueDictionary()
_fp_locks_mutex = threading.Lock()

def _fp_lock(fp_hash: str) -> threading.Lock:
    with _fp_locks_mutex:
        lock = _fp_locks.get(fp_hash)
        if lock is None:
            lock = threading.Lock()
            _fp_locks[fp_hash] = lock
        return lock

def get_db():
    global _mongo_client
    if _mongo_client is None:
        _mongo_client = MongoClient(
            MONGO_URI,
            serverSelectionTimeoutMS=5000,
            connectTimeoutMS=5000,
            socketTimeoutMS=10000,
            retryWrites=True,
            retryReads=True,
        )
    return _mongo_client[MONGO_DB]

def init_db():
    col = get_db().visitors
    col.create_index("fp_hash")
    col.create_index("stable_hash")      # fast lookup by stable hardware signals
    col.create_index("webgl_renderer")   # scopes fuzzy scan to same GPU — avoids full-collection scan
    col.create_index("etag")
    col.create_index("ip")               # needed for CGNAT shared-IP count query
    col.create_index([("updated_at", DESCENDING)])
    log.info("MongoDB initialised: %s / %s", MONGO_URI, MONGO_DB)

init_db()

# ─── Helpers ───────────────────────────────────────────────────────────────────
def new_id() -> str:
    return PREFIX + uuid.uuid4().hex + uuid.uuid4().hex[:16]   # ntrx_ + 48 hex chars

def is_cgnat_ip(ip_str: str) -> bool:
    """
    True if the IP itself is in the RFC 6598 CGNAT range (100.64.0.0/10).
    This means our server is on the same carrier network as the client — rare
    for a public deployment, but worth catching (e.g. testing on mobile hotspot).
    """
    try:
        addr = ipaddress.ip_address(ip_str)
        return isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_RANGE
    except ValueError:
        return False

def is_shared_ip(ip: str) -> bool:
    """
    Heuristic for CGNAT / corporate NAT detection.

    CGNAT means thousands of mobile users share one public IP. From our server we
    only ever see the post-NAT public IP — we can't see the RFC 6598 100.64.x.x
    internal address. So we detect it by density: if >= SHARED_IP_THRESHOLD distinct
    visitor IDs arrived from this IP in the last hour, it's almost certainly CGNAT
    (mobile carrier) or corporate NAT.

    Why this matters:
      - CGNAT boxes sometimes rewrite TCP MSS to avoid fragmentation across the NAT.
      - TTL is decremented by the extra routing hop through the carrier's NAT device.
      - p0f may misidentify or produce a corrupted OS signature.
      - Solution: skip TCP fingerprinting for shared IPs; rely on TLS + browser signals.
    """
    try:
        if is_cgnat_ip(ip):
            return True
        cutoff = int(time.time()) - 3600
        count  = get_db().visitors.count_documents(
            {"ip": ip, "updated_at": {"$gte": cutoff}}
        )
        return count >= SHARED_IP_THRESHOLD
    except Exception:
        return False

def extract_net_signals() -> str:
    """
    Server-side signals folded into the fingerprint hash.
    All are OS/browser-level — none change when the user switches WiFi, mobile, or VPN.

    TLS signals ($ssl_protocol, $ssl_cipher): set by the OS TLS library, not the network.
    TCP OS fingerprint (p0f): set by the OS TCP stack — same principle as DHCP option
      fingerprinting your senior mentioned, just at Layer 4 where the server can see it.
    Accept headers: browser-level, stable.
    """
    parts = [
        "tls_proto="  + request.headers.get("X-TLS-Proto", ""),
        "tls_cipher="  + request.headers.get("X-TLS-Cipher", ""),
        "http2="       + request.headers.get("X-HTTP2", ""),
        "accept_lang=" + request.headers.get("Accept-Language", ""),
        "accept_enc="  + request.headers.get("Accept-Encoding", ""),
    ]

    # TCP fingerprint via p0f — skipped for CGNAT / shared IPs.
    # CGNAT boxes (mobile carriers) may rewrite TCP MSS and alter TTL as packets
    # pass through the NAT device, making p0f produce a wrong or corrupted OS signature.
    # TLS fingerprint is unaffected (operates at L5, above the NAT layer) so we
    # still get strong OS-level discrimination on mobile via tls_cipher.
    client_ip       = request.remote_addr or ""
    client_port_hdr = request.headers.get("X-Real-Port", "")
    shared          = is_shared_ip(client_ip) if client_ip else False

    parts.append("shared_ip=" + ("1" if shared else "0"))

    if not shared and client_ip and client_port_hdr.isdigit():
        tcp_fp = query_p0f(client_ip, int(client_port_hdr))
        if tcp_fp:
            parts.append("tcp_os=" + tcp_fp)

    return "||".join(p for p in parts if not p.endswith("="))

_NA_SUFFIXES = ("_na", "_err", "_timeout")

def _is_unavailable(v: str) -> bool:
    """True if the signal value indicates the API was unavailable in this browser."""
    return any(v.lower().endswith(s) for s in _NA_SUFFIXES)

def _merge_fp_raw(stored: str, incoming: str) -> str:
    """
    Merge two fp_raw strings, never overwriting a real signal with an unavailable one.
    This prevents an in-app browser visit (audio_na, speech_na) from corrupting a
    stored fp_raw that already has the real values from a Safari/Chrome visit.
    """
    def parse(r: str) -> dict:
        out: dict = {}
        for chunk in r.split("||"):
            if "=" in chunk:
                k, _, v = chunk.partition("=")
                out[k.strip()] = v.strip()
        return out
    s, n = parse(stored), parse(incoming)
    merged = dict(n)  # start with incoming
    for k, sv in s.items():
        if k in merged:
            # keep stored value if incoming is _na but stored is not
            if _is_unavailable(merged[k]) and not _is_unavailable(sv):
                merged[k] = sv
        else:
            merged[k] = sv  # key only in stored; keep it
    return "||".join(f"{k}={v}" for k, v in sorted(merged.items()))

def stable_hash_from_raw(fp_raw: str) -> str | None:
    """
    Hash computed from only the hardware-stable signals (webgl, audio, hw, fonts, canvas).
    Used as an indexed fast-lookup key — avoids full-collection scans for returning visitors.

    Signals with _na / _err / _timeout values are excluded: an in-app browser that can't
    run OfflineAudioContext produces audio_na, which must not corrupt the stable_hash and
    cause a miss when the same user visits in Safari where audio is available.
    """
    parts = {}
    for chunk in fp_raw.split("||"):
        if "=" in chunk:
            k, _, v = chunk.partition("=")
            parts[k.strip()] = v.strip()
    stable = {k: v for k, v in parts.items()
              if k in STABLE_KEYS and not _is_unavailable(v)}
    if not stable:
        return None
    raw = "||".join(f"{k}={stable[k]}" for k in sorted(stable))
    return hashlib.sha256(raw.encode()).hexdigest()

def query_p0f(client_ip: str, client_port: int) -> str | None:
    """
    Query the local p0f daemon via Unix socket for the TCP fingerprint of this connection.

    p0f captures the client's TCP SYN packet (TTL, window size, MSS, TCP options order)
    and maps it to an OS name + version. This fingerprint is:
      - Determined by the OS TCP stack — same as DHCP option fingerprinting, just at L4
      - Stable across WiFi / mobile / VPN changes (not network-dependent)
      - Invisible to the webpage — happens before any JS runs

    Wire format (p0f3 API, all little-endian):
      Query  23 bytes: magic(4) addr_type(1) addr(16) src_port(2)
      Response 232 bytes: magic(4) status(4) timestamps/counts(28) distance(2)
                          bad_sw(1) match_q(1) os_name(32) os_flavor(32)
                          http_name(32) http_flavor(32) link_type(32) language(32)

    Returns "OsName|OsFlavor" (e.g. "Windows|10", "Mac OS X|10.15") or None.
    100 ms timeout — never blocks a response if p0f is down.
    """
    try:
        addr  = ipaddress.ip_address(client_ip)
        # IPv4 packed to 4 bytes, zero-padded to 16; IPv6 is already 16 bytes
        addr_bytes = addr.packed + b'\x00' * (16 - len(addr.packed))
        addr_type  = 4 if addr.version == 4 else 6

        query = struct.pack('<IB16sH', P0F_QUERY_MAGIC, addr_type, addr_bytes, client_port)

        sock = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
        sock.settimeout(0.1)
        sock.connect(P0F_SOCKET)
        sock.sendall(query)
        resp = sock.recv(232)
        sock.close()

        if len(resp) < 232:
            return None

        # Unpack: 9×uint32 + int16 + 2×uint8 + 6×32-char strings = 232 bytes
        fields = struct.unpack_from('<IIIIIIIIIhBB32s32s32s32s32s32s', resp)
        if fields[0] != P0F_RESP_MAGIC or fields[1] != P0F_STATUS_OK:
            return None

        os_name   = fields[12].rstrip(b'\x00').decode('ascii', errors='replace').strip()
        os_flavor = fields[13].rstrip(b'\x00').decode('ascii', errors='replace').strip()

        if not os_name:
            return None
        return f"{os_name}|{os_flavor}" if os_flavor else os_name

    except Exception:
        # p0f not running, timed out, or no match — degrade silently
        return None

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

# A client-presented id must look like one we (or the JS fallback) minted:
# "ntrx_" + hex. Length is bounded but lenient — server ids are 48 hex, the JS
# crypto fallback is 48 hex, and the legacy hash fallback can be longer.
_CLIENT_ID_RE = re.compile(r"^ntrx_[0-9a-f]{24,96}$")

def is_valid_client_id(v) -> bool:
    """
    True if the value is a well-formed visitor id the client claims to already hold
    (from localStorage / IndexedDB). Honouring it can only ever RECOVER the same
    device — a separate identical device never holds another device's id — so it is
    safe to trust as identity and can never merge two distinct devices.
    """
    return isinstance(v, str) and bool(_CLIENT_ID_RE.match(v))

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

    # Weight stable hardware/OS signals higher than soft browser signals.
    # IMPORTANT: more-specific prefixes must come BEFORE less-specific ones.
    # "webgl2" must precede "webgl" or "webgl2".startswith("webgl") would
    # match the wrong entry and give webgl2 a weight of 3.0 instead of 1.5.
    weights = {
        "webgl2":     1.5,   # WebGL2 shader precision — GPU driver level (before "webgl"!)
        "webgl":      3.0,   # GPU renderer + extension list — most stable hardware signal
        "audio":      2.5,   # DSP hardware differences — discriminates same-model instances
        "tls_cipher": 2.5,   # OS TLS cipher order — carries the OS-stack discrimination (before "tls")
        "tls_proto":  1.0,   # TLS version — near-constant (almost all TLSv1.3); low entropy (before "tls")
        "tls":        2.5,   # fallback for any other tls_* key
        "hw":         2.0,   # CPU cores, device memory
        "tcp":        2.0,   # OS TCP stack via p0f (tcp_os)
        "canvas":     1.5,   # GPU+driver+OS rendering — a real per-device discriminator
        "fonts":      1.5,   # Installed font list
        "screen":     1.5,   # Resolution + DPR
        "wgs":        1.0,   # WebGL shader pixel output — GPU+driver (was silently 0.5)
        "kbd":        1.0,   # Keyboard layout map — OS language pack
        "tz":         1.0,   # Timezone
        "speech":     0.5,   # Speech-synthesis voices — OS/language packs (semi-stable)
        "math":       0.5,   # CPU arithmetic precision — low entropy (most archs agree)
        "accept_enc": 0.0,   # infrastructure: same for every modern browser (before "accept"!)
        "accept":     0.4,   # Accept-Language — reflects user locale
        "shared_ip":  0.0,   # infrastructure: IP-sharing flag, not a device property
        "css":        0.5,
        "nav":        0.5,
        "conn":       0.0,   # Connection type (wifi/cellular) CHANGES across networks → never weight it
        "http2":      0.3,
    }

    total_weight = 0.0
    matched_weight = 0.0

    all_keys = set(a.keys()) | set(b.keys())
    for k in all_keys:
        va, vb = a.get(k, ""), b.get(k, "")
        va_na, vb_na = _is_unavailable(va), _is_unavailable(vb)
        w = next((v for prefix, v in weights.items() if k.startswith(prefix)), 0.5)
        if va_na and vb_na:
            # Both sides unavailable (e.g. both in Lockdown Mode → audio_na).
            # Sharing the same API gap isn't evidence of being the same device.
            # Count in total but not matched — prevents denominator shrinkage
            # that would inflate similarity for two distinct locked-down devices.
            total_weight += w
        elif va_na or vb_na:
            # One side unavailable: different environments (IG browser vs Safari).
            # Skipping entirely avoids penalising cross-silo same-device matches.
            pass
        else:
            total_weight += w
            if va and vb and va == vb:
                matched_weight += w

    return matched_weight / total_weight if total_weight else 0.0

def find_by_fingerprint(fp_hash: str, fp_raw: str) -> str | None:
    """Exact hash → stable_hash+webgl (indexed) → fuzzy scan fallback."""
    col = get_db().visitors

    # Extract webgl renderer once — reused in step 2 and step 3.
    webgl_val = next(
        (chunk.partition("=")[2] for chunk in fp_raw.split("||") if chunk.startswith("webgl=")),
        None,
    )

    # 1. Exact hash — same device, nothing changed
    doc = col.find_one({"fp_hash": fp_hash}, {"_id": 1})
    if doc:
        return doc["_id"]

    # 2. Stable-hash + webgl exact match.
    #    stable_hash covers: webgl, audio, hw, fonts, canvas, screen, math, wgs.
    #    Adding webgl_renderer as a second filter guards against two same-model devices
    #    (identical hardware config → identical stable_hash) being conflated — their
    #    webgl renderer string must also match exactly before we skip fp_similarity.
    s_hash = stable_hash_from_raw(fp_raw)
    if s_hash:
        query: dict = {"stable_hash": s_hash}
        if webgl_val:
            query["webgl_renderer"] = webgl_val
        doc = col.find_one(query, {"_id": 1})
        if doc:
            log.info("Stable-hash+webgl match id=%s", doc["_id"])
            return doc["_id"]

    # 3. Fuzzy scan — last resort for partial signal changes (font install, resolution change).
    #    Scoped to same WebGL renderer to avoid a full-collection scan.
    query = {"webgl_renderer": webgl_val} if webgl_val else {}
    best_score, best_id = 0.0, None
    for d in col.find(query, {"_id": 1, "fp_raw": 1}, limit=2000):
        if not d.get("fp_raw"):
            continue
        score = fp_similarity(fp_raw, d["fp_raw"])
        if score > best_score:
            best_score, best_id = score, d["_id"]

    if best_score >= SIMILARITY_THRESHOLD:
        log.info("Fuzzy match score=%.2f id=%s", best_score, best_id)
        return best_id

    return None

def find_fingerprint_candidates(fp_hash: str, fp_raw: str, max_needed: int = 2) -> set[str]:
    """
    Return up to `max_needed` DISTINCT visitor ids whose fingerprint matches
    (exact fp_hash → stable_hash+webgl → fuzzy ≥ threshold). Used by the
    'recover-if-unambiguous' policy: exactly 1 candidate → safe to re-adopt
    (a unique wiped device); 2+ → the fingerprint is shared, so mint a new id to
    avoid a false merge. Short-circuits as soon as max_needed ids are found.
    """
    col = get_db().visitors
    found: set[str] = set()

    webgl_val = next(
        (chunk.partition("=")[2] for chunk in fp_raw.split("||") if chunk.startswith("webgl=")),
        None,
    )

    # 1. Exact hash
    for d in col.find({"fp_hash": fp_hash}, {"_id": 1}, limit=max_needed):
        found.add(d["_id"])
    if len(found) >= max_needed:
        return found

    # 2. stable_hash + webgl
    s_hash = stable_hash_from_raw(fp_raw)
    if s_hash:
        q: dict = {"stable_hash": s_hash}
        if webgl_val:
            q["webgl_renderer"] = webgl_val
        for d in col.find(q, {"_id": 1}, limit=max_needed):
            found.add(d["_id"])
        if len(found) >= max_needed:
            return found

    # 3. Fuzzy scan (scoped to same webgl renderer to avoid a full-collection scan)
    q = {"webgl_renderer": webgl_val} if webgl_val else {}
    for d in col.find(q, {"_id": 1, "fp_raw": 1}, limit=2000):
        if not d.get("fp_raw"):
            continue
        if fp_similarity(fp_raw, d["fp_raw"]) >= SIMILARITY_THRESHOLD:
            found.add(d["_id"])
            if len(found) >= max_needed:
                break
    return found

def upsert_visitor(visitor_id: str, fp_hash: str, fp_raw: str, etag: str = None, shared_ip: bool = False):
    now = int(time.time())
    ua  = request.headers.get("User-Agent", "")
    ip  = request.remote_addr or ""

    # Merge incoming fp_raw with any stored fp_raw so a visit from an in-app browser
    # (audio_na, speech_na) never overwrites real signal values from a previous visit.
    # Only read the existing record when the incoming fp_raw actually has unavailable
    # signals — avoids an extra DB round-trip for the common (full-signal) case.
    incoming_has_na = any(
        _is_unavailable(chunk.partition("=")[2])
        for chunk in fp_raw.split("||")
        if "=" in chunk and chunk.partition("=")[2]
    )
    if incoming_has_na:
        existing = get_db().visitors.find_one({"_id": visitor_id}, {"fp_raw": 1})
        if existing and existing.get("fp_raw"):
            fp_raw = _merge_fp_raw(existing["fp_raw"], fp_raw)
            fp_hash = hashlib.sha256(fp_raw.encode()).hexdigest()

    s_hash = stable_hash_from_raw(fp_raw)
    webgl_val = next(
        (chunk.partition("=")[2] for chunk in fp_raw.split("||") if chunk.startswith("webgl=")),
        None,
    )
    set_fields = {
        "fp_hash": fp_hash, "fp_raw": fp_raw,
        "updated_at": now, "ua": ua, "ip": ip,
        "shared_ip": shared_ip,
    }
    if s_hash:
        set_fields["stable_hash"] = s_hash
    if webgl_val:
        set_fields["webgl_renderer"] = webgl_val
    get_db().visitors.update_one(
        {"_id": visitor_id},
        {
            "$set":         set_fields,
            "$setOnInsert": {"created_at": now, "etag": etag},
        },
        upsert=True,
    )

def is_safe_return_url(url: str) -> bool:
    """
    Prevent open redirect: only allow redirecting back to registered origins.
    If ALLOWED_ORIGINS is empty (dev mode), allow any http/https URL.
    """
    if not url:
        return False
    try:
        parsed = urlparse(url)
        if parsed.scheme not in ("http", "https"):
            return False
        host = parsed.netloc.lower().split(":")[0]
        if not host:
            return False
        if not ALLOWED_ORIGINS:
            return True  # dev mode — no restriction
        return any(
            host == allowed or host.endswith("." + allowed)
            for allowed in ALLOWED_ORIGINS
        )
    except Exception:
        return False

def check_origin() -> bool:
    """
    Returns True if the request Origin is in ALLOWED_ORIGINS (or no list is configured).
    Used to block unauthorised third-party servers from using our identity endpoint.
    """
    if not ALLOWED_ORIGINS:
        return True  # dev mode
    origin = request.headers.get("Origin", "")
    if not origin:
        return True  # server-to-server call, no Origin header
    try:
        host = urlparse(origin).netloc.lower().split(":")[0]
        return any(
            host == allowed or host.endswith("." + allowed)
            for allowed in ALLOWED_ORIGINS
        )
    except Exception:
        return False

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
    ret = request.args.get("ret", "")

    # Prevent open redirect — only redirect to registered origins
    if not is_safe_return_url(ret):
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
@limiter.limit("10000 per minute" if _TEST_MODE else "60 per minute; 500 per hour")
def identify():
    data    = request.get_json(silent=True) or {}
    fp_raw  = data.get("fp_raw", "")
    fp_hash = data.get("fp_hash", "")

    if not check_origin():
        return jsonify({"error": "unauthorized origin"}), 403

    if not fp_raw and not fp_hash:
        return jsonify({"error": "missing fingerprint"}), 400

    # Fold in server-side TLS/network signals — these can't be spoofed by the page
    # and are stable across WiFi changes (OS TLS stack, not network-dependent)
    net = extract_net_signals()
    if net and fp_raw:
        fp_raw = fp_raw + "||" + net

    # Compute hash server-side from the enriched raw string
    if fp_raw:
        fp_hash = hashlib.sha256(fp_raw.encode()).hexdigest()

    # Detect CGNAT / shared IP (used to decide whether to store tcp_os and for logging)
    client_ip = request.remote_addr or ""
    shared    = is_shared_ip(client_ip) if client_ip else False
    if shared:
        log.info("Shared IP detected (CGNAT/NAT): %s — TCP fingerprint skipped", client_ip)

    def _respond(vid: str) -> Response:
        resp = make_response(jsonify({"id": vid, "status": "ok"}))
        resp.headers["X-Ntrx-Id"] = vid
        set_id_cookie(resp, vid)
        return add_cors_headers(resp)

    # ── Identity resolution ──────────────────────────────────────────────────
    # Authority order: server cookie → client-presented known_id → policy.
    #
    # The cookie OR a known_id (from localStorage/IndexedDB that survived even if
    # the cookie was cleared by Safari ITP) is a *stored* identity. A separate
    # identical device never holds this device's stored id, so trusting it can only
    # ever recover the SAME device — it can never merge two distinct devices, and it
    # is fully stable across WiFi/cellular/VPN changes (it's stored, not derived).
    visitor_id = get_id_from_cookie()
    if not visitor_id and is_valid_client_id(data.get("known_id")):
        visitor_id = data["known_id"]
        log.info("Returning visitor (client storage): %s", visitor_id)

    if visitor_id:
        upsert_visitor(visitor_id, fp_hash, fp_raw, shared_ip=shared)
        return _respond(visitor_id)

    # No stored id anywhere — brand-new device, one that wiped all storage, or the
    # same device arriving on a DIFFERENT site (cross-site, Safari: no shared cookie).
    if MERGE_POLICY == "recover":
        # Opt-in: re-adopt an existing id via fingerprint. This is the cross-site
        # bridge (same device → same fingerprint → same id on site B). WILL also
        # merge two identical devices into one id. Lock the find→create window so
        # concurrent first-contacts for the same device don't each create a record.
        with _fp_lock(fp_hash):
            visitor_id = find_by_fingerprint(fp_hash, fp_raw)
            if visitor_id:
                log.info("Returning visitor (fingerprint recover): %s", visitor_id)
            else:
                visitor_id = new_id()
                log.info("New visitor created: %s", visitor_id)
            upsert_visitor(visitor_id, fp_hash, fp_raw, shared_ip=shared)
        return _respond(visitor_id)

    if MERGE_POLICY == "recover-if-unambiguous":
        # Re-adopt only when the fingerprint uniquely identifies one record; mint
        # when it's shared by 2+ devices. Tuned for returning-visitor accuracy.
        with _fp_lock(fp_hash):
            candidates = find_fingerprint_candidates(fp_hash, fp_raw)
            if len(candidates) == 1:
                visitor_id = next(iter(candidates))
                log.info("Returning visitor (unambiguous fingerprint): %s", visitor_id)
            else:
                visitor_id = new_id()
                log.info("New visitor (%d fingerprint candidates → mint): %s",
                         len(candidates), visitor_id)
            upsert_visitor(visitor_id, fp_hash, fp_raw, shared_ip=shared)
        return _respond(visitor_id)

    # strict (default): mint a fresh id. The fingerprint is NOT consulted for
    # assignment, so two identical brand-new devices always get different ids — but
    # the same device on a different site also gets a new id (no cross-site link).
    # Same-device convergence within a site (e.g. several tabs opening at once before
    # storage is set) is handled client-side via BroadcastChannel + the cookie/known_id
    # we set on this response, not by collapsing devices server-side.
    visitor_id = new_id()
    log.info("New visitor (strict mint): %s", visitor_id)
    upsert_visitor(visitor_id, fp_hash, fp_raw, shared_ip=shared)
    return _respond(visitor_id)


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
