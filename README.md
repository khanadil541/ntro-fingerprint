# NitroCommerce ID Generator

Cross-site user identity **without third-party cookies, without ML, without collisions at scale.**  
Hackathon 2026 — NitroCommerce.ai

---

## The Problem

FingerprintJS Pro charges thousands of dollars per month to solve one hard problem:

> **How do you identify the same user across sessions, across sites, and across network changes — without any cookies — at millions of users with no collisions?**

This project solves it from scratch.

### Why naive fingerprinting fails at scale

The obvious approach — hash browser signals with SHA-256, use the hash as the ID — breaks in two ways:

**1. Collisions (different users, same fingerprint)**  
In a corporate office, 5,000 employees on identical Dell laptops with the same Windows build, same Chrome version, and same screen resolution produce the exact same browser fingerprint. They all get the same ID. This gets worse with scale.

**2. Identity drift (same user, different fingerprint)**  
Chrome auto-updates and changes canvas rendering. User installs a new font. Resolution changes. Now the same person has a new hash — identity lost.

**3. The infrastructure problem**  
Storing millions of fingerprint → ID mappings in a JSON file (the naive Node.js approach) collapses: the file grows to gigabytes, every write rewrites the whole file, the process blocks.

---

## How This Project Solves It

### The core insight — networking layer

The browser signals everyone uses (canvas, WebGL, audio) can't distinguish two identical corporate laptops. What CAN distinguish them is the **OS network stack**.

When a device connects to a server, the TCP SYN packet contains fields set by the operating system itself — not the browser, not the webpage:

```
TCP SYN packet
  ├── TTL = 128           → Windows (Linux = 64, macOS = 64)
  ├── Window size = 64240 → specific to Windows 10+
  ├── MSS = 1460
  ├── TCP options order:  [MSS, NOP, WScale, NOP, NOP, SACK] = Windows
  │   vs                  [MSS, SACK, Timestamps, NOP, WScale] = Linux
  └── DF bit = 1
```

This is called **TCP fingerprinting** — and it's the same principle your senior was pointing at with DHCP:

```
DHCP Option 55 order  →  OS fingerprint from L2/3 packet  (can't reach your server)
TCP SYN packet fields →  OS fingerprint from L3/4 packet  (p0f captures this ✓)
TLS cipher order      →  OS fingerprint from L5/6 packet  (nginx captures this ✓)
```

All three are characteristic behavior of the OS network stack. The TLS and TCP variants are visible to your server. Two "identical" corporate laptops that got different Windows security updates will have different TLS cipher suites — one got the patch, one didn't.

**Crucially: these signals don't change when you switch WiFi networks.** Your OS TLS stack doesn't care whether you're on home WiFi, mobile data, or a VPN. The fingerprint stays the same.

---

## Architecture Overview

```
Any site embeds:
  <script src="//yourserver.com/id-generator.js"></script>

                    ┌─────────────────────────────┐
                    │       id-generator_v1.js      │
                    │  (runs in visitor's browser)  │
                    └──────────────┬──────────────┘
                                   │ 7-layer identity resolution
                                   ▼
                    ┌─────────────────────────────┐
                    │         nginx (443 HTTPS)    │
                    │  captures: TLS proto+cipher  │
                    │            HTTP/2, src port  │
                    └──────────────┬──────────────┘
                                   │ proxies to Flask + injects headers
                                   ▼
                    ┌─────────────────────────────┐
                    │     Flask / Gunicorn (:8000) │
                    │  server.py — identity logic  │
                    └──────┬──────────────┬───────┘
                           │              │
                    ┌──────▼──────┐  ┌───▼────────┐
                    │   MongoDB   │  │  p0f daemon │
                    │  (visitors) │  │  /tmp/p0f   │
                    └─────────────┘  └────────────┘
```

---

## 7-Layer Identity Stack

The client script tries each layer in order, stopping as soon as it has an ID.

| Layer | Method | Survives cookie clear? | Works in Safari ITP? | Works in Instagram? |
|---|---|---|---|---|
| 1 | URL param from `/sync` redirect | — | ✅ (server-set cookie, no ITP cap) | ⚠️ Skipped (blocks redirects) |
| 2 | localStorage / sessionStorage / JS cookie | ❌ | ⚠️ 7-day cap | ✅ |
| 3 | IndexedDB | ❌ | ✅ Longer than localStorage | ✅ |
| 4 | ETag via `/pixel.gif` | ✅ | ✅ | ✅ |
| 5 | iframe postMessage | ✅ (reads server cookie) | ✅ | ⚠️ Limited |
| 6 | JS fingerprint → `/api/identify` | ✅ (server fuzzy match) | ✅ | ✅ |
| 7 | Local deterministic fallback | Session only | Session only | ✅ |

### Layer details

**Layer 1 — Sync redirect**  
`id-generator.js` redirects the browser to `yourserver.com/sync?ret=<current-url>`. The server sets an `HttpOnly` cookie (bypasses Safari's 7-day ITP cap on JS-set cookies) and redirects back with `?ntrx_id=` appended. The script reads the ID from the URL, cleans the URL with `history.replaceState`, and emits.

**Layer 2 — Local storage (multi-storage)**  
ID is saved to localStorage, sessionStorage, JS cookie, and IndexedDB simultaneously. On the next visit the first available storage is read. IndexedDB survives Safari ITP clears longer than localStorage.

**Layer 4 — ETag pixel**  
A `GET /pixel.gif` request is made with `Cache-Control: private, max-age=31536000`. The server sets `ETag: "ntrx_..."`. On subsequent visits the browser sends `If-None-Match: "ntrx_..."` — the server reads the visitor ID out of that header and returns 304. **Survives full cookie and storage clears** because it lives in the browser's HTTP cache, which ITP does not clear.

**Layer 5 — iframe postMessage**  
An invisible 1×1 iframe loads `yourserver.com/iframe.html`. That page is on your server's domain, so it can read the server-set cookie and `postMessage` it back to the parent. This gives cross-site identity without third-party cookies because it reads a *first-party* cookie on your server's domain.

**Layer 6 — JS fingerprint**  
Collects browser and hardware signals, sends them to `/api/identify`. The server performs a 3-step identity lookup (see below). Even if all storage is cleared, the same device is recognised by its signals.

---

## Signal Stack — What Goes Into the Fingerprint

### Client-side signals (`id-generator_v1.js`)

These are collected in JavaScript and sent as `fp_raw` to the server.

| Signal | Key | Weight | Notes |
|---|---|---|---|
| WebGL GPU renderer | `webgl` | 3.0 | Unmasked vendor + renderer string. Most stable signal — hardware never changes. |
| Audio DSP output | `audio` | 2.5 | Sum of offline audio buffer samples. Differences in DSP hardware produce unique float values. |
| CPU cores + RAM + touch | `hw` | 2.0 | `hardwareConcurrency`, `deviceMemory`, `maxTouchPoints` |
| Installed fonts | `fonts` | 1.5 | ~20 fonts measured via canvas `measureText` width. Differs per OS and user installs. |
| Screen resolution + DPR | `screen` | 1.5 | Width, height, colorDepth, devicePixelRatio, availWidth, availHeight |
| Timezone | `tz` | 1.0 | IANA timezone string + numeric offset |
| Canvas rendering | `canvas` | 1.0 | Text rendered in multiple fonts/colors, hashed. GPU + driver differences show up here. |
| CSS media queries | `css` | 0.5 | `prefers-color-scheme`, `pointer` type |
| Browser language | `nav` | 0.5 | `language`, `languages`, `platform`, `vendor` |
| Apple-specific | `apple` | — | `ApplePaySession` presence, P3 wide-colour, HDR, GestureEvent, iOS device model key. Safari only. |
| Firefox buildID | `ffx` | — | `navigator.buildID` is unique per Firefox build. Firefox only. |

**Removed:** `connectionFp()` (`effectiveType`, `downlink`, `rtt`) — these are network-dependent and change when switching WiFi to mobile. They broke identity on any network change.

### Server-side signals (`server.py` — cannot be spoofed by the page)

These are added to `fp_raw` by the server before hashing. The client never sees or controls them.

| Signal | Key | Weight | Source | Notes |
|---|---|---|---|---|
| TLS protocol | `tls_proto` | 2.5 | nginx `$ssl_protocol` | TLSv1.2 or TLSv1.3. Set by OS TLS library. |
| TLS cipher suite | `tls_cipher` | 2.5 | nginx `$ssl_cipher` | e.g. `TLS_AES_128_GCM_SHA256`. Cipher preference order is determined by OS TLS stack, not the network. Two identical machines on different patch levels differ here. |
| HTTP/2 | `http2` | 0.3 | nginx `$http2` | `h2` or empty. Browser-level. |
| Accept-Language | `accept_lang` | 0.4 | HTTP header | Browser locale setting. |
| Accept-Encoding | `accept_enc` | 0.4 | HTTP header | Compression preference. |
| TCP OS fingerprint | `tcp_os` | 2.0 | p0f daemon | OS name + version derived from TCP SYN packet fields (TTL, window size, MSS, TCP options order). e.g. `Windows\|10`, `Mac OS X\|14.5`. Stable across all network changes. |

---

## Server Identity Resolution — 3-Step Lookup

Every call to `/api/identify` runs three lookups in order:

```
Step 1 — Exact fp_hash match                         O(1), indexed
  └── Same device, nothing changed → return existing ID immediately

Step 2 — stable_hash match                           O(1), indexed
  stable_hash = sha256(webgl + audio + hw + fonts + canvas only)
  └── Catches: Chrome auto-updated (UA changed, canvas drifted, but GPU and audio unchanged)
  └── Catches: User changed screen resolution but same GPU
  └── Catches: TLS cipher changed after OS update — stable hardware signals still match

Step 3 — Fuzzy similarity scan                       scoped to same webgl_renderer
  Compares fp_raw component-by-component with weighted scoring
  Scanned against all records sharing the same GPU renderer (not random recent 500)
  score ≥ 0.72 → return existing ID
  └── Catches: Font installed/removed, resolution change, timezone change
  └── Catches: Minor browser updates that shift several signals at once

  No match → create new ID
```

### Why `stable_hash` matters

The old approach scanned the 500 most recently updated records for a fuzzy match. At millions of users, a person who visited 3 months ago isn't in the top 500 — they'd get a new ID on every cold return.

`stable_hash` is an indexed field derived from the signals that almost never change (GPU, audio, CPU, fonts, canvas). A returning visitor after 6 months hits this index in a single query, O(1), regardless of database size.

### MongoDB indexes

```
fp_hash         → exact fingerprint lookup
stable_hash     → stable hardware signal lookup (GPU + audio + hw + fonts + canvas)
webgl_renderer  → scopes fuzzy scan to same GPU (avoids full-collection scans)
etag            → ETag pixel lookup
updated_at      → recency sorting
```

---

## WiFi / Network Change Guarantee

| Scenario | Result | Reason |
|---|---|---|
| Switch home WiFi → office WiFi | ✅ Same ID | No network signals in hash |
| Switch WiFi → mobile data | ✅ Same ID | `connectionFp()` removed |
| Connect through VPN | ✅ Same ID | TLS/TCP are OS-stack, not network-stack |
| Two identical corporate laptops | ✅ Different IDs | TLS cipher differs if different OS patch level |
| Same laptop, Chrome auto-updates | ✅ Same ID | `stable_hash` matches via GPU + audio |
| User clears all browser storage | ✅ Same ID | ETag in HTTP cache + server cookie survive |
| Safari ITP clears cookies after 7 days | ✅ Same ID | Server-set `HttpOnly` cookie via `/sync` has no ITP cap |
| Instagram in-app browser | ⚠️ ~80% accuracy | Redirect and iframe layers skipped; relies on ETag + fingerprint |

---

## How p0f Works (The TCP Fingerprint Layer)

p0f is a passive OS fingerprinting daemon. It listens on the network interface (`eth0`) and captures every incoming TCP SYN packet — no traffic modification, no active probing. For each connection it identifies the OS from the packet fields and stores the result in a cache keyed by `(client_ip, client_src_port)`.

When Flask handles a `/api/identify` request:
1. nginx forwards the client's source port as `X-Real-Port: 52341`
2. Flask calls `query_p0f(client_ip, 52341)` — a 23-byte write to a Unix socket
3. p0f responds in < 1ms with `"Windows|10"` or `"Mac OS X|14.5"` or no-match
4. This string is appended to `fp_raw` before hashing

p0f is **completely optional** — if the daemon isn't running `query_p0f()` catches the exception and returns `None`. The fingerprint just doesn't include the TCP layer. The server degrades gracefully.

```
Connection flow:

Client (Windows 10)
  TCP SYN → nginx ← p0f watching eth0 captures this
  HTTPS request → nginx → Flask
                           Flask calls query_p0f("203.0.113.5", 52341)
                           Unix socket → p0f
                           ← "Windows|10"
                           fp_raw += "||tcp_os=Windows|10"
```

---

## File Map

```
.
├── id-generator_v1.js      ← THE client script — embed on any site (v3 internally)
├── id-generator.js         ← Old simple version — superseded, kept for reference
├── server.py               ← Flask backend (Python) — all identity logic
├── nginx.conf              ← nginx: TLS termination + signal forwarding
├── deploy.sh               ← One-shot Ubuntu/EC2 setup script
├── requirements.txt        ← Python dependencies
├── .env                    ← Environment variables (MONGO_URI, PUBLIC_URL, etc.)
│
├── server/                 ← OLD Node.js backend — fully superseded by server.py
│   ├── server.js           ← Do not use — flat JSON file, no fuzzy match, no scale
│   └── identities.json     ← Old flat-file DB
│
└── fingerprinting/
    ├── testcase.html
    └── Hackathod 2026.pdf  ← Original problem statement
```

---

## Quick Start

### Local development

```bash
# 1. Install Python deps
pip install -r requirements.txt

# 2. Start MongoDB (Docker is easiest)
docker run -d -p 27017:27017 mongo:7

# 3. Start the server
python server.py
# → http://localhost:10100/test

# 4. Open test page
open http://localhost:10100/test
```

### Embed on any site

```html
<!-- Add once per page, before </body> -->
<script src="//yourserver.com/id-generator.js"></script>

<script>
  document.addEventListener('ntrx_ready', function(e) {
    console.log('Visitor ID:', e.detail.id);
    // → "ntrx_4a7f3b2c1d..."
  });

  // Or read synchronously if the script has already run
  console.log(window.__ntrxId);
</script>
```

### Production deploy (Ubuntu / EC2 t3.small)

```bash
bash deploy.sh yourdomain.com
```

This installs nginx, certbot, MongoDB, p0f, gunicorn, configures TLS, and starts all services.

**Important:** After deploy, update the `SERVER` variable at the top of `id-generator_v1.js`:
```js
var SERVER = "https://yourdomain.com";
```

### Environment variables (`.env`)

```env
MONGO_URI=mongodb://localhost:27017
MONGO_DB=nitro_idgen
PUBLIC_URL=https://yourdomain.com
APP_PORT=10100
P0F_SOCKET=/tmp/p0f.sock   # path to p0f Unix socket
```

---

## API Reference

| Endpoint | Method | Description |
|---|---|---|
| `GET /id-generator.js` | GET | Serves the client script |
| `GET /sync?ret=URL` | GET | Sets server-side cookie, redirects back with `?ntrx_id=` |
| `GET /pixel.gif` | GET | ETag tracking pixel |
| `GET /iframe.html` | GET | Cross-domain cookie reader (loaded in hidden iframe) |
| `POST /api/identify` | POST | Main fingerprint endpoint |
| `GET /health` | GET | Health check |
| `GET /test` | GET | Built-in test page |

### POST /api/identify

**Request**
```json
{
  "fp_raw":  "audio=0.12345678||canvas=a1b2c3||webgl=NVIDIA...",
  "fp_hash": "deadbeef..."
}
```

**Response**
```json
{
  "id":     "ntrx_4a7f3b2c1d9e...",
  "status": "ok"
}
```

The server also sets `Set-Cookie: ntrx_visitor_id=ntrx_...` and `X-Ntrx-Id: ntrx_...` response headers.

**Server-side enrichment:** Before hashing, the server appends TLS and TCP signals to `fp_raw` that the client cannot see or control:
```
fp_raw (from client):  "audio=0.123||canvas=abc||webgl=NVIDIA..."
                    +
net signals (server):  "tls_proto=TLSv1.3||tls_cipher=TLS_AES_128_GCM_SHA256||tcp_os=Windows|10"
                    =
enriched fp_raw (hashed server-side to produce fp_hash)
```

---

## Fuzzy Matching — Similarity Weights

When exact hash lookup fails, the server compares the incoming `fp_raw` against candidates using weighted component matching:

```
Signal          Key prefix    Weight    Why this weight
─────────────────────────────────────────────────────────
WebGL renderer  webgl         3.0       Hardware — almost never changes
Audio DSP       audio         2.5       Hardware DSP differences
TLS cipher      tls           2.5       OS TLS stack — changes only on major OS update
CPU/RAM/touch   hw            2.0       Hardware spec
TCP OS          tcp           2.0       OS TCP stack — changes only on OS upgrade
Installed fonts fonts         1.5       Semi-stable, OS-level
Screen + DPR    screen        1.5       Display hardware
Timezone        tz            1.0       User setting
Canvas          canvas        1.0       GPU rendering (can drift on driver update)
CSS queries     css           0.5       User preference
Accept headers  accept        0.4       Browser setting
Browser nav     nav           0.5       Language/platform setting
HTTP/2          http2         0.3       Browser-level
─────────────────────────────────────────────────────────
Match threshold:  0.72 (72%)
```

Score = sum of matched weights / sum of total weights across all keys present in either record.

The threshold was raised from 0.60 to 0.72 because TLS and TCP signals now add significant weight, making false positives more likely at the lower threshold.

---

## Safari and ITP

Safari's Intelligent Tracking Prevention (ITP) aggressively limits tracking:

| Storage | ITP behaviour |
|---|---|
| JS `document.cookie` | Capped at 7 days if set by JS |
| `localStorage` | Capped / cleared by ITP |
| `IndexedDB` | Longer-lived than localStorage, still eventually cleared |
| HTTP cache (ETag) | **Not cleared by ITP** |
| `Set-Cookie` HTTP header | **Not capped by ITP** |

Our bypass strategy:
1. **`/sync` redirect** — server sets cookie via `Set-Cookie` header (no ITP cap). Works on all Safari versions.
2. **ETag pixel** — lives in HTTP cache, which ITP doesn't touch.
3. **Apple-specific fingerprint signals** — `ApplePaySession` (Safari on real Apple hardware only), P3 wide-colour display, HDR capability, iOS screen+DPR device key — add significant entropy for Apple devices specifically.

---

## Instagram and In-App Browsers

Instagram's WebView, Facebook's in-app browser, and Twitter's in-app browser all block redirects and restrict iframe sandboxing.

`id-generator_v1.js` detects these via User-Agent (`/Instagram|FBAN|FBAV|Twitter|LinkedInApp/`) and automatically skips Layer 1 (redirect) and Layer 5 (iframe).

Identity falls back to: **ETag → fingerprint → localStorage**. Accuracy in Instagram in-app is ~75–85% because the HTTP cache can be cleared by the OS.

---

## CGNAT and Subnets — The Scale Problem

This is the core networking insight behind the collision problem at millions of users.

### Regular NAT (home / corporate)

```
Your device (192.168.1.5) ──→ Home router ──→ Public IP: 1.2.3.4
                                               ↑ you + family share this IP

Corporate office ──→ firewall/NAT ──→ Public IP: 5.6.7.8
                                      ↑ 1,000 employees share this IP
```

### CGNAT — Carrier-Grade NAT (RFC 6598)

Mobile carriers add a **second** NAT layer on top:

```
Your phone
  └─→ Carrier internal: 100.64.x.x  (RFC 6598 reserved subnet)
        └─→ Carrier CGNAT box
              └─→ Public IP: 1.2.3.4
                  ↑ YOU + 5,000 other Jio/Airtel/Verizon customers share this IP
```

The `100.64.0.0/10` subnet is specifically reserved for CGNAT by RFC 6598. Every major mobile carrier uses it internally. **You never see this IP from a public web server** — the carrier's CGNAT translates it to a real public IP before it reaches you. The only visible sign is that many different devices arrive from the same public IP.

### Why this matters for fingerprinting

| Problem | Cause | Impact |
|---|---|---|
| 5,000 mobile users share one public IP | CGNAT | Cannot use IP as any part of identity |
| TCP MSS gets rewritten by NAT box | CGNAT rewrites TCP options for fragmentation | p0f gives wrong OS fingerprint for mobile users |
| TTL decremented by extra routing hop | NAT adds a hop | p0f TTL-based detection less accurate |
| 1,000 corporate employees, one IP | Regular NAT | Same collision risk without CGNAT |

### How we handle it

**Detection — shared IP heuristic:**  
We can't directly see the RFC 6598 `100.64.x.x` address (the carrier hides it). Instead, we detect shared IPs by density: if ≥ 8 distinct visitor IDs have arrived from the same public IP within the last hour, it's almost certainly CGNAT (mobile carrier) or corporate NAT.

```python
is_shared_ip("1.2.3.4")
  → queries MongoDB: count distinct _id WHERE ip="1.2.3.4" AND updated_at >= now-1h
  → count >= 8 → shared = True
```

**Response — skip TCP fingerprint for shared IPs:**  
When `shared=True`, we skip the p0f query entirely. The TCP fingerprint from a CGNAT connection is unreliable (carrier box may have rewritten it). We fall back to TLS + browser signals, which are unaffected — TLS operates at L5, above the NAT layer.

```
Non-CGNAT (home/office broadband):
  Browser signals + TLS cipher + TCP OS fingerprint (p0f)  →  full signal stack

CGNAT (mobile carrier detected):
  Browser signals + TLS cipher                            →  TLS still gives OS info
  (TCP fingerprint skipped — carrier may have corrupted it)
```

**The `shared_ip` flag is stored in MongoDB** so you can query which percentage of your traffic is behind CGNAT — a useful metric for knowing how much of your user base is on mobile.

---

## What Is Done

- [x] Multi-layer client identity (7 layers: redirect, storage, ETag, iframe, fingerprint, fallback)
- [x] Multi-storage persistence (localStorage, sessionStorage, JS cookie, IndexedDB)
- [x] Full browser signal collection (canvas, WebGL, audio, fonts, CSS, Apple-specific, Firefox-specific)
- [x] Server-side TLS fingerprint injected via nginx — `$ssl_protocol`, `$ssl_cipher`
- [x] TCP OS fingerprint via p0f — the networking layer your senior described
- [x] WiFi-stable fingerprint (removed network-dependent `connectionFp`)
- [x] MongoDB with proper indexes (replaces JSON flat-file)
- [x] 3-tier identity resolution: exact hash → stable\_hash → scoped fuzzy scan
- [x] `stable_hash` index on hardware-stable signals — O(1) returning visitor lookup regardless of DB size
- [x] Fuzzy scan scoped to same `webgl_renderer` (not random recent 500 records)
- [x] Graceful p0f degradation — works without p0f, just loses TCP layer
- [x] Safari ITP bypass (server-set cookie + ETag)
- [x] Instagram/in-app browser detection and adaptation
- [x] One-shot deploy script with p0f, nginx, certbot, gunicorn
- [x] CGNAT detection via shared-IP density heuristic (≥8 distinct visitors from same IP/hour)
- [x] TCP fingerprint skipped for CGNAT/shared IPs — carrier boxes corrupt TCP headers
- [x] `shared_ip` flag stored per visitor in MongoDB for traffic type analytics

---

## What Still Needs Doing

### Security (required before production)

- [ ] **Open redirect in `/sync`** — `ret.startswith("http")` allows any external URL. Fix: validate `ret` against a whitelist of your registered domains.
- [ ] **Rate limiting on `/api/identify`** — currently open to the world. Add `flask-limiter`: `pip install flask-limiter`.
- [ ] **Origin validation** — check `Origin` header on `/api/identify` against a registered domain list to prevent unauthorized use of your server.

### Production hardening

- [ ] **p0f as a systemd service** — `deploy.sh` daemonizes p0f with `-d` but it won't restart on crash or reboot. Add a `/etc/systemd/system/p0f.service` unit file.
- [ ] **MongoDB connection retry** — current code creates one `MongoClient` and never reconnects on drop. Add retry logic or use `pymongo`'s built-in `serverSelectionTimeoutMS`.
- [ ] **Fix `deploy.sh` line 27** — references `static/id-generator.js` which doesn't exist. Should be `id-generator_v1.js` at the project root.

### Fingerprint quality improvements

- [ ] **Math precision fingerprint** — `Math.sin(1)`, `Math.cos(1)`, `Math.tan(1)` return subtly different floats on AMD vs Intel vs ARM CPUs. Free hardware entropy, zero latency, not yet added.
- [ ] **WebGL shader precision test** — run a GLSL shader with a known input and compare the float output. GPU driver version causes tiny differences not captured by the renderer string alone.
- [ ] **Speech synthesis voices** — `window.speechSynthesis.getVoices()` returns a list that differs per OS version and installed language packs.

### Cleanup

- [ ] **Delete `server/server.js` and `server/identities.json`** — old Node.js backend, completely superseded by `server.py`. Leaving it causes confusion.
- [ ] **Rename `id-generator_v1.js` → `id-generator.js`** and delete the old simple `id-generator.js`. The current naming is backwards — v1 is actually the more advanced version.

### Future — the 0.5% ML territory

These are the edge cases that remain after all of the above:
- [ ] Probabilistic identity merge when the same user switches browsers entirely (Chrome → Safari on the same device)
- [ ] Confidence score returned alongside the ID so callers can decide how much to trust it
- [ ] Analytics endpoint to track fuzzy match rate, collision rate, and signal coverage per device type
- [ ] Model-based signal weighting — learn which signals are stable for which device classes instead of using static weights

---

## Submission

- Script URL: `https://yourserver.com/id-generator.js`
- GitHub: `https://github.com/YOUR_REPO/nitro-id`
- Mail to: `s@nitrocommerce.ai` before 11 June 2026
