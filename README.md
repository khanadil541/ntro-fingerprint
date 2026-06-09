# NitroCommerce ID Generator

A cookieless, cross-session visitor-identity system: one durable `ntrx_` ID per
device, recognised across sessions and network changes, stored on the device and
recovered through many fallbacks. Flask + MongoDB backend, one embeddable client
script, optional TLS/TCP server-side signals.

> **Read this first — what is and isn't possible.** No technique (ours,
> FingerprintJS Pro's, or anyone's) can give two **byte-identical, freshly-wiped
> devices** different IDs from signals alone — they are, by definition,
> indistinguishable. Identity therefore comes from a **random label minted on first
> contact and stored on the device**; the fingerprint is only used to *recover* that
> label when storage is lost. How aggressively to recover is a policy choice with a
> real trade-off (see **Identity Policy**). Everything below is built around that truth.

---

## What it does / doesn't do

| ✅ Does | ❌ Cannot |
|---|---|
| Give each device a unique random ID on first contact | Tell two identical devices apart with **no stored ID** |
| Keep that ID stable across WiFi/cellular/VPN changes | Recover an ID after **every** storage vector is wiped (without merging) |
| Recover the ID after partial storage loss (8 vectors + `known_id`) | Link a device across **unrelated sites in Safari** *and* keep clones distinct |
| Recognise returning visitors with high accuracy | Beat the laws of physics with a "TLS handshake hash" |
| Optionally re-link the same device cross-session via fingerprint | — |

The single design rule: **identity is assigned and stored, never derived from
intrinsic device uniqueness — because none exists for identical hardware.**

---

## Architecture

```
Any site embeds:
  <script src="//yourserver.com/id-generator.js"></script>

                    ┌─────────────────────────────┐
                    │        id-generator.js        │
                    │  (runs in visitor's browser)  │
                    └──────────────┬──────────────┘
                                   │ layered identity resolution
                                   ▼
                    ┌─────────────────────────────┐
                    │         nginx (443 HTTPS)    │
                    │  injects: TLS proto+cipher,  │
                    │           HTTP/2, src port   │
                    └──────────────┬──────────────┘
                                   │ proxies to Flask + headers
                                   ▼
                    ┌─────────────────────────────┐
                    │     Flask / Gunicorn (:8000) │
                    │  server.py — identity logic  │
                    └──────┬──────────────┬───────┘
                           │              │
                    ┌──────▼──────┐  ┌───▼────────┐
                    │   MongoDB   │  │  p0f daemon │  (both optional-degrading)
                    │  (visitors) │  │  /tmp/p0f   │
                    └─────────────┘  └────────────┘
```

---

## Identity Policy — the core decision

When a request arrives with **no stored ID** (no server cookie *and* no client
`known_id`), the server must decide what to do. This is governed by
`NTRX_MERGE_POLICY` and is the most important setting in the system.

| Policy | On empty storage | Identical devices | Same device, new site (Safari) | Best for |
|---|---|---|---|---|
| **`strict`** *(default)* | mint a new random ID | **stay distinct** ✅ | new ID (no cross-site link) | counting/recognising returning visitors; keeping clones separate |
| **`recover`** | re-adopt via fingerprint match | **merge into one ID** ❌ | same ID ✅ | anonymous cross-site / cross-session identity |
| **`recover-if-unambiguous`** | re-adopt **only if exactly one** record matches; else mint | mostly distinct (2nd clone may merge once) | partial | best returning-visitor *recall* with bounded false-merges |

### Why a single hash can't do both

A hash is deterministic: identical inputs → identical output. For a fingerprint to
be **reproducible on a wiped device** it must use only **stable device traits** — but
two identical devices have **identical** stable traits, so they produce the **same**
hash. Conversely, the only fields that differ between identical devices (TLS Client
Random, ephemeral keys, TCP source port) are **regenerated every connection**, so they
can't be a stable ID. There is no field that is both *stable per device* and
*different between identical devices* without being a **stored, server-issued token**
(i.e. a cookie). This is why `strict` mode exists and why `recover` necessarily merges
clones.

### `recover-if-unambiguous` in detail

Tuned for **returning-visitor accuracy**. `find_fingerprint_candidates()` collects the
distinct visitor IDs whose fingerprint matches (exact `fp_hash` → `stable_hash`+webgl →
fuzzy ≥ threshold):

- **1 candidate** → a wiped device whose fingerprint is unique in the DB → re-adopt it.
- **2+ candidates** → the fingerprint is shared by multiple devices → mint a new ID
  rather than pile a third device onto an existing one.

Accepted cost: the *second* of two identical devices still merges into the first (only
one candidate exists at that moment); merging stops once 2+ identical records coexist.

---

## Storage durability — how the ID survives

The minted ID is written to **8 vectors**, read back from whichever survived, and the
client also sends its stored ID as `known_id` so the server re-adopts it even if only
the server cookie was cleared. Nothing here is undeletable — the user can always clear
data; these are redundancy, not a supercookie.

| Vector | Set by | Survives |
|---|---|---|
| Server `Set-Cookie` | server ([`set_id_cookie`](server.py)) | **Safari ITP's 7-day JS-cookie cap** (server-set, first-party) |
| ETag via `/pixel.gif` | server | full cookie/storage clear (lives in HTTP cache) |
| IndexedDB | client | clears that wipe localStorage |
| **Cache Storage API** | client ([`cacheSave`](id-generator.js)) | some clears that wipe localStorage |
| localStorage / sessionStorage / JS cookie | client | normal revisits |
| `known_id` (sent to `/api/identify`) | client → server | recovers ID when only the cookie was lost |

Plus the **`/sync` first-party redirect**, which sets a server cookie via navigation
when third-party access is blocked.

> A visitor is counted as **new** only when *every* vector is gone at once (full "clear
> all data", fresh incognito, or a different browser/device). That residual is the
> irreducible floor under any cookieless scheme.

---

## Client identity stack (`id-generator.js`)

The script tries each layer in order, stopping at the first ID found:

| Layer | Method | Survives cookie clear? | Safari ITP | Instagram in-app |
|---|---|---|---|---|
| 1 | URL param from `/sync` redirect | — | ✅ server-set cookie | ⚠️ skipped (blocks redirects) |
| 2 | localStorage / sessionStorage / JS cookie | ❌ | ⚠️ 7-day cap | ✅ |
| 3 | IndexedDB **+ Cache Storage** | partial | ✅ longer than localStorage | ✅ |
| 4 | ETag via `/pixel.gif` | ✅ | ✅ | ✅ |
| 5 | iframe `postMessage` (reads server first-party cookie) | ✅ | ✅ | ⚠️ limited |
| 6 | JS fingerprint → `/api/identify` | depends on policy | ✅ | ✅ |
| 7 | Crypto-random local fallback (offline) | session only | session only | ✅ |

Layer 7 mints a **`crypto.getRandomValues`** ID (not fingerprint-derived) so two
identical offline devices don't collide; it's reconciled to the server's canonical ID
on the next online call.

Cross-origin pages skip the ETag pixel (Chrome partitions the HTTP cache by top-level
site) and use iframe → fingerprint → redirect instead.

---

## Signals — what goes into the fingerprint

### Client-side (`collectFp` in `id-generator.js`) — sent as `fp_raw`

| Signal | Key | Notes |
|---|---|---|
| WebGL GPU renderer + extensions | `webgl` | unmasked vendor/renderer; most stable hardware signal |
| WebGL2 shader precision | `webgl2` | GPU driver float/int precision |
| Audio DSP output | `audio` | offline audio buffer sum; deterministic **per model/OS** |
| CPU cores + RAM + touch | `hw` | `hardwareConcurrency`, `deviceMemory`, `maxTouchPoints` |
| Installed fonts | `fonts` | ~20 fonts measured via canvas `measureText` |
| Screen + DPR | `screen` | resolution, colorDepth, devicePixelRatio, avail* |
| Canvas rendering | `canvas` | multi-font/colour text, hashed |
| Math precision | `math` | `Math.sin/cos/...` — CPU arithmetic (ARM/Intel/AMD) |
| WebGL shader pixel | `wgs` | GLSL sin/cos/tan pixel output — GPU+driver |
| Keyboard layout | `kbd` | desktop Chrome/Firefox only (`kbd_na` on Safari/mobile) |
| Timezone, CSS prefs, language, connection type | `tz` `css` `nav` `conn` | soft signals |
| Apple-specific / Firefox buildID | `apple` `ffx` | platform-gated extras |

### Server-side (`extract_net_signals` in `server.py`) — appended, page can't spoof

| Signal | Key | Source |
|---|---|---|
| TLS protocol | `tls_proto` | nginx `$ssl_protocol` |
| TLS cipher suite | `tls_cipher` | nginx `$ssl_cipher` (OS TLS-stack preference order — JA3-like) |
| HTTP/2 | `http2` | nginx `$http2` |
| Accept-Language / Encoding | `accept_lang` `accept_enc` | HTTP headers |
| TCP OS fingerprint | `tcp_os` | p0f daemon (TTL, window, MSS, option order) |
| Shared-IP flag | `shared_ip` | CGNAT/NAT density heuristic |

> **Important and counter-intuitive:** TLS/TCP signals distinguish *OS stacks / patch
> levels*, **not individual devices**. Two byte-identical machines on the same OS
> version produce the **same** TLS cipher order and TCP fingerprint. They add entropy
> across *different* configurations; they do **not** separate true clones.

---

## Server identity resolution

`/api/identify` flow:

```
1. fp_raw enriched with server net signals → fp_hash = sha256(...)
2. visitor_id =
     server cookie                          (get_id_from_cookie)
     else client known_id                   (is_valid_client_id)
     else  →  apply NTRX_MERGE_POLICY:
              strict                  → new_id()
              recover                 → find_by_fingerprint()  or new_id()
              recover-if-unambiguous  → find_fingerprint_candidates():
                                          1 match → adopt;  0 or 2+ → new_id()
3. upsert visitor, set cookie + ETag + X-Ntrx-Id, respond
```

**`find_by_fingerprint` / `find_fingerprint_candidates` lookup order:**

```
Exact fp_hash            O(1) indexed   — same device, nothing changed
stable_hash + webgl      O(1) indexed   — hardware-stable signals match
fuzzy similarity scan    scoped to webgl_renderer, score ≥ 0.80
```

`stable_hash = sha256` of the hardware-stable signals only:
**`webgl, audio, hw, fonts, canvas, screen, math, wgs, kbd`** (signals with
`_na`/`_err`/`_timeout` values are excluded so an in-app browser can't corrupt it).
This is an indexed field → a returning visitor is found in one query regardless of DB
size, instead of scanning recent records.

### MongoDB indexes

```
fp_hash · stable_hash · webgl_renderer · etag · ip · updated_at
```

---

## Fuzzy matching — weights & threshold

When exact/stable lookup misses, `fp_similarity` compares `fp_raw` component-by-component:

```
webgl 3.0 · audio 2.5 · tls_cipher 2.5 · hw 2.0 · tcp 2.0 · webgl2 1.5
canvas 1.5 · fonts 1.5 · screen 1.5 · wgs 1.0 · kbd 1.0 · tls_proto 1.0 · tz 1.0
speech 0.5 · math 0.5 · css 0.5 · nav 0.5 · accept 0.4 · http2 0.3
accept_enc 0.0 · shared_ip 0.0 · conn 0.0

score = Σ matched weights / Σ total weights
SIMILARITY_THRESHOLD = 0.80
```

Tuning principles:
- **`conn = 0.0`** — connection type (wifi/cellular) *changes* on the same device across
  networks, so any positive weight would penalise the exact network-switch case the system
  must survive. Same reasoning as `shared_ip`/`accept_enc`.
- **`tls_cipher 2.5` vs `tls_proto 1.0`** — the cipher order carries the OS-stack signal;
  the version is near-constant (almost everyone is TLSv1.3) so it must not inflate the
  baseline match everyone shares.
- **`canvas 1.5`** — GPU+driver+OS rendering is a genuine per-device discriminator (raised
  from 1.0). `wgs`/`math`/`speech` are now explicit instead of silently defaulting to 0.5.
- **Both-unavailable signals** (e.g. two locked-down devices showing `audio_na`) count toward
  the denominator but not as a match, so a shared API gap can't inflate similarity.

Measured separation (5 k devices): *same device, slight change* ≈ **0.86**, *different
device same model* ≈ **0.67**, *different model* ≈ **0.27** — a clear gap on both sides of
the 0.80 threshold, regression-guarded by the test suite.

---

## WiFi / network-change & clone behaviour

| Scenario | Result | Reason |
|---|---|---|
| Home WiFi → office WiFi → cellular → VPN | ✅ same ID | no network signals in `stable_hash`; ID is stored |
| Same device, Chrome auto-update (canvas drifts) | ✅ same ID | stored ID + `stable_hash` (GPU/audio) |
| Clears cookies (localStorage gone) | ✅ same ID | ETag / IndexedDB / Cache / server cookie |
| Safari ITP clears JS cookies after 7 days | ✅ same ID | server-set cookie has no ITP cap |
| **Clears *all* storage** | ⚠️ new ID (`strict`) | nothing left to read; identical HW → can't re-derive |
| **Two identical devices** | `strict`: ✅ different · `recover`: ❌ merge | only stored labels differ; fingerprints are equal |
| Same device, different unrelated site (Safari) | `strict`: new · `recover`: same | no cross-site storage; only fingerprint bridges |
| Instagram in-app browser | ⚠️ ~80% | redirect + iframe skipped; ETag + fingerprint only |

---

## p0f (optional TCP layer)

Passive OS fingerprinting daemon. nginx forwards the client source port
(`X-Real-Port`); Flask queries p0f over a Unix socket (`query_p0f`, 100 ms timeout) and
appends `tcp_os=Windows|10` etc. to `fp_raw`. Fully optional — if p0f isn't running the
query degrades silently to `None`. Skipped for CGNAT/shared IPs (carrier NAT rewrites
MSS/TTL → unreliable).

## CGNAT / shared-IP handling

Mobile carriers put thousands of users behind one public IP (RFC 6598 `100.64.0.0/10`,
invisible from the server). `is_shared_ip` flags an IP as shared when **≥ 8 distinct
visitor IDs** arrive from it within an hour (or it's literally in the CGNAT range). For
shared IPs the TCP fingerprint is skipped (TLS still works — it's above the NAT layer).
The `shared_ip` flag is stored per visitor for traffic analytics.

---

## Configuration (`.env`)

```env
APP_HOST=0.0.0.0
APP_PORT=10100
PUBLIC_URL=https://yourdomain.com
MONGO_URI=mongodb://localhost:27017
MONGO_DB=nitro_idgen
ALLOWED_ORIGINS=               # comma-separated embed allowlist; empty = dev (any)
RATELIMIT_STORAGE_URI=memory://   # use redis:// for multi-worker shared limits
P0F_SOCKET=/tmp/p0f.sock
NTRX_MERGE_POLICY=strict       # strict | recover | recover-if-unambiguous
# NTRX_TEST_MODE=1             # lifts the rate limit for load testing — NEVER in prod
```

---

## API

| Endpoint | Method | Description |
|---|---|---|
| `GET /id-generator.js` | GET | the client script (with `SERVER` substituted) |
| `GET /sync?ret=URL` | GET | sets server cookie, redirects back with `?ntrx_id=` |
| `GET /pixel.gif` | GET | ETag tracking pixel |
| `GET /iframe.html` | GET | reads server first-party cookie, `postMessage`s ID |
| `POST /api/identify` | POST | main fingerprint endpoint (60/min, 500/hour per IP) |
| `GET /health` | GET | health check |
| `GET /test` | GET | built-in demo page |

**`POST /api/identify`**

```json
// request
{ "fp_raw": "audio=0.12..||canvas=ab..||webgl=Apple..", "fp_hash": "..", "known_id": "ntrx_.." }
// response  (+ Set-Cookie, X-Ntrx-Id)
{ "id": "ntrx_4a7f..", "status": "ok" }
```

`known_id` is optional; the server validates it (`ntrx_` + hex) and honours it only when
no server cookie is present. IDs are `ntrx_` + 48 hex chars (`uuid4`-based).

---

## Testing (`test_load.py`)

```bash
python3 test_load.py unit                 # in-process: fp_similarity, stable_hash, identity policy
python3 test_load.py unit --users 100000  # + collision / false-positive sweep

# end-to-end (server + Mongo running); --policy MUST match the server's
NTRX_TEST_MODE=1 NTRX_MERGE_POLICY=strict python server.py
python3 test_load.py http --policy strict --users 5000 --concurrency 100
```

The unit suite includes an **Identity Policy** section that models *real identical
hardware* (no fabricated per-device entropy) and asserts each policy's behaviour:
strict keeps clones distinct, recover merges them for cross-site, and
recover-if-unambiguous recovers a unique wiped device while refusing to pile onto a
shared fingerprint. `resolve_identity()` in the test mirrors `server.py` — keep them in
sync.

---

## File map

```
id-generator.js   ← client script (embed on any site)
server.py         ← Flask backend — all identity logic
test_load.py      ← unit + HTTP test/benchmark suite
nginx.conf        ← TLS termination + signal-forwarding headers
deploy.sh         ← one-shot Ubuntu/EC2 setup
requirements.txt  ← Python deps
.env              ← configuration (incl. NTRX_MERGE_POLICY)
test-local.html   ← local manual test page
```

---

## Quick start

```bash
pip install -r requirements.txt
docker run -d -p 27017:27017 mongo:7        # or any MongoDB
python server.py                            # → http://localhost:10100/test
```

Embed:

```html
<script src="//yourserver.com/id-generator.js"></script>
<script>
  document.addEventListener('ntrx_ready', e => console.log('Visitor ID:', e.detail.id));
  // or, once resolved: window.__ntrxId
</script>
```

Production (Ubuntu/EC2): `bash deploy.sh yourdomain.com` (installs nginx, certbot,
MongoDB, p0f, gunicorn). Then set `SERVER`/`PUBLIC_URL` to your domain.

---

## Choosing a policy (decision guide)

- **Recognise returning visitors on your store(s) / keep identical devices distinct** →
  `strict` (default). Accuracy lever is storage durability (already 8 vectors).
- **Want higher returning-visitor recall, can tolerate rare false merges** →
  `recover-if-unambiguous`.
- **Need anonymous cross-site/cross-session identity and accept that identical devices
  merge** → `recover`.
- **Need to tell apart two identical devices that share storage, or label physical
  units** → not solvable from the web; use a **login/account** (durable, cross-device,
  compliant) or a native app (Keychain/Keystore).
```
