# NitroCommerce ID Generator

Cross-site user identity **without third-party cookies**.  
Hackathon 2026 — NitroCommerce.ai

---

## How It Works

```
User visits shop.com
  → <script src="//yourserver.com/id-generator.js"></script> fires
  → ID is created/retrieved → console.log("ID: ntrx_...")

Same user visits crow.com
  → Same script fires again
  → Same ID returned (ntrx_376)
```

### 7-Layer Identity Stack

| Layer | Method | Works in Safari? | Works in Instagram? |
|-------|--------|-----------------|---------------------|
| 1 | Server-set first-party cookie via `/sync` redirect | ✅ Yes (no ITP cap) | ⚠️ Skipped (no redirects) |
| 2 | ETag via `/pixel.gif` | ✅ Yes | ✅ Yes |
| 3 | iframe postMessage | ✅ Yes | ⚠️ Limited |
| 4 | JS fingerprint → `/api/identify` | ✅ Yes | ✅ Yes |
| 5 | localStorage cache | ⚠️ 7-day ITP | ✅ Yes |
| 6 | IndexedDB cache | ✅ Longer than LS | ✅ Yes |
| 7 | Local fallback (no server) | ✅ Session only | ✅ Session only |

---

## Quick Start

### 1. Clone & install
```bash
git clone https://github.com/YOUR_REPO/nitro-id.git
cd nitro-id
pip install -r requirements.txt
```

### 2. Set your server domain in the script
```bash
sed -i "s/YOUR_SERVER_DOMAIN/yourdomain.com/g" static/id-generator.js
```

### 3. Run locally
```bash
python server.py
# Server starts on http://localhost:8000
# Test page: http://localhost:8000/test
```

### 4. Deploy to EC2 t3.small
```bash
bash deploy.sh yourdomain.com
```

---

## Usage on Any Site

```html
<!-- Add once per page, before </body> -->
<script type="text/javascript" src="//yourserver.com/id-generator.js"></script>

<!-- Listen for ID -->
<script>
  document.addEventListener('ntrx_ready', function(e) {
    console.log('Visitor ID:', e.detail.id);  // "ID: ntrx_abc123..."
  });
  
  // Or read synchronously after script loads (if cached)
  console.log(window.__ntrxId);
</script>
```

---

## API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `GET /sync?ret=URL` | GET | Redirect-based cookie setter |
| `GET /pixel.gif` | GET | ETag tracking pixel |
| `GET /iframe.html` | GET | Cross-domain cookie reader |
| `POST /api/identify` | POST | Fingerprint matching |
| `GET /id-generator.js` | GET | The client script |
| `GET /test` | GET | Test page |
| `GET /health` | GET | Health check |

### POST /api/identify

```json
// Request
{ "fp_raw": "audio=0.123||canvas=abc...", "fp_hash": "deadbeef..." }

// Response
{ "id": "ntrx_abc123...", "status": "ok" }
```

---

## Safari Specifics

Safari's ITP (Intelligent Tracking Prevention) caps JS-set cookies to 7 days.
We bypass this by:

1. **Server-set cookie** via `/sync` redirect — `Set-Cookie` HTTP header, no cap
2. **IndexedDB** — persists longer than localStorage under ITP
3. **Apple-specific fingerprint signals** — ApplePaySession, P3 display, GestureEvent, iOS device model

---

## Instagram / In-App Browser

In-app browsers block redirects and sandbox iframes.
For Instagram WebView:
- Layers 1 (redirect) and 3 (iframe) are automatically skipped
- Relies on ETag + fingerprint + localStorage
- Accuracy: ~75–85%

---

## Fingerprint Signals Used

| Signal | Stable? | Browser |
|--------|---------|---------|
| WebGL GPU renderer | ✅ Very stable | All |
| Audio DSP | ✅ Very stable | All |
| Canvas text rendering | ✅ Stable | All |
| Screen dimensions + DPR | ✅ Stable | All |
| CPU cores + device memory | ✅ Stable | All |
| Font list | ✅ Stable | All |
| Timezone | ✅ Stable | All |
| ApplePaySession | ✅ Safari only | Safari |
| iOS device model key | ✅ iOS only | Safari/iOS |
| navigator.buildID | ✅ Firefox only | Firefox |
| P3/HDR display | ✅ Apple only | Safari |

---

## Server Fuzzy Matching

When the same device visits from a different session (e.g. after clearing storage),
the server compares fingerprint components with weighted similarity:

```
webgl   → weight 3.0  (most stable)
audio   → weight 2.5
hw      → weight 2.0
screen  → weight 1.5
fonts   → weight 1.5
canvas  → weight 1.0
tz      → weight 1.0
...

score ≥ 0.60 → return existing ID
score < 0.60 → create new ID
```

---

## Files

```
nitro-id/
├── server.py           ← Flask backend (all layers)
├── static/
│   └── id-generator.js ← Client script (embed on any site)
├── requirements.txt
├── nginx.conf          ← Production nginx config
├── deploy.sh           ← One-shot EC2 deploy
└── README.md
```

---

## Submission

- Script URL: `https://yourserver.com/id-generator.js`
- GitHub: `https://github.com/YOUR_REPO/nitro-id`
- Mail to: `s@nitrocommerce.ai` before 11 June 2026
