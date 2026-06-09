const express = require('express');
const crypto  = require('crypto');
const fs      = require('fs');
const path    = require('path');

const app     = express();
const PORT    = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, 'identities.json');

// ---------------------------------------------------------------------------
// Tiny persistent store: { fingerprint -> user_id }
// Node.js is single-threaded so read-modify-write is safe without locking.
// ---------------------------------------------------------------------------
let store = {};

if (fs.existsSync(DB_FILE)) {
  try { store = JSON.parse(fs.readFileSync(DB_FILE, 'utf8')); } catch (_) {}
}

function saveStore() {
  fs.writeFileSync(DB_FILE, JSON.stringify(store), 'utf8');
}

function getOrCreate(fingerprint) {
  if (store[fingerprint]) return store[fingerprint];
  // ntrx_(5) + 64 hex chars = 69 total chars (well above the 48-char minimum)
  const id = 'ntrx_' + crypto.randomBytes(32).toString('hex');
  store[fingerprint] = id;
  saveStore();
  return id;
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------
app.use(express.json({ limit: '64kb' }));

app.use((req, res, next) => {
  res.setHeader('Access-Control-Allow-Origin',  '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Max-Age',       '86400');
  if (req.method === 'OPTIONS') return res.sendStatus(204);
  next();
});

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

// Serve id-generator.js with correct MIME type and CORS
app.get('/id-generator.js', (req, res) => {
  res.setHeader('Content-Type',  'application/javascript; charset=utf-8');
  res.setHeader('Cache-Control', 'public, max-age=3600');
  res.sendFile(path.resolve(__dirname, '..', 'id-generator.js'));
});

// Serve test-local.html for local testing
app.get('/test-local.html', (req, res) => {
  res.sendFile(path.resolve(__dirname, '..', 'test-local.html'));
});

// Main endpoint — deterministic: same fingerprint always returns same ID
app.post('/api/identify', (req, res) => {
  const { fp } = req.body || {};

  if (!fp || typeof fp !== 'string' || fp.length < 8 || fp.length > 512) {
    return res.status(400).json({ error: 'invalid fingerprint' });
  }

  try {
    const id = getOrCreate(fp);
    res.json({ id });
  } catch (err) {
    console.error('[ntrx] Error:', err.message);
    res.status(500).json({ error: 'internal error' });
  }
});

app.get('/health', (_req, res) => res.json({ ok: true, stored: Object.keys(store).length }));

// ---------------------------------------------------------------------------
app.listen(PORT, () => {
  console.log(`[ntrx] Server running  →  http://localhost:${PORT}`);
  console.log(`[ntrx] Script URL      →  http://localhost:${PORT}/id-generator.js`);
  console.log(`[ntrx] Test page       →  http://localhost:${PORT}/test-local.html`);
});
