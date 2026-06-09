(function () {
  'use strict';

  var STORAGE_KEY = '_ntrx_uid';
  var ID_PREFIX = 'ntrx_';

  // Detect the origin this script was loaded from so API calls go to the same server
  var _scriptEl = document.currentScript;
  var SERVER_ORIGIN = (_scriptEl && _scriptEl.src)
    ? new URL(_scriptEl.src).origin
    : location.origin;
  var API_URL = SERVER_ORIGIN + '/api/identify';

  // ---------------------------------------------------------------------------
  // iDx global — expose before the inline script below us runs
  // ---------------------------------------------------------------------------
  var _resolvedId = null;
  var _userCallback = null;

  // Use defineProperty so setting onIdAquired after ID is ready still fires immediately
  window.iDx = { config: {} };
  Object.defineProperty(window.iDx, 'onIdAquired', {
    configurable: true,
    enumerable: true,
    set: function (fn) {
      _userCallback = fn;
      if (_resolvedId !== null && typeof fn === 'function') {
        fn(_resolvedId);
      }
    },
    get: function () { return _userCallback; }
  });

  function deliverID(id) {
    _resolvedId = id;
    console.log('ID: ' + id);
    if (typeof _userCallback === 'function') {
      _userCallback(id);
    }
  }

  // ---------------------------------------------------------------------------
  // Fingerprint signal collectors
  // ---------------------------------------------------------------------------

  function canvasSignal() {
    try {
      var c = document.createElement('canvas');
      c.width = 280; c.height = 60;
      var ctx = c.getContext('2d');
      if (!ctx) return '';
      ctx.textBaseline = 'alphabetic';
      ctx.fillStyle = '#e58';
      ctx.fillRect(100, 1, 80, 30);
      ctx.fillStyle = '#069';
      ctx.font = '11pt "Helvetica Neue", Arial, sans-serif';
      ctx.fillText('ntrx☃<canvas>id', 2, 20);
      ctx.fillStyle = 'rgba(100, 200, 50, 0.8)';
      ctx.font = '18pt Georgia, serif';
      ctx.fillText('ntrx❤<canvas>id', 4, 50);
      return c.toDataURL('image/png');
    } catch (e) { return ''; }
  }

  function webglSignal() {
    try {
      var c = document.createElement('canvas');
      var gl = c.getContext('webgl') || c.getContext('experimental-webgl');
      if (!gl) return '';
      var parts = [
        gl.getParameter(gl.VENDOR),
        gl.getParameter(gl.RENDERER),
        gl.getParameter(gl.VERSION),
        gl.getParameter(gl.SHADING_LANGUAGE_VERSION)
      ];
      var ext = gl.getExtension('WEBGL_debug_renderer_info');
      if (ext) {
        parts.push(gl.getParameter(ext.UNMASKED_VENDOR_WEBGL));
        parts.push(gl.getParameter(ext.UNMASKED_RENDERER_WEBGL));
      }
      return parts.join('|');
    } catch (e) { return ''; }
  }

  function audioSignal() {
    return new Promise(function (resolve) {
      var done = false;
      var timeout = setTimeout(function () {
        if (!done) { done = true; resolve(''); }
      }, 3000);

      try {
        var OffCtx = window.OfflineAudioContext || window.webkitOfflineAudioContext;
        if (!OffCtx) { clearTimeout(timeout); return resolve(''); }

        var ctx = new OffCtx(1, 44100, 44100);
        var osc = ctx.createOscillator();
        var comp = ctx.createDynamicsCompressor();

        comp.threshold.value = -50;
        comp.knee.value = 40;
        comp.ratio.value = 12;
        comp.attack.value = 0;
        comp.release.value = 0.25;

        osc.type = 'triangle';
        osc.frequency.value = 10000;
        osc.connect(comp);
        comp.connect(ctx.destination);
        osc.start(0);
        osc.stop(0.001);

        ctx.oncomplete = function (e) {
          if (done) return;
          done = true;
          clearTimeout(timeout);
          try {
            var buf = e.renderedBuffer.getChannelData(0);
            var sum = 0;
            for (var i = 4500; i < 5000; i++) sum += Math.abs(buf[i]);
            resolve(sum.toString());
          } catch (err) { resolve(''); }
        };

        ctx.startRendering();
      } catch (e) {
        clearTimeout(timeout);
        if (!done) { done = true; resolve(''); }
      }
    });
  }

  // ---------------------------------------------------------------------------
  // SHA-256 via WebCrypto (available on all modern browsers incl. Safari/WKWebView)
  // Falls back to a deterministic djb2-based stretch hash if SubtleCrypto absent
  // ---------------------------------------------------------------------------

  function djb2Stretch(str) {
    var h = 5381;
    for (var i = 0; i < str.length; i++) {
      h = ((h << 5) + h) ^ str.charCodeAt(i);
      h = h >>> 0;
    }
    var hex = '';
    // Produce 64 hex chars by seeding multiple rounds
    for (var seed = 0; seed < 8; seed++) {
      var x = h ^ (seed * 0xdeadbeef);
      x = x >>> 0;
      hex += x.toString(16).padStart(8, '0');
    }
    return hex; // 64 chars
  }

  function sha256hex(str) {
    try {
      var buf = new TextEncoder().encode(str);
      return crypto.subtle.digest('SHA-256', buf).then(function (hashBuf) {
        return Array.from(new Uint8Array(hashBuf))
          .map(function (b) { return b.toString(16).padStart(2, '0'); })
          .join('');
      });
    } catch (e) {
      return Promise.resolve(djb2Stretch(str));
    }
  }

  // ---------------------------------------------------------------------------
  // Build the full fingerprint hash
  // ---------------------------------------------------------------------------

  async function buildFingerprint() {
    var parts = [
      'ua:'    + (navigator.userAgent   || ''),
      'lang:'  + (navigator.language    || ''),
      'langs:' + ((navigator.languages  || []).join(',')),
      'plat:'  + (navigator.platform    || ''),
      'hw:'    + (navigator.hardwareConcurrency || 0),
      'tp:'    + (navigator.maxTouchPoints      || 0),
      'mem:'   + (navigator.deviceMemory        || ''),
      'scr:'   + screen.width + 'x' + screen.height + 'x' + (screen.colorDepth || screen.pixelDepth || ''),
      'dpr:'   + (window.devicePixelRatio || 1),
    ];

    try { parts.push('tz:' + Intl.DateTimeFormat().resolvedOptions().timeZone); } catch (_) {}

    parts.push('cvs:' + canvasSignal());
    parts.push('gl:'  + webglSignal());

    var aud = await audioSignal();
    parts.push('aud:' + aud);

    return sha256hex(parts.join('||'));
  }

  // ---------------------------------------------------------------------------
  // Server call — maps fingerprint → stable ntrx_ ID
  // ---------------------------------------------------------------------------

  async function fetchIDFromServer(fp) {
    var resp = await fetch(API_URL, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ fp: fp }),
      credentials: 'omit'
    });
    if (!resp.ok) throw new Error('Server returned ' + resp.status);
    var data = await resp.json();
    if (!data.id || typeof data.id !== 'string') throw new Error('Bad response');
    return data.id;
  }

  // ---------------------------------------------------------------------------
  // Main flow
  // ---------------------------------------------------------------------------

  async function acquireID() {
    // 1. Fast path: use cached value from this site's first-party localStorage
    try {
      var cached = localStorage.getItem(STORAGE_KEY);
      if (cached && cached.indexOf(ID_PREFIX) === 0 && cached.length >= 48) {
        return cached;
      }
    } catch (_) {}

    // 2. Build fingerprint hash from browser signals
    var fp = await buildFingerprint();

    // 3. Get or create stable ID from server (fingerprint → UUID-style ID)
    var id;
    try {
      id = await fetchIDFromServer(fp);
    } catch (_) {
      // Server unreachable — derive ID deterministically from fingerprint.
      // ntrx_(5) + fp(64) + fp[:12](12) = 81 chars, always ≥ 48 chars after prefix.
      id = ID_PREFIX + fp + fp.substring(0, 12);
    }

    // 4. Cache in this site's first-party localStorage (speeds up repeat visits)
    try { localStorage.setItem(STORAGE_KEY, id); } catch (_) {}

    return id;
  }

  async function init() {
    try {
      var id = await acquireID();
      deliverID(id);
    } catch (e) {
      console.error('[ntrx] Failed to acquire ID:', e);
    }
  }

  // Run after DOM is interactive (canvas/audio need document to be ready)
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', init);
  } else {
    // readyState is 'interactive' or 'complete' — still defer one tick so any
    // inline <script> below us can register iDx.onIdAquired first
    setTimeout(init, 0);
  }

})();
