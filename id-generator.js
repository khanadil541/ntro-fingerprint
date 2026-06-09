/**
 * NitroCommerce id-generator.js  v3
 * ─────────────────────────────────────────────────────────────────────────────
 * Cross-site user identity WITHOUT third-party cookies.
 *
 * Layer 1 : First-party server cookie via /sync redirect  (Safari ITP-safe)
 * Layer 2 : ETag via /pixel.gif                           (HTTP cache)
 * Layer 3 : iframe postMessage                            (server-domain cookie)
 * Layer 4 : JS fingerprint → POST /api/identify           (fuzzy server match)
 * Fallback : localStorage / sessionStorage / JS cookie cache
 *
 * Usage:
 *   <script src="//yourserver.com/id-generator.js"></script>
 *
 * Output:
 *   console.log("ID: ntrx_...")
 *   window.__ntrxId = "ntrx_..."
 *   document.dispatchEvent(new CustomEvent("ntrx_ready", { detail: { id } }))
 */
(function () {
  "use strict";

  /* ── CONFIG — replace SERVER before deploying ─────────────────────────── */
  var SERVER    = (typeof NTRX_SERVER !== "undefined") ? NTRX_SERVER : "https://vegeta-be.nitrocommerce.io";
  var PREFIX    = "ntrx_";
  var STORE_KEY = "ntrx_visitor_id";

  /* ── Detect environment ───────────────────────────────────────────────── */
  var ua        = navigator.userAgent || "";
  var isIOS     = /iPhone|iPad|iPod/i.test(ua);
  var isSafari  = /Safari/i.test(ua) && !/Chrome|CriOS|FxiOS/i.test(ua);
  var isIGBrowser = /Instagram/i.test(ua);
  var isFirefox = /Firefox|FxiOS/i.test(ua);
  var isInApp   = isIGBrowser || /FBAN|FBAV|Twitter|LinkedInApp/i.test(ua);

  // True when the script is embedded on a site OTHER than the identity server.
  // e.g. script from yourserver.com loaded on shop1.myshopify.com → cross-origin.
  //
  // Cross-origin breaks two layers:
  //   ETag pixel:  Chrome 86+ partitions HTTP cache by top-level site.
  //                The ETag cached on yourserver.com is invisible from myshopify.com.
  //                Pixel always creates a NEW random ID → wrong ID emitted.
  //   Cookies:     Third-party cookie blocking means the server can't read the
  //                visitor cookie from a cross-origin pixel/fetch request.
  //
  // Fix: skip the pixel entirely for cross-origin pages.
  // Use iframe (reads server first-party cookie) → fingerprint API → sync redirect.
  var isCrossOrigin = (function () {
    try { return new URL(SERVER).hostname !== location.hostname; }
    catch (_) { return false; }
  })();

  /* ── Local storage helpers ────────────────────────────────────────────── */
  function localSave(id) {
    try { localStorage.setItem(STORE_KEY, id); }   catch (_) {}
    try { sessionStorage.setItem(STORE_KEY, id); } catch (_) {}
    try {
      var exp = new Date(Date.now() + 315360000000).toUTCString();
      document.cookie = STORE_KEY + "=" + id +
        "; expires=" + exp + "; path=/; SameSite=Lax";
    } catch (_) {}
    try { indexedDB && idbSave(id); } catch (_) {}
    try { cacheSave(id); } catch (_) {}
  }

  function localGet() {
    var v;
    try { v = localStorage.getItem(STORE_KEY);   if (v && v.indexOf(PREFIX) === 0) return v; } catch (_) {}
    try { v = sessionStorage.getItem(STORE_KEY); if (v && v.indexOf(PREFIX) === 0) return v; } catch (_) {}
    try {
      var m = document.cookie.match(new RegExp("(^|;)\\s*" + STORE_KEY + "=([^;]+)"));
      if (m && m[2].indexOf(PREFIX) === 0) return m[2];
    } catch (_) {}
    return null;
  }

  /* ── IndexedDB helpers (survives Safari ITP storage clear) ───────────── */
  function idbSave(id) {
    var req = indexedDB.open("ntrx_db", 1);
    req.onupgradeneeded = function (e) {
      e.target.result.createObjectStore("kv", { keyPath: "k" });
    };
    req.onsuccess = function (e) {
      try {
        var tx = e.target.result.transaction("kv", "readwrite");
        tx.objectStore("kv").put({ k: STORE_KEY, v: id });
      } catch (_) {}
    };
  }

  function idbGet(cb) {
    try {
      var req = indexedDB.open("ntrx_db", 1);
      req.onupgradeneeded = function (e) {
        e.target.result.createObjectStore("kv", { keyPath: "k" });
      };
      req.onsuccess = function (e) {
        try {
          var tx  = e.target.result.transaction("kv", "readonly");
          var get = tx.objectStore("kv").get(STORE_KEY);
          get.onsuccess = function () {
            var val = get.result && get.result.v;
            cb(val && val.indexOf(PREFIX) === 0 ? val : null);
          };
          get.onerror = function () { cb(null); };
        } catch (_) { cb(null); }
      };
      req.onerror = function () { cb(null); };
    } catch (_) { cb(null); }
  }

  /* ── Cache Storage helpers ────────────────────────────────────────────────
   * One more durable vector for returning-visitor recognition: the Cache API
   * (window context, HTTPS) survives some clears that wipe localStorage, and is
   * keyed under our own pseudo-URL so it never collides with real cached assets.
   * Purely a redundancy layer — the user can still clear it; nothing undeletable. */
  var CACHE_NS  = "ntrx_kv";
  var CACHE_URL = "/__ntrx_id";

  function cacheSave(id) {
    try {
      if (!window.caches) return;
      window.caches.open(CACHE_NS).then(function (c) {
        try { c.put(CACHE_URL, new Response(id)); } catch (_) {}
      }).catch(function () {});
    } catch (_) {}
  }

  function cacheGet(cb) {
    try {
      if (!window.caches) return cb(null);
      window.caches.open(CACHE_NS)
        .then(function (c) { return c.match(CACHE_URL); })
        .then(function (resp) {
          if (!resp) return cb(null);
          resp.text().then(function (v) {
            cb(v && v.indexOf(PREFIX) === 0 ? v : null);
          }).catch(function () { cb(null); });
        })
        .catch(function () { cb(null); });
    } catch (_) { cb(null); }
  }

  /* ── Emit final ID ────────────────────────────────────────────────────── */
  var _emitted = false;
  function emit(id) {
    if (_emitted) return; 
    _emitted = true; 
    localSave(id);
    console.log("ID: " + id);
    window.__ntrxId = id;
    try {
      document.dispatchEvent(new CustomEvent("ntrx_ready", { detail: { id: id } }));
    } catch (_) {}
  }

  /* ════════════════════════════════════════════════════════════════════════
   *  LAYER 1 — Sync redirect (first-party server cookie)
   * ════════════════════════════════════════════════════════════════════════ */
  function trySyncReturn() {
    
    try {
      var params = new URLSearchParams(location.search);
      var rid    = params.get("ntrx_id");
      if (rid && rid.indexOf(PREFIX) === 0) {
        params.delete("ntrx_id");
        var clean = location.pathname +
          (params.toString() ? "?" + params.toString() : "") +
          location.hash;
        history.replaceState(null, "", clean);
        emit(rid);
        return true;
      }
    } catch (_) {}
    return false;
  }

  function doSyncRedirect() {
    // Don't redirect in iframes or in-app browsers that block navigation
    if (window.self !== window.top) return false;
    if (isInApp) return false;   // Instagram WebView blocks redirects
    var ret = encodeURIComponent(location.href);
    location.href = "https://vegeta-be.nitrocommerce.io/sync?ret=" + ret;
    return true;
  }

  /* ════════════════════════════════════════════════════════════════════════
   *  LAYER 2 — ETag pixel
   * ════════════════════════════════════════════════════════════════════════ */
  function tryPixelEtag(cb) {
    if (!window.fetch) return cb(null);
    fetch(SERVER + "/pixel.gif", {
      method:      "GET",
      credentials: "include",
      mode:        "cors",
      cache:       "default",
    })
      .then(function (r) {
        var id = r.headers.get("X-Ntrx-Id");
        cb(id && id.indexOf(PREFIX) === 0 ? id : null);
      })
      .catch(function () { cb(null); });
  }

  /* ════════════════════════════════════════════════════════════════════════
   *  LAYER 3 — iframe postMessage (reads server-domain first-party cookie)
   * ════════════════════════════════════════════════════════════════════════ */
  function tryIframe(cb) {
    // Skip iframe in Instagram/in-app (sandboxing breaks postMessage)
    if (isInApp) return cb(null);
    try {
      var done    = false;
      var iframe  = document.createElement("iframe");
      iframe.src  = SERVER + "/iframe.html";
      iframe.style.cssText =
        "position:fixed;width:1px;height:1px;top:-9999px;left:-9999px;border:0;opacity:0;";
      iframe.setAttribute("sandbox", "allow-scripts allow-same-origin");

      var timer = setTimeout(function () {
        if (done) return;
        done = true;
        try { document.body.removeChild(iframe); } catch (_) {}
        cb(null);
      }, 1500);

      window.addEventListener("message", function handler(e) {
        if (done) return;
        if (e.data && e.data.type === "ntrx_id") {
          done = true;
          clearTimeout(timer);
          window.removeEventListener("message", handler);
          try { document.body.removeChild(iframe); } catch (_) {}
          var id = e.data.id;
          cb(id && id.indexOf(PREFIX) === 0 ? id : null);
        }
      });

      document.body.appendChild(iframe);
    } catch (_) { cb(null); }
  }

  /* ════════════════════════════════════════════════════════════════════════
   *  LAYER 4 — JS Fingerprint
   * ════════════════════════════════════════════════════════════════════════ */

  /* MurmurHash3 — fast non-crypto hash for component combination */
  function murmurhash3(str) {
    var h = 0x9747b28c, c1 = 0xcc9e2d51, c2 = 0x1b873593;
    var rem = str.length & 3, bytes = str.length - rem, i = 0, k;
    while (i < bytes) {
      k = (str.charCodeAt(i)   & 0xff)        |
          ((str.charCodeAt(i+1) & 0xff) << 8)  |
          ((str.charCodeAt(i+2) & 0xff) << 16) |
          ((str.charCodeAt(i+3) & 0xff) << 24);
      i += 4;
      k = Math.imul(k, c1); k = (k << 15) | (k >>> 17); k = Math.imul(k, c2);
      h ^= k; h = (h << 13) | (h >>> 19);
      h = (Math.imul(h, 5) + 0xe6546b64) | 0;
    }
    k = 0;
    if (rem >= 3) k ^= (str.charCodeAt(i+2) & 0xff) << 16;
    if (rem >= 2) k ^= (str.charCodeAt(i+1) & 0xff) << 8;
    if (rem >= 1) {
      k ^= str.charCodeAt(i) & 0xff;
      k = Math.imul(k, c1); k = (k << 15) | (k >>> 17); k = Math.imul(k, c2);
      h ^= k;
    }
    h ^= str.length;
    h ^= h >>> 16; h = Math.imul(h, 0x85ebca6b);
    h ^= h >>> 13; h = Math.imul(h, 0xc2b2ae35);
    h ^= h >>> 16;
    return (h >>> 0).toString(16).padStart(8, "0");
  }

  /* Random ID — last-resort fallback when the server can't mint one (offline /
   * blocked). MUST be random, NOT fingerprint-derived: two identical devices that
   * both fall back offline would otherwise compute the same hash and collide.
   * Once emitted it is persisted by localSave() and presented as known_id on the
   * next online visit, so it becomes the device's stable canonical id. */
  function randomId() {
    try {
      var b = new Uint8Array(24);
      (window.crypto || window.msCrypto).getRandomValues(b);
      var s = "";
      for (var i = 0; i < b.length; i++) s += (b[i] & 0xff).toString(16).padStart(2, "0");
      return PREFIX + s;   // ntrx_ + 48 hex — same shape as server ids
    } catch (_) {
      // No crypto API: mix time + Math.random for per-instance entropy.
      return PREFIX +
        murmurhash3(String(Date.now()) + ":" + Math.random()) +
        murmurhash3(Math.random() + ":" + String(Date.now()));
    }
  }

  /* Canvas — subtle text rendering differences per GPU/OS */
  function canvasFp() {
    try {
      var c = document.createElement("canvas");
      c.width = 320; c.height = 50;
      var x = c.getContext("2d");
      // Use multiple fonts and unicode — rendering differs per platform
      x.textBaseline = "alphabetic";
      x.fillStyle    = "#fff"; x.fillRect(0, 0, 320, 50);
      x.font         = "11pt Arial";    x.fillStyle = "#069"; x.fillText("NitroX qj0Oo 2026", 2, 20);
      x.font         = "9pt Georgia";   x.fillStyle = "#f30"; x.fillText("\u0ca0_\u0ca0 \u00e9\u00e0\u00fc", 2, 38);
      x.font         = "13pt monospace"; x.fillStyle = "#090"; x.fillText("Cwm fjord vex", 100, 38);
      return murmurhash3(c.toDataURL().slice(22)); // skip "data:image/png;base64,"
    } catch (_) { return "canvas_na"; }
  }

  /* WebGL — GPU renderer + supported extension list */
  function webglFp() {
    try {
      var c  = document.createElement("canvas");
      var gl = c.getContext("webgl") || c.getContext("experimental-webgl");
      if (!gl) return "webgl_na";
      var d  = gl.getExtension("WEBGL_debug_renderer_info");
      var vendor   = d ? gl.getParameter(d.UNMASKED_VENDOR_WEBGL)   : gl.getParameter(gl.VENDOR);
      var renderer = d ? gl.getParameter(d.UNMASKED_RENDERER_WEBGL) : gl.getParameter(gl.RENDERER);
      // Extension list changes with GPU driver updates — distinguishes same-model phones
      // on different OS patch levels (e.g. iPhone 14 on iOS 17.4 vs 17.6).
      var exts = (gl.getSupportedExtensions() || []).sort().join(",");
      return vendor + "~~" + renderer + "~~" + exts;
    } catch (_) { return "webgl_na"; }
  }

  /* Audio — hardware DSP differences */
  function audioFp(cb) {
    try {
      var AC = window.OfflineAudioContext || window.webkitOfflineAudioContext;
      if (!AC) return cb("audio_na");
      var ctx  = new AC(1, 44100, 44100);
      var osc  = ctx.createOscillator();
      var comp = ctx.createDynamicsCompressor();
      comp.threshold.setValueAtTime(-50, ctx.currentTime);
      comp.knee.setValueAtTime(40, ctx.currentTime);
      comp.ratio.setValueAtTime(12, ctx.currentTime);
      comp.attack.setValueAtTime(0, ctx.currentTime);
      comp.release.setValueAtTime(0.25, ctx.currentTime);
      osc.type = "triangle";
      osc.frequency.setValueAtTime(10000, ctx.currentTime);
      osc.connect(comp); comp.connect(ctx.destination); osc.start(0);
      var done = false;
      ctx.oncomplete = function (e) {
        if (done) return; done = true;
        var buf = e.renderedBuffer.getChannelData(0);
        var sum = 0;
        for (var i = 4500; i < 4600 && i < buf.length; i++) sum += Math.abs(buf[i]);
        cb(sum.toFixed(15));
      };
      setTimeout(function () { if (!done) { done = true; cb("audio_timeout"); } }, 2000);
      ctx.startRendering();
    } catch (_) { cb("audio_err"); }
  }

  /* Font detection — OS-level font list */
  function fontFp() {
    try {
      var fonts = [
        "Arial","Verdana","Georgia","Courier New","Times New Roman",
        "Trebuchet MS","Impact","Comic Sans MS","Tahoma","Palatino",
        // Apple-specific
        "Helvetica Neue","San Francisco","Apple Color Emoji",
        "Hiragino Sans","PingFang SC",
        // Windows-specific
        "Segoe UI","Calibri","Cambria",
      ];
      var c = document.createElement("canvas"); c.width = 400; c.height = 50;
      var x = c.getContext("2d");
      x.font = "72px monospace";
      var base = x.measureText("mmmmmmlli").width;
      return fonts.filter(function (f) {
        x.font = "72px '" + f + "', monospace";
        return x.measureText("mmmmmmlli").width !== base;
      }).join(",");
    } catch (_) { return "font_na"; }
  }

  /* Apple-specific — Safari/iOS only signals */
  function appleFp() {
    var s = {};
    // ApplePaySession exists ONLY in Safari on Apple hardware
    s.applePay = (typeof window.ApplePaySession !== "undefined") ? "1" : "0";
    // GestureEvent is WebKit-only
    s.gesture  = (typeof window.GestureEvent !== "undefined") ? "1" : "0";
    // P3 wide colour — newer Apple displays
    try {
      var m = window.matchMedia;
      s.p3       = m("(color-gamut: p3)").matches ? "1" : "0";
      s.hdr      = m("(dynamic-range: high)").matches ? "1" : "0";
      s.darkMode = m("(prefers-color-scheme: dark)").matches ? "dark" : "light";
      s.pointer  = m("(pointer: coarse)").matches ? "touch" : "mouse";
    } catch (_) {}
    // iOS device model via screen+pixelRatio combo
    s.iosKey   = screen.width + "x" + screen.height + "x" + window.devicePixelRatio;
    return Object.keys(s).map(function (k) { return k + ":" + s[k]; }).join("|");
  }

  /* Firefox-specific — buildID is extremely unique */
  function firefoxFp() {
    return [
      navigator.oscpu    || "",
      navigator.buildID  || "",   // unique per Firefox build
      navigator.productSub || "",
    ].join("|");
  }

  /* Math precision — CPU arithmetic differences between AMD / Intel / ARM */
  function mathFp() {
    try {
      var ops = [
        Math.sin(1), Math.cos(1), Math.tan(1),
        Math.asin(0.5), Math.acos(0.5), Math.atan(1),
        Math.atan2(1, 1), Math.sinh(1), Math.cosh(1),
        Math.log(2), Math.sqrt(2), Math.cbrt(2),
        Math.exp(1), Math.pow(2, 0.5), 1 / Math.PI,
      ];
      return ops.map(function (v) { return v.toString(); }).join("|");
    } catch (_) { return "math_na"; }
  }

  /* WebGL shader precision — GPU driver version causes tiny float differences */
  function webglShaderFp() {
    try {
      var c  = document.createElement("canvas");
      c.width = 1; c.height = 1;
      var gl = c.getContext("webgl") || c.getContext("experimental-webgl");
      if (!gl) return "wgs_na";
      var v  = gl.createShader(gl.VERTEX_SHADER);
      gl.shaderSource(v, "attribute vec2 p;void main(){gl_Position=vec4(p,0,1);}");
      gl.compileShader(v);
      var f  = gl.createShader(gl.FRAGMENT_SHADER);
      gl.shaderSource(f,
        "precision highp float;void main(){" +
        "float a=sin(1.0),b=cos(1.0),c=tan(1.0);" +
        "gl_FragColor=vec4(a,b,c,1.0);}");
      gl.compileShader(f);
      var prog = gl.createProgram();
      gl.attachShader(prog, v); gl.attachShader(prog, f); gl.linkProgram(prog);
      gl.useProgram(prog);
      var buf = gl.createBuffer();
      gl.bindBuffer(gl.ARRAY_BUFFER, buf);
      gl.bufferData(gl.ARRAY_BUFFER,
        new Float32Array([-1,-1, 1,-1, -1,1, 1,1]), gl.STATIC_DRAW);
      var loc = gl.getAttribLocation(prog, "p");
      gl.enableVertexAttribArray(loc);
      gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
      gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
      var px = new Uint8Array(4);
      gl.readPixels(0, 0, 1, 1, gl.RGBA, gl.UNSIGNED_BYTE, px);
      return px[0] + "," + px[1] + "," + px[2];
    } catch (_) { return "wgs_err"; }
  }

  /* WebGL2 shader precision format — GPU driver version differences at float/int precision */
  function webgl2Fp() {
    try {
      var c   = document.createElement("canvas");
      var gl2 = c.getContext("webgl2");
      if (!gl2) return "webgl2_na";
      var vhf = gl2.getShaderPrecisionFormat(gl2.VERTEX_SHADER,   gl2.HIGH_FLOAT);
      var fhf = gl2.getShaderPrecisionFormat(gl2.FRAGMENT_SHADER, gl2.HIGH_FLOAT);
      var vhi = gl2.getShaderPrecisionFormat(gl2.VERTEX_SHADER,   gl2.HIGH_INT);
      return [
        vhf ? vhf.precision + "," + vhf.rangeMin + "," + vhf.rangeMax : "x",
        fhf ? fhf.precision + "," + fhf.rangeMin + "," + fhf.rangeMax : "x",
        vhi ? vhi.precision + "," + vhi.rangeMin + "," + vhi.rangeMax : "x",
      ].join("|");
    } catch (_) { return "webgl2_na"; }
  }

  /* Connection type — broad category only (wifi/cellular/ethernet/none).
   * Deliberately excludes downlink/rtt/effectiveType which are speed signals
   * that change per location and were previously removed for stability reasons. */
  function connTypeFp() {
    try {
      var c = navigator.connection || navigator.mozConnection || navigator.webkitConnection;
      return (c && c.type) ? c.type : "conn_na";
    } catch (_) { return "conn_na"; }
  }

  /* Keyboard layout map — differs per OS language pack / region setting */
  function keyboardFp(cb) {
    try {
      if (!navigator.keyboard || !navigator.keyboard.getLayoutMap) return cb("kbd_na");
      var fired = false;
      var t = setTimeout(function () {
        if (!fired) { fired = true; cb("kbd_timeout"); }
      }, 1000);
      navigator.keyboard.getLayoutMap()
        .then(function (map) {
          if (fired) return; fired = true; clearTimeout(t);
          var keys = [];
          map.forEach(function (val, key) { keys.push(key + ":" + val); });
          cb(keys.sort().join(",") || "kbd_empty");
        })
        .catch(function () {
          if (fired) return; fired = true; clearTimeout(t);
          cb("kbd_err");
        });
    } catch (_) { cb("kbd_na"); }
  }

  /* Speech synthesis voices — list differs per OS version and installed language packs */
  function speechFp(cb) {
    try {
      if (!window.speechSynthesis) return cb("speech_na");
      var voices = speechSynthesis.getVoices();
      if (voices.length > 0) {
        return cb(voices.map(function (v) { return v.name; }).sort().join(","));
      }
      // Chrome populates voices asynchronously
      var done = false;
      var t = setTimeout(function () {
        if (!done) { done = true; cb("speech_timeout"); }
      }, 1000);
      speechSynthesis.onvoiceschanged = function () {
        if (done) return; done = true; clearTimeout(t);
        var v2 = speechSynthesis.getVoices();
        cb(v2.map(function (v) { return v.name; }).sort().join(","));
      };
    } catch (_) { cb("speech_err"); }
  }

  /* Collect all signals into a raw key=value string */
  function collectFp(cb) {
    var signals = {
      screen:  [screen.width, screen.height, screen.colorDepth,
                window.devicePixelRatio || 1, screen.availWidth, screen.availHeight].join("x"),
      hw:      [navigator.hardwareConcurrency || "",
                navigator.deviceMemory        || "",
                navigator.maxTouchPoints      || 0].join("|"),
      tz:      (function () {
                  try { return Intl.DateTimeFormat().resolvedOptions().timeZone +
                              "|" + new Date().getTimezoneOffset(); } catch (_) { return ""; }
                })(),
      nav:     [navigator.language || "",
                (navigator.languages || []).join(","),
                navigator.platform  || "",
                navigator.vendor    || ""].join("|"),
      css:     (function () {
                  try {
                    var m = window.matchMedia;
                    return [m("(prefers-color-scheme:dark)").matches ? "dark" : "light",
                            m("(pointer:coarse)").matches ? "touch" : "mouse"].join("|");
                  } catch (_) { return ""; }
                })(),
      webgl:   webglFp(),
      webgl2:  webgl2Fp(),
      canvas:  canvasFp(),
      fonts:   fontFp(),
      math:    mathFp(),
      wgs:     webglShaderFp(),
      conn:    connTypeFp(),
    };

    // Browser-specific extras.
    // isInApp covers Instagram/FB/Twitter on Android WebView — appleFp()
    // still captures useful cross-browser-stable info: screen dimensions+DPR
    // (unique per device model), matchMedia preferences, and where available
    // ApplePaySession/GestureEvent (Apple-only, returns "0" on Android).
    if (isSafari || isIOS || isInApp) signals.apple = appleFp();
    if (isFirefox)                    signals.ffx   = firefoxFp();

    // audio, speech, and keyboard are all async — wait for all three before finishing
    var pending = 3;
    var done = function () {
      if (--pending !== 0) return;

      // Build raw string — sorted keys for stability
      var raw = Object.keys(signals).sort()
        .map(function (k) { return k + "=" + signals[k]; })
        .join("||");

      // 48-char hex fingerprint (6 × 8-char murmur)
      var h1 = murmurhash3(raw),        h2 = murmurhash3(raw + h1),
          h3 = murmurhash3(h1  + h2),   h4 = murmurhash3(h2 + h3),
          h5 = murmurhash3(h3  + h4),   h6 = murmurhash3(h4 + h5);
      var hash = h1 + h2 + h3 + h4 + h5 + h6;

      cb(raw, hash);
    }

    audioFp(function (audio) { signals.audio = audio; done(); });
    speechFp(function (speech) { signals.speech = speech; done(); });
    keyboardFp(function (kbd) { signals.kbd = kbd; done(); });
  }

  /* POST to /api/identify.
   * knownId: the id this browser already holds in localStorage/IndexedDB (or null).
   * We send it so the server re-adopts it even if the server cookie was cleared
   * (Safari ITP) while other storage survived. A separate identical device never
   * holds this id, so sending it can never merge two devices — it only keeps the
   * SAME device stable across storage loss and network changes. */
  function callApi(raw, hash, knownId, cb) {
    if (!window.fetch) return cb(null);
    var payload = { fp_raw: raw, fp_hash: hash };
    if (knownId && knownId.indexOf(PREFIX) === 0) payload.known_id = knownId;
    fetch(SERVER + "/api/identify", {
      method:      "POST",
      credentials: "include",
      mode:        "cors",
      headers:     { "Content-Type": "application/json" },
      body:        JSON.stringify(payload),
    })
      .then(function (r) {
        var hid = r.headers.get("X-Ntrx-Id");
        return r.json().then(function (d) {
          return (d && d.id) ? d.id : hid;
        });
      })
      .then(function (id) { cb(id && id.indexOf(PREFIX) === 0 ? id : null); })
      .catch(function () { cb(null); });
  }

  /* ════════════════════════════════════════════════════════════════════════
   *  Cross-tab ID reconciliation — BroadcastChannel
   *
   *  Root cause of two-tabs-different-ID on first visit:
   *    Both tabs open before either has a cookie → each gets a different random
   *    ID from /pixel.gif. The fingerprint API (callApi) would return the same
   *    canonical ID for both, but the old fast-path callbacks discarded it.
   *
   *  Fix:
   *    1. Fast-path callApi callbacks now call reconcile(serverId) instead of
   *       ignoring the response. reconcile() saves the correct ID to storage
   *       and broadcasts it to every other open tab via BroadcastChannel.
   *    2. Every tab listens on the channel and immediately adopts the canonical
   *       ID — no reload required.
   * ════════════════════════════════════════════════════════════════════════ */
  var _bc = null;
  try {
    _bc = new BroadcastChannel("ntrx_sync");
    _bc.onmessage = function (e) {
      var id = e.data && e.data.id;
      if (!id || id.indexOf(PREFIX) !== 0 || id === window.__ntrxId) return;
      // Another tab resolved the canonical ID — adopt it immediately
      localSave(id);
      window.__ntrxId = id;
      try { document.dispatchEvent(new CustomEvent("ntrx_ready", { detail: { id: id } })); }
      catch (_) {}
    };
  } catch (_) {}

  function reconcile(serverId) {
    // Called after a fast-path emit (ETag/iframe/IDB) when the fingerprint API
    // returns the server's canonical ID. Updates storage and notifies other tabs.
    if (!serverId || serverId === window.__ntrxId) return;
    localSave(serverId);
    window.__ntrxId = serverId;
    try { if (_bc) _bc.postMessage({ id: serverId }); } catch (_) {}
  }

  /* ════════════════════════════════════════════════════════════════════════
   *  Main orchestration
   * ════════════════════════════════════════════════════════════════════════ */
  function run() {
    /* Step 1 — Returning from sync redirect? */
    if (trySyncReturn()) return;

    /* Step 2 — Local cache (fastest path) */
    var cached = localGet();
  if (cached) {
    collectFp(function (raw, hash) {
      // Present the cached id as known_id so the server keeps it (and won't mint
      // a new one) even if its cookie was cleared. Stays stable across networks.
      callApi(raw, hash, cached, function (serverId) {
        emit(serverId || cached);   // server is source of truth
      });
    });
    tryPixelEtag(function () {});
    return;
  }

    /* Step 3 — Check deep storage: IndexedDB then Cache API (both survive some
     * clears that wipe localStorage/cookies). Whichever still holds the id wins. */
    idbGet(function (idbId) {
     cacheGet(function (cacheId) {
      var deepId = idbId || cacheId;
      if (deepId) {
        emit(deepId);
        collectFp(function (raw, hash) { callApi(raw, hash, deepId, reconcile); });
        return;
      }

      if (isCrossOrigin) {
        /* ── Cross-origin path (script on Shopify, etc.) ───────────────────
         *
         * DO NOT use the ETag pixel here. Chrome 86+ partitions the HTTP
         * cache by top-level site, so the ETag stored on yourserver.com is
         * invisible from shop1.myshopify.com. The pixel would create a new
         * random ID every time → wrong ID emitted on every cross-origin page.
         *
         * Order:
         *  1. iframe → reads server first-party cookie cross-site (works while
         *     third-party cookies are still allowed)
         *  2. Fingerprint API → always works, returns canonical ID for device
         *  3. Sync redirect → navigation-based, survives full cookie block
         *  4. Local fallback → in-app browsers that block all of the above
         * ─────────────────────────────────────────────────────────────────── */
        tryIframe(function (iframeId) {
          if (iframeId) {
            emit(iframeId);
            collectFp(function (raw, hash) { callApi(raw, hash, iframeId, reconcile); });
            return;
          }

          collectFp(function (raw, hash) {
            callApi(raw, hash, null, function (apiId) {
              if (apiId) { emit(apiId); return; }
              if (!doSyncRedirect()) {
                emit(randomId());   // random, not hash-derived → twins stay distinct
              }
            });
          });
        });

      } else {
        /* ── Same-origin path (yourserver.com/test, etc.) ──────────────────
         *
         * ETag pixel works normally here — same top-level site means the
         * HTTP cache key matches and the ETag is found.
         * ─────────────────────────────────────────────────────────────────── */
        tryPixelEtag(function (etagId) {
          if (etagId) {
            emit(etagId);
            collectFp(function (raw, hash) { callApi(raw, hash, etagId, reconcile); });
            return;
          }

          tryIframe(function (iframeId) {
            if (iframeId) {
              emit(iframeId);
              collectFp(function (raw, hash) { callApi(raw, hash, iframeId, reconcile); });
              return;
            }

            collectFp(function (raw, hash) {
              callApi(raw, hash, null, function (apiId) {
                if (apiId) { emit(apiId); return; }
                if (!doSyncRedirect()) {
                  emit(randomId());   // random, not hash-derived → twins stay distinct
                }
              });
            });
          });
        });
      }
     });
    });
  }

  /* Wait for DOM before touching document.body (needed for iframe injection) */
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", run);
  } else {
    run();
  }

})();
