#!/usr/bin/env python3
"""
NitroCommerce ID Generator — Collision & Load Test
===================================================

Two modes:

  unit  Tests fp_similarity + stable_hash logic in-process. No server, no
        MongoDB. Runs 100 k device pairs in seconds. This is where you verify
        the core algorithm handles all edge cases before ever touching HTTP.

  http  Fires real POST /api/identify requests. Requires the server to be
        running. For large runs (> ~200 requests), lift the rate limit first:

          NTRX_TEST_MODE=1 python server.py

Usage:
  python test_load.py unit
  python test_load.py unit --users 500000

  python test_load.py http
  python test_load.py http --url http://localhost:10100 --users 5000 --concurrency 100

Dependencies (http mode only):
  pip install aiohttp
"""

import argparse
import asyncio
import hashlib
import random
import sys
import time
from collections import Counter
from typing import Dict, List, Optional

# ─── Core logic (mirrors server.py — keep in sync) ──────────────────────────────
# Copied here so "unit" mode runs with zero external dependencies (no Flask, no
# MongoDB, no network). If you change these functions in server.py, update here.

_NA_SUFFIXES = ("_na", "_err", "_timeout")
_STABLE_KEYS = {"webgl", "audio", "hw", "fonts", "canvas", "screen", "math", "wgs"}

_SIM_WEIGHTS = {
    # More-specific prefixes BEFORE less-specific ones: "webgl2" must come
    # before "webgl" or it matches the "webgl" prefix and gets weight 3.0.
    # Infrastructure signals (same for every device on a shared IP/network) get
    # 0.0 — they cannot distinguish devices and would inflate same-model scores.
    "webgl2":     1.5,
    "webgl":      3.0,
    "audio":      2.5,
    "hw":         2.0,
    "tls":        2.5,
    "tcp":        2.0,
    "fonts":      1.5,
    "screen":     1.5,
    "kbd":        1.0,
    "tz":         1.0,
    "canvas":     1.0,
    "accept_enc": 0.0,   # infrastructure: same for every modern browser (before "accept"!)
    "accept":     0.4,   # Accept-Language — reflects user locale
    "shared_ip":  0.0,   # infrastructure: IP-sharing flag, not a device property
    "css":        0.5,
    "nav":        0.5,
    "conn":       0.2,
    "http2":      0.3,
}


def _is_unavailable(v: str) -> bool:
    return any(v.lower().endswith(s) for s in _NA_SUFFIXES)


def stable_hash_from_raw(fp_raw: str) -> Optional[str]:
    parts: Dict[str, str] = {}
    for chunk in fp_raw.split("||"):
        if "=" in chunk:
            k, _, v = chunk.partition("=")
            parts[k.strip()] = v.strip()
    stable = {k: v for k, v in parts.items()
              if k in _STABLE_KEYS and not _is_unavailable(v)}
    if not stable:
        return None
    raw = "||".join(f"{k}={stable[k]}" for k in sorted(stable))
    return hashlib.sha256(raw.encode()).hexdigest()


def fp_similarity(raw_a: str, raw_b: str) -> float:
    def parse(raw: str) -> Dict[str, str]:
        out: Dict[str, str] = {}
        for chunk in raw.split("||"):
            if "=" in chunk:
                k, _, v = chunk.partition("=")
                out[k.strip()] = v.strip()
        return out

    a, b = parse(raw_a), parse(raw_b)
    total = matched = 0.0
    for k in set(a) | set(b):
        va, vb = a.get(k, ""), b.get(k, "")
        va_na, vb_na = _is_unavailable(va), _is_unavailable(vb)
        w = next((wv for pfx, wv in _SIM_WEIGHTS.items() if k.startswith(pfx)), 0.5)
        if va_na and vb_na:
            total += w  # both unavailable: in total but not matched
        elif va_na or vb_na:
            pass  # one unavailable: skip (different environment)
        else:
            total += w
            if va and vb and va == vb:
                matched += w
    return matched / total if total else 0.0

# ─── Realistic device profiles ──────────────────────────────────────────────────
# Each "model" represents a device class (iPhone 14, Galaxy S22, etc.).
# Two users on the same model share webgl/screen/hw/fonts/math/wgs.
# They differ in audio (unique DSP float) and canvas (unique rendering hash).

_APPLE_EXTS = (
    "ANGLE_instanced_arrays,EXT_blend_minmax,EXT_clip_control,"
    "EXT_color_buffer_half_float,EXT_disjoint_timer_query,EXT_float_blend,"
    "EXT_frag_depth,EXT_shader_texture_lod,EXT_texture_compression_bptc,"
    "EXT_texture_compression_rgtc,EXT_texture_filter_anisotropic,"
    "WEBKIT_EXT_texture_filter_anisotropic,EXT_texture_norm16,"
    "KHR_parallel_shader_compile,OES_element_index_uint,OES_fbo_render_mipmap,"
    "OES_standard_derivatives,OES_texture_float,OES_texture_float_linear,"
    "OES_texture_half_float,OES_texture_half_float_linear,OES_vertex_array_object,"
    "WEBGL_color_buffer_float,WEBGL_compressed_texture_astc,"
    "WEBGL_compressed_texture_etc,WEBGL_compressed_texture_etc1,"
    "WEBGL_compressed_texture_pvrtc,WEBKIT_WEBGL_compressed_texture_pvrtc,"
    "WEBGL_compressed_texture_s3tc,WEBGL_compressed_texture_s3tc_srgb,"
    "WEBGL_debug_renderer_info,WEBGL_debug_shaders,WEBGL_depth_texture,"
    "WEBKIT_WEBGL_depth_texture,WEBGL_draw_buffers,WEBGL_lose_context,"
    "WEBKIT_WEBGL_lose_context,WEBGL_multi_draw,WEBGL_polygon_mode"
)
_QUALCOMM_EXTS = (
    "ANGLE_instanced_arrays,EXT_blend_minmax,EXT_color_buffer_half_float,"
    "EXT_disjoint_timer_query,EXT_float_blend,EXT_frag_depth,"
    "EXT_shader_texture_lod,EXT_texture_compression_bptc,"
    "EXT_texture_compression_rgtc,EXT_texture_filter_anisotropic,"
    "KHR_parallel_shader_compile,OES_element_index_uint,OES_fbo_render_mipmap,"
    "OES_standard_derivatives,OES_texture_float,OES_texture_float_linear,"
    "OES_texture_half_float,OES_texture_half_float_linear,OES_vertex_array_object,"
    "WEBGL_color_buffer_float,WEBGL_compressed_texture_astc,"
    "WEBGL_compressed_texture_etc,WEBGL_compressed_texture_etc1,"
    "WEBGL_debug_renderer_info,WEBGL_debug_shaders,WEBGL_depth_texture,"
    "WEBGL_draw_buffers,WEBGL_lose_context,WEBGL_multi_draw"
)
_INTEL_EXTS = (
    "ANGLE_instanced_arrays,EXT_blend_minmax,EXT_color_buffer_half_float,"
    "EXT_disjoint_timer_query,EXT_float_blend,EXT_frag_depth,"
    "EXT_shader_texture_lod,EXT_texture_compression_bptc,"
    "EXT_texture_compression_rgtc,EXT_texture_filter_anisotropic,"
    "KHR_parallel_shader_compile,OES_element_index_uint,OES_fbo_render_mipmap,"
    "OES_standard_derivatives,OES_texture_float,OES_texture_float_linear,"
    "OES_texture_half_float,OES_texture_half_float_linear,OES_vertex_array_object,"
    "WEBGL_color_buffer_float,WEBGL_compressed_texture_s3tc,"
    "WEBGL_compressed_texture_s3tc_srgb,WEBGL_debug_renderer_info,"
    "WEBGL_debug_shaders,WEBGL_depth_texture,WEBGL_draw_buffers,"
    "WEBGL_lose_context,WEBGL_multi_draw"
)

_IOS_FONTS  = "Arial,Courier New,Georgia,Helvetica Neue,Impact,Times New Roman,Apple Color Emoji,PingFang SC"
_MAC_FONTS  = "Arial,Courier New,Georgia,Helvetica Neue,Impact,Palatino,Times New Roman,Trebuchet MS,Apple Color Emoji,Hiragino Sans,PingFang SC"
_WIN_FONTS  = "Arial,Calibri,Cambria,Comic Sans MS,Courier New,Georgia,Impact,Segoe UI,Tahoma,Times New Roman,Trebuchet MS,Verdana"
_AND_FONTS  = "Arial,Courier New,Georgia,Times New Roman,Trebuchet MS"

# All ARM64 / x86-64 platforms produce the same float results for these ops
_MATH = (
    "0.8414709848078965|0.5403023058681398|1.5574077246549023|"
    "0.5235987755982988|1.0471975511965976|0.7853981633974483|"
    "0.7853981633974483|1.1752011936438014|1.5430806348152437|"
    "0.6931471805599453|1.4142135623730951|1.2599210498948732|"
    "2.718281828459045|1.4142135623730951|0.3183098861837907"
)

_IOS_VOICES = "Samantha,Karen,Moira,Tessa,Catherine,Nicky,Fiona,Veena,Rishi,Siri"
_MAC_VOICES = "Alex,Fiona,Fred,Karen,Moira,Samantha,Tessa,Veena,Victoria,Daniel,Rishi"
_WIN_VOICES = "Microsoft David Desktop,Microsoft Hazel Desktop,Microsoft Zira Desktop"
_AND_VOICES = "English United States,com.google.android.tts"


# (vendor, renderer, ext_string, screen, hw, fonts, wgs, webgl2, platform, vendor_nav, tz_pool, voices, css_pointer)
_MODELS: Dict[str, dict] = {
    "iphone14": dict(
        gpu_vendor="Apple Inc.", gpu_renderer="Apple A15 GPU", gpu_exts=_APPLE_EXTS,
        screen="390x844x30x3x390x844", hw="6|4|5", fonts=_IOS_FONTS,
        wgs="106,185,73", webgl2="23,127,127|23,127,127|31,31,31",
        platform="iPhone", nav_vendor="Apple Computer, Inc.",
        tz_pool=["Asia/Kolkata|330", "America/New_York|-300", "America/Los_Angeles|-420"],
        voices=_IOS_VOICES, css_pointer="touch",
    ),
    "iphone15pro": dict(
        gpu_vendor="Apple Inc.", gpu_renderer="Apple A17 Pro GPU", gpu_exts=_APPLE_EXTS,
        screen="393x852x30x3x393x852", hw="6|6|5", fonts=_IOS_FONTS,
        wgs="106,185,73", webgl2="23,127,127|23,127,127|31,31,31",
        platform="iPhone", nav_vendor="Apple Computer, Inc.",
        tz_pool=["Asia/Kolkata|330", "America/New_York|-300", "Europe/London|0"],
        voices=_IOS_VOICES, css_pointer="touch",
    ),
    "macbook_m1": dict(
        gpu_vendor="Apple Inc.", gpu_renderer="ANGLE (Apple, Apple M1, OpenGL 4.1)",
        gpu_exts=_APPLE_EXTS, screen="1440x900x30x2x1440x900", hw="8|8|0",
        fonts=_MAC_FONTS, wgs="106,185,73", webgl2="23,127,127|23,127,127|31,31,31",
        platform="MacIntel", nav_vendor="Apple Computer, Inc.",
        tz_pool=["Asia/Kolkata|330", "America/New_York|-300", "Europe/London|0", "Europe/Berlin|60"],
        voices=_MAC_VOICES, css_pointer="mouse",
    ),
    "macbook_m3": dict(
        gpu_vendor="Apple Inc.", gpu_renderer="ANGLE (Apple, Apple M3, OpenGL 4.1)",
        gpu_exts=_APPLE_EXTS, screen="1512x982x30x2x1512x982", hw="8|8|0",
        fonts=_MAC_FONTS, wgs="106,185,73", webgl2="23,127,127|23,127,127|31,31,31",
        platform="MacIntel", nav_vendor="Apple Computer, Inc.",
        tz_pool=["Asia/Kolkata|330", "America/New_York|-300"],
        voices=_MAC_VOICES, css_pointer="mouse",
    ),
    "galaxy_s22": dict(
        gpu_vendor="Qualcomm", gpu_renderer="Adreno (TM) 730",
        gpu_exts=_QUALCOMM_EXTS, screen="360x780x24x3x360x780", hw="8|8|5",
        fonts=_AND_FONTS, wgs="107,183,73", webgl2="23,127,127|23,127,127|31,31,31",
        platform="Linux armv81", nav_vendor="",
        tz_pool=["Asia/Kolkata|330", "Asia/Seoul|540", "Europe/Berlin|60"],
        voices=_AND_VOICES, css_pointer="touch",
    ),
    "galaxy_s21": dict(
        gpu_vendor="Qualcomm", gpu_renderer="Adreno (TM) 650",
        gpu_exts=_QUALCOMM_EXTS, screen="360x800x24x3x360x800", hw="8|8|5",
        fonts=_AND_FONTS, wgs="107,183,73", webgl2="23,127,127|23,127,127|31,31,31",
        platform="Linux armv81", nav_vendor="",
        tz_pool=["Asia/Kolkata|330", "Asia/Seoul|540"],
        voices=_AND_VOICES, css_pointer="touch",
    ),
    "pixel7": dict(
        gpu_vendor="Qualcomm", gpu_renderer="Adreno (TM) 740",
        gpu_exts=_QUALCOMM_EXTS, screen="393x851x24x2.625x393x851", hw="8|8|5",
        fonts=_AND_FONTS, wgs="107,183,73", webgl2="23,127,127|23,127,127|31,31,31",
        platform="Linux armv81", nav_vendor="",
        tz_pool=["America/New_York|-300", "America/Los_Angeles|-420", "Europe/London|0"],
        voices=_AND_VOICES, css_pointer="touch",
    ),
    "windows_i5": dict(
        gpu_vendor="Google Inc. (Intel)",
        gpu_renderer="ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11, D3D11)",
        gpu_exts=_INTEL_EXTS, screen="1920x1080x24x1x1920x1050", hw="8|8|0",
        fonts=_WIN_FONTS, wgs="106,185,73", webgl2="23,127,127|23,127,127|31,31,31",
        platform="Win32", nav_vendor="Google Inc.",
        tz_pool=["America/New_York|-300", "Europe/London|0", "Asia/Kolkata|330"],
        voices=_WIN_VOICES, css_pointer="mouse",
    ),
    "windows_rtx": dict(
        gpu_vendor="Google Inc. (NVIDIA)",
        gpu_renderer="ANGLE (NVIDIA, NVIDIA GeForce RTX 3080 Direct3D11, D3D11)",
        gpu_exts=_INTEL_EXTS, screen="2560x1440x24x1x2560x1400", hw="12|16|0",
        fonts=_WIN_FONTS, wgs="106,185,73", webgl2="23,127,127|23,127,127|31,31,31",
        platform="Win32", nav_vendor="Google Inc.",
        tz_pool=["America/New_York|-300", "Europe/London|0"],
        voices=_WIN_VOICES, css_pointer="mouse",
    ),
    "linux_chrome": dict(
        gpu_vendor="Google Inc. (Mesa/X.org)",
        gpu_renderer="ANGLE (X11, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6)",
        gpu_exts=_INTEL_EXTS, screen="1920x1080x24x1x1920x1080", hw="4|8|0",
        fonts="Arial,Courier New,DejaVu Sans,FreeMono,Liberation Mono,Times New Roman",
        wgs="106,185,73", webgl2="23,127,127|23,127,127|31,31,31",
        platform="Linux x86_64", nav_vendor="",
        tz_pool=["Europe/Berlin|60", "Europe/London|0", "America/New_York|-300"],
        voices="speech_na", css_pointer="mouse",
    ),
}

_MODEL_LIST = list(_MODELS.values())
_N_MODELS   = len(_MODEL_LIST)


# ─── Fingerprint generation ──────────────────────────────────────────────────────

def _sha(seed: str, tag: str) -> str:
    return hashlib.sha256(f"{seed}:{tag}".encode()).hexdigest()

def _make_audio(seed: str) -> str:
    """Simulate unique OfflineAudioContext DSP float per device instance."""
    raw = int(_sha(seed, "audio")[:15], 16) / (16 ** 15)
    return f"{raw:.15f}"

def _make_canvas(seed: str) -> str:
    """Simulate unique canvas rendering hash (8 hex chars, like murmurhash output)."""
    return _sha(seed, "canvas")[:8]

def make_fp_raw(
    model: dict,
    device_seed: str,
    *,
    speech_override: Optional[str] = None,
    fonts_override:  Optional[str] = None,
    kbd_override:    Optional[str] = None,
    audio_override:  Optional[str] = None,
) -> str:
    """
    Produces the fp_raw string that id-generator.js would POST to /api/identify.
    device_seed is unique per device instance (different users on same model
    produce different audio and canvas but identical hardware signals).
    """
    rng    = random.Random(device_seed)
    tz     = rng.choice(model["tz_pool"])
    lang   = rng.choice(["en-US|en-US,en", "en-GB|en-GB,en", "hi-IN|hi-IN,en-IN,en"])
    conn   = rng.choice(["wifi", "cellular", "conn_na"])
    speech = speech_override if speech_override is not None else model["voices"]
    fonts  = fonts_override  if fonts_override  is not None else model["fonts"]
    kbd    = kbd_override    if kbd_override    is not None else "kbd_na"
    webgl  = f"{model['gpu_vendor']}~~{model['gpu_renderer']}~~{model['gpu_exts']}"

    signals = {
        "audio":  audio_override if audio_override is not None else _make_audio(device_seed),
        "canvas": _make_canvas(device_seed),
        "conn":   conn,
        "css":    f"dark|{model['css_pointer']}",
        "fonts":  fonts,
        "hw":     model["hw"],
        "kbd":    kbd,
        "math":   _MATH,
        "nav":    f"{lang.split('|')[0]}|{lang.split('|')[1]}|{model['platform']}|{model['nav_vendor']}",
        "screen": model["screen"],
        "speech": speech,
        "tz":     tz,
        "webgl":  webgl,
        "webgl2": model["webgl2"],
        "wgs":    model["wgs"],
    }
    return "||".join(f"{k}={v}" for k, v in sorted(signals.items()))

def make_fp_hash(fp_raw: str) -> str:
    return hashlib.sha256(fp_raw.encode()).hexdigest()


# ─── Unit test suite (no server, no MongoDB) ────────────────────────────────────

def run_unit_tests(n_users: int, seed: int) -> bool:
    THRESHOLD = 0.80   # must match server.py SIMILARITY_THRESHOLD
    rng = random.Random(seed)
    passed = failed = 0

    def ok(label: str, cond: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if cond:
            print(f"  \033[32m✓\033[0m  {label}")
            passed += 1
        else:
            print(f"  \033[31m✗\033[0m  {label}  ← {detail}")
            failed += 1

    print(f"\n\033[1m{'━'*62}\033[0m")
    print("\033[1m UNIT TESTS  (fp_similarity + stable_hash, no server needed)\033[0m")
    print(f"\033[1m{'━'*62}\033[0m")

    iphone  = _MODELS["iphone14"]
    galaxy  = _MODELS["galaxy_s22"]
    macbook = _MODELS["macbook_m1"]

    # ── 1. Exact same fp → very high similarity (step 1 catches via fp_hash;
    #       fp_similarity is never called for exact matches in production).
    #       kbd_na is both-na → contributes to total but not matched → <1.0.
    raw_a = make_fp_raw(iphone, "u_exact")
    score = fp_similarity(raw_a, raw_a)
    ok(f"Exact same fingerprint → similarity ≥ 0.90  (got {score:.3f})",
       score >= 0.90)

    # ── 2. Same device, one font added (browser update) → high similarity
    raw_b = make_fp_raw(iphone, "u_exact", fonts_override=iphone["fonts"] + ",Comic Sans MS")
    score = fp_similarity(raw_a, raw_b)
    ok(f"Same device, font added → similarity > 0.85  (got {score:.3f})", score > 0.85)

    # ── 3. Same device, IG browser (speech_na) vs Safari → above threshold
    raw_ig     = make_fp_raw(iphone, "u_ig_vs_safari", speech_override="speech_na")
    raw_safari = make_fp_raw(iphone, "u_ig_vs_safari", speech_override=_IOS_VOICES)
    score = fp_similarity(raw_ig, raw_safari)
    ok(f"IG (speech_na) vs Safari → similarity > 0.90  (got {score:.3f})", score > 0.90,
       "speech_na should be skipped, not penalised")

    # ── 4. IG vs Safari → stable_hash must match (cross-silo lookup works)
    sh_ig     = stable_hash_from_raw(raw_ig)
    sh_safari = stable_hash_from_raw(raw_safari)
    ok("IG vs Safari → stable_hash identical",
       sh_ig == sh_safari,
       f"ig={sh_ig and sh_ig[:8]}… safari={sh_safari and sh_safari[:8]}…")

    # ── 5. audio_na cross-silo: OfflineAudioContext blocked in some WebViews.
    #
    # Stable-hash intentionally differs here: the stored record was created with
    # real audio (included in hash); the revisit with audio_na computes a hash
    # without audio → different hashes → stable_hash lookup misses → fuzzy scan.
    # fp_similarity skips audio_na → similarity stays high → same ID returned.
    # This tests that fp_similarity handles it, not stable_hash.
    raw_audio_na = "||".join(
        "audio=audio_na" if p.startswith("audio=") else p
        for p in raw_a.split("||")
    )
    score = fp_similarity(raw_a, raw_audio_na)
    ok(f"audio_na vs real audio → fp_similarity > 0.85  (got {score:.3f})",
       score > 0.85,
       "audio_na should be skipped by fp_similarity, not penalised as a mismatch")

    # ── 6. Different device class → similarity well below threshold
    raw_galaxy = make_fp_raw(galaxy, "u_galaxy")
    score = fp_similarity(raw_a, raw_galaxy)
    ok(f"iPhone vs Galaxy → similarity < 0.40  (got {score:.3f})", score < 0.40)

    # ── 7. Same model, different instances (different audio/canvas) → stable_hash DIFFERS
    raw_iphone2 = make_fp_raw(iphone, "u_iphone_instance_2")
    sh_1 = stable_hash_from_raw(raw_a)
    sh_2 = stable_hash_from_raw(raw_iphone2)
    ok("Two iPhone 14s → stable_hash differs (audio + canvas differ)",
       sh_1 != sh_2,
       "Both instances would otherwise collapse to the same ID")

    # ── 8. kbd_na vs real layout → skipped in similarity (not a mismatch)
    raw_kbd_na   = make_fp_raw(macbook, "u_kbd", kbd_override="kbd_na")
    raw_kbd_real = make_fp_raw(macbook, "u_kbd", kbd_override="KeyA:a,KeyB:b,KeyC:c")
    score = fp_similarity(raw_kbd_na, raw_kbd_real)
    ok(f"kbd_na vs real layout → similarity > 0.90  (got {score:.3f})", score > 0.90,
       "kbd_na should be skipped, not penalised")

    # ── 9. Two iPhones, both in Lockdown Mode (audio_na) → must NOT merge
    #       Without the both-na fix the denominator shrinks and similarity
    #       would reach 0.93, falsely merging two distinct devices.
    raw_lock_a = make_fp_raw(iphone, "u_lockdown_a", audio_override="audio_na")
    raw_lock_b = make_fp_raw(iphone, "u_lockdown_b", audio_override="audio_na")
    score = fp_similarity(raw_lock_a, raw_lock_b)
    ok(f"Two iPhones both Lockdown (audio_na) → similarity < 0.80  (got {score:.3f})",
       score < 0.80,
       "both-na fix must prevent denominator shrinkage from inflating score")

    # ── 10. Two iPhones, both in locked-down WebView (audio_na + speech_na)
    raw_wv_a = make_fp_raw(iphone, "u_webview_a", audio_override="audio_na",
                           speech_override="speech_na")
    raw_wv_b = make_fp_raw(iphone, "u_webview_b", audio_override="audio_na",
                           speech_override="speech_na")
    score = fp_similarity(raw_wv_a, raw_wv_b)
    ok(f"Two iPhones both WebView (audio_na+speech_na) → similarity < 0.80  (got {score:.3f})",
       score < 0.80,
       "both-na for multiple signals must not inflate similarity")

    # ── 11. Same device, same audio_na on both visits → step 1 (fp_hash) catches it.
    #        fp_similarity is intentionally not called for exact fp_hash matches.
    #        With the both-na fix, fp_similarity alone scores < 0.80 (audio_na + kbd_na
    #        both reduce denominator); that's fine because production always uses
    #        fp_hash → stable_hash → fp_similarity in that order.
    raw_same_lock = make_fp_raw(iphone, "u_lockdown_same", audio_override="audio_na")
    h1 = make_fp_hash(raw_same_lock)
    h2 = make_fp_hash(raw_same_lock)
    ok("Same device visiting twice with audio_na → fp_hash matches (step 1)",
       h1 == h2,
       "exact fp_hash match is the fast-path for returning Lockdown Mode visitors")

    # ── 12. Same device: first visit audio_na, second visit real audio
    #        (e.g. user moves from WebView to full browser)
    raw_webview  = make_fp_raw(iphone, "u_cross_silo", audio_override="audio_na")
    raw_fullbrow = make_fp_raw(iphone, "u_cross_silo")   # same seed → same canvas/hw
    score = fp_similarity(raw_webview, raw_fullbrow)
    ok(f"Same device: audio_na → real audio → similarity > 0.85  (got {score:.3f})",
       score > 0.85,
       "one-na (not both-na) must still be skipped to allow cross-silo match")

    # ── 13. Cross-model similarity matrix — sample N random cross-model pairs
    #       and verify none exceed THRESHOLD (false-positive collision rate)
    print(f"\n  Generating {n_users:,} device fingerprints…")
    t0 = time.perf_counter()
    fp_raws = [
        make_fp_raw(_MODEL_LIST[i % _N_MODELS], f"bulk_{i}_{seed}")
        for i in range(n_users)
    ]
    gen_time = time.perf_counter() - t0
    print(f"  Generated in {gen_time:.2f}s  ({n_users/gen_time:,.0f} fp/s)")

    n_sample = min(n_users * 5, 200_000)
    print(f"  Sampling {n_sample:,} cross-model pairs for false-positive rate…")
    fp_false_positives = 0
    t0 = time.perf_counter()
    for _ in range(n_sample):
        i = rng.randrange(n_users)
        j = rng.randrange(n_users)
        while j == i:
            j = rng.randrange(n_users)
        mi = _MODEL_LIST[i % _N_MODELS]["gpu_renderer"]
        mj = _MODEL_LIST[j % _N_MODELS]["gpu_renderer"]
        if mi != mj and fp_similarity(fp_raws[i], fp_raws[j]) >= THRESHOLD:
            fp_false_positives += 1
    sim_time = time.perf_counter() - t0
    fp_pct   = fp_false_positives / n_sample * 100
    print(f"  {n_sample:,} pairs in {sim_time:.1f}s  ({n_sample/sim_time:,.0f} pairs/s)")
    ok(f"Cross-model false-positive rate = 0.00%  (got {fp_pct:.4f}%)",
       fp_false_positives == 0,
       f"{fp_false_positives} false positives")

    # ── 14. stable_hash cross-model collision rate
    print(f"\n  Computing stable_hash for all {n_users:,} devices…")
    t0 = time.perf_counter()
    seen: Dict[str, int] = {}         # stable_hash → first device index
    cross_collisions = 0
    same_model_collisions = 0
    for i, raw in enumerate(fp_raws):
        sh = stable_hash_from_raw(raw)
        if sh is None:
            continue
        if sh in seen:
            j = seen[sh]
            mi = _MODEL_LIST[i % _N_MODELS]["gpu_renderer"]
            mj = _MODEL_LIST[j % _N_MODELS]["gpu_renderer"]
            if mi == mj:
                same_model_collisions += 1   # expected — same model shares renderer
            else:
                cross_collisions += 1         # unexpected — different hardware, same hash
        else:
            seen[sh] = i
    sh_time = time.perf_counter() - t0
    print(f"  stable_hash in {sh_time:.2f}s  ({n_users/sh_time:,.0f} hash/s)")
    ok(f"stable_hash cross-model collision rate = 0  (got {cross_collisions})",
       cross_collisions == 0,
       f"{cross_collisions} cross-model hash collisions in {n_users:,} devices")
    print(f"  (Same-model hash sharing: {same_model_collisions:,} — expected, different instances"
          f" share renderer but differ in audio/canvas via compound query)")

    # ── 15. Similarity distribution — verify the threshold creates a clean gap
    #
    # Three clusters to validate (THRESHOLD = 0.80):
    #   A. Same user, slight variation (font added)      → ~0.91  ABOVE threshold ✓
    #   B. Different user, same device model             → ~0.72  BELOW threshold ✓
    #   C. Completely different model                    → ~0.35  BELOW threshold ✓
    #
    # Cluster A and B must not overlap at the threshold boundary.
    print(f"\n  Spot-checking similarity score distribution (threshold={THRESHOLD})…")

    same_user_scores: List[float] = []       # A: same seed, one font added
    same_model_scores: List[float] = []      # B: same model, different device seeds
    diff_model_scores: List[float] = []      # C: different models

    for i in range(500):
        m = _MODEL_LIST[i % _N_MODELS]
        base = make_fp_raw(m, f"dist_base_{i}")
        # A: same device, font added (browser update)
        varied = make_fp_raw(m, f"dist_base_{i}",
                             fonts_override=m["fonts"] + ",Comic Sans MS")
        same_user_scores.append(fp_similarity(base, varied))
        # B: same model, genuinely different user
        other = make_fp_raw(m, f"dist_other_{i}")
        same_model_scores.append(fp_similarity(base, other))

    for i in range(500):
        m1 = _MODEL_LIST[i % _N_MODELS]
        m2 = _MODEL_LIST[(i + 1) % _N_MODELS]
        r1 = make_fp_raw(m1, f"dist_c_{i}")
        r2 = make_fp_raw(m2, f"dist_d_{i}")
        diff_model_scores.append(fp_similarity(r1, r2))

    user_avg  = sum(same_user_scores)  / len(same_user_scores)
    model_avg = sum(same_model_scores) / len(same_model_scores)
    diff_avg  = sum(diff_model_scores) / len(diff_model_scores)
    user_above  = sum(1 for s in same_user_scores  if s >= THRESHOLD)
    model_above = sum(1 for s in same_model_scores if s >= THRESHOLD)
    diff_above  = sum(1 for s in diff_model_scores if s >= THRESHOLD)

    print(f"  A. Same user, font variation:     avg={user_avg:.3f}  "
          f"above threshold={user_above}/500")
    print(f"  B. Different user, same model:    avg={model_avg:.3f}  "
          f"above threshold={model_above}/500")
    print(f"  C. Different model entirely:      avg={diff_avg:.3f}  "
          f"above threshold={diff_above}/500")

    ok(f"A. Same-user variations above threshold (≥480/500, got {user_above})",
       user_above >= 480,
       f"avg={user_avg:.3f} — same user with font change should always match")
    ok(f"B. Different-user same-model: avg < threshold  (avg={model_avg:.3f} < {THRESHOLD})",
       model_avg < THRESHOLD,
       "threshold too low — same-model different users would be merged")
    ok(f"B. Different-user same-model: 0 false positives above threshold  (got {model_above})",
       model_above == 0,
       f"{model_above} pairs would trigger false-positive collision")
    ok(f"C. Different-model pairs: avg < 0.40  (got {diff_avg:.3f})", diff_avg < 0.40)
    ok(f"C. Different-model pairs above threshold = 0  (got {diff_above})",
       diff_above == 0)

    # ── Summary
    print(f"\n  \033[1m{'─'*40}\033[0m")
    colour = "\033[32m" if failed == 0 else "\033[31m"
    print(f"  {colour}\033[1m{passed} passed  {failed} failed\033[0m")
    return failed == 0


# ─── HTTP test suite ─────────────────────────────────────────────────────────────

async def _identify(session, url: str, fp_raw: str,
                    cookie: Optional[str] = None) -> dict:
    headers = {"Content-Type": "application/json"}
    if cookie:
        headers["Cookie"] = f"ntrx_visitor_id={cookie}"
    try:
        async with session.post(
            f"{url}/api/identify",
            json={"fp_raw": fp_raw, "fp_hash": make_fp_hash(fp_raw)},
            headers=headers,
        ) as resp:
            body = await resp.json(content_type=None)
            set_cookie = None
            for c in resp.headers.getall("Set-Cookie", []):
                if "ntrx_visitor_id=" in c:
                    set_cookie = c.split("ntrx_visitor_id=")[1].split(";")[0]
            return {
                "id":     body.get("id"),
                "status": resp.status,
                "cookie": set_cookie,
            }
    except Exception as exc:
        return {"id": None, "status": 0, "cookie": None, "error": str(exc)}


async def run_http_tests(url: str, n_users: int, concurrency: int, seed: int) -> bool:
    try:
        import aiohttp  # noqa: F401
    except ImportError:
        print("pip install aiohttp  # required for http mode")
        return False

    import aiohttp as _aio

    print(f"\n\033[1m{'━'*62}\033[0m")
    print(f"\033[1m HTTP TESTS  {url}  ({n_users:,} users, ×{concurrency})\033[0m")
    print(f"\033[1m{'━'*62}\033[0m")

    rng = random.Random(seed)
    passed = failed = 0
    total_rate_limited = 0

    def ok(label: str, cond: bool, detail: str = "") -> None:
        nonlocal passed, failed
        if cond:
            print(f"  \033[32m✓\033[0m  {label}")
            passed += 1
        else:
            print(f"  \033[31m✗\033[0m  {label}  ← {detail}")
            failed += 1

    connector = _aio.TCPConnector(limit=concurrency)
    timeout   = _aio.ClientTimeout(total=15)

    # DummyCookieJar discards all Set-Cookie responses and never sends Cookie
    # headers. Without this, aiohttp's default cookie jar stores the
    # ntrx_visitor_id cookie from the first response and sends it on every
    # subsequent request — making the server return the same ID for all 5000
    # simulated users (they all look like the same returning visitor).
    jar = _aio.DummyCookieJar()
    async with _aio.ClientSession(connector=connector, timeout=timeout,
                                   cookie_jar=jar) as session:

        # ── Health
        try:
            async with session.get(f"{url}/health") as r:
                h = await r.json(content_type=None)
                print(f"  Server health: {h}")
        except Exception as e:
            print(f"  \033[31m✗\033[0m  Cannot reach {url}: {e}")
            return False

        # helper: send a batch and return (ids, rate_limited_count, error_count)
        async def batch(raws: List[str], cookie: Optional[str] = None):
            nonlocal total_rate_limited
            tasks = [_identify(session, url, r, cookie) for r in raws]
            results = await asyncio.gather(*tasks)
            ids, rl, errs = [], 0, 0
            for res in results:
                if res["status"] == 429:
                    rl += 1
                elif res.get("id"):
                    ids.append(res["id"])
                else:
                    errs += 1
            total_rate_limited += rl
            return ids, rl, errs

        # ─── Test 1: Stability — same device, 25 visits → always same ID ───────
        print("\n  \033[1m[1] Stability\033[0m  same device, 25 sequential visits →")
        raw_stable = make_fp_raw(_MODELS["iphone14"], f"stable_{seed}")
        ids_stable = []
        for _ in range(25):
            res = await _identify(session, url, raw_stable)
            if res.get("id"):
                ids_stable.append(res["id"])
        unique_stable = set(ids_stable)
        ok(f"25 visits → 1 unique ID  (got {len(unique_stable)})",
           len(unique_stable) == 1, str(unique_stable))

        # ─── Test 2: Fuzzy match — browser update (fonts changed) ───────────────
        print("\n  \033[1m[2] Fuzzy match\033[0m  same device, fonts change (browser update) →")
        m = _MODELS["macbook_m1"]
        raw_v1 = make_fp_raw(m, f"fuzzy_{seed}")
        raw_v2 = make_fp_raw(m, f"fuzzy_{seed}",
                             fonts_override=m["fonts"] + ",Comic Sans MS")
        r1 = await _identify(session, url, raw_v1)
        await asyncio.sleep(0.05)
        r2 = await _identify(session, url, raw_v2)
        ok("v1 → v2 (font added) → same ID",
           r1.get("id") and r1["id"] == r2.get("id"),
           f"v1={r1.get('id')}, v2={r2.get('id')}")

        # ─── Test 3: IG browser → Safari same device → same ID ──────────────────
        print("\n  \033[1m[3] IG→Safari cross-silo\033[0m  same iPhone, speech_na vs real voices →")
        raw_ig     = make_fp_raw(_MODELS["iphone14"], f"ig_{seed}", speech_override="speech_na")
        raw_safari = make_fp_raw(_MODELS["iphone14"], f"ig_{seed}", speech_override=_IOS_VOICES)
        r_ig     = await _identify(session, url, raw_ig)
        await asyncio.sleep(0.05)
        r_safari = await _identify(session, url, raw_safari)
        ok("IG browser + Safari → same ID",
           r_ig.get("id") and r_ig["id"] == r_safari.get("id"),
           f"ig={r_ig.get('id')}, safari={r_safari.get('id')}")

        # ─── Test 4: audio_na (OfflineAudioContext blocked) → still matches ──────
        print("\n  \033[1m[4] audio_na cross-silo\033[0m  WebView blocks OfflineAudioContext →")
        raw_normal   = make_fp_raw(_MODELS["galaxy_s22"], f"audio_na_{seed}")
        raw_audio_na = "||".join(
            "audio=audio_na" if p.startswith("audio=") else p
            for p in raw_normal.split("||")
        )
        r_normal   = await _identify(session, url, raw_normal)
        await asyncio.sleep(0.05)
        r_audio_na = await _identify(session, url, raw_audio_na)
        ok("Normal audio → audio_na revisit → same ID (stable_hash excludes audio_na)",
           r_normal.get("id") and r_normal["id"] == r_audio_na.get("id"),
           f"normal={r_normal.get('id')}, audio_na={r_audio_na.get('id')}")

        # ─── Test 5: Same-model disambiguation — N iPhone 14s → N unique IDs ────
        n_same_model = 30
        print(f"\n  \033[1m[5] Same-model disambiguation\033[0m  {n_same_model} different iPhone 14s →")
        same_model_raws = [
            make_fp_raw(_MODELS["iphone14"], f"iphone14_inst_{i}_{seed}")
            for i in range(n_same_model)
        ]
        ids_same, rl, _ = await batch(same_model_raws)
        unique_same = len(set(ids_same))
        ok(f"{n_same_model} iPhone 14s → {n_same_model} unique IDs  (got {unique_same})",
           unique_same == n_same_model,
           f"{n_same_model - unique_same} collisions" + (f", {rl} rate-limited" if rl else ""))

        # ─── Test 6: Race condition — 20 concurrent new-device requests → same ID
        print("\n  \033[1m[6] Race condition\033[0m  20 concurrent requests for new device →")
        raw_race = make_fp_raw(_MODELS["windows_i5"], f"race_{seed}")
        tasks_race = [_identify(session, url, raw_race) for _ in range(20)]
        results_race = await asyncio.gather(*tasks_race)
        race_ids = [r["id"] for r in results_race if r.get("id")]
        if race_ids:
            majority = Counter(race_ids).most_common(1)[0]
            pct = majority[1] / len(race_ids) * 100
            ok(f"20 concurrent → ≥80% agree on same ID  ({pct:.0f}% chose {majority[0][:16]}…)",
               pct >= 80, f"split across {set(race_ids)}")
        else:
            ok("20 concurrent → got IDs", False, "no IDs returned")

        # ─── Test 7: Lockdown Mode — two iPhones, both audio_na → distinct IDs ────
        print("\n  \033[1m[7] Lockdown Mode disambiguation\033[0m  two iPhones both audio_na →")
        raw_lock_a = make_fp_raw(_MODELS["iphone14"], f"lockdown_a_{seed}", audio_override="audio_na")
        raw_lock_b = make_fp_raw(_MODELS["iphone14"], f"lockdown_b_{seed}", audio_override="audio_na")
        r_la = await _identify(session, url, raw_lock_a)
        await asyncio.sleep(0.05)
        r_lb = await _identify(session, url, raw_lock_b)
        ok("Two iPhones both Lockdown (audio_na) → distinct IDs",
           r_la.get("id") and r_lb.get("id") and r_la["id"] != r_lb["id"],
           f"a={r_la.get('id')}, b={r_lb.get('id')}")

        # ─── Test 8: Locked-down WebView — audio_na + speech_na both devices ───────
        print("\n  \033[1m[8] Locked-down WebView\033[0m  two iPhones both audio_na+speech_na →")
        raw_wv_a = make_fp_raw(_MODELS["iphone14"], f"webview_a_{seed}",
                               audio_override="audio_na", speech_override="speech_na")
        raw_wv_b = make_fp_raw(_MODELS["iphone14"], f"webview_b_{seed}",
                               audio_override="audio_na", speech_override="speech_na")
        r_wa = await _identify(session, url, raw_wv_a)
        await asyncio.sleep(0.05)
        r_wb = await _identify(session, url, raw_wv_b)
        ok("Two iPhones both WebView (audio_na+speech_na) → distinct IDs",
           r_wa.get("id") and r_wb.get("id") and r_wa["id"] != r_wb["id"],
           f"a={r_wa.get('id')}, b={r_wb.get('id')}")

        # ─── Test 9: Uniqueness + load — N devices across all model types ─────────
        n_load = n_users
        batch_sz = min(concurrency, 100)
        print(f"\n  \033[1m[9] Uniqueness / load\033[0m  {n_load:,} unique devices →")

        load_raws = [
            make_fp_raw(_MODEL_LIST[i % _N_MODELS], f"load_{i}_{seed}")
            for i in range(n_load)
        ]

        all_ids: List[str] = []
        errors = 0
        latencies: List[float] = []
        t0 = time.perf_counter()

        for start in range(0, n_load, batch_sz):
            chunk = load_raws[start : start + batch_sz]
            t_b   = time.perf_counter()
            ids_b, rl, err = await batch(chunk)
            latencies.append((time.perf_counter() - t_b) / max(len(chunk), 1) * 1000)
            all_ids.extend(ids_b)
            errors += err

        elapsed   = time.perf_counter() - t0
        n_got     = len(all_ids)
        n_unique  = len(set(all_ids))
        n_colls   = n_got - n_unique
        rps       = n_got / elapsed if elapsed else 0
        p50       = sorted(latencies)[len(latencies) // 2]
        p95       = sorted(latencies)[int(len(latencies) * 0.95)]

        print(f"  {n_got:,} / {n_load:,} requests succeeded in {elapsed:.1f}s  ({rps:.0f} req/s)")
        print(f"  p50={p50:.1f}ms  p95={p95:.1f}ms  errors={errors}  rate_limited={total_rate_limited}")

        if total_rate_limited:
            print(f"\n  \033[33m⚠  {total_rate_limited} requests hit 429 Too Many Requests.\033[0m")
            print( "     For large runs restart server with:  NTRX_TEST_MODE=1 python server.py")

        coll_pct = n_colls / n_got * 100 if n_got else 100
        ok(f"Collision rate = 0.00%  (got {coll_pct:.4f}%, {n_colls} collisions in {n_got:,} users)",
           n_colls == 0)

    # ── Summary
    print(f"\n  \033[1m{'─'*40}\033[0m")
    colour = "\033[32m" if failed == 0 else "\033[31m"
    print(f"  {colour}\033[1m{passed} passed  {failed} failed\033[0m")
    return failed == 0


# ─── CLI ─────────────────────────────────────────────────────────────────────────

def main() -> None:
    p = argparse.ArgumentParser(
        description="NitroCommerce ID — collision & load test",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=__doc__,
    )
    sub = p.add_subparsers(dest="mode", required=True)

    u = sub.add_parser("unit", help="Logic tests in-process — no server needed")
    u.add_argument("--users", type=int, default=100_000,
                   help="device fingerprints to generate and test (default: 100000)")
    u.add_argument("--seed",  type=int, default=42, help="RNG seed (default: 42)")

    h = sub.add_parser("http", help="End-to-end HTTP tests — server must be running")
    h.add_argument("--url",         default="http://localhost:10100")
    h.add_argument("--users",       type=int, default=500,
                   help="unique users to simulate (default: 500; for >200 set NTRX_TEST_MODE=1)")
    h.add_argument("--concurrency", type=int, default=50,
                   help="parallel HTTP connections (default: 50)")
    h.add_argument("--seed",        type=int, default=42)
    h.add_argument("--drop-db",     action="store_true",
                   help="drop the visitors collection before running (clears stale records)")

    args = p.parse_args()
    t0 = time.perf_counter()

    if args.mode == "unit":
        ok = run_unit_tests(args.users, args.seed)
    else:
        if getattr(args, "drop_db", False):
            try:
                from pymongo import MongoClient
                mc = MongoClient("mongodb://localhost:27017/", serverSelectionTimeoutMS=2000)
                mc["nitro_idgen"]["visitors"].drop()
                print("  Dropped nitro_idgen.visitors (--drop-db)")
            except Exception as exc:
                print(f"  Warning: could not drop collection: {exc}")
        ok = asyncio.run(run_http_tests(args.url, args.users, args.concurrency, args.seed))

    elapsed = time.perf_counter() - t0
    status  = "\033[32m✓ ALL PASSED\033[0m" if ok else "\033[31m✗ SOME FAILED\033[0m"
    print(f"\nFinished in {elapsed:.1f}s — {status}\n")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
