/* QuantumTrust Network — Living Lattice renderer (60–120+ FPS zero-allocation engine)
 * Runs inside a dedicated Worker (OffscreenCanvas) or, as a fallback, on the main thread.
 * Zero dependencies, CSP-safe (no eval, no network). Draws a document-anchored 28px lattice
 * with 4 Bayer-ordered brightness levels and no blur/glow/gradients, synced directly to
 * native display VSync (60–120 FPS) via:
 * - Pre-rendered 28x28 hollow-grid CanvasPattern (1 GPU blit instead of ~1,800 stroked rects)
 * - Precomputed per-frame wave source coordinates & Math.sqrt (no Math.hypot per cell)
 * - Pre-allocated Int32Array flat bucket buffers (zero per-frame GC allocations)
 * - Smooth VSync packet, ring, flow, fork, lock & burn motion without coarse FPS throttling
 */
(function (scope) {
  'use strict';

  const P = 28;            // lattice pitch, identical to the original CSS grid
  const CELL = 20;         // cell size (~ the Quorum Q 11:15 cell-to-pitch ratio)
  const INSET = 4;         // cell inset inside its pitch box
  const SLOT_MS = 2000;    // clock.rs SLOT_MS
  const RING_MS = 42;      // design time per lattice cell for expanding rings
  const SEAL_MS = 1840;    // design time of the seal inside a signing round
  const GENESIS_MS = Date.UTC(2026, 0, 1);
  const THRESHOLD = 11;
  // Pre-normalized 4x4 Bayer thresholds in (0, 1)
  const BAYER_TH = new Float32Array([
    0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5,
  ].map((v) => (v + 0.5) / 16));
  const QUORUM_Q = new Uint8Array([1, 1, 1, 0, 1, 0, 0, 1, 1, 0, 2, 1, 0, 1, 1, 2]);
  // Wave sources in viewport fractions: [cx, cy, ax, ay, wx, wy, phaseX, phaseY]
  const SOURCES = [
    [0.22, 0.34, 0.16, 0.2, 0.13, 0.17, 0, 1],
    [0.74, 0.62, 0.18, 0.24, 0.11, 0.07, 2, 0],
    [0.5, 0.16, 0.3, 0.1, 0.05, 0.09, 4, 3],
  ];
  const MONO = '12px ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace';

  // Active draw buckets (bucket 0 is the static hollow grid, blitted once via CanvasPattern):
  // 1-3 bone levels, 4-6 gold levels, 7-9 coral levels, 10 lens hollow stroke, 11 lens share.
  const BUCKET_STYLES = [
    null,
    'rgba(240,239,234,0.036)',
    'rgba(240,239,234,0.068)',
    'rgba(240,239,234,0.112)',
    'rgba(217,164,65,0.095)',
    'rgba(217,164,65,0.19)',
    'rgba(217,164,65,0.44)',
    'rgba(224,90,71,0.12)',
    'rgba(224,90,71,0.24)',
    'rgba(224,90,71,0.46)',
    'rgba(240,239,234,0.24)',
    'rgba(240,239,234,0.26)',
  ];
  const NUM_BUCKETS = BUCKET_STYLES.length;

  // Flat pre-allocated coordinate buffers (resized only if viewport cell count grows)
  let bucketCap = 4096;
  const bucketCoords = Array.from({ length: NUM_BUCKETS }, () => new Int32Array(bucketCap * 2));
  const bucketCounts = new Int32Array(NUM_BUCKETS);

  // Reusable per-frame scratch arrays (zero GC)
  const srcX = new Float64Array(3);
  const srcY = new Float64Array(3);
  const quietRowIdx = new Int32Array(64);
  let quietCount = 0;
  let quietL = new Float64Array(64);
  let quietT = new Float64Array(64);
  let quietR = new Float64Array(64);
  let quietB = new Float64Array(64);

  // Precomputed per-frame active rings
  const MAX_RINGS = 8;
  const ringR = new Float64Array(MAX_RINGS);
  const ringBoxL = new Int32Array(MAX_RINGS);
  const ringBoxT = new Int32Array(MAX_RINGS);
  const ringBoxR = new Int32Array(MAX_RINGS);
  const ringBoxB = new Int32Array(MAX_RINGS);
  const ringMax = new Int32Array(MAX_RINGS);
  const ringCoral = new Uint8Array(MAX_RINGS);
  const ringWeak = new Uint8Array(MAX_RINGS);

  // Mode codes (avoids per-cell string comparisons in the hot loop)
  const MODE_GENESIS = 0;
  const MODE_FLOW = 1;
  const MODE_FORK = 2;
  const MODE_LOCK = 3;
  const MODE_BURN = 4;
  const MODE_QUIET = 5;

  function parseMode(name) {
    if (name === 'flow') return MODE_FLOW;
    if (name === 'fork') return MODE_FORK;
    if (name === 'lock') return MODE_LOCK;
    if (name === 'burn') return MODE_BURN;
    if (name === 'quiet') return MODE_QUIET;
    return MODE_GENESIS;
  }

  const S = {
    canvas: null, ctx: null, gridPattern: null, post: () => {},
    w: 0, h: 0, dpr: 1, scrollY: 0,
    motion: true, visible: true, tier: 0, ready: false,
    tempo: 0.75, lastSlot: -1, burn: 0.7,
    pointer: null, sections: [], hero: null,
    online: QUORUM_Q.map((v) => v > 0),
    signers: [], belt: null, beltN: 5, height: 0, lastSeal: -1,
    arrived: new Set(), arrivedSlot: -1,
    rings: [], lockBox: null, lockSec: null, genesis: null,
    haltTimeSec: null, frozenTimeSec: 0,
    dirty: true, loopId: 0, inFrame: false, ema: 0, frames: 0,
  };

  function ensureBucketCapacity(cells) {
    if (cells <= bucketCap) return;
    bucketCap = Math.max(cells, bucketCap * 2);
    for (let i = 1; i < NUM_BUCKETS; i += 1) {
      bucketCoords[i] = new Int32Array(bucketCap * 2);
    }
  }

  function pushCell(code, x, y) {
    const idx = bucketCounts[code];
    const buf = bucketCoords[code];
    const p = idx << 1;
    buf[p] = x;
    buf[p + 1] = y;
    bucketCounts[code] = idx + 1;
  }

  function h32(a) {
    let x = (a + 0x6D2B79F5) | 0;
    let t = Math.imul(x ^ (x >>> 15), 1 | x);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }

  function hash3(a, b, c) {
    return h32(Math.imul(a, 73856093) ^ Math.imul(b, 19349663) ^ Math.imul(c, 83492791));
  }

  const fmt = (n) => n.toLocaleString('en-US');
  const raf = typeof scope.requestAnimationFrame === 'function'
    ? scope.requestAnimationFrame.bind(scope)
    : (cb) => setTimeout(() => cb(performance.now()), 16);
  const caf = typeof scope.cancelAnimationFrame === 'function'
    ? scope.cancelAnimationFrame.bind(scope)
    : clearTimeout;
  const ringMs = () => RING_MS / S.tempo;

  /* ---- pre-rendered 28x28 hollow lattice pattern -------------------------- */

  function buildGridPattern() {
    if (!S.ctx) return;
    let tile = null;
    if (typeof OffscreenCanvas === 'function') {
      tile = new OffscreenCanvas(P, P);
    } else if (typeof document !== 'undefined' && document.createElement) {
      tile = document.createElement('canvas');
      tile.width = P;
      tile.height = P;
    }
    if (!tile) {
      S.gridPattern = null;
      return;
    }
    const tctx = tile.getContext('2d');
    if (!tctx) return;
    tctx.clearRect(0, 0, P, P);
    tctx.strokeStyle = 'rgba(240,239,234,0.044)';
    tctx.lineWidth = 1;
    tctx.strokeRect(INSET + 0.5, INSET + 0.5, CELL - 1, CELL - 1);
    S.gridPattern = S.ctx.createPattern(tile, 'repeat');
  }

  /* ---- sizing & VSync scheduling (native 60–120+ FPS) --------------------- */

  function resize(w, h, dpr) {
    S.w = Math.max(1, Math.round(w));
    S.h = Math.max(1, Math.round(h));
    // Tier 0 uses up to 1.5x DPR (sharp lines/text while keeping GPU fillrate half of DPR 2);
    // Tier >= 1 uses 1x DPR for maximum 60+ FPS headroom.
    let ratio = S.tier >= 1 ? 1 : Math.min(1.5, dpr || 1);
    if (S.w * S.h * ratio * ratio > 3.2e6) ratio = Math.max(1, Math.sqrt(3.2e6 / (S.w * S.h)));
    S.dpr = ratio;
    S.canvas.width = Math.round(S.w * ratio);
    S.canvas.height = Math.round(S.h * ratio);
    S.ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    ensureBucketCapacity((Math.ceil(S.w / P) + 2) * (Math.ceil(S.h / P) + 2));
    if (!S.gridPattern) buildGridPattern();
    S.dirty = true;
  }

  function heroVisible() {
    const sec = S.hero && S.hero.section;
    return !!sec && sec.b > S.scrollY && sec.t < S.scrollY + S.h;
  }

  function frame(nowPerf) {
    S.loopId = 0;
    if (!S.visible || !S.ctx) return;
    const animate = S.motion && S.tier < 3;
    S.inFrame = true;
    try {
      // Draw on every VSync frame (60 / 120 FPS) when animating, or once when dirty.
      if (animate || S.dirty) {
        draw(Date.now(), nowPerf);
        S.dirty = false;
      }
    } finally {
      S.inFrame = false;
    }
    if (animate && !S.loopId) S.loopId = raf(frame);
  }

  function request() {
    S.dirty = true;
    if (!S.loopId && !S.inFrame && S.visible && S.ctx) S.loopId = raf(frame);
  }

  function schedule() {
    if (S.loopId) {
      caf(S.loopId);
      S.loopId = 0;
    }
    request();
  }

  /* ---- events from the controller --------------------------------------- */

  function addRing(at, strength, colour, max, delay = 0) {
    const ring = { t0: performance.now() + delay, k: strength, coral: colour === 'coral' ? 1 : 0, max };
    if (at.l !== undefined) {
      ring.box = [Math.floor(at.l / P), Math.floor(at.t / P), Math.floor(at.r / P), Math.floor(at.b / P)];
    } else {
      const c = Math.floor(at.x / P);
      const r = Math.floor(at.y / P);
      ring.box = [c, r, c, r];
    }
    S.rings.push(ring);
    if (S.rings.length > MAX_RINGS) S.rings.shift();
    request();
  }

  function sectionAt(y) {
    const secs = S.sections;
    for (let i = 0; i < secs.length; i += 1) {
      const sec = secs[i];
      if (y >= sec.t && y < sec.b) return sec;
    }
    return null;
  }

  function onLayout(msg) {
    const cols = S.w / P;
    S.sections = (msg.sections || []).map((sec) => ({
      t: sec.t,
      b: sec.b,
      modeCode: parseMode(sec.mode),
      r0: Math.floor(sec.t / P),
      rows: Math.max(1, Math.ceil(sec.b / P) - Math.floor(sec.t / P)),
      cc: Math.round(cols / 2),
      lim: Math.max(2, Math.floor(cols / 2) - 3),
    }));
    const rawQuiet = msg.quiet || [];
    quietCount = rawQuiet.length;
    if (quietCount > quietL.length) {
      quietL = new Float64Array(quietCount);
      quietT = new Float64Array(quietCount);
      quietR = new Float64Array(quietCount);
      quietB = new Float64Array(quietCount);
    }
    for (let i = 0; i < quietCount; i += 1) {
      const q = rawQuiet[i];
      quietL[i] = q.l - 6;
      quietT[i] = q.t - 6;
      quietR[i] = q.r + 6;
      quietB[i] = q.b + 6;
    }
    S.hero = msg.hero || null;
    if (S.lockBox) S.lockSec = sectionAt((S.lockBox.t + S.lockBox.b) / 2);
    buildHero();
  }

  function onRatchet(msg) {
    if (msg.locked && msg.box) {
      const engaged = !S.lockBox;
      S.lockBox = msg.box;
      S.lockSec = sectionAt((msg.box.t + msg.box.b) / 2);
      if (S.motion && engaged) addRing(msg.box, 1, 'bone', 12);
      if (S.motion && msg.mode === 'rejected' && msg.es) addRing(msg.es, 1, 'coral', 9);
    } else {
      S.lockBox = null;
      S.lockSec = null;
    }
    request();
  }

  function onRevoke(msg) {
    if (msg.state === 'running' && msg.box && S.motion) {
      addRing(msg.box, 1, 'coral', 10);
      addRing(msg.box, 0.8, 'bone', 16, 260);
    }
    request();
  }

  function handle(msg) {
    switch (msg.type) {
      case 'init':
        if (msg.canvas) S.canvas = msg.canvas;
        S.ctx = S.canvas.getContext('2d', { alpha: true, desynchronized: true }) || S.canvas.getContext('2d');
        S.motion = msg.motion !== false;
        S.tier = msg.tier || 0;
        S.tempo = msg.tempo > 0 ? Math.min(2, msg.tempo) : 1;
        S.scrollY = msg.scrollY || 0;
        S.frozenTimeSec = ((Date.now() - GENESIS_MS) * S.tempo) / 1000;
        S.height = Math.floor((Date.now() - GENESIS_MS) / SLOT_MS) - 1873;
        buildGridPattern();
        resize(msg.w, msg.h, msg.dpr);
        schedule();
        break;
      case 'resize':
        resize(msg.w, msg.h, msg.dpr);
        request();
        break;
      case 'scroll':
        S.scrollY = msg.y;
        request();
        break;
      case 'layout':
        onLayout(msg);
        request();
        break;
      case 'pointer':
        S.pointer = msg.x == null || !S.motion ? null : { x: msg.x, y: msg.y };
        request();
        break;
      case 'pulse':
        if (S.motion) addRing({ x: msg.x, y: msg.y + S.scrollY }, 1, 'bone', 24);
        break;
      case 'quorum':
        S.online = msg.state.map((v) => v > 0);
        request();
        break;
      case 'ratchet':
        onRatchet(msg);
        break;
      case 'burn':
        S.burn = Math.min(1, Math.max(0, Number(msg.level) || 0));
        request();
        break;
      case 'revoke':
        onRevoke(msg);
        break;
      case 'genesis':
        if (S.motion) S.genesis = { t0: performance.now() };
        request();
        break;
      case 'motion':
        S.motion = !!msg.on;
        if (!S.motion) {
          S.frozenTimeSec = ((Date.now() - GENESIS_MS) * S.tempo) / 1000;
          S.rings = [];
          S.genesis = null;
          S.pointer = null;
        }
        schedule();
        break;
      case 'visible':
        S.visible = !!msg.on;
        schedule();
        break;
      default:
        break;
    }
  }

  /* ---- fast 60–120 FPS interference field (zero per-cell trig overhead) --- */

  function prepareWaveSources(t) {
    const cols = S.w / P;
    const rows = S.h / P;
    for (let k = 0; k < 3; k += 1) {
      const s = SOURCES[k];
      srcX[k] = cols * (s[0] + s[2] * Math.sin(t * s[4] + s[6]));
      srcY[k] = rows * (s[1] + s[3] * Math.sin(t * s[5] + s[7]));
    }
  }

  function interferenceFast(c, dy0sq, dy1sq, dy2sq, tPhase, amp) {
    const dx0 = c - srcX[0];
    const dx1 = c - srcX[1];
    const dx2 = c - srcX[2];
    const psi =
      Math.cos(Math.sqrt(dx0 * dx0 + dy0sq) * 0.82 - tPhase) +
      Math.cos(Math.sqrt(dx1 * dx1 + dy1sq) * 0.82 - tPhase + 2.1) +
      Math.cos(Math.sqrt(dx2 * dx2 + dy2sq) * 0.82 - tPhase + 4.2);
    const norm = (psi * 0.3333333333 + 1) * 0.5;
    return norm * norm * amp;
  }

  function quantizeFast(v, bayerIdx) {
    const lv = (v * 3 + BAYER_TH[bayerIdx]) | 0;
    return lv < 0 ? 0 : lv > 3 ? 3 : lv;
  }

  function drawField(nowPerf, t, tickF) {
    const ctx = S.ctx;
    const top = S.scrollY;
    const r0 = Math.floor(top / P);
    const r1 = Math.ceil((top + S.h) / P);
    const cols = Math.ceil(S.w / P);
    const tick = tickF | 0;

    // 1. Blit static 28x28 hollow-lattice background in ONE GPU fill call
    if (S.gridPattern) {
      const offY = -(((top % P) + P) % P);
      ctx.save();
      ctx.translate(0, offY);
      ctx.fillStyle = S.gridPattern;
      ctx.fillRect(0, -offY, S.w, S.h + P);
      ctx.restore();
    }

    // 2. Precompute per-frame constants
    prepareWaveSources(t);
    const tPhase = t * 1.25;
    const emberPVal = 0.015 + 0.085 * S.burn;
    const emberRecP = emberPVal * 0.25;

    const hasLens = S.pointer !== null;
    const lensC = hasLens ? (S.pointer.x - P * 0.5) / P : 0;
    const lensR = hasLens ? (S.pointer.y + top - P * 0.5) / P : 0;

    const g = S.genesis ? (nowPerf - S.genesis.t0) * S.tempo : -1;
    const hasGenesis = g >= 0 && g < 1100;

    const rCount = S.rings.length;
    const rMs = ringMs();
    let activeRings = 0;
    for (let i = 0; i < rCount; i += 1) {
      const ring = S.rings[i];
      const R = (nowPerf - ring.t0) / rMs;
      if (R < 0) continue;
      ringR[activeRings] = R;
      ringBoxL[activeRings] = ring.box[0];
      ringBoxT[activeRings] = ring.box[1];
      ringBoxR[activeRings] = ring.box[2];
      ringBoxB[activeRings] = ring.box[3];
      ringMax[activeRings] = ring.max;
      ringCoral[activeRings] = ring.coral;
      ringWeak[activeRings] = ring.k < 0.7 ? 1 : 0;
      activeRings += 1;
    }

    bucketCounts.fill(0);

    // 3. Single pass over visible cells: push ONLY active lit cells (code >= 1)
    for (let r = r0; r < r1; r += 1) {
      const y = (r * P + INSET - top) | 0;
      const cy = r * P + P * 0.5;
      const sec = sectionAt(cy);
      const mode = sec ? sec.modeCode : MODE_QUIET;
      const rv = (cy - top) / P;

      const dy0 = rv - srcY[0];
      const dy1 = rv - srcY[1];
      const dy2 = rv - srcY[2];
      const dy0sq = dy0 * dy0;
      const dy1sq = dy1 * dy1;
      const dy2sq = dy2 * dy2;

      const rowBayer = (r & 3) << 2;
      const lensDr = hasLens ? r - lensR : 99;
      const lensRowHit = hasLens && lensDr > -3 && lensDr < 3;
      const lensDrSq = lensDr * lensDr;
      const genesisProg = hasGenesis ? (g - (r - r0) * 18) / 300 : 2;

      // Collect quiet rects intersecting this row without allocating
      let qRowN = 0;
      for (let i = 0; i < quietCount; i += 1) {
        if (cy >= quietT[i] && cy <= quietB[i]) {
          quietRowIdx[qRowN] = i;
          qRowN += 1;
          if (qRowN === 64) break;
        }
      }

      const lr = sec ? r - sec.r0 : 0;
      const forkOffset = mode === MODE_FORK && lr >= 0 ? Math.min(Math.max(0, lr - 3), sec.lim) : 0;
      const forkSpreading = mode === MODE_FORK && lr > 3 && lr - 3 <= sec.lim;
      const forkPulse = mode === MODE_FORK && ((((tick - lr) % 12) + 12) % 12) === 0;
      const lockBoost = mode === MODE_LOCK && S.lockBox !== null && S.lockSec === sec;
      const lockScanHit = mode === MODE_LOCK && !lockBoost && r === sec.r0 + (((tick * 3) >> 3) % sec.rows);
      const flowLane = mode === MODE_FLOW && lr % 5 === 2;
      const flowLaneSeed = flowLane ? ((lr / 5) | 0) * 13 : 0;

      for (let c = 0; c < cols; c += 1) {
        const bIdx = rowBayer | (c & 3);
        if (hasGenesis && BAYER_TH[bIdx] > genesisProg) continue;

        let quiet = false;
        if (qRowN > 0) {
          const cx = c * P + P * 0.5;
          for (let i = 0; i < qRowN; i += 1) {
            const qi = quietRowIdx[i];
            if (cx >= quietL[qi] && cx <= quietR[qi]) {
              quiet = true;
              break;
            }
          }
        }

        let code = 0;
        if (lensRowHit) {
          const dc = c - lensC;
          if (dc * dc + lensDrSq < 9) {
            const q = QUORUM_Q[bIdx];
            code = quiet ? (q === 0 ? 0 : 2) : (q === 0 ? 10 : q === 2 ? 6 : 11);
            if (code > 0) pushCell(code, c * P + INSET, y);
            continue;
          }
        }

        if (mode === MODE_GENESIS) {
          code = quantizeFast(interferenceFast(c, dy0sq, dy1sq, dy2sq, tPhase, 1.0), bIdx);
        } else if (mode === MODE_FLOW) {
          code = quantizeFast(interferenceFast(c, dy0sq, dy1sq, dy2sq, tPhase, 0.4), bIdx);
          if (flowLane) {
            const k = (((tick + flowLaneSeed - c) % 36) + 36) % 36;
            if (k < 20 && (k & 1) === 0) {
              const flv = k === 0 ? 3 : 2;
              if (flv > code) code = flv;
            }
          }
        } else if (mode === MODE_FORK) {
          code = quantizeFast(interferenceFast(c, dy0sq, dy1sq, dy2sq, tPhase, 0.32), bIdx);
          if (lr >= 0) {
            let ch = 0;
            if (lr < 3) ch = c === sec.cc ? 1 : 0;
            else if (c === sec.cc - 1 - forkOffset || (forkSpreading && c === sec.cc - forkOffset)) ch = 1;
            else if (c === sec.cc + 1 + forkOffset || (forkSpreading && c === sec.cc + forkOffset)) ch = 2;
            if (ch === 2) code = forkPulse ? 6 : 4;
            else if (ch === 1) code = forkPulse ? 3 : (code > 1 ? code : 1);
          }
        } else if (mode === MODE_LOCK) {
          code = QUORUM_Q[bIdx];
          if (lockBoost || lockScanHit) code = code < 3 ? code + 1 : 3;
        } else if (mode === MODE_BURN) {
          code = quantizeFast(interferenceFast(c, dy0sq, dy1sq, dy2sq, tPhase, 0.3), bIdx);
          if (hash3(c, r, 13) < emberPVal) {
            const ph = (tick + ((hash3(c, r, 11) * 48) | 0)) % 48;
            if (ph < 4) {
              const elv = 3 - ph;
              if (elv > code) code = elv;
            }
          }
          if (code < 2) {
            for (let k = 1; k <= 6; k += 1) {
              if (hash3(c, r - k, 13) < emberRecP) {
                const ph = (tick + ((hash3(c, r - k, 11) * 48) | 0)) % 48;
                if (ph === 3 + k) {
                  code = 2;
                  break;
                }
              }
            }
          }
        } else {
          code = quantizeFast(interferenceFast(c, dy0sq, dy1sq, dy2sq, tPhase * 0.5, 0.42), bIdx);
        }

        if (activeRings > 0) {
          let rBone = 0;
          let rCoral = 0;
          for (let i = 0; i < activeRings; i += 1) {
            let d = ringBoxL[i] - c;
            const d2 = c - ringBoxR[i];
            const d3 = ringBoxT[i] - r;
            const d4 = r - ringBoxB[i];
            if (d2 > d) d = d2;
            if (d3 > d) d = d3;
            if (d4 > d) d = d4;
            if (d < 0) d = 0;
            if (d > ringMax[i]) continue;
            const k = (ringR[i] - d) | 0;
            if (k < 0 || k > 2) continue;
            const lv = 3 - k - ringWeak[i];
            if (lv <= 0) continue;
            if (ringCoral[i]) {
              if (lv > rCoral) rCoral = lv;
            } else if (lv > rBone) {
              rBone = lv;
            }
          }
          if (rCoral > 0) code = 6 + rCoral;
          else if (code < 4 && rBone > code) code = rBone;
        }

        if (quiet && code > 0) {
          if (code <= 3) code = 1;
          else if (code <= 6) code = 4;
          else code = 7;
        }

        if (code > 0) pushCell(code, c * P + INSET, y);
      }
    }

    // 4. Flush active buckets (only fillRect + optional rare lens stroke)
    for (let i = 1; i < NUM_BUCKETS; i += 1) {
      const count = bucketCounts[i];
      if (count === 0) continue;
      const buf = bucketCoords[i];
      if (i === 10) {
        ctx.beginPath();
        for (let j = 0; j < count; j += 1) {
          const p = j << 1;
          ctx.rect(buf[p] + 0.5, buf[p + 1] + 0.5, CELL - 1, CELL - 1);
        }
        ctx.strokeStyle = BUCKET_STYLES[i];
        ctx.lineWidth = 1;
        ctx.stroke();
      } else {
        ctx.fillStyle = BUCKET_STYLES[i];
        for (let j = 0; j < count; j += 1) {
          const p = j << 1;
          ctx.fillRect(buf[p], buf[p + 1], CELL, CELL);
        }
      }
    }
  }

  /* ---- hero: signer pins, orthogonal traces, Merkle Mountain Belt -------- */

  function route(gx, gy, box) {
    const tx = Math.min(Math.max(gx, box.L), box.R);
    const ty = Math.min(Math.max(gy, box.T), box.B);
    const pts = [[gx, gy]];
    if (gy >= box.T && gy <= box.B) pts.push([tx, gy]);
    else if (gx >= box.L && gx <= box.R) pts.push([gx, ty]);
    else pts.push([tx, gy], [tx, ty]);
    return pts.map(([a, b]) => [a * P, b * P]);
  }

  function crosses(path, b) {
    for (let i = 1; i < path.length; i += 1) {
      const x0 = Math.min(path[i - 1][0], path[i][0]);
      const x1 = Math.max(path[i - 1][0], path[i][0]);
      const y0 = Math.min(path[i - 1][1], path[i][1]);
      const y1 = Math.max(path[i - 1][1], path[i][1]);
      if (x1 >= b.l && x0 <= b.r && y1 >= b.t && y0 <= b.b) return true;
    }
    return false;
  }

  function pathLength(path) {
    let len = 0;
    for (let i = 1; i < path.length; i += 1) {
      len += Math.abs(path[i][0] - path[i - 1][0]) + Math.abs(path[i][1] - path[i - 1][1]);
    }
    return len;
  }

  function along(path, d) {
    let rem = d;
    for (let k = 1; k < path.length; k += 1) {
      const x0 = path[k - 1][0];
      const y0 = path[k - 1][1];
      const x1 = path[k][0];
      const y1 = path[k][1];
      const seg = Math.abs(x1 - x0) + Math.abs(y1 - y0);
      if (rem <= seg) {
        const f = seg ? rem / seg : 0;
        return [x0 + (x1 - x0) * f, y0 + (y1 - y0) * f, k];
      }
      rem -= seg;
    }
    const end = path[path.length - 1];
    return [end[0], end[1], path.length];
  }

  function buildHero() {
    S.signers = [];
    S.belt = null;
    const H = S.hero;
    if (!H) return;
    const { section: sec, plate, copy } = H;
    const box = {
      L: Math.floor(plate.l / P), R: Math.ceil(plate.r / P),
      T: Math.floor(plate.t / P), B: Math.ceil(plate.b / P),
    };
    const avoid = { l: copy.l - P, t: copy.t - P, r: copy.r + P / 2, b: copy.b + P / 2 };
    // Merkle Mountain Belt: one leaf row inside the bottom of the hero, clear of copy and plate (reserving 8 cols for label).
    const row = Math.floor((sec.b - INSET - CELL - 8) / P);
    const beltTop = row * P;
    const beltBottom = row * P + INSET + CELL;
    const col0 = Math.max(1, Math.ceil(copy.l / P));
    let cols = Math.min(16, Math.floor(S.w / P) - col0 - 8);
    if (plate.b + 4 > beltTop && plate.t < beltBottom) cols = Math.min(cols, Math.floor(plate.l / P) - col0 - 8);
    if (copy.b + 6 > beltTop) cols = 0;
    if (cols >= 6) {
      S.belt = { row, col0, cols };
      if (S.beltN > cols) S.beltN = 1;
    }
    const beltBox = S.belt
      ? { l: col0 * P - P, t: beltTop - P, r: (col0 + cols + 7) * P, b: beltBottom + P }
      : null;
    const gTop = Math.ceil((sec.t + 10) / P);
    const gBot = Math.floor((sec.b - 10) / P);
    const gMax = Math.floor(S.w / P) - 1;
    const reach = 11;
    const cands = [];
    for (let gy = gTop; gy <= gBot; gy += 1) {
      for (let gx = 1; gx <= gMax; gx += 1) {
        if (gx >= box.L - 1 && gx <= box.R + 1 && gy >= box.T - 1 && gy <= box.B + 1) continue;
        const out = Math.max(box.L - gx, gx - box.R, box.T - gy, gy - box.B);
        if (out > reach) continue;
        const x = gx * P;
        const y = gy * P;
        if (x >= avoid.l && x <= avoid.r && y >= avoid.t && y <= avoid.b) continue;
        const path = route(gx, gy, box);
        if (crosses(path, avoid) || (beltBox && crosses(path, beltBox))) continue;
        cands.push({ gx, gy, path, len: pathLength(path) });
      }
    }
    if (cands.length >= 6) {
      const pcx = (plate.l + plate.r) / 2;
      const pcy = (plate.t + plate.b) / 2;
      let seed = cands[0];
      let seedD = Infinity;
      for (let i = 0; i < cands.length; i += 1) {
        const c = cands[i];
        const d = Math.abs(c.gx * P - plate.r - 3 * P) + Math.abs(c.gy * P - pcy);
        if (d < seedD) {
          seedD = d;
          seed = c;
        }
      }
      const picked = [seed];
      const dist = new Float64Array(cands.length).fill(Infinity);
      while (picked.length < 16) {
        const last = picked[picked.length - 1];
        let best = -1;
        let bestScore = -Infinity;
        for (let i = 0; i < cands.length; i += 1) {
          const c = cands[i];
          const dx = c.gx - last.gx;
          const dy = c.gy - last.gy;
          const d = Math.sqrt(dx * dx + dy * dy);
          if (d < dist[i]) dist[i] = d;
          const pdx = c.gx * P - pcx;
          const pdy = c.gy * P - pcy;
          const score = dist[i] - (0.18 * Math.sqrt(pdx * pdx + pdy * pdy)) / P;
          if (score > bestScore) {
            bestScore = score;
            best = i;
          }
        }
        if (best < 0 || dist[best] < 2) break;
        picked.push(cands[best]);
      }
      picked.sort((a, b) => Math.atan2(a.gy * P - pcy, a.gx * P - pcx) - Math.atan2(b.gy * P - pcy, b.gx * P - pcx));
      const shareOrder = picked.length < 16
        ? [0, 1, 2, 4, 7, 8, 10, 11, 13, 14, 15, 3, 5, 6, 9, 12]
        : [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
      S.signers = picked.map((c, i) => ({ ...c, share: shareOrder[i] }));
    }
  }

  function drawHero(slot, phase, halted, nowPerf) {
    if (!S.signers.length || !heroVisible()) return;
    const ctx = S.ctx;
    const top = S.scrollY;
    const g = S.genesis ? (nowPerf - S.genesis.t0) * S.tempo : -1;
    if (S.arrivedSlot !== slot) {
      S.arrivedSlot = slot;
      S.arrived.clear();
    }
    ctx.lineWidth = 1;
    for (let idx = 0; idx < S.signers.length; idx += 1) {
      const s = S.signers[idx];
      const on = S.online[s.share];
      ctx.beginPath();
      for (let i = 0; i < s.path.length; i += 1) {
        const pt = s.path[i];
        if (i === 0) ctx.moveTo(pt[0] + 0.5, pt[1] - top + 0.5);
        else ctx.lineTo(pt[0] + 0.5, pt[1] - top + 0.5);
      }
      ctx.setLineDash(on ? [] : [3, 4]);
      ctx.strokeStyle = on ? 'rgba(240,239,234,0.085)' : halted ? 'rgba(224,90,71,0.4)' : 'rgba(139,147,163,0.26)';
      ctx.stroke();
    }
    ctx.setLineDash([]);
    if (S.motion && S.tier < 3) {
      const live = [];
      for (let i = 0; i < S.signers.length; i += 1) {
        if (S.online[S.signers[i].share]) live.push(S.signers[i]);
      }
      const needed = Math.min(THRESHOLD, live.length);
      live.sort((a, b) => hash3(slot, a.share, 7) - hash3(slot, b.share, 7));
      let got = 0;
      for (let rank = 0; rank < live.length; rank += 1) {
        const s = live[rank];
        const arrival = 260 + rank * 92 + hash3(slot, s.share, 9) * 40;
        const travel = Math.max(80, Math.min(s.len / 0.42, arrival - 40));
        const depart = arrival - travel;
        if (phase < depart) continue;
        const f = Math.min(1, (phase - depart) / travel);
        // Smooth sub-pixel travel along orthogonal gutters at native 60–120 FPS
        const d = f * s.len;
        if (f >= 1) {
          got += 1;
          if (!S.arrived.has(s.share)) {
            S.arrived.add(s.share);
            S.post({ type: 'arrive', share: s.share });
            if (needed > 0 && got === needed && !halted) S.post({ type: 'quorum-met', genesis: g >= 0 });
          }
        }
        if (phase >= SEAL_MS && !halted) continue;
        const pos = along(s.path, d);
        const px = pos[0];
        const py = pos[1];
        const k = pos[2];
        ctx.beginPath();
        ctx.moveTo(s.path[0][0] + 0.5, s.path[0][1] - top + 0.5);
        for (let j = 1; j < k; j += 1) ctx.lineTo(s.path[j][0] + 0.5, s.path[j][1] - top + 0.5);
        ctx.lineTo(px + 0.5, py - top + 0.5);
        ctx.strokeStyle = halted ? 'rgba(139,147,163,0.4)' : 'rgba(240,239,234,0.3)';
        ctx.stroke();
        if (f < 1) {
          ctx.fillStyle = 'rgba(240,239,234,0.92)';
          ctx.fillRect(Math.round(px) - 2, Math.round(py - top) - 2, 4, 4);
        }
      }
    }
    for (let i = 0; i < S.signers.length; i += 1) {
      const s = S.signers[i];
      if (g >= 0 && g < 380 + s.share * 34) continue;
      const x = s.gx * P - 4;
      const y = s.gy * P - 4 - top;
      ctx.clearRect(x - 1, y - 1, 10, 10);
      if (S.online[s.share]) {
        ctx.fillStyle = 'rgba(240,239,234,0.9)';
        ctx.fillRect(x, y, 8, 8);
      } else {
        ctx.strokeStyle = halted ? 'rgba(224,90,71,0.85)' : 'rgba(139,147,163,0.75)';
        ctx.strokeRect(x + 0.5, y + 0.5, 7, 7);
      }
    }
  }

  function drawBelt(halted, active) {
    const B = S.belt;
    if (!B) return;
    const ctx = S.ctx;
    const top = S.scrollY;
    const y = B.row * P + INSET - top;
    if (y > S.h || y + CELL < -P) return;
    const n = S.beltN;
    for (let j = 0; j < n; j += 1) {
      const x = (B.col0 + j) * P + INSET;
      ctx.clearRect(x - 1, y - 1, CELL + 2, CELL + 2);
      ctx.fillStyle = j === n - 1 && !halted ? 'rgba(217,164,65,0.72)' : 'rgba(240,239,234,0.18)';
      ctx.fillRect(x, y, CELL, CELL);
    }
    const gy = B.row * P - top + 0.5;
    ctx.lineWidth = 1;
    let a = 0;
    for (let h = 4; h >= 0; h -= 1) {
      const size = 1 << h;
      if (a + size > n) continue;
      const x0 = (B.col0 + a) * P + INSET;
      const x1 = (B.col0 + a + size) * P - INSET;
      if (size > 1) {
        ctx.strokeStyle = 'rgba(240,239,234,0.28)';
        ctx.beginPath();
        ctx.moveTo(x0 + 0.5, gy + 3);
        ctx.lineTo(x0 + 0.5, gy);
        ctx.lineTo(x1 - 0.5, gy);
        ctx.lineTo(x1 - 0.5, gy + 3);
        ctx.stroke();
      }
      const px = Math.round((x0 + x1) / 2) - 4;
      ctx.clearRect(px - 1, Math.round(gy) - 5, 10, 10);
      ctx.fillStyle = 'rgba(240,239,234,0.85)';
      ctx.fillRect(px, Math.round(gy) - 4, 8, 8);
      a += size;
    }
    const text = halted ? `HALTED · NEED ${THRESHOLD - active} MORE` : `HEIGHT ${fmt(S.height)} · SIM`;
    ctx.font = MONO;
    ctx.textBaseline = 'middle';
    const lx = (B.col0 + B.cols) * P + 12;
    const ly = Math.round(y + CELL / 2);
    const w = ctx.measureText(text).width;
    ctx.clearRect(lx - 5, ly - 9, w + 10, 18);
    ctx.fillStyle = halted ? 'rgba(224,90,71,0.92)' : 'rgba(139,147,163,0.92)';
    ctx.fillText(text, lx, ly + 0.5);
  }

  /* ---- frame ------------------------------------------------------------- */

  function draw(nowMs, nowPerf) {
    const t0 = performance.now();
    const el = nowMs - GENESIS_MS;
    const slot = Math.floor(el / SLOT_MS);
    const roundMs = SLOT_MS / S.tempo;
    const round = Math.floor(el / roundMs);
    const phase = (el - round * roundMs) * S.tempo;
    let active = 0;
    for (let i = 0; i < 16; i += 1) if (S.online[i]) active += 1;
    const halted = active < THRESHOLD;
    const animate = S.motion && S.tier < 3;
    // Continuous wall-clock phase (60–120 FPS smooth wave evolution) scaled by tempo
    const timeSecNow = (el * S.tempo) / 1000;
    if (halted) {
      if (S.haltTimeSec === null) S.haltTimeSec = animate ? timeSecNow : S.frozenTimeSec;
    } else {
      S.haltTimeSec = null;
    }
    const t = halted ? S.haltTimeSec : animate ? timeSecNow : S.frozenTimeSec;
    const tickF = t * 8; // 8 logical lattice beats / sec at tempo 1
    if (S.genesis && (nowPerf - S.genesis.t0) * S.tempo > 2200) S.genesis = null;
    if (S.rings.length) {
      const rMs = ringMs();
      let write = 0;
      for (let i = 0; i < S.rings.length; i += 1) {
        const ring = S.rings[i];
        if ((nowPerf - ring.t0) / rMs - 2 <= ring.max) {
          S.rings[write] = ring;
          write += 1;
        }
      }
      S.rings.length = write;
    }
    if (!animate || halted) {
      S.lastSlot = slot;
    } else if (slot !== S.lastSlot) {
      if (S.lastSlot >= 0) S.height += 1;
      S.lastSlot = slot;
    }
    if (animate && !halted && phase >= SEAL_MS && S.lastSeal !== round) {
      S.lastSeal = round;
      if (S.belt) S.beltN = S.beltN >= S.belt.cols ? 1 : S.beltN + 1;
      if (S.hero && heroVisible()) addRing(S.hero.plate, 0.55, 'bone', 9);
    }
    S.ctx.clearRect(0, 0, S.w, S.h);
    drawField(nowPerf, t, tickF);
    drawHero(round, phase, halted, nowPerf);
    if (heroVisible()) drawBelt(halted, active);
    if (!S.ready) {
      S.ready = true;
      S.post({ type: 'ready' });
    }
    // Adaptive quality: step down DPR to 1 if worker draw EMA exceeds 8 ms; only freeze if > 13 ms
    const dt = performance.now() - t0;
    S.ema = S.ema ? S.ema * 0.92 + dt * 0.08 : dt;
    S.frames += 1;
    if (animate && S.frames > 90 && S.tier < 3) {
      if (S.tier === 0 && S.ema > 8) {
        S.tier = 1;
        S.frames = 0;
        S.ema = 0;
        resize(S.w, S.h, 1);
      } else if (S.tier >= 1 && S.ema > 13) {
        S.tier = 3;
        S.frozenTimeSec = timeSecNow;
      }
    }
  }

  const inWorker = typeof WorkerGlobalScope !== 'undefined' && scope instanceof WorkerGlobalScope;
  if (inWorker) {
    S.post = (msg) => scope.postMessage(msg);
    scope.onmessage = (event) => handle(event.data);
  } else {
    scope.QtnLatticeRenderer = {
      attach(canvas, post) {
        S.canvas = canvas;
        S.post = post;
        return handle;
      },
    };
  }
})(self);
