/* QuantumTrust Network — Living Lattice renderer
 * Runs inside a dedicated Worker (OffscreenCanvas) or, as a fallback, on the main thread.
 * Zero dependencies, CSP-safe (no eval, no network). Draws a document-anchored 28px lattice
 * with only 4 brightness levels and no blur/glow/gradients. All motion is written in "design
 * time" (125 ms ticks, 16 per 2 s slot) and played at --motion-tempo (0.5 = half speed).
 * Slot numbers follow clock.rs (slot = (now - genesis) / SLOT_MS) from a symbolic genesis:
 * a simulated cadence for illustration, never live chain data.
 */
(function (scope) {
  'use strict';

  const P = 28;            // lattice pitch, identical to the original CSS grid
  const CELL = 20;         // cell size (~ the Quorum Q 11:15 cell-to-pitch ratio)
  const INSET = 4;         // cell inset inside its pitch box
  const SLOT_MS = 2000;    // clock.rs SLOT_MS
  const BASE_TICK_MS = 125; // design tick: 16 per slot at tempo 1
  const RING_MS = 42;       // design time for a pulse to advance one cell
  const SEAL_MS = 1840;     // design time of the seal inside a signing round
  const GENESIS_MS = Date.UTC(2026, 0, 1);
  const THRESHOLD = 11;
  const BAYER = [0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5];
  const QUORUM_Q = [1, 1, 1, 0, 1, 0, 0, 1, 1, 0, 2, 1, 0, 1, 1, 2];
  // Wave sources in viewport fractions: [cx, cy, ax, ay, wx, wy, phaseX, phaseY]
  const SOURCES = [
    [0.22, 0.34, 0.16, 0.2, 0.13, 0.17, 0, 1],
    [0.74, 0.62, 0.18, 0.24, 0.11, 0.07, 2, 0],
    [0.5, 0.16, 0.3, 0.1, 0.05, 0.09, 4, 3],
  ];
  const RGB = { bone: '240,239,234', gold: '217,164,65', coral: '224,90,71', slate: '139,147,163' };
  const MONO = '12px ui-monospace, "SF Mono", "JetBrains Mono", Menlo, Consolas, monospace';

  // Draw buckets (one path per bucket per frame): [colour, alpha, 's' stroke | 'f' fill]
  // 0 hollow, 1-3 bone levels, 4-6 gold levels, 7-9 coral levels, 10 lens hollow, 11 lens share.
  const BUCKETS = [
    ['bone', 0.042, 's'], ['bone', 0.034, 'f'], ['bone', 0.062, 'f'], ['bone', 0.105, 'f'],
    ['gold', 0.09, 'f'], ['gold', 0.18, 'f'], ['gold', 0.42, 'f'],
    ['coral', 0.12, 'f'], ['coral', 0.24, 'f'], ['coral', 0.45, 'f'],
    ['bone', 0.24, 's'], ['bone', 0.26, 'f'],
  ];
  const buckets = BUCKETS.map(() => []);

  const S = {
    canvas: null, ctx: null, post: () => {},
    w: 0, h: 0, dpr: 1, scrollY: 0,
    motion: true, visible: true, tier: 0, ready: false,
    tempo: 1, tickMs: BASE_TICK_MS, lastSlot: -1, burn: 0.7,
    pointer: null, sections: [], quiet: [], hero: null,
    online: QUORUM_Q.map((v) => v > 0),
    signers: [], belt: null, beltN: 5, height: 0, lastSeal: -1,
    arrived: new Set(), arrivedSlot: -1,
    rings: [], lockBox: null, lockSec: null, genesis: null,
    haltTick: null, frozenTick: 0,
    dirty: true, loopId: 0, lastDraw: 0, ema: 0, frames: 0,
  };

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
    : (cb) => setTimeout(() => cb(performance.now()), 33);
  const caf = typeof scope.cancelAnimationFrame === 'function'
    ? scope.cancelAnimationFrame.bind(scope)
    : clearTimeout;
  const tickAt = (ms) => Math.floor((ms - GENESIS_MS) / S.tickMs);
  const ringMs = () => RING_MS / S.tempo;

  /* ---- sizing & scheduling ------------------------------------------------ */

  function resize(w, h, dpr) {
    S.w = Math.max(1, Math.round(w));
    S.h = Math.max(1, Math.round(h));
    let ratio = S.tier >= 1 ? 1 : Math.min(2, dpr || 1);
    if (S.w * S.h * ratio * ratio > 6e6) ratio = Math.max(1, Math.sqrt(6e6 / (S.w * S.h)));
    S.dpr = ratio;
    S.canvas.width = Math.round(S.w * ratio);
    S.canvas.height = Math.round(S.h * ratio);
    S.ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    S.dirty = true;
  }

  function heroVisible() {
    const sec = S.hero && S.hero.section;
    return !!sec && sec.b > S.scrollY && sec.t < S.scrollY + S.h;
  }

  function needsFast() {
    return !!(S.pointer || S.rings.length || S.genesis || (S.signers.length && heroVisible()));
  }

  function frame(nowPerf) {
    S.loopId = 0;
    if (!S.visible || !S.ctx) return;
    const animate = S.motion && S.tier < 3;
    const interval = animate && needsFast() ? (S.tier >= 1 ? 50 : 33) : S.tickMs * (S.tier >= 2 ? 2 : 1);
    if (S.dirty || (animate && nowPerf - S.lastDraw >= interval)) {
      draw(Date.now(), nowPerf);
      S.lastDraw = nowPerf;
      S.dirty = false;
    }
    if (animate) S.loopId = raf(frame);
  }

  function request() {
    S.dirty = true;
    if (!S.loopId && S.visible && S.ctx) S.loopId = raf(frame);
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
    const ring = { t0: performance.now() + delay, k: strength, colour, max };
    if (at.l !== undefined) {
      ring.box = [Math.floor(at.l / P), Math.floor(at.t / P), Math.floor(at.r / P), Math.floor(at.b / P)];
    } else {
      const c = Math.floor(at.x / P);
      const r = Math.floor(at.y / P);
      ring.box = [c, r, c, r];
    }
    S.rings.push(ring);
    if (S.rings.length > 8) S.rings.shift();
    request();
  }

  function sectionAt(y) {
    for (let i = 0; i < S.sections.length; i += 1) {
      const sec = S.sections[i];
      if (y >= sec.t && y < sec.b) return sec;
    }
    return null;
  }

  function onLayout(msg) {
    const cols = S.w / P;
    S.sections = (msg.sections || []).map((sec) => ({
      ...sec,
      r0: Math.floor(sec.t / P),
      rows: Math.max(1, Math.ceil(sec.b / P) - Math.floor(sec.t / P)),
      cc: Math.round(cols / 2),
      lim: Math.max(2, Math.floor(cols / 2) - 3),
    }));
    S.quiet = msg.quiet || [];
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
      addRing(msg.box, 0.8, 'bone', 16, 340);
    }
    request();
  }

  function handle(msg) {
    switch (msg.type) {
      case 'init':
        if (msg.canvas) S.canvas = msg.canvas;
        S.ctx = S.canvas.getContext('2d');
        S.motion = msg.motion !== false;
        S.tier = msg.tier || 0;
        S.tempo = msg.tempo > 0 ? Math.min(2, msg.tempo) : 1;
        S.tickMs = BASE_TICK_MS / S.tempo;
        S.scrollY = msg.scrollY || 0;
        S.frozenTick = tickAt(Date.now());
        S.height = Math.floor((Date.now() - GENESIS_MS) / SLOT_MS) - 1873;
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
        if (S.motion) addRing({ x: msg.x, y: msg.y + S.scrollY }, 1, 'bone', 26);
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
          S.frozenTick = tickAt(Date.now());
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

  /* ---- field: 4-level quantised modes per page section ------------------ */

  function interference(c, rv, t, amp) {
    const cols = S.w / P;
    const rows = S.h / P;
    let psi = 0;
    for (let k = 0; k < 3; k += 1) {
      const s = SOURCES[k];
      const sx = cols * (s[0] + s[2] * Math.sin(t * s[4] + s[6]));
      const sy = rows * (s[1] + s[3] * Math.sin(t * s[5] + s[7]));
      psi += Math.cos(Math.hypot(c - sx, rv - sy) * 0.82 - t * 1.25 + k * 2.1);
    }
    const i = (psi / 3 + 1) / 2;
    return i * i * amp;
  }

  // Ordered (4x4 Bayer) dithering into levels 0..3; cells near a decision boundary may
  // flicker per tick, which is how superposition is drawn without blur or gradients.
  function quantize(v, c, r, tick, flicker) {
    const x = v * 3;
    let th = (BAYER[((r & 3) << 2) | (c & 3)] + 0.5) / 16;
    if (flicker) {
      const f = x - Math.floor(x);
      if (f > 0.3 && f < 0.7) th += (hash3(c, r, tick) - 0.5) * 0.5;
    }
    const lv = Math.floor(x + th);
    return lv < 0 ? 0 : lv > 3 ? 3 : lv;
  }

  // Ember density follows the E-RoT simulator's annual burn (qtn:erot -> 'burn' level 0..1).
  const emberP = () => 0.015 + 0.085 * S.burn;

  function ember(c, r, tick) {
    if (hash3(c, r, 13) >= emberP()) return 0;
    const ph = (tick + ((hash3(c, r, 11) * 48) | 0)) % 48;
    return ph < 4 ? 3 - ph : 0;
  }

  function modeLevel(sec, c, r, rv, t, tick) {
    const mode = sec ? sec.mode : 'quiet';
    if (mode === 'flow') {
      // Packet lanes in bursts of 10 then a stall (the IW10 story of the handshake race).
      let lv = quantize(interference(c, rv, t, 0.4), c, r, tick, false);
      const lr = r - sec.r0;
      if (lr % 5 === 2) {
        const k = (((tick + ((lr / 5) | 0) * 13 - c) % 36) + 36) % 36;
        if (k < 20 && (k & 1) === 0) lv = Math.max(lv, k === 0 ? 3 : 2);
      }
      return lv;
    }
    if (mode === 'fork') {
      // One root trunk splitting into Track A (bone) and Track B (gold) staircases.
      const lv = quantize(interference(c, rv, t, 0.32), c, r, tick, false);
      const lr = r - sec.r0;
      if (lr < 0) return lv;
      const o = Math.min(Math.max(0, lr - 3), sec.lim);
      const spreading = lr > 3 && lr - 3 <= sec.lim;
      let ch = 0;
      if (lr < 3) ch = c === sec.cc ? 1 : 0;
      else if (c === sec.cc - 1 - o || (spreading && c === sec.cc - o)) ch = 1;
      else if (c === sec.cc + 1 + o || (spreading && c === sec.cc + o)) ch = 2;
      if (!ch) return lv;
      const pulse = ((((tick - lr) % 12) + 12) % 12) === 0;
      if (ch === 2) return pulse ? 6 : 4;
      return pulse ? 3 : Math.max(lv, 1);
    }
    if (mode === 'lock') {
      // Ordered, low-entropy Quorum Q mosaic with a slow integrity scan; pq_lock boosts it.
      const q = QUORUM_Q[((r & 3) << 2) | (c & 3)];
      let lv = q;
      if (S.lockBox && S.lockSec === sec) lv = Math.min(3, lv + 1);
      else if (r === sec.r0 + (((tick * 3) >> 3) % sec.rows)) lv = Math.min(3, lv + 1);
      return lv;
    }
    if (mode === 'burn') {
      // Embers decay 3 -> 0 in four ticks (75% burned); ~25% fall back down (recycled).
      let lv = quantize(interference(c, rv, t, 0.3), c, r, tick, false);
      lv = Math.max(lv, ember(c, r, tick));
      for (let k = 1; k <= 6; k += 1) {
        if (hash3(c, r - k, 13) < emberP() * 0.25) {
          const ph = (tick + ((hash3(c, r - k, 11) * 48) | 0)) % 48;
          if (ph === 3 + k) return Math.max(lv, 2);
        }
      }
      return lv;
    }
    if (mode === 'quiet') return quantize(interference(c, rv, t * 0.5, 0.42), c, r, tick, false);
    return quantize(interference(c, rv, t, 1), c, r, tick, S.tier < 2);
  }

  function ringLevel(c, r, nowPerf) {
    let bone = 0;
    let coral = 0;
    for (let i = 0; i < S.rings.length; i += 1) {
      const ring = S.rings[i];
      const R = Math.floor((nowPerf - ring.t0) / ringMs());
      if (R < 0) continue;
      const b = ring.box;
      const d = Math.max(b[0] - c, c - b[2], b[1] - r, r - b[3], 0);
      const k = R - d;
      if (k < 0 || k > 2 || d > ring.max) continue;
      const lv = 3 - k - (ring.k < 0.7 ? 1 : 0);
      if (ring.colour === 'coral') coral = Math.max(coral, lv);
      else bone = Math.max(bone, lv);
    }
    return coral > 0 ? 6 + coral : bone;
  }

  function drawField(nowPerf, tick, t) {
    const top = S.scrollY;
    const r0 = Math.floor(top / P);
    const r1 = Math.ceil((top + S.h) / P);
    const cols = Math.ceil(S.w / P);
    const lens = S.pointer
      ? { c: (S.pointer.x - P / 2) / P, r: (S.pointer.y + top - P / 2) / P }
      : null;
    const g = S.genesis ? (nowPerf - S.genesis.t0) * S.tempo : -1;
    for (let i = 0; i < buckets.length; i += 1) buckets[i].length = 0;

    for (let r = r0; r < r1; r += 1) {
      const y = r * P + INSET - top;
      const cy = r * P + P / 2;
      const sec = sectionAt(cy);
      const rv = (cy - top) / P;
      const quietRow = S.quiet.filter((q) => cy >= q.t - 6 && cy <= q.b + 6);
      for (let c = 0; c < cols; c += 1) {
        if (g >= 0 && g < 1400) {
          // Genesis power-on: raster order top-down, ordered dissolve inside each row.
          const prog = (g - (r - r0) * 22) / 360;
          if ((BAYER[((r & 3) << 2) | (c & 3)] + 0.5) / 16 > prog) continue;
        }
        const cx = c * P + P / 2;
        let quiet = false;
        for (let i = 0; i < quietRow.length; i += 1) {
          if (cx >= quietRow[i].l - 6 && cx <= quietRow[i].r + 6) {
            quiet = true;
            break;
          }
        }
        let code;
        if (lens && Math.hypot(c - lens.c, r - lens.r) < 3) {
          // Observer lens: superposition collapses; every 4x4 block reads as the 11-of-16 Q.
          const q = QUORUM_Q[((r & 3) << 2) | (c & 3)];
          if (quiet) code = q === 0 ? 0 : 2;
          else code = q === 0 ? 10 : q === 2 ? 6 : 11;
        } else {
          code = modeLevel(sec, c, r, rv, t, tick);
          if (S.rings.length) {
            const ring = ringLevel(c, r, nowPerf);
            if (ring > 6) code = ring;
            else if (code < 4 && ring > code) code = ring;
          }
          if (quiet) {
            if (code >= 1 && code <= 3) code = 1;
            else if (code >= 4 && code <= 6) code = 4;
            else if (code >= 7) code = 7;
          }
        }
        buckets[code].push(c * P + INSET, y);
      }
    }

    const ctx = S.ctx;
    ctx.lineWidth = 1;
    for (let i = 0; i < BUCKETS.length; i += 1) {
      const list = buckets[i];
      if (!list.length) continue;
      const spec = BUCKETS[i];
      ctx.beginPath();
      if (spec[2] === 's') {
        for (let j = 0; j < list.length; j += 2) ctx.rect(list[j] + 0.5, list[j + 1] + 0.5, CELL - 1, CELL - 1);
        ctx.strokeStyle = `rgba(${RGB[spec[0]]},${spec[1]})`;
        ctx.stroke();
      } else {
        for (let j = 0; j < list.length; j += 2) ctx.rect(list[j], list[j + 1], CELL, CELL);
        ctx.fillStyle = `rgba(${RGB[spec[0]]},${spec[1]})`;
        ctx.fill();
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
      const [x0, y0] = path[k - 1];
      const [x1, y1] = path[k];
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
    // Merkle Mountain Belt first: one leaf row inside the bottom of the hero, clear of copy and plate.
    const row = Math.floor((sec.b - INSET - CELL - 8) / P);
    const beltTop = row * P;
    const beltBottom = row * P + INSET + CELL;
    const col0 = Math.max(1, Math.ceil(copy.l / P));
    let cols = Math.min(16, Math.floor(S.w / P) - col0 - 8);
    if (plate.b + 4 > beltTop && plate.t < beltBottom) cols = Math.min(cols, Math.floor((plate.l - 8) / P) - col0);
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
    const reach = 11; // signers stay within ~11 pitches of the plate: short traces, calm copy area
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
      // Farthest-point sampling (16 signer pins), mildly biased towards short traces.
      const pcx = (plate.l + plate.r) / 2;
      const pcy = (plate.t + plate.b) / 2;
      let seed = cands[0];
      let seedD = Infinity;
      cands.forEach((c) => {
        const d = Math.abs(c.gx * P - plate.r - 3 * P) + Math.abs(c.gy * P - pcy);
        if (d < seedD) {
          seedD = d;
          seed = c;
        }
      });
      const picked = [seed];
      const dist = cands.map(() => Infinity);
      while (picked.length < 16) {
        const last = picked[picked.length - 1];
        let best = -1;
        let bestScore = -Infinity;
        for (let i = 0; i < cands.length; i += 1) {
          const c = cands[i];
          dist[i] = Math.min(dist[i], Math.hypot(c.gx - last.gx, c.gy - last.gy));
          const score = dist[i] - (0.18 * Math.hypot(c.gx * P - pcx, c.gy * P - pcy)) / P;
          if (score > bestScore) {
            bestScore = score;
            best = i;
          }
        }
        if (best < 0 || dist[best] < 2) break;
        picked.push(cands[best]);
      }
      const angle = (c) => Math.atan2(c.gy * P - pcy, c.gx * P - pcx);
      picked.sort((a, b) => angle(a) - angle(b));
      S.signers = picked.map((c, i) => ({ ...c, share: i }));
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
    for (const s of S.signers) {
      const on = S.online[s.share];
      ctx.beginPath();
      s.path.forEach(([x, y], i) => (i ? ctx.lineTo(x + 0.5, y - top + 0.5) : ctx.moveTo(x + 0.5, y - top + 0.5)));
      ctx.setLineDash(on ? [] : [3, 4]);
      ctx.strokeStyle = on ? 'rgba(240,239,234,0.085)' : halted ? 'rgba(224,90,71,0.4)' : 'rgba(139,147,163,0.26)';
      ctx.stroke();
    }
    ctx.setLineDash([]);
    if (S.motion && S.tier < 3) {
      // Partial signatures: ranked per slot, the 11th arrival completes the quorum.
      const live = S.signers.filter((s) => S.online[s.share]);
      live.sort((a, b) => hash3(slot, a.share, 7) - hash3(slot, b.share, 7));
      let got = 0;
      live.forEach((s, rank) => {
        const arrival = 260 + rank * 92 + hash3(slot, s.share, 9) * 40;
        const travel = Math.max(80, Math.min(s.len / 0.42, arrival - 40));
        const depart = arrival - travel;
        if (phase < depart) return;
        const f = Math.min(1, (phase - depart) / travel);
        const d = Math.floor((f * s.len) / 7) * 7;
        if (f >= 1) {
          got += 1;
          if (!S.arrived.has(s.share)) {
            S.arrived.add(s.share);
            S.post({ type: 'arrive', share: s.share });
            if (got === THRESHOLD && !halted) S.post({ type: 'quorum-met', genesis: g >= 0 });
          }
        }
        if (phase >= SEAL_MS && !halted) return;
        const [px, py, k] = along(s.path, d);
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
      });
    }
    for (const s of S.signers) {
      if (g >= 0 && g < 500 + s.share * 45) continue;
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
    // Peaks = binary decomposition of the leaf count; merges show as brackets doubling.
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
    // One signing round per slot at tempo 1; at tempo 0.5 a round spans two 2 s slots.
    const roundMs = SLOT_MS / S.tempo;
    const round = Math.floor(el / roundMs);
    const phase = (el - round * roundMs) * S.tempo;
    let active = 0;
    for (let i = 0; i < 16; i += 1) if (S.online[i]) active += 1;
    const halted = active < THRESHOLD;
    const animate = S.motion && S.tier < 3;
    const tickNow = Math.floor(el / S.tickMs);
    if (halted) {
      if (S.haltTick === null) S.haltTick = animate ? tickNow : S.frozenTick;
    } else {
      S.haltTick = null;
    }
    // Fail-closed: below 11/16 the field freezes and no block is sealed.
    const tick = halted ? S.haltTick : animate ? tickNow : S.frozenTick;
    const t = (tick * BASE_TICK_MS) / 1000;
    if (S.genesis && (nowPerf - S.genesis.t0) * S.tempo > 2600) S.genesis = null;
    if (S.rings.length) S.rings = S.rings.filter((ring) => Math.floor((nowPerf - ring.t0) / ringMs()) - 2 <= ring.max);
    // HEIGHT follows the real 2 s slot clock and stops while the quorum is broken.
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
    drawField(nowPerf, tick, t);
    drawHero(round, phase, halted, nowPerf);
    if (heroVisible()) drawBelt(halted, active);
    if (!S.ready) {
      S.ready = true;
      S.post({ type: 'ready' });
    }
    // Adaptive quality: 1 = DPR 1 + 20 fps, 2 = no flicker + 4 Hz idle, 3 = still frame.
    const dt = performance.now() - t0;
    S.ema = S.ema ? S.ema * 0.9 + dt * 0.1 : dt;
    S.frames += 1;
    if (animate && S.frames > 40 && S.ema > 9 && S.tier < 3) {
      S.tier += 1;
      S.frames = 0;
      S.ema = 0;
      if (S.tier === 1) resize(S.w, S.h, 1);
      if (S.tier === 3) S.frozenTick = tickNow;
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
