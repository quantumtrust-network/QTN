/* QuantumTrust Network — Living Lattice controller (main thread)
 * Owns the background-motion preference (visible pause control, WCAG 2.2.2), creates the fixed
 * background canvas and hands rendering to lattice-worker.js: an OffscreenCanvas in a dedicated
 * Worker, or the same file on the main thread when OffscreenCanvas is unavailable. Forwards
 * scroll, pointer, layout and page-demo events. The page stays fully usable without this file.
 */
(() => {
  'use strict';

  const root = document.documentElement;
  const MOTION_KEY = 'qtn_motion';
  const GENESIS_KEY = 'qtn_genesis';
  const GENESIS_MS = Date.UTC(2026, 0, 1); // must match lattice-worker.js
  const SLOT_MS = 2000;
  // Only clicks that land on layout chrome (gaps between cards) send a measurement pulse.
  const BG_TARGETS = [
    'body', 'main', '.hero', '.band', '.container', '.hero-grid', '.problem-grid',
    '.scenario-grid', '.dual-grid', '.protection-grid', '.billing-grid', '.honesty-grid',
    '.console-deck', '.site-footer', '.footer-grid',
  ].join(',');
  const reducedMq = window.matchMedia ? window.matchMedia('(prefers-reduced-motion: reduce)') : null;
  // Shared tempo knob from styles.css (:root --motion-tempo; 1 = design speed, 0.5 = half speed).
  const TEMPO = (() => {
    const v = parseFloat(getComputedStyle(root).getPropertyValue('--motion-tempo'));
    return v > 0 ? v : 1;
  })();
  const slow = (ms) => Math.round(ms / TEMPO);

  const readPref = () => {
    try {
      return window.localStorage.getItem(MOTION_KEY);
    } catch {
      return null;
    }
  };
  const writePref = (value) => {
    try {
      window.localStorage.setItem(MOTION_KEY, value);
    } catch {
      // ignore storage failures (private browsing)
    }
  };
  const wantsMotion = () => {
    const pref = readPref();
    if (pref === 'on') return true;
    if (pref === 'off') return false;
    return !(reducedMq && reducedMq.matches);
  };

  let motion = wantsMotion();
  root.dataset.motion = motion ? 'on' : 'off';

  const queue = [];
  let send = (msg) => queue.push(msg);

  /* ---- 16-segment slot meter (CSS animation, synced to the wall clock) ---- */
  function syncSlotMeter() {
    const meter = document.querySelector('.slot-meter');
    if (!meter) return;
    const phase = (Date.now() - GENESIS_MS) % SLOT_MS;
    meter.style.setProperty('--slot-delay', `${-phase}ms`);
  }

  function setMotion(on, persist) {
    motion = on;
    root.dataset.motion = on ? 'on' : 'off';
    if (persist) writePref(on ? 'on' : 'off');
    send({ type: 'motion', on });
    if (!on) send({ type: 'pointer', x: null });
    syncSlotMeter();
  }

  document.getElementById('motion-toggle')?.addEventListener('click', () => setMotion(!motion, true));
  reducedMq?.addEventListener?.('change', () => {
    if (!readPref()) setMotion(wantsMotion(), false);
  });
  syncSlotMeter();

  /* ---- canvas + renderer -------------------------------------------------- */
  const probe = document.createElement('canvas');
  if (!probe.getContext || !probe.getContext('2d')) return;

  let canvas = document.createElement('canvas');
  canvas.className = 'lattice-canvas';
  canvas.setAttribute('aria-hidden', 'true');
  document.body.prepend(canvas);

  function replaceCanvas() {
    const next = document.createElement('canvas');
    next.className = 'lattice-canvas';
    next.setAttribute('aria-hidden', 'true');
    canvas.replaceWith(next);
    canvas = next;
  }

  const size = () => ({
    w: canvas.clientWidth || window.innerWidth,
    h: canvas.clientHeight || window.innerHeight,
    dpr: window.devicePixelRatio || 1,
  });

  function startTier() {
    const conn = navigator.connection;
    if (conn && conn.saveData) return 1;
    return 0;
  }

  const initMsg = () => ({ type: 'init', ...size(), motion, scrollY: window.scrollY, tier: startTier(), tempo: TEMPO });

  function teardown() {
    root.classList.remove('lattice-ready');
    canvas.remove();
    send = () => {};
  }

  let quorumStruck = false;
  function onRendererMessage(msg) {
    if (msg.type === 'ready') root.classList.add('lattice-ready');
    else if (msg.type === 'arrive') flashShare(msg.share);
    else if (msg.type === 'quorum-met' && !quorumStruck) {
      quorumStruck = true;
      strikeBridge();
    }
  }

  function flashShare(index) {
    if (!motion) return;
    const btn = document.querySelector(`#quorum-grid .share-btn[data-index="${index}"]`);
    if (!btn || btn.getAttribute('aria-pressed') !== 'true' || typeof btn.animate !== 'function') return;
    try {
      btn.animate([{ scale: '0.84' }, { scale: '1' }], {
        duration: 160,
        easing: 'cubic-bezier(0.2, 0.9, 0.1, 1)',
        pseudoElement: '::before',
      });
    } catch {
      // pseudo-element animations unsupported: skip the receive tick
    }
  }

  function strikeBridge() {
    const bridge = document.querySelector('#quorum-grid .lattice-bridge');
    if (!motion || !bridge || typeof bridge.animate !== 'function') return;
    bridge.animate([{ clipPath: 'inset(0 100% 0 0)' }, { clipPath: 'inset(0 0 0 0)' }], {
      duration: 200,
      easing: 'cubic-bezier(0.2, 0.9, 0.1, 1)',
    });
  }

  let wired = false;
  function ready(fn) {
    send = fn;
    queue.splice(0).forEach(fn);
    if (!wired) {
      wired = true;
      wire();
    } else {
      layout();
      const state = readQuorum();
      if (state) send({ type: 'quorum', state });
      const burnText = document.getElementById('out-burn')?.textContent || '';
      if (burnText) send({ type: 'burn', level: burnLevel(Number(burnText.replace(/[^0-9]/g, ''))) });
    }
  }

  let transferred = false;
  let inlineTried = false;
  function startWorker() {
    const worker = new Worker('lattice-worker.js');
    const offscreen = canvas.transferControlToOffscreen();
    transferred = true;
    worker.onmessage = (event) => onRendererMessage(event.data);
    worker.onerror = () => {
      worker.terminate();
      if (!inlineTried) {
        replaceCanvas();
        transferred = false;
        startInline();
      } else {
        teardown();
      }
    };
    worker.postMessage({ ...initMsg(), canvas: offscreen }, [offscreen]);
    ready((msg) => worker.postMessage(msg));
  }

  function startInline() {
    inlineTried = true;
    const attachNow = () => {
      const api = window.QtnLatticeRenderer;
      if (!api) {
        teardown();
        return;
      }
      const handle = api.attach(canvas, onRendererMessage);
      handle(initMsg());
      ready(handle);
    };
    if (window.QtnLatticeRenderer) {
      attachNow();
      return;
    }
    const script = document.createElement('script');
    script.src = 'lattice-worker.js';
    script.onload = attachNow;
    script.onerror = teardown;
    document.head.append(script);
  }

  function boot() {
    try {
      if ('transferControlToOffscreen' in canvas && typeof Worker === 'function') startWorker();
      else startInline();
    } catch {
      // A transferred canvas can no longer be drawn on the main thread.
      if (transferred) teardown();
      else startInline();
    }
  }

  /* ---- inputs forwarded to the renderer ----------------------------------- */
  const docRect = (el) => {
    if (!el) return null;
    const r = el.getBoundingClientRect();
    const sy = window.scrollY;
    return { l: r.left, t: r.top + sy, r: r.right, b: r.bottom + sy };
  };

  function layout() {
    const sections = Array.from(document.querySelectorAll('[data-lattice-mode]')).map((el) => ({
      ...docRect(el),
      mode: el.dataset.latticeMode,
    }));
    const quiet = Array.from(document.querySelectorAll('.hero-copy, .section-head')).map(docRect);
    const hero = document.getElementById('top');
    const plate = document.getElementById('quorum-plate');
    const copy = document.querySelector('.hero-copy');
    send({
      type: 'layout',
      sections,
      quiet,
      hero: hero && plate && copy ? { section: docRect(hero), plate: docRect(plate), copy: docRect(copy) } : null,
    });
  }

  let layoutQueued = false;
  function layoutSoon() {
    if (layoutQueued) return;
    layoutQueued = true;
    requestAnimationFrame(() => {
      layoutQueued = false;
      send({ type: 'resize', ...size() });
      layout();
    });
  }

  let scrollQueued = false;
  function onScroll() {
    if (scrollQueued) return;
    scrollQueued = true;
    requestAnimationFrame(() => {
      scrollQueued = false;
      send({ type: 'scroll', y: window.scrollY });
    });
  }

  let pointer = null;
  let pointerQueued = false;
  function onPointer(event) {
    if (event.pointerType === 'touch' || !motion) return;
    pointer = { x: event.clientX, y: event.clientY };
    if (pointerQueued) return;
    pointerQueued = true;
    requestAnimationFrame(() => {
      pointerQueued = false;
      if (pointer && motion) send({ type: 'pointer', x: pointer.x, y: pointer.y });
    });
  }

  function clearPointer() {
    pointer = null;
    send({ type: 'pointer', x: null });
  }

  function onClick(event) {
    if (!motion || event.button !== 0) return;
    if (!(event.target instanceof Element) || !event.target.matches(BG_TARGETS)) return;
    const selection = window.getSelection && window.getSelection();
    if (selection && !selection.isCollapsed) return;
    send({ type: 'pulse', x: event.clientX, y: event.clientY });
  }

  function readQuorum() {
    const shares = Array.from(document.querySelectorAll('#quorum-grid .share-btn'));
    if (shares.length !== 16) return null;
    return shares.map((btn) => (btn.getAttribute('aria-pressed') === 'true' ? 1 : 0));
  }

  function maybeGenesis() {
    if (!motion || window.scrollY > window.innerHeight * 0.5) return;
    try {
      if (window.sessionStorage.getItem(GENESIS_KEY)) return;
      window.sessionStorage.setItem(GENESIS_KEY, '1');
    } catch {
      // storage unavailable: still play the intro once for this page view
    }
    send({ type: 'genesis' });
    root.classList.add('qtn-genesis');
    window.setTimeout(() => root.classList.remove('qtn-genesis'), slow(1400));
  }

  // E-RoT simulator -> burn-mode ember density (log scale: ~1M QTN/yr faint, ~100M+ dense).
  const burnLevel = (qtn) => (qtn > 0 ? Math.min(1, Math.max(0, (Math.log10(qtn) - 5.5) / 2.5)) : 0);

  function wire() {
    layout();
    window.addEventListener('resize', layoutSoon, { passive: true });
    window.addEventListener('scroll', onScroll, { passive: true });
    window.addEventListener('pointermove', onPointer, { passive: true });
    document.addEventListener('pointerout', (event) => {
      if (!event.relatedTarget) clearPointer();
    }, { passive: true });
    window.addEventListener('blur', clearPointer);
    document.addEventListener('click', onClick);
    document.addEventListener('visibilitychange', () => {
      send({ type: 'visible', on: !document.hidden });
      if (!document.hidden) syncSlotMeter();
    });
    document.addEventListener('qtn:quorum', (event) => send({ type: 'quorum', state: event.detail.state }));
    document.addEventListener('qtn:ratchet', (event) => send({
      type: 'ratchet',
      locked: event.detail.locked,
      mode: event.detail.mode,
      box: docRect(document.querySelector('.ratchet-box')),
      es: docRect(document.getElementById('ratchet-es')),
    }));
    document.addEventListener('qtn:erot', (event) => send({ type: 'burn', level: burnLevel(event.detail.burn) }));
    document.addEventListener('qtn:revoke', (event) => send({
      type: 'revoke',
      state: event.detail.state,
      box: docRect(document.querySelector('.revoke-box')),
    }));
    if ('ResizeObserver' in window) {
      const ro = new ResizeObserver(layoutSoon);
      ro.observe(document.body);
      const hero = document.getElementById('top');
      if (hero) ro.observe(hero);
    }
    if (document.fonts && document.fonts.ready) document.fonts.ready.then(layoutSoon);
    const state = readQuorum();
    if (state) send({ type: 'quorum', state });
    const burnText = document.getElementById('out-burn')?.textContent || '';
    if (burnText) send({ type: 'burn', level: burnLevel(Number(burnText.replace(/[^0-9]/g, ''))) });
    maybeGenesis();
  }

  const start = () => {
    if (typeof window.requestIdleCallback === 'function') window.requestIdleCallback(boot, { timeout: 1200 });
    else window.setTimeout(boot, 200);
  };
  if (document.readyState === 'complete') start();
  else window.addEventListener('load', start, { once: true });
})();
