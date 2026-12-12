# QuantumTrust Network Landing Page (`apps/web/`)

Zero-dependency bilingual (**English / 简体中文**) static site for `https://quantumtrust.network`, implementing the **HSM Monolith × Quorum `Q`** brand identity (`../../brand/`).

## Layout

```text
apps/web/
├── wrangler.jsonc          # Cloudflare Pages config (`pages_build_output_dir: "./public"`)
├── README.md               # Not uploaded to Pages
└── public/                 # Clean static deploy artifact root
    ├── _headers            # Cloudflare Pages security headers (CSP/HSTS) & cache policy
    ├── index.html
    ├── styles.css
    ├── app.js              # i18n, interactive demos, micro-motion, qtn:* events for the background
    ├── lattice.js          # Living Lattice controller: motion toggle, canvas, worker bootstrap, inputs
    ├── lattice-worker.js   # Living Lattice renderer (OffscreenCanvas worker or main-thread fallback)
    ├── llms.txt                # English protocol & Devnet v0.5.0 summary for AI/LLMs
    ├── llms-zh.txt             # Simplified Chinese protocol summary for AI/LLMs
    └── assets/                 # Self-contained favicons, logo-mark, OG card & HSM plates
```

Keeping static assets under `public/` prevents `wrangler.jsonc` and `README.md` from being published as public URLs.

## Living Lattice Background & Motion

The page background is a document-anchored 28px lattice drawn on a fixed `<canvas>` that follows the brand rule `NO BLUR · NO FLOAT · DISCRETE GRID`: square cells, 4 brightness levels (4×4 Bayer ordered dithering), and a field that moves in discrete ticks (16 design ticks per 2 s slot). One knob, `--motion-tempo` in `styles.css` (default `0.5`, half of the design speed), sets the pace of the CSS micro-motion, the JS micro-motion and the background; the hero plate's 16-segment slot meter always shows the real 2 s slot.

- **Layers**: quantised interference field (superposition = cells flickering at a dither boundary), hero signer pins routing partial signatures along lattice gutters to the 11-of-16 sandbox, a square seal pulse every slot, and a one-row Merkle Mountain Belt with a `SIM` height readout.
- **Section modes** (`data-lattice-mode`): `genesis` (hero), `flow` (packet bursts), `fork` (Track A / Track B), `lock` (Quorum Q mosaic), `burn` (75% embers, 25% recycled), `quiet`.
- **Interaction**: hovering collapses nearby cells into the Quorum Q pattern; clicking empty layout space sends a square measurement pulse; the quorum sandbox, `pq_lock` ratchet and 0-Gas revocation drill drive the background through `qtn:quorum`, `qtn:ratchet` and `qtn:revoke` events. Below 11 online signers the background fails closed (field frozen, no seals).
- **Page linkage**: the E-RoT simulator's annual burn sets the `burn` section's ember density (`qtn:erot`); the header Quorum Q re-assembles on hover/focus and during the once-per-session genesis intro; switching EN / 中文 cross-fades the page in 4 discrete steps via a view transition (instant without View Transitions or under reduced motion).
- **Honesty**: slot numbers use the `clock.rs` formula from a symbolic genesis and are always labelled `SIM`; they are not live chain data.
- **Accessibility & performance**: the header pause/play button (persisted in `localStorage`, WCAG 2.2.2) and `prefers-reduced-motion` both freeze the field to a still frame; the canvas is `aria-hidden`, starts after `load` + idle, pauses in hidden tabs, and steps down quality tiers if frames get slow. Without JavaScript (or if the renderer fails) the original CSS grid remains. No CSP change is needed: the worker is same-origin and nothing uses `data:`/`blob:` URLs or network requests.

## Local Preview

```bash
# Quick stdlib server
python3 -B -m http.server 8080 --directory apps/web/public

# Or Cloudflare Pages emulator (also applies public/_headers)
cd apps/web && npx wrangler pages dev
# Append ?lang=zh or ?lang=en to force language
```

## Deploy to Cloudflare Pages (`quantumtrust.network`)

### Option 1: Git Integration (Recommended)

1. In **Cloudflare Dashboard → Workers & Pages → Create → Pages → Connect to Git**, select `quantumtrust-network/qtn`.
2. Set:
   - **Project name**: `quantumtrust-web` (matches `wrangler.jsonc`)
   - **Production branch**: `main`
   - **Root directory**: `apps/web`
   - **Build command**: *(leave empty)*
   - **Build output directory**: `public`
3. Deploy.

### Option 2: Direct Upload via Wrangler CLI

```bash
cd apps/web
npx wrangler login
npx wrangler pages project create quantumtrust-web --production-branch main
npx wrangler pages deploy
```

### Bind Custom Domain (`quantumtrust.network`)

Cloudflare Pages does **not** accept `routes` / `custom_domain` inside `wrangler.jsonc`. Bind the domain in the dashboard after the first deployment:

1. Open **Workers & Pages → `quantumtrust-web` → Custom domains → Set up a custom domain**.
2. Add `quantumtrust.network` (and optionally `www.quantumtrust.network`, redirected to apex via a Cloudflare Redirect Rule).
3. If the `quantumtrust.network` zone is already on Cloudflare DNS, Cloudflare creates the apex `CNAME` (flattened) and provisions the TLS certificate automatically.

> **DNS `CAA` note for Universal SSL**: Do not publish *only* `0 issue "quantumtrust.network"` on the live `quantumtrust.network` zone until Track A is trusted by public browsers. While Cloudflare Universal SSL serves the site, allow Cloudflare's issuing CAs (e.g. `pki.goog` / `letsencrypt.org`) or let Cloudflare manage automatic `CAA` records when binding the domain.
