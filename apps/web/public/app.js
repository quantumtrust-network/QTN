/* QuantumTrust Network — Static Landing Page Interactions
 * Zero external runtime dependencies. Strictly CSP-compliant (no innerHTML, no inline scripts, connect-src 'none').
 * Implements:
 * - Bilingual EN / ZH-CN i18n switcher (?lang=, localStorage, navigator.language) + dynamic SEO/ARIA/alt sync
 * - Live UTC countdown to Chrome's ECDSA P-256 CA key phase-out (2027-03-15)
 * - Interactive 11-of-16 Quorum Q fault-tolerance sandbox with live plain-language consequence readout
 * - Interactive HTTPS Handshake Packet Race (~20 KB naive post-quantum X.509 chain vs < 1 KB QuantumTrust MTC)
 * - Interactive 4-scenario selector coupled with accessible Dual-Track tabs (focusgroup + hidden="until-found")
 * - Tactile pq_lock one-way upgrade ratchet + 0-Gas empty-wallet emergency revocation drill
 * - Pure-integer BigInt E-RoT burn-and-mint + five-pool simulator with preset detection
 * - RFC 8659 DNS CAA record builder + Invoker Commands copy buttons
 * - Mechanical micro-motion (relay strobes, digit counters, servo presets, ticker digits) and
 *   qtn:* CustomEvents that let lattice.js mirror the demos in the background
 */

(() => {
  'use strict';

  const CANONICAL_QUORUM = [
    1, 1, 1, 0,
    1, 0, 0, 1,
    1, 0, 2, 1,
    0, 1, 1, 2,
  ];
  const HALTED_QUORUM = [
    1, 1, 1, 0,
    1, 0, 0, 1,
    1, 0, 2, 0,
    0, 1, 1, 2,
  ];
  const QUORUM_THRESHOLD = 11;
  const PERPETUAL_TAIL_YEAR_QTN = 3_942_000n; // 0.25 QTN/block * 15,768,000 blocks/yr
  const DAYS_PER_YEAR = 365n;

  const RACE_SCALES = {
    '1k':   { bytes: 429, reduction: '97.9%', fillPct: 29 },
    '1m':   { bytes: 748, reduction: '96.3%', fillPct: 51 },
    '100m': { bytes: 960, reduction: '95.2%', fillPct: 66 },
  };
  const PACKET_SLOTS = 20;
  const LEGACY_PACKETS = 14; // ~20,000 B across ~1,460 B MSS segments (exceeds 10-packet IW10)
  const QTN_PACKETS = 1;     // < 1 KB fits inside 1 single packet

  const I18N = {
    en: {
      pageTitle: 'QuantumTrust Network | Quantum-Safe Certificates & Threshold Identity',
      metaDesc: 'An open-source, quantum-resistant certificate authority and digital identity network: 11-of-16 split ML-DSA-65 root signing, drop-in ACME v2 compatibility, under-1 KB handshake proofs, and free emergency revocations.',
      ogTitle: 'QuantumTrust Network — Trust a quorum, not a key vault.',
      ogDesc: 'Open-source quantum-resistant certificate and identity network. Root signing authority is split across 16 independent nodes (11 required to sign) with under-1 KB proofs and 0-Gas emergency revocations.',
      twitterDesc: 'Trust a quorum, not a key vault. Quantum-safe HTTPS certificates & AI identity with 11-of-16 threshold signing, under-1 KB handshake proofs, and standard ACME v2.',
      skip: 'Skip to content',

      'aria.home': 'QuantumTrust Network Home',
      'aria.primaryNav': 'Primary',
      'aria.lang': 'Language',
      'aria.quorumPlate': 'Interactive 11-of-16 Root Quorum sandbox',
      'aria.quorumGrid': '16 independent root signer shares',
      'aria.raceScale': 'Active certificates on network',
      'aria.scenarios': 'Application scenarios',
      'aria.trackTabs': 'Trust root tracks',
      'aria.smtChart': 'CompressedSmtProof byte sizes from 158 bytes at 2-3 certificates to 960 bytes at 100 million certificates',
      'aria.presets': 'Simulation presets',
      'aria.poolBar': 'Five-pool allocation: 35% Validators, 40% L2 Signers, 15% Archive Mirrors, 7% Treasury, 3% Insurance',
      'aria.qsTabs': 'Quickstart commands',
      'alt.vaultPlate': 'Dual-track anodized titanium manifold branching from a single gold root apex into silver Track A and gold Track B channels',
      'alt.hsmPlate': 'Anodized basalt hardware security module faceplate housing 11 populated contact pads and 5 empty cavities forming the Quorum Q',

      'nav.why': 'Why QTN',
      'nav.scenarios': 'Use Cases',
      'nav.security': 'Safety',
      'nav.econ': 'Economics',
      'nav.roadmap': 'Roadmap',
      'nav.menu': 'Menu',
      'nav.close': 'Close',
      'motion.pause': 'Pause background motion',
      'motion.play': 'Play background motion',
      'cta.quickstart': 'Quick Start',
      'cta.why': 'See How It Works',
      'cta.whitepaper': 'Read the Whitepaper',
      'deadline.days': 'CHROME PHASES OUT P-256 CA KEYS IN {n} DAYS · 2027-03-15',
      'deadline.day': 'CHROME PHASES OUT P-256 CA KEYS IN 1 DAY · 2027-03-15',
      'deadline.past': 'CHROME PHASED OUT NEW P-256 CA KEYS · 2027-03-15',
      'hero.line1': 'Trust a quorum,',
      'hero.line2': 'not a ',
      'hero.accent': 'key vault.',
      'hero.sub': 'An open-source, quantum-resistant certificate authority and digital identity network. Signing power splits 11-of-16 across independent nodes on a public ledger, with drop-in ACME v2, under-1 KB handshake proofs, and 0-Gas emergency revocation.',
      'hero.axis': '16 INDEPENDENT SIGNERS',
      'hero.prompt': 'Fault-tolerance sandbox · click nodes to test',
      'hero.plateDesc': 'Up to 5 of 16 signers can go offline or suffer a breach without leaking the key or halting issuance. Lose a 6th and signing locks shut automatically.',
      'hero.drop': 'Drop 1',
      'hero.halt': '6 offline',
      'hero.reset': 'Reset 11/16',
      'quorum.ok': 'QUORUM {n}/16',
      'quorum.unmet': 'LOCKED {n}/16',
      'quorum.stateOk': 'SIGNING · {n} ONLINE',
      'quorum.stateErr': 'HALTED · NEED {m} MORE',
      'quorum.share': 'Signer ({r},{c})',
      'quorum.plainFull': 'All 16 signers online: no single server holds the master key, and valid certificates issue normally.',
      'quorum.plainOk': '{off} of 16 nodes offline: attackers still hold 0 complete keys, and valid certificates keep issuing normally.',
      'quorum.plainErr': '{off} of 16 nodes offline (below 11/16 quorum): signing locks shut automatically, never downgrading or forging certificates.',
      'spec.org': 'O=QuantumTrust Authority · Devnet Prototype',
      'spec.alg': 'QUANTUM SIGNATURE',
      'spec.eku': 'CERTIFICATE SCOPE',
      'spec.slot': 'BLOCK CONFIRMATION',
      'spec.status': 'LIVE QUORUM STATE',

      'why.title': 'Three flaws in today’s HTTPS certificates, solved at the root.',
      'why.lead': 'Every time you open a website, call an API, or connect an AI assistant, digital certificates verify who is on the other end. Today’s certificate infrastructure faces three structural limits:',
      'why.c1Badge': 'FLAW 01 · QUANTUM COUNTDOWN',
      'why.c1Title': 'Legacy public-key cryptography faces a quantum sunset',
      'why.c1Desc': 'Classical RSA and elliptic-curve (P-256) keys cannot withstand future quantum computers, putting long-lived confidential data and certificate authentication at risk. Chrome stops trusting new P-256 CA key hierarchies starting March 2027.',
      'why.c1SolTag': 'QUANTUMTRUST FIX',
      'why.c1Sol': 'Signs root, intermediate, and leaf certificates with NIST-standardized ML-DSA-65 (FIPS 204) post-quantum lattice cryptography.',
      'why.c2Badge': 'FLAW 02 · SINGLE VAULT RISK',
      'why.c2Title': 'One breached certificate company endangers the whole web',
      'why.c2Desc': 'Traditional certificate authorities store full signing power inside a single organization’s hardware vault. One server intrusion or insider abuse can silently forge valid certificates for any website.',
      'why.c2SolTag': 'QUANTUMTRUST FIX',
      'why.c2Sol': 'Splits the root key 11-of-16 across independent operators and seals every issuance on a public blockchain before trust is granted.',
      'why.c3Badge': 'FLAW 03 · 20× HANDSHAKE BLOAT',
      'why.c3Title': 'Naively swapping in quantum keys slows down connections',
      'why.c3Desc': 'Post-quantum signatures are over 50× larger than legacy ones. Stuffing a classic multi-certificate X.509 chain with them bloats every connection handshake to 15–25 KB, causing extra network round-trips on mobile and global links.',
      'why.c3SolTag': 'QUANTUMTRUST FIX',
      'why.c3Sol': 'Replaces heavy certificate chains with Merkle Tree Certificates (MTC), keeping handshake proofs under 1 KB even at 100 million active certificates.',

      'race.title': 'Interactive comparison: HTTPS handshake payload on the wire',
      'race.sub': 'Select active network scale and simulate how many network packets a connection must transmit before opening.',
      'race.scale1k': '1K certs',
      'race.scale1m': '1M certs',
      'race.scale100m': '100M certs',
      'race.play': '▶ Simulate Handshake',
      'race.replay': '↻ Replay Handshake',
      'race.iw10': 'IW10 (10 pkts)',
      'race.legacyName': 'Traditional Post-Quantum X.509 Chain (Leaf + Intermediate + SCTs)',
      'race.legacyStat': '~20,000 B · ~14 TCP packets',
      'race.legacyWarn': 'Exceeds ~14.6 KB TCP initial window (IW10) · triggers extra round-trip delay',
      'race.qtnName': 'QuantumTrust Merkle Tree Certificate (MTC Inclusion Proof)',
      'race.qtnStat': '{bytes} B · 1 single packet ({pct} smaller)',
      'race.qtnOk': 'Fits inside 1 standard 1,500 B Ethernet frame · zero handshake stall',
      'race.ready': 'Ready to simulate',
      'race.stalled': 'Stalled at TCP window (waiting for RTT 2)…',
      'race.legacyDone': 'Delivered in 2+ round-trips (14 packets)',
      'race.qtnDone': '✓ Verified in 1 packet (instant 1-RTT)',
      'race.srDone': 'Simulation complete: QuantumTrust MTC finished in 1 packet ({bytes} bytes), while traditional post-quantum X.509 required 14 packets and an extra round-trip.',

      'arch.title': 'Usable by apps and AI today. Engineered for browsers tomorrow.',
      'arch.lead': 'Pre-installing a brand-new root certificate inside Chrome, Safari, and Firefox takes multi-year compliance audits. AI agents, encrypted workspaces, and cloud microservices need quantum-safe identity now. Click a scenario below to inspect how both tracks share one ledger:',
      'sc.c1Tag': 'TRACK B · USABLE TODAY',
      'sc.c1Title': 'Tamper-proof ID cards for AI agents',
      'sc.c1Desc': 'Bind each autonomous AI agent to a verified domain or account (PQ-ICCSA). Partner services verify agent permissions offline in microseconds without central OAuth callbacks.',
      'sc.c1Cta': '→ Powered by Track B Sovereign Root',
      'sc.c2Tag': 'TRACK B · USABLE TODAY',
      'sc.c2Title': 'Escrow-free keys for private workspaces (dMsg)',
      'sc.c2Desc': '13 independent nodes blindly derive vault and collaboration keys (PQ-vetKD) for authorized users. No single cloud provider ever sees plaintext keys or can freeze access.',
      'sc.c2Cta': '→ Powered by Track B + PQ-vetKD',
      'sc.c3Tag': 'TRACK B · USABLE TODAY',
      'sc.c3Title': 'Zero-change quantum-safe mTLS for cloud & IoT',
      'sc.c3Desc': 'Point unmodified Certbot, Caddy, or Kubernetes cert-manager clients at QuantumTrust ACME v2 to automate service-to-service mTLS without running an in-house CA.',
      'sc.c3Cta': '→ Powered by Track B + ACME v2',
      'sc.c4Tag': 'TRACK A · BROWSER COMPLIANCE',
      'sc.c4Title': 'Public HTTPS built for browser root programs',
      'sc.c4Desc': 'Governed by the non-profit QuantumTrust Authority with strict 100-day max lifetimes, 8-hour CAA checks, and 7-day MTCs, engineered from Block Zero for Chrome CQRP audits.',
      'sc.c4Cta': '→ Powered by Track A Public WebPKI',
      'arch.caption': 'Left (silver): Track A · Public Browser WebPKI Root. Right (gold): Track B · Sovereign App & AI Root. Shared 43-of-64 finality beneath both.',
      'arch.tabB': 'Track B · Sovereign Root',
      'arch.tabA': 'Track A · Public WebPKI',
      'arch.bSummary': 'Launches first for apps, AI agents, and backend services that verify trust directly against blockchain finality instead of waiting years for browser pre-installation. Embed a tiny offline verifier and check any certificate or identity in under 1 KB.',
      'arch.aSummary': 'Engineered from Certificate One to meet public browser root-store rules: strict server-only certificate scope, 100-day maximum validity, automated renewal windows (RFC 9773 ARI), and independent mirror cosigning, targeting Chrome’s Quantum-resistant Root Program (CQRP), Mozilla, and Apple.',
      'arch.relying': 'WHO USES IT',
      'arch.custody': 'HOW KEYS ARE GUARDED',
      'arch.verify': 'HOW APPS VERIFY',
      'arch.extra': 'BLIND KEY DERIVATION',
      'arch.format': 'CERTIFICATE FORMAT',
      'arch.revocation': 'EMERGENCY REVOCATION',
      'arch.bRelying': 'AI-agent networks (PQ-ICCSA), encrypted private workspaces (dMsg), SPIFFE/mTLS microservices, IoT & Web3 nodes.',
      'arch.bCustody': 'Split ML-DSA-65 thresholds (11-of-16 Root, 9-of-13 Issuing CA) backed by slashable QTN operator collateral.',
      'arch.bVerify': '100% offline light-client check: 43-of-64 block finality signature + sub-1 KB Merkle proof (zero OCSP tracking).',
      'arch.bExtra': 'PQ-vetKD: 9-of-13 nodes verify a tight Plonky3 STARK proof (VetKdCiphertextAir) before releasing transport-blinded key shares.',
      'arch.aRelying': 'Public websites & HTTPS APIs (targeting Chrome CQRP / CCADB inclusion), using unmodified ACME v2 tools.',
      'arch.aCustody': 'Mainnet target: non-profit QuantumTrust Authority cosigning on certified FIPS 140-3 Level 3 HSMs (Devnet v0.5.0 runs in software).',
      'arch.aFormat': 'IETF PLANTS 7-day short-lived Merkle Tree Certificates + ARI, with RFC 9881 ML-DSA-65 X.509 compatibility fallback.',
      'arch.aRevocation': 'Always 0 Gas (prepaid at issuance), with ACME revocations exempt from block rate limits and updating dual CRLs (/pki/crl.pem & /pki/root-crl.pem).',

      'crypto.title': 'Smooth migration, free emergency lock-down, zero backroom issuance.',
      'crypto.lead': 'You don’t need a background in lattice mathematics to benefit from QuantumTrust. Three everyday safety guarantees are enforced directly by code, while every cryptographic parameter stays open below for auditors.',
      'crypto.lockTitle': '1. Smooth upgrade, then lock out downgrades (pq_lock)',
      'crypto.lockDesc': 'Start with an existing Passkey (ES256) or standard ACME client so nothing breaks during migration. Once rotated to post-quantum ML-DSA-65, flip pq_lock to permanently block attackers from tricking your account back into legacy signatures.',
      'crypto.lockPolicy': 'ACCOUNT SECURITY RATCHET',
      'crypto.modeDual': 'TRANSITION MODE',
      'crypto.modeLocked': 'PQ-LOCKED',
      'crypto.btnEs': 'Legacy ES256',
      'crypto.btnMl': 'ML-DSA-65 + pq_lock',
      'crypto.lockIdle': 'Step 1: Click “ML-DSA-65 + pq_lock” to seal quantum-only protection.',
      'crypto.lockEngaged': 'Locked (pq_lock = true)! Now try clicking “Legacy ES256” to test a downgrade attack.',
      'crypto.lockRejected': 'Blocked: legacy ES256 signature permanently rejected across all paths.',
      'crypto.lockReset': 'Reset demo',

      'crypto.revTitle': '2. Key leaked? Revoking it is always free (0 Gas)',
      'crypto.revDesc': 'During a security breach, you should never be forced to buy tokens or top up an account before revoking a stolen certificate. Revocation cost is prepaid at issuance, costs 0 Gas forever, and ACME revocations bypass block rate limits.',
      'crypto.revWallet': 'WALLET BALANCE: 0.00 QTN · 0 GAS',
      'crypto.revActive': 'CERT ACTIVE',
      'crypto.revDoneBadge': 'REVOKED · 0 GAS',
      'crypto.revStep1': '1. 0-Gas revoke request',
      'crypto.revStep2': '2. Exempt from rate limit',
      'crypto.revStep3': '3. Sealed + CRL/ARI pushed',
      'crypto.revBtn': 'Simulate Key Leak (0 Balance)',
      'crypto.revResetBtn': 'Reset drill',
      'crypto.revIdle': 'Ready · works even with empty balance',
      'crypto.revRunning': 'Executing priority 0-Gas revocation…',
      'crypto.revComplete': '✓ Revoked in 1 block (0.00 QTN spent)',

      'crypto.ledgerTitle': '3. Every issuance is sealed on a public ledger before use',
      'crypto.ledgerDesc': 'Today’s Certificate Transparency (CT) logs act like security cameras that only alert you after a fake certificate has already been signed. On QuantumTrust, the blockchain ledger is the single source of truth: no certificate, key rotation, or revocation exists unless it is recorded inside a finalized, publicly replayable block.',
      'crypto.ledgerP1': 'Zero silent backdoors: even the non-profit foundation holds no super-key to alter balances, forge certificates, or undo pq_lock.',
      'crypto.ledgerP2': 'Bit-exact integer consensus: zero floating-point operations across state transitions, ensuring every auditor reproduces the exact same block state root.',

      'crypto.auditTag': 'FOR SECURITY AUDITORS',
      'crypto.auditSummary': 'Inspect lattice parameters, logarithmic proof curve & state commitments',
      'crypto.smtTitle': 'Logarithmic Sparse Merkle Proof Scaling (158 B → 960 B)',
      'crypto.smtDesc': 'A path-compressed 256-level SHA3-256 Sparse Merkle Tree keeps inclusion proofs under 1 KB: 110 B header plus 32 B per non-empty sibling. Expected byte sizes in v0.5.0:',
      'crypto.smtAxis': 'ACTIVE CERTIFICATES (LOG SCALE)',
      'crypto.paramsTitle': 'Auditable Lattice Parameters & Three-Root State Commitments',
      'crypto.paramsDesc': 'Finalized blocks commit three roots (state_root, block_mmb_root, ct_mmb_root) across domain-separated state namespaces. Bit-security figures below are internal core-SVP estimates pending third-party audit:',
      'crypto.p1': '11-of-16 Root & 9-of-13 ICA; f + 1 uniform U[-4, 4] mod-9 sum, 6×6 Pedersen blinding ker(Bᵀ)={0}, w₁-only export.',
      'crypto.p2': 'Two-round noise-flooded finality over 52-bit NTT prime Q_C = 2⁵² − 4095; strict finality / SMT-root domain separation.',
      'crypto.p3': '257-bit ID space; replicas verify tight Plonky3 VetKdCiphertextAir STARK proofs before releasing blinded shares.',
      'crypto.p4': 'Derived from proposer CSPRNG block_entropy (nearly 2× CA/B Forum’s 64-bit floor) + 29B fsynced signer WAL frames.',

      'econ.title': 'Predictable usage costs. Self-sustaining public security.',
      'econ.lead': 'Developers and businesses pay tiny, fixed service credits (Gas), with optional ordinary fiat billing through cloud sponsors, while independent node operators stake QTN as slashable security collateral.',
      'econ.b1Tag': '01 · PREDICTABLE PRICING',
      'econ.b1Title': 'How much does issuing a certificate cost?',
      'econ.b1Desc': 'Operations use fixed capacity units with zero auction bidding wars: 2 Gas for a 7-day short-lived MTC certificate, 5 Gas for a 90-day MTC or AI agent ID, 50 Gas for blind key derivation, and always 0 Gas for revocations.',
      'econ.b2Tag': '02 · NO WALLET FRICTION',
      'econ.b2Title': 'Do teams have to buy or trade crypto tokens?',
      'econ.b2Desc': 'No. Hosting providers and enterprise sponsors convert QTN into non-resellable one-hop Gas credits behind standard ACME External Account Binding (EAB), letting engineering teams pay normal fiat invoices.',
      'econ.b3Tag': '03 · WHY QTN & 75% BURN?',
      'econ.b3Title': 'How does the network stay honest and funded?',
      'econ.b3Desc': 'Validators and signers lock QTN collateral (slashed 50% burn / 50% insurance pool if they misbehave). Every QTN burned to mint Gas permanently removes 75% from supply and recycles 25% over 30 days to reward active nodes.',
      'econ.simHeader': 'INTERACTIVE E-RoT PURE-BME NETWORK SIMULATOR (EXACT INTEGER CONSENSUS MATH)',
      'econ.simTail': '100M Genesis Ref · 3.942M QTN/yr Perpetual Security Tail',
      'econ.slMtc': '7-day MTC certificates / day',
      'econ.costMtc': '2 Gas each · short-lived browser & mTLS certs',
      'econ.slX509': '90-day X.509 certificates / day',
      'econ.costX509': '120 Gas each · legacy-compatible threshold ML-DSA-65',
      'econ.slVetkd': 'PQ-vetKD key derivations / day',
      'econ.costVetkd': '50 Gas each · escrow-free app & AI secret derivation',
      'econ.slRate': 'Assumed mint rate (QTN per 1,000 Gas)',
      'econ.costRate': 'On-chain rate: validator median floor + hourly capacity controller',
      'econ.preEarly': 'Early network',
      'econ.preBal': 'Zero net inflation',
      'econ.preScale': '~50M burned / yr',
      'econ.kpiBurn': 'QTN BURNED / YEAR',
      'econ.kpiDelta': 'NET SUPPLY CHANGE / YEAR',
      'econ.kpiNetBurn': 'PERMANENT NET BURN (75%)',
      'econ.kpiNetSub': 'Wash-trading burns always lose at least 75% of QTN',
      'econ.kpiBudget': 'NODE SECURITY BUDGET / YEAR',
      'econ.poolsTitle': 'FIVE-POOL PROOF-OF-SERVICE REWARD SPLIT',
      'econ.perDay': ' / day',
      'econ.deltaNeg': 'Net deflation · burn outpaces 3.942M tail + 25% recycling',
      'econ.deltaZero': 'Exact equilibrium · 75% net burn = 3.942M perpetual tail',
      'econ.deltaPos': 'Net issuance · 3.942M tail + 25% recycling − burn',
      'econ.recycled': 'Includes {n} recycled QTN',
      'econ.srSummary': 'Annual burn {burn} QTN; net supply change {delta} QTN; security budget {budget} QTN.',
      'econ.zeroGasStrong': 'REVOCATION ALWAYS COSTS 0 GAS',
      'econ.zeroGasText': ' · Prepaid at issuance, with ACME revocations exempt from block rate limits so compromised keys never wait on a balance.',
      'pool.val': 'L1 Validators',
      'pool.sig': 'L2 Signers',
      'pool.arc': 'MTC Archive',
      'pool.tre': 'Treasury',
      'pool.ins': 'Insurance*',
      'econ.insNote': '*Insurance pool balance above 5% of total supply is auto-burned (excluded from EMA recycling).',

      'qs.title': 'Try a local post-quantum CA in 3 minutes.',
      'qs.lead': 'Requires only a standard Rust toolchain. Spin up the single-host Devnet (qtn-core with HTTP/ACME v2 gateway), mint Gas with the zero-dependency CLI (qtn-cli), verify offline Merkle proofs, or preview your domain’s DNS CAA record below.',
      'qs.tabBuild': '1. Build & test',
      'qs.tabNode': '2. Start a node',
      'qs.tabCli': '3. Keys & Gas',
      'qs.tabProof': '4. Verify & E2E',
      'caa.label': 'Domain DNS CAA generator (RFC 8659)',
      'caa.recordLabel': 'CAA record · re-verified within 8 h of ACME finalize',
      'caa.wild': 'Wildcard (issuewild)',
      'caa.hint': 'Migration safety note: keep your existing CA’s CAA record alongside quantumtrust.network while testing. Publishing only quantumtrust.network instructs every other public CA (such as Let’s Encrypt or Google Trust Services) to refuse renewal.',
      'caa.standards': 'IMPLEMENTED STANDARDS',
      'btn.copy': 'Copy',
      'btn.copied': 'Copied',
      'btn.copyFail': 'Copy failed',
      'copy.ctxBuild': ' build and test commands',
      'copy.ctxNode': ' node start commands',
      'copy.ctxCli': ' CLI keygen and Gas commands',
      'copy.ctxProof': ' proof verification and E2E commands',
      'copy.ctxCaa': ' DNS CAA record',

      'road.title': 'What runs today in v0.5.0 vs. what is required before Mainnet.',
      'road.lead': 'Security infrastructure cannot afford hype or blurred claims. Version v0.5.0 is an open-source multi-host testnet candidate: ready for developer integration and protocol testing, not yet audited for production secrets or real funds.',
      'road.shippedTag': 'SHIPPED & VERIFIABLE TODAY · v0.5.0',
      'road.gatesTag': 'MANDATORY GATES BEFORE MAINNET',
      'road.s1t': 'Drop-in ACME v2 & WebPKI certificate lifecycle',
      'road.s1d': 'Full HTTP/ACME v2 gateway supporting ML-DSA-65 and ES256 accounts, SSRF-guarded HTTP-01, DNS-01 wildcards, keyChange + pq_lock, 8h CAA checks, dynamic ARI, and dual Root/ICA CRLs.',
      'road.s2t': 'Replayable three-root ledger & light-client proofs',
      'road.s2d': 'Every mutation settles in a finalized block as a signed COSE_Sign1 tx or typed SystemOp, committing (state_root, block_mmb_root, ct_mmb_root) with sub-1 KB inclusion & exclusion proofs.',
      'road.s3t': 'RFC-002 four-pillar QtnStorageEngine & 29B signer WAL',
      'road.s3d': 'QMDB Current grafted over MMB, zstd dual-indexed BlockArchive, BackwardFold BlockMmb & CtMmb, encrypted ping-pong Metadata vault, and 29-byte fsynced nonce tombstones tested under torn-write faults.',
      'road.s4t': 'Release test suite, OpenSSL 4.1+ check & live E2E',
      'road.s4d': 'Verified across the full workspace release test suite, an independent OpenSSL 4.1+ X.509v3/CRL verifier, and a live ACME v2 + cold-restart + CLI verification suite.',
      'road.s5t': 'RFC-001 multi-host BFT stack & Profile P2 dealerless MPC',
      'road.s5d': 'Standalone qtn-validator / qtn-signer / qtn-gateway over PQ-hybrid X25519 + ML-KEM-768 + ML-DSA-65 P2P, pure-Rust Profile P2 dealerless DKG & private rejection, plus a 64 L1 + 13 L2 chaos simulator.',
      'road.s6t': 'Plonky3 STARK circuits & reproducible security audit scripts',
      'road.s6d': 'ReshareDealAir, ReshareAccAir, SignDisputeAir, tight VetKdCiphertextAir, and 43-of-64 FinalityAggregateAir circuits, backed by verify_lattice_security.py.',
      'road.g1t': 'External audits on multi-host BFT & cross-cloud validator fleets',
      'road.g1d': 'Single-host qtn-core runs consensus in-process, and the multi-host Commonware Simplex stack (qtn-node) awaits independent third-party safety/liveness and cryptographic audits across multi-cloud operators.',
      'road.g2t': 'Third-party audit of dealerless MPC & MP12 PQ-vetKD',
      'road.g2d': 'Single-host qtn-core uses an in-process trusted dealer; Profile P2 dealerless MPC (qtn-mpc) and next-phase MP12 trapdoor PQ-vetKD require formal malicious-secure audit sign-off before mainnet key ceremonies.',
      'road.g3t': 'Multi-vantage domain validation (CA/B Forum MPIC)',
      'road.g3d': 'Devnet HTTP-01, DNS-01, and CAA checks query from one network location. Mainnet issuance must corroborate domain control across multiple independent autonomous systems (Multi-ASN MPIC).',
      'road.g4t': 'Certified FIPS 140-3 Level 3 HSMs & browser root audits',
      'road.g4d': 'Track A currently runs in software; public browser inclusion requires witnessed FIPS 140-3 Level 3 HSM ceremonies under QuantumTrust Authority, dense IETF PLANTS MTC encoding, and annual WebTrust/ETSI audits.',
      'road.noticeTitle': 'DEVNET PROTOTYPE BOUNDARY',
      'road.noticeBody': 'Use v0.5.0 for integration testing, cryptographic review, and local ACME/MPC experiments. Do not deploy with production TLS secrets or real funds until external audits and HSM ceremonies are published.',

      'foot.github': 'GitHub',
      'foot.whitepaper': 'Whitepaper',
      'foot.blueprint': 'Blueprint',
      'foot.gov': 'Governance',
      'foot.guide': 'User Guide',
      'foot.api': 'API Reference',
      'foot.acct': 'AccountId Spec',
      'foot.brand': 'Brand Kit',
    },

    zh: {
      pageTitle: 'QuantumTrust Network | 开源抗量子证书与门限数字身份网络',
      metaDesc: '面向网站、应用与 AI 助手的开源抗量子证书颁发机构与数字身份网络：11-of-16 门限拆分根密钥、零改造兼容标准 ACME v2、不足 1 KB 极速握手证明与永久免费紧急吊销。',
      ogTitle: 'QuantumTrust Network — 信任交给门限，而非单点密钥库。',
      ogDesc: '开源的抗量子 HTTPS 证书与数字身份网络：将签发根密钥拆给 16 个独立节点共管（满 11 方一致方可盖章），握手证明不足 1 KB，紧急挂失永久免费。',
      twitterDesc: '信任交给门限，而非单点密钥库。11-of-16 门限抗量子证书与 AI 身份网络，兼容 Certbot / Caddy，握手证明 < 1 KB。',
      skip: '跳至正文',

      'aria.home': 'QuantumTrust Network 首页',
      'aria.primaryNav': '主导航',
      'aria.lang': '语言切换',
      'aria.quorumPlate': '11-of-16 根密钥门限容错沙盘',
      'aria.quorumGrid': '16 个独立根签名节点分片',
      'aria.raceScale': '全网活跃证书规模',
      'aria.scenarios': '典型应用场景',
      'aria.trackTabs': '双轨信任根',
      'aria.smtChart': '稀疏默克尔证明体积：2-3 张证书为 158 字节，1 亿张证书为 960 字节',
      'aria.presets': '模拟预设情景',
      'aria.poolBar': '五池分配比例：L1 验证节点 35%、L2 门限签名 40%、MTC 归档镜像 15%、合规国库 7%、误签保险 3%',
      'aria.qsTabs': '快速启动命令步骤',
      'alt.vaultPlate': '从金色根顶点分叉为银色 Track A 与金色 Track B 双轨通道的阳极氧化钛金属结构图',
      'alt.hsmPlate': '阳极氧化玄武岩 HSM 面板：11 个激活触点与 5 个空置容错位构成 Quorum Q 门限标志',

      'nav.why': '核心痛点',
      'nav.scenarios': '场景与双轨',
      'nav.security': '安全机制',
      'nav.econ': '费用与经济',
      'nav.roadmap': '现状与路线',
      'nav.menu': '菜单',
      'nav.close': '关闭',
      'motion.pause': '暂停背景动态',
      'motion.play': '播放背景动态',
      'cta.quickstart': '快速体验',
      'cta.why': '3 分钟看懂原理',
      'cta.whitepaper': '阅读白皮书',
      'deadline.days': '距 Chrome 停信新 P-256 根密钥还有 {n} 天 · 2027-03-15',
      'deadline.day': '距 Chrome 停信新 P-256 根密钥还有 1 天 · 2027-03-15',
      'deadline.past': 'Chrome 已停止信任新的 P-256 根密钥 · 自 2027-03-15 起',
      'hero.line1': '信任交给门限，',
      'hero.line2': '而非',
      'hero.accent': '单点密钥库。',
      'hero.sub': '面向网站、应用与 AI 的开源抗量子证书与数字身份网络。签发根密钥由 16 个独立节点共管（满 11 方一致方可盖章）并写入公开账本：零改造兼容 ACME v2，握手证明不足 1 KB，紧急挂失永久免费。',
      'hero.axis': '16 个独立签名节点',
      'hero.prompt': '门限容错沙盘 · 点击节点模拟断网或入侵',
      'hero.plateDesc': '16 个独立签名方中最多允许 5 个掉线或受损，既不泄露总钥匙，也不中断发证；一旦第 6 个离线，系统立即自动锁死停签。',
      'hero.drop': '离线 1 个',
      'hero.halt': '6 个离线',
      'hero.reset': '恢复 11/16',
      'quorum.ok': '门限达成 {n}/16',
      'quorum.unmet': '闭锁停签 {n}/16',
      'quorum.stateOk': '正常签发 · {n} 个在线',
      'quorum.stateErr': '已自动锁死 · 还差 {m} 个',
      'quorum.share': '签名方 ({r},{c})',
      'quorum.plainFull': '全部 16 个节点在线：没有任何单一服务器持有完整私钥，合法证书正常安全签发。',
      'quorum.plainOk': '已有 {off} 个节点断网或受攻击：黑客仍拿到 0 把完整钥匙，合法证书照常不间断签发。',
      'quorum.plainErr': '已有 {off} 个节点离线（不足 11/16 法定人数）：系统自动闭锁停签，宁可暂停发证，也绝不降级或签出假证书。',
      'spec.org': 'O=QuantumTrust Authority · Devnet 原型',
      'spec.alg': '抗量子签名算法',
      'spec.eku': '证书用途隔离',
      'spec.slot': '区块确认速度',
      'spec.status': '当前门限状态',

      'why.title': '今天互联网“安全锁”的三大隐患，一次从根源解决。',
      'why.lead': '每次你打开带小锁头的网页、调用接口或连接 AI 助手，背后都靠数字证书核验对方身份。但现有的证书体系正面临三大现实瓶颈：',
      'why.c1Badge': '隐患 01 · 量子破解倒计时',
      'why.c1Title': '传统公钥密码体系面临量子时代淘汰',
      'why.c1Desc': '现有的 RSA 与椭圆曲线（P-256）密钥无法抵御未来的量子计算，既威胁长期机密数据，也会动摇身份证书防伪。Chrome 已宣布自 2027 年 3 月起停止信任新的 P-256 根证书体系。',
      'why.c1SolTag': 'QUANTUMTRUST 解法',
      'why.c1Sol': '根证书、中间证书与终端证书全链路采用国际标准抗量子格密码算法 ML-DSA-65（NIST FIPS 204）。',
      'why.c2Badge': '隐患 02 · 单点金库失守风险',
      'why.c2Title': '一家证书机构被黑，全网网站跟着遭殃',
      'why.c2Desc': '传统证书机构把完整签发权限集中在自家机房的硬件密钥库里。一旦遭遇入侵、内部越权或暗箱违规签发，就能伪造任意网站的合法证书。',
      'why.c2SolTag': 'QUANTUMTRUST 解法',
      'why.c2Sol': '将根密钥按 11-of-16 拆分给独立机构共管，每张证书必须先写入公开可查的区块链才能生效。',
      'why.c3Badge': '隐患 03 · 握手体积暴涨 20 倍',
      'why.c3Title': '简单替换抗量子证书会明显拖慢网页打开速度',
      'why.c3Desc': '抗量子签名体积是旧算法的 50 倍以上。若沿用传统多级 X.509 证书链，每次建立连接都要传输 15–25 KB 证书数据，撑爆网络首包窗口，导致手机与跨国访问卡顿。',
      'why.c3SolTag': 'QUANTUMTRUST 解法',
      'why.c3Sol': '用默克尔树证书（MTC）取代冗长证书链，即使全网活跃证书达 1 亿张，每次握手证明仍不足 1 KB（约 960 B）。',

      'race.title': '交互实测对比：打开网页时的 HTTPS 证书握手传输量',
      'race.sub': '选择全网活跃证书规模，点击模拟按钮，直观对比建立一次安全连接需要发送多少个网络数据包。',
      'race.scale1k': '1,000 张规模',
      'race.scale1m': '100 万张规模',
      'race.scale100m': '1 亿张规模',
      'race.play': '▶ 模拟网页握手传输',
      'race.replay': '↻ 重新模拟传输',
      'race.iw10': 'IW10 首包上限 (10 包)',
      'race.legacyName': '传统抗量子 X.509 多级证书链（终端证书 + 中间 CA + 透明度时间戳）',
      'race.legacyStat': '~20,000 B · 约需 14 个 TCP 数据包',
      'race.legacyWarn': '超出 ~14.6 KB 网络首包窗口（TCP IW10） · 触发额外往返等待与弱网延迟',
      'race.qtnName': 'QuantumTrust 默克尔树证书（MTC 内联包含证明）',
      'race.qtnStat': '{bytes} B · 仅需 1 个数据包（体积缩减 {pct}）',
      'race.qtnOk': '轻松装入单个 1,500 B 标准以太网帧 · 零首包阻塞秒开',
      'race.ready': '点击上方按钮开始模拟',
      'race.stalled': '超出首包窗口，等待第 2 轮网络往返…',
      'race.legacyDone': '耗费 2 轮以上往返传完（共 14 个包）',
      'race.qtnDone': '✓ 单个数据包瞬间完成验证（零阻塞）',
      'race.srDone': '模拟完成：QuantumTrust MTC 仅需 1 个数据包（{bytes} 字节）即完成验证；传统抗量子 X.509 需 14 个数据包并等待额外一轮往返。',

      'arch.title': '今天就能保护应用与 AI，同步推进主流浏览器入根。',
      'arch.lead': '让一颗全新根证书预装进 Chrome、Safari 与 Firefox 通常需要数年合规审计，但 AI 助手、加密工作台与云服务现在就需要抗量子保护。点击下方具体场景，查看双轨信任根如何同时满足当下与未来：',
      'sc.c1Tag': 'TRACK B · 今日直接可用',
      'sc.c1Title': '跨平台 AI 助手的“防伪数字身份证”',
      'sc.c1Desc': '为每个自主 AI Agent 绑定经核验的域名或账户身份（PQ-ICCSA）。协作方无需联网回调中心化登录服务器，离线微秒级即可验明权限。',
      'sc.c1Cta': '→ 由 Track B 主权原生根驱动',
      'sc.c2Tag': 'TRACK B · 今日直接可用',
      'sc.c2Title': '端到端加密应用（dMsg 端密）无托管密钥',
      'sc.c2Desc': '由 13 个独立节点合力为用户盲化派生保险库与协作密钥（PQ-vetKD），没有任何云厂商能窥探明文密钥或单方面冻结访问。',
      'sc.c2Cta': '→ 由 Track B + PQ-vetKD 驱动',
      'sc.c3Tag': 'TRACK B · 今日直接可用',
      'sc.c3Title': '企业内网与多云服务零改造自动加密',
      'sc.c3Desc': '直接将现有的 Certbot、Caddy 或 Kubernetes cert-manager 指向 QuantumTrust ACME v2，自动续期抗量子 mTLS 证书，省去自建脆弱内网 CA。',
      'sc.c3Cta': '→ 由 Track B + 标准 ACME v2 驱动',
      'sc.c4Tag': 'TRACK A · 浏览器合规轨道',
      'sc.c4Title': '面向主流公共浏览器的网站 HTTPS 证书',
      'sc.c4Desc': '由非营利机构 QuantumTrust Authority 独立治理，从创世块起硬编码执行 <= 100 天有效期、8 小时 CAA 复核与 7 天短期 MTC，对标 Chrome CQRP 准入审计。',
      'sc.c4Cta': '→ 由 Track A 公共 WebPKI 根驱动',
      'arch.caption': '左侧银轨：Track A 公共浏览器 WebPKI 根。右侧金轨：Track B 应用与 AI 主权原生根。底层共享 43-of-64 区块终局。',
      'arch.tabB': 'Track B · 应用与 AI 主权根',
      'arch.tabA': 'Track A · 公共浏览器 WebPKI',
      'arch.bSummary': '率先投产，专为无需苦等浏览器排期的 AI 智能体、隐私应用与后端微服务设计。只需集成轻量离线验证器，即可直接对照链上区块终局核验任何证书与身份（不足 1 KB）。',
      'arch.aSummary': '从第一张证书起即严守浏览器根证书库规范：严格隔离纯服务器认证用途、最长不超过 100 天有效期、动态自动续期指示（RFC 9773 ARI）与独立镜像共签，对标 Chrome 抗量子根计划（CQRP）、Mozilla 与 Apple。',
      'arch.relying': '适用对象',
      'arch.custody': '密钥如何保管',
      'arch.verify': '客户端如何验真',
      'arch.extra': '无托管密钥派生',
      'arch.format': '证书格式兼容',
      'arch.revocation': '紧急挂失吊销',
      'arch.bRelying': 'AI Agent 协作网络 (PQ-ICCSA)、端到端加密私密工作台 (dMsg 端密)、SPIFFE/mTLS 微服务网格、IoT 与 Web3 节点。',
      'arch.bCustody': '门限拆分 ML-DSA-65（根 11-of-16，签发 CA 9-of-13），由可罚没的 QTN 节点押金提供安全担保。',
      'arch.bVerify': '100% 离线轻客户端秒级核验：43-of-64 区块终局签名 + 不足 1 KB 默克尔证明（零 OCSP 联网追踪泄露）。',
      'arch.bExtra': 'PQ-vetKD：9-of-13 节点先独立校验紧致 Plonky3 STARK 零知识证明（VetKdCiphertextAir），再向用户盲化释放密钥分片。',
      'arch.aRelying': '公网 HTTPS 网站与 API 服务端（目标申请进入 Chrome CQRP / CCADB），直接兼容未修改的 ACME v2 工具。',
      'arch.aCustody': '主网目标：由非营利机构 QuantumTrust Authority 在认证 FIPS 140-3 Level 3 HSM 上执行硬件共签（Devnet v0.5.0 为软件原型）。',
      'arch.aFormat': '遵循 IETF PLANTS 的 7 天短期默克尔树证书 + 动态 ARI，并提供 RFC 9881 ML-DSA-65 标准 X.509 兼容回退。',
      'arch.aRevocation': '永久 0 Gas 免费（发证时已预付），ACME 吊销豁免出块限流，并实时更新双层吊销列表（/pki/crl.pem 与 /pki/root-crl.pem）。',

      'crypto.title': '平滑升级不掉线、紧急挂失永远免费、杜绝暗箱发假证。',
      'crypto.lead': '无需读懂复杂的格密码数学公式，也能直接获得三项实打实的协议级保护；所有底层密码学参数与状态树承诺均在下方折叠面板公开备查。',
      'crypto.lockTitle': '1. 先平滑接入，再一键反锁旧算法后门（pq_lock）',
      'crypto.lockDesc': '迁移初期可先用现有的通行密钥（ES256 Passkey）或常规 ACME 客户端无缝接入；升级至抗量子 ML-DSA-65 后开启 pq_lock 单向锁，永久封死黑客诱导退回旧算法的降级攻击。',
      'crypto.lockPolicy': '账户防降级单向棘轮',
      'crypto.modeDual': '平滑过渡兼容态',
      'crypto.modeLocked': '已永久锁定抗量子',
      'crypto.btnEs': '传统 ES256 签名',
      'crypto.btnMl': 'ML-DSA-65 + 开启 pq_lock',
      'crypto.lockIdle': '第 1 步：点击「ML-DSA-65 + 开启 pq_lock」锁定纯抗量子保护。',
      'crypto.lockEngaged': '已锁定 (pq_lock = true)！现在试着点击左侧「传统 ES256 签名」模拟降级攻击。',
      'crypto.lockRejected': '拦截成功：所有状态变更路径已永久拒绝传统 ES256 签名。',
      'crypto.lockReset': '重置演示',

      'crypto.revTitle': '2. 私钥意外泄露？紧急挂失永远免费（0 Gas）',
      'crypto.revDesc': '遭遇黑客入侵时，安全基础设施绝不该要求受害者“先买币充值才能挂失受损证书”。吊销成本在发证时已预付，紧急吊销永久 0 Gas，ACME 吊销走免排队绿色通道。',
      'crypto.revWallet': '当前账户余额：0.00 QTN · 0 GAS',
      'crypto.revActive': '证书生效中',
      'crypto.revDoneBadge': '已免费吊销 · 0 GAS',
      'crypto.revStep1': '1. 发起 0 Gas 吊销',
      'crypto.revStep2': '2. 豁免拥堵限流',
      'crypto.revStep3': '3. 入块并推送 CRL/ARI',
      'crypto.revBtn': '模拟零余额紧急挂失',
      'crypto.revResetBtn': '重置演练',
      'crypto.revIdle': '就绪 · 即使账户分文没有也能立即吊销',
      'crypto.revRunning': '正在通过优先通道执行 0 Gas 紧急吊销…',
      'crypto.revComplete': '✓ 已在单区块内完成吊销（消耗 0.00 QTN）',

      'crypto.ledgerTitle': '3. 每张证书必须先上公开账本，绝无“暗箱偷偷发证”',
      'crypto.ledgerDesc': '传统的证书透明度（CT）日志就像“事后监控录像”，只能在假证书签出后报警。而在 QuantumTrust 上，公开区块链就是唯一事实来源：任何证书签发、密钥轮换或挂失，都必须封入可逐块重放核验的终局区块后才真正生效。',
      'crypto.ledgerP1': '零超级管理后门：即便是非营利基金会也没有任何“超级私钥”能篡改账本、私签证书或解开用户的 pq_lock。',
      'crypto.ledgerP2': '全链路纯整数确定性运算：共识状态机零浮点数计算，任何外部审计节点重放历史区块都能复现分毫不差的区块状态根。',

      'crypto.auditTag': '面向安全审计与架构师',
      'crypto.auditSummary': '展开底层格密码参数、稀疏默克尔证明对数曲线与三根状态承诺规格',
      'crypto.smtTitle': '稀疏默克尔证明体积对数增长曲线（158 B → 960 B）',
      'crypto.smtDesc': '路径压缩 256 层 SHA3-256 稀疏默克尔树将包含证明严格控制在 1 KB 以内：110 B 固定头 + 每个非空兄弟节点 32 B。v0.5.0 预期体积：',
      'crypto.smtAxis': '全网同时活跃证书规模（对数刻度）',
      'crypto.paramsTitle': '公开可审计格密码参数与三根状态承诺',
      'crypto.paramsDesc': '每个终局区块提交覆盖域隔离命名空间的三根承诺 (state_root, block_mmb_root, ct_mmb_root)。以下比特安全度为内部 core-SVP 估算值，待第三方审计：',
      'crypto.p1': '根 11-of-16 / 签发 CA 9-of-13；f + 1 均匀 U[-4, 4] 模 9 求和，6×6 满秩 Pedersen 盲化 ker(Bᵀ)={0}，仅导出截断值 w₁。',
      'crypto.p2': '基于 52-bit NTT 素数 Q_C = 2⁵² − 4095 的两轮噪声淹没快速终局；区块终局与 SMT 根签名严格域分离。',
      'crypto.p3': '257-bit 身份空间；每个副本在释放盲化分片前强制校验紧致 Plonky3 VetKdCiphertextAir STARK 证明。',
      'crypto.p4': '序列号取自出块 CSPRNG block_entropy（接近 CA/B Forum 64-bit 下限两倍），配合 29B 定长 fsync 签名墓碑日志。',

      'econ.title': '用户按需低成本使用，节点押金守护公共安全。',
      'econ.lead': '开发者与企业只需支付极低且固定的服务积分（Gas），支持通过云服务商走常规法币账单代付；底层独立节点则质押 QTN 押金提供安全担保，作恶即被罚没。',
      'econ.b1Tag': '01 · 费用低廉且可预期',
      'econ.b1Title': '签发一张证书或派生密钥要花多少钱？',
      'econ.b1Desc': '所有操作按固定资源消耗计价，绝无链上拥堵竞价：7 天短期 MTC 证书仅需 2 Gas，90 天证书或 AI 身份仅需 5 Gas，无托管密钥派生 50 Gas，紧急吊销永远 0 Gas。',
      'econ.b2Tag': '02 · 企业无需自己炒币管钱包',
      'econ.b2Title': '公司接入必须自己购买和管理加密货币吗？',
      'econ.b2Desc': '不需要。云厂商与企业代付商可在后台将 QTN 销毁兑换为不可二次倒卖的“单跳 Gas 积分”，研发团队通过标准 ACME EAB 绑定即可按普通法币账单无感续期。',
      'econ.b3Tag': '03 · 押金防作恶与 75% 永久销毁',
      'econ.b3Title': '网络靠什么惩罚作恶并长期自我维持？',
      'econ.b3Desc': '验证与签名节点必须锁定 QTN 押金（违规双签或造假直接罚没：50% 销毁 + 50% 注入误签保险池）。每次铸造 Gas 销毁的 QTN 中 75% 永久通缩，25% 在 30 天内平滑奖励在线节点。',
      'econ.simHeader': '交互式 E-RoT 纯销毁铸造（PURE-BME）网络经济模拟器（共识级精确整数算术）',
      'econ.simTail': '1 亿枚创世参考量 · 每年 394.2 万 QTN 永续安全保底排放',
      'econ.slMtc': '每日 7 天期 MTC 短期证书量',
      'econ.costMtc': '每张 2 Gas · 适合高频自动续期网站与微服务',
      'econ.slX509': '每日 90 天期传统兼容 X.509 证书量',
      'econ.costX509': '每张 120 Gas · 传统设备兼容门限 ML-DSA-65 证书',
      'econ.slVetkd': '每日 PQ-vetKD 无托管密钥派生次数',
      'econ.costVetkd': '每次 50 Gas · 隐私应用与 AI 机密密钥盲化派生',
      'econ.slRate': '假设铸造汇率（每 1,000 Gas 需销毁 QTN）',
      'econ.costRate': '链上自动定价：验证者中位数保底价 + 每小时产能供需调节',
      'econ.preEarly': '早期冷启动',
      'econ.preBal': '零净通胀均衡点',
      'econ.preScale': '年销毁约 5,000 万',
      'econ.kpiBurn': '年销毁 QTN 总量',
      'econ.kpiDelta': '年净流通供应量变化',
      'econ.kpiNetBurn': '永久净退出流通 (75%)',
      'econ.kpiNetSub': '任何自买自卖刷量行为必定净亏至少 75% QTN',
      'econ.kpiBudget': '全年节点安全激励预算',
      'econ.poolsTitle': '五池按劳服务（PROOF-OF-SERVICE）激励分配比例',
      'econ.perDay': ' / 日',
      'econ.deltaNeg': '净通缩 · 销毁量超过 3.942M 保底排放 + 25% 回流',
      'econ.deltaZero': '精确零通胀均衡 · 75% 永久净销毁恰好抵消保底排放',
      'econ.deltaPos': '净增发补安全预算 · 保底排放 + 25% 回流 − 总销毁',
      'econ.recycled': '含 25% 销毁回流 {n} QTN',
      'econ.srSummary': '年销毁 {burn} QTN，年净供应变化 {delta} QTN，节点安全预算 {budget} QTN。',
      'econ.zeroGasStrong': '紧急吊销永远 0 GAS',
      'econ.zeroGasText': ' · 签发时已预付，ACME 吊销豁免出块限速，私钥泄露应急止损绝不因余额受阻。',
      'pool.val': 'L1 验证节点',
      'pool.sig': 'L2 门限签名',
      'pool.arc': 'MTC 归档镜像',
      'pool.tre': '合规审计国库',
      'pool.ins': '误签赔付保险*',
      'econ.insNote': '*保险池超出当前总流通量 5% 上限的溢出部分自动永久销毁（且不计入回流）。',

      'qs.title': '3 分钟在本地跑通抗量子门限 CA。',
      'qs.lead': '仅需标准 Rust 编译环境。一键启动单机持久化测试网（qtn-core 与 HTTP/ACME v2 网关），用零依赖命令行（qtn-cli）体验后量子开户、铸造 Gas 与离线证明核验，或在下方生成域名 DNS CAA 授权记录。',
      'qs.tabBuild': '1. 编译与测试',
      'qs.tabNode': '2. 启动测试节点',
      'qs.tabCli': '3. 开户与铸造 Gas',
      'qs.tabProof': '4. 离线验签与实测',
      'caa.label': '域名 DNS CAA 授权记录生成器 (RFC 8659)',
      'caa.recordLabel': 'CAA 资源记录 · ACME 签发完成前 8 小时内强制复核',
      'caa.wild': '通配符域名 (issuewild)',
      'caa.hint': '上线迁移安全提示：测试与迁移期间请将本记录与现有 CA（如 Let’s Encrypt）的 CAA 记录并存发布。若域名仅保留 quantumtrust.network 一条记录，其他公共 CA 将按规范拒绝续期。',
      'caa.standards': '已实现的国际密码与 PKI 标准',
      'btn.copy': '复制',
      'btn.copied': '已复制',
      'btn.copyFail': '复制失败',
      'copy.ctxBuild': ' 编译与测试命令',
      'copy.ctxNode': ' 节点启动命令',
      'copy.ctxCli': ' 命令行开户与铸造 Gas 命令',
      'copy.ctxProof': ' 离线验签与端到端测试命令',
      'copy.ctxCaa': ' DNS CAA 记录',

      'road.title': 'v0.5.0 今天已跑通的能力 vs. 主网上线硬性门槛。',
      'road.lead': '公共安全基础设施容不得夸大宣传。v0.5.0 是完全开源的多主机测试网候选版：可供开发者联调与协议验证，但在完成独立密码学审计前请勿用于生产环境或托管真实资产。',
      'road.shippedTag': '今天已开源可验证 · DEVNET v0.5.0',
      'road.gatesTag': '主网上线前必须跨越的门槛',
      'road.s1t': '开箱即用的 ACME v2 与 WebPKI 签发闭环',
      'road.s1d': '完整交付 HTTP/ACME v2 网关，支持 ML-DSA-65 与 ES256 账户、防内网穿透 HTTP-01、DNS-01 泛域名、keyChange + pq_lock、8 小时 CAA 复核、动态 ARI 与双层 CRL。',
      'road.s2t': '可逐块重放的三根账本与轻客户端证明',
      'road.s2d': '所有状态变更均以 COSE_Sign1 签名交易或强类型 SystemOp 封入终局区块，提交 (state_root, block_mmb_root, ct_mmb_root) 三根承诺及不足 1 KB 的包含/排除证明。',
      'road.s3t': 'RFC-002 四支柱 QtnStorageEngine 与 29B 签名墓碑 WAL',
      'road.s3d': '落地基于 MMB 的 QMDB Current 状态库、zstd 双索引 BlockArchive、BackwardFold 透明日志树、加密双缓冲密钥库及经断电撕裂写入测试的 29 字节 fsync Nonce 墓碑。',
      'road.s4t': '全量发布测试、OpenSSL 4.1+ 独立核验与实机 E2E',
      'road.s4d': '通过完整工作区发布测试套件、外部 OpenSSL 4.1+ 标准 X.509v3/CRL 独立验签脚本，以及含进程冷重启恢复的实机 ACME v2 端到端套件。',
      'road.s5t': 'RFC-001 多机 BFT 共识栈与 Profile P2 无发牌方 MPC',
      'road.s5d': '独立 qtn-validator / qtn-signer / qtn-gateway 三进程架构、X25519 + ML-KEM-768 + ML-DSA-65 混合抗量子 P2P、纯 Rust 无发牌方 DKG / 私有拒绝判定及 64+13 拜占庭混沌仿真器。',
      'road.s6t': 'Plonky3 STARK 零知识电路与可复现安全审计脚本',
      'road.s6d': '交付委员会轮换追责、争议举证、紧致 VetKdCiphertextAir 与 43-of-64 终局聚合 STARK 电路，配套 verify_lattice_security.py 一键复核脚本。',
      'road.g1t': '多机 BFT 共识栈外部审计与跨云独立验证者集群',
      'road.g1d': '单机版 qtn-core 在进程内运行共识；多机版 Commonware Simplex 协议栈（qtn-node）上线主网前须部署至跨云独立运营商，并完成第三方安全性与活性审计。',
      'road.g2t': '无发牌方 MPC 与下一代 MP12 PQ-vetKD 独立密码学审计',
      'road.g2d': '单机版 qtn-core 采用进程内可信发牌方原型；多机 Profile P2 无发牌方 MPC（qtn-mpc）及后续 MP12 格陷门 PQ-vetKD 须通过独立密码学审计签署方可举行主网创世仪式。',
      'road.g3t': '跨网络多视角域名控制权交叉核验（CA/B Forum MPIC）',
      'road.g3d': '当前测试网从单一网络出口查询 HTTP-01、DNS-01 与 CAA。主网合规签发必须跨多个独立自治系统（Multi-ASN）执行多点交叉核验以防御局部路由劫持。',
      'road.g4t': '认证 FIPS 140-3 Level 3 硬件 HSM 仪式与浏览器根库审计',
      'road.g4d': 'Track A 当前运行于软件环境；正式申请主流浏览器入根前，须在非营利基金会名下完成见证审计的 FIPS 140-3 L3 HSM 硬件共签仪式、稠密 PLANTS MTC 存储与年度 WebTrust/ETSI 审计。',
      'road.noticeTitle': '测试网原型安全边界',
      'road.noticeBody': 'v0.5.0 适用于开发者联调、密码学复核与本地 ACME / MPC 实验。在外部审计报告与认证 HSM 仪式公开之前，请勿用于生产 TLS 私钥或托管真实资金。',

      'foot.github': 'GitHub 仓库',
      'foot.whitepaper': '白皮书',
      'foot.blueprint': '协议蓝图',
      'foot.gov': '治理与权责',
      'foot.guide': '用户指南',
      'foot.api': 'API 参考',
      'foot.acct': 'AccountId 规范',
      'foot.brand': '品牌资产',
    },
  };

  let currentLang = detectInitialLang();
  let quorumState = [...CANONICAL_QUORUM];
  let pqLocked = false;
  let ratchetMode = 'idle'; // 'idle' | 'engaged' | 'rejected'
  let currentRaceScale = '100m';
  let raceState = 'idle'; // 'idle' | 'qtn-done' | 'stalled' | 'done'
  let raceTimers = [];
  let revokeState = 'idle'; // 'idle' | 'running' | 'done'
  let revokeTimers = [];
  let lastAnnouncedCopyMsg = '';
  let countdownPlayed = false;
  let countdownTimer = 0;
  let lastQuorumValid = null;
  let lastQuorumBridge = null;
  let servoRaf = 0;
  const copyTimers = new WeakMap();
  const scrambleTimers = new WeakMap();
  const tickTimers = new WeakMap();

  function prefersReducedMotion() {
    return window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  }

  function motionOK() {
    const dm = document.documentElement.dataset.motion;
    if (dm === 'off') return false;
    if (dm === 'on') return true;
    try {
      const saved = window.localStorage.getItem('qtn_motion');
      if (saved === 'off') return false;
      if (saved === 'on') return true;
    } catch {
      // ignore storage failures
    }
    return !prefersReducedMotion();
  }

  /* Background linkage: lattice.js listens for qtn:* events; the page works without it. */
  function emit(name, detail) {
    document.dispatchEvent(new CustomEvent(`qtn:${name}`, { detail }));
  }

  /* Strobe: crisp one-shot relay flash on state transition. */
  function relay(el) {
    if (!el || !motionOK() || typeof el.animate !== 'function') return;
    el.animate(
      [
        { opacity: 0.45, transform: 'scale(1.04)' },
        { opacity: 1, transform: 'scale(1)' },
      ],
      { duration: 160, easing: 'cubic-bezier(0.2, 0.9, 0.1, 1)' }
    );
  }

  /* Count: digits settle briskly like a mechanical counter, then the final text is restored. */
  function cancelScramble(el, restoreText) {
    if (!el) return;
    const pending = scrambleTimers.get(el);
    if (pending) {
      window.clearTimeout(pending);
      scrambleTimers.delete(el);
    }
    if (restoreText !== undefined) el.textContent = restoreText;
  }

  function scrambleDigits(el, finalText, steps = 6, interval = 32) {
    if (!el) return;
    cancelScramble(el);
    if (!motionOK()) {
      el.textContent = finalText;
      return;
    }
    let frame = 0;
    const step = () => {
      frame += 1;
      if (frame >= steps) {
        scrambleTimers.delete(el);
        el.textContent = finalText;
        return;
      }
      el.textContent = finalText.replace(/\d/g, () => String(Math.floor(Math.random() * 10)));
      scrambleTimers.set(el, window.setTimeout(step, interval));
    };
    step();
  }

  /* Ticker: wrap digits that changed (right-aligned) so they flash once, then restore plain text. */
  function setTicking(el, text) {
    if (!el) return;
    const pending = tickTimers.get(el);
    if (pending) {
      window.clearTimeout(pending);
      tickTimers.delete(el);
    }
    const prev = el.textContent;
    if (prev === text) return;
    if (!prev || !motionOK()) {
      el.textContent = text;
      return;
    }
    const offset = text.length - prev.length;
    const nodes = [];
    for (let i = 0; i < text.length; i += 1) {
      const ch = text[i];
      if (/\d/.test(ch) && ch !== prev[i - offset]) {
        const span = document.createElement('span');
        span.className = 'kpi-tick';
        span.textContent = ch;
        nodes.push(span);
      } else {
        nodes.push(ch);
      }
    }
    el.replaceChildren(...nodes);
    tickTimers.set(
      el,
      window.setTimeout(() => {
        tickTimers.delete(el);
        if (el.textContent === text) el.textContent = text;
      }, 260)
    );
  }

  function detectInitialLang() {
    const param = new URLSearchParams(window.location.search).get('lang');
    if (param === 'zh' || param === 'en') return param;
    try {
      const saved = window.localStorage.getItem('qtn_lang');
      if (saved === 'zh' || saved === 'en') return saved;
    } catch {
      // ignore storage failure in private browsing
    }
    return (navigator.language || '').toLowerCase().startsWith('zh') ? 'zh' : 'en';
  }

  function t(key) {
    return (I18N[currentLang] && I18N[currentLang][key]) || I18N.en[key] || key;
  }

  function fmt(key, vars = {}) {
    return t(key).replace(/\{(\w+)\}/g, (match, name) => (name in vars ? String(vars[name]) : match));
  }

  function formatInt(n) {
    return n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ',');
  }

  function formatCompactQtn(n) {
    const abs = n < 0n ? -n : n;
    const sign = n < 0n ? '-' : '';
    if (abs >= 1_000_000n) {
      const whole = abs / 1_000_000n;
      const hundredths = ((abs % 1_000_000n) * 100n + 500_000n) / 1_000_000n;
      if (hundredths === 100n) return `${sign}${whole + 1n}.00M QTN`;
      return `${sign}${whole}.${hundredths.toString().padStart(2, '0')}M QTN`;
    }
    if (abs >= 1_000n) {
      const whole = abs / 1_000n;
      const tenths = ((abs % 1_000n) * 10n + 500n) / 1_000n;
      if (tenths === 10n) return `${sign}${whole + 1n}.0K QTN`;
      return `${sign}${whole}.${tenths}K QTN`;
    }
    return `${sign}${abs} QTN`;
  }

  /* 1. Countdown to Chrome's ECDSA P-256 CA key phase-out (2027-03-15 UTC) */
  function renderCountdown() {
    const el = document.getElementById('deadline-text');
    if (!el) return;
    if (countdownTimer) {
      window.clearTimeout(countdownTimer);
      countdownTimer = 0;
    }
    const now = new Date();
    const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    const targetUtc = Date.UTC(2027, 2, 15);
    const days = Math.ceil((targetUtc - todayUtc) / 86_400_000);
    if (days > 1 && !countdownPlayed && motionOK()) {
      countdownPlayed = true;
      const width = String(days).length;
      let frame = 0;
      const step = () => {
        frame += 1;
        if (frame >= 8) {
          countdownTimer = 0;
          el.textContent = fmt('deadline.days', { n: days });
          return;
        }
        const n = String(Math.floor(Math.random() * 10 ** width)).padStart(width, '0');
        el.textContent = fmt('deadline.days', { n });
        countdownTimer = window.setTimeout(step, 30);
      };
      step();
      return;
    }
    if (days > 1) el.textContent = fmt('deadline.days', { n: days });
    else if (days === 1) el.textContent = t('deadline.day');
    else el.textContent = t('deadline.past');
  }

  /* 2. Hero headline (two-line structure with gold accent) */
  function renderHeroTitle() {
    const h1 = document.getElementById('hero-title');
    if (!h1) return;
    const span = document.createElement('span');
    span.className = 'accent-word';
    span.textContent = t('hero.accent');
    h1.replaceChildren(t('hero.line1'), document.createElement('br'), t('hero.line2'), span);
  }

  /* 3. Zero-Gas revocation banner (preserves <strong> tag safely) */
  function renderZeroGasBanner() {
    const el = document.querySelector('[data-i18n="econ.zeroGas"]');
    if (!el) return;
    const strong = document.createElement('strong');
    strong.textContent = t('econ.zeroGasStrong');
    el.replaceChildren(strong, t('econ.zeroGasText'));
  }

  /* 4. Update external doc links for bilingual versions */
  function updateDocLinks() {
    const suffix = currentLang === 'zh' ? '.zh-CN.md' : '.md';
    const repoLink = document.querySelector('[data-i18n="foot.github"]');
    const docsBase = repoLink ? `${repoLink.getAttribute('href')}/blob/main/docs` : '';
    if (!docsBase) return;
    const bilingualDocs = [
      ['[data-i18n="cta.whitepaper"]', 'whitepaper'],
      ['[data-i18n="foot.whitepaper"]', 'whitepaper'],
      ['[data-i18n="foot.blueprint"]', 'blueprint'],
      ['[data-i18n="foot.gov"]', 'governance-and-roles'],
      ['[data-i18n="foot.guide"]', 'user-guide'],
      ['[data-i18n="foot.acct"]', 'account-id-design'],
    ];
    bilingualDocs.forEach(([sel, slug]) => {
      const node = document.querySelector(sel);
      if (node) node.href = `${docsBase}/${slug}${suffix}`;
    });
    const api = document.querySelector('[data-i18n="foot.api"]');
    if (api) api.href = `${docsBase}/api-reference.md`;
  }

  /* 5. Interactive 11-of-16 Quorum Q Sandbox */
  function initQuorum() {
    const grid = document.getElementById('quorum-grid');
    if (!grid) return;

    for (let i = 0; i < 16; i += 1) {
      const r = Math.floor(i / 4) + 1;
      const c = (i % 4) + 1;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'share-btn';
      btn.dataset.index = String(i);
      if (i === 10 || i === 15) btn.dataset.tail = 'true';
      btn.setAttribute('aria-label', fmt('quorum.share', { r, c }));
      btn.addEventListener('click', () => {
        quorumState[i] = quorumState[i] > 0 ? 0 : (i === 10 || i === 15 ? 2 : 1);
        renderQuorum();
      });
      grid.append(btn);
    }

    document.getElementById('quorum-reset')?.addEventListener('click', () => {
      quorumState = [...CANONICAL_QUORUM];
      renderQuorum();
    });

    document.getElementById('quorum-fault')?.addEventListener('click', (event) => {
      if (event.currentTarget.getAttribute('aria-disabled') === 'true') return;
      const activeIdx = quorumState.findIndex((v) => v > 0);
      if (activeIdx !== -1) {
        quorumState[activeIdx] = 0;
        renderQuorum();
      }
    });

    document.getElementById('quorum-halt')?.addEventListener('click', () => {
      quorumState = [...HALTED_QUORUM]; // 10 online, 6 offline -> fail-closed
      renderQuorum();
    });
  }

  function renderQuorum() {
    const plate = document.getElementById('quorum-plate');
    const grid = document.getElementById('quorum-grid');
    const pill = document.getElementById('quorum-pill');
    const statusText = document.getElementById('quorum-state-text');
    const banner = document.getElementById('quorum-live-banner');
    const plainText = document.getElementById('quorum-plain-text');
    const dropBtn = document.getElementById('quorum-fault');
    const haltBtn = document.getElementById('quorum-halt');
    if (!grid || !pill || !statusText) return;

    const active = quorumState.filter((v) => v > 0).length;
    const offline = 16 - active;
    const valid = active >= QUORUM_THRESHOLD;
    const hasBridge = quorumState[10] > 0 && quorumState[15] > 0;

    if (plate) plate.dataset.valid = String(valid);
    grid.dataset.valid = String(valid);
    grid.dataset.bridge = String(hasBridge);

    grid.querySelectorAll('.share-btn').forEach((btn) => {
      const idx = Number(btn.dataset.index);
      const on = quorumState[idx] > 0;
      const r = Math.floor(idx / 4) + 1;
      const c = (idx % 4) + 1;
      btn.setAttribute('aria-pressed', String(on));
      btn.setAttribute('aria-label', fmt('quorum.share', { r, c }));
    });

    if (dropBtn) {
      if (active === 0) dropBtn.setAttribute('aria-disabled', 'true');
      else dropBtn.removeAttribute('aria-disabled');
    }
    if (haltBtn) {
      haltBtn.setAttribute('aria-pressed', String(!valid));
    }

    if (lastQuorumValid !== null && lastQuorumValid !== valid) relay(pill);
    if (lastQuorumBridge === false && hasBridge && valid && motionOK()) {
      const bridge = grid.querySelector('.lattice-bridge');
      if (bridge && typeof bridge.animate === 'function') {
        bridge.animate([{ clipPath: 'inset(0 100% 0 0)' }, { clipPath: 'inset(0 0 0 0)' }], {
          duration: 180,
          easing: 'cubic-bezier(0.2, 0.9, 0.1, 1)',
        });
      }
    }
    lastQuorumValid = valid;
    lastQuorumBridge = hasBridge;

    pill.dataset.valid = String(valid);
    pill.textContent = fmt(valid ? 'quorum.ok' : 'quorum.unmet', { n: active });
    statusText.textContent = valid
      ? fmt('quorum.stateOk', { n: active })
      : fmt('quorum.stateErr', { m: QUORUM_THRESHOLD - active });
    statusText.dataset.state = valid ? 'ok' : 'err';

    if (banner && plainText) {
      banner.dataset.valid = String(valid);
      if (offline === 0) {
        plainText.textContent = t('quorum.plainFull');
      } else if (valid) {
        plainText.textContent = fmt('quorum.plainOk', { off: offline });
      } else {
        plainText.textContent = fmt('quorum.plainErr', { off: offline });
      }
    }

    emit('quorum', { state: [...quorumState], valid, active });
  }

  /* 6. Interactive HTTPS Handshake Packet Race (~20 KB vs < 1 KB) */
  function clearRaceTimers() {
    raceTimers.forEach((id) => window.clearTimeout(id));
    raceTimers = [];
    document.querySelectorAll('.ack-pkt').forEach((el) => el.remove());
  }

  function buildTrackSegments(trackEl, filledCount, kind, fillPct = 100) {
    if (!trackEl) return;
    const nodes = [];
    for (let i = 0; i < PACKET_SLOTS; i += 1) {
      const seg = document.createElement('span');
      seg.className = 'pkt-seg';
      if (i < filledCount) {
        seg.dataset.filled = kind;
        if (kind === 'qtn') seg.style.setProperty('--fill-pct', `${fillPct}%`);
      }
      nodes.push(seg);
    }
    trackEl.replaceChildren(...nodes);
  }

  function renderHandshakeText() {
    const cfg = RACE_SCALES[currentRaceScale] || RACE_SCALES['100m'];
    const legStat = document.getElementById('race-legacy-stat');
    const qtnStat = document.getElementById('race-qtn-stat');
    const legState = document.getElementById('race-legacy-state');
    const qtnState = document.getElementById('race-qtn-state');
    const playBtn = document.getElementById('race-play-btn');

    if (legStat) legStat.textContent = t('race.legacyStat');
    if (qtnStat) qtnStat.textContent = fmt('race.qtnStat', { bytes: cfg.bytes, pct: cfg.reduction });

    if (playBtn) {
      playBtn.textContent = raceState === 'done' ? t('race.replay') : t('race.play');
    }

    if (legState && qtnState) {
      if (raceState === 'idle') {
        legState.textContent = t('race.ready');
        qtnState.textContent = t('race.ready');
      } else if (raceState === 'qtn-done') {
        legState.textContent = t('race.ready');
        qtnState.textContent = t('race.qtnDone');
      } else if (raceState === 'stalled') {
        legState.textContent = t('race.stalled');
        qtnState.textContent = t('race.qtnDone');
      } else if (raceState === 'done') {
        legState.textContent = t('race.legacyDone');
        qtnState.textContent = t('race.qtnDone');
      }
    }
  }

  function announceRaceComplete() {
    const sr = document.getElementById('race-status-sr');
    if (!sr) return;
    const cfg = RACE_SCALES[currentRaceScale] || RACE_SCALES['100m'];
    sr.textContent = '';
    requestAnimationFrame(() => {
      sr.textContent = fmt('race.srDone', { bytes: cfg.bytes });
    });
  }

  function playHandshakeRace() {
    clearRaceTimers();
    const legTrack = document.getElementById('track-legacy');
    const qtnTrack = document.getElementById('track-qtn');
    if (!legTrack || !qtnTrack) return;

    const cfg = RACE_SCALES[currentRaceScale] || RACE_SCALES['100m'];

    if (prefersReducedMotion()) {
      buildTrackSegments(legTrack, LEGACY_PACKETS, 'legacy');
      buildTrackSegments(qtnTrack, QTN_PACKETS, 'qtn', cfg.fillPct);
      raceState = 'done';
      renderHandshakeText();
      announceRaceComplete();
      return;
    }

    // Start empty
    buildTrackSegments(legTrack, 0, 'legacy');
    buildTrackSegments(qtnTrack, 0, 'qtn', cfg.fillPct);
    raceState = 'idle';
    renderHandshakeText();

    const legSegs = Array.from(legTrack.children);
    const qtnSegs = Array.from(qtnTrack.children);

    // QTN single-packet MTC arrives almost immediately (95ms)
    raceTimers.push(
      window.setTimeout(() => {
        if (qtnSegs[0]) {
          qtnSegs[0].dataset.filled = 'qtn';
          qtnSegs[0].style.setProperty('--fill-pct', `${cfg.fillPct}%`);
          qtnSegs[0].dataset.animating = 'true';
        }
        if (raceState === 'idle') raceState = 'qtn-done';
        renderHandshakeText();
      }, 95)
    );
    raceTimers.push(
      window.setTimeout(() => {
        if (qtnSegs[0]) delete qtnSegs[0].dataset.animating;
      }, 320)
    );

    // Legacy PQ X.509 sends first 10 packets (IW10 limit), stalls for extra RTT, then sends 11..14
    for (let i = 0; i < LEGACY_PACKETS; i += 1) {
      const stallOffset = i >= 10 ? 480 : 0;
      const delay = 80 + i * 55 + stallOffset;
      raceTimers.push(
        window.setTimeout(() => {
          if (legSegs[i]) {
            legSegs[i].dataset.filled = 'legacy';
            legSegs[i].dataset.animating = 'true';
            raceTimers.push(
              window.setTimeout(() => {
                if (legSegs[i]) delete legSegs[i].dataset.animating;
              }, 180)
            );
          }
          if (i === 9) {
            raceState = 'stalled';
            renderHandshakeText();
            const wrap = legTrack.parentElement;
            if (wrap) {
              const ack = document.createElement('span');
              ack.className = 'ack-pkt';
              ack.setAttribute('aria-hidden', 'true');
              wrap.append(ack);
              raceTimers.push(window.setTimeout(() => ack.remove(), 500));
            }
          }
          if (i === LEGACY_PACKETS - 1) {
            raceState = 'done';
            renderHandshakeText();
            announceRaceComplete();
          }
        }, delay)
      );
    }
  }

  function initHandshakeRace() {
    const legTrack = document.getElementById('track-legacy');
    const qtnTrack = document.getElementById('track-qtn');
    const cfg = RACE_SCALES[currentRaceScale] || RACE_SCALES['100m'];
    buildTrackSegments(legTrack, LEGACY_PACKETS, 'legacy');
    buildTrackSegments(qtnTrack, QTN_PACKETS, 'qtn', cfg.fillPct);

    document.querySelectorAll('[data-race-scale]').forEach((btn) => {
      btn.addEventListener('click', () => {
        currentRaceScale = btn.dataset.raceScale || '100m';
        document.querySelectorAll('[data-race-scale]').forEach((b) => {
          b.setAttribute('aria-pressed', String(b === btn));
        });
        playHandshakeRace();
      });
    });

    document.getElementById('race-play-btn')?.addEventListener('click', () => {
      playHandshakeRace();
    });
  }

  /* 7. Accessible Tabs + Coupled Scenario Cards + Scroll Fade Fallback */
  const tabControllers = new Map();

  function panelHasFocusable(panel) {
    return Boolean(panel.querySelector('a[href], button, input, select, textarea, [tabindex]:not([tabindex="-1"])'));
  }

  function initTabs() {
    const hasNativeFocusgroup = Object.hasOwn(HTMLElement.prototype, 'focusGroup');
    const hasScrollTimeline = CSS.supports && CSS.supports('animation-timeline', 'scroll()');

    document.querySelectorAll('[data-tabs]').forEach((root) => {
      const tablist = root.querySelector('[role="tablist"]');
      const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
      const panels = Array.from(root.querySelectorAll(':scope > .tabpanels-stack > [role="tabpanel"]'));

      function selectTab(selected, { scroll = true, syncScenario = true } = {}) {
        const idx = tabs.indexOf(selected);
        if (idx === -1) return;

        tabs.forEach((tab, i) => {
          const isCurrent = i === idx;
          tab.setAttribute('aria-selected', String(isCurrent));
          tab.toggleAttribute('focusgroupstart', isCurrent);
          if (!hasNativeFocusgroup) {
            tab.tabIndex = isCurrent ? 0 : -1;
          }
        });

        panels.forEach((panel, i) => {
          const isCurrent = i === idx;
          if (isCurrent) {
            panel.hidden = false;
            if (!panelHasFocusable(panel)) panel.tabIndex = 0;
            else panel.removeAttribute('tabindex');
          } else {
            panel.hidden = 'until-found';
            panel.removeAttribute('tabindex');
          }
        });

        if (syncScenario && root.id === 'track-tabs') {
          const trackKey = selected.id === 'tab-track-a' ? 'a' : 'b';
          const currentPressed = document.querySelector('.scenario-card[aria-pressed="true"]');
          if (!currentPressed || currentPressed.dataset.track !== trackKey) {
            const firstMatch = document.querySelector(`.scenario-card[data-track="${trackKey}"]`);
            if (firstMatch) {
              document.querySelectorAll('.scenario-card').forEach((card) => {
                card.setAttribute('aria-pressed', String(card === firstMatch));
              });
            }
          }
        }

        if (scroll) {
          try {
            selected.scrollIntoView({ block: 'nearest', inline: 'nearest', container: 'nearest' });
          } catch {
            selected.scrollIntoView({ block: 'nearest', inline: 'nearest' });
          }
        }
      }

      if (root.id) {
        tabControllers.set(root.id, { tabs, selectTab });
      }

      tabs.forEach((tab) => {
        tab.addEventListener('click', () => selectTab(tab));
        tab.addEventListener('focus', () => selectTab(tab));
      });

      if (!hasNativeFocusgroup) {
        const initial = tabs.find((tab) => tab.getAttribute('aria-selected') === 'true') || tabs[0];
        tabs.forEach((tab) => {
          tab.tabIndex = tab === initial ? 0 : -1;
        });
        tablist.addEventListener('keydown', (event) => {
          const idx = tabs.indexOf(document.activeElement);
          if (idx === -1) return;
          let next = -1;
          if (event.key === 'ArrowRight') next = (idx + 1) % tabs.length;
          else if (event.key === 'ArrowLeft') next = (idx - 1 + tabs.length) % tabs.length;
          else if (event.key === 'Home') next = 0;
          else if (event.key === 'End') next = tabs.length - 1;
          if (next !== -1) {
            event.preventDefault();
            tabs[next].focus();
          }
        });
      }

      // IntersectionObserver edge-fade fallback for browsers without scroll-driven animations
      if (!hasScrollTimeline && 'IntersectionObserver' in window && tabs.length > 1) {
        const first = tabs[0];
        const last = tabs[tabs.length - 1];
        const io = new IntersectionObserver(
          (entries) => {
            for (const { target, intersectionRatio } of entries) {
              tablist.classList.toggle(target === first ? 'more-start' : 'more-end', intersectionRatio < 1);
            }
          },
          { root: tablist, threshold: 1, rootMargin: '1px' }
        );
        io.observe(first);
        io.observe(last);
      }

      panels.forEach((panel, i) => {
        panel.addEventListener('beforematch', () => {
          selectTab(tabs[i]);
        });
      });
    });
  }

  function initScenarioCards() {
    const cards = Array.from(document.querySelectorAll('.scenario-card'));
    if (!cards.length) return;

    cards.forEach((card) => {
      card.addEventListener('click', () => {
        cards.forEach((c) => c.setAttribute('aria-pressed', String(c === card)));
        const track = card.dataset.track;
        const ctrl = tabControllers.get('track-tabs');
        if (ctrl) {
          const targetId = track === 'a' ? 'tab-track-a' : 'tab-track-b';
          const targetTab = ctrl.tabs.find((tEl) => tEl.id === targetId);
          if (targetTab) {
            ctrl.selectTab(targetTab, { scroll: false, syncScenario: false });
          }
        }
      });
    });
  }

  /* 8. pq_lock One-Way Ratchet Micro-Demo */
  function initRatchet() {
    const btnEs = document.getElementById('ratchet-es');
    const btnMl = document.getElementById('ratchet-ml');
    const reset = document.getElementById('ratchet-reset');
    if (!btnEs || !btnMl || !reset) return;

    btnMl.addEventListener('click', () => {
      const engaging = !pqLocked;
      pqLocked = true;
      ratchetMode = 'engaged';
      renderRatchet();
      if (engaging && motionOK()) {
        relay(document.getElementById('ratchet-status'));
        const pawl = btnMl.parentElement?.querySelector('span');
        if (pawl && typeof pawl.animate === 'function') {
          pawl.animate([{ translate: '0 0' }, { translate: '6px 0' }], { duration: 180, easing: 'cubic-bezier(0.2, 0.9, 0.1, 1)' });
        }
      }
      emit('ratchet', { locked: pqLocked, mode: ratchetMode });
    });

    btnEs.addEventListener('click', () => {
      if (!pqLocked) return;
      btnEs.classList.remove('ratchet-shake');
      void btnEs.offsetWidth;
      btnEs.classList.add('ratchet-shake');
      ratchetMode = 'rejected';
      renderRatchet();
      emit('ratchet', { locked: pqLocked, mode: ratchetMode });
    });

    reset.addEventListener('click', () => {
      pqLocked = false;
      ratchetMode = 'idle';
      renderRatchet();
      emit('ratchet', { locked: pqLocked, mode: ratchetMode });
    });
  }

  function renderRatchet() {
    const status = document.getElementById('ratchet-status');
    const btnEs = document.getElementById('ratchet-es');
    const btnMl = document.getElementById('ratchet-ml');
    const row = document.getElementById('ratchet-msg-row');
    const msg = document.getElementById('ratchet-msg');
    const reset = document.getElementById('ratchet-reset');
    if (!status || !btnEs || !btnMl || !row || !msg || !reset) return;

    if (!pqLocked) {
      status.dataset.locked = 'false';
      status.textContent = t('crypto.modeDual');
      btnEs.dataset.active = 'true';
      btnEs.dataset.disabledVisual = 'false';
      btnMl.dataset.active = 'false';
      row.dataset.tone = 'idle';
      msg.textContent = t('crypto.lockIdle');
      reset.hidden = true;
    } else {
      status.dataset.locked = 'true';
      status.textContent = t('crypto.modeLocked');
      btnEs.dataset.active = 'false';
      btnEs.dataset.disabledVisual = 'true';
      btnMl.dataset.active = 'true';
      reset.hidden = false;
      if (ratchetMode === 'rejected') {
        row.dataset.tone = 'err';
        msg.textContent = t('crypto.lockRejected');
      } else {
        row.dataset.tone = 'ok';
        msg.textContent = t('crypto.lockEngaged');
      }
    }
  }

  /* 9. 0-Gas Empty-Balance Emergency Revocation Drill */
  function clearRevokeTimers() {
    revokeTimers.forEach((id) => window.clearTimeout(id));
    revokeTimers = [];
  }

  function renderRevokeDrill() {
    const badge = document.getElementById('revoke-badge');
    const btn = document.getElementById('revoke-run-btn');
    const msg = document.getElementById('revoke-status-msg');
    const steps = document.querySelectorAll('#revoke-steps .revoke-step');
    if (!badge || !btn || !msg) return;

    if (revokeState === 'idle') {
      badge.dataset.revoked = 'false';
      badge.textContent = t('crypto.revActive');
      btn.textContent = t('crypto.revBtn');
      msg.textContent = t('crypto.revIdle');
      steps.forEach((s) => { s.dataset.done = 'false'; });
    } else if (revokeState === 'running') {
      badge.dataset.revoked = 'false';
      badge.textContent = t('crypto.revActive');
      btn.textContent = t('crypto.revResetBtn');
      msg.textContent = t('crypto.revRunning');
    } else {
      badge.dataset.revoked = 'true';
      badge.textContent = t('crypto.revDoneBadge');
      btn.textContent = t('crypto.revResetBtn');
      msg.textContent = t('crypto.revComplete');
      steps.forEach((s) => { s.dataset.done = 'true'; });
    }
  }

  function initRevokeDrill() {
    const btn = document.getElementById('revoke-run-btn');
    if (!btn) return;

    btn.addEventListener('click', () => {
      clearRevokeTimers();
      const steps = Array.from(document.querySelectorAll('#revoke-steps .revoke-step'));

      if (revokeState !== 'idle') {
        revokeState = 'idle';
        renderRevokeDrill();
        emit('revoke', { state: revokeState });
        return;
      }

      if (prefersReducedMotion()) {
        revokeState = 'done';
        renderRevokeDrill();
        emit('revoke', { state: revokeState });
        return;
      }

      revokeState = 'running';
      steps.forEach((s) => { s.dataset.done = 'false'; });
      renderRevokeDrill();
      emit('revoke', { state: revokeState });

      steps.forEach((stepEl, idx) => {
        revokeTimers.push(
          window.setTimeout(() => {
            stepEl.dataset.done = 'true';
            if (idx === steps.length - 1) {
              revokeState = 'done';
              renderRevokeDrill();
              emit('revoke', { state: revokeState });
              const badge = document.getElementById('revoke-badge');
              if (badge && typeof badge.animate === 'function') {
                badge.animate([{ scale: '1.16' }, { scale: '1' }], { duration: 160, easing: 'cubic-bezier(0.2, 0.9, 0.1, 1)' });
              }
            }
          }, 150 + idx * 210)
        );
      });
    });
  }

  /* 10. Pure-Integer BigInt E-RoT Pure-BME Economics Simulator */
  const PRESETS = {
    early:    { mtc: 20_000,  x509: 1_000,  vetkd: 2_000,  rate: 10 },
    balanced: { mtc: 100_000, x509: 3_000,  vetkd: 8_000,  rate: 15 }, // exact 5,256,000 burn -> 0 net delta
    scale:    { mtc: 250_000, x509: 10_000, vetkd: 20_000, rate: 50 }, // 49,275,000 burn/yr
  };

  function syncRangeFallback(slider) {
    if (CSS.supports && CSS.supports('accent-color', 'auto')) return;
    const min = Number(slider.min) || 0;
    const max = Number(slider.max) || 100;
    const val = Number(slider.value) || 0;
    const pct = max > min ? ((val - min) / (max - min)) * 100 : 0;
    slider.style.setProperty('--progress', `${pct}%`);
  }

  function initErot() {
    const ids = ['sl-mtc', 'sl-x509', 'sl-vetkd', 'sl-rate'];
    ids.forEach((id) => {
      const sl = document.getElementById(id);
      if (!sl) return;
      syncRangeFallback(sl);
      sl.addEventListener('input', () => {
        if (servoRaf) {
          window.cancelAnimationFrame(servoRaf);
          servoRaf = 0;
        }
        syncRangeFallback(sl);
        renderErot(false);
      });
      sl.addEventListener('change', () => {
        renderErot(true);
      });
    });

    document.querySelectorAll('[data-preset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const p = PRESETS[btn.dataset.preset];
        if (!p) return;
        const map = { 'sl-mtc': p.mtc, 'sl-x509': p.x509, 'sl-vetkd': p.vetkd, 'sl-rate': p.rate };
        servoTo(map);
      });
    });
  }

  function servoTo(map) {
    const moves = Object.entries(map)
      .map(([id, to]) => {
        const sl = document.getElementById(id);
        return sl ? { sl, from: Number(sl.value), to, step: Number(sl.step) || 1 } : null;
      })
      .filter(Boolean);
    if (servoRaf) {
      window.cancelAnimationFrame(servoRaf);
      servoRaf = 0;
    }
    const applyAt = (t) => {
      moves.forEach(({ sl, from, to, step }) => {
        const v = t >= 1 ? to : Math.round((from + (to - from) * t) / step) * step;
        sl.value = String(v);
        syncRangeFallback(sl);
      });
    };
    if (!motionOK()) {
      applyAt(1);
      renderErot(true);
      return;
    }
    const duration = 220;
    const t0 = performance.now();
    const tick = (now) => {
      const p = Math.min(1, (now - t0) / duration);
      const eased = 1 - (1 - p) * (1 - p) * (1 - p);
      applyAt(eased);
      renderErot(p >= 1);
      if (p < 1) {
        servoRaf = window.requestAnimationFrame(tick);
      } else {
        servoRaf = 0;
      }
    };
    servoRaf = window.requestAnimationFrame(tick);
  }

  function renderErot(announce = false) {
    const mtcEl = document.getElementById('sl-mtc');
    const x509El = document.getElementById('sl-x509');
    const vetkdEl = document.getElementById('sl-vetkd');
    const rateEl = document.getElementById('sl-rate');
    if (!mtcEl || !x509El || !vetkdEl || !rateEl) return;

    const mtcNum = Number(mtcEl.value);
    const x509Num = Number(x509El.value);
    const vetkdNum = Number(vetkdEl.value);
    const rateNum = Number(rateEl.value);

    document.querySelectorAll('[data-preset]').forEach((btn) => {
      const p = PRESETS[btn.dataset.preset];
      const matched = Boolean(
        p &&
        p.mtc === mtcNum &&
        p.x509 === x509Num &&
        p.vetkd === vetkdNum &&
        p.rate === rateNum
      );
      btn.setAttribute('aria-pressed', String(matched));
    });

    const mtc = BigInt(mtcEl.value);
    const x509 = BigInt(x509El.value);
    const vetkd = BigInt(vetkdEl.value);
    const ratePer1k = BigInt(rateEl.value);

    const perDaySuffix = t('econ.perDay');
    document.getElementById('val-mtc').textContent = `${formatInt(mtc)}${perDaySuffix}`;
    document.getElementById('val-x509').textContent = `${formatInt(x509)}${perDaySuffix}`;
    document.getElementById('val-vetkd').textContent = `${formatInt(vetkd)}${perDaySuffix}`;
    document.getElementById('val-rate').textContent = `${formatInt(ratePer1k)} QTN`;

    const dailyGas = mtc * 2n + x509 * 120n + vetkd * 50n;
    const annualGas = dailyGas * DAYS_PER_YEAR;
    const annualBurnQtn = (annualGas * ratePer1k) / 1000n;
    const recycledQtn = (annualBurnQtn * 2500n) / 10000n;
    const permanentNetBurn = annualBurnQtn - recycledQtn;
    const securityBudget = PERPETUAL_TAIL_YEAR_QTN + recycledQtn;
    const netSupplyDelta = securityBudget - annualBurnQtn;

    setTicking(document.getElementById('out-burn'), formatInt(annualBurnQtn));
    document.getElementById('out-gas-day').textContent = `${formatInt(dailyGas)} Gas${perDaySuffix}`;

    const deltaEl = document.getElementById('out-delta');
    const deltaSign = netSupplyDelta > 0n ? '+' : '';
    const deltaFormatted = `${deltaSign}${formatInt(netSupplyDelta)}`;
    setTicking(deltaEl, deltaFormatted);
    deltaEl.dataset.tone = netSupplyDelta <= 0n ? 'deflate' : 'idle';

    const deltaNote = document.getElementById('out-delta-note');
    if (netSupplyDelta < 0n) deltaNote.textContent = t('econ.deltaNeg');
    else if (netSupplyDelta === 0n) deltaNote.textContent = t('econ.deltaZero');
    else deltaNote.textContent = t('econ.deltaPos');

    setTicking(document.getElementById('out-net75'), formatInt(permanentNetBurn));
    setTicking(document.getElementById('out-budget'), formatInt(securityBudget));
    document.getElementById('out-recycle').textContent = fmt('econ.recycled', { n: formatInt(recycledQtn) });

    document.getElementById('pool-val-qtn').textContent = formatCompactQtn((securityBudget * 35n) / 100n);
    document.getElementById('pool-sig-qtn').textContent = formatCompactQtn((securityBudget * 40n) / 100n);
    document.getElementById('pool-arc-qtn').textContent = formatCompactQtn((securityBudget * 15n) / 100n);
    document.getElementById('pool-tre-qtn').textContent = formatCompactQtn((securityBudget * 7n) / 100n);
    document.getElementById('pool-ins-qtn').textContent = formatCompactQtn((securityBudget * 3n) / 100n);

    emit('erot', { burn: Number(annualBurnQtn) });

    if (announce) {
      const sr = document.getElementById('erot-status-sr');
      if (sr) {
        sr.textContent = fmt('econ.srSummary', {
          burn: formatInt(annualBurnQtn),
          delta: deltaFormatted,
          budget: formatInt(securityBudget),
        });
      }
    }
  }

  /* 11. RFC 8659 DNS CAA Record Builder */
  function initCaaBuilder() {
    const input = document.getElementById('caa-domain');
    const wild = document.getElementById('caa-wild');
    const out = document.getElementById('caa-output');
    if (!input || !wild || !out) return;

    const update = () => {
      const raw = input.value
        .trim()
        .toLowerCase()
        .replace(/^https?:\/\//, '')
        .replace(/\/.*$/, '')
        .replace(/:\d+$/, '')
        .replace(/^\*\./, '')
        .replace(/[^a-z0-9.-]/g, '')
        .replace(/\.{2,}/g, '.')
        .replace(/^[.-]+|[.-]+$/g, '');
      const clean = raw || 'example.com';
      const tag = wild.checked ? 'issuewild' : 'issue';
      const next = `${clean}. IN CAA 0 ${tag} "quantumtrust.network"`;
      if (out.textContent === next) return;
      const changed = out.textContent !== '';
      out.textContent = next;
      if (changed && motionOK() && typeof out.animate === 'function') {
        out.animate(
          [{ backgroundColor: 'rgba(217, 164, 65, 0.22)' }, { backgroundColor: 'rgba(217, 164, 65, 0)' }],
          { duration: 220, easing: 'ease-out' }
        );
      }
    };

    input.addEventListener('input', update);
    wild.addEventListener('change', update);
    out.textContent = '';
    update();
  }

  /* 12. Copy Button via Invoker Commands + single-path fallback */
  function setCopyButtonText(button, text) {
    const label = button.querySelector('.copy-label');
    if (label) label.textContent = text;
    else button.textContent = text;
  }

  function legacyCopy(text) {
    const previousFocus = document.activeElement;
    const field = Object.assign(document.createElement('textarea'), { value: text });
    field.setAttribute('readonly', '');
    field.style.cssText = 'position:fixed;inset-block-start:0;opacity:0';
    document.body.append(field);
    field.select();
    try {
      return document.execCommand('copy');
    } finally {
      field.remove();
      if (previousFocus && typeof previousFocus.focus === 'function') {
        previousFocus.focus({ preventScroll: true });
      }
    }
  }

  function reportCopy(button, ok) {
    const tip = button.nextElementSibling;
    clearTimeout(copyTimers.get(button));
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');

    let message = ok ? t('btn.copied') : t('btn.copyFail');
    if (message === lastAnnouncedCopyMsg) message += '\u00A0';
    lastAnnouncedCopyMsg = message;

    if (tip) tip.textContent = '';
    void button.offsetWidth;
    button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
    setCopyButtonText(button, ok ? `✓ ${t('btn.copied')}` : t('btn.copyFail'));
    if (tip) {
      requestAnimationFrame(() => {
        tip.textContent = message;
      });
    }

    copyTimers.set(
      button,
      window.setTimeout(() => {
        button.removeAttribute('data-copied');
        button.removeAttribute('data-failed');
        setCopyButtonText(button, t('btn.copy'));
        if (tip) tip.textContent = '';
      }, 1800)
    );
  }

  async function executeCopy(button, target) {
    const text = target.matches('input, textarea')
      ? target.value
      : (target.innerText || target.textContent || '').trim();
    if (!text) return;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(text);
      } else if (!legacyCopy(text)) {
        throw new Error('copy-unavailable');
      }
      reportCopy(button, true);
    } catch {
      try {
        if (legacyCopy(text)) {
          reportCopy(button, true);
          return;
        }
      } catch {
        // fall through
      }
      reportCopy(button, false);
    }
  }

  function initCopyButtons() {
    if ('CommandEvent' in window) {
      document.addEventListener(
        'command',
        (event) => {
          if (event.command === '--copy' && event.source && event.target) {
            executeCopy(event.source, event.target);
          }
        },
        true
      );
    } else {
      document.addEventListener('click', (event) => {
        if (event.defaultPrevented) return;
        const button = event.target.closest('button[command="--copy"]');
        if (!button) return;
        const target = document.getElementById(button.getAttribute('commandfor') || '');
        if (target) executeCopy(button, target);
      });
    }
  }

  /* 12b. Scrollspy: :target-current where supported (scroll-target-group), IO fallback; aria-current mirrors it */
  function initScrollSpy() {
    const links = Array.from(document.querySelectorAll('.nav-links a[href^="#"]'));
    if (!links.length) return;
    const native = Boolean(CSS.supports && CSS.supports('scroll-target-group: auto'));
    let lastCurrent = undefined;
    const sync = () => {
      const current = native
        ? document.querySelector('.nav-links a:target-current')
        : document.querySelector('.nav-links a.target-current');
      if (current === lastCurrent) return;
      lastCurrent = current;
      links.forEach((a) => {
        if (a === current) a.setAttribute('aria-current', 'true');
        else a.removeAttribute('aria-current');
      });
    };
    if (native) {
      let queued = false;
      let timer = 0;
      const syncSoon = () => {
        if (timer) window.clearTimeout(timer);
        timer = window.setTimeout(() => {
          timer = 0;
          sync();
        }, 60);
        if (queued) return;
        queued = true;
        // Blink updates :target-current after layout/paint of the scroll frame; double-rAF reads it settled.
        requestAnimationFrame(() => {
          requestAnimationFrame(() => {
            queued = false;
            sync();
          });
        });
      };
      sync();
      document.addEventListener('scrollend', syncSoon);
      window.addEventListener('scroll', syncSoon, { passive: true });
      window.addEventListener('hashchange', syncSoon);
      return;
    }
    if (!('IntersectionObserver' in window)) return;
    const linkById = new Map(links.map((a) => [a.getAttribute('href').slice(1), a]));
    const watchedIds = Array.from(new Set(['top', ...linkById.keys(), 'quickstart']));
    const visible = new Set();
    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((entry) => {
          if (entry.isIntersecting) visible.add(entry.target.id);
          else visible.delete(entry.target.id);
        });
        let activeId = null;
        for (const id of watchedIds) {
          if (visible.has(id)) activeId = id;
        }
        const activeLink = activeId ? (linkById.get(activeId) || null) : null;
        links.forEach((a) => a.classList.toggle('target-current', a === activeLink));
        sync();
      },
      { rootMargin: '-50% 0px -50% 0px', threshold: 0 }
    );
    watchedIds.forEach((id) => {
      const target = document.getElementById(id);
      if (target) io.observe(target);
    });
  }

  function initAuditDrawer() {
    const drawer = document.getElementById('audit-drawer');
    if (!drawer) return;
    drawer.addEventListener('toggle', () => {
      drawer.querySelectorAll('.param-num').forEach((el) => {
        if (!el.dataset.final) el.dataset.final = el.textContent;
        if (drawer.open) scrambleDigits(el, el.dataset.final);
        else cancelScramble(el, el.dataset.final);
      });
    });
  }

  /* 13. Language Switcher + Mobile Drawer */
  function applyLanguage(lang) {
    currentLang = lang === 'zh' ? 'zh' : 'en';
    document.documentElement.lang = currentLang === 'zh' ? 'zh-CN' : 'en';
    document.title = t('pageTitle');
    const metaUpdates = [
      ['meta[name="description"]', 'metaDesc'],
      ['meta[property="og:title"]', 'ogTitle'],
      ['meta[property="og:description"]', 'ogDesc'],
      ['meta[name="twitter:title"]', 'ogTitle'],
      ['meta[name="twitter:description"]', 'twitterDesc'],
    ];
    metaUpdates.forEach(([sel, key]) => {
      const node = document.querySelector(sel);
      if (node) node.setAttribute('content', t(key));
    });

    document.querySelectorAll('[data-lang-btn]').forEach((btn) => {
      btn.setAttribute('aria-pressed', String(btn.dataset.langBtn === currentLang));
    });

    document.querySelectorAll('[data-i18n]').forEach((el) => {
      const key = el.getAttribute('data-i18n');
      if (key === 'econ.zeroGas') return;
      if (key === 'btn.copy') {
        const copyBtn = el.closest('.copy-button');
        if (copyBtn?.hasAttribute('data-copied')) {
          el.textContent = `✓ ${t('btn.copied')}`;
          return;
        }
        if (copyBtn?.hasAttribute('data-failed')) {
          el.textContent = t('btn.copyFail');
          return;
        }
      }
      if (I18N[currentLang][key] !== undefined) {
        el.textContent = I18N[currentLang][key];
      }
    });

    document.querySelectorAll('[data-i18n-aria]').forEach((el) => {
      const key = el.getAttribute('data-i18n-aria');
      if (I18N[currentLang][key] !== undefined) {
        el.setAttribute('aria-label', I18N[currentLang][key]);
      }
    });

    document.querySelectorAll('[data-i18n-alt]').forEach((el) => {
      const key = el.getAttribute('data-i18n-alt');
      if (I18N[currentLang][key] !== undefined) {
        el.setAttribute('alt', I18N[currentLang][key]);
      }
    });

    const menuBtn = document.getElementById('mobile-menu-btn');
    const drawer = document.getElementById('mobile-drawer');
    if (menuBtn && drawer) {
      menuBtn.textContent = drawer.hidden ? t('nav.menu') : t('nav.close');
    }

    renderHeroTitle();
    renderCountdown();
    renderZeroGasBanner();
    updateDocLinks();
    renderQuorum();
    renderHandshakeText();
    renderRatchet();
    renderRevokeDrill();
    renderErot(false);

    try {
      window.localStorage.setItem('qtn_lang', currentLang);
    } catch {
      // ignore storage errors
    }
  }

  /* Language switch as a 4-level (2-bit) page cross-fade where view transitions exist */
  function switchLanguage(lang) {
    const next = lang === 'zh' ? 'zh' : 'en';
    if (next === currentLang) return;
    if (!motionOK() || typeof document.startViewTransition !== 'function') {
      applyLanguage(next);
      return;
    }
    const rootEl = document.documentElement;
    rootEl.classList.add('vt-lang');
    try {
      const vt = document.startViewTransition(() => applyLanguage(next));
      vt.ready.catch(() => {}); // a rapid second click skips the first transition
      vt.finished.finally(() => rootEl.classList.remove('vt-lang'));
    } catch {
      rootEl.classList.remove('vt-lang');
      applyLanguage(next);
    }
  }

  function initChrome() {
    document.querySelectorAll('[data-lang-btn]').forEach((btn) => {
      btn.addEventListener('click', () => switchLanguage(btn.dataset.langBtn));
    });

    const menuBtn = document.getElementById('mobile-menu-btn');
    const drawer = document.getElementById('mobile-drawer');
    if (menuBtn && drawer) {
      const closeDrawer = ({ restoreFocus = false } = {}) => {
        if (drawer.hidden) return;
        drawer.hidden = true;
        menuBtn.setAttribute('aria-expanded', 'false');
        menuBtn.textContent = t('nav.menu');
        if (restoreFocus) menuBtn.focus();
      };

      menuBtn.addEventListener('click', () => {
        const opening = drawer.hidden;
        drawer.hidden = !opening;
        menuBtn.setAttribute('aria-expanded', String(opening));
        menuBtn.textContent = opening ? t('nav.close') : t('nav.menu');
      });

      drawer.querySelectorAll('a').forEach((link) => {
        link.addEventListener('click', () => closeDrawer());
      });

      document.addEventListener('keydown', (event) => {
        if (event.key === 'Escape' && !drawer.hidden) {
          closeDrawer({ restoreFocus: true });
        }
      });

      if (window.matchMedia) {
        const desktopMq = window.matchMedia('(min-width: 901px)');
        const onViewportChange = (ev) => {
          if (ev.matches) closeDrawer();
        };
        if (typeof desktopMq.addEventListener === 'function') {
          desktopMq.addEventListener('change', onViewportChange);
        }
      }
    }
  }

  initQuorum();
  initHandshakeRace();
  initTabs();
  initScenarioCards();
  initRatchet();
  initRevokeDrill();
  initErot();
  initCaaBuilder();
  initCopyButtons();
  initScrollSpy();
  initAuditDrawer();
  initChrome();
  applyLanguage(currentLang);
})();
