/* QuantumTrust Network — Static Landing Page Interactions
 * Zero external runtime dependencies.
 * Implements:
 * - Bilingual EN / ZH-CN i18n switcher (?lang=, localStorage, navigator.language)
 * - Live UTC countdown to Chrome's ECDSA P-256 CA key distrust (2027-03-15)
 * - All user-facing copy lives in the I18N dictionary ({name} placeholders via fmt())
 * - Interactive 11-of-16 Quorum Q threshold lattice (4x4, f = 5)
 * - RFC 8659 DNS CAA record builder + Invoker Commands copy buttons with fallback
 * - Accessible tabs (focusgroup + hidden="until-found" + beforematch + keyboard fallback)
 * - Tactile pq_lock one-way upgrade ratchet demo
 * - Pure-integer BigInt E-RoT burn-and-mint + five-pool simulator
 */

(() => {
  'use strict';

  const CANONICAL_QUORUM = [
    1, 1, 1, 0,
    1, 0, 0, 1,
    1, 0, 2, 1,
    0, 1, 1, 2,
  ];
  const QUORUM_THRESHOLD = 11;
  const PERPETUAL_TAIL_YEAR_QTN = 3_942_000n; // 0.25 QTN/block * 15,768,000 blocks/yr
  const DAYS_PER_YEAR = 365n;

  const I18N = {
    en: {
      pageTitle: 'QuantumTrust Network | Threshold Post-Quantum Certificate Authority',
      metaDesc: 'A threshold post-quantum certificate authority anchored on a replayable PoS-BFT ledger: an 11-of-16 ML-DSA-65 root, standard ACME v2 issuance, sub-1 KB Sparse Merkle proofs, and 0-Gas revocations.',
      ogTitle: 'QuantumTrust Network — Trust a quorum, not a key vault.',
      ogDesc: 'Post-quantum certificate authority anchored on a replayable PoS-BFT ledger. Its ML-DSA-65 root signs only when 11 of 16 signers concur, over standard ACME v2.',
      twitterDesc: 'Trust a quorum, not a key vault. 11-of-16 threshold ML-DSA-65 root, Dual-Track WebPKI & Sovereign roots, and standard ACME v2.',
      skip: 'Skip to content',
      'nav.arch': 'Dual Roots',
      'nav.crypto': 'Cryptography',
      'nav.econ': 'Economics',
      'nav.roadmap': 'Roadmap',
      'nav.menu': 'Menu',
      'nav.close': 'Close',
      'cta.devnet': 'Run the Devnet',
      'cta.whitepaper': 'Read the Whitepaper',
      'deadline.days': 'CHROME DISTRUSTS P-256 CA KEYS IN {n} DAYS · 2027-03-15',
      'deadline.day': 'CHROME DISTRUSTS P-256 CA KEYS IN 1 DAY · 2027-03-15',
      'deadline.past': 'CHROME DISTRUSTED P-256 CA KEYS · 2027-03-15',
      'hero.line1': 'Trust a quorum,',
      'hero.line2': 'not a ',
      'hero.accent': 'key vault.',
      'hero.sub': 'QuantumTrust is an open-source post-quantum certificate authority anchored on a replayable PoS-BFT ledger. Its ML-DSA-65 root key is split across 16 independent signers and signs only when 11 concur—delivering sub-1 KB handshake proofs and free emergency revocations over standard ACME v2.',
      'hero.axis': '4×4 LATTICE · y = x',
      'hero.prompt': 'Fault-tolerance test · f = 5 offline shares',
      'hero.plateDesc': 'Click any cell to take a signer offline. Up to 5 of 16 shares can drop out and the root continues signing; lose a 6th and signing halts immediately (fail-closed).',
      'hero.reset': 'Restore 11/16',
      'hero.drop': 'Drop 1 signer',
      'quorum.ok': 'QUORUM {n}/16',
      'quorum.unmet': 'UNMET {n}/16',
      'quorum.stateOk': 'SIGNING · {n} ONLINE',
      'quorum.stateErr': 'HALTED · NEED {m} MORE',
      'quorum.share': 'Signer ({r},{c}): {s}',
      'quorum.online': 'online',
      'quorum.offline': 'offline',
      'spec.org': 'O=QuantumTrust Authority · Devnet Prototype',
      'spec.alg': 'ALGORITHM',
      'spec.eku': 'EKU ISOLATION',
      'spec.slot': 'FINALITY SLOT',
      'spec.status': 'SIGNING STATE',
      'caa.label': 'Preview DNS CAA authorization (RFC 8659)',
      'caa.recordLabel': 'CAA resource record · verified within 8 h of finalize',
      'caa.wild': 'Wildcard (issuewild)',
      'caa.hint': 'Keep your current CA’s CAA record alongside quantumtrust.network during migration—publishing only quantumtrust.network instructs every other public CA to refuse issuance and renewal.',
      'caa.standards': 'WIRE & PKI STANDARDS',
      'btn.copy': 'Copy',
      'btn.copied': 'Copied',
      'btn.copyFail': 'Copy failed',
      'arch.title': 'One finality layer. Two parallel trust roots.',
      'arch.lead': 'Public browser root inclusion requires multi-year audits, while machine-to-machine systems need post-quantum identity today. QuantumTrust runs both tracks over one PoS-BFT ledger: a sovereign root that services verify directly against chain finality, and a public WebPKI root engineered to browser root-store rules from block zero.',
      'arch.caption': 'Left (silver): Track A · Public WebPKI Root. Right (gold): Track B · Sovereign Root. Shared 43-of-64 PoS-BFT finality beneath both.',
      'arch.tabB': 'Track B · Sovereign Root',
      'arch.tabA': 'Track A · Public WebPKI',
      'arch.bSummary': 'Launches first for machine-to-machine workloads that verify trust cryptographically rather than waiting on browser root stores. Any service embedding the light client verifies certificates offline against 43-of-64 block finality—built for AI agents, multi-cloud mTLS, private workspaces, IoT fleets, and threshold key derivation.',
      'arch.aSummary': 'Engineered to public browser root-store requirements from certificate one: strict serverAuth-only EKU, inclusive validity of 100 days or less, dynamic RFC 9773 ARI, and independent mirror cosignatures—targeting Chrome’s MTC-only Quantum-resistant Root Program (CQRP), Mozilla, and Apple.',
      'arch.relying': 'RELYING PARTIES',
      'arch.custody': 'KEY CUSTODY',
      'arch.verify': 'VERIFICATION',
      'arch.extra': 'CONFIDENTIAL PRIMITIVE',
      'arch.format': 'CERTIFICATE FORMAT',
      'arch.revocation': 'REVOCATION',
      'arch.bRelying': 'AI-agent networks (PQ-ICCSA), SPIFFE/mTLS service meshes, encrypted workspaces (dMsg), IoT & Web3 RPC nodes.',
      'arch.bCustody': 'Threshold ML-DSA-65 (11-of-16 Root, 9-of-13 Issuing CA) backed by slashable QTN stake.',
      'arch.bVerify': 'Offline light-client check: 43-of-64 lattice finality signature plus a Sparse Merkle proof under 1 KB at 100M active certificates.',
      'arch.bExtra': 'PQ-vetKD: 9-of-13 threshold MLWE-KEM with per-replica Fiat-Shamir ZK proof check before share release (2²⁰ query cap, experimental).',
      'arch.aRelying': 'Public web browsers (targeting Chrome CQRP / CCADB), public HTTPS endpoints, unmodified RFC 8555 ACME v2 clients.',
      'arch.aCustody': 'Mainnet target: non-profit QuantumTrust Authority cosigning t-of-n on certified FIPS 140-3 Level 3 HSMs (Devnet v0.5.0 runs in software).',
      'arch.aFormat': 'IETF PLANTS Merkle Tree Certificates (7-day short-lived + ARI) with RFC 9881 ML-DSA-65 X.509 fallback (Devnet uses a Sparse Merkle prototype).',
      'arch.aRevocation': '0 Gas (prepaid at issuance) and exempt from block rate limits. Leaf CRL at /pki/crl.pem; Root-signed Issuing CA CRL at /pki/root-crl.pem.',
      'crypto.title': 'Lattice cryptography from root to finality.',
      'crypto.lead': 'Root, Issuing CA, and leaf certificates sign with ML-DSA-65; block finality, P2P RPC, and confidential key derivation run on Module-LWE/MSIS lattices. Consensus state transitions use checked integer arithmetic exclusively—eliminating floating-point rounding divergence.',
      'crypto.plateTitle': '11-of-16 Threshold ML-DSA-65',
      'crypto.plateMeta': '6×6 full-rank Pedersen blinding · ker(Bᵀ) = {0}',
      'crypto.lockTitle': 'pq_lock: irreversible post-quantum ratchet',
      'crypto.lockDesc': 'Onboard with an existing ES256 passkey or standard ACME client, rotate to ML-DSA-65 via ACME keyChange, then engage pq_lock. Once sealed in a block, classical ES256 signatures are permanently rejected across every state-mutating path.',
      'crypto.lockPolicy': 'ACCOUNT AUTH POLICY',
      'crypto.lockIdle': 'Click “ML-DSA-65 + lock” to engage the ratchet.',
      'crypto.lockEngaged': 'Ratchet engaged (pq_lock = true). Try signing with ES256.',
      'crypto.lockRejected': 'Rejected: classical COSE -7 (ES256) permanently disabled.',
      'crypto.lockReset': 'Reset simulation',
      'crypto.smtTitle': 'Sub-1 KB inclusion proofs at 100M certificates',
      'crypto.smtDesc': 'Proof byte size scales logarithmically with active certificates: a 110 B header plus 32 B per non-empty sibling in a 256-level SHA3-256 Sparse Merkle Tree. Expected sizes in the v0.5.0 prototype:',
      'crypto.smtAxis': 'ACTIVE CERTIFICATES (LOG SCALE)',
      'crypto.paramsTitle': 'Auditable parameters & replayable V7 state',
      'crypto.paramsDesc': 'The chain ledger is the sole source of truth: every gateway mutation is recorded as a typed SystemOp inside a block, and deterministic replay reproduces every V7 state root. Bit-security figures are internal core-SVP estimates pending external audit.',
      'crypto.p1': 'f + 1 uniform U[-4, 4] mod-9 sum, w₁-only export, rejected slots zeroized.',
      'crypto.p2': '52-bit NTT prime Q_C = 2⁵² − 4095; strict finality / SMT-root domain separation.',
      'crypto.p3': 'Per-replica Fiat-Shamir short-MLWE proof verified prior to partial share release.',
      'crypto.p4': 'Derived from proposer CSPRNG block_entropy—nearly 2× CA/B Forum’s 64-bit floor.',
      'econ.title': 'Burn QTN to mint Gas. Earn by securing roots.',
      'econ.lead': 'Every issuance and key derivation settles in capacity-anchored Gas, minted exclusively by burning QTN—with zero fiat oracles, zero free staking quotas, and zero reverse redemption. 75% of every burn is permanently removed from supply; 25% recycles over a 30-day EMA into the five Proof-of-Service pools.',
      'econ.slMtc': '7-day MTC certificates / day',
      'econ.costMtc': '2 Gas each · IETF PLANTS / CQRP short-lived',
      'econ.slX509': '90-day X.509 certificates / day',
      'econ.costX509': '120 Gas each · RFC 9881 threshold ML-DSA-65',
      'econ.slVetkd': 'PQ-vetKD derivations / day',
      'econ.costVetkd': '50 Gas each · threshold MLWE-KEM derivation',
      'econ.slRate': 'Assumed mint rate (QTN per 1,000 Gas)',
      'econ.costRate': 'On-chain rate: validator median floor + hourly stock-flow controller',
      'econ.preEarly': 'Early network',
      'econ.preBal': 'Zero net inflation',
      'econ.preScale': '~50M burned / yr',
      'econ.kpiBurn': 'QTN BURNED / YEAR',
      'econ.kpiDelta': 'NET SUPPLY CHANGE / YEAR',
      'econ.kpiNetBurn': 'PERMANENT NET BURN (75%)',
      'econ.kpiNetSub': 'Self-dealing wash burns always lose 75% of QTN',
      'econ.kpiBudget': 'SECURITY BUDGET / YEAR',
      'econ.poolsTitle': 'FIVE-POOL PROOF-OF-SERVICE SPLIT',
      'econ.perDay': ' / day',
      'econ.deltaNeg': 'Net deflation · burn outpaces 3.942M tail + 25% recycling',
      'econ.deltaZero': 'Exact equilibrium · 75% net burn = 3.942M perpetual tail',
      'econ.deltaPos': 'Net issuance · 3.942M tail + 25% recycling − burn',
      'econ.recycled': 'Includes {n} recycled QTN',
      'econ.zeroGasStrong': 'REVOCATION ALWAYS COSTS 0 GAS',
      'econ.zeroGasText': ' · Prepaid at issuance and exempt from block rate limits—compromised keys never wait on an account balance.',
      'pool.val': 'L1 Validators',
      'pool.sig': 'L2 Signers',
      'pool.arc': 'MTC Archive',
      'pool.tre': 'Treasury',
      'pool.ins': 'Insurance*',
      'econ.insNote': '*Insurance pool balance above 5% of total supply is auto-burned (excluded from EMA recycling).',
      'qs.title': 'Run a local post-quantum CA in four steps.',
      'qs.lead': 'The single-host Devnet runs qtn-core (PoS-BFT ledger, threshold CA, and 39 HTTP routes, RFC 8555 ACME v2 included) plus qtn-cli (keys, COSE_Sign1 transactions, and light-client Merkle proofs across restarts). The workspace also builds the RFC-001 multi-host stack (qtn-validator, qtn-signer, qtn-gateway) and the qtn-mpc / qtn-zk libraries.',
      'qs.tabBuild': '1. Build & test',
      'qs.tabNode': '2. Start a node',
      'qs.tabCli': '3. Keys & Gas',
      'qs.tabProof': '4. Verify a proof',
      'road.title': 'Shipped in Devnet v0.5.0 vs. Mainnet security gates.',
      'road.lead': 'Public trust infrastructure cannot afford vague claims. qtn-core v0.5.0 is a multi-host testnet-ready prototype: a persistent single-host Devnet plus the RFC-001 M1–M4 Commonware multi-host stack, Plonky3 STARK circuits, and Profile P2 dealerless MPC—built for testnet integration, not production secrets or real assets.',
      'road.shippedTag': 'SHIPPED TODAY · DEVNET v0.5.0',
      'road.gatesTag': 'REQUIRED BEFORE MAINNET',
      'road.s1t': 'End-to-end ACME v2 & WebPKI issuance',
      'road.s1d': 'ML-DSA-65 and ES256 accounts, SSRF-guarded HTTP-01, DNS-01 wildcards, keyChange + pqLock, RFC 8659 CAA, dynamic RFC 9773 ARI, and Root-signed Issuing CA CRLs.',
      'road.s2t': 'Block-sealed ledger & replayable V7 state',
      'road.s2d': 'Every state mutation settles in a finalized block as a signed COSE_Sign1 transaction or typed SystemOp. replay_block reproduces every V7 state root, with light-client account proofs.',
      'road.s3t': 'Atomic CBOR persistence & WAL tombstones',
      'road.s3d': 'Integer-keyed canonical RFC 8949 CBOR snapshots (state.cbor, schema v10), 0600 devnet key files, and per-replica fsynced WAL signing tombstones.',
      'road.s4t': 'Independent OpenSSL 4.1+ & 16-stage E2E suite',
      'road.s4d': '159 release workspace tests, an external OpenSSL 4.1+ X.509v3/CRL verifier, and a 16-stage live ACME v2 + cold-restart + CLI verification suite.',
      'road.s5t': 'RFC-001 multi-host BFT stack & Profile P2 MPC',
      'road.s5d': 'Standalone qtn-validator / qtn-signer / qtn-gateway, Commonware Simplex BFT over PQ-hybrid X25519 + ML-KEM-768 + ML-DSA-65 transport, dealerless Profile P2 DKG / offline Nonce MPC / private rejection (opened_z_slots == 1), and a 64 L1 + 13 L2 Byzantine chaos simulator.',
      'road.s6t': 'Plonky3 STARK circuits & lattice security audit',
      'road.s6d': 'ReshareDealAir / ReshareAccAir / SignDisputeAir / tight VetKdCiphertextAir / FinalityAggregateAir circuits, qtn-signer --mpc-self-test, and reproducible Core-SVP / PQ-vetKD / STARK soundness audit script.',
      'road.g1t': 'Audited multi-host BFT fleets & PQ mTLS',
      'road.g1d': 'Commonware Simplex multi-host BFT with PQ-hybrid X25519 + ML-KEM-768 + ML-DSA-65 transport is implemented for the testnet. Mainnet requires independent cross-cloud validator fleets plus external safety/liveness proofs and cryptographic audits.',
      'road.g2t': 'Audited Profile P2 dealerless MPC DKG',
      'road.g2d': 'Profile P2 dealerless DKG, Shamir + edaBits offline Nonce MPC, and private rejection (opened_z_slots == 1) are implemented for the testnet. Mainnet requires independent third-party cryptographic audit and formal malicious-secure proofs with identifiable abort.',
      'road.g3t': 'Multi-vantage domain validation (MPIC)',
      'road.g3d': 'CAA and HTTP-01 / DNS-01 challenges currently check from a single network vantage point. CA/B Forum MPIC compliance requires multi-ASN corroboration.',
      'road.g4t': 'FIPS 140-3 Level 3 HSMs, audits & formal proofs',
      'road.g4d': 'Certified FIPS 140-3 Level 3 HSM cosigning for Track A, WebTrust/ETSI audits, dense PLANTS MTC storage, external cryptographic audit, and formal ROS / vetKD proofs.',
      'foot.github': 'GitHub',
      'foot.whitepaper': 'Whitepaper',
      'foot.blueprint': 'Blueprint',
      'foot.gov': 'Governance',
      'foot.guide': 'User Guide',
      'foot.api': 'API Reference (39)',
      'foot.acct': 'AccountId Spec',
      'foot.brand': 'Brand Kit',
    },
    zh: {
      pageTitle: 'QuantumTrust Network | 门限后量子证书颁发机构与链上信任根',
      metaDesc: '锚定在可重放 PoS-BFT 账本上的门限后量子证书颁发机构：11-of-16 门限 ML-DSA-65 根密钥、标准 ACME v2 自动签发、一亿张证书规模下不足 1 KB 的稀疏默克尔证明与 0 Gas 预付吊销。',
      ogTitle: 'QuantumTrust Network — 信任交给门限，而非单点密钥库。',
      ogDesc: '锚定在可重放 PoS-BFT 账本上的后量子 CA：ML-DSA-65 根密钥须满 11/16 门限达成一致方可签名，每次签发与吊销封入终局区块，直接兼容标准 ACME v2。',
      twitterDesc: '信任交给门限，而非单点密钥库。11-of-16 门限 ML-DSA-65 根密钥、双轨信任根架构与标准 ACME v2 自动签发。',
      skip: '跳至正文',
      'nav.arch': '双轨信任根',
      'nav.crypto': '密码学架构',
      'nav.econ': '经济模型',
      'nav.roadmap': '演进路线',
      'nav.menu': '菜单',
      'nav.close': '关闭',
      'cta.devnet': '运行 Devnet',
      'cta.whitepaper': '阅读白皮书',
      'deadline.days': '距 Chrome 停止信任 P-256 CA 密钥还有 {n} 天 · 2027-03-15',
      'deadline.day': '距 Chrome 停止信任 P-256 CA 密钥还有 1 天 · 2027-03-15',
      'deadline.past': 'Chrome 已停止信任 P-256 CA 密钥 · 自 2027-03-15 起',
      'hero.line1': '信任交给门限，',
      'hero.line2': '而非',
      'hero.accent': '单点密钥库。',
      'hero.sub': '开源的后量子门限证书颁发机构，锚定在可重放的 PoS-BFT 区块链之上。ML-DSA-65 根密钥拆分为 16 个独立分片，须满 11 方达成一致方可签发——直接兼容标准 ACME v2 客户端，提供不足 1 KB 的极速握手证明与永久免费的紧急吊销。',
      'hero.axis': '4×4 整数格 · y = x 对称',
      'hero.prompt': '门限容错实测 · 允许最多 5 个分片离线',
      'hero.plateDesc': '点击任意格点切换签名方在线状态。最多 5 个分片离线时根仍正常签名；第 6 个离线则立即停签（故障闭锁，绝不降级）。',
      'hero.reset': '恢复 11/16',
      'hero.drop': '离线 1 个节点',
      'quorum.ok': '门限达成 {n}/16',
      'quorum.unmet': '门限不足 {n}/16',
      'quorum.stateOk': '正常签名 · {n} 个在线',
      'quorum.stateErr': '已停签 · 还差 {m} 个',
      'quorum.share': '签名方 ({r},{c})：{s}',
      'quorum.online': '在线',
      'quorum.offline': '离线',
      'spec.org': 'O=QuantumTrust Authority · Devnet 原型',
      'spec.alg': '签名算法',
      'spec.eku': 'EKU 隔离',
      'spec.slot': '终局槽位',
      'spec.status': '签名状态',
      'caa.label': '生成 DNS CAA 授权记录预览 (RFC 8659)',
      'caa.recordLabel': 'CAA 资源记录 · 签发完成前 8 小时内强制复核',
      'caa.wild': '通配符域名 (issuewild)',
      'caa.hint': '迁移期间请与现有 CA 的 CAA 记录并存发布——若域名仅保留 quantumtrust.network 一条授权，所有其他公共 CA 都将按规范拒绝签发与续期。',
      'caa.standards': '底层协议与 PKI 标准',
      'btn.copy': '复制',
      'btn.copied': '已复制',
      'btn.copyFail': '复制失败',
      'arch.title': '同一层链上终局，并行驱动双轨信任根。',
      'arch.lead': '新根进入主流浏览器往往需要数年合规审计，但机器与服务间的后量子身份认证刻不容缓。QuantumTrust 在同一套 PoS-BFT 账本上并行运行两条信任根：率先上线、由轻客户端直接对照链上终局校验的主权根；以及从创世块起即严格遵循浏览器根库规范的公共 WebPKI 根。',
      'arch.caption': '左侧银轨：Track A 公共 WebPKI 根。右侧金轨：Track B 主权原生根。底层共享 43-of-64 PoS-BFT 格密码终局平面。',
      'arch.tabB': 'Track B · 主权原生根',
      'arch.tabA': 'Track A · 公共 WebPKI 根',
      'arch.bSummary': '率先上线，面向无需等待浏览器根库排期的机器间零信任场景。任何集成轻客户端的服务均可离线对照 43-of-64 区块终局独立验签，专为 AI Agent 凭证、多云 mTLS、端到端加密工作台、IoT 设备群与门限机密密钥派生构建。',
      'arch.aSummary': '从第一张证书起即严守浏览器根库基线：严格隔离的纯 serverAuth EKU、含首尾不超过 100 天的有效期、动态 RFC 9773 续期指示 (ARI) 与独立镜像共签，对标 Chrome 抗量子根计划 (CQRP) 及 Mozilla、Apple 根库准入要求。',
      'arch.relying': '依赖方',
      'arch.custody': '密钥托管',
      'arch.verify': '校验方式',
      'arch.extra': '机密计算原语',
      'arch.format': '证书格式',
      'arch.revocation': '吊销机制',
      'arch.bRelying': 'AI Agent 协作网络 (PQ-ICCSA)、SPIFFE/mTLS 服务网格、端到端加密私密工作台 (dMsg 端密)、IoT 与 Web3 RPC 节点。',
      'arch.bCustody': '门限 ML-DSA-65（根 11-of-16，签发 CA 9-of-13），由可罚没的 QTN 节点质押提供经济安全担保。',
      'arch.bVerify': '完全离线验签：轻客户端核验 43-of-64 格密码终局签名 + 稀疏默克尔包含证明（一亿张活跃证书下仍不足 1 KB）。',
      'arch.bExtra': 'PQ-vetKD：9-of-13 门限 MLWE-KEM，每个副本必须先校验 Fiat-Shamir 零知识良构证明方可释放派生分片（单密钥上限 2²⁰ 次，实验性）。',
      'arch.aRelying': '主流公共浏览器（目标准入 Chrome CQRP / CCADB）、公网 HTTPS 服务端、未经修改的标准 RFC 8555 ACME v2 客户端。',
      'arch.aCustody': '主网架构：由非营利机构 QuantumTrust Authority 运营，在经认证的 FIPS 140-3 Level 3 HSM 上执行 t-of-n 硬件共签（Devnet v0.5.0 为纯软件原型）。',
      'arch.aFormat': '遵循 IETF PLANTS 的默克尔树证书（7 天短期证书 + ARI），并提供 RFC 9881 ML-DSA-65 标准 X.509 兼容回退（Devnet 采用稀疏树原型）。',
      'arch.aRevocation': '恒为 0 Gas（签发时预付）且豁免出块限速。叶证书吊销列表位于 /pki/crl.pem；签发 CA 自身由根签名的吊销列表位于 /pki/root-crl.pem。',
      'crypto.title': '从根密钥到区块终局，全栈格密码硬化。',
      'crypto.lead': '根 CA、签发 CA 与叶证书统一采用 ML-DSA-65；区块终局、节点间 RPC 与机密密钥派生全部构建在模格（Module-LWE/MSIS）之上。共识状态机仅允许带溢出检查的确定性整数运算，从根源杜绝浮点舍入分叉。',
      'crypto.plateTitle': '11-of-16 门限 ML-DSA-65',
      'crypto.plateMeta': '6×6 满秩 Pedersen 盲化 · ker(Bᵀ) = {0}',
      'crypto.lockTitle': 'pq_lock：不可逆的后量子账户棘轮',
      'crypto.lockDesc': '支持以现有 ES256 通行密钥（Passkey）或标准 ACME 客户端平滑接入，经 keyChange 轮换至 ML-DSA-65 后开启 pq_lock。一旦封入区块，所有状态变更路径将永久拒绝经典 ES256 签名。',
      'crypto.lockPolicy': '账户鉴权策略',
      'crypto.lockIdle': '点击「ML-DSA-65 + lock」启用单向棘轮。',
      'crypto.lockEngaged': '棘轮已锁定 (pq_lock = true)。试着点击 ES256 发起经典签名。',
      'crypto.lockRejected': '已拒绝：经典 COSE -7 (ES256) 签名权限已永久关闭。',
      'crypto.lockReset': '重置模拟',
      'crypto.smtTitle': '一亿张活跃证书，包含证明仍不足 1 KB',
      'crypto.smtDesc': '证明体积仅随证书规模呈对数增长：256 层 SHA3-256 稀疏默克尔树，由 110 B 固定头与每个非空兄弟节点 32 B 组成。v0.5.0 原型预期体积：',
      'crypto.smtAxis': '活跃证书规模（对数刻度）',
      'crypto.paramsTitle': '公开可审计参数与可重放 V7 状态根',
      'crypto.paramsDesc': '链上账本是唯一事实来源：网关的每次状态变更均作为类型化 SystemOp 封入区块，确定性重放可逐块复现 V7 状态根。以下比特安全度为内部 core-SVP 估算值，尚待外部密码学审计。',
      'crypto.p1': 'f + 1 均匀 U[-4, 4] 模 9 求和，仅导出截断值 w₁，被拒槽位即刻清零。',
      'crypto.p2': '52-bit NTT 素数 Q_C = 2⁵² − 4095；区块终局与 SMT 根签名严格域分离。',
      'crypto.p3': '每个副本在释放派生分片前强制校验 Fiat-Shamir 短向量 MLWE 证明。',
      'crypto.p4': '取自出块节点 CSPRNG block_entropy，接近 CA/B Forum 64-bit 熵下限的两倍。',
      'econ.title': '销毁 QTN 铸造 Gas，提供服务获取奖励。',
      'econ.lead': '每一次证书签发与密钥派生均以容量锚定的 Gas 结算，而 Gas 唯一的生成方式是销毁 QTN——无外部法币预言机、无质押免费额度、无反向赎回。每笔销毁的 75% 永久退出流通，25% 经 30 天指数移动平均（EMA）平滑注入五个服务池。',
      'econ.slMtc': '每日 7 天期 MTC 证书量',
      'econ.costMtc': '每张 2 Gas · IETF PLANTS / CQRP 短期证书',
      'econ.slX509': '每日 90 天期 X.509 证书量',
      'econ.costX509': '每张 120 Gas · RFC 9881 门限 ML-DSA-65',
      'econ.slVetkd': '每日 PQ-vetKD 密钥派生次数',
      'econ.costVetkd': '每次 50 Gas · 门限 MLWE-KEM 机密派生',
      'econ.slRate': '假设铸造汇率（QTN / 1,000 Gas）',
      'econ.costRate': '链上定价：验证者中位数底价 + 每小时存量-流量控制器',
      'econ.preEarly': '早期冷启动',
      'econ.preBal': '零净通胀均衡',
      'econ.preScale': '年销毁约 5,000 万',
      'econ.kpiBurn': '年销毁 QTN 总量',
      'econ.kpiDelta': '年净供应量变化',
      'econ.kpiNetBurn': '永久净销毁 (75%)',
      'econ.kpiNetSub': '自买自卖刷量销毁必定净亏 75% QTN',
      'econ.kpiBudget': '年安全预算总额',
      'econ.poolsTitle': '五池 Proof-of-Service 激励分配',
      'econ.perDay': ' / 日',
      'econ.deltaNeg': '净通缩 · 总销毁超过 3.942M 尾部增发 + 25% 回流',
      'econ.deltaZero': '精确均衡 · 75% 永久净销毁恰好抵消 3.942M 尾部增发',
      'econ.deltaPos': '净增发 · 3.942M 尾部增发 + 25% 回流 − 总销毁',
      'econ.recycled': '含 25% 回流 {n} QTN',
      'econ.zeroGasStrong': '证书吊销恒为 0 GAS',
      'econ.zeroGasText': ' · 签发时已完成预付且豁免出块限速——私钥泄露应急响应绝不因账户余额受阻。',
      'pool.val': 'L1 验证者',
      'pool.sig': 'L2 门限签名者',
      'pool.arc': 'MTC 归档镜像',
      'pool.tre': '合规国库',
      'pool.ins': '误签保险*',
      'econ.insNote': '*保险池超出总流通量 5% 上限的溢出部分自动销毁（且不计入 EMA 回流）。',
      'qs.title': '四步在本地跑通后量子门限 CA。',
      'qs.lead': '单机 Devnet 由 qtn-core（PoS-BFT 账本、门限 CA 与全部 39 个 HTTP 路由，含标准 RFC 8555 ACME v2）和 qtn-cli（密钥生成、COSE_Sign1 交易签名与跨重启轻客户端默克尔证明校验）组成。工作区同时编译 RFC-001 多机栈（qtn-validator、qtn-signer、qtn-gateway）以及 qtn-mpc / qtn-zk 库。',
      'qs.tabBuild': '1. 编译与测试',
      'qs.tabNode': '2. 启动节点',
      'qs.tabCli': '3. 密钥与 Gas',
      'qs.tabProof': '4. 校验证明',
      'road.title': 'Devnet v0.5.0 已交付能力与主网安全门槛。',
      'road.lead': '公共信任基础设施容不得模糊承诺。qtn-core v0.5.0 是多主机测试网就绪原型：支持持久化的单机 Devnet 加 RFC-001 M1–M4 Commonware 多机栈、Plonky3 STARK 电路与 Profile P2 无发牌方 MPC，仅供测试网联调与集成验证，请勿用于生产环境或托管真实资产。',
      'road.shippedTag': '当前已实现 · DEVNET v0.5.0',
      'road.gatesTag': '主网上线前置门槛',
      'road.s1t': '完整的 ACME v2 与 WebPKI 签发闭环',
      'road.s1d': '支持 ML-DSA-65 与 ES256 账户、带私网 SSRF 拦截的 HTTP-01、DNS-01 泛域名验证、keyChange + pqLock、RFC 8659 CAA、动态 ARI 及根签名的签发 CA 吊销列表。',
      'road.s2t': '全量入块账本与可重放 V7 状态根',
      'road.s2d': '每一次账本状态变更均以 COSE_Sign1 签名交易或类型化 SystemOp 封入终局区块；replay_block 可逐块复现 V7 状态根，并支持轻客户端账户证明。',
      'road.s3t': '原子化 CBOR 快照与 WAL 墓碑持久化',
      'road.s3d': '采用整数键规范化 RFC 8949 CBOR 快照（state.cbor，schema v10）、0600 权限密钥存储，以及每副本独立 fsync 落盘的 WAL 签名墓碑日志。',
      'road.s4t': 'OpenSSL 4.1+ 独立复核与 16 阶段实机 E2E',
      'road.s4d': '通过 159 项 release 工作区测试、外部 OpenSSL 4.1+ X.509v3/CRL 独立校验脚本，以及覆盖冷重启的 16 阶段实机 ACME v2 与 CLI 端到端测试。',
      'road.s5t': 'RFC-001 多机 BFT 栈与 Profile P2 MPC',
      'road.s5d': '独立进程 qtn-validator / qtn-signer / qtn-gateway，Commonware Simplex 多机 BFT 与 X25519 + ML-KEM-768 + ML-DSA-65 混合后量子传输，Profile P2 无发牌方 DKG / 离线 Nonce MPC / 私有拒绝判定（opened_z_slots == 1），以及 64 L1 + 13 L2 拜占庭混沌仿真器。',
      'road.s6t': 'Plonky3 STARK 电路与格密码安全审计',
      'road.s6d': 'ReshareDealAir / ReshareAccAir / SignDisputeAir / 紧致 VetKdCiphertextAir / FinalityAggregateAir 电路、qtn-signer --mpc-self-test，以及可复现 Core-SVP / PQ-vetKD / STARK 安全性审计脚本。',
      'road.g1t': '经审计的多机 BFT 集群与后量子 mTLS',
      'road.g1d': 'Commonware Simplex 多机 BFT 与 X25519 + ML-KEM-768 + ML-DSA-65 混合后量子传输已为测试网实现；主网仍需跨云独立验证者集群、外部安全/活性证明与密码学审计。',
      'road.g2t': '经审计的 Profile P2 无发牌方 MPC DKG',
      'road.g2d': 'Profile P2 无发牌方 DKG、Shamir + edaBits 离线 Nonce MPC 与私有拒绝判定（opened_z_slots == 1）已为测试网实现；主网仍需独立第三方密码学审计及带可识别中止的形式化抗恶意证明。',
      'road.g3t': '多网络视角域名控制权交叉核验 (MPIC)',
      'road.g3d': '当前 CAA 与 HTTP-01 / DNS-01 挑战仅从单一网络视角发起查询。主网满足 CA/B Forum MPIC 合规须跨多个独立自治系统 (ASN) 多点交叉核验。',
      'road.g4t': 'FIPS 140-3 L3 硬件 HSM、合规审计与形式化证明',
      'road.g4d': '包括 Track A 的认证 FIPS 140-3 Level 3 HSM 硬件共签、WebTrust/ETSI 审计、稠密 PLANTS MTC 树存储、第三方密码学审计，以及 ROS 与 vetKD 形式化安全证明。',
      'foot.github': 'GitHub 仓库',
      'foot.whitepaper': '白皮书',
      'foot.blueprint': '协议蓝图',
      'foot.gov': '治理与权责',
      'foot.guide': '用户指南',
      'foot.api': 'API 参考 (39)',
      'foot.acct': 'AccountId 规范',
      'foot.brand': '品牌资产',
    },
  };

  let currentLang = detectInitialLang();
  let quorumState = [...CANONICAL_QUORUM];
  let pqLocked = false;
  let lastAnnouncedCopyMsg = '';
  const copyTimers = new WeakMap();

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

  /* 1. Countdown to Chrome's ECDSA P-256 CA key distrust (announced 2026-12-03, effective 2027-03-15 UTC) */
  function renderCountdown() {
    const el = document.getElementById('deadline-text');
    if (!el) return;
    const now = new Date();
    const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    const targetUtc = Date.UTC(2027, 2, 15); // March 15, 2027
    const days = Math.ceil((targetUtc - todayUtc) / 86_400_000);
    if (days > 1) el.textContent = fmt('deadline.days', { n: days });
    else if (days === 1) el.textContent = t('deadline.day');
    else el.textContent = t('deadline.past');
  }

  /* 2. Hero headline (two-line structure with single-family gold emphasis) */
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
      if (I18N[currentLang][key] !== undefined) {
        el.textContent = I18N[currentLang][key];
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
    renderRatchet();
    renderErot();

    try {
      window.localStorage.setItem('qtn_lang', currentLang);
    } catch {
      // ignore storage errors
    }
  }

  /* 5. Interactive 11-of-16 Quorum Q Lattice */
  function initQuorum() {
    const grid = document.getElementById('quorum-grid');
    if (!grid) return;

    for (let i = 0; i < 16; i += 1) {
      const r = Math.floor(i / 4);
      const c = i % 4;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'share-btn';
      btn.dataset.index = String(i);
      if (i === 10 || i === 15) btn.dataset.tail = 'true';
      btn.setAttribute('aria-label', `Share (${r},${c})`);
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

    document.getElementById('quorum-fault')?.addEventListener('click', () => {
      const activeIdx = quorumState.findIndex((v) => v > 0);
      if (activeIdx !== -1) {
        quorumState[activeIdx] = 0;
        renderQuorum();
      }
    });
  }

  function renderQuorum() {
    const grid = document.getElementById('quorum-grid');
    const pill = document.getElementById('quorum-pill');
    const statusText = document.getElementById('quorum-state-text');
    if (!grid || !pill || !statusText) return;

    const active = quorumState.filter((v) => v > 0).length;
    const valid = active >= QUORUM_THRESHOLD;
    const hasBridge = quorumState[10] > 0 && quorumState[15] > 0;

    grid.dataset.valid = String(valid);
    grid.dataset.bridge = String(hasBridge);

    grid.querySelectorAll('.share-btn').forEach((btn) => {
      const idx = Number(btn.dataset.index);
      const on = quorumState[idx] > 0;
      const r = Math.floor(idx / 4);
      const c = idx % 4;
      btn.setAttribute('aria-pressed', String(on));
      btn.setAttribute('aria-label', fmt('quorum.share', { r, c, s: t(on ? 'quorum.online' : 'quorum.offline') }));
    });

    pill.dataset.valid = String(valid);
    pill.textContent = fmt(valid ? 'quorum.ok' : 'quorum.unmet', { n: active });
    statusText.textContent = valid
      ? fmt('quorum.stateOk', { n: active })
      : fmt('quorum.stateErr', { m: QUORUM_THRESHOLD - active });
    statusText.dataset.state = valid ? 'ok' : 'err';
  }

  /* 6. RFC 8659 DNS CAA Record Builder */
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
        .replace(/^\*\./, '')
        .replace(/\.+$/, '');
      const clean = raw.replace(/[^a-z0-9.-]/g, '') || 'example.com';
      const tag = wild.checked ? 'issuewild' : 'issue';
      out.textContent = `${clean}. IN CAA 0 ${tag} "quantumtrust.network"`;
    };

    input.addEventListener('input', update);
    wild.addEventListener('change', update);
    update();
  }

  /* 7. Copy Button via Invoker Commands + single-path fallback (modern-web-guidance: copy-button) */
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
    if (message === lastAnnouncedCopyMsg) message += '\u00A0'; // VoiceOver repeat announcement fix
    lastAnnouncedCopyMsg = message;

    if (tip) tip.textContent = '';
    void button.offsetWidth;
    button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
    button.textContent = ok ? `✓ ${t('btn.copied')}` : t('btn.copyFail');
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
        button.textContent = t('btn.copy');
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
        // fall through to error status
      }
      reportCopy(button, false);
    }
  }

  function initCopyButtons() {
    // Register only ONE listener path so a click never copies twice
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

  /* 8. Accessible Tabs (focusgroup + hidden="until-found" + beforematch + keyboard fallback) */
  function initTabs() {
    const hasNativeFocusgroup = Object.hasOwn(HTMLElement.prototype, 'focusGroup');

    document.querySelectorAll('[data-tabs]').forEach((root) => {
      const tablist = root.querySelector('[role="tablist"]');
      const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
      const panels = Array.from(root.querySelectorAll(':scope > .tabpanels-stack > [role="tabpanel"]'));

      function selectTab(selected, { scroll = true } = {}) {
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
            panel.tabIndex = 0;
          } else {
            panel.hidden = 'until-found';
            panel.removeAttribute('tabindex');
          }
        });

        if (scroll) {
          try {
            selected.scrollIntoView({ block: 'nearest', inline: 'nearest', container: 'nearest' });
          } catch {
            selected.scrollIntoView({ block: 'nearest', inline: 'nearest' });
          }
        }
      }

      tabs.forEach((tab) => {
        tab.addEventListener('click', () => selectTab(tab));
        // Selection follows focus when arrowing through tabs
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

      // Sync tab selection when native Find-in-Page matches inside hidden="until-found" panel
      panels.forEach((panel, i) => {
        panel.addEventListener('beforematch', () => {
          selectTab(tabs[i]);
        });
      });
    });
  }

  /* 9. pq_lock One-Way Ratchet Micro-Demo */
  function initRatchet() {
    const btnEs = document.getElementById('ratchet-es');
    const btnMl = document.getElementById('ratchet-ml');
    const reset = document.getElementById('ratchet-reset');
    if (!btnEs || !btnMl || !reset) return;

    btnMl.addEventListener('click', () => {
      pqLocked = true;
      renderRatchet('engaged');
    });

    btnEs.addEventListener('click', () => {
      if (!pqLocked) return;
      btnEs.classList.remove('ratchet-shake');
      void btnEs.offsetWidth;
      btnEs.classList.add('ratchet-shake');
      renderRatchet('rejected');
    });

    reset.addEventListener('click', () => {
      pqLocked = false;
      renderRatchet('idle');
    });
  }

  function renderRatchet(mode) {
    const status = document.getElementById('ratchet-status');
    const btnEs = document.getElementById('ratchet-es');
    const btnMl = document.getElementById('ratchet-ml');
    const row = document.getElementById('ratchet-msg-row');
    const msg = document.getElementById('ratchet-msg');
    const reset = document.getElementById('ratchet-reset');
    if (!status || !btnEs || !btnMl || !row || !msg || !reset) return;

    if (!pqLocked) {
      status.dataset.locked = 'false';
      status.textContent = 'DUAL-ALG';
      btnEs.dataset.active = 'true';
      btnEs.dataset.disabledVisual = 'false';
      btnMl.dataset.active = 'false';
      row.dataset.tone = 'idle';
      msg.textContent = t('crypto.lockIdle');
      reset.hidden = true;
    } else {
      status.dataset.locked = 'true';
      status.textContent = 'PQ-LOCKED';
      btnEs.dataset.active = 'false';
      btnEs.dataset.disabledVisual = 'true';
      btnMl.dataset.active = 'true';
      reset.hidden = false;
      if (mode === 'rejected') {
        row.dataset.tone = 'err';
        msg.textContent = t('crypto.lockRejected');
      } else {
        row.dataset.tone = 'ok';
        msg.textContent = t('crypto.lockEngaged');
      }
    }
  }

  /* 10. Pure-Integer BigInt E-RoT Pure-BME Economics Simulator */
  const PRESETS = {
    early:    { mtc: 20_000,  x509: 1_000,  vetkd: 2_000,  rate: 10 },
    balanced: { mtc: 100_000, x509: 3_000,  vetkd: 8_000,  rate: 15 }, // exact 5,256,000 burn -> 0 net delta!
    scale:    { mtc: 250_000, x509: 10_000, vetkd: 20_000, rate: 50 }, // 49,275,000 burn/yr (~50M blueprint example)
  };

  function syncRangeFallback(slider) {
    if (CSS.supports('accent-color', 'auto')) return;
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
        syncRangeFallback(sl);
        renderErot();
      });
    });

    document.querySelectorAll('[data-preset]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const p = PRESETS[btn.dataset.preset];
        if (!p) return;
        const map = { 'sl-mtc': p.mtc, 'sl-x509': p.x509, 'sl-vetkd': p.vetkd, 'sl-rate': p.rate };
        Object.entries(map).forEach(([id, v]) => {
          const sl = document.getElementById(id);
          if (sl) {
            sl.value = String(v);
            syncRangeFallback(sl);
          }
        });
        renderErot();
      });
    });
  }

  function renderErot() {
    const mtcEl = document.getElementById('sl-mtc');
    const x509El = document.getElementById('sl-x509');
    const vetkdEl = document.getElementById('sl-vetkd');
    const rateEl = document.getElementById('sl-rate');
    if (!mtcEl || !x509El || !vetkdEl || !rateEl) return;

    const mtc = BigInt(mtcEl.value);
    const x509 = BigInt(x509El.value);
    const vetkd = BigInt(vetkdEl.value);
    const ratePer1k = BigInt(rateEl.value);

    const perDaySuffix = t('econ.perDay');
    document.getElementById('val-mtc').textContent = `${formatInt(mtc)}${perDaySuffix}`;
    document.getElementById('val-x509').textContent = `${formatInt(x509)}${perDaySuffix}`;
    document.getElementById('val-vetkd').textContent = `${formatInt(vetkd)}${perDaySuffix}`;
    document.getElementById('val-rate').textContent = `${formatInt(ratePer1k)} QTN`;

    // Deterministic integer consensus math (matching crates/qtn-core/src/chain_kernel.rs)
    const dailyGas = mtc * 2n + x509 * 120n + vetkd * 50n;
    const annualGas = dailyGas * DAYS_PER_YEAR;
    const annualBurnQtn = (annualGas * ratePer1k) / 1000n;
    const recycledQtn = (annualBurnQtn * 2500n) / 10000n; // alpha = 25% EMA recycle
    const permanentNetBurn = annualBurnQtn - recycledQtn; // 75% net burn
    const securityBudget = PERPETUAL_TAIL_YEAR_QTN + recycledQtn;
    const netSupplyDelta = securityBudget - annualBurnQtn;

    document.getElementById('out-burn').textContent = formatInt(annualBurnQtn);
    document.getElementById('out-gas-day').textContent = `${formatInt(dailyGas)} Gas${perDaySuffix}`;

    const deltaEl = document.getElementById('out-delta');
    const deltaSign = netSupplyDelta > 0n ? '+' : '';
    deltaEl.textContent = `${deltaSign}${formatInt(netSupplyDelta)}`;
    deltaEl.dataset.tone = netSupplyDelta <= 0n ? 'deflate' : 'idle';

    const deltaNote = document.getElementById('out-delta-note');
    if (netSupplyDelta < 0n) deltaNote.textContent = t('econ.deltaNeg');
    else if (netSupplyDelta === 0n) deltaNote.textContent = t('econ.deltaZero');
    else deltaNote.textContent = t('econ.deltaPos');

    document.getElementById('out-net75').textContent = formatInt(permanentNetBurn);
    document.getElementById('out-budget').textContent = formatInt(securityBudget);
    document.getElementById('out-recycle').textContent = fmt('econ.recycled', { n: formatInt(recycledQtn) });

    // Five-pool split: 35 / 40 / 15 / 7 / 3
    document.getElementById('pool-val-qtn').textContent = formatCompactQtn((securityBudget * 35n) / 100n);
    document.getElementById('pool-sig-qtn').textContent = formatCompactQtn((securityBudget * 40n) / 100n);
    document.getElementById('pool-arc-qtn').textContent = formatCompactQtn((securityBudget * 15n) / 100n);
    document.getElementById('pool-tre-qtn').textContent = formatCompactQtn((securityBudget * 7n) / 100n);
    document.getElementById('pool-ins-qtn').textContent = formatCompactQtn((securityBudget * 3n) / 100n);
  }

  /* 11. Mobile Drawer + Language Switcher */
  function initChrome() {
    document.querySelectorAll('[data-lang-btn]').forEach((btn) => {
      btn.addEventListener('click', () => applyLanguage(btn.dataset.langBtn));
    });

    const menuBtn = document.getElementById('mobile-menu-btn');
    const drawer = document.getElementById('mobile-drawer');
    if (menuBtn && drawer) {
      menuBtn.addEventListener('click', () => {
        const opening = drawer.hidden;
        drawer.hidden = !opening;
        menuBtn.setAttribute('aria-expanded', String(opening));
        menuBtn.textContent = opening ? t('nav.close') : t('nav.menu');
      });
      drawer.querySelectorAll('a').forEach((link) => {
        link.addEventListener('click', () => {
          drawer.hidden = true;
          menuBtn.setAttribute('aria-expanded', 'false');
          menuBtn.textContent = t('nav.menu');
        });
      });
    }
  }

  initQuorum();
  initCaaBuilder();
  initCopyButtons();
  initTabs();
  initRatchet();
  initErot();
  initChrome();
  applyLanguage(currentLang);
})();
