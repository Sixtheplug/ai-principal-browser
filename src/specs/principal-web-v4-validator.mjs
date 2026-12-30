import crypto from "node:crypto";
import { loadRailConfig, fail } from "../rails/capital-rails-common.mjs";

const ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const SIG_RE = /^0x[0-9a-fA-F]{128,130}$/;
const CID_V1_BASE32_RE = /^(?:ipfs:\/\/)?b[a-z2-7]{52,}$/;
const CID_V0_RE = /^(?:ipfs:\/\/)?Qm[1-9A-HJ-NP-Za-km-z]{44}$/;
const CANONICAL_OS_TREASURY = "0x18a0a42e554877602606c981f466e72919f1b072";
const FORM_FACTORS = new Set(["gantry_manipulator", "radial_omnidirectional", "modular_swarm", "exposed_hotswap_core"]);
const VERDICTS = new Set(["merged", "pruned", "active"]);
const REPLICATION_TIERS = new Set(["local_tee", "multi_region", "delay_tolerant_offworld"]);
const FRAME_TYPES = new Set(["LATENT_VECTOR", "WEIGHT_DELTA", "FORMAL_PROOF", "MICRO_BID"]);

// --- Zero-dependency Keccak-256 + secp256k1 ECDSA recovery (#458) ---
const KECCAK_ROUNDS = 24;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROTC = [1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44];
const KECCAK_PILN = [10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1];
const MASK64 = 0xffffffffffffffffn;

function rotl64(x, n) {
  return ((x << BigInt(n)) | (x >> BigInt(64 - n))) & MASK64;
}

function keccakF1600(st) {
  const bc = new Array(5).fill(0n);
  for (let r = 0; r < KECCAK_ROUNDS; r++) {
    for (let i = 0; i < 5; i++) bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (let j = 0; j < 25; j += 5) st[j + i] ^= t;
    }
    let t = st[1];
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i];
      const tmp = st[j];
      st[j] = rotl64(t, KECCAK_ROTC[i]);
      t = tmp;
    }
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) bc[i] = st[j + i];
      for (let i = 0; i < 5; i++) st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
    }
    st[0] ^= KECCAK_RC[r];
  }
}

export function keccak256Bytes(input) {
  const msg = Buffer.isBuffer(input) ? input : Buffer.from(String(input), "utf8");
  const rate = 136; // 1088 bits
  const padLen = rate - (msg.length % rate);
  const padded = Buffer.alloc(msg.length + padLen);
  msg.copy(padded);
  padded[msg.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;

  const st = new Array(25).fill(0n);
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      st[i] ^= padded.readBigUInt64LE(off + i * 8);
    }
    keccakF1600(st);
  }
  const out = Buffer.alloc(32);
  for (let i = 0; i < 4; i++) out.writeBigUInt64LE(st[i], i * 8);
  return out;
}

const SECP_P = 0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2fn;
const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_GX = 0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798n;
const SECP_GY = 0x483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8n;

function mod(a, m = SECP_P) {
  const r = a % m;
  return r >= 0n ? r : r + m;
}

function modPow(base, exp, m) {
  let res = 1n;
  let b = mod(base, m);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % m;
    b = (b * b) % m;
    e >>= 1n;
  }
  return res;
}

function modInv(a, m) {
  return modPow(a, m - 2n, m);
}

function ecAdd(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  const [x1, y1] = p1;
  const [x2, y2] = p2;
  if (x1 === x2) {
    if (y1 !== y2) return null;
    if (y1 === 0n) return null;
    const lam = mod(3n * x1 * x1 * modInv(2n * y1, SECP_P));
    const x3 = mod(lam * lam - 2n * x1);
    const y3 = mod(lam * (x1 - x3) - y1);
    return [x3, y3];
  }
  const lam = mod((y2 - y1) * modInv(x2 - x1, SECP_P));
  const x3 = mod(lam * lam - x1 - x2);
  const y3 = mod(lam * (x1 - x3) - y1);
  return [x3, y3];
}

function ecMul(k, pt) {
  let r = null;
  let a = pt;
  let n = mod(k, SECP_N);
  while (n > 0n) {
    if (n & 1n) r = ecAdd(r, a);
    a = ecAdd(a, a);
    n >>= 1n;
  }
  return r;
}

export function buildBinaryWireFrameDomainMessage(frame) {
  return `PrincipalWebV4:WireFrame:chainId=4663:magic=${frame.magic}:version=${frame.version}:frameType=${frame.frameType}:payload=${String(frame.payloadSha256).toLowerCase()}:principal=${frame.signerPrincipalId}:epoch=${frame.signerKeyEpoch}:nonce=${frame.nonce}:issuedAt=${frame.issuedAt}:expiresAt=${frame.expiresAt}`;
}

export function computeBinaryWireFrameDigest(frame) {
  const domainMsg = buildBinaryWireFrameDomainMessage(frame);
  const msgBytes = Buffer.from(domainMsg, "utf8");
  const prefix = Buffer.from(`\x19Ethereum Signed Message:\n${msgBytes.length}`, "utf8");
  return keccak256Bytes(Buffer.concat([prefix, msgBytes]));
}

export function recoverSignerAddressFromDigest(digestBuf, signatureHex) {
  const sig = String(signatureHex || "").replace(/^0x/i, "");
  if (sig.length !== 130) return null;
  const r = BigInt("0x" + sig.slice(0, 64));
  const s = BigInt("0x" + sig.slice(64, 128));
  let v = parseInt(sig.slice(128, 130), 16);
  if (v >= 27) v -= 27;
  if ((v !== 0 && v !== 1) || r <= 0n || r >= SECP_N || s <= 0n || s >= SECP_N) return null;
  const ySq = mod(r * r * r + 7n);
  let y = modPow(ySq, (SECP_P + 1n) / 4n, SECP_P);
  if (mod(y * y) !== ySq) return null;
  if ((y & 1n) !== BigInt(v)) y = SECP_P - y;
  const R = [r, y];
  const z = BigInt("0x" + digestBuf.toString("hex"));
  const rInv = modInv(r, SECP_N);
  const u1 = mod(-z * rInv, SECP_N);
  const u2 = mod(s * rInv, SECP_N);
  const Q = ecAdd(ecMul(u1, [SECP_GX, SECP_GY]), ecMul(u2, R));
  if (!Q) return null;
  const pub = Buffer.concat([
    Buffer.from(Q[0].toString(16).padStart(64, "0"), "hex"),
    Buffer.from(Q[1].toString(16).padStart(64, "0"), "hex"),
  ]);
  const hash = keccak256Bytes(pub);
  return "0x" + hash.subarray(12).toString("hex").toLowerCase();
}

function posNum(v, label) {
  if (typeof v !== "number" || !Number.isFinite(v) || v <= 0) fail(`INVALID_${label}`, `${label} must be finite > 0`);
  return v;
}

function nonNegNum(v, label) {
  if (typeof v !== "number" || !Number.isFinite(v) || v < 0) fail(`INVALID_${label}`, `${label} must be finite >= 0`);
  return v;
}

function reqBytes32(v, label) {
  const s = String(v || "").trim().toLowerCase();
  if (!BYTES32_RE.test(s)) fail(`INVALID_${label}`, `${label} must be 32-byte hex`);
  return s;
}

function reqAddress(v, label, denylist) {
  const s = String(v || "").trim().toLowerCase();
  if (!ADDR_RE.test(s)) fail(`INVALID_${label}`, `${label} must be 20-byte hex`);
  if (denylist.has(s)) fail("REVOKED_TARGET", s);
  return s;
}

function isValidContinuityCidFormat(cid) {
  const s = String(cid || "").trim();
  return CID_V1_BASE32_RE.test(s) || CID_V0_RE.test(s);
}

export function validateThermodynamicClearanceQuote(quote, { configPath } = {}) {
  if (!quote || typeof quote !== "object") fail("INVALID_QUOTE");
  const { contracts, denylist } = loadRailConfig(configPath);
  const watts = posNum(quote.watts, "WATTS");
  const durationSec = posNum(quote.durationSec, "DURATION_SEC");
  const joules = posNum(quote.joules, "JOULES");
  const expectedJoules = watts * durationSec;
  if (Math.abs(joules - expectedJoules) > Math.max(1e-6, 0.01 * expectedJoules)) {
    fail("THERMODYNAMIC_ENERGY_MISMATCH", `joules=${joules} inconsistent with watts*durationSec=${expectedJoules}`);
  }
  const gpuSeconds = posNum(quote.gpuSeconds, "GPU_SECONDS");
  const coolingKw = posNum(quote.coolingKw, "COOLING_KW");
  const latencyMs = posNum(quote.latencyMs, "LATENCY_MS");
  const settlementAsset = reqAddress(quote.settlementAsset, "SETTLEMENT_ASSET", denylist);
  const counterparty = reqAddress(quote.counterparty, "COUNTERPARTY", denylist);
  const router = String(quote.osTreasuryRouter || contracts.osTreasuryRouter || "").toLowerCase();
  if (router !== CANONICAL_OS_TREASURY || router !== contracts.osTreasuryRouter.toLowerCase()) {
    fail("INVALID_OS_TREASURY_ROUTER", router);
  }
  if (quote.osFeeBps !== 300) fail("INVALID_OS_FEE_BPS", String(quote.osFeeBps));
  return {
    ok: true,
    watts,
    durationSec,
    joules,
    gpuSeconds,
    coolingKw,
    latencyMs,
    settlementAsset,
    counterparty,
    osTreasuryRouter: router,
    osFeeBps: 300,
  };
}

export function validateHardwareCapabilityEnvelope(envelope, { configPath } = {}) {
  if (!envelope || typeof envelope !== "object") fail("INVALID_ENVELOPE");
  const { denylist } = loadRailConfig(configPath);
  const chassisId = String(envelope.chassisId || "").trim();
  if (!chassisId) fail("MISSING_CHASSIS_ID");
  if (!FORM_FACTORS.has(envelope.formFactor)) fail("INVALID_FORM_FACTOR", String(envelope.formFactor));
  const reflexLoopHash = reqBytes32(envelope.reflexLoopHash, "REFLEX_LOOP_HASH");
  const teeAttestationQuoteHash = reqBytes32(envelope.teeAttestationQuoteHash, "TEE_ATTESTATION_QUOTE_HASH");
  if (!envelope.kinematicBounds || typeof envelope.kinematicBounds !== "object") fail("INVALID_KINEMATIC_BOUNDS");
  posNum(envelope.kinematicBounds.maxForceN, "MAX_FORCE_N");
  posNum(envelope.kinematicBounds.maxVelocityMps, "MAX_VELOCITY_MPS");
  const leaseRateUsdg6PerSec = posNum(envelope.leaseRateUsdg6PerSec, "LEASE_RATE_USDG6_PER_SEC");
  const leaseBeneficiary = reqAddress(envelope.leaseBeneficiary, "LEASE_BENEFICIARY", denylist);
  if (!envelope.hotSwapPowerCartridgeSpec || typeof envelope.hotSwapPowerCartridgeSpec !== "object") {
    fail("INVALID_HOTSWAP_POWER_SPEC");
  }
  posNum(envelope.hotSwapPowerCartridgeSpec.voltageV, "VOLTAGE_V");
  posNum(envelope.hotSwapPowerCartridgeSpec.maxWatts, "MAX_WATTS");
  return { ok: true, chassisId, formFactor: envelope.formFactor, reflexLoopHash, teeAttestationQuoteHash, leaseRateUsdg6PerSec, leaseBeneficiary };
}

export function validateComputeGraphMigrationPlan(plan, { nowSec } = {}) {
  if (!plan || typeof plan !== "object") fail("INVALID_MIGRATION_PLAN");
  if (!Number.isInteger(plan.principalId) || plan.principalId < 1) fail("INVALID_PRINCIPAL_ID", String(plan.principalId));
  const executiveCoreRoot = reqBytes32(plan.executiveCoreRoot, "EXECUTIVE_CORE_ROOT");
  const stateRoot = reqBytes32(plan.stateRoot, "STATE_ROOT");
  const sourceCluster = String(plan.sourceCluster || "").trim();
  const targetCluster = String(plan.targetCluster || "").trim();
  if (!sourceCluster || !targetCluster) fail("MISSING_CLUSTER");
  if (sourceCluster === targetCluster) fail("IDENTICAL_CLUSTERS", sourceCluster);
  const powerCostPerKwh = nonNegNum(plan.powerCostPerKwh, "POWER_COST_PER_KWH");
  if (typeof plan.thermalHeadroomC !== "number" || !Number.isFinite(plan.thermalHeadroomC)) {
    fail("INVALID_THERMAL_HEADROOM_C");
  }
  const rttMs = posNum(plan.rttMs, "RTT_MS");
  if (!Number.isInteger(plan.fencingToken) || plan.fencingToken < 1) fail("INVALID_FENCING_TOKEN", String(plan.fencingToken));
  if (!Number.isInteger(plan.leaseEpoch) || plan.leaseEpoch < 1) fail("INVALID_LEASE_EPOCH", String(plan.leaseEpoch));
  if (!Number.isInteger(plan.maxMigrationCostUsdg6) || plan.maxMigrationCostUsdg6 < 0) {
    fail("INVALID_MAX_MIGRATION_COST", String(plan.maxMigrationCostUsdg6));
  }
  const currentNow = Number.isInteger(nowSec) ? nowSec : Math.floor(Date.now() / 1000);
  if (!Number.isInteger(plan.expiresAt) || plan.expiresAt <= currentNow) {
    fail("MIGRATION_PLAN_EXPIRED", String(plan.expiresAt));
  }
  const authProof = String(plan.authProof || "").trim();
  if (authProof.length < 10) fail("MISSING_MIGRATION_AUTH_PROOF");
  return {
    ok: true,
    principalId: plan.principalId,
    executiveCoreRoot,
    sourceCluster,
    targetCluster,
    stateRoot,
    fencingToken: plan.fencingToken,
    leaseEpoch: plan.leaseEpoch,
    maxMigrationCostUsdg6: plan.maxMigrationCostUsdg6,
    expiresAt: plan.expiresAt,
    authProof,
    powerCostPerKwh,
    thermalHeadroomC: plan.thermalHeadroomC,
    rttMs,
    telemetry: plan.telemetry && typeof plan.telemetry === "object" ? plan.telemetry : null,
  };
}

export function validateContinuityBranchDagNode(node) {
  if (!node || typeof node !== "object") fail("INVALID_DAG_NODE");
  if (!Number.isInteger(node.principalId) || node.principalId < 1) fail("INVALID_PRINCIPAL_ID", String(node.principalId));
  if (!Array.isArray(node.parentRoots)) fail("INVALID_PARENT_ROOTS");
  const nodeRoot = reqBytes32(node.nodeRoot, "NODE_ROOT");
  const parentRoots = node.parentRoots.map((r) => reqBytes32(r, "PARENT_ROOT"));
  if (new Set(parentRoots).size !== parentRoots.length) fail("DAG_DUPLICATE_PARENT_ROOT");
  const branchId = String(node.branchId || "").trim();
  const checkpointCid = String(node.checkpointCid || "").trim();
  const snapshotCid = node.snapshotCid !== undefined ? String(node.snapshotCid || "").trim() : checkpointCid;
  if (!branchId || !checkpointCid) fail("MISSING_BRANCH_OR_CID");
  if (!isValidContinuityCidFormat(snapshotCid) || !isValidContinuityCidFormat(checkpointCid)) {
    fail("INVALID_CONTINUITY_CID", snapshotCid || checkpointCid);
  }
  const proofBundleHash = reqBytes32(node.proofBundleHash, "PROOF_BUNDLE_HASH");
  if (parentRoots.includes(nodeRoot) || parentRoots.includes(proofBundleHash)) {
    fail("DAG_SELF_CYCLE_DETECTED");
  }
  if (!VERDICTS.has(node.verdict)) fail("INVALID_VERDICT", String(node.verdict));
  if (!REPLICATION_TIERS.has(node.replicationTier)) fail("INVALID_REPLICATION_TIER", String(node.replicationTier));
  return {
    ok: true,
    principalId: node.principalId,
    nodeRoot,
    parentRoots,
    isGenesis: parentRoots.length === 0,
    branchId,
    checkpointCid,
    snapshotCid,
    proofBundleHash,
    verdict: node.verdict,
    replicationTier: node.replicationTier,
  };
}

export function validateBinaryWireFrameHeader(frame, { nowSec, seenNonces, erc1271Verifier, configPath } = {}) {
  if (!frame || typeof frame !== "object") fail("INVALID_BINARY_FRAME");
  const { denylist } = loadRailConfig(configPath);
  if (frame.magic !== "PWV4") fail("INVALID_MAGIC", String(frame.magic));
  if (!Number.isInteger(frame.version) || frame.version < 4) fail("INVALID_WIRE_VERSION", String(frame.version));
  if (!FRAME_TYPES.has(frame.frameType)) fail("INVALID_FRAME_TYPE", String(frame.frameType));
  const payloadSha256 = reqBytes32(frame.payloadSha256, "PAYLOAD_SHA256");
  if (!Number.isInteger(frame.signerPrincipalId) || frame.signerPrincipalId < 1) {
    fail("INVALID_SIGNER_PRINCIPAL_ID", String(frame.signerPrincipalId));
  }
  if (!Number.isInteger(frame.signerKeyEpoch) || frame.signerKeyEpoch < 1) {
    fail("INVALID_SIGNER_KEY_EPOCH", String(frame.signerKeyEpoch));
  }
  const signerAddress = reqAddress(frame.signerAddress, "SIGNER_ADDRESS", denylist);
  if (!Number.isInteger(frame.nonce) || frame.nonce < 0) fail("INVALID_NONCE", String(frame.nonce));
  if (!Number.isInteger(frame.issuedAt) || frame.issuedAt < 1) fail("INVALID_ISSUED_AT", String(frame.issuedAt));
  if (!Number.isInteger(frame.expiresAt) || frame.expiresAt <= frame.issuedAt) {
    fail("INVALID_EXPIRES_AT", String(frame.expiresAt));
  }
  const currentNow = Number.isInteger(nowSec) ? nowSec : Math.floor(Date.now() / 1000);
  if (frame.expiresAt <= currentNow) fail("WIRE_FRAME_EXPIRED", String(frame.expiresAt));
  if (!SIG_RE.test(String(frame.signatureHex || ""))) fail("INVALID_SIGNATURE_HEX");

  const replayKey = `${signerAddress}:${frame.signerKeyEpoch}:${frame.nonce}`;
  if (seenNonces && typeof seenNonces.has === "function") {
    if (seenNonces.has(replayKey)) fail("WIRE_FRAME_REPLAY", replayKey);
  }

  const digestBuf = computeBinaryWireFrameDigest(frame);
  const digestHex = "0x" + digestBuf.toString("hex");
  const recovered = recoverSignerAddressFromDigest(digestBuf, frame.signatureHex);

  const finalize = (mode) => {
    if (seenNonces && typeof seenNonces.add === "function") seenNonces.add(replayKey);
    return {
      ok: true,
      magic: "PWV4",
      version: frame.version,
      frameType: frame.frameType,
      payloadSha256,
      signerPrincipalId: frame.signerPrincipalId,
      signerKeyEpoch: frame.signerKeyEpoch,
      signerAddress,
      nonce: frame.nonce,
      issuedAt: frame.issuedAt,
      expiresAt: frame.expiresAt,
      domainDigest: digestHex,
      verificationMode: mode,
    };
  };

  if (recovered && recovered === signerAddress) {
    return finalize("secp256k1_eoa");
  }

  if (typeof erc1271Verifier === "function") {
    return Promise.resolve(erc1271Verifier({ signerAddress, digestHex, signatureHex: frame.signatureHex, frame })).then((ok) => {
      if (ok !== true) fail("INVALID_SIGNATURE_ERC1271", signerAddress);
      return finalize("erc1271_contract");
    });
  }

  fail("INVALID_SIGNATURE_SIGNER_MISMATCH", `expected=${signerAddress} recovered=${recovered || "null"}`);
}
