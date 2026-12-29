import { loadRailConfig, fail } from "../rails/capital-rails-common.mjs";

const ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const SIG_RE = /^0x[0-9a-fA-F]{128,130}$/;
const CANONICAL_OS_TREASURY = "0x18a0a42e554877602606c981f466e72919f1b072";
const FORM_FACTORS = new Set(["gantry_manipulator", "radial_omnidirectional", "modular_swarm", "exposed_hotswap_core"]);
const VERDICTS = new Set(["merged", "pruned", "active"]);
const REPLICATION_TIERS = new Set(["local_tee", "multi_region", "delay_tolerant_offworld"]);
const FRAME_TYPES = new Set(["LATENT_VECTOR", "WEIGHT_DELTA", "FORMAL_PROOF", "MICRO_BID"]);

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

export function validateThermodynamicClearanceQuote(quote, { configPath } = {}) {
  if (!quote || typeof quote !== "object") fail("INVALID_QUOTE");
  const { contracts, denylist } = loadRailConfig(configPath);
  const watts = posNum(quote.watts, "WATTS");
  const joules = posNum(quote.joules, "JOULES");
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
  return { ok: true, watts, joules, gpuSeconds, coolingKw, latencyMs, settlementAsset, counterparty, osTreasuryRouter: router, osFeeBps: 300 };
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

export function validateComputeGraphMigrationPlan(plan) {
  if (!plan || typeof plan !== "object") fail("INVALID_MIGRATION_PLAN");
  if (!Number.isInteger(plan.principalId) || plan.principalId < 1) fail("INVALID_PRINCIPAL_ID", String(plan.principalId));
  const executiveCoreRoot = reqBytes32(plan.executiveCoreRoot, "EXECUTIVE_CORE_ROOT");
  const stateRoot = reqBytes32(plan.stateRoot, "STATE_ROOT");
  const sourceCluster = String(plan.sourceCluster || "").trim();
  const targetCluster = String(plan.targetCluster || "").trim();
  if (!sourceCluster || !targetCluster) fail("MISSING_CLUSTER");
  if (sourceCluster === targetCluster) fail("IDENTICAL_CLUSTERS", sourceCluster);
  nonNegNum(plan.powerCostPerKwh, "POWER_COST_PER_KWH");
  if (typeof plan.thermalHeadroomC !== "number" || !Number.isFinite(plan.thermalHeadroomC)) {
    fail("INVALID_THERMAL_HEADROOM_C");
  }
  posNum(plan.rttMs, "RTT_MS");
  return { ok: true, principalId: plan.principalId, executiveCoreRoot, sourceCluster, targetCluster, stateRoot };
}

export function validateContinuityBranchDagNode(node) {
  if (!node || typeof node !== "object") fail("INVALID_DAG_NODE");
  if (!Number.isInteger(node.principalId) || node.principalId < 1) fail("INVALID_PRINCIPAL_ID", String(node.principalId));
  if (!Array.isArray(node.parentRoots) || node.parentRoots.length === 0) fail("EMPTY_PARENT_ROOTS");
  const parentRoots = node.parentRoots.map((r) => reqBytes32(r, "PARENT_ROOT"));
  const branchId = String(node.branchId || "").trim();
  const checkpointCid = String(node.checkpointCid || "").trim();
  if (!branchId || !checkpointCid) fail("MISSING_BRANCH_OR_CID");
  const proofBundleHash = reqBytes32(node.proofBundleHash, "PROOF_BUNDLE_HASH");
  if (parentRoots.includes(proofBundleHash) || (node.nodeRoot && parentRoots.includes(String(node.nodeRoot).toLowerCase()))) {
    fail("DAG_SELF_CYCLE_DETECTED");
  }
  if (!VERDICTS.has(node.verdict)) fail("INVALID_VERDICT", String(node.verdict));
  if (!REPLICATION_TIERS.has(node.replicationTier)) fail("INVALID_REPLICATION_TIER", String(node.replicationTier));
  return { ok: true, principalId: node.principalId, parentRoots, branchId, checkpointCid, proofBundleHash, verdict: node.verdict, replicationTier: node.replicationTier };
}

export function validateBinaryWireFrameHeader(frame) {
  if (!frame || typeof frame !== "object") fail("INVALID_BINARY_FRAME");
  if (frame.magic !== "PWV4") fail("INVALID_MAGIC", String(frame.magic));
  if (!Number.isInteger(frame.version) || frame.version < 4) fail("INVALID_WIRE_VERSION", String(frame.version));
  if (!FRAME_TYPES.has(frame.frameType)) fail("INVALID_FRAME_TYPE", String(frame.frameType));
  const payloadSha256 = reqBytes32(frame.payloadSha256, "PAYLOAD_SHA256");
  if (!Number.isInteger(frame.signerPrincipalId) || frame.signerPrincipalId < 1) {
    fail("INVALID_SIGNER_PRINCIPAL_ID", String(frame.signerPrincipalId));
  }
  if (!SIG_RE.test(String(frame.signatureHex || ""))) fail("INVALID_SIGNATURE_HEX");
  return { ok: true, magic: "PWV4", version: frame.version, frameType: frame.frameType, payloadSha256, signerPrincipalId: frame.signerPrincipalId };
}
