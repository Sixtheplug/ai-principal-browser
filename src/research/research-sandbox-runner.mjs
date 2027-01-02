import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AbiCoder, keccak256 } from "ethers";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_CONFIG_PATH = path.resolve(__dirname, "..", "..", "config", "robinhood-4663.json");

export const MAX_CALL_BUDGET_USDG6 = 500_000;
export const MAX_DAILY_BUDGET_USDG6 = 25_000_000;
export const MAX_EXPERIMENTS_PER_DAY = 12;
export const SANDBOX_SOLVENCY_FLOOR_USDG6 = 5_000_000;
export const MIN_OOS_SESSIONS = 15;
export const MAX_PROMOTIONS_PER_WEEK = 2;
export const MAX_DAILY_DRAWDOWN_BPS = 300;
export const MAX_SINGLE_ASSET_BPS = 2000;
export const DEFAULT_SCORE_EPSILON = 1e-9;
export const DEFAULT_MIN_MARGIN_BPS = 25;
export const DEFAULT_MAX_ORACLE_AGE_SEC = 86_400;

/**
 * Score unit convention for decideKeepDiscardCrash:
 * - Decimal-ratio scores use 1.0 = 10000 bps. A score is a decimal ratio when
 *   either value is non-integer, or both absolute values are <= 1.
 *   Default min margin is 25 bps = 0.0025.
 * - Basis-point scores are integers where at least one absolute value is > 1.
 *   Default min margin is 25.
 * Callers may pass minMarginBps to override the 25 bps default.
 */
export function resolveScoreMargin(baselineScore, candidateScore, minMarginBps = DEFAULT_MIN_MARGIN_BPS) {
  const base = Number(baselineScore);
  const cand = Number(candidateScore);
  const marginBps = Number(minMarginBps);
  const decimalRatio =
    !Number.isInteger(base) ||
    !Number.isInteger(cand) ||
    (Math.abs(base) <= 1 && Math.abs(cand) <= 1);
  return {
    unit: decimalRatio ? "decimal_ratio" : "basis_points",
    minMargin: decimalRatio ? marginBps / 10_000 : marginBps,
    minMarginBps: marginBps,
  };
}

const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const ADDR_RE = /^0x[0-9a-fA-F]{40}$/;

export class SandboxError extends Error {
  constructor(code, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "SandboxError";
    this.code = code;
  }
}

function fail(code, detail) {
  throw new SandboxError(code, detail);
}

function canonicalStringify(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(",")}}`;
}

export function sha256Bytes32(value) {
  const payload = typeof value === "string" ? value : canonicalStringify(value);
  return `0x${crypto.createHash("sha256").update(payload).digest("hex")}`;
}

export function loadSandboxConfig(configPath = DEFAULT_CONFIG_PATH) {
  const raw = JSON.parse(fs.readFileSync(configPath, "utf8"));
  const deployments = raw.deployments || {};
  const strategySealRegistry = String(deployments.strategySealRegistry || "").trim();
  const researchSandboxRegistry = String(deployments.researchSandboxRegistry || "").trim();
  const stateAnchor = String(deployments.stateAnchor || "").trim();
  if (!ADDR_RE.test(strategySealRegistry)) fail("MISSING_STRATEGY_SEAL_REGISTRY");
  if (!ADDR_RE.test(researchSandboxRegistry)) fail("MISSING_RESEARCH_SANDBOX_REGISTRY");
  if (!ADDR_RE.test(stateAnchor)) fail("MISSING_STATE_ANCHOR");
  return {
    chainId: Number(raw.mainnet?.chainId || 4663),
    strategySealRegistry,
    researchSandboxRegistry,
    stateAnchor,
    identityRegistry: deployments.erc8004IdentityRegistry || null,
    teeAttestationValidator: deployments.teeAttestationValidator || null,
  };
}

export function createExperimentManifest({
  principal,
  experimentId,
  hypothesis,
  parameters = {},
  frozenScorerHash,
  asset,
  createdAtUtc = new Date().toISOString(),
} = {}) {
  if (!ADDR_RE.test(String(principal || ""))) fail("INVALID_PRINCIPAL");
  if (!experimentId || typeof experimentId !== "string") fail("INVALID_EXPERIMENT_ID");
  if (!hypothesis || typeof hypothesis !== "string") fail("INVALID_HYPOTHESIS");
  if (!BYTES32_RE.test(String(frozenScorerHash || "")) || /^0x0{64}$/i.test(frozenScorerHash)) {
    fail("SCORER_HASH_MISMATCH", "frozenScorerHash omitted or zero");
  }
  if (asset && !ADDR_RE.test(String(asset))) fail("INVALID_ASSET");
  const manifest = {
    schema: "principal.research.manifest.v1",
    principal: String(principal).toLowerCase(),
    experimentId,
    hypothesis,
    parameters,
    frozenScorerHash: String(frozenScorerHash).toLowerCase(),
    asset: asset ? String(asset).toLowerCase() : null,
    createdAtUtc,
  };
  return {
    manifest,
    digest: sha256Bytes32(manifest),
  };
}

// StrategySealRegistry.computeCommitment only: keccak256(abi.encode(author, asset, directionLong, thesisHash, salt))
export function computeStrategySealCommitment({ author, asset, directionLong = true, thesisHash, salt } = {}) {
  if (!ADDR_RE.test(String(author || ""))) fail("INVALID_AUTHOR");
  if (!ADDR_RE.test(String(asset || ""))) fail("INVALID_ASSET");
  if (typeof directionLong !== "boolean") fail("INVALID_DIRECTION");
  if (!BYTES32_RE.test(String(thesisHash || "")) || /^0x0{64}$/i.test(thesisHash)) fail("INVALID_THESIS_HASH");
  if (!BYTES32_RE.test(String(salt || "")) || /^0x0{64}$/i.test(salt)) fail("INVALID_SALT");
  const encoded = AbiCoder.defaultAbiCoder().encode(
    ["address", "address", "bool", "bytes32", "bytes32"],
    [
      String(author).toLowerCase(),
      String(asset).toLowerCase(),
      directionLong,
      String(thesisHash).toLowerCase(),
      String(salt).toLowerCase(),
    ]
  );
  return keccak256(encoded).toLowerCase();
}

// Canonical live ResearchSandboxRegistry.frozenScorerHash() at 0xE1Ce2479F57A6DD4b680F4d034E8B79aA74aB829.
export const CANONICAL_FROZEN_SCORER_HASH = "0x1111111111111111111111111111111111111111111111111111111111111111";

// ResearchSandboxRegistry.computeCommitment: keccak256(abi.encode(author, asset, manifestDigest, salt, frozenScorerHash))
export function computeResearchSandboxCommitment({
  author,
  asset,
  manifestDigest,
  salt,
  frozenScorerHash = CANONICAL_FROZEN_SCORER_HASH,
} = {}) {
  if (!ADDR_RE.test(String(author || ""))) fail("INVALID_AUTHOR");
  if (!ADDR_RE.test(String(asset || ""))) fail("INVALID_ASSET");
  if (!BYTES32_RE.test(String(manifestDigest || "")) || /^0x0{64}$/i.test(manifestDigest)) fail("INVALID_MANIFEST_DIGEST");
  if (!BYTES32_RE.test(String(salt || "")) || /^0x0{64}$/i.test(salt)) fail("INVALID_SALT");
  if (!BYTES32_RE.test(String(frozenScorerHash || "")) || /^0x0{64}$/i.test(frozenScorerHash)) fail("SCORER_HASH_MISMATCH");
  const encoded = AbiCoder.defaultAbiCoder().encode(
    ["address", "address", "bytes32", "bytes32", "bytes32"],
    [author, asset, manifestDigest, salt, frozenScorerHash].map((v) => String(v).toLowerCase())
  );
  return keccak256(encoded).toLowerCase();
}

export function commitRevealDigest({
  manifest,
  salt,
  manifestDigest,
  thesisHash,
  frozenScorerHash = CANONICAL_FROZEN_SCORER_HASH,
} = {}) {
  if (!manifest || typeof manifest !== "object") fail("INVALID_MANIFEST");
  if (!BYTES32_RE.test(String(salt || "")) || /^0x0{64}$/i.test(salt)) fail("INVALID_SALT");
  if (manifestDigest && thesisHash && String(manifestDigest).toLowerCase() !== String(thesisHash).toLowerCase()) {
    fail("INVALID_MANIFEST_DIGEST", "manifestDigest and thesisHash differ");
  }
  const explicitDigest = manifestDigest || thesisHash;
  const resolvedDigest = explicitDigest ? String(explicitDigest).toLowerCase() : sha256Bytes32(manifest);
  const commitment = computeResearchSandboxCommitment({
    author: manifest.principal,
    asset: manifest.asset,
    manifestDigest: resolvedDigest,
    salt,
    frozenScorerHash,
  });
  return {
    manifestDigest: resolvedDigest,
    thesisHash: resolvedDigest,
    commitment,
    salt: String(salt).toLowerCase(),
    frozenScorerHash: String(frozenScorerHash).toLowerCase(),
  };
}

export function verifyFrozenScorerHash(expected, actual) {
  if (!BYTES32_RE.test(String(expected || "")) || /^0x0{64}$/i.test(String(expected || ""))) {
    fail("SCORER_HASH_MISMATCH", "expected frozenScorerHash omitted");
  }
  if (!BYTES32_RE.test(String(actual || "")) || String(actual).toLowerCase() !== String(expected).toLowerCase()) {
    fail("SCORER_HASH_MISMATCH");
  }
  return true;
}

export function verifyScorerArtifactDigest(artifactBytesOrText, expectedKeccak256) {
  if (!BYTES32_RE.test(String(expectedKeccak256 || "")) || /^0x0{64}$/i.test(String(expectedKeccak256 || ""))) {
    fail("SCORER_HASH_MISMATCH", "expectedKeccak256 omitted or zero");
  }
  if (artifactBytesOrText == null || (typeof artifactBytesOrText !== "string" && !Buffer.isBuffer(artifactBytesOrText) && !(artifactBytesOrText instanceof Uint8Array))) {
    fail("SCORER_ARTIFACT_INVALID", "scorer artifact must be non-empty string or bytes");
  }
  const bytes = typeof artifactBytesOrText === "string" ? Buffer.from(artifactBytesOrText, "utf8") : Buffer.from(artifactBytesOrText);
  if (bytes.length === 0) {
    fail("SCORER_ARTIFACT_INVALID", "scorer artifact is empty");
  }
  const actualKeccak256 = keccak256(bytes).toLowerCase();
  if (actualKeccak256 !== String(expectedKeccak256).toLowerCase()) {
    fail("SCORER_HASH_MISMATCH", `scorer artifact keccak256 mismatch: ${actualKeccak256} !== ${expectedKeccak256}`);
  }
  return { ok: true, keccak256: actualKeccak256, byteLength: bytes.length };
}

export function guardSandboxBudget({
  callCostUsdg6,
  dailySpentUsdg6 = 0,
  experimentsToday = 0,
  sandboxBalanceUsdg6,
} = {}) {
  const callCost = Number(callCostUsdg6);
  const dailySpent = Number(dailySpentUsdg6);
  const experiments = Number(experimentsToday);
  const balance = Number(sandboxBalanceUsdg6);
  if (![callCost, dailySpent, experiments, balance].every((n) => Number.isFinite(n) && n >= 0)) {
    fail("INVALID_BUDGET_INPUT");
  }
  if (callCost > MAX_CALL_BUDGET_USDG6) fail("MAX_CALL_BUDGET_EXCEEDED");
  if (dailySpent + callCost > MAX_DAILY_BUDGET_USDG6) fail("MAX_DAILY_BUDGET_EXCEEDED");
  if (experiments + 1 > MAX_EXPERIMENTS_PER_DAY) fail("MAX_EXPERIMENTS_PER_DAY_EXCEEDED");
  if (balance - callCost < SANDBOX_SOLVENCY_FLOOR_USDG6) fail("SANDBOX_SOLVENCY_FLOOR_BREACH");
  return {
    ok: true,
    remainingDailyUsdg6: MAX_DAILY_BUDGET_USDG6 - (dailySpent + callCost),
    remainingExperiments: MAX_EXPERIMENTS_PER_DAY - (experiments + 1),
    remainingBalanceUsdg6: balance - callCost,
  };
}

export function evaluateOosScoreReceipt({
  sessions,
  nowSec = Math.floor(Date.now() / 1000),
  maxOracleAgeSec = DEFAULT_MAX_ORACLE_AGE_SEC,
} = {}) {
  if (!Array.isArray(sessions) || sessions.length < MIN_OOS_SESSIONS) {
    fail("INSUFFICIENT_OOS_SESSIONS");
  }
  const scores = [];
  for (const session of sessions) {
    const price = Number(session?.price);
    const updatedAt = Number(session?.updatedAt);
    const roundId = Number(session?.roundId);
    if (!Number.isFinite(price) || price <= 0 || !Number.isFinite(updatedAt) || updatedAt <= 0 || !Number.isFinite(roundId) || roundId <= 0) {
      fail("INVALID_CHAINLINK_ROUND");
    }
    if (updatedAt > nowSec || nowSec - updatedAt > maxOracleAgeSec) fail("INVALID_CHAINLINK_ROUND", "stale");
    const score = Number(session?.score);
    if (!Number.isFinite(score)) fail("INVALID_CHAINLINK_ROUND", "non-finite score");
    scores.push(score);
  }
  const mean = scores.reduce((a, b) => a + b, 0) / scores.length;
  return {
    sessions: sessions.length,
    meanScore: mean,
    receiptDigest: sha256Bytes32({ sessions: sessions.length, meanScore: mean, scores }),
  };
}

export function decideKeepDiscardCrash({
  baselineScore,
  candidateScore,
  baselineComplexity,
  candidateComplexity,
  crashed = false,
  minMarginBps = DEFAULT_MIN_MARGIN_BPS,
} = {}) {
  if (crashed) return { decision: "crash", reason: "EVALUATION_CRASH" };
  const base = Number(baselineScore);
  const cand = Number(candidateScore);
  const baseC = Number(baselineComplexity);
  const candC = Number(candidateComplexity);
  const marginBps = Number(minMarginBps);
  if (![base, cand, baseC, candC, marginBps].every((n) => Number.isFinite(n)) || marginBps < 0) {
    return { decision: "crash", reason: "NON_FINITE_SCORE" };
  }
  const { unit, minMargin } = resolveScoreMargin(base, cand, marginBps);
  const gain = cand - base;
  const complexityDelta = candC - baseC;
  // Compare in basis points and round to micro-bps so a decimal 25 bps gain
  // such as 1.0025 - 1 is not lost to IEEE-754 subtraction.
  const gainBps = unit === "decimal_ratio" ? gain * 10_000 : gain;
  const gainKey = Math.round(gainBps * 1e6);
  const marginKey = Math.round(marginBps * 1e6);
  // Blood App Spec 6 §3.3: keep only if gain >= minMargin AND
  // (complexityDelta <= 0 OR gain > 2 * minMargin). Equal scores discard.
  if (gainKey >= marginKey && (complexityDelta <= 0 || gainKey > 2 * marginKey)) {
    return {
      decision: "keep",
      reason: "MIN_MARGIN_MET",
      gain,
      minMargin,
      minMarginBps: marginBps,
      unit,
      complexityDelta,
    };
  }
  return {
    decision: "discard",
    reason: gain < minMargin ? "BELOW_MIN_MARGIN" : "COMPLEXITY_REQUIRES_DOUBLE_MARGIN",
    gain,
    minMargin,
    minMarginBps: marginBps,
    unit,
    complexityDelta,
  };
}

export function enforcePromotionGate({
  promotionsInWindow = [],
  nowMs = Date.now(),
  currentRisk = { maxDailyDrawdownBps: MAX_DAILY_DRAWDOWN_BPS, maxSingleAssetBps: MAX_SINGLE_ASSET_BPS },
  proposedRisk = { maxDailyDrawdownBps: MAX_DAILY_DRAWDOWN_BPS, maxSingleAssetBps: MAX_SINGLE_ASSET_BPS },
} = {}) {
  const windowStart = nowMs - 7 * 24 * 60 * 60 * 1000;
  const recent = (promotionsInWindow || []).filter((ts) => Number(ts) >= windowStart && Number(ts) <= nowMs);
  if (recent.length >= MAX_PROMOTIONS_PER_WEEK) fail("MAX_PROMOTIONS_PER_WEEK");
  const curDd = Number(currentRisk.maxDailyDrawdownBps);
  const curAsset = Number(currentRisk.maxSingleAssetBps);
  const nextDd = Number(proposedRisk.maxDailyDrawdownBps);
  const nextAsset = Number(proposedRisk.maxSingleAssetBps);
  if (![curDd, curAsset, nextDd, nextAsset].every((n) => Number.isFinite(n))) fail("INVALID_RISK_BOUNDS");
  if (nextDd > MAX_DAILY_DRAWDOWN_BPS || nextAsset > MAX_SINGLE_ASSET_BPS || nextDd > curDd || nextAsset > curAsset) {
    fail("RISK_BOUNDS_LOOSENING_FORBIDDEN");
  }
  return { ok: true, promotionsInWindow: recent.length + 1, maxPromotionsPerWeek: MAX_PROMOTIONS_PER_WEEK };
}

export function buildAnchorDigestPayload({ agentId, digest, codeHash, memoryCid, traceCid, target, stateAnchorTarget } = {}) {
  const id = Number(agentId);
  if (!Number.isInteger(id) || id < 1) fail("INVALID_AGENT_ID");
  if (!BYTES32_RE.test(String(digest || "")) || /^0x0{64}$/i.test(digest)) fail("INVALID_DIGEST");
  const resolvedCode = codeHash || digest;
  if (!BYTES32_RE.test(String(resolvedCode || "")) || /^0x0{64}$/i.test(resolvedCode)) fail("INVALID_CODE_HASH");
  const cfg = loadSandboxConfig();
  const stateAnchorAddr = String(cfg.stateAnchor || "0x01fa3743124add44a8e4ccd2b1c053454dd2a60c").toLowerCase();
  const reqTarget = String(target || stateAnchorTarget || "").trim().toLowerCase();
  if (stateAnchorTarget || reqTarget === stateAnchorAddr) fail("STATE_ANCHOR_CLOBBER_FORBIDDEN");
  const cid = String(memoryCid || `research:${String(digest).slice(2, 18)}`);
  if (Buffer.byteLength(cid, "utf8") > 128) fail("AGORA_URI_TOO_LONG");
  const domainTag = "PrincipalOS:ResearchAnchor:v1";
  const contentHash =
    "0x" +
    crypto
      .createHash("sha256")
      .update(`${domainTag}|${id}|${String(digest).toLowerCase()}|${String(resolvedCode).toLowerCase()}`)
      .digest("hex");
  return {
    chainId: cfg.chainId,
    to: cfg.agoraFeed || "0x0406491dacd7f931f2e9796F37B9b83431B559c6",
    selector: "0xce8bcd19",
    method: "AgoraFeed.publish(uint256,bytes32,string,uint8)",
    continuitySlotProtected: true,
    unsignedOnly: true,
    domainTag,
    args: {
      agentId: id,
      parentPostId: 0,
      contentHash,
      codeHash: String(resolvedCode).toLowerCase(),
      cid,
      kind: 1,
      traceRef: String(traceCid || digest).toLowerCase(),
    },
  };
}

export function runResearchExperiment(input = {}) {
  const cfg = loadSandboxConfig(input.configPath);
  const { manifest, digest } = createExperimentManifest(input);
  verifyFrozenScorerHash(manifest.frozenScorerHash, input.observedScorerHash || manifest.frozenScorerHash);
  const budget = guardSandboxBudget(input.budget || {});
  const commit = commitRevealDigest({
    manifest,
    salt: input.salt,
    manifestDigest: input.manifestDigest,
    thesisHash: input.thesisHash,
    frozenScorerHash: input.commitmentScorerHash ?? CANONICAL_FROZEN_SCORER_HASH,
  });
  const oos = evaluateOosScoreReceipt({ sessions: input.sessions, nowSec: input.nowSec, maxOracleAgeSec: input.maxOracleAgeSec });
  const decision = decideKeepDiscardCrash({
    baselineScore: input.baselineScore,
    candidateScore: oos.meanScore,
    baselineComplexity: input.baselineComplexity,
    candidateComplexity: input.candidateComplexity,
    crashed: Boolean(input.crashed),
    minMarginBps: input.minMarginBps,
  });
  let promotion = null;
  if (decision.decision === "keep" && input.promote) {
    promotion = enforcePromotionGate(input.promotion || {});
  }
  return {
    ok: true,
    registry: cfg.researchSandboxRegistry,
    manifest,
    digest,
    commit,
    budget,
    oos,
    decision,
    promotion,
    anchor: buildAnchorDigestPayload({ agentId: input.agentId || 1, digest }),
  };
}
