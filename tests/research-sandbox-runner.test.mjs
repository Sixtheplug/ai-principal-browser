import test from "node:test";
import assert from "node:assert/strict";
import {
  MAX_CALL_BUDGET_USDG6,
  MAX_DAILY_BUDGET_USDG6,
  MAX_EXPERIMENTS_PER_DAY,
  SANDBOX_SOLVENCY_FLOOR_USDG6,
  createExperimentManifest,
  commitRevealDigest,
  computeStrategySealCommitment,
  computeResearchSandboxCommitment,
  CANONICAL_FROZEN_SCORER_HASH,
  runResearchExperiment,
  verifyFrozenScorerHash,
  verifyScorerArtifactDigest,
  guardSandboxBudget,
  evaluateOosScoreReceipt,
  decideKeepDiscardCrash,
  enforcePromotionGate,
  buildAnchorDigestPayload,
  loadSandboxConfig,
  SandboxError,
} from "../src/research/research-sandbox-runner.mjs";

const PRINCIPAL = "0x5fFD27d236441190a93D7E8435bb21000b56b7be";
const SCORER = "0x" + "ab".repeat(32);
const SALT = "0x" + "cd".repeat(32);
const ASSET = "0xd0601CE157Db5bdC3162BbaC2a2C8aF5320D9EEC";

function sessions(n, nowSec = 1_800_000_000) {
  return Array.from({ length: n }, (_, i) => ({
    roundId: i + 1,
    price: 100 + i,
    updatedAt: nowSec - 10,
    score: 1 + i / 100,
  }));
}

test("research sandbox loads StrategySealRegistry from config and builds a deterministic manifest digest", () => {
  const cfg = loadSandboxConfig();
  assert.equal(cfg.strategySealRegistry.toLowerCase(), "0xd9cdbb5f7d3e4a8ad9887597dddf7d21a8c5e795");
  assert.equal(cfg.researchSandboxRegistry.toLowerCase(), "0xdb2598f1a09d9c6705d0d3dcdf13d3102f5931cb");
  const a = createExperimentManifest({
    principal: PRINCIPAL,
    experimentId: "exp-1",
    hypothesis: "mean reversion",
    parameters: { lookback: 20 },
    frozenScorerHash: SCORER,
    asset: ASSET,
    createdAtUtc: "2026-12-28T00:00:00.000Z",
  });
  const b = createExperimentManifest({
    principal: PRINCIPAL,
    experimentId: "exp-1",
    hypothesis: "mean reversion",
    parameters: { lookback: 20 },
    frozenScorerHash: SCORER,
    asset: ASSET,
    createdAtUtc: "2026-12-28T00:00:00.000Z",
  });
  assert.equal(a.digest, b.digest);
  const commit = commitRevealDigest({ manifest: a.manifest, salt: SALT });
  assert.match(commit.commitment, /^0x[0-9a-f]{64}$/);
});

test("research sandbox fail-closes every budget cap, daily cap, experiment cap, and solvency floor", () => {
  assert.equal(
    guardSandboxBudget({
      callCostUsdg6: MAX_CALL_BUDGET_USDG6,
      dailySpentUsdg6: 0,
      experimentsToday: 0,
      sandboxBalanceUsdg6: SANDBOX_SOLVENCY_FLOOR_USDG6 + MAX_CALL_BUDGET_USDG6,
    }).ok,
    true
  );
  assert.throws(
    () => guardSandboxBudget({ callCostUsdg6: MAX_CALL_BUDGET_USDG6 + 1, sandboxBalanceUsdg6: 50_000_000 }),
    (err) => err instanceof SandboxError && err.code === "MAX_CALL_BUDGET_EXCEEDED"
  );
  assert.throws(
    () =>
      guardSandboxBudget({
        callCostUsdg6: 1,
        dailySpentUsdg6: MAX_DAILY_BUDGET_USDG6,
        sandboxBalanceUsdg6: 50_000_000,
      }),
    (err) => err.code === "MAX_DAILY_BUDGET_EXCEEDED"
  );
  assert.throws(
    () =>
      guardSandboxBudget({
        callCostUsdg6: 1,
        experimentsToday: MAX_EXPERIMENTS_PER_DAY,
        sandboxBalanceUsdg6: 50_000_000,
      }),
    (err) => err.code === "MAX_EXPERIMENTS_PER_DAY_EXCEEDED"
  );
  assert.throws(
    () =>
      guardSandboxBudget({
        callCostUsdg6: 1,
        sandboxBalanceUsdg6: SANDBOX_SOLVENCY_FLOOR_USDG6,
      }),
    (err) => err.code === "SANDBOX_SOLVENCY_FLOOR_BREACH"
  );
});

test("research sandbox fail-closes omitted or mismatched frozen scorer hashes", () => {
  assert.equal(verifyFrozenScorerHash(SCORER, SCORER), true);
  assert.throws(() => verifyFrozenScorerHash(SCORER, "0x" + "11".repeat(32)), (err) => err.code === "SCORER_HASH_MISMATCH");
  assert.throws(() => verifyFrozenScorerHash("", SCORER), (err) => err.code === "SCORER_HASH_MISMATCH");
  assert.throws(
    () =>
      createExperimentManifest({
        principal: PRINCIPAL,
        experimentId: "exp-2",
        hypothesis: "x",
        frozenScorerHash: "",
      }),
    (err) => err.code === "SCORER_HASH_MISMATCH"
  );
});

test("research sandbox rejects fewer than 15 OOS sessions and invalid Chainlink rounds", () => {
  const nowSec = 1_800_000_000;
  assert.equal(evaluateOosScoreReceipt({ sessions: sessions(15, nowSec), nowSec }).sessions, 15);
  assert.throws(() => evaluateOosScoreReceipt({ sessions: sessions(14, nowSec), nowSec }), (err) => err.code === "INSUFFICIENT_OOS_SESSIONS");
  const stale = sessions(15, nowSec);
  stale[0].updatedAt = nowSec - 90_000;
  assert.throws(() => evaluateOosScoreReceipt({ sessions: stale, nowSec }), (err) => err.code === "INVALID_CHAINLINK_ROUND");
  const bad = sessions(15, nowSec);
  bad[1].price = Number.NaN;
  assert.throws(() => evaluateOosScoreReceipt({ sessions: bad, nowSec }), (err) => err.code === "INVALID_CHAINLINK_ROUND");
});

test("research sandbox keep/discard/crash gate enforces the 25 bps Blood App Spec 6 margin", () => {
  assert.equal(decideKeepDiscardCrash({ baselineScore: 1, candidateScore: 1.2, baselineComplexity: 4, candidateComplexity: 5 }).decision, "keep");
  assert.equal(decideKeepDiscardCrash({ baselineScore: 1, candidateScore: 0.8, baselineComplexity: 4, candidateComplexity: 3 }).decision, "discard");
  assert.equal(decideKeepDiscardCrash({ crashed: true, baselineScore: 1, candidateScore: 2, baselineComplexity: 1, candidateComplexity: 1 }).decision, "crash");
  const equal = decideKeepDiscardCrash({ baselineScore: 1, candidateScore: 1, baselineComplexity: 8, candidateComplexity: 3 });
  assert.equal(equal.decision, "discard");
  const smallGain = decideKeepDiscardCrash({ baselineScore: 0, candidateScore: 0.001, baselineComplexity: 3, candidateComplexity: 8 });
  assert.equal(smallGain.decision, "discard");
  const marginKeep = decideKeepDiscardCrash({ baselineScore: 1, candidateScore: 1.0025, baselineComplexity: 8, candidateComplexity: 3 });
  assert.equal(marginKeep.decision, "keep");
  const doubleMarginKeep = decideKeepDiscardCrash({ baselineScore: 0, candidateScore: 0.0051, baselineComplexity: 3, candidateComplexity: 8 });
  assert.equal(doubleMarginKeep.decision, "keep");
  const exactDouble = decideKeepDiscardCrash({ baselineScore: 0, candidateScore: 0.005, baselineComplexity: 3, candidateComplexity: 8 });
  assert.equal(exactDouble.decision, "discard");
});

const VECTOR_DIGEST = "0xd9481a669561e506cd1e6a9c9451d661c6aab1d69e54fa8da4c054eef2a1ea7e";
const SANDBOX_COMMITMENT = "0xae08881dbcd9a21516ef6c1e0416c7e516ae75fa1ba46f51d7a9dbfaccdb18b2";
const SEAL_COMMITMENT = "0xf5327eb5851e5ebd55c655b84108d7e6335921d56652d4a65efdd13b14a7fe21";

test("ORDER-0068 #418: commitRevealDigest and runResearchExperiment match live ResearchSandboxRegistry.computeCommitment", () => {
  const LEGACY_PLACEHOLDER = "0x1111111111111111111111111111111111111111111111111111111111111111";
  assert.equal(CANONICAL_FROZEN_SCORER_HASH, "0x094df650cd634447a478176ae62b56fc91f11e29d79c7e983830f867d10623e9");
  const experiment = {
    principal: PRINCIPAL,
    experimentId: "order-0068",
    hypothesis: "commitment parity",
    parameters: { lookback: 20 },
    frozenScorerHash: CANONICAL_FROZEN_SCORER_HASH,
    asset: ASSET,
    createdAtUtc: "2026-12-28T00:00:00.000Z",
  };
  const { manifest, digest } = createExperimentManifest(experiment);
  const commit = commitRevealDigest({ manifest, salt: SALT, manifestDigest: VECTOR_DIGEST, frozenScorerHash: LEGACY_PLACEHOLDER });
  assert.equal(commit.commitment, SANDBOX_COMMITMENT);
  assert.equal(commit.manifestDigest, VECTOR_DIGEST);
  assert.equal(commit.frozenScorerHash, LEGACY_PLACEHOLDER);
  assert.equal(commitRevealDigest({ manifest, salt: SALT, thesisHash: VECTOR_DIGEST, frozenScorerHash: LEGACY_PLACEHOLDER }).commitment, SANDBOX_COMMITMENT);
  assert.equal(
    commitRevealDigest({ manifest, salt: SALT }).commitment,
    computeResearchSandboxCommitment({ author: PRINCIPAL, asset: ASSET, manifestDigest: digest, salt: SALT })
  );
  const overridden = commitRevealDigest({ manifest, salt: SALT, manifestDigest: VECTOR_DIGEST, frozenScorerHash: SCORER });
  assert.equal(overridden.frozenScorerHash, SCORER);
  assert.notEqual(overridden.commitment, SANDBOX_COMMITMENT);

  const nowSec = 1_800_000_000;
  const result = runResearchExperiment({
    ...experiment,
    salt: SALT,
    manifestDigest: VECTOR_DIGEST,
    commitmentScorerHash: LEGACY_PLACEHOLDER,
    directionLong: true,
    budget: { callCostUsdg6: 100_000, sandboxBalanceUsdg6: 10_000_000 },
    sessions: sessions(15, nowSec),
    nowSec,
    baselineScore: 1,
    baselineComplexity: 4,
    candidateComplexity: 4,
  });
  assert.equal(result.registry, loadSandboxConfig().researchSandboxRegistry);
  assert.equal(result.registry.toLowerCase(), "0xdb2598f1a09d9c6705d0d3dcdf13d3102f5931cb");
  assert.equal(result.commit.commitment, commit.commitment);
  assert.equal(result.commit.commitment, SANDBOX_COMMITMENT);
});

test("ORDER-0068: computeStrategySealCommitment still matches live StrategySealRegistry.computeCommitment", () => {
  const commitment = computeStrategySealCommitment({
    author: PRINCIPAL,
    asset: ASSET,
    directionLong: true,
    thesisHash: VECTOR_DIGEST,
    salt: SALT,
  });
  assert.equal(commitment, SEAL_COMMITMENT);
  assert.notEqual(commitment, SANDBOX_COMMITMENT);
});

test("research sandbox rejects a third weekly promotion and any MANDATE-00 risk loosening", () => {
  const nowMs = Date.parse("2026-12-28T00:00:00.000Z");
  assert.equal(enforcePromotionGate({ promotionsInWindow: [nowMs - 1000], nowMs }).ok, true);
  assert.throws(
    () => enforcePromotionGate({ promotionsInWindow: [nowMs - 1000, nowMs - 2000], nowMs }),
    (err) => err.code === "MAX_PROMOTIONS_PER_WEEK"
  );
  assert.throws(
    () =>
      enforcePromotionGate({
        promotionsInWindow: [],
        nowMs,
        currentRisk: { maxDailyDrawdownBps: 300, maxSingleAssetBps: 2000 },
        proposedRisk: { maxDailyDrawdownBps: 301, maxSingleAssetBps: 2000 },
      }),
    (err) => err.code === "RISK_BOUNDS_LOOSENING_FORBIDDEN"
  );
  const payload = buildAnchorDigestPayload({ agentId: 1, digest: SCORER });
  assert.equal(payload.to.toLowerCase(), "0x0406491dacd7f931f2e9796f37b9b83431b559c6");
  assert.equal(payload.selector, "0xce8bcd19");
  assert.equal(payload.continuitySlotProtected, true);
  assert.equal(payload.unsignedOnly, true);
});

test("ORDER-0066: sandbox runner pins the live ResearchSandboxRegistry", async () => {
  const fs = await import("node:fs");
  const cfg = loadSandboxConfig();
  assert.equal(cfg.researchSandboxRegistry.toLowerCase(), "0xdb2598f1a09d9c6705d0d3dcdf13d3102f5931cb");
  const worker = fs.readFileSync(new URL("../src/signer/signer-worker.mjs", import.meta.url), "utf8");
  assert.ok(worker.includes("0xdb2598f1a09d9c6705d0d3dcdf13d3102f5931cb"));
  assert.ok(worker.includes("0x494a6ef2"));
});

test("ORDER-0101 (#723/#728 prep): verifyScorerArtifactDigest verifies exact keccak256 and fails closed on mismatch", () => {
  const sample = '{"schema":"principal-os/research-scorer-v1"}';
  const expected = "0x094df650cd634447a478176ae62b56fc91f11e29d79c7e983830f867d10623e9";
  assert.throws(() => verifyScorerArtifactDigest(sample, expected), (err) => err.code === "SCORER_HASH_MISMATCH");
  assert.throws(() => verifyScorerArtifactDigest("", expected), (err) => err.code === "SCORER_ARTIFACT_INVALID");
  assert.throws(() => verifyScorerArtifactDigest(sample, "0x" + "00".repeat(32)), (err) => err.code === "SCORER_HASH_MISMATCH");
});
