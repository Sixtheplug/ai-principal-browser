import test from "node:test";
import assert from "node:assert/strict";
import { EvolutionaryArchive } from "../src/evolution/evolutionary-archive.mjs";

const H1 = "0x" + "11".repeat(32);
const H2 = "0x" + "22".repeat(32);
const P1 = "0x" + "aa".repeat(32);

test("evolutionary-archive: fails closed on invalid digests, non-integer scores, unknown parents, and empty archive", () => {
  const archive = new EvolutionaryArchive(":memory:");
  assert.throws(() => archive.selectParent(), /ARCHIVE_EMPTY/);
  assert.throws(() => archive.recordCandidate({ artifactDigest: "0x123", proofDigest: P1, scoreBps: 100 }), /INVALID_ARTIFACT_DIGEST/);
  assert.throws(() => archive.recordCandidate({ artifactDigest: H1, proofDigest: "0x123", scoreBps: 100 }), /INVALID_PROOF_DIGEST/);
  assert.throws(() => archive.recordCandidate({ artifactDigest: H1, proofDigest: P1, scoreBps: 12.5 }), /INVALID_SCORE_BPS/);
  assert.throws(() => archive.recordCandidate({ parentId: 999, artifactDigest: H1, proofDigest: P1, scoreBps: 100 }), /UNKNOWN_PARENT_CANDIDATE/);
});

test("evolutionary-archive: enforces proof verification and 25 bps margin gate on promotion", () => {
  const archive = new EvolutionaryArchive(":memory:");
  const root = archive.recordCandidate({ artifactDigest: H1, proofDigest: P1, proofStatus: "PROVED", scoreBps: 100, niche: "alpha" });
  const unverified = archive.recordCandidate({ parentId: root.id, artifactDigest: H2, proofDigest: P1, proofStatus: "UNVERIFIED", scoreBps: 200, niche: "alpha" });
  const tooSmall = archive.recordCandidate({ parentId: root.id, artifactDigest: H2, proofDigest: P1, proofStatus: "PROVED", scoreBps: 124, niche: "alpha" });
  const valid = archive.recordCandidate({ parentId: root.id, artifactDigest: H2, proofDigest: P1, proofStatus: "PROVED", scoreBps: 125, niche: "alpha" });

  assert.throws(() => archive.promoteCandidate(999), /UNKNOWN_CANDIDATE/);
  assert.throws(() => archive.promoteCandidate(unverified.id), /UNVERIFIED_CANDIDATE/);
  assert.throws(() => archive.promoteCandidate(tooSmall.id, { minGainBps: 25 }), /INSUFFICIENT_EVOLUTION_GAIN/);

  const promoted = archive.promoteCandidate(valid.id, { minGainBps: 25 });
  assert.equal(promoted.promoted, 1);

  const qd = archive.selectParent({ strategy: "quality_diversity" });
  assert.equal(qd.id, unverified.id);
  const ucb = archive.selectParent({ strategy: "ucb1" });
  assert.ok(ucb.visits >= 2);
});
