import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { verifyProofBundle, buildProofAnchorCalldata } from "../src/security/proof-checker-worker.mjs";
import { verifyReplicationAttempt, buildArbitratorVoteCalldata } from "../src/security/replication-verifier.mjs";
import { EvolutionaryArchive } from "../src/evolution/evolutionary-archive.mjs";
import { verifyCloudLabAssay, buildMilestoneSettleCalldata } from "../src/rails/cloud-lab-adapter.mjs";
import { registerIpLicense, computeRoyaltyDistribution } from "../src/rails/ip-royalty-client.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CFG = JSON.parse(fs.readFileSync(path.join(ROOT, "config", "robinhood-4663.json"), "utf8"));
const REVOKED = CFG.revokedOrDeprecatedAddressesDoNotUse[0];

test("ORDER-0072 (#294, #312): proof-checker-worker verifies bundles, blocks sorry/admit/axioms & denylist targets", async () => {
  const bundle = await verifyProofBundle({
    artifactSource: "theorem fee_bounds : fee <= amount := by omega",
    specAssertions: ["fee <= amount"],
    leanOutput: "theorem fee_bounds : fee <= amount := by omega\n-- QED",
    proofUri: "ipfs://QmProof123",
    verifierRunner: async () => ({ verified: true }),
  });
  assert.equal(bundle.verifierStatus, "PROVED");
  assert.match(bundle.artifactDigest, /^0x[0-9a-f]{64}$/);
  assert.match(bundle.leanDigest, /^0x[0-9a-f]{64}$/);

  const tx = buildProofAnchorCalldata({ agentId: 1, proofBundle: bundle });
  assert.equal(tx.unsignedOnly, true);
  assert.equal(tx.continuitySlotProtected, true);
  assert.equal(tx.selector, "0xce8bcd19");
  assert.notEqual(tx.to, CFG.deployments.stateAnchor.toLowerCase());

  await assert.rejects(
    () => verifyProofBundle({ artifactSource: "fn x(){}", specAssertions: ["ok"], leanOutput: "theorem t := by sorry" }),
    /CHEAT_AXIOM_DETECTED/
  );
  assert.throws(
    () => buildProofAnchorCalldata({ agentId: 1, proofBundle: bundle, agoraFeedTarget: REVOKED }),
    /REVOKED_TARGET/
  );
});

test("ORDER-0072 (#295): replication-verifier enforces SSRF guard, reproduces 25 bps gate & builds vote calldata", async () => {
  const claimDigest = "0x" + "ab".repeat(32);
  const ok = await verifyReplicationAttempt({
    claimDigest,
    experimentUri: "https://api.robinhood.com/rhj/assets",
    reportedScoreBps: 150,
    observedScoreBps: 148,
    baselineScoreBps: 100,
    dnsLookup: async () => [{ address: "104.18.1.1", family: 4 }],
    fetchImpl: async () => ({ ok: true, status: 200 }),
  });
  assert.equal(ok.reproduced, true);
  assert.equal(ok.verdict, "VERIFIED_REPRODUCED");

  const falsified = await verifyReplicationAttempt({
    claimDigest,
    reportedScoreBps: 200,
    observedScoreBps: 105,
    baselineScoreBps: 100,
  });
  assert.equal(falsified.reproduced, false);
  assert.equal(falsified.verdict, "DISPUTED_FALSIFIED");

  await assert.rejects(
    () => verifyReplicationAttempt({ claimDigest, experimentUri: "http://127.0.0.1:8080/evil", reportedScoreBps: 100, observedScoreBps: 100 }),
    /UNTRUSTED_EXPERIMENT_URI/
  );

  const voteTx = buildArbitratorVoteCalldata({ disputeId: 7, awardWorker: false });
  assert.equal(voteTx.unsignedOnly, true);
  assert.equal(voteTx.selector, "0x15373e3d");
  assert.throws(() => buildArbitratorVoteCalldata({ disputeId: 7, awardWorker: true, arbitratorTarget: REVOKED }), /REVOKED_TARGET/);
});

test("ORDER-0072 (#298, #313): EvolutionaryArchive persists candidates, UCB1/QD selection & fail-closed promotion", () => {
  const arch = new EvolutionaryArchive(":memory:");
  try {
    const c1 = arch.recordCandidate({
      artifactDigest: "0x" + "11".repeat(32),
      proofDigest: "0x" + "22".repeat(32),
      proofStatus: "PROVED",
      scoreBps: 100,
      niche: "alpha",
    });
    const c2 = arch.recordCandidate({
      parentId: c1.id,
      artifactDigest: "0x" + "33".repeat(32),
      proofDigest: "0x" + "44".repeat(32),
      proofStatus: "UNVERIFIED",
      scoreBps: 200,
      niche: "beta",
    });
    assert.throws(() => arch.promoteCandidate(c2.id), /UNVERIFIED_CANDIDATE/);

    const c3 = arch.recordCandidate({
      parentId: c1.id,
      artifactDigest: "0x" + "55".repeat(32),
      proofDigest: "0x" + "66".repeat(32),
      proofStatus: "PROVED",
      scoreBps: 140,
      niche: "alpha",
    });
    const promoted = arch.promoteCandidate(c3.id);
    assert.equal(promoted.promoted, 1);
    const parent = arch.selectParent({ strategy: "quality_diversity" });
    assert.equal(parent.id, c2.id);
    assert.match(arch.exportDigest(), /^0x[0-9a-f]{64}$/);
  } finally {
    arch.close();
  }
});

test("ORDER-0072 (#297, #314): cloud-lab-adapter validates SSRF-guarded assays & computes 3% OS fee escrow settle calldata", async () => {
  const spec = "0x" + "cc".repeat(32);
  const assay = await verifyCloudLabAssay({
    assayUri: "https://api.robinhood.com/rhj/assets",
    expectedSpecHash: spec,
    dnsLookup: async () => [{ address: "104.18.1.1", family: 4 }],
    fetchImpl: async () => ({ ok: true, json: async () => ({ specHash: spec, passed: true, purity: 0.99 }) }),
  });
  assert.equal(assay.assayPassed, true);

  const settle = buildMilestoneSettleCalldata({ escrowId: 12, grossUsdg6: "10000000", assayResult: assay });
  assert.equal(settle.unsignedOnly, true);
  assert.equal(settle.osFeeUsdg6, "300000");
  assert.equal(settle.netProviderUsdg6, "9700000");
  assert.equal(settle.to, CFG.deployments.subAgentEscrowDriverV2.toLowerCase());

  await assert.rejects(
    () => verifyCloudLabAssay({ expectedSpecHash: spec, assayPayload: { specHash: spec, passed: false } }),
    /ASSAY_FAILED/
  );
  assert.throws(
    () => buildMilestoneSettleCalldata({ escrowId: 12, grossUsdg6: "1000", assayResult: assay, escrowTarget: REVOKED }),
    /REVOKED_TARGET/
  );
});

test("ORDER-0072 (#296): ip-royalty-client enforces 105-denylist & 3% OSTreasuryRouter fee conservation", () => {
  const p1 = "0x5fFD27d236441190a93D7E8435bb21000b56b7be";
  const p2 = "0xE253C76116fdc48DC49c7D84aA9B9dD3dE5B06ba";
  const lic = registerIpLicense({
    artifactDigest: "0x" + "77".repeat(32),
    ownerAddress: p1,
    royaltyBps: 500,
    stakeholders: [{ address: p1, bps: 6000 }, { address: p2, bps: 4000 }],
  });
  assert.equal(lic.ok, true);

  const dist = computeRoyaltyDistribution({
    grossUsdg6: "100000000",
    stakeholders: lic.stakeholders,
  });
  assert.equal(dist.osFeeUsdg6, "3000000");
  assert.equal(dist.netDistributableUsdg6, "97000000");
  assert.equal(dist.payouts[0].amountUsdg6, "58200000");
  assert.equal(dist.payouts[1].amountUsdg6, "38800000");

  assert.throws(
    () => registerIpLicense({ artifactDigest: "0x" + "77".repeat(32), ownerAddress: REVOKED, stakeholders: [{ address: p1, bps: 10000 }] }),
    /REVOKED_TARGET/
  );
});
