import test from "node:test";
import assert from "node:assert/strict";
import { verifyProofBundle, gateExtensionPromotion, buildProofAnchorCalldata } from "../src/security/proof-checker-worker.mjs";

const REVOKED = "0xb9b03f7ce485640d78185d57101a6be8a37a8a3e";

test("proof-checker-worker: fails closed on empty artifact, missing assertions, empty leanOutput, and cheat axioms", async () => {
  await assert.rejects(() => verifyProofBundle({ artifactSource: "", specAssertions: ["inv1"], leanOutput: "theorem ok : True := trivial" }), /EMPTY_ARTIFACT_SOURCE/);
  await assert.rejects(() => verifyProofBundle({ artifactSource: "fn ok() {}", specAssertions: [], leanOutput: "theorem ok : True := trivial" }), /MISSING_SPEC_ASSERTIONS/);
  await assert.rejects(() => verifyProofBundle({ artifactSource: "fn ok() {}", specAssertions: ["inv1"], leanOutput: "   " }), /EMPTY_LEAN_OUTPUT/);

  for (const cheat of ["theorem t : True := by sorry", "theorem t : True := by admit", "axiom cheat_ax : False"]) {
    await assert.rejects(
      () => verifyProofBundle({ artifactSource: "fn ok() {}", specAssertions: ["inv1"], leanOutput: cheat }),
      /CHEAT_AXIOM_DETECTED/
    );
  }
});

test("proof-checker-worker (#536): omitted verifierRunner returns UNVERIFIED (ok: false) and is rejected by promotion & anchor gates", async () => {
  const unverified = await verifyProofBundle({
    artifactSource: "contract Safe { uint256 x = 1; }",
    specAssertions: ["x == 1"],
    leanOutput: "theorem x_eq_1 : True := trivial",
    proofUri: "ipfs://bafybeifwqtjbxtbecditpbdnx2vq2upm3xox4yz3uhgg7pazgqt3eikhva",
  });
  assert.equal(unverified.ok, false);
  assert.equal(unverified.verifierStatus, "UNVERIFIED");
  assert.equal(unverified.code, "VERIFIER_NOT_CONFIGURED");
  assert.match(unverified.artifactDigest, /^0x[0-9a-f]{64}$/);
  assert.match(unverified.leanDigest, /^0x[0-9a-f]{64}$/);
  assert.match(unverified.bundleDigest, /^0x[0-9a-f]{64}$/);

  assert.throws(() => gateExtensionPromotion({ proofBundle: unverified }), /UNVERIFIED_PROOF_BUNDLE/);
  assert.throws(() => buildProofAnchorCalldata({ agentId: 1, proofBundle: unverified }), /UNVERIFIED_PROOF_BUNDLE/);
});

test("proof-checker-worker (#536): invalid proof without sorry/admit/axiom fails closed when verifierRunner rejects, and PROVED passes promotion & anchor", async () => {
  await assert.rejects(
    () =>
      verifyProofBundle({
        artifactSource: "fn ok() {}",
        specAssertions: ["inv1"],
        leanOutput: "theorem bogus_claim : 1 = 2 := rfl",
        verifierRunner: async () => ({ verified: false, reason: "lean_type_mismatch" }),
      }),
    /UNVERIFIED_PROOF_BUNDLE/
  );

  // Also reject runner returning ok:true without verified:true
  await assert.rejects(
    () =>
      verifyProofBundle({
        artifactSource: "fn ok() {}",
        specAssertions: ["inv1"],
        leanOutput: "theorem ok : True := trivial",
        verifierRunner: async () => ({ ok: true }),
      }),
    /UNVERIFIED_PROOF_BUNDLE/
  );

  const bundle = await verifyProofBundle({
    artifactSource: "contract Safe { uint256 x = 1; }",
    specAssertions: ["x == 1"],
    leanOutput: "theorem x_eq_1 : True := trivial",
    proofUri: "ipfs://bafybeifwqtjbxtbecditpbdnx2vq2upm3xox4yz3uhgg7pazgqt3eikhva",
    verifierRunner: async () => ({ verified: true }),
  });
  assert.equal(bundle.ok, true);
  assert.equal(bundle.verifierStatus, "PROVED");

  const promo = gateExtensionPromotion({ proofBundle: bundle });
  assert.equal(promo.ok, true);
  assert.equal(promo.promoted, true);
  assert.equal(promo.verifierStatus, "PROVED");

  assert.throws(() => buildProofAnchorCalldata({ agentId: 0, proofBundle: bundle }), /INVALID_AGENT_ID/);
  assert.throws(() => buildProofAnchorCalldata({ agentId: 1, proofBundle: { verifierStatus: "FAILED" } }), /UNVERIFIED_PROOF_BUNDLE/);
  assert.throws(() => buildProofAnchorCalldata({ agentId: 1, proofBundle: bundle, agoraFeedTarget: "0x1234" }), /INVALID_TARGET/);
  assert.throws(() => buildProofAnchorCalldata({ agentId: 1, proofBundle: bundle, agoraFeedTarget: REVOKED }), /REVOKED_TARGET/);

  const tx = buildProofAnchorCalldata({ agentId: 1, proofBundle: bundle });
  assert.equal(tx.unsignedOnly, true);
  assert.equal(tx.continuitySlotProtected, true);
  assert.equal(tx.selector, "0xce8bcd19");
  assert.equal(tx.method, "AgoraFeed.publish(uint256,bytes32,string,uint8)");
});
