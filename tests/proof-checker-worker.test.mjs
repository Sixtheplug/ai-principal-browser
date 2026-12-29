import test from "node:test";
import assert from "node:assert/strict";
import { verifyProofBundle, buildProofAnchorCalldata } from "../src/security/proof-checker-worker.mjs";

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

test("proof-checker-worker: fails closed when verifierRunner rejects and builds AgoraFeed anchor on PROVED bundle", async () => {
  await assert.rejects(
    () =>
      verifyProofBundle({
        artifactSource: "fn ok() {}",
        specAssertions: ["inv1"],
        leanOutput: "theorem ok : True := trivial",
        verifierRunner: async () => ({ ok: false, reason: "z3_timeout" }),
      }),
    /UNVERIFIED_PROOF_BUNDLE/
  );

  const bundle = await verifyProofBundle({
    artifactSource: "contract Safe { uint256 x = 1; }",
    specAssertions: ["x == 1"],
    leanOutput: "theorem x_eq_1 : True := trivial",
    proofUri: "ipfs://bafybeifwqtjbxtbecditpbdnx2vq2upm3xox4yz3uhgg7pazgqt3eikhva",
  });
  assert.equal(bundle.verifierStatus, "PROVED");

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
