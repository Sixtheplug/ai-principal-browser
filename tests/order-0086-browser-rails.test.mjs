import test from "node:test";
import assert from "node:assert/strict";
import { ORDER_0086_STAGED_SELECTORS } from "../src/signer/signer-worker.mjs";
import {
  buildDeliverComputeV2Calldata,
  buildCancelComputeStreamCalldata,
  buildVerifyProofArtifactCalldata,
  buildSubmitAssayV2Calldata,
} from "../src/rails/order-0086-calldata.mjs";

const H1 = "0x" + "11".repeat(32);
const H2 = "0x" + "22".repeat(32);
const SIG = "0x" + "aa".repeat(65);

test("ORDER-0086: staged signer-worker selector table excludes Governor-only selectors and includes hardened selectors", () => {
  assert.ok(ORDER_0086_STAGED_SELECTORS.UnderwritingSlashingVault.includes("0xa7414d0f"));
  assert.ok(ORDER_0086_STAGED_SELECTORS.UnderwritingSlashingVault.includes("0x73c7b5b2"));
  assert.equal(ORDER_0086_STAGED_SELECTORS.UnderwritingSlashingVault.includes("0x933ae3f8"), false);
  assert.equal(ORDER_0086_STAGED_SELECTORS.UnderwritingSlashingVault.includes("0x6b736ab4"), false);
  assert.ok(ORDER_0086_STAGED_SELECTORS.ProofCarryingArtifactRegistry.includes("0xcc02d5da"));
  assert.ok(ORDER_0086_STAGED_SELECTORS.CloudLabMilestoneEscrow.includes("0x125cc275"));
  assert.ok(ORDER_0086_STAGED_SELECTORS.ReplicationBountyMarket.includes("0xd455b5e1"));
  assert.ok(ORDER_0086_STAGED_SELECTORS.ResearchSandboxRegistry.includes("0xb23336c9"));
});

test("ORDER-0086: calldata builders fail closed on zero hashes, missing signatures, and build exact selectors", () => {
  assert.throws(() => buildDeliverComputeV2Calldata({ reservationId: 1, deliveryProofHash: "0x" + "00".repeat(32) }), /INVALID_BYTES32/);
  const d = buildDeliverComputeV2Calldata({ reservationId: 1, deliveryProofHash: H1 });
  assert.equal(d.selector, "0xa7414d0f");
  assert.equal(d.unsignedOnly, true);

  const c = buildCancelComputeStreamCalldata({ reservationId: 1 });
  assert.equal(c.selector, "0x73c7b5b2");

  assert.throws(() => buildVerifyProofArtifactCalldata({ proofId: H1, checkerReceiptHash: H2, verifierSig: "0x1234" }), /INVALID_SIGNATURE/);
  const v = buildVerifyProofArtifactCalldata({ proofId: H1, checkerReceiptHash: H2, verifierSig: SIG });
  assert.equal(v.selector, "0xcc02d5da");

  assert.throws(() => buildSubmitAssayV2Calldata({ escrowId: 1, observedSpecHash: H1, milestoneDigest: H2, passed: false, labSig: SIG }), /ASSAY_DID_NOT_PASS/);
  const s = buildSubmitAssayV2Calldata({ escrowId: 1, observedSpecHash: H1, milestoneDigest: H2, passed: true, labSig: SIG });
  assert.equal(s.selector, "0x125cc275");
});
