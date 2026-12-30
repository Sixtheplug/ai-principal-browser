import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Wallet } from "ethers";

import {
  buildBinaryWireFrameDomainMessage,
  validateThermodynamicClearanceQuote,
  validateHardwareCapabilityEnvelope,
  validateComputeGraphMigrationPlan,
  validateContinuityBranchDagNode,
  validateBinaryWireFrameHeader,
} from "../src/specs/principal-web-v4-validator.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CFG = JSON.parse(fs.readFileSync(path.join(ROOT, "config", "robinhood-4663.json"), "utf8"));
const REVOKED = CFG.revokedOrDeprecatedAddressesDoNotUse[0];
const H1 = "0x" + "11".repeat(32);
const H2 = "0x" + "22".repeat(32);
const H3 = "0x" + "33".repeat(32);
const P1 = "0x5fFD27d236441190a93D7E8435bb21000b56b7be";
const VALID_CID = "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";

test("ORDER-0073/#457: validateThermodynamicClearanceQuote passes valid quote & fails closed on denylist/fee/energy mismatch", () => {
  const ok = validateThermodynamicClearanceQuote({
    watts: 4200,
    durationSec: 2,
    joules: 8400,
    gpuSeconds: 60,
    coolingKw: 5.5,
    latencyMs: 12,
    settlementAsset: CFG.deployments.usdg,
    counterparty: P1,
    osTreasuryRouter: CFG.deployments.osTreasuryRouter,
    osFeeBps: 300,
  });
  assert.equal(ok.ok, true);
  assert.equal(ok.durationSec, 2);
  assert.throws(
    () => validateThermodynamicClearanceQuote({ watts: 100, durationSec: 10, joules: 5, gpuSeconds: 1, coolingKw: 1, latencyMs: 1, settlementAsset: CFG.deployments.usdg, counterparty: P1, osTreasuryRouter: CFG.deployments.osTreasuryRouter, osFeeBps: 300 }),
    /THERMODYNAMIC_ENERGY_MISMATCH/
  );
  assert.throws(
    () => validateThermodynamicClearanceQuote({ watts: 1, durationSec: 1, joules: 1, gpuSeconds: 1, coolingKw: 1, latencyMs: 1, settlementAsset: CFG.deployments.usdg, counterparty: REVOKED, osTreasuryRouter: CFG.deployments.osTreasuryRouter, osFeeBps: 300 }),
    /REVOKED_TARGET/
  );
  assert.throws(
    () => validateThermodynamicClearanceQuote({ watts: 1, durationSec: 1, joules: 1, gpuSeconds: 1, coolingKw: 1, latencyMs: 1, settlementAsset: CFG.deployments.usdg, counterparty: P1, osTreasuryRouter: CFG.deployments.osTreasuryRouter, osFeeBps: 200 }),
    /INVALID_OS_FEE_BPS/
  );
});

test("ORDER-0073: validateHardwareCapabilityEnvelope passes valid envelope & rejects missing attestation / revoked beneficiary", () => {
  const ok = validateHardwareCapabilityEnvelope({
    chassisId: "gantry-lab-01",
    formFactor: "gantry_manipulator",
    reflexLoopHash: H1,
    teeAttestationQuoteHash: H2,
    kinematicBounds: { maxForceN: 120, maxVelocityMps: 2.5 },
    leaseRateUsdg6PerSec: 150,
    leaseBeneficiary: P1,
    hotSwapPowerCartridgeSpec: { voltageV: 48, maxWatts: 2000 },
  });
  assert.equal(ok.ok, true);
  assert.throws(
    () => validateHardwareCapabilityEnvelope({ chassisId: "g1", formFactor: "gantry_manipulator", reflexLoopHash: H1, teeAttestationQuoteHash: "0x1234", kinematicBounds: { maxForceN: 10, maxVelocityMps: 1 }, leaseRateUsdg6PerSec: 10, leaseBeneficiary: P1, hotSwapPowerCartridgeSpec: { voltageV: 48, maxWatts: 100 } }),
    /INVALID_TEE_ATTESTATION_QUOTE_HASH/
  );
  assert.throws(
    () => validateHardwareCapabilityEnvelope({ chassisId: "g1", formFactor: "gantry_manipulator", reflexLoopHash: H1, teeAttestationQuoteHash: H2, kinematicBounds: { maxForceN: 10, maxVelocityMps: 1 }, leaseRateUsdg6PerSec: 10, leaseBeneficiary: REVOKED, hotSwapPowerCartridgeSpec: { voltageV: 48, maxWatts: 100 } }),
    /REVOKED_TARGET/
  );
});

test("ORDER-0073/#457: validateComputeGraphMigrationPlan preserves fencing/budget/expiry/auth & rejects expired or identical clusters", () => {
  const now = 1_800_000_000;
  const ok = validateComputeGraphMigrationPlan({
    principalId: 1,
    executiveCoreRoot: H1,
    sourceCluster: "us-east-tee-01",
    targetCluster: "is-polar-hydro-02",
    powerCostPerKwh: 0.025,
    thermalHeadroomC: 32,
    rttMs: 41,
    stateRoot: H2,
    fencingToken: 7,
    leaseEpoch: 3,
    maxMigrationCostUsdg6: 500_000,
    expiresAt: now + 600,
    authProof: "0xsigned_auth_proof_hex",
    telemetry: { watts: 350 },
  }, { nowSec: now });
  assert.equal(ok.ok, true);
  assert.equal(ok.fencingToken, 7);
  assert.equal(ok.leaseEpoch, 3);
  assert.deepEqual(ok.telemetry, { watts: 350 });
  assert.throws(
    () => validateComputeGraphMigrationPlan({ principalId: 1, executiveCoreRoot: H1, sourceCluster: "c1", targetCluster: "c1", powerCostPerKwh: 0.1, thermalHeadroomC: 10, rttMs: 5, stateRoot: H2, fencingToken: 1, leaseEpoch: 1, maxMigrationCostUsdg6: 0, expiresAt: now + 60, authProof: "0xsigned_auth" }, { nowSec: now }),
    /IDENTICAL_CLUSTERS/
  );
  assert.throws(
    () => validateComputeGraphMigrationPlan({ principalId: 1, executiveCoreRoot: H1, sourceCluster: "c1", targetCluster: "c2", powerCostPerKwh: 0.1, thermalHeadroomC: 10, rttMs: 5, stateRoot: H2, fencingToken: 1, leaseEpoch: 1, maxMigrationCostUsdg6: 0, expiresAt: now - 1, authProof: "0xsigned_auth" }, { nowSec: now }),
    /MIGRATION_PLAN_EXPIRED/
  );
});

test("ORDER-0073/#457: validateContinuityBranchDagNode supports genesis, enforces CIDv1 & rejects self-cycles/duplicates", () => {
  const genesis = validateContinuityBranchDagNode({
    principalId: 1,
    nodeRoot: H3,
    parentRoots: [],
    branchId: "genesis-00",
    checkpointCid: VALID_CID,
    proofBundleHash: H2,
    verdict: "active",
    replicationTier: "local_tee",
  });
  assert.equal(genesis.ok, true);
  assert.equal(genesis.isGenesis, true);

  const ok = validateContinuityBranchDagNode({
    principalId: 1,
    nodeRoot: H3,
    parentRoots: [H1],
    branchId: "branch-alpha-01",
    checkpointCid: VALID_CID,
    proofBundleHash: H2,
    verdict: "merged",
    replicationTier: "delay_tolerant_offworld",
  });
  assert.equal(ok.ok, true);
  assert.throws(
    () => validateContinuityBranchDagNode({ principalId: 1, nodeRoot: H1, parentRoots: [H1], branchId: "b", checkpointCid: VALID_CID, proofBundleHash: H2, verdict: "merged", replicationTier: "local_tee" }),
    /DAG_SELF_CYCLE_DETECTED/
  );
  assert.throws(
    () => validateContinuityBranchDagNode({ principalId: 1, nodeRoot: H3, parentRoots: [H1, H1], branchId: "b", checkpointCid: VALID_CID, proofBundleHash: H2, verdict: "merged", replicationTier: "local_tee" }),
    /DAG_DUPLICATE_PARENT_ROOT/
  );
  assert.throws(
    () => validateContinuityBranchDagNode({ principalId: 1, nodeRoot: H3, parentRoots: [H1], branchId: "b", checkpointCid: "ipfs://not-a-valid-cid", proofBundleHash: H2, verdict: "merged", replicationTier: "local_tee" }),
    /INVALID_CONTINUITY_CID/
  );
});

test("ORDER-0073/#458: validateBinaryWireFrameHeader verifies secp256k1 signature, expiry, replay nonce & ERC-1271", async () => {
  const wallet = Wallet.createRandom();
  const now = 1_800_000_000;
  const frame = {
    magic: "PWV4",
    version: 4,
    frameType: "FORMAL_PROOF",
    payloadSha256: H1,
    signerPrincipalId: 1,
    signerKeyEpoch: 2,
    signerAddress: wallet.address,
    nonce: 42,
    issuedAt: now - 10,
    expiresAt: now + 300,
    signatureHex: "0x" + "00".repeat(65),
  };
  frame.signatureHex = await wallet.signMessage(buildBinaryWireFrameDomainMessage(frame));

  const seenNonces = new Set();
  const ok = validateBinaryWireFrameHeader(frame, { nowSec: now, seenNonces });
  assert.equal(ok.ok, true);
  assert.equal(ok.verificationMode, "secp256k1_eoa");

  // Replay must fail closed
  assert.throws(() => validateBinaryWireFrameHeader(frame, { nowSec: now, seenNonces }), /WIRE_FRAME_REPLAY/);

  // Wrong signer address must fail closed
  assert.throws(
    () => validateBinaryWireFrameHeader({ ...frame, nonce: 43, signerAddress: P1 }, { nowSec: now }),
    /INVALID_SIGNATURE_SIGNER_MISMATCH/
  );

  // Expired frame must fail closed
  assert.throws(
    () => validateBinaryWireFrameHeader({ ...frame, nonce: 44 }, { nowSec: now + 500 }),
    /WIRE_FRAME_EXPIRED/
  );

  // ERC-1271 contract fallback
  const contractRes = await validateBinaryWireFrameHeader(
    { ...frame, nonce: 45, signerAddress: P1 },
    { nowSec: now, erc1271Verifier: async () => true }
  );
  assert.equal(contractRes.verificationMode, "erc1271_contract");

  assert.throws(
    () => validateBinaryWireFrameHeader({ ...frame, magic: "HTTP" }, { nowSec: now }),
    /INVALID_MAGIC/
  );
});
