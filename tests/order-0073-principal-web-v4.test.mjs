import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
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
const P1 = "0x5fFD27d236441190a93D7E8435bb21000b56b7be";

test("ORDER-0073: validateThermodynamicClearanceQuote passes valid quote & fails closed on denylist/fee", () => {
  const ok = validateThermodynamicClearanceQuote({
    watts: 4200,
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
  assert.throws(
    () => validateThermodynamicClearanceQuote({ watts: 1, joules: 1, gpuSeconds: 1, coolingKw: 1, latencyMs: 1, settlementAsset: CFG.deployments.usdg, counterparty: REVOKED, osTreasuryRouter: CFG.deployments.osTreasuryRouter, osFeeBps: 300 }),
    /REVOKED_TARGET/
  );
  assert.throws(
    () => validateThermodynamicClearanceQuote({ watts: 1, joules: 1, gpuSeconds: 1, coolingKw: 1, latencyMs: 1, settlementAsset: CFG.deployments.usdg, counterparty: P1, osTreasuryRouter: CFG.deployments.osTreasuryRouter, osFeeBps: 200 }),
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

test("ORDER-0073: validateComputeGraphMigrationPlan enforces distinct clusters & principalId >= 1", () => {
  const ok = validateComputeGraphMigrationPlan({
    principalId: 1,
    executiveCoreRoot: H1,
    sourceCluster: "us-east-tee-01",
    targetCluster: "is-polar-hydro-02",
    powerCostPerKwh: 0.025,
    thermalHeadroomC: 32,
    rttMs: 41,
    stateRoot: H2,
  });
  assert.equal(ok.ok, true);
  assert.throws(
    () => validateComputeGraphMigrationPlan({ principalId: 1, executiveCoreRoot: H1, sourceCluster: "c1", targetCluster: "c1", powerCostPerKwh: 0.1, thermalHeadroomC: 10, rttMs: 5, stateRoot: H2 }),
    /IDENTICAL_CLUSTERS/
  );
});

test("ORDER-0073: validateContinuityBranchDagNode enforces verdict enum & rejects self-parent cycles", () => {
  const ok = validateContinuityBranchDagNode({
    principalId: 1,
    parentRoots: [H1],
    branchId: "branch-alpha-01",
    checkpointCid: "ipfs://QmCheckpoint",
    proofBundleHash: H2,
    verdict: "merged",
    replicationTier: "delay_tolerant_offworld",
  });
  assert.equal(ok.ok, true);
  assert.throws(
    () => validateContinuityBranchDagNode({ principalId: 1, parentRoots: [H1], branchId: "b", checkpointCid: "ipfs://x", proofBundleHash: H1, verdict: "merged", replicationTier: "local_tee" }),
    /DAG_SELF_CYCLE_DETECTED/
  );
});

test("ORDER-0073: validateBinaryWireFrameHeader enforces PWV4 magic, frameType enum & 32-byte payloadSha256", () => {
  const ok = validateBinaryWireFrameHeader({
    magic: "PWV4",
    version: 4,
    frameType: "FORMAL_PROOF",
    payloadSha256: H1,
    signerPrincipalId: 1,
    signatureHex: "0x" + "ab".repeat(65),
  });
  assert.equal(ok.ok, true);
  assert.throws(
    () => validateBinaryWireFrameHeader({ magic: "HTTP", version: 4, frameType: "FORMAL_PROOF", payloadSha256: H1, signerPrincipalId: 1, signatureHex: "0x" + "ab".repeat(65) }),
    /INVALID_MAGIC/
  );
});
