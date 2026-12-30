import test from "node:test";
import assert from "node:assert/strict";
import { verifyCloudLabAssay, buildMilestoneSettleCalldata } from "../src/rails/cloud-lab-adapter.mjs";

const SPEC_HASH = "0x" + "cc".repeat(32);
const REVOKED_ESCROW = "0xbc6b81767e561a82a444e31c508a385b996ee679";

test("cloud-lab-adapter: fails closed on invalid specHash, SSRF URI, HTTP failure, hash mismatch, and failed assay", async () => {
  await assert.rejects(() => verifyCloudLabAssay({ expectedSpecHash: "0x12", assayPayload: { specHash: SPEC_HASH, passed: true } }), /INVALID_SPEC_HASH/);
  await assert.rejects(() => verifyCloudLabAssay({ expectedSpecHash: SPEC_HASH, assayUri: "http://example.com/a.json" }), /UNTRUSTED_ASSAY_URI/);
  await assert.rejects(
    () =>
      verifyCloudLabAssay({
        expectedSpecHash: SPEC_HASH,
        assayUri: "https://internal.local/a.json",
        dnsLookup: async () => [{ address: "10.0.0.1", family: 4 }],
      }),
    /UNTRUSTED_ASSAY_URI/
  );
  await assert.rejects(
    () =>
      verifyCloudLabAssay({
        expectedSpecHash: SPEC_HASH,
        assayUri: "https://autonomousprincipal.com/a.json",
        dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
        fetchImpl: async () => ({ ok: false, status: 500 }),
      }),
    /ASSAY_FETCH_FAILED/
  );
  await assert.rejects(() => verifyCloudLabAssay({ expectedSpecHash: SPEC_HASH }), /MISSING_ASSAY_PAYLOAD/);
  await assert.rejects(() => verifyCloudLabAssay({ expectedSpecHash: SPEC_HASH, assayPayload: { specHash: "0x" + "dd".repeat(32), passed: true } }), /SPEC_HASH_MISMATCH/);
  await assert.rejects(() => verifyCloudLabAssay({ expectedSpecHash: SPEC_HASH, assayPayload: { specHash: SPEC_HASH, passed: false } }), /ASSAY_FAILED/);
});

test("cloud-lab-adapter: enforces escrowId, assayResult, denylist, positive gross, and 300 bps OS fee", async () => {
  const assay = await verifyCloudLabAssay({ expectedSpecHash: SPEC_HASH, assayPayload: { specHash: SPEC_HASH, passed: true, yieldPct: 98.4 } });
  assert.equal(assay.assayPassed, true);

  assert.throws(() => buildMilestoneSettleCalldata({ escrowId: 0, grossUsdg6: "1000000", assayResult: assay }), /INVALID_ESCROW_ID/);
  assert.throws(() => buildMilestoneSettleCalldata({ escrowId: 1, grossUsdg6: "1000000", assayResult: { assayPassed: false } }), /ASSAY_FAILED/);
  assert.throws(() => buildMilestoneSettleCalldata({ escrowId: 1, grossUsdg6: "1000000", assayResult: assay, escrowTarget: REVOKED_ESCROW }), /REVOKED_TARGET/);
  assert.throws(() => buildMilestoneSettleCalldata({ escrowId: 1, grossUsdg6: "0", assayResult: assay }), /INVALID_AMOUNT/);

  const settle = buildMilestoneSettleCalldata({ escrowId: 42, grossUsdg6: "1000001", assayResult: assay });
  assert.equal(settle.unsignedOnly, true);
  assert.equal(settle.selector, "0x21336410");
  assert.equal(settle.to, "0x58d04aba703993f3831adc41fab313e146a1342f");
  assert.equal(settle.osFeeUsdg6, "30001");
  assert.equal(settle.netProviderUsdg6, "970000");
});
