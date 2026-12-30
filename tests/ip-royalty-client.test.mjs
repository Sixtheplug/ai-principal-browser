import test from "node:test";
import assert from "node:assert/strict";
import { registerIpLicense, computeRoyaltyDistribution } from "../src/rails/ip-royalty-client.mjs";

const DIGEST = "0x" + "ee".repeat(32);
const OWNER = "0x5fFD27d236441190a93D7E8435bb21000b56b7be";
const PARTNER = "0xE253431B97eB39C35e1885249F4A17324F9d06ba";
const REVOKED = "0xd3819bc38115ce348a7c72c55341e9a436406b5c"; // active, use revoked below:
const DENYLISTED = "0xb9b03f7ce485640d78185d57101a6be8a37a8a3e";

test("ip-royalty-client: fails closed on invalid digest, owner, denylist, royaltyBps bounds, and bps sums", () => {
  assert.throws(() => registerIpLicense({ artifactDigest: "0x123", ownerAddress: OWNER, stakeholders: [{ address: OWNER, bps: 10000 }] }), /INVALID_ARTIFACT_DIGEST/);
  assert.throws(() => registerIpLicense({ artifactDigest: DIGEST, ownerAddress: "0x123", stakeholders: [{ address: OWNER, bps: 10000 }] }), /INVALID_OWNER_ADDRESS/);
  assert.throws(() => registerIpLicense({ artifactDigest: DIGEST, ownerAddress: DENYLISTED, stakeholders: [{ address: OWNER, bps: 10000 }] }), /REVOKED_TARGET/);
  assert.throws(() => registerIpLicense({ artifactDigest: DIGEST, ownerAddress: OWNER, royaltyBps: 0, stakeholders: [{ address: OWNER, bps: 10000 }] }), /INVALID_ROYALTY_BPS/);
  assert.throws(() => registerIpLicense({ artifactDigest: DIGEST, ownerAddress: OWNER, royaltyBps: 5001, stakeholders: [{ address: OWNER, bps: 10000 }] }), /INVALID_ROYALTY_BPS/);
  assert.throws(() => registerIpLicense({ artifactDigest: DIGEST, ownerAddress: OWNER, stakeholders: [] }), /MISSING_STAKEHOLDERS/);
  assert.throws(() => registerIpLicense({ artifactDigest: DIGEST, ownerAddress: OWNER, stakeholders: [{ address: DENYLISTED, bps: 10000 }] }), /REVOKED_TARGET/);
  assert.throws(() => registerIpLicense({ artifactDigest: DIGEST, ownerAddress: OWNER, stakeholders: [{ address: OWNER, bps: 0 }] }), /INVALID_STAKEHOLDER_BPS/);
  assert.throws(() => registerIpLicense({ artifactDigest: DIGEST, ownerAddress: OWNER, stakeholders: [{ address: OWNER, bps: 9000 }] }), /INVALID_BPS_SUM/);

  const lic = registerIpLicense({
    artifactDigest: DIGEST,
    ownerAddress: OWNER,
    royaltyBps: 500,
    stakeholders: [{ address: OWNER, bps: 7000 }, { address: PARTNER, bps: 3000 }],
  });
  assert.equal(lic.ok, true);
  assert.match(lic.licenseId, /^0x[0-9a-f]{64}$/);
});

test("ip-royalty-client: computeRoyaltyDistribution enforces denylist, bps=10000, and 300 bps ceiling OS fee", () => {
  assert.throws(() => computeRoyaltyDistribution({ grossUsdg6: "0", stakeholders: [{ address: OWNER, bps: 10000 }] }), /INVALID_AMOUNT/);
  assert.throws(() => computeRoyaltyDistribution({ grossUsdg6: "1000000", stakeholders: [{ address: DENYLISTED, bps: 10000 }] }), /REVOKED_TARGET/);
  assert.throws(() => computeRoyaltyDistribution({ grossUsdg6: "1000000", stakeholders: [{ address: OWNER, bps: 5000 }] }), /INVALID_BPS_SUM/);

  const dist = computeRoyaltyDistribution({
    grossUsdg6: "1000001",
    stakeholders: [{ address: OWNER, bps: 7000 }, { address: PARTNER, bps: 3000 }],
  });
  assert.equal(dist.osFeeUsdg6, "30001");
  assert.equal(dist.netDistributableUsdg6, "970000");
  assert.equal(dist.payouts[0].amountUsdg6, "679000");
  assert.equal(dist.payouts[1].amountUsdg6, "291000");
});
