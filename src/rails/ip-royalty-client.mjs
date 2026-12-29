import crypto from "node:crypto";
import { loadRailConfig, fail, OS_FEE_BPS, BPS } from "./capital-rails-common.mjs";

export function registerIpLicense({
  artifactDigest,
  ownerAddress,
  royaltyBps = 500,
  stakeholders,
  configPath,
} = {}) {
  const { denylist } = loadRailConfig(configPath);
  const digest = String(artifactDigest || "").toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(digest)) fail("INVALID_ARTIFACT_DIGEST");
  const owner = String(ownerAddress || "").toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(owner)) fail("INVALID_OWNER_ADDRESS");
  if (denylist.has(owner)) fail("REVOKED_TARGET", owner);

  const rBps = Number(royaltyBps);
  if (!Number.isInteger(rBps) || rBps < 1 || rBps > 5000) fail("INVALID_ROYALTY_BPS", String(royaltyBps));
  if (!Array.isArray(stakeholders) || stakeholders.length === 0) fail("MISSING_STAKEHOLDERS");

  let bpsSum = 0;
  const normalized = stakeholders.map((s) => {
    const addr = String(s?.address || "").toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(addr)) fail("INVALID_STAKEHOLDER_ADDRESS", addr);
    if (denylist.has(addr)) fail("REVOKED_TARGET", addr);
    const bps = Number(s?.bps);
    if (!Number.isInteger(bps) || bps <= 0) fail("INVALID_STAKEHOLDER_BPS");
    bpsSum += bps;
    return { address: addr, bps };
  });
  if (bpsSum !== 10_000) fail("INVALID_BPS_SUM", String(bpsSum));

  const licenseId = "0x" + crypto.createHash("sha256").update(JSON.stringify({ digest, owner, rBps, normalized })).digest("hex");
  return {
    ok: true,
    licenseId,
    artifactDigest: digest,
    ownerAddress: owner,
    royaltyBps: rBps,
    stakeholders: normalized,
  };
}

export function computeRoyaltyDistribution({ grossUsdg6, stakeholders, configPath } = {}) {
  const { contracts, denylist } = loadRailConfig(configPath);
  const gross = BigInt(String(grossUsdg6 ?? "0"));
  if (gross <= 0n) fail("INVALID_AMOUNT", "grossUsdg6 > 0 required");
  if (!Array.isArray(stakeholders) || stakeholders.length === 0) fail("MISSING_STAKEHOLDERS");

  let bpsSum = 0n;
  for (const s of stakeholders) {
    const addr = String(s?.address || "").toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(addr)) fail("INVALID_STAKEHOLDER_ADDRESS", addr);
    if (denylist.has(addr)) fail("REVOKED_TARGET", addr);
    bpsSum += BigInt(s.bps);
  }
  if (bpsSum !== BPS) fail("INVALID_BPS_SUM", bpsSum.toString());

  const osFeeUsdg6 = (gross * OS_FEE_BPS + BPS - 1n) / BPS;
  const netDistributable = gross - osFeeUsdg6;
  let allocated = 0n;
  const payouts = stakeholders.map((s, idx) => {
    const share = idx === stakeholders.length - 1 ? netDistributable - allocated : (netDistributable * BigInt(s.bps)) / BPS;
    allocated += share;
    return { address: String(s.address).toLowerCase(), bps: Number(s.bps), amountUsdg6: share.toString() };
  });

  return {
    grossUsdg6: gross.toString(),
    osTreasuryRouter: contracts.osTreasuryRouter,
    osFeeUsdg6: osFeeUsdg6.toString(),
    netDistributableUsdg6: netDistributable.toString(),
    payouts,
  };
}
