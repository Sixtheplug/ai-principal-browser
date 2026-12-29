import crypto from "node:crypto";
import { resolveOmniboxUri } from "../browser/omnibox.mjs";
import { loadRailConfig, fail, uintWord, OS_FEE_BPS, BPS } from "./capital-rails-common.mjs";

export async function verifyCloudLabAssay({
  assayUri,
  expectedSpecHash,
  assayPayload,
  fetchImpl = fetch,
  dnsLookup,
} = {}) {
  const spec = String(expectedSpecHash || "").toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(spec)) fail("INVALID_SPEC_HASH", "expected 32-byte hex expectedSpecHash");

  let payload = assayPayload;
  if (assayUri !== undefined) {
    let resolved;
    try {
      resolved = await resolveOmniboxUri(String(assayUri), { dnsLookup });
    } catch (err) {
      fail("UNTRUSTED_ASSAY_URI", String(err?.message || err));
    }
    const safeUrl = String(resolved?.target || resolved?.url || resolved?.href || "");
    if (!safeUrl.startsWith("https://")) {
      fail("UNTRUSTED_ASSAY_URI", "https:// URI required");
    }
    if (!payload && typeof fetchImpl === "function") {
      const res = await fetchImpl(safeUrl, { redirect: "error" });
      if (!res.ok) fail("ASSAY_FETCH_FAILED", `status=${res.status}`);
      payload = await res.json();
    }
  }

  if (!payload || typeof payload !== "object") fail("MISSING_ASSAY_PAYLOAD");
  if (String(payload.specHash || "").toLowerCase() !== spec) fail("SPEC_HASH_MISMATCH");
  if (payload.passed !== true) fail("ASSAY_FAILED", "cloud-lab assay did not pass");

  const milestoneDigest = "0x" + crypto.createHash("sha256").update(JSON.stringify(payload)).digest("hex");
  return {
    ok: true,
    assayPassed: true,
    specHash: spec,
    milestoneDigest,
  };
}

export function buildMilestoneSettleCalldata({
  escrowId,
  grossUsdg6,
  assayResult,
  escrowTarget,
  configPath,
} = {}) {
  const { contracts, denylist } = loadRailConfig(configPath);
  const id = BigInt(String(escrowId ?? ""));
  if (id < 1n) fail("INVALID_ESCROW_ID", "escrowId >= 1 required");
  if (!assayResult || assayResult.assayPassed !== true) fail("ASSAY_FAILED", "verified passing assayResult required");

  const target = String(escrowTarget || contracts.subAgentEscrowDriverV2).toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(target)) fail("INVALID_TARGET", "invalid escrowTarget");
  if (denylist.has(target)) fail("REVOKED_TARGET", target);

  const gross = BigInt(String(grossUsdg6 ?? "0"));
  if (gross <= 0n) fail("INVALID_AMOUNT", "grossUsdg6 > 0 required");
  const osFeeUsdg6 = (gross * OS_FEE_BPS + BPS - 1n) / BPS;
  const netProviderUsdg6 = gross - osFeeUsdg6;

  const data = "0x21336410" + uintWord(id);
  return {
    unsignedOnly: true,
    chainId: 4663,
    to: target,
    value: "0",
    data,
    selector: data.slice(0, 10),
    method: "SubAgentEscrowDriverV2.settleEscrow(uint256)",
    milestoneDigest: assayResult.milestoneDigest,
    osTreasuryRouter: contracts.osTreasuryRouter,
    osFeeUsdg6: osFeeUsdg6.toString(),
    netProviderUsdg6: netProviderUsdg6.toString(),
  };
}
