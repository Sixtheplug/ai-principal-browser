import crypto from "node:crypto";
import { resolveOmniboxUri } from "../browser/omnibox.mjs";
import { loadRailConfig, fail, uintWord } from "../rails/capital-rails-common.mjs";

export async function verifyReplicationAttempt({
  claimDigest,
  experimentUri,
  reportedScoreBps,
  observedScoreBps,
  baselineScoreBps = 0,
  minGainBps = 25,
  fetchImpl = fetch,
  dnsLookup,
} = {}) {
  const digest = String(claimDigest || "").toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(digest)) fail("INVALID_CLAIM_DIGEST", "expected 32-byte hex claimDigest");

  if (experimentUri !== undefined) {
    let resolved;
    try {
      resolved = await resolveOmniboxUri(String(experimentUri), { dnsLookup });
    } catch (err) {
      fail("UNTRUSTED_EXPERIMENT_URI", String(err?.message || err));
    }
    const safeUrl = String(resolved?.target || resolved?.url || resolved?.href || "");
    if (!safeUrl.startsWith("https://")) {
      fail("UNTRUSTED_EXPERIMENT_URI", "https:// URI required");
    }
    if (typeof fetchImpl === "function") {
      const res = await fetchImpl(safeUrl, { redirect: "error" });
      if (!res.ok) fail("EXPERIMENT_FETCH_FAILED", `status=${res.status}`);
    }
  }

  const rep = Number(reportedScoreBps);
  const obs = Number(observedScoreBps);
  const base = Number(baselineScoreBps);
  if (!Number.isFinite(rep) || !Number.isFinite(obs) || !Number.isFinite(base)) {
    fail("INVALID_METRICS", "scores must be finite numbers");
  }

  const gainBps = obs - base;
  const reproduced = Math.abs(rep - obs) <= 5 && gainBps >= minGainBps;
  const evidenceDigest =
    "0x" + crypto.createHash("sha256").update(JSON.stringify({ digest, rep, obs, base, reproduced })).digest("hex");

  return {
    ok: true,
    claimDigest: digest,
    reproduced,
    verdict: reproduced ? "VERIFIED_REPRODUCED" : "DISPUTED_FALSIFIED",
    gainBps,
    evidenceDigest,
  };
}

export function buildArbitratorVoteCalldata({
  disputeId,
  awardWorker,
  arbitratorTarget,
  configPath,
} = {}) {
  const { contracts, denylist } = loadRailConfig(configPath);
  const id = BigInt(String(disputeId ?? ""));
  if (id < 1n) fail("INVALID_DISPUTE_ID", "disputeId >= 1 required");
  if (typeof awardWorker !== "boolean") fail("INVALID_VOTE", "awardWorker must be boolean");

  const target = String(arbitratorTarget || contracts.escrowArbitrator).toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(target)) fail("INVALID_TARGET", "invalid arbitratorTarget");
  if (denylist.has(target)) fail("REVOKED_TARGET", target);

  const data = "0x15373e3d" + uintWord(id) + uintWord(awardWorker ? 1n : 0n);
  return {
    unsignedOnly: true,
    chainId: 4663,
    to: target,
    value: "0",
    data,
    selector: data.slice(0, 10),
    method: "EscrowArbitrator.castVote(uint256,bool)",
    disputeId: id.toString(),
    awardWorker,
  };
}
