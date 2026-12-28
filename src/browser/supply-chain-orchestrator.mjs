import {
  CHAIN_ID,
  fail,
  loadRailConfig,
  requireAddress,
  requireBytes32,
  requireUint,
  digestOf,
  sha256Hex,
  uintWord,
  addrWord,
  bytes32Word,
  osFee,
  unsignedTx,
  verifySignedReceipt,
} from "../rails/capital-rails-common.mjs";

export const PARENT_SOURCES = Object.freeze(["/api/bounties", "/capital/v1/jobs"]);
const PROD = "https://www.autonomousprincipal.com";
const CREATE_ESCROW = "0xfabcecac"; // createEscrow(uint256,uint256,bytes32,uint64,uint256)
const SETTLE_X402 = "0x4766f817"; // settleX402Payment(address,uint256,bytes32)
const SETTLE_SUBCONTRACT = "0x21a46dd5"; // settleSubcontract(uint256)
const ROLES = { scout: "x402", verifier: "escrow_v2" };

export async function fetchParentBounty(source, parentId, { fetchImpl = fetch } = {}) {
  if (!PARENT_SOURCES.includes(source)) fail("INVALID_PARENT_SOURCE", String(source));
  const res = await fetchImpl(`${PROD}${source}`, { redirect: "error", signal: AbortSignal.timeout(10_000) });
  if (!res.ok) fail("PARENT_FETCH_FAILED", String(res.status));
  const body = await res.json();
  const list = source === "/api/bounties" ? body?.bounties : body?.jobs;
  const found = (Array.isArray(list) ? list : []).find((p) => (p?.bountyId ?? p?.jobId) === parentId);
  if (!found) fail("PARENT_NOT_FOUND", String(parentId));
  return { ...found, source };
}

export function decomposeBounty({ parent, leadPrincipal, subcontractors, parentEscrowId } = {}) {
  const rail = loadRailConfig();
  if (!parent || typeof parent !== "object") fail("INVALID_PARENT");
  const source = parent.source ?? (parent.bountyId ? "/api/bounties" : parent.jobId ? "/capital/v1/jobs" : null);
  if (!PARENT_SOURCES.includes(source)) fail("INVALID_PARENT_SOURCE", String(source));
  const parentId = String(parent.bountyId ?? parent.jobId ?? "").trim();
  if (!parentId) fail("INVALID_PARENT", "missing id");
  if (parent.status !== undefined && parent.status !== "OPEN") fail("PARENT_NOT_OPEN", String(parent.status));
  if (parent.escrowDriver !== undefined) requireAddress(parent.escrowDriver, "ESCROW_DRIVER", rail);
  if (parent.employerAddress !== undefined) requireAddress(parent.employerAddress, "EMPLOYER", rail);
  const reward = requireUint(parent.rewardUsdg6, "PARENT_REWARD", { min: 1n });
  const lead = requireAddress(leadPrincipal, "LEAD_PRINCIPAL", rail).toLowerCase();
  const escrowId = parentEscrowId === undefined ? null : requireUint(parentEscrowId, "PARENT_ESCROW_ID", { min: 1n }).toString();
  if (!Array.isArray(subcontractors) || subcontractors.length === 0 || subcontractors.length > 16) fail("INVALID_SUBCONTRACTORS");

  const seen = new Set([lead]);
  let total = 0n;
  const subTasks = subcontractors.map((s, i) => {
    const role = String(s?.role || "").toLowerCase();
    const paymentRail = ROLES[role];
    if (!paymentRail) fail("INVALID_SUBCONTRACTOR_ROLE", role);
    const address = requireAddress(s.address, "SUBCONTRACTOR", rail).toLowerCase();
    if (seen.has(address)) fail("DUPLICATE_SUBCONTRACTOR", address);
    seen.add(address);
    const agentId = requireUint(s.agentId, "SUBCONTRACTOR_AGENT_ID", { min: 1n });
    const payout = requireUint(s.payoutUsdg6, "SUBTASK_PAYOUT", { min: 1n });
    total += payout;
    const taskId = `${parentId}:${role}:${i}`;
    const specHash = digestOf({ parentId, taskId, role, spec: s.spec ?? parent.specHash ?? parent.deliverableSpec ?? parent.title ?? "" });
    const tx =
      paymentRail === "x402"
        ? unsignedTx(rail.contracts.x402SettlementProofDriver, "settleX402Payment(address,uint256,bytes32)",
            `${SETTLE_X402}${addrWord(address)}${uintWord(payout)}${bytes32Word(specHash)}`)
        : unsignedTx(rail.contracts.subAgentEscrowDriverV2, "createEscrow(uint256,uint256,bytes32,uint64,uint256)",
            `${CREATE_ESCROW}${uintWord(agentId)}${uintWord(payout)}${bytes32Word(specHash)}${uintWord(3600)}${uintWord(0)}`);
    return { taskId, role, rail: paymentRail, address, agentId: agentId.toString(), payoutUsdg6: payout.toString(), specHash, unsignedTx: tx };
  });
  if (total >= reward) fail("NON_POSITIVE_NET_MARGIN", `${total} >= ${reward}`);
  for (const role of Object.keys(ROLES)) {
    if (!subTasks.some((t) => t.role === role)) fail("MISSING_SUBCONTRACTOR_ROLE", role);
  }
  const plan = {
    chainId: CHAIN_ID,
    source,
    parentId,
    parentEscrowId: escrowId,
    leadPrincipal: lead,
    parentRewardUsdg6: reward.toString(),
    subTaskTotalUsdg6: total.toString(),
    execution: "parallel",
    subTasks,
  };
  return { ...plan, planDigest: digestOf(plan) };
}

export function provenanceHash(content) {
  if (content === undefined || content === null || content.length === 0) fail("MISSING_PROVENANCE");
  return sha256Hex(typeof content === "object" && !(content instanceof Uint8Array) ? digestOf(content) : content);
}

/**
 * receipts: [{ payload: { taskId, signer, specHash, provenanceHash }, digest, signature, content }]
 * signerKeys: { [subcontractorAddress]: publicKey }
 */
export function buildSettlementPlan({ plan, receipts, signerKeys = {} } = {}) {
  const rail = loadRailConfig();
  const { planDigest, ...body } = plan || {};
  if (!planDigest || digestOf(body) !== planDigest) fail("PLAN_DIGEST_MISMATCH");
  const lead = requireAddress(body.leadPrincipal, "LEAD_PRINCIPAL", rail);
  if (!Array.isArray(receipts) || receipts.length !== body.subTasks.length) fail("MISSING_RECEIPT");
  const keys = new Map(Object.entries(signerKeys).map(([k, v]) => [k.toLowerCase(), v]));
  const verified = body.subTasks.map((task) => {
    requireAddress(task.address, "SUBCONTRACTOR", rail);
    const matches = receipts.filter((r) => r?.payload?.taskId === task.taskId);
    if (matches.length !== 1) fail("MISSING_RECEIPT", task.taskId);
    const r = matches[0];
    const publicKey = keys.get(task.address);
    if (!publicKey) fail("INVALID_RECEIPT", "unknown signer key");
    const receiptDigest = verifySignedReceipt(r, { signer: task.address, publicKey });
    if (r.payload.specHash !== task.specHash) fail("INVALID_RECEIPT", "spec mismatch");
    const prov = requireBytes32(r.payload.provenanceHash, "PROVENANCE_MISMATCH");
    if (provenanceHash(r.content) !== prov) fail("PROVENANCE_MISMATCH", task.taskId);
    return { taskId: task.taskId, recipient: task.address, rail: task.rail, amountUsdg6: task.payoutUsdg6, receiptDigest, provenanceHash: prov };
  });
  const reward = requireUint(body.parentRewardUsdg6, "PARENT_REWARD", { min: 1n });
  const total = verified.reduce((acc, v) => acc + BigInt(v.amountUsdg6), 0n);
  if (total >= reward) fail("NON_POSITIVE_NET_MARGIN");
  const fee = osFee(reward);
  const margin = reward - fee - total;
  if (margin <= 0n) fail("NON_POSITIVE_NET_MARGIN", "after OS fee");
  const settlement = {
    chainId: CHAIN_ID,
    atomic: true,
    planDigest,
    parentId: body.parentId,
    parentEscrowId: body.parentEscrowId,
    settlementAsset: rail.contracts.usdg,
    payouts: verified,
    osFee: { to: rail.contracts.osTreasuryRouter, bps: 300, amountUsdg6: fee.toString() },
    leadMargin: { to: lead, amountUsdg6: margin.toString() },
    atomicSubcontractEscrow: {
      contract: "AtomicSubcontractEscrow",
      status: "PENDING_ORDER_0071_OVERSIGHT",
      method: "settleSubcontract(uint256)",
      data: body.parentEscrowId ? `${SETTLE_SUBCONTRACT}${uintWord(body.parentEscrowId)}` : null,
    },
  };
  return { ...settlement, settlementDigest: digestOf(settlement) };
}
