import { lookup as defaultLookup } from "node:dns/promises";
import { resolveOmniboxUri } from "./omnibox.mjs";
import {
  CHAIN_ID,
  CONFIG_PATH,
  fail,
  loadRailConfig,
  requireAddress,
  requireBytes32,
  requireUint,
  digestOf,
  sha256Hex,
  uintWord,
  unsignedTx,
  verifyTeeQuote,
  verifySignedReceipt,
} from "../rails/capital-rails-common.mjs";

const CAST_VOTE = "0x15373e3d"; // castVote(uint256,bool)
const MAX_DELIVERABLE_BYTES = 8 * 1024 * 1024;
const CID_RE = /^(sha256:[0-9a-f]{64}|Qm[1-9A-HJ-NP-Za-km-z]{44}|b[a-z2-7]{20,120})$/;

export function validateDeliverableRef({ cid, expectedHash } = {}) {
  if (typeof cid !== "string" || !CID_RE.test(cid)) fail("INVALID_DELIVERABLE_CID");
  const hash = requireBytes32(expectedHash, "INVALID_DELIVERABLE_HASH");
  if (cid.startsWith("sha256:") && `0x${cid.slice(7)}` !== hash) fail("DELIVERABLE_HASH_MISMATCH");
  return { cid, expectedHash: hash };
}

export async function fetchDisputedDeliverable({ cid, expectedHash, url, content } = {}, { fetchImpl = fetch, dnsLookup = null, ipfsGateway } = {}) {
  const ref = validateDeliverableRef({ cid, expectedHash });
  let remote = url;
  if (remote === undefined && content === undefined) {
    const ipfs = await resolveOmniboxUri(`ipfs://${ref.cid}`);
    if (!ipfsGateway) fail("MISSING_DELIVERABLE_SOURCE");
    remote = `${String(ipfsGateway).replace(/\/+$/, "")}/${ipfs.cid}`;
  }
  let bytes;
  let source = "inline";
  if (remote !== undefined) {
    const lookup = async (host, opts) => {
      const records = await (dnsLookup || defaultLookup)(host, opts);
      if (!Array.isArray(records) || records.length === 0 || records.some((r) => !r?.address)) fail("DNS_RESOLUTION_FAILED", host);
      return records;
    };
    const resolved = await resolveOmniboxUri(remote, { dnsLookup: lookup, enforceDnsCheck: true, skipDnsCheck: false });
    if (resolved.scheme !== "https") fail("INVALID_DELIVERABLE_URL");
    const res = await fetchImpl(resolved.target, { redirect: "error", signal: AbortSignal.timeout(10_000) });
    if (!res.ok) fail("DELIVERABLE_FETCH_FAILED", String(res.status));
    const declared = Number(res.headers?.get?.("content-length") || 0);
    if (declared > MAX_DELIVERABLE_BYTES) fail("DELIVERABLE_TOO_LARGE");
    bytes = Buffer.from(await res.arrayBuffer());
    source = resolved.target;
  } else {
    if (!(content instanceof Uint8Array) && typeof content !== "string") fail("MISSING_DELIVERABLE_SOURCE");
    bytes = Buffer.from(content);
  }
  if (bytes.length === 0) fail("EMPTY_DELIVERABLE");
  if (bytes.length > MAX_DELIVERABLE_BYTES) fail("DELIVERABLE_TOO_LARGE");
  const actualHash = sha256Hex(bytes);
  if (actualHash !== ref.expectedHash) fail("DELIVERABLE_HASH_MISMATCH");
  return { ...ref, source, actualHash, byteLength: bytes.length };
}

export function verifyExecutionEvidence({ deliverableHash, worker, teeQuote, receipt, workerPublicKey, nowSec } = {}) {
  const rail = loadRailConfig();
  const hash = requireBytes32(deliverableHash, "INVALID_DELIVERABLE_HASH");
  const signer = requireAddress(worker, "WORKER", rail);
  const quote = verifyTeeQuote(teeQuote, hash, nowSec === undefined ? {} : { nowSec });
  const receiptDigest = verifySignedReceipt(receipt, { signer, publicKey: workerPublicKey });
  if (String(receipt.payload.deliverableHash || "").toLowerCase() !== hash) fail("INVALID_RECEIPT", "deliverable mismatch");
  if (String(receipt.payload.teeQuoteDigest || "").toLowerCase() !== quote.quoteDigest) fail("INVALID_RECEIPT", "quote mismatch");
  return { ok: true, worker: signer, deliverableHash: hash, teeQuoteDigest: quote.quoteDigest, receiptDigest };
}

export function buildArbitratorVote({ disputeId, awardWorker, juror, parties = [], configPath = CONFIG_PATH } = {}) {
  const rail = loadRailConfig(configPath);
  const id = requireUint(disputeId, "DISPUTE_ID", { min: 1n });
  if (typeof awardWorker !== "boolean") fail("INVALID_VOTE");
  const voter = requireAddress(juror, "JUROR", rail);
  if (!Array.isArray(parties)) fail("INVALID_PARTIES");
  for (const p of parties) requireAddress(p, "PARTY", rail);
  const to = rail.contracts.escrowArbitrator;
  return {
    disputeId: id.toString(),
    awardWorker,
    juror: voter,
    unsignedTx: unsignedTx(to, "castVote(uint256,bool)", `${CAST_VOTE}${uintWord(id)}${uintWord(awardWorker ? 1 : 0)}`),
  };
}

export function summarizeUnderwritingExposure({ reserveUsdg6, solvencyFloorUsdg6 = 0, positions = [] } = {}) {
  const rail = loadRailConfig();
  const reserve = requireUint(reserveUsdg6, "RESERVE");
  const floor = requireUint(solvencyFloorUsdg6, "SOLVENCY_FLOOR");
  if (!Array.isArray(positions)) fail("INVALID_POSITIONS");
  let slashing = 0n;
  let compute = 0n;
  let computeHours = 0n;
  let premiums = 0n;
  for (const p of positions) {
    requireUint(p?.agentId, "AGENT_ID", { min: 1n });
    if (p.counterparty !== undefined) requireAddress(p.counterparty, "COUNTERPARTY", rail);
    const amount = requireUint(p.exposureUsdg6, "EXPOSURE", { min: 1n });
    premiums += requireUint(p.premiumUsdg6 ?? 0, "PREMIUM");
    if (p.kind === "slashing_insurance") slashing += amount;
    else if (p.kind === "compute_capacity") {
      compute += amount;
      computeHours += requireUint(p.gpuHours, "GPU_HOURS", { min: 1n });
    } else fail("INVALID_POSITION_KIND", String(p.kind));
  }
  const total = slashing + compute;
  const headroom = reserve - floor - total;
  const summary = {
    chainId: CHAIN_ID,
    vault: "UnderwritingSlashingVault",
    vaultStatus: "PENDING_ORDER_0071_OVERSIGHT",
    positionCount: positions.length,
    reserveUsdg6: reserve.toString(),
    solvencyFloorUsdg6: floor.toString(),
    slashingInsuranceExposureUsdg6: slashing.toString(),
    computeCapacityExposureUsdg6: compute.toString(),
    computeCapacityGpuHours: computeHours.toString(),
    totalExposureUsdg6: total.toString(),
    premiumsUsdg6: premiums.toString(),
    headroomUsdg6: headroom.toString(),
    utilizationBps: reserve === 0n ? (total === 0n ? 0 : null) : Number((total * 10_000n) / reserve),
    solvent: headroom >= 0n,
  };
  return { ...summary, summaryDigest: digestOf(summary) };
}
