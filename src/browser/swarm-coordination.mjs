import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ZERO_ADDRESS = "0x" + "0".repeat(40);
const BURN_ADDRESS = "0x" + "0".repeat(36) + "dead";

export const SWARM_ANCHORS_4663 = Object.freeze({
  serviceDirectory: "0x6C4FCd4C8f0cD0646567154A10296670fff65E22",
  reputationRegistry: "0xfC5dCD17be494A4C2d48c7C891efbC3b319a8E0a",
  x402SettlementProofDriver: "0x3baa9c7290F76c250B6Ef66dd667B8915aB0726b",
  stateAnchor: "0x01fA3743124aDd44A8E4Ccd2b1c053454Dd2A60C",
  osTreasuryRouter: "0x18A0a42E554877602606c981F466E72919F1B072",
});

export const TRANSMISSION_SCHEMA = "principal.transmission.v1";

function loadDenylist() {
  const denied = new Set([ZERO_ADDRESS, BURN_ADDRESS]);
  try {
    const depPath = path.resolve(__dirname, "../../deployments/robinhood-4663.json");
    if (fs.existsSync(depPath)) {
      const dep = JSON.parse(fs.readFileSync(depPath, "utf8"));
      for (const list of [
        dep.revokedOrDeprecatedAddressesDoNotUse,
        dep.supersededV310 ? Object.values(dep.supersededV310) : [],
        dep.supersededV311 ? Object.values(dep.supersededV311) : [],
      ]) {
        if (!Array.isArray(list)) continue;
        for (const item of list) {
          const a = typeof item === "string" ? item : item?.address;
          if (typeof a === "string" && /^0x[0-9a-fA-F]{40}$/.test(a)) {
            denied.add(a.toLowerCase());
          }
        }
      }
    }
  } catch {}
  return denied;
}

const DENIED_ADDRESSES = loadDenylist();

function parseStrictFiniteNumber(val) {
  if (typeof val === "number") return Number.isFinite(val) ? val : null;
  if (typeof val === "string") {
    const trimmed = val.trim();
    if (!trimmed) return null;
    const n = Number(trimmed);
    return Number.isFinite(n) ? n : null;
  }
  return null;
}

/**
 * Computes exact 97/3 split with ceiling 3% maintenance fee (matches X402SettlementProofDriver v3.1.2).
 */
export function computeSwarmSplit(grossAmountUsdg6) {
  const gross = BigInt(grossAmountUsdg6);
  if (gross < 2n) throw new Error("DUST_AMOUNT_ZERO_PROVIDER_PAYOUT");
  const fee = (gross * 300n + 9999n) / 10000n;
  const net = gross - fee;
  if (net <= 0n) throw new Error("DUST_AMOUNT_ZERO_PROVIDER_PAYOUT");
  return {
    grossUsdg6: gross.toString(),
    providerUsdg6: net.toString(),
    osTreasuryUsdg6: fee.toString(),
    osTreasury: SWARM_ANCHORS_4663.osTreasuryRouter,
  };
}

/**
 * Fail-closed counterparty gate for ServiceDirectory peers (#197, #260).
 */
export function evaluateSwarmCounterparty(peer = {}, { minReputationScore = 0 } = {}) {
  const reasons = [];
  if (!peer || typeof peer !== "object") {
    return { allowed: false, reasons: ["INVALID_PEER"], peerAgentId: 0, payTo: null };
  }
  if (!peer.active || !peer.serviceActive) reasons.push("SERVICE_INACTIVE");
  if (!peer.isAttested) reasons.push("PEER_UNATTESTED");

  const minRep = parseStrictFiniteNumber(minReputationScore);
  const rep = parseStrictFiniteNumber(peer.reputationScore ?? 0);
  if (minRep === null || rep === null) {
    reasons.push("INVALID_REPUTATION_SCORE");
  } else if (rep < minRep) {
    reasons.push("REPUTATION_BELOW_MIN");
  }

  const acct = String(peer.sovereignAccount || "").trim();
  const acctLower = acct.toLowerCase();
  if (!/^0x[0-9a-fA-F]{40}$/.test(acct)) {
    reasons.push("INVALID_SOVEREIGN_ACCOUNT");
  } else if (acctLower === ZERO_ADDRESS || acctLower === BURN_ADDRESS) {
    reasons.push("FORBIDDEN_ADDRESS");
  } else if (DENIED_ADDRESSES.has(acctLower)) {
    reasons.push("DENYLISTED_ADDRESS");
  }

  return {
    allowed: reasons.length === 0,
    reasons,
    peerAgentId: Number(peer.agentId || 0),
    payTo: reasons.length === 0 ? acct : null,
  };
}

/**
 * Builds a deterministic principal.transmission.v1 handoff envelope with 97/3 split & unsigned proof payloads.
 */
export function buildSwarmTransmission({
  fromAgentId,
  toPeer,
  taskSpec,
  grossAmountUsdg6,
  nonce = "0",
  minReputationScore = 0,
} = {}) {
  const gate = evaluateSwarmCounterparty(toPeer, { minReputationScore });
  if (!gate.allowed || !gate.payTo) {
    throw new Error(`SWARM_COUNTERPARTY_BLOCKED:${gate.reasons.join(",")}`);
  }
  const split = computeSwarmSplit(grossAmountUsdg6);
  const resourceHash = "0x" + crypto.createHash("sha256").update(`${fromAgentId}:${toPeer.agentId}:${JSON.stringify(taskSpec)}:${nonce}`).digest("hex");
  const padAddr = (a) => a.slice(2).toLowerCase().padStart(64, "0");
  const padUint = (v) => BigInt(v).toString(16).padStart(64, "0");
  const settlementData = `0x4766f817${padAddr(gate.payTo)}${padUint(split.grossUsdg6)}${resourceHash.slice(2)}`;
  const stateRoot = "0x" + crypto.createHash("sha256").update(`${TRANSMISSION_SCHEMA}:${resourceHash}:${split.grossUsdg6}`).digest("hex");

  return {
    schema: TRANSMISSION_SCHEMA,
    fromAgentId: Number(fromAgentId),
    toAgentId: Number(toPeer.agentId),
    resourceHash,
    split,
    unsignedSettlementTx: {
      chainId: 4663,
      to: SWARM_ANCHORS_4663.x402SettlementProofDriver,
      data: settlementData,
      value: "0",
      method: "settleX402Payment(address,uint256,bytes32)",
    },
    continuitySnapshot: {
      stateAnchor: SWARM_ANCHORS_4663.stateAnchor,
      stateRoot,
      createdAt: new Date().toISOString(),
    },
  };
}
