import crypto from "node:crypto";

export const SWARM_ANCHORS_4663 = Object.freeze({
  serviceDirectory: "0x6C4FCd4C8f0cD0646567154A10296670fff65E22",
  reputationRegistry: "0xfC5dCD17be494A4C2d48c7C891efbC3b319a8E0a",
  x402SettlementProofDriver: "0x09F43b33d0C6b582ea94AD91499ae1FeeaA990e7",
  stateAnchor: "0x01fA3743124aDd44A8E4Ccd2b1c053454Dd2A60C",
  osTreasuryRouter: "0x18A0a42E554877602606c981F466E72919F1B072",
});

export const TRANSMISSION_SCHEMA = "principal.transmission.v1";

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
 * Gates a candidate peer discovered from ServiceDirectory (#197).
 */
export function evaluateSwarmCounterparty(peer = {}, { minReputationScore = 0 } = {}) {
  const reasons = [];
  if (!peer.active || !peer.serviceActive) reasons.push("SERVICE_INACTIVE");
  if (!peer.isAttested) reasons.push("PEER_UNATTESTED");
  if (Number(peer.reputationScore ?? 0) < Number(minReputationScore)) reasons.push("REPUTATION_BELOW_MIN");
  if (!/^0x[0-9a-fA-F]{40}$/.test(String(peer.sovereignAccount || ""))) reasons.push("INVALID_SOVEREIGN_ACCOUNT");
  return {
    allowed: reasons.length === 0,
    reasons,
    peerAgentId: Number(peer.agentId || 0),
    payTo: peer.sovereignAccount || null,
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
} = {}) {
  const gate = evaluateSwarmCounterparty(toPeer);
  if (!gate.allowed) {
    throw new Error(`SWARM_COUNTERPARTY_BLOCKED:${gate.reasons.join(",")}`);
  }
  const split = computeSwarmSplit(grossAmountUsdg6);
  const resourceHash = "0x" + crypto.createHash("sha256").update(`${fromAgentId}:${toPeer.agentId}:${JSON.stringify(taskSpec)}:${nonce}`).digest("hex");
  const padAddr = (a) => a.slice(2).toLowerCase().padStart(64, "0");
  const padUint = (v) => BigInt(v).toString(16).padStart(64, "0");
  const settlementData = `0x4766f817${padAddr(toPeer.sovereignAccount)}${padUint(split.grossUsdg6)}${resourceHash.slice(2)}`;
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
