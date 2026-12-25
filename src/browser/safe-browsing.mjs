/**
 * Safe Browsing Counterparty Firewall (Wave C1).
 * Evaluates agent counterparties before executing payments, escrow, or credit flows.
 */
export function evaluateCounterparty({
  agentId = null,
  peerAddress = null,
  isAttested,
  reputationScore = 0,
  creditDefaulted = false,
  minReputation = 0,
} = {}) {
  const reasons = [];
  let blocked = false;
  let warn = false;

  if (isAttested === false) {
    blocked = true;
    reasons.push("UNATTESTED_COUNTERPARTY");
  } else if (isAttested !== true) {
    warn = true;
    reasons.push("ATTESTATION_UNKNOWN");
  }

  if (creditDefaulted === true) {
    blocked = true;
    reasons.push("CREDIT_DEFAULTED");
  }

  const rep = Number(reputationScore);
  const minRep = Number(minReputation);
  if (Number.isFinite(minRep) && minRep > 0 && !Number.isFinite(rep)) {
    blocked = true;
    reasons.push("INVALID_REPUTATION_SCORE");
  } else if (Number.isFinite(rep) && Number.isFinite(minRep) && rep < minRep) {
    blocked = true;
    reasons.push(`REPUTATION_BELOW_MIN:${rep}<${minRep}`);
  } else if (Number.isFinite(rep) && rep === 0 && minRep <= 0 && !blocked) {
    // Zero reputation is allowed when minReputation <= 0, but note neutral state cleanly
  }

  if (blocked) {
    return {
      allowed: false,
      riskLevel: "BLOCKED",
      reasons,
      agentId,
      peerAddress,
    };
  }

  if (warn) {
    return {
      allowed: true,
      riskLevel: "WARN",
      reasons,
      agentId,
      peerAddress,
    };
  }

  return {
    allowed: true,
    riskLevel: "SAFE",
    reasons,
    agentId,
    peerAddress,
  };
}
