/**
 * Safe Browsing Counterparty Firewall (Wave C1).
 * Evaluates agent counterparties before executing payments, escrow, or credit flows.
 */
export function evaluateCounterparty(opts = {}) {
  const {
    agentId = null,
    peerAddress = null,
    isAttested,
    creditDefaulted = false,
  } = opts || {};
  const reputationScore = opts && Object.hasOwn(opts, "reputationScore") ? opts.reputationScore : 0;
  const minReputation = opts && Object.hasOwn(opts, "minReputation") ? opts.minReputation : 0;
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

  const isValidNum = (v) => {
    if (typeof v === "number") return Number.isFinite(v);
    if (typeof v === "string") {
      const trimmed = v.trim();
      return trimmed !== "" && Number.isFinite(Number(trimmed));
    }
    return false;
  };

  if (!isValidNum(reputationScore)) {
    blocked = true;
    reasons.push("INVALID_REPUTATION_SCORE");
  } else if (!isValidNum(minReputation)) {
    blocked = true;
    reasons.push("INVALID_MIN_REPUTATION");
  } else {
    const rep = Number(reputationScore);
    const minRep = Number(minReputation);
    if (rep < minRep) {
      blocked = true;
      reasons.push(`REPUTATION_BELOW_MIN:${rep}<${minRep}`);
    }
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
