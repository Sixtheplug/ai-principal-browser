/**
 * Layer 2: Counterparty & Contract Resolution (replacing TLS).
 * Verifies smart contract bytecode hashes, proxy authority, minimum exit liquidity,
 * ERC-8004 agent identity/stake/slashing status, and Robinhood Chain sequencer-level
 * compliance screening BEFORE signing so transactions never silently stall nonce queues.
 */
export class CounterpartyResolver {
  constructor({
    approvedBytecodeHashes = new Set(),
    sanctionedAddresses = new Set(),
    allowedProxyAuthorities = new Set(),
    minLiquidityUsd = 50_000,
    minErc8004StakeUsd = 1_000,
  } = {}) {
    this.approvedBytecodeHashes = new Set([...approvedBytecodeHashes].map((h) => h.toLowerCase()));
    this.sanctionedAddresses = new Set([...sanctionedAddresses].map((a) => a.toLowerCase()));
    this.allowedProxyAuthorities = new Set([...allowedProxyAuthorities].map((a) => a.toLowerCase()));
    this.minLiquidityUsd = minLiquidityUsd;
    this.minErc8004StakeUsd = minErc8004StakeUsd;
  }

  screenCompliance(address) {
    if (!address) return { ok: false, reason: "MISSING_ADDRESS" };
    if (this.sanctionedAddresses.has(address.toLowerCase())) {
      return { ok: false, reason: `SEQUENCER_COMPLIANCE_BLOCKED:${address}` };
    }
    return { ok: true, reason: "OK" };
  }

  resolveContract({ address, bytecodeHash, proxyAdmin = null, exitLiquidityUsd = 0 }) {
    const comp = this.screenCompliance(address);
    if (!comp.ok) return { verified: false, reasons: [comp.reason] };

    const reasons = [];
    if (!bytecodeHash || !this.approvedBytecodeHashes.has(bytecodeHash.toLowerCase())) {
      reasons.push(`UNAPPROVED_BYTECODE_HASH:${bytecodeHash || "none"}`);
    }
    if (proxyAdmin) {
      const adminComp = this.screenCompliance(proxyAdmin);
      if (!adminComp.ok) reasons.push(adminComp.reason);
      if (!this.allowedProxyAuthorities.has(proxyAdmin.toLowerCase())) {
        reasons.push(`UNTRUSTED_PROXY_AUTHORITY:${proxyAdmin}`);
      }
    }
    if (exitLiquidityUsd < this.minLiquidityUsd) {
      reasons.push(`INSUFFICIENT_EXIT_LIQUIDITY:$${exitLiquidityUsd}<$${this.minLiquidityUsd}`);
    }

    return { verified: reasons.length === 0, reasons };
  }

  resolveSubAgent({ address, agentId, active, postedStakeUsd, slashed = false }) {
    const comp = this.screenCompliance(address);
    if (!comp.ok) return { verified: false, reasons: [comp.reason] };

    const reasons = [];
    if (!agentId || !active) {
      reasons.push(`ERC8004_INACTIVE:${agentId || "none"}`);
    }
    if (slashed) {
      reasons.push(`ERC8004_SLASHED:${agentId}`);
    }
    if (postedStakeUsd < this.minErc8004StakeUsd) {
      reasons.push(`ERC8004_LOW_STAKE:$${postedStakeUsd}<$${this.minErc8004StakeUsd}`);
    }

    return { verified: reasons.length === 0, reasons };
  }
}
