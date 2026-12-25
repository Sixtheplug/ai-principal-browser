export function isValidLighterApiKeyIndex(index) {
  if (!Number.isInteger(index)) return false;
  // Reserved UI indexes: 0..3 and 157 must NEVER be used by autonomous trading keys
  return (index >= 4 && index <= 156) || (index >= 158 && index <= 254);
}

/**
 * Layer 5: Unified Dual-Venue Execution Router across:
 *  - spot_4663 : FIFO submission on Robinhood Chain (4663) with missing-inclusion timeout
 *                so sequencer compliance drops never deadlock nonce queues
 *  - lighter_rh: Lighter RH CLOB (signing Chain ID 466324) with scoped ECDSA API keys
 *                (indexes 4..156 or 158..254 only; root L2 withdrawal stays in smart account)
 *  - x402_opex : HTTP 402 metered operating spend routed via X402Interceptor
 */
export class UnifiedExecutionRouter {
  constructor({
    preflight,
    devtools,
    x402,
    submitSpotTx,
    waitSpotInclusion,
    submitLighterOrder,
    signSpotFn,
    signLighterFn,
    spotInclusionTimeoutMs = 12_000,
    lighterSigningChainId = 466324,
  }) {
    this.preflight = preflight;
    this.devtools = devtools;
    this.x402 = x402;
    this.submitSpotTx = submitSpotTx;
    this.waitSpotInclusion = waitSpotInclusion;
    this.submitLighterOrder = submitLighterOrder;
    this.signSpotFn = signSpotFn;
    this.signLighterFn = signLighterFn;
    this.spotInclusionTimeoutMs = spotInclusionTimeoutMs;
    this.lighterSigningChainId = lighterSigningChainId;
  }

  async route(intent, context, { inputStateHash = "0x0", modelAttestation = {} } = {}) {
    if (intent.rail === "x402_opex") {
      const res = await this.x402.fetchWithPayment(intent.url, {
        fetchFn: intent.fetchFn,
        category: intent.category || "data_feed",
        resourceId: intent.resourceId,
      });
      this.devtools.record({
        inputStateHash,
        modelAttestation,
        rail: "x402_opex",
        status: res.paid ? "EXECUTED" : "SIMULATED",
        preflightSimDiff: { paid: res.paid, priceUsd: res.receipt?.priceUsd ?? 0 },
        reasons: res.paid ? ["X402_SETTLED"] : ["NO_PAYMENT_REQUIRED"],
        settledTxHash: res.receipt?.paymentProof ?? null,
      });
      return { status: res.paid ? "EXECUTED" : "NO_OP", rail: "x402_opex", result: res };
    }

    if (intent.rail === "lighter_rh") {
      if (!isValidLighterApiKeyIndex(intent.apiKeyIndex)) {
        const reason = `LIGHTER_RESERVED_OR_INVALID_KEY_INDEX:${intent.apiKeyIndex}`;
        this.devtools.record({
          inputStateHash,
          modelAttestation,
          rail: "lighter_rh",
          status: "REJECTED",
          preflightSimDiff: { apiKeyIndex: intent.apiKeyIndex, signingChainId: this.lighterSigningChainId },
          reasons: [reason],
        });
        return { status: "REJECTED", rail: "lighter_rh", reasons: [reason] };
      }

      if (intent.allowRootWithdrawal === true) {
        const reason = "LIGHTER_ROOT_WITHDRAWAL_FORBIDDEN_FOR_API_KEY";
        this.devtools.record({
          inputStateHash,
          modelAttestation,
          rail: "lighter_rh",
          status: "REJECTED",
          preflightSimDiff: { allowRootWithdrawal: true },
          reasons: [reason],
        });
        return { status: "REJECTED", rail: "lighter_rh", reasons: [reason] };
      }

      const gated = await this.preflight.simulateAndSign(
        intent,
        context,
        (it, diff) => this.signLighterFn({ ...it, signingChainId: this.lighterSigningChainId }, diff)
      );

      if (!gated.signed) {
        this.devtools.record({
          inputStateHash,
          modelAttestation,
          rail: "lighter_rh",
          status: "REJECTED",
          preflightSimDiff: gated.simulation.simDiff,
          reasons: gated.simulation.reasons,
        });
        return { status: "REJECTED", rail: "lighter_rh", reasons: gated.simulation.reasons };
      }

      const orderRes = await this.submitLighterOrder({
        intent,
        signature: gated.signature,
        signingChainId: this.lighterSigningChainId,
      });

      this.devtools.record({
        inputStateHash,
        modelAttestation,
        rail: "lighter_rh",
        status: "EXECUTED",
        preflightSimDiff: gated.simulation.simDiff,
        reasons: ["OK"],
        settledTxHash: orderRes.orderId || orderRes.txHash || null,
      });
      return { status: "EXECUTED", rail: "lighter_rh", result: orderRes };
    }

    if (intent.rail === "spot_4663") {
      const gated = await this.preflight.simulateAndSign(intent, context, this.signSpotFn);
      if (!gated.signed) {
        this.devtools.record({
          inputStateHash,
          modelAttestation,
          rail: "spot_4663",
          status: "REJECTED",
          preflightSimDiff: gated.simulation.simDiff,
          reasons: gated.simulation.reasons,
        });
        return { status: "REJECTED", rail: "spot_4663", reasons: gated.simulation.reasons };
      }

      const sent = await this.submitSpotTx({ intent, signature: gated.signature });
      const receipt = await this.waitSpotInclusion(sent.hash, this.spotInclusionTimeoutMs);
      if (!receipt) {
        const reason = `SPOT_INCLUSION_TIMEOUT_${this.spotInclusionTimeoutMs}MS`;
        this.devtools.record({
          inputStateHash,
          modelAttestation,
          rail: "spot_4663",
          status: "REJECTED",
          preflightSimDiff: gated.simulation.simDiff,
          reasons: [reason],
          settledTxHash: sent.hash,
        });
        return { status: "DROPPED_TIMEOUT", rail: "spot_4663", txHash: sent.hash, reasons: [reason] };
      }

      const receiptOk =
        receipt.status === "0x1" ||
        receipt.status === 1 ||
        receipt.status === 1n ||
        (receipt.status === undefined && Boolean(receipt.blockNumber));
      if (!receiptOk) {
        const reason = `SPOT_TX_REVERTED_ONCHAIN:${receipt.status}`;
        this.devtools.record({
          inputStateHash,
          modelAttestation,
          rail: "spot_4663",
          status: "REJECTED",
          preflightSimDiff: gated.simulation.simDiff,
          reasons: [reason],
          settledTxHash: receipt.hash || sent.hash,
        });
        return { ok: false, status: "REVERTED_ONCHAIN", rail: "spot_4663", txHash: receipt.hash || sent.hash, result: receipt, reasons: [reason] };
      }

      this.devtools.record({
        inputStateHash,
        modelAttestation,
        rail: "spot_4663",
        status: "EXECUTED",
        preflightSimDiff: gated.simulation.simDiff,
        reasons: ["OK"],
        settledTxHash: receipt.hash || sent.hash,
      });
      return { ok: true, status: "EXECUTED", rail: "spot_4663", result: receipt };
    }

    throw new Error(`UNKNOWN_EXECUTION_RAIL:${intent.rail}`);
  }
}
