/**
 * Layer 3: Native Metering & Settlement (HTTP 402 / x402 Stack).
 * Intercepts HTTP 402 Payment Required quotes, enforces per-call and per-epoch
 * operating budgets isolated from trading principal, settles inline in USDG/USDC,
 * and tracks unit economics of intelligence (operating burn vs. realized alpha).
 */
export class X402Interceptor {
  constructor({
    maxPerCallUsd = 0.5,
    epochBudgetUsd = 25.0,
    epochDurationMs = 86_400_000,
    allowedAssets = new Set(["USDG", "USDC"]),
    settlePayment,
    screenAddress = () => ({ ok: true }),
    nowMs = () => Date.now(),
  }) {
    this.maxPerCallUsd = maxPerCallUsd;
    this.epochBudgetUsd = epochBudgetUsd;
    this.epochDurationMs = epochDurationMs;
    this.allowedAssets = new Set([...allowedAssets].map((a) => a.toUpperCase()));
    this.settlePayment = settlePayment;
    this.screenAddress = screenAddress;
    this.nowMs = nowMs;

    this.epochStartMs = nowMs();
    this.epochSpentUsd = 0;
    this.totalBurnUsd = 0;
    this.realizedAlphaUsd = 0;
    this.burnByCategory = {};
    this.ledger = [];
  }

  _rollEpochIfNeeded() {
    const now = this.nowMs();
    if (now - this.epochStartMs >= this.epochDurationMs) {
      this.epochStartMs = now;
      this.epochSpentUsd = 0;
    }
  }

  recordRealizedAlpha(deltaUsd) {
    this.realizedAlphaUsd += Number(deltaUsd);
  }

  async fetchWithPayment(url, { fetchFn, category = "data_feed", resourceId = null } = {}) {
    const res = await fetchFn(url, { headers: {} });
    if (res.status !== 402) {
      return { status: res.status, paid: false, data: res.body };
    }

    const quote = res.paymentQuote;
    if (!quote) {
      throw new Error("X402_INVALID_QUOTE: HTTP 402 response missing paymentQuote.");
    }

    const asset = String(quote.asset || "").toUpperCase();
    const priceUsd = Number(quote.priceUsd);
    const recipient = quote.recipient;
    const rid = resourceId || quote.resourceId || url;

    if (!this.allowedAssets.has(asset)) {
      throw new Error(`X402_UNSUPPORTED_ASSET:${asset}`);
    }
    const comp = this.screenAddress(recipient);
    if (!comp.ok) {
      throw new Error(`X402_RECIPIENT_BLOCKED:${comp.reason || recipient}`);
    }

    this._rollEpochIfNeeded();
    if (!Number.isFinite(priceUsd) || priceUsd <= 0) {
      throw new Error(`X402_INVALID_PRICE:${priceUsd}`);
    }
    if (priceUsd > this.maxPerCallUsd) {
      throw new Error(`X402_PER_CALL_CAP:$${priceUsd}>$${this.maxPerCallUsd}`);
    }
    if (this.epochSpentUsd + priceUsd > this.epochBudgetUsd) {
      const rem = (this.epochBudgetUsd - this.epochSpentUsd).toFixed(4);
      throw new Error(`X402_EPOCH_BUDGET_EXCEEDED:$${priceUsd}>remaining $${rem}`);
    }

    const paymentProof = await this.settlePayment({ url, asset, priceUsd, recipient, resourceId: rid });
    const unlocked = await fetchFn(url, {
      headers: { "X-PAYMENT": paymentProof, "X-PAYMENT-ASSET": asset },
    });

    this.epochSpentUsd += priceUsd;
    this.totalBurnUsd += priceUsd;
    this.burnByCategory[category] = Number(((this.burnByCategory[category] || 0) + priceUsd).toFixed(6));

    const entry = {
      timestampMs: this.nowMs(),
      url,
      category,
      resourceId: rid,
      asset,
      priceUsd,
      recipient,
      paymentProof,
      httpStatusAfterPayment: unlocked.status,
    };
    this.ledger.push(entry);

    return {
      status: unlocked.status,
      paid: true,
      receipt: entry,
      data: unlocked.body,
    };
  }

  getUnitEconomics() {
    const netAfterBurnUsd = this.realizedAlphaUsd - this.totalBurnUsd;
    const roiMultiple = this.totalBurnUsd > 0 ? this.realizedAlphaUsd / this.totalBurnUsd : null;
    return {
      epochBudgetUsd: this.epochBudgetUsd,
      epochSpentUsd: Number(this.epochSpentUsd.toFixed(6)),
      epochRemainingUsd: Number(Math.max(0, this.epochBudgetUsd - this.epochSpentUsd).toFixed(6)),
      totalBurnUsd: Number(this.totalBurnUsd.toFixed(6)),
      realizedAlphaUsd: Number(this.realizedAlphaUsd.toFixed(6)),
      netAfterBurnUsd: Number(netAfterBurnUsd.toFixed(6)),
      roiMultiple: roiMultiple !== null ? Number(roiMultiple.toFixed(3)) : null,
      burnByCategory: { ...this.burnByCategory },
      paymentsCount: this.ledger.length,
    };
  }
}
