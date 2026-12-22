const WAD = 10n ** 18n;

/**
 * Checks whether Robinhood Chain's 24/5 primary market-maker mint/burn window
 * (Monday 02:00 - Saturday 02:00 Europe/Berlin CET/CEST) is currently open.
 */
export function isPrimaryLiquidityOpen(date = new Date()) {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: "Europe/Berlin",
    weekday: "short",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).formatToParts(date);

  const get = (t) => parts.find((p) => p.type === t)?.value;
  const weekday = get("weekday");
  const minutes = Number(get("hour")) * 60 + Number(get("minute"));

  if (weekday === "Sun") return false;
  if (weekday === "Mon") return minutes >= 120;
  if (weekday === "Sat") return minutes < 120;
  return true;
}

/**
 * Computes total-return NAV contribution for a Stock Token using ERC-8056 uiMultiplier.
 * Prevents a 10:1 split (price drops 10x, multiplier rises 10x) from triggering a false crash.
 */
export function computeTotalReturnUsd(tokenBalance18, underlyingPriceUsd18, uiMultiplier18) {
  const tokenPrice18 = (BigInt(underlyingPriceUsd18) * BigInt(uiMultiplier18)) / WAD;
  return (BigInt(tokenBalance18) * tokenPrice18) / WAD;
}

/**
 * Layer 4: Deterministic Pre-Flight Simulation & Fail-Closed Signing Firewall.
 * The reasoning model NEVER touches raw private keys; signFn is invoked strictly
 * if every invariant passes simulated state verification.
 */
export class PreFlightFirewall {
  constructor({
    counterpartyResolver,
    maxDailyDrawdownBps = 300,
    maxSingleAssetBps = 2000,
    offWindowMaxNotionalBps = 500,
    maxSlippageBps = 50,
    offWindowMaxSlippageBps = 20,
    minGasRunwayWei = 50_000_000_000_000_000n, // 0.05 ETH
    maxDualFeeUsd = 2.0,
  }) {
    this.counterpartyResolver = counterpartyResolver;
    this.maxDailyDrawdownBps = maxDailyDrawdownBps;
    this.maxSingleAssetBps = maxSingleAssetBps;
    this.offWindowMaxNotionalBps = offWindowMaxNotionalBps;
    this.maxSlippageBps = maxSlippageBps;
    this.offWindowMaxSlippageBps = offWindowMaxSlippageBps;
    this.minGasRunwayWei = minGasRunwayWei;
    this.maxDualFeeUsd = maxDualFeeUsd;
  }

  simulate(intent, context) {
    const reasons = [];
    const primaryOpen =
      context.primaryLiquidityOpen !== undefined
        ? Boolean(context.primaryLiquidityOpen)
        : isPrimaryLiquidityOpen(context.asOfDate || new Date());

    // 1. Sequencer-level compliance pre-screen (avoid silent drop / nonce deadlock)
    if (this.counterpartyResolver && intent.target) {
      const comp = this.counterpartyResolver.screenCompliance(intent.target);
      if (!comp.ok) reasons.push(comp.reason);
    }

    // 2. ERC-8056 corporate-action & split guard (oraclePaused() == true halts non-reducing trades)
    if (context.oraclePaused && !intent.isRiskReducing) {
      reasons.push(`ORACLE_PAUSED:${intent.symbol || intent.target}`);
    }

    // 3. Total-return NAV & drawdown calculation (accounts for ERC-8056 uiMultiplier)
    let effectiveNavUsd = Number(context.navUsd ?? 0);
    if (context.stockPosition) {
      const sp = context.stockPosition;
      const trUsd18 = computeTotalReturnUsd(
        sp.tokenBalance18,
        sp.underlyingPriceUsd18,
        sp.uiMultiplier18
      );
      const prevTrUsd = Number(trUsd18) / 1e18;
      effectiveNavUsd = Number(context.otherNavUsd ?? 0) + prevTrUsd;
    }

    const sessionStartNav = Number(context.sessionStartNavUsd ?? effectiveNavUsd);
    const drawdownBps =
      sessionStartNav > 0 && effectiveNavUsd < sessionStartNav
        ? Math.round(((sessionStartNav - effectiveNavUsd) / sessionStartNav) * 10_000)
        : 0;

    if (drawdownBps >= this.maxDailyDrawdownBps && !intent.isRiskReducing) {
      reasons.push(`DRAWDOWN_CIRCUIT_BREAKER:${drawdownBps}bps>=${this.maxDailyDrawdownBps}bps`);
    }

    // 4. Dual-component Nitro fee budget (L2 execution + L1 EIP-4844 blob posting)
    const totalFeeUsd = Number(context.estimatedL2FeeUsd ?? 0) + Number(context.estimatedL1BlobFeeUsd ?? 0);
    if (totalFeeUsd > this.maxDualFeeUsd && !intent.isRiskReducing) {
      reasons.push(`DUAL_FEE_EXCEEDED:$${totalFeeUsd.toFixed(4)}>$${this.maxDualFeeUsd.toFixed(2)}`);
    }

    // 5. ETH gas runway reserve
    const ethBalWei = BigInt(context.ethBalanceWei ?? 0n);
    if (ethBalWei < this.minGasRunwayWei && !intent.isRiskReducing) {
      reasons.push(`GAS_RUNWAY_LOW:${ethBalWei}<${this.minGasRunwayWei}`);
    }

    // 6. Single-asset exposure & off-window liquidity regime caps
    const notionalUsd = Number(intent.notionalUsd ?? 0);
    const maxSingleUsd = (effectiveNavUsd * this.maxSingleAssetBps) / 10_000;
    if (!intent.isRiskReducing && notionalUsd > maxSingleUsd) {
      reasons.push(`SINGLE_ASSET_CAP:$${notionalUsd.toFixed(2)}>$${maxSingleUsd.toFixed(2)}`);
    }

    const slippageCap = primaryOpen ? this.maxSlippageBps : this.offWindowMaxSlippageBps;
    if (Number(intent.expectedSlippageBps ?? 0) > slippageCap && !intent.isRiskReducing) {
      reasons.push(`SLIPPAGE_CAP:${intent.expectedSlippageBps}bps>${slippageCap}bps(${primaryOpen ? "open" : "off_window"})`);
    }

    if (!primaryOpen && !intent.isRiskReducing) {
      const maxOffUsd = (effectiveNavUsd * this.offWindowMaxNotionalBps) / 10_000;
      if (notionalUsd > maxOffUsd) {
        reasons.push(`OFF_WINDOW_NOTIONAL_CAP:$${notionalUsd.toFixed(2)}>$${maxOffUsd.toFixed(2)}`);
      }
    }

    // 7. Ticker session capability check (e.g., restricted overnight session)
    if (
      context.sessionPhase === "overnight" &&
      context.tradingCapabilities &&
      context.tradingCapabilities.overnight === false &&
      !intent.isRiskReducing
    ) {
      reasons.push(`OVERNIGHT_SESSION_RESTRICTED:${intent.symbol || "asset"}`);
    }

    return {
      approved: reasons.length === 0,
      reasons,
      simDiff: {
        effectiveNavUsd: Number(effectiveNavUsd.toFixed(2)),
        drawdownBps,
        primaryLiquidityOpen: primaryOpen,
        estimatedTotalFeeUsd: Number(totalFeeUsd.toFixed(4)),
        notionalUsd,
        slippageBps: Number(intent.expectedSlippageBps ?? 0),
        oraclePaused: Boolean(context.oraclePaused),
      },
    };
  }

  async simulateAndSign(intent, context, signFn) {
    const sim = this.simulate(intent, context);
    if (!sim.approved) {
      return { signed: false, signature: null, simulation: sim };
    }
    const signature = await signFn(intent, sim.simDiff);
    return { signed: true, signature, simulation: sim };
  }
}
