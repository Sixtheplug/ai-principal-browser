const SUPERSEDED_V310_KERNEL = "0xe82eca02c18d836ddd59b65f6209ff1c01caa6ad";

export function selectBestVenueRoute({
  quotes = [],
  driverKernelAddress = null,
  maxSingleAssetBps = 2000,
  targetAllocationBps = 0,
  estimatedGasCostUsdg6 = 0,
} = {}) {
  if (driverKernelAddress && String(driverKernelAddress).toLowerCase() === SUPERSEDED_V310_KERNEL) {
    return {
      ok: false,
      verdict: "REJECTED_SUPERSEDED_KERNEL",
      reason: "Driver bound to superseded v3.1.0 kernel (0xe82e…a6ad) is refused (#215).",
    };
  }
  if (Number(targetAllocationBps) > Number(maxSingleAssetBps)) {
    return {
      ok: false,
      verdict: "REJECTED_ALLOCATION_CAP",
      reason: `targetAllocationBps=${targetAllocationBps} exceeds ${maxSingleAssetBps} bps cap`,
    };
  }
  const valid = quotes.filter((q) => q && q.venue && Number.isFinite(Number(q.expectedProfitUsdg6)));
  if (valid.length === 0) {
    return { ok: false, verdict: "NO_VALID_QUOTES", reason: "No executable venue quotes supplied." };
  }
  valid.sort((a, b) => Number(b.expectedProfitUsdg6) - Number(a.expectedProfitUsdg6));
  const best = valid[0];
  const gasCost = Number(best.estimatedGasCostUsdg6 ?? estimatedGasCostUsdg6 ?? 0);
  const netProfit = Number(best.expectedProfitUsdg6) - gasCost;
  if (!(netProfit > 0)) {
    return {
      ok: false,
      verdict: "NO_POSITIVE_NET_EDGE",
      venue: best.venue,
      expectedProfitUsdg6: Number(best.expectedProfitUsdg6),
      estimatedGasCostUsdg6: gasCost,
      netProfitUsdg6: netProfit,
    };
  }
  return {
    ok: true,
    verdict: "ROUTE_SELECTED",
    venue: best.venue,
    expectedProfitUsdg6: Number(best.expectedProfitUsdg6),
    estimatedGasCostUsdg6: gasCost,
    netProfitUsdg6: netProfit,
  };
}
