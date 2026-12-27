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

  const defaultGas = Number.isFinite(Number(estimatedGasCostUsdg6)) ? Number(estimatedGasCostUsdg6) : 0;
  const evaluated = quotes
    .filter((q) => q && q.venue && Number.isFinite(Number(q.expectedProfitUsdg6)))
    .map((q) => {
      const expectedProfit = Number(q.expectedProfitUsdg6);
      const rawGas = q.estimatedGasCostUsdg6 !== undefined ? Number(q.estimatedGasCostUsdg6) : defaultGas;
      if (!Number.isFinite(rawGas) || rawGas < 0) return null;
      return {
        venue: q.venue,
        expectedProfitUsdg6: expectedProfit,
        estimatedGasCostUsdg6: rawGas,
        netProfitUsdg6: expectedProfit - rawGas,
      };
    })
    .filter(Boolean);

  if (evaluated.length === 0) {
    return { ok: false, verdict: "NO_VALID_QUOTES", reason: "No executable venue quotes supplied." };
  }

  // Filter strictly to positive net edge FIRST, then sort descending by netProfitUsdg6 (#258)
  const positive = evaluated.filter((c) => c.netProfitUsdg6 > 0);
  if (positive.length === 0) {
    evaluated.sort((a, b) => b.netProfitUsdg6 - a.netProfitUsdg6);
    const closest = evaluated[0];
    return {
      ok: false,
      verdict: "NO_POSITIVE_NET_EDGE",
      venue: closest.venue,
      expectedProfitUsdg6: closest.expectedProfitUsdg6,
      estimatedGasCostUsdg6: closest.estimatedGasCostUsdg6,
      netProfitUsdg6: closest.netProfitUsdg6,
    };
  }

  positive.sort((a, b) => b.netProfitUsdg6 - a.netProfitUsdg6);
  const best = positive[0];
  return {
    ok: true,
    verdict: "ROUTE_SELECTED",
    venue: best.venue,
    expectedProfitUsdg6: best.expectedProfitUsdg6,
    estimatedGasCostUsdg6: best.estimatedGasCostUsdg6,
    netProfitUsdg6: best.netProfitUsdg6,
  };
}
