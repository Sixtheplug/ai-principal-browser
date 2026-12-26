import { selectBestVenueRoute } from "./multi-venue-router.mjs";

// Fixed US market holidays (MM-DD) for deterministic offline ET primary-session checks
const FIXED_HOLIDAYS = new Set(["01-01", "06-19", "07-04", "12-25"]);

export function isNysePrimarySessionOpen(date = new Date()) {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: "America/New_York",
    weekday: "short",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).formatToParts(date);
  const get = (t) => parts.find((p) => p.type === t)?.value;
  const weekday = get("weekday");
  if (weekday === "Sat" || weekday === "Sun") return false;
  const mmdd = `${get("month")}-${get("day")}`;
  if (FIXED_HOLIDAYS.has(mmdd)) return false;
  const mins = Number(get("hour")) * 60 + Number(get("minute"));
  return mins >= 9 * 60 + 30 && mins < 16 * 60;
}

/**
 * Zero-inference deterministic harvester tick:
 * - Zero LLM calls in the hot loop
 * - Enforces >= 300 bps daily drawdown halt
 * - Enforces <= 2000 bps (20%) single-asset cap
 * - Enforces NYSE primary-session check for stock trades
 * - Refuses drivers bound to superseded kernel 0xe82e...a6ad (#215)
 * - Enforces strict netProfitUsdg6 > estimatedGasCostUsdg6
 */
export function runDeterministicHarvestTick({
  now = new Date(),
  navUsd = 0,
  sessionStartNavUsd = 0,
  drawdownHaltBps = 300,
  isStockAsset = true,
  quotes = [],
  driverKernelAddress = null,
  targetAllocationBps = 0,
  maxSingleAssetBps = 2000,
  estimatedGasCostUsdg6 = 0,
} = {}) {
  const nav = Number(navUsd);
  const startNav = Number(sessionStartNavUsd);
  if (!Number.isFinite(nav) || nav <= 0 || !Number.isFinite(startNav) || startNav <= 0) {
    return { action: "HALT", reason: "INVALID_NAV" };
  }
  const ddBps = Math.max(0, Math.round(((startNav - nav) / startNav) * 10000));
  if (ddBps >= drawdownHaltBps) {
    return { action: "HALT", reason: `DRAWDOWN_HALT:${ddBps}bps>=${drawdownHaltBps}bps`, drawdownBps: ddBps };
  }
  const sessionOpen = isNysePrimarySessionOpen(now);
  if (isStockAsset && !sessionOpen) {
    return { action: "WAIT", reason: "NYSE_SESSION_CLOSED", sessionOpen };
  }
  const route = selectBestVenueRoute({
    quotes,
    driverKernelAddress,
    maxSingleAssetBps,
    targetAllocationBps,
    estimatedGasCostUsdg6,
  });
  if (!route.ok) {
    return { action: "NO_ACTION", reason: route.verdict, detail: route };
  }
  return {
    action: "EMIT_UNSIGNED_BUNDLE",
    sessionOpen,
    drawdownBps: ddBps,
    route,
  };
}
