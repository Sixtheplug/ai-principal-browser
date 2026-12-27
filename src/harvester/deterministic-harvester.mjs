import { selectBestVenueRoute } from "./multi-venue-router.mjs";

function pad2(n) {
  return String(n).padStart(2, "0");
}

function fmtDate(d) {
  return `${d.getUTCFullYear()}-${pad2(d.getUTCMonth() + 1)}-${pad2(d.getUTCDate())}`;
}

function observedFixed(year, month1, day) {
  const d = new Date(Date.UTC(year, month1 - 1, day));
  const dow = d.getUTCDay();
  if (dow === 6) d.setUTCDate(d.getUTCDate() - 1); // Saturday -> Friday
  else if (dow === 0) d.setUTCDate(d.getUTCDate() + 1); // Sunday -> Monday
  return fmtDate(d);
}

function nthWeekday(year, month1, targetDow, n) {
  const first = new Date(Date.UTC(year, month1 - 1, 1));
  const offset = (targetDow - first.getUTCDay() + 7) % 7;
  return fmtDate(new Date(Date.UTC(year, month1 - 1, 1 + offset + 7 * (n - 1))));
}

function lastWeekday(year, month1, targetDow) {
  const last = new Date(Date.UTC(year, month1, 0));
  const offset = (last.getUTCDay() - targetDow + 7) % 7;
  last.setUTCDate(last.getUTCDate() - offset);
  return fmtDate(last);
}

// Anonymous Gregorian Computus algorithm for Easter Sunday
function easterSunday(year) {
  const a = year % 19;
  const b = Math.floor(year / 100);
  const c = year % 100;
  const d = Math.floor(b / 4);
  const e = b % 4;
  const f = Math.floor((b + 8) / 25);
  const g = Math.floor((b - f + 1) / 3);
  const h = (19 * a + b - d - g + 15) % 30;
  const i = Math.floor(c / 4);
  const k = c % 4;
  const l = (32 + 2 * e + 2 * i - h - k) % 7;
  const m = Math.floor((a + 11 * h + 22 * l) / 451);
  const month = Math.floor((h + l - 7 * m + 114) / 31);
  const day = ((h + l - 7 * m + 114) % 31) + 1;
  return new Date(Date.UTC(year, month - 1, day));
}

export function getNyseCalendar(year) {
  const holidays = new Set([
    observedFixed(year, 1, 1),          // New Year's Day
    nthWeekday(year, 1, 1, 3),          // MLK Jr. Day (3rd Mon Jan)
    nthWeekday(year, 2, 1, 3),          // Presidents' Day (3rd Mon Feb)
    (() => { const gf = easterSunday(year); gf.setUTCDate(gf.getUTCDate() - 2); return fmtDate(gf); })(), // Good Friday
    lastWeekday(year, 5, 1),            // Memorial Day (Last Mon May)
    observedFixed(year, 6, 19),         // Juneteenth
    observedFixed(year, 7, 4),          // Independence Day
    nthWeekday(year, 9, 1, 1),          // Labor Day (1st Mon Sep)
    nthWeekday(year, 11, 4, 4),         // Thanksgiving (4th Thu Nov)
    observedFixed(year, 12, 25),        // Christmas Day
  ]);
  // Also catch next year's New Year's Day observed on Dec 31
  const nextNyObs = observedFixed(year + 1, 1, 1);
  if (nextNyObs.startsWith(`${year}-`)) holidays.add(nextNyObs);

  const earlyCloses = new Set();
  // Day before Independence Day when July 4 falls on Tue-Fri (so July 3 is Mon-Thu weekday)
  const july4 = new Date(Date.UTC(year, 6, 4));
  if (july4.getUTCDay() >= 2 && july4.getUTCDay() <= 5) {
    earlyCloses.add(`${year}-07-03`);
  }
  // Black Friday (day after Thanksgiving)
  const thx = new Date(`${nthWeekday(year, 11, 4, 4)}T00:00:00Z`);
  thx.setUTCDate(thx.getUTCDate() + 1);
  earlyCloses.add(fmtDate(thx));
  // Christmas Eve (Dec 24 when weekday)
  const xmasEve = new Date(Date.UTC(year, 11, 24));
  if (xmasEve.getUTCDay() >= 1 && xmasEve.getUTCDay() <= 5) {
    earlyCloses.add(`${year}-12-24`);
  }

  return { holidays, earlyCloses };
}

export function isNysePrimarySessionOpen(date = new Date()) {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: "America/New_York",
    weekday: "short",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hour12: false,
  }).formatToParts(date);
  const get = (t) => parts.find((p) => p.type === t)?.value;
  const weekday = get("weekday");
  if (weekday === "Sat" || weekday === "Sun") return false;
  const year = Number(get("year"));
  const ymd = `${year}-${get("month")}-${get("day")}`;
  const { holidays, earlyCloses } = getNyseCalendar(year);
  if (holidays.has(ymd)) return false;
  const mins = Number(get("hour")) * 60 + Number(get("minute"));
  const closeMins = earlyCloses.has(ymd) ? 13 * 60 : 16 * 60;
  return mins >= 9 * 60 + 30 && mins < closeMins;
}

/**
 * Zero-inference deterministic harvester tick:
 * - Zero LLM calls in the hot loop
 * - Enforces >= 300 bps daily drawdown halt
 * - Enforces <= 2000 bps (20%) single-asset cap
 * - Enforces full NYSE holiday & early-close session check for stock trades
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
