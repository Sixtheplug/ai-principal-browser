import crypto from "node:crypto";
import { resolveOmniboxUri } from "./omnibox.mjs";

export const OFFICIAL_SOURCE_DOMAINS = Object.freeze([
  "sec.gov",
  "www.sec.gov",
  "data.sec.gov",
  "federalreserve.gov",
  "www.federalreserve.gov",
  "treasury.gov",
  "home.treasury.gov",
  "bls.gov",
  "www.bls.gov",
  "bea.gov",
  "www.bea.gov",
  "www.autonomousprincipal.com",
]);

export const DEFAULT_NOTARIZED_SYMBOLS = Object.freeze([
  "USDG",
  "WETH",
  "AAPL",
  "MSFT",
  "GOOGL",
  "AMZN",
  "NVDA",
  "META",
  "TSLA",
  "SPY",
  "QQQ",
  "MSTR",
]);

const ALLOWLIST_SET = new Set(OFFICIAL_SOURCE_DOMAINS);

export function isOfficialSourceUrl(rawUrl) {
  try {
    const parsed = new URL(String(rawUrl || "").trim());
    if (parsed.protocol !== "https:") return { ok: false, reason: "NON_HTTPS_SCHEME" };
    const host = parsed.hostname.toLowerCase();
    if (!ALLOWLIST_SET.has(host)) return { ok: false, reason: `UNTRUSTED_DOMAIN:${host}` };
    return { ok: true, url: parsed.toString(), host };
  } catch {
    return { ok: false, reason: "MALFORMED_URL" };
  }
}

export async function fetchOfficialSourceProvenance(
  rawUrl,
  { fetchImpl = globalThis.fetch, dnsLookup = null, enforceDnsCheck = true, skipDnsCheck = false } = {}
) {
  const check = isOfficialSourceUrl(rawUrl);
  if (!check.ok) {
    return {
      ok: false,
      verdict: "NO_ACTION",
      code: "PROVENANCE_UNTRUSTED_SOURCE",
      reason: check.reason,
      url: String(rawUrl || ""),
    };
  }
  try {
    await resolveOmniboxUri(check.url, { dnsLookup, enforceDnsCheck, skipDnsCheck });
  } catch (err) {
    return {
      ok: false,
      verdict: "NO_ACTION",
      code: "PROVENANCE_UNTRUSTED_SOURCE",
      reason: `SSRF_BLOCKED:${err?.message || err}`,
      url: check.url,
    };
  }

  const res = await fetchImpl(check.url);
  if (!res.ok) {
    return {
      ok: false,
      verdict: "NO_ACTION",
      code: "PROVENANCE_FETCH_FAILED",
      reason: `HTTP_${res.status}`,
      url: check.url,
    };
  }
  const rawBody = typeof res.arrayBuffer === "function"
    ? Buffer.from(await res.arrayBuffer())
    : Buffer.from(String(await res.text()), "utf8");
  const provenanceHash = "sha256:" + crypto.createHash("sha256").update(rawBody).digest("hex");
  const contentType = res.headers?.get?.("content-type") || "application/octet-stream";

  return {
    ok: true,
    verdict: "PROVENANCE_VERIFIED",
    canonicalUrl: check.url,
    host: check.host,
    provenanceHash,
    contentType,
    byteLength: rawBody.length,
    fetchedAt: new Date().toISOString(),
  };
}

export function evaluateProvenanceTradeGuard({
  provenance = null,
  expectedProvenanceHash = null,
  symbol = "",
  notarizedSymbols = DEFAULT_NOTARIZED_SYMBOLS,
  slippageBps = 0,
  maxSlippageBps = 50,
} = {}) {
  const hash = String(provenance?.provenanceHash || "").trim();
  const urlCheck = isOfficialSourceUrl(provenance?.canonicalUrl || "");
  if (
    !provenance?.ok ||
    !urlCheck.ok ||
    !/^sha256:[0-9a-f]{64}$/i.test(hash) ||
    (expectedProvenanceHash && hash.toLowerCase() !== String(expectedProvenanceHash).trim().toLowerCase())
  ) {
    return {
      ok: false,
      verdict: "NO_ACTION",
      code: "PROVENANCE_MISSING_OR_INVALID",
      reason: "Trade requires a verified SHA-256 provenanceHash from an allowlisted official primary source.",
    };
  }

  const slip = Number(slippageBps);
  const maxSlip = Number(maxSlippageBps);
  if (!Number.isFinite(slip) || !Number.isFinite(maxSlip) || slip < 0 || maxSlip < 0 || slip > maxSlip) {
    return {
      ok: false,
      verdict: "NO_ACTION",
      code: "SLIPPAGE_EXCEEDS_BOUND",
      reason: `slippageBps=${slippageBps} exceeds maxSlippageBps=${maxSlippageBps}`,
    };
  }

  const normSym = String(symbol || "").trim().toUpperCase();
  const allowedSet = new Set(notarizedSymbols.map((s) => String(s).trim().toUpperCase()));
  if (!normSym || !allowedSet.has(normSym)) {
    return {
      ok: false,
      verdict: "NO_ACTION",
      code: "ASSET_NOT_NOTARIZED",
      reason: `Symbol ${normSym || "<empty>"} is not in the active notarized asset list.`,
    };
  }

  return {
    ok: true,
    verdict: "ALLOW_PROCEED",
    code: "PROVENANCE_GUARD_PASSED",
    symbol: normSym,
    provenanceHash: hash,
    canonicalUrl: urlCheck.url,
    slippageBps: slip,
  };
}
