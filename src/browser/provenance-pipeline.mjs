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

// Exact 12 live Chain 4663 notarized assets (#243: GLD included, unnotarized MSTR removed)
export const DEFAULT_NOTARIZED_SYMBOLS = Object.freeze([
  "USDG",
  "NVDA",
  "AAPL",
  "TSLA",
  "MSFT",
  "AMZN",
  "META",
  "GOOGL",
  "SPY",
  "QQQ",
  "GLD",
  "WETH",
]);

const ALLOWLIST_SET = new Set(OFFICIAL_SOURCE_DOMAINS);
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECT_HOPS = 3;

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
  let currentUrl = String(rawUrl || "");
  const visited = new Set();

  for (let hop = 0; hop <= MAX_REDIRECT_HOPS; hop++) {
    const check = isOfficialSourceUrl(currentUrl);
    if (!check.ok) {
      return {
        ok: false,
        verdict: "NO_ACTION",
        code: "PROVENANCE_UNTRUSTED_SOURCE",
        reason: check.reason,
        url: currentUrl,
      };
    }
    if (visited.has(check.url)) {
      return {
        ok: false,
        verdict: "NO_ACTION",
        code: "PROVENANCE_UNTRUSTED_SOURCE",
        reason: "REDIRECT_LOOP",
        url: check.url,
      };
    }
    visited.add(check.url);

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

    const res = await fetchImpl(check.url, { redirect: "manual" });

    // Validate final response URL if runtime populated it (#244)
    if (res.url && String(res.url).trim() !== "") {
      const finalCheck = isOfficialSourceUrl(res.url);
      if (!finalCheck.ok) {
        return {
          ok: false,
          verdict: "NO_ACTION",
          code: "PROVENANCE_UNTRUSTED_SOURCE",
          reason: `FINAL_URL_UNTRUSTED:${finalCheck.reason}`,
          url: String(res.url),
        };
      }
    }

    // Manually validate every HTTP redirect hop (#244)
    if (REDIRECT_STATUSES.has(res.status)) {
      const loc = res.headers?.get?.("location");
      if (!loc) {
        return {
          ok: false,
          verdict: "NO_ACTION",
          code: "PROVENANCE_UNTRUSTED_SOURCE",
          reason: `REDIRECT_MISSING_LOCATION:${res.status}`,
          url: check.url,
        };
      }
      if (hop >= MAX_REDIRECT_HOPS) {
        return {
          ok: false,
          verdict: "NO_ACTION",
          code: "PROVENANCE_UNTRUSTED_SOURCE",
          reason: `REDIRECT_MAX_HOPS_EXCEEDED:${MAX_REDIRECT_HOPS}`,
          url: check.url,
        };
      }
      try {
        currentUrl = new URL(loc, check.url).toString();
      } catch {
        return {
          ok: false,
          verdict: "NO_ACTION",
          code: "PROVENANCE_UNTRUSTED_SOURCE",
          reason: "REDIRECT_MALFORMED_LOCATION",
          url: String(loc),
        };
      }
      continue;
    }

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
      redirectHops: hop,
      fetchedAt: new Date().toISOString(),
    };
  }

  return {
    ok: false,
    verdict: "NO_ACTION",
    code: "PROVENANCE_UNTRUSTED_SOURCE",
    reason: "REDIRECT_MAX_HOPS_EXCEEDED",
    url: currentUrl,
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
