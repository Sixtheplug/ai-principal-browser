import { CANONICAL_USDG_4663, CANONICAL_OS_TREASURY_4663 } from "./x402-merchant.mjs";

export function decodeX402Header(headerValue) {
  if (!headerValue || typeof headerValue !== "string") return null;
  try {
    return JSON.parse(Buffer.from(headerValue.trim(), "base64url").toString("utf8"));
  } catch {
    try {
      return JSON.parse(headerValue.trim());
    } catch {
      return null;
    }
  }
}

export function encodeX402Header(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64url");
}

export function normalizeX402Challenge(raw, url) {
  if (!raw || typeof raw !== "object") return null;
  if (raw.x402Version !== 2 && !raw.scheme && !raw.network) return null;
  const principalTo = raw.splits?.principal?.to || raw.payTo || raw.recipient || raw.splits?.payTo || "";
  const principalAmount = raw.splits?.principal?.amount ?? raw.splits?.principalNetUsdg6 ?? "0";
  const treasuryObj = raw.splits?.osTreasury && typeof raw.splits.osTreasury === "object" ? raw.splits.osTreasury : null;
  const treasuryTo = treasuryObj?.to || raw.osTreasury || (typeof raw.splits?.osTreasury === "string" ? raw.splits.osTreasury : "") || "";
  const treasuryAmount = treasuryObj?.amount ?? raw.splits?.osTreasuryUsdg6 ?? "0";
  return {
    ...raw,
    amount: String(raw.amount ?? raw.amountUsdg6 ?? "0"),
    amountUsdg6: String(raw.amountUsdg6 ?? raw.amount ?? "0"),
    resource: raw.resource && raw.resource.url ? raw.resource : { url: String(url) },
    splits: {
      ...raw.splits,
      principal: {
        to: String(principalTo),
        amount: String(principalAmount),
      },
      osTreasury: {
        to: String(treasuryTo),
        amount: String(treasuryAmount),
        bucket: Number(treasuryObj?.bucket ?? 0),
      },
    },
  };
}

/**
 * Principal-side x402 v2 auto-pay client for inference and RPC compute.
 */
export async function callX402Compute({
  url,
  body,
  payFn,
  maxUsdg6,
  expectedChainId = 4663,
  expectedAsset = CANONICAL_USDG_4663,
  expectedOsTreasury = CANONICAL_OS_TREASURY_4663,
  fetchFn = fetch,
  headers = {},
  budgetGuard = null,
  currentUsdg6 = 0n,
  spendCategory = "survival_compute",
} = {}) {
  const serialized = typeof body === "string" ? body : JSON.stringify(body ?? {});
  const baseHeaders = {
    "content-type": "application/json",
    ...headers,
  };

  const firstRes = await fetchFn(url, {
    method: "POST",
    headers: baseHeaders,
    body: serialized,
  });

  if (firstRes.status !== 402) {
    return { response: firstRes, paymentReceipt: null, challenge: null };
  }

  const challengeHeader = firstRes.headers.get("payment-required");
  let challenge = normalizeX402Challenge(decodeX402Header(challengeHeader), url);
  if (!challenge) {
    try {
      const jsonBody = await firstRes.clone().json();
      if (jsonBody && jsonBody.x402Version === 2 && jsonBody.network && jsonBody.asset) {
        challenge = normalizeX402Challenge(jsonBody, url);
      }
    } catch {}
  }
  if (!challenge) {
    throw new Error("MISSING_OR_INVALID_PAYMENT_REQUIRED_HEADER");
  }

  const network = String(challenge.network || "");
  if (network !== `eip155:${expectedChainId}`) {
    throw new Error(`CHAIN_ID_MISMATCH: expected eip155:${expectedChainId}, got ${network}`);
  }

  const challengeAsset = String(challenge.asset || "").toLowerCase();
  if (challengeAsset !== String(expectedAsset).toLowerCase()) {
    throw new Error(`INVALID_X402_CHALLENGE: unexpected asset ${challenge.asset}`);
  }

  const challengeResourceUrl = String(challenge.resource?.url || "");
  if (challengeResourceUrl !== String(url)) {
    throw new Error(`INVALID_X402_CHALLENGE: resource.url mismatch (${challengeResourceUrl} !== ${url})`);
  }

  const challengeTreasury = String(challenge.splits?.osTreasury?.to || "").toLowerCase();
  if (challengeTreasury !== String(expectedOsTreasury).toLowerCase()) {
    throw new Error(`INVALID_X402_CHALLENGE: unexpected osTreasury ${challenge.splits?.osTreasury?.to}`);
  }

  const amount = BigInt(challenge.amount || "0");
  if (maxUsdg6 !== undefined && maxUsdg6 !== null && amount > BigInt(maxUsdg6)) {
    throw new Error(`PRICE_EXCEEDS_MAX_USDG6:${amount}>${BigInt(maxUsdg6)}`);
  }

  if (typeof payFn !== "function") {
    return { response: firstRes, paymentReceipt: null, challenge };
  }

  const useDeferredRecord =
    budgetGuard &&
    typeof budgetGuard.checkSpendAuthorized === "function" &&
    typeof budgetGuard.recordConfirmedSpend === "function";

  if (useDeferredRecord) {
    budgetGuard.checkSpendAuthorized({
      origin: new URL(url).origin,
      amountUsdg6: amount,
      currentUsdg6,
      category: spendCategory,
    });
  } else if (budgetGuard && typeof budgetGuard.authorizeAndRecordSpend === "function") {
    budgetGuard.authorizeAndRecordSpend({
      origin: new URL(url).origin,
      amountUsdg6: amount,
      currentUsdg6,
      category: spendCategory,
    });
  }

  const proof = await payFn(challenge);
  const paymentHeaderVal = typeof proof === "string" ? proof : encodeX402Header(proof);

  const retryRes = await fetchFn(url, {
    method: "POST",
    headers: {
      ...baseHeaders,
      "PAYMENT-SIGNATURE": paymentHeaderVal,
    },
    body: serialized,
  });

  if (useDeferredRecord && retryRes.ok) {
    budgetGuard.recordConfirmedSpend({
      origin: new URL(url).origin,
      amountUsdg6: amount,
      currentUsdg6,
      category: spendCategory,
    });
  }

  const receipt = decodeX402Header(retryRes.headers.get("payment-response"));
  return { response: retryRes, paymentReceipt: receipt, challenge };
}

export const SERVICE_DIRECTORY_4663 = "0x3DcA380c19DEC315a785e0701C95e99A61acc400";
export const DEFAULT_X402_DIRECTORY_URL = "https://www.autonomousprincipal.com/api/x402";

export async function defaultFetchDirectory({ serviceType, fetchFn = fetch, directoryUrl = DEFAULT_X402_DIRECTORY_URL } = {}) {
  const res = await fetchFn(directoryUrl, { method: "GET" });
  if (!res?.ok) return [];
  const body = await res.json();
  const rawServices = body?.services;
  const out = [];
  if (rawServices && typeof rawServices === "object") {
    const entries = Array.isArray(rawServices) ? rawServices : Object.values(rawServices);
    for (const s of entries) {
      if (!s) continue;
      const svcName = String(s.service || s.serviceType || "").toLowerCase();
      if (serviceType && svcName && svcName !== String(serviceType).toLowerCase()) continue;
      const endpoint = s.endpoint || s.url || `https://www.autonomousprincipal.com/api/x402/${s.service || serviceType}`;
      out.push({
        url: endpoint,
        serviceType: svcName || serviceType,
        priceUsdg6: String(s.amountUsdg6 ?? s.priceUsdg6 ?? "0"),
        isAttested: true,
        reputationScore: 100,
        creditDefaulted: false,
        directory: SERVICE_DIRECTORY_4663,
      });
    }
  }
  return out;
}

/**
 * Discovers active x402 peer providers matching `serviceType` within `maxPriceUsdg6`,
 * ranked by lowest USDG6 price (with optional reputation filtering).
 */
export async function discoverX402Providers({
  serviceType = "rpc",
  maxPriceUsdg6 = null,
  candidates = [],
  fetchDirectoryFn = null,
  fetchFn = fetch,
  minReputation = 0,
  safeBrowsingCheck = null,
} = {}) {
  const rawList = Array.isArray(candidates) ? [...candidates] : [];
  if (typeof fetchDirectoryFn === "function") {
    const remote = await fetchDirectoryFn({ serviceType, directory: SERVICE_DIRECTORY_4663 });
    if (Array.isArray(remote)) rawList.push(...remote);
  } else if (rawList.length === 0) {
    try {
      const remote = await defaultFetchDirectory({ serviceType, fetchFn });
      if (Array.isArray(remote)) rawList.push(...remote);
    } catch {}
  }
  const maxCap = maxPriceUsdg6 !== null && maxPriceUsdg6 !== undefined ? BigInt(maxPriceUsdg6) : null;
  const filtered = [];
  for (const p of rawList) {
    if (!p || !p.url) continue;
    const svc = String(p.serviceType || p.service || "").toLowerCase();
    if (serviceType && svc && svc !== String(serviceType).toLowerCase()) continue;
    const price = BigInt(p.priceUsdg6 ?? p.amountUsdg6 ?? "0");
    if (maxCap !== null && price > maxCap) continue;
    if (typeof safeBrowsingCheck === "function") {
      const check = safeBrowsingCheck({
        isAttested: p.isAttested,
        reputationScore: p.reputationScore ?? 0,
        creditDefaulted: p.creditDefaulted ?? false,
        minReputation,
      });
      if (!check.allowed) continue;
    }
    filtered.push({ ...p, priceUsdg6: price.toString() });
  }
  filtered.sort((a, b) => {
    const pa = BigInt(a.priceUsdg6);
    const pb = BigInt(b.priceUsdg6);
    return pa < pb ? -1 : pa > pb ? 1 : 0;
  });
  return filtered;
}

/**
 * Calls the lowest-priced discovered x402 provider matching `serviceType` with
 * automatic failover across competing sovereign peers.
 */
export async function callX402Service({
  serviceType = "rpc",
  maxPriceUsdg6 = "10000",
  candidates = [],
  fetchDirectoryFn = null,
  failover = true,
  minReputation = 0,
  safeBrowsingCheck = null,
  ...computeOpts
} = {}) {
  const ranked = await discoverX402Providers({
    serviceType,
    maxPriceUsdg6,
    candidates,
    fetchDirectoryFn,
    fetchFn: computeOpts.fetchFn || fetch,
    minReputation,
    safeBrowsingCheck,
  });
  if (ranked.length === 0) {
    throw new Error(`NO_X402_PROVIDER_FOUND:${serviceType}`);
  }
  const attempts = [];
  const list = failover ? ranked : [ranked[0]];
  for (const provider of list) {
    try {
      const res = await callX402Compute({
        ...computeOpts,
        url: provider.url,
        maxUsdg6: maxPriceUsdg6,
      });
      if (res.response && res.response.ok) {
        return { ...res, provider, attempts };
      }
      attempts.push({ url: provider.url, status: res.response?.status ?? null });
    } catch (err) {
      attempts.push({ url: provider.url, error: err?.message || String(err) });
    }
  }
  throw new Error(`ALL_X402_PROVIDERS_FAILED:${serviceType}:${JSON.stringify(attempts)}`);
}
