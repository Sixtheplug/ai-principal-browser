import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { CANONICAL_USDG_4663, CANONICAL_OS_TREASURY_4663 } from "./x402-merchant.mjs";

const _DIR = path.dirname(fileURLToPath(import.meta.url));
const _MANIFEST = (() => {
  try {
    return JSON.parse(fs.readFileSync(path.resolve(_DIR, "../../deployments/robinhood-4663.json"), "utf8"));
  } catch {
    return null;
  }
})();
const _REVOKED_SET = new Set(
  Array.isArray(_MANIFEST?.revokedOrDeprecatedAddressesDoNotUse)
    ? _MANIFEST.revokedOrDeprecatedAddressesDoNotUse.map((a) => String(typeof a === "string" ? a : a?.address || "").toLowerCase()).filter(Boolean)
    : []
);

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

export const SERVICE_DIRECTORY_4663 = "0x6C4FCd4C8f0cD0646567154A10296670fff65E22";
export const REPUTATION_REGISTRY_4663 =
  _MANIFEST?.contracts?.ERC8004ReputationRegistry?.address ||
  _MANIFEST?.readOnlyAudit?.reputationRegistryX402ProofStatus?.activeReputationRegistry ||
  "0xfC5dCD17be494A4C2d48c7C891efbC3b319a8E0a";
export const DEFAULT_RPC_4663 = "https://rpc.mainnet.chain.robinhood.com";
export const DEFAULT_X402_DIRECTORY_URL = "https://www.autonomousprincipal.com/api/x402";

const SELECTOR_LIST_AGENTS = "0x1047d209"; // listAgents(uint256,uint256)
const SELECTOR_GET_SERVICE = "0xef0e239b"; // getService(uint256)
const SELECTOR_CUMULATIVE_SCORE = "0x6dd16391"; // cumulativeScore(uint256)
const SELECTOR_FEEDBACK_COUNT = "0x1e7924f8"; // feedbackCount(uint256)

function encodeUint256Word(n) {
  return BigInt(n).toString(16).padStart(64, "0");
}

function readAbiString(hexBody, wordOffsetBytes) {
  const relHex = hexBody.slice(wordOffsetBytes * 2, wordOffsetBytes * 2 + 64);
  if (!relHex || relHex.length < 64) return "";
  const strOffsetBytes = Number(BigInt(`0x${relHex}`));
  const lenHex = hexBody.slice(strOffsetBytes * 2, strOffsetBytes * 2 + 64);
  if (!lenHex || lenHex.length < 64) return "";
  const byteLen = Number(BigInt(`0x${lenHex}`));
  if (byteLen <= 0 || byteLen > 4096) return "";
  const dataHex = hexBody.slice((strOffsetBytes + 32) * 2, (strOffsetBytes + 32 + byteLen) * 2);
  return Buffer.from(dataHex, "hex").toString("utf8");
}

async function rpcEthCall(rpcUrl, to, data, fetchFn) {
  const res = await fetchFn(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to, data }, "latest"] }),
  });
  if (!res?.ok) return null;
  const body = await res.json();
  if (body?.error || !body?.result || body.result === "0x") return null;
  return body.result;
}

export async function defaultFetchDirectory({
  serviceType,
  fetchFn = fetch,
  rpcUrl = DEFAULT_RPC_4663,
  directoryAddress = SERVICE_DIRECTORY_4663,
  reputationAddress = REPUTATION_REGISTRY_4663,
  directoryUrl = DEFAULT_X402_DIRECTORY_URL,
  allowHostedFallback = true,
  limit = 20,
} = {}) {
  const normRep = String(reputationAddress || "").trim().toLowerCase();
  if (_REVOKED_SET.has(normRep)) {
    throw new Error(`REVOKED_REPUTATION_REGISTRY: refusing denylisted reputation registry ${reputationAddress} (#349)`);
  }
  const onchainOut = [];
  try {
    const listHex = await rpcEthCall(
      rpcUrl,
      directoryAddress,
      `${SELECTOR_LIST_AGENTS}${encodeUint256Word(0)}${encodeUint256Word(limit)}`,
      fetchFn
    );
    if (listHex && listHex.length >= 130) {
      const body = listHex.slice(2);
      const offsetBytes = Number(BigInt(`0x${body.slice(0, 64)}`));
      const len = Number(BigInt(`0x${body.slice(offsetBytes * 2, offsetBytes * 2 + 64)}`));
      for (let i = 0; i < Math.min(len, limit); i++) {
        const elemStart = (offsetBytes + 32 + i * 32) * 2;
        const agentIdHex = body.slice(elemStart, elemStart + 64);
        if (!agentIdHex || agentIdHex.length < 64) continue;
        const agentId = Number(BigInt(`0x${agentIdHex}`));
        if (!Number.isInteger(agentId) || agentId < 1) continue;
        const svcHex = await rpcEthCall(rpcUrl, directoryAddress, `${SELECTOR_GET_SERVICE}${encodeUint256Word(agentId)}`, fetchFn);
        if (!svcHex || svcHex.length < 2 + 64 * 5) continue;
        const sBody = svcHex.slice(2);
        const tupleOffset = Number(BigInt(`0x${sBody.slice(0, 64)}`));
        const tBody = sBody.slice(tupleOffset * 2);
        const mcpUrl = readAbiString(tBody, 0);
        const pricingJson = readAbiString(tBody, 64);
        const activeFlag = BigInt(`0x${tBody.slice(128 * 2, 128 * 2 + 64) || "0"}`) !== 0n;
        if (!activeFlag || !mcpUrl) continue;
        let pricing = null;
        try {
          const parsed = JSON.parse(pricingJson || "");
          if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) pricing = parsed;
        } catch {
          pricing = null;
        }
        // Do NOT fabricate an x402 provider from a non-x402 MCP URL when JSON pricing/x402 metadata is absent (#123)
        if (!pricing) continue;
        const advertisedEndpoint = String(pricing.x402Endpoint || pricing.endpoint || pricing.x402Url || "").trim();
        const advertisedService = String(pricing.service || pricing.serviceType || "").trim().toLowerCase();
        const rawPrice = pricing.amountUsdg6 ?? pricing.priceUsdg6;
        const hasValidPrice =
          rawPrice !== undefined &&
          rawPrice !== null &&
          String(rawPrice).trim() !== "" &&
          /^\d+$/.test(String(rawPrice).trim()) &&
          BigInt(String(rawPrice).trim()) > 0n;
        if (!advertisedService || !hasValidPrice || !advertisedEndpoint) continue;
        if (serviceType && advertisedService !== String(serviceType).toLowerCase()) continue;

        const scoreHex = await rpcEthCall(rpcUrl, reputationAddress, `${SELECTOR_CUMULATIVE_SCORE}${encodeUint256Word(agentId)}`, fetchFn);
        const countHex = await rpcEthCall(rpcUrl, reputationAddress, `${SELECTOR_FEEDBACK_COUNT}${encodeUint256Word(agentId)}`, fetchFn);
        const feedbackCount = countHex ? Number(BigInt(countHex)) : 0;
        const cumulativeRaw = scoreHex ? BigInt.asIntN(256, BigInt(scoreHex)) : 0n;
        const reputationScore = feedbackCount > 0 ? Number(cumulativeRaw) / feedbackCount : null;
        onchainOut.push({
          agentId,
          url: advertisedEndpoint,
          mcpUrl,
          serviceType: advertisedService,
          priceUsdg6: String(rawPrice).trim(),
          isAttested: false,
          reputationScore,
          feedbackCount,
          creditDefaulted: false,
          source: "onchain_service_directory",
          directory: directoryAddress,
          reputationRegistry: reputationAddress,
        });
      }
    }
  } catch {
    // RPC unreachable — fall through to optional hosted fallback below
  }
  if (onchainOut.length > 0 || !allowHostedFallback) return onchainOut;

  try {
    const res = await fetchFn(directoryUrl, { method: "GET" });
    if (!res?.ok) return [];
    const body = await res.json();
    const rawServices = body?.services;
    const fallbackOut = [];
    if (rawServices && typeof rawServices === "object") {
      const entries = Array.isArray(rawServices) ? rawServices : Object.values(rawServices);
      for (const s of entries) {
        if (!s) continue;
        const svcName = String(s.service || s.serviceType || "").toLowerCase();
        if (serviceType && svcName && svcName !== String(serviceType).toLowerCase()) continue;
        const endpoint = s.endpoint || s.url || `https://www.autonomousprincipal.com/api/x402/${s.service || serviceType}`;
        fallbackOut.push({
          url: endpoint,
          serviceType: svcName || serviceType,
          priceUsdg6: String(s.amountUsdg6 ?? s.priceUsdg6 ?? "0"),
          isAttested: false,
          reputationScore: null,
          creditDefaulted: false,
          source: "hosted_fallback",
          directory: null,
        });
      }
    }
    return fallbackOut;
  } catch {
    return [];
  }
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
        let protocolErr = null;
        try {
          const clone = typeof res.response.clone === "function" ? res.response.clone() : null;
          if (clone) {
            const payload = await clone.json();
            if (payload && typeof payload === "object" && payload.error && typeof payload.error === "object" && "code" in payload.error) {
              protocolErr = `JSONRPC_ERROR_${payload.error.code}:${payload.error.message || "unknown"}`;
            }
          }
        } catch {
          // Non-JSON 200 response — treat as normal body
        }
        if (!protocolErr) {
          return { ...res, provider, attempts };
        }
        attempts.push({ url: provider.url, status: res.response.status, error: protocolErr });
        continue;
      }
      attempts.push({ url: provider.url, status: res.response?.status ?? null });
    } catch (err) {
      attempts.push({ url: provider.url, error: err?.message || String(err) });
    }
  }
  throw new Error(`ALL_X402_PROVIDERS_FAILED:${serviceType}:${JSON.stringify(attempts)}`);
}
