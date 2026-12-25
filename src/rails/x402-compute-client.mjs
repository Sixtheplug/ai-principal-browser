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
  let challenge = decodeX402Header(challengeHeader);
  if (!challenge) {
    try {
      const jsonBody = await firstRes.clone().json();
      if (jsonBody && jsonBody.x402Version === 2 && jsonBody.network && jsonBody.asset) {
        challenge = {
          ...jsonBody,
          amount: jsonBody.amount ?? jsonBody.amountUsdg6 ?? "0",
          resource: jsonBody.resource || { url: String(url) },
          splits: {
            principal: jsonBody.splits?.principal || {
              to: jsonBody.payTo || jsonBody.splits?.payTo || "",
              amount: jsonBody.splits?.principalNetUsdg6 || "0",
            },
            osTreasury: jsonBody.splits?.osTreasury && typeof jsonBody.splits.osTreasury === "object"
              ? jsonBody.splits.osTreasury
              : {
                  to: jsonBody.osTreasury || jsonBody.splits?.osTreasury || "",
                  amount: jsonBody.splits?.osTreasuryUsdg6 || "0",
                  bucket: 0,
                },
          },
        };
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

  if (budgetGuard && typeof budgetGuard.authorizeAndRecordSpend === "function") {
    const origin = new URL(url).origin;
    budgetGuard.authorizeAndRecordSpend({
      origin,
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

  const receipt = decodeX402Header(retryRes.headers.get("payment-response"));
  return { response: retryRes, paymentReceipt: receipt, challenge };
}
