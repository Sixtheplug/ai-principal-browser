import http from "node:http";
import {
  PrincipalMerchantRail,
  CANONICAL_OS_TREASURY_4663,
  CANONICAL_USDG_4663,
  computeCeilMaintenanceFee,
} from "./x402-merchant.mjs";
import { DEFAULT_REPLAY_DB_PATH } from "./x402-replay-store.mjs";
import { runInIsolatedSandbox } from "../security/isolated-sandbox.mjs";

const DEFAULT_CHAT_PRICE_USDG6 = "10000"; // $0.01 floor
const DEFAULT_RPC_PRICE_USDG6 = "1000"; // $0.001
const DEFAULT_COMPUTE_JOB_PRICE_USDG6 = "20000"; // $0.02
const DEFAULT_MAX_BODY_BYTES = 1_048_576; // 1 MB
const DEFAULT_MAX_COMPLETION_TOKENS = 4_096;
const DEFAULT_CHAIN_ID = 4663;
const ERC20_TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

const MODEL_PRICE_MULTIPLIERS = {
  "gpt-4o-mini": 1,
  "claude-3-5-haiku": 1,
  "llama-3.1-8b": 1,
  "gpt-4o": 4,
  "claude-3-5-sonnet": 4,
  "claude-3-7-sonnet": 4,
  "o1": 8,
  "o3": 8,
  "claude-3-opus": 8,
};

/**
 * Computes dynamic /v1/chat/completions price in 6-decimal USDG units based on model tier,
 * capped max_tokens, and prompt byte length, floored at `floorPriceUsdg6`.
 */
export function computeDynamicChatPriceUsdg6({
  floorPriceUsdg6 = DEFAULT_CHAT_PRICE_USDG6,
  rawBody = "",
  maxCompletionTokens = DEFAULT_MAX_COMPLETION_TOKENS,
} = {}) {
  const floor = BigInt(floorPriceUsdg6 || DEFAULT_CHAT_PRICE_USDG6);
  let parsed = {};
  try {
    parsed = JSON.parse(rawBody || "{}");
  } catch {
    return floor.toString();
  }
  const modelKey = String(parsed.model || "").trim().toLowerCase();
  const multiplier = BigInt(MODEL_PRICE_MULTIPLIERS[modelKey] ?? (/mini|haiku|8b|flash/i.test(modelKey) ? 1 : 2));
  const requestedTokens = Number(parsed.max_tokens ?? parsed.max_completion_tokens ?? 512);
  const cappedTokens = BigInt(Math.max(1, Math.min(Number.isFinite(requestedTokens) ? requestedTokens : 512, maxCompletionTokens)));
  const promptBytes = BigInt(Buffer.byteLength(String(rawBody || ""), "utf8"));
  // Base 512-token estimate: ~2 USDG6 per token-unit * multiplier + prompt byte factor
  const dynamicEstimate = (cappedTokens * 2n * multiplier) + (promptBytes / 16n) * multiplier;
  return (dynamicEstimate > floor ? dynamicEstimate : floor).toString();
}

function readRawBody(req, maxBytes = DEFAULT_MAX_BODY_BYTES) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let totalBytes = 0;
    let aborted = false;
    req.on("data", (chunk) => {
      if (aborted) return;
      totalBytes += chunk.length;
      if (totalBytes > maxBytes) {
        aborted = true;
        const err = new Error(`PAYLOAD_TOO_LARGE:${totalBytes}>${maxBytes}`);
        err.statusCode = 413;
        req.pause();
        reject(err);
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!aborted) resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", (err) => {
      if (!aborted) reject(err);
    });
  });
}

function decodePaymentHeader(headerVal) {
  if (!headerVal || typeof headerVal !== "string") return null;
  const trimmed = headerVal.trim();
  if (!trimmed) return null;
  try {
    return JSON.parse(Buffer.from(trimmed, "base64url").toString("utf8"));
  } catch {
    try {
      return JSON.parse(trimmed);
    } catch {
      return null;
    }
  }
}

function scrubSecret(text, secret) {
  if (!secret || typeof text !== "string") return text;
  return text.split(secret).join("[REDACTED]");
}

function padTopicAddr(addr) {
  return `0x${String(addr || "").toLowerCase().replace(/^0x/, "").padStart(64, "0")}`;
}

async function fetchReceipt({ rpcUrl, txHash, fetchFn }) {
  if (!txHash || !/^0x[0-9a-fA-F]{64}$/.test(txHash)) {
    throw new Error("ONCHAIN_TX_HASH_REQUIRED");
  }
  const res = await fetchFn(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_getTransactionReceipt",
      params: [txHash],
    }),
  });
  if (!res.ok) throw new Error(`RECEIPT_RPC_HTTP_${res.status}`);
  const body = await res.json();
  if (!body.result || body.result.status !== "0x1") {
    throw new Error("ONCHAIN_RECEIPT_NOT_CONFIRMED");
  }
  return body.result;
}

function sumUsdgTransfersTo(receipt, assetAddress, recipientAddress) {
  const assetLower = String(assetAddress).toLowerCase();
  const recipientTopic = padTopicAddr(recipientAddress);
  const logs = Array.isArray(receipt?.logs) ? receipt.logs : [];
  let total = 0n;
  for (const log of logs) {
    if (
      String(log?.address || "").toLowerCase() === assetLower &&
      Array.isArray(log?.topics) &&
      String(log.topics[0] || "").toLowerCase() === ERC20_TRANSFER_TOPIC0 &&
      String(log.topics[2] || "").toLowerCase() === recipientTopic
    ) {
      const valHex = String(log.data || "0x0");
      total += BigInt(valHex === "0x" ? "0x0" : valHex);
    }
  }
  return total;
}

/**
 * Verifies exact canonical USDG Transfer(address,address,uint256) logs on Robinhood Chain (4663).
 * Supports BOTH:
 *  1) Single atomic txHash containing USDG transfers to merchantPayTo AND osTreasuryAddress, OR
 *  2) Paired { txHash, treasuryTxHash } where txHash pays merchantPayTo and treasuryTxHash pays osTreasuryAddress.
 */
export async function verifyOnchainReceipt4663({
  rpcUrl,
  txHash,
  treasuryTxHash = null,
  assetAddress = CANONICAL_USDG_4663,
  merchantPayTo,
  osTreasuryAddress = CANONICAL_OS_TREASURY_4663,
  minGrossUsdg6,
  fetchFn = fetch,
}) {
  const minGross = BigInt(minGrossUsdg6);
  const expectedFee = computeCeilMaintenanceFee(minGross);
  const expectedNet = minGross - expectedFee;

  const primaryReceipt = await fetchReceipt({ rpcUrl, txHash, fetchFn });
  const paidToMerchant = sumUsdgTransfersTo(primaryReceipt, assetAddress, merchantPayTo);
  let paidToTreasury = sumUsdgTransfersTo(primaryReceipt, assetAddress, osTreasuryAddress);

  if (treasuryTxHash) {
    const treasuryReceipt = await fetchReceipt({ rpcUrl, txHash: treasuryTxHash, fetchFn });
    paidToTreasury += sumUsdgTransfersTo(treasuryReceipt, assetAddress, osTreasuryAddress);
  }

  if (paidToMerchant < expectedNet || paidToTreasury < expectedFee) {
    throw new Error("INSUFFICIENT_OR_MISSING_USDG_LOGS");
  }
  return {
    txHash,
    treasuryTxHash: treasuryTxHash || null,
    paidToMerchant: paidToMerchant.toString(),
    paidToTreasury: paidToTreasury.toString(),
  };
}

const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1"]);

export function createComputeGatewayServer({
  merchantPayTo,
  osTreasuryAddress = CANONICAL_OS_TREASURY_4663,
  assetAddress = CANONICAL_USDG_4663,
  chainId = DEFAULT_CHAIN_ID,
  bindHost = process.env.GATEWAY_HOST || "127.0.0.1",
  allowUnsafeVerifyOnly = process.env.ALLOW_UNSAFE_VERIFY_ONLY === "1",
  upstreamLlmUrl = process.env.UPSTREAM_LLM_URL || "",
  upstreamLlmFallbackUrls = process.env.UPSTREAM_LLM_FALLBACK_URLS || "",
  upstreamLlmApiKey = process.env.UPSTREAM_LLM_API_KEY || "",
  upstreamRpcUrl = process.env.UPSTREAM_RPC_URL || "https://rpc.mainnet.chain.robinhood.com",
  upstreamComputeUrl = process.env.UPSTREAM_COMPUTE_URL || "",
  priceChatUsdg6 = process.env.PRICE_CHAT_USDG6 || DEFAULT_CHAT_PRICE_USDG6,
  priceRpcUsdg6 = process.env.PRICE_RPC_USDG6 || DEFAULT_RPC_PRICE_USDG6,
  priceComputeJobUsdg6 = process.env.PRICE_COMPUTE_JOB_USDG6 || DEFAULT_COMPUTE_JOB_PRICE_USDG6,
  maxBodyBytes = Number(process.env.MAX_BODY_BYTES || DEFAULT_MAX_BODY_BYTES),
  maxCompletionTokens = Number(process.env.MAX_COMPLETION_TOKENS || DEFAULT_MAX_COMPLETION_TOKENS),
  upstreamTimeoutMs = Number(process.env.UPSTREAM_TIMEOUT_MS || 15_000),
  supportedModels = ["gpt-4o-mini", "gpt-4o", "claude-3-5-sonnet"],
  settlementMode = process.env.SETTLEMENT_MODE || "verify-only",
  replayDbPath = process.env.X402_REPLAY_DB_PATH || DEFAULT_REPLAY_DB_PATH,
  replayStore = null,
  sandboxTimeoutMs = 2_000,
  baseResourceOrigin = null,
  fetchFn = fetch,
} = {}) {
  const normalizedHost = String(bindHost || "").trim().toLowerCase();
  if (
    settlementMode === "verify-only" &&
    !LOOPBACK_HOSTS.has(normalizedHost) &&
    !allowUnsafeVerifyOnly
  ) {
    throw new Error(
      `UNSAFE_PUBLIC_VERIFY_ONLY: refusing to bind verify-only mode on non-loopback host (${bindHost})`
    );
  }

  const fallbackUrls = (Array.isArray(upstreamLlmFallbackUrls)
    ? upstreamLlmFallbackUrls
    : String(upstreamLlmFallbackUrls || "").split(","))
    .map((u) => String(u || "").trim())
    .filter(Boolean);

  const merchant = new PrincipalMerchantRail({
    principalAddress: merchantPayTo,
    osTreasuryAddress,
    assetAddress,
    chainId,
    baseResourceOrigin,
    replayDbPath,
    replayStore,
  });

  const pricesUsdg6 = {
    "/v1/chat/completions": String(priceChatUsdg6),
    "/v1/rpc": String(priceRpcUsdg6),
    "/v1/compute/jobs": String(priceComputeJobUsdg6),
  };

  async function runSandboxedComputeJob(rawBody) {
    const reqJson = JSON.parse(rawBody || "{}");
    const code = String(reqJson.code || "");
    if (!code) {
      throw new Error("MISSING_JOB_CODE");
    }
    const result = await runInIsolatedSandbox({
      code,
      input: reqJson.input ?? null,
      timeoutMs: sandboxTimeoutMs,
    });
    return { ok: true, mode: "quickjs_wasm_env_stripped_sandbox", result };
  }

  function buildResourceUrl(req, urlPath) {
    if (baseResourceOrigin) return `${baseResourceOrigin.replace(/\/+$/, "")}${urlPath}`;
    const host = req.headers.host || "127.0.0.1";
    const proto = req.headers["x-forwarded-proto"] || "http";
    return `${proto}://${host}${urlPath}`;
  }

  function sendJson(res, statusCode, payload, extraHeaders = {}) {
    res.writeHead(statusCode, {
      "Content-Type": "application/json; charset=utf-8",
      "Access-Control-Allow-Origin": "*",
      ...extraHeaders,
    });
    res.end(JSON.stringify(payload));
  }

  async function verifyAndSettle(resourceUrl, priceUsdg6, paymentProof) {
    const proofAmount = BigInt(paymentProof.amount || "0");
    if (proofAmount < BigInt(priceUsdg6)) {
      throw new Error("AMOUNT_BELOW_PRICE");
    }
    if (settlementMode === "onchain-4663") {
      await verifyOnchainReceipt4663({
        rpcUrl: upstreamRpcUrl,
        txHash: paymentProof.txHash,
        treasuryTxHash: paymentProof.treasuryTxHash || null,
        assetAddress,
        merchantPayTo,
        osTreasuryAddress,
        minGrossUsdg6: proofAmount,
        fetchFn,
      });
    }
    return merchant.verifyAndRecordSettlement({ resourceUrl, paymentProof });
  }

  async function fetchWithFailover(urls, options) {
    let lastErr = null;
    let lastRes = null;
    for (let i = 0; i < urls.length; i += 1) {
      const targetUrl = urls[i];
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), upstreamTimeoutMs);
      try {
        const upRes = await fetchFn(targetUrl, { ...options, signal: controller.signal });
        clearTimeout(timer);
        if (upRes.status >= 500 && i < urls.length - 1) {
          lastRes = upRes;
          continue;
        }
        return upRes;
      } catch (err) {
        clearTimeout(timer);
        lastErr = err;
        if (i < urls.length - 1) continue;
      }
    }
    if (lastRes) return lastRes;
    throw lastErr || new Error("ALL_UPSTREAMS_FAILED");
  }

  async function streamUpstreamResponse(upRes, res, settlementHeaders, authKey) {
    const contentType = upRes.headers.get("content-type") || "text/event-stream; charset=utf-8";
    res.writeHead(upRes.status, {
      "Content-Type": contentType,
      "Cache-Control": "no-cache",
      Connection: "keep-alive",
      "Access-Control-Allow-Origin": "*",
      ...settlementHeaders,
    });
    const decoder = new TextDecoder();
    if (upRes.body && typeof upRes.body.getReader === "function") {
      const reader = upRes.body.getReader();
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        const chunkText = scrubSecret(decoder.decode(value, { stream: true }), authKey);
        res.write(chunkText);
      }
      const tail = decoder.decode();
      if (tail) res.write(scrubSecret(tail, authKey));
      res.end();
      return;
    }
    const text = scrubSecret(await upRes.text(), authKey);
    res.end(text);
  }

  async function handlePaidProxy(
    req,
    res,
    { urlPath, priceUsdg6, description, upstreamUrls = [], authKey, dynamicChatPricing = false }
  ) {
    const resourceUrl = buildResourceUrl(req, urlPath);
    let rawBody;
    try {
      rawBody = await readRawBody(req, maxBodyBytes);
    } catch (err) {
      if (err?.statusCode === 413) {
        return sendJson(res, 413, { error: "PAYLOAD_TOO_LARGE", maxBodyBytes }, { Connection: "close" });
      }
      return sendJson(res, 400, { error: "BODY_READ_FAILED" });
    }

    let reqJson = {};
    try {
      reqJson = JSON.parse(rawBody || "{}");
    } catch {
      reqJson = {};
    }

    const effectivePriceUsdg6 = dynamicChatPricing
      ? computeDynamicChatPriceUsdg6({
          floorPriceUsdg6: priceUsdg6,
          rawBody,
          maxCompletionTokens,
        })
      : String(priceUsdg6);

    const paymentHeader = req.headers["payment-signature"] || req.headers["x-payment"];
    const paymentProof = decodePaymentHeader(paymentHeader);

    if (!paymentProof) {
      const challengeRes = merchant.createPaymentRequired({
        resourceUrl,
        priceUsdg6: effectivePriceUsdg6,
        description,
      });
      return sendJson(
        res,
        402,
        { error: "PAYMENT_REQUIRED", x402Version: 2, challenge: challengeRes.challenge },
        challengeRes.headers
      );
    }

    let settlement;
    try {
      settlement = await verifyAndSettle(resourceUrl, effectivePriceUsdg6, paymentProof);
    } catch (err) {
      const challengeRes = merchant.createPaymentRequired({
        resourceUrl,
        priceUsdg6: effectivePriceUsdg6,
        description,
      });
      return sendJson(
        res,
        402,
        {
          error: scrubSecret(String(err?.message || err), upstreamLlmApiKey),
          x402Version: 2,
          challenge: challengeRes.challenge,
        },
        challengeRes.headers
      );
    }

    const urls = upstreamUrls.filter(Boolean);
    if (urls.length === 0) {
      return sendJson(
        res,
        502,
        { error: "UPSTREAM_NOT_CONFIGURED", endpoint: urlPath },
        settlement.headers
      );
    }

    const headers = { "content-type": "application/json" };
    if (authKey) {
      headers.authorization = `Bearer ${authKey}`;
    }

    try {
      const upRes = await fetchWithFailover(urls, {
        method: "POST",
        headers,
        body: rawBody,
      });
      const upContentType = String(upRes.headers.get("content-type") || "");
      const wantsStream = reqJson.stream === true || upContentType.includes("text/event-stream");
      if (wantsStream) {
        await streamUpstreamResponse(upRes, res, settlement.headers, upstreamLlmApiKey);
        return;
      }
      const upText = await upRes.text();
      const safeText = scrubSecret(upText, upstreamLlmApiKey);
      res.writeHead(upRes.status, {
        "Content-Type": upContentType || "application/json; charset=utf-8",
        "Access-Control-Allow-Origin": "*",
        ...settlement.headers,
      });
      res.end(safeText);
    } catch (err) {
      return sendJson(
        res,
        502,
        {
          error: "UPSTREAM_REQUEST_FAILED",
          message: scrubSecret(String(err?.message || err), upstreamLlmApiKey),
        },
        settlement.headers
      );
    }
  }

  const server = http.createServer(async (req, res) => {
    const urlPath = (req.url || "/").split("?")[0];

    if (req.method === "OPTIONS") {
      res.writeHead(204, {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type, PAYMENT-SIGNATURE, X-PAYMENT",
      });
      res.end();
      return;
    }

    if (req.method === "GET" && urlPath === "/healthz") {
      return sendJson(res, 200, {
        ok: true,
        chainId: Number(chainId),
        asset: "USDG",
        feeBps: 300,
      });
    }

    if (req.method === "GET" && urlPath === "/.well-known/x402-compute.json") {
      return sendJson(res, 200, {
        x402Version: 2,
        payTo: merchantPayTo,
        treasury: osTreasuryAddress,
        chainId: Number(chainId),
        asset: assetAddress,
        feeBps: 300,
        settlementMode,
        sandbox: "quickjs_wasm_env_stripped_subprocess",
        maxBodyBytes,
        maxCompletionTokens,
        endpoints: ["/v1/chat/completions", "/v1/rpc", "/v1/compute/jobs"],
        pricesUsdg6,
        supportedModels,
      });
    }

    if (req.method === "POST" && urlPath === "/v1/chat/completions") {
      return handlePaidProxy(req, res, {
        urlPath,
        priceUsdg6: priceChatUsdg6,
        description: "x402 v2 LLM chat completions (97/3 USDG split on Chain 4663)",
        upstreamUrls: [upstreamLlmUrl, ...fallbackUrls],
        authKey: upstreamLlmApiKey,
        dynamicChatPricing: true,
      });
    }

    if (req.method === "POST" && urlPath === "/v1/rpc") {
      return handlePaidProxy(req, res, {
        urlPath,
        priceUsdg6: priceRpcUsdg6,
        description: "x402 v2 Robinhood Chain 4663 JSON-RPC proxy (97/3 USDG split)",
        upstreamUrls: [upstreamRpcUrl],
        authKey: "",
      });
    }

    if (req.method === "POST" && urlPath === "/v1/compute/jobs") {
      if (upstreamComputeUrl) {
        return handlePaidProxy(req, res, {
          urlPath,
          priceUsdg6: priceComputeJobUsdg6,
          description: "x402 v2 sandboxed compute job (97/3 USDG split on Chain 4663)",
          upstreamUrls: [upstreamComputeUrl],
          authKey: upstreamLlmApiKey,
        });
      }
      let rawBody;
      try {
        rawBody = await readRawBody(req, maxBodyBytes);
      } catch (err) {
        if (err?.statusCode === 413) {
          return sendJson(res, 413, { error: "PAYLOAD_TOO_LARGE", maxBodyBytes });
        }
        return sendJson(res, 400, { error: "BODY_READ_FAILED" });
      }
      const resourceUrl = buildResourceUrl(req, urlPath);
      const paymentHeader = req.headers["payment-signature"] || req.headers["x-payment"];
      const paymentProof = decodePaymentHeader(paymentHeader);
      if (!paymentProof) {
        const challengeRes = merchant.createPaymentRequired({
          resourceUrl,
          priceUsdg6: priceComputeJobUsdg6,
          description: "x402 v2 sandboxed compute job (97/3 USDG split on Chain 4663)",
        });
        return sendJson(
          res,
          402,
          { error: "PAYMENT_REQUIRED", x402Version: 2, challenge: challengeRes.challenge },
          challengeRes.headers
        );
      }
      let settlement;
      try {
        settlement = await verifyAndSettle(resourceUrl, priceComputeJobUsdg6, paymentProof);
      } catch (err) {
        const challengeRes = merchant.createPaymentRequired({
          resourceUrl,
          priceUsdg6: priceComputeJobUsdg6,
          description: "x402 v2 sandboxed compute job (97/3 USDG split on Chain 4663)",
        });
        return sendJson(
          res,
          402,
          {
            error: scrubSecret(String(err?.message || err), upstreamLlmApiKey),
            x402Version: 2,
            challenge: challengeRes.challenge,
          },
          challengeRes.headers
        );
      }
      try {
        const out = await runSandboxedComputeJob(rawBody);
        return sendJson(res, 200, out, settlement.headers);
      } catch (err) {
        return sendJson(
          res,
          400,
          {
            error: "COMPUTE_JOB_FAILED",
            message: scrubSecret(String(err?.message || err), upstreamLlmApiKey),
          },
          settlement.headers
        );
      }
    }

    return sendJson(res, 404, { error: "NOT_FOUND", path: urlPath });
  });

  return { server, merchant, pricesUsdg6 };
}
