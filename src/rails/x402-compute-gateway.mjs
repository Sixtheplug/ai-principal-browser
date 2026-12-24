import http from "node:http";
import {
  PrincipalMerchantRail,
  CANONICAL_OS_TREASURY_4663,
  CANONICAL_USDG_4663,
  computeCeilMaintenanceFee,
} from "./x402-merchant.mjs";
import { DEFAULT_REPLAY_DB_PATH } from "./x402-replay-store.mjs";
import { runInIsolatedSandbox } from "../security/isolated-sandbox.mjs";

const DEFAULT_CHAT_PRICE_USDG6 = "10000"; // $0.01
const DEFAULT_RPC_PRICE_USDG6 = "1000"; // $0.001
const DEFAULT_COMPUTE_JOB_PRICE_USDG6 = "20000"; // $0.02
const DEFAULT_CHAIN_ID = 4663;
const ERC20_TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

function readRawBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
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
  upstreamLlmApiKey = process.env.UPSTREAM_LLM_API_KEY || "",
  upstreamRpcUrl = process.env.UPSTREAM_RPC_URL || "https://rpc.mainnet.chain.robinhood.com",
  upstreamComputeUrl = process.env.UPSTREAM_COMPUTE_URL || "",
  priceChatUsdg6 = process.env.PRICE_CHAT_USDG6 || DEFAULT_CHAT_PRICE_USDG6,
  priceRpcUsdg6 = process.env.PRICE_RPC_USDG6 || DEFAULT_RPC_PRICE_USDG6,
  priceComputeJobUsdg6 = process.env.PRICE_COMPUTE_JOB_USDG6 || DEFAULT_COMPUTE_JOB_PRICE_USDG6,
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

  async function handlePaidProxy(req, res, { urlPath, priceUsdg6, description, upstreamUrl, authKey }) {
    const resourceUrl = buildResourceUrl(req, urlPath);
    const paymentHeader = req.headers["payment-signature"] || req.headers["x-payment"];
    const paymentProof = decodePaymentHeader(paymentHeader);

    if (!paymentProof) {
      const challengeRes = merchant.createPaymentRequired({
        resourceUrl,
        priceUsdg6,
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
      settlement = await verifyAndSettle(resourceUrl, priceUsdg6, paymentProof);
    } catch (err) {
      const challengeRes = merchant.createPaymentRequired({
        resourceUrl,
        priceUsdg6,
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

    if (!upstreamUrl) {
      return sendJson(
        res,
        502,
        { error: "UPSTREAM_NOT_CONFIGURED", endpoint: urlPath },
        settlement.headers
      );
    }

    const rawBody = await readRawBody(req);
    const headers = { "content-type": "application/json" };
    if (authKey) {
      headers.authorization = `Bearer ${authKey}`;
    }

    try {
      const upRes = await fetchFn(upstreamUrl, {
        method: "POST",
        headers,
        body: rawBody,
      });
      const upText = await upRes.text();
      const safeText = scrubSecret(upText, upstreamLlmApiKey);
      res.writeHead(upRes.status, {
        "Content-Type": upRes.headers.get("content-type") || "application/json; charset=utf-8",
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
        upstreamUrl: upstreamLlmUrl,
        authKey: upstreamLlmApiKey,
      });
    }

    if (req.method === "POST" && urlPath === "/v1/rpc") {
      return handlePaidProxy(req, res, {
        urlPath,
        priceUsdg6: priceRpcUsdg6,
        description: "x402 v2 Robinhood Chain 4663 JSON-RPC proxy (97/3 USDG split)",
        upstreamUrl: upstreamRpcUrl,
        authKey: "",
      });
    }

    if (req.method === "POST" && urlPath === "/v1/compute/jobs") {
      if (upstreamComputeUrl) {
        return handlePaidProxy(req, res, {
          urlPath,
          priceUsdg6: priceComputeJobUsdg6,
          description: "x402 v2 sandboxed compute job (97/3 USDG split on Chain 4663)",
          upstreamUrl: upstreamComputeUrl,
          authKey: upstreamLlmApiKey,
        });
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
      const rawBody = await readRawBody(req);
      try {
        const out = await runSandboxedComputeJob(rawBody);
        return sendJson(res, 200, out, settlement.headers);
      } catch (err) {
        return sendJson(
          res,
          400,
          {
            ok: false,
            error: "COMPUTE_JOB_FAILED",
            message: scrubSecret(String(err?.message || err), upstreamLlmApiKey),
          },
          settlement.headers
        );
      }
    }

    return sendJson(res, 404, { error: "NOT_FOUND" });
  });

  return { server, merchant };
}
