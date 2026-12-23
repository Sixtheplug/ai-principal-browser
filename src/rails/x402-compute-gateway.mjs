import http from "node:http";
import vm from "node:vm";
import {
  PrincipalMerchantRail,
  CANONICAL_OS_TREASURY_4663,
  CANONICAL_USDG_4663,
} from "./x402-merchant.mjs";

const DEFAULT_CHAT_PRICE_USDG6 = "10000"; // $0.01
const DEFAULT_RPC_PRICE_USDG6 = "1000"; // $0.001
const DEFAULT_COMPUTE_JOB_PRICE_USDG6 = "20000"; // $0.02
const DEFAULT_CHAIN_ID = 4663;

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

async function verifyOnchainReceipt4663({ rpcUrl, txHash, fetchFn }) {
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
  });

  const pricesUsdg6 = {
    "/v1/chat/completions": String(priceChatUsdg6),
    "/v1/rpc": String(priceRpcUsdg6),
    "/v1/compute/jobs": String(priceComputeJobUsdg6),
  };

  function runSandboxedComputeJob(rawBody) {
    const reqJson = JSON.parse(rawBody || "{}");
    const code = String(reqJson.code || "");
    if (!code) {
      throw new Error("MISSING_JOB_CODE");
    }
    const sandbox = Object.create(null);
    sandbox.input = reqJson.input ?? null;
    const context = vm.createContext(sandbox, {
      codeGeneration: { strings: false, wasm: false },
    });
    const script = new vm.Script(`"use strict"; (${code})(input)`, {
      filename: "compute-job.vm",
    });
    const result = script.runInContext(context, { timeout: 2000 });
    return { ok: true, mode: "local_vm_sandbox", result };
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
        {
          error: "PAYMENT_REQUIRED",
          x402Version: 2,
          challenge: challengeRes.challenge,
        },
        challengeRes.headers
      );
    }

    let settlement;
    try {
      const proofAmount = BigInt(paymentProof.amount || "0");
      if (proofAmount < BigInt(priceUsdg6)) {
        throw new Error("AMOUNT_BELOW_PRICE");
      }
      if (settlementMode === "onchain-4663") {
        await verifyOnchainReceipt4663({
          rpcUrl: upstreamRpcUrl,
          txHash: paymentProof.txHash,
          fetchFn,
        });
      }
      settlement = merchant.verifyAndRecordSettlement({ resourceUrl, paymentProof });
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
        if (BigInt(paymentProof.amount || "0") < BigInt(priceComputeJobUsdg6)) {
          throw new Error("AMOUNT_BELOW_PRICE");
        }
        if (settlementMode === "onchain-4663") {
          await verifyOnchainReceipt4663({
            rpcUrl: upstreamRpcUrl,
            txHash: paymentProof.txHash,
            fetchFn,
          });
        }
        settlement = merchant.verifyAndRecordSettlement({ resourceUrl, paymentProof });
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
        const out = runSandboxedComputeJob(rawBody);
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
