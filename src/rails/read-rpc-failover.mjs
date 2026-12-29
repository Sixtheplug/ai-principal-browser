import { resolveOmniboxUri } from "../browser/omnibox.mjs";

const EXPECTED_CHAIN_ID_HEX = "0x1237";
const DEFAULT_CANONICAL_RPC = "https://rpc.mainnet.chain.robinhood.com";

export function parseRpcEndpoints(primaryOrList, envUrls = process.env.ROBINHOOD_SECONDARY_RPC_URLS) {
  const list = [];
  if (Array.isArray(primaryOrList)) {
    list.push(...primaryOrList);
  } else if (typeof primaryOrList === "string" && primaryOrList.trim()) {
    list.push(primaryOrList.trim());
  }
  if (envUrls && typeof envUrls === "string") {
    for (const u of envUrls.split(",")) {
      if (u.trim()) list.push(u.trim());
    }
  }
  if (list.length === 0) list.push(DEFAULT_CANONICAL_RPC);
  return [...new Set(list.map((u) => String(u).trim()).filter(Boolean))];
}

export function createReadRpcFailover({
  rpcEndpoints,
  fetchFn = fetch,
  skipSsrfCheck = false,
  maxBlockLag = 128,
  timeoutMs = 5000,
} = {}) {
  const endpoints = parseRpcEndpoints(rpcEndpoints);
  let bestObservedTip = 0n;

  async function postJson(endpoint, body) {
    if (!skipSsrfCheck) {
      await resolveOmniboxUri(endpoint, { skipDnsCheck: fetchFn !== fetch });
    }
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    try {
      const res = await fetchFn(endpoint, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
        signal: ctrl.signal,
      });
      if (!res.ok) throw new Error(`RPC_HTTP_${res.status}`);
      const json = await res.json();
      if (json.error) throw new Error(`RPC_ERROR:${json.error.message || "unknown"}`);
      return json.result;
    } finally {
      clearTimeout(timer);
    }
  }

  async function probeEndpoint(endpoint) {
    const chainIdHex = await postJson(endpoint, { jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] });
    if (String(chainIdHex || "").toLowerCase() !== EXPECTED_CHAIN_ID_HEX) {
      throw new Error(`RPC_WRONG_CHAIN_ID:${chainIdHex}`);
    }
    const blockHex = await postJson(endpoint, { jsonrpc: "2.0", id: 2, method: "eth_blockNumber", params: [] });
    if (!/^0x[0-9a-fA-F]+$/.test(String(blockHex || ""))) {
      throw new Error(`RPC_INVALID_BLOCK_NUMBER:${blockHex}`);
    }
    const tip = BigInt(blockHex);
    if (tip > bestObservedTip) bestObservedTip = tip;
    if (bestObservedTip > 0n && bestObservedTip - tip > BigInt(maxBlockLag)) {
      throw new Error(`RPC_BLOCK_LAG_EXCEEDED:tip=${tip},best=${bestObservedTip}`);
    }
    return { endpoint, chainIdHex, blockNumber: tip };
  }

  async function call(method, params = [], id = 1) {
    const errors = [];
    for (const endpoint of endpoints) {
      try {
        await probeEndpoint(endpoint);
        return await postJson(endpoint, { jsonrpc: "2.0", id, method, params });
      } catch (err) {
        errors.push({ endpoint, error: err?.message || String(err) });
      }
    }
    const err = new Error(`RPC_ALL_ENDPOINTS_FAILED: ${errors.map((e) => `${e.endpoint}(${e.error})`).join("; ")}`);
    err.code = "RPC_ALL_ENDPOINTS_FAILED";
    err.details = errors;
    throw err;
  }

  return {
    endpoints,
    call,
    probeEndpoint,
    getBestObservedTip: () => bestObservedTip,
  };
}
