import { createComputeGatewayServer } from "../src/rails/x402-compute-gateway.mjs";

const port = Number(process.env.GATEWAY_PORT || 8402);
const host = process.env.GATEWAY_HOST || "127.0.0.1";
const merchantPayTo = process.env.MERCHANT_PAY_TO;

if (!merchantPayTo) {
  throw new Error("MERCHANT_PAY_TO is required (provider 0x address on Chain 4663)");
}

const { server } = createComputeGatewayServer({
  merchantPayTo,
  bindHost: host,
  upstreamLlmUrl: process.env.UPSTREAM_LLM_URL || "",
  upstreamLlmApiKey: process.env.UPSTREAM_LLM_API_KEY || "",
  upstreamRpcUrl: process.env.UPSTREAM_RPC_URL || "https://rpc.mainnet.chain.robinhood.com",
  priceChatUsdg6: process.env.PRICE_CHAT_USDG6 || "10000",
  priceRpcUsdg6: process.env.PRICE_RPC_USDG6 || "1000",
  settlementMode: process.env.SETTLEMENT_MODE || "onchain-4663",
});

server.listen(port, host, () => {
  console.log(`x402 v2 Compute Gateway listening at http://${host}:${port}`);
});
