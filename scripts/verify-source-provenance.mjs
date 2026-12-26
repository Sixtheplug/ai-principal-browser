#!/usr/bin/env node
import { fetchOfficialSourceProvenance, evaluateProvenanceTradeGuard } from "../src/browser/provenance-pipeline.mjs";

const args = process.argv.slice(2);
const urlArg = args.find((a) => a.startsWith("--url="))?.slice("--url=".length) || "";
const symbolArg = args.find((a) => a.startsWith("--symbol="))?.slice("--symbol=".length) || "";
const slippageArg = args.find((a) => a.startsWith("--slippage-bps="))?.slice("--slippage-bps=".length) || "10";

if (!urlArg) {
  console.error("Usage: node scripts/verify-source-provenance.mjs --url=<https://official-source> [--symbol=NVDA] [--slippage-bps=10]");
  process.exit(1);
}

const prov = await fetchOfficialSourceProvenance(urlArg);
const result = symbolArg
  ? { provenance: prov, tradeGuard: evaluateProvenanceTradeGuard({ provenance: prov, symbol: symbolArg, slippageBps: Number(slippageArg) }) }
  : { provenance: prov };

console.log(JSON.stringify(result, null, 2));
if (!prov.ok || (result.tradeGuard && !result.tradeGuard.ok)) process.exit(1);
