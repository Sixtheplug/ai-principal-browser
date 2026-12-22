import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { CryptographicDevTools } from "../browser/devtools-audit.mjs";
import { isPrimaryLiquidityOpen } from "../browser/preflight.mjs";
import { loadConfig } from "../compile.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC_DIR = path.resolve(__dirname, "../../public");

const MIME = {
  ".html": "text/html; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".json": "application/json; charset=utf-8",
};

export function createDefaultTelemetryProvider() {
  const cfg = loadConfig();
  const devtools = new CryptographicDevTools();
  devtools.record({
    inputStateHash: "0x8a9c4e1b2f7d00112233445566778899aabbccddeeff00112233445566778899",
    modelAttestation: { model: "market-ssm-v1", mode: "read_only_snapshot" },
    rail: "spot_4663",
    status: "SIMULATED",
    preflightSimDiff: { effectiveNavUsd: 100000, drawdownBps: 0, oraclePaused: false },
    reasons: ["GLASS_CONSOLE_BOOT"],
  });

  return () => ({
    generatedAtUtc: new Date().toISOString(),
    chain: {
      name: cfg.mainnet.name,
      chainId: cfg.mainnet.chainId,
      lighterSigningChainId: cfg.lighterRh.signingChainId,
      entryPointV08: cfg.deployments.entryPointV08,
      lighterContract: cfg.lighterRh.contractAddress,
      dataStreamsVerifier: cfg.deployments.chainlinkDataStreamsVerifier,
      primaryLiquidityOpen: isPrimaryLiquidityOpen(new Date()),
    },
    balanceSheet: {
      navUsd: 100000.0,
      collateralRatioPct: 100.0,
      unrealizedPnlUsd: 0.0,
      ethGasReserveEth: 0.25,
      stablecoinReserveUsd: 65000.0,
      lighterMarginUsdg: 20000.0,
      stockPositions: [
        { symbol: "NVDA", tokenBalance: 20, underlyingPriceUsd: 140.0, uiMultiplier: 1.0, oraclePaused: false },
        { symbol: "QQQ", tokenBalance: 24, underlyingPriceUsd: 508.33, uiMultiplier: 1.0, oraclePaused: false },
      ],
    },
    invariants: {
      maxDailyDrawdownBps: 300,
      maxSingleAssetBps: 2000,
      offWindowMaxNotionalBps: 500,
      maxSlippageBps: 50,
      offWindowMaxSlippageBps: 20,
      x402EpochBudgetUsd: 25.0,
      maxOpsPerL2Block: 6,
      lighterApiKeyRange: "4..156, 158..254",
      contractCapBytes: cfg.limits.maxContractBytecodeBytes,
    },
    unitEconomics: {
      epochBudgetUsd: 25.0,
      epochSpentUsd: 0.0,
      totalBurnUsd: 0.0,
      realizedAlphaUsd: 0.0,
      netAfterBurnUsd: 0.0,
      burnByCategory: { data_feed: 0, inference: 0, sub_agent: 0 },
    },
    liveChain: null,
    auditChain: devtools.verifyChain(),
    decisionStream: devtools.recent(25),
  });
}

export function createGlassServer({ getTelemetry = createDefaultTelemetryProvider() } = {}) {
  return http.createServer(async (req, res) => {
    const urlPath = (req.url || "/").split("?")[0];

    if (urlPath === "/healthz") {
      res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
      res.end(JSON.stringify({ status: "ok", service: "ai-principal-browser-glass" }));
      return;
    }

    if (urlPath === "/api/telemetry") {
      try {
        const payload = await getTelemetry();
        res.writeHead(200, {
          "Content-Type": "application/json; charset=utf-8",
          "Cache-Control": "no-store",
        });
        res.end(JSON.stringify(payload));
      } catch (err) {
        res.writeHead(502, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: String(err?.message || err) }));
      }
      return;
    }

    const rel = urlPath === "/" ? "index.html" : urlPath.replace(/^\/+/, "");
    const resolved = path.resolve(PUBLIC_DIR, rel);
    if (!resolved.startsWith(PUBLIC_DIR) || !fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
      res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Not Found");
      return;
    }

    const ext = path.extname(resolved);
    res.writeHead(200, { "Content-Type": MIME[ext] || "application/octet-stream" });
    fs.createReadStream(resolved).pipe(res);
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const host = process.env.GLASS_HOST || "127.0.0.1";
  const port = Number(process.env.GLASS_PORT || 4663);
  const server = createGlassServer();
  server.listen(port, host, () => {
    console.log(`AI Principal Browser Glass Console listening at http://${host}:${port}`);
  });
}
