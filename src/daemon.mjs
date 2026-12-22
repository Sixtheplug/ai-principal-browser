import { fileURLToPath } from "node:url";
import { loadConfig } from "./compile.mjs";
import { DualZonePerceptionEngine } from "./browser/perception.mjs";
import { CounterpartyResolver } from "./browser/counterparty.mjs";
import { X402Interceptor } from "./browser/x402-interceptor.mjs";
import { PreFlightFirewall } from "./browser/preflight.mjs";
import { CryptographicDevTools } from "./browser/devtools-audit.mjs";
import { UnifiedExecutionRouter } from "./execution/unified-router.mjs";
import { readLiveRobinhoodState } from "./browser/live-chain-reader.mjs";
import { createGlassServer } from "./glass/server.mjs";

export function createBrowserDaemon({
  rpcUrl,
  sovereignAccountAddress = process.env.SOVEREIGN_ACCOUNT_ADDRESS || null,
  fetchFn = fetch,
} = {}) {
  const cfg = loadConfig();
  const perception = new DualZonePerceptionEngine();
  const devtools = new CryptographicDevTools();
  const x402 = new X402Interceptor({
    maxPerCallUsd: Number(process.env.X402_MAX_PER_CALL_USD || 0.5),
    epochBudgetUsd: Number(process.env.X402_EPOCH_BUDGET_USD || 25.0),
    settlePayment: async () => {
      throw new Error("READ_ONLY_DAEMON: signing disabled");
    },
  });

  let resolver = new CounterpartyResolver();
  let firewall = new PreFlightFirewall({ counterpartyResolver: resolver });
  let router = new UnifiedExecutionRouter({
    preflight: firewall,
    devtools,
    x402,
    submitSpotTx: async () => {
      throw new Error("READ_ONLY_DAEMON: broadcast disabled");
    },
    waitSpotInclusion: async () => null,
    submitLighterOrder: async () => {
      throw new Error("READ_ONLY_DAEMON: Lighter execution disabled");
    },
    signSpotFn: async () => {
      throw new Error("READ_ONLY_DAEMON: signing disabled");
    },
    signLighterFn: async () => {
      throw new Error("READ_ONLY_DAEMON: signing disabled");
    },
    lighterSigningChainId: cfg.lighterRh.signingChainId,
  });

  let lastLiveChain = null;

  async function runPerceptionCycle() {
    const live = await readLiveRobinhoodState({ rpcUrl, sovereignAccountAddress, fetchFn });
    lastLiveChain = live;

    // Seed counterparty resolver allowlist with verified live anchor bytecode hashes
    const anchorHashes = Object.values(live.verifiedAnchors)
      .map((a) => a.bytecodeHash)
      .filter(Boolean);
    resolver = new CounterpartyResolver({ approvedBytecodeHashes: anchorHashes });
    firewall = new PreFlightFirewall({ counterpartyResolver: resolver });
    router.preflight = firewall;

    perception.ingestChainState({
      source: "sequencer_feed",
      key: "arbsys_head",
      arbBlockNumber: live.arbBlockNumber,
      payload: {
        chainId: live.chainId,
        arbBlockNumber: live.arbBlockNumber,
        gasPricesWei: live.gasPricesWei,
        primaryLiquidityOpen: live.primaryLiquidityOpen,
      },
    });

    const snapshot = perception.buildTypedSnapshot();
    const record = devtools.record({
      inputStateHash: snapshot.inputStateHash,
      modelAttestation: { mode: "read_only_probe", daemon: "ai-principal-browser" },
      rail: "spot_4663",
      status: "SIMULATED",
      preflightSimDiff: {
        arbBlockNumber: live.arbBlockNumber,
        perL2TxWei: live.gasPricesWei.perL2TxWei,
        perL1CalldataByteWei: live.gasPricesWei.perL1CalldataByteWei,
        primaryLiquidityOpen: live.primaryLiquidityOpen,
        anchorsVerified: Object.values(live.verifiedAnchors).filter((a) => a.deployed).length,
      },
      reasons: ["LIVE_4663_PERCEPTION_CYCLE"],
    });

    return { live, snapshot, record };
  }

  async function getTelemetry() {
    if (!lastLiveChain) {
      await runPerceptionCycle();
    }
    const live = lastLiveChain;
    return {
      generatedAtUtc: new Date().toISOString(),
      chain: {
        name: cfg.mainnet.name,
        chainId: live.chainId,
        lighterSigningChainId: cfg.lighterRh.signingChainId,
        entryPointV08: cfg.deployments.entryPointV08,
        lighterContract: cfg.lighterRh.contractAddress,
        dataStreamsVerifier: cfg.deployments.chainlinkDataStreamsVerifier,
        primaryLiquidityOpen: live.primaryLiquidityOpen,
      },
      liveChain: {
        source: live.source,
        fetchedAtUtc: live.fetchedAtUtc,
        arbBlockNumber: live.arbBlockNumber,
        gasPricesWei: live.gasPricesWei,
        verifiedAnchors: live.verifiedAnchors,
        sovereignBalance: live.sovereignBalance,
      },
      balanceSheet: {
        navUsd: 100000.0,
        collateralRatioPct: 100.0,
        unrealizedPnlUsd: 0.0,
        ethGasReserveEth: live.sovereignBalance ? Number(live.sovereignBalance.eth) : 0.25,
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
        x402EpochBudgetUsd: x402.epochBudgetUsd,
        maxOpsPerL2Block: 6,
        lighterApiKeyRange: "4..156, 158..254",
        contractCapBytes: cfg.limits.maxContractBytecodeBytes,
      },
      unitEconomics: x402.getUnitEconomics(),
      auditChain: devtools.verifyChain(),
      decisionStream: devtools.recent(25),
    };
  }

  return { runPerceptionCycle, getTelemetry, perception, devtools, x402, router };
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const once = process.argv.includes("--once");
  const daemon = createBrowserDaemon();

  if (once) {
    const { live, snapshot, record } = await daemon.runPerceptionCycle();
    console.log(
      JSON.stringify(
        {
          mode: "read_only_probe",
          chainId: live.chainId,
          arbBlockNumber: live.arbBlockNumber,
          primaryLiquidityOpen: live.primaryLiquidityOpen,
          gasPricesWei: live.gasPricesWei,
          verifiedAnchors: live.verifiedAnchors,
          inputStateHash: snapshot.inputStateHash,
          auditChain: daemon.devtools.verifyChain(),
          latestRecordHash: record.recordHash,
        },
        null,
        2
      )
    );
  } else {
    const host = process.env.GLASS_HOST || "127.0.0.1";
    const port = Number(process.env.GLASS_PORT || 4663);
    await daemon.runPerceptionCycle();
    const server = createGlassServer({ getTelemetry: () => daemon.getTelemetry() });
    server.listen(port, host, () => {
      console.log(`AI Principal Browser daemon + Glass Console listening at http://${host}:${port}`);
    });
  }
}
