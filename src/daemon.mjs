import { fork } from "node:child_process";
import path from "node:path";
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
import { PrincipalLedger, SequencerInclusionWatchdog } from "./state/ledger.mjs";
import { PrincipalMerchantRail, CANONICAL_OS_TREASURY_4663, CANONICAL_USDG_4663 } from "./rails/x402-merchant.mjs";
import { ExtensionRegistry } from "./rails/extension-sdk.mjs";
import { AutonomousCanaryController } from "./evolution/extension-loop.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TRYBOT_WORKER_PATH = path.join(__dirname, "evolution", "trybot-worker.mjs");
const SECRET_ENV_PATTERN = /(KEY|SECRET|TOKEN|SIGNER|SCHNORR|MNEMONIC|SEED|PASSWORD|CREDENTIAL|AUTH)/i;
const DEFAULT_MERCHANT_PRINCIPAL = "0xdaE8D306bcc2586a8735ab5577E972Dc4AfcbAa7";

export function buildStrippedWorkerEnv(sourceEnv = process.env) {
  const clean = {};
  for (const [k, v] of Object.entries(sourceEnv)) {
    if (!SECRET_ENV_PATTERN.test(k) && v !== undefined) {
      clean[k] = v;
    }
  }
  return clean;
}

export function createBrowserDaemon({
  rpcUrl,
  sovereignAccountAddress = process.env.SOVEREIGN_ACCOUNT_ADDRESS || null,
  merchantPrincipalAddress = null,
  merchantBaseOrigin = null,
  ledgerDbPath = process.env.PRINCIPAL_LEDGER_DB || ":memory:",
  watchdogStallTimeoutMs = Number(process.env.WATCHDOG_STALL_TIMEOUT_MS || 15_000),
  watchdogIntervalMs = 0,
  canaryConfig = {},
  fetchFn = fetch,
} = {}) {
  const cfg = loadConfig();
  const perception = new DualZonePerceptionEngine();
  const devtools = new CryptographicDevTools();
  const ledger = new PrincipalLedger({ dbPath: ledgerDbPath, chainId: cfg.mainnet.chainId });
  const watchdog = new SequencerInclusionWatchdog({
    ledger,
    stallTimeoutMs: watchdogStallTimeoutMs,
  });
  const merchant = new PrincipalMerchantRail({
    principalAddress: merchantPrincipalAddress || sovereignAccountAddress || DEFAULT_MERCHANT_PRINCIPAL,
    osTreasuryAddress: CANONICAL_OS_TREASURY_4663,
    assetAddress: CANONICAL_USDG_4663,
    chainId: cfg.mainnet.chainId,
    baseResourceOrigin: merchantBaseOrigin,
  });
  const extensions = new ExtensionRegistry();
  const canary = new AutonomousCanaryController(canaryConfig);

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
  let trybotWorker = null;
  let ipcSeq = 0;
  const pendingIpc = new Map();
  let watchdogTimer = null;

  function ensureTrybotWorker() {
    if (trybotWorker && !trybotWorker.killed) return trybotWorker;
    const worker = fork(TRYBOT_WORKER_PATH, [], {
      env: buildStrippedWorkerEnv(process.env),
      stdio: ["ignore", "ignore", "inherit", "ipc"],
    });
    worker.on("message", (msg) => {
      if (!msg || msg.id === undefined) return;
      const waiter = pendingIpc.get(msg.id);
      if (waiter) {
        pendingIpc.delete(msg.id);
        waiter.resolve(msg);
      }
    });
    worker.on("exit", () => {
      for (const [, waiter] of pendingIpc) {
        waiter.reject(new Error("TRYBOT_WORKER_EXITED"));
      }
      pendingIpc.clear();
      if (trybotWorker === worker) trybotWorker = null;
    });
    trybotWorker = worker;
    return worker;
  }

  function callTrybotWorker(payload, timeoutMs = 3_000) {
    const worker = ensureTrybotWorker();
    const id = ++ipcSeq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingIpc.delete(id);
        reject(new Error("TRYBOT_WORKER_TIMEOUT"));
      }, timeoutMs);
      pendingIpc.set(id, {
        resolve: (val) => {
          clearTimeout(timer);
          resolve(val);
        },
        reject: (err) => {
          clearTimeout(timer);
          reject(err);
        },
      });
      worker.send({ ...payload, id });
    });
  }

  function startWatchdog(intervalMs = 5_000) {
    if (watchdogTimer) return watchdogTimer;
    watchdogTimer = setInterval(() => {
      const stalled = watchdog.scan();
      for (const item of stalled) {
        devtools.record({
          inputStateHash: "0x0",
          modelAttestation: { mode: "watchdog", reason: item.record.reason },
          rail: "spot_4663",
          status: "REJECTED",
          preflightSimDiff: {
            stalledNonce: item.record.nonce,
            replacementMaxFeePerGas: item.replacement.maxFeePerGas,
          },
          reasons: ["WATCHDOG_SELF_CANCEL_QUEUED"],
          settledTxHash: item.record.tx_hash,
        });
      }
    }, intervalMs);
    watchdogTimer.unref?.();
    return watchdogTimer;
  }

  function stopWatchdog() {
    if (watchdogTimer) {
      clearInterval(watchdogTimer);
      watchdogTimer = null;
    }
  }

  if (watchdogIntervalMs > 0) {
    startWatchdog(watchdogIntervalMs);
  }

  /**
   * Reserves a monotonic nonce in SQLite WAL before any outbound L2 dispatch
   * and transitions the journal entry to BROADCAST once submitted.
   */
  async function dispatchSpotTx({
    idempotencyKey,
    account,
    target,
    maxFeeWei = "30000000",
    arbBlockSubmitted = null,
    nowMs = Date.now(),
    submitFn,
  }) {
    const reservation = ledger.reserveNonce({ idempotencyKey, account, target, maxFeeWei, nowMs });
    if (reservation.reused) {
      return { reused: true, record: reservation.record };
    }
    if (typeof submitFn !== "function") {
      throw new Error("READ_ONLY_DAEMON: broadcast disabled");
    }
    const txHash = await submitFn(reservation.record);
    const updated = ledger.markBroadcast(idempotencyKey, { txHash, arbBlockSubmitted, nowMs });
    devtools.record({
      inputStateHash: "0x0",
      modelAttestation: { mode: "ledger_dispatch", idempotencyKey },
      rail: "spot_4663",
      status: "SIMULATED",
      preflightSimDiff: { nonce: updated.nonce, target: updated.target, maxFeeWei: updated.max_fee_wei },
      reasons: ["NONCE_RESERVED_AND_BROADCAST"],
      settledTxHash: txHash,
    });
    return { reused: false, record: updated };
  }

  function registerExtension(manifest, handler) {
    return extensions.register(manifest, handler);
  }

  async function submitExtensionCandidate({ id, version, capabilities, source, fixtures = [] }) {
    extensions.validateManifest({ id, version, capabilities });
    const resp = await callTrybotWorker({ type: "replay", source, fixtures });
    if (!resp.ok || !resp.result?.ok) {
      return { ok: false, stage: resp.result?.stage || "WORKER_ERROR", violations: resp.result?.violations || [resp.error || "UNKNOWN"] };
    }
    const state = canary.registerCandidate(id, resp.result.codeHash);
    return { ok: true, stage: "PASSED", codeHash: resp.result.codeHash, canaryState: state };
  }

  async function auditTrybotEnv() {
    return callTrybotWorker({ type: "env_audit" });
  }

  function createMerchantChallenge(params) {
    return merchant.createPaymentRequired(params);
  }

  function settleMerchantPayment(params) {
    return merchant.verifyAndRecordSettlement(params);
  }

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
      runtime: {
        pendingLedgerTxs: ledger.listPending().length,
        registeredExtensions: extensions.list().length,
        merchantGrossUsdg6: merchant.totalGrossUnits.toString(),
        merchantTreasuryFeeUsdg6: merchant.totalTreasuryFeeUnits.toString(),
        trybotIsolated: true,
      },
      unitEconomics: x402.getUnitEconomics(),
      auditChain: devtools.verifyChain(),
      decisionStream: devtools.recent(25),
    };
  }

  function shutdown() {
    stopWatchdog();
    if (trybotWorker && !trybotWorker.killed) {
      trybotWorker.kill("SIGTERM");
      trybotWorker = null;
    }
    try {
      ledger.close();
    } catch {
      // already closed
    }
  }

  return {
    runPerceptionCycle,
    getTelemetry,
    dispatchSpotTx,
    startWatchdog,
    stopWatchdog,
    registerExtension,
    submitExtensionCandidate,
    auditTrybotEnv,
    createMerchantChallenge,
    settleMerchantPayment,
    shutdown,
    perception,
    devtools,
    x402,
    router,
    ledger,
    watchdog,
    merchant,
    extensions,
    canary,
  };
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const once = process.argv.includes("--once");
  const daemon = createBrowserDaemon({ watchdogIntervalMs: once ? 0 : 5_000 });

  const onSignal = () => {
    daemon.shutdown();
    process.exit(0);
  };
  process.on("SIGINT", onSignal);
  process.on("SIGTERM", onSignal);

  if (once) {
    try {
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
    } finally {
      daemon.shutdown();
    }
  } else {
    const host = process.env.GLASS_HOST || "127.0.0.1";
    const port = Number(process.env.GLASS_PORT || 4663);
    await daemon.runPerceptionCycle();
    const server = createGlassServer({ getTelemetry: () => daemon.getTelemetry() });
    server.listen(port, host, () => {
      console.log(`Principal Web daemon + Glass Console listening at http://${host}:${port}`);
    });
  }
}
