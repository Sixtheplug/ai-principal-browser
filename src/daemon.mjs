import crypto from "node:crypto";
import fs from "node:fs";
import { fork } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadConfig } from "./compile.mjs";
import { DualZonePerceptionEngine } from "./browser/perception.mjs";
import { CounterpartyResolver } from "./browser/counterparty.mjs";
import { X402Interceptor } from "./browser/x402-interceptor.mjs";
import { PreFlightFirewall } from "./browser/preflight.mjs";
import { CryptographicDevTools, DEFAULT_AUDIT_DB_PATH } from "./browser/devtools-audit.mjs";
import { UnifiedExecutionRouter } from "./execution/unified-router.mjs";
import {
  readLiveRobinhoodState,
  readPortfolioBalances,
  buildSyncPrincipalTelemetryCalldata,
  readGovernorTelemetryState,
} from "./browser/live-chain-reader.mjs";
import { createGlassServer } from "./glass/server.mjs";
import { PrincipalLedger, SequencerInclusionWatchdog } from "./state/ledger.mjs";
import {
  PrincipalMerchantRail,
  CANONICAL_OS_TREASURY_4663,
  CANONICAL_USDG_4663,
  DISALLOWED_MERCHANT_PRINCIPALS,
  normalizeValidMerchantPrincipal,
} from "./rails/x402-merchant.mjs";
export { DISALLOWED_MERCHANT_PRINCIPALS, normalizeValidMerchantPrincipal };
import {
  callX402Compute,
  callX402Service,
  discoverX402Providers,
  SERVICE_DIRECTORY_4663,
} from "./rails/x402-compute-client.mjs";
import { createSignedRfq, verifySignedRfq } from "./rails/x402-rfq.mjs";
import { ExtensionRegistry } from "./rails/extension-sdk.mjs";
import {
  AutonomousCanaryController,
  DEFAULT_CANARY_DB_PATH,
  signTrybotReceipt,
  buildBountySubmissionPayload,
} from "./evolution/extension-loop.mjs";
import { resolveOmniboxUri, assertSafeResolvedHost } from "./browser/omnibox.mjs";
import { evaluateCounterparty } from "./browser/safe-browsing.mjs";
import { OriginBudgetGuard } from "./rails/origin-budget.mjs";
import {
  LIVE_STATE_ANCHOR_4663,
  createEncryptedStateBundle,
  resurrectStateBundle,
  buildAnchorStateCalldata,
} from "./state/state-sync.mjs";
import { persistLocalSnapshot, decryptAndVerifySnapshot } from "./state/continuity-engine.mjs";
import { createReadRpcFailover, parseRpcEndpoints } from "./rails/read-rpc-failover.mjs";

const BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";
function toRfc4648Base32(buf) {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function restoreAndVerifySnapshot({
  snapshotDir = process.env.APB_SNAPSHOT_DIR || path.resolve(process.cwd(), ".apb-data", "snapshots"),
  cid = null,
  encryptedCid = null,
  agentId = null,
  stateRoot = null,
  encryptionKey,
  expectedStateRoot = null,
} = {}) {
  const baseDir = path.resolve(snapshotDir);
  let targetCid = cid;
  if (!targetCid) {
    const manifestPath = path.join(baseDir, "manifest.json");
    if (!fs.existsSync(manifestPath)) throw new Error("SNAPSHOT_MANIFEST_MISSING");
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    if (encryptedCid) {
      targetCid =
        manifest?.byCid?.[encryptedCid]?.cid ||
        manifest?.snapshots?.findLast?.((s) => s.encryptedCid === encryptedCid || s.cid === encryptedCid)?.cid ||
        null;
    } else if (agentId !== null && agentId !== undefined) {
      targetCid =
        manifest?.byAgent?.[String(agentId)]?.cid ||
        manifest?.snapshots?.findLast?.((s) => String(s.agentId) === String(agentId))?.cid ||
        null;
    } else if (stateRoot) {
      targetCid =
        manifest?.byStateRoot?.[stateRoot]?.cid ||
        manifest?.snapshots?.findLast?.((s) => s.stateRoot === stateRoot)?.cid ||
        null;
    } else {
      targetCid = manifest?.latest?.cid || manifest?.snapshots?.[manifest.snapshots.length - 1]?.cid;
    }
  }
  if (!targetCid) throw new Error("SNAPSHOT_CID_MISSING");
  const snapPath = path.resolve(baseDir, `${targetCid}.json`);
  if (!snapPath.startsWith(baseDir + path.sep) || !fs.existsSync(snapPath)) {
    throw new Error(`SNAPSHOT_NOT_FOUND:${targetCid}`);
  }
  const bundle = JSON.parse(fs.readFileSync(snapPath, "utf8"));
  return decryptAndVerifySnapshot({
    bundle,
    encryptionKey,
    expectedStateRoot: expectedStateRoot || bundle.stateRoot,
  });
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const TRYBOT_WORKER_PATH = path.join(__dirname, "evolution", "trybot-worker.mjs");
const SIGNER_WORKER_PATH = path.join(__dirname, "signer", "signer-worker.mjs");
const SECRET_ENV_PATTERN = /(KEY|SECRET|TOKEN|SIGNER|SCHNORR|MNEMONIC|SEED|PASSWORD|CREDENTIAL|AUTH)/i;
const DEFAULT_MERCHANT_PRINCIPAL = null;
const CANONICAL_PRINCIPAL_ACCOUNT_FACTORY_4663 = "0xc14Cf8d1d7daA9f7B4F7FfF02DbBd9F003B6EC31";
const PRINCIPAL_KERNEL_OF_SELECTOR = "0xd5a71b4c"; // principalKernelOf(uint256)
const BURN_ADDRESS_LOWER = `0x${"0".repeat(36)}dead`;
export function buildDisallowedAuditRootKernelTargets() {
  const disallowed = new Set([
    "0xe82eca02c18d836ddd59b65f6209ff1c01caa6ad", // v3.1.0 PrincipalRiskKernel shared template
    "0xe498f3b5c8f1598017dc154f6e212cc2ab161e39", // v3.1.1 sidecar PrincipalRiskKernel shared template
    "0x7128419b66fbb94c4cea7dc112c348dd160e765e", // v3.2.1 sidecar PrincipalRiskKernel shared template (ORDER-0055, retired ORDER-0088)
    "0x7e709eb68c3226cdda18d83b4853a11751f23032", // v3.0.0 revoked PrincipalRiskKernel template
    `0x${"0".repeat(40)}`, // zero address
    BURN_ADDRESS_LOWER, // burn address
  ]);
  const rootDir = path.resolve(__dirname, "..");
  for (const relPath of ["config/robinhood-4663.json", "deployments/robinhood-4663.json"]) {
    try {
      const fullPath = path.join(rootDir, relPath);
      if (!fs.existsSync(fullPath)) continue;
      const parsed = JSON.parse(fs.readFileSync(fullPath, "utf8"));
      if (parsed?.deployments?.principalRiskKernel) {
        disallowed.add(String(parsed.deployments.principalRiskKernel).toLowerCase());
      }
      if (parsed?.contracts && typeof parsed.contracts === "object") {
        for (const [name, entry] of Object.entries(parsed.contracts)) {
          if (/kernel/i.test(name) && entry?.address) {
            disallowed.add(String(entry.address).toLowerCase());
          }
        }
      }
      for (const rev of parsed?.revokedOrDeprecatedAddressesDoNotUse || []) {
        const addr = typeof rev === "string" ? rev : rev?.address;
        if (addr && /^0x[0-9a-fA-F]{40}$/.test(addr)) {
          disallowed.add(addr.toLowerCase());
        }
      }
    } catch {
      // Fail-safe: static baseline remains enforced even if optional manifest is unreadable
    }
  }
  return disallowed;
}

export const DISALLOWED_AUDIT_ROOT_KERNEL_TARGETS = buildDisallowedAuditRootKernelTargets();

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
  rpcEndpoints = null,
  executionMode = process.env.APB_EXECUTION_MODE || "read-only",
  agentId = process.env.PRINCIPAL_AGENT_ID ? Number(process.env.PRINCIPAL_AGENT_ID) : null,
  sovereignAccountAddress = process.env.SOVEREIGN_ACCOUNT_ADDRESS || null,
  merchantPrincipalAddress = null,
  merchantBaseOrigin = null,
  dataDir = process.env.APB_DATA_DIR || null,
  snapshotDir = process.env.APB_SNAPSHOT_DIR || null,
  backupSnapshotDir = process.env.APB_BACKUP_SNAPSHOT_DIR || null,
  ledgerDbPath = process.env.PRINCIPAL_LEDGER_DB || null,
  auditDbPath = process.env.PRINCIPAL_AUDIT_DB || DEFAULT_AUDIT_DB_PATH,
  canaryDbPath = process.env.PRINCIPAL_CANARY_DB || DEFAULT_CANARY_DB_PATH,
  watchdogStallTimeoutMs = Number(process.env.WATCHDOG_STALL_TIMEOUT_MS || 15_000),
  watchdogIntervalMs = 0,
  telemetryCacheTtlMs = 2_000,
  canaryConfig = {},
  signerWorkerEnv = null,
  fetchFn = fetch,
  skipRpcSsrfCheck = false,
  autoStartStateSync = true,
  stateSyncIntervalSec = 3600,
} = {}) {
  const mode = String(executionMode || "read-only").toLowerCase() === "live" ? "live" : "read-only";
  const cfg = loadConfig();
  const targetRpc = rpcUrl || process.env.ROBINHOOD_RPC_URL || cfg.mainnet.rpcUrl;
  const resolvedEndpoints = parseRpcEndpoints(rpcEndpoints || targetRpc);
  const readRpcFailover = createReadRpcFailover({
    rpcEndpoints: resolvedEndpoints,
    fetchFn,
    skipSsrfCheck: skipRpcSsrfCheck,
  });
  const resolvedDataDir = dataDir ? path.resolve(dataDir) : null;
  const resolvedSnapshotDir = snapshotDir
    ? path.resolve(snapshotDir)
    : resolvedDataDir
      ? path.join(resolvedDataDir, "snapshots")
      : path.resolve(process.cwd(), ".apb-data", "snapshots");
  const resolvedBackupSnapshotDir = backupSnapshotDir ? path.resolve(backupSnapshotDir) : null;
  const resolvedLedgerDbPath = ledgerDbPath || (resolvedDataDir ? path.join(resolvedDataDir, "ledger.sqlite") : ":memory:");
  if (resolvedLedgerDbPath !== ":memory:") {
    fs.mkdirSync(path.dirname(resolvedLedgerDbPath), { recursive: true });
  }
  const guardedRpcFetch = async (url, init) => {
    if (!skipRpcSsrfCheck) {
      const urlStr = typeof url === "string" ? url : url instanceof URL ? url.toString() : String(url?.url || "");
      await resolveOmniboxUri(urlStr, { skipDnsCheck: fetchFn !== fetch });
    }
    return fetchFn(url, init);
  };
  let isShutdown = false;
  const perception = new DualZonePerceptionEngine();
  const devtools = new CryptographicDevTools(auditDbPath);
  const ledger = new PrincipalLedger({ dbPath: resolvedLedgerDbPath, chainId: cfg.mainnet.chainId });
  const watchdog = new SequencerInclusionWatchdog({
    ledger,
    stallTimeoutMs: watchdogStallTimeoutMs,
  });
  const rawMerchantPrincipal = merchantPrincipalAddress || sovereignAccountAddress || DEFAULT_MERCHANT_PRINCIPAL;
  const configuredMerchantPrincipal = normalizeValidMerchantPrincipal(rawMerchantPrincipal);
  const merchant = configuredMerchantPrincipal
    ? new PrincipalMerchantRail({
        principalAddress: configuredMerchantPrincipal,
        osTreasuryAddress: CANONICAL_OS_TREASURY_4663,
        assetAddress: CANONICAL_USDG_4663,
        chainId: cfg.mainnet.chainId,
        baseResourceOrigin: merchantBaseOrigin,
      })
    : null;
  const extensions = new ExtensionRegistry();
  const canary = new AutonomousCanaryController({ canaryDbPath, ...canaryConfig });
  const originBudget = new OriginBudgetGuard();

  let lastLiveChain = null;
  let lastLiveChainAtMs = 0;
  let lastBalanceSheet = null;
  let lastBalanceSheetAtMs = 0;
  let trybotWorker = null;
  let signerWorker = null;
  let ipcSeq = 0;
  let signerSeq = 0;
  const pendingIpc = new Map();
  const pendingSigner = new Map();
  let watchdogTimer = null;

  function ensureSignerWorker() {
    if (mode !== "live") {
      throw new Error("READ_ONLY_DAEMON: signing disabled (set APB_EXECUTION_MODE=live)");
    }
    if (signerWorker && !signerWorker.killed) return signerWorker;
    const worker = fork(SIGNER_WORKER_PATH, [], {
      env: signerWorkerEnv
        ? { ...buildStrippedWorkerEnv(process.env), ...signerWorkerEnv }
        : buildStrippedWorkerEnv(process.env),
      stdio: ["ignore", "ignore", "inherit", "ipc"],
    });
    worker.on("message", (msg) => {
      if (!msg || msg.id === undefined) return;
      const waiter = pendingSigner.get(msg.id);
      if (waiter) {
        pendingSigner.delete(msg.id);
        waiter.resolve(msg);
      }
    });
    worker.on("exit", () => {
      for (const [, waiter] of pendingSigner) {
        waiter.reject(new Error("SIGNER_WORKER_EXITED"));
      }
      pendingSigner.clear();
      if (signerWorker === worker) signerWorker = null;
    });
    signerWorker = worker;
    return worker;
  }

  function callSignerWorker(payload, timeoutMs = 10_000) {
    if (mode !== "live") {
      return Promise.reject(new Error("READ_ONLY_DAEMON: signing disabled (set APB_EXECUTION_MODE=live)"));
    }
    const worker = ensureSignerWorker();
    const id = ++signerSeq;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        pendingSigner.delete(id);
        reject(new Error("SIGNER_WORKER_TIMEOUT"));
      }, timeoutMs);
      pendingSigner.set(id, {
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

  const x402 = new X402Interceptor({
    maxPerCallUsd: Number(process.env.X402_MAX_PER_CALL_USD || 0.5),
    epochBudgetUsd: Number(process.env.X402_EPOCH_BUDGET_USD || 25.0),
    settlePayment: async (payment) => {
      if (mode !== "live") {
        throw new Error("READ_ONLY_DAEMON: signing disabled");
      }
      const resp = await callSignerWorker({
        type: "sign_and_send",
        rpcUrl: targetRpc,
        tx: payment?.tx || payment,
      });
      if (!resp.ok) throw new Error(resp.error || "SIGNER_WORKER_ERROR");
      return resp.txHash;
    },
  });

  async function submitLighterOrder({
    intent = {},
    signature = null,
    signingChainId = cfg.lighterRh.signingChainId,
    lighterApiUrl = process.env.LIGHTER_API_URL || "https://api.rh.lighter.xyz",
    broadcast = true,
    preflightCheck = null,
  } = {}) {
    if (mode !== "live") {
      throw new Error("READ_ONLY_DAEMON: Lighter execution disabled");
    }
    if (typeof preflightCheck === "function") {
      await preflightCheck({ intent, signingChainId });
    }
    const quotaWeight = Number(intent.quotaWeight ?? 1);
    if (quotaWeight > 600) {
      throw new Error(`LIGHTER_QUOTA_EXCEEDED:${quotaWeight}>600`);
    }
    const resp = await callSignerWorker({
      type: "submit_lighter_order",
      lighterApiUrl,
      signingChainId,
      order: intent,
      signature,
      broadcast,
    });
    if (!resp.ok) {
      throw new Error(resp.error || "SIGNER_WORKER_ERROR");
    }
    devtools.record({
      inputStateHash: "0x0",
      modelAttestation: { mode: "live_signer_worker", venue: "lighter_rh", signingChainId },
      rail: "lighter_rh",
      status: "EXECUTED",
      preflightSimDiff: {
        apiKeyIndex: intent.apiKeyIndex,
        quotaWeight,
        submitted: resp.submitted,
      },
      reasons: [resp.submitted ? "LIGHTER_ORDER_SUBMITTED" : "LIGHTER_ORDER_SIGNED_OFFLINE"],
      settledTxHash: resp.orderId || null,
    });
    return resp;
  }

  async function pollSpotInclusion(txHash, timeoutMs = 12_000, intervalMs = 500) {
    if (!txHash || typeof txHash !== "string") return null;
    const deadline = Date.now() + Number(timeoutMs);
    while (Date.now() <= deadline) {
      try {
        const res = await fetchFn(targetRpc, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "eth_getTransactionReceipt",
            params: [txHash],
          }),
        });
        if (res.ok) {
          const body = await res.json();
          if (body?.result) {
            return { ...body.result, hash: body.result.transactionHash || txHash };
          }
        }
      } catch {
        // retry until timeout
      }
      if (Date.now() + intervalMs > deadline) break;
      await new Promise((resolve) => setTimeout(resolve, intervalMs));
    }
    return null;
  }

  let resolver = new CounterpartyResolver();
  let firewall = new PreFlightFirewall({ counterpartyResolver: resolver });
  let router = new UnifiedExecutionRouter({
    preflight: firewall,
    devtools,
    x402,
    submitSpotTx: async (tx) => {
      if (mode !== "live") {
        throw new Error("READ_ONLY_DAEMON: broadcast disabled");
      }
      const resp = await callSignerWorker({ type: "sign_and_send", rpcUrl: targetRpc, tx: tx?.intent || tx, broadcast: true });
      if (!resp.ok) throw new Error(resp.error || "SIGNER_WORKER_ERROR");
      return { hash: resp.txHash, ...resp };
    },
    waitSpotInclusion: (txHash, timeoutMs) => pollSpotInclusion(txHash, timeoutMs),
    submitLighterOrder: async (params) => submitLighterOrder(params),
    signSpotFn: async (tx) => {
      if (mode !== "live") {
        throw new Error("READ_ONLY_DAEMON: signing disabled");
      }
      const resp = await callSignerWorker({ type: "sign_and_send", rpcUrl: targetRpc, tx, broadcast: false });
      if (!resp.ok) throw new Error(resp.error || "SIGNER_WORKER_ERROR");
      return resp.signedTx;
    },
    signLighterFn: async (payload) => {
      if (mode !== "live") {
        throw new Error("READ_ONLY_DAEMON: signing disabled");
      }
      const resp = await callSignerWorker({
        type: "submit_lighter_order",
        signingChainId: Number(payload?.signingChainId ?? cfg.lighterRh.signingChainId),
        order: payload || {},
        broadcast: false,
      });
      if (!resp.ok) throw new Error(resp.error || "SIGNER_WORKER_ERROR");
      return resp.signature;
    },
    lighterSigningChainId: cfg.lighterRh.signingChainId,
  });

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
    data = "0x",
    value = "0",
    gasLimit = null,
    maxFeeWei = null,
    maxPriorityFeeWei = "0",
    arbBlockSubmitted = null,
    nowMs = Date.now(),
    preflightCheck = null,
    broadcast = true,
    submitFn,
  }) {
    if (typeof preflightCheck === "function") {
      await preflightCheck({ account, target, data, value, maxFeeWei });
    }
    const reservation = ledger.reserveNonce({ idempotencyKey, account, target, maxFeeWei: maxFeeWei ?? "0", nowMs });
    if (reservation.reused) {
      return { reused: true, record: reservation.record };
    }
    let txHash = null;
    if (typeof submitFn === "function") {
      txHash = await submitFn(reservation.record, { target, data, value, broadcast, gasLimit, maxFeeWei });
    } else if (mode === "live") {
      const txPayload = {
        to: target,
        data,
        value,
        nonce: reservation.record.nonce,
        maxPriorityFeePerGas: maxPriorityFeeWei,
        chainId: cfg.mainnet.chainId,
      };
      if (gasLimit !== null && gasLimit !== undefined) txPayload.gasLimit = gasLimit;
      if (maxFeeWei !== null && maxFeeWei !== undefined) txPayload.maxFeePerGas = maxFeeWei;
      const resp = await callSignerWorker({
        type: "sign_and_send",
        rpcUrl: targetRpc,
        broadcast,
        tx: txPayload,
      });
      if (!resp.ok) {
        throw new Error(resp.error || "SIGNER_WORKER_ERROR");
      }
      txHash = resp.txHash || resp.signedTx;
    } else {
      throw new Error("READ_ONLY_DAEMON: broadcast disabled");
    }
    const updated = ledger.markBroadcast(idempotencyKey, { txHash, arbBlockSubmitted, nowMs });
    devtools.record({
      inputStateHash: "0x0",
      modelAttestation: { mode: mode === "live" ? "live_signer_worker" : "ledger_dispatch", idempotencyKey },
      rail: "spot_4663",
      status: mode === "live" && broadcast ? "SIMULATED" : "SIMULATED",
      preflightSimDiff: { nonce: updated.nonce, target: updated.target, maxFeeWei: updated.max_fee_wei, txStatus: updated.status },
      reasons: [mode === "live" ? (broadcast ? "LIVE_NONCE_RESERVED_AND_BROADCAST" : "LIVE_NONCE_RESERVED_AND_SIGNED") : "NONCE_RESERVED_AND_BROADCAST"],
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
    return { ok: true, stage: "PASSED", codeHash: resp.result.codeHash, canaryState: state, results: resp.result.results };
  }

  async function auditTrybotEnv() {
    return callTrybotWorker({ type: "env_audit" });
  }

  function createMerchantChallenge(params) {
    if (!merchant || !normalizeValidMerchantPrincipal(merchant.principalAddress)) {
      throw new Error("MERCHANT_PRINCIPAL_NOT_CONFIGURED: set a valid non-zero merchantPrincipalAddress or sovereignAccountAddress before issuing x402 merchant challenges (#147/#164)");
    }
    return merchant.createPaymentRequired(params);
  }

  function settleMerchantPayment(params) {
    if (!merchant || !normalizeValidMerchantPrincipal(merchant.principalAddress)) {
      throw new Error("MERCHANT_PRINCIPAL_NOT_CONFIGURED: set a valid non-zero merchantPrincipalAddress or sovereignAccountAddress before settling x402 merchant payments (#147/#164)");
    }
    return merchant.verifyAndRecordSettlement(params);
  }

  async function runPerceptionCycle() {
    const live = await readLiveRobinhoodState({ rpcUrl: targetRpc, sovereignAccountAddress, fetchFn: guardedRpcFetch });
    lastLiveChain = live;
    lastLiveChainAtMs = Date.now();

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
      modelAttestation: { mode: mode === "live" ? "live_probe" : "read_only_probe", daemon: "ai-principal-browser" },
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

  async function getSignerStatus() {
    if (mode !== "live") {
      return { ok: true, mode: "read-only", configured: false, isolated: true, workerSpawned: false };
    }
    const resp = await callSignerWorker({ type: "status" });
    return { ...resp, isolated: true, workerSpawned: true };
  }

  async function syncPrincipalTelemetry({
    agentId: targetAgentId = agentId,
    navUsd18 = null,
    solvencyEpochs = 1,
    broadcast = true,
    idempotencyKey = null,
    submitFn = null,
  } = {}) {
    if (!targetAgentId || !Number.isInteger(Number(targetAgentId)) || Number(targetAgentId) < 1) {
      throw new Error(`INVALID_AGENT_ID:${targetAgentId}`);
    }
    let resolvedNav = navUsd18;
    if (resolvedNav === null || resolvedNav === undefined) {
      const sheet = lastBalanceSheet || (await readPortfolioBalances({ rpcUrl: targetRpc, sovereignAccountAddress, fetchFn: guardedRpcFetch }));
      resolvedNav = BigInt(Math.floor(Number(sheet.navUsd || 0) * 1e6)) * 10n ** 12n;
    }
    const unsignedTx = buildSyncPrincipalTelemetryCalldata({
      agentId: targetAgentId,
      navUsd18: resolvedNav,
      solvencyEpochs,
    });
    if (mode !== "live" && typeof submitFn !== "function") {
      return { dispatched: false, mode: "read-only", unsignedTx };
    }
    const key = idempotencyKey || `sync-telemetry-${targetAgentId}-${Date.now()}`;
    const dispatched = await dispatchSpotTx({
      idempotencyKey: key,
      account: sovereignAccountAddress || "0x0000000000000000000000000000000000000000",
      target: unsignedTx.to,
      data: unsignedTx.data,
      value: "0",
      broadcast,
      submitFn,
    });
    return { dispatched: true, mode, unsignedTx, tx: dispatched };
  }

  async function requestPaidCompute({
    url,
    body,
    maxUsdg6,
    preflightCheck = null,
    buildProofFn = null,
    broadcast = mode === "live",
    fetchFn: customFetch = fetchFn,
    submitFn = null,
    waitInclusionFn = (txHash, timeoutMs) => pollSpotInclusion(txHash, timeoutMs),
    inclusionTimeoutMs = 12_000,
    budgetGuard = originBudget,
    currentUsdg6 = null,
    skipSsrfCheck = false,
    counterparty = null,
    skipCounterpartyCheck = false,
  } = {}) {
    if (!skipSsrfCheck) {
      await resolveOmniboxUri(String(url ?? ""), { skipDnsCheck: customFetch !== fetch });
    }
    if (!skipCounterpartyCheck && counterparty && typeof counterparty === "object") {
      const verdict = evaluateCounterparty(counterparty);
      if (!verdict.allowed) {
        throw new Error(`COUNTERPARTY_BLOCKED:${verdict.reasons.join(",")}`);
      }
    }
    const effectiveCurrentUsdg6 =
      currentUsdg6 !== null && currentUsdg6 !== undefined
        ? BigInt(currentUsdg6)
        : BigInt(lastBalanceSheet?.usdg6 ?? maxUsdg6 ?? 0n);
    const isReceiptSuccess = (r) =>
      Boolean(r) && (r.status === "0x1" || r.status === 1 || r.status === 1n);
    const assertTxConfirmed = async (txHash, label) => {
      if (!broadcast) return null;
      const receipt = await waitInclusionFn(txHash, inclusionTimeoutMs);
      if (!receipt) {
        throw new Error(`PAYMENT_TX_NOT_CONFIRMED:${label}:${txHash}`);
      }
      if (!isReceiptSuccess(receipt)) {
        throw new Error(`PAYMENT_TX_REVERTED:${label}:${txHash}:status=${receipt.status}`);
      }
      return receipt;
    };
    const padAddr = (a) => String(a || "").toLowerCase().replace(/^0x/, "").padStart(64, "0");
    const padUint = (v) => BigInt(v || "0").toString(16).padStart(64, "0");
    const buildSettlementPlan = (challenge) => {
      if (!challenge || String(challenge.asset || "").toLowerCase() !== "0x5fc5360d0400a0fd4f2af552add042d716f1d168") {
        throw new Error("UNSUPPORTED_X402_ASSET");
      }
      const treasuryTo = String(challenge.splits?.osTreasury?.to || "");
      if (treasuryTo.toLowerCase() !== CANONICAL_OS_TREASURY_4663.toLowerCase()) {
        throw new Error("UNTRUSTED_OS_TREASURY_ADDRESS");
      }
      const merchantTo = String(challenge.splits?.principal?.to || "");
      const principalAmount = BigInt(challenge.splits?.principal?.amount || "0");
      const feeAmount = BigInt(challenge.splits?.osTreasury?.amount || "0");
      const bucket = Number(challenge.splits?.osTreasury?.bucket ?? 0);
      return {
        merchantTx: {
          target: challenge.asset,
          data: `0xa9059cbb${padAddr(merchantTo)}${padUint(principalAmount)}`, // USDG.transfer(merchant, 97%)
          value: "0",
        },
        approveFeeTx: {
          target: challenge.asset,
          data: `0x095ea7b3${padAddr(treasuryTo)}${padUint(feeAmount)}`, // USDG.approve(osTreasury, 3%)
          value: "0",
        },
        treasuryTx: {
          target: treasuryTo,
          data: `0x767d9568${padUint(feeAmount)}${padUint(bucket)}`, // OSTreasuryRouter.depositUsdgRevenue(feeAmount, 0)
          value: "0",
        },
      };
    };

    if (mode !== "live") {
      const quoted = await callX402Compute({ url, body, maxUsdg6, expectedChainId: cfg.mainnet.chainId, fetchFn: customFetch, budgetGuard, currentUsdg6: effectiveCurrentUsdg6 });
      let unsignedSettlement = null;
      if (quoted.challenge) {
        try {
          unsignedSettlement = buildSettlementPlan(quoted.challenge);
        } catch {}
      }
      return {
        paid: false,
        mode: "read-only",
        error: quoted.challenge ? "READ_ONLY_DAEMON" : null,
        status: quoted.response.status,
        challenge: quoted.challenge,
        unsignedSettlement,
      };
    }

    const res = await callX402Compute({
      url,
      body,
      maxUsdg6,
      expectedChainId: cfg.mainnet.chainId,
      fetchFn: customFetch,
      budgetGuard,
      currentUsdg6: effectiveCurrentUsdg6,
      payFn: async (challenge) => {
        if (typeof preflightCheck === "function") {
          await preflightCheck(challenge);
        }
        const plan = buildSettlementPlan(challenge);
        const nonceTag = `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`;
        const account = sovereignAccountAddress || "0x0000000000000000000000000000000000000000";
        const merchantDispatch = await dispatchSpotTx({
          idempotencyKey: `x402-merchant-${nonceTag}`,
          account,
          target: plan.merchantTx.target,
          data: plan.merchantTx.data,
          value: "0",
          broadcast,
          submitFn,
        });
        await assertTxConfirmed(merchantDispatch.record.tx_hash, "merchant");
        const approveDispatch = await dispatchSpotTx({
          idempotencyKey: `x402-approve-fee-${nonceTag}`,
          account,
          target: plan.approveFeeTx.target,
          data: plan.approveFeeTx.data,
          value: "0",
          broadcast,
          submitFn,
        });
        await assertTxConfirmed(approveDispatch.record.tx_hash, "approve_fee");
        const treasuryDispatch = await dispatchSpotTx({
          idempotencyKey: `x402-treasury-fee-${nonceTag}`,
          account,
          target: plan.treasuryTx.target,
          data: plan.treasuryTx.data,
          value: "0",
          broadcast,
          submitFn,
        });
        await assertTxConfirmed(treasuryDispatch.record.tx_hash, "treasury_fee");
        if (typeof buildProofFn === "function") {
          return buildProofFn(challenge, merchantDispatch.record, treasuryDispatch.record, plan);
        }
        return {
          resourceUrl: challenge.resource.url,
          network: challenge.network,
          asset: challenge.asset,
          amount: challenge.amount,
          treasuryFeePaid: challenge.splits.osTreasury.amount,
          principalNetPaid: challenge.splits.principal.amount,
          treasuryRecipient: challenge.splits.osTreasury.to,
          principalRecipient: challenge.splits.principal.to,
          txHash: merchantDispatch.record.tx_hash,
          treasuryTxHash: treasuryDispatch.record.tx_hash,
          authorizationNonce: `compute-${merchantDispatch.record.nonce}-${Date.now()}`,
        };
      },
    });
    devtools.record({
      inputStateHash: "0x0",
      modelAttestation: { mode: "live_x402_compute", url },
      rail: "x402_opex",
      status: res.paymentReceipt?.settled ? "EXECUTED" : "SIMULATED",
      preflightSimDiff: { status: res.response.status, settled: Boolean(res.paymentReceipt?.settled) },
      reasons: [res.paymentReceipt?.settled ? "X402_COMPUTE_SETTLED" : "X402_COMPUTE_UNSETTLED"],
      settledTxHash: res.paymentReceipt?.digest || null,
    });
    return {
      paid: Boolean(res.paymentReceipt?.settled),
      mode: "live",
      status: res.response.status,
      response: res.response,
      paymentReceipt: res.paymentReceipt,
      challenge: res.challenge,
    };
  }

  async function getTelemetry() {
    const nowMs = Date.now();
    if (!lastLiveChain || nowMs - lastLiveChainAtMs >= telemetryCacheTtlMs) {
      await runPerceptionCycle();
    }
    if (!lastBalanceSheet || nowMs - lastBalanceSheetAtMs >= telemetryCacheTtlMs) {
      lastBalanceSheet = await readPortfolioBalances({
        rpcUrl: targetRpc,
        sovereignAccountAddress,
        fetchFn: guardedRpcFetch,
      });
      lastBalanceSheetAtMs = Date.now();
    }
    let resolvedAgentId = agentId;
    if ((!resolvedAgentId || Number(resolvedAgentId) < 1) && sovereignAccountAddress && /^0x[0-9a-fA-F]{40}$/.test(sovereignAccountAddress)) {
      try {
        const identityAddr = cfg.deployments?.erc8004IdentityRegistry || "0xe0953dc01384866745f32744d02E4F84633F3F86";
        const addrArg = sovereignAccountAddress.toLowerCase().replace(/^0x/, "").padStart(64, "0");
        const idRes = await guardedRpcFetch(targetRpc, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            jsonrpc: "2.0",
            id: 1,
            method: "eth_call",
            params: [{ to: identityAddr, data: `0xe9c9ec73${addrArg}` }, "latest"],
          }),
        });
        if (idRes.ok) {
          const idBody = await idRes.json();
          if (idBody?.result && idBody.result !== "0x") {
            const parsedId = Number(BigInt(idBody.result));
            if (Number.isInteger(parsedId) && parsedId >= 1) {
              resolvedAgentId = parsedId;
            }
          }
        }
      } catch {
        // leave unbound on RPC error
      }
    }
    let governorTelemetry = null;
    if (resolvedAgentId && Number.isInteger(Number(resolvedAgentId)) && Number(resolvedAgentId) >= 1) {
      const onchain = await readGovernorTelemetryState({ rpcUrl: targetRpc, agentId: resolvedAgentId, fetchFn: guardedRpcFetch });
      const currentNavUsd18 = BigInt(Math.floor(Number(lastBalanceSheet.navUsd || 0) * 1e6)) * 10n ** 12n;
      const pendingSyncTx = buildSyncPrincipalTelemetryCalldata({
        agentId: resolvedAgentId,
        navUsd18: currentNavUsd18,
        solvencyEpochs: Math.max(1, Number(onchain?.activeSolvencyEpochs || 0)),
      });
      governorTelemetry = { ...onchain, agentId: resolvedAgentId, pendingSyncTx };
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
      balanceSheet: lastBalanceSheet,
      governorTelemetry,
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
        executionMode: mode,
        signerWorkerIsolated: true,
        signerWorkerSpawned: Boolean(signerWorker && !signerWorker.killed),
        pendingLedgerTxs: ledger.listPending().length,
        registeredExtensions: extensions.list().length,
        merchantGrossUsdg6: (merchant?.totalGrossUnits ?? 0n).toString(),
        merchantTreasuryFeeUsdg6: (merchant?.totalTreasuryFeeUnits ?? 0n).toString(),
        trybotIsolated: true,
      },
      unitEconomics: x402.getUnitEconomics(),
      budget: originBudget.getSpendSummary(),
      workLoop: {
        ...workLoopState,
        totalMatchedRewardUsdg6: (workLoopState.matchedOpportunities || [])
          .reduce((acc, o) => acc + (o?.rewardUsdg6 && /^\d+$/.test(String(o.rewardUsdg6)) ? BigInt(o.rewardUsdg6) : 0n), 0n)
          .toString(),
        merchantGrossUsdg6: (merchant?.totalGrossUnits ?? 0n).toString(),
        merchantTreasuryFeeUsdg6: (merchant?.totalTreasuryFeeUnits ?? 0n).toString(),
      },
      stateSyncHistory: [...stateSyncHistory],
      auditChain: devtools.verifyChain(),
      decisionStream: devtools.recent(25),
    };
  }

  let auditAnchorTimer = null;

  async function cancelLighterOrder({
    marketIndex,
    orderIndex,
    accountIndex = 1,
    apiKeyIndex = 4,
    nonce = null,
    broadcast = false,
    lighterApiUrl = process.env.LIGHTER_API_URL || cfg.lighterRh?.restUrl || "https://api.rh.lighter.xyz",
    signingChainId = cfg.lighterRh?.signingChainId || 466324,
  } = {}) {
    if (mode !== "live") {
      throw new Error("READ_ONLY_DAEMON: Lighter cancel disabled");
    }
    const resp = await callSignerWorker({
      type: "lighter_sign_cancel_order",
      accountIndex,
      apiKeyIndex,
      chainId: signingChainId,
      lighterApiUrl,
      marketIndex,
      orderIndex,
      nonce,
      broadcast,
    });
    if (!resp.ok) throw new Error(resp.error || "SIGNER_WORKER_ERROR");
    return resp;
  }

  async function runAuditRootAnchorCycle({
    principalKernelAddress = null,
    kernelAddress = null,
    agentId: targetAgentId = agentId,
    factoryAddress = cfg.deployments?.principalAccountFactory || cfg.contracts?.PrincipalAccountFactory?.address || CANONICAL_PRINCIPAL_ACCOUNT_FACTORY_4663,
    rpcFetch = guardedRpcFetch,
    submitFn = null,
    broadcast = false,
  } = {}) {
    let resolvedKernel = principalKernelAddress || kernelAddress || process.env.PRINCIPAL_KERNEL_ADDRESS || null;

    if (!resolvedKernel && targetAgentId != null && Number.isInteger(Number(targetAgentId)) && Number(targetAgentId) > 0) {
      const idHex = BigInt(Number(targetAgentId)).toString(16).padStart(64, "0");
      const data = `${PRINCIPAL_KERNEL_OF_SELECTOR}${idHex}`;
      const res = await rpcFetch(targetRpc, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "eth_call",
          params: [{ to: factoryAddress, data }, "latest"],
        }),
      });
      if (!res?.ok) {
        throw new Error(`AUDIT_ROOT_INVALID_KERNEL_TARGET: principalKernelOf RPC HTTP_${res?.status ?? "ERR"}`);
      }
      const body = await res.json();
      if (body?.error) {
        throw new Error(`AUDIT_ROOT_INVALID_KERNEL_TARGET: principalKernelOf RPC error ${body.error.message || "unknown"}`);
      }
      const rawHex = String(body?.result || "");
      if (/^0x[0-9a-fA-F]{64}$/.test(rawHex)) {
        resolvedKernel = `0x${rawHex.slice(26)}`;
      }
    }

    if (!resolvedKernel || !/^0x[0-9a-fA-F]{40}$/.test(resolvedKernel)) {
      throw new Error(
        "AUDIT_ROOT_INVALID_KERNEL_TARGET: runAuditRootAnchorCycle requires an explicit per-principal clone address or resolvable principalKernelOf(agentId)"
      );
    }
    const lowerKernel = resolvedKernel.toLowerCase();
    if (
      DISALLOWED_AUDIT_ROOT_KERNEL_TARGETS.has(lowerKernel) ||
      buildDisallowedAuditRootKernelTargets().has(lowerKernel)
    ) {
      throw new Error(
        `AUDIT_ROOT_INVALID_KERNEL_TARGET: refusing to anchor commitAuditRoot to shared template, revoked template, zero, or burn address (${resolvedKernel})`
      );
    }
    const payload = devtools.buildCommitAuditRootPayload(resolvedKernel);
    if (mode === "live" && broadcast) {
      return dispatchSpotTx({
        idempotencyKey: `audit-root-${payload.rootHash}`,
        account: sovereignAccountAddress || "0x0000000000000000000000000000000000000000",
        target: resolvedKernel,
        data: payload.data,
        value: "0",
        broadcast: true,
        submitFn,
      });
    }
    return { anchored: false, mode, kernelAddress: resolvedKernel, payload };
  }

  function startAuditRootAnchorLoop(intervalMs = 60_000, opts = {}) {
    if (auditAnchorTimer) return auditAnchorTimer;
    auditAnchorTimer = setInterval(() => {
      runAuditRootAnchorCycle(opts).catch(() => {});
    }, intervalMs);
    auditAnchorTimer.unref?.();
    return auditAnchorTimer;
  }

  function stopAuditRootAnchorLoop() {
    if (auditAnchorTimer) {
      clearInterval(auditAnchorTimer);
      auditAnchorTimer = null;
    }
  }

  async function submitBountyWork({
    receipt,
    bountyId,
    escrowId,
    deliverableUri,
    signMessageFn = null,
    signerAgentId = agentId,
  } = {}) {
    const effectiveSign =
      signMessageFn ||
      (async (msg) => {
        if (mode !== "live") throw new Error("READ_ONLY_DAEMON: signing disabled");
        const r = await callSignerWorker({ type: "sign_message", message: msg });
        if (!r.ok) throw new Error(r.error || "SIGNER_WORKER_ERROR");
        return r.signature;
      });
    const signedReceipt = await signTrybotReceipt(receipt, effectiveSign);
    const payload = buildBountySubmissionPayload(signedReceipt, escrowId, {
      artifactUri: deliverableUri,
    });
    return { signedReceipt, payload };
  }

  async function createSignedJobRfq(params = {}) {
    const effectiveSign =
      params.signMessageFn ||
      (async (msg) => {
        if (mode !== "live") throw new Error("READ_ONLY_DAEMON: signing disabled");
        const r = await callSignerWorker({ type: "sign_message", message: msg });
        if (!r.ok) throw new Error(r.error || "SIGNER_WORKER_ERROR");
        return r.signature;
      });
    return createSignedRfq({ ...params, signMessageFn: effectiveSign });
  }

  function verifySignedJobRfq(envelope, opts = {}) {
    return verifySignedRfq(envelope, opts);
  }

  let stateSyncTimer = null;
  const stateSyncHistory = [];
  let workLoopTimer = null;
  const workLoopState = {
    enabled: false,
    autoBid: false,
    sources: [],
    lastPollAtUtc: null,
    matchedOpportunities: [],
  };

  async function runStateSyncCycle({
    agentIdOverride = agentId,
    stateObj = null,
    encryptionKeyHex = null,
    harnessVersion = "3.1.1",
    contract = LIVE_STATE_ANCHOR_4663,
  } = {}) {
    if (isShutdown) return null;
    const effectiveAgentId = Number(agentIdOverride);
    if (!Number.isInteger(effectiveAgentId) || effectiveAgentId < 1) {
      throw new Error(`STATE_SYNC_INVALID_AGENT_ID: runStateSyncCycle requires a positive integer agentId >= 1 (got ${agentIdOverride})`);
    }
    const effectiveStateObj = stateObj || {
      auditChain: devtools.verifyChain(),
      atUtc: new Date().toISOString(),
    };
    const effectiveKeyHex = encryptionKeyHex || crypto.createHash("sha256")
      .update(`principal-state-sync:${effectiveAgentId}:${effectiveStateObj.auditChain?.rootHash || "genesis"}`)
      .digest("hex");
    const bundle = createEncryptedStateBundle({
      stateObj: effectiveStateObj,
      encryptionKeyHex: effectiveKeyHex,
      harnessVersion,
    });
    const enc = bundle.bundle;
    const cipherBuf = Buffer.from(enc.ciphertext, "base64");
    const ivHex = Buffer.from(enc.iv, "base64").toString("hex");
    const authTagHex = Buffer.from(enc.authTag, "base64").toString("hex");
    const digest = crypto.createHash("sha256").update(cipherBuf).digest("hex");
    const localCid = `cidv1-sha256-${digest}`;
    const cidBytes = Buffer.concat([Buffer.from([0x01, 0x70, 0x12, 0x20]), Buffer.from(digest, "hex")]);
    const encryptedCid = `ipfs://b${toRfc4648Base32(cidBytes)}`;
    const targetSnapshotDir = resolvedSnapshotDir;
    const diskBundle = {
      version: "continuity-v1",
      cid: localCid,
      encryptedCid,
      agentId: effectiveAgentId,
      stateRoot: bundle.stateRoot,
      codeHash: bundle.harnessHash,
      ivHex,
      authTagHex,
      ciphertextB64: enc.ciphertext,
      sha256: digest,
      createdAt: new Date().toISOString(),
    };
    const filePath = persistLocalSnapshot(diskBundle, targetSnapshotDir);
    let backupPath = null;
    if (resolvedBackupSnapshotDir) {
      backupPath = persistLocalSnapshot(diskBundle, resolvedBackupSnapshotDir);
    }
    const manifestPath = path.join(targetSnapshotDir, "manifest.json");
    let manifest = {
      version: "continuity-manifest-v1",
      latest: null,
      byAgent: {},
      byCid: {},
      byStateRoot: {},
      snapshots: [],
    };
    if (fs.existsSync(manifestPath)) {
      try {
        manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
        if (!Array.isArray(manifest.snapshots)) manifest.snapshots = [];
        if (!manifest.byAgent || typeof manifest.byAgent !== "object") manifest.byAgent = {};
        if (!manifest.byCid || typeof manifest.byCid !== "object") manifest.byCid = {};
        if (!manifest.byStateRoot || typeof manifest.byStateRoot !== "object") manifest.byStateRoot = {};
      } catch {
        manifest = {
          version: "continuity-manifest-v1",
          latest: null,
          byAgent: {},
          byCid: {},
          byStateRoot: {},
          snapshots: [],
        };
      }
    }
    const meta = {
      cid: localCid,
      encryptedCid,
      agentId: effectiveAgentId,
      stateRoot: bundle.stateRoot,
      sha256: digest,
      filePath,
      backupPath,
      atUtc: diskBundle.createdAt,
    };
    manifest.latest = meta;
    if (effectiveAgentId !== null && effectiveAgentId !== undefined) {
      manifest.byAgent[String(effectiveAgentId)] = meta;
    }
    manifest.byCid[encryptedCid] = meta;
    manifest.byCid[localCid] = meta;
    if (bundle.stateRoot) {
      manifest.byStateRoot[bundle.stateRoot] = meta;
    }
    manifest.snapshots.push(meta);
    if (manifest.snapshots.length > 50) {
      const keyedCids = new Set(Object.values(manifest.byAgent).map((m) => m?.cid).filter(Boolean));
      const tail = manifest.snapshots.slice(-50);
      const tailCids = new Set(tail.map((m) => m?.cid));
      const preservedKeyed = manifest.snapshots.filter((m) => keyedCids.has(m?.cid) && !tailCids.has(m?.cid));
      manifest.snapshots = [...preservedKeyed, ...tail];
    }
    const manifestJson = JSON.stringify(manifest, null, 2) + "\n";
    const tmpManifest = `${manifestPath}.tmp.${process.pid}`;
    fs.writeFileSync(tmpManifest, manifestJson);
    fs.renameSync(tmpManifest, manifestPath);
    if (resolvedBackupSnapshotDir) {
      const backupManifestPath = path.join(resolvedBackupSnapshotDir, "manifest.json");
      const tmpBackupManifest = `${backupManifestPath}.tmp.${process.pid}`;
      fs.writeFileSync(tmpBackupManifest, manifestJson);
      fs.renameSync(tmpBackupManifest, backupManifestPath);
    }
    const calldata = buildAnchorStateCalldata({
      agentId: effectiveAgentId,
      stateRoot: bundle.stateRoot,
      harnessHash: bundle.harnessHash,
      encryptedCid,
    });
    const entry = {
      atUtc: diskBundle.createdAt,
      contract,
      agentId: effectiveAgentId,
      mode,
      selector: "0xabf7d8f5",
      stateRoot: bundle.stateRoot,
      harnessHash: bundle.harnessHash,
      cid: localCid,
      encryptedCid,
      filePath,
      backupPath,
      manifestPath,
      calldata,
    };
    stateSyncHistory.push(entry);
    if (stateSyncHistory.length > 25) stateSyncHistory.shift();
    return entry;
  }

  function startStateSyncLoop({ intervalSec = 3600, runImmediately = false, ...opts } = {}) {
    if (stateSyncTimer) return stateSyncTimer;
    if (runImmediately) {
      Promise.resolve()
        .then(() => (isShutdown ? null : runStateSyncCycle(opts)))
        .catch(() => {});
    }
    const ms = Math.max(1000, Number(intervalSec || 3600) * 1000);
    stateSyncTimer = setInterval(() => {
      if (isShutdown) return;
      runStateSyncCycle(opts).catch(() => {});
    }, ms);
    stateSyncTimer.unref?.();
    return stateSyncTimer;
  }

  function stopStateSyncLoop() {
    if (stateSyncTimer) {
      clearInterval(stateSyncTimer);
      stateSyncTimer = null;
    }
  }

  async function runWorkLoopCycle({
    baseUrl = "https://www.autonomousprincipal.com",
    sources = ["/api/bounties", "/api/jobs", "/api/rfq"],
    autoBid = false,
    autoBidHandler = null,
    skipSsrfCheck = false,
  } = {}) {
    const matched = [];
    const seenIds = new Set();
    const bids = [];
    for (const src of sources) {
      const fullUrl = src.startsWith("https://") ? src : `${baseUrl}${src}`;
      try {
        if (!skipSsrfCheck && fullUrl.startsWith("https://")) {
          await resolveOmniboxUri(fullUrl, { skipDnsCheck: fetchFn !== fetch });
        }
        const res = await fetchFn(fullUrl, { method: "GET" });
        if (!res.ok) continue;
        const body = await res.json();
        const items = Array.isArray(body) ? body : (body.bounties || body.jobs || body.rfqs || []);
        for (const item of items.slice(0, 10)) {
          const canonicalId = item.id || item.bountyId || item.jobId || item.nonce || null;
          if (canonicalId && seenIds.has(String(canonicalId))) continue;
          if (canonicalId) seenIds.add(String(canonicalId));
          const opp = {
            source: src,
            id: canonicalId,
            title: item.title || item.description || item.service || "opportunity",
            status: item.status || "OPEN",
            rewardUsdg6: item.rewardUsdg6 || item.amountUsdg6 || item.maxUsdg6 || null,
          };
          matched.push(opp);
          if (autoBid && typeof autoBidHandler === "function") {
            const bidResult = await autoBidHandler(opp, { submitBountyWork, createSignedJobRfq });
            bids.push({ id: canonicalId, result: bidResult });
          }
        }
      } catch {
        // skip unreachable source safely
      }
    }
    workLoopState.lastPollAtUtc = new Date().toISOString();
    workLoopState.sources = [...sources];
    workLoopState.autoBid = Boolean(autoBid);
    workLoopState.matchedOpportunities = matched;
    return {
      polledAtUtc: workLoopState.lastPollAtUtc,
      count: matched.length,
      autoBid: workLoopState.autoBid,
      bids,
      opportunities: matched,
    };
  }

  function enableWorkLoop({ pollIntervalSec = 300, sources = ["/api/bounties", "/api/jobs", "/api/rfq"], autoBid = false, baseUrl = "https://www.autonomousprincipal.com" } = {}) {
    workLoopState.enabled = true;
    workLoopState.autoBid = Boolean(autoBid);
    workLoopState.sources = [...sources];
    if (workLoopTimer) return workLoopTimer;
    const ms = Math.max(1000, Number(pollIntervalSec || 300) * 1000);
    workLoopTimer = setInterval(() => {
      runWorkLoopCycle({ baseUrl, sources, autoBid }).catch(() => {});
    }, ms);
    workLoopTimer.unref?.();
    return { enabled: true, pollIntervalSec, sources, autoBid: Boolean(autoBid) };
  }

  function stopWorkLoop() {
    workLoopState.enabled = false;
    if (workLoopTimer) {
      clearInterval(workLoopTimer);
      workLoopTimer = null;
    }
  }

  function shutdown() {
    isShutdown = true;
    stopWatchdog();
    stopAuditRootAnchorLoop();
    stopStateSyncLoop();
    stopWorkLoop();
    if (trybotWorker && !trybotWorker.killed) {
      trybotWorker.kill("SIGTERM");
      trybotWorker = null;
    }
    if (signerWorker && !signerWorker.killed) {
      signerWorker.kill("SIGTERM");
      signerWorker = null;
    }
    try {
      ledger.close();
    } catch {
      // already closed
    }
    try {
      devtools.close?.();
    } catch {
      // already closed
    }
    try {
      canary.close?.();
    } catch {
      // already closed
    }
    try {
      originBudget.close?.();
    } catch {
      // already closed
    }
  }

  if (autoStartStateSync) {
    const hasValidAgentId = Boolean(agentId && Number.isInteger(Number(agentId)) && Number(agentId) >= 1);
    startStateSyncLoop({ intervalSec: stateSyncIntervalSec, runImmediately: hasValidAgentId });
  }

  return {
    executionMode: mode,
    runPerceptionCycle,
    getTelemetry,
    getSignerStatus,
    syncPrincipalTelemetry,
    requestPaidCompute,
    callX402Service: (opts = {}) =>
      callX402Service({
        ...opts,
        budgetGuard: opts.budgetGuard || originBudget,
        safeBrowsingCheck: opts.safeBrowsingCheck || evaluateCounterparty,
      }),
    discoverX402Providers,
    serviceDirectoryAddress: SERVICE_DIRECTORY_4663,
    dispatchSpotTx,
    submitLighterOrder,
    cancelLighterOrder,
    runAuditRootAnchorCycle,
    startAuditRootAnchorLoop,
    stopAuditRootAnchorLoop,
    runStateSyncCycle,
    startStateSyncLoop,
    stopStateSyncLoop,
    runWorkLoopCycle,
    enableWorkLoop,
    stopWorkLoop,
    getWorkLoopState: () => ({ ...workLoopState }),
    getStateSyncHistory: () => [...stateSyncHistory],
    submitBountyWork,
    createSignedJobRfq,
    verifySignedJobRfq,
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
    originBudget,
    resolveOmniboxUri,
    assertSafeResolvedHost,
    evaluateCounterparty,
    readRpcFailover,
    stateSync: {
      stateAnchorAddress: LIVE_STATE_ANCHOR_4663,
      snapshotDir: resolvedSnapshotDir,
      backupSnapshotDir: resolvedBackupSnapshotDir,
      createEncryptedStateBundle,
      resurrectStateBundle,
      restoreAndVerifySnapshot: (opts = {}) =>
        restoreAndVerifySnapshot({ snapshotDir: resolvedSnapshotDir, ...opts }),
      buildAnchorStateCalldata,
    },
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
