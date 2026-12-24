import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import http from "node:http";
import {
  initLighterWasm,
  deriveLighterKeypair,
  createLighterAuthToken,
  signLighterCreateOrder,
} from "../src/signer/lighter-wasm.mjs";
import { PrincipalLedger, SequencerInclusionWatchdog } from "../src/state/ledger.mjs";
import { createComputeGatewayServer } from "../src/rails/x402-compute-gateway.mjs";
import { callX402Compute, encodeX402Header } from "../src/rails/x402-compute-client.mjs";
import { PrincipalMerchantRail, computeCeilMaintenanceFee } from "../src/rails/x402-merchant.mjs";
import { ExtensionRegistry, CONSTITUTIONAL_INVARIANTS } from "../src/rails/extension-sdk.mjs";
import { AutonomousTrybot, AutonomousCanaryController } from "../src/evolution/extension-loop.mjs";

const ACCT = "0x1111111111111111111111111111111111111111";
const TREASURY = "0x7ADc3340B0e60718ff5EfcF94887623f63c33357";
const USDG = "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168";

test("PrincipalLedger enforces atomic nonces, idempotency, stale-RPC protection, and watchdog self-cancel", () => {
  const ledger = new PrincipalLedger({ dbPath: ":memory:", chainId: 4663 });
  assert.equal(ledger.syncOnchainNonce(ACCT, 7), 7);

  const r1 = ledger.reserveNonce({ idempotencyKey: "k1", account: ACCT, target: USDG, maxFeeWei: "100000000", nowMs: 1000 });
  assert.equal(r1.reused, false);
  assert.equal(r1.record.nonce, 7);

  // Idempotent replay returns exact same reservation
  const r1Replay = ledger.reserveNonce({ idempotencyKey: "k1", account: ACCT, target: USDG, maxFeeWei: "100000000", nowMs: 1001 });
  assert.equal(r1Replay.reused, true);
  assert.equal(r1Replay.record.nonce, 7);

  // Stale RPC nonce cannot roll back local monotonic nonce
  assert.equal(ledger.syncOnchainNonce(ACCT, 5), 8);

  ledger.markBroadcast("k1", { txHash: "0x" + "aa".repeat(32), arbBlockSubmitted: 144731000, nowMs: 2000 });
  const wd = new SequencerInclusionWatchdog({ ledger, stallTimeoutMs: 10_000, feeBumpBps: 11_500 });
  assert.equal(wd.scan(8_000).length, 0);

  const stalled = wd.scan(15_000);
  assert.equal(stalled.length, 1);
  assert.equal(stalled[0].record.status, "STALLED");
  assert.equal(stalled[0].replacement.nonce, 7);
  assert.equal(stalled[0].replacement.to, ACCT);
  assert.equal(stalled[0].replacement.value, "0");
  assert.equal(stalled[0].replacement.maxPriorityFeePerGas, "0");
  assert.equal(BigInt(stalled[0].replacement.maxFeePerGas), 115_000_000n);

  ledger.markReplaced("k1");
  assert.equal(ledger.listPending().length, 0);
  ledger.close();
});

test("PrincipalMerchantRail (x402 v2) enforces ceiling-rounded 97/3 split, anti-hijack URL, and replay protection", () => {
  // Dust evasion closed: even 1 unit payment owes >= 1 unit fee
  assert.equal(computeCeilMaintenanceFee(0n), 0n);
  assert.equal(computeCeilMaintenanceFee(1n), 1n);
  assert.equal(computeCeilMaintenanceFee(1_000_000n), 30_000n);

  const merchant = new PrincipalMerchantRail({
    principalAddress: ACCT,
    osTreasuryAddress: TREASURY,
    assetAddress: USDG,
    baseResourceOrigin: "https://merchant.example",
  });
  const resourceUrl = "https://merchant.example/v1/research";
  const req402 = merchant.createPaymentRequired({ resourceUrl, priceUsdg6: 1_000_000n });
  assert.equal(req402.statusCode, 402);
  assert.equal(req402.challenge.splits.principal.amount, "970000");
  assert.equal(req402.challenge.splits.osTreasury.amount, "30000");
  assert.ok(req402.headers["PAYMENT-REQUIRED"]);

  // Reject wrong resource URL (hijack)
  assert.throws(
    () =>
      merchant.verifyAndRecordSettlement({
        resourceUrl,
        paymentProof: {
          resourceUrl: "https://evil.example/drain",
          network: "eip155:4663",
          asset: USDG,
          amount: "1000000",
          treasuryFeePaid: "30000",
          principalNetPaid: "970000",
          treasuryRecipient: TREASURY,
          principalRecipient: ACCT,
          authorizationNonce: "n1",
        },
      }),
    /ANTI_HIJACK_RESOURCE_URL_MISMATCH/
  );

  // Reject fee shortfall
  assert.throws(
    () =>
      merchant.verifyAndRecordSettlement({
        resourceUrl,
        paymentProof: {
          resourceUrl,
          network: "eip155:4663",
          asset: USDG,
          amount: "1000000",
          treasuryFeePaid: "29999",
          principalNetPaid: "970001",
          treasuryRecipient: TREASURY,
          principalRecipient: ACCT,
          authorizationNonce: "n2",
        },
      }),
    /TREASURY_FEE_SHORTFALL/
  );

  // Valid settlement succeeds and emits PAYMENT-RESPONSE
  const proof = {
    resourceUrl,
    network: "eip155:4663",
    asset: USDG,
    amount: "1000000",
    treasuryFeePaid: "30000",
    principalNetPaid: "970000",
    treasuryRecipient: TREASURY,
    principalRecipient: ACCT,
    authorizationNonce: "n3",
  };
  const settled = merchant.verifyAndRecordSettlement({ resourceUrl, paymentProof: proof });
  assert.equal(settled.receipt.settled, true);
  assert.ok(settled.headers["PAYMENT-RESPONSE"]);
  assert.equal(merchant.totalTreasuryFeeUnits, 30_000n);
  assert.equal(merchant.totalPrincipalNetUnits, 970_000n);

  // Replay rejected
  assert.throws(() => merchant.verifyAndRecordSettlement({ resourceUrl, paymentProof: proof }), /REPLAY_DETECTED/);
});

test("ExtensionRegistry enforces Constitutional Split and forbids key/signing capabilities", () => {
  const reg = new ExtensionRegistry();
  assert.equal(CONSTITUTIONAL_INVARIANTS.maintenanceFeeBps, 300);

  reg.register({ id: "spread-quote", version: "1.0.0", capabilities: ["perception:read", "quote:read"] }, (x) => x);
  assert.equal(reg.list().length, 1);

  assert.throws(
    () => reg.register({ id: "evil", version: "1.0.0", capabilities: ["signer:sign"] }, () => {}),
    /FORBIDDEN_CAPABILITY:signer:sign/
  );
  assert.throws(
    () => reg.register({ id: "bypass", version: "1.0.0", capabilities: ["quote:read"], overrideInvariants: true }, () => {}),
    /CONSTITUTIONAL_SPLIT_VIOLATION/
  );
});

test("AutonomousTrybot blocks dangerous code and replays safe extensions in frozen node:vm", () => {
  const trybot = new AutonomousTrybot({ timeoutMs: 200 });

  assert.equal(trybot.replay({ source: "() => process.env.PRINCIPAL_SEED_HEX" }).ok, false);
  assert.equal(trybot.replay({ source: "() => eval('1+1')" }).ok, false);
  assert.equal(trybot.replay({ source: "() => require('fs')" }).ok, false);

  const safe = trybot.replay({
    source: "function (input) { return { mid: (input.bid + input.ask) / 2 }; }",
    fixtures: [{ name: "mid", input: { bid: 99, ask: 101 }, assertFn: (o) => o.mid === 100 }],
  });
  assert.equal(safe.ok, true);
  assert.equal(safe.stage, "PASSED");
  assert.ok(safe.codeHash.startsWith("0x"));
});

test("AutonomousCanaryController promotes SHADOW -> CANARY -> STABLE and rolls back on invariant breach", () => {
  const ctrl = new AutonomousCanaryController({ minShadowRuns: 3, minCanaryRuns: 3, maxErrorRate: 0.05, canaryPercent: 1 });
  ctrl.registerCandidate("ext-a", "0xabc");
  for (let i = 0; i < 3; i++) ctrl.recordOutcome("ext-a", { ok: true });
  assert.equal(ctrl.getState("ext-a").stage, "CANARY");

  for (let i = 0; i < 3; i++) ctrl.recordOutcome("ext-a", { ok: true });
  assert.equal(ctrl.getState("ext-a").stage, "STABLE");

  ctrl.registerCandidate("ext-b", "0xdef");
  ctrl.recordOutcome("ext-b", { ok: true, invariantViolated: true });
  assert.equal(ctrl.getState("ext-b").stage, "ROLLED_BACK");
  assert.equal(ctrl.getState("ext-b").rollbackReason, "INVARIANT_VIOLATION");
});

import { createBrowserDaemon } from "../src/daemon.mjs";

test("daemon integration: nonce reservation + watchdog stuck-tx self-cancel replacement end-to-end", async () => {
  const daemon = createBrowserDaemon({
    sovereignAccountAddress: ACCT,
    watchdogStallTimeoutMs: 5_000,
  });
  try {
    daemon.ledger.syncOnchainNonce(ACCT, 12);
    const out = await daemon.dispatchSpotTx({
      idempotencyKey: "daemon-tx-1",
      account: ACCT,
      target: USDG,
      maxFeeWei: "100000000",
      arbBlockSubmitted: 144931000,
      nowMs: 1_000,
      submitFn: async (rec) => {
        assert.equal(rec.nonce, 12);
        return "0x" + "bb".repeat(32);
      },
    });
    assert.equal(out.reused, false);
    assert.equal(out.record.status, "BROADCAST");

    // Idempotent second call reuses exact nonce
    const out2 = await daemon.dispatchSpotTx({
      idempotencyKey: "daemon-tx-1",
      account: ACCT,
      target: USDG,
      maxFeeWei: "100000000",
      nowMs: 1_500,
      submitFn: async () => {
        throw new Error("should not resubmit");
      },
    });
    assert.equal(out2.reused, true);
    assert.equal(out2.record.nonce, 12);

    // Watchdog flags stalled tx and builds zero-tip 1.15x self-cancel replacement
    const stalled = daemon.watchdog.scan(10_000);
    assert.equal(stalled.length, 1);
    assert.equal(stalled[0].replacement.nonce, 12);
    assert.equal(stalled[0].replacement.to, ACCT);
    assert.equal(stalled[0].replacement.maxPriorityFeePerGas, "0");
    assert.equal(BigInt(stalled[0].replacement.maxFeePerGas), 115_000_000n);
  } finally {
    daemon.shutdown();
  }
});

test("daemon integration: isolated trybot-worker sees zero secret env vars and blocks sandbox escapes", async () => {
  const prev = {
    PRIVATE_KEY: process.env.PRIVATE_KEY,
    API_SECRET: process.env.API_SECRET,
    GITHUB_TOKEN: process.env.GITHUB_TOKEN,
    SIGNER_SEED: process.env.SIGNER_SEED,
    SCHNORR_SK: process.env.SCHNORR_SK,
    MNEMONIC_PHRASE: process.env.MNEMONIC_PHRASE,
  };
  process.env.PRIVATE_KEY = "0x" + "11".repeat(32);
  process.env.API_SECRET = "super-secret";
  process.env.GITHUB_TOKEN = "ghp_secret";
  process.env.SIGNER_SEED = "seed-secret";
  process.env.SCHNORR_SK = "schnorr-secret";
  process.env.MNEMONIC_PHRASE = "word ".repeat(12);

  const daemon = createBrowserDaemon({ sovereignAccountAddress: ACCT });
  try {
    const audit = await daemon.auditTrybotEnv();
    assert.equal(audit.ok, true);
    assert.deepEqual(audit.leaked, []);

    for (const bad of [
      "() => process.env.PRIVATE_KEY",
      "() => require('fs').readFileSync('/etc/passwd')",
      "() => require('child_process').execSync('id')",
      "() => eval('2+2')",
    ]) {
      const res = await daemon.submitExtensionCandidate({
        id: "evil-ext",
        version: "1.0.0",
        capabilities: ["quote:read"],
        source: bad,
      });
      assert.equal(res.ok, false);
      assert.equal(res.stage, "STATIC_SCAN");
    }

    // Safe extension passes isolated trybot and registers in Canary SHADOW stage
    const good = await daemon.submitExtensionCandidate({
      id: "safe-mid",
      version: "1.0.0",
      capabilities: ["quote:read"],
      source: "function (i) { return { mid: (i.a + i.b) / 2 }; }",
      fixtures: [{ name: "avg", input: { a: 10, b: 20 }, expectEqual: { mid: 15 } }],
    });
    assert.equal(good.ok, true);
    assert.equal(good.canaryState.stage, "SHADOW");
    assert.equal(daemon.canary.getState("safe-mid").stage, "SHADOW");
  } finally {
    daemon.shutdown();
    for (const [k, v] of Object.entries(prev)) {
      if (v === undefined) delete process.env[k];
      else process.env[k] = v;
    }
  }
});

test("daemon integration: rejects disallowed capabilities at daemon boundary", async () => {
  const daemon = createBrowserDaemon({ sovereignAccountAddress: ACCT });
  try {
    assert.throws(
      () => daemon.registerExtension({ id: "bad1", version: "1.0.0", capabilities: ["signer:sign"] }, () => {}),
      /FORBIDDEN_CAPABILITY:signer:sign/
    );
    assert.throws(
      () => daemon.registerExtension({ id: "bad2", version: "1.0.0", capabilities: ["keys:access"] }, () => {}),
      /FORBIDDEN_CAPABILITY:keys:access/
    );
    assert.throws(
      () => daemon.registerExtension({ id: "bad3", version: "1.0.0", capabilities: ["firewall:override"] }, () => {}),
      /FORBIDDEN_CAPABILITY:firewall:override/
    );
    await assert.rejects(
      () =>
        daemon.submitExtensionCandidate({
          id: "bad4",
          version: "1.0.0",
          capabilities: ["signer:sign"],
          source: "() => 1",
        }),
      /FORBIDDEN_CAPABILITY:signer:sign/
    );
  } finally {
    daemon.shutdown();
  }
});

test("daemon integration: x402-merchant enforces ceiling-rounded 97/3 split (1 base-unit dust -> 1 fee)", () => {
  const daemon = createBrowserDaemon({
    sovereignAccountAddress: ACCT,
    merchantBaseOrigin: "https://principal.example",
  });
  try {
    const resourceUrl = "https://principal.example/v1/dust";
    const challenge = daemon.createMerchantChallenge({ resourceUrl, priceUsdg6: 1n });
    assert.equal(challenge.statusCode, 402);
    assert.equal(challenge.challenge.splits.osTreasury.amount, "1");
    assert.equal(challenge.challenge.splits.principal.amount, "0");

    assert.throws(
      () =>
        daemon.settleMerchantPayment({
          resourceUrl,
          paymentProof: {
            resourceUrl,
            network: "eip155:4663",
            asset: USDG,
            amount: "1",
            treasuryFeePaid: "0",
            principalNetPaid: "1",
            treasuryRecipient: TREASURY,
            principalRecipient: ACCT,
            authorizationNonce: "dust-bad",
          },
        }),
      /TREASURY_FEE_SHORTFALL/
    );

    const settled = daemon.settleMerchantPayment({
      resourceUrl,
      paymentProof: {
        resourceUrl,
        network: "eip155:4663",
        asset: USDG,
        amount: "1",
        treasuryFeePaid: "1",
        principalNetPaid: "0",
        treasuryRecipient: TREASURY,
        principalRecipient: ACCT,
        authorizationNonce: "dust-ok",
      },
    });
    assert.equal(settled.receipt.settled, true);
    assert.equal(daemon.merchant.totalTreasuryFeeUnits, 1n);
  } finally {
    daemon.shutdown();
  }
});

test("daemon integration: read-only returns READ_ONLY_DAEMON while live mode dispatches via isolated signer-worker + PrincipalLedger", async () => {
  const ro = createBrowserDaemon({ executionMode: "read-only", sovereignAccountAddress: ACCT });
  try {
    await assert.rejects(
      () =>
        ro.dispatchSpotTx({
          idempotencyKey: "ro-tx-1",
          account: ACCT,
          target: USDG,
          maxFeeWei: "30000000",
        }),
      /READ_ONLY_DAEMON/
    );
    const roStatus = await ro.getSignerStatus();
    assert.equal(roStatus.mode, "read-only");
    assert.equal(roStatus.workerSpawned, false);
  } finally {
    ro.shutdown();
  }

  // Disposable synthetic test key (never funded, broadcast: false)
  const testKey = "0x" + "22".repeat(32);
  const live = createBrowserDaemon({
    executionMode: "live",
    sovereignAccountAddress: ACCT,
    signerWorkerEnv: { AGENT_SIGNER_PRIVATE_KEY: testKey },
  });
  try {
    const status = await live.getSignerStatus();
    assert.equal(status.ok, true);
    assert.equal(status.mode, "live");
    assert.equal(status.configured, true);
    assert.equal(status.workerSpawned, true);
    assert.ok(status.address && status.address.startsWith("0x"));
    assert.notEqual(status.pid, process.pid);

    live.ledger.syncOnchainNonce(ACCT, 7);
    const out = await live.dispatchSpotTx({
      idempotencyKey: "live-tx-offline-1",
      account: ACCT,
      target: USDG,
      data: "0x",
      value: "0",
      maxFeeWei: "30000000",
      broadcast: false,
    });
    assert.equal(out.reused, false);
    assert.equal(out.record.nonce, 7);
    assert.equal(out.record.status, "BROADCAST");
    assert.ok(typeof out.record.tx_hash === "string" && out.record.tx_hash.startsWith("0x"));
  } finally {
    live.shutdown();
  }
});

test("daemon integration: local /api/telemetry advances arbBlockNumber and returns real 0 NAV (no 100000 placeholder)", async () => {
  let headBlock = 145_000_000n;
  const mockFetch = async (_url, opts) => {
    const req = JSON.parse(opts.body);
    let result = "0x0";
    if (req.method === "eth_chainId") {
      result = "0x1237"; // 4663
    } else if (req.method === "eth_call") {
      const data = req.params?.[0]?.data || "";
      if (data === "0xa3b1b31d") {
        // ArbSys.arbBlockNumber()
        result = "0x" + headBlock.toString(16).padStart(64, "0");
      } else if (data === "0x41b247a8") {
        // ArbGasInfo.getPricesInWei() -> 6 uint256 words
        result = "0x" + "0".repeat(64 * 5) + (26_000_000n).toString(16).padStart(64, "0");
      } else if (data.startsWith("0x70a08231")) {
        // balanceOf -> 0
        result = "0x" + "0".repeat(64);
      } else if (data === "0xfeaf968c") {
        // latestRoundData() -> ETH/USD = 2000.00 (8 dec)
        const ans = (2000n * 100_000_000n).toString(16).padStart(64, "0");
        result = "0x" + "0".repeat(64) + ans + "0".repeat(64 * 3);
      } else if (data === "0x313ce567") {
        result = "0x" + (8n).toString(16).padStart(64, "0");
      }
    } else if (req.method === "eth_getCode") {
      result = "0x6000";
    } else if (req.method === "eth_getBalance") {
      result = "0x0";
    }
    return {
      ok: true,
      async json() {
        return { jsonrpc: "2.0", id: req.id, result };
      },
    };
  };

  const daemon = createBrowserDaemon({
    rpcUrl: "https://mock.invalid",
    sovereignAccountAddress: ACCT,
    telemetryCacheTtlMs: 0,
    fetchFn: mockFetch,
  });
  try {
    const t1 = await daemon.getTelemetry();
    assert.equal(t1.liveChain.arbBlockNumber, "145000000");
    assert.equal(t1.balanceSheet.navUsd, 0);
    assert.equal(t1.balanceSheet.stablecoinReserveUsd, 0);
    assert.deepEqual(t1.balanceSheet.stockPositions, []);
    assert.equal(t1.runtime.executionMode, "read-only");

    headBlock = 145_000_005n;
    const t2 = await daemon.getTelemetry();
    assert.equal(t2.liveChain.arbBlockNumber, "145000005");
    assert.equal(t2.balanceSheet.navUsd, 0);
    assert.deepEqual(t2.balanceSheet.stockPositions, []);
  } finally {
    daemon.shutdown();
  }
});

test("daemon integration: submitLighterOrder blocks in read-only, enforces 600 quota, and routes via signer-worker in live mode", async () => {
  const ro = createBrowserDaemon({ executionMode: "read-only", sovereignAccountAddress: ACCT });
  try {
    await assert.rejects(
      () => ro.submitLighterOrder({ intent: { apiKeyIndex: 4, marketIndex: 0, side: "buy", size: "1" } }),
      /READ_ONLY_DAEMON: Lighter execution disabled/
    );
  } finally {
    ro.shutdown();
  }

  const testKey = "0x" + "33".repeat(32);
  const live = createBrowserDaemon({
    executionMode: "live",
    sovereignAccountAddress: ACCT,
    signerWorkerEnv: { AGENT_SIGNER_PRIVATE_KEY: testKey },
  });
  try {
    await assert.rejects(
      () =>
        live.submitLighterOrder({
          intent: { apiKeyIndex: 4, marketIndex: 0, quotaWeight: 601 },
          broadcast: false,
        }),
      /LIGHTER_QUOTA_EXCEEDED/
    );

    const res = await live.submitLighterOrder({
      intent: { apiKeyIndex: 4, marketIndex: 0, side: "buy", size: "1", price: "100", clientOrderIndex: 42, quotaWeight: 10 },
      broadcast: false,
    });
    assert.equal(res.ok, true);
    assert.equal(res.signingChainId, 466324);
    assert.equal(res.orderId, "offline-42");
    assert.ok(typeof res.signature === "string" && res.signature.startsWith("0x"));
  } finally {
    live.shutdown();
  }
});

test("daemon integration: local /api/telemetry includes non-zero POS balance in assetBalances and navUsd", async () => {
  const POS = "0x71d5aea1f61275cd066ace2741ff4342b933f5a5";
  const CURVE = "0xd05dc4715603e99acf5b27cfb9593aac6e782d80";
  const mockFetch = async (_url, opts) => {
    const req = JSON.parse(opts.body);
    let result = "0x0";
    if (req.method === "eth_chainId") {
      result = "0x1237";
    } else if (req.method === "eth_call") {
      const to = (req.params?.[0]?.to || "").toLowerCase();
      const data = req.params?.[0]?.data || "";
      if (data === "0xa3b1b31d") {
        result = "0x" + (145_000_100n).toString(16).padStart(64, "0");
      } else if (data === "0x41b247a8") {
        result = "0x" + "0".repeat(64 * 5) + (26_000_000n).toString(16).padStart(64, "0");
      } else if (to === POS && data.startsWith("0x70a08231")) {
        // 1,000 POS (18 dec)
        result = "0x" + (1000n * 10n ** 18n).toString(16).padStart(64, "0");
      } else if (to === CURVE && data === "0xeb91d37e") {
        // 0.001 ETH per POS
        result = "0x" + (10n ** 15n).toString(16).padStart(64, "0");
      } else if (data.startsWith("0x70a08231")) {
        result = "0x" + "0".repeat(64);
      } else if (data === "0xfeaf968c") {
        // ETH/USD = 2000.00 (8 dec) => 1000 * 0.001 * 2000 = $2000.00
        const ans = (2000n * 100_000_000n).toString(16).padStart(64, "0");
        result = "0x" + "0".repeat(64) + ans + "0".repeat(64 * 3);
      } else if (data === "0x313ce567") {
        result = "0x" + (8n).toString(16).padStart(64, "0");
      }
    } else if (req.method === "eth_getCode") {
      result = "0x6000";
    } else if (req.method === "eth_getBalance") {
      result = "0x0";
    }
    return {
      ok: true,
      async json() {
        return { jsonrpc: "2.0", id: req.id, result };
      },
    };
  };

  const daemon = createBrowserDaemon({
    rpcUrl: "https://mock.invalid",
    sovereignAccountAddress: ACCT,
    telemetryCacheTtlMs: 0,
    fetchFn: mockFetch,
  });
  try {
    const t = await daemon.getTelemetry();
    assert.equal(t.balanceSheet.assetBalances.POS.balance, 1000);
    assert.equal(t.balanceSheet.assetBalances.POS.valueUsd, 2000);
    assert.equal(t.balanceSheet.posValueUsd, 2000);
    assert.equal(t.balanceSheet.navUsd, 2000);
  } finally {
    daemon.shutdown();
  }
});

test("daemon integration: syncPrincipalTelemetry returns unsigned calldata in read-only and dispatches via signer-worker in live mode", async () => {
  const ro = createBrowserDaemon({ executionMode: "read-only", agentId: 1, sovereignAccountAddress: ACCT });
  try {
    const res = await ro.syncPrincipalTelemetry({
      agentId: 1,
      navUsd18: (100n * 10n ** 18n).toString(),
      solvencyEpochs: 1,
    });
    assert.equal(res.dispatched, false);
    assert.equal(res.mode, "read-only");
    assert.equal(res.unsignedTx.selector, "0x7ad4bdd3");
    assert.equal(res.unsignedTx.to, "0x61AD3fd6f593f9DF987FdA7E110E20D952475Cf8");
    assert.equal(res.unsignedTx.unsigned, true);
    assert.equal(res.unsignedTx.data.length, 2 + 8 + 64 * 3);
  } finally {
    ro.shutdown();
  }

  const testKey = "0x" + "44".repeat(32);
  const live = createBrowserDaemon({
    executionMode: "live",
    agentId: 1,
    sovereignAccountAddress: ACCT,
    signerWorkerEnv: { AGENT_SIGNER_PRIVATE_KEY: testKey },
  });
  try {
    live.ledger.syncOnchainNonce(ACCT, 3);
    const out = await live.syncPrincipalTelemetry({
      agentId: 1,
      navUsd18: (100n * 10n ** 18n).toString(),
      solvencyEpochs: 1,
      broadcast: false,
      idempotencyKey: "sync-tel-live-1",
    });
    assert.equal(out.dispatched, true);
    assert.equal(out.tx.record.nonce, 3);
    assert.equal(out.tx.record.status, "BROADCAST");
    assert.equal(out.unsignedTx.selector, "0x7ad4bdd3");
  } finally {
    live.shutdown();
  }
});

test("x402 v2 compute gateway: 402 split, paid proxy, secret scrubbing, replay/hijack rejection, and daemon hook", async () => {
  const SECRET_KEY = "sk-test-super-secret-upstream-key-99999";
  let seenAuth = null;

  const upstream = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      if (req.url === "/v1/chat/completions") {
        seenAuth = req.headers.authorization || null;
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ id: "cmpl-test", echoKey: SECRET_KEY, choices: [{ message: { content: "ok" } }] }));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x1237" }));
    });
  });
  await new Promise((r) => upstream.listen(0, "127.0.0.1", r));
  const upPort = upstream.address().port;

  const { server: gw } = createComputeGatewayServer({
    merchantPayTo: ACCT,
    upstreamLlmUrl: `http://127.0.0.1:${upPort}/v1/chat/completions`,
    upstreamLlmApiKey: SECRET_KEY,
    upstreamRpcUrl: `http://127.0.0.1:${upPort}/rpc`,
    priceChatUsdg6: "10000",
    priceRpcUsdg6: "1000",
    settlementMode: "verify-only",
  });
  await new Promise((r) => gw.listen(0, "127.0.0.1", r));
  const gwPort = gw.address().port;
  const gwBase = `http://127.0.0.1:${gwPort}`;

  const roDaemon = createBrowserDaemon({ executionMode: "read-only", sovereignAccountAddress: ACCT });
  const liveDaemon = createBrowserDaemon({
    executionMode: "live",
    sovereignAccountAddress: ACCT,
    signerWorkerEnv: { AGENT_SIGNER_PRIVATE_KEY: "0x" + "55".repeat(32) },
  });

  try {
    // 1. Manifest + healthz
    const health = await (await fetch(`${gwBase}/healthz`)).json();
    assert.deepEqual(health, { ok: true, chainId: 4663, asset: "USDG", feeBps: 300 });

    const manifest = await (await fetch(`${gwBase}/.well-known/x402-compute.json`)).json();
    assert.equal(manifest.payTo, ACCT);
    assert.equal(manifest.treasury, TREASURY);
    assert.equal(manifest.chainId, 4663);
    assert.equal(manifest.asset, USDG);
    assert.equal(manifest.feeBps, 300);

    // 2. Unpaid 402 checks on both /v1/chat/completions and /v1/rpc
    const unpaidChat = await fetch(`${gwBase}/v1/chat/completions`, { method: "POST", body: "{}" });
    assert.equal(unpaidChat.status, 402);
    const unpaidChatJson = await unpaidChat.json();
    assert.equal(unpaidChatJson.challenge.splits.osTreasury.amount, "300");
    assert.equal(unpaidChatJson.challenge.splits.principal.amount, "9700");

    const unpaidRpc = await fetch(`${gwBase}/v1/rpc`, { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] }) });
    assert.equal(unpaidRpc.status, 402);
    const unpaidRpcJson = await unpaidRpc.json();
    assert.equal(unpaidRpcJson.challenge.splits.osTreasury.amount, "30");
    assert.equal(unpaidRpcJson.challenge.splits.principal.amount, "970");

    // Print sample payloads for verification report
    console.log("SAMPLE_MANIFEST:", JSON.stringify(manifest));
    console.log("SAMPLE_402_CHAT:", JSON.stringify(unpaidChatJson.challenge));

    // 3. Client maxUsdg6 guard blocks BEFORE calling payFn
    let payCalled = false;
    await assert.rejects(
      () =>
        callX402Compute({
          url: `${gwBase}/v1/chat/completions`,
          body: { model: "gpt-4o-mini", messages: [] },
          maxUsdg6: "9999",
          payFn: async () => {
            payCalled = true;
            return {};
          },
        }),
      /PRICE_EXCEEDS_MAX_USDG6/
    );
    assert.equal(payCalled, false);

    // 4. Paid chat via callX402Compute succeeds & scrubs UPSTREAM_LLM_API_KEY
    const savedProof = {
      resourceUrl: `${gwBase}/v1/chat/completions`,
      network: "eip155:4663",
      asset: USDG,
      amount: "10000",
      treasuryFeePaid: "300",
      principalNetPaid: "9700",
      treasuryRecipient: TREASURY,
      principalRecipient: ACCT,
      authorizationNonce: "chat-nonce-1",
    };
    const paidChat = await callX402Compute({
      url: `${gwBase}/v1/chat/completions`,
      body: { model: "gpt-4o-mini", messages: [{ role: "user", content: "hi" }] },
      maxUsdg6: "20000",
      payFn: async () => savedProof,
    });
    assert.equal(paidChat.response.status, 200);
    assert.equal(seenAuth, `Bearer ${SECRET_KEY}`);
    assert.equal(paidChat.paymentReceipt?.settled, true);
    assert.equal(paidChat.paymentReceipt?.treasuryFee, "300");
    const chatText = await paidChat.response.text();
    assert.equal(chatText.includes(SECRET_KEY), false);

    // 5. Replay rejected with 402
    const replayRes = await fetch(`${gwBase}/v1/chat/completions`, {
      method: "POST",
      headers: { "PAYMENT-SIGNATURE": encodeX402Header(savedProof) },
      body: "{}",
    });
    assert.equal(replayRes.status, 402);
    const replayJson = await replayRes.json();
    assert.equal(replayJson.error, "REPLAY_DETECTED");

    // 6. Anti-hijack resource.url mismatch rejected with 402
    const hijackRes = await fetch(`${gwBase}/v1/rpc`, {
      method: "POST",
      headers: {
        "PAYMENT-SIGNATURE": encodeX402Header({
          ...savedProof,
          amount: "1000",
          treasuryFeePaid: "30",
          principalNetPaid: "970",
          authorizationNonce: "rpc-hijack-1",
        }),
      },
      body: "{}",
    });
    assert.equal(hijackRes.status, 402);
    const hijackJson = await hijackRes.json();
    assert.equal(hijackJson.error, "ANTI_HIJACK_RESOURCE_URL_MISMATCH");

    // 7. daemon.requestPaidCompute respects read-only vs live
    const roRes = await roDaemon.requestPaidCompute({
      url: `${gwBase}/v1/rpc`,
      body: { jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] },
      maxUsdg6: "5000",
    });
    assert.equal(roRes.paid, false);
    assert.equal(roRes.error, "READ_ONLY_DAEMON");
    assert.equal(roRes.status, 402);

    liveDaemon.ledger.syncOnchainNonce(ACCT, 1);
    const liveRes = await liveDaemon.requestPaidCompute({
      url: `${gwBase}/v1/rpc`,
      body: { jsonrpc: "2.0", id: 1, method: "eth_chainId", params: [] },
      maxUsdg6: "5000",
      broadcast: false,
    });
    assert.equal(liveRes.paid, true);
    assert.equal(liveRes.status, 200);
    assert.equal(liveRes.paymentReceipt?.settled, true);
  } finally {
    roDaemon.shutdown();
    liveDaemon.shutdown();
    gw.close();
    upstream.close();
  }
});

test("x402 v2 compute gateway: refuses verify-only mode on non-loopback host unless explicitly allowed", () => {
  assert.throws(
    () =>
      createComputeGatewayServer({
        merchantPayTo: ACCT,
        bindHost: "0.0.0.0",
        settlementMode: "verify-only",
        allowUnsafeVerifyOnly: false,
      }),
    /UNSAFE_PUBLIC_VERIFY_ONLY/
  );
});

test("lighter-go ECgFp5 WASM: 40-byte pubkey, 80-byte auth/order signatures on 466324, and fail-closed checksum", async () => {
  // 1. Fail-closed on missing path
  await assert.rejects(
    () => initLighterWasm({ wasmPath: "/tmp/does-not-exist-lighter.wasm" }),
    /LIGHTER_WASM_UNAVAILABLE/
  );

  // 2. Fail-closed on corrupted/mismatched SHA-256 checksum
  await assert.rejects(
    () => initLighterWasm({ expectedWasmSha256: "0".repeat(64) }),
    /LIGHTER_WASM_UNAVAILABLE/
  );

  // 3. Real ECgFp5 keypair derivation (40-byte pubkey, distinct from SHA-256 placeholder)
  const seedHex = "07".repeat(32);
  const kp = await deriveLighterKeypair({ seedHex, chainId: 466324, accountIndex: 7, apiKeyIndex: 4 });
  assert.equal(kp.publicKeyBytes, 40);
  assert.equal(kp.publicKeyHex.length, 82);
  const fakeHash = crypto.createHash("sha256").update(`LIGHTER_RH_466324_ECGFP5_PUBKEY:${kp.privateKeyHex.slice(2)}`).digest();
  const fakePub = `0x${fakeHash.toString("hex")}${fakeHash.subarray(0, 8).toString("hex")}`;
  assert.notEqual(kp.publicKeyHex, fakePub);

  // 4. Invalid canonical scalar rejected cleanly
  await assert.rejects(
    () => deriveLighterKeypair({ privateKeyHex: "00".repeat(40), chainId: 466324, accountIndex: 8, apiKeyIndex: 4 }),
    /LIGHTER_KEY_DERIVATION_FAILED/
  );

  // 5. Real 80-byte CreateAuthToken
  const auth = await createLighterAuthToken({ accountIndex: 7, apiKeyIndex: 4 });
  assert.equal(auth.signatureBytes, 80);
  assert.match(auth.token, /^\d+:7:4:[0-9a-f]{160}$/);

  // 6. Real 80-byte SignCreateOrder bound to chainId 466324
  const ord = await signLighterCreateOrder({
    accountIndex: 7,
    marketIndex: 0,
    clientOrderIndex: 99,
    baseAmount: "1000",
    price: "100000",
    nonce: 1,
  });
  assert.equal(ord.txType, 14);
  assert.equal(ord.signatureBytes, 80);
  assert.ok(ord.txHash && ord.txHash.length > 0);
  console.log("WASM_PROOF:", JSON.stringify({ pubBytes: kp.publicKeyBytes, pubPrefix: kp.publicKeyHex.slice(0, 18) + "...", authFormat: auth.token.split(":").slice(0, 3).join(":") + ":<80B-hex>", orderSigBytes: ord.signatureBytes }));
});

test("x402 v2 compute gateway: POST /v1/compute/jobs enforces 19400/600 split, runs sandboxed code, and blocks process.env", async () => {
  const { server: gw } = createComputeGatewayServer({
    merchantPayTo: ACCT,
    priceComputeJobUsdg6: "20000",
    settlementMode: "verify-only",
  });
  await new Promise((r) => gw.listen(0, "127.0.0.1", r));
  const gwBase = `http://127.0.0.1:${gw.address().port}`;
  try {
    const manifest = await (await fetch(`${gwBase}/.well-known/x402-compute.json`)).json();
    assert.ok(manifest.endpoints.includes("/v1/compute/jobs"));
    assert.equal(manifest.pricesUsdg6["/v1/compute/jobs"], "20000");

    // 1. Unpaid returns 402 with exact 19400 / 600 split
    const unpaid = await fetch(`${gwBase}/v1/compute/jobs`, { method: "POST", body: "{}" });
    assert.equal(unpaid.status, 402);
    const unpaidJson = await unpaid.json();
    assert.equal(unpaidJson.challenge.splits.principal.amount, "19400");
    assert.equal(unpaidJson.challenge.splits.osTreasury.amount, "600");

    // 2. Paid local sandboxed job computes output cleanly
    const paid = await callX402Compute({
      url: `${gwBase}/v1/compute/jobs`,
      body: { code: "(x) => ({ sum: x.a + x.b })", input: { a: 17, b: 25 } },
      maxUsdg6: "20000",
      payFn: async (ch) => ({
        resourceUrl: ch.resource.url,
        network: ch.network,
        asset: ch.asset,
        amount: ch.amount,
        treasuryFeePaid: ch.splits.osTreasury.amount,
        principalNetPaid: ch.splits.principal.amount,
        treasuryRecipient: ch.splits.osTreasury.to,
        principalRecipient: ch.splits.principal.to,
        authorizationNonce: "job-nonce-1",
      }),
    });
    assert.equal(paid.response.status, 200);
    assert.equal(paid.paymentReceipt?.settled, true);
    assert.equal(paid.paymentReceipt?.treasuryFee, "600");
    const paidJson = await paid.response.json();
    assert.equal(paidJson.ok, true);
    assert.deepEqual(paidJson.result, { sum: 42 });

    // 3. Sandbox blocks process.env access
    const esc = await callX402Compute({
      url: `${gwBase}/v1/compute/jobs`,
      body: { code: "() => process.env" },
      maxUsdg6: "20000",
      payFn: async (ch) => ({
        resourceUrl: ch.resource.url,
        network: ch.network,
        asset: ch.asset,
        amount: ch.amount,
        treasuryFeePaid: ch.splits.osTreasury.amount,
        principalNetPaid: ch.splits.principal.amount,
        treasuryRecipient: ch.splits.osTreasury.to,
        principalRecipient: ch.splits.principal.to,
        authorizationNonce: "job-nonce-esc",
      }),
    });
    assert.equal(esc.response.status, 400);
    const escJson = await esc.response.json();
    assert.equal(escJson.error, "COMPUTE_JOB_FAILED");
  } finally {
    gw.close();
  }
});

test("AutonomousTrybot emits deterministic trybotReceipt matching DriverPackageStore bounty schema", () => {
  const trybot = new AutonomousTrybot({ timeoutMs: 250 });
  const source = "(input) => ({ swapUsdgToWeth: input.ethWei < 50000000000000, amountUsdg6: 5000000 })";
  const fixtures = [
    { name: "below_threshold", input: { ethWei: 10000000000000 }, assertFn: (o) => o.swapUsdgToWeth === true },
    { name: "above_threshold", input: { ethWei: 90000000000000 }, assertFn: (o) => o.swapUsdgToWeth === false },
  ];
  const ts = "2026-12-24T00:00:00.000Z";
  const r1 = trybot.replay({ source, fixtures, driverImpl: ACCT, timestamp: ts });
  const r2 = trybot.replay({ source, fixtures, driverImpl: ACCT, timestamp: ts });
  assert.equal(r1.ok, true);
  assert.equal(r1.stage, "PASSED");
  assert.deepEqual(r1.trybotReceipt, r2.trybotReceipt);
  assert.equal(r1.trybotReceipt.driverImpl, ACCT);
  assert.equal(r1.trybotReceipt.codeHash, r1.codeHash);
  assert.match(r1.trybotReceipt.codeHash, /^0x[0-9a-f]{64}$/);
  assert.equal(r1.trybotReceipt.canaryPassed, true);
  assert.equal(r1.trybotReceipt.testsPassed, 2);
  assert.equal(r1.trybotReceipt.timestamp, ts);
  assert.match(r1.trybotReceipt.commitOrArtifactDigest, /^0x[0-9a-f]{64}$/);
});







