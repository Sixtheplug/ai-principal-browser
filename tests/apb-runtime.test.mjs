import test from "node:test";
import assert from "node:assert/strict";
import { PrincipalLedger, SequencerInclusionWatchdog } from "../src/state/ledger.mjs";
import { PrincipalMerchantRail, computeCeilMaintenanceFee } from "../src/rails/x402-merchant.mjs";
import { ExtensionRegistry, CONSTITUTIONAL_INVARIANTS } from "../src/rails/extension-sdk.mjs";
import { AutonomousTrybot, AutonomousCanaryController } from "../src/evolution/extension-loop.mjs";

const ACCT = "0x1111111111111111111111111111111111111111";
const TREASURY = "0x9Cf19Db51E568F07092e51a29Fa2Dac49C2C00Ce";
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
