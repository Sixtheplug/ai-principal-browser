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
