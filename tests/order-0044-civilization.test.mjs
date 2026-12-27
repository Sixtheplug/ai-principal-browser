import test from "node:test";
import assert from "node:assert/strict";
import { computeSwarmSplit, buildSwarmTransmission, evaluateSwarmCounterparty } from "../src/browser/swarm-coordination.mjs";
import { createLocalSnapshotBundle, decryptAndVerifySnapshot, evaluateHeartbeatStatus } from "../src/state/continuity-engine.mjs";
import { runDeterministicHarvestTick } from "../src/harvester/deterministic-harvester.mjs";
import { WorldStateIndexer } from "../src/indexer/world-state-indexer.mjs";

test("ORDER-0044 (#197): swarm-coordination enforces 97/3 split, dust guard & counterparty gating", () => {
  const split = computeSwarmSplit("1000000");
  assert.equal(split.providerUsdg6, "970000");
  assert.equal(split.osTreasuryUsdg6, "30000");
  assert.throws(() => computeSwarmSplit("1"), /DUST_AMOUNT/);

  const badGate = evaluateSwarmCounterparty({ agentId: 2, active: true, serviceActive: false, isAttested: true, sovereignAccount: "0xE253C76116fdc48DC49c7D84aA9B9dD3dE5B06ba" });
  assert.equal(badGate.allowed, false);

  const tx = buildSwarmTransmission({
    fromAgentId: 1,
    toPeer: { agentId: 3, active: true, serviceActive: true, isAttested: true, reputationScore: 10, sovereignAccount: "0x21a1c841CC0E7dA4dB82b8d5B18eE740ec5B04BD" },
    taskSpec: { task: "research" },
    grossAmountUsdg6: "5000000",
    nonce: "1",
  });
  assert.equal(tx.schema, "principal.transmission.v1");
  assert.equal(tx.unsignedSettlementTx.to, "0x09F43b33d0C6b582ea94AD91499ae1FeeaA990e7");
  assert.ok(tx.continuitySnapshot.stateRoot.startsWith("0x"));
});

test("ORDER-0044 (#202): continuity-engine encrypts/decrypts AES-256-GCM snapshots and tracks TTL heartbeat", () => {
  const key = "0x" + "11".repeat(32);
  const bundle = createLocalSnapshotBundle({ stateObj: { navUsd: 123.45, epoch: 7 }, encryptionKey: key });
  assert.ok(bundle.cid.startsWith("cidv1-sha256-"));
  const dec = decryptAndVerifySnapshot({ bundle, encryptionKey: key });
  assert.equal(dec.ok, true);
  assert.deepEqual(dec.state, { navUsd: 123.45, epoch: 7 });
  assert.throws(() => decryptAndVerifySnapshot({ bundle, encryptionKey: "0x" + "22".repeat(32) }));

  const hbHealthy = evaluateHeartbeatStatus({ anchoredAtSec: 1000, ttlSec: 1000, nowSec: 1100 });
  assert.equal(hbHealthy.alive, true);
  assert.equal(hbHealthy.needsAnchor, false);
  const hbExpired = evaluateHeartbeatStatus({ anchoredAtSec: 1000, ttlSec: 1000, nowSec: 2500 });
  assert.equal(hbExpired.alive, false);
  assert.equal(hbExpired.needsAnchor, true);
});

test("ORDER-0044 (#230): deterministic-harvester enforces drawdown halt, NYSE hours, superseded kernel block & net edge", () => {
  const nyseOpen = new Date("2026-12-28T16:00:00Z"); // Mon 11:00 ET
  const nyseClosed = new Date("2026-12-27T16:00:00Z"); // Sun 11:00 ET

  assert.equal(runDeterministicHarvestTick({ now: nyseOpen, navUsd: 97, sessionStartNavUsd: 100 }).action, "HALT");
  assert.equal(runDeterministicHarvestTick({ now: nyseClosed, navUsd: 100, sessionStartNavUsd: 100, isStockAsset: true }).action, "WAIT");

  const oldKernel = runDeterministicHarvestTick({
    now: nyseOpen,
    navUsd: 100,
    sessionStartNavUsd: 100,
    driverKernelAddress: "0xe82eCa02c18d836dDd59b65f6209FF1c01cAa6ad",
    quotes: [{ venue: "uni-v3", expectedProfitUsdg6: 500000, estimatedGasCostUsdg6: 10000 }],
  });
  assert.equal(oldKernel.reason, "REJECTED_SUPERSEDED_KERNEL");

  const noEdge = runDeterministicHarvestTick({
    now: nyseOpen,
    navUsd: 100,
    sessionStartNavUsd: 100,
    quotes: [{ venue: "uni-v3", expectedProfitUsdg6: 1000, estimatedGasCostUsdg6: 2000 }],
  });
  assert.equal(noEdge.reason, "NO_POSITIVE_NET_EDGE");

  const good = runDeterministicHarvestTick({
    now: nyseOpen,
    navUsd: 100,
    sessionStartNavUsd: 100,
    targetAllocationBps: 1500,
    quotes: [{ venue: "uni-v3", expectedProfitUsdg6: 50000, estimatedGasCostUsdg6: 5000 }],
  });
  assert.equal(good.action, "EMIT_UNSIGNED_BUNDLE");
  assert.equal(good.route.netProfitUsdg6, 45000);
});

test("ORDER-0044: WorldStateIndexer ingests logs incrementally with node:sqlite cursor", () => {
  const idx = new WorldStateIndexer(":memory:");
  const addr = "0x01fA3743124aDd44A8E4Ccd2b1c053454Dd2A60C";
  const txHash = "0x" + "ab".repeat(32);
  const r1 = idx.ingestLogs(addr, [{ transactionHash: txHash, logIndex: 0, blockNumber: "0x100", topics: ["0x01"], data: "0x1234" }], 260);
  assert.equal(r1.inserted, 1);
  assert.equal(r1.cursor, 260);
  const r2 = idx.ingestLogs(addr, [{ transactionHash: txHash, logIndex: 0, blockNumber: "0x100", topics: ["0x01"], data: "0x1234" }], 270);
  assert.equal(r2.inserted, 0);
  assert.equal(idx.getCursor(addr), 270);
  assert.equal(idx.queryEvents({ contractAddress: addr }).length, 1);
  idx.close();
});
