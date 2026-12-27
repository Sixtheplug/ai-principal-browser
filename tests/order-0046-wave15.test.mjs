import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { selectBestVenueRoute } from "../src/harvester/multi-venue-router.mjs";
import { isNysePrimarySessionOpen } from "../src/harvester/deterministic-harvester.mjs";
import { evaluateSwarmCounterparty, buildSwarmTransmission } from "../src/browser/swarm-coordination.mjs";
import { persistLocalSnapshot, evaluateHeartbeatStatus } from "../src/state/continuity-engine.mjs";
import { WorldStateIndexer } from "../src/indexer/world-state-indexer.mjs";

test("ORDER-0046 (#258): selectBestVenueRoute ranks strictly by netProfitUsdg6 > 0 after gas", () => {
  const res = selectBestVenueRoute({
    quotes: [
      { venue: "high-gross-loss", expectedProfitUsdg6: 1500, estimatedGasCostUsdg6: 1700 }, // net -200
      { venue: "positive-net", expectedProfitUsdg6: 1000, estimatedGasCostUsdg6: 200 },     // net +800
      { venue: "smaller-net", expectedProfitUsdg6: 900, estimatedGasCostUsdg6: 400 },       // net +500
    ],
  });
  assert.equal(res.ok, true);
  assert.equal(res.venue, "positive-net");
  assert.equal(res.netProfitUsdg6, 800);

  const allNeg = selectBestVenueRoute({
    quotes: [{ venue: "loss", expectedProfitUsdg6: 100, estimatedGasCostUsdg6: 500 }],
  });
  assert.equal(allNeg.ok, false);
  assert.equal(allNeg.verdict, "NO_POSITIVE_NET_EDGE");
});

test("ORDER-0046 (#259): isNysePrimarySessionOpen enforces full observed/floating holidays & 13:00 ET early closes", () => {
  // 2026-07-03 (Fri) observed Independence Day -> CLOSED
  assert.equal(isNysePrimarySessionOpen(new Date("2026-07-03T15:00:00Z")), false);
  // 2026-01-19 (Mon) MLK Day -> CLOSED
  assert.equal(isNysePrimarySessionOpen(new Date("2026-01-19T15:00:00Z")), false);
  // 2026-02-16 (Mon) Presidents' Day -> CLOSED
  assert.equal(isNysePrimarySessionOpen(new Date("2026-02-16T15:00:00Z")), false);
  // 2026-04-03 (Fri) Good Friday -> CLOSED
  assert.equal(isNysePrimarySessionOpen(new Date("2026-04-03T15:00:00Z")), false);
  // 2026-11-26 (Thu) Thanksgiving -> CLOSED
  assert.equal(isNysePrimarySessionOpen(new Date("2026-11-26T15:00:00Z")), false);
  // 2026-11-27 (Fri) Black Friday early close 13:00 ET: 12:30 ET (17:30 UTC) OPEN, 13:30 ET (18:30 UTC) CLOSED
  assert.equal(isNysePrimarySessionOpen(new Date("2026-11-27T17:30:00Z")), true);
  assert.equal(isNysePrimarySessionOpen(new Date("2026-11-27T18:30:00Z")), false);
  // 2026-12-24 (Thu) Christmas Eve early close 13:00 ET
  assert.equal(isNysePrimarySessionOpen(new Date("2026-12-24T17:30:00Z")), true);
  assert.equal(isNysePrimarySessionOpen(new Date("2026-12-24T18:30:00Z")), false);
  // Normal Wednesday 11:00 ET (16:00 UTC in winter / 15:00 UTC in summer) -> OPEN
  assert.equal(isNysePrimarySessionOpen(new Date("2026-06-10T15:00:00Z")), true);
});

test("ORDER-0046 (#260): evaluateSwarmCounterparty fails closed on zero/burn/denylisted addresses & invalid reputation", () => {
  const base = { active: true, serviceActive: true, isAttested: true, agentId: 2, reputationScore: 90 };
  const zeroAddr = "0x" + "0".repeat(40);
  const burnAddr = "0x" + "0".repeat(36) + "dEaD";
  const oldX402 = "0x2A95" + "107D2cc16F9D52F0C6D7BA40eb10A096C069";

  assert.equal(evaluateSwarmCounterparty({ ...base, sovereignAccount: zeroAddr }).allowed, false);
  assert.equal(evaluateSwarmCounterparty({ ...base, sovereignAccount: burnAddr }).allowed, false);
  assert.equal(evaluateSwarmCounterparty({ ...base, sovereignAccount: oldX402 }).allowed, false);

  for (const badRep of [NaN, null, "", "   ", {}, [], true]) {
    const r = evaluateSwarmCounterparty(
      { ...base, sovereignAccount: "0x5fFD27d236441190a93D7E8435bb21000b56b7be", reputationScore: badRep },
      { minReputationScore: 50 }
    );
    assert.equal(r.allowed, false, `badRep=${String(badRep)} must fail closed`);
  }

  assert.throws(() =>
    buildSwarmTransmission({ fromAgentId: 1, toPeer: { ...base, sovereignAccount: zeroAddr }, taskSpec: {}, grossAmountUsdg6: 1_000_000 })
  );
});

test("ORDER-0046 (#292): continuity-engine blocks path traversal CIDs & NaN timestamps", () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "apb-cont-"));
  try {
    for (const badCid of ["../../etc/passwd", "../evil", "a/b/c", "short", "bad\x00cid1234"]) {
      assert.throws(() => persistLocalSnapshot({ cid: badCid }, tmpDir), /CONTINUITY_INVALID_CID/);
    }
    const okPath = persistLocalSnapshot({ cid: "cidv1-sha256-abcdef123456", stateRoot: "0x01" }, tmpDir);
    assert.ok(fs.existsSync(okPath));

    const badHb = evaluateHeartbeatStatus({ anchoredAtSec: "not-a-number", ttlSec: 100, nowSec: 50 });
    assert.equal(badHb.needsAnchor, true);
    assert.equal(Number.isFinite(badHb.remainingSec), true);
    assert.equal(badHb.reason, "INVALID_TIMESTAMP");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("ORDER-0046 (#293): WorldStateIndexer persists topic1-3, uses atomic tx, and rejects malformed logs", () => {
  const idx = new WorldStateIndexer(":memory:");
  try {
    const contract = "0x01fA3743124aDd44A8E4Ccd2b1c053454Dd2A60C";
    const goodTx = "0x" + "aa".repeat(32);
    const badTx = "not-a-tx";

    // Atomic rollback: bad second log must NOT commit first log or advance cursor
    assert.throws(() =>
      idx.ingestLogs(
        contract,
        [
          { transactionHash: goodTx, blockNumber: 100, logIndex: 0, topics: ["0x01", "0x02", "0x03", "0x04"], data: "0x" },
          { transactionHash: badTx, blockNumber: 101, logIndex: 0, topics: ["0x01"], data: "0x" },
        ],
        101,
        100
      )
    );
    assert.equal(idx.getCursor(contract), 0);
    assert.equal(idx.queryEvents({ contractAddress: contract }).length, 0);

    // Valid batch persists topic1..3 and rejects toBlock < fromBlock
    assert.throws(() => idx.ingestLogs(contract, [], 90, 100));
    const res = idx.ingestLogs(
      contract,
      [{ transactionHash: goodTx, blockNumber: "0x64", logIndex: "0x0", topics: ["0x01", "0x02", "0x03", "0x04"], data: "0x12" }],
      105,
      100
    );
    assert.equal(res.inserted, 1);
    assert.equal(res.cursor, 105);
    const rows = idx.queryEvents({ contractAddress: contract, topic1: "0x02", topic2: "0x03", topic3: "0x04" });
    assert.equal(rows.length, 1);
    assert.equal(rows[0].topic3, "0x04");
  } finally {
    idx.close();
  }
});
