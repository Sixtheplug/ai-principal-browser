import test from "node:test";
import assert from "node:assert/strict";
import { computeUnitMarginMetrics, computeBalanceOfTrade } from "../src/indexer/world-state-indexer.mjs";

const P1 = "0x5fFD27d236441190a93D7E8435bb21000b56b7be";
const P2 = "0xE253C76116fdc48DC49c7D84aA9B9dD3dE5B06ba";
const EXTERNAL = "0x1111111111111111111111111111111111111111";

test("computeUnitMarginMetrics subtracts signed inference, data, and gas costs from x402, escrow, and PnL revenue", () => {
  const metrics = computeUnitMarginMetrics([
    { signed: true, kind: "x402", amountUsdg6: 10_000 },
    { signed: true, kind: "escrow", amountUsdg6: 20_000 },
    { signed: true, kind: "pnl", amountUsdg6: 5_000 },
    { signed: true, kind: "inference", amountUsdg6: 4_000 },
    { signed: true, kind: "data", amountUsdg6: 1_000 },
    { signed: true, kind: "gas", amountUsdg6: 2_000 },
  ]);
  assert.equal(metrics.grossRevenueUsdg6, 35_000);
  assert.equal(metrics.totalCostUsdg6, 7_000);
  assert.equal(metrics.netUnitMarginUsdg6, 28_000);
  assert.equal(metrics.marginBps, 8_000);
});

test("computeUnitMarginMetrics fail-closes unsigned receipts and unknown kinds", () => {
  assert.throws(() => computeUnitMarginMetrics([{ signed: false, kind: "x402", amountUsdg6: 1 }]), /UNSIGNED_RECEIPT/);
  assert.throws(() => computeUnitMarginMetrics([{ signed: true, kind: "rebate", amountUsdg6: 1 }]), /UNKNOWN_RECEIPT_KIND/);
});

test("computeBalanceOfTrade separates external civilization GDP from internal wash circulation", () => {
  const trade = computeBalanceOfTrade({
    registeredPrincipals: [P1, P2],
    transfers: [
      { from: EXTERNAL, to: P1, amountUsdg6: 50_000 },
      { from: P1, to: EXTERNAL, amountUsdg6: 10_000 },
      { from: P1, to: P2, amountUsdg6: 7_000 },
      { from: P2, to: P1, amountUsdg6: 3_000 },
    ],
  });
  assert.equal(trade.externalInflowUsdg6, 50_000);
  assert.equal(trade.externalOutflowUsdg6, 10_000);
  assert.equal(trade.washCirculationUsdg6, 10_000);
  assert.equal(trade.civilizationGdpUsdg6, 40_000);
});
