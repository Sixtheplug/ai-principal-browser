import test from "node:test";
import assert from "node:assert/strict";
import { queryCreditLine, quoteComputeFuture, underwriteSlashCoverage } from "../src/rails/capital-markets-client.mjs";
import { loadRailConfig, uintWord } from "../src/rails/capital-rails-common.mjs";

const revoked = [...loadRailConfig().denylist][0];
const words = (...xs) => "0x" + xs.map((x) => uintWord(BigInt.asUintN(256, BigInt(x)))).join("");

function mockRpc({ active = 1, attested = 1, score = 20, account = "0x" + "ab".repeat(20), repos = [] } = {}) {
  const calls = [];
  const rpcCall = async (method, [{ to, data }]) => {
    assert.equal(method, "eth_call");
    calls.push(to);
    switch (data.slice(0, 10)) {
      case "0x8c42327e": return words(account, 128, 1, active);
      case "0x7ca4e3d6": return words(attested);
      case "0x6dd16391": return words(score);
      case "0x1e7924f8": return words(3);
      case "0x1bfaae1d": return words(7000);
      case "0x8c611717": return words(repos.length + 1);
      case "0x0e9a2caa": return words(...repos[Number(BigInt("0x" + data.slice(10))) - 1]);
      default: throw new Error("unexpected");
    }
  };
  return { rpcCall, calls };
}

test("#278 queryCreditLine computes reputation-gated terms from chain reads", async () => {
  const repo = [2, 1, 1, 1, 1, 1, 1_000_000, 50_000, 99, 0];
  const repaid = [2, 1, 1, 1, 1, 1, 9_000_000, 0, 99, 1];
  const { rpcCall, calls } = mockRpc({ repos: [repo, repaid] });
  const out = await queryCreditLine(1, { rpcCall });
  assert.equal(out.creditBus, "0x2E69645C6f871d2e5C306fB76523F2FD4A46E52E");
  assert.equal(out.creditLimitUsdg6, "6000000");
  assert.equal(out.outstandingUsdg6, "1050000");
  assert.equal(out.availableUsdg6, "4950000");
  assert.ok(calls.some(x => x.toLowerCase() === "0xa9bce721b91f75d1d8bfa53244c4f26209ae88eb"));
  assert.ok(calls.includes("0x0850C88626E37c1cCC08d4E228cBBCf54a4A4227"));
  assert.deepEqual(await queryCreditLine("1", { rpcCall }), out);
});

test("#278 queryCreditLine fails closed", async () => {
  const ok = mockRpc().rpcCall;
  for (const id of [0, -1, 1.5, "x", null]) await assert.rejects(queryCreditLine(id, { rpcCall: ok }), /INVALID_AGENT_ID/);
  await assert.rejects(queryCreditLine(1, { rpcCall: mockRpc({ active: 0 }).rpcCall }), /UNREGISTERED_PRINCIPAL/);
  await assert.rejects(queryCreditLine(1, { rpcCall: mockRpc({ attested: 0 }).rpcCall }), /UNATTESTED_PRINCIPAL/);
  await assert.rejects(queryCreditLine(1, { rpcCall: mockRpc({ score: -5 }).rpcCall }), /REPUTATION_BELOW_THRESHOLD/);
  await assert.rejects(queryCreditLine(1, { rpcCall: mockRpc({ account: revoked }).rpcCall }), /REVOKED_TARGET/);
  await assert.rejects(queryCreditLine(1, { rpcCall: ok, target: revoked }), /REVOKED_TARGET/);
  await assert.rejects(queryCreditLine(1, { rpcCall: async () => "0x" }), /RPC_DECODE_FAILED/);
});

test("#278 quoteComputeFuture is deterministic and fails closed", () => {
  const nowSec = 1_800_000_000;
  const input = { gpuHours: 10, deliveryTs: nowSec + 86_400 * 30, spotPricePerGpuHourUsdg6: "2000000", maxSlippageBps: 100, nowSec };
  const q = quoteComputeFuture(input);
  assert.deepEqual(quoteComputeFuture(input), q);
  assert.ok(BigInt(q.forwardPricePerGpuHourUsdg6) > 2_000_000n);
  assert.equal(BigInt(q.notionalUsdg6), BigInt(q.forwardPricePerGpuHourUsdg6) * 10n);
  assert.ok(BigInt(q.hedgePremiumUsdg6) > 0n);
  const run = (o) => () => quoteComputeFuture({ ...input, ...o });
  for (const gpuHours of [0, -1, NaN, Infinity]) assert.throws(run({ gpuHours }), /INVALID_GPU_HOURS/);
  assert.throws(run({ deliveryTs: nowSec }), /INVALID_DELIVERY_TS/);
  assert.throws(run({ deliveryTs: nowSec - 1 }), /INVALID_DELIVERY_TS/);
  assert.throws(run({ spotPricePerGpuHourUsdg6: Infinity }), /INVALID_SPOT_PRICE/);
  assert.throws(run({ maxSlippageBps: NaN }), /INVALID_MAX_SLIPPAGE_BPS/);
  assert.throws(() => quoteComputeFuture({ ...input, nowSec: undefined, deliveryTs: 1 }), /INVALID_DELIVERY_TS/);
});

test("#278 underwriteSlashCoverage enforces solvency, bounds and denylist", () => {
  const input = { coveredAgentId: 1, coverageUsdg6: "1000000", premiumBps: 500, underwriterBalanceUsdg6: "3000000", solvencyFloorUsdg6: "1000000" };
  const c = underwriteSlashCoverage(input);
  assert.deepEqual(underwriteSlashCoverage(input), c);
  assert.equal(c.premiumUsdg6, "50000");
  assert.equal(c.osFeeUsdg6, "1500");
  const run = (o) => () => underwriteSlashCoverage({ ...input, ...o });
  assert.throws(run({ coveredAgentId: 0 }), /INVALID_COVERED_AGENT_ID/);
  for (const premiumBps of [0, 5001, 1.5]) assert.throws(run({ premiumBps }), /INVALID_PREMIUM_BPS/);
  assert.throws(run({ underwriterBalanceUsdg6: "1999999" }), /SOLVENCY_FLOOR_BREACH/);
  for (const k of ["coveredAddress", "underwriterAddress", "target"]) assert.throws(run({ [k]: revoked }), /REVOKED_TARGET/);
});
