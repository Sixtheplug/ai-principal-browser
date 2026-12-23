import test from "node:test";
import assert from "node:assert/strict";
import { Interface, parseEther } from "ethers";
import { createVM, runTx } from "@ethereumjs/vm";
import { Common, Mainnet, Hardfork } from "@ethereumjs/common";
import { createLegacyTx } from "@ethereumjs/tx";
import { createAccount, createAddressFromPrivateKey, hexToBytes, bytesToHex } from "@ethereumjs/util";
import { createBlock } from "@ethereumjs/block";

import { compileAll } from "../src/compile.mjs";

const compiled = compileAll();

const PK_SOV = hexToBytes("0x" + "aa".repeat(32));
const PK_OTHER = hexToBytes("0x" + "bb".repeat(32));
const ADDR_SOV = createAddressFromPrivateKey(PK_SOV);
const ADDR_OTHER = createAddressFromPrivateKey(PK_OTHER);
const TARGET_POOL = "0x000000000000000000000000000000000000cafe";
const SEL_SWAP = "0x12345678";
const SEL_DRAIN = "0xdeadbeef";

async function setupEnv() {
  const common = new Common({ chain: Mainnet, hardfork: Hardfork.Cancun });
  const vm = await createVM({ common });

  for (const addr of [ADDR_SOV, ADDR_OTHER]) {
    await vm.stateManager.putAccount(addr, createAccount({ balance: parseEther("10") }));
  }

  let currentTs = 1_766_400_000n;
  const nonces = new Map();

  async function sendTx({ pk = PK_SOV, from = ADDR_SOV, to, data = "0x", value = 0n }) {
    const key = from.toString();
    const nonce = nonces.get(key) ?? 0n;
    nonces.set(key, nonce + 1n);

    const tx = createLegacyTx(
      { nonce, gasPrice: 1_000_000_000n, gasLimit: 12_000_000n, to, value, data: hexToBytes(data) },
      { common }
    ).sign(pk);
    const block = createBlock({ header: { timestamp: currentTs, gasLimit: 30_000_000n } }, { common });
    return runTx(vm, { tx, block, skipBalance: false });
  }

  async function deploy(name, args = []) {
    const art = compiled[name];
    const iface = new Interface(art.abi);
    const encoded = args.length ? iface.encodeDeploy(args).slice(2) : "";
    const res = await sendTx({ data: art.bytecode + encoded });
    assert.equal(res.execResult.exceptionError, undefined, `Deploy ${name} failed`);
    return { address: res.createdAddress, iface };
  }

  async function call({ contract, fn, args = [], pk = PK_SOV, from = ADDR_SOV }) {
    const data = contract.iface.encodeFunctionData(fn, args);
    const res = await sendTx({ pk, from, to: contract.address, data });
    return {
      ok: !res.execResult.exceptionError,
      decoded: !res.execResult.exceptionError
        ? contract.iface.decodeFunctionResult(fn, bytesToHex(res.execResult.returnValue))
        : null,
    };
  }

  const arbSys = await deploy("MockArbSys");
  const arbGasInfo = await deploy("MockArbGasInfo");
  const seqFeed = await deploy("MockSequencerUptimeFeed");
  const stockToken = await deploy("MockERC8056", ["NVDA"]);
  const stockFeed = await deploy("MockStockTokenFeed");

  await call({ contract: seqFeed, fn: "setState", args: [0, currentTs - 7200n] });
  await call({ contract: stockFeed, fn: "setFeed", args: [100_00000000n, false, currentTs - 30n] });

  const params = {
    maxDailyDrawdownBps: 300,
    maxSingleAssetBps: 2000,
    offWindowMaxNotionalBps: 500,
    minGasRunwayWei: parseEther("0.1"),
    opExEpochBudget: parseEther("25"),
    opExEpochDurationSec: 86400,
    sequencerGracePeriodSec: 3600,
    oracleHeartbeatSec: 3600,
    maxOpsPerL2Block: 2,
  };

  const policy = await deploy("PrincipalBrowserPolicyModule", [
    ADDR_SOV.toString(),
    arbSys.address.toString(),
    arbGasInfo.address.toString(),
    seqFeed.address.toString(),
    parseEther("100000"),
    params,
  ]);

  await call({ contract: policy, fn: "setAllowedTargetSelector", args: [TARGET_POOL, SEL_SWAP, true] });
  await call({ contract: policy, fn: "registerStockTokenFeed", args: [stockToken.address.toString(), stockFeed.address.toString()] });

  return {
    vm,
    arbSys,
    seqFeed,
    stockToken,
    stockFeed,
    policy,
    call,
    advanceTime: (s) => { currentTs += BigInt(s); },
    getNow: () => currentTs,
  };
}

test("PrincipalBrowserPolicyModule compiles well below 96 KB cap", () => {
  assert.ok(compiled.PrincipalBrowserPolicyModule.deployedBytes > 0);
  assert.ok(compiled.PrincipalBrowserPolicyModule.deployedBytes <= 98_304);
});

test("Policy module enforces target+selector allowlist, ArbSys velocity cap, and non-sovereign rejection", async () => {
  const env = await setupEnv();

  // Unauthorized caller must revert
  let r = await env.call({
    contract: env.policy,
    fn: "validateExecution",
    args: [TARGET_POOL, SEL_SWAP, env.stockToken.address.toString(), parseEther("10"), false],
    pk: PK_OTHER,
    from: ADDR_OTHER,
  });
  assert.equal(r.ok, false);

  // Unapproved selector must revert
  r = await env.call({
    contract: env.policy,
    fn: "validateExecution",
    args: [TARGET_POOL, SEL_DRAIN, env.stockToken.address.toString(), parseEther("10"), false],
  });
  assert.equal(r.ok, false);

  // Allowed selector: 2 ops pass in same ArbSys L2 block, 3rd reverts
  for (let i = 0; i < 2; i += 1) {
    r = await env.call({
      contract: env.policy,
      fn: "validateExecution",
      args: [TARGET_POOL, SEL_SWAP, env.stockToken.address.toString(), parseEther("10"), false],
    });
    assert.equal(r.ok, true);
    assert.equal(r.decoded[0], true);
  }
  r = await env.call({
    contract: env.policy,
    fn: "validateExecution",
    args: [TARGET_POOL, SEL_SWAP, env.stockToken.address.toString(), parseEther("10"), false],
  });
  assert.equal(r.ok, false);

  // Advancing ArbSys block resets velocity counter
  await env.call({ contract: env.arbSys, fn: "setL2Block", args: [136_500_001n] });
  r = await env.call({
    contract: env.policy,
    fn: "validateExecution",
    args: [TARGET_POOL, SEL_SWAP, env.stockToken.address.toString(), parseEther("10"), false],
  });
  assert.equal(r.ok, true);
});

test("Policy module enforces ERC-8056 split normalization, oraclePaused(), off-window cap, drawdown halt, gas runway, and x402 epoch budget", async () => {
  const env = await setupEnv();

  // ERC-8056 10:1 split: underlying $100, multiplier 10e18 => $1,000 total-return token price
  await env.call({ contract: env.stockToken, fn: "setUiMultiplier", args: [parseEther("10")] });
  let r = await env.call({
    contract: env.policy,
    fn: "normalizeTotalReturnPriceUsd18",
    args: [env.stockToken.address.toString(), parseEther("100")],
  });
  assert.equal(r.decoded[0], parseEther("1000"));

  // oraclePaused() == true halts non-reducing execution
  await env.call({ contract: env.stockFeed, fn: "setFeed", args: [100_00000000n, true, env.getNow()] });
  r = await env.call({
    contract: env.policy,
    fn: "validateExecution",
    args: [TARGET_POOL, SEL_SWAP, env.stockToken.address.toString(), parseEther("10"), false],
  });
  assert.equal(r.ok, false);

  // Unpause; test off-window notional cap (5% = $5,000). 100 tokens * $100 = $10,000 -> blocked off-window
  await env.call({ contract: env.stockFeed, fn: "setFeed", args: [100_00000000n, false, env.getNow()] });
  await env.call({ contract: env.policy, fn: "setPrimaryLiquidityOpen", args: [false] });
  r = await env.call({
    contract: env.policy,
    fn: "validateExecution",
    args: [TARGET_POOL, SEL_SWAP, env.stockToken.address.toString(), parseEther("100"), false],
  });
  assert.equal(r.ok, false);

  // Drawdown halt (NAV drops 4% -> $96,000): new risk blocked, risk-reducing exit allowed
  await env.call({ contract: env.policy, fn: "setPrimaryLiquidityOpen", args: [true] });
  await env.call({ contract: env.policy, fn: "updateNav", args: [parseEther("96000")] });
  r = await env.call({
    contract: env.policy,
    fn: "validateExecution",
    args: [TARGET_POOL, SEL_SWAP, env.stockToken.address.toString(), parseEther("10"), false],
  });
  assert.equal(r.ok, false);
  await env.call({ contract: env.arbSys, fn: "setL2Block", args: [136_500_010n] });
  r = await env.call({
    contract: env.policy,
    fn: "validateExecution",
    args: [TARGET_POOL, SEL_SWAP, env.stockToken.address.toString(), parseEther("10"), true],
  });
  assert.equal(r.ok, true);

  // Gas runway check reverts when sovereign account balance < 0.1 ETH
  const curSov = await env.vm.stateManager.getAccount(ADDR_SOV);
  await env.vm.stateManager.putAccount(
    ADDR_SOV,
    createAccount({ nonce: curSov.nonce, balance: parseEther("0.05") })
  );
  r = await env.call({ contract: env.policy, fn: "checkGasRunway" });
  assert.equal(r.ok, false);

  // Restore balance (preserving nonce) & verify isolated x402 epoch budget
  const afterSov = await env.vm.stateManager.getAccount(ADDR_SOV);
  await env.vm.stateManager.putAccount(
    ADDR_SOV,
    createAccount({ nonce: afterSov.nonce, balance: parseEther("10") })
  );
  r = await env.call({ contract: env.policy, fn: "consumeOpExBudget", args: [parseEther("20")] });
  assert.equal(r.ok, true);
  assert.equal(r.decoded[0], parseEther("5"));
  r = await env.call({ contract: env.policy, fn: "consumeOpExBudget", args: [parseEther("10")] });
  assert.equal(r.ok, false);

  // Advance past 24h epoch -> budget resets
  env.advanceTime(86_401);
  r = await env.call({ contract: env.policy, fn: "consumeOpExBudget", args: [parseEther("10")] });
  assert.equal(r.ok, true);
  assert.equal(r.decoded[0], parseEther("15"));
});

test("Policy module supports address(0) sequencerUptimeFeed fallback while enforcing oraclePaused & upgradeability", async () => {
  const env = await setupEnv();
  let r = await env.call({
    contract: env.policy,
    fn: "setSequencerUptimeFeed",
    args: ["0x0000000000000000000000000000000000000000"],
  });
  assert.equal(r.ok, true);

  // Healthy feed passes when uptime feed is unset
  r = await env.call({
    contract: env.policy,
    fn: "readValidatedTokenPriceUsd18",
    args: [env.stockToken.address.toString()],
  });
  assert.equal(r.ok, true);
  assert.equal(r.decoded[0], parseEther("100"));

  // oraclePaused() still reverts
  await env.call({ contract: env.stockFeed, fn: "setFeed", args: [100_00000000n, true, env.getNow()] });
  r = await env.call({
    contract: env.policy,
    fn: "readValidatedTokenPriceUsd18",
    args: [env.stockToken.address.toString()],
  });
  assert.equal(r.ok, false);

  // Upgrading to a live feed re-enables sequencer down check
  await env.call({ contract: env.stockFeed, fn: "setFeed", args: [100_00000000n, false, env.getNow()] });
  await env.call({ contract: env.seqFeed, fn: "setState", args: [1, env.getNow()] });
  await env.call({
    contract: env.policy,
    fn: "setSequencerUptimeFeed",
    args: [env.seqFeed.address.toString()],
  });
  r = await env.call({
    contract: env.policy,
    fn: "readValidatedTokenPriceUsd18",
    args: [env.stockToken.address.toString()],
  });
  assert.equal(r.ok, false);
});
