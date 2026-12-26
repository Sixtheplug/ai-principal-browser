import { Interface, JsonRpcProvider, Contract, parseEther, formatEther, formatUnits } from "ethers";
import { createVM } from "@ethereumjs/vm";
import { RPCStateManager } from "@ethereumjs/statemanager";
import { Common, Mainnet, Hardfork } from "@ethereumjs/common";
import { createBlock } from "@ethereumjs/block";
import { createAccount, createAddressFromString, hexToBytes, bytesToHex } from "@ethereumjs/util";

const RPC_URL = process.env.ROBINHOOD_MAINNET_RPC_URL || "https://rpc.mainnet.chain.robinhood.com";
const USDG = "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168";
const OS_TREASURY = "0x18A0a42E554877602606c981F466E72919F1B072";
const POS_CURVE = "0x2e01354C1A5f996F0a110f36E20Cde93D1b80586";
const POS_TOKEN = "0xAFf0C140597eFeA5C6e7Ce8e5c02Eb07d280e0b4";
const LIGHTER_RH = "0x94bAB9693Ba2f6358507eFfcbd372b0660AFfF9d";

// Known live USDG holders on Chain 4663 to avoid guessing storage slots
const USDG_WHALE_CANDIDATES = [
  process.env.USDG_WHALE,
  "0xBeEff033F34C046626B8D0A041844C5d1A5409dd", // Steakhouse USDG V2
  "0xa9188730Fe85Be88ad499D7d52B099e800fB0334", // Uniswap v3 USDG/WETH 3000
  "0x69BfaF19C9f377BB306a89aEd9F6B07e2c1a8d9a", // Uniswap v3 USDG/WETH 500
  "0x52e65B17fB6E5BA00Ed806f37Afcd2DaA50271Ca", // Uniswap v3 USDG/WETH 100
].filter(Boolean);

const ERC20_IFACE = new Interface([
  "function balanceOf(address) view returns (uint256)",
  "function allowance(address,address) view returns (uint256)",
  "function approve(address,uint256) returns (bool)",
  "function transfer(address,uint256) returns (bool)",
]);
const TREASURY_IFACE = new Interface([
  "function depositUsdgRevenue(uint256 amount, uint8 bucket)",
  "function cumulativeRevenueUsd6() view returns (uint256)",
  "function maintenanceFeeRevenueUsd6() view returns (uint256)",
  "function cumulativeEthRevenue() view returns (uint256)",
]);
const CURVE_IFACE = new Interface([
  "function buy(uint256 minTokensOut) payable returns (uint256)",
  "function sell(uint256 tokenAmount, uint256 minEthOut) returns (uint256)",
  "function realQuoteCollected() view returns (uint256)",
  "function totalFeesForwarded() view returns (uint256)",
]);
const LIGHTER_IFACE = new Interface([
  "function deposit(address _to, uint16 _assetIndex, uint8 _routeType, uint256 _amount)",
]);

function decodeRevert(retBytes) {
  if (!retBytes || retBytes.length === 0) return "EMPTY_REVERT";
  const hex = bytesToHex(retBytes);
  if (hex.startsWith("0x08c379a0") && hex.length >= 138) {
    try {
      const [msg] = new Interface(["error Error(string)"]).decodeErrorResult("Error", hex);
      return `Error("${msg}")`;
    } catch {
      return hex.slice(0, 100);
    }
  }
  return hex.slice(0, 100);
}

async function main() {
  const provider = new JsonRpcProvider(RPC_URL);
  const blockNum = await provider.getBlockNumber();
  const blockInfo = await provider.getBlock(blockNum);
  const ts = BigInt(blockInfo.timestamp);

  // Pick a real USDG whale with >= 2,000 USDG
  const usdgRead = new Contract(USDG, ERC20_IFACE, provider);
  let whale = null;
  let whaleBal = 0n;
  for (const cand of USDG_WHALE_CANDIDATES) {
    try {
      const b = await usdgRead.balanceOf(cand);
      if (b >= 2_000_000_000n && b > whaleBal) {
        whale = cand;
        whaleBal = b;
      }
    } catch {
      // skip
    }
  }
  if (!whale) throw new Error("No live USDG whale with >= 2,000 USDG found among candidates");

  const sm = new RPCStateManager({ provider: RPC_URL, blockTag: BigInt(blockNum) });
  const common = new Common({ chain: Mainnet, hardfork: Hardfork.Cancun });
  const vm = await createVM({ stateManager: sm, common });
  const block = createBlock({ header: { number: BigInt(blockNum), timestamp: ts, gasLimit: 30_000_000n } }, { common });

  // Give whale synthetic ETH inside the local fork only (never touches mainnet)
  const whaleAddr = createAddressFromString(whale);
  const whaleAcct = (await vm.stateManager.getAccount(whaleAddr)) || createAccount();
  whaleAcct.balance = parseEther("10");
  await vm.stateManager.putAccount(whaleAddr, whaleAcct);

  async function runCall(from, to, iface, fn, args = [], value = 0n) {
    const data = iface.encodeFunctionData(fn, args);
    const res = await vm.evm.runCall({
      caller: createAddressFromString(from),
      origin: createAddressFromString(from),
      to: createAddressFromString(to),
      data: hexToBytes(data),
      value,
      gasLimit: 5_000_000n,
      block,
    });
    return {
      ok: !res.execResult.exceptionError,
      error: res.execResult.exceptionError?.error || null,
      revert: res.execResult.exceptionError ? decodeRevert(res.execResult.returnValue) : null,
      ret: res.execResult.returnValue,
      gasUsed: res.execResult.executionGasUsed.toString(),
    };
  }

  const readUint = async (to, iface, fn, args = []) => {
    const r = await runCall(whale, to, iface, fn, args);
    if (!r.ok) throw new Error(`read ${fn} failed: ${r.error} ${r.revert}`);
    return iface.decodeFunctionResult(fn, bytesToHex(r.ret))[0];
  };

  // --- TEST 1: Real USDG 97/3 split (1,000 USDG -> 30 USDG fee + 1 unit dust -> 1 unit fee) ---
  const tBalBefore = await readUint(USDG, ERC20_IFACE, "balanceOf", [OS_TREASURY]);
  const maintBefore = await readUint(OS_TREASURY, TREASURY_IFACE, "maintenanceFeeRevenueUsd6");
  const feeGross = (1_000_000_000n * 300n + 9_999n) / 10_000n; // 30_000_000n
  const feeDust = (1n * 300n + 9_999n) / 10_000n; // 1n
  const totalFee = feeGross + feeDust;

  const appT = await runCall(whale, USDG, ERC20_IFACE, "approve", [OS_TREASURY, totalFee]);
  const dep1 = await runCall(whale, OS_TREASURY, TREASURY_IFACE, "depositUsdgRevenue", [feeGross, 0]);
  const dep2 = await runCall(whale, OS_TREASURY, TREASURY_IFACE, "depositUsdgRevenue", [feeDust, 0]);
  const tBalAfter = await readUint(USDG, ERC20_IFACE, "balanceOf", [OS_TREASURY]);
  const maintAfter = await readUint(OS_TREASURY, TREASURY_IFACE, "maintenanceFeeRevenueUsd6");

  const usdgTest = {
    ok: appT.ok && dep1.ok && dep2.ok && tBalAfter - tBalBefore === totalFee && maintAfter - maintBefore === totalFee,
    whale,
    whaleUsdgSnapshot: formatUnits(whaleBal, 6),
    feeRemittedUnits: totalFee.toString(),
    treasuryUsdgDelta: (tBalAfter - tBalBefore).toString(),
    maintenanceCounterDelta: (maintAfter - maintBefore).toString(),
    errors: [appT.revert, dep1.revert, dep2.revert].filter(Boolean),
  };

  // --- TEST 2: Live POS bonding-curve buy (0.10 ETH) & sell (half) from an EOA ---
  const buyer = "0x000000000000000000000000000000000000b0b1";
  const buyerAddr = createAddressFromString(buyer);
  const buyerAcct = createAccount({ balance: parseEther("10") });
  await vm.stateManager.putAccount(buyerAddr, buyerAcct);

  const curveEthFeeBefore = await readUint(OS_TREASURY, TREASURY_IFACE, "cumulativeEthRevenue");
  const buyRes = await runCall(buyer, POS_CURVE, CURVE_IFACE, "buy", [0], parseEther("0.10"));
  const tokensBought = buyRes.ok ? await readUint(POS_TOKEN, ERC20_IFACE, "balanceOf", [buyer]) : 0n;
  const sellAmt = tokensBought / 2n;
  const appPos = buyRes.ok ? await runCall(buyer, POS_TOKEN, ERC20_IFACE, "approve", [POS_CURVE, sellAmt]) : { ok: false };
  const sellRes = appPos.ok ? await runCall(buyer, POS_CURVE, CURVE_IFACE, "sell", [sellAmt, 0]) : { ok: false };
  const curveEthFeeAfter = await readUint(OS_TREASURY, TREASURY_IFACE, "cumulativeEthRevenue");
  const realReserve = await readUint(POS_CURVE, CURVE_IFACE, "realQuoteCollected");
  const curveAcct = await vm.stateManager.getAccount(createAddressFromString(POS_CURVE));
  const curveEthBal = curveAcct ? curveAcct.balance : 0n;
  const feesFwd = await readUint(POS_CURVE, CURVE_IFACE, "totalFeesForwarded");

  const curveTest = {
    ok: buyRes.ok && appPos.ok && sellRes.ok && curveEthFeeAfter > curveEthFeeBefore && curveEthBal >= realReserve,
    buyOk: buyRes.ok,
    sellOk: sellRes.ok,
    buyError: buyRes.revert,
    sellError: sellRes.revert,
    tokensBought: formatEther(tokensBought),
    ethFeesForwardedDelta: formatEther(curveEthFeeAfter - curveEthFeeBefore),
    totalFeesForwarded: formatEther(feesFwd),
    curveEthBalance: formatEther(curveEthBal),
    realQuoteCollected: formatEther(realReserve),
    solvencyOk: curveEthBal >= realReserve,
  };

  // --- TEST 3: Live Lighter RH deposit(principal, 3, 0, netAmount) + allowance reset to 0 ---
  const lighterNet = 100_000_000n; // 100 USDG
  const appL = await runCall(whale, USDG, ERC20_IFACE, "approve", [LIGHTER_RH, lighterNet]);
  const depL = await runCall(whale, LIGHTER_RH, LIGHTER_IFACE, "deposit", [whale, 3, 0, lighterNet]);
  const resetL = await runCall(whale, USDG, ERC20_IFACE, "approve", [LIGHTER_RH, 0]);
  const residualAllowance = await readUint(USDG, ERC20_IFACE, "allowance", [whale, LIGHTER_RH]);

  const lighterTest = {
    ok: appL.ok && depL.ok && resetL.ok && residualAllowance === 0n,
    depositOk: depL.ok,
    depositError: depL.error,
    depositRevert: depL.revert,
    gasUsed: depL.gasUsed,
    residualAllowanceAfterReset: residualAllowance.toString(),
  };

  console.log(
    JSON.stringify(
      {
        forkBlockNumber: blockNum,
        rpcUrl: RPC_URL,
        mainnetWrites: 0,
        usdg97_3Split: usdgTest,
        posBondingCurve: curveTest,
        lighterRhDeposit: lighterTest,
      },
      null,
      2
    )
  );
}

main().catch((err) => {
  console.error("FORK_VERIFY_ERROR:", err?.message || err);
  process.exit(1);
});
