import {
  BPS,
  CHAIN_ID,
  fail,
  loadRailConfig,
  requireAddress,
  requireUint,
  digestOf,
  uintWord,
  osFee,
  readWord,
  makeRpc,
  ethCall,
} from "./capital-rails-common.mjs";

const SEL = {
  principals: "0x8c42327e",
  isAttested: "0x7ca4e3d6",
  cumulativeScore: "0x6dd16391",
  feedbackCount: "0x1e7924f8",
  maxLtvBps: "0x1bfaae1d",
  nextFundedRepoId: "0x8c611717",
  getFundedRepo: "0x0e9a2caa",
};
const MAX_REPO_SCAN = 64n;
const BASE_LIMIT_USDG6 = 1_000_000n;
const LIMIT_PER_POINT_USDG6 = 250_000n;
const YEAR_SEC = 365n * 86_400n;

export async function queryCreditLine(agentId, { rpcCall, target } = {}) {
  const id = requireUint(agentId, "AGENT_ID", { min: 1n });
  const rail = loadRailConfig();
  const c = rail.contracts;
  if (target !== undefined) {
    const t = requireAddress(target, "TARGET", rail);
    if (t.toLowerCase() !== c.principalCreditBus.toLowerCase()) fail("UNSUPPORTED_TARGET", t);
  }
  const rpc = makeRpc(rpcCall, rail);
  const w = uintWord(id);
  const [identity, attested, score, feedback, ltv, nextRepo] = await Promise.all([
    ethCall(rpc, c.erc8004IdentityRegistry, SEL.principals, w),
    ethCall(rpc, c.teeAttestationValidator, SEL.isAttested, w),
    ethCall(rpc, c.erc8004ReputationRegistry, SEL.cumulativeScore, w),
    ethCall(rpc, c.erc8004ReputationRegistry, SEL.feedbackCount, w),
    ethCall(rpc, c.principalCreditBus, SEL.maxLtvBps),
    ethCall(rpc, c.principalCreditBus, SEL.nextFundedRepoId),
  ]);
  const account = `0x${readWord(identity, 0).toString(16).padStart(40, "0")}`;
  if (readWord(identity, 3) !== 1n || /^0x0{40}$/.test(account)) fail("UNREGISTERED_PRINCIPAL", id.toString());
  requireAddress(account, "SOVEREIGN_ACCOUNT", rail);
  if (readWord(attested, 0) !== 1n) fail("UNATTESTED_PRINCIPAL", id.toString());
  const reputation = BigInt.asIntN(256, readWord(score, 0));
  if (reputation < 0n) fail("REPUTATION_BELOW_THRESHOLD", reputation.toString());
  const maxLtvBps = readWord(ltv, 0);
  if (maxLtvBps === 0n || maxLtvBps > BPS) fail("INVALID_CREDIT_BUS_STATE");

  const next = readWord(nextRepo, 0);
  if (next < 1n || next - 1n > MAX_REPO_SCAN) fail("CREDIT_EXPOSURE_UNSCANNABLE", next.toString());
  const repos = [];
  for (let r = 1n; r < next; r++) repos.push(ethCall(rpc, c.principalCreditBus, SEL.getFundedRepo, uintWord(r)));
  let outstanding = 0n;
  for (const repo of await Promise.all(repos)) {
    if (readWord(repo, 1) === id && readWord(repo, 9) === 0n) outstanding += readWord(repo, 6) + readWord(repo, 7);
  }

  const limit = BASE_LIMIT_USDG6 + reputation * LIMIT_PER_POINT_USDG6;
  const available = limit > outstanding ? limit - outstanding : 0n;
  const terms = {
    chainId: CHAIN_ID,
    agentId: id.toString(),
    sovereignAccount: account,
    creditBus: c.principalCreditBus,
    reputationScore: reputation.toString(),
    feedbackCount: readWord(feedback, 0).toString(),
    maxLtvBps: Number(maxLtvBps),
    creditLimitUsdg6: limit.toString(),
    outstandingUsdg6: outstanding.toString(),
    availableUsdg6: available.toString(),
    maintenanceFeeBps: 300,
    requiresCollateral: true,
  };
  return { ok: true, ...terms, termsDigest: digestOf(terms) };
}

export function quoteComputeFuture({ gpuHours, deliveryTs, spotPricePerGpuHourUsdg6, maxSlippageBps, nowSec } = {}) {
  const now = nowSec === undefined ? BigInt(Math.floor(Date.now() / 1000)) : requireUint(nowSec, "NOW", { min: 1n });
  const hours = requireUint(gpuHours, "GPU_HOURS", { min: 1n, max: 10_000_000n });
  const delivery = requireUint(deliveryTs, "DELIVERY_TS", { min: 1n });
  if (delivery <= now) fail("INVALID_DELIVERY_TS", "deliveryTs must be in the future");
  const tenor = delivery - now;
  if (tenor > YEAR_SEC) fail("INVALID_DELIVERY_TS", "tenor exceeds one year");
  const spot = requireUint(spotPricePerGpuHourUsdg6, "SPOT_PRICE", { min: 1n, max: 10n ** 15n });
  const slippage = requireUint(maxSlippageBps, "MAX_SLIPPAGE_BPS", { min: 0n, max: 5_000n });

  // Carry of 5% annualised plus a 1% annualised hedge premium, rounded up in USDG6.
  const carryBps = (500n * tenor + YEAR_SEC - 1n) / YEAR_SEC;
  const hedgeBps = (100n * tenor + YEAR_SEC - 1n) / YEAR_SEC + 10n;
  const forward = (spot * (BPS + carryBps) + BPS - 1n) / BPS;
  const notional = forward * hours;
  const hedgePremium = (notional * hedgeBps + BPS - 1n) / BPS;
  const quote = {
    chainId: CHAIN_ID,
    gpuHours: hours.toString(),
    deliveryTs: delivery.toString(),
    quotedAt: now.toString(),
    spotPricePerGpuHourUsdg6: spot.toString(),
    forwardPricePerGpuHourUsdg6: forward.toString(),
    maxFillPricePerGpuHourUsdg6: ((forward * (BPS + slippage)) / BPS).toString(),
    notionalUsdg6: notional.toString(),
    hedgePremiumUsdg6: hedgePremium.toString(),
    osFeeUsdg6: osFee(hedgePremium).toString(),
    maxSlippageBps: Number(slippage),
  };
  return { ok: true, ...quote, quoteDigest: digestOf(quote) };
}

export function underwriteSlashCoverage({
  coveredAgentId,
  coverageUsdg6,
  premiumBps,
  underwriterBalanceUsdg6,
  solvencyFloorUsdg6,
  coveredAddress,
  underwriterAddress,
  target,
} = {}) {
  const rail = loadRailConfig();
  const id = requireUint(coveredAgentId, "COVERED_AGENT_ID", { min: 1n });
  const coverage = requireUint(coverageUsdg6, "COVERAGE", { min: 1n });
  const bps = requireUint(premiumBps, "PREMIUM_BPS", { min: 1n, max: 5_000n });
  const balance = requireUint(underwriterBalanceUsdg6, "UNDERWRITER_BALANCE");
  const floor = requireUint(solvencyFloorUsdg6, "SOLVENCY_FLOOR");
  const check = (v, label) => (v === undefined ? null : requireAddress(v, label, rail).toLowerCase());
  const covered = check(coveredAddress, "COVERED_ADDRESS");
  const underwriter = check(underwriterAddress, "UNDERWRITER_ADDRESS");
  const venue = check(target, "TARGET") ?? rail.contracts.escrowArbitrator.toLowerCase();
  if (balance < coverage + floor) fail("SOLVENCY_FLOOR_BREACH");
  const premium = (coverage * bps + BPS - 1n) / BPS;
  const fee = osFee(premium);
  const commitment = {
    chainId: CHAIN_ID,
    kind: "SLASH_COVERAGE",
    coveredAgentId: id.toString(),
    coveredAddress: covered,
    underwriterAddress: underwriter,
    arbitrator: venue,
    coverageUsdg6: coverage.toString(),
    premiumBps: Number(bps),
    premiumUsdg6: premium.toString(),
    osFeeUsdg6: fee.toString(),
    netPremiumUsdg6: (premium - fee).toString(),
    solvencyFloorUsdg6: floor.toString(),
    remainingFreeBalanceUsdg6: (balance - coverage).toString(),
  };
  return { ok: true, ...commitment, commitmentDigest: digestOf(commitment) };
}
