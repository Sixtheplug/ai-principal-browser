import crypto from "node:crypto";
import { Wallet, JsonRpcProvider } from "ethers";
import {
  deriveLighterKeypair,
  createLighterAuthToken,
  signLighterCreateOrder,
  signLighterCancelOrder,
} from "./lighter-wasm.mjs";

const DEFAULT_RPC_URL = "https://rpc.mainnet.chain.robinhood.com";
const DEFAULT_CHAIN_ID = 4663;
const DEFAULT_FALLBACK_GAS_LIMIT = 250_000n;
const DEFAULT_FALLBACK_MAX_FEE = 30_000_000n;
const ERC20_TRANSFER_SELECTOR = "0xa9059cbb";

// Canonical Robinhood Chain (4663) active v3.1.1-hybrid contracts + USDG/WETH (zero supersededV310 targets — ORDER-0015 #62)
const CANONICAL_ALLOWED_TARGETS = new Set(
  [
    "0x5fc5360d0400a0fd4f2af552add042d716f1d168", // USDG
    "0x0bd7d308f8e1639fab988df18a8011f41eacad73", // WETH
    "0xe3ed39b0dfc8f9957881e5c2f60e427b4a7271fe", // NotarizedRegistry
    "0x18a0a42e554877602606c981f466e72919f1b072", // OSTreasuryRouter
    "0x609e2ddae15415b2204fa790f8120a36b012ba39", // ERC8004ValidationRegistry
    "0xe991c3263746126295886c60f9809d8ce49659fd", // DriverPackageStore (v3.1.2)
    "0x2e69645c6f871d2e5c306fb76523f2fd4a46e52e", // PrincipalCreditBus (ORDER-0064)
    "0x847fc435f289648fd2e708c89a73afdf533d52e4", // PrincipalBrowserPolicyModule (ORDER-0064, view-only)
    "0x575a867c2c91274de650a21ed1d287da7dc2fb50", // UniswapStockSwapDriver
    "0xb8cf2bd3a71c4b0b102e5c7749065cba43924ad1", // LighterHedgeDriver
    "0xe8bacff5f7d4f6dea502629363184023966b057f", // SubAgentEscrowDriver
    "0x250baacc9ea93fe166a00970e87bf05373214378", // MorphoYieldDriver
    "0x7e0a6c90e4348ed062eb60adf966497c43ee4066", // Stage0StipendVault
    "0xaaaafe5479e136098cf4b9971ff9386ed050d930", // IntelTDXDCAPVerifier (view-only)
    "0x01fa3743124add44a8e4ccd2b1c053454dd2a60c", // StateAnchor (Wave D)
    "0x6c4fcd4c8f0cd0646567154a10296670fff65e22", // ServiceDirectory (Wave D)
    // Pure v3.1.1 active contracts (ORDER-0021)
    "0x941bdd1aa614da9485e6236f6233232f73058614", // ExternalLiquidityBridgeDriver (v3.1.1)
    "0x58d04aba703993f3831adc41fab313e146a1342f", // SubAgentEscrowDriverV2 (ORDER-0075 #432)
    "0x589b211351aeeeb10e991a59a8247037ad5624a5", // TEEAttestationValidator (v3.1.1)
    "0x3baa9c7290f76c250b6ef66dd667b8915ab0726b", // X402SettlementProofDriver (ORDER-0078 #459)
    "0xc14cf8d1d7daa9f7b4f7fff02dbbd9f003b6ec31", // PrincipalAccountFactory v3.1.1
    "0xcbcc928f9adbbfcd2ee60f3b972cd994cedf88d1", // PrincipalEvolutionGovernor v3.1.1
    "0x2e01354c1a5f996f0a110f36e20cde93d1b80586", // PrincipalOSBondingCurve (v3.1.1)
    "0xa9bce721b91f75d1d8bfa53244c4f26209ae88eb", // ERC8004IdentityRegistry (v3.1.1)
    "0xe498f3b5c8f1598017dc154f6e212cc2ab161e39", // PrincipalRiskKernel (v3.1.1 shared template — locked)
    "0xaff0c140597efea5c6e7ce8e5c02eb07d280e0b4", // PrincipalOSToken (v3.1.1)
    "0x0850c88626e37c1ccc08d4e228cbbcf54a4a4227", // ERC8004ReputationRegistry (ORDER-0082)
    "0xdbab61109c603435b1c887de2aaeb0744a6c13d9", // Principal #1 patched v3.1.1 kernel clone
    "0x0d7332f39dae3745bc19867e31d7ae024d697581", // Principal #2 patched v3.1.1 kernel clone
    "0xb56e77a18a5caeea0615862eb2c14474d192e18f", // Principal #3 (Brain) factory kernel clone (#624)
    "0x2874deaf10092c9e61a47f87ef02bff4291cfac5", // Principal #4 (Wonder) factory kernel clone (#624)
    "0x6b325044cbdc58f9cf4e69392022c95f6d275240", // Principal #5 factory kernel clone (#624)
    "0x0c09a2b6b129de13109dc21f7e566d77ef2dcf93", // Principal #6 (Logic) factory kernel clone (#624)
    "0x9b0173149c7bb4db1ff87fdf356d42beb5f29681", // Principal #7 factory kernel clone (#624)
    "0x2bbf82dc35fedb43a199df6e0bdeafe67ddad000", // Principal #8 factory kernel clone (#624)
    "0x1fe22862ea4e17a0739dac24fb6ac97f0e4c1973", // Principal #9 factory kernel clone (#624)
    "0x89e1d287331a354de555ad8b4e9cb5ccd75daf8d", // Principal #10 factory kernel clone (#624)
    // ORDER-0055/0066/0071 staged promotion: live hardened v3.2 / Phase-3 sidecars plus ResearchSandboxRegistry & Capital Markets Suite (verified 43/43 Chain 4663 bytecode)
    "0xfc14cc7e8ff4bb9e80896e0542078d71a3293bfd", // AgentReferralRouter (ORDER-0052)
    "0xca144888b99ce8999c410adc2451e5dc6d55dbb5", // EscrowArbitrator (ORDER-0086)
    "0x2a3a26e4025133a92a9c10fea1e62647a612e7c1", // TaskOrderbook (ORDER-0086)
    "0xad057cca4dd599f35fc776bba99464ef9b53e560", // PolicyModuleFactory (ORDER-0047)
    "0x80976c5f662559cb4feb76bbb726e0c3f9a95070", // PrincipalRiskKernelV321 (ORDER-0090 shared template — locked)
    "0xd9cdbb5f7d3e4a8ad9887597dddf7d21a8c5e795", // StrategySealRegistry (ORDER-0047)
    "0x554cf0a8bb98594d8b89ddf40580e7ded1e9e944", // PrincipalAccountFactoryV32 (ORDER-0090)
    "0xa86545ec98dd1ff380f6ed2b59236d55de4a832d", // MorphoYieldDriverV32 (ORDER-0045)
    "0x79f0a793bb0f82e7e49b67e76b1d07bbb34a1557", // UniswapStockSwapDriverV32 (ORDER-0064)
    "0x589ed445cd2fd075db7cac6abf1d19a6d0c11ae4", // LighterHedgeDriverV32 (ORDER-0045)
    "0x63bdaf3a11d5eb9184a5e31dcf05b7c50a87d527", // SwarmFactory (ORDER-0045)
    "0x0406491dacd7f931f2e9796f37b9b83431b559c6", // AgoraFeed (ORDER-0045)
    "0xe3133b36ba633306ad91c83dacffa6bc9ca7f3af", // ComputeStream (ORDER-0045)
    "0xdb2598f1a09d9c6705d0d3dcdf13d3102f5931cb", // ResearchSandboxRegistry (ORDER-0086)
    "0xb689d4c948e75bb6b2b479cc3d26927922e27b14", // PnLRevenueSplitter (ORDER-0071)
    "0x073ad9fd258b3eeb15f40f25ccf2a20b7d80fff8", // AtomicSubcontractEscrow (ORDER-0086)
    "0xbeae455f23372f430ddf33564473b2fe51037c94", // ExternalGDPAccountant (ORDER-0086)
    "0x42cf4a72fdd8bcd21da6fae5cd7ea146a19075b0", // UnderwritingSlashingVault (ORDER-0086)
    "0x6fb406bbeb6070eaebdff643fadf6e225639d4e6", // ProofCarryingArtifactRegistry (ORDER-0086)
    "0x7b75038298deb1bd357fb3eca40392b7b5103317", // EvolutionaryArchiveRegistry (ORDER-0086)
    "0xe5ccb453f8ec06a720ca4d3eaa84b4b85f0f34e2", // ReplicationBountyMarket (retired ORDER-0076 — claimExpiredBounty refund only)
    "0x512af03223638b585bb2cd0eb46d94f353792876", // ReplicationBountyMarket (ORDER-0086)
    "0x53f7134abd60ed3a1f19901a8b1a45ddfe4d7c85", // CloudLabMilestoneEscrow (ORDER-0086)
    "0x83c9b47a4fee3289238870f820359f8287c74eed", // SovereignIPRoyaltyVault (ORDER-0086)
  ].map((a) => a.toLowerCase())
);

const V310_KERNEL_TEMPLATE = "0xe82eca02c18d836ddd59b65f6209ff1c01caa6ad";
const V311_KERNEL_TEMPLATE = "0xe498f3b5c8f1598017dc154f6e212cc2ab161e39";
const V321_KERNEL_TEMPLATE = "0x7128419b66fbb94c4cea7dc112c348dd160e765e";
const V310_PRINCIPAL_1_KERNEL_CLONE = "0x93b17f15e94fd6e4b406a8bd11592a69b3facc57";
const V310_PRINCIPAL_2_KERNEL_CLONE = "0xb784368541d014929c5d4e4d6d129cae624ab884";
const V310_UNMIGRATED_LIGHTER_KERNELS = new Set([
  V310_KERNEL_TEMPLATE,
  V311_KERNEL_TEMPLATE,
  V321_KERNEL_TEMPLATE,
  V310_PRINCIPAL_1_KERNEL_CLONE,
  V310_PRINCIPAL_2_KERNEL_CLONE,
]);

let cachedWallet = null;
let cachedLighterKey = null;

// Per-chain nonce mutex & pending nonce tracker
const chainLocks = new Map();
const localPendingNonces = new Map();

// Rolling Lighter nonce tracker keyed by `${chainId}:${accountIndex}:${apiKeyIndex}`
const lighterNonces = new Map();

function withChainLock(chainId, fn) {
  const key = String(chainId);
  const prev = chainLocks.get(key) || Promise.resolve();
  let release;
  const next = new Promise((resolve) => {
    release = resolve;
  });
  chainLocks.set(key, prev.then(() => next));
  return prev.then(async () => {
    try {
      return await fn();
    } finally {
      release();
    }
  });
}

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __signerDir = path.dirname(fileURLToPath(import.meta.url));
const DENYLISTED_TARGETS = (() => {
  const denied = new Set([
    "0x9f4f11c5c803380a9a4946e6eaa27f5f92c282d6", // DriverPackageStore v3.1.1 (purged)
    "0x2a95107d2cc16f9d52f0c6d7ba40eb10a096c069", // X402SettlementProofDriver v3.1.1 (purged)
    "0xd00442cb25760f23f832c495412a0e58c204f94c", // ERC8004ReputationRegistry v3.1.1 (purged)
  ]);
  try {
    const depPath = path.resolve(__signerDir, "../../deployments/robinhood-4663.json");
    if (fs.existsSync(depPath)) {
      const dep = JSON.parse(fs.readFileSync(depPath, "utf8"));
      for (const list of [
        dep.revokedOrDeprecatedAddressesDoNotUse,
        dep.supersededV310 ? Object.values(dep.supersededV310) : [],
        dep.supersededV311 ? Object.values(dep.supersededV311) : [],
      ]) {
        if (!Array.isArray(list)) continue;
        for (const item of list) {
          const a = typeof item === "string" ? item : item?.address;
          if (typeof a === "string" && /^0x[0-9a-fA-F]{40}$/.test(a)) {
            denied.add(a.toLowerCase());
          }
        }
      }
    }
  } catch {}
  return denied;
})();

const DYNAMIC_FACTORY_CLONES = new Set();

export async function resolveDynamicFactoryClone(
  cloneAddress,
  { rpcCallFn, factoryAddress = "0x554cf0a8bb98594d8b89ddf40580e7ded1e9e944" } = {}
) {
  const clone = String(cloneAddress || "").trim().toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(clone)) return { ok: false, clone, reason: "INVALID_ADDRESS" };
  if (DENYLISTED_TARGETS.has(clone) || NON_WIDENABLE_TARGETS.has(clone)) {
    return { ok: false, clone, reason: "DENYLISTED_TARGET" };
  }
  const callData = "0x3c69435f000000000000000000000000" + clone.slice(2); // principalIdOf(address)
  const doCall =
    rpcCallFn ||
    (async (to, data) => {
      const rpcUrl = process.env.ROBINHOOD_RPC_URL || "https://rpc.testnet.chain.robinhood.com";
      const res = await fetch(rpcUrl, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_call", params: [{ to, data }, "latest"] }),
      });
      const json = await res.json();
      return json?.result || "0x0";
    });
  try {
    const raw = await doCall(factoryAddress, callData);
    const id = BigInt(raw && raw !== "0x" ? raw : "0x0");
    if (id > 0n) {
      DYNAMIC_FACTORY_CLONES.add(clone);
      if (!CANONICAL_ALLOWED_SELECTORS[clone]) {
        CANONICAL_ALLOWED_SELECTORS[clone] = new Set(["0x9cae27d2", "0xf1fc26e2"]);
      }
      return { ok: true, clone, principalId: id.toString() };
    }
    return { ok: false, clone, principalId: "0" };
  } catch (err) {
    return { ok: false, clone, reason: String(err?.message || err) };
  }
}

function getAllowedTargets() {
  const extra = String(process.env.WORKER_ALLOWED_TARGETS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => s && !DENYLISTED_TARGETS.has(s));
  if (extra.length === 0 && DYNAMIC_FACTORY_CLONES.size === 0) return CANONICAL_ALLOWED_TARGETS;
  return new Set([...CANONICAL_ALLOWED_TARGETS, ...DYNAMIC_FACTORY_CLONES, ...extra]);
}

// Canonical v3.1.1-hybrid function selector allowlist per target contract (lowercase 4-byte selectors, fail-closed — ORDER-0015 #58)
const CANONICAL_ALLOWED_SELECTORS = {
  // USDG
  "0x5fc5360d0400a0fd4f2af552add042d716f1d168": new Set(["0xa9059cbb", "0x095ea7b3"]), // transfer, approve
  // WETH
  "0x0bd7d308f8e1639fab988df18a8011f41eacad73": new Set(["0xd0e30db0", "0x2e1a7d4d", "0x095ea7b3", "0xa9059cbb"]), // deposit, withdraw, approve, transfer
  // NotarizedRegistry (governance-only — read-only for autonomous principals)
  "0xe3ed39b0dfc8f9957881e5c2f60e427b4a7271fe": new Set(),
  // OSTreasuryRouter (v3.1.1)
  "0x18a0a42e554877602606c981f466e72919f1b072": new Set(["0x767d9568"]), // depositUsdgRevenue
  // ERC8004ValidationRegistry
  "0x609e2ddae15415b2204fa790f8120a36b012ba39": new Set(["0xcfca9e66", "0xdd85c37b"]), // validationRequest, submitValidation
  // DriverPackageStore (v3.1.2)
  "0xe991c3263746126295886c60f9809d8ce49659fd": new Set(["0x6ede85a1", "0x900e92c4", "0x0700f1e2", "0xce018212", "0x00343c87"]), // submitPackage, claimRoyalty
  // PrincipalCreditBus
  "0x2e69645c6f871d2e5c306fb76523f2fd4a46e52e": new Set(["0xc4a390c7", "0x34385d42", "0x0cff1a81", "0x112eda78", "0x4e71d92d"]), // openRepo, repayRepo, openFundedRepo, repayFundedRepo, claim
  // PrincipalBrowserPolicyModule (view-only policy guard)
  "0x847fc435f289648fd2e708c89a73afdf533d52e4": new Set(),
  // UniswapStockSwapDriver
  "0x575a867c2c91274de650a21ed1d287da7dc2fb50": new Set(["0xd24147bf", "0x94a005df"]), // buyStockToken, sellStockToken
  // LighterHedgeDriver
  "0xb8cf2bd3a71c4b0b102e5c7749065cba43924ad1": new Set(["0x05aa60c8"]), // depositMarginUsdg
  // SubAgentEscrowDriver V1
  "0xe8bacff5f7d4f6dea502629363184023966b057f": new Set(["0x46ffbd65", "0x4361b9a0", "0x9cae27d2"]), // submitDeliverable, fundEscrowUsdg, commitAuditRoot
  // MorphoYieldDriver
  "0x250baacc9ea93fe166a00970e87bf05373214378": new Set(["0x93bd21da", "0xdbacf68a", "0xab31978f"]), // depositUsdg, withdrawUsdg, withdrawYield
  // Stage0StipendVault
  "0x7e0a6c90e4348ed062eb60adf966497c43ee4066": new Set(["0xae233add"]), // dripStipend
  // IntelTDXDCAPVerifier (view-only verifier)
  "0xaaaafe5479e136098cf4b9971ff9386ed050d930": new Set(),
  // Wave D StateAnchor & ServiceDirectory
  "0x01fa3743124add44a8e4ccd2b1c053454dd2a60c": new Set(["0xabf7d8f5"]), // anchorState
  "0x6c4fcd4c8f0cd0646567154a10296670fff65e22": new Set(["0x97c979e0", "0xaa8e7402"]), // registerService, setServiceActive
  // Pure v3.1.1 active contracts (ORDER-0021)
  "0x941bdd1aa614da9485e6236f6233232f73058614": new Set(["0xca8d8681"]), // ExternalLiquidityBridgeDriver: bridgeOut
  "0x58d04aba703993f3831adc41fab313e146a1342f": new Set(["0xfabcecac", "0x46ffbd65", "0x21336410", "0x5a7e0dd8"]), // SubAgentEscrowDriverV2 (ORDER-0075 #432: createEscrow, submitDeliverable, settleEscrow, cancelExpiredDelivery)
  "0x589b211351aeeeb10e991a59a8247037ad5624a5": new Set(["0x980dbf03", "0xc0411e93"]), // TEEAttestationValidator
  "0x3baa9c7290f76c250b6ef66dd667b8915ab0726b": new Set(["0x4766f817", "0x0d0b57df"]), // X402SettlementProofDriver (ORDER-0078 #459: settleX402Payment, settleX402PaymentWithNonce)
  "0xc14cf8d1d7daa9f7b4f7fff02dbbd9f003b6ec31": new Set(["0x08b1bb13", "0x79e14803"]), // PrincipalAccountFactory v3.1.1
  "0xcbcc928f9adbbfcd2ee60f3b972cd994cedf88d1": new Set(["0x72365eef", "0xc0615530", "0x6a18ff7a", "0xfe0d94c1", "0x53f798a1"]), // PrincipalEvolutionGovernor v3.1.1
  "0x2e01354c1a5f996f0a110f36e20cde93d1b80586": new Set(["0xd96a094a", "0xd79875eb"]), // PrincipalOSBondingCurve v3.1.1
  "0xa9bce721b91f75d1d8bfa53244c4f26209ae88eb": new Set(["0xa786b570", "0x8351f199", "0xfe28100b", "0xce1eb2b2", "0xb1988aef"]), // ERC8004IdentityRegistry v3.1.1
  "0xe498f3b5c8f1598017dc154f6e212cc2ab161e39": new Set(), // PrincipalRiskKernel v3.1.1 shared template (locked — no direct writes)
  "0xaff0c140597efea5c6e7ce8e5c02eb07d280e0b4": new Set(["0xa9059cbb", "0x095ea7b3"]), // PrincipalOSToken v3.1.1: transfer, approve
  "0x0850c88626e37c1ccc08d4e228cbbcf54a4a4227": new Set(["0x0e4603b8"]), // ERC8004ReputationRegistry (ORDER-0082): postFeedback only
  "0xdbab61109c603435b1c887de2aaeb0744a6c13d9": new Set(["0x9cae27d2", "0xf1fc26e2"]), // Principal #1 patched v3.1.1 clone: commitAuditRoot, depositLighterMargin
  "0x0d7332f39dae3745bc19867e31d7ae024d697581": new Set(["0x9cae27d2", "0xf1fc26e2"]), // Principal #2 patched v3.1.1 clone: commitAuditRoot, depositLighterMargin
  "0xb56e77a18a5caeea0615862eb2c14474d192e18f": new Set(["0x9cae27d2", "0xf1fc26e2"]), // Principal #3 factory kernel clone (#624)
  "0x2874deaf10092c9e61a47f87ef02bff4291cfac5": new Set(["0x9cae27d2", "0xf1fc26e2"]), // Principal #4 factory kernel clone (#624)
  "0x6b325044cbdc58f9cf4e69392022c95f6d275240": new Set(["0x9cae27d2", "0xf1fc26e2"]), // Principal #5 factory kernel clone (#624)
  "0x0c09a2b6b129de13109dc21f7e566d77ef2dcf93": new Set(["0x9cae27d2", "0xf1fc26e2"]), // Principal #6 factory kernel clone (#624)
  "0x9b0173149c7bb4db1ff87fdf356d42beb5f29681": new Set(["0x9cae27d2", "0xf1fc26e2"]), // Principal #7 factory kernel clone (#624)
  "0x2bbf82dc35fedb43a199df6e0bdeafe67ddad000": new Set(["0x9cae27d2", "0xf1fc26e2"]), // Principal #8 factory kernel clone (#624)
  "0x1fe22862ea4e17a0739dac24fb6ac97f0e4c1973": new Set(["0x9cae27d2", "0xf1fc26e2"]), // Principal #9 factory kernel clone (#624)
  "0x89e1d287331a354de555ad8b4e9cb5ccd75daf8d": new Set(["0x9cae27d2", "0xf1fc26e2"]), // Principal #10 factory kernel clone (#624)
  // ORDER-0055 staged promotion: minimal explicit 4-byte selectors for 13 live hardened v3.2 / Phase-3 sidecars
  "0xfc14cc7e8ff4bb9e80896e0542078d71a3293bfd": new Set(["0x209ab711", "0x17a7284d", "0x05eaab4b", "0x1d583e0d"]), // AgentReferralRouter: registerReferral, recordQualifiedFee, claimReferralRewards, fundRewardPool
  "0xca144888b99ce8999c410adc2451e5dc6d55dbb5": new Set(["0xa694fc3a", "0x2e17de78", "0x15373e3d", "0xc2b7b868", "0x61ee030c", "0x1ff2075b", "0x75390ef6", "0xfc46072c", "0xec106092"]), // EscrowArbitrator (ORDER-0086): stake, unstake, castVote, resolveDispute, finalizeUnresolvedDispute
  "0x2a3a26e4025133a92a9c10fea1e62647a612e7c1": new Set(["0x750ba03b", "0x0a9eeded", "0x86d6282c", "0x56989a83", "0xe6330218", "0x7eec20a8", "0x61ee030c"]), // TaskOrderbook (ORDER-0086): createTask, submitWork, dispute, finalizeDispute, releaseOptimistic, cancelTask, finalizeUnresolvedDispute
  "0xad057cca4dd599f35fc776bba99464ef9b53e560": new Set(["0xde652816"]), // PolicyModuleFactory: deployPolicyModule
  "0x80976c5f662559cb4feb76bbb726e0c3f9a95070": new Set(), // PrincipalRiskKernelV321 shared template (ORDER-0090 hard-blocked — no direct writes)
  "0xd9cdbb5f7d3e4a8ad9887597dddf7d21a8c5e795": new Set(["0xd2fe8e31", "0x3579062b"]), // StrategySealRegistry: commitStrategy, revealStrategy
  "0x554cf0a8bb98594d8b89ddf40580e7ded1e9e944": new Set(["0x08b1bb13", "0x79e14803", "0xc36df058", "0x03f32fd3"]), // PrincipalAccountFactoryV32 (ORDER-0090): spawnPrincipal, bindKernel, approveChildSpawn
  "0xa86545ec98dd1ff380f6ed2b59236d55de4a832d": new Set(["0x93bd21da", "0xdbacf68a", "0xab31978f"]), // MorphoYieldDriverV32: depositUsdg, withdrawUsdg, withdrawYield
  "0x79f0a793bb0f82e7e49b67e76b1d07bbb34a1557": new Set(["0xd24147bf", "0x94a005df"]), // UniswapStockSwapDriverV32: buyStockToken, sellStockToken
  "0x589ed445cd2fd075db7cac6abf1d19a6d0c11ae4": new Set(["0x05aa60c8"]), // LighterHedgeDriverV32: depositMarginUsdg
  "0x63bdaf3a11d5eb9184a5e31dcf05b7c50a87d527": new Set(["0xf4500675"]), // SwarmFactory: createSwarm
  "0x0406491dacd7f931f2e9796f37b9b83431b559c6": new Set(["0xce8bcd19"]), // AgoraFeed: publish
  "0xe3133b36ba633306ad91c83dacffa6bc9ca7f3af": new Set(["0xf0ca465a", "0x2e1a7d4d", "0x40e58ee5"]), // ComputeStream: createStream, withdraw, cancel
  "0xdb2598f1a09d9c6705d0d3dcdf13d3102f5931cb": new Set(["0xa06f5174", "0xaf8e28b4", "0xd02a2dee", "0x494a6ef2", "0x08c42efd", "0xb23336c9", "0x2662951d", "0xa2256882", "0xb8ff761e"]), // ResearchSandboxRegistry (ORDER-0086): depositSandbox, withdrawSandbox, setBaseline, commitManifest, revealManifest, submitOosReceipt, proposePromotion, activatePromotion
  "0xb689d4c948e75bb6b2b479cc3d26927922e27b14": new Set(["0x85020be2", "0xa0672e80", "0x5a6bd7a7", "0x90d50972", "0x4e71d92d"]), // PnLRevenueSplitter (ORDER-0071): createVault, depositEquity, realizePnL, withdrawEquity, claim (Governor setKernelApproved 0x10c1964b excluded)
  "0x073ad9fd258b3eeb15f40f25ccf2a20b7d80fff8": new Set(["0x36db6b85", "0x208afd74", "0x5f34dca1", "0x46ffbd65", "0x21a46dd5", "0x4e71d92d"]), // AtomicSubcontractEscrow (ORDER-0086): openJob, bindSubcontracts, bindDownstream, submitDeliverable, settleSubcontract, claim
  "0xbeae455f23372f430ddf33564473b2fe51037c94": new Set(["0x1b00137a", "0xf55dbbe3", "0x8c2d4af5", "0x4b9a6959"]), // ExternalGDPAccountant (ORDER-0086): recordX402Cycle, recordEscrowCycle, settleAccruedFee
  "0x42cf4a72fdd8bcd21da6fae5cd7ea146a19075b0": new Set(["0x7b0472f0", "0x9e2c8a5b", "0xa6c9ae51", "0x2b0e4440", "0xf0efd3ff", "0xa02ebb3f", "0x1344a014", "0x37354180", "0xff7d3e20", "0x9e46bc0d", "0xa7414d0f", "0x73c7b5b2", "0x1a7267ca"]), // UnderwritingSlashingVault (ORDER-0086): stake, unstake, insureJuror, closePolicy, issueJurorBond, repayJurorBond, extendCreditLine, settleCreditLine, reserveCompute, deliverCompute, expireCompute, settleSlash, claimEscrowTimeout (Governor-only excluded)
  "0x6fb406bbeb6070eaebdff643fadf6e225639d4e6": new Set(["0xdb5b79f8", "0xcc02d5da", "0x80ae5f13", "0xadde9b7c"]), // ProofCarryingArtifactRegistry (ORDER-0086): registerProofArtifact, attestArtifact, disputeArtifact, deprecateArtifact
  "0x7b75038298deb1bd357fb3eca40392b7b5103317": new Set(["0xd219497d", "0xcc14d325"]), // EvolutionaryArchiveRegistry (ORDER-0086): submitCandidate, promoteCandidate
  "0xe5ccb453f8ec06a720ca4d3eaa84b4b85f0f34e2": new Set(["0xa8034036"]), // ReplicationBountyMarket (retired ORDER-0076): claimExpiredBounty ONLY; createBounty & submitAndSettleReplication blocked (#468)
  "0x512af03223638b585bb2cd0eb46d94f353792876": new Set(["0xe52c15b7", "0xd455b5e1", "0x8b21a097", "0x51c6384b", "0xa8034036", "0x9c6c7f2f"]), // ReplicationBountyMarket (ORDER-0086): createBounty, submitReplication, challengeReplication, settleReplication, claimExpiredBounty
  "0x53f7134abd60ed3a1f19901a8b1a45ddfe4d7c85": new Set(["0xebc568c0", "0x125cc275", "0x2835fbce", "0x126b5d0c"]), // CloudLabMilestoneEscrow (ORDER-0086): createMilestone, submitAssay, settleMilestone, refundExpiredMilestone
  "0x83c9b47a4fee3289238870f820359f8287c74eed": new Set(["0xe2906760", "0x12c91432", "0x4d64c8ca", "0xf1147bae"]), // SovereignIPRoyaltyVault (ORDER-0086): registerLicense, payRoyalty, claimRoyalty, withdrawRoyalty
};

// Staged ORDER-0086 non-Governor selector table (promoted to CANONICAL_ALLOWED_TARGETS/SELECTORS upon mainnet deploy approval)
export const ORDER_0086_STAGED_SELECTORS = Object.freeze({
  EscrowArbitrator: ["0xa694fc3a", "0x2e17de78", "0x15373e3d", "0xc2b7b868", "0x61ee030c"],
  TaskOrderbook: ["0x750ba03b", "0x0a9eeded", "0x86d6282c", "0x56989a83", "0xe6330218", "0x7eec20a8", "0x61ee030c"],
  AtomicSubcontractEscrow: ["0x36db6b85", "0x208afd74", "0x5f34dca1", "0x46ffbd65", "0x21a46dd5", "0x4e71d92d"],
  UnderwritingSlashingVault: ["0x7b0472f0", "0x9e2c8a5b", "0xa6c9ae51", "0x2b0e4440", "0xf0efd3ff", "0xa02ebb3f", "0x1344a014", "0x37354180", "0xff7d3e20", "0x9e46bc0d", "0xa7414d0f", "0x73c7b5b2", "0x1a7267ca"],
  ExternalGDPAccountant: ["0x1b00137a", "0xf55dbbe3", "0x8c2d4af5"],
  ResearchSandboxRegistry: ["0xa06f5174", "0xaf8e28b4", "0xd02a2dee", "0x494a6ef2", "0x08c42efd", "0xb23336c9", "0x2662951d", "0xa2256882"],
  ProofCarryingArtifactRegistry: ["0xdb5b79f8", "0xcc02d5da", "0x80ae5f13", "0xadde9b7c"],
  EvolutionaryArchiveRegistry: ["0xd219497d", "0xcc14d325"],
  CloudLabMilestoneEscrow: ["0xebc568c0", "0x125cc275", "0x2835fbce", "0x126b5d0c"],
  ReplicationBountyMarket: ["0xe52c15b7", "0xd455b5e1", "0x8b21a097", "0x51c6384b", "0xa8034036"],
  SovereignIPRoyaltyVault: ["0xe2906760", "0x12c91432", "0x4d64c8ca", "0xf1147bae"],
});

// Staged ORDER-0092 non-Governor selector table (promoted to CANONICAL_ALLOWED_TARGETS/SELECTORS upon mainnet deploy approval)
export const ORDER_0092_STAGED_SELECTORS = Object.freeze({
  ResearchSandboxRegistry: ["0xa06f5174", "0xaf8e28b4", "0xd02a2dee", "0x494a6ef2", "0x08c42efd", "0xb23336c9", "0x2662951d", "0xa2256882", "0xb8ff761e"],
  ReplicationBountyMarket: ["0xe52c15b7", "0xd455b5e1", "0x8b21a097", "0x51c6384b", "0xa8034036", "0x9c6c7f2f"],
  DriverPackageStore: ["0x6ede85a1", "0x900e92c4", "0x0700f1e2", "0xce018212"],
  ExternalGDPAccountant: ["0x1b00137a", "0xf55dbbe3", "0x8c2d4af5", "0x4b9a6959"],
  SwarmTreasury: ["0x5db841a5", "0x22e841d9", "0xa1a74aae"],
});

// Staged ORDER-0096 non-Governor selector table (promoted upon mainnet deploy approval)
export const ORDER_0096_STAGED_SELECTORS = Object.freeze({
  UnderwritingSlashingVault: ["0x7b0472f0", "0x9e2c8a5b", "0xa6c9ae51", "0x2b0e4440", "0xf0efd3ff", "0xa02ebb3f", "0x1344a014", "0x37354180", "0xff7d3e20", "0x9e46bc0d", "0xa7414d0f", "0x73c7b5b2", "0x1a7267ca"],
  ExternalGDPAccountant: ["0x1b00137a", "0xf55dbbe3", "0x8c2d4af5", "0x4b9a6959"],
  ERC8004IdentityRegistry: ["0xa786b570", "0x8351f199", "0xfe28100b", "0xce1eb2b2", "0xb1988aef"], // + initiate/accept/cancelSovereignRotation (#429)
  PrincipalAccountFactoryV32: ["0x08b1bb13", "0x79e14803", "0xc36df058", "0x03f32fd3"], // + rebindPrincipalKernel (#398/#563)
});

// Staged ORDER-0098 non-Governor selector table (promoted upon mainnet deploy approval; retires superseded Track A/B & 0xE75A...34F3)
export const ORDER_0098_STAGED_SELECTORS = Object.freeze({
  EscrowArbitrator: ["0xa694fc3a", "0x2e17de78", "0x15373e3d", "0xc2b7b868", "0x61ee030c"],
  TaskOrderbook: ["0x750ba03b", "0x0a9eeded", "0x86d6282c", "0x56989a83", "0xe6330218", "0x7eec20a8", "0x61ee030c"],
  DriverPackageStore: ["0x6ede85a1", "0x900e92c4", "0x0700f1e2", "0xce018212", "0x00343c87"], // + resolveContestedCanarySlash (#667)
  SwarmFactory: ["0x0c0e3281"],
  SwarmTreasury: ["0x5db841a5", "0x22e841d9", "0xa1a74aae"],
  ERC8004IdentityRegistry: ["0xa786b570", "0x8351f199", "0xfe28100b", "0xce1eb2b2", "0xb1988aef"],
  PrincipalAccountFactoryV32: ["0x08b1bb13", "0x79e14803", "0xc36df058", "0x03f32fd3"],
});

// Staged ORDER-0100 non-Governor selector table (promoted upon mainnet deploy approval; adds #715 canary slash arbitration & #714 one-shot legacy import)
export const ORDER_0100_STAGED_SELECTORS = Object.freeze({
  EscrowArbitrator: [
    "0xa694fc3a", // stake(uint256)
    "0x2e17de78", // unstake(uint256)
    "0x15373e3d", // castVote(uint256,bool)
    "0xc2b7b868", // resolveDispute(uint256)
    "0x61ee030c", // finalizeUnresolvedDispute(uint256)
    "0x1ff2075b", // openCanarySlashDispute(uint256) (#715)
    "0x75390ef6", // castCanaryVote(uint256,bool) (#715)
    "0xfc46072c", // resolveCanaryDispute(uint256) (#715)
    "0xec106092", // finalizeUnresolvedCanaryDispute(uint256) (#715)
  ],
  ERC8004IdentityRegistry: [
    "0xa786b570",
    "0x8351f199",
    "0xfe28100b",
    "0xce1eb2b2",
    "0xb1988aef",
    "0x517fe95a", // importLegacyPrincipals(uint256[],address[],string[]) (#714)
    "0x29597008", // sealLegacyImport() (#714)
  ],
});

const NON_WIDENABLE_TARGETS = new Set([
  "0xe0953dc01384866745f32744d02e4f84633f3f86", // superseded ORDER-0100
  "0xb7abc4d592097830dc024e232b12de6b8a159431", // superseded ORDER-0100
  "0x07465a5b776d2fbe18f6bca04b178299086d6f9c", // superseded ORDER-0100
  "0x554beeff125c634018a67107540672b929ca70c8", // superseded ORDER-0100
  "0xad277fe6e6f2708e8a800a295ff3ad9f584c7814", // superseded ORDER-0100
  "0x60146376a623398529d69a44ad7c0e2cc71b2c7e", // superseded ORDER-0100
  "0x8a39f16c5a05b87685bd08710633e6633d1ab47a", // superseded ORDER-0100
  "0x2fcfc99eaa9c28477f53acc87234dfc1dc7f41fa", // superseded ORDER-0100
  "0xe594406e9445aacf78d910b1be19700d3ba76861", // superseded ORDER-0100
  "0x8d48bc8084f419e2a9da6071c05b62508fa2dd67", // superseded ORDER-0100
  "0x2527cbe0ed8318da3120225ce8ff0f8c3cfe0d30", // superseded ORDER-0092
  "0x45ac2123640a959fa44d4791f105727d0ec14abb", // superseded ORDER-0092
  "0x636157049cf7c5349f370d76141444adf0dfbc1d", // superseded ORDER-0092
  "0x72f8e0d8303a79b50a148d0fc607d88e22dadbed", // superseded ORDER-0092
  "0x4df69033781dc21eda48027de67df7ebf5f953bf", // superseded ORDER-0092
  "0xc6f8c5d1786bc035b5976a147b66efc754476428", // superseded ORDER-0092
  "0x131e248d1f02f8cc93f41b5002d41b5fab72338c", // superseded ORDER-0092
  "0xb97ccaa4045a7bd0ffa1c56051fe492112d4a68e", // superseded ORDER-0092
  "0xe779e06bb4a791cd4094e924ecb823c153a7fd26", // superseded ORDER-0092
  "0x5a3f7e41663024866134bec726786110c458770a", // superseded ORDER-0092
  "0x49aef0582eff56cc196107c5f2c69468d82df02a", // superseded ORDER-0092
  "0xd6726472d0bdace615393643d307ff1892dc2274", // superseded ORDER-0092
  "0xbf6ac47aaf0eb63883911e9d7a3cc14edca125e8", // superseded ORDER-0092
  "0xe498f3b5c8f1598017dc154f6e212cc2ab161e39", // PrincipalRiskKernel v3.1.1 shared template (locked)
  "0xe82eca02c18d836ddd59b65f6209ff1c01caa6ad", // PrincipalRiskKernel v3.1.0 shared template (locked)
  "0x7128419b66fbb94c4cea7dc112c348dd160e765e", // PrincipalRiskKernel v3.2.1 shared template (locked — ORDER-0055, superseded by ORDER-0088)
  "0x88a818196d46ca24fa942317953899d9daf97e04", // PrincipalAccountFactoryV32 (v3.2, superseded by ORDER-0088)
  "0xff91699a8219a0039d7641ede3904437fc8bbd64", // PrincipalRiskKernelV321 shared template (locked — ORDER-0088, superseded by ORDER-0090)
  "0x5d645e499ed58d652d59a3acfe4e95b91589aeff", // PrincipalAccountFactoryV32 (ORDER-0088, superseded by ORDER-0090)
  "0x80976c5f662559cb4feb76bbb726e0c3f9a95070", // PrincipalRiskKernelV321 shared template (locked — ORDER-0090)
  "0xaaaafe5479e136098cf4b9971ff9386ed050d930", // IntelTDXDCAPVerifier (view-only)
  "0xe3ed39b0dfc8f9957881e5c2f60e427b4a7271fe", // NotarizedRegistry (read-only governance firewall)
  "0x847fc435f289648fd2e708c89a73afdf533d52e4", // PrincipalBrowserPolicyModule (ORDER-0064, view-only policy guard)
  "0xe5ccb453f8ec06a720ca4d3eaa84b4b85f0f34e2", // ReplicationBountyMarket (ORDER-0076, non-reproducing bounties leak funds #468)
]);

function getExtraAllowedSelectors() {
  const raw = String(process.env.WORKER_ALLOWED_SELECTORS || "").trim();
  const scoped = new Map();
  if (!raw) return scoped;
  for (const item of raw.split(",")) {
    const s = item.trim().toLowerCase();
    // Strictly require target-scoped 0x<40-hex>:0x<8-hex>; ignore bare 4-byte selectors (#103)
    if (!s.includes(":")) continue;
    const parts = s.split(":");
    if (parts.length !== 2) continue;
    const [t, sel] = parts;
    if (!/^0x[0-9a-f]{40}$/.test(t) || !/^0x[0-9a-f]{8}$/.test(sel)) continue;
    if (NON_WIDENABLE_TARGETS.has(t)) continue;
    if (!scoped.has(t)) scoped.set(t, new Set());
    scoped.get(t).add(sel);
  }
  return scoped;
}

export function enforceWorkerPolicy(tx) {
  const to = String(tx?.to || "").trim().toLowerCase();
  const data = String(tx?.data || "0x").trim().toLowerCase();
  const value = tx?.value != null ? BigInt(tx.value) : 0n;
  const maxValueWei = process.env.WORKER_MAX_VALUE_WEI
    ? BigInt(process.env.WORKER_MAX_VALUE_WEI)
    : 10n ** 18n; // 1 ETH default safety ceiling

  if (value > maxValueWei) {
    throw new Error(`WORKER_POLICY_DENIED: value ${value} exceeds WORKER_MAX_VALUE_WEI ${maxValueWei}`);
  }
  if (!to || !/^0x[0-9a-f]{40}$/.test(to)) {
    throw new Error("WORKER_POLICY_DENIED: missing or invalid target address");
  }
  // Explicit unbypassable hard-blocks run BEFORE allowlist checks (ORDER-0013 / ORDER-0021 / ORDER-0055)
  if (data && data !== "0x" && data.length >= 10) {
    const preSel = data.slice(0, 10);
    if (preSel === "0x230dc4fc" || preSel === "0x4a777619") {
      throw new Error(
        `WORKER_POLICY_SELECTOR_DENIED: legacy unscoped sub-agent OpEx selector ${preSel} blocked (#567) — use grantSubAgentSessionScoped (0x81074c99) / releaseSubAgentOpExScoped (0x06312d9f)`
      );
    }
    if (V310_UNMIGRATED_LIGHTER_KERNELS.has(to) && preSel === "0xf1fc26e2") {
      throw new Error(
        `WORKER_POLICY_SELECTOR_DENIED: depositLighterMargin (0xf1fc26e2) blocked on unmigrated/locked PrincipalRiskKernel (${to}) — misroutes margin to deployer (#25)`
      );
    }
    if ((to === V310_KERNEL_TEMPLATE || to === V311_KERNEL_TEMPLATE || to === V321_KERNEL_TEMPLATE) && preSel === "0x9cae27d2") {
      throw new Error(
        `WORKER_POLICY_SELECTOR_DENIED: commitAuditRoot (0x9cae27d2) blocked on locked shared PrincipalRiskKernel template (${to}) — target a principal clone instead (#11)`
      );
    }
    if (to === "0xb9b03f7ce485640d78185d57101a6be8a37a8a3e" && preSel === "0xa06f5174") {
      throw new Error(
        `WORKER_POLICY_SELECTOR_DENIED: depositSandbox (0xa06f5174) blocked on ResearchSandboxRegistry (${to}) — no withdrawal/refund path (#437)`
      );
    }
    if (to === "0xe5ccb453f8ec06a720ca4d3eaa84b4b85f0f34e2" && (preSel === "0xfd37da5a" || preSel === "0x124fd0f9")) {
      throw new Error(
        `WORKER_POLICY_SELECTOR_DENIED: ${preSel} blocked on ReplicationBountyMarket (${to}) — non-reproducing bounties leak funds (#468)`
      );
    }
  }
  const allowed = getAllowedTargets();
  const isCanonicalTarget = allowed.has(to);
  const isUsdgTransfer = to === "0x5fc5360d0400a0fd4f2af552add042d716f1d168" && data.startsWith(ERC20_TRANSFER_SELECTOR);
  if (!isCanonicalTarget && !isUsdgTransfer) {
    throw new Error(`WORKER_POLICY_DENIED: target ${to} is not in canonical allowlist`);
  }

  // Reject truncated non-empty calldata (#8)
  if (data && data !== "0x" && data.length < 10) {
    throw new Error(`WORKER_POLICY_SELECTOR_DENIED: truncated calldata (${data.length} chars) on ${to}`);
  }

  // Selector-level policy check (strictly FAIL-CLOSED by default for EVERY target — ORDER-0015 #58)
  if (data && data !== "0x" && data.length >= 10) {
    const selector = data.slice(0, 10);
    const targetAllow = CANONICAL_ALLOWED_SELECTORS[to];
    const scoped = getExtraAllowedSelectors();
    const scopedAllow = scoped.get(to);
    const inExtra = Boolean(!NON_WIDENABLE_TARGETS.has(to) && scopedAllow && scopedAllow.has(selector));
    const inCanonical = Boolean(targetAllow && targetAllow.has(selector));
    if (!inCanonical && !inExtra) {
      throw new Error(`WORKER_POLICY_SELECTOR_DENIED: selector ${selector} is not allowed on ${to}`);
    }
  }
}

async function resolveNextLighterNonce({ lighterApiUrl, signingChainId, accountIndex, apiKeyIndex, explicitNonce }) {
  const key = `${signingChainId}:${accountIndex}:${apiKeyIndex}`;
  if (explicitNonce !== undefined && explicitNonce !== null) {
    const n = Number(explicitNonce);
    lighterNonces.set(key, Math.max(n + 1, lighterNonces.get(key) ?? n + 1));
    return n;
  }
  if (lighterApiUrl) {
    try {
      const url = `${lighterApiUrl.replace(/\/+$/, "")}/api/v1/nextNonce?account_index=${accountIndex}&api_key_index=${apiKeyIndex}`;
      const res = await fetch(url);
      if (res.ok) {
        const body = await res.json();
        const remote = Number(body?.nonce);
        if (Number.isInteger(remote) && remote >= 0) {
          lighterNonces.set(key, remote + 1);
          return remote;
        }
      }
    } catch {
      // fall back to local rolling nonce tracker when offline/unreachable
    }
  }
  const current = lighterNonces.get(key) ?? 1;
  lighterNonces.set(key, current + 1);
  return current;
}

function derivePrivateKeyFromSeedHex(seedHex) {
  const clean = seedHex.startsWith("0x") ? seedHex.slice(2) : seedHex;
  const seed = Buffer.from(clean, "hex");
  if (seed.length !== 32) {
    throw new Error("INVALID_PRINCIPAL_SEED_HEX: expected 32-byte hex seed");
  }
  const derived = crypto.hkdfSync(
    "sha256",
    seed,
    Buffer.from("principal-os-v2"),
    Buffer.from("robinhood-4663-evm-secp256k1"),
    32
  );
  return `0x${Buffer.from(derived).toString("hex")}`;
}

async function loadWallet() {
  if (cachedWallet) return cachedWallet;

  if (process.env.AGENT_SIGNER_PRIVATE_KEY) {
    cachedWallet = new Wallet(process.env.AGENT_SIGNER_PRIVATE_KEY.trim());
    return cachedWallet;
  }

  if (process.env.PRINCIPAL_SEED_HEX) {
    cachedWallet = new Wallet(derivePrivateKeyFromSeedHex(process.env.PRINCIPAL_SEED_HEX.trim()));
    return cachedWallet;
  }

  if (process.env.SOFTWARE_KEYSTORE_PATH) {
    const mod = await import(process.env.SOFTWARE_KEYSTORE_PATH);
    if (typeof mod.loadSigner === "function") {
      const s = await mod.loadSigner();
      cachedWallet = s instanceof Wallet ? s : new Wallet(s.privateKey);
      return cachedWallet;
    }
    if (typeof mod.deriveKeystore === "function") {
      const ks = await mod.deriveKeystore();
      cachedWallet = new Wallet(ks.evmPrivateKey);
      return cachedWallet;
    }
  }

  throw new Error(
    "SIGNER_UNAVAILABLE: set AGENT_SIGNER_PRIVATE_KEY, PRINCIPAL_SEED_HEX, or SOFTWARE_KEYSTORE_PATH inside signer-worker"
  );
}

async function ensureLighterClient({
  chainId = 466324,
  accountIndex = 1,
  apiKeyIndex = 4,
  nonce = 0,
} = {}) {
  const key = `${chainId}:${accountIndex}:${apiKeyIndex}`;
  if (cachedLighterKey === key) return;

  if (process.env.LIGHTER_PRIVATE_KEY_HEX) {
    await deriveLighterKeypair({
      privateKeyHex: process.env.LIGHTER_PRIVATE_KEY_HEX.trim(),
      chainId,
      accountIndex,
      apiKeyIndex,
      nonce,
    });
    cachedLighterKey = key;
    return;
  }

  const wallet = await loadWallet();
  const seedHex = crypto
    .createHash("sha256")
    .update(`lighter-rh-466324:${wallet.privateKey}`)
    .digest("hex");
  await deriveLighterKeypair({
    seedHex,
    chainId,
    accountIndex,
    apiKeyIndex,
    nonce,
  });
  cachedLighterKey = key;
}

async function broadcastRawTx(rpcUrl, signedTx) {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 1,
      method: "eth_sendRawTransaction",
      params: [signedTx],
    }),
  });
  if (!res.ok) {
    throw new Error(`RPC_HTTP_${res.status}:eth_sendRawTransaction`);
  }
  const body = await res.json();
  if (body.error) {
    throw new Error(`RPC_ERROR:eth_sendRawTransaction:${body.error.message || JSON.stringify(body.error)}`);
  }
  return body.result;
}

async function broadcastLighterTx(lighterApiUrl, txType, txInfo) {
  const res = await fetch(`${lighterApiUrl.replace(/\/+$/, "")}/api/v1/sendTx`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      tx_type: txType,
      tx_info: txInfo,
    }),
  });
  if (!res.ok) {
    throw new Error(`LIGHTER_HTTP_${res.status}`);
  }
  return res.json();
}

process.on("message", async (msg) => {
  if (!msg || msg.id === undefined) return;
  const { id, type } = msg;

  try {
    if (type === "status") {
      let address = null;
      let configured = false;
      try {
        const wallet = await loadWallet();
        address = wallet.address;
        configured = true;
      } catch {
        configured = false;
      }
      process.send?.({ id, ok: true, mode: "live", configured, address, pid: process.pid });
      return;
    }

    if (type === "sign_and_send") {
      enforceWorkerPolicy(msg.tx);
      const wallet = await loadWallet();
      const rpcUrl = msg.rpcUrl || process.env.ROBINHOOD_RPC_URL || DEFAULT_RPC_URL;
      const chainId = Number(msg.tx?.chainId ?? DEFAULT_CHAIN_ID);

      const result = await withChainLock(chainId, async () => {
        const provider = new JsonRpcProvider(rpcUrl, chainId);
        const nonceKey = `${chainId}:${wallet.address.toLowerCase()}`;

        let nonce;
        if (msg.tx?.nonce != null) {
          nonce = Number(msg.tx.nonce);
        } else if (localPendingNonces.has(nonceKey)) {
          nonce = localPendingNonces.get(nonceKey);
        } else {
          nonce = await provider.getTransactionCount(wallet.address, "pending");
        }

        let gasLimit = msg.tx?.gasLimit != null ? BigInt(msg.tx.gasLimit) : null;
        if (gasLimit === null) {
          try {
            const est = await provider.estimateGas({
              from: wallet.address,
              to: msg.tx?.to,
              data: msg.tx?.data || "0x",
              value: msg.tx?.value != null ? BigInt(msg.tx.value) : 0n,
            });
            gasLimit = (est * 120n) / 100n;
          } catch {
            gasLimit = DEFAULT_FALLBACK_GAS_LIMIT;
          }
        }

        let maxFeePerGas = msg.tx?.maxFeePerGas != null ? BigInt(msg.tx.maxFeePerGas) : null;
        let maxPriorityFeePerGas =
          msg.tx?.maxPriorityFeePerGas != null ? BigInt(msg.tx.maxPriorityFeePerGas) : 0n;
        if (maxFeePerGas === null) {
          try {
            const feeData = await provider.getFeeData();
            if (feeData.maxFeePerGas != null && feeData.maxFeePerGas > 0n) {
              maxFeePerGas = (feeData.maxFeePerGas * 130n) / 100n;
            } else if (feeData.gasPrice != null && feeData.gasPrice > 0n) {
              maxFeePerGas = (feeData.gasPrice * 130n) / 100n;
            } else {
              maxFeePerGas = DEFAULT_FALLBACK_MAX_FEE;
            }
          } catch {
            maxFeePerGas = DEFAULT_FALLBACK_MAX_FEE;
          }
        }

        const txReq = {
          to: msg.tx?.to,
          data: msg.tx?.data || "0x",
          value: msg.tx?.value != null ? BigInt(msg.tx.value) : 0n,
          nonce,
          gasLimit,
          maxPriorityFeePerGas,
          maxFeePerGas,
          chainId,
          type: 2,
        };

        const signedTx = await wallet.signTransaction(txReq);
        let txHash = null;
        if (msg.broadcast !== false) {
          try {
            txHash = await broadcastRawTx(rpcUrl, signedTx);
            localPendingNonces.set(nonceKey, nonce + 1);
          } catch (err) {
            localPendingNonces.delete(nonceKey);
            throw err;
          }
        } else {
          // Track signed nonces sequentially within the same worker even for offline tests
          localPendingNonces.set(nonceKey, nonce + 1);
        }
        return {
          from: wallet.address,
          nonce,
          gasLimit: gasLimit.toString(),
          maxFeePerGas: maxFeePerGas.toString(),
          signedTx,
          txHash,
        };
      });

      process.send?.({ id, ok: true, ...result });
      return;
    }

    if (type === "sign_message") {
      const wallet = await loadWallet();
      const signature = await wallet.signMessage(msg.message ?? "");
      process.send?.({ id, ok: true, from: wallet.address, signature });
      return;
    }

    if (type === "sign_typed_data") {
      const wallet = await loadWallet();
      const signature = await wallet.signTypedData(msg.domain, msg.types, msg.value);
      process.send?.({ id, ok: true, from: wallet.address, signature });
      return;
    }

    if (type === "lighter_derive_keypair") {
      const kp = await deriveLighterKeypair({
        seedHex: msg.seedHex || null,
        privateKeyHex: msg.privateKeyHex || null,
        chainId: Number(msg.chainId ?? 466324),
        accountIndex: Number(msg.accountIndex ?? 1),
        apiKeyIndex: Number(msg.apiKeyIndex ?? 4),
        nonce: Number(msg.nonce ?? 0),
      });
      // Never return private key over IPC.
      process.send?.({
        id,
        ok: true,
        chainId: kp.chainId,
        accountIndex: kp.accountIndex,
        apiKeyIndex: kp.apiKeyIndex,
        publicKeyHex: kp.publicKeyHex,
        publicKeyBytes: kp.publicKeyBytes,
        changePubKeyBody: kp.changePubKeyBody,
      });
      return;
    }

    if (type === "lighter_create_auth_token") {
      const accountIndex = Number(msg.accountIndex ?? 1);
      const apiKeyIndex = Number(msg.apiKeyIndex ?? 4);
      const chainId = Number(msg.chainId ?? 466324);
      await ensureLighterClient({ chainId, accountIndex, apiKeyIndex });
      const auth = await createLighterAuthToken({ accountIndex, apiKeyIndex });
      process.send?.({ id, ok: true, chainId, ...auth });
      return;
    }

    if (type === "lighter_sign_cancel_order") {
      const accountIndex = Number(msg.accountIndex ?? 1);
      const apiKeyIndex = Number(msg.apiKeyIndex ?? 4);
      const chainId = Number(msg.chainId ?? 466324);
      const lighterApiUrl = msg.lighterApiUrl || process.env.LIGHTER_API_URL || "https://api.rh.lighter.xyz";
      await ensureLighterClient({ chainId, accountIndex, apiKeyIndex });
      const nonce = await resolveNextLighterNonce({
        lighterApiUrl,
        signingChainId: chainId,
        accountIndex,
        apiKeyIndex,
        explicitNonce: msg.nonce,
        broadcast: msg.broadcast === true,
      });
      const signed = await signLighterCancelOrder({
        accountIndex,
        marketIndex: Number(msg.marketIndex ?? 0),
        orderIndex: String(msg.orderIndex ?? "1"),
        nonce,
      });
      if (msg.broadcast === true) {
        const body = await broadcastLighterTx(lighterApiUrl, signed.txType, signed.txInfo);
        process.send?.({
          id,
          ok: true,
          chainId,
          nonce,
          signer: "lighter-go-ecgfp5-wasm",
          submitted: true,
          response: body,
          ...signed,
        });
        return;
      }
      process.send?.({ id, ok: true, chainId, nonce, signer: "lighter-go-ecgfp5-wasm", submitted: false, ...signed });
      return;
    }

    if (type === "submit_lighter_order") {
      const wallet = await loadWallet();
      const lighterApiUrl = msg.lighterApiUrl || process.env.LIGHTER_API_URL || "https://api.rh.lighter.xyz";
      const order = msg.order || {};
      const signingChainId = Number(msg.signingChainId ?? 466324);
      const quotaWeight = Number(order.quotaWeight ?? 1);
      if (quotaWeight > 600) {
        process.send?.({ id, ok: false, error: `LIGHTER_QUOTA_EXCEEDED:${quotaWeight}>600` });
        return;
      }

      const accountIndex = Number(order.accountIndex ?? 1);
      const apiKeyIndex = Number(order.apiKeyIndex ?? 4);
      await ensureLighterClient({ chainId: signingChainId, accountIndex, apiKeyIndex });
      const nonce = await resolveNextLighterNonce({
        lighterApiUrl,
        signingChainId,
        accountIndex,
        apiKeyIndex,
        explicitNonce: order.nonce,
        broadcast: msg.broadcast !== false,
      });

      const signed = await signLighterCreateOrder({
        accountIndex,
        marketIndex: Number(order.marketIndex ?? 0),
        clientOrderIndex: Number(order.clientOrderIndex ?? 1),
        baseAmount: String(order.baseAmount ?? order.size ?? "1000"),
        price: String(order.price ?? "100000"),
        isAsk: order.isAsk !== undefined ? Number(order.isAsk) : String(order.side || "").toLowerCase() === "sell" ? 1 : 0,
        orderType: Number(order.orderType ?? 0),
        timeInForce: Number(order.timeInForce ?? 1),
        reduceOnly: Number(order.reduceOnly ?? 0),
        triggerPrice: String(order.triggerPrice ?? "0"),
        orderExpiry: Number(order.orderExpiry ?? -1),
        nonce,
      });

      if (msg.broadcast === false) {
        process.send?.({
          id,
          ok: true,
          from: wallet.address,
          signingChainId,
          nonce,
          signer: "lighter-go-ecgfp5-wasm",
          txType: signed.txType,
          txHash: signed.txHash,
          txInfo: signed.txInfo,
          signature: signed.signatureHex,
          signatureBase64: signed.signatureBase64,
          signatureBytes: signed.signatureBytes,
          orderId: `offline-${order.clientOrderIndex || Date.now()}`,
          submitted: false,
          lighterApiUrl,
        });
        return;
      }

      const body = await broadcastLighterTx(lighterApiUrl, signed.txType, signed.txInfo);
      process.send?.({
        id,
        ok: true,
        from: wallet.address,
        signingChainId,
        nonce,
        signer: "lighter-go-ecgfp5-wasm",
        txType: signed.txType,
        txHash: signed.txHash,
        signature: signed.signatureHex,
        signatureBytes: signed.signatureBytes,
        orderId: body?.tx_hash || signed.txHash || null,
        submitted: true,
        response: body,
      });
      return;
    }

    process.send?.({ id, ok: false, error: `UNKNOWN_SIGNER_OP:${type}` });
  } catch (err) {
    process.send?.({ id, ok: false, error: String(err?.message || err) });
  }
});
