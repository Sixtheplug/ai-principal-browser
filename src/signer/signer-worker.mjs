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
    "0x29c2d5d592288ac73284e191a1396606ad1dd9a8", // ERC8004IdentityRegistry
    "0x032276a8d8904ed1a7b6c90c87558cc362064f2c", // ERC8004ValidationRegistry
    "0xe9e1955c822b847424af29771982f55715a93c6b", // PrincipalAccountFactory
    "0xdff1b887181f516e4994464b3397daf7f730d989", // PrincipalEvolutionGovernor
    "0x324800d65cb95c9b9684622f3ba6e7e7d009dbf8", // DriverPackageStore
    "0x647cd5eeaa3201f801b61e6368ce776fcc73bbce", // PrincipalCreditBus
    "0xede5fcbc50f5667819ec0ffba18925f1cf8c109f", // PrincipalOSBondingCurve
    "0x5923627786724b216080cd7946b1c7fec7908e4f", // PrincipalOSToken
    "0xe82eca02c18d836ddd59b65f6209ff1c01caa6ad", // PrincipalRiskKernel (shared template — locked)
    "0xc4c2ed59d438332d5b08195c791bbf4775cd9af9", // PrincipalBrowserPolicyModule (view-only)
    "0x575a867c2c91274de650a21ed1d287da7dc2fb50", // UniswapStockSwapDriver
    "0xb8cf2bd3a71c4b0b102e5c7749065cba43924ad1", // LighterHedgeDriver
    "0xe8bacff5f7d4f6dea502629363184023966b057f", // SubAgentEscrowDriver
    "0x250baacc9ea93fe166a00970e87bf05373214378", // MorphoYieldDriver
    "0x5a59d9ca990532277719160f0451a1e080f8bc50", // Stage0StipendVault
    "0x6ebe09b4deb346403d2e40245087c4fdbe2e77d2", // IntelTDXDCAPVerifier (view-only)
    "0x95a4023055d605ff095c5ae763b08e89c8592a5f", // StateAnchor (Wave D)
    "0x3dca380c19dec315a785e0701c95e99a61acc400", // ServiceDirectory (Wave D)
    // Promoted v3.1.1-hybrid drop-ins (ORDER-0006 / ORDER-0008 / ORDER-0010)
    "0x941bdd1aa614da9485e6236f6233232f73058614", // ExternalLiquidityBridgeDriver (v3.1.1)
    "0xbc6b81767e561a82a444e31c508a385b996ee679", // SubAgentEscrowDriverV2 (v3.1.1)
    "0xbf110427c938752c1c20ef1268a3a151deebd1f0", // ERC8004ReputationRegistry (v3.1.1)
    "0x589b211351aeeeb10e991a59a8247037ad5624a5", // TEEAttestationValidator (v3.1.1)
    "0x2a95107d2cc16f9d52f0c6d7ba40eb10a096c069", // X402SettlementProofDriver (ORDER-0008)
    "0x93b17f15e94fd6e4b406a8bd11592a69b3facc57", // Principal #1 v3.1.0 kernel clone (ORDER-0013)
    "0xb784368541d014929c5d4e4d6d129cae624ab884", // Principal #2 v3.1.0 kernel clone (ORDER-0013)
    // ORDER-0019 v3.1.1 sidecar cutover targets (strict selector allowlists; pending oversight approval)
    "0xc14cf8d1d7daa9f7b4f7fff02dbbd9f003b6ec31", // PrincipalAccountFactory (v3.1.1)
    "0xf5cf34dee6555606d33133859dd21508fcee016b", // PrincipalEvolutionGovernor (v3.1.1)
    "0x2e01354c1a5f996f0a110f36e20cde93d1b80586", // PrincipalOSBondingCurve (v3.1.1)
    "0xa9de6799adda97bf948c598e98bbf69216ee1ea5", // ERC8004IdentityRegistry (v3.1.1)
    "0xe498f3b5c8f1598017dc154f6e212cc2ab161e39", // PrincipalRiskKernel (v3.1.1 shared template — locked)
    "0xaff0c140597efea5c6e7ce8e5c02eb07d280e0b4", // PrincipalOSToken (v3.1.1)
    "0xd00442cb25760f23f832c495412a0e58c204f94c", // ERC8004ReputationRegistry (v3.1.1 constructor-wired)
    "0xdbab61109c603435b1c887de2aaeb0744a6c13d9", // Principal #1 patched v3.1.1 kernel clone
    "0x0d7332f39dae3745bc19867e31d7ae024d697581", // Principal #2 patched v3.1.1 kernel clone
  ].map((a) => a.toLowerCase())
);

const V310_KERNEL_TEMPLATE = "0xe82eca02c18d836ddd59b65f6209ff1c01caa6ad";
const V311_KERNEL_TEMPLATE = "0xe498f3b5c8f1598017dc154f6e212cc2ab161e39";
const V310_PRINCIPAL_1_KERNEL_CLONE = "0x93b17f15e94fd6e4b406a8bd11592a69b3facc57";
const V310_PRINCIPAL_2_KERNEL_CLONE = "0xb784368541d014929c5d4e4d6d129cae624ab884";
const V310_UNMIGRATED_LIGHTER_KERNELS = new Set([
  V310_KERNEL_TEMPLATE,
  V311_KERNEL_TEMPLATE,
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

function getAllowedTargets() {
  const extra = String(process.env.WORKER_ALLOWED_TARGETS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  if (extra.length === 0) return CANONICAL_ALLOWED_TARGETS;
  return new Set([...CANONICAL_ALLOWED_TARGETS, ...extra]);
}

// Canonical v3.1.1-hybrid function selector allowlist per target contract (lowercase 4-byte selectors, fail-closed — ORDER-0015 #58)
const CANONICAL_ALLOWED_SELECTORS = {
  // USDG
  "0x5fc5360d0400a0fd4f2af552add042d716f1d168": new Set(["0xa9059cbb", "0x095ea7b3"]), // transfer, approve
  // WETH
  "0x0bd7d308f8e1639fab988df18a8011f41eacad73": new Set(["0xd0e30db0", "0x2e1a7d4d", "0x095ea7b3", "0xa9059cbb"]), // deposit, withdraw, approve, transfer
  // NotarizedRegistry (governance-only — read-only for autonomous principals)
  "0xe3ed39b0dfc8f9957881e5c2f60e427b4a7271fe": new Set(),
  // OSTreasuryRouter (v3.1.0)
  "0x18a0a42e554877602606c981f466e72919f1b072": new Set(["0x767d9568"]), // depositUsdgRevenue
  // ERC8004IdentityRegistry (v3.1.0)
  "0x29c2d5d592288ac73284e191a1396606ad1dd9a8": new Set(["0xa786b570", "0x8351f199"]), // registerPrincipal, updateAgentUri
  // ERC8004ValidationRegistry (v3.1.0)
  "0x032276a8d8904ed1a7b6c90c87558cc362064f2c": new Set(["0xcfca9e66", "0xdd85c37b"]), // validationRequest, submitValidation
  // PrincipalAccountFactory (v3.1.0)
  "0xe9e1955c822b847424af29771982f55715a93c6b": new Set(["0x08b1bb13", "0x79e14803"]), // spawnPrincipal, bindKernel
  // PrincipalEvolutionGovernor (v3.1.0)
  "0xdff1b887181f516e4994464b3397daf7f730d989": new Set(["0x72365eef", "0xc0615530", "0x6a18ff7a", "0xfe0d94c1", "0x53f798a1"]), // syncPrincipalTelemetry, propose, vote, execute, graduateToFullSovereignty
  // DriverPackageStore (v3.1.0)
  "0x324800d65cb95c9b9684622f3ba6e7e7d009dbf8": new Set(["0x6ede85a1", "0x900e92c4"]), // submitPackage, claimRoyalty
  // PrincipalCreditBus (v3.1.0)
  "0x647cd5eeaa3201f801b61e6368ce776fcc73bbce": new Set(["0xc4a390c7", "0x34385d42", "0x0cff1a81", "0x112eda78", "0x4e71d92d"]), // openRepo, repayRepo, openFundedRepo, repayFundedRepo, claim
  // PrincipalOSBondingCurve (v3.1.0)
  "0xede5fcbc50f5667819ec0ffba18925f1cf8c109f": new Set(["0xd96a094a", "0xd79875eb"]), // buy, sell
  // PrincipalOSToken (POS)
  "0x5923627786724b216080cd7946b1c7fec7908e4f": new Set(["0xa9059cbb", "0x095ea7b3"]), // transfer, approve
  // PrincipalRiskKernel shared template (locked — no direct writes, ORDER-0013)
  "0xe82eca02c18d836ddd59b65f6209ff1c01caa6ad": new Set(),
  // PrincipalBrowserPolicyModule (view-only policy guard)
  "0xc4c2ed59d438332d5b08195c791bbf4775cd9af9": new Set(),
  // UniswapStockSwapDriver (v3.1.0)
  "0x575a867c2c91274de650a21ed1d287da7dc2fb50": new Set(["0xd24147bf", "0x94a005df"]), // buyStockToken, sellStockToken
  // LighterHedgeDriver (v3.1.0)
  "0xb8cf2bd3a71c4b0b102e5c7749065cba43924ad1": new Set(["0x05aa60c8"]), // depositMarginUsdg
  // SubAgentEscrowDriver V1 (v3.1.0)
  "0xe8bacff5f7d4f6dea502629363184023966b057f": new Set(["0x46ffbd65", "0x4361b9a0", "0x9cae27d2"]), // submitDeliverable, fundEscrowUsdg, commitAuditRoot
  // MorphoYieldDriver (v3.1.0)
  "0x250baacc9ea93fe166a00970e87bf05373214378": new Set(["0x93bd21da", "0xdbacf68a", "0xab31978f"]), // depositUsdg, withdrawUsdg, withdrawYield
  // Stage0StipendVault
  "0x5a59d9ca990532277719160f0451a1e080f8bc50": new Set(["0xae233add"]), // dripStipend
  // IntelTDXDCAPVerifier (view-only verifier)
  "0x6ebe09b4deb346403d2e40245087c4fdbe2e77d2": new Set(),
  // Wave D StateAnchor & ServiceDirectory
  "0x95a4023055d605ff095c5ae763b08e89c8592a5f": new Set(["0xabf7d8f5"]), // anchorState
  "0x3dca380c19dec315a785e0701c95e99a61acc400": new Set(["0x97c979e0", "0xaa8e7402"]), // registerService, setServiceActive
  // Promoted v3.1.1-hybrid drop-ins (ORDER-0006 / ORDER-0008 / ORDER-0010)
  "0x941bdd1aa614da9485e6236f6233232f73058614": new Set(["0xca8d8681"]), // ExternalLiquidityBridgeDriver: bridgeOut
  "0xbc6b81767e561a82a444e31c508a385b996ee679": new Set(["0xfabcecac", "0x46ffbd65", "0x21336410", "0x5a7e0dd8"]), // SubAgentEscrowDriverV2: createEscrow, submitDeliverable, settleEscrow, disputeDeliverable
  "0xbf110427c938752c1c20ef1268a3a151deebd1f0": new Set(["0x0e4603b8"]), // ERC8004ReputationRegistry: postFeedback
  "0x589b211351aeeeb10e991a59a8247037ad5624a5": new Set(["0x980dbf03", "0xc0411e93"]), // TEEAttestationValidator: submitVerifiedQuote, submitDcapQuote
  "0x2a95107d2cc16f9d52f0c6d7ba40eb10a096c069": new Set(["0x4766f817"]), // X402SettlementProofDriver: settleX402Payment
  // Live unmigrated v3.1.0 PrincipalRiskKernel clones (commitAuditRoot only — depositLighterMargin hard-blocked, ORDER-0013)
  "0x93b17f15e94fd6e4b406a8bd11592a69b3facc57": new Set(["0x9cae27d2"]), // Principal #1 clone: commitAuditRoot
  "0xb784368541d014929c5d4e4d6d129cae624ab884": new Set(["0x9cae27d2"]), // Principal #2 clone: commitAuditRoot
  // ORDER-0019 v3.1.1 sidecar cutover targets (strict fail-closed selector allowlists)
  "0xc14cf8d1d7daa9f7b4f7fff02dbbd9f003b6ec31": new Set(["0x08b1bb13", "0x79e14803"]), // PrincipalAccountFactory v3.1.1: spawnPrincipal, bindKernel
  "0xf5cf34dee6555606d33133859dd21508fcee016b": new Set(["0x72365eef", "0xc0615530", "0x6a18ff7a", "0xfe0d94c1", "0x53f798a1"]), // PrincipalEvolutionGovernor v3.1.1
  "0x2e01354c1a5f996f0a110f36e20cde93d1b80586": new Set(["0xd96a094a", "0xd79875eb"]), // PrincipalOSBondingCurve v3.1.1: buy, sell
  "0xa9de6799adda97bf948c598e98bbf69216ee1ea5": new Set(["0xa786b570", "0x8351f199"]), // ERC8004IdentityRegistry v3.1.1: registerPrincipal, updateAgentUri
  "0xe498f3b5c8f1598017dc154f6e212cc2ab161e39": new Set(), // PrincipalRiskKernel v3.1.1 shared template (locked — no direct writes)
  "0xaff0c140597efea5c6e7ce8e5c02eb07d280e0b4": new Set(["0xa9059cbb", "0x095ea7b3"]), // PrincipalOSToken v3.1.1: transfer, approve
  "0xd00442cb25760f23f832c495412a0e58c204f94c": new Set(["0x0e4603b8"]), // ERC8004ReputationRegistry v3.1.1: postFeedback
  "0xdbab61109c603435b1c887de2aaeb0744a6c13d9": new Set(["0x9cae27d2", "0xf1fc26e2"]), // Principal #1 patched v3.1.1 clone: commitAuditRoot, depositLighterMargin
  "0x0d7332f39dae3745bc19867e31d7ae024d697581": new Set(["0x9cae27d2", "0xf1fc26e2"]), // Principal #2 patched v3.1.1 clone: commitAuditRoot, depositLighterMargin
};

function getExtraAllowedSelectors() {
  const raw = String(process.env.WORKER_ALLOWED_SELECTORS || "").trim();
  const scoped = new Map();
  const global = new Set();
  if (!raw) return { scoped, global };
  for (const item of raw.split(",")) {
    const s = item.trim().toLowerCase();
    if (s.includes(":")) {
      const [t, sel] = s.split(":");
      if (/^0x[0-9a-f]{40}$/.test(t) && /^0x[0-9a-f]{8}$/.test(sel)) {
        if (!scoped.has(t)) scoped.set(t, new Set());
        scoped.get(t).add(sel);
      }
    } else if (/^0x[0-9a-f]{8}$/.test(s)) {
      global.add(s);
    }
  }
  return { scoped, global };
}

function enforceWorkerPolicy(tx) {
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
    // Hard-block depositLighterMargin (0xf1fc26e2) on v3.1.0 PrincipalRiskKernel template AND live unmigrated Principal #1 & #2 clones (#25, ORDER-0013)
    if (V310_UNMIGRATED_LIGHTER_KERNELS.has(to) && selector === "0xf1fc26e2") {
      throw new Error(
        `WORKER_POLICY_SELECTOR_DENIED: depositLighterMargin (0xf1fc26e2) blocked on unmigrated v3.1.0 PrincipalRiskKernel (${to}) — misroutes margin to deployer (#25)`
      );
    }
    // Hard-block commitAuditRoot (0x9cae27d2) on the locked shared v3.1.0 PrincipalRiskKernel template (#11, ORDER-0013)
    if ((to === V310_KERNEL_TEMPLATE || to === V311_KERNEL_TEMPLATE) && selector === "0x9cae27d2") {
      throw new Error(
        `WORKER_POLICY_SELECTOR_DENIED: commitAuditRoot (0x9cae27d2) blocked on locked shared v3.1.0 PrincipalRiskKernel template (${to}) — target a principal clone instead (#11)`
      );
    }
    const targetAllow = CANONICAL_ALLOWED_SELECTORS[to];
    const { scoped, global } = getExtraAllowedSelectors();
    const scopedAllow = scoped.get(to);
    const inExtra = Boolean((scopedAllow && scopedAllow.has(selector)) || global.has(selector));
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
