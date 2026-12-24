import { AbiCoder, formatEther, formatUnits, keccak256 } from "ethers";
import { loadConfig } from "../compile.mjs";
import { isPrimaryLiquidityOpen } from "./preflight.mjs";

const abiCoder = AbiCoder.defaultAbiCoder();

// ArbSys.arbBlockNumber() -> uint256
const ARB_BLOCK_NUMBER_SELECTOR = "0xa3b1b31d";
// ArbGasInfo.getPricesInWei() -> (uint256, uint256, uint256, uint256, uint256, uint256)
const GET_PRICES_IN_WEI_SELECTOR = "0x41b247a8";
// ERC20.balanceOf(address) -> uint256
const BALANCE_OF_SELECTOR = "0x70a08231";
// ChainlinkAggregator.latestRoundData()
const LATEST_ROUND_DATA_SELECTOR = "0xfeaf968c";
// ChainlinkAggregator.decimals()
const DECIMALS_SELECTOR = "0x313ce567";
// ERC8056.uiMultiplier()
const UI_MULTIPLIER_SELECTOR = "0x49c964fa";

export const CANONICAL_NOTARIZED_ASSETS_4663 = [
  { symbol: "USDG", tokenAddress: "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168", assetClass: "STABLECOIN", decimals: 6, isERC8056: false, chainlinkFeed: "0x61B7e5650328764B076A108EFF5fa7282a1B9aD2" },
  { symbol: "NVDA", tokenAddress: "0xd0601CE157Db5bdC3162BbaC2a2C8aF5320D9EEC", assetClass: "STOCK_TOKEN", decimals: 18, isERC8056: true, chainlinkFeed: "0x379EC4f7C378F34a1B47E4F3cbeBCbAC3E8E9F15" },
  { symbol: "AAPL", tokenAddress: "0xaF3D76f1834A1d425780943C99Ea8A608f8a93f9", assetClass: "STOCK_TOKEN", decimals: 18, isERC8056: true, chainlinkFeed: "0x6B22A786bAa607d76728168703a39Ea9C99f2cD0" },
  { symbol: "TSLA", tokenAddress: "0x322F0929c4625eD5bAd873c95208D54E1c003b2d", assetClass: "STOCK_TOKEN", decimals: 18, isERC8056: true, chainlinkFeed: "0x4A1166a659A55625345e9515b32adECea5547C38" },
  { symbol: "MSFT", tokenAddress: "0xe93237C50D904957Cf27E7B1133b510C669c2e74", assetClass: "STOCK_TOKEN", decimals: 18, isERC8056: true, chainlinkFeed: "0x45C3C877C15E6BA2EBB19eA114Ea508d14C1Af2E" },
  { symbol: "AMZN", tokenAddress: "0x12f190a9F9d7D37a250758b26824B97CE941bF54", assetClass: "STOCK_TOKEN", decimals: 18, isERC8056: true, chainlinkFeed: "0xD5a1508ceD74c084eBf3cBe853e2C968fB2a651C" },
  { symbol: "META", tokenAddress: "0xc0D6457C16Cc70d6790Dd43521C899C87ce02f35", assetClass: "STOCK_TOKEN", decimals: 18, isERC8056: true, chainlinkFeed: "0x7C38C00C30BEe9378381E7B6135d7283356D71b1" },
  { symbol: "GOOGL", tokenAddress: "0x2e0847E8910a9732eB3fb1bb4b70a580ADAD4FE3", assetClass: "STOCK_TOKEN", decimals: 18, isERC8056: true, chainlinkFeed: "0xF6f373a037c30F0e5010d854385cA89185AE638b" },
  { symbol: "SPY", tokenAddress: "0x117cc2133c37B721F49dE2A7a74833232B3B4C0C", assetClass: "STOCK_TOKEN", decimals: 18, isERC8056: true, chainlinkFeed: "0x319724394D3A0e3669269846abE664Cd621f9f6A" },
  { symbol: "QQQ", tokenAddress: "0xD5f3879160bc7c32ebb4dC785F8a4F505888de68", assetClass: "STOCK_TOKEN", decimals: 18, isERC8056: true, chainlinkFeed: "0x80901d846d5D7B030F26B480776EE3b29374C2ae" },
  { symbol: "GLD", tokenAddress: "0xC9a981FEE1F9DEc688bb123ccDeCc63D0deBFC4e", assetClass: "STOCK_TOKEN", decimals: 18, isERC8056: true, chainlinkFeed: "0x470A51258068043bd43dC0a56245625C9fE86eB0" },
  { symbol: "WETH", tokenAddress: "0x0Bd7D308f8E1639FAb988df18A8011f41EAcAD73", assetClass: "GAS_REFILL_WRAPPER", decimals: 18, isERC8056: false, chainlinkFeed: "0x78F3556b67E17Df817D51Ef5a990cDaF09E8d3A9" },
];

const ETH_USD_FEED_4663 = "0x78F3556b67E17Df817D51Ef5a990cDaF09E8d3A9";
const POS_TOKEN_4663 = "0x71D5aea1f61275cd066aCE2741fF4342b933F5a5";
const POS_BONDING_CURVE_4663 = "0xd05Dc4715603E99acf5b27cFb9593AAC6e782D80";
// PrincipalOSBondingCurve.getCurrentPrice() -> uint256 (wei ETH per POS)
const CURVE_CURRENT_PRICE_SELECTOR = "0xeb91d37e";

function encodeBalanceOf(address) {
  return `${BALANCE_OF_SELECTOR}${address.toLowerCase().replace(/^0x/, "").padStart(64, "0")}`;
}

async function jsonRpc(rpcUrl, method, params, fetchFn, id = 1) {
  const res = await fetchFn(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  if (!res.ok) {
    throw new Error(`RPC_HTTP_${res.status}:${method}`);
  }
  const body = await res.json();
  if (body.error) {
    throw new Error(`RPC_ERROR:${method}:${body.error.message || JSON.stringify(body.error)}`);
  }
  return body.result;
}

async function readFeedPriceUsd(rpcUrl, feedAddress, fetchFn) {
  try {
    const [roundHex, decHex] = await Promise.all([
      jsonRpc(rpcUrl, "eth_call", [{ to: feedAddress, data: LATEST_ROUND_DATA_SELECTOR }, "latest"], fetchFn, 200),
      jsonRpc(rpcUrl, "eth_call", [{ to: feedAddress, data: DECIMALS_SELECTOR }, "latest"], fetchFn, 201),
    ]);
    if (!roundHex || roundHex === "0x" || !decHex || decHex === "0x") return null;
    const [, answer] = abiCoder.decode(["uint80", "int256", "uint256", "uint256", "uint80"], roundHex);
    const dec = Number(BigInt(decHex));
    if (answer <= 0n) return null;
    return Number(formatUnits(answer, dec));
  } catch {
    return null;
  }
}

export async function readPortfolioBalances({ rpcUrl, sovereignAccountAddress, fetchFn = fetch } = {}) {
  if (!sovereignAccountAddress) {
    return {
      navUsd: 0,
      collateralRatioPct: 0,
      unrealizedPnlUsd: 0,
      ethGasReserveEth: 0,
      ethValueUsd: 0,
      stablecoinReserveUsd: 0,
      lighterMarginUsdg: 0,
      stockPositions: [],
      assetBalances: {},
    };
  }

  const callData = encodeBalanceOf(sovereignAccountAddress);
  const [ethHex, ethPriceUsd, posBalHex, posPriceHex, ...balHexes] = await Promise.all([
    jsonRpc(rpcUrl, "eth_getBalance", [sovereignAccountAddress, "latest"], fetchFn, 100),
    readFeedPriceUsd(rpcUrl, ETH_USD_FEED_4663, fetchFn),
    jsonRpc(rpcUrl, "eth_call", [{ to: POS_TOKEN_4663, data: callData }, "latest"], fetchFn, 101).catch(() => "0x0"),
    jsonRpc(rpcUrl, "eth_call", [{ to: POS_BONDING_CURVE_4663, data: CURVE_CURRENT_PRICE_SELECTOR }, "latest"], fetchFn, 102).catch(() => "0x0"),
    ...CANONICAL_NOTARIZED_ASSETS_4663.map((asset, i) =>
      jsonRpc(rpcUrl, "eth_call", [{ to: asset.tokenAddress, data: callData }, "latest"], fetchFn, 110 + i).catch(() => "0x0")
    ),
  ]);

  const ethWei = BigInt(ethHex || "0x0");
  const ethGasReserveEth = Number(formatEther(ethWei));
  const ethValueUsd = ethPriceUsd != null ? ethGasReserveEth * ethPriceUsd : 0;

  let stablecoinReserveUsd = 0;
  let wethValueUsd = 0;
  let stockValueUsd = 0;
  let posValueUsd = 0;
  const stockPositions = [];
  const assetBalances = {};

  const posRaw = posBalHex && posBalHex !== "0x" ? BigInt(posBalHex) : 0n;
  const posBalance = Number(formatUnits(posRaw, 18));
  const posPriceEth = posPriceHex && posPriceHex !== "0x" ? Number(formatEther(BigInt(posPriceHex))) : 0;
  const posPriceUsd = ethPriceUsd != null ? posPriceEth * ethPriceUsd : 0;
  if (posRaw > 0n) {
    posValueUsd = posBalance * posPriceUsd;
  }
  assetBalances.POS = {
    address: POS_TOKEN_4663,
    decimals: 18,
    raw: posRaw.toString(),
    balance: posBalance,
    priceEth: posPriceEth,
    priceUsd: Number(posPriceUsd.toFixed(10)),
    valueUsd: Number(posValueUsd.toFixed(6)),
  };

  for (let i = 0; i < CANONICAL_NOTARIZED_ASSETS_4663.length; i += 1) {
    const asset = CANONICAL_NOTARIZED_ASSETS_4663[i];
    const rawHex = balHexes[i];
    const raw = rawHex && rawHex !== "0x" ? BigInt(rawHex) : 0n;
    const tokenBalance = Number(formatUnits(raw, asset.decimals));
    assetBalances[asset.symbol] = {
      address: asset.tokenAddress,
      decimals: asset.decimals,
      raw: raw.toString(),
      balance: tokenBalance,
    };

    if (raw === 0n) continue;

    if (asset.symbol === "USDG") {
      const usdgPrice = (await readFeedPriceUsd(rpcUrl, asset.chainlinkFeed, fetchFn)) ?? 1.0;
      stablecoinReserveUsd = tokenBalance * usdgPrice;
    } else if (asset.symbol === "WETH") {
      const px = ethPriceUsd ?? (await readFeedPriceUsd(rpcUrl, asset.chainlinkFeed, fetchFn)) ?? 0;
      wethValueUsd = tokenBalance * px;
    } else {
      const priceUsd = (await readFeedPriceUsd(rpcUrl, asset.chainlinkFeed, fetchFn)) ?? 0;
      let uiMultiplier = 1.0;
      if (asset.isERC8056) {
        try {
          const multHex = await jsonRpc(
            rpcUrl,
            "eth_call",
            [{ to: asset.tokenAddress, data: UI_MULTIPLIER_SELECTOR }, "latest"],
            fetchFn,
            150 + i
          );
          if (multHex && multHex !== "0x") {
            uiMultiplier = Number(formatUnits(BigInt(multHex), 18));
          }
        } catch {
          uiMultiplier = 1.0;
        }
      }
      const valueUsd = tokenBalance * priceUsd;
      stockValueUsd += valueUsd;
      stockPositions.push({
        symbol: asset.symbol,
        tokenAddress: asset.tokenAddress,
        tokenBalance,
        underlyingPriceUsd: priceUsd,
        uiMultiplier,
        valueUsd: Number(valueUsd.toFixed(6)),
        oraclePaused: false,
      });
    }
  }

  const navUsd = Number((ethValueUsd + stablecoinReserveUsd + wethValueUsd + stockValueUsd + posValueUsd).toFixed(6));
  return {
    navUsd,
    collateralRatioPct: navUsd > 0 ? 100.0 : 0,
    unrealizedPnlUsd: 0.0,
    ethGasReserveEth: Number(ethGasReserveEth.toFixed(8)),
    ethValueUsd: Number(ethValueUsd.toFixed(6)),
    stablecoinReserveUsd: Number(stablecoinReserveUsd.toFixed(6)),
    posValueUsd: Number(posValueUsd.toFixed(6)),
    lighterMarginUsdg: 0.0,
    stockPositions,
    assetBalances,
  };
}

/**
 * Read-only live probe against Robinhood Chain (4663).
 * Never signs or broadcasts any transaction.
 */
export async function readLiveRobinhoodState({
  rpcUrl,
  sovereignAccountAddress = null,
  fetchFn = fetch,
  asOfDate = new Date(),
} = {}) {
  const cfg = loadConfig();
  const targetRpc = rpcUrl || process.env.ROBINHOOD_RPC_URL || cfg.mainnet.rpcUrl;

  const anchorEntries = [
    ["entryPointV08", cfg.deployments.entryPointV08],
    ["safe4337ModuleV03", cfg.deployments.safe4337ModuleV03],
    ["lighterRh", cfg.lighterRh.contractAddress],
    ["chainlinkDataStreamsVerifier", cfg.deployments.chainlinkDataStreamsVerifier],
  ];

  const [chainIdHex, arbBlockHex, gasPricesHex, ...codes] = await Promise.all([
    jsonRpc(targetRpc, "eth_chainId", [], fetchFn, 1),
    jsonRpc(targetRpc, "eth_call", [{ to: cfg.precompiles.arbSys, data: ARB_BLOCK_NUMBER_SELECTOR }, "latest"], fetchFn, 2),
    jsonRpc(targetRpc, "eth_call", [{ to: cfg.precompiles.arbGasInfo, data: GET_PRICES_IN_WEI_SELECTOR }, "latest"], fetchFn, 3),
    ...anchorEntries.map(([, addr], idx) => jsonRpc(targetRpc, "eth_getCode", [addr, "latest"], fetchFn, 4 + idx)),
  ]);

  const chainId = Number(BigInt(chainIdHex));
  if (chainId !== cfg.mainnet.chainId) {
    throw new Error(`CHAIN_ID_MISMATCH: expected ${cfg.mainnet.chainId}, got ${chainId}`);
  }

  const arbBlockNumber = BigInt(arbBlockHex).toString();
  const [
    perL2TxWei,
    perL1CalldataByteWei,
    perStorageAllocWei,
    perArbGasBaseWei,
    perArbGasCongestionWei,
    perArbGasTotalWei,
  ] = abiCoder.decode(["uint256", "uint256", "uint256", "uint256", "uint256", "uint256"], gasPricesHex);

  const verifiedAnchors = {};
  anchorEntries.forEach(([name, address], idx) => {
    const code = codes[idx] || "0x";
    const codeBytes = code && code.length > 2 ? (code.length - 2) / 2 : 0;
    const deployed = codeBytes > 0;
    verifiedAnchors[name] = {
      address,
      deployed,
      codeBytes,
      bytecodeHash: deployed ? keccak256(code) : null,
    };
  });

  let sovereignBalance = null;
  if (sovereignAccountAddress) {
    const balHex = await jsonRpc(targetRpc, "eth_getBalance", [sovereignAccountAddress, "latest"], fetchFn, 99);
    const wei = BigInt(balHex);
    sovereignBalance = {
      address: sovereignAccountAddress,
      wei: wei.toString(),
      eth: formatEther(wei),
    };
  }

  return {
    source: targetRpc,
    fetchedAtUtc: asOfDate.toISOString(),
    chainId,
    arbBlockNumber,
    primaryLiquidityOpen: isPrimaryLiquidityOpen(asOfDate),
    gasPricesWei: {
      perL2TxWei: perL2TxWei.toString(),
      perL1CalldataByteWei: perL1CalldataByteWei.toString(),
      perStorageAllocWei: perStorageAllocWei.toString(),
      perArbGasBaseWei: perArbGasBaseWei.toString(),
      perArbGasCongestionWei: perArbGasCongestionWei.toString(),
      perArbGasTotalWei: perArbGasTotalWei.toString(),
    },
    verifiedAnchors,
    sovereignBalance,
  };
}

export const PRINCIPAL_EVOLUTION_GOVERNOR_4663 = "0x61AD3fd6f593f9DF987FdA7E110E20D952475Cf8";
const SYNC_TELEMETRY_SELECTOR = "0x7ad4bdd3";
const EVOLUTION_WEIGHT_SELECTOR = "0x2c381ee1";
const VERIFIED_NAV_SELECTOR = "0x8ca9d821";
const ACTIVE_EPOCHS_SELECTOR = "0xafce05a3";

export function buildSyncPrincipalTelemetryCalldata({ agentId, navUsd18, solvencyEpochs }) {
  const id = Number(agentId);
  if (!Number.isInteger(id) || id < 1) {
    throw new Error(`INVALID_AGENT_ID:${agentId}`);
  }
  const nav = BigInt(navUsd18);
  if (nav < 0n) throw new Error(`INVALID_NAV_USD18:${navUsd18}`);
  const epochs = Number(solvencyEpochs);
  if (!Number.isInteger(epochs) || epochs < 0) {
    throw new Error(`INVALID_SOLVENCY_EPOCHS:${solvencyEpochs}`);
  }
  const data =
    SYNC_TELEMETRY_SELECTOR +
    BigInt(id).toString(16).padStart(64, "0") +
    nav.toString(16).padStart(64, "0") +
    BigInt(epochs).toString(16).padStart(64, "0");
  return {
    chainId: 4663,
    to: PRINCIPAL_EVOLUTION_GOVERNOR_4663,
    data,
    value: "0",
    method: "syncPrincipalTelemetry(uint256,uint256,uint256)",
    selector: SYNC_TELEMETRY_SELECTOR,
    unsigned: true,
    args: { agentId: id, navUsd18: nav.toString(), solvencyEpochs: epochs },
  };
}

export async function readGovernorTelemetryState({ rpcUrl, agentId, fetchFn = fetch } = {}) {
  if (!agentId || !Number.isInteger(Number(agentId)) || Number(agentId) < 1) return null;
  const padded = BigInt(agentId).toString(16).padStart(64, "0");
  const [weightHex, navHex, epochsHex] = await Promise.all([
    jsonRpc(rpcUrl, "eth_call", [{ to: PRINCIPAL_EVOLUTION_GOVERNOR_4663, data: `${EVOLUTION_WEIGHT_SELECTOR}${padded}` }, "latest"], fetchFn, 301).catch(() => "0x0"),
    jsonRpc(rpcUrl, "eth_call", [{ to: PRINCIPAL_EVOLUTION_GOVERNOR_4663, data: `${VERIFIED_NAV_SELECTOR}${padded}` }, "latest"], fetchFn, 302).catch(() => "0x0"),
    jsonRpc(rpcUrl, "eth_call", [{ to: PRINCIPAL_EVOLUTION_GOVERNOR_4663, data: `${ACTIVE_EPOCHS_SELECTOR}${padded}` }, "latest"], fetchFn, 303).catch(() => "0x0"),
  ]);
  const toBig = (h) => (h && h !== "0x" ? BigInt(h) : 0n);
  return {
    agentId: Number(agentId),
    governor: PRINCIPAL_EVOLUTION_GOVERNOR_4663,
    evolutionWeight: toBig(weightHex).toString(),
    verifiedNavUsd18: toBig(navHex).toString(),
    activeSolvencyEpochs: toBig(epochsHex).toString(),
  };
}
