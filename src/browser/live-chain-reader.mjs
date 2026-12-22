import { AbiCoder, formatEther, keccak256 } from "ethers";
import { loadConfig } from "../compile.mjs";
import { isPrimaryLiquidityOpen } from "./preflight.mjs";

const abiCoder = AbiCoder.defaultAbiCoder();

// ArbSys.arbBlockNumber() -> uint256
const ARB_BLOCK_NUMBER_SELECTOR = "0xa3b1b31d";
// ArbGasInfo.getPricesInWei() -> (uint256, uint256, uint256, uint256, uint256, uint256)
const GET_PRICES_IN_WEI_SELECTOR = "0x41b247a8";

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
