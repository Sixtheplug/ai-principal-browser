import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ContractFactory, Wallet, JsonRpcProvider, isAddress } from "ethers";
import { loadConfig } from "../src/compile.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ARTIFACT_PATH = path.resolve(__dirname, "../artifacts/PrincipalBrowserPolicyModule.json");

function parseArg(flag) {
  const idx = process.argv.indexOf(flag);
  if (idx === -1) return null;
  return process.argv[idx + 1] || null;
}

export async function buildPolicyModuleDeployData({
  sovereignAccount,
  arbSys,
  arbGasInfo,
  sequencerUptimeFeed = "0x0000000000000000000000000000000000000000",
  initialNavUsd18 = "0",
  params,
} = {}) {
  if (!sovereignAccount || !isAddress(sovereignAccount)) {
    throw new Error(`INVALID_SOVEREIGN_ADDRESS: expected 0x-prefixed 40-hex address (received ${String(sovereignAccount)})`);
  }
  const cfg = loadConfig();
  const artifact = JSON.parse(fs.readFileSync(ARTIFACT_PATH, "utf8"));
  const factory = new ContractFactory(artifact.abi, artifact.bytecode);

  const defaultParams = {
    maxDailyDrawdownBps: 300,
    maxSingleAssetBps: 2000,
    offWindowMaxNotionalBps: 500,
    minGasRunwayWei: "100000000000000", // 0.0001 ETH
    opExEpochBudget: "25000000", // 25 USDG (6 dec)
    opExEpochDurationSec: 86400,
    sequencerGracePeriodSec: 3600,
    oracleHeartbeatSec: 86400,
    maxOpsPerL2Block: 2,
    ...(params || {}),
  };

  const args = [
    sovereignAccount,
    arbSys || cfg.precompiles.arbSys,
    arbGasInfo || cfg.precompiles.arbGasInfo,
    sequencerUptimeFeed,
    BigInt(initialNavUsd18),
    defaultParams,
  ];
  const tx = await factory.getDeployTransaction(...args);
  return {
    chainId: cfg.mainnet.chainId,
    to: null,
    data: tx.data,
    value: "0",
    method: "deploy:PrincipalBrowserPolicyModule",
    gasLane: "baseline",
    executionMode: "DIRECT_EOA",
    notes: "Deploys a dedicated single-owner PrincipalBrowserPolicyModule bound immutably to sovereignAccount. Sequencer uptime feed defaults to address(0) (optional fallback).",
  };
}

const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) {
  const sovereignAccount = parseArg("--sovereign") || process.env.SOVEREIGN_ACCOUNT_ADDRESS;
  const initialNavUsd18 = parseArg("--initial-nav-usd18") || "0";
  const broadcast = process.argv.includes("--broadcast");

  const deployTx = await buildPolicyModuleDeployData({ sovereignAccount, initialNavUsd18 });

  if (!broadcast) {
    console.log(JSON.stringify(deployTx, null, 2));
    process.exit(0);
  }

  if ((process.env.APB_EXECUTION_MODE || "read-only").toLowerCase() !== "live") {
    throw new Error("READ_ONLY_DAEMON: set APB_EXECUTION_MODE=live with --broadcast to deploy");
  }
  if (!process.env.AGENT_SIGNER_PRIVATE_KEY) {
    throw new Error("SIGNER_UNAVAILABLE: AGENT_SIGNER_PRIVATE_KEY required for --broadcast");
  }

  const cfg = loadConfig();
  const provider = new JsonRpcProvider(process.env.ROBINHOOD_RPC_URL || cfg.mainnet.rpcUrl, cfg.mainnet.chainId);
  const wallet = new Wallet(process.env.AGENT_SIGNER_PRIVATE_KEY.trim(), provider);
  const sent = await wallet.sendTransaction({
    data: deployTx.data,
    value: 0n,
    maxPriorityFeePerGas: 0n,
  });
  const receipt = await sent.wait();
  console.log(
    JSON.stringify(
      {
        chainId: cfg.mainnet.chainId,
        txHash: sent.hash,
        contractAddress: receipt.contractAddress,
        sovereignAccount,
        status: receipt.status,
      },
      null,
      2
    )
  );
}
