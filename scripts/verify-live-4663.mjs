import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { JsonRpcProvider, Contract } from "ethers";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEPLOYMENT_PATH = path.resolve(__dirname, "../deployments/robinhood-4663.json");
const RPC_URL = process.env.ROBINHOOD_MAINNET_RPC_URL || "https://rpc.mainnet.chain.robinhood.com";
const CAP_BYTES = 98_304;
const JSON_OUT = process.argv.includes("--json");

const ARB_SYS_ABI = ["function arbBlockNumber() view returns (uint256)"];
const ERC20_ABI = ["function decimals() view returns (uint8)"];
const GK_ABI = [
  "function isNotarizedAsset(address) view returns (bool)",
  "function approvedDrivers(address) view returns (bool)",
  "function pendingGovernance() view returns (address)",
];
const TREASURY_ABI = [
  "function MAINTENANCE_FEE_BPS() view returns (uint256)",
  "function CURVE_FEE_BPS() view returns (uint256)",
  "function independenceTargetUsd6() view returns (uint256)",
  "function pendingGovernance() view returns (address)",
];

async function main() {
  const manifest = JSON.parse(fs.readFileSync(DEPLOYMENT_PATH, "utf8"));
  const provider = new JsonRpcProvider(RPC_URL);

  const [net, arbBlock, usdgCode, usdgDec, wethCode, wethDec, lighterCode] = await Promise.all([
    provider.getNetwork(),
    new Contract(manifest.externalAnchors.arbSys, ARB_SYS_ABI, provider).arbBlockNumber(),
    provider.getCode(manifest.externalAnchors.usdg),
    new Contract(manifest.externalAnchors.usdg, ERC20_ABI, provider).decimals(),
    provider.getCode(manifest.externalAnchors.weth),
    new Contract(manifest.externalAnchors.weth, ERC20_ABI, provider).decimals(),
    provider.getCode(manifest.externalAnchors.lighterDomain),
  ]);

  const contractChecks = [];
  for (const [name, info] of Object.entries(manifest.contracts)) {
    const code = await provider.getCode(info.address);
    const bytes = Math.max(0, (code.length - 2) / 2);
    contractChecks.push({ name, address: info.address, bytes, underCap: bytes > 0 && bytes <= CAP_BYTES });
  }

  const gk = new Contract(manifest.contracts.NotarizedRegistry.address, GK_ABI, provider);
  const assetChecks = await Promise.all(
    manifest.notarizedAssets.map(async (a) => ({
      symbol: a.symbol,
      address: a.tokenAddress,
      active: await gk.isNotarizedAsset(a.tokenAddress),
    }))
  );

  const treasury = new Contract(manifest.contracts.OSTreasuryRouter.address, TREASURY_ABI, provider);
  const [maintBps, curveBps, targetUsd6, gkPending, tPending] = await Promise.all([
    treasury.MAINTENANCE_FEE_BPS(),
    treasury.CURVE_FEE_BPS(),
    treasury.independenceTargetUsd6(),
    gk.pendingGovernance(),
    treasury.pendingGovernance(),
  ]);

  const report = {
    ok:
      Number(net.chainId) === 4663 &&
      usdgCode !== "0x" &&
      Number(usdgDec) === 6 &&
      wethCode !== "0x" &&
      Number(wethDec) === 18 &&
      lighterCode !== "0x" &&
      contractChecks.every((c) => c.underCap) &&
      assetChecks.every((a) => a.active) &&
      maintBps === 300n &&
      curveBps === 300n &&
      targetUsd6 === 10_000_000_000n &&
      gkPending.toLowerCase() === manifest.contracts.PrincipalEvolutionGovernor.address.toLowerCase() &&
      tPending.toLowerCase() === manifest.contracts.PrincipalEvolutionGovernor.address.toLowerCase(),
    version: manifest.version,
    chainId: Number(net.chainId),
    arbBlockNumber: arbBlock.toString(),
    usdgDecimals: Number(usdgDec),
    wethDecimals: Number(wethDec),
    lighterBytecodePresent: lighterCode !== "0x",
    contractsVerified: `${contractChecks.filter((c) => c.underCap).length}/${contractChecks.length}`,
    notarizedAssetsActive: `${assetChecks.filter((a) => a.active).length}/${assetChecks.length}`,
    maintenanceFeeBps: Number(maintBps),
    curveFeeBps: Number(curveBps),
    independenceTargetUsd6: targetUsd6.toString(),
    handoversPointToGovernor:
      gkPending.toLowerCase() === manifest.contracts.PrincipalEvolutionGovernor.address.toLowerCase() &&
      tPending.toLowerCase() === manifest.contracts.PrincipalEvolutionGovernor.address.toLowerCase(),
  };

  if (JSON_OUT) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log("Principal Web Live 4663 Verification:", report);
  }
  if (!report.ok) process.exit(1);
}

main().catch((err) => {
  console.error("VERIFY_4663_FAILED:", err?.message || err);
  process.exit(1);
});
