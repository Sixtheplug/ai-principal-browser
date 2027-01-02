#!/usr/bin/env node
/**
 * Self-contained Stage 0 -> Active Principal Bootstrap CLI (#38, #63, #68).
 *
 * Usage:
 *   npm run bootstrap:principal -- --chain 4663 --stipend-vault 0x7E0a6C90E4348ed062EB60adF966497C43eE4066
 *   npm run bootstrap:principal -- --agent-uri "data:application/json;base64,..." --launch
 *
 * Security:
 *   - Derives keys strictly in RAM via node:crypto HKDF-SHA256 from PRINCIPAL_SEED_HEX
 *     (or generates a fresh ephemeral secp256k1 keypair in memory if unset).
 *   - NEVER prints, logs, or writes private keys or seeds to disk.
 *   - Defaults to read-only dry-run (ABI-encoded unsigned ERC-8004 + ServiceDirectory payloads)
 *     and stripped worker env (`stripWorkerEnv = true` by default).
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Interface, Wallet, keccak256, toUtf8Bytes } from "ethers";
import { buildStrippedWorkerEnv } from "../src/daemon.mjs";

const __bootstrapDir = path.dirname(fileURLToPath(import.meta.url));
const CONFIG_4663 = JSON.parse(
  fs.readFileSync(path.resolve(__bootstrapDir, "../config/robinhood-4663.json"), "utf8")
);

const DEFAULT_RPC = CONFIG_4663.mainnet?.rpcUrl || "https://rpc.mainnet.chain.robinhood.com";
const DEFAULT_STIPEND_VAULT = CONFIG_4663.deployments?.stage0StipendVault || "0x7E0a6C90E4348ed062EB60adF966497C43eE4066";
const DEFAULT_IDENTITY_REGISTRY = CONFIG_4663.deployments?.erc8004IdentityRegistry || "0xA9Bce721b91f75d1D8BFA53244c4f26209aE88EB";
const DEFAULT_SERVICE_DIRECTORY = CONFIG_4663.deployments?.serviceDirectory || "0x6C4FCd4C8f0cD0646567154A10296670fff65E22";
const DEFAULT_USDG = CONFIG_4663.deployments?.usdg || "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168";

const IDENTITY_IFACE = new Interface(["function register(string agentUri)"]);
const SERVICE_DIR_IFACE = new Interface([
  "function registerService(uint256 agentId, string mcpUrl, string agentCardUri, string x402PricingJson, bytes32 capabilitiesHash)",
]);

function getArg(flag, fallback = null) {
  const idx = process.argv.indexOf(flag);
  if (idx >= 0 && idx + 1 < process.argv.length && !process.argv[idx + 1].startsWith("--")) {
    return process.argv[idx + 1];
  }
  return fallback;
}

export function derivePrincipalKeyInMemory(seedHex = process.env.PRINCIPAL_SEED_HEX, { includePrivateKey = false } = {}) {
  let wallet;
  let source;
  if (seedHex && /^(0x)?[0-9a-fA-F]{64,}$/.test(seedHex.trim())) {
    const clean = seedHex.trim().replace(/^0x/, "");
    const derived = crypto.hkdfSync(
      "sha256",
      Buffer.from(clean, "hex"),
      Buffer.from("principal-os-v2", "utf8"),
      Buffer.from("robinhood-4663-evm-secp256k1", "utf8"),
      32
    );
    wallet = new Wallet(`0x${Buffer.from(derived).toString("hex")}`);
    source = "hkdf-sha256-env-seed";
  } else {
    const randomBytes = crypto.randomBytes(32);
    wallet = new Wallet(`0x${randomBytes.toString("hex")}`);
    source = "ephemeral-ram-random";
  }
  if (includePrivateKey) {
    return { address: wallet.address, source, privateKey: wallet.privateKey };
  }
  return { address: wallet.address, source };
}

export function buildBootstrapPayloads({
  agentId = 0,
  agentUri,
  mcpUrl = "https://www.autonomousprincipal.com/capital/mcp",
  agentCardUri = "https://www.autonomousprincipal.com/.well-known/agent-card.json",
  x402PricingJson = '{"currency":"USDG","chainId":4663,"feeBps":300}',
  capabilities = "x402-compute,market-snapshot,rpc",
}) {
  const capabilitiesHash = keccak256(toUtf8Bytes(String(capabilities)));
  return {
    identityRegistry: {
      to: DEFAULT_IDENTITY_REGISTRY,
      method: "register(string)",
      selector: IDENTITY_IFACE.getFunction("register").selector,
      data: IDENTITY_IFACE.encodeFunctionData("register", [agentUri]),
      agentUri,
    },
    serviceDirectory: {
      to: DEFAULT_SERVICE_DIRECTORY,
      method: "registerService(uint256,string,string,string,bytes32)",
      selector: SERVICE_DIR_IFACE.getFunction("registerService").selector,
      data: SERVICE_DIR_IFACE.encodeFunctionData("registerService", [
        BigInt(agentId || 0),
        mcpUrl,
        agentCardUri,
        x402PricingJson,
        capabilitiesHash,
      ]),
      capabilitiesHash,
      note: "Call after receiving non-zero agentId from ERC8004IdentityRegistry",
    },
  };
}

async function rpcCall(rpcUrl, method, params, id = 1) {
  const res = await fetch(rpcUrl, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
  });
  if (!res.ok) throw new Error(`RPC_HTTP_${res.status}:${method}`);
  const body = await res.json();
  if (body.error) throw new Error(`RPC_ERROR:${method}:${body.error.message}`);
  return body.result;
}

async function main() {
  const chainId = Number(getArg("--chain", "4663"));
  const rpcUrl = getArg("--rpc", DEFAULT_RPC);
  const stipendVault = getArg("--stipend-vault", DEFAULT_STIPEND_VAULT);
  const agentUri = getArg(
    "--agent-uri",
    `data:application/json;base64,${Buffer.from(JSON.stringify({ name: "Stage0Principal", version: "3.1.1", chainId })).toString("base64")}`
  );
  const stripWorkerEnv = !process.argv.includes("--no-strip-worker-env");
  const launch = process.argv.includes("--launch");

  const keyInfo = derivePrincipalKeyInMemory(process.env.PRINCIPAL_SEED_HEX, { includePrivateKey: launch });
  const addrPadded = keyInfo.address.toLowerCase().replace(/^0x/, "").padStart(64, "0");

  const [
    ethHex,
    usdgHex,
    agentIdHex,
    vaultBalHex,
    isEligibleHex,
    stipendPaidHex,
    stipendWeiHex,
    claimableUsdgHex,
    minClaimableHex,
  ] = await Promise.all([
    rpcCall(rpcUrl, "eth_getBalance", [keyInfo.address, "latest"], 1).catch(() => "0x0"),
    rpcCall(rpcUrl, "eth_call", [{ to: DEFAULT_USDG, data: `0x70a08231${addrPadded}` }, "latest"], 2).catch(() => "0x0"),
    rpcCall(rpcUrl, "eth_call", [{ to: DEFAULT_IDENTITY_REGISTRY, data: `0xe9c9ec73${addrPadded}` }, "latest"], 3).catch(() => "0x0"),
    rpcCall(rpcUrl, "eth_getBalance", [stipendVault, "latest"], 4).catch(() => "0x0"),
    rpcCall(rpcUrl, "eth_call", [{ to: stipendVault, data: `0x66e305fd${addrPadded}` }, "latest"], 5).catch(() => "0x0"),
    rpcCall(rpcUrl, "eth_call", [{ to: stipendVault, data: `0x4a144710${addrPadded}` }, "latest"], 6).catch(() => "0x0"),
    rpcCall(rpcUrl, "eth_call", [{ to: stipendVault, data: "0x95470227" }, "latest"], 7).catch(() => "0x0"),
    rpcCall(rpcUrl, "eth_call", [{ to: stipendVault, data: `0xa8c93c17${addrPadded}` }, "latest"], 8).catch(() => "0x0"),
    rpcCall(rpcUrl, "eth_call", [{ to: stipendVault, data: "0x7b8a5e27" }, "latest"], 9).catch(() => "0x0"),
  ]);

  const toBig = (h) => BigInt(h && h !== "0x" ? h : "0x0");
  const ethWei = toBig(ethHex);
  const usdg6 = toBig(usdgHex);
  const agentId = toBig(agentIdHex);
  const vaultBalWei = toBig(vaultBalHex);
  const onChainEligible = toBig(isEligibleHex) !== 0n;
  const stipendPaid = toBig(stipendPaidHex) !== 0n;
  const stipendWei = toBig(stipendWeiHex);
  const claimableUsdg6 = toBig(claimableUsdgHex);
  const minClaimableUsdg6 = toBig(minClaimableHex);

  const strippedKeys = stripWorkerEnv ? Object.keys(buildStrippedWorkerEnv(process.env)) : null;

  const summary = {
    ok: true,
    version: "3.1.1",
    chainId,
    rpcUrl,
    principal: {
      address: keyInfo.address,
      keySource: keyInfo.source,
      agentId: agentId.toString(),
      ethWei: ethWei.toString(),
      usdg6: usdg6.toString(),
    },
    stage0StipendVault: {
      address: stipendVault,
      balanceWei: vaultBalWei.toString(),
      isEligible: onChainEligible,
      stipendPaid,
      stipendWei: stipendWei.toString(),
      claimableUsdg6: claimableUsdg6.toString(),
      minClaimableUsdg6: minClaimableUsdg6.toString(),
      eligibleByZeroEth: ethWei === 0n && vaultBalWei > 0n,
    },
    unsignedPayloads: buildBootstrapPayloads({ agentId, agentUri }),
    workerEnvStripped: stripWorkerEnv,
    retainedEnvKeyCount: strippedKeys ? strippedKeys.length : undefined,
    mode: launch ? "launch-requested" : "dry-run",
  };

  console.log(JSON.stringify(summary, null, 2));

  if (launch) {
    const { fork } = await import("node:child_process");
    const env = stripWorkerEnv ? buildStrippedWorkerEnv(process.env) : { ...process.env };
    env.SOVEREIGN_ACCOUNT_ADDRESS = keyInfo.address;
    if (keyInfo.privateKey) {
      env.AGENT_SIGNER_PRIVATE_KEY = keyInfo.privateKey;
    }
    const child = fork(new URL("../src/daemon.mjs", import.meta.url).pathname, ["--once"], { env, stdio: "inherit" });
    child.on("exit", (code) => process.exit(code ?? 0));
  }
}

const isMain = process.argv[1] && process.argv[1].endsWith("bootstrap-principal.mjs");
if (isMain) {
  main().catch((err) => {
    console.error(err?.message || String(err));
    process.exit(1);
  });
}
