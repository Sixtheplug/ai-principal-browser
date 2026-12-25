#!/usr/bin/env node
/**
 * Self-contained Stage 0 -> Active Principal Bootstrap CLI (#38).
 *
 * Usage:
 *   npm run bootstrap:principal -- --chain 4663 --stipend-vault 0x5A59D9cA990532277719160F0451a1e080F8Bc50 --strip-worker-env
 *   npm run bootstrap:principal -- --agent-uri "data:application/json;base64,..." --launch
 *
 * Security:
 *   - Derives keys strictly in RAM via node:crypto HKDF-SHA256 from PRINCIPAL_SEED_HEX
 *     (or generates a fresh ephemeral secp256k1 keypair in memory if unset).
 *   - NEVER prints, logs, or writes private keys or seeds to disk.
 *   - Defaults to read-only dry-run (unsigned ERC-8004 + ServiceDirectory payloads).
 */
import crypto from "node:crypto";
import { Wallet } from "ethers";
import { buildStrippedWorkerEnv } from "../src/daemon.mjs";

const DEFAULT_RPC = "https://rpc.mainnet.chain.robinhood.com";
const DEFAULT_STIPEND_VAULT = "0x5A59D9cA990532277719160F0451a1e080F8Bc50";
const DEFAULT_IDENTITY_REGISTRY = "0x29C2D5d592288ac73284e191A1396606AD1dD9A8";
const DEFAULT_SERVICE_DIRECTORY = "0x3DcA380c19DEC315a785e0701C95e99A61acc400";
const DEFAULT_USDG = "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168";

function getArg(flag, fallback = null) {
  const idx = process.argv.indexOf(flag);
  if (idx >= 0 && idx + 1 < process.argv.length && !process.argv[idx + 1].startsWith("--")) {
    return process.argv[idx + 1];
  }
  return fallback;
}

export function derivePrincipalKeyInMemory(seedHex = process.env.PRINCIPAL_SEED_HEX) {
  if (seedHex && /^(0x)?[0-9a-fA-F]{64,}$/.test(seedHex.trim())) {
    const clean = seedHex.trim().replace(/^0x/, "");
    const derived = crypto.hkdfSync(
      "sha256",
      Buffer.from(clean, "hex"),
      Buffer.from("principal-os:v3.1:4663", "utf8"),
      Buffer.from("evm-signer-key", "utf8"),
      32
    );
    const wallet = new Wallet(`0x${Buffer.from(derived).toString("hex")}`);
    return { address: wallet.address, source: "hkdf-sha256-env-seed" };
  }
  const randomBytes = crypto.randomBytes(32);
  const wallet = new Wallet(`0x${randomBytes.toString("hex")}`);
  return { address: wallet.address, source: "ephemeral-ram-random" };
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
  const agentUri = getArg("--agent-uri", `data:application/json;base64,${Buffer.from(JSON.stringify({ name: "Stage0Principal", version: "3.1.0", chainId })).toString("base64")}`);
  const stripWorkerEnv = process.argv.includes("--strip-worker-env");
  const launch = process.argv.includes("--launch");

  const keyInfo = derivePrincipalKeyInMemory();
  const addrPadded = keyInfo.address.toLowerCase().replace(/^0x/, "").padStart(64, "0");

  const [ethHex, usdgHex, agentIdHex, vaultBalHex] = await Promise.all([
    rpcCall(rpcUrl, "eth_getBalance", [keyInfo.address, "latest"], 1).catch(() => "0x0"),
    rpcCall(rpcUrl, "eth_call", [{ to: DEFAULT_USDG, data: `0x70a08231${addrPadded}` }, "latest"], 2).catch(() => "0x0"),
    rpcCall(rpcUrl, "eth_call", [{ to: DEFAULT_IDENTITY_REGISTRY, data: `0xe9c9ec73${addrPadded}` }, "latest"], 3).catch(() => "0x0"),
    rpcCall(rpcUrl, "eth_getBalance", [stipendVault, "latest"], 4).catch(() => "0x0"),
  ]);

  const ethWei = BigInt(ethHex || "0x0");
  const usdg6 = BigInt(usdgHex && usdgHex !== "0x" ? usdgHex : "0x0");
  const agentId = BigInt(agentIdHex && agentIdHex !== "0x" ? agentIdHex : "0x0");
  const vaultBalWei = BigInt(vaultBalHex || "0x0");

  const strippedKeys = stripWorkerEnv ? Object.keys(buildStrippedWorkerEnv(process.env)) : null;

  const summary = {
    ok: true,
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
      eligibleByZeroEth: ethWei === 0n && vaultBalWei > 0n,
    },
    unsignedPayloads: {
      identityRegistry: {
        to: DEFAULT_IDENTITY_REGISTRY,
        method: "register(string)",
        agentUri,
      },
      serviceDirectory: {
        to: DEFAULT_SERVICE_DIRECTORY,
        method: "setService(uint256,string,string,string)",
        note: "Call after receiving non-zero agentId from ERC8004IdentityRegistry",
      },
    },
    workerEnvStripped: stripWorkerEnv,
    retainedEnvKeyCount: strippedKeys ? strippedKeys.length : undefined,
    mode: launch ? "launch-requested" : "dry-run",
  };

  console.log(JSON.stringify(summary, null, 2));

  if (launch) {
    const { fork } = await import("node:child_process");
    const env = stripWorkerEnv ? buildStrippedWorkerEnv(process.env) : { ...process.env };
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
