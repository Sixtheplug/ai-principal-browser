import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
export const CONFIG_PATH = path.join(ROOT, "config", "robinhood-4663.json");
const MANIFEST_PATH = path.join(ROOT, "deployments", "robinhood-4663.json");

export const CHAIN_ID = 4663;
export const OS_FEE_BPS = 300n;
export const BPS = 10_000n;
export const MIN_DENYLIST_SIZE = 105;

const ADDR_RE = /^0x[0-9a-fA-F]{40}$/;
const BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const ZERO_ADDR = "0x" + "0".repeat(40);
const BURN_ADDR = "0x" + "dead".padStart(40, "0");
const MAX_UINT256 = (1n << 256n) - 1n;

export class RailError extends Error {
  constructor(code, detail = "") {
    super(detail ? `${code}: ${detail}` : code);
    this.name = "RailError";
    this.code = code;
  }
}

export function fail(code, detail) {
  throw new RailError(code, detail);
}

const MANIFEST_KEYS = {
  principalCreditBus: "PrincipalCreditBus",
  escrowArbitrator: "EscrowArbitrator",
  swarmFactory: "SwarmFactory",
  computeStream: "ComputeStream",
  osTreasuryRouter: "OSTreasuryRouter",
  subAgentEscrowDriverV2: "SubAgentEscrowDriverV2",
  x402SettlementProofDriver: "X402SettlementProofDriver",
  erc8004IdentityRegistry: "ERC8004IdentityRegistry",
  erc8004ReputationRegistry: "ERC8004ReputationRegistry",
  teeAttestationValidator: "TEEAttestationValidator",
};

export function loadRailConfig(configPath = CONFIG_PATH) {
  const cfg = JSON.parse(fs.readFileSync(configPath, "utf8"));
  const manifest = JSON.parse(fs.readFileSync(MANIFEST_PATH, "utf8"));
  const denylist = new Set();
  for (const list of [cfg.revokedOrDeprecatedAddressesDoNotUse, manifest.revokedOrDeprecatedAddressesDoNotUse]) {
    for (const item of Array.isArray(list) ? list : []) {
      const addr = String(item?.address || item || "").toLowerCase();
      if (ADDR_RE.test(addr)) denylist.add(addr);
    }
  }
  if (denylist.size < MIN_DENYLIST_SIZE) fail("DENYLIST_INCOMPLETE", String(denylist.size));
  if (Number(cfg.mainnet?.chainId) !== CHAIN_ID) fail("UNEXPECTED_CHAIN_ID");

  const contracts = {};
  for (const [key, name] of Object.entries(MANIFEST_KEYS)) {
    const addr = String(cfg.deployments?.[key] || "");
    if (!ADDR_RE.test(addr) || addr.toLowerCase() === ZERO_ADDR) fail("MISSING_CONTRACT", key);
    if (denylist.has(addr.toLowerCase())) fail("REVOKED_TARGET", addr);
    const manifestEntry =
      manifest.contracts?.[name] ||
      manifest.stagedOffchainPendingLiveDemand?.[name] ||
      manifest.retiredCounterPurpose?.[name];
    if (String(manifestEntry?.address || "").toLowerCase() !== addr.toLowerCase()) {
      fail("CONTRACT_MANIFEST_MISMATCH", key);
    }
    contracts[key] = addr;
  }
  const usdg = String(cfg.deployments?.usdg || "");
  if (!ADDR_RE.test(usdg) || denylist.has(usdg.toLowerCase())) fail("MISSING_CONTRACT", "usdg");
  contracts.usdg = usdg;
  return { chainId: CHAIN_ID, rpcUrl: cfg.mainnet.rpcUrl, contracts, denylist };
}

export function requireAddress(value, label, rail = loadRailConfig()) {
  const addr = String(value || "").trim();
  const lower = addr.toLowerCase();
  if (!ADDR_RE.test(addr) || lower === ZERO_ADDR || lower === BURN_ADDR) fail(`INVALID_${label}`, addr);
  if (rail.denylist.has(lower)) fail("REVOKED_TARGET", addr);
  return addr;
}

export function requireUint(value, label, { min = 0n, max = MAX_UINT256 } = {}) {
  let n;
  if (typeof value === "bigint") n = value;
  else if (typeof value === "number" && Number.isSafeInteger(value)) n = BigInt(value);
  else if (typeof value === "string" && /^\d+$/.test(value.trim())) n = BigInt(value.trim());
  else fail(`INVALID_${label}`, String(value));
  if (n < min || n > max) fail(`INVALID_${label}`, String(value));
  return n;
}

export function requireBytes32(value, code) {
  const hex = String(value || "").trim();
  if (!BYTES32_RE.test(hex) || /^0x0{64}$/.test(hex)) fail(code);
  return hex.toLowerCase();
}

export function canonicalStringify(value) {
  if (typeof value === "bigint") return JSON.stringify(value.toString());
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(",")}]`;
  const keys = Object.keys(value).filter((k) => value[k] !== undefined).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(",")}}`;
}

export function sha256Hex(data) {
  const buf = Buffer.isBuffer(data) || data instanceof Uint8Array ? data : Buffer.from(String(data), "utf8");
  return `0x${crypto.createHash("sha256").update(buf).digest("hex")}`;
}

export const digestOf = (value) => sha256Hex(canonicalStringify(value));
export const uintWord = (n) => BigInt(n).toString(16).padStart(64, "0");
export const addrWord = (a) => a.slice(2).toLowerCase().padStart(64, "0");
export const bytes32Word = (h) => h.slice(2).toLowerCase();
export const osFee = (amount) => (amount === 0n ? 0n : (amount * OS_FEE_BPS + BPS - 1n) / BPS);

export function unsignedTx(to, method, data) {
  return { chainId: CHAIN_ID, to, value: "0", data, selector: data.slice(0, 10), method, unsignedOnly: true };
}

export function readWord(hex, index) {
  const clean = String(hex || "").replace(/^0x/, "");
  const word = clean.slice(index * 64, index * 64 + 64);
  if (!/^[0-9a-fA-F]{64}$/.test(word)) fail("RPC_DECODE_FAILED");
  return BigInt(`0x${word}`);
}

export function makeRpc(rpcCall, rail) {
  if (rpcCall !== undefined) {
    if (typeof rpcCall !== "function") fail("INVALID_RPC_CALL");
    return rpcCall;
  }
  return async (method, params) => {
    const res = await fetch(rail.rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: AbortSignal.timeout(10_000),
    });
    if (!res.ok) fail("RPC_FAILED", String(res.status));
    const body = await res.json();
    if (body.error) fail("RPC_FAILED", body.error.message);
    return body.result;
  };
}

export function ethCall(rpc, to, selector, ...words) {
  return rpc("eth_call", [{ to, data: selector + words.join("") }, "latest"]);
}

/**
 * TEE quote envelope: { mrtd, quote, quoteDigest, issuedAt, binding }.
 * quoteDigest must equal sha256(quote) and binding must commit to the expected content.
 */
export function verifyTeeQuote(teeQuote, expectedBinding, { nowSec = Math.floor(Date.now() / 1000), maxAgeSec = 30 * 86_400 } = {}) {
  if (!teeQuote || typeof teeQuote !== "object") fail("INVALID_TEE_QUOTE", "missing");
  const mrtd = requireBytes32(teeQuote.mrtd, "INVALID_TEE_QUOTE");
  const quoteDigest = requireBytes32(teeQuote.quoteDigest, "INVALID_TEE_QUOTE");
  const quote = teeQuote.quote;
  if (typeof quote !== "string" || !/^0x(?:[0-9a-fA-F]{2})+$/.test(quote)) fail("INVALID_TEE_QUOTE", "empty quote");
  if (sha256Hex(Buffer.from(quote.slice(2), "hex")) !== quoteDigest) fail("INVALID_TEE_QUOTE", "digest mismatch");
  const binding = requireBytes32(teeQuote.binding, "INVALID_TEE_QUOTE");
  if (binding !== String(expectedBinding).toLowerCase()) fail("INVALID_TEE_QUOTE", "binding mismatch");
  const issuedAt = Number(teeQuote.issuedAt);
  if (!Number.isSafeInteger(issuedAt) || issuedAt <= 0 || issuedAt > nowSec || nowSec - issuedAt > maxAgeSec) {
    fail("INVALID_TEE_QUOTE", "stale or future quote");
  }
  return { mrtd, quoteDigest, issuedAt, binding };
}

export function receiptDigest(payload) {
  return digestOf(payload);
}

/** Verifies an Ed25519 or ECDSA signature over the canonical receipt payload. */
export function verifySignedReceipt(receipt, { signer, publicKey }) {
  if (!receipt || typeof receipt !== "object" || !receipt.payload || typeof receipt.payload !== "object") {
    fail("INVALID_RECEIPT", "missing payload");
  }
  if (String(receipt.payload.signer || "").toLowerCase() !== String(signer).toLowerCase()) {
    fail("INVALID_RECEIPT", "signer mismatch");
  }
  const digest = receiptDigest(receipt.payload);
  if (String(receipt.digest || "").toLowerCase() !== digest) fail("INVALID_RECEIPT", "digest mismatch");
  let ok = false;
  try {
    const key = publicKey instanceof crypto.KeyObject ? publicKey : crypto.createPublicKey(publicKey);
    const alg = key.asymmetricKeyType === "ed25519" ? null : "sha256";
    const sig = Buffer.from(String(receipt.signature || "").replace(/^0x/, ""), "hex");
    ok = sig.length > 0 && crypto.verify(alg, Buffer.from(digest.slice(2), "hex"), key, sig);
  } catch {
    ok = false;
  }
  if (!ok) fail("INVALID_RECEIPT", "bad signature");
  return digest;
}
