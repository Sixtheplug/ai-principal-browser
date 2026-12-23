import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const DEFAULT_LIGHTER_WASM_PATH = path.join(__dirname, "wasm", "lighter.wasm");
export const DEFAULT_WASM_EXEC_PATH = path.join(__dirname, "wasm", "wasm_exec.js");
export const LIGHTER_WASM_SHA256 = "8e0d682cb5cd8065c643aa0835c2588f5b28d581f80fd6199a436e2756faea69";
export const WASM_EXEC_SHA256 = "0c949f4996f9a89698e4b5c586de32249c3b69b7baadb64d220073cc04acba14";
export const LIGHTER_RH_CHAIN_ID = 466324;

let initPromise = null;
let initializedKey = null;

function sha256Hex(buf) {
  return crypto.createHash("sha256").update(buf).digest("hex");
}

function assertFileChecksum(filePath, expectedSha256, label) {
  if (!filePath || !fs.existsSync(filePath)) {
    throw new Error(`LIGHTER_WASM_UNAVAILABLE: missing ${label} at ${filePath}`);
  }
  const bytes = fs.readFileSync(filePath);
  const actual = sha256Hex(bytes);
  if (expectedSha256 && actual !== expectedSha256) {
    throw new Error(
      `LIGHTER_WASM_UNAVAILABLE: ${label} SHA-256 mismatch (expected ${expectedSha256}, got ${actual})`
    );
  }
  return bytes;
}

export async function initLighterWasm({
  wasmPath = process.env.LIGHTER_WASM_PATH || DEFAULT_LIGHTER_WASM_PATH,
  wasmExecPath = process.env.LIGHTER_WASM_EXEC_PATH || DEFAULT_WASM_EXEC_PATH,
  expectedWasmSha256 = process.env.LIGHTER_WASM_SHA256 || LIGHTER_WASM_SHA256,
  expectedWasmExecSha256 = WASM_EXEC_SHA256,
} = {}) {
  const key = `${wasmPath}|${wasmExecPath}|${expectedWasmSha256}`;
  if (initPromise && initializedKey === key) {
    return initPromise;
  }

  // Always verify checksums before returning or reusing runtime.
  const wasmExecBytes = assertFileChecksum(wasmExecPath, expectedWasmExecSha256, "wasm_exec.js");
  const wasmBytes = assertFileChecksum(wasmPath, expectedWasmSha256, "lighter.wasm");

  if (initPromise && initializedKey === key) {
    return initPromise;
  }

  initializedKey = key;
  initPromise = (async () => {
    try {
      if (typeof globalThis._createClientByPrv !== "function") {
        vm.runInThisContext(wasmExecBytes.toString("utf8"));
        const go = new globalThis.Go();
        const { instance } = await WebAssembly.instantiate(wasmBytes, go.importObject);
        go.run(instance);
        for (let i = 0; i < 50; i += 1) {
          if (typeof globalThis._createClientByPrv === "function") break;
          await new Promise((r) => setTimeout(r, 10));
        }
      }
      for (const fnName of [
        "_createClient",
        "_createClientByPrv",
        "_createAuthToken",
        "_signCreateOrder",
        "_signCancelOrder",
      ]) {
        if (typeof globalThis[fnName] !== "function") {
          throw new Error(`LIGHTER_WASM_UNAVAILABLE: missing export ${fnName}`);
        }
      }
      return {
        ready: true,
        wasmPath,
        sha256: expectedWasmSha256,
        bytes: wasmBytes.length,
      };
    } catch (err) {
      initPromise = null;
      initializedKey = null;
      if (String(err?.message || "").startsWith("LIGHTER_WASM_UNAVAILABLE")) {
        throw err;
      }
      throw new Error(`LIGHTER_WASM_UNAVAILABLE: ${String(err?.message || err)}`);
    }
  })();

  return initPromise;
}

export async function deriveLighterKeypair({
  seedHex = null,
  privateKeyHex = null,
  chainId = LIGHTER_RH_CHAIN_ID,
  accountIndex = 1,
  apiKeyIndex = 4,
  nonce = 0,
  skipNonce = true,
  wasmOptions = {},
} = {}) {
  await initLighterWasm(wasmOptions);

  let res;
  if (privateKeyHex) {
    const clean = String(privateKeyHex).trim().replace(/^0x/, "");
    res = await globalThis._createClientByPrv(clean, Number(chainId), Number(accountIndex), Number(nonce), Number(apiKeyIndex), Boolean(skipNonce))();
  } else if (seedHex) {
    const clean = String(seedHex).trim().replace(/^0x/, "");
    res = await globalThis._createClient(clean, Number(chainId), Number(accountIndex), Number(nonce), Number(apiKeyIndex), Boolean(skipNonce))();
  } else {
    throw new Error("LIGHTER_KEY_MATERIAL_REQUIRED: provide seedHex or privateKeyHex");
  }

  if (!res || res.error || !res.success) {
    throw new Error(`LIGHTER_KEY_DERIVATION_FAILED: ${res?.error || "UNKNOWN"}`);
  }
  return {
    chainId: Number(chainId),
    accountIndex: Number(accountIndex),
    apiKeyIndex: Number(apiKeyIndex),
    publicKeyHex: `0x${res.pk}`,
    publicKeyBytes: res.pk.length / 2,
    privateKeyHex: `0x${res.prv}`,
    privateKeyBytes: res.prv.length / 2,
    changePubKeyBody: res.body || null,
  };
}

export async function createLighterAuthToken({ accountIndex = 1, apiKeyIndex = 4, wasmOptions = {} } = {}) {
  await initLighterWasm(wasmOptions);
  const res = await globalThis._createAuthToken(Number(accountIndex), Number(apiKeyIndex))();
  if (!res || res.error || !res.token) {
    throw new Error(`LIGHTER_AUTH_TOKEN_FAILED: ${res?.error || "UNKNOWN"}`);
  }
  return {
    deadline: res.deadline,
    accountIndex: res.accountIndex,
    apiKeyIndex: res.apiKeyIndex,
    token: res.token,
    signatureHex: `0x${res.signature}`,
    signatureBytes: res.signature.length / 2,
  };
}

export async function signLighterCreateOrder({
  accountIndex = 1,
  marketIndex = 0,
  clientOrderIndex = 1,
  baseAmount = "1000",
  price = "100000",
  isAsk = 0,
  orderType = 0,
  timeInForce = 1,
  reduceOnly = 0,
  triggerPrice = "0",
  orderExpiry = -1,
  nonce = 1,
  wasmOptions = {},
} = {}) {
  await initLighterWasm(wasmOptions);
  const res = await globalThis._signCreateOrder(
    Number(accountIndex),
    Number(marketIndex),
    Number(clientOrderIndex),
    String(baseAmount),
    String(price),
    Number(isAsk),
    Number(orderType),
    Number(timeInForce),
    Number(reduceOnly),
    String(triggerPrice),
    Number(orderExpiry),
    Number(nonce)
  )();
  if (!res || res.error || !res.txInfo) {
    throw new Error(`LIGHTER_SIGN_CREATE_ORDER_FAILED: ${res?.error || "UNKNOWN"}`);
  }
  const parsed = typeof res.txInfo === "string" ? JSON.parse(res.txInfo) : res.txInfo;
  const sigBytes = parsed?.Sig ? Buffer.from(parsed.Sig, "base64") : Buffer.alloc(0);
  return {
    txType: 14,
    txHash: res.txHash,
    txInfo: typeof res.txInfo === "string" ? res.txInfo : JSON.stringify(res.txInfo),
    signatureBase64: parsed?.Sig || null,
    signatureHex: `0x${sigBytes.toString("hex")}`,
    signatureBytes: sigBytes.length,
  };
}

export async function signLighterCancelOrder({
  accountIndex = 1,
  marketIndex = 0,
  orderIndex = "1",
  nonce = 1,
  wasmOptions = {},
} = {}) {
  await initLighterWasm(wasmOptions);
  const res = await globalThis._signCancelOrder(
    Number(accountIndex),
    Number(marketIndex),
    String(orderIndex),
    Number(nonce)
  )();
  if (!res || res.error || !res.txInfo) {
    throw new Error(`LIGHTER_SIGN_CANCEL_ORDER_FAILED: ${res?.error || "UNKNOWN"}`);
  }
  const parsed = typeof res.txInfo === "string" ? JSON.parse(res.txInfo) : res.txInfo;
  const sigBytes = parsed?.Sig ? Buffer.from(parsed.Sig, "base64") : Buffer.alloc(0);
  return {
    txType: 15,
    txHash: res.txHash,
    txInfo: typeof res.txInfo === "string" ? res.txInfo : JSON.stringify(res.txInfo),
    signatureBase64: parsed?.Sig || null,
    signatureHex: `0x${sigBytes.toString("hex")}`,
    signatureBytes: sigBytes.length,
  };
}
