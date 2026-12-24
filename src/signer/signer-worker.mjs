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

// Canonical Robinhood Chain (4663) v3.0.0 contracts + USDG/WETH
const CANONICAL_ALLOWED_TARGETS = new Set(
  [
    "0x5fc5360d0400a0fd4f2af552add042d716f1d168", // USDG
    "0x0bd7d308f8e1639fab988df18a8011f41eacad73", // WETH
    "0xfc20db0c84dea3681409f80198633d5241338923", // NotarizedRegistry
    "0x7adc3340b0e60718ff5efcf94887623f63c33357", // OSTreasuryRouter
    "0x32a0f6f5600b3b07ca7ba26bb82bb70b456281aa", // ERC8004IdentityRegistry
    "0xc3bcaf36a419d80173d311bd7b8eccda7beb0b6a", // ERC8004ReputationRegistry
    "0xab845cd967214dba216250367219a679a50b6d7a", // ERC8004ValidationRegistry
    "0x14ec62b9386aebbcb4ec058770df49fc99aee46a", // TEEAttestationValidator
    "0xffec7c3361e0975785616aaa0833b7a3afa0a1b5", // PrincipalAccountFactory
    "0x61ad3fd6f593f9df987fda7e110e20d952475cf8", // PrincipalEvolutionGovernor
    "0x51343e5ce16020fa380f14be9ac27c1fdf1e7139", // DriverPackageStore
    "0x849a2a36dca19be241bc3b980dee10b7a83c2d6e", // PrincipalCreditBus
    "0xd05dc4715603e99acf5b27cfb9593aac6e782d80", // PrincipalOSBondingCurve
    "0x71d5aea1f61275cd066ace2741ff4342b933f5a5", // PrincipalOSToken
    "0x7e709eb68c3226cdda18d83b4853a11751f23032", // PrincipalRiskKernel
    "0xa3e1dec7ccca2bd04c2a904d297770d8def8b93c", // PrincipalBrowserPolicyModule
    "0x225109ed78b575dfe5daf1bcc0f450391069ea84", // UniswapStockSwapDriver
    "0x5210cd17aff62a5aa2d82cb62cad2175812ce0de", // LighterHedgeDriver
    "0x2050987cf32e811403dacd8266d7005020f3e778", // SubAgentEscrowDriver
    "0xa394dac58ceefabd5fe36a52eab15aae6cb137bb", // MorphoYieldDriver
  ].map((a) => a.toLowerCase())
);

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

function enforceWorkerPolicy(tx) {
  if (process.env.WORKER_DISABLE_POLICY === "1") return;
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
}

async function resolveNextLighterNonce({ lighterApiUrl, signingChainId, accountIndex, apiKeyIndex, explicitNonce, broadcast }) {
  const key = `${signingChainId}:${accountIndex}:${apiKeyIndex}`;
  if (explicitNonce !== undefined && explicitNonce !== null) {
    const n = Number(explicitNonce);
    lighterNonces.set(key, Math.max(n + 1, lighterNonces.get(key) ?? n + 1));
    return n;
  }
  if (broadcast !== false && lighterApiUrl) {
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
      // fall back to local rolling nonce tracker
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
