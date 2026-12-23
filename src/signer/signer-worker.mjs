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

let cachedWallet = null;
let cachedLighterKey = null;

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
      const wallet = await loadWallet();
      const rpcUrl = msg.rpcUrl || process.env.ROBINHOOD_RPC_URL || DEFAULT_RPC_URL;
      const chainId = Number(msg.tx?.chainId ?? DEFAULT_CHAIN_ID);
      const txReq = {
        to: msg.tx?.to,
        data: msg.tx?.data || "0x",
        value: msg.tx?.value != null ? BigInt(msg.tx.value) : 0n,
        nonce: msg.tx?.nonce != null ? Number(msg.tx.nonce) : undefined,
        gasLimit: msg.tx?.gasLimit != null ? BigInt(msg.tx.gasLimit) : 250_000n,
        maxPriorityFeePerGas:
          msg.tx?.maxPriorityFeePerGas != null ? BigInt(msg.tx.maxPriorityFeePerGas) : 0n,
        maxFeePerGas:
          msg.tx?.maxFeePerGas != null ? BigInt(msg.tx.maxFeePerGas) : 30_000_000n,
        chainId,
        type: 2,
      };
      if (txReq.nonce === undefined) {
        const provider = new JsonRpcProvider(rpcUrl, chainId);
        txReq.nonce = await provider.getTransactionCount(wallet.address, "pending");
      }
      const signedTx = await wallet.signTransaction(txReq);
      let txHash = null;
      if (msg.broadcast !== false) {
        txHash = await broadcastRawTx(rpcUrl, signedTx);
      }
      process.send?.({
        id,
        ok: true,
        from: wallet.address,
        nonce: txReq.nonce,
        signedTx,
        txHash,
      });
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
      await ensureLighterClient({ chainId, accountIndex, apiKeyIndex });
      const signed = await signLighterCancelOrder({
        accountIndex,
        marketIndex: Number(msg.marketIndex ?? 0),
        orderIndex: String(msg.orderIndex ?? "1"),
        nonce: Number(msg.nonce ?? 1),
      });
      process.send?.({ id, ok: true, chainId, ...signed });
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
        nonce: Number(order.nonce ?? 1),
      });

      if (msg.broadcast === false) {
        process.send?.({
          id,
          ok: true,
          from: wallet.address,
          signingChainId,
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

      const res = await fetch(`${lighterApiUrl.replace(/\/+$/, "")}/api/v1/sendTx`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          tx_type: signed.txType,
          tx_info: signed.txInfo,
        }),
      });
      if (!res.ok) {
        process.send?.({ id, ok: false, error: `LIGHTER_HTTP_${res.status}` });
        return;
      }
      const body = await res.json();
      process.send?.({
        id,
        ok: true,
        from: wallet.address,
        signingChainId,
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
