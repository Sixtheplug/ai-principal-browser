import crypto from "node:crypto";
import { Wallet, JsonRpcProvider } from "ethers";

const DEFAULT_RPC_URL = "https://rpc.mainnet.chain.robinhood.com";
const DEFAULT_CHAIN_ID = 4663;

let cachedWallet = null;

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
      const canonicalPayload = JSON.stringify({
        signingChainId,
        apiKeyIndex: order.apiKeyIndex,
        marketIndex: order.marketIndex,
        side: order.side,
        size: order.size,
        price: order.price,
        clientOrderIndex: order.clientOrderIndex,
      });
      const signature = msg.signature || (await wallet.signMessage(canonicalPayload));
      if (msg.broadcast === false) {
        process.send?.({
          id,
          ok: true,
          from: wallet.address,
          signingChainId,
          signature,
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
          tx_info: canonicalPayload,
          signature,
          chain_id: signingChainId,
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
        signature,
        orderId: body?.tx_hash || body?.order_id || null,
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
