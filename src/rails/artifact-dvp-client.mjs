import crypto from "node:crypto";
import fs from "node:fs";
import {
  fail,
  loadRailConfig,
  requireAddress,
  requireBytes32,
  requireUint,
  sha256Hex,
  digestOf,
  uintWord,
  bytes32Word,
  unsignedTx,
  verifyTeeQuote,
} from "./capital-rails-common.mjs";

const X25519_SPKI_PREFIX = Buffer.from("302a300506032b656e032100", "hex");
const X25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b656e04220420", "hex");
const DOMAIN = "principal-os/artifact-dvp/v1";
const SETTLE_ESCROW = "0x21336410"; // settleEscrow(uint256)
const SUBMIT_DELIVERABLE = "0x46ffbd65"; // submitDeliverable(uint256,bytes32,string)
const SETTLE_ARTIFACT = "0x65e5c55b"; // settleArtifact(uint256,bytes32,bytes32)

function readPayload(input) {
  let buf;
  if (input instanceof Uint8Array) buf = Buffer.from(input);
  else if (typeof input === "string" && input.trim()) {
    try {
      if (!fs.statSync(input).isFile()) fail("EMPTY_ARTIFACT_PAYLOAD");
      buf = fs.readFileSync(input);
    } catch (err) {
      if (err?.code === "EMPTY_ARTIFACT_PAYLOAD") throw err;
      fail("EMPTY_ARTIFACT_PAYLOAD", "unreadable file");
    }
  } else fail("EMPTY_ARTIFACT_PAYLOAD");
  if (buf.length === 0) fail("EMPTY_ARTIFACT_PAYLOAD");
  return buf;
}

function rawPublicKey(key) {
  return key.export({ format: "der", type: "spki" }).subarray(-32);
}

function parseX25519Public(input) {
  try {
    let key;
    if (input instanceof crypto.KeyObject) key = input;
    else if (input instanceof Uint8Array || (typeof input === "string" && /^(0x)?[0-9a-fA-F]{64}$/.test(input))) {
      const raw = typeof input === "string" ? Buffer.from(input.replace(/^0x/, ""), "hex") : Buffer.from(input);
      if (raw.length !== 32 || raw.every((b) => b === 0)) fail("INVALID_TEE_PUBKEY");
      key = crypto.createPublicKey({ key: Buffer.concat([X25519_SPKI_PREFIX, raw]), format: "der", type: "spki" });
    } else if (typeof input === "string" && input.includes("BEGIN PUBLIC KEY")) key = crypto.createPublicKey(input);
    else fail("INVALID_TEE_PUBKEY");
    if (key.type !== "public" || key.asymmetricKeyType !== "x25519") fail("INVALID_TEE_PUBKEY");
    return key;
  } catch {
    fail("INVALID_TEE_PUBKEY");
  }
}

const kdf = (ikm, info, len = 32) => Buffer.from(crypto.hkdfSync("sha256", ikm, Buffer.from(DOMAIN), Buffer.from(info), len));

function sharedSecret(privateKey, publicKey) {
  try {
    const secret = crypto.diffieHellman({ privateKey, publicKey });
    if (secret.every((b) => b === 0)) fail("INVALID_TEE_PUBKEY");
    return secret;
  } catch {
    fail("INVALID_TEE_PUBKEY");
  }
}

function cidOf({ artifactHash, ciphertext, iv, authTag, ephemeralPubKey }) {
  return `sha256:${digestOf({ artifactHash, ciphertext, iv, authTag, ephemeralPubKey }).slice(2)}`;
}

const hex = (buf) => `0x${buf.toString("hex")}`;

/**
 * Deterministic X25519 + AES-256-GCM envelope. The ephemeral key is derived from the
 * artifact and buyer key, so identical inputs yield an identical envelope.
 */
export function packageAndEncryptArtifact(filePathOrBuffer, buyerTeePubKey) {
  const payload = readPayload(filePathOrBuffer);
  const buyerKey = parseX25519Public(buyerTeePubKey);
  const buyerRaw = rawPublicKey(buyerKey);
  const artifactHash = sha256Hex(payload);
  const seed = kdf(Buffer.concat([Buffer.from(artifactHash.slice(2), "hex"), buyerRaw]), "ephemeral");
  const eph = crypto.createPrivateKey({ key: Buffer.concat([X25519_PKCS8_PREFIX, seed]), format: "der", type: "pkcs8" });
  const ephRaw = rawPublicKey(crypto.createPublicKey(eph));
  const secret = sharedSecret(eph, buyerKey);
  const key = kdf(secret, Buffer.concat([Buffer.from("aes"), ephRaw, buyerRaw]));
  const iv = kdf(secret, `iv:${artifactHash}`, 12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(Buffer.from(artifactHash.slice(2), "hex"));
  const ciphertext = Buffer.concat([cipher.update(payload), cipher.final()]);
  const envelope = {
    artifactHash,
    ciphertext: hex(ciphertext),
    iv: hex(iv),
    authTag: hex(cipher.getAuthTag()),
    ephemeralPubKey: hex(ephRaw),
  };
  return { encryptedCid: cidOf(envelope), ...envelope, byteLength: payload.length };
}

export function decryptArtifact(envelope, buyerPrivateKey) {
  const { encryptedCid, artifactHash, ciphertext, iv, authTag, ephemeralPubKey } = envelope || {};
  if (cidOf({ artifactHash, ciphertext, iv, authTag, ephemeralPubKey }) !== encryptedCid) fail("ARTIFACT_HASH_MISMATCH");
  const priv = buyerPrivateKey instanceof crypto.KeyObject ? buyerPrivateKey : crypto.createPrivateKey(buyerPrivateKey);
  const ephKey = parseX25519Public(ephemeralPubKey);
  const secret = sharedSecret(priv, ephKey);
  const key = kdf(secret, Buffer.concat([Buffer.from("aes"), rawPublicKey(ephKey), rawPublicKey(crypto.createPublicKey(priv))]));
  const b = (h) => Buffer.from(h.slice(2), "hex");
  let out;
  try {
    const d = crypto.createDecipheriv("aes-256-gcm", key, b(iv));
    d.setAAD(b(artifactHash));
    d.setAuthTag(b(authTag));
    out = Buffer.concat([d.update(b(ciphertext)), d.final()]);
  } catch {
    fail("ARTIFACT_HASH_MISMATCH");
  }
  if (sha256Hex(out) !== artifactHash) fail("ARTIFACT_HASH_MISMATCH");
  return out;
}

export function artifactQuoteBinding({ orderId, encryptedCid, artifactHash }) {
  return digestOf({ domain: DOMAIN, orderId: String(orderId), encryptedCid, artifactHash: String(artifactHash).toLowerCase() });
}

function encodeSubmit(orderId, artifactHash, cid) {
  const bytes = Buffer.from(cid, "utf8");
  const padded = bytes.toString("hex").padEnd(Math.ceil(bytes.length / 32) * 64, "0");
  return `${SUBMIT_DELIVERABLE}${uintWord(orderId)}${bytes32Word(artifactHash)}${uintWord(96)}${uintWord(bytes.length)}${padded}`;
}

export function verifyAndSettleArtifactOrder({ orderId, encryptedCid, artifactHash, teeQuote, escrowTarget, artifactDvPEscrow, envelope, nowSec } = {}) {
  const rail = loadRailConfig();
  const target = requireAddress(escrowTarget ?? rail.contracts.subAgentEscrowDriverV2, "ESCROW_TARGET", rail);
  const escrow = rail.contracts.subAgentEscrowDriverV2;
  const forwardTarget = artifactDvPEscrow === undefined ? null : requireAddress(artifactDvPEscrow, "ARTIFACT_DVP_ESCROW", rail);
  const isLiveEscrow = target.toLowerCase() === escrow.toLowerCase();
  if (!isLiveEscrow && target.toLowerCase() !== forwardTarget?.toLowerCase()) fail("UNSUPPORTED_ESCROW_TARGET", target);
  const id = requireUint(orderId, "ORDER_ID", { min: 1n });
  const hash = requireBytes32(artifactHash, "ARTIFACT_HASH_MISMATCH");
  if (typeof encryptedCid !== "string" || !/^sha256:[0-9a-f]{64}$/.test(encryptedCid)) fail("ARTIFACT_HASH_MISMATCH", "invalid cid");
  if (envelope !== undefined) {
    const { artifactHash: a, ciphertext, iv, authTag, ephemeralPubKey } = envelope || {};
    if (a !== hash || cidOf({ artifactHash: a, ciphertext, iv, authTag, ephemeralPubKey }) !== encryptedCid) {
      fail("ARTIFACT_HASH_MISMATCH");
    }
  }
  if (teeQuote && typeof teeQuote === "object" && teeQuote.artifactHash !== undefined && String(teeQuote.artifactHash).toLowerCase() !== hash) {
    fail("ARTIFACT_HASH_MISMATCH");
  }
  const binding = artifactQuoteBinding({ orderId: id, encryptedCid, artifactHash: hash });
  const quote = verifyTeeQuote(teeQuote, binding, nowSec === undefined ? {} : { nowSec });

  const cidHash = `0x${encryptedCid.slice(7)}`;
  const forward = unsignedTx(
    forwardTarget,
    "settleArtifact(uint256,bytes32,bytes32)",
    `${SETTLE_ARTIFACT}${uintWord(id)}${bytes32Word(hash)}${bytes32Word(cidHash)}`
  );
  const settle = unsignedTx(escrow, "settleEscrow(uint256)", `${SETTLE_ESCROW}${uintWord(id)}`);
  const submit = unsignedTx(escrow, "submitDeliverable(uint256,bytes32,string)", encodeSubmit(id, hash, encryptedCid));
  return {
    ok: true,
    orderId: id.toString(),
    encryptedCid,
    artifactHash: hash,
    teeQuoteDigest: quote.quoteDigest,
    settlementAsset: rail.contracts.usdg,
    mode: isLiveEscrow ? "SUB_AGENT_ESCROW_V2" : "ARTIFACT_DVP_ESCROW",
    unsignedTx: isLiveEscrow ? settle : forward,
    submitDeliverableTx: submit,
    artifactDvPEscrowTx: forward,
  };
}
