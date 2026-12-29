import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  packageAndEncryptArtifact,
  decryptArtifact,
  artifactQuoteBinding,
  verifyAndSettleArtifactOrder,
} from "../src/rails/artifact-dvp-client.mjs";
import { loadRailConfig, sha256Hex } from "../src/rails/capital-rails-common.mjs";

const ESCROW = "0x58d04ABa703993f3831adC41FAB313E146a1342F";
const buyer = crypto.generateKeyPairSync("x25519");
const NOW = 1_800_000_000;

function quoteFor(orderId, env) {
  const quote = "0x" + "ab".repeat(64);
  return {
    mrtd: "0x" + "11".repeat(32),
    quote,
    quoteDigest: sha256Hex(Buffer.from(quote.slice(2), "hex")),
    issuedAt: NOW - 10,
    binding: artifactQuoteBinding({ orderId, encryptedCid: env.encryptedCid, artifactHash: env.artifactHash }),
    artifactHash: env.artifactHash,
  };
}

test("#277 packageAndEncryptArtifact produces a deterministic decryptable envelope", () => {
  const payload = Buffer.from("deliverable-bytes");
  const a = packageAndEncryptArtifact(payload, buyer.publicKey);
  const raw = buyer.publicKey.export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  const b = packageAndEncryptArtifact(payload, `0x${raw}`);
  assert.deepEqual(a, b);
  assert.deepEqual(Object.keys(a).sort(), ["artifactHash", "authTag", "byteLength", "ciphertext", "encryptedCid", "ephemeralPubKey", "iv"]);
  assert.equal(a.artifactHash, sha256Hex(payload));
  assert.equal(a.byteLength, payload.length);
  assert.deepEqual(decryptArtifact(a, buyer.privateKey), payload);
  const other = crypto.generateKeyPairSync("x25519");
  assert.throws(() => decryptArtifact(a, other.privateKey), /ARTIFACT_HASH_MISMATCH/);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dvp-"));
  try {
    const file = path.join(dir, "a.bin");
    fs.writeFileSync(file, payload);
    assert.deepEqual(packageAndEncryptArtifact(file, buyer.publicKey.export({ format: "pem", type: "spki" })), a);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("#277 packageAndEncryptArtifact fails closed on empty payload or invalid key", () => {
  for (const bad of [undefined, null, "", Buffer.alloc(0), "/nonexistent/artifact.bin", os.tmpdir()]) {
    assert.throws(() => packageAndEncryptArtifact(bad, buyer.publicKey), /EMPTY_ARTIFACT_PAYLOAD/);
  }
  const ed = crypto.generateKeyPairSync("ed25519").publicKey;
  for (const bad of [undefined, "0x1234", "0x" + "00".repeat(32), ed, buyer.privateKey, Buffer.alloc(5)]) {
    assert.throws(() => packageAndEncryptArtifact(Buffer.from("x"), bad), /INVALID_TEE_PUBKEY/);
  }
});

test("#277 verifyAndSettleArtifactOrder builds unsigned escrow settlement calldata", () => {
  const env = packageAndEncryptArtifact(Buffer.from("model-weights"), buyer.publicKey);
  const base = { orderId: 7, encryptedCid: env.encryptedCid, artifactHash: env.artifactHash, teeQuote: quoteFor(7, env), escrowTarget: ESCROW, envelope: env, nowSec: NOW };
  const out = verifyAndSettleArtifactOrder(base);
  assert.equal(out.unsignedTx.to, ESCROW);
  assert.equal(out.unsignedTx.data, "0x21336410" + "7".padStart(64, "0"));
  assert.equal(out.unsignedTx.unsignedOnly, true);
  assert.ok(out.submitDeliverableTx.data.startsWith("0x46ffbd65"));
  assert.equal(out.artifactDvPEscrowTx.selector, "0x65e5c55b");
  const fwd = "0x" + "12".repeat(20);
  const next = verifyAndSettleArtifactOrder({ ...base, escrowTarget: fwd, artifactDvPEscrow: fwd });
  assert.equal(next.mode, "ARTIFACT_DVP_ESCROW");
  assert.equal(next.unsignedTx.to, fwd);
});

test("#277 verifyAndSettleArtifactOrder fails closed", () => {
  const env = packageAndEncryptArtifact(Buffer.from("model-weights"), buyer.publicKey);
  const q = quoteFor(7, env);
  const base = { orderId: 7, encryptedCid: env.encryptedCid, artifactHash: env.artifactHash, teeQuote: q, escrowTarget: ESCROW, nowSec: NOW };
  const run = (o) => () => verifyAndSettleArtifactOrder({ ...base, ...o });
  assert.throws(run({ artifactHash: "0x" + "22".repeat(32) }), /ARTIFACT_HASH_MISMATCH/);
  assert.throws(run({ envelope: { ...env, ciphertext: "0x00" } }), /ARTIFACT_HASH_MISMATCH/);
  assert.throws(run({ encryptedCid: "nope" }), /ARTIFACT_HASH_MISMATCH/);
  assert.throws(run({ teeQuote: null }), /INVALID_TEE_QUOTE/);
  assert.throws(run({ teeQuote: { ...q, quoteDigest: "0x" + "33".repeat(32) } }), /INVALID_TEE_QUOTE/);
  assert.throws(run({ teeQuote: { ...q, issuedAt: 1 } }), /INVALID_TEE_QUOTE/);
  assert.throws(run({ orderId: 8 }), /INVALID_TEE_QUOTE/);
  assert.throws(run({ orderId: 0 }), /INVALID_ORDER_ID/);
  assert.throws(run({ escrowTarget: "0x" + "12".repeat(20) }), /UNSUPPORTED_ESCROW_TARGET/);
  const { denylist } = loadRailConfig();
  assert.equal(denylist.size, 109);
  for (const revoked of denylist) assert.throws(run({ escrowTarget: revoked }), /REVOKED_TARGET/);
});
