import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const DEFAULT_TTL_SEC = 7 * 24 * 3600; // 7 days
const SAFE_CID_RE = /^[a-zA-Z0-9_-]{8,128}$/;

function deriveKey(keyHexOrSecret) {
  const raw = String(keyHexOrSecret || "").trim();
  if (/^(?:0x)?[0-9a-fA-F]{64}$/.test(raw)) {
    return Buffer.from(raw.replace(/^0x/, ""), "hex");
  }
  return crypto.createHash("sha256").update(raw).digest();
}

export function createLocalSnapshotBundle({ stateObj, encryptionKey, harnessVersion = "apb-v3.1.2" } = {}) {
  if (!encryptionKey) throw new Error("ENCRYPTION_KEY_REQUIRED");
  const plaintext = Buffer.from(JSON.stringify(stateObj ?? {}), "utf8");
  const stateRoot = "0x" + crypto.createHash("sha256").update(plaintext).digest("hex");
  const codeHash = "0x" + crypto.createHash("sha256").update(String(harnessVersion)).digest("hex");
  const key = deriveKey(encryptionKey);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const authTag = cipher.getAuthTag();
  const digest = crypto.createHash("sha256").update(ciphertext).digest("hex");
  return {
    version: "continuity-v1",
    cid: `cidv1-sha256-${digest}`,
    stateRoot,
    codeHash,
    ivHex: iv.toString("hex"),
    authTagHex: authTag.toString("hex"),
    ciphertextB64: ciphertext.toString("base64"),
    byteLength: plaintext.length,
    createdAt: new Date().toISOString(),
  };
}

export function decryptAndVerifySnapshot({ bundle, encryptionKey, expectedStateRoot = null } = {}) {
  if (!bundle?.ciphertextB64 || !bundle?.ivHex || !bundle?.authTagHex) {
    throw new Error("INVALID_SNAPSHOT_BUNDLE");
  }
  const key = deriveKey(encryptionKey);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, Buffer.from(bundle.ivHex, "hex"));
  decipher.setAuthTag(Buffer.from(bundle.authTagHex, "hex"));
  const plaintext = Buffer.concat([
    decipher.update(Buffer.from(bundle.ciphertextB64, "base64")),
    decipher.final(),
  ]);
  const actualRoot = "0x" + crypto.createHash("sha256").update(plaintext).digest("hex");
  const targetRoot = expectedStateRoot || bundle.stateRoot;
  if (actualRoot.toLowerCase() !== String(targetRoot || "").toLowerCase()) {
    throw new Error("STATE_INTEGRITY_MISMATCH");
  }
  return { ok: true, stateRoot: actualRoot, state: JSON.parse(plaintext.toString("utf8")) };
}

export function persistLocalSnapshot(bundle, snapshotDir = path.resolve(process.cwd(), ".apb-data", "snapshots")) {
  const cid = String(bundle?.cid ?? "");
  if (!SAFE_CID_RE.test(cid) || cid.includes("..") || cid.includes("/") || cid.includes("\\") || cid.includes("\0")) {
    throw new Error("CONTINUITY_INVALID_CID");
  }
  const baseDir = path.resolve(snapshotDir);
  const filePath = path.resolve(baseDir, `${cid}.json`);
  if (!filePath.startsWith(baseDir + path.sep)) {
    throw new Error("CONTINUITY_INVALID_CID");
  }
  fs.mkdirSync(baseDir, { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(bundle, null, 2) + "\n");
  return filePath;
}

function strictNonNegFinite(v) {
  if (typeof v === "number") return Number.isFinite(v) && v >= 0 ? v : null;
  if (typeof v === "string" && v.trim() !== "") {
    const n = Number(v.trim());
    return Number.isFinite(n) && n >= 0 ? n : null;
  }
  return null;
}

export function evaluateHeartbeatStatus({
  anchoredAtSec,
  ttlSec = DEFAULT_TTL_SEC,
  nowSec = Math.floor(Date.now() / 1000),
  renewThresholdBps = 2000,
} = {}) {
  const anchored = strictNonNegFinite(anchoredAtSec);
  const ttl = strictNonNegFinite(ttlSec);
  const now = strictNonNegFinite(nowSec);
  const thresholdBps = strictNonNegFinite(renewThresholdBps);

  if (anchored === null || ttl === null || ttl === 0 || now === null || thresholdBps === null || thresholdBps > 10000) {
    return { alive: false, needsAnchor: true, remainingSec: 0, reason: "INVALID_TIMESTAMP" };
  }
  if (anchored === 0) {
    return { alive: false, needsAnchor: true, remainingSec: 0, reason: "NEVER_ANCHORED" };
  }
  const expiresAt = anchored + ttl;
  const remainingSec = Math.max(0, expiresAt - now);
  const alive = remainingSec > 0;
  const thresholdSec = Math.floor((ttl * thresholdBps) / 10000);
  return {
    alive,
    needsAnchor: remainingSec <= thresholdSec,
    remainingSec,
    expiresAtSec: expiresAt,
    reason: !alive ? "HEARTBEAT_EXPIRED" : remainingSec <= thresholdSec ? "APPROACHING_EXPIRY" : "HEALTHY",
  };
}
