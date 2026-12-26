import crypto from "node:crypto";
import { Interface } from "ethers";

const STATE_ANCHOR_ABI = [
  "function anchorState(uint256 agentId, bytes32 stateRoot, bytes32 codeHash, string memoryCid, string traceCid) returns (uint64 epoch)",
];
const stateAnchorIface = new Interface(STATE_ANCHOR_ABI);
export const LIVE_STATE_ANCHOR_4663 = "0x01fA3743124aDd44A8E4Ccd2b1c053454Dd2A60C";

function canonicalize(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => canonicalize(v)).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalize(value[k])}`).join(",")}}`;
}

function normalizeKey(encryptionKeyHex) {
  const clean = String(encryptionKeyHex || "").replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{64}$/.test(clean)) {
    throw new Error("INVALID_ENCRYPTION_KEY: expected 32-byte hex key (64 hex chars)");
  }
  return Buffer.from(clean, "hex");
}

function normalizeBytes32(hex, label) {
  const clean = String(hex || "").toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(clean)) {
    throw new Error(`INVALID_${label}: expected bytes32 hex string`);
  }
  return clean;
}

function sha256Hex(input) {
  return `0x${crypto.createHash("sha256").update(input).digest("hex")}`;
}

export function createEncryptedStateBundle({ stateObj, encryptionKeyHex, harnessVersion }) {
  if (stateObj === undefined || stateObj === null || typeof stateObj !== "object") {
    throw new Error("INVALID_STATE_OBJECT: expected non-null object");
  }
  const key = normalizeKey(encryptionKeyHex);
  const plaintext = canonicalize(stateObj);
  const stateRoot = sha256Hex(Buffer.from(plaintext, "utf8"));
  const harnessHash = sha256Hex(Buffer.from(String(harnessVersion ?? ""), "utf8"));

  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  const authTag = cipher.getAuthTag();

  const digest = crypto.createHash("sha256").update(iv).update(authTag).update(ciphertext).digest("hex");
  const encryptedCid = `cidv1-sha256-${digest}`;

  const bundle = {
    version: 1,
    cipher: "AES-256-GCM",
    iv: iv.toString("base64"),
    authTag: authTag.toString("base64"),
    ciphertext: ciphertext.toString("base64"),
    stateRoot,
    harnessHash,
    encryptedCid,
    harnessVersion: String(harnessVersion ?? ""),
    createdAt: new Date().toISOString(),
  };

  return {
    bundle,
    stateRoot,
    harnessHash,
    encryptedCid,
  };
}

export function resurrectStateBundle({
  bundle,
  encryptionKeyHex,
  expectedStateRoot,
  expectedHarnessHash,
}) {
  if (!bundle || typeof bundle !== "object" || !bundle.iv || !bundle.authTag || !bundle.ciphertext) {
    throw new Error("STATE_INTEGRITY_MISMATCH: malformed encrypted state bundle");
  }
  const key = normalizeKey(encryptionKeyHex);
  const iv = Buffer.from(bundle.iv, "base64");
  const authTag = Buffer.from(bundle.authTag, "base64");
  const ciphertext = Buffer.from(bundle.ciphertext, "base64");

  let plaintext;
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAuthTag(authTag);
    plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
  } catch {
    throw new Error("STATE_INTEGRITY_MISMATCH: decryption or auth-tag verification failed");
  }

  const computedStateRoot = sha256Hex(Buffer.from(plaintext, "utf8"));
  if (expectedStateRoot && computedStateRoot.toLowerCase() !== String(expectedStateRoot).toLowerCase()) {
    throw new Error("STATE_INTEGRITY_MISMATCH: stateRoot mismatch");
  }
  if (bundle.stateRoot && computedStateRoot.toLowerCase() !== String(bundle.stateRoot).toLowerCase()) {
    throw new Error("STATE_INTEGRITY_MISMATCH: bundle stateRoot mismatch");
  }

  const computedHarnessHash = sha256Hex(Buffer.from(String(bundle.harnessVersion ?? ""), "utf8"));
  if (expectedHarnessHash && computedHarnessHash.toLowerCase() !== String(expectedHarnessHash).toLowerCase()) {
    throw new Error("STATE_INTEGRITY_MISMATCH: harnessHash mismatch");
  }

  let stateObj;
  try {
    stateObj = JSON.parse(plaintext);
  } catch {
    throw new Error("STATE_INTEGRITY_MISMATCH: invalid JSON plaintext");
  }

  return {
    stateObj,
    stateRoot: computedStateRoot,
    harnessHash: computedHarnessHash,
    harnessVersion: String(bundle.harnessVersion ?? ""),
  };
}

export function buildAnchorStateCalldata({
  stateAnchorAddress = LIVE_STATE_ANCHOR_4663,
  agentId,
  stateRoot,
  codeHash,
  harnessHash,
  memoryCid,
  encryptedCid,
  traceCid = "",
}) {
  if (!stateAnchorAddress || !/^0x[0-9a-fA-F]{40}$/.test(String(stateAnchorAddress))) {
    throw new Error("INVALID_STATE_ANCHOR_ADDRESS");
  }
  const effectiveCodeHash = codeHash ?? harnessHash;
  const cid = String(memoryCid ?? encryptedCid ?? "");
  if (cid.length === 0 || Buffer.byteLength(cid, "utf8") > 256) {
    throw new Error("INVALID_ENCRYPTED_CID");
  }
  const data = stateAnchorIface.encodeFunctionData("anchorState", [
    BigInt(agentId),
    normalizeBytes32(stateRoot, "STATE_ROOT"),
    normalizeBytes32(effectiveCodeHash, "CODE_HASH"),
    cid,
    String(traceCid ?? ""),
  ]);

  return {
    chainId: 4663,
    to: stateAnchorAddress,
    data,
    value: "0x0",
    selector: "0xabf7d8f5",
    method: "StateAnchor.anchorState(uint256,bytes32,bytes32,string,string)",
    gasLane: "zero-tip",
  };
}
