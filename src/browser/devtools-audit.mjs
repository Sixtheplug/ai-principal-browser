import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";

const GENESIS_HASH = "0".repeat(64);

function canonicalStringify(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(",")}}`;
}

function sha256Hex(str) {
  return crypto.createHash("sha256").update(str).digest("hex");
}

/**
 * Layer 5: Cryptographic DevTools.
 * Immutable, SHA-256 hash-chained decision stream binding:
 *   inputStateHash -> modelAttestationHash -> preflightSimDiff -> status -> settledTxHash
 */
export class CryptographicDevTools {
  constructor(filePath = null) {
    this.filePath = filePath;
    this.records = [];
    this.lastHash = GENESIS_HASH;
    if (this.filePath && fs.existsSync(this.filePath)) {
      this._load();
    }
  }

  _load() {
    const lines = fs.readFileSync(this.filePath, "utf8").split("\n").filter(Boolean);
    for (const line of lines) {
      const rec = JSON.parse(line);
      this.records.push(rec);
      this.lastHash = rec.recordHash;
    }
  }

  record({
    inputStateHash,
    modelAttestation,
    rail,
    status, // "SIMULATED" | "REJECTED" | "EXECUTED"
    preflightSimDiff,
    reasons = [],
    settledTxHash = null,
    timestampUtc = new Date().toISOString(),
  }) {
    const allowedStatuses = new Set(["SIMULATED", "REJECTED", "EXECUTED"]);
    if (!allowedStatuses.has(status)) {
      throw new Error(`Invalid DevTools status: ${status}`);
    }

    const modelAttestationHash = `0x${sha256Hex(canonicalStringify(modelAttestation))}`;
    const body = {
      seq: this.records.length + 1,
      timestampUtc,
      inputStateHash,
      modelAttestationHash,
      rail,
      status,
      preflightSimDiff,
      reasons,
      settledTxHash,
      prevHash: this.lastHash,
    };
    const recordHash = sha256Hex(canonicalStringify(body));
    const entry = { ...body, recordHash };

    this.records.push(entry);
    this.lastHash = recordHash;

    if (this.filePath) {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      fs.appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, "utf8");
    }
    return entry;
  }

  verifyChain() {
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < this.records.length; i += 1) {
      const { recordHash, ...body } = this.records[i];
      if (body.prevHash !== expectedPrev) {
        return { valid: false, count: i, error: "PREV_HASH_MISMATCH" };
      }
      if (sha256Hex(canonicalStringify(body)) !== recordHash) {
        return { valid: false, count: i, error: "RECORD_HASH_MISMATCH" };
      }
      expectedPrev = recordHash;
    }
    return { valid: true, count: this.records.length, error: null };
  }

  recent(limit = 25) {
    return this.records.slice(-limit).reverse();
  }
}
