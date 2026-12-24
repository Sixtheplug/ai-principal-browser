import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const GENESIS_HASH = "0".repeat(64);
export const DEFAULT_AUDIT_DB_PATH = path.join(process.cwd(), ".apb-data", "audit-chain.sqlite");
const COMMIT_AUDIT_ROOT_SELECTOR = "0x9cae27d2"; // commitAuditRoot(bytes32,uint256)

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
 * Persists entries in built-in Node 22 SQLite (`node:sqlite`) by default so roots survive restarts.
 */
export class CryptographicDevTools {
  constructor(dbOrFilePath = null) {
    this.records = [];
    this.lastHash = GENESIS_HASH;
    this.db = null;
    this.filePath = null;

    if (typeof dbOrFilePath === "string" && dbOrFilePath.endsWith(".jsonl")) {
      this.filePath = dbOrFilePath;
      if (fs.existsSync(this.filePath)) {
        this._loadJsonl();
      }
      return;
    }

    if (dbOrFilePath && typeof dbOrFilePath === "object" && dbOrFilePath.dbPath) {
      this._initSqlite(dbOrFilePath.dbPath);
      return;
    }

    const dbPath = dbOrFilePath || ":memory:";
    this._initSqlite(dbPath);
  }

  _initSqlite(dbPath) {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS audit_entries (
        seq INTEGER PRIMARY KEY,
        record_hash TEXT NOT NULL UNIQUE,
        entry_json TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
    `);
    const rows = this.db.prepare("SELECT entry_json FROM audit_entries ORDER BY seq ASC").all();
    for (const row of rows) {
      const rec = JSON.parse(row.entry_json);
      this.records.push(rec);
      this.lastHash = rec.recordHash;
    }
  }

  _loadJsonl() {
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

    if (this.db) {
      this.db
        .prepare("INSERT INTO audit_entries (seq, record_hash, entry_json, created_at) VALUES (?, ?, ?, ?)")
        .run(entry.seq, entry.recordHash, JSON.stringify(entry), Date.now());
    } else if (this.filePath) {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
      fs.appendFileSync(this.filePath, `${JSON.stringify(entry)}\n`, "utf8");
    }

    this.records.push(entry);
    this.lastHash = recordHash;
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
    return { valid: true, count: this.records.length, error: null, rootHash: `0x${this.lastHash}` };
  }

  /**
   * Builds unsigned calldata for PrincipalRiskKernel.commitAuditRoot(bytes32 root, uint256 seq)
   * (`0x9cae27d2`) so principals can periodically anchor their persisted audit chain on Chain 4663.
   */
  buildCommitAuditRootPayload(kernelAddress = null) {
    const verification = this.verifyChain();
    const rootBytes32 = `0x${this.lastHash.replace(/^0x/, "").padStart(64, "0")}`;
    const seqBig = BigInt(this.records.length);
    const data = `${COMMIT_AUDIT_ROOT_SELECTOR}${rootBytes32.slice(2)}${seqBig.toString(16).padStart(64, "0")}`;
    return {
      chainId: 4663,
      to: kernelAddress,
      method: "commitAuditRoot(bytes32,uint256)",
      selector: COMMIT_AUDIT_ROOT_SELECTOR,
      rootHash: rootBytes32,
      seq: this.records.length,
      valid: verification.valid,
      data,
      value: "0",
      unsigned: true,
    };
  }

  recent(limit = 25) {
    return this.records.slice(-limit).reverse();
  }

  close() {
    if (this.db) {
      try {
        this.db.close();
      } catch {}
      this.db = null;
    }
  }
}
