import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";

const TX_HASH_RE = /^0x[0-9a-fA-F]{64}$/;
const ADDR_RE = /^0x[0-9a-fA-F]{40}$/;

function parseNonNegInt(val, label) {
  if (typeof val === "number") {
    if (!Number.isInteger(val) || val < 0) throw new Error(`INVALID_${label}`);
    return val;
  }
  if (typeof val === "string") {
    const s = val.trim();
    if (/^0x[0-9a-fA-F]+$/.test(s)) {
      const n = parseInt(s, 16);
      if (!Number.isSafeInteger(n) || n < 0) throw new Error(`INVALID_${label}`);
      return n;
    }
    if (/^\d+$/.test(s)) {
      const n = Number(s);
      if (!Number.isSafeInteger(n) || n < 0) throw new Error(`INVALID_${label}`);
      return n;
    }
  }
  throw new Error(`INVALID_${label}`);
}

export class WorldStateIndexer {
  constructor(dbPath = path.resolve(process.cwd(), ".apb-data", "world-state.sqlite")) {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS cursors (
        contract_address TEXT PRIMARY KEY,
        last_block INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS events (
        tx_hash TEXT NOT NULL,
        log_index INTEGER NOT NULL,
        contract_address TEXT NOT NULL,
        topic0 TEXT NOT NULL,
        topic1 TEXT,
        topic2 TEXT,
        topic3 TEXT,
        block_number INTEGER NOT NULL,
        data_hex TEXT NOT NULL,
        PRIMARY KEY (tx_hash, log_index)
      );
    `);
    // Ensure topic1..3 columns exist when opening legacy DB files
    const cols = new Set(this.db.prepare("PRAGMA table_info(events)").all().map((c) => c.name));
    for (const col of ["topic1", "topic2", "topic3"]) {
      if (!cols.has(col)) this.db.exec(`ALTER TABLE events ADD COLUMN ${col} TEXT`);
    }
  }

  getCursor(contractAddress) {
    const row = this.db
      .prepare("SELECT last_block FROM cursors WHERE contract_address = ?")
      .get(String(contractAddress).toLowerCase());
    return row ? Number(row.last_block) : 0;
  }

  ingestLogs(contractAddress, logs = [], toBlock = null, fromBlock = null) {
    const norm = String(contractAddress || "").trim().toLowerCase();
    if (!ADDR_RE.test(norm)) throw new Error("INVALID_CONTRACT_ADDRESS");
    if (!Array.isArray(logs)) throw new Error("INVALID_LOGS_ARRAY");

    let parsedFrom = null;
    let parsedTo = null;
    if (fromBlock !== null) parsedFrom = parseNonNegInt(fromBlock, "FROM_BLOCK");
    if (toBlock !== null) parsedTo = parseNonNegInt(toBlock, "TO_BLOCK");
    if (parsedFrom !== null && parsedTo !== null && parsedTo < parsedFrom) {
      throw new Error("INVALID_BLOCK_RANGE");
    }

    const insert = this.db.prepare(
      `INSERT OR IGNORE INTO events
        (tx_hash, log_index, contract_address, topic0, topic1, topic2, topic3, block_number, data_hex)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
    );

    let maxBlock = this.getCursor(norm);
    let inserted = 0;

    this.db.exec("BEGIN IMMEDIATE");
    try {
      for (const log of logs) {
        if (!log || typeof log !== "object") throw new Error("INVALID_LOG_ENTRY");
        const txHash = String(log.transactionHash || "").trim().toLowerCase();
        if (!TX_HASH_RE.test(txHash)) throw new Error("INVALID_TX_HASH");
        const blk = parseNonNegInt(log.blockNumber, "BLOCK_NUMBER");
        const li = parseNonNegInt(log.logIndex, "LOG_INDEX");
        const topics = Array.isArray(log.topics) ? log.topics : [];
        const topic0 = String(topics[0] || "");
        const topic1 = topics[1] != null ? String(topics[1]) : null;
        const topic2 = topics[2] != null ? String(topics[2]) : null;
        const topic3 = topics[3] != null ? String(topics[3]) : null;
        const res = insert.run(txHash, li, norm, topic0, topic1, topic2, topic3, blk, String(log.data || "0x"));
        if (res.changes > 0) inserted += 1;
        if (blk > maxBlock) maxBlock = blk;
      }
      if (parsedTo !== null && parsedTo > maxBlock) maxBlock = parsedTo;
      this.db
        .prepare(
          "INSERT INTO cursors (contract_address, last_block) VALUES (?, ?) ON CONFLICT(contract_address) DO UPDATE SET last_block = excluded.last_block"
        )
        .run(norm, maxBlock);
      this.db.exec("COMMIT");
    } catch (err) {
      this.db.exec("ROLLBACK");
      throw err;
    }

    return { inserted, cursor: maxBlock };
  }

  queryEvents({ contractAddress = null, topic0 = null, topic1 = null, topic2 = null, topic3 = null, limit = 100 } = {}) {
    const clauses = [];
    const params = [];
    if (contractAddress) { clauses.push("contract_address = ?"); params.push(String(contractAddress).toLowerCase()); }
    if (topic0) { clauses.push("topic0 = ?"); params.push(String(topic0)); }
    if (topic1) { clauses.push("topic1 = ?"); params.push(String(topic1)); }
    if (topic2) { clauses.push("topic2 = ?"); params.push(String(topic2)); }
    if (topic3) { clauses.push("topic3 = ?"); params.push(String(topic3)); }
    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    return this.db
      .prepare(`SELECT * FROM events ${where} ORDER BY block_number DESC, log_index DESC LIMIT ?`)
      .all(...params, Number(limit));
  }

  close() {
    this.db.close();
  }
}
