import { DatabaseSync } from "node:sqlite";
import fs from "node:fs";
import path from "node:path";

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
        block_number INTEGER NOT NULL,
        data_hex TEXT NOT NULL,
        PRIMARY KEY (tx_hash, log_index)
      );
    `);
  }

  getCursor(contractAddress) {
    const row = this.db.prepare("SELECT last_block FROM cursors WHERE contract_address = ?").get(String(contractAddress).toLowerCase());
    return row ? Number(row.last_block) : 0;
  }

  ingestLogs(contractAddress, logs = [], toBlock = null) {
    const norm = String(contractAddress).toLowerCase();
    const insert = this.db.prepare(
      "INSERT OR IGNORE INTO events (tx_hash, log_index, contract_address, topic0, block_number, data_hex) VALUES (?, ?, ?, ?, ?, ?)"
    );
    let maxBlock = this.getCursor(norm);
    let inserted = 0;
    for (const log of logs) {
      const blk = typeof log.blockNumber === "string" ? parseInt(log.blockNumber, 16) : Number(log.blockNumber || 0);
      const li = typeof log.logIndex === "string" ? parseInt(log.logIndex, 16) : Number(log.logIndex || 0);
      const res = insert.run(String(log.transactionHash || ""), li, norm, String(log.topics?.[0] || ""), blk, String(log.data || "0x"));
      if (res.changes > 0) inserted += 1;
      if (blk > maxBlock) maxBlock = blk;
    }
    if (toBlock !== null && Number(toBlock) > maxBlock) maxBlock = Number(toBlock);
    this.db.prepare(
      "INSERT INTO cursors (contract_address, last_block) VALUES (?, ?) ON CONFLICT(contract_address) DO UPDATE SET last_block = excluded.last_block"
    ).run(norm, maxBlock);
    return { inserted, cursor: maxBlock };
  }

  queryEvents({ contractAddress = null, topic0 = null, limit = 100 } = {}) {
    const clauses = [];
    const params = [];
    if (contractAddress) { clauses.push("contract_address = ?"); params.push(String(contractAddress).toLowerCase()); }
    if (topic0) { clauses.push("topic0 = ?"); params.push(String(topic0)); }
    const where = clauses.length ? `WHERE ${clauses.join(" AND ")}` : "";
    return this.db.prepare(`SELECT * FROM events ${where} ORDER BY block_number DESC, log_index DESC LIMIT ?`).all(...params, Number(limit));
  }

  close() {
    this.db.close();
  }
}
