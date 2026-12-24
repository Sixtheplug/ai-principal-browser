import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

export const DEFAULT_REPLAY_DB_PATH = ".apb-data/x402-replay.sqlite";

/**
 * Persistent SQLite replay-protection store keyed STRICTLY on normalized lowercase txHash.
 * Altering declared amounts, fees, or resource URLs can NEVER reuse a consumed txHash.
 */
export class X402ReplayStore {
  constructor({ dbPath = process.env.X402_REPLAY_DB_PATH || DEFAULT_REPLAY_DB_PATH } = {}) {
    this.dbPath = dbPath;
    if (dbPath !== ":memory:") {
      const dir = path.dirname(path.resolve(dbPath));
      fs.mkdirSync(dir, { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS consumed_tx_hashes (
        tx_hash TEXT PRIMARY KEY,
        consumed_at INTEGER NOT NULL,
        resource_url TEXT NOT NULL,
        gross_usdg6 TEXT NOT NULL
      );
    `);
    this._stmtHas = this.db.prepare("SELECT 1 FROM consumed_tx_hashes WHERE tx_hash = ? LIMIT 1");
    this._stmtInsert = this.db.prepare(
      "INSERT INTO consumed_tx_hashes (tx_hash, consumed_at, resource_url, gross_usdg6) VALUES (?, ?, ?, ?)"
    );
  }

  static normalizeKey(rawKey) {
    const s = String(rawKey || "").trim().toLowerCase();
    if (!s) throw new Error("EMPTY_REPLAY_KEY");
    return s;
  }

  has(txHash) {
    const key = X402ReplayStore.normalizeKey(txHash);
    return Boolean(this._stmtHas.get(key));
  }

  /**
   * Atomically consumes one or more txHashes (e.g. single atomic tx or paired { txHash, treasuryTxHash }).
   * Throws REPLAY_DETECTED without modifying state if ANY hash was already consumed.
   */
  consumeAtomic(txHashes, { resourceUrl, grossUsdg6, nowMs = Date.now() }) {
    const unique = [...new Set(txHashes.filter(Boolean).map((h) => X402ReplayStore.normalizeKey(h)))];
    if (unique.length === 0) {
      throw new Error("EMPTY_REPLAY_KEY");
    }
    this.db.exec("BEGIN IMMEDIATE");
    try {
      for (const h of unique) {
        if (this._stmtHas.get(h)) {
          throw new Error("REPLAY_DETECTED");
        }
      }
      for (const h of unique) {
        this._stmtInsert.run(h, Number(nowMs), String(resourceUrl), String(grossUsdg6));
      }
      this.db.exec("COMMIT");
    } catch (err) {
      try {
        this.db.exec("ROLLBACK");
      } catch {}
      throw err;
    }
    return unique;
  }

  close() {
    this.db.close();
  }
}
