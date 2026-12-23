import { DatabaseSync } from "node:sqlite";

/**
 * Persistent SQLite WAL ledger for atomic nonce reservation, idempotency,
 * and silent-sequencer-filter detection on Robinhood Chain (4663).
 */
export class PrincipalLedger {
  constructor({ dbPath = ":memory:", chainId = 4663 } = {}) {
    this.chainId = Number(chainId);
    this.db = new DatabaseSync(dbPath);
    this.db.exec("PRAGMA journal_mode = WAL;");
    this.db.exec("PRAGMA synchronous = FULL;");
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS nonces (
        chain_id INTEGER NOT NULL,
        account TEXT NOT NULL,
        next_nonce INTEGER NOT NULL,
        PRIMARY KEY (chain_id, account)
      );
      CREATE TABLE IF NOT EXISTS tx_journal (
        idempotency_key TEXT PRIMARY KEY,
        chain_id INTEGER NOT NULL,
        account TEXT NOT NULL,
        nonce INTEGER NOT NULL,
        tx_hash TEXT,
        target TEXT NOT NULL,
        max_fee_wei TEXT NOT NULL,
        status TEXT NOT NULL CHECK (status IN ('RESERVED','BROADCAST','INCLUDED','STALLED','REPLACED')),
        arb_block_submitted INTEGER,
        created_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL,
        reason TEXT
      );
    `);
  }

  _normAccount(account) {
    if (!account || typeof account !== "string" || !account.startsWith("0x") || account.length !== 42) {
      throw new Error("INVALID_ACCOUNT_ADDRESS");
    }
    return account.toLowerCase();
  }

  syncOnchainNonce(account, onchainNonce) {
    const acct = this._normAccount(account);
    const n = Number(onchainNonce);
    if (!Number.isInteger(n) || n < 0) throw new Error("INVALID_NONCE");
    const row = this.db
      .prepare("SELECT next_nonce FROM nonces WHERE chain_id = ? AND account = ?")
      .get(this.chainId, acct);
    if (!row) {
      this.db
        .prepare("INSERT INTO nonces (chain_id, account, next_nonce) VALUES (?, ?, ?)")
        .run(this.chainId, acct, n);
      return n;
    }
    // Never move backwards on a stale RPC node.
    const next = Math.max(Number(row.next_nonce), n);
    if (next !== Number(row.next_nonce)) {
      this.db
        .prepare("UPDATE nonces SET next_nonce = ? WHERE chain_id = ? AND account = ?")
        .run(next, this.chainId, acct);
    }
    return next;
  }

  reserveNonce({ idempotencyKey, account, target, maxFeeWei = "0", nowMs = Date.now() }) {
    if (!idempotencyKey || typeof idempotencyKey !== "string") throw new Error("MISSING_IDEMPOTENCY_KEY");
    const acct = this._normAccount(account);
    const existing = this.db
      .prepare("SELECT * FROM tx_journal WHERE idempotency_key = ?")
      .get(idempotencyKey);
    if (existing) {
      return { reused: true, record: existing };
    }

    this.db.exec("BEGIN IMMEDIATE;");
    try {
      const row = this.db
        .prepare("SELECT next_nonce FROM nonces WHERE chain_id = ? AND account = ?")
        .get(this.chainId, acct);
      const nonce = row ? Number(row.next_nonce) : 0;
      if (!row) {
        this.db
          .prepare("INSERT INTO nonces (chain_id, account, next_nonce) VALUES (?, ?, ?)")
          .run(this.chainId, acct, nonce + 1);
      } else {
        this.db
          .prepare("UPDATE nonces SET next_nonce = ? WHERE chain_id = ? AND account = ?")
          .run(nonce + 1, this.chainId, acct);
      }
      this.db
        .prepare(
          `INSERT INTO tx_journal
           (idempotency_key, chain_id, account, nonce, tx_hash, target, max_fee_wei, status, arb_block_submitted, created_at_ms, updated_at_ms, reason)
           VALUES (?, ?, ?, ?, NULL, ?, ?, 'RESERVED', NULL, ?, ?, NULL)`
        )
        .run(idempotencyKey, this.chainId, acct, nonce, String(target).toLowerCase(), String(maxFeeWei), nowMs, nowMs);
      this.db.exec("COMMIT;");
      const record = this.db.prepare("SELECT * FROM tx_journal WHERE idempotency_key = ?").get(idempotencyKey);
      return { reused: false, record };
    } catch (err) {
      this.db.exec("ROLLBACK;");
      throw err;
    }
  }

  markBroadcast(idempotencyKey, { txHash, arbBlockSubmitted = null, nowMs = Date.now() }) {
    this.db
      .prepare(
        `UPDATE tx_journal
         SET tx_hash = ?, arb_block_submitted = ?, status = 'BROADCAST', updated_at_ms = ?
         WHERE idempotency_key = ? AND status = 'RESERVED'`
      )
      .run(txHash, arbBlockSubmitted, nowMs, idempotencyKey);
    return this.get(idempotencyKey);
  }

  markIncluded(idempotencyKey, { nowMs = Date.now() } = {}) {
    this.db
      .prepare(
        `UPDATE tx_journal SET status = 'INCLUDED', updated_at_ms = ?
         WHERE idempotency_key = ? AND status IN ('BROADCAST','STALLED')`
      )
      .run(nowMs, idempotencyKey);
    return this.get(idempotencyKey);
  }

  markStalled(idempotencyKey, { reason = "SILENT_SEQUENCER_FILTER_OR_DELAY", nowMs = Date.now() } = {}) {
    this.db
      .prepare(
        `UPDATE tx_journal SET status = 'STALLED', reason = ?, updated_at_ms = ?
         WHERE idempotency_key = ? AND status = 'BROADCAST'`
      )
      .run(reason, nowMs, idempotencyKey);
    return this.get(idempotencyKey);
  }

  markReplaced(idempotencyKey, { reason = "SELF_CANCEL_REPLACEMENT", nowMs = Date.now() } = {}) {
    this.db
      .prepare(
        `UPDATE tx_journal SET status = 'REPLACED', reason = ?, updated_at_ms = ?
         WHERE idempotency_key = ? AND status IN ('BROADCAST','STALLED')`
      )
      .run(reason, nowMs, idempotencyKey);
    return this.get(idempotencyKey);
  }

  get(idempotencyKey) {
    return this.db.prepare("SELECT * FROM tx_journal WHERE idempotency_key = ?").get(idempotencyKey) || null;
  }

  listPending() {
    return this.db
      .prepare("SELECT * FROM tx_journal WHERE status IN ('RESERVED','BROADCAST','STALLED') ORDER BY nonce ASC")
      .all();
  }

  close() {
    this.db.close();
  }
}

export class SequencerInclusionWatchdog {
  constructor({ ledger, stallTimeoutMs = 15_000, feeBumpBps = 11_500 } = {}) {
    if (!ledger) throw new Error("LEDGER_REQUIRED");
    this.ledger = ledger;
    this.stallTimeoutMs = Number(stallTimeoutMs);
    this.feeBumpBps = Number(feeBumpBps); // default 1.15x
  }

  scan(nowMs = Date.now()) {
    const pending = this.ledger.listPending();
    const stalled = [];
    for (const row of pending) {
      if (row.status === "BROADCAST" && nowMs - Number(row.updated_at_ms) >= this.stallTimeoutMs) {
        const updated = this.ledger.markStalled(row.idempotency_key, { nowMs });
        stalled.push({
          record: updated,
          replacement: this.buildSelfCancelReplacement(updated),
        });
      }
    }
    return stalled;
  }

  buildSelfCancelReplacement(record) {
    const priorFee = BigInt(record.max_fee_wei || "0");
    const bumpedFee = priorFee > 0n ? (priorFee * BigInt(this.feeBumpBps) + 9_999n) / 10_000n : 30_000_000n;
    return {
      chainId: Number(record.chain_id),
      from: record.account,
      to: record.account,
      nonce: Number(record.nonce),
      value: "0",
      data: "0x",
      maxPriorityFeePerGas: "0",
      maxFeePerGas: bumpedFee.toString(),
      replacesIdempotencyKey: record.idempotency_key,
    };
  }
}
