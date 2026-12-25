import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

const DEFAULT_DB_PATH = ".apb-data/origin-budget.sqlite";

function toBigInt(value, label) {
  if (value === undefined || value === null) return 0n;
  try {
    const n = BigInt(value);
    if (n < 0n) throw new Error(`INVALID_${label}: negative amount`);
    return n;
  } catch (err) {
    if (String(err.message).startsWith("INVALID_")) throw err;
    throw new Error(`INVALID_${label}: cannot parse integer`);
  }
}

function normalizeOrigin(origin) {
  const raw = String(origin || "").trim();
  if (!raw) throw new Error("INVALID_ORIGIN: empty origin");
  try {
    const u = new URL(raw);
    return u.origin.toLowerCase();
  } catch {
    return raw.toLowerCase();
  }
}

/**
 * Three-Bucket Sovereign Capital & Per-Origin Hourly Spend Guard (Wave C1).
 * Buckets:
 *   1. survival_runway (minSurvivalRunwayUsdg6): Untouchable floor for survival x402/RPC/gas.
 *   2. compounding_capital: Deployable working capital for operating/trading.
 *   3. ownership_capex (persisted in SQLite): Locked reserve strictly for ownership acquisitions.
 */
export class OriginBudgetGuard {
  constructor({
    budgetDbPath = DEFAULT_DB_PATH,
    maxPerOriginHourlyUsdg6 = 1_000_000n,
    minSurvivalRunwayUsdg6 = 0n,
    nowFn = () => Date.now(),
  } = {}) {
    this.budgetDbPath = budgetDbPath;
    this.maxPerOriginHourlyUsdg6 = toBigInt(maxPerOriginHourlyUsdg6, "MAX_PER_ORIGIN_HOURLY");
    this.minSurvivalRunwayUsdg6 = toBigInt(minSurvivalRunwayUsdg6, "MIN_SURVIVAL_RUNWAY");
    this.nowFn = nowFn;

    if (budgetDbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(path.resolve(budgetDbPath)), { recursive: true });
    }
    this.db = new DatabaseSync(budgetDbPath);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS spend_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        origin TEXT NOT NULL,
        category TEXT NOT NULL,
        amount_usdg6 TEXT NOT NULL,
        ts_ms INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_spend_origin_ts ON spend_events (origin, ts_ms);

      CREATE TABLE IF NOT EXISTS buckets (
        key TEXT PRIMARY KEY,
        value_usdg6 TEXT NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );
    `);

    const existing = this.db.prepare("SELECT value_usdg6 FROM buckets WHERE key = 'ownership_capex'").get();
    if (!existing) {
      this.db
        .prepare("INSERT INTO buckets (key, value_usdg6, updated_at_ms) VALUES ('ownership_capex', '0', ?)")
        .run(this.nowFn());
    }
  }

  _getOwnershipCapex() {
    const row = this.db.prepare("SELECT value_usdg6 FROM buckets WHERE key = 'ownership_capex'").get();
    return row ? BigInt(row.value_usdg6) : 0n;
  }

  _setOwnershipCapex(amount) {
    this.db
      .prepare("INSERT INTO buckets (key, value_usdg6, updated_at_ms) VALUES ('ownership_capex', ?, ?) ON CONFLICT(key) DO UPDATE SET value_usdg6 = excluded.value_usdg6, updated_at_ms = excluded.updated_at_ms")
      .run(amount.toString(), this.nowFn());
  }

  recordProfitSweep(netProfitUsdg6, { capexBps = 2500 } = {}) {
    const profit = toBigInt(netProfitUsdg6, "NET_PROFIT");
    const bps = BigInt(capexBps);
    if (bps < 0n || bps > 10_000n) {
      throw new Error("INVALID_CAPEX_BPS: must be between 0 and 10000");
    }
    const swept = profit === 0n ? 0n : (profit * bps + 9_999n) / 10_000n;
    const nextCapex = this._getOwnershipCapex() + swept;
    this._setOwnershipCapex(nextCapex);
    return {
      sweptUsdg6: swept,
      ownershipCapexUsdg6: nextCapex,
    };
  }

  getHourlySpendForOrigin(origin) {
    const norm = normalizeOrigin(origin);
    const cutoff = this.nowFn() - 3_600_000;
    const rows = this.db
      .prepare("SELECT amount_usdg6 FROM spend_events WHERE origin = ? AND ts_ms >= ?")
      .all(norm, cutoff);
    let total = 0n;
    for (const r of rows) total += BigInt(r.amount_usdg6);
    return total;
  }

  getAllocationSnapshot(currentUsdg6) {
    const current = toBigInt(currentUsdg6, "CURRENT_USDG6");
    const ownershipCapex = this._getOwnershipCapex();
    const runwayFloor = this.minSurvivalRunwayUsdg6;
    const availableAboveCapex = current > ownershipCapex ? current - ownershipCapex : 0n;
    const deployableCompounding = availableAboveCapex > runwayFloor ? availableAboveCapex - runwayFloor : 0n;

    return {
      currentUsdg6: current,
      ownershipCapexUsdg6: ownershipCapex,
      survivalRunwayFloorUsdg6: runwayFloor,
      deployableCompoundingUsdg6: deployableCompounding,
    };
  }

  _assertSpendAllowed({ origin, amountUsdg6, currentUsdg6, category = "operating" } = {}) {
    const normOrigin = normalizeOrigin(origin);
    const amount = toBigInt(amountUsdg6, "AMOUNT_USDG6");
    const current = toBigInt(currentUsdg6, "CURRENT_USDG6");
    const ownershipCapex = this._getOwnershipCapex();
    const cat = String(category || "operating");

    const allowedCategories = new Set([
      "ownership_acquisition",
      "survival_compute",
      "operating",
      "trading",
    ]);
    if (!allowedCategories.has(cat)) {
      throw new Error(`INVALID_SPEND_CATEGORY:${cat}`);
    }

    const hourlySpent = this.getHourlySpendForOrigin(normOrigin);
    if (hourlySpent + amount > this.maxPerOriginHourlyUsdg6) {
      throw new Error(
        `ORIGIN_BUDGET_EXCEEDED: origin=${normOrigin} projected=${hourlySpent + amount} max=${this.maxPerOriginHourlyUsdg6}`
      );
    }

    if (cat === "ownership_acquisition") {
      if (amount > ownershipCapex) {
        throw new Error(
          `INSUFFICIENT_OWNERSHIP_CAPEX: requested=${amount} available=${ownershipCapex}`
        );
      }
      if (amount > current) {
        throw new Error(`INSUFFICIENT_BALANCE: requested=${amount} current=${current}`);
      }
    } else if (cat === "survival_compute") {
      if (current < amount || current - amount < ownershipCapex) {
        throw new Error(
          `OWNERSHIP_CAPEX_LOCKED: survival_compute cannot draw down ownership_capex (${ownershipCapex})`
        );
      }
    } else {
      if (current < amount || current - amount < ownershipCapex) {
        throw new Error(
          `OWNERSHIP_CAPEX_LOCKED: ${cat} cannot draw down ownership_capex (${ownershipCapex})`
        );
      }
      if (current - ownershipCapex - amount < this.minSurvivalRunwayUsdg6) {
        throw new Error(
          `RUNWAY_RINGFENCE_BREACH: ${cat} would breach minSurvivalRunwayUsdg6 (${this.minSurvivalRunwayUsdg6})`
        );
      }
    }

    return { normOrigin, amount, current, ownershipCapex, cat };
  }

  checkSpendAuthorized(params = {}) {
    const { normOrigin, amount, current, cat } = this._assertSpendAllowed(params);
    return {
      authorized: true,
      origin: normOrigin,
      category: cat,
      amountUsdg6: amount,
      snapshot: this.getAllocationSnapshot(current),
    };
  }

  authorizeAndRecordSpend(params = {}) {
    this.db.exec("BEGIN IMMEDIATE");
    try {
      const { normOrigin, amount, current, ownershipCapex, cat } = this._assertSpendAllowed(params);
      if (cat === "ownership_acquisition") {
        this._setOwnershipCapex(ownershipCapex - amount);
      }
      this.db
        .prepare("INSERT INTO spend_events (origin, category, amount_usdg6, ts_ms) VALUES (?, ?, ?, ?)")
        .run(normOrigin, cat, amount.toString(), this.nowFn());
      this.db.exec("COMMIT");
      return {
        authorized: true,
        origin: normOrigin,
        category: cat,
        amountUsdg6: amount,
        snapshot: this.getAllocationSnapshot(current >= amount ? current - amount : 0n),
      };
    } catch (err) {
      try { this.db.exec("ROLLBACK"); } catch {}
      throw err;
    }
  }

  recordConfirmedSpend(params = {}) {
    return this.authorizeAndRecordSpend(params);
  }

  getSpendSummary() {
    const rows = this.db.prepare("SELECT category, amount_usdg6 FROM spend_events").all();
    let totalSpent = 0n;
    const byCategory = {};
    for (const r of rows) {
      const amt = BigInt(r.amount_usdg6 || "0");
      totalSpent += amt;
      const cat = String(r.category || "unknown");
      byCategory[cat] = (BigInt(byCategory[cat] || "0") + amt).toString();
    }
    return {
      ownershipCapexUsdg6: this._getOwnershipCapex().toString(),
      minSurvivalRunwayUsdg6: this.minSurvivalRunwayUsdg6.toString(),
      maxPerOriginHourlyUsdg6: this.maxPerOriginHourlyUsdg6.toString(),
      totalSpendEvents: rows.length,
      totalSpentUsdg6: totalSpent.toString(),
      spentByCategoryUsdg6: byCategory,
    };
  }

  close() {
    this.db.close();
  }
}
