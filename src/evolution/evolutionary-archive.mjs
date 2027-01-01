import crypto from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { fail } from "../rails/capital-rails-common.mjs";

export class EvolutionaryArchive {
  constructor(dbPath = ":memory:") {
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS archive_candidates (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        parent_id INTEGER,
        artifact_digest TEXT NOT NULL,
        proof_digest TEXT NOT NULL,
        proof_status TEXT NOT NULL,
        score_bps INTEGER NOT NULL,
        niche TEXT NOT NULL,
        visits INTEGER NOT NULL DEFAULT 1,
        promoted INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );
    `);
  }

  recordCandidate({
    parentId = null,
    artifactDigest,
    proofDigest,
    proofStatus = "UNVERIFIED",
    scoreBps,
    niche = "default",
  } = {}) {
    if (!/^0x[0-9a-fA-F]{64}$/.test(String(artifactDigest || ""))) fail("INVALID_ARTIFACT_DIGEST");
    if (!/^0x[0-9a-fA-F]{64}$/.test(String(proofDigest || ""))) fail("INVALID_PROOF_DIGEST");
    if (!Number.isInteger(scoreBps)) fail("INVALID_SCORE_BPS");

    if (parentId !== null && parentId !== undefined) {
      const parent = this.getCandidate(parentId);
      if (!parent) fail("UNKNOWN_PARENT_CANDIDATE", String(parentId));
      if (parent.niche !== String(niche)) fail("PARENT_NICHE_MISMATCH", `${parent.niche} !== ${niche}`);
    }

    const res = this.db
      .prepare(
        `INSERT INTO archive_candidates (parent_id, artifact_digest, proof_digest, proof_status, score_bps, niche, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`
      )
      .run(
        parentId ?? null,
        artifactDigest.toLowerCase(),
        proofDigest.toLowerCase(),
        String(proofStatus).toUpperCase(),
        scoreBps,
        String(niche),
        new Date().toISOString()
      );
    return this.getCandidate(Number(res.lastInsertRowid));
  }

  getCandidate(id) {
    return this.db.prepare("SELECT * FROM archive_candidates WHERE id = ?").get(Number(id)) || null;
  }

  selectParent({ strategy = "ucb1" } = {}) {
    const rows = this.db.prepare("SELECT * FROM archive_candidates ORDER BY id ASC").all();
    if (rows.length === 0) fail("ARCHIVE_EMPTY");
    if (strategy === "quality_diversity") {
      const bestByNiche = new Map();
      for (const r of rows) {
        const cur = bestByNiche.get(r.niche);
        if (!cur || r.score_bps > cur.score_bps) bestByNiche.set(r.niche, r);
      }
      return [...bestByNiche.values()].sort((a, b) => b.score_bps - a.score_bps)[0];
    }
    const totalVisits = rows.reduce((s, r) => s + r.visits, 0);
    let best = rows[0];
    let bestUcb = -Infinity;
    for (const r of rows) {
      const ucb = r.score_bps + 250 * Math.sqrt(Math.log(totalVisits + 1) / r.visits);
      if (ucb > bestUcb) {
        bestUcb = ucb;
        best = r;
      }
    }
    this.db.prepare("UPDATE archive_candidates SET visits = visits + 1 WHERE id = ?").run(best.id);
    return this.getCandidate(best.id);
  }

  promoteCandidate(id, { minGainBps = 25 } = {}) {
    const c = this.getCandidate(id);
    if (!c) fail("UNKNOWN_CANDIDATE", String(id));
    if (c.proof_status !== "PROVED" && c.proof_status !== "VERIFIED") {
      fail("UNVERIFIED_CANDIDATE", c.proof_status);
    }
    if (c.parent_id !== null) {
      const p = this.getCandidate(c.parent_id);
      if (p && c.score_bps - p.score_bps < minGainBps) {
        fail("INSUFFICIENT_EVOLUTION_GAIN", `${c.score_bps - p.score_bps} < ${minGainBps}`);
      }
    }
    this.db.prepare("UPDATE archive_candidates SET promoted = 1 WHERE id = ?").run(c.id);
    return this.getCandidate(c.id);
  }

  exportDigest() {
    const rows = this.db.prepare("SELECT id, artifact_digest, proof_digest, score_bps, promoted FROM archive_candidates ORDER BY id ASC").all();
    return "0x" + crypto.createHash("sha256").update(JSON.stringify(rows)).digest("hex");
  }

  close() {
    this.db.close();
  }
}
