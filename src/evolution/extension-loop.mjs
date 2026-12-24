import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { CONSTITUTIONAL_INVARIANTS } from "../rails/extension-sdk.mjs";
import { runInIsolatedSandbox } from "../security/isolated-sandbox.mjs";

export const DEFAULT_CANARY_DB_PATH = path.join(process.cwd(), ".apb-data", "canary-state.sqlite");
const SUBMIT_DELIVERABLE_SELECTOR = "0x46ffbd65"; // submitDeliverable(uint256,bytes32,string)
const SUBMIT_PACKAGE_SELECTOR = "0x6ede85a1"; // submitPackage(address,bytes32,string,uint256)

function canonicalStringify(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(",")}}`;
}

function encodeAbiString(str) {
  const bytes = Buffer.from(String(str || ""), "utf8");
  const lenHex = bytes.length.toString(16).padStart(64, "0");
  const padLen = Math.ceil(bytes.length / 32) * 32;
  const dataHex = bytes.toString("hex").padEnd(padLen * 2, "0");
  return `${lenHex}${dataHex}`;
}

/**
 * Signs an AutonomousTrybot receipt via `signMessageFn` (delegating to signer-worker in live mode).
 */
export async function signTrybotReceipt(receipt, signMessageFn) {
  if (typeof signMessageFn !== "function") {
    throw new Error("SIGN_MESSAGE_FN_REQUIRED");
  }
  const digest = `0x${createHash("sha256").update(canonicalStringify(receipt)).digest("hex")}`;
  const signature = await signMessageFn(digest);
  return { ...receipt, receiptDigest: digest, signature };
}

/**
 * Builds unsigned calldata payloads for SubAgentEscrowDriverV2.submitDeliverable
 * or DriverPackageStore.submitPackage from a verified/signed trybotReceipt (BOUNTY-DRV-001).
 */
export function buildBountySubmissionPayload(
  receipt,
  escrowId = null,
  {
    targetContract = null,
    artifactUri = "ipfs://trybot-receipt",
    bondUsdg6 = "0",
    mode = escrowId != null ? "escrow" : "package",
  } = {}
) {
  const outputHash = String(receipt?.commitOrArtifactDigest || receipt?.codeHash || "0x" + "0".repeat(64))
    .replace(/^0x/, "")
    .padStart(64, "0")
    .slice(0, 64);

  if (mode === "escrow") {
    const idHex = BigInt(escrowId ?? 0).toString(16).padStart(64, "0");
    const offsetHex = (96).toString(16).padStart(64, "0");
    const data = `${SUBMIT_DELIVERABLE_SELECTOR}${idHex}${outputHash}${offsetHex}${encodeAbiString(artifactUri)}`;
    return {
      chainId: 4663,
      mode: "escrow",
      to: targetContract,
      method: "submitDeliverable(uint256,bytes32,string)",
      selector: SUBMIT_DELIVERABLE_SELECTOR,
      args: { escrowId: String(escrowId ?? 0), outputHash: `0x${outputHash}`, artifactUri },
      data,
      value: "0",
      unsigned: true,
    };
  }

  const implHex = String(receipt?.driverImpl || "0x0000000000000000000000000000000000000000")
    .toLowerCase()
    .replace(/^0x/, "")
    .padStart(64, "0");
  const codeHashHex = String(receipt?.codeHash || "0x" + "0".repeat(64))
    .replace(/^0x/, "")
    .padStart(64, "0")
    .slice(0, 64);
  const offsetHex = (128).toString(16).padStart(64, "0");
  const bondHex = BigInt(bondUsdg6 || "0").toString(16).padStart(64, "0");
  const data = `${SUBMIT_PACKAGE_SELECTOR}${implHex}${codeHashHex}${offsetHex}${bondHex}${encodeAbiString(artifactUri)}`;
  return {
    chainId: 4663,
    mode: "package",
    to: targetContract,
    method: "submitPackage(address,bytes32,string,uint256)",
    selector: SUBMIT_PACKAGE_SELECTOR,
    args: {
      driverImpl: receipt?.driverImpl || null,
      codeHash: `0x${codeHashHex}`,
      metadataUri: artifactUri,
      bondUsdg6: String(bondUsdg6 || "0"),
    },
    data,
    value: "0",
    unsigned: true,
  };
}

/**
 * AutonomousTrybot: executes every fixture inside a QuickJS WASM isolate spawned
 * in a dedicated `env: {}` subprocess with strict memory/stack limits and hard
 * wall-clock SIGKILL timeout (no node:vm, no regex blocklist as a security boundary).
 */
export class AutonomousTrybot {
  constructor({ timeoutMs = 2_000 } = {}) {
    this.timeoutMs = Number(timeoutMs);
  }

  async replay({
    source,
    fixtures = [],
    driverImpl = null,
    commitOrArtifactDigest = null,
    timestamp = null,
    signMessageFn = null,
  }) {
    if (typeof source !== "string" || source.trim().length === 0) {
      return { ok: false, stage: "STATIC_SCAN", violations: ["EMPTY_SOURCE"], results: [] };
    }

    const results = [];
    for (const fx of fixtures) {
      try {
        const output = await runInIsolatedSandbox({
          code: source,
          input: fx.input ?? null,
          globals: { CONSTITUTIONAL_INVARIANTS },
          timeoutMs: this.timeoutMs,
        });
        const passed = fx.assertFn ? Boolean(fx.assertFn(output)) : output !== undefined;
        results.push({ name: fx.name || "fixture", ok: passed, output });
        if (!passed) {
          return {
            ok: false,
            stage: "REPLAY_ASSERT",
            violations: [`FIXTURE_FAILED:${fx.name || "fixture"}`],
            results,
          };
        }
      } catch (err) {
        return {
          ok: false,
          stage: "ISOLATED_SANDBOX",
          violations: [err?.message || String(err)],
          results,
        };
      }
    }

    if (fixtures.length === 0) {
      try {
        await runInIsolatedSandbox({
          code: `() => { const __compiled = (${source}); if (typeof __compiled !== "function") throw new Error("EXPORT_MUST_BE_FUNCTION"); return true; }`,
          input: null,
          timeoutMs: this.timeoutMs,
        });
      } catch (err) {
        return {
          ok: false,
          stage: "ISOLATED_SANDBOX",
          violations: [err?.message || String(err)],
          results,
        };
      }
    }

    const codeHash = `0x${createHash("sha256").update(source).digest("hex")}`;
    const testsPassed = results.filter((r) => r.ok).length;
    const digestInput = JSON.stringify({ codeHash, testsPassed, results });
    const resolvedDigest =
      commitOrArtifactDigest || `0x${createHash("sha256").update(digestInput).digest("hex")}`;
    const resolvedTimestamp = timestamp ?? new Date().toISOString();
    let trybotReceipt = {
      driverImpl: driverImpl || null,
      codeHash,
      canaryPassed: true,
      testsPassed,
      timestamp: resolvedTimestamp,
      commitOrArtifactDigest: resolvedDigest,
    };
    if (typeof signMessageFn === "function") {
      trybotReceipt = await signTrybotReceipt(trybotReceipt, signMessageFn);
    }
    return { ok: true, stage: "PASSED", codeHash, violations: [], results, trybotReceipt };
  }
}

/**
 * AutonomousCanaryController: SHADOW -> CANARY (1%) -> STABLE with auto-rollback.
 * Persists candidate state in built-in Node 22 SQLite (`node:sqlite`) so promotions
 * and rollbacks survive daemon restarts.
 */
export class AutonomousCanaryController {
  constructor({
    minShadowRuns = 5,
    minCanaryRuns = 5,
    maxErrorRate = 0.05,
    canaryPercent = 1,
    canaryDbPath = process.env.CANARY_STATE_DB_PATH || ":memory:",
  } = {}) {
    this.minShadowRuns = Number(minShadowRuns);
    this.minCanaryRuns = Number(minCanaryRuns);
    this.maxErrorRate = Number(maxErrorRate);
    this.canaryPercent = Number(canaryPercent);
    this.canaryDbPath = canaryDbPath || ":memory:";
    this.candidates = new Map();
    this._initDb(this.canaryDbPath);
  }

  _initDb(dbPath) {
    if (dbPath !== ":memory:") {
      fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    }
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS canary_candidates (
        id TEXT PRIMARY KEY,
        state_json TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
    `);
    const rows = this.db.prepare("SELECT id, state_json FROM canary_candidates").all();
    for (const row of rows) {
      this.candidates.set(row.id, JSON.parse(row.state_json));
    }
  }

  _persist(state) {
    this.candidates.set(state.id, state);
    if (this.db) {
      this.db
        .prepare(
          `INSERT INTO canary_candidates (id, state_json, updated_at)
           VALUES (?, ?, ?)
           ON CONFLICT(id) DO UPDATE SET state_json = excluded.state_json, updated_at = excluded.updated_at`
        )
        .run(state.id, JSON.stringify(state), Date.now());
    }
    return state;
  }

  registerCandidate(id, codeHash) {
    const state = {
      id,
      codeHash,
      stage: "SHADOW",
      shadowRuns: 0,
      shadowErrors: 0,
      canaryRuns: 0,
      canaryErrors: 0,
      rollbackReason: null,
    };
    return this._persist(state);
  }

  shouldRouteToCanary(id, requestKey) {
    const c = this.candidates.get(id);
    if (!c) return false;
    if (c.stage === "STABLE") return true;
    if (c.stage !== "CANARY") return false;
    const h = createHash("sha256").update(`${id}:${requestKey}`).digest();
    const bucket = h.readUInt16BE(0) % 100;
    return bucket < this.canaryPercent;
  }

  recordOutcome(id, { ok = true, invariantViolated = false } = {}) {
    const c = this.candidates.get(id);
    if (!c) throw new Error(`UNKNOWN_CANDIDATE:${id}`);
    if (c.stage === "ROLLED_BACK") return c;

    if (invariantViolated) {
      c.stage = "ROLLED_BACK";
      c.rollbackReason = "INVARIANT_VIOLATION";
      return this._persist(c);
    }

    if (c.stage === "SHADOW") {
      c.shadowRuns += 1;
      if (!ok) c.shadowErrors += 1;
      if (c.shadowRuns >= this.minShadowRuns) {
        const errRate = c.shadowErrors / c.shadowRuns;
        if (errRate > this.maxErrorRate) {
          c.stage = "ROLLED_BACK";
          c.rollbackReason = `SHADOW_ERROR_RATE_${errRate.toFixed(3)}`;
        } else {
          c.stage = "CANARY";
        }
      }
      return this._persist(c);
    }

    if (c.stage === "CANARY") {
      c.canaryRuns += 1;
      if (!ok) c.canaryErrors += 1;
      const errRate = c.canaryErrors / c.canaryRuns;
      if (errRate > this.maxErrorRate && c.canaryRuns >= 2) {
        c.stage = "ROLLED_BACK";
        c.rollbackReason = `CANARY_ERROR_RATE_${errRate.toFixed(3)}`;
      } else if (c.canaryRuns >= this.minCanaryRuns && errRate <= this.maxErrorRate) {
        c.stage = "STABLE";
      }
      return this._persist(c);
    }

    return c;
  }

  getState(id) {
    return this.candidates.get(id) || null;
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
