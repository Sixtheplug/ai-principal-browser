import vm from "node:vm";
import { createHash } from "node:crypto";
import { CONSTITUTIONAL_INVARIANTS } from "../rails/extension-sdk.mjs";

const BANNED_PATTERNS = [
  [/\beval\s*\(/, "BANNED_EVAL"],
  [/\bnew\s+Function\b/, "BANNED_FUNCTION_CTOR"],
  [/child_process/, "BANNED_CHILD_PROCESS"],
  [/node:fs|from\s+["']fs["']|require\s*\(\s*["']fs["']/, "BANNED_FS"],
  [/process\.env/, "BANNED_PROCESS_ENV"],
  [/\bimport\s*\(/, "BANNED_DYNAMIC_IMPORT"],
  [/\brequire\s*\(/, "BANNED_REQUIRE"],
  [/PRINCIPAL_SEED_HEX|privateKey/i, "BANNED_KEY_ACCESS"],
  [/__proto__|constructor\.constructor/, "BANNED_PROTOTYPE_ESCAPE"],
];

/**
 * AutonomousTrybot: static security scan + frozen V8 node:vm deterministic replay.
 */
export class AutonomousTrybot {
  constructor({ timeoutMs = 250 } = {}) {
    this.timeoutMs = Number(timeoutMs);
  }

  staticScan(source) {
    if (typeof source !== "string" || source.trim().length === 0) {
      return { ok: false, violations: ["EMPTY_SOURCE"] };
    }
    const violations = [];
    for (const [regex, code] of BANNED_PATTERNS) {
      if (regex.test(source)) violations.push(code);
    }
    return { ok: violations.length === 0, violations };
  }

  replay({
    source,
    fixtures = [],
    driverImpl = null,
    commitOrArtifactDigest = null,
    timestamp = null,
  }) {
    const scan = this.staticScan(source);
    if (!scan.ok) {
      return { ok: false, stage: "STATIC_SCAN", violations: scan.violations, results: [] };
    }

    const context = vm.createContext(
      Object.freeze({
        Object: undefined,
        Math,
        JSON,
        Number,
        String,
        Boolean,
        Array,
        CONSTITUTIONAL_INVARIANTS,
      }),
      { codeGeneration: { strings: false, wasm: false } }
    );

    const script = new vm.Script(`"use strict"; (${source})`, { filename: "trybot-extension.js" });
    let fn;
    try {
      fn = script.runInContext(context, { timeout: this.timeoutMs });
    } catch (err) {
      return { ok: false, stage: "COMPILE", violations: [err.message], results: [] };
    }
    if (typeof fn !== "function") {
      return { ok: false, stage: "COMPILE", violations: ["EXPORT_MUST_BE_FUNCTION"], results: [] };
    }

    const results = [];
    for (const fx of fixtures) {
      try {
        const output = fn(fx.input);
        const passed = fx.assertFn ? Boolean(fx.assertFn(output)) : output !== undefined;
        results.push({ name: fx.name || "fixture", ok: passed, output });
        if (!passed) {
          return { ok: false, stage: "REPLAY_ASSERT", violations: [`FIXTURE_FAILED:${fx.name || "fixture"}`], results };
        }
      } catch (err) {
        return { ok: false, stage: "REPLAY_RUNTIME", violations: [err.message], results };
      }
    }

    const codeHash = `0x${createHash("sha256").update(source).digest("hex")}`;
    const testsPassed = results.filter((r) => r.ok).length;
    const digestInput = JSON.stringify({ codeHash, testsPassed, results });
    const resolvedDigest =
      commitOrArtifactDigest || `0x${createHash("sha256").update(digestInput).digest("hex")}`;
    const resolvedTimestamp = timestamp ?? new Date().toISOString();
    const trybotReceipt = {
      driverImpl: driverImpl || null,
      codeHash,
      canaryPassed: true,
      testsPassed,
      timestamp: resolvedTimestamp,
      commitOrArtifactDigest: resolvedDigest,
    };
    return { ok: true, stage: "PASSED", codeHash, violations: [], results, trybotReceipt };
  }
}

/**
 * AutonomousCanaryController: SHADOW -> CANARY (1%) -> STABLE with auto-rollback.
 */
export class AutonomousCanaryController {
  constructor({
    minShadowRuns = 5,
    minCanaryRuns = 5,
    maxErrorRate = 0.05,
    canaryPercent = 1,
  } = {}) {
    this.minShadowRuns = Number(minShadowRuns);
    this.minCanaryRuns = Number(minCanaryRuns);
    this.maxErrorRate = Number(maxErrorRate);
    this.canaryPercent = Number(canaryPercent);
    this.candidates = new Map();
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
    this.candidates.set(id, state);
    return state;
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
      return c;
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
      return c;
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
      return c;
    }

    return c;
  }

  getState(id) {
    return this.candidates.get(id) || null;
  }
}
