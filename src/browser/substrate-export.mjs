import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_CONFIG_PATH = path.resolve(__dirname, "../../config/robinhood-4663.json");

function canonicalStringify(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(",")}}`;
}

export function computeSubstrateExportDigest(bundle) {
  const core = {
    ok: bundle.ok,
    version: bundle.version,
    chainId: bundle.chainId,
    activeContractCount: bundle.activeContractCount,
    mcpToolCount: bundle.mcpToolCount,
    ...(bundle.liveChainReads !== undefined ? { liveChainReads: bundle.liveChainReads } : {}),
    dependencies: bundle.dependencies,
    contracts: bundle.contracts,
    principals: bundle.principals,
  };
  return "0x" + crypto.createHash("sha256").update(canonicalStringify(core)).digest("hex");
}

export function verifySubstrateExport(bundle, { configPath = DEFAULT_CONFIG_PATH } = {}) {
  if (!bundle || typeof bundle !== "object") {
    const err = new Error("SUBSTRATE_INVALID_BUNDLE");
    err.code = "SUBSTRATE_INVALID_BUNDLE";
    throw err;
  }
  const expectedDigest = computeSubstrateExportDigest(bundle);
  if (String(bundle.exportDigest || "").toLowerCase() !== expectedDigest.toLowerCase()) {
    const err = new Error(`SUBSTRATE_DIGEST_MISMATCH: expected ${expectedDigest}, got ${bundle.exportDigest}`);
    err.code = "SUBSTRATE_DIGEST_MISMATCH";
    throw err;
  }
  if (
    bundle.liveChainReads !== true ||
    !Array.isArray(bundle.principals) ||
    bundle.principals.some((p) => p.readStatus !== "ok")
  ) {
    const err = new Error("SUBSTRATE_LIVE_READS_INCOMPLETE: liveChainReads must be true and all principals must have readStatus === 'ok'");
    err.code = "SUBSTRATE_LIVE_READS_INCOMPLETE";
    throw err;
  }
  const cfg = JSON.parse(fs.readFileSync(configPath, "utf8"));
  const cfgContracts = cfg.deployments || {};
  const bundleContracts = bundle.contracts || {};
  const bundleKeys = Object.keys(bundleContracts);
  if (bundle.activeContractCount !== bundleKeys.length || bundleKeys.length < 48) {
    const err = new Error(`SUBSTRATE_CONTRACT_COUNT_MISMATCH: count=${bundle.activeContractCount} keys=${bundleKeys.length}`);
    err.code = "SUBSTRATE_CONTRACT_COUNT_MISMATCH";
    throw err;
  }
  // Verify core canonical contracts match config/robinhood-4663.json
  for (const [k, addr] of Object.entries(cfgContracts)) {
    if (typeof addr === "string" && /^0x[0-9a-fA-F]{40}$/.test(addr)) {
      const match = Object.entries(bundleContracts).find(([bk]) => bk.toLowerCase() === k.toLowerCase());
      if (match && String(match[1]).toLowerCase() !== addr.toLowerCase()) {
        const err = new Error(`SUBSTRATE_ADDRESS_MISMATCH:${k}:${match[1]}!=${addr}`);
        err.code = "SUBSTRATE_ADDRESS_MISMATCH";
        throw err;
      }
    }
  }
  return {
    ok: true,
    liveChainReads: true,
    exportDigest: expectedDigest,
    activeContractCount: bundleKeys.length,
    chainId: bundle.chainId,
  };
}
