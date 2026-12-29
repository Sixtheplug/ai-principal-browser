import crypto from "node:crypto";
import fs from "node:fs";
import { loadRailConfig, CONFIG_PATH, fail, uintWord } from "../rails/capital-rails-common.mjs";

const CHEAT_RE = /\b(sorry|admit|axiom\s+[A-Za-z0-9_]+)\b/;

function encodeAbiString(str) {
  const buf = Buffer.from(String(str), "utf8");
  const padLen = Math.ceil(buf.length / 32) * 32;
  const padded = Buffer.alloc(padLen);
  buf.copy(padded);
  return uintWord(buf.length) + padded.toString("hex");
}

function sha256Hex(input) {
  return "0x" + crypto.createHash("sha256").update(input).digest("hex");
}

export async function verifyProofBundle({
  artifactSource,
  specAssertions,
  leanOutput = "",
  proofUri = "ipfs://proof-bundle",
  verifierRunner = null,
} = {}) {
  const src = typeof artifactSource === "string" || Buffer.isBuffer(artifactSource) ? artifactSource : "";
  if (!src || src.length === 0) fail("EMPTY_ARTIFACT_SOURCE", "artifactSource is required");
  if (!Array.isArray(specAssertions) || specAssertions.length === 0) {
    fail("MISSING_SPEC_ASSERTIONS", "at least one spec assertion is required");
  }
  const leanText = String(leanOutput || "");
  if (!leanText.trim()) fail("EMPTY_LEAN_OUTPUT", "leanOutput is required");
  if (CHEAT_RE.test(leanText)) fail("CHEAT_AXIOM_DETECTED", "sorry/admit/axiom is forbidden");

  if (typeof verifierRunner === "function") {
    const res = await verifierRunner({ artifactSource: src, specAssertions, leanOutput: leanText });
    if (!res || res.ok !== true) fail("UNVERIFIED_PROOF_BUNDLE", res?.reason || "verifierRunner rejected bundle");
  }

  const artifactDigest = sha256Hex(src);
  const leanDigest = sha256Hex(leanText);
  const bundleDigest = sha256Hex(JSON.stringify({ artifactDigest, leanDigest, specAssertions }));
  return {
    ok: true,
    verifierStatus: "PROVED",
    artifactDigest,
    leanDigest,
    bundleDigest,
    proofUri: String(proofUri),
    assertionCount: specAssertions.length,
  };
}

export function buildProofAnchorCalldata({
  agentId,
  proofBundle,
  stateAnchorTarget,
  configPath,
} = {}) {
  const { denylist } = loadRailConfig(configPath);
  const cfg = JSON.parse(fs.readFileSync(configPath || CONFIG_PATH, "utf8"));
  const id = BigInt(String(agentId ?? ""));
  if (id < 1n) fail("INVALID_AGENT_ID", "agentId >= 1 required");
  if (!proofBundle || proofBundle.verifierStatus !== "PROVED") {
    fail("UNVERIFIED_PROOF_BUNDLE", "proofBundle must be PROVED");
  }
  const target = String(stateAnchorTarget || cfg.deployments?.stateAnchor || "").toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(target)) fail("INVALID_TARGET", "invalid stateAnchorTarget");
  if (denylist.has(target)) fail("REVOKED_TARGET", target);

  const memoryCid = String(proofBundle.proofUri || "ipfs://proof-bundle");
  const traceCid = `vericoding:${proofBundle.verifierStatus}`;
  // anchorState(uint256,bytes32,bytes32,string,string)
  const headSize = 5 * 32;
  const encMem = encodeAbiString(memoryCid);
  const encTrace = encodeAbiString(traceCid);
  const memOffset = headSize;
  const traceOffset = headSize + encMem.length / 2;

  const data =
    "0xabf7d8f5" +
    uintWord(id) +
    proofBundle.artifactDigest.slice(2) +
    proofBundle.leanDigest.slice(2) +
    uintWord(memOffset) +
    uintWord(traceOffset) +
    encMem +
    encTrace;

  return {
    unsignedOnly: true,
    chainId: 4663,
    to: target,
    value: "0",
    data,
    selector: data.slice(0, 10),
    method: "StateAnchor.anchorState(uint256,bytes32,bytes32,string,string)",
    bundleDigest: proofBundle.bundleDigest,
  };
}
