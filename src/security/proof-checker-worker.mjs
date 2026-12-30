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

  const artifactDigest = sha256Hex(src);
  const leanDigest = sha256Hex(leanText);
  const bundleDigest = sha256Hex(JSON.stringify({ artifactDigest, leanDigest, specAssertions }));

  if (typeof verifierRunner !== "function") {
    return {
      ok: false,
      verifierStatus: "UNVERIFIED",
      code: "VERIFIER_NOT_CONFIGURED",
      reason: "no Lean 4 / Z3 verifierRunner configured",
      artifactDigest,
      leanDigest,
      bundleDigest,
      proofUri: String(proofUri),
      assertionCount: specAssertions.length,
    };
  }

  const res = await verifierRunner({ artifactSource: src, specAssertions, leanOutput: leanText });
  if (!res || res.verified !== true) {
    fail("UNVERIFIED_PROOF_BUNDLE", res?.reason || "verifierRunner rejected bundle");
  }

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

export function gateExtensionPromotion(input = {}) {
  const bundle = input?.proofBundle ?? input;
  if (!bundle || bundle.ok !== true || bundle.verifierStatus !== "PROVED") {
    fail(
      "UNVERIFIED_PROOF_BUNDLE",
      `extension promotion requires verifierStatus === 'PROVED' (got ${bundle?.verifierStatus || "NONE"})`
    );
  }
  return {
    ok: true,
    promoted: true,
    verifierStatus: "PROVED",
    bundleDigest: bundle.bundleDigest,
  };
}

export function buildProofAnchorCalldata({
  agentId,
  proofBundle,
  agoraFeedTarget,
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
  if (stateAnchorTarget) {
    fail("STATE_ANCHOR_CLOBBER_FORBIDDEN", "AgoraFeed is required; StateAnchor is forbidden");
  }
  const target = String(
    agoraFeedTarget || cfg.deployments?.agoraFeed || "0x0406491dacd7f931f2e9796f37b9b83431b559c6"
  ).toLowerCase();
  const stateAnchorAddr = String(cfg.deployments?.stateAnchor || "0x01fa3743124add44a8e4ccd2b1c053454dd2a60c").toLowerCase();
  if (target === stateAnchorAddr) {
    fail("STATE_ANCHOR_CLOBBER_FORBIDDEN", "AgoraFeed is required; StateAnchor is forbidden");
  }
  if (!/^0x[0-9a-f]{40}$/.test(target)) fail("INVALID_TARGET", "invalid agoraFeedTarget");
  if (denylist.has(target)) fail("REVOKED_TARGET", target);

  const proofUri = String(proofBundle.proofUri || `vericoding:${proofBundle.bundleDigest.slice(2, 18)}`);
  if (Buffer.byteLength(proofUri, "utf8") > 128) {
    fail("AGORA_URI_TOO_LONG", "proofUri exceeds 128 UTF-8 bytes");
  }
  // AgoraFeed.publish(uint256 parentPostId, bytes32 contentHash, string cid, uint8 kind) -> 0xce8bcd19
  const domainTag = "PrincipalOS:ProofBundleAnchor:v1";
  const contentHashHex = crypto
    .createHash("sha256")
    .update(`${domainTag}|${id.toString()}|${proofBundle.artifactDigest.toLowerCase()}|${proofBundle.leanDigest.toLowerCase()}`)
    .digest("hex");
  const headSize = 4 * 32;
  const encCid = encodeAbiString(proofUri);
  const data =
    "0xce8bcd19" +
    uintWord(0n) +
    contentHashHex +
    uintWord(headSize) +
    uintWord(2n) +
    encCid;

  return {
    unsignedOnly: true,
    continuitySlotProtected: true,
    chainId: 4663,
    to: target,
    value: "0",
    data,
    selector: data.slice(0, 10),
    method: "AgoraFeed.publish(uint256,bytes32,string,uint8)",
    agentId: id.toString(),
    domainTag,
    kind: 2,
    contentHash: `0x${contentHashHex}`,
    leanDigest: proofBundle.leanDigest,
    bundleDigest: proofBundle.bundleDigest,
  };
}
