import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  fetchDisputedDeliverable,
  verifyExecutionEvidence,
  buildArbitratorVote,
  summarizeUnderwritingExposure,
} from "../src/browser/juror-auditor-workbench.mjs";
import { CONFIG_PATH, loadRailConfig, sha256Hex, receiptDigest } from "../src/rails/capital-rails-common.mjs";

const revoked = [...loadRailConfig().denylist][0];
const JUROR = "0x" + "d4".repeat(20);
const WORKER = "0x" + "e5".repeat(20);
const content = Buffer.from("disputed deliverable");
const expectedHash = sha256Hex(content);
const cid = `sha256:${expectedHash.slice(2)}`;
const publicDns = async () => [{ address: "93.184.216.34", family: 4 }];
const okFetch = async (_url, opts) => {
  assert.equal(opts.redirect, "error");
  return { ok: true, headers: new Map(), arrayBuffer: async () => content };
};

test("#285 fetches and validates disputed deliverables through the omnibox guard", async () => {
  assert.equal((await fetchDisputedDeliverable({ cid, expectedHash, content })).byteLength, content.length);
  const out = await fetchDisputedDeliverable({ cid, expectedHash, url: "https://example.com/a" }, { fetchImpl: okFetch, dnsLookup: publicDns });
  assert.equal(out.source, "https://example.com/a");
  const ipfs = await fetchDisputedDeliverable({ cid, expectedHash }, { fetchImpl: okFetch, dnsLookup: publicDns, ipfsGateway: "https://gw.example.com/ipfs" });
  assert.ok(ipfs.source.startsWith("https://gw.example.com/ipfs/"));

  const never = async () => assert.fail("fetch must not run");
  const get = (url, dnsLookup = publicDns) => fetchDisputedDeliverable({ cid, expectedHash, url }, { fetchImpl: never, dnsLookup });
  await assert.rejects(get("https://127.0.0.1/x"), /SSRF_BLOCKED_HOST/);
  await assert.rejects(get("http://example.com/x"), /SSRF_BLOCKED_PROTOCOL/);
  await assert.rejects(get("https://example.com/x", async () => [{ address: "10.0.0.1", family: 4 }]), /SSRF_BLOCKED_RESOLVED_IP/);
  await assert.rejects(get("https://example.com/x", async () => []), /DNS_RESOLUTION_FAILED/);
  await assert.rejects(get("ipfs://abc"), /INVALID_DELIVERABLE_URL/);
  await assert.rejects(fetchDisputedDeliverable({ cid: "bad cid", expectedHash, content }), /INVALID_DELIVERABLE_CID/);
  await assert.rejects(fetchDisputedDeliverable({ cid, expectedHash, content: "other" }), /DELIVERABLE_HASH_MISMATCH/);
  await assert.rejects(fetchDisputedDeliverable({ cid, expectedHash }), /MISSING_DELIVERABLE_SOURCE/);
});

test("#285 verifies TEE attestations and signed execution receipts", () => {
  const nowSec = 1_800_000_000;
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const quote = "0x" + "cd".repeat(32);
  const quoteDigest = sha256Hex(Buffer.from(quote.slice(2), "hex"));
  const teeQuote = { mrtd: "0x" + "01".repeat(32), quote, quoteDigest, issuedAt: nowSec, binding: expectedHash };
  const payload = { signer: WORKER, deliverableHash: expectedHash, teeQuoteDigest: quoteDigest };
  const digest = receiptDigest(payload);
  const receipt = { payload, digest, signature: crypto.sign(null, Buffer.from(digest.slice(2), "hex"), privateKey).toString("hex") };
  const input = { deliverableHash: expectedHash, worker: WORKER, teeQuote, receipt, workerPublicKey: publicKey, nowSec };
  assert.equal(verifyExecutionEvidence(input).receiptDigest, digest);
  assert.throws(() => verifyExecutionEvidence({ ...input, teeQuote: { ...teeQuote, binding: "0x" + "09".repeat(32) } }), /INVALID_TEE_QUOTE/);
  assert.throws(() => verifyExecutionEvidence({ ...input, receipt: { ...receipt, signature: "00" } }), /INVALID_RECEIPT/);
  assert.throws(() => verifyExecutionEvidence({ ...input, worker: revoked }), /REVOKED_TARGET/);
});

test("#285 builds unsigned EscrowArbitrator vote calldata from config", () => {
  const cfg = JSON.parse(fs.readFileSync(CONFIG_PATH, "utf8"));
  const v = buildArbitratorVote({ disputeId: 3, awardWorker: true, juror: JUROR });
  assert.equal(v.unsignedTx.to, cfg.deployments.escrowArbitrator);
  assert.equal(v.unsignedTx.data, "0x15373e3d" + "3".padStart(64, "0") + "1".padStart(64, "0"));
  for (const disputeId of [0, -1, "x", 1.2]) assert.throws(() => buildArbitratorVote({ disputeId, awardWorker: true, juror: JUROR }), /INVALID_DISPUTE_ID/);
  assert.throws(() => buildArbitratorVote({ disputeId: 1, awardWorker: "yes", juror: JUROR }), /INVALID_VOTE/);
  assert.throws(() => buildArbitratorVote({ disputeId: 1, awardWorker: false, juror: revoked }), /REVOKED_TARGET/);
  assert.throws(() => buildArbitratorVote({ disputeId: 1, awardWorker: false, juror: JUROR, parties: [revoked] }), /REVOKED_TARGET/);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "juror-"));
  try {
    const bad = path.join(dir, "cfg.json");
    fs.writeFileSync(bad, JSON.stringify({ ...cfg, deployments: { ...cfg.deployments, escrowArbitrator: revoked } }));
    assert.throws(() => buildArbitratorVote({ disputeId: 1, awardWorker: true, juror: JUROR, configPath: bad }), /REVOKED_TARGET/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("#285 summarizes slashing-insurance and compute-capacity exposure", () => {
  const positions = [
    { kind: "slashing_insurance", agentId: 1, exposureUsdg6: "2000000", premiumUsdg6: "100000" },
    { kind: "compute_capacity", agentId: 2, exposureUsdg6: "3000000", gpuHours: 12 },
  ];
  const s = summarizeUnderwritingExposure({ reserveUsdg6: "10000000", solvencyFloorUsdg6: "1000000", positions });
  assert.equal(s.totalExposureUsdg6, "5000000");
  assert.equal(s.computeCapacityGpuHours, "12");
  assert.equal(s.headroomUsdg6, "4000000");
  assert.equal(s.utilizationBps, 5000);
  assert.equal(s.solvent, true);
  assert.equal(summarizeUnderwritingExposure({ reserveUsdg6: "4000000", positions }).solvent, false);
  assert.throws(() => summarizeUnderwritingExposure({ reserveUsdg6: 1, positions: [{ ...positions[0], counterparty: revoked }] }), /REVOKED_TARGET/);
  assert.throws(() => summarizeUnderwritingExposure({ reserveUsdg6: 1, positions: [{ ...positions[0], kind: "x" }] }), /INVALID_POSITION_KIND/);
});
