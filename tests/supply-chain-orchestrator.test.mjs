import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import { fetchParentBounty, decomposeBounty, provenanceHash, buildSettlementPlan } from "../src/browser/supply-chain-orchestrator.mjs";
import { loadRailConfig, receiptDigest } from "../src/rails/capital-rails-common.mjs";

const LEAD = "0x" + "a1".repeat(20);
const SCOUT = "0x" + "b2".repeat(20);
const VERIFIER = "0x" + "c3".repeat(20);
const revoked = [...loadRailConfig().denylist][0];
const parent = { bountyId: "BOUNTY-DRV-001", status: "OPEN", rewardUsdg6: "15000000", escrowDriver: "0x58d04ABa703993f3831adC41FAB313E146a1342F" };
const subs = [
  { role: "scout", address: SCOUT, agentId: 2, payoutUsdg6: "4000000" },
  { role: "verifier", address: VERIFIER, agentId: 3, payoutUsdg6: "6000000" },
];
const keys = { [SCOUT]: crypto.generateKeyPairSync("ed25519"), [VERIFIER]: crypto.generateKeyPairSync("ed25519") };
const signerKeys = { [SCOUT]: keys[SCOUT].publicKey, [VERIFIER]: keys[VERIFIER].publicKey };

function sign(payload, key) {
  const digest = receiptDigest(payload);
  return { payload, digest, signature: "0x" + crypto.sign(null, Buffer.from(digest.slice(2), "hex"), key).toString("hex") };
}
function receiptFor(task, content = `result:${task.taskId}`) {
  const payload = { taskId: task.taskId, signer: task.address, specHash: task.specHash, provenanceHash: provenanceHash(content) };
  return { ...sign(payload, keys[task.address].privateKey), content };
}

test("#284 decomposes bounties and jobs into parallel x402 and escrow sub-tasks", async () => {
  const fetchImpl = async (url) => ({ ok: true, json: async () => (url.endsWith("/api/bounties") ? { bounties: [parent] } : { jobs: [{ jobId: "JOB-001", status: "OPEN", rewardUsdg6: "15000000" }] }) });
  const bounty = await fetchParentBounty("/api/bounties", "BOUNTY-DRV-001", { fetchImpl });
  const job = await fetchParentBounty("/capital/v1/jobs", "JOB-001", { fetchImpl });
  await assert.rejects(fetchParentBounty("/evil", "x", { fetchImpl }), /INVALID_PARENT_SOURCE/);
  await assert.rejects(fetchParentBounty("/api/bounties", "nope", { fetchImpl }), /PARENT_NOT_FOUND/);
  const plan = decomposeBounty({ parent: bounty, leadPrincipal: LEAD, subcontractors: subs });
  assert.deepEqual(plan.subTasks.map((t) => t.rail), ["x402", "escrow_v2"]);
  assert.equal(plan.subTasks[0].unsignedTx.selector, "0x4766f817");
  assert.equal(plan.subTasks[1].unsignedTx.selector, "0xfabcecac");
  assert.deepEqual(decomposeBounty({ parent: bounty, leadPrincipal: LEAD, subcontractors: subs }), plan);
  assert.equal(decomposeBounty({ parent: job, leadPrincipal: LEAD, subcontractors: subs }).source, "/capital/v1/jobs");
});

test("#284 decomposition fails closed on margin and denylist", () => {
  const run = (subcontractors, p = parent) => () => decomposeBounty({ parent: p, leadPrincipal: LEAD, subcontractors });
  assert.throws(run([subs[0], { ...subs[1], payoutUsdg6: "11000000" }]), /NON_POSITIVE_NET_MARGIN/);
  assert.throws(run([subs[0], { ...subs[1], payoutUsdg6: "12000000" }]), /NON_POSITIVE_NET_MARGIN/);
  assert.throws(run([{ ...subs[0], address: revoked }, subs[1]]), /REVOKED_TARGET/);
  assert.throws(run(subs, { ...parent, escrowDriver: revoked }), /REVOKED_TARGET/);
  assert.throws(run([subs[0], { ...subs[1], address: SCOUT }]), /DUPLICATE_SUBCONTRACTOR/);
  assert.throws(run([subs[0]]), /MISSING_SUBCONTRACTOR_ROLE/);
  assert.throws(run(subs, { ...parent, status: "CLOSED" }), /PARENT_NOT_OPEN/);
});

test("#284 settlement plan verifies receipts and provenance", () => {
  const plan = decomposeBounty({ parent, leadPrincipal: LEAD, subcontractors: subs, parentEscrowId: 4 });
  const receipts = plan.subTasks.map((t) => receiptFor(t));
  const s = buildSettlementPlan({ plan, receipts, signerKeys });
  assert.equal(s.osFee.amountUsdg6, "450000");
  assert.equal(s.leadMargin.amountUsdg6, "4550000");
  assert.equal(s.atomicSubcontractEscrow.data, "0x21a46dd5" + "4".padStart(64, "0"));
  assert.deepEqual(buildSettlementPlan({ plan, receipts, signerKeys }), s);

  const run = (o) => () => buildSettlementPlan({ plan, receipts, signerKeys, ...o });
  assert.throws(run({ receipts: receipts.slice(1) }), /MISSING_RECEIPT/);
  assert.throws(run({ receipts: [{ ...receipts[0], content: "tampered" }, receipts[1]] }), /PROVENANCE_MISMATCH/);
  assert.throws(run({ receipts: [{ ...receipts[0], signature: receipts[1].signature }, receipts[1]] }), /INVALID_RECEIPT/);
  assert.throws(run({ signerKeys: {} }), /INVALID_RECEIPT/);
  assert.throws(run({ plan: { ...plan, parentRewardUsdg6: "99999999" } }), /PLAN_DIGEST_MISMATCH/);

  const thin = decomposeBounty({ parent, leadPrincipal: LEAD, subcontractors: [subs[0], { ...subs[1], payoutUsdg6: "10900000" }] });
  assert.throws(() => buildSettlementPlan({ plan: thin, receipts: thin.subTasks.map((t) => receiptFor(t)), signerKeys }), /NON_POSITIVE_NET_MARGIN/);
});
