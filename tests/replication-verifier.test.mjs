import test from "node:test";
import assert from "node:assert/strict";
import { verifyReplicationAttempt, buildArbitratorVoteCalldata } from "../src/security/replication-verifier.mjs";

const DIGEST = "0x" + "ab".repeat(32);
const REVOKED_ARBITRATOR = "0xb9b03f7ce485640d78185d57101a6be8a37a8a3e";

test("replication-verifier: fails closed on invalid digest, SSRF/non-HTTPS URI, HTTP errors, and non-finite metrics", async () => {
  await assert.rejects(() => verifyReplicationAttempt({ claimDigest: "0x1234", reportedScoreBps: 100, observedScoreBps: 100 }), /INVALID_CLAIM_DIGEST/);
  await assert.rejects(() => verifyReplicationAttempt({ claimDigest: DIGEST, experimentUri: "http://example.com/exp.json", reportedScoreBps: 100, observedScoreBps: 100 }), /UNTRUSTED_EXPERIMENT_URI/);
  await assert.rejects(
    () =>
      verifyReplicationAttempt({
        claimDigest: DIGEST,
        experimentUri: "https://internal.example/exp.json",
        reportedScoreBps: 100,
        observedScoreBps: 100,
        dnsLookup: async () => [{ address: "127.0.0.1", family: 4 }],
      }),
    /UNTRUSTED_EXPERIMENT_URI/
  );
  await assert.rejects(
    () =>
      verifyReplicationAttempt({
        claimDigest: DIGEST,
        experimentUri: "https://autonomousprincipal.com/exp.json",
        reportedScoreBps: 100,
        observedScoreBps: 100,
        dnsLookup: async () => [{ address: "93.184.216.34", family: 4 }],
        fetchImpl: async () => ({ ok: false, status: 503 }),
      }),
    /EXPERIMENT_FETCH_FAILED/
  );
  await assert.rejects(() => verifyReplicationAttempt({ claimDigest: DIGEST, reportedScoreBps: NaN, observedScoreBps: 100 }), /INVALID_METRICS/);
});

test("replication-verifier: detects falsified claims vs reproduced gains and builds fail-closed vote calldata", async () => {
  const falsified = await verifyReplicationAttempt({ claimDigest: DIGEST, reportedScoreBps: 120, observedScoreBps: 80, baselineScoreBps: 0 });
  assert.equal(falsified.reproduced, false);
  assert.equal(falsified.verdict, "DISPUTED_FALSIFIED");

  const lowGain = await verifyReplicationAttempt({ claimDigest: DIGEST, reportedScoreBps: 20, observedScoreBps: 20, baselineScoreBps: 0, minGainBps: 25 });
  assert.equal(lowGain.reproduced, false);

  const ok = await verifyReplicationAttempt({ claimDigest: DIGEST, reportedScoreBps: 100, observedScoreBps: 98, baselineScoreBps: 50, minGainBps: 25 });
  assert.equal(ok.reproduced, true);
  assert.equal(ok.verdict, "VERIFIED_REPRODUCED");

  assert.throws(() => buildArbitratorVoteCalldata({ disputeId: 0, awardWorker: true }), /INVALID_DISPUTE_ID/);
  assert.throws(() => buildArbitratorVoteCalldata({ disputeId: 1, awardWorker: "yes" }), /INVALID_VOTE/);
  assert.throws(() => buildArbitratorVoteCalldata({ disputeId: 1, awardWorker: true, arbitratorTarget: "0xdead" }), /INVALID_TARGET/);
  assert.throws(() => buildArbitratorVoteCalldata({ disputeId: 1, awardWorker: true, arbitratorTarget: REVOKED_ARBITRATOR }), /REVOKED_TARGET/);

  const vote = buildArbitratorVoteCalldata({ disputeId: 7, awardWorker: false });
  assert.equal(vote.unsignedOnly, true);
  assert.equal(vote.selector, "0x15373e3d");
  assert.equal(vote.to, "0xc69f6dad46d274b28c501be0571f337534baaa76");
});
