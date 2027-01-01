import test from "node:test";
import assert from "node:assert/strict";
import { enforceWorkerPolicy, resolveDynamicFactoryClone } from "../src/signer/signer-worker.mjs";
import { EvolutionaryArchive } from "../src/evolution/evolutionary-archive.mjs";

const CLONES = [
  "0xdbab61109c603435b1c887de2aaeb0744a6c13d9",
  "0x0d7332f39dae3745bc19867e31d7ae024d697581",
  "0xb56e77a18a5caeea0615862eb2c14474d192e18f",
  "0x2874deaf10092c9e61a47f87ef02bff4291cfac5",
  "0x6b325044cbdc58f9cf4e69392022c95f6d275240",
  "0x0c09a2b6b129de13109dc21f7e566d77ef2dcf93",
  "0x9b0173149c7bb4db1ff87fdf356d42beb5f29681",
  "0x2bbf82dc35fedb43a199df6e0bdeafe67ddad000",
  "0x1fe22862ea4e17a0739dac24fb6ac97f0e4c1973",
  "0x89e1d287331a354de555ad8b4e9cb5ccd75daf8d",
];

test("ORDER-0092 (#624): clones #1-#10 pass commitAuditRoot (0x9cae27d2) while shared templates & arbitrary targets fail closed", async () => {
  for (const clone of CLONES) {
    assert.doesNotThrow(() => enforceWorkerPolicy({ to: clone, data: "0x9cae27d2" + "00".repeat(32) }));
    assert.throws(
      () => enforceWorkerPolicy({ to: clone, data: "0x230dc4fc" + "00".repeat(32) }),
      /WORKER_POLICY_SELECTOR_DENIED/
    );
  }

  for (const shared of [
    "0x80976c5f662559cb4feb76bbb726e0c3f9a95070",
    "0xff91699a8219a0039d7641ede3904437fc8bbd64",
    "0xe498f3b5c8f1598017dc154f6e212cc2ab161e39",
  ]) {
    assert.throws(
      () => enforceWorkerPolicy({ to: shared, data: "0x9cae27d2" + "00".repeat(32) }),
      /WORKER_POLICY_(SELECTOR_)?DENIED/
    );
  }

  const fakeClone = "0x1111111111111111111111111111111111111111";
  const denied = await resolveDynamicFactoryClone(fakeClone, {
    rpcCallFn: async () => "0x" + "0".repeat(64),
  });
  assert.equal(denied.ok, false);
  assert.throws(() => enforceWorkerPolicy({ to: fakeClone, data: "0x9cae27d2" }), /WORKER_POLICY_DENIED/);

  const newClone = "0x2222222222222222222222222222222222222222";
  const ok = await resolveDynamicFactoryClone(newClone, {
    rpcCallFn: async () => "0x" + "0".repeat(63) + "1",
  });
  assert.equal(ok.ok, true);
  assert.doesNotThrow(() => enforceWorkerPolicy({ to: newClone, data: "0x9cae27d2" }));
});

test("ORDER-0092 (#580): EvolutionaryArchive rejects cross-niche parent lineage", () => {
  const arch = new EvolutionaryArchive(":memory:");
  const p = arch.recordCandidate({
    artifactDigest: "0x" + "11".repeat(32),
    proofDigest: "0x" + "22".repeat(32),
    proofStatus: "PROVED",
    scoreBps: 100,
    niche: "defi-yield",
  });
  assert.throws(
    () =>
      arch.recordCandidate({
        parentId: p.id,
        artifactDigest: "0x" + "33".repeat(32),
        proofDigest: "0x" + "44".repeat(32),
        proofStatus: "PROVED",
        scoreBps: 150,
        niche: "protein-folding",
      }),
    /PARENT_NICHE_MISMATCH/
  );
});
