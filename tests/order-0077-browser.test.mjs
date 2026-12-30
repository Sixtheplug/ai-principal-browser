import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import crypto from "node:crypto";
import { createBrowserDaemon, restoreAndVerifySnapshot } from "../src/daemon.mjs";
import { verifyProofBundle, buildProofAnchorCalldata } from "../src/security/proof-checker-worker.mjs";
import { buildAnchorDigestPayload } from "../src/research/research-sandbox-runner.mjs";
import { computeSubstrateExportDigest, verifySubstrateExport } from "../src/browser/substrate-export.mjs";

const H1 = "0x" + "11".repeat(32);
const H2 = "0x" + "22".repeat(32);

test("ORDER-0077 (#461/#455): runStateSyncCycle writes full 36-byte CIDv1, indexes byAgent, mirrors backup & preserves keyed checkpoint across >50 heartbeats", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "apb-order-0077-"));
  const snapDir = path.join(tmp, "snapshots");
  const backupDir = path.join(tmp, "backup-snapshots");
  const encKey = crypto.randomBytes(32).toString("hex");
  const daemon = createBrowserDaemon({
    agentId: 1,
    dataDir: tmp,
    snapshotDir: snapDir,
    backupSnapshotDir: backupDir,
    autoStartStateSync: false,
    skipRpcSsrfCheck: true,
    fetchFn: async () => new Response("{}", { status: 200 }),
  });
  try {
    // Keyed principal checkpoint first
    const keyed = await daemon.runStateSyncCycle({
      agentIdOverride: 1,
      encryptionKeyHex: encKey,
      stateObj: { agentId: 1, epoch: 1, portfolio: "keyed-principal-1" },
    });
    assert.ok(keyed && keyed.encryptedCid, "expected encryptedCid");
    assert.ok(keyed.encryptedCid.startsWith("ipfs://b"), "expected ipfs://b... CIDv1");
    assert.equal(keyed.encryptedCid.length, 8 + 58, "expected full 36-byte base32 CIDv1 (58 chars after ipfs://b)");

    // Run 55 unkeyed/different-agent heartbeat cycles to evict rolling buffer
    for (let i = 0; i < 55; i++) {
      await daemon.runStateSyncCycle({
        agentIdOverride: 99,
        encryptionKeyHex: encKey,
        stateObj: { heartbeat: i },
      });
    }

    // Keyed principal #1 checkpoint must still be resolvable by agentId
    const restoredByAgent = restoreAndVerifySnapshot({
      snapshotDir: snapDir,
      backupSnapshotDir: backupDir,
      agentId: 1,
      encryptionKey: encKey,
    });
    assert.equal(restoredByAgent.ok, true);
    assert.equal(restoredByAgent.state.portfolio, "keyed-principal-1");

    // Delete primary manifest.json and verify restore from backupSnapshotDir using encryptedCid
    fs.unlinkSync(path.join(snapDir, "manifest.json"));
    const restoredFromBackup = restoreAndVerifySnapshot({
      snapshotDir: backupDir,
      encryptedCid: keyed.encryptedCid,
      encryptionKey: encKey,
    });
    assert.equal(restoredFromBackup.ok, true);
    assert.equal(restoredFromBackup.state.portfolio, "keyed-principal-1");
  } finally {
    daemon.shutdown();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("ORDER-0077 (#454): proof_bundle_anchor & research_anchor_digest enforce domain separation, distinct kind, 128-byte URI & StateAnchor rejection", async () => {
  const bundle = await verifyProofBundle({
    artifactSource: "contract ProofTest { uint256 x = 1; }",
    specAssertions: ["x == 1"],
    leanOutput: "theorem ok : 1 = 1 := rfl",
    proofUri: "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
    verifierRunner: async () => ({ verified: true }),
  });
  const proofCall = buildProofAnchorCalldata({ agentId: 1, proofBundle: bundle });
  const researchCall = buildAnchorDigestPayload({
    agentId: 1,
    digest: bundle.artifactDigest,
    codeHash: bundle.leanDigest,
    memoryCid: "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
  });
  assert.equal(proofCall.kind, 2);
  assert.equal(researchCall.args.kind, 1);
  assert.notEqual(proofCall.contentHash, researchCall.args.contentHash);

  assert.throws(
    () => buildProofAnchorCalldata({ agentId: 1, proofBundle: bundle, stateAnchorTarget: "0x01fA3743124aDd44A8E4Ccd2b1c053454Dd2A60C" }),
    /STATE_ANCHOR_CLOBBER_FORBIDDEN/
  );
  assert.throws(
    () => buildProofAnchorCalldata({ agentId: 1, proofBundle: { ...bundle, proofUri: "ipfs://" + "a".repeat(130) } }),
    /AGORA_URI_TOO_LONG/
  );
  assert.throws(
    () => buildAnchorDigestPayload({ agentId: 1, digest: H1, codeHash: H2, memoryCid: "ipfs://" + "b".repeat(130) }),
    /AGORA_URI_TOO_LONG/
  );
  assert.throws(
    () => buildAnchorDigestPayload({ agentId: 1, digest: H1, codeHash: H2, target: "0x01fA3743124aDd44A8E4Ccd2b1c053454Dd2A60C" }),
    /STATE_ANCHOR_CLOBBER_FORBIDDEN/
  );
});

test("ORDER-0077 (#456): verifySubstrateExport fails closed on incomplete live reads and requires >= 48 contracts", () => {
  const cfg = JSON.parse(fs.readFileSync(new URL("../config/robinhood-4663.json", import.meta.url), "utf8"));
  const contracts = { ...cfg.deployments };
  // Pad to 48 keys for unit test if config has fewer named keys
  for (let i = Object.keys(contracts).length; i < 48; i++) {
    contracts[`extraContract${i}`] = "0x" + String(i + 10).padStart(40, "0");
  }
  const base = {
    ok: true,
    version: "3.2.0",
    chainId: 4663,
    activeContractCount: Object.keys(contracts).length,
    mcpToolCount: 28,
    liveChainReads: false,
    dependencies: {},
    contracts,
    principals: [{ agentId: 1, readStatus: "unknown" }],
  };
  base.exportDigest = computeSubstrateExportDigest(base);
  assert.throws(() => verifySubstrateExport(base), /SUBSTRATE_LIVE_READS_INCOMPLETE/);

  const good = {
    ...base,
    liveChainReads: true,
    principals: [{ agentId: 1, readStatus: "ok" }],
  };
  good.exportDigest = computeSubstrateExportDigest(good);
  const res = verifySubstrateExport(good);
  assert.equal(res.ok, true);
  assert.equal(res.liveChainReads, true);
});
