import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { verifyProofBundle, buildProofAnchorCalldata } from "../src/security/proof-checker-worker.mjs";
import { buildAnchorDigestPayload } from "../src/research/research-sandbox-runner.mjs";
import { createBrowserDaemon, restoreAndVerifySnapshot } from "../src/daemon.mjs";
import { createReadRpcFailover } from "../src/rails/read-rpc-failover.mjs";
import { computeSubstrateExportDigest, verifySubstrateExport } from "../src/browser/substrate-export.mjs";

const CFG = JSON.parse(fs.readFileSync(new URL("../config/robinhood-4663.json", import.meta.url), "utf8"));

test("ORDER-0074 (#438): proof and research anchor builders protect StateAnchor continuity slot", async () => {
  const bundle = await verifyProofBundle({
    artifactSource: "fn main() {}",
    specAssertions: ["assert!(true)"],
    leanOutput: "theorem ok : True := trivial",
    proofUri: "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi",
    verifierRunner: async () => ({ verified: true }),
  });
  const proofTx = buildProofAnchorCalldata({ agentId: 1, proofBundle: bundle });
  assert.equal(proofTx.continuitySlotProtected, true);
  assert.notEqual(proofTx.selector, "0xabf7d8f5");
  assert.notEqual(proofTx.to.toLowerCase(), CFG.deployments.stateAnchor.toLowerCase());

  const digest = "0x" + "ab".repeat(32);
  const researchTx = buildAnchorDigestPayload({ agentId: 1, digest });
  assert.equal(researchTx.continuitySlotProtected, true);
  assert.notEqual(researchTx.selector, "0xabf7d8f5");
  assert.notEqual(researchTx.to.toLowerCase(), CFG.deployments.stateAnchor.toLowerCase());
});

test("ORDER-0074 (#439, #446): runStateSyncCycle persists encrypted snapshot, backup mirror, manifest.json & valid RFC4648 CIDv1", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "apb-o74-"));
  const snapDir = path.join(tmpDir, "snapshots");
  const backupDir = path.join(tmpDir, "backup");
  const dataDir = path.join(tmpDir, "data");
  const daemon = createBrowserDaemon({
    dataDir,
    snapshotDir: snapDir,
    backupSnapshotDir: backupDir,
    autoStartStateSync: false,
    skipRpcSsrfCheck: true,
  });
  try {
    const keyHex = "11".repeat(32);
    const entry = await daemon.runStateSyncCycle({
      agentIdOverride: 1,
      stateObj: { checkpoint: "order-0074", balanceUsdg6: "5000000" },
      encryptionKeyHex: keyHex,
    });
    assert.match(entry.encryptedCid, /^ipfs:\/\/baf[a-z2-7]{10,}$/);
    assert.ok(!/[0189]/.test(entry.encryptedCid.replace("ipfs://bafybei", "")));
    assert.ok(fs.existsSync(entry.filePath));
    assert.ok(fs.existsSync(entry.backupPath));
    assert.ok(fs.existsSync(entry.manifestPath));
    assert.ok(fs.existsSync(path.join(dataDir, "ledger.sqlite")));

    const restored = restoreAndVerifySnapshot({
      snapshotDir: snapDir,
      encryptionKey: keyHex,
      expectedStateRoot: entry.stateRoot,
    });
    assert.equal(restored.ok, true);
    assert.equal(restored.stateRoot, entry.stateRoot);
    assert.equal(restored.state.checkpoint, "order-0074");
  } finally {
    daemon.shutdown();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("ORDER-0074 (#445): read-rpc-failover validates chainId/lag, fails over, enforces SSRF & fails closed", async () => {
  const primary = "https://rpc1.example.com";
  const secondary = "https://rpc2.example.com";
  const failover = createReadRpcFailover({
    rpcEndpoints: [primary, secondary],
    skipSsrfCheck: true,
    maxBlockLag: 10,
    fetchFn: async (url, init) => {
      const body = JSON.parse(init.body);
      if (url === primary) {
        return new Response(JSON.stringify({ error: { message: "rate_limited" } }), { status: 429 });
      }
      if (body.method === "eth_chainId") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: "0x1237" }), { status: 200 });
      }
      if (body.method === "eth_blockNumber") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: "0x100" }), { status: 200 });
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: body.id, result: "0x42" }), { status: 200 });
    },
  });
  const res = await failover.call("eth_getBalance", ["0x" + "00".repeat(20), "latest"]);
  assert.equal(res, "0x42");

  const allBad = createReadRpcFailover({
    rpcEndpoints: ["http://127.0.0.1:8545"],
    skipSsrfCheck: false,
    fetchFn: async () => new Response("{}", { status: 200 }),
  });
  await assert.rejects(() => allBad.call("eth_blockNumber", []), (err) => err.code === "RPC_ALL_ENDPOINTS_FAILED");
});

test("ORDER-0074 (#447): substrate-export verifies exportDigest and active contract parity fail-closed", () => {
  const contracts = {};
  for (const [k, v] of Object.entries(CFG.deployments || {})) {
    if (typeof v === "string" && /^0x[0-9a-fA-F]{40}$/.test(v)) contracts[k] = v;
  }
  while (Object.keys(contracts).length < 48) {
    contracts[`ExtraContract${Object.keys(contracts).length}`] = `0x${(Object.keys(contracts).length + 1).toString(16).padStart(40, "0")}`;
  }
  const core = {
    ok: true,
    version: "3.2.0",
    chainId: 4663,
    activeContractCount: Object.keys(contracts).length,
    mcpToolCount: 28,
    liveChainReads: true,
    dependencies: { primaryRpc: CFG.mainnet.rpcUrl },
    contracts,
    principals: [{ agentId: 1, readStatus: "ok", cidValid: false }],
  };
  const bundle = { ...core, exportDigest: computeSubstrateExportDigest(core) };
  const verified = verifySubstrateExport(bundle);
  assert.equal(verified.ok, true);

  assert.throws(
    () => verifySubstrateExport({ ...bundle, exportDigest: "0x" + "00".repeat(32) }),
    (err) => err.code === "SUBSTRATE_DIGEST_MISMATCH"
  );
});
