import test from "node:test";
import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { Wallet } from "ethers";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKER_PATH = path.resolve(__dirname, "../src/signer/signer-worker.mjs");

// Superseded v3.1.1 addresses purged in ORDER-0045
const PURGED_DPS_V311 = "0x9f4F11C5c803380A9a4946E6eaA27F5f92c282D6";
const PURGED_X402_V311 = "0x2A95107D2cc16F9D52F0C6D7BA40eb10A096C069";
const PURGED_REP_V311 = "0xD00442CB25760F23f832C495412a0e58C204f94c";

// Active v3.1.2 targets promoted in ORDER-0045
const ACTIVE_DPS_V312 = "0xBf6ac47AAF0Eb63883911e9d7A3cc14eDca125e8";
const ACTIVE_X402_V312 = "0x3baa9c7290F76c250B6Ef66dd667B8915aB0726b";
const ACTIVE_REP_V312 = "0xfC5dCD17be494A4C2d48c7C891efbC3b319a8E0a";

function spawnTestWorker() {
  const wallet = Wallet.createRandom();
  const child = fork(WORKER_PATH, [], {
    env: { ...process.env, AGENT_SIGNER_PRIVATE_KEY: wallet.privateKey },
    stdio: ["ignore", "pipe", "pipe", "ipc"],
  });
  let seq = 0;
  const send = (msg) =>
    new Promise((resolve, reject) => {
      const id = ++seq;
      const timer = setTimeout(() => {
        child.off("message", onMsg);
        reject(new Error(`Worker timeout for id=${id}`));
      }, 5000);
      const onMsg = (m) => {
        if (m && m.id === id) {
          clearTimeout(timer);
          child.off("message", onMsg);
          resolve(m);
        }
      };
      child.on("message", onMsg);
      child.send({ ...msg, id });
    });
  return { child, send };
}

test("ORDER-0045: signer-worker purges v3.1.1 targets & enforces fail-closed v3.1.2 selectors", async () => {
  const { child, send } = spawnTestWorker();
  try {
    const pad = "00".repeat(32);

    // 1. All 3 purged v3.1.1 targets MUST return WORKER_POLICY_DENIED even with valid selectors
    for (const [label, to, sel] of [
      ["DriverPackageStore v3.1.1", PURGED_DPS_V311, "0x6ede85a1"],
      ["X402SettlementProofDriver v3.1.1", PURGED_X402_V311, "0x4766f817"],
      ["ERC8004ReputationRegistry v3.1.1", PURGED_REP_V311, "0x0e4603b8"],
    ]) {
      const res = await send({
        type: "sign_and_send",
        broadcast: false,
        tx: { to, data: sel + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
      });
      assert.equal(res.ok, false, `${label} must be rejected`);
      assert.match(String(res.error || ""), /WORKER_POLICY_DENIED/, `${label} must return WORKER_POLICY_DENIED`);
    }

    // 2. 0xdeadbeef MUST return WORKER_POLICY_SELECTOR_DENIED on all 3 active v3.1.2 targets
    for (const [label, to] of [
      ["DriverPackageStore v3.1.2", ACTIVE_DPS_V312],
      ["X402SettlementProofDriver v3.1.2", ACTIVE_X402_V312],
      ["ERC8004ReputationRegistry v3.1.2", ACTIVE_REP_V312],
    ]) {
      const res = await send({
        type: "sign_and_send",
        broadcast: false,
        tx: { to, data: "0xdeadbeef" + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
      });
      assert.equal(res.ok, false, `${label} must reject 0xdeadbeef`);
      assert.match(String(res.error || ""), /WORKER_POLICY_SELECTOR_DENIED/, `${label} must return WORKER_POLICY_SELECTOR_DENIED`);
    }

    // 3. Valid canonical calls on all 3 active v3.1.2 targets MUST pass & sign cleanly
    for (const [label, to, sel] of [
      ["DriverPackageStore v3.1.2 submitPackage", ACTIVE_DPS_V312, "0x6ede85a1"],
      ["DriverPackageStore v3.1.2 claimRoyalty", ACTIVE_DPS_V312, "0x900e92c4"],
      ["X402SettlementProofDriver v3.1.2", ACTIVE_X402_V312, "0x4766f817"],
      ["ERC8004ReputationRegistry v3.1.2 postFeedback", ACTIVE_REP_V312, "0x0e4603b8"],
    ]) {
      const res = await send({
        type: "sign_and_send",
        broadcast: false,
        tx: { to, data: sel + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
      });
      assert.equal(res.ok, true, `${label} must pass policy & sign: ${res.error || ""}`);
      assert.ok(String(res.signedTx || "").startsWith("0x"), `${label} must return signedTx`);
    }
  } finally {
    child.kill();
  }
});
