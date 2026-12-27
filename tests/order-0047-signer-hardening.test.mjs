import test from "node:test";
import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { Wallet } from "ethers";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKER_PATH = path.resolve(__dirname, "../src/signer/signer-worker.mjs");

const NOTARIZED = "0xe3Ed39b0dFc8f9957881E5C2F60e427B4a7271fe";
const POLICY_MOD = "0xC4c2eD59D438332d5B08195C791bbf4775Cd9AF9";
const PURGED_DPS = "0x9f4F11C5c803380A9a4946E6eaA27F5f92c282D6";
const PURGED_X402 = "0x2A95107D2cc16F9D52F0C6D7BA40eb10A096C069";
const PURGED_REP = "0xD00442CB25760F23f832C495412a0e58C204f94c";
const ACTIVE_REP = "0xfC5dCD17be494A4C2d48c7C891efbC3b319a8E0a";

test("ORDER-0047 (#291): signer-worker blocks env-override widening of read-only & purged targets", async () => {
  const wallet = Wallet.createRandom();
  const child = fork(WORKER_PATH, [], {
    env: {
      ...process.env,
      AGENT_SIGNER_PRIVATE_KEY: wallet.privateKey,
      WORKER_ALLOWED_TARGETS: `${PURGED_DPS},${PURGED_X402},${PURGED_REP}`,
      WORKER_ALLOWED_SELECTORS: `${NOTARIZED}:0x12345678,${POLICY_MOD}:0x12345678`,
    },
    stdio: ["ignore", "pipe", "pipe", "ipc"],
  });
  let seq = 0;
  const send = (msg) =>
    new Promise((resolve, reject) => {
      const id = ++seq;
      const timer = setTimeout(() => { child.off("message", onMsg); reject(new Error("timeout")); }, 5000);
      const onMsg = (m) => { if (m && m.id === id) { clearTimeout(timer); child.off("message", onMsg); resolve(m); } };
      child.on("message", onMsg);
      child.send({ ...msg, id });
    });

  try {
    const pad = "00".repeat(32);
    // 1. Read-only targets MUST NOT be widenable via WORKER_ALLOWED_SELECTORS
    for (const to of [NOTARIZED, POLICY_MOD]) {
      const r = await send({
        type: "sign_and_send",
        broadcast: false,
        tx: { to, data: "0x12345678" + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
      });
      assert.equal(r.ok, false);
      assert.match(String(r.error || ""), /WORKER_POLICY_SELECTOR_DENIED/);
    }

    // 2. Purged v3.1.1 targets MUST remain blocked even when injected via WORKER_ALLOWED_TARGETS
    for (const [to, sel] of [[PURGED_DPS, "0x6ede85a1"], [PURGED_X402, "0x4766f817"], [PURGED_REP, "0x0e4603b8"]]) {
      const r = await send({
        type: "sign_and_send",
        broadcast: false,
        tx: { to, data: sel + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
      });
      assert.equal(r.ok, false);
      assert.match(String(r.error || ""), /WORKER_POLICY_DENIED/);
    }

    // 3. Active v3.1.2 target still signs valid canonical calls
    const ok = await send({
      type: "sign_and_send",
      broadcast: false,
      tx: { to: ACTIVE_REP, data: "0x0e4603b8" + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
    });
    assert.equal(ok.ok, true, ok.error || "");
  } finally {
    child.kill("SIGTERM");
  }
});
