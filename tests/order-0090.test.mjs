import test from "node:test";
import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { Wallet } from "ethers";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createBrowserDaemon, DISALLOWED_AUDIT_ROOT_KERNEL_TARGETS } from "../src/daemon.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKER_PATH = path.resolve(__dirname, "../src/signer/signer-worker.mjs");

const NEW_KERNEL_0090 = "0x80976c5F662559CB4FeB76bBb726e0C3f9A95070";
const NEW_FACTORY_0090 = "0xDb98ac5f5bCaDcb006021D4F2362239FF4504a24";
const RETIRED_KERNEL_0088 = "0xff91699a8219a0039d7641EDE3904437FC8bBd64";
const RETIRED_FACTORY_0088 = "0x5D645E499ed58d652d59A3aCfe4E95B91589aEff";
const CLONE_1 = "0xdbaB61109c603435b1c887DE2aaEB0744A6c13D9";

test("ORDER-0090 (#567): signer-worker blocks retired ORDER-0088 targets, hard-blocks legacy unscoped OpEx selectors, and allows ORDER-0090 FactoryV32", async () => {
  const wallet = Wallet.createRandom();
  const child = fork(WORKER_PATH, [], {
    env: {
      ...process.env,
      AGENT_SIGNER_PRIVATE_KEY: wallet.privateKey,
      WORKER_ALLOWED_TARGETS: `${RETIRED_KERNEL_0088},${RETIRED_FACTORY_0088}`,
      WORKER_ALLOWED_SELECTORS: `${CLONE_1}:0x230dc4fc,${CLONE_1}:0x4a777619,${NEW_KERNEL_0090}:0x9cae27d2`,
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

    // 1. Legacy unscoped selectors (0x230dc4fc, 0x4a777619) MUST fail closed even on clones with WORKER_ALLOWED_SELECTORS
    for (const sel of ["0x230dc4fc", "0x4a777619"]) {
      const r = await send({
        type: "sign_and_send",
        broadcast: false,
        tx: { to: CLONE_1, data: sel + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
      });
      assert.equal(r.ok, false);
      assert.match(String(r.error || ""), /WORKER_POLICY_SELECTOR_DENIED/);
    }

    // 2. Retired ORDER-0088 Kernel & Factory MUST stay blocked even with WORKER_ALLOWED_TARGETS
    for (const [to, sel] of [
      [RETIRED_KERNEL_0088, "0x9cae27d2"],
      [RETIRED_FACTORY_0088, "0x08b1bb13"],
    ]) {
      const r = await send({
        type: "sign_and_send",
        broadcast: false,
        tx: { to, data: sel + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
      });
      assert.equal(r.ok, false);
      assert.match(String(r.error || ""), /WORKER_POLICY_(?:SELECTOR_)?DENIED/);
    }

    // 3. New ORDER-0090 KernelV321 template MUST stay non-widenable
    const rTpl = await send({
      type: "sign_and_send",
      broadcast: false,
      tx: { to: NEW_KERNEL_0090, data: "0x9cae27d2" + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
    });
    assert.equal(rTpl.ok, false);
    assert.match(String(rTpl.error || ""), /WORKER_POLICY_SELECTOR_DENIED/);

    // 4. New ORDER-0090 FactoryV32 spawnPrincipal (0x08b1bb13) signs cleanly
    const rFac = await send({
      type: "sign_and_send",
      broadcast: false,
      tx: { to: NEW_FACTORY_0090, data: "0x08b1bb13" + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
    });
    assert.equal(rFac.ok, true, rFac.error || "");
  } finally {
    child.kill();
  }
});

test("ORDER-0090 (#564): daemon.mjs dynamically blocks new ORDER-0090 KernelV321 and retired ORDER-0088 KernelV321", async () => {
  assert.ok(DISALLOWED_AUDIT_ROOT_KERNEL_TARGETS.has(NEW_KERNEL_0090.toLowerCase()));
  assert.ok(DISALLOWED_AUDIT_ROOT_KERNEL_TARGETS.has(RETIRED_KERNEL_0088.toLowerCase()));
  const daemon = createBrowserDaemon({ rpcUrl: "http://127.0.0.1:8545", executionMode: "read-only" });
  await assert.rejects(
    () => daemon.runAuditRootAnchorCycle({ kernelAddress: NEW_KERNEL_0090, broadcast: false }),
    /AUDIT_ROOT_INVALID_KERNEL_TARGET/
  );
});
