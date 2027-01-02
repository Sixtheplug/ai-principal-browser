import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { fork } from "node:child_process";
import { fileURLToPath } from "node:url";

const WORKER_PATH = fileURLToPath(new URL("../src/signer/signer-worker.mjs", import.meta.url));
const REGISTRY = "0xe1ce2479f57a6dd4b680f4d034e8b79aa74ab829";
const RETIRED = "0xb11a5a6d82c0a8898ab9beab1f7bc4bafba62288";
const SELECTORS = ["0xa06f5174", "0xaf8e28b4", "0xd02a2dee", "0x494a6ef2", "0x08c42efd", "0xb23336c9", "0x2662951d", "0xa2256882", "0xb8ff761e"];

test("ORDER-0069: signer-worker denies the retired ResearchSandboxRegistry and allows the new one", async () => {
  const src = fs.readFileSync(WORKER_PATH, "utf8");
  assert.equal(src.toLowerCase().includes(RETIRED), false);
  const expected = `"${REGISTRY}": new Set([${SELECTORS.map((s) => `"${s}"`).join(", ")}])`;
  assert.ok(src.includes(expected));

  const child = fork(WORKER_PATH, [], {
    env: {
      ...process.env,
      AGENT_SIGNER_PRIVATE_KEY: "0x" + "1".repeat(64),
      WORKER_ALLOWED_TARGETS: RETIRED,
      WORKER_ALLOWED_SELECTORS: "",
    },
    stdio: ["ignore", "pipe", "pipe", "ipc"],
  });
  let seq = 0;
  const sign = (to, selector) =>
    new Promise((resolve, reject) => {
      const id = ++seq;
      const timer = setTimeout(() => reject(new Error("SIGNER_TIMEOUT")), 4000);
      const onMsg = (resp) => {
        if (resp?.id !== id) return;
        clearTimeout(timer);
        child.off("message", onMsg);
        resolve(resp);
      };
      child.on("message", onMsg);
      child.send({
        id,
        type: "sign_and_send",
        broadcast: false,
        tx: { to, data: selector + "00".repeat(32), value: "0", chainId: 4663, nonce: 0, gasLimit: "100000", maxFeePerGas: "30000000", maxPriorityFeePerGas: "0" },
      });
    });

  try {
    for (const selector of SELECTORS) {
      const denied = await sign(RETIRED, selector);
      assert.equal(denied.ok, false);
      assert.match(String(denied.error || ""), /WORKER_POLICY_DENIED/);
      const ok = await sign(REGISTRY, selector);
      assert.equal(ok.ok, true, `Expected ${selector} to pass, got ${ok.error}`);
    }
    const unknown = await sign(REGISTRY, "0xdeadbeef");
    assert.equal(unknown.ok, false);
    assert.match(String(unknown.error || ""), /WORKER_POLICY_SELECTOR_DENIED/);
  } finally {
    child.kill("SIGTERM");
  }
});
