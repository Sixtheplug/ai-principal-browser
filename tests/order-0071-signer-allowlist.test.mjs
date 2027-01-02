import test from "node:test";
import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { fileURLToPath } from "node:url";

const WORKER_PATH = fileURLToPath(new URL("../src/signer/signer-worker.mjs", import.meta.url));

const TARGETS = {
  PnLRevenueSplitter: {
    address: "0xb689d4c948e75bb6b2b479cc3d26927922e27b14",
    allowed: ["0x85020be2", "0xa0672e80", "0x5a6bd7a7", "0x90d50972", "0x4e71d92d"],
    denied: ["0x10c1964b", "0xdeadbeef"],
  },
  AtomicSubcontractEscrow: {
    address: "0x073ad9fd258b3eeb15f40f25ccf2a20b7d80fff8",
    allowed: ["0x36db6b85", "0x208afd74", "0x5f34dca1", "0x46ffbd65", "0x21a46dd5", "0x4e71d92d"],
    denied: ["0x10c1964b", "0xdeadbeef"],
  },
  ExternalGDPAccountant: {
    address: "0xbeae455f23372f430ddf33564473b2fe51037c94",
    allowed: ["0x1b00137a", "0xf55dbbe3", "0x8c2d4af5"],
    denied: ["0x10c1964b", "0xdeadbeef"],
  },
  UnderwritingSlashingVault: {
    address: "0x42cf4a72fdd8bcd21da6fae5cd7ea146a19075b0",
    allowed: [
      "0x7b0472f0", "0x9e2c8a5b", "0xa6c9ae51", "0x2b0e4440",
      "0xf0efd3ff", "0xa02ebb3f", "0x1344a014", "0x37354180",
      "0xff7d3e20", "0x9e46bc0d", "0xa7414d0f", "0x73c7b5b2",
      "0x1a7267ca",
    ],
    denied: ["0x0d89f4ba", "0x28492acc", "0xef746e99", "0x4228bd3c", "0x933ae3f8", "0x6b736ab4", "0xdeadbeef"],
  },
};

test("ORDER-0071: signer-worker allows non-Governor selectors on all 4 capital markets contracts and denies Governor/unknown selectors", async () => {
  const child = fork(WORKER_PATH, [], {
    env: {
      ...process.env,
      AGENT_SIGNER_PRIVATE_KEY: "0x" + "1".repeat(64),
      WORKER_ALLOWED_TARGETS: "",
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
        tx: {
          to,
          data: selector + "00".repeat(32),
          value: "0",
          chainId: 4663,
          nonce: 0,
          gasLimit: "100000",
          maxFeePerGas: "30000000",
          maxPriorityFeePerGas: "0",
        },
      });
    });

  try {
    for (const [name, cfg] of Object.entries(TARGETS)) {
      for (const sel of cfg.allowed) {
        const res = await sign(cfg.address, sel);
        assert.equal(res.ok, true, `${name} ${sel} should pass, got ${res.error}`);
      }
      for (const sel of cfg.denied) {
        const res = await sign(cfg.address, sel);
        assert.equal(res.ok, false, `${name} ${sel} must fail closed`);
        assert.match(String(res.error || ""), /WORKER_POLICY_SELECTOR_DENIED/);
      }
    }
  } finally {
    child.kill("SIGTERM");
  }
});
