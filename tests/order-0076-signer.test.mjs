import test from "node:test";
import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { Wallet } from "ethers";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKER_PATH = path.resolve(__dirname, "../src/signer/signer-worker.mjs");

const ORDER_0076_CASES = [
  ["ProofCarryingArtifactRegistry", "0x0ab0e8c485473d82ca8b6fe87f99bed6e68cda3d", ["0xdb5b79f8", "0xcc02d5da", "0x80ae5f13", "0xadde9b7c"]],
  ["EvolutionaryArchiveRegistry", "0x7b75038298deb1bd357fb3eca40392b7b5103317", ["0xd219497d", "0xcc14d325"]],
  ["ReplicationBountyMarket", "0x512af03223638b585bb2cd0eb46d94f353792876", ["0xe52c15b7", "0xd455b5e1", "0x8b21a097", "0x51c6384b", "0xa8034036"]],
  ["CloudLabMilestoneEscrow", "0x53f7134abd60ed3a1f19901a8b1a45ddfe4d7c85", ["0xebc568c0", "0x125cc275", "0x2835fbce", "0x126b5d0c"]],
  ["SovereignIPRoyaltyVault", "0x83c9b47a4fee3289238870f820359f8287c74eed", ["0xe2906760", "0x12c91432", "0x4d64c8ca", "0xf1147bae"]],
];

test("ORDER-0076: signer-worker allows exact 5 new contract selectors and fail-closes unknown selectors", async () => {
  const wallet = Wallet.createRandom();
  const child = fork(WORKER_PATH, [], {
    env: { ...process.env, AGENT_SIGNER_PRIVATE_KEY: wallet.privateKey },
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
    for (const [name, to, selectors] of ORDER_0076_CASES) {
      for (const sel of selectors) {
        const r = await send({
          type: "sign_and_send",
          broadcast: false,
          tx: { to, data: sel + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
        });
        assert.equal(r.ok, true, `${name} ${sel} should be allowed: ${r.error}`);
      }
      const denied = await send({
        type: "sign_and_send",
        broadcast: false,
        tx: { to, data: "0xdeadbeef" + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
      });
      assert.equal(denied.ok, false, `${name} 0xdeadbeef must fail closed`);
      assert.match(String(denied.error || ""), /WORKER_POLICY_SELECTOR_DENIED/);
    }
  } finally {
    child.kill();
  }
});
