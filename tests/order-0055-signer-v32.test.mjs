import test from "node:test";
import assert from "node:assert/strict";
import { fork } from "node:child_process";
import { Wallet } from "ethers";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WORKER_PATH = path.resolve(__dirname, "../src/signer/signer-worker.mjs");
const ACTIVE_DEP = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../deployments/robinhood-4663.json"), "utf8"));

const V321_KERNEL_TEMPLATE = ACTIVE_DEP.contracts.PrincipalRiskKernelV321.address;
const SUPERSEDED_KERNEL_0047 = "0x7128419b66fbB94C4cEA7DC112C348dd160E765e";
const SUPERSEDED_FACTORY_V32 = "0x88a818196D46cA24fa942317953899D9Daf97E04";
const REFERRAL_ROUTER_0052 = "0xfC14CC7e8fF4Bb9E80896E0542078d71a3293Bfd";
const SUPERSEDED_REFERRAL_0049 = "0xd27912DbB37c2f5F8BB7C644F9d9fc6A86fBc0D2";
const SUPERSEDED_ARB_0047 = "0x86fC371c7437563EE71E59B5AA3b2e46D178042B";
const SUPERSEDED_SWARM_0045 = "0xA1259Cf8e2160A84712C3568bC88F12a22893D48";
const ESCROW_ARB_0049 = "0xc69f6dad46d274b28c501be0571f337534baaa76";
const TASK_ORDERBOOK_0049 = "0xb8929650852117fac0119fe4fde080129db5e7e6";
const MORPHO_V32 = "0xA86545Ec98Dd1FF380F6Ed2b59236D55De4A832d";
const SWARM_FACTORY = "0x63bDAf3A11D5eB9184a5E31Dcf05b7c50A87d527";
const COMPUTE_STREAM = "0xE3133b36Ba633306AD91c83dACFFA6bc9CA7F3AF";

test("ORDER-0055: signer-worker allows minimal v3.2/Phase-3 selectors, locks V321 template & blocks 99-entry denylist", async () => {
  const wallet = Wallet.createRandom();
  const child = fork(WORKER_PATH, [], {
    env: {
      ...process.env,
      AGENT_SIGNER_PRIVATE_KEY: wallet.privateKey,
      WORKER_ALLOWED_TARGETS: `${SUPERSEDED_REFERRAL_0049},${SUPERSEDED_ARB_0047},${SUPERSEDED_SWARM_0045},${SUPERSEDED_KERNEL_0047},${SUPERSEDED_FACTORY_V32}`,
      WORKER_ALLOWED_SELECTORS: `${V321_KERNEL_TEMPLATE}:0x9cae27d2,${V321_KERNEL_TEMPLATE}:0xf1fc26e2`,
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

    // 1. PrincipalRiskKernelV321 shared template MUST stay hard-blocked even with env widening
    for (const sel of ["0x9cae27d2", "0xf1fc26e2", "0x12345678"]) {
      const r = await send({
        type: "sign_and_send",
        broadcast: false,
        tx: { to: V321_KERNEL_TEMPLATE, data: sel + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
      });
      assert.equal(r.ok, false);
      assert.match(String(r.error || ""), /WORKER_POLICY_SELECTOR_DENIED/);
    }

    // 2. Superseded ORDER-0045/0047/0049/0088 targets MUST stay purged even with WORKER_ALLOWED_TARGETS
    for (const [to, sel] of [
      [SUPERSEDED_REFERRAL_0049, "0x209ab711"],
      [SUPERSEDED_ARB_0047, "0xa694fc3a"],
      [SUPERSEDED_SWARM_0045, "0xde652816"],
      [SUPERSEDED_KERNEL_0047, "0x9cae27d2"],
      [SUPERSEDED_FACTORY_V32, "0x35b837bb"],
    ]) {
      const r = await send({
        type: "sign_and_send",
        broadcast: false,
        tx: { to, data: sel + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
      });
      assert.equal(r.ok, false);
      assert.match(String(r.error || ""), /WORKER_POLICY_(?:SELECTOR_)?DENIED/);
    }

    // 3. Unallowlisted admin selectors MUST fail closed
    for (const [to, sel] of [
      [ESCROW_ARB_0049, "0x035aea30"], // setTaskOrderbook (locked)
      [MORPHO_V32, "0xcd61dd82"], // emergencyUnwind
    ]) {
      const r = await send({
        type: "sign_and_send",
        broadcast: false,
        tx: { to, data: sel + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
      });
      assert.equal(r.ok, false);
      assert.match(String(r.error || ""), /WORKER_POLICY_SELECTOR_DENIED/);
    }

    // 4. Minimal explicit Phase-3 / v3.2 selectors MUST sign cleanly
    for (const [to, sel] of [
      [REFERRAL_ROUTER_0052, "0x209ab711"], // registerReferral
      [TASK_ORDERBOOK_0049, "0x750ba03b"], // createTask
      [SWARM_FACTORY, "0xf4500675"], // createSwarm
      [COMPUTE_STREAM, "0xf0ca465a"], // createStream
    ]) {
      const ok = await send({
        type: "sign_and_send",
        broadcast: false,
        tx: { to, data: sel + pad, value: "0", chainId: 4663, nonce: 0, gasLimit: 100000, maxFeePerGas: 30000000 },
      });
      assert.equal(ok.ok, true, `${to}:${sel} failed: ${ok.error || ""}`);
    }
  } finally {
    child.kill("SIGTERM");
  }
});
