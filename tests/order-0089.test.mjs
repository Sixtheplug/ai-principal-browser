import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createBrowserDaemon,
  DISALLOWED_AUDIT_ROOT_KERNEL_TARGETS,
  buildDisallowedAuditRootKernelTargets,
} from "../src/daemon.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, "..");

test("ORDER-0089 (#564): DISALLOWED_AUDIT_ROOT_KERNEL_TARGETS dynamically includes active PrincipalRiskKernelV321 and retired templates", () => {
  const dep = JSON.parse(fs.readFileSync(path.join(ROOT, "deployments", "robinhood-4663.json"), "utf8"));
  const cfg = JSON.parse(fs.readFileSync(path.join(ROOT, "config", "robinhood-4663.json"), "utf8"));
  const activeV321 = dep.contracts.PrincipalRiskKernelV321.address.toLowerCase();
  assert.ok(DISALLOWED_AUDIT_ROOT_KERNEL_TARGETS.has(activeV321), `missing active ${activeV321}`);
  assert.ok(buildDisallowedAuditRootKernelTargets().has(activeV321));
  assert.ok(DISALLOWED_AUDIT_ROOT_KERNEL_TARGETS.has("0x7128419b66fbb94c4cea7dc112c348dd160e765e"));
  for (const rev of cfg.revokedOrDeprecatedAddressesDoNotUse || []) {
    const addr = String(typeof rev === "string" ? rev : rev?.address || "").toLowerCase();
    if (addr) assert.ok(DISALLOWED_AUDIT_ROOT_KERNEL_TARGETS.has(addr), `missing revoked ${addr}`);
  }
});

test("ORDER-0089 (#564): runAuditRootAnchorCycle blocks active/retired shared templates even with broadcast=false or custom submitFn, while allowing per-principal clones", async () => {
  const dep = JSON.parse(fs.readFileSync(path.join(ROOT, "deployments", "robinhood-4663.json"), "utf8"));
  const activeV321 = dep.contracts.PrincipalRiskKernelV321.address;
  const retiredV321 = "0x7128419b66fbB94C4cEA7DC112C348dd160E765e";
  const validClone = "0xdbaB61109c603435b1c887DE2aaEB0744A6c13D9";

  const daemon = createBrowserDaemon({
    rpcUrl: "http://127.0.0.1:8545",
    executionMode: "read-only",
  });

  let submitCalls = 0;
  const customSubmit = async () => {
    submitCalls += 1;
    return { hash: "0x" + "11".repeat(32) };
  };

  // Exact #564 repro: active shared template with broadcast: false
  await assert.rejects(
    () => daemon.runAuditRootAnchorCycle({ kernelAddress: activeV321, broadcast: false }),
    /AUDIT_ROOT_INVALID_KERNEL_TARGET/
  );

  // Retired shared template with custom submitFn
  await assert.rejects(
    () => daemon.runAuditRootAnchorCycle({ kernelAddress: retiredV321, broadcast: true, submitFn: customSubmit }),
    /AUDIT_ROOT_INVALID_KERNEL_TARGET/
  );
  assert.equal(submitCalls, 0);

  // Valid per-principal clone succeeds with 0x9cae27d2 payload
  const okRes = await daemon.runAuditRootAnchorCycle({ kernelAddress: validClone, broadcast: false });
  assert.equal(okRes.kernelAddress.toLowerCase(), validClone.toLowerCase());
  assert.match(okRes.payload.data, /^0x9cae27d2/i);
});
