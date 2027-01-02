import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { REPUTATION_REGISTRY_4663, defaultFetchDirectory } from "../src/rails/x402-compute-client.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

test("ORDER-0056 (#349): x402-compute-client uses canonical active ERC8004ReputationRegistry & rejects revoked overrides", async () => {
  assert.equal(REPUTATION_REGISTRY_4663.toLowerCase(), "0x0850c88626e37c1ccc08d4e228cbbcf54a4a4227");
  await assert.rejects(
    () => defaultFetchDirectory({ reputationAddress: "0xD00442CB25760F23f832C495412a0e58C204f94c" }),
    /REVOKED_REPUTATION_REGISTRY/
  );
});

test("ORDER-0056 (#349): static src/** scan finds zero unexpected revoked/deprecated addresses", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "deployments/robinhood-4663.json"), "utf8"));
  const revoked = new Set(
    manifest.revokedOrDeprecatedAddressesDoNotUse.map((a) => String(typeof a === "string" ? a : a?.address || "").toLowerCase())
  );
  // Intentional denylist / blocklist / guard files that must name purged addresses to refuse them
  const GUARD_ALLOW_FILES = new Set([
    "src/signer/signer-worker.mjs",
    "src/harvester/multi-venue-router.mjs",
    "src/harvester/deterministic-harvester.mjs",
    "src/browser/swarm-coordination.mjs",
    "src/daemon.mjs",
  ]);
  const hits = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith(".mjs")) {
        const rel = path.relative(REPO_ROOT, full).replace(/\\/g, "/");
        if (GUARD_ALLOW_FILES.has(rel)) continue;
        const lines = fs.readFileSync(full, "utf8").split(/\r?\n/);
        for (let i = 0; i < lines.length; i++) {
          const line = lines[i];
          if (/revoked|deprecated|superseded|purged|denylist|blocklist/i.test(line)) continue;
          for (const m of line.match(/0x[0-9a-fA-F]{40}/g) || []) {
            if (revoked.has(m.toLowerCase())) hits.push({ rel, line: i + 1, address: m });
          }
        }
      }
    }
  };
  walk(path.join(REPO_ROOT, "src"));
  walk(path.join(REPO_ROOT, "scripts"));
  assert.deepEqual(hits, [], `Unexpected revoked addresses in src/** or scripts/**: ${JSON.stringify(hits)}`);
});

test("ORDER-0101 (#724): historical supersededV311 and ERC8004ReputationRegistry.constructorArgs[0] preserve exact 0xa9de6799... provenance", () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "deployments/robinhood-4663.json"), "utf8"));
  const v32Id = "0xa9de6799ADDa97Bf948c598E98bbF69216eE1EA5";
  assert.equal((manifest.contracts?.ERC8004ReputationRegistry || manifest.stagedOffchainPendingLiveDemand?.ERC8004ReputationRegistry)?.constructorArgs?.[0], v32Id);
  assert.equal(manifest.supersededV311?.ERC8004ReputationRegistry_0x77ae?.identityRegistry, v32Id);
  assert.equal(manifest.supersededV311?.ERC8004ReputationRegistry_0x7B2A?.identityRegistry, v32Id);
});

test("ORDER-0103 (#733): bootstrap-principal.mjs reads real config/robinhood-4663.json keys (mainnet.rpcUrl and deployments.*)", () => {
  const src = fs.readFileSync(path.join(REPO_ROOT, "scripts/bootstrap-principal.mjs"), "utf8");
  const cfg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "config/robinhood-4663.json"), "utf8"));
  assert.ok(src.includes("CONFIG_4663.mainnet?.rpcUrl"));
  assert.ok(src.includes("CONFIG_4663.deployments?.stage0StipendVault"));
  assert.ok(src.includes("CONFIG_4663.deployments?.erc8004IdentityRegistry"));
  assert.ok(src.includes("CONFIG_4663.deployments?.serviceDirectory"));
  assert.ok(src.includes("CONFIG_4663.deployments?.usdg"));
  assert.ok(cfg.mainnet?.rpcUrl && cfg.deployments?.erc8004IdentityRegistry && cfg.deployments?.serviceDirectory && cfg.deployments?.usdg);
});
