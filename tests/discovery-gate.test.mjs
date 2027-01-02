import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { verifyDiscoveryGate } from "../src/browser/discovery-gate.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const MANIFEST_PATH = path.resolve(__dirname, "..", "deployments", "robinhood-4663.json");

function makeMockBundle() {
  const m = JSON.parse(fs.readFileSync(MANIFEST_PATH, "utf8"));
  const gov = m.contracts.PrincipalEvolutionGovernor.address;
  const idReg = m.contracts.ERC8004IdentityRegistry.address;
  const contracts = Object.entries(m.contracts).map(([name, info]) => ({
    name,
    address: info.address,
    txHash: info.txHash || null,
    blockNumber: info.blockNumber ?? null,
    expectedBytes: Number(info.deployedBytes),
    liveBytes: Number(info.deployedBytes),
    bytecodeMatches: true,
  }));
  const gradNames = [
    "NotarizedRegistry",
    "TEEAttestationValidator",
    "OSTreasuryRouter",
    "ERC8004IdentityRegistry",
    "ERC8004ValidationRegistry",
    "DriverPackageStore",
  ];
  return {
    ok: true,
    version: "3.2.0",
    chainId: 4663,
    activeContractCount: contracts.length,
    mcpToolCount: 28,
    governorAddress: gov,
    identityRegistryAddress: idReg,
    activeRevokedOverlapCount: 0,
    revokedOrDeprecatedDigest: "sha256:test",
    contracts,
    graduationGovernance: gradNames.map((name) => ({ name, address: (m.contracts[name] || m.stagedOffchainPendingLiveDemand?.[name] || m.decommissionedLegacyDuplicates?.[name] || m.retiredCounterPurpose?.[name]).address, owner: gov, alignedToGovernor: true })),
    waveDIdentityParity: ["StateAnchor", "ServiceDirectory", "PrincipalCreditBus"].map((name) => {
      const entry = m.contracts[name] || m.stagedOffchainPendingLiveDemand?.[name];
      return { name, address: entry.address, identityRegistry: idReg, matchesActiveIdentityRegistry: true };
    }),
  };
}

function makeMockFetch(bundle, { overrideCodeBytes = {}, overrideOwner = null } = {}) {
  return async (_url, opts) => {
    const req = JSON.parse(opts.body);
    if (req.method === "eth_getCode") {
      const target = req.params[0].toLowerCase();
      const c = bundle.contracts.find((x) => x.address.toLowerCase() === target);
      const len = overrideCodeBytes[c?.name] ?? c?.expectedBytes ?? 0;
      return { ok: true, json: async () => ({ jsonrpc: "2.0", id: req.id, result: "0x" + "aa".repeat(len) }) };
    }
    if (req.method === "eth_call") {
      const data = req.params[0].data;
      if (data === "0x8da5cb5b") {
        const addr = (overrideOwner || bundle.governorAddress).slice(2).toLowerCase().padStart(64, "0");
        return { ok: true, json: async () => ({ jsonrpc: "2.0", id: req.id, result: "0x" + addr }) };
      }
      if (data === "0x134e18f4") {
        const addr = bundle.identityRegistryAddress.slice(2).toLowerCase().padStart(64, "0");
        return { ok: true, json: async () => ({ jsonrpc: "2.0", id: req.id, result: "0x" + addr }) };
      }
    }
    return { ok: true, json: async () => ({ jsonrpc: "2.0", id: req.id, result: "0x" }) };
  };
}

test("ORDER-0039 (#195): verifyDiscoveryGate passes cleanly when all 25 bytecodes, 6 owners & Wave D match", async () => {
  const bundle = makeMockBundle();
  const res = await verifyDiscoveryGate({ proof: bundle, localManifestPath: MANIFEST_PATH, fetchImpl: makeMockFetch(bundle) });
  assert.equal(res.ok, true);
  assert.deepEqual(res.violations, []);
  assert.equal(res.checkedContracts, 26);
});

test("ORDER-0039 (#195): verifyDiscoveryGate fails closed on bytecode drift, governance drift & revoked address leak", async () => {
  const bundle = makeMockBundle();
  const driftRes = await verifyDiscoveryGate({
    proof: bundle,
    localManifestPath: MANIFEST_PATH,
    fetchImpl: makeMockFetch(bundle, {
      overrideCodeBytes: { StateAnchor: 1234 },
      overrideOwner: "0x" + "1".repeat(40),
    }),
  });
  assert.equal(driftRes.ok, false);
  assert.ok(driftRes.violations.some((v) => v.startsWith("BYTECODE_MISMATCH:StateAnchor")));
  assert.ok(driftRes.violations.some((v) => v.startsWith("GOVERNANCE_DRIFT:")));

  const badBundle = makeMockBundle();
  badBundle.contracts[0].address = "0x61AD3fd6F593f9dF987Fda7e110E20d952475cF8"; // revoked v3.0.0 Governor
  const revRes = await verifyDiscoveryGate({
    proof: badBundle,
    localManifestPath: MANIFEST_PATH,
    fetchImpl: makeMockFetch(badBundle),
  });
  assert.equal(revRes.ok, false);
  assert.ok(revRes.violations.some((v) => v.startsWith("REVOKED_ADDRESS_LEAK:")));
});

test("ORDER-0040 (#212): verifyDiscoveryGate accepts honest pre-graduation INV-01 owners and tracks graduationPending", async () => {
  const bundle = makeMockBundle();
  const p1 = "0x5fFD27d236441190a93D7E8435bb21000b56b7be".toLowerCase();
  bundle.graduationGovernance = bundle.graduationGovernance.map((g) =>
    g.name === "TEEAttestationValidator" ? { ...g, owner: p1, alignedToGovernor: false } : g
  );
  const fetchPreGrad = async (_url, opts) => {
    const req = JSON.parse(opts.body);
    if (req.method === "eth_getCode") {
      const target = req.params[0].toLowerCase();
      const c = bundle.contracts.find((x) => x.address.toLowerCase() === target);
      return { ok: true, json: async () => ({ jsonrpc: "2.0", id: req.id, result: "0x" + "aa".repeat(c?.expectedBytes ?? 0) }) };
    }
    if (req.method === "eth_call" && req.params[0].data === "0x8da5cb5b") {
      const target = req.params[0].to.toLowerCase();
      const g = bundle.graduationGovernance.find((x) => x.address.toLowerCase() === target);
      const addr = (g?.owner || bundle.governorAddress).slice(2).toLowerCase().padStart(64, "0");
      return { ok: true, json: async () => ({ jsonrpc: "2.0", id: req.id, result: "0x" + addr }) };
    }
    if (req.method === "eth_call" && req.params[0].data === "0x134e18f4") {
      const addr = bundle.identityRegistryAddress.slice(2).toLowerCase().padStart(64, "0");
      return { ok: true, json: async () => ({ jsonrpc: "2.0", id: req.id, result: "0x" + addr }) };
    }
    return { ok: true, json: async () => ({ jsonrpc: "2.0", id: req.id, result: "0x" }) };
  };
  const res = await verifyDiscoveryGate({ proof: bundle, localManifestPath: MANIFEST_PATH, fetchImpl: fetchPreGrad });
  assert.equal(res.ok, true);
  assert.equal(res.graduationAlignedCount, 5);
  assert.equal(res.graduationPending.length, 1);
  assert.equal(res.graduationPending[0].name, "TEEAttestationValidator");
});
