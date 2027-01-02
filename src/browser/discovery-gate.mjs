import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_RPC_URL = "https://rpc.mainnet.chain.robinhood.com";
const DEFAULT_PROOF_URL = "https://www.autonomousprincipal.com/capital/v1/discovery-proof.json";
const DEFAULT_LOCAL_MANIFEST = path.resolve(__dirname, "..", "..", "deployments", "robinhood-4663.json");

function decodeAddr(hex) {
  if (!hex || hex === "0x" || hex.length < 66) return null;
  return "0x" + hex.slice(-40).toLowerCase();
}

export async function verifyDiscoveryGate({
  proof = null,
  proofUrl = DEFAULT_PROOF_URL,
  localManifestPath = DEFAULT_LOCAL_MANIFEST,
  rpcUrl = DEFAULT_RPC_URL,
  fetchImpl = globalThis.fetch,
} = {}) {
  const violations = [];

  let bundle = proof;
  if (!bundle) {
    const res = await fetchImpl(proofUrl);
    if (!res.ok) {
      return { ok: false, violations: [`PROOF_HTTP_${res.status}`], checkedContracts: 0 };
    }
    bundle = await res.json();
  }

  let localManifest = null;
  if (localManifestPath && fs.existsSync(localManifestPath)) {
    localManifest = JSON.parse(fs.readFileSync(localManifestPath, "utf8"));
  }
  const revokedSet = new Set(
    (localManifest?.revokedOrDeprecatedAddressesDoNotUse || []).map((a) => String(a).toLowerCase())
  );

  const expectedContractCount = localManifest?.contracts ? Object.keys(localManifest.contracts).length : 26;
  if (bundle?.chainId !== 4663) violations.push(`BAD_CHAIN_ID:${bundle?.chainId}`);
  if (bundle?.version !== "3.2.0") violations.push(`BAD_VERSION:${bundle?.version}`);
  if (Number(bundle?.activeContractCount) !== expectedContractCount) violations.push(`BAD_CONTRACT_COUNT:${bundle?.activeContractCount}`);
  if (Number(bundle?.mcpToolCount) !== 28) violations.push(`BAD_MCP_TOOL_COUNT:${bundle?.mcpToolCount}`);
  if (bundle?.activeRevokedOverlapCount !== 0) violations.push(`ACTIVE_REVOKED_OVERLAP:${bundle?.activeRevokedOverlapCount}`);

  const contracts = Array.isArray(bundle?.contracts) ? bundle.contracts : [];
  if (contracts.length !== expectedContractCount) violations.push(`CONTRACT_LIST_LENGTH:${contracts.length}`);

  const rpc = async (method, params, id) => {
    const r = await fetchImpl(rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id, method, params }),
    });
    const j = await r.json();
    if (j.error) throw new Error(j.error.message || JSON.stringify(j.error));
    return j.result;
  };

  for (let i = 0; i < contracts.length; i++) {
    const c = contracts[i];
    const addrLower = String(c?.address || "").toLowerCase();
    if (!/^0x[0-9a-f]{40}$/.test(addrLower)) {
      violations.push(`INVALID_ADDRESS:${c?.name}:${c?.address}`);
      continue;
    }
    if (revokedSet.has(addrLower)) {
      violations.push(`REVOKED_ADDRESS_LEAK:${c?.name}:${addrLower}`);
    }
    try {
      const code = await rpc("eth_getCode", [c.address, "latest"], 100 + i);
      const liveBytes = code && code !== "0x" ? (code.length - 2) / 2 : 0;
      if (liveBytes !== Number(c.expectedBytes)) {
        violations.push(`BYTECODE_MISMATCH:${c.name}:expected=${c.expectedBytes},live=${liveBytes}`);
      }
    } catch (err) {
      violations.push(`RPC_CODE_ERROR:${c.name}:${err?.message || err}`);
    }
  }

  const expectedGov = String(bundle?.governorAddress || "").toLowerCase();
  const gradList = Array.isArray(bundle?.graduationGovernance) ? bundle.graduationGovernance : [];
  if (gradList.length < 4 || gradList.length > 6) {
    violations.push(`GRADUATION_LIST_LENGTH:${gradList.length}`);
  }
  const graduationPending = [];
  let graduationAlignedCount = 0;
  for (let i = 0; i < gradList.length; i++) {
    const g = gradList[i];
    try {
      const raw = await rpc("eth_call", [{ to: g.address, data: "0x8da5cb5b" }, "latest"], 200 + i);
      const liveOwner = decodeAddr(raw);
      const declaredOwner = g.owner ? String(g.owner).toLowerCase() : expectedGov;
      if (declaredOwner !== "pending_governance_cutover" && liveOwner !== declaredOwner) {
        violations.push(`GOVERNANCE_DRIFT:${g.name}:live=${liveOwner},declared=${declaredOwner}`);
      }
      if (liveOwner === expectedGov) {
        graduationAlignedCount += 1;
      } else {
        graduationPending.push({ name: g.name, liveOwner, expectedGov });
      }
    } catch (err) {
      violations.push(`RPC_OWNER_ERROR:${g.name}:${err?.message || err}`);
    }
  }

  const expectedId = String(bundle?.identityRegistryAddress || "").toLowerCase();
  const localRevokedSet = new Set(
    (localManifest?.revokedOrDeprecatedAddressesDoNotUse || []).map((x) =>
      String(typeof x === "string" ? x : x?.address || "").toLowerCase()
    )
  );
  const waveDList = Array.isArray(bundle?.waveDIdentityParity) ? bundle.waveDIdentityParity : [];
  const waveDPending = [];
  for (let i = 0; i < waveDList.length; i++) {
    const w = waveDList[i];
    try {
      const raw = await rpc("eth_call", [{ to: w.address, data: "0x134e18f4" }, "latest"], 300 + i);
      const liveId = decodeAddr(raw);
      if (liveId !== expectedId) {
        if (w.identityRegistry === "LEGACY_V32_PENDING_REDEPLOY" && localRevokedSet.has(liveId)) {
          waveDPending.push({ name: w.name, liveId, expectedId });
        } else {
          violations.push(`WAVED_IDENTITY_DRIFT:${w.name}:live=${liveId},expected=${expectedId}`);
        }
      }
    } catch (err) {
      violations.push(`RPC_IDREG_ERROR:${w.name}:${err?.message || err}`);
    }
  }

  return {
    ok: violations.length === 0,
    version: bundle?.version || null,
    chainId: bundle?.chainId || null,
    checkedContracts: contracts.length,
    checkedGraduation: gradList.length,
    graduationAlignedCount,
    graduationPending,
    checkedWaveD: waveDList.length,
    waveDPending,
    revokedDigest: bundle?.revokedOrDeprecatedDigest || null,
    violations,
  };
}
