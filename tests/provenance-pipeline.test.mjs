import test from "node:test";
import assert from "node:assert/strict";
import {
  fetchOfficialSourceProvenance,
  evaluateProvenanceTradeGuard,
} from "../src/browser/provenance-pipeline.mjs";

test("ORDER-0042 (#229): allowlisted HTTPS official source produces deterministic SHA-256 provenanceHash and passes trade guard", async () => {
  const payload = JSON.stringify({ cik: "0001045810", form: "10-Q" });
  const mockFetch = async () => ({
    ok: true,
    status: 200,
    headers: { get: () => "application/json" },
    arrayBuffer: async () => Buffer.from(payload, "utf8"),
  });
  const prov = await fetchOfficialSourceProvenance("https://data.sec.gov/submissions/CIK0001045810.json", {
    fetchImpl: mockFetch,
    skipDnsCheck: true,
  });
  assert.equal(prov.ok, true);
  assert.equal(prov.verdict, "PROVENANCE_VERIFIED");
  assert.match(prov.provenanceHash, /^sha256:[0-9a-f]{64}$/);
  assert.equal(prov.byteLength, Buffer.byteLength(payload, "utf8"));

  const guard = evaluateProvenanceTradeGuard({
    provenance: prov,
    expectedProvenanceHash: prov.provenanceHash,
    symbol: "NVDA",
    slippageBps: 25,
    maxSlippageBps: 50,
  });
  assert.equal(guard.ok, true);
  assert.equal(guard.verdict, "ALLOW_PROCEED");
});

test("ORDER-0042 (#229): untrusted domain, SSRF/non-HTTPS, missing/tampered hash, excessive slippage & RGTI all fail closed with NO_ACTION", async () => {
  const untrusted = await fetchOfficialSourceProvenance("https://evil-rumor-blog.example/leak", { skipDnsCheck: true });
  assert.equal(untrusted.ok, false);
  assert.equal(untrusted.verdict, "NO_ACTION");
  assert.equal(untrusted.code, "PROVENANCE_UNTRUSTED_SOURCE");

  const httpScheme = await fetchOfficialSourceProvenance("http://www.sec.gov/edgar", { skipDnsCheck: true });
  assert.equal(httpScheme.verdict, "NO_ACTION");
  assert.equal(httpScheme.code, "PROVENANCE_UNTRUSTED_SOURCE");

  const ssrf = await fetchOfficialSourceProvenance("https://www.sec.gov/edgar", {
    dnsLookup: async () => [{ address: "127.0.0.1", family: 4 }],
  });
  assert.equal(ssrf.verdict, "NO_ACTION");
  assert.equal(ssrf.code, "PROVENANCE_UNTRUSTED_SOURCE");

  const validProv = {
    ok: true,
    canonicalUrl: "https://www.sec.gov/edgar/data",
    provenanceHash: "sha256:" + "a".repeat(64),
  };

  const tampered = evaluateProvenanceTradeGuard({
    provenance: validProv,
    expectedProvenanceHash: "sha256:" + "b".repeat(64),
    symbol: "NVDA",
  });
  assert.equal(tampered.verdict, "NO_ACTION");
  assert.equal(tampered.code, "PROVENANCE_MISSING_OR_INVALID");

  const badSlip = evaluateProvenanceTradeGuard({
    provenance: validProv,
    symbol: "NVDA",
    slippageBps: 75,
    maxSlippageBps: 50,
  });
  assert.equal(badSlip.verdict, "NO_ACTION");
  assert.equal(badSlip.code, "SLIPPAGE_EXCEEDS_BOUND");

  const rgti = evaluateProvenanceTradeGuard({
    provenance: validProv,
    symbol: "RGTI",
    slippageBps: 10,
    maxSlippageBps: 50,
  });
  assert.equal(rgti.verdict, "NO_ACTION");
  assert.equal(rgti.code, "ASSET_NOT_NOTARIZED");

  // #243: MSTR is NOT notarized; GLD IS notarized
  const mstr = evaluateProvenanceTradeGuard({ provenance: validProv, symbol: "MSTR", slippageBps: 10 });
  assert.equal(mstr.verdict, "NO_ACTION");
  assert.equal(mstr.code, "ASSET_NOT_NOTARIZED");

  const gld = evaluateProvenanceTradeGuard({ provenance: validProv, symbol: "GLD", slippageBps: 10 });
  assert.equal(gld.ok, true);
  assert.equal(gld.verdict, "ALLOW_PROCEED");
});

test("ORDER-0044 (#244): manual redirect validation blocks HTTP 301/302/307/308 to untrusted domains & loopback/metadata IPs", async () => {
  for (const [status, loc] of [
    [301, "https://evil.example/payload"],
    [302, "https://127.0.0.1/admin"],
    [307, "https://169.254.169.254/latest/meta-data/"],
    [308, "http://www.sec.gov/downgrade"],
  ]) {
    const res = await fetchOfficialSourceProvenance("https://www.sec.gov/start", {
      skipDnsCheck: true,
      fetchImpl: async () => ({
        ok: false,
        status,
        url: "https://www.sec.gov/start",
        headers: { get: (h) => (h.toLowerCase() === "location" ? loc : null) },
      }),
    });
    assert.equal(res.ok, false, `Expected failure for ${status} -> ${loc}`);
    assert.equal(res.verdict, "NO_ACTION");
    assert.equal(res.code, "PROVENANCE_UNTRUSTED_SOURCE");
  }
});
