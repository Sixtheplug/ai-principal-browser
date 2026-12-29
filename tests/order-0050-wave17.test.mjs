import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { selectBestVenueRoute } from "../src/harvester/multi-venue-router.mjs";

const REPO_ROOT = path.resolve(import.meta.dirname, "..");

const SUPERSEDED_ORDER_0045 = [
  "0xA1259Cf8e2160A84712C3568bC88F12a22893D48",
  "0x30b65AFB8C97f5C9D769FBE439AdB9B555AD7878",
  "0x2982Be95Fdd3d76B278065367138DaAF98144D1F",
  "0x2c8d71676eeC7D1316f7E8b16894bc37FD131Bc8",
  "0xf45923A05AE82ff2f13D2f22fE4df4F2fa81b427",
  "0x69Bf5B779D129FAc2D76c981124864Cd9BFa8A41",
];

const SUPERSEDED_ORDER_0047 = [
  "0x86fC371c7437563EE71E59B5AA3b2e46D178042B",
  "0xF9DA4Ec070370c5d6c47F0677778A398fF0C2BE7",
  "0xfb51014e11166e082B9BF391FD5028463F6bB793",
];

test("ORDER-0050 (#328): selectBestVenueRoute fails closed on invalid allocation cap parameters", () => {
  const quotes = [{ venue: "uniswap", expectedProfitUsdg6: 5000, estimatedGasCostUsdg6: 100 }];
  const badValues = ["bad", Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, -1, null, "", "   ", {}, [], true, false];

  for (const bad of badValues) {
    const rTarget = selectBestVenueRoute({ quotes, targetAllocationBps: bad, maxSingleAssetBps: 2000 });
    assert.equal(rTarget.ok, false, `expected reject for targetAllocationBps=${String(bad)}`);
    assert.equal(rTarget.verdict, "REJECTED_ALLOCATION_CAP", `wrong verdict for targetAllocationBps=${String(bad)}`);

    const rMax = selectBestVenueRoute({ quotes, targetAllocationBps: 500, maxSingleAssetBps: bad });
    assert.equal(rMax.ok, false, `expected reject for maxSingleAssetBps=${String(bad)}`);
    assert.equal(rMax.verdict, "REJECTED_ALLOCATION_CAP", `wrong verdict for maxSingleAssetBps=${String(bad)}`);
  }

  const ok = selectBestVenueRoute({ quotes, targetAllocationBps: "1000", maxSingleAssetBps: "2000" });
  assert.equal(ok.ok, true);
  assert.equal(ok.verdict, "ROUTE_SELECTED");
  assert.equal(ok.venue, "uniswap");

  const overCap = selectBestVenueRoute({ quotes, targetAllocationBps: 2001, maxSingleAssetBps: 2000 });
  assert.equal(overCap.ok, false);
  assert.equal(overCap.verdict, "REJECTED_ALLOCATION_CAP");
});

test("ORDER-0050/0053/0059/0060/0064/0069/0075 (#327/#337/#338/#351): browser manifests nest all superseded addresses (109 total)", () => {
  const dep = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "deployments/robinhood-4663.json"), "utf8"));
  const cfg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "config/robinhood-4663.json"), "utf8"));

  assert.equal(dep.revokedOrDeprecatedAddressesDoNotUse.length, 109);
  assert.equal(cfg.revokedOrDeprecatedAddressesDoNotUse.length, 109);

  const depSet = new Set(dep.revokedOrDeprecatedAddressesDoNotUse.map((a) => a.toLowerCase()));
  const cfgSet = new Set(cfg.revokedOrDeprecatedAddressesDoNotUse.map((a) => a.toLowerCase()));

  for (const addr of [
    ...SUPERSEDED_ORDER_0045,
    ...SUPERSEDED_ORDER_0047,
    "0xd27912DbB37c2f5F8BB7C644F9d9fc6A86fBc0D2",
    "0x6ebe09b4deB346403D2E40245087C4FDbE2E77D2",
    "0x891876aae06d7a377Edc1902982FE097DF775424",
    "0xf470f70384CD509b987EECe71131B04117c4C1e4",
    "0x53bdB39f117B1759767BdaD98b47dAA45e2b5029",
    "0xC4c2eD59D438332d5B08195C791bbf4775Cd9AF9",
    "0xCD614c48b687128F8eC18d64954B21bCa445a906",
  ]) {
    assert.equal(depSet.has(addr.toLowerCase()), true, `deployments missing ${addr}`);
    assert.equal(cfgSet.has(addr.toLowerCase()), true, `config missing ${addr}`);
  }
});
