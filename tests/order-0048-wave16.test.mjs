import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { selectBestVenueRoute } from "../src/harvester/multi-venue-router.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

test("ORDER-0048 (#318): selectBestVenueRoute rejects malformed/non-finite/negative gas & profit fail-closed", () => {
  for (const badGas of ["bad", NaN, Infinity, -Infinity, null, "", "   ", -1, true, false, {}, []]) {
    const res = selectBestVenueRoute({
      quotes: [{ venue: "bad-gas-route", expectedProfitUsdg6: 1000, estimatedGasCostUsdg6: badGas }],
    });
    assert.equal(res.ok, false, `badGas=${String(badGas)} must fail closed`);
    assert.equal(res.verdict, "NO_VALID_QUOTES");
  }

  // Valid route still wins over malformed quote
  const mixed = selectBestVenueRoute({
    quotes: [
      { venue: "corrupt", expectedProfitUsdg6: 5000, estimatedGasCostUsdg6: "bad" },
      { venue: "clean", expectedProfitUsdg6: 1000, estimatedGasCostUsdg6: 250 },
    ],
  });
  assert.equal(mixed.ok, true);
  assert.equal(mixed.venue, "clean");
  assert.equal(mixed.netProfitUsdg6, 750);
});

test("ORDER-0048 (#317): browser deployments/robinhood-4663.json matches verified v3.1.2 creation gasUsed & blocks", () => {
  const dep = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../deployments/robinhood-4663.json"), "utf8"));
  assert.equal(dep.contracts.DriverPackageStore.txHash, "0x1c97696656e5f02890251d28efd64267511e05f4222fed0e57d97f88054927ed");
  assert.equal(dep.contracts.DriverPackageStore.blockNumber, 151142915);
  assert.equal(dep.contracts.DriverPackageStore.gasUsed, "1751572");

  assert.equal(dep.contracts.X402SettlementProofDriver.txHash, "0x94416ee60c0b99cb035dbd5669b92b76ad762e07ae737210a3a88aa791455b7d");
  assert.equal(dep.contracts.X402SettlementProofDriver.blockNumber, 149786024);
  assert.equal(dep.contracts.X402SettlementProofDriver.gasUsed, "555632");

  const revoked = new Set(dep.revokedOrDeprecatedAddressesDoNotUse.map((x) => String(typeof x === "string" ? x : x.address).toLowerCase()));
  assert.equal(revoked.has("0xa1259cf8e2160a84712c3568bc88f12a22893d48"), true);
  assert.equal(revoked.has("0x69bf5b779d129fac2d76c981124864cd9bfa8a41"), true);
});
