import test from "node:test";
import assert from "node:assert/strict";
import { ORDER_0098_STAGED_SELECTORS } from "../src/signer/signer-worker.mjs";

test("ORDER-0098: staged selector table covers Track A (#666, #667, #668, #669) and Track B (#429, #398/#563)", () => {
  assert.ok(ORDER_0098_STAGED_SELECTORS.DriverPackageStore.includes("0x00343c87"));
  assert.ok(ORDER_0098_STAGED_SELECTORS.EscrowArbitrator.includes("0x61ee030c"));
  assert.ok(ORDER_0098_STAGED_SELECTORS.SwarmTreasury.includes("0x5db841a5"));
  assert.ok(ORDER_0098_STAGED_SELECTORS.ERC8004IdentityRegistry.includes("0xfe28100b"));
  assert.ok(ORDER_0098_STAGED_SELECTORS.PrincipalAccountFactoryV32.includes("0x03f32fd3"));
});
