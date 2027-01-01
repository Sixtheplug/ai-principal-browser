import test from "node:test";
import assert from "node:assert/strict";
import { ORDER_0096_STAGED_SELECTORS } from "../src/signer/signer-worker.mjs";

test("ORDER-0096: staged selector table covers Track A (USV/GDP) and Track B (#429 24h rotation & #398/#563 rebindPrincipalKernel)", () => {
  assert.ok(ORDER_0096_STAGED_SELECTORS.UnderwritingSlashingVault.length === 13);
  assert.ok(ORDER_0096_STAGED_SELECTORS.ExternalGDPAccountant.includes("0x4b9a6959"));
  for (const sel of ["0xfe28100b", "0xce1eb2b2", "0xb1988aef"]) {
    assert.ok(ORDER_0096_STAGED_SELECTORS.ERC8004IdentityRegistry.includes(sel), `missing rotation selector ${sel}`);
  }
  assert.ok(ORDER_0096_STAGED_SELECTORS.PrincipalAccountFactoryV32.includes("0x03f32fd3"));
});
