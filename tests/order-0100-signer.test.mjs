import test from "node:test";
import assert from "node:assert/strict";
import { ORDER_0100_STAGED_SELECTORS } from "../src/signer/signer-worker.mjs";

test("ORDER-0100: staged selector table covers #715 canary slash arbitration & #714 legacy import", () => {
  assert.ok(ORDER_0100_STAGED_SELECTORS.EscrowArbitrator.includes("0x1ff2075b")); // openCanarySlashDispute
  assert.ok(ORDER_0100_STAGED_SELECTORS.EscrowArbitrator.includes("0x75390ef6")); // castCanaryVote
  assert.ok(ORDER_0100_STAGED_SELECTORS.EscrowArbitrator.includes("0xfc46072c")); // resolveCanaryDispute
  assert.ok(ORDER_0100_STAGED_SELECTORS.EscrowArbitrator.includes("0xec106092")); // finalizeUnresolvedCanaryDispute
  assert.ok(ORDER_0100_STAGED_SELECTORS.ERC8004IdentityRegistry.includes("0x517fe95a")); // importLegacyPrincipals
  assert.ok(ORDER_0100_STAGED_SELECTORS.ERC8004IdentityRegistry.includes("0x29597008")); // sealLegacyImport
});
