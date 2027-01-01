import test from "node:test";
import assert from "node:assert/strict";
import {
  buildCreateStreamCalldata,
  buildCreateSwarmCalldata,
} from "../src/rails/order-0086-calldata.mjs";

test("ORDER-0091: buildCreateStreamCalldata encodes 0xf0ca465a and fails closed", () => {
  const res = buildCreateStreamCalldata({
    recipient: "0x5fFD27d236441190a93D7E8435bb21000b56b7be",
    totalAmount: 1_000_000n,
    startTime: 1800000000,
    stopTime: 1800003600,
  });
  assert.equal(res.unsignedOnly, true);
  assert.equal(res.selector, "0xf0ca465a");
  assert.equal(res.data.length, 2 + 8 + 4 * 64);

  assert.throws(() =>
    buildCreateStreamCalldata({
      recipient: "0x0000000000000000000000000000000000000000",
      totalAmount: 100n,
      startTime: 10,
      stopTime: 20,
    })
  );
  assert.throws(() =>
    buildCreateStreamCalldata({
      recipient: "0x5fFD27d236441190a93D7E8435bb21000b56b7be",
      totalAmount: 100n,
      startTime: 20,
      stopTime: 10,
    })
  );
});

test("ORDER-0091: buildCreateSwarmCalldata encodes 0xf4500675 and fails closed", () => {
  const res = buildCreateSwarmCalldata({
    memberAgentIds: [1, 2],
    quorum: 2,
    recipients: [
      "0x5fFD27d236441190a93D7E8435bb21000b56b7be",
      "0xE253C76116fdc48DC49c7D84aA9B9dD3dE5B06ba",
    ],
    sharesBps: [6000, 4000],
  });
  assert.equal(res.unsignedOnly, true);
  assert.equal(res.selector, "0xf4500675");
  assert.ok(res.data.startsWith("0xf4500675"));

  assert.throws(() =>
    buildCreateSwarmCalldata({
      memberAgentIds: [1, 2],
      quorum: 3,
      recipients: ["0x5fFD27d236441190a93D7E8435bb21000b56b7be"],
      sharesBps: [10000],
    })
  );
  assert.throws(() =>
    buildCreateSwarmCalldata({
      memberAgentIds: [1],
      quorum: 1,
      recipients: ["0x5fFD27d236441190a93D7E8435bb21000b56b7be"],
      sharesBps: [9000],
    })
  );
});
