import { fail, uintWord } from "./capital-rails-common.mjs";

function bytes32Word(hex, label) {
  const s = String(hex || "").toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(s) || /^0x0{64}$/.test(s)) {
    fail("INVALID_BYTES32", `${label} must be non-zero bytes32`);
  }
  return s.slice(2);
}

function sig65Hex(sig, label) {
  const s = String(sig || "").toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{130}$/.test(s)) {
    fail("INVALID_SIGNATURE", `${label} must be 65-byte ECDSA signature`);
  }
  return s;
}

function encodeDynamicBytes(hexNoPrefix) {
  const byteLen = hexNoPrefix.length / 2;
  const padLen = Math.ceil(byteLen / 32) * 32;
  const padded = hexNoPrefix.padEnd(padLen * 2, "0");
  return uintWord(byteLen) + padded;
}

export function buildDeliverComputeV2Calldata({ reservationId, deliveryProofHash }) {
  const id = BigInt(String(reservationId ?? ""));
  if (id < 1n) fail("INVALID_RESERVATION_ID", "reservationId >= 1 required");
  return {
    unsignedOnly: true,
    selector: "0xa7414d0f",
    method: "deliverCompute(uint256,bytes32)",
    data: "0xa7414d0f" + uintWord(id) + bytes32Word(deliveryProofHash, "deliveryProofHash"),
  };
}

export function buildCancelComputeStreamCalldata({ reservationId }) {
  const id = BigInt(String(reservationId ?? ""));
  if (id < 1n) fail("INVALID_RESERVATION_ID", "reservationId >= 1 required");
  return {
    unsignedOnly: true,
    selector: "0x73c7b5b2",
    method: "cancelComputeStream(uint256)",
    data: "0x73c7b5b2" + uintWord(id),
  };
}

export function buildVerifyProofArtifactCalldata({ proofId, checkerReceiptHash, verifierSig }) {
  const sigHex = sig65Hex(verifierSig, "verifierSig");
  const head = bytes32Word(proofId, "proofId") + bytes32Word(checkerReceiptHash, "checkerReceiptHash") + uintWord(96n);
  return {
    unsignedOnly: true,
    selector: "0xcc02d5da",
    method: "verifyProofArtifact(bytes32,bytes32,bytes)",
    data: "0xcc02d5da" + head + encodeDynamicBytes(sigHex),
  };
}

export function buildSubmitAssayV2Calldata({ escrowId, observedSpecHash, milestoneDigest, passed, labSig }) {
  const id = BigInt(String(escrowId ?? ""));
  if (id < 1n) fail("INVALID_ESCROW_ID", "escrowId >= 1 required");
  if (passed !== true) fail("ASSAY_DID_NOT_PASS", "passed must be true");
  const sigHex = sig65Hex(labSig, "labSig");
  const head =
    uintWord(id) +
    bytes32Word(observedSpecHash, "observedSpecHash") +
    bytes32Word(milestoneDigest, "milestoneDigest") +
    uintWord(1n) +
    uintWord(160n);
  return {
    unsignedOnly: true,
    selector: "0x125cc275",
    method: "submitAssay(uint256,bytes32,bytes32,bool,bytes)",
    data: "0x125cc275" + head + encodeDynamicBytes(sigHex),
  };
}

function addressWord(addr, label) {
  const s = String(addr || "").toLowerCase();
  if (!/^0x[0-9a-f]{40}$/.test(s) || /^0x0{40}$/.test(s)) {
    fail("INVALID_ADDRESS", `${label} must be non-zero 20-byte address`);
  }
  return s.slice(2).padStart(64, "0");
}

function encodeUintArray(values) {
  return uintWord(values.length) + values.map((v) => uintWord(v)).join("");
}

function encodeAddressArray(values) {
  return uintWord(values.length) + values.map((v) => addressWord(v, "recipient")).join("");
}

export function buildCreateStreamCalldata({ recipient, totalAmount, startTime, stopTime }) {
  const recipWord = addressWord(recipient, "recipient");
  const amt = BigInt(String(totalAmount ?? ""));
  const start = BigInt(String(startTime ?? ""));
  const stop = BigInt(String(stopTime ?? ""));
  if (amt <= 0n) fail("INVALID_AMOUNT", "totalAmount > 0 required");
  if (stop <= start) fail("INVALID_WINDOW", "stopTime > startTime required");
  return {
    unsignedOnly: true,
    selector: "0xf0ca465a",
    method: "createStream(address,uint256,uint64,uint64)",
    data: "0xf0ca465a" + recipWord + uintWord(amt) + uintWord(start) + uintWord(stop),
  };
}

export function buildCreateSwarmCalldata({ memberAgentIds, quorum, recipients, sharesBps }) {
  if (!Array.isArray(memberAgentIds) || memberAgentIds.length === 0) {
    fail("INVALID_MEMBERS", "memberAgentIds must be non-empty");
  }
  if (!Array.isArray(recipients) || !Array.isArray(sharesBps) || recipients.length === 0 || recipients.length !== sharesBps.length) {
    fail("INVALID_SPLITS", "recipients and sharesBps must be non-empty arrays of equal length");
  }
  const q = BigInt(String(quorum ?? ""));
  if (q < 1n || q > BigInt(memberAgentIds.length)) {
    fail("INVALID_QUORUM", "quorum must be between 1 and memberAgentIds.length");
  }
  const memberIds = memberAgentIds.map((id) => {
    const n = BigInt(String(id));
    if (n < 1n) fail("INVALID_AGENT_ID", "memberAgentIds must be >= 1");
    return n;
  });
  let totalBps = 0n;
  const bpsWords = sharesBps.map((b) => {
    const n = BigInt(String(b));
    if (n < 0n || n > 10000n) fail("INVALID_BPS", "sharesBps element out of range");
    totalBps += n;
    return n;
  });
  if (totalBps !== 10000n) fail("INVALID_BPS_SUM", "sharesBps must sum to 10000");

  const encMembers = encodeUintArray(memberIds);
  const encRecipients = encodeAddressArray(recipients);
  const encBps = encodeUintArray(bpsWords);

  const off0 = 4 * 32;
  const off1 = off0 + encMembers.length / 2;
  const off2 = off1 + encRecipients.length / 2;
  const head = uintWord(off0) + uintWord(q) + uintWord(off1) + uintWord(off2);

  return {
    unsignedOnly: true,
    selector: "0xf4500675",
    method: "createSwarm(uint256[],uint256,address[],uint16[])",
    data: "0xf4500675" + head + encMembers + encRecipients + encBps,
  };
}
