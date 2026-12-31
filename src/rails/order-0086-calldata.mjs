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
