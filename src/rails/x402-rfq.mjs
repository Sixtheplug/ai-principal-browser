import crypto from "node:crypto";
import { verifyMessage } from "ethers";

function canonicalStringify(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalStringify).join(",")}]`;
  const keys = Object.keys(value).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(value[k])}`).join(",")}}`;
}

/**
 * Computes canonical SHA-256 digest of a principal-to-principal RFQ or x402 job dispatch payload.
 */
export function hashRfqPayload(payload) {
  const canonical = canonicalStringify(payload);
  return `0x${crypto.createHash("sha256").update(canonical).digest("hex")}`;
}

/**
 * Creates a signed RFQ / x402 job dispatch envelope.
 * `signMessageFn` should delegate to the isolated signer-worker in live mode.
 */
export async function createSignedRfq({
  fromPrincipal,
  toPrincipal = null,
  endpointUrl,
  maxUsdg6,
  jobPayload = {},
  expiresAtMs = Date.now() + 5 * 60_000,
  nonce = crypto.randomBytes(12).toString("hex"),
  chainId = 4663,
  signMessageFn,
} = {}) {
  if (typeof signMessageFn !== "function") {
    throw new Error("SIGN_MESSAGE_FN_REQUIRED");
  }
  if (!endpointUrl || !maxUsdg6) {
    throw new Error("INVALID_RFQ_PARAMS");
  }
  const payload = {
    version: "x402-rfq-v1",
    chainId: Number(chainId),
    fromPrincipal: String(fromPrincipal || "").toLowerCase(),
    toPrincipal: toPrincipal ? String(toPrincipal).toLowerCase() : null,
    endpointUrl: String(endpointUrl),
    maxUsdg6: String(maxUsdg6),
    jobPayload,
    expiresAtMs: Number(expiresAtMs),
    nonce: String(nonce),
  };
  const digest = hashRfqPayload(payload);
  const signature = await signMessageFn(digest);
  return { payload, digest, signature };
}

/**
 * Verifies a signed RFQ / x402 job dispatch envelope and rejects tampered or expired quotes.
 */
export function verifySignedRfq(envelope, { nowMs = Date.now(), expectedToPrincipal = null } = {}) {
  if (!envelope || !envelope.payload || !envelope.digest || !envelope.signature) {
    return { ok: false, error: "MALFORMED_RFQ_ENVELOPE" };
  }
  const { payload, digest, signature } = envelope;
  const recomputed = hashRfqPayload(payload);
  if (recomputed !== digest) {
    return { ok: false, error: "RFQ_DIGEST_MISMATCH" };
  }
  if (Number(payload.expiresAtMs || 0) < nowMs) {
    return { ok: false, error: "RFQ_EXPIRED" };
  }
  if (expectedToPrincipal && payload.toPrincipal && payload.toPrincipal !== String(expectedToPrincipal).toLowerCase()) {
    return { ok: false, error: "RFQ_RECIPIENT_MISMATCH" };
  }
  let recovered;
  try {
    recovered = verifyMessage(digest, signature).toLowerCase();
  } catch {
    return { ok: false, error: "RFQ_INVALID_SIGNATURE" };
  }
  if (payload.fromPrincipal && recovered !== payload.fromPrincipal.toLowerCase()) {
    return { ok: false, error: "RFQ_SIGNER_MISMATCH", recovered };
  }
  return { ok: true, signer: recovered, digest, payload };
}
