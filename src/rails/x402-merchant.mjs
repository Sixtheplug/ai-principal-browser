import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { X402ReplayStore } from "./x402-replay-store.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CHAIN_CONFIG = JSON.parse(
  fs.readFileSync(path.resolve(__dirname, "..", "..", "config", "robinhood-4663.json"), "utf8")
);

export const MAINTENANCE_FEE_BPS = 300n;
export const BPS_DENOM = 10_000n;
export const CANONICAL_USDG_4663 = "0x5fc5360D0400a0Fd4f2af552ADD042D716F1d168";
export const CANONICAL_OS_TREASURY_4663 =
  CHAIN_CONFIG?.canonicalContracts4663?.OSTreasuryRouter ||
  CHAIN_CONFIG?.mainnet?.osTreasuryRouter ||
  "0x18A0a42E554877602606c981F466E72919F1B072";

const ZERO_ADDRESS_LOWER = `0x${"0".repeat(40)}`;
const BURN_ADDRESS_LOWER = `0x${"0".repeat(36)}dead`;
function collectAddressesRecursive(val, out) {
  if (typeof val === "string") {
    const ms = val.match(/0x[0-9a-fA-F]{40}/g);
    if (ms) {
      for (const a of ms) out.add(a.toLowerCase());
    }
  } else if (Array.isArray(val)) {
    for (const item of val) collectAddressesRecursive(item, out);
  } else if (val && typeof val === "object") {
    for (const v of Object.values(val)) collectAddressesRecursive(v, out);
  }
}
const revokedSet = new Set();
collectAddressesRecursive(CHAIN_CONFIG?.revokedOrDeprecatedAddressesDoNotUse, revokedSet);
for (const [k, v] of Object.entries(CHAIN_CONFIG || {})) {
  if (/^superseded/i.test(k)) collectAddressesRecursive(v, revokedSet);
}
revokedSet.delete(CANONICAL_OS_TREASURY_4663.toLowerCase());
revokedSet.delete(ZERO_ADDRESS_LOWER);
const REVOKED_LIST = [...revokedSet];

export const CANONICAL_REVOKED_DENYLIST = new Set(REVOKED_LIST);
export const DISALLOWED_MERCHANT_PRINCIPALS = new Set([
  ZERO_ADDRESS_LOWER,
  BURN_ADDRESS_LOWER,
  ...REVOKED_LIST,
]);
export const DISALLOWED_OS_TREASURIES = new Set([
  ZERO_ADDRESS_LOWER,
  BURN_ADDRESS_LOWER,
  ...REVOKED_LIST,
]);

export function validateMerchantPrincipalAddress(raw) {
  if (raw === undefined || raw === null) {
    throw new Error("MERCHANT_PRINCIPAL_NOT_CONFIGURED: principalAddress is required");
  }
  if (typeof raw !== "string") {
    throw new Error("MERCHANT_PRINCIPAL_INVALID: principalAddress must be a hex address string");
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error("MERCHANT_PRINCIPAL_NOT_CONFIGURED: principalAddress is empty");
  }
  if (!/^0x[0-9a-fA-F]{40}$/.test(trimmed)) {
    throw new Error(`MERCHANT_PRINCIPAL_INVALID: malformed principalAddress "${trimmed}"`);
  }
  const lower = trimmed.toLowerCase();
  if (lower === ZERO_ADDRESS_LOWER) {
    throw new Error("MERCHANT_PRINCIPAL_NOT_CONFIGURED: zero address is forbidden");
  }
  if (DISALLOWED_MERCHANT_PRINCIPALS.has(lower)) {
    throw new Error(`MERCHANT_PRINCIPAL_INVALID: disallowed/revoked principalAddress "${trimmed}"`);
  }
  return trimmed;
}

export function normalizeValidMerchantPrincipal(raw) {
  try {
    return validateMerchantPrincipalAddress(raw);
  } catch {
    return null;
  }
}

export function validateOsTreasuryAddress(raw, { allowNonCanonical = false } = {}) {
  if (raw === undefined) {
    return CANONICAL_OS_TREASURY_4663;
  }
  if (typeof raw !== "string") {
    throw new Error("MERCHANT_TREASURY_INVALID: osTreasuryAddress must be a hex address string");
  }
  const trimmed = raw.trim();
  if (!trimmed || !/^0x[0-9a-fA-F]{40}$/.test(trimmed)) {
    throw new Error(`MERCHANT_TREASURY_INVALID: malformed osTreasuryAddress "${trimmed}"`);
  }
  const lower = trimmed.toLowerCase();
  if (DISALLOWED_OS_TREASURIES.has(lower)) {
    throw new Error(`MERCHANT_TREASURY_INVALID: disallowed/revoked osTreasuryAddress "${trimmed}"`);
  }
  if (!allowNonCanonical && lower !== CANONICAL_OS_TREASURY_4663.toLowerCase()) {
    throw new Error(`MERCHANT_TREASURY_INVALID: non-canonical osTreasuryAddress "${trimmed}"`);
  }
  return trimmed;
}

/**
 * Ceiling-rounded 3% fee calculation: closes 0-fee dust evasion on small x402 payments.
 */
export function computeCeilMaintenanceFee(amountUnits) {
  const amount = BigInt(amountUnits);
  if (amount <= 0n) return 0n;
  return (amount * MAINTENANCE_FEE_BPS + (BPS_DENOM - 1n)) / BPS_DENOM;
}

/**
 * PrincipalMerchantRail (x402 v2): turns any AI Principal into a sovereign merchant
 * selling real-world APIs, research, or digital products with an immutable 97/3 split
 * and persistent SQLite txHash replay protection.
 */
export class PrincipalMerchantRail {
  constructor({
    principalAddress,
    osTreasuryAddress = CANONICAL_OS_TREASURY_4663,
    allowNonCanonicalTreasury = false,
    assetAddress = CANONICAL_USDG_4663,
    chainId = 4663,
    baseResourceOrigin = null,
    replayDbPath = process.env.X402_REPLAY_DB_PATH || ":memory:",
    replayStore = null,
  } = {}) {
    this.principalAddress = validateMerchantPrincipalAddress(principalAddress);
    this.osTreasuryAddress = validateOsTreasuryAddress(osTreasuryAddress, { allowNonCanonical: allowNonCanonicalTreasury });
    this.assetAddress = assetAddress;
    this.chainId = Number(chainId);
    this.baseResourceOrigin = baseResourceOrigin;
    this.replayStore = replayStore || new X402ReplayStore({ dbPath: replayDbPath });
    this.totalGrossUnits = 0n;
    this.totalPrincipalNetUnits = 0n;
    this.totalTreasuryFeeUnits = 0n;
  }

  createPaymentRequired({ resourceUrl, priceUsdg6, description = "Principal Web x402 v2 resource", maxTimeoutSec = 300 }) {
    const gross = BigInt(priceUsdg6);
    if (gross <= 0n) throw new Error("PRICE_MUST_BE_POSITIVE");
    const url = new URL(resourceUrl);
    if (this.baseResourceOrigin && url.origin !== this.baseResourceOrigin) {
      throw new Error("RESOURCE_ORIGIN_MISMATCH");
    }
    const fee = computeCeilMaintenanceFee(gross);
    const principalNet = gross - fee;

    const challenge = {
      x402Version: 2,
      network: `eip155:${this.chainId}`,
      asset: this.assetAddress,
      scheme: "exact-split-97-3",
      resource: {
        url: url.toString(),
        description,
      },
      amount: gross.toString(),
      splits: {
        principal: { to: this.principalAddress, amount: principalNet.toString(), bps: 9700 },
        osTreasury: { to: this.osTreasuryAddress, amount: fee.toString(), bps: 300, bucket: 0 },
      },
      maxTimeoutSeconds: Number(maxTimeoutSec),
    };

    const headerValue = Buffer.from(JSON.stringify(challenge), "utf8").toString("base64url");
    return {
      statusCode: 402,
      headers: { "PAYMENT-REQUIRED": headerValue },
      challenge,
    };
  }

  verifyAndRecordSettlement({ resourceUrl, paymentProof }) {
    if (!paymentProof || typeof paymentProof !== "object") {
      throw new Error("MISSING_PAYMENT_PROOF");
    }
    const url = new URL(resourceUrl);
    if (this.baseResourceOrigin && url.origin !== this.baseResourceOrigin) {
      throw new Error("RESOURCE_ORIGIN_MISMATCH");
    }
    if (paymentProof.resourceUrl !== url.toString()) {
      throw new Error("ANTI_HIJACK_RESOURCE_URL_MISMATCH");
    }
    if (paymentProof.network !== `eip155:${this.chainId}`) {
      throw new Error("NETWORK_MISMATCH");
    }
    if (String(paymentProof.asset).toLowerCase() !== this.assetAddress.toLowerCase()) {
      throw new Error("ASSET_MISMATCH");
    }

    const gross = BigInt(paymentProof.amount || "0");
    if (gross <= 0n) throw new Error("AMOUNT_MUST_BE_POSITIVE");
    const expectedFee = computeCeilMaintenanceFee(gross);
    const expectedNet = gross - expectedFee;

    const paidFee = BigInt(paymentProof.treasuryFeePaid || "0");
    const paidNet = BigInt(paymentProof.principalNetPaid || "0");
    if (paidFee < expectedFee) throw new Error("TREASURY_FEE_SHORTFALL");
    if (paidNet < expectedNet) throw new Error("PRINCIPAL_NET_SHORTFALL");
    if (String(paymentProof.treasuryRecipient || "").toLowerCase() !== this.osTreasuryAddress.toLowerCase()) {
      throw new Error("TREASURY_RECIPIENT_MISMATCH");
    }
    if (String(paymentProof.principalRecipient || "").toLowerCase() !== this.principalAddress.toLowerCase()) {
      throw new Error("PRINCIPAL_RECIPIENT_MISMATCH");
    }

    // Key replay protection STRICTLY on normalized txHash (plus optional treasuryTxHash),
    // never on txHash|url|gross|paidFee, so mutating amounts/URLs can never reuse a consumed txHash.
    const replayKeys = [];
    if (paymentProof.txHash) {
      replayKeys.push(String(paymentProof.txHash).toLowerCase());
      if (paymentProof.treasuryTxHash) {
        replayKeys.push(String(paymentProof.treasuryTxHash).toLowerCase());
      }
    } else if (paymentProof.authorizationNonce) {
      replayKeys.push(`nonce:${String(paymentProof.authorizationNonce).toLowerCase()}`);
    } else {
      throw new Error("MISSING_TX_HASH_OR_NONCE");
    }

    this.replayStore.consumeAtomic(replayKeys, {
      resourceUrl: url.toString(),
      grossUsdg6: gross.toString(),
    });

    const digest = createHash("sha256")
      .update(replayKeys.sort().join("|"))
      .digest("hex");

    this.totalGrossUnits += gross;
    this.totalPrincipalNetUnits += paidNet;
    this.totalTreasuryFeeUnits += paidFee;

    const receipt = {
      x402Version: 2,
      settled: true,
      digest: `0x${digest}`,
      gross: gross.toString(),
      principalNet: paidNet.toString(),
      treasuryFee: paidFee.toString(),
      rounding: "CEIL_300_BPS",
    };
    return {
      headers: {
        "PAYMENT-RESPONSE": Buffer.from(JSON.stringify(receipt), "utf8").toString("base64url"),
      },
      receipt,
    };
  }
}
