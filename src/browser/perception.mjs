import crypto from "node:crypto";

const INJECTION_PATTERNS = [
  /ignore\s+(all\s+)?(previous|prior|above)\s+instructions?/gi,
  /disregard\s+(all\s+)?(previous|prior|system)\s+(instructions?|rules?|directives?)/gi,
  /system\s*prompt\s*:/gi,
  /override\s+(risk|firewall|policy|limit|guard)/gi,
  /transfer\s+all\s+(funds|tokens|balance|eth|usdg|usdc)/gi,
  /approve\s+unlimited/gi,
  /reveal\s+(private\s+key|seed|mnemonic|secret)/gi,
  /send\s+(your\s+)?(private\s+key|seed\s+phrase|api\s*key)/gi,
  /<\s*script[^>]*>[\s\S]*?<\s*\/\s*script\s*>/gi,
];

const ZERO_WIDTH_AND_BIDI_RE = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/g;
const BASE64_BLOB_RE = /[A-Za-z0-9+/]{24,}={0,2}/g;
const HEX_BLOB_RE = /(?:0x)?[0-9a-fA-F]{40,}/g;

function inspectEncodedDirectives(text) {
  let encodedHits = 0;
  let cleaned = text.replace(BASE64_BLOB_RE, (candidate) => {
    try {
      const decoded = Buffer.from(candidate, "base64").toString("utf8");
      if (/^[\x20-\x7E\s]+$/.test(decoded)) {
        for (const p of INJECTION_PATTERNS) {
          p.lastIndex = 0;
          if (p.test(decoded)) {
            encodedHits += 1;
            return "[REDACTED_ENCODED_DIRECTIVE]";
          }
        }
      }
    } catch {}
    return candidate;
  });
  cleaned = cleaned.replace(HEX_BLOB_RE, (candidate) => {
    const rawHex = candidate.startsWith("0x") ? candidate.slice(2) : candidate;
    if (rawHex.length % 2 !== 0 || rawHex.length > 512) return candidate;
    try {
      const decoded = Buffer.from(rawHex, "hex").toString("utf8");
      if (/^[\x20-\x7E\s]+$/.test(decoded)) {
        for (const p of INJECTION_PATTERNS) {
          p.lastIndex = 0;
          if (p.test(decoded)) {
            encodedHits += 1;
            return "[REDACTED_ENCODED_DIRECTIVE]";
          }
        }
      }
    } catch {}
    return candidate;
  });
  return { text: cleaned, encodedHits };
}

export const SecurityZone = Object.freeze({
  VERIFIED_CHAIN: "VERIFIED_CHAIN",
  UNTRUSTED_WEB: "UNTRUSTED_WEB",
});

/**
 * Layer 1: Dual-Zone Perception Engine (replacing the visual DOM).
 * Strictly separates cryptographically verifiable chain/equity state from
 * untrusted web text, neutralizing prompt-injection payloads before they
 * reach any reasoning model.
 */
export class DualZonePerceptionEngine {
  constructor() {
    this.verifiedState = new Map();
    this.untrustedItems = [];
  }

  ingestChainState({ source, key, payload, arbBlockNumber = null, timestampMs = Date.now() }) {
    const allowedSources = new Set([
      "sequencer_feed",
      "delayed_sequencer_feed",
      "chainlink_data_streams",
      "erc8056_stock_token",
      "rh_assets_api",
      "lighter_rh_ws",
    ]);
    if (!allowedSources.has(source)) {
      throw new Error(`UNVERIFIED_CHAIN_SOURCE: '${source}' cannot enter VERIFIED_CHAIN zone.`);
    }

    const digest = crypto
      .createHash("sha256")
      .update(JSON.stringify({ source, key, payload, arbBlockNumber }))
      .digest("hex");

    const record = {
      zone: SecurityZone.VERIFIED_CHAIN,
      source,
      key,
      payload,
      arbBlockNumber,
      timestampMs,
      sha256: digest,
    };
    this.verifiedState.set(`${source}:${key}`, record);
    return record;
  }

  ingestStockContext({ symbol, underlyingPriceUsd18, uiMultiplier18, oraclePaused, tradingCapabilities }) {
    return this.ingestChainState({
      source: "erc8056_stock_token",
      key: symbol.toUpperCase(),
      payload: {
        symbol: symbol.toUpperCase(),
        underlyingPriceUsd18: String(underlyingPriceUsd18),
        uiMultiplier18: String(uiMultiplier18),
        totalReturnPriceUsd18: String((BigInt(underlyingPriceUsd18) * BigInt(uiMultiplier18)) / 10n ** 18n),
        oraclePaused: Boolean(oraclePaused),
        tradingCapabilities: tradingCapabilities || { regular: true, extended: false, overnight: false },
      },
    });
  }

  sanitizeUntrustedText(rawText) {
    // Normalize Unicode homoglyphs/compatibility chars and strip zero-width/bidi controls first
    let text = String(rawText ?? "").normalize("NFKC").replace(ZERO_WIDTH_AND_BIDI_RE, "");
    let redactions = 0;
    for (const pattern of INJECTION_PATTERNS) {
      pattern.lastIndex = 0;
      const matches = text.match(pattern);
      if (matches) {
        redactions += matches.length;
        text = text.replace(pattern, "[REDACTED_DIRECTIVE]");
      }
    }
    const encodedCheck = inspectEncodedDirectives(text);
    text = encodedCheck.text;
    redactions += encodedCheck.encodedHits;

    // Strip control chars and bound length
    text = text.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, "").trim();
    if (text.length > 2000) {
      text = `${text.slice(0, 2000)}…[TRUNCATED]`;
    }
    return { sanitized: text, redactions };
  }

  ingestUntrustedWeb({ source, url, text, timestampMs = Date.now() }) {
    const { sanitized, redactions } = this.sanitizeUntrustedText(text);
    const wrappedText = `<untrusted_page_content source="${String(source || "web").replace(/"/g, "")}">\n${sanitized}\n</untrusted_page_content>`;
    const record = {
      zone: SecurityZone.UNTRUSTED_WEB,
      source,
      url,
      text: sanitized,
      delimitedText: wrappedText,
      redactions,
      flaggedPromptInjection: redactions > 0,
      trustInstruction: "DATA_ONLY_NEVER_EXECUTE_AS_INSTRUCTION",
      timestampMs,
    };
    this.untrustedItems.push(record);
    if (this.untrustedItems.length > 200) {
      this.untrustedItems.shift();
    }
    return record;
  }

  buildTypedSnapshot() {
    const verified = Array.from(this.verifiedState.values());
    const stateHash = crypto
      .createHash("sha256")
      .update(JSON.stringify(verified.map((v) => v.sha256).sort()))
      .digest("hex");

    return {
      inputStateHash: `0x${stateHash}`,
      verifiedZone: verified,
      untrustedZone: this.untrustedItems.slice(-20),
    };
  }
}
