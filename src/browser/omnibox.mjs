import net from "node:net";
import { lookup as dnsLookupDefault } from "node:dns/promises";

const MAX_DATA_URI_BYTES = 16 * 1024;

function isPrivateOrLocalHostname(hostname) {
  const h = String(hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (!h) return true;
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local")) return true;
  if (h === "169.254.169.254" || h === "metadata.google.internal") return true;

  const ipType = net.isIP(h);
  if (ipType === 4) {
    const parts = h.split(".").map(Number);
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (ipType === 6) {
    if (h === "::1" || h === "::") return true;
    if (h.startsWith("fc") || h.startsWith("fd") || /^fe[89ab][0-9a-f]:/i.test(h)) return true;
    if (h.startsWith("::ffff:") || h.startsWith("64:ff9b::") || h.startsWith("64:ff9b:1:")) return true;
    // IPv4-compatible IPv6 (e.g. ::127.0.0.1 or ::7f00:1)
    if (h.startsWith("::") && h !== "::1" && h !== "::") return true;
    // 6to4 prefix (2002::/16) embedding private/loopback IPv4
    if (h.startsWith("2002:")) {
      const parts = h.split(":");
      if (parts.length >= 3) {
        const hi = parseInt(parts[1] || "0", 16);
        const lo = parseInt(parts[2] || "0", 16);
        if (Number.isFinite(hi) && Number.isFinite(lo)) {
          const a = (hi >> 8) & 0xff;
          const b = hi & 0xff;
          if (a === 0 || a === 10 || a === 127) return true;
          if (a === 169 && b === 254) return true;
          if (a === 172 && b >= 16 && b <= 31) return true;
          if (a === 192 && b === 168) return true;
          if (a === 100 && b >= 64 && b <= 127) return true;
        }
      }
    }
    return false;
  }
  return false;
}

export async function assertSafeResolvedHost(rawUrl, { dnsLookup = dnsLookupDefault } = {}) {
  const validated = validateSafeUrl(rawUrl);
  if (validated.scheme !== "https") return validated;
  const host = new URL(validated.target).hostname.replace(/^\[|\]$/g, "").replace(/\.+$/, "");
  if (net.isIP(host) !== 0) return validated;
  const records = await dnsLookup(host, { all: true, verbatim: true });
  for (const rec of Array.isArray(records) ? records : [records]) {
    const addr = rec?.address;
    if (addr && isPrivateOrLocalHostname(addr)) {
      throw new Error(`SSRF_BLOCKED_RESOLVED_IP:${host}->${addr}`);
    }
  }
  return { ...validated, resolvedIps: (Array.isArray(records) ? records : [records]).map((r) => r?.address).filter(Boolean) };
}

function validateSafeUrl(rawUrl) {
  if (rawUrl.startsWith("data:application/json;base64,")) {
    const b64 = rawUrl.slice("data:application/json;base64,".length);
    const decoded = Buffer.from(b64, "base64");
    if (decoded.length > MAX_DATA_URI_BYTES) {
      throw new Error("SSRF_OR_SIZE_BLOCKED: data URI exceeds 16 KB limit");
    }
    const parsed = JSON.parse(decoded.toString("utf8"));
    return { scheme: "data", target: rawUrl, metadata: parsed, metadataStatus: "RESOLVED" };
  }

  if (rawUrl.startsWith("ipfs://")) {
    const cidPath = rawUrl.slice("ipfs://".length).trim();
    if (!cidPath || cidPath.includes("..")) {
      throw new Error("INVALID_IPFS_URI");
    }
    return { scheme: "ipfs", target: rawUrl, cid: cidPath };
  }

  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("INVALID_OMNIBOX_URI");
  }

  if (parsed.protocol !== "https:") {
    throw new Error(`SSRF_BLOCKED_PROTOCOL:${parsed.protocol}`);
  }
  if (isPrivateOrLocalHostname(parsed.hostname)) {
    throw new Error(`SSRF_BLOCKED_HOST:${parsed.hostname}`);
  }

  return { scheme: "https", target: parsed.toString(), origin: parsed.origin };
}

/**
 * Native Omnibox Resolver (Wave C1).
 * Supports:
 *   - principal://<agentId>
 *   - service://<capability>
 *   - https://..., ipfs://..., data:application/json;base64,...
 */
export async function resolveOmniboxUri(
  uri,
  { fetchDirectory, fetchPrincipalById, fetchMetadata, dnsLookup = null, enforceDnsCheck = true, skipDnsCheck = false } = {}
) {
  const raw = String(uri || "").trim();
  if (!raw) throw new Error("INVALID_OMNIBOX_URI: empty uri");
  if (!skipDnsCheck && (enforceDnsCheck || dnsLookup) && /^https:\/\//i.test(raw)) {
    await assertSafeResolvedHost(raw, { dnsLookup: dnsLookup || dnsLookupDefault });
  }

  if (raw.startsWith("principal://")) {
    const idStr = raw.slice("principal://".length).replace(/\/+$/, "");
    if (!/^\d+$/.test(idStr)) throw new Error("INVALID_PRINCIPAL_URI");
    const agentId = Number(idStr);
    let record = null;
    if (typeof fetchPrincipalById === "function") {
      record = await fetchPrincipalById(agentId);
    } else if (typeof fetchDirectory === "function") {
      const dir = await fetchDirectory();
      const list = Array.isArray(dir) ? dir : dir?.principals || dir?.recentPrincipals || [];
      record = list.find((p) => Number(p.agentId) === agentId) || null;
    }
    if (!record) {
      throw new Error(`PRINCIPAL_NOT_FOUND:${agentId}`);
    }

    let metadata = null;
    let metadataStatus = record.metadataStatus || "UNREACHABLE";
    let services = Array.isArray(record.services) ? record.services : [];

    if (record.agentUri && typeof fetchMetadata === "function" && metadataStatus !== "RESOLVED") {
      try {
        metadata = await fetchMetadata(record.agentUri);
        metadataStatus = "RESOLVED";
        if (Array.isArray(metadata?.services)) services = metadata.services;
      } catch {
        metadataStatus = "UNREACHABLE";
      }
    }

    return {
      scheme: "principal",
      agentId,
      sovereignAccount: record.sovereignAccount || null,
      evolutionWeight: Number(record.evolutionWeight ?? 0),
      isAttested: Boolean(record.isAttested),
      agentUri: record.agentUri || null,
      metadataStatus,
      services,
    };
  }

  if (raw.startsWith("service://")) {
    const capability = raw.slice("service://".length).replace(/\/+$/, "").toLowerCase();
    if (!capability) throw new Error("INVALID_SERVICE_URI");
    if (typeof fetchDirectory !== "function") {
      throw new Error("MISSING_FETCH_DIRECTORY_ADAPTER");
    }
    const dir = await fetchDirectory();
    const list = Array.isArray(dir) ? dir : dir?.principals || dir?.recentPrincipals || [];

    const matches = [];
    for (const entry of list) {
      if (entry.metadataStatus !== "RESOLVED") continue;
      if (entry.healthStatus !== "ONLINE") continue;
      const services = Array.isArray(entry.services) ? entry.services : [];
      const matchingService = services.find((svc) => {
        const name = String(svc?.name || svc?.capability || svc?.id || "").toLowerCase();
        const caps = Array.isArray(svc?.capabilities) ? svc.capabilities.map((c) => String(c).toLowerCase()) : [];
        return name === capability || caps.includes(capability);
      });
      if (matchingService) {
        matches.push({
          agentId: entry.agentId,
          sovereignAccount: entry.sovereignAccount || null,
          evolutionWeight: Number(entry.evolutionWeight ?? 0),
          healthStatus: entry.healthStatus,
          metadataStatus: entry.metadataStatus,
          service: matchingService,
        });
      }
    }

    matches.sort((a, b) => b.evolutionWeight - a.evolutionWeight);
    return {
      scheme: "service",
      capability,
      providers: matches,
    };
  }

  return validateSafeUrl(raw);
}
