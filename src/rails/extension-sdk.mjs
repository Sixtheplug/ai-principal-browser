/**
 * Capability-confined Extension SDK for Principal Web.
 * Constitutional Split: userland extensions can declare read/dryrun/pricing
 * capabilities only — they can never touch keys, signing, broadcast, or kernel invariants.
 */

export const ALLOWED_CAPABILITIES = Object.freeze([
  "perception:read",
  "quote:read",
  "simulation:dryrun",
  "x402:price",
  "audit:emit",
]);

export const FORBIDDEN_CAPABILITIES = Object.freeze([
  "signer:sign",
  "tx:broadcast",
  "keys:access",
  "fs:write",
  "env:read",
  "firewall:override",
]);

export const CONSTITUTIONAL_INVARIANTS = Object.freeze({
  maintenanceFeeBps: 300,
  zeroSeizurePaths: true,
  failClosedSimulation: true,
  dualZoneIsolation: true,
});

export class ExtensionRegistry {
  constructor() {
    this.extensions = new Map();
  }

  validateManifest(manifest) {
    if (!manifest || typeof manifest !== "object") throw new Error("INVALID_MANIFEST");
    if (!manifest.id || typeof manifest.id !== "string") throw new Error("MISSING_EXTENSION_ID");
    if (!manifest.version || typeof manifest.version !== "string") throw new Error("MISSING_EXTENSION_VERSION");
    if (!Array.isArray(manifest.capabilities)) throw new Error("MISSING_CAPABILITIES_ARRAY");

    const allowed = new Set(ALLOWED_CAPABILITIES);
    const forbidden = new Set(FORBIDDEN_CAPABILITIES);
    for (const cap of manifest.capabilities) {
      if (forbidden.has(cap)) {
        throw new Error(`FORBIDDEN_CAPABILITY:${cap}`);
      }
      if (!allowed.has(cap)) {
        throw new Error(`UNKNOWN_CAPABILITY:${cap}`);
      }
    }
    if (manifest.overrideInvariants) {
      throw new Error("CONSTITUTIONAL_SPLIT_VIOLATION:extensions_cannot_override_invariants");
    }
    return true;
  }

  register(manifest, handler) {
    this.validateManifest(manifest);
    if (typeof handler !== "function") throw new Error("HANDLER_MUST_BE_FUNCTION");
    this.extensions.set(manifest.id, {
      manifest: Object.freeze({
        ...manifest,
        capabilities: Object.freeze([...manifest.capabilities]),
      }),
      handler,
      status: "REGISTERED",
    });
    return this.extensions.get(manifest.id);
  }

  get(id) {
    return this.extensions.get(id) || null;
  }

  list() {
    return Array.from(this.extensions.values()).map((e) => ({
      id: e.manifest.id,
      version: e.manifest.version,
      capabilities: e.manifest.capabilities,
      status: e.status,
    }));
  }
}
