import { AutonomousTrybot } from "./extension-loop.mjs";

const SECRET_ENV_PATTERN = /(KEY|SECRET|TOKEN|SIGNER|SCHNORR|MNEMONIC|SEED|PASSWORD|CREDENTIAL|AUTH)/i;

// Defense-in-depth: scrub any secret-like env vars even if parent missed one.
for (const k of Object.keys(process.env)) {
  if (SECRET_ENV_PATTERN.test(k)) {
    delete process.env[k];
  }
}

const trybot = new AutonomousTrybot({ timeoutMs: 2_000 });

process.on("message", async (msg) => {
  if (!msg || typeof msg !== "object") return;
  const { id, type } = msg;
  try {
    if (type === "env_audit") {
      const envKeys = Object.keys(process.env);
      const leaked = envKeys.filter((k) => SECRET_ENV_PATTERN.test(k));
      process.send?.({ id, ok: leaked.length === 0, envKeys, leaked });
      return;
    }

    if (type === "replay") {
      const { source, fixtures = [], driverImpl = null, commitOrArtifactDigest = null, timestamp = null } = msg;
      // Rebuild fixture assertions from declarative specs (functions cannot cross IPC).
      const builtFixtures = fixtures.map((fx) => ({
        name: fx.name || "fixture",
        input: fx.input,
        assertFn:
          fx.expectEqual !== undefined
            ? (out) => JSON.stringify(out) === JSON.stringify(fx.expectEqual)
            : (out) => out !== undefined,
      }));
      const result = await trybot.replay({
        source,
        fixtures: builtFixtures,
        driverImpl,
        commitOrArtifactDigest,
        timestamp,
      });
      process.send?.({ id, ok: result.ok, result });
      return;
    }

    process.send?.({ id, ok: false, error: `UNKNOWN_WORKER_MESSAGE:${type}` });
  } catch (err) {
    process.send?.({ id, ok: false, error: err?.message || String(err) });
  }
});
