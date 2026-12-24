import { fork } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";

const WORKER_PATH = path.join(path.dirname(fileURLToPath(import.meta.url)), "isolated-sandbox-worker.mjs");

export const DEFAULT_SANDBOX_TIMEOUT_MS = 2_000;
export const DEFAULT_SANDBOX_MEMORY_LIMIT_BYTES = 16 * 1024 * 1024; // 16 MB
export const DEFAULT_SANDBOX_STACK_LIMIT_BYTES = 512 * 1024; // 512 KB

/**
 * Executes untrusted JS inside a QuickJS WASM isolate spawned in a dedicated child
 * process with `env: {}` (completely stripped of host env vars & secrets).
 * All data crosses the boundary strictly as JSON strings over IPC.
 * Parent enforces a hard wall-clock timeout with SIGKILL.
 */
export function runInIsolatedSandbox({
  code,
  input = null,
  globals = null,
  timeoutMs = DEFAULT_SANDBOX_TIMEOUT_MS,
  memoryLimitBytes = DEFAULT_SANDBOX_MEMORY_LIMIT_BYTES,
  maxStackSizeBytes = DEFAULT_SANDBOX_STACK_LIMIT_BYTES,
} = {}) {
  if (typeof code !== "string" || code.trim().length === 0) {
    return Promise.reject(new Error("EMPTY_SOURCE"));
  }
  const inputJson = JSON.stringify(input === undefined ? null : input);
  const globalsJson = globals !== null && globals !== undefined ? JSON.stringify(globals) : null;

  return new Promise((resolve, reject) => {
    let settled = false;
    const child = fork(WORKER_PATH, [], {
      env: {}, // Strip ALL host env vars (UPSTREAM_LLM_API_KEY, signing keys, tokens, etc.)
      stdio: ["ignore", "pipe", "pipe", "ipc"],
    });

    const cleanup = () => {
      clearTimeout(timer);
      if (!child.killed && child.exitCode === null) {
        try {
          child.kill("SIGKILL");
        } catch {}
      }
    };

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error(`SANDBOX_TIMEOUT:${timeoutMs}ms`));
    }, Number(timeoutMs));

    child.on("message", (msg) => {
      if (settled) return;
      settled = true;
      cleanup();
      if (!msg || !msg.ok) {
        return reject(new Error(msg?.error || "SANDBOX_EXECUTION_ERROR"));
      }
      try {
        const parsed = msg.resultJson === undefined ? null : JSON.parse(msg.resultJson);
        resolve(parsed);
      } catch (err) {
        reject(new Error(`SANDBOX_JSON_PARSE_ERROR:${err?.message || err}`));
      }
    });

    child.on("error", (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      reject(new Error(`SANDBOX_PROCESS_ERROR:${err?.message || err}`));
    });

    child.on("exit", (exitCode, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new Error(`SANDBOX_EXITED_UNEXPECTEDLY:code=${exitCode},signal=${signal}`));
    });

    child.send({
      code,
      inputJson,
      globalsJson,
      memoryLimitBytes,
      maxStackSizeBytes,
    });
  });
}
