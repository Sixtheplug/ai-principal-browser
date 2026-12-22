import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import solc from "solc";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const ROOT_DIR = path.resolve(__dirname, "..");
const CONTRACTS_DIR = path.join(ROOT_DIR, "contracts");
const ARTIFACTS_DIR = path.join(ROOT_DIR, "artifacts");

export function loadConfig() {
  return JSON.parse(fs.readFileSync(path.join(ROOT_DIR, "config/robinhood-4663.json"), "utf8"));
}

function collectSolFiles(dir, base = dir) {
  const out = {};
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      Object.assign(out, collectSolFiles(full, base));
    } else if (entry.name.endsWith(".sol")) {
      const rel = path.relative(base, full).replaceAll("\\", "/");
      out[rel] = { content: fs.readFileSync(full, "utf8") };
    }
  }
  return out;
}

export function assertNitroSourceInvariants(sources) {
  const src = sources["PrincipalBrowserPolicyModule.sol"]?.content || "";
  const stripped = src
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/\/\/.*$/gm, "");

  if (/\bblock\.prevrandao\b/.test(stripped)) {
    throw new Error("NITRO_INVARIANT_VIOLATION: block.prevrandao is constant on Robinhood Chain (4663).");
  }
  if (/\bblock\.number\b/.test(stripped)) {
    throw new Error("NITRO_INVARIANT_VIOLATION: raw block.number tracks L1 blocks; use ArbSys.arbBlockNumber().");
  }
}

export function compileAll() {
  const cfg = loadConfig();
  const sources = collectSolFiles(CONTRACTS_DIR);
  assertNitroSourceInvariants(sources);

  const input = {
    language: "Solidity",
    sources,
    settings: {
      optimizer: { enabled: true, runs: 200 },
      viaIR: true,
      outputSelection: {
        "*": {
          "*": ["abi", "evm.bytecode.object", "evm.deployedBytecode.object"],
        },
      },
    },
  };

  const output = JSON.parse(solc.compile(JSON.stringify(input)));
  const errors = (output.errors || []).filter((e) => e.severity === "error");
  if (errors.length > 0) {
    throw new Error("Solidity compilation failed:\n" + errors.map((e) => e.formattedMessage).join("\n"));
  }

  fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });
  const maxBytes = cfg.limits.maxContractBytecodeBytes;
  const compiled = {};

  for (const [fileName, fileContracts] of Object.entries(output.contracts || {})) {
    for (const [contractName, data] of Object.entries(fileContracts)) {
      const bytecode = data.evm?.bytecode?.object || "";
      const deployedBytecode = data.evm?.deployedBytecode?.object || "";
      const deployedBytes = deployedBytecode.length / 2;
      if (deployedBytes > maxBytes) {
        throw new Error(
          `CONTRACT_SIZE_LIMIT: ${contractName} deployed size ${deployedBytes} > ${maxBytes} bytes (96 KB cap on 4663).`
        );
      }
      const artifact = {
        contractName,
        sourceFile: fileName,
        abi: data.abi,
        bytecode: bytecode ? `0x${bytecode}` : "0x",
        deployedBytecode: deployedBytecode ? `0x${deployedBytecode}` : "0x",
        deployedBytes,
      };
      compiled[contractName] = artifact;
      if (bytecode) {
        fs.writeFileSync(path.join(ARTIFACTS_DIR, `${contractName}.json`), JSON.stringify(artifact, null, 2));
      }
    }
  }

  return compiled;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const compiled = compileAll();
  const mod = compiled.PrincipalBrowserPolicyModule;
  console.log(
    `Compiled ${Object.keys(compiled).length} contracts. PrincipalBrowserPolicyModule deployed size: ${mod.deployedBytes} / 98304 bytes (${((mod.deployedBytes / 98304) * 100).toFixed(1)}% of Robinhood Chain 96 KB cap).`
  );
}
