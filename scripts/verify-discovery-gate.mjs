#!/usr/bin/env node
import { verifyDiscoveryGate } from "../src/browser/discovery-gate.mjs";

const args = process.argv.slice(2);
const proofUrlArg = args.find((a) => a.startsWith("--proof-url="));
const rpcUrlArg = args.find((a) => a.startsWith("--rpc-url="));

const result = await verifyDiscoveryGate({
  ...(proofUrlArg ? { proofUrl: proofUrlArg.slice("--proof-url=".length) } : {}),
  ...(rpcUrlArg ? { rpcUrl: rpcUrlArg.slice("--rpc-url=".length) } : {}),
});

console.log(JSON.stringify(result, null, 2));
if (!result.ok) process.exit(1);
