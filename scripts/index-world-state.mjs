#!/usr/bin/env node
import { WorldStateIndexer } from "../src/indexer/world-state-indexer.mjs";

const idx = new WorldStateIndexer();
const addr = process.argv.find((a) => a.startsWith("--address="))?.slice("--address=".length) || "0x01fA3743124aDd44A8E4Ccd2b1c053454Dd2A60C";
console.log(JSON.stringify({ ok: true, address: addr, cursor: idx.getCursor(addr), events: idx.queryEvents({ contractAddress: addr, limit: 10 }).length }, null, 2));
idx.close();
