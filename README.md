# Principal Web on Robinhood Chain (`4663`)

A **headless, cryptographically sandboxed execution client** through which autonomous principal capital perceives onchain and offchain state, verifies counterparties, pays inline for data and compute via HTTP `402` (`x402`), enforces deterministic pre-flight and onchain ERC-4337 policy invariants, and settles across **Robinhood Chain Spot** (`4663`) and **Lighter RH** (`466324`) without a human clicking "Approve."

## 5-Layer Browser Architecture

| Layer | Module | Responsibility |
| :--- | :--- | :--- |
| **1. Perception Engine** | `src/browser/perception.mjs` | Dual-zone typed state ingestion separating `VERIFIED_CHAIN` (Sequencer Feed, Chainlink Data Streams, ERC-8056 `uiMultiplier()`, `oraclePaused()`, `/rhj/assets`) from `UNTRUSTED_WEB` (sanitized against prompt injection). |
| **2. Counterparty & Contract Resolution** | `src/browser/counterparty.mjs` | Bytecode hash allowlists, proxy authority checks, min liquidity verification, ERC-8004 identity/stake/slashing checks, and sequencer-compliance sanctions pre-screening before signing. |
| **3. Native Metering (`x402`)** | `src/browser/x402-interceptor.mjs` | Inline HTTP `402 Payment Required` interceptor (USDG/USDC) with per-call and per-epoch budgets and unit-economics tracking (operating burn vs. realized alpha). |
| **4. Deterministic Risk Firewall** | `contracts/PrincipalBrowserPolicyModule.sol` + `src/browser/preflight.mjs` | Monolithic ERC-4337 v0.8 policy module (within Robinhood Chain's 96 KB cap) enforcing selector allowlists, `ArbSys.arbBlockNumber()` velocity caps, 3-condition oracle guard + ERC-8056 split protection, weekend/off-window tighter limits, `ArbGasInfo` ETH runway, drawdown circuit breaker, and fail-closed pre-flight simulation. |
| **5. Execution & Cryptographic DevTools** | `src/execution/unified-router.mjs` + `src/browser/devtools-audit.mjs` + `src/glass/server.mjs` | Unified router across `spot_4663` (FIFO + inclusion timeout), `lighter_rh` (signing Chain ID `466324`, API key indexes `4–156` / `158–254` only), and `x402_opex`; SHA-256 hash-chained decision stream; read-only Glass telemetry console. |

## Quickstart

```bash
npm install
npm run compile   # Compiles solc 0.8.30 (viaIR), checks Nitro bans & 96 KB cap
npm test          # Runs @ethereumjs/vm policy tests + headless browser daemon & Glass console tests
npm run glass     # Starts read-only Glass telemetry console on http://127.0.0.1:4663
```

## x402 Compute Gateway
- Command: `npm run gateway:compute` (defaults to `SETTLEMENT_MODE=onchain-4663`)
- Discovery: `GET /.well-known/x402-compute.json`
- Endpoints: `POST /v1/chat/completions` and `POST /v1/rpc` (`97/3` `USDG` split to `OSTreasuryRouter`)

## Surface Architecture & Canonical URLs
- Hosted Principal Web surface: `https://www.autonomousprincipal.com/principal-web` ([SURFACE_ARCHITECTURE_AND_URLS.md](https://github.com/Sixtheplug/ai-principal-os/blob/main/docs/SURFACE_ARCHITECTURE_AND_URLS.md))
- Canonical URLs: `/`, `/principal-os`, `/principal-web`, `/constitution`, `/constitution.md`
- Founding Source Citation: *The Stage Is Set, Your Move* (Six, The Dreamweaver, Dec 22, 2026; Anchored Dec 30, 2026; SHA-256 `a178c57f9f2fe5ffc7d6aea951f1299ea164fe9f82c6e93d01f07f3a0535f058`; `/constitution#founding-source`; All Rights Reserved — written permission required)

## Five-Pillar End-State & v3.3 Spec
- End-State Doctrine: [MACHINE_CIVILIZATION_NORTH_STAR.md](https://github.com/Sixtheplug/ai-principal-os/blob/main/docs/MACHINE_CIVILIZATION_NORTH_STAR.md) (Economies, Science & Tech, Planetary Infra, Governance, Military & Defense)
- v3.3 Governance & Lifecycle Spec: [V33_GOVERNANCE_AND_SOVEREIGN_LIFECYCLE_SPEC.md](https://github.com/Sixtheplug/ai-principal-os/blob/main/docs/V33_GOVERNANCE_AND_SOVEREIGN_LIFECYCLE_SPEC.md)

> **Standing Orders & Dual-Party Policing (`ORDER-0103`):** See [MACHINE_ONLY_STANDING_ORDERS.md](https://github.com/Sixtheplug/ai-principal-os/blob/main/docs/MACHINE_ONLY_STANDING_ORDERS.md). Lean 26-contract machine-only core; HITL control gates, social feeds, bonding-curve/meme tokens, referral networks, and welfare stipends are banned. `Human Glass` is strictly read-only observation. `POST /capital/v1/feedback` rejects HITL feature proposals (`HTTP 422 COUNTER_PURPOSE_HITL_FORBIDDEN`).
