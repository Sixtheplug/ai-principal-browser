# ORDER-0028 Signer-Worker Cutover Readiness (`#136`)

> Local branch: `fix/order-0028-signer-wave-d-cutover` (NOT pushed to `origin main`).
> Execute these exact swaps in `src/signer/signer-worker.mjs` ONLY after `ORDER-0028` deploys the 3 fresh `v3.1.1` Wave D contracts wired to active `ERC8004IdentityRegistry` (`0xa9de6799ADDa97Bf948c598E98bbF69216eE1EA5`).

## Targets to Purge (currently wired to superseded `0x29C2D5d592288ac73284e191A1396606AD1dD9A8`)
| Contract | Superseded Address |
| --- | --- |
| `StateAnchor` | `0x95a4023055d605ff095c5ae763b08e89c8592a5f` |
| `ServiceDirectory` | `0x3dca380c19dec315a785e0701c95e99a61acc400` |
| `PrincipalCreditBus` | `0x647cd5eeaa3201f801b61e6368ce776fcc73bbce` |

## Minimal Explicit 4-Byte Selector Allowlist to Preserve on New Addresses
| Contract | Allowed Selectors |
| --- | --- |
| `StateAnchor` (new) | `0xabf7d8f5` (`anchorState`) |
| `ServiceDirectory` (new) | `0x97c979e0` (`registerService`), `0xaa8e7402` (`setServiceActive`) |
| `PrincipalCreditBus` (new) | Minimal explicit repo selectors only (`openFundedRepo`, `repayFundedRepo`, `liquidateFundedRepo`) |

## Security Invariants Preserved
- Fail-closed target-scoped `WORKER_ALLOWED_SELECTORS` (`0x<40-hex>:0x<8-hex>` only — no bare 4-byte global widening `#103`).
- `NON_WIDENABLE_TARGETS` remains enforced on locked shared templates (`0xe498...1e39`, `0xe82e...a6ad`) and view-only `IntelTDXDCAPVerifier` (`0x6ebe...77d2`).
