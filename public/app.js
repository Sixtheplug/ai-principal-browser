function esc(v) {
  return String(v ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

function fmtUsd(n) {
  return new Intl.NumberFormat("en-US", { style: "currency", currency: "USD" }).format(Number(n || 0));
}

function shortHash(h) {
  const s = String(h || "");
  return s.length > 16 ? `${s.slice(0, 10)}…${s.slice(-6)}` : s;
}

async function refresh() {
  const res = await fetch("/api/telemetry", { cache: "no-store" });
  const data = await res.json();

  document.getElementById("chain-badge").textContent = `Chain ${data.chain.chainId} · Lighter ${data.chain.lighterSigningChainId}`;
  document.getElementById("session-badge").textContent = data.chain.primaryLiquidityOpen
    ? "24/5 Primary Liquidity Open"
    : "Off-Window Policy Active";
  document.getElementById("audit-badge").textContent = data.auditChain.valid
    ? `SHA-256 Chain Valid (${data.auditChain.count})`
    : `Chain Error: ${data.auditChain.error}`;

  document.getElementById("updated-at").textContent = data.generatedAtUtc.slice(11, 19) + " UTC";
  document.getElementById("kpi-nav").textContent = fmtUsd(data.balanceSheet.navUsd);
  document.getElementById("kpi-cr").textContent = `${data.balanceSheet.collateralRatioPct.toFixed(1)}%`;
  document.getElementById("kpi-lighter").textContent = fmtUsd(data.balanceSheet.lighterMarginUsdg);
  document.getElementById("kpi-eth").textContent = `${data.balanceSheet.ethGasReserveEth} ETH`;

  const posBody = document.querySelector("#positions-table tbody");
  posBody.innerHTML = data.balanceSheet.stockPositions
    .map(
      (p) => `
      <tr>
        <td class="mono">${esc(p.symbol)}</td>
        <td class="mono">${esc(p.tokenBalance)}</td>
        <td class="mono">${fmtUsd(p.underlyingPriceUsd)}</td>
        <td class="mono">${esc(p.uiMultiplier.toFixed(4))}x</td>
        <td><span class="badge ${p.oraclePaused ? "" : "badge-gold"}">${p.oraclePaused ? "PAUSED" : "LIVE"}</span></td>
      </tr>`
    )
    .join("");

  const invRows = [
    ["Max Daily Drawdown", `${data.invariants.maxDailyDrawdownBps} bps (${(data.invariants.maxDailyDrawdownBps / 100).toFixed(2)}%)`],
    ["Max Single-Asset Exposure", `${data.invariants.maxSingleAssetBps} bps (${(data.invariants.maxSingleAssetBps / 100).toFixed(2)}%)`],
    ["Off-Window Notional Cap", `${data.invariants.offWindowMaxNotionalBps} bps`],
    ["Slippage Cap (Open / Off-Window)", `${data.invariants.maxSlippageBps} bps / ${data.invariants.offWindowMaxSlippageBps} bps`],
    ["L2 Block Velocity Cap (ArbSys)", `${data.invariants.maxOpsPerL2Block} ops / L2 block`],
    ["Lighter RH Allowed API Key Indexes", data.invariants.lighterApiKeyRange],
    ["x402 Operating Epoch Budget", fmtUsd(data.invariants.x402EpochBudgetUsd)],
    ["Robinhood Chain Contract Cap", `${data.invariants.contractCapBytes.toLocaleString()} bytes (96 KB)`],
  ];
  document.querySelector("#invariants-table tbody").innerHTML = invRows
    .map(([k, v]) => `<tr><td>${esc(k)}</td><td class="mono" style="text-align:right">${esc(v)}</td></tr>`)
    .join("");

  document.getElementById("kpi-burn").textContent = fmtUsd(data.unitEconomics.totalBurnUsd);
  document.getElementById("kpi-alpha").textContent = fmtUsd(data.unitEconomics.realizedAlphaUsd);
  document.getElementById("kpi-net").textContent = fmtUsd(data.unitEconomics.netAfterBurnUsd);
  document.getElementById("kpi-budget").textContent = fmtUsd(data.unitEconomics.epochBudgetUsd);

  document.getElementById("stream-count").textContent = `${data.decisionStream.length} records`;
  document.querySelector("#stream-table tbody").innerHTML = data.decisionStream
    .map(
      (r) => `
      <tr>
        <td class="mono">#${esc(r.seq)}</td>
        <td class="mono">${esc(r.rail)}</td>
        <td><span class="badge ${r.status === "EXECUTED" ? "badge-gold" : ""}">${esc(r.status)}</span></td>
        <td class="mono">${esc((r.reasons || []).join(", "))}</td>
        <td class="mono">${esc(shortHash(r.inputStateHash))}</td>
        <td class="mono">${esc(shortHash(r.recordHash))}</td>
      </tr>`
    )
    .join("");
}

refresh();
setInterval(refresh, 5000);
