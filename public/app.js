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

function fmtPrice(n) {
  const num = Number(n || 0);
  if (num <= 0) return "—";
  if (num < 0.01) return `$${num.toPrecision(6).replace(/\.?0+$/, "")}`;
  return fmtUsd(num);
}

function shortHash(h) {
  const s = String(h || "");
  return s.length > 16 ? `${s.slice(0, 10)}…${s.slice(-6)}` : s;
}

async function refresh() {
  const res = await fetch("/api/telemetry", { cache: "no-store" });
  const data = await res.json();

  document.getElementById("chain-badge").textContent = `Chain ${data.chain.chainId} · Lighter ${data.chain.lighterSigningChainId}`;
  const liveBlock =
    data.liveChain?.arbBlockNumber ??
    data.blockNumber ??
    data.decisionStream?.[0]?.preflightSimDiff?.arbBlockNumber ??
    null;
  document.getElementById("block-badge").textContent = liveBlock
    ? `Block ${new Intl.NumberFormat("en-US").format(Number(liveBlock))}`
    : "Block —";
  const gt = data.governorTelemetry;
  const gtWeight = gt ? BigInt(gt.evolutionWeight || "0") : 0n;
  const gtStage = gt
    ? gtWeight > 0n
      ? `VOTING_PRINCIPAL · w=${gtWeight}`
      : `ATTESTED · w=0`
    : "Stage: UNBOUND";
  const stageEl = document.getElementById("stage-badge");
  if (stageEl) stageEl.textContent = gtStage;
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

  const bs = data.balanceSheet || {};
  const ab = bs.assetBalances || {};
  const ethVal = Number(bs.ethValueUsd || 0);
  const ethUnit = Number(bs.ethGasReserveEth || 0) > 0 ? ethVal / Number(bs.ethGasReserveEth) : Number(bs.ethPriceUsd || 0);
  const rows = [];
  if (Number(bs.ethGasReserveEth || 0) > 0) {
    rows.push({ symbol: "ETH", balance: bs.ethGasReserveEth, priceUsd: ethUnit, valueUsd: ethVal, badge: "GAS" });
  }
  const usdgBal = ab.USDG ? Number(ab.USDG.balance || 0) : Number(bs.stablecoinReserveUsd || 0);
  const usdgVal = Number(bs.stablecoinReserveUsd ?? usdgBal);
  rows.push({ symbol: "USDG", balance: ab.USDG?.balance ?? String(usdgBal), priceUsd: 1.0, valueUsd: usdgVal, badge: "STABLE" });
  if (ab.POS && Number(ab.POS.balance || 0) > 0) {
    rows.push({
      symbol: "POS",
      balance: ab.POS.balance,
      priceUsd: Number(ab.POS.priceUsd || 0),
      valueUsd: Number(ab.POS.valueUsd ?? bs.posValueUsd ?? 0),
      badge: "CURVE",
    });
  }
  if (ab.WETH && Number(ab.WETH.balance || 0) > 0) {
    const wethBal = Number(ab.WETH.balance || 0);
    const wethPrice = Number(ab.WETH.priceUsd || ethUnit || 0);
    const wethVal = Number(ab.WETH.valueUsd ?? wethBal * wethPrice);
    rows.push({ symbol: "WETH", balance: ab.WETH.balance, priceUsd: wethPrice, valueUsd: wethVal, badge: "WRAPPER" });
  }
  for (const p of bs.stockPositions || []) {
    const val = Number(p.valueUsd ?? Number(p.tokenBalance || 0) * Number(p.underlyingPriceUsd || 0));
    rows.push({
      symbol: p.symbol,
      balance: p.tokenBalance,
      priceUsd: p.underlyingPriceUsd,
      valueUsd: val,
      badge: `${Number(p.uiMultiplier || 1).toFixed(4)}x · ${p.oraclePaused ? "PAUSED" : "LIVE"}`,
    });
  }

  const posBody = document.querySelector("#positions-table tbody");
  posBody.innerHTML = rows.length
    ? rows
        .map(
          (r) => `
      <tr>
        <td class="mono">${esc(r.symbol)}</td>
        <td class="mono">${esc(r.balance)}</td>
        <td class="mono">${fmtPrice(r.priceUsd)}</td>
        <td class="mono">${fmtUsd(r.valueUsd)}</td>
        <td><span class="badge ${String(r.badge).includes("PAUSED") ? "" : "badge-gold"}">${esc(r.badge)}</span></td>
      </tr>`
        )
        .join("")
    : `<tr><td colspan="5" style="opacity:0.65">No funded positions</td></tr>`;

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

  const wl = data.workLoop || {};
  const wlOpps = Array.isArray(wl.matchedOpportunities) ? wl.matchedOpportunities : [];
  const ssHist = Array.isArray(data.stateSyncHistory) ? data.stateSyncHistory : [];
  const latestSs = ssHist.length ? ssHist[ssHist.length - 1] : null;
  const wlStatusEl = document.getElementById("workloop-status");
  if (wlStatusEl) wlStatusEl.textContent = wl.enabled ? "ACTIVE" : "IDLE";
  const wlAutoEl = document.getElementById("wl-autobid");
  if (wlAutoEl) wlAutoEl.textContent = String(Boolean(wl.autoBid));
  const wlCountEl = document.getElementById("wl-count");
  if (wlCountEl) wlCountEl.textContent = String(wlOpps.length);
  const ssCountEl = document.getElementById("ss-count");
  if (ssCountEl) ssCountEl.textContent = String(ssHist.length);
  const ssRootEl = document.getElementById("ss-root");
  if (ssRootEl) ssRootEl.textContent = latestSs ? shortHash(latestSs.stateRoot || latestSs.auditRoot) : "—";
  const budget = data.budget || {};
  const wlEarnEl = document.getElementById("wl-earnings");
  if (wlEarnEl) wlEarnEl.textContent = String(wl.merchantGrossUsdg6 || wl.totalMatchedRewardUsdg6 || "0");
  const wlSpentEl = document.getElementById("wl-budget-spent");
  if (wlSpentEl) wlSpentEl.textContent = String(budget.totalSpentUsdg6 || "0");
  const wlCapexEl = document.getElementById("wl-capex");
  if (wlCapexEl) wlCapexEl.textContent = String(budget.ownershipCapexUsdg6 || "0");
  const wlBody = document.querySelector("#workloop-table tbody");
  if (wlBody) {
    wlBody.innerHTML = wlOpps.length
      ? wlOpps
          .map(
            (o) => `
      <tr>
        <td class="mono">${esc(o.source || "")}</td>
        <td class="mono">${esc(o.id || "—")}</td>
        <td>${esc(o.title || "")}</td>
        <td><span class="badge">${esc(o.status || "OPEN")}</span></td>
        <td class="mono">${esc(o.rewardUsdg6 || "—")}</td>
      </tr>`
          )
          .join("")
      : `<tr><td colspan="5" style="opacity:0.65">No work-loop opportunities polled yet</td></tr>`;
  }
}

refresh();
setInterval(refresh, 5000);
