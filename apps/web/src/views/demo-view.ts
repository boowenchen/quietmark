import {
  CIRCUIT_ASSETS,
  TIER_SPECS,
  classifyTier,
  computeNullifier,
  computePayeeCommitment,
  computePriceCommitment,
  parseDecimalToAtomic,
} from "../crypto-browser.ts";
import {
  BSC_TOKENS_DATA,
  E2E_REPLAY_RUN,
  LIVE_CHAIN97_DEPLOYMENT,
  PIPELINE_STAGES,
} from "../data/protocol-data.ts";
import { esc, safeFiniteNumber } from "../utils/html.ts";

export interface DemoModeState {
  mode: "replay" | "live";
  activeStage: number;
  playing: boolean;
  relayerStatusText: string;
  liveRatingsCount: number | null;
}

export function renderLiveNoteHtml(
  relayerUrl: string,
  liveRatingsCount: unknown,
): string {
  const countLabel =
    liveRatingsCount === null || liveRatingsCount === undefined
      ? "static fallback (1 E2E record)"
      : typeof liveRatingsCount === "number" && Number.isFinite(liveRatingsCount)
        ? String(liveRatingsCount)
        : esc(liveRatingsCount);
  return `<div class="kv-item" style="margin-bottom:12px;border-color:var(--border-teal);">
            <div class="kv-k">Live BSC Testnet (Chain 97) &amp; Relayer Connection</div>
            <div class="kv-v">Live C1 <code>${esc(LIVE_CHAIN97_DEPLOYMENT.contracts[0].address)}</code> (head #1 = ${LIVE_CHAIN97_DEPLOYMENT.liveSubmitHead.toSize.toLocaleString()}) · Live C3 <code>${esc(LIVE_CHAIN97_DEPLOYMENT.contracts[2].address)}</code> · Official ERC-8004 Identity <code>${esc(LIVE_CHAIN97_DEPLOYMENT.officialErc8004.identity)}</code> · Relayer: ${esc(relayerUrl || "(not set — enter URL in top bar)")} · Indexed ratings: ${esc(countLabel)}</div>
           </div>`;
}

export function renderDemoView(
  container: HTMLElement,
  getRelayerUrl: () => string,
): { updateRelayerInfo: (status: string, ratingsCount: number | null) => void } {
  const state: DemoModeState = {
    mode: "replay",
    activeStage: 1,
    playing: false,
    relayerStatusText: "Offline / Static Snapshot",
    liveRatingsCount: null,
  };

  let playTimer: number | null = null;

  function stopPlayback() {
    state.playing = false;
    if (playTimer !== null) {
      window.clearInterval(playTimer);
      playTimer = null;
    }
  }

  function renderPipeline() {
    const stage = PIPELINE_STAGES.find((s) => s.id === state.activeStage) ?? PIPELINE_STAGES[0]!;
    const modeBanner =
      state.mode === "replay"
        ? `<span class="pill pill--amber"><span class="dot"></span>Verified E2E Replay · reports/D/e2e-local.log (29.6s)</span>`
        : `<span class="pill pill--teal"><span class="dot"></span>Live Testnet / Relayer Mode · ${esc(state.relayerStatusText)}</span>`;

    const railHtml = PIPELINE_STAGES.map((s) => {
      const cls =
        s.id === state.activeStage
          ? "stage-step is-active"
          : s.id < state.activeStage
            ? "stage-step is-done"
            : "stage-step";
      return `
        <button type="button" class="${cls}" data-stage="${s.id}" aria-pressed="${s.id === state.activeStage}">
          <div class="stage-code">${esc(s.code)}</div>
          <div class="stage-name">${esc(s.title)}</div>
        </button>`;
    }).join("");

    const liveNote =
      state.mode === "live"
        ? renderLiveNoteHtml(getRelayerUrl(), state.liveRatingsCount)
        : "";

    const pipelineTarget = container.querySelector("#demo-pipeline-host");
    if (!pipelineTarget) return;
    pipelineTarget.innerHTML = `
      <div class="card-head">
        <div>
          <h2 class="card-title">End-to-End Confidential Commerce &amp; ZK Rating Flow</h2>
          <p class="card-desc">Inspect every transition from ERC-8004 registration to private NEAR Intents transfer, Noir UltraHonk proof, and official ERC-8004 mirror.</p>
        </div>
        <div class="btn-group">
          <button type="button" class="btn ${state.mode === "replay" ? "btn--active" : ""}" data-mode="replay">E2E Replay (Real Log)</button>
          <button type="button" class="btn ${state.mode === "live" ? "btn--active" : ""}" data-mode="live">Live Testnet Mode</button>
          <button type="button" class="btn btn--primary" id="btn-play-seq">${state.playing ? "Stop Sequence" : "Play 6-Step Sequence"}</button>
        </div>
      </div>

      <div style="display:flex;flex-wrap:wrap;gap:8px;margin-bottom:14px;align-items:center;">
        ${modeBanner}
        <span class="pill pill--teal">HonkVerifier --optimized: 745,973 gas (3.47× vs 2.59M)</span>
        <span class="pill pill--ice">Noir 1.0.0 + bb 6.0.0 · 177,292 gates</span>
      </div>

      ${liveNote}

      <div class="stage-rail">${railHtml}</div>

      <div style="margin-bottom:14px;">
        <div style="display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-bottom:6px;">
          <strong class="mono" style="color:var(--signal-teal);">${esc(stage.code)}</strong>
          <strong>${esc(stage.title)}</strong>
          <span class="pill pill--${stage.badgeTone}">${esc(stage.badge)}</span>
        </div>
        <p style="margin:0;color:var(--ink-secondary);font-size:0.9rem;">${esc(stage.summary)}</p>
      </div>

      <div class="split-grid">
        <div class="diff-box diff-box--public">
          <div class="diff-title">
            <span style="color:var(--signal-teal);">Public On-Chain / Observable</span>
            <span class="pill pill--teal">BSC + Log</span>
          </div>
          <ul class="diff-list">
            ${stage.publicState.map((item) => `<li>${esc(item)}</li>`).join("")}
          </ul>
        </div>
        <div class="diff-box diff-box--private">
          <div class="diff-title">
            <span style="color:var(--signal-amber);">Shielded / Private Witness</span>
            <span class="pill pill--amber">Off-Chain Only</span>
          </div>
          <ul class="diff-list">
            ${stage.privateState.map((item) => `<li>${esc(item)}</li>`).join("")}
          </ul>
        </div>
      </div>
    `;

    pipelineTarget.querySelectorAll<HTMLButtonElement>("[data-stage]").forEach((btn) => {
      btn.addEventListener("click", () => {
        stopPlayback();
        state.activeStage = Number(btn.dataset.stage);
        renderPipeline();
      });
    });
    pipelineTarget.querySelectorAll<HTMLButtonElement>("[data-mode]").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.mode = btn.dataset.mode === "live" ? "live" : "replay";
        renderPipeline();
      });
    });
    pipelineTarget.querySelector("#btn-play-seq")?.addEventListener("click", () => {
      if (state.playing) {
        stopPlayback();
        renderPipeline();
        return;
      }
      state.playing = true;
      state.activeStage = 1;
      renderPipeline();
      playTimer = window.setInterval(() => {
        if (state.activeStage >= PIPELINE_STAGES.length) {
          stopPlayback();
          renderPipeline();
          return;
        }
        state.activeStage += 1;
        renderPipeline();
      }, 1700);
    });
  }

  container.innerHTML = `
    <div class="panel-shell">
      <section class="card" id="live-contracts-card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Live BSC Testnet Deployment (Chain 97 · Sourcify Exact Match)</h2>
            <p class="card-desc">All three Quietmark contracts are deployed live on BNB Smart Chain Testnet (Chain 97), source-verified on Sourcify, and wired to the official ERC-8004 v2.0.0 registries.</p>
          </div>
          <span class="pill pill--teal"><span class="dot"></span>3/3 Live &amp; Sourcify Verified</span>
        </div>

        <div class="kv-grid" style="margin-bottom:12px;">
          ${LIVE_CHAIN97_DEPLOYMENT.contracts
            .map(
              (c) => `
            <div class="kv-item" style="border-color:var(--border-teal);">
              <div class="kv-k">${esc(c.id)} · ${esc(c.name)} — ${esc(c.role)}</div>
              <div class="kv-v" style="word-break:break-all;">
                <a href="${LIVE_CHAIN97_DEPLOYMENT.explorerBase}/address/${esc(c.address)}" target="_blank" rel="noopener noreferrer">${esc(c.address)}</a>
              </div>
              <div style="margin-top:6px;display:flex;flex-wrap:wrap;gap:8px;font-size:0.76rem;color:var(--ink-muted);">
                <a href="${LIVE_CHAIN97_DEPLOYMENT.explorerBase}/tx/${esc(c.deployTx)}" target="_blank" rel="noopener noreferrer">Deploy Tx ↗</a>
                ·
                <a href="${LIVE_CHAIN97_DEPLOYMENT.sourcifyBase}/${esc(c.address)}" target="_blank" rel="noopener noreferrer">Sourcify Match #${esc(c.sourcifyMatchId)} ↗</a>
                · Block ${c.blockNumber.toLocaleString()} · ${c.gasUsed.toLocaleString()} gas
              </div>
            </div>`,
            )
            .join("")}
        </div>

        <div class="kv-grid">
          <div class="kv-item">
            <div class="kv-k">Live C1.submitHead (17,076 → ${LIVE_CHAIN97_DEPLOYMENT.liveSubmitHead.toSize.toLocaleString()} Leaves · Anchoring Live Receipt Leaf #${LIVE_CHAIN97_DEPLOYMENT.liveSubmitHead.verifiedLiveReceiptLeaf.toLocaleString()})</div>
            <div class="kv-v" style="word-break:break-all;">
              <a href="${LIVE_CHAIN97_DEPLOYMENT.explorerBase}/tx/${esc(LIVE_CHAIN97_DEPLOYMENT.liveSubmitHead.txHash)}" target="_blank" rel="noopener noreferrer">${esc(LIVE_CHAIN97_DEPLOYMENT.liveSubmitHead.txHash)}</a>
              · ${LIVE_CHAIN97_DEPLOYMENT.liveSubmitHead.gasUsed.toLocaleString()} gas · ${LIVE_CHAIN97_DEPLOYMENT.liveSubmitHead.consistencyProofHashes}-hash RFC 6962 proof · <code>verifyInclusion(1, 17202) = true</code>
            </div>
          </div>
          <div class="kv-item">
            <div class="kv-k">Official Chain-97 ERC-8004 v2.0.0 Registries (Wired to Live C3)</div>
            <div class="kv-v" style="word-break:break-all;">
              Identity: <a href="${LIVE_CHAIN97_DEPLOYMENT.explorerBase}/address/${esc(LIVE_CHAIN97_DEPLOYMENT.officialErc8004.identity)}" target="_blank" rel="noopener noreferrer">${esc(LIVE_CHAIN97_DEPLOYMENT.officialErc8004.identity)}</a>
              · Reputation: <a href="${LIVE_CHAIN97_DEPLOYMENT.explorerBase}/address/${esc(LIVE_CHAIN97_DEPLOYMENT.officialErc8004.reputation)}" target="_blank" rel="noopener noreferrer">${esc(LIVE_CHAIN97_DEPLOYMENT.officialErc8004.reputation)}</a>
            </div>
          </div>
        </div>
      </section>

      <section class="card" id="demo-pipeline-host"></section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Interactive Commitment &amp; Tier Simulator (Web Crypto SHA-256)</h2>
            <p class="card-desc">Recomputes exact SPEC §3 / §6 commitments (<code>Cp</code>, <code>Cprice</code>, <code>nullifier</code>) and tier classification live in your browser. Zero private bytes leave the client.</p>
          </div>
          <span class="pill pill--teal">Real Browser SHA-256</span>
        </div>

        <div class="form-grid">
          <div class="field">
            <label for="sim-asset">Stablecoin Asset (5-Asset Circuit Table)</label>
            <select id="sim-asset">
              ${CIRCUIT_ASSETS.map(
                (a) =>
                  `<option value="${a.index}" ${a.index === 3 ? "selected" : ""}>[${a.index}] ${esc(a.chain)} ${esc(a.symbol)} (${a.decimals} dec)</option>`,
              ).join("")}
            </select>
          </div>
          <div class="field">
            <label for="sim-amount">Private Payment Amount (USD Face Value)</label>
            <input id="sim-amount" type="text" value="2.50" inputmode="decimal" />
          </div>
          <div class="field">
            <label for="sim-recipient">Private Payee NEAR Account</label>
            <input id="sim-recipient" type="text" value="payee-demo-b.near" />
          </div>
          <div class="field">
            <label for="sim-rating">Public Rating Score (0–100)</label>
            <input id="sim-rating" type="number" min="0" max="100" value="94" />
          </div>
        </div>

        <div class="kv-grid" id="sim-output"></div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Verified E2E Replay Transcript &amp; 46 BSC Assets Catalog</h2>
            <p class="card-desc">Captured from <code>node scripts/e2e-local.mjs</code> (chain-97 fork) and live public <code>GET https://api.agentsonintents.com/v1/tokens</code> (${BSC_TOKENS_DATA.bsc_count} BSC assets of ${BSC_TOKENS_DATA.total} total).</p>
          </div>
          <span class="pill pill--ice">${BSC_TOKENS_DATA.bsc_count} Verified BSC Assets</span>
        </div>

        <div class="kv-grid" style="margin-bottom:14px;">
          <div class="kv-item">
            <div class="kv-k">C3.submit Transaction (Chain-97 Fork)</div>
            <div class="kv-v">${esc(E2E_REPLAY_RUN.onChainResult.submitTxHash)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-k">ERC-8004 Mirror getSummary(3321, [C3], "quietmark-paid", "T1")</div>
            <div class="kv-v">count = 1 · summaryValue = ${E2E_REPLAY_RUN.onChainResult.erc8004SummaryValue} · decimals = 0 · mirrored = true</div>
          </div>
          <div class="kv-item">
            <div class="kv-k">Gas Breakdown (Prague Fork)</div>
            <div class="kv-v">HonkVerifier.verify: 745,973 · C3.submit cold: 1,508,072 · warm: 1,398,742 · C1 live submitHead: 396,449</div>
          </div>
        </div>

        <details class="audit-drawer">
          <summary>
            <span>Inspect Verified NEAR Intents BSC Asset Catalog (${BSC_TOKENS_DATA.bsc_count} tokens from /v1/tokens)</span>
            <span class="pill pill--teal">Live API Probe</span>
          </summary>
          <div class="drawer-body">
            <div class="field" style="max-width:320px;margin-bottom:10px;">
              <label for="token-search">Filter BSC Assets</label>
              <input id="token-search" type="search" placeholder="USDC, USDT, BNB, NVDAon..." />
            </div>
            <div class="table-wrapper" tabindex="0" role="region" aria-labelledby="bsc-tokens-cap">
              <table class="data-table">
                <caption id="bsc-tokens-cap">Public NEAR Intents Agent API BSC Assets (2026-12-18)</caption>
                <thead>
                  <tr>
                    <th>Symbol</th>
                    <th>Asset ID</th>
                    <th>Decimals</th>
                    <th>Circuit Allowlist</th>
                  </tr>
                </thead>
                <tbody id="bsc-tokens-tbody"></tbody>
              </table>
            </div>
          </div>
        </details>
      </section>
    </div>
  `;

  renderPipeline();

  // Interactive SHA-256 Commitment Simulator
  const simAsset = container.querySelector<HTMLSelectElement>("#sim-asset")!;
  const simAmount = container.querySelector<HTMLInputElement>("#sim-amount")!;
  const simRecipient = container.querySelector<HTMLInputElement>("#sim-recipient")!;
  const simRating = container.querySelector<HTMLInputElement>("#sim-rating")!;
  const simOutput = container.querySelector<HTMLElement>("#sim-output")!;

  const FIXED_SALT = "11".repeat(32);
  const FIXED_PRICE_SALT = "22".repeat(32);

  async function recomputeSim() {
    const assetIdx = Number(simAsset.value);
    const asset = CIRCUIT_ASSETS[assetIdx]!;
    const atomic = parseDecimalToAtomic(simAmount.value, asset.decimals);
    const recipient = simRecipient.value.trim() || "payee-demo-b.near";
    const score = Math.max(0, Math.min(100, Number(simRating.value) || 0));

    if (atomic === null || atomic <= 0n) {
      simOutput.innerHTML = `<div class="kv-item" style="border-color:var(--signal-crimson);"><div class="kv-k">Validation</div><div class="kv-v" style="color:var(--signal-crimson);">Enter a positive decimal amount with ≤ ${asset.decimals} decimal places.</div></div>`;
      return;
    }

    const tier = classifyTier(assetIdx, atomic);
    const tierInfo = tier >= 0 ? TIER_SPECS[tier]! : null;
    const [cp, cprice, nullifier] = await Promise.all([
      computePayeeCommitment(recipient, FIXED_SALT),
      computePriceCommitment(asset.id, atomic.toString(), FIXED_PRICE_SALT),
      computeNullifier(`op_demo_${assetIdx}_${atomic.toString().slice(0, 12)}`),
    ]);

    simOutput.innerHTML = `
      <div class="kv-item" style="border-color:var(--border-teal);">
        <div class="kv-k">Public On-Chain Output (Visible on BSC &amp; ERC-8004)</div>
        <div class="kv-v" style="color:var(--signal-teal);">${
          tierInfo
            ? `VERIFIED PAID ≥ ${esc(tierInfo.tag)} (${esc(tierInfo.minUsd)}) · Rating ${score}/100`
            : "Below T0 ($0.01) minimum threshold — circuit rejects"
        }</div>
      </div>
      <div class="kv-item">
        <div class="kv-k">Hidden Private Witness (Stays Off-Chain)</div>
        <div class="kv-v">${esc(simAmount.value)} ${esc(asset.symbol)} (${esc(atomic.toString())} atomic) → ${esc(recipient)}</div>
      </div>
      <div class="kv-item">
        <div class="kv-k">Cp (Salted Payee Commitment)</div>
        <div class="kv-v">${esc(cp)}</div>
      </div>
      <div class="kv-item">
        <div class="kv-k">Cprice (Exact Asset + Amount Commitment)</div>
        <div class="kv-v">${esc(cprice)}</div>
      </div>
      <div class="kv-item">
        <div class="kv-k">Single-Use Receipt Nullifier</div>
        <div class="kv-v">${esc(nullifier)}</div>
      </div>
    `;
  }

  for (const el of [simAsset, simAmount, simRecipient, simRating]) {
    el.addEventListener("input", () => void recomputeSim());
  }
  void recomputeSim();

  // Filterable 46 BSC Tokens Table
  const tokenSearch = container.querySelector<HTMLInputElement>("#token-search")!;
  const tokenTbody = container.querySelector<HTMLElement>("#bsc-tokens-tbody")!;
  const circuitIds = new Set(CIRCUIT_ASSETS.map((a) => a.id));

  function renderTokens(query: string) {
    const q = query.trim().toLowerCase();
    const rows = BSC_TOKENS_DATA.bsc_tokens.filter(
      (t) =>
        !q ||
        t.symbol.toLowerCase().includes(q) ||
        t.asset_id.toLowerCase().includes(q),
    );
    tokenTbody.innerHTML = rows
      .map((t) => {
        const inCircuit = circuitIds.has(t.asset_id);
        return `
          <tr>
            <th>${esc(t.symbol)}</th>
            <td data-label="Asset ID" class="mono" style="word-break:break-all;">${esc(t.asset_id)}</td>
            <td data-label="Decimals" class="mono">${t.decimals}</td>
            <td data-label="Circuit Allowlist">${
              inCircuit
                ? `<span class="pill pill--teal">In 5-Asset ZK Table</span>`
                : `<span class="pill">Supported by Agent API</span>`
            }</td>
          </tr>`;
      })
      .join("");
  }
  tokenSearch.addEventListener("input", () => renderTokens(tokenSearch.value));
  renderTokens("");

  return {
    updateRelayerInfo(status: string, ratingsCount: number | null) {
      state.relayerStatusText = String(status ?? "");
      state.liveRatingsCount =
        ratingsCount === null ? null : safeFiniteNumber(ratingsCount, 0);
      renderPipeline();
    },
  };
}
