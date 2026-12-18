import {
  evaluateLogClock,
  verifyConsistencyBrowser,
  verifyInclusionWithTrace,
} from "../crypto-browser.ts";
import {
  CAPTURED_NOTARY_SNAPSHOT,
  E2E_REPLAY_RUN,
  LIVE_HEAD_17076,
  LOG_CLOCK_SAMPLE_HEADS,
} from "../data/protocol-data.ts";
import { esc, safeFiniteNumber, shortHex } from "../utils/html.ts";

export interface RelayerRatingItem {
  readonly ratingId: number;
  readonly a: string;
  readonly b: string;
  readonly tier: number;
  readonly rating: number;
  readonly leafIndex: number;
  readonly headIndex: number;
  readonly nullifier: string;
  readonly mirrored: boolean;
  readonly source: string;
}

export interface RelayerAttestationData {
  readonly ok: boolean;
  readonly cryptographicallyVerified?: boolean;
  readonly mode?: string;
  readonly source: string;
  readonly logKey: string;
  readonly notaryKey: string;
  readonly composeHash: string | null;
  readonly appId: string | null;
  readonly dstackVerifierMode: string;
  readonly tdxQuote: { quoteVersion: number; debugEnabled: boolean; mrTdHex: string } | null;
  readonly previousNotary: {
    size: number;
    logKeyHash: string;
    notaryKeyHash: string;
    verified: boolean;
  } | null;
  readonly checks: readonly { name: string; ok: boolean; detail: string }[];
}

export interface RelayerHealthData {
  readonly ok?: boolean;
  readonly onChainSize: number;
  readonly liveWitnessSize: number | null;
  readonly lagLeaves: number | null;
  readonly c1Frozen: boolean;
  readonly attestationOk: boolean | null;
  readonly attestationCryptographicallyVerified?: boolean;
  readonly equivocationAlerts?: number;
  readonly rootConflictAlerts?: number;
  readonly lastSyncStatus?: string;
}

export interface RelayerLiveBundle {
  health?: RelayerHealthData;
  attestation?: RelayerAttestationData;
  ratings?: {
    totalCount: number;
    ratings: readonly RelayerRatingItem[];
  };
}

/** Renders the C1 frozen / equivocation / lag health status banner (QM-RT-07 & QM-RT-08). */
export function renderHealthBannerHtml(health: RelayerHealthData | undefined): string {
  if (!health) {
    return `<div class="alert-banner" style="margin-bottom:14px;">
      STATIC SNAPSHOT MODE — Connect a live Relayer URL above to monitor real-time C1 frozen state, witness equivocation alerts, and leaf lag.
    </div>`;
  }

  const eqAlerts = safeFiniteNumber(health.equivocationAlerts, 0);
  const rootConflicts = safeFiniteNumber(health.rootConflictAlerts, 0);
  const onChainSize = safeFiniteNumber(health.onChainSize, 0);
  const liveSize =
    health.liveWitnessSize === null || health.liveWitnessSize === undefined
      ? null
      : safeFiniteNumber(health.liveWitnessSize, 0);
  const lag =
    health.lagLeaves === null || health.lagLeaves === undefined
      ? null
      : safeFiniteNumber(health.lagLeaves, 0);

  if (health.c1Frozen === true || eqAlerts > 0 || rootConflicts > 0) {
    return `<div class="alert-banner alert-banner--frozen" role="alert" style="margin-bottom:14px;">
      CRITICAL — ${health.c1Frozen ? "C1 WitnessedLogClient IS PERMANENTLY FROZEN" : "WITNESS EQUIVOCATION / ROOT CONFLICT DETECTED"}
      · equivocationAlerts=${esc(eqAlerts)} · rootConflicts=${esc(rootConflicts)} · onChainSize=${esc(onChainSize)} · status=${esc(health.lastSyncStatus ?? "halted")}
    </div>`;
  }

  if (lag !== null && lag > 0) {
    return `<div class="alert-banner alert-banner--warn" style="margin-bottom:14px;">
      RELAY LAG ACTIVE — C1 onChainSize=${esc(onChainSize)} is ${esc(lag)} ${lag === 1 ? "leaf" : "leaves"} behind live witness (${esc(liveSize ?? "?")}). New ratings for recent leaves wait until head sync completes (or any user may call permissionless C1.submitHead).
    </div>`;
  }

  return `<div class="alert-banner alert-banner--ok" style="margin-bottom:14px;">
    C1 HEALTHY &amp; IN SYNC — frozen=false · onChainSize=${esc(onChainSize)} · liveWitnessSize=${esc(liveSize ?? onChainSize)} · lag=0 leaves · TDX PCCS=${esc(health.attestationCryptographicallyVerified === true ? "VERIFIED" : "STRUCTURAL-ONLY")}
  </div>`;
}

/** Pure XSS-safe HTML renderer for the TEE Notary panel (tested directly against XSS payloads). */
export function renderNotaryPanelHtml(a: RelayerAttestationData | undefined): string {
  if (!a) {
    return `
      <div class="diff-box diff-box--public">
        <div class="diff-title">
          <span>Captured Intel TDX Notary Attestation</span>
          <span class="pill pill--amber">TDX v4 · STRUCTURAL-ONLY SNAPSHOT</span>
        </div>
        <div class="kv-grid">
          <div class="kv-item"><div class="kv-k">Current Notary Keys</div><div class="kv-v">log=${esc(CAPTURED_NOTARY_SNAPSHOT.logKeyHash)} · cosigner=${esc(CAPTURED_NOTARY_SNAPSHOT.notaryKeyHash)}</div></div>
          <div class="kv-item"><div class="kv-k">Previous Birth Rotation</div><div class="kv-v">Ended at size ${esc(CAPTURED_NOTARY_SNAPSHOT.previousSize)} (${esc(CAPTURED_NOTARY_SNAPSHOT.previousLogKeyHash)}/${esc(CAPTURED_NOTARY_SNAPSHOT.previousNotaryKeyHash)})</div></div>
          <div class="kv-item"><div class="kv-k">dstack Compose Hash</div><div class="kv-v">${esc(shortHex(CAPTURED_NOTARY_SNAPSHOT.composeHash, 16, 12))} (kms · gateway=false)</div></div>
          <div class="kv-item"><div class="kv-k">App ID</div><div class="kv-v">${esc(CAPTURED_NOTARY_SNAPSHOT.appId)}</div></div>
        </div>
        <p style="margin:10px 0 0;font-size:0.82rem;color:var(--ink-secondary);">
          Because the TEE notary restarts with fresh keys, BSC <code>WitnessedLogClient</code> pins the witness key on chain while our relayer verifies TDX <code>birthReportData</code> + C2SP cosignature off chain (live mode requires external <code>dstack-verifier</code> PCCS verification).
        </p>
      </div>
    `;
  }

  const cryptoOk = a.cryptographicallyVerified === true;
  const modeLabel = a.mode ?? a.dstackVerifierMode ?? "structural-only";
  const badgeClass = !a.ok ? "pill--crimson" : cryptoOk ? "pill--teal" : "pill--amber";
  const badgeText = !a.ok
    ? "FAILED"
    : cryptoOk
      ? "PCCS CRYPTOGRAPHICALLY VERIFIED"
      : "STRUCTURAL-ONLY (NO PCCS)";

  const prevText = a.previousNotary
    ? `Size ${esc(a.previousNotary.size)} (${esc(a.previousNotary.logKeyHash)}/${esc(a.previousNotary.notaryKeyHash)}) verified=${esc(a.previousNotary.verified)}`
    : "None";

  return `
    <div class="diff-box diff-box--public">
      <div class="diff-title">
        <span>Intel TDX &amp; Notary Verification</span>
        <span class="pill ${badgeClass}">${esc(badgeText)}</span>
      </div>
      <div class="kv-grid">
        <div class="kv-item"><div class="kv-k">App ID &amp; Mode</div><div class="kv-v">${esc(a.appId ?? "—")} · ${esc(modeLabel)}</div></div>
        <div class="kv-item"><div class="kv-k">TDX Quote</div><div class="kv-v">v${esc(a.tdxQuote?.quoteVersion ?? "?")} · debug=${esc(String(a.tdxQuote?.debugEnabled))} · MRTD ${esc(shortHex(String(a.tdxQuote?.mrTdHex ?? ""), 12, 8))}</div></div>
        <div class="kv-item"><div class="kv-k">Compose Hash</div><div class="kv-v">${esc(shortHex(String(a.composeHash ?? "—"), 16, 12))}</div></div>
        <div class="kv-item"><div class="kv-k">Previous Notary Rotation</div><div class="kv-v">${prevText}</div></div>
      </div>
      <ul class="diff-list" style="margin-top:10px;">
        ${(Array.isArray(a.checks) ? a.checks : [])
          .map((c) => `<li>[${c.ok ? "PASS" : "FAIL"}] ${esc(c.name)}: ${esc(c.detail)}</li>`)
          .join("")}
      </ul>
    </div>
  `;
}

/**
 * Pure XSS-safe HTML renderer for Payee Reputation Summary grouped strictly by Payee ID (QM-RT-07 & QM-RT-08).
 * Never aggregates ratings from distinct payees into a single average, distinct-payer count, or tier histogram.
 */
export function renderRatingsPanelHtml(
  allRatings: readonly RelayerRatingItem[],
  selectedPayeeId: string | null,
): { html: string; payees: string[]; activePayee: string } {
  const grouped = new Map<string, RelayerRatingItem[]>();
  for (const r of allRatings) {
    const pid = String(r.b ?? "unknown");
    const list = grouped.get(pid);
    if (list) list.push(r);
    else grouped.set(pid, [r]);
  }
  const payees = Array.from(grouped.keys());
  const activePayee =
    selectedPayeeId && grouped.has(selectedPayeeId)
      ? selectedPayeeId
      : (payees[0] ?? E2E_REPLAY_RUN.agents.payeeB.agentId);
  const ratings = grouped.get(activePayee) ?? [];

  const tierCounts = [0, 0, 0, 0, 0];
  const payers = new Set<string>();
  let ratingSum = 0;
  for (const r of ratings) {
    payers.add(String(r.a ?? ""));
    const scoreNum = safeFiniteNumber(r.rating, 0);
    ratingSum += scoreNum;
    const tierNum = safeFiniteNumber(r.tier, -1);
    if (Number.isInteger(tierNum) && tierNum >= 0 && tierNum < 5) {
      tierCounts[tierNum]! += 1;
    }
  }
  const maxTierCount = Math.max(1, ...tierCounts);
  const avg = ratings.length > 0 ? (ratingSum / ratings.length).toFixed(1) : "—";
  const mirroredCount = ratings.filter((r) => r.mirrored === true).length;

  const payeeSelectorHtml =
    payees.length > 1
      ? `<div class="btn-group" style="margin-bottom:10px;" data-payee-switcher="true">
          ${payees
            .map(
              (pid) =>
                `<button type="button" class="btn ${pid === activePayee ? "btn--active" : ""}" data-select-payee="${esc(pid)}">Payee #${esc(pid)} (${grouped.get(pid)?.length ?? 0})</button>`,
            )
            .join("")}
        </div>`
      : "";

  const html = `
    <div class="diff-box">
      <div class="diff-title">
        <span>Payee Reputation Summary (C3 Primary + ERC-8004 Mirror)</span>
        <span class="pill pill--ice">${esc(ratings.length)} Rating${ratings.length === 1 ? "" : "s"} for #${esc(activePayee)}</span>
      </div>
      ${payeeSelectorHtml}
      <div class="kv-grid">
        <div class="kv-item"><div class="kv-k">Payee Agent ID</div><div class="kv-v">#${esc(activePayee)} · Avg ${esc(avg)}/100</div></div>
        <div class="kv-item"><div class="kv-k">Distinct Payers (Sybil Signal)</div><div class="kv-v">${esc(payers.size)} distinct payer${payers.size === 1 ? "" : "s"} · Mirror OK: ${esc(mirroredCount)}/${esc(ratings.length)}</div></div>
      </div>
      <div class="tier-bars">
        ${tierCounts
          .map((c, idx) => {
            const pct = Math.round((c / maxTierCount) * 100);
            return `
              <div class="tier-bar-col">
                <div style="color:var(--ink-muted);">T${idx}</div>
                <div class="tier-bar-fill"><span style="width:${c > 0 ? pct : 0}%;"></span></div>
                <div class="num">${esc(c)}</div>
              </div>`;
          })
          .join("")}
      </div>
      <div style="margin-top:10px;display:flex;flex-direction:column;gap:6px;">
        ${ratings
          .map(
            (r) => `
          <div class="kv-item">
            <div class="kv-k">Rating #${esc(r.ratingId)} · ${esc(r.source)} · ${r.mirrored === true ? "ERC-8004 MIRRORED" : "PRIMARY ONLY (retryMirror eligible)"}</div>
            <div class="kv-v">Payer #${esc(r.a)} → Payee #${esc(r.b)} · Tier T${esc(r.tier)} · Score ${esc(r.rating)}/100 · leaf #${esc(r.leafIndex)} (head #${esc(r.headIndex)}) · nullifier ${esc(shortHex(String(r.nullifier ?? ""), 10, 8))}</div>
          </div>`,
          )
          .join("")}
      </div>
    </div>
  `;

  return { html, payees, activePayee };
}

export function renderExplorerView(container: HTMLElement): {
  applyLiveRelayerData: (data: RelayerLiveBundle) => void;
} {
  let selectedLeafIdx = 0;
  let tamperLeaf = false;
  let revokedAtMin: number | null = 4;
  let simLeafIndex = 17055;
  let liveData: RelayerLiveBundle | null = null;
  let selectedPayeeId: string | null = null;

  container.innerHTML = `
    <div class="panel-shell">
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Live RFC 6962 Transparency Log &amp; Merkle Inclusion Verifier</h2>
            <p class="card-desc">Browser Web Crypto SHA-256 verification against real captured NEAR Intents log heads (<code>17,024</code> → <code>17,076</code>, witness key <code>598165a1…1101</code>).</p>
          </div>
          <div class="btn-group">
            <span class="pill pill--teal" id="consistency-badge">Verifying 17,024 → 17,076…</span>
            <button type="button" class="btn" id="btn-tamper-leaf">Tamper 1 Byte (Test Rejection)</button>
          </div>
        </div>

        <div id="health-banner-host"></div>

        <div class="kv-grid" style="margin-bottom:14px;">
          <div class="kv-item">
            <div class="kv-k">Checkpoint 17,024 Root (Full 17,024-Leaf Recomputation)</div>
            <div class="kv-v">0x${esc(LIVE_HEAD_17076.consistency.root1)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-k">Checkpoint 17,076 Root (4-Hash Consistency Proof Verified)</div>
            <div class="kv-v">0x${esc(LIVE_HEAD_17076.consistency.root2)}</div>
          </div>
          <div class="kv-item">
            <div class="kv-k">Pinned Witness Ed25519 Key (C1 Immutable)</div>
            <div class="kv-v">0x${esc(LIVE_HEAD_17076.witnessKey)}</div>
          </div>
        </div>

        <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:12px;">
          <span class="mono" style="font-size:0.78rem;color:var(--ink-muted);">SELECT REAL CAPTURED LEAF:</span>
          <div class="btn-group" id="leaf-selector"></div>
        </div>

        <div id="inclusion-result"></div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Log-Clock Invoice Key Revocation Simulator (REVOKE_GRACE = 10 min)</h2>
            <p class="card-desc">Why a payee cannot censor a low rating by revoking its invoice key after payment: revocation cuts off only leaves at or after the earliest C1 head accepted at <code>revokedAt + 10 min</code>.</p>
          </div>
          <span class="pill pill--ice">SPEC §7 · Log-Clock Rule</span>
        </div>

        <div class="form-grid">
          <div class="field">
            <label for="clock-revoked-toggle">Key State</label>
            <select id="clock-revoked-toggle">
              <option value="revoked" selected>Revoked by Payee B</option>
              <option value="active">Active (Not Revoked)</option>
            </select>
          </div>
          <div class="field">
            <label for="clock-revoked-min">Revocation Timestamp: <span id="clock-revoked-val" class="mono">T+4m</span></label>
            <input id="clock-revoked-min" type="range" min="0" max="40" step="1" value="4" />
          </div>
          <div class="field">
            <label for="clock-leaf-idx">Payment Receipt Leaf Index: <span id="clock-leaf-val" class="mono">#17055</span></label>
            <input id="clock-leaf-idx" type="range" min="17024" max="17149" step="1" value="17055" />
          </div>
        </div>

        <div class="svg-frame" id="clock-svg-host" style="margin-bottom:12px;"></div>
        <div id="clock-verdict-host"></div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">TEE Notary &amp; Intel TDX Attestation + Agent Ratings Explorer</h2>
            <p class="card-desc">Off-chain notary verification (C1 pins witness only because the TEE notary rotates keys across restarts — observed at size 15,306) plus indexed C3 ratings grouped per payee.</p>
          </div>
          <span class="pill pill--amber" id="notary-source-pill">Captured Live Probe (Structural-Only)</span>
        </div>

        <div class="split-grid">
          <div id="notary-panel"></div>
          <div id="ratings-panel"></div>
        </div>
      </section>
    </div>
  `;

  // 1. Live RFC 6962 Consistency Check
  void verifyConsistencyBrowser(
    LIVE_HEAD_17076.consistency.size1,
    LIVE_HEAD_17076.consistency.size2,
    LIVE_HEAD_17076.consistency.root1,
    LIVE_HEAD_17076.consistency.root2,
    LIVE_HEAD_17076.consistency.proof,
  ).then((ok) => {
    const badge = container.querySelector("#consistency-badge");
    if (!badge) return;
    badge.className = ok ? "pill pill--teal" : "pill pill--crimson";
    badge.innerHTML = `<span class="dot"></span>${
      ok ? "RFC 6962 Consistency 17,024 → 17,076: VERIFIED (4 hashes)" : "Consistency Check Failed"
    }`;
  });

  // 2. Live RFC 6962 Inclusion Verifier with Trace
  const leafSelector = container.querySelector<HTMLElement>("#leaf-selector")!;
  const inclusionResult = container.querySelector<HTMLElement>("#inclusion-result")!;
  const btnTamper = container.querySelector<HTMLButtonElement>("#btn-tamper-leaf")!;

  async function renderInclusion() {
    leafSelector.innerHTML = LIVE_HEAD_17076.inclusion
      .map(
        (vec, idx) =>
          `<button type="button" class="btn ${idx === selectedLeafIdx ? "btn--active" : ""}" data-lidx="${idx}">Leaf #${vec.index} (depth ${vec.path.length})</button>`,
      )
      .join("");
    leafSelector.querySelectorAll<HTMLButtonElement>("[data-lidx]").forEach((b) => {
      b.addEventListener("click", () => {
        selectedLeafIdx = Number(b.dataset.lidx);
        void renderInclusion();
      });
    });

    btnTamper.className = tamperLeaf ? "btn btn--danger" : "btn";
    btnTamper.textContent = tamperLeaf
      ? "Tampered Entry Active (Click to Restore)"
      : "Tamper 1 Byte (Test Rejection)";

    const vec = LIVE_HEAD_17076.inclusion[selectedLeafIdx]!;
    const entryHex = tamperLeaf
      ? `${vec.entry.slice(0, 62)}${vec.entry.endsWith("ff") ? "00" : "ff"}`
      : vec.entry;

    const trace = await verifyInclusionWithTrace(
      vec.index,
      LIVE_HEAD_17076.size,
      entryHex,
      LIVE_HEAD_17076.root,
      vec.path,
    );

    inclusionResult.innerHTML = `
      <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:10px;">
        <span class="pill ${trace.valid ? "pill--teal" : "pill--crimson"}"><span class="dot"></span>${
          trace.valid
            ? `INCLUSION VERIFIED — Leaf #${vec.index} ∈ Head 17,076`
            : `VERIFICATION REJECTED — Computed Root Mismatch (Tamper Caught)`
        }</span>
        <span class="mono" style="font-size:0.78rem;color:var(--ink-secondary);">entry = 0x${esc(shortHex(entryHex, 14, 10))} · leaf = 0x${esc(shortHex(trace.leafHashHex, 12, 8))}</span>
      </div>
      <div class="kv-grid" style="margin-bottom:10px;">
        <div class="kv-item">
          <div class="kv-k">Computed Root (Web Crypto SHA-256)</div>
          <div class="kv-v" style="color:${trace.valid ? "var(--signal-teal)" : "var(--signal-crimson)"};">0x${esc(trace.computedRootHex)}</div>
        </div>
        <div class="kv-item">
          <div class="kv-k">Witness-Signed Target Root</div>
          <div class="kv-v">0x${esc(trace.expectedRootHex)}</div>
        </div>
      </div>
      <div class="trace-list">
        ${trace.steps
          .map(
            (s) => `
          <div class="trace-row">
            <span style="color:var(--signal-teal);">DEPTH ${s.depth}</span>
            <span style="color:var(--ink-muted);">${s.side === "left-sibling" ? "H(sib ‖ cur)" : "H(cur ‖ sib)"}</span>
            <span title="${esc(s.siblingHex)}">sib: 0x${esc(shortHex(s.siblingHex, 10, 8))}</span>
            <span title="${esc(s.resultHex)}" style="color:var(--ink-primary);">out: 0x${esc(shortHex(s.resultHex, 10, 8))}</span>
          </div>`,
          )
          .join("")}
      </div>
    `;
  }

  btnTamper.addEventListener("click", () => {
    tamperLeaf = !tamperLeaf;
    void renderInclusion();
  });
  void renderInclusion();

  // 3. Log-Clock Revocation SVG Simulator
  const toggleEl = container.querySelector<HTMLSelectElement>("#clock-revoked-toggle")!;
  const revSlider = container.querySelector<HTMLInputElement>("#clock-revoked-min")!;
  const leafSlider = container.querySelector<HTMLInputElement>("#clock-leaf-idx")!;
  const revValEl = container.querySelector<HTMLElement>("#clock-revoked-val")!;
  const leafValEl = container.querySelector<HTMLElement>("#clock-leaf-val")!;
  const svgHost = container.querySelector<HTMLElement>("#clock-svg-host")!;
  const verdictHost = container.querySelector<HTMLElement>("#clock-verdict-host")!;

  function renderLogClock() {
    const isRevoked = toggleEl.value === "revoked";
    revSlider.disabled = !isRevoked;
    revokedAtMin = isRevoked ? Number(revSlider.value) : null;
    simLeafIndex = Number(leafSlider.value);

    revValEl.textContent = isRevoked ? `T+${revokedAtMin}m` : "Active";
    leafValEl.textContent = `#${simLeafIndex}`;

    const verdict = evaluateLogClock(LOG_CLOCK_SAMPLE_HEADS, revokedAtMin, simLeafIndex, 10);

    const xOfMin = (m: number) => 50 + (Math.min(50, Math.max(0, m)) / 50) * 700;
    const leafMin = (() => {
      for (let i = 0; i < LOG_CLOCK_SAMPLE_HEADS.length - 1; i++) {
        const a = LOG_CLOCK_SAMPLE_HEADS[i]!;
        const b = LOG_CLOCK_SAMPLE_HEADS[i + 1]!;
        if (simLeafIndex >= a.size && simLeafIndex <= b.size) {
          const ratio = (simLeafIndex - a.size) / Math.max(1, b.size - a.size);
          return a.acceptedAtMin + ratio * (b.acceptedAtMin - a.acceptedAtMin);
        }
      }
      return 44;
    })();

    const xLeaf = xOfMin(leafMin);
    const xRev = revokedAtMin !== null ? xOfMin(revokedAtMin) : null;
    const xGrace = revokedAtMin !== null ? xOfMin(verdict.graceEndMin) : null;
    const xCutoff = verdict.cutoffHead ? xOfMin(verdict.cutoffHead.acceptedAtMin) : null;

    const headNodes = LOG_CLOCK_SAMPLE_HEADS.map((h) => {
      const x = xOfMin(h.acceptedAtMin);
      const isCutoff = verdict.cutoffHead?.index === h.index;
      const fill = isCutoff ? "#f0526d" : "#1dd3b0";
      return `
        <line x1="${x}" y1="68" x2="${x}" y2="112" stroke="${fill}" stroke-width="${isCutoff ? 2.5 : 1.5}" />
        <circle cx="${x}" cy="90" r="${isCutoff ? 7 : 5}" fill="${fill}" />
        <text x="${x}" y="58" text-anchor="middle" fill="${fill}" font-family="monospace" font-size="11">${esc(h.label)}${isCutoff ? " [CUTOFF]" : ""}</text>
        <text x="${x}" y="130" text-anchor="middle" fill="#9ab3bd" font-family="monospace" font-size="10">size ${h.size}</text>
        <text x="${x}" y="144" text-anchor="middle" fill="#6c8792" font-family="monospace" font-size="10">T+${h.acceptedAtMin}m</text>
      `;
    }).join("");

    const graceRect =
      xRev !== null && xGrace !== null
        ? `<rect x="${xRev}" y="76" width="${Math.max(4, xGrace - xRev)}" height="28" fill="rgba(242, 184, 75, 0.22)" stroke="#f2b84b" stroke-dasharray="4 3" />
           <text x="${(xRev + xGrace) / 2}" y="72" text-anchor="middle" fill="#f2b84b" font-family="monospace" font-size="10">+10m grace</text>`
        : "";

    const rejectedBand =
      xCutoff !== null
        ? `<rect x="${xCutoff}" y="82" width="${750 - xCutoff}" height="16" fill="rgba(240, 82, 109, 0.2)" />`
        : "";

    svgHost.innerHTML = `
      <svg viewBox="0 0 800 170" role="img" aria-label="Log-clock revocation timeline">
        <rect x="0" y="0" width="800" height="170" fill="#070e11" />
        <line x1="50" y1="90" x2="750" y2="90" stroke="#264552" stroke-width="2" />
        ${rejectedBand}
        ${graceRect}
        ${headNodes}
        <g transform="translate(${xLeaf}, 24)">
          <polygon points="0,16 -6,6 6,6" fill="${verdict.rateable ? "#1dd3b0" : "#f0526d"}" />
          <text x="0" y="0" text-anchor="middle" fill="${verdict.rateable ? "#1dd3b0" : "#f0526d"}" font-family="monospace" font-size="11" font-weight="bold">Leaf #${simLeafIndex}</text>
        </g>
        <text x="50" y="162" fill="#6c8792" font-family="monospace" font-size="10">Rateable zone: leafIndex &lt; cutoffHead.size</text>
        <text x="750" y="162" text-anchor="end" fill="#f0526d" font-family="monospace" font-size="10">Rejected zone: leafIndex ≥ cutoffHead.size</text>
      </svg>
    `;

    verdictHost.innerHTML = `
      <div class="kv-item" style="border-color:${verdict.rateable ? "var(--border-teal)" : "var(--signal-crimson)"};">
        <div class="kv-k">Contract Decision (${esc(verdict.verdictCode)})</div>
        <div class="kv-v" style="color:${verdict.rateable ? "var(--signal-teal)" : "var(--signal-crimson)"};">${esc(verdict.explanation)}</div>
      </div>
    `;
  }

  toggleEl.addEventListener("change", renderLogClock);
  revSlider.addEventListener("input", renderLogClock);
  leafSlider.addEventListener("input", renderLogClock);
  renderLogClock();

  // 4. Health, Notary & Ratings Panels
  function renderHealthNotaryAndRatings() {
    const healthHost = container.querySelector<HTMLElement>("#health-banner-host")!;
    const notaryPanel = container.querySelector<HTMLElement>("#notary-panel")!;
    const ratingsPanel = container.querySelector<HTMLElement>("#ratings-panel")!;
    const pill = container.querySelector<HTMLElement>("#notary-source-pill")!;

    healthHost.innerHTML = renderHealthBannerHtml(liveData?.health);

    if (liveData?.attestation) {
      const a = liveData.attestation;
      pill.className = !a.ok
        ? "pill pill--crimson"
        : a.cryptographicallyVerified
          ? "pill pill--teal"
          : "pill pill--amber";
      pill.textContent = `Live Relayer /attestation (${a.source} · ${a.mode ?? a.dstackVerifierMode})`;
    }
    notaryPanel.innerHTML = renderNotaryPanelHtml(liveData?.attestation);

    const ratings: readonly RelayerRatingItem[] = liveData?.ratings?.ratings ?? [
      {
        ratingId: 0,
        a: E2E_REPLAY_RUN.agents.payerA.agentId,
        b: E2E_REPLAY_RUN.agents.payeeB.agentId,
        tier: E2E_REPLAY_RUN.payment.tier,
        rating: E2E_REPLAY_RUN.payment.rating,
        leafIndex: E2E_REPLAY_RUN.onChainResult.leafIndex,
        headIndex: E2E_REPLAY_RUN.onChainResult.headIndex,
        nullifier: E2E_REPLAY_RUN.onChainResult.nullifier,
        mirrored: E2E_REPLAY_RUN.onChainResult.mirrored,
        source: "e2e-replay",
      },
    ];

    const rendered = renderRatingsPanelHtml(ratings, selectedPayeeId);
    selectedPayeeId = rendered.activePayee;
    ratingsPanel.innerHTML = rendered.html;
    ratingsPanel.querySelectorAll<HTMLButtonElement>("[data-select-payee]").forEach((btn) => {
      btn.addEventListener("click", () => {
        selectedPayeeId = btn.dataset.selectPayee ?? null;
        renderHealthNotaryAndRatings();
      });
    });
  }

  renderHealthNotaryAndRatings();

  return {
    applyLiveRelayerData(data: RelayerLiveBundle) {
      liveData = data;
      renderHealthNotaryAndRatings();
    },
  };
}
