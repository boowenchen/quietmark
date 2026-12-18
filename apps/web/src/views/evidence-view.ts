import { EVIDENCE_DATA } from "../data/protocol-data.ts";
import { esc, isSafeHttpUrl } from "../utils/html.ts";

const E2E_COMMAND = `node scripts/e2e-local.mjs`;
const RELAYER_DOCKER_CMD = `cd services/relayer && docker compose up --build`;

export function renderEvidenceView(container: HTMLElement): void {
  let activeKind: string = "all";
  const kinds = ["all", "test", "audit", "benchmark", "proof", "tx", "route"] as const;

  container.innerHTML = `
    <div class="panel-shell">
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Security Verification &amp; Audit Scorecard</h2>
            <p class="card-desc">Every figure below links to a raw command output log committed in <code>reports/A–D/</code> and indexed in root <code>evidence.json</code>.</p>
          </div>
          <span class="pill pill--teal">${EVIDENCE_DATA.length} Verified Evidence Artifacts</span>
        </div>

        <div class="kpi-region">
          <div class="kpi-grid">
            <div class="kpi-card">
              <div class="kpi-label">Foundry + Official Chain-97 Fork</div>
              <div class="kpi-value">84 + 6 PASS</div>
              <div class="kpi-sub">0 failed · retryMirror + Ed25519 order-2L · 2×2,048 invariant calls</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">SDK, MockLog, Circuit, Relayer &amp; Web</div>
              <div class="kpi-value">150 + 18 + 8</div>
              <div class="kpi-sub">1,000-case fuzz (0 disagree) · 5,371 tampers rejected · 18 Relayer + 8 Web PASS</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">C3 Mutation Testing</div>
              <div class="kpi-value">12 / 12 (100%)</div>
              <div class="kpi-sub">All 12 security &amp; invariant breaks killed · Slither 0 High / 0 real Medium</div>
            </div>
            <div class="kpi-card">
              <div class="kpi-label">Verifier Gas Optimization</div>
              <div class="kpi-value">745,973 gas</div>
              <div class="kpi-sub">3.47× reduction vs 2,589,684 default · single 17,136 B contract</div>
            </div>
          </div>
        </div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">One-Command 29.6s Local Reproduction</h2>
            <p class="card-desc">Spins up a chain-97 Prague anvil fork, deploys C1/Verifier/C3, registers two official ERC-8004 identities, generates a real UltraHonk ZK proof, submits to C3, and reads official ERC-8004 <code>getSummary</code>.</p>
          </div>
          <div class="btn-group">
            <button type="button" class="btn btn--primary" id="btn-copy-e2e">Copy E2E Command</button>
            <button type="button" class="btn" id="btn-copy-docker">Copy Relayer Docker (128m Cap)</button>
          </div>
        </div>

        <div class="split-grid">
          <pre class="terminal-block"><code><span class="terminal-prompt">$</span> ${esc(E2E_COMMAND)}
# Expected: E2E PASSED in ~29.6s (Windows &amp; Linux)
# C3.submit gasUsed: 1,508,072 | ERC-8004 getSummary: count=1, value=94</code></pre>
          <pre class="terminal-block"><code><span class="terminal-prompt">$</span> ${esc(RELAYER_DOCKER_CMD)}
# Hard memory limit: 128m | Read-only REST: /health /heads /attestation /ratings
# Verifies witness + TEE notary cosignature + Intel TDX v4 birth quote</code></pre>
        </div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Complete Evidence Ledger (evidence.json)</h2>
            <p class="card-desc">Machine-readable verification ledger. Every file reference exists in this repository.</p>
          </div>
          <div class="btn-group" id="ev-filters"></div>
        </div>

        <div class="table-wrapper" tabindex="0" role="region" aria-labelledby="ev-table-caption">
          <table class="data-table">
            <caption id="ev-table-caption">Quietmark Evidence Ledger (evidence.json)</caption>
            <thead>
              <tr>
                <th>Kind</th>
                <th>Chain</th>
                <th>Reference</th>
                <th>Verified Claim</th>
                <th>Timestamp (UTC)</th>
              </tr>
            </thead>
            <tbody id="ev-tbody"></tbody>
          </table>
        </div>
      </section>
    </div>
  `;

  const filtersEl = container.querySelector<HTMLElement>("#ev-filters")!;
  const tbodyEl = container.querySelector<HTMLElement>("#ev-tbody")!;
  const copyE2e = container.querySelector<HTMLButtonElement>("#btn-copy-e2e")!;
  const copyDocker = container.querySelector<HTMLButtonElement>("#btn-copy-docker")!;

  copyE2e.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(E2E_COMMAND);
      copyE2e.textContent = "Copied!";
      window.setTimeout(() => {
        copyE2e.textContent = "Copy E2E Command";
      }, 1500);
    } catch {
      copyE2e.textContent = E2E_COMMAND;
    }
  });

  copyDocker.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(RELAYER_DOCKER_CMD);
      copyDocker.textContent = "Copied!";
      window.setTimeout(() => {
        copyDocker.textContent = "Copy Relayer Docker (128m Cap)";
      }, 1500);
    } catch {
      copyDocker.textContent = RELAYER_DOCKER_CMD;
    }
  });

  function badgeClass(kind: string): string {
    switch (kind) {
      case "test":
      case "proof":
        return "pill--teal";
      case "audit":
        return "pill--ice";
      case "tx":
      case "benchmark":
        return "pill--amber";
      default:
        return "";
    }
  }

  function render() {
    filtersEl.innerHTML = kinds
      .map((k) => {
        const count =
          k === "all" ? EVIDENCE_DATA.length : EVIDENCE_DATA.filter((e) => e.kind === k).length;
        return `<button type="button" class="btn ${activeKind === k ? "btn--active" : ""}" data-kind="${k}">${k.toUpperCase()} (${count})</button>`;
      })
      .join("");

    filtersEl.querySelectorAll<HTMLButtonElement>("[data-kind]").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeKind = btn.dataset.kind ?? "all";
        render();
      });
    });

    const rows =
      activeKind === "all"
        ? EVIDENCE_DATA
        : EVIDENCE_DATA.filter((e) => e.kind === activeKind);

    tbodyEl.innerHTML = rows
      .map(
        (e) => `
        <tr>
          <th><span class="pill ${badgeClass(e.kind)}">${esc(e.kind)}</span></th>
          <td data-label="Chain" class="mono">${esc(e.chain)}</td>
          <td data-label="Reference" class="mono" style="word-break:break-all;">${
            isSafeHttpUrl(e.ref)
              ? `<a href="${esc(e.ref)}" target="_blank" rel="noopener noreferrer">${esc(e.ref)}</a>`
              : esc(e.ref)
          }</td>
          <td data-label="Verified Claim" style="color:var(--ink-secondary);min-width:260px;">${esc(e.what)}</td>
          <td data-label="Timestamp" class="mono" style="white-space:nowrap;">${esc(e.at)}</td>
        </tr>`,
      )
      .join("");
  }

  render();
}
