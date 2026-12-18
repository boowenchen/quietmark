import { VISIBILITY_DATA } from "../data/protocol-data.ts";
import { esc } from "../utils/html.ts";

export function renderVisibilityView(container: HTMLElement): void {
  let activeActor: string | "all" = "all";
  let onlyHiddenFromPublic = false;

  container.innerHTML = `
    <div class="panel-shell">
      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Selective Visibility Matrix — Who Sees What</h2>
            <p class="card-desc">Directly loaded from repository root <code>visibility.json</code> (${VISIBILITY_DATA.facts.length} facts × ${VISIBILITY_DATA.actors.length} actors). NEAR Intents confidentiality is access control (FAR / Defuse), not encryption — stated plainly per <code>THREAT-MODEL.md</code>.</p>
          </div>
          <div class="btn-group" id="vis-filters"></div>
        </div>

        <div style="display:flex;flex-wrap:wrap;gap:8px;align-items:center;margin-bottom:14px;">
          <span class="pill pill--teal">VISIBLE — direct access</span>
          <span class="pill pill--amber">GRANTED — conditional / with receipt</span>
          <span class="pill">HIDDEN — not observable</span>
          <button type="button" class="btn" id="btn-public-shielded">Filter: Hidden from Public</button>
        </div>

        <div class="table-wrapper" tabindex="0" role="region" aria-labelledby="vis-table-caption">
          <table class="data-table">
            <caption id="vis-table-caption">Quietmark Selective Visibility Matrix (visibility.json)</caption>
            <thead>
              <tr>
                <th>Fact</th>
                ${VISIBILITY_DATA.actors.map((a) => `<th>${esc(a)}</th>`).join("")}
                <th>Cryptographic / Architectural Mechanism</th>
              </tr>
            </thead>
            <tbody id="vis-tbody"></tbody>
          </table>
        </div>
      </section>

      <section class="card">
        <div class="card-head">
          <div>
            <h2 class="card-title">Quantified Public-Chain Leakage Evidence (docs/LEAK-STATS.md)</h2>
            <p class="card-desc">Measured on-chain baseline motivating Quietmark. Honest boundary: BSC agent payment volume is small today; the leakage is structural.</p>
          </div>
          <span class="pill pill--ice">Measured Data · 2026-12-18</span>
        </div>

        <div class="kv-grid">
          <div class="kv-item">
            <div class="kv-k">Base x402 Settlements (7-day window)</div>
            <div class="kv-v">1,508,158 payments · $335,034.80 USDC · ≤10,673 payers · 4,595 payees — top 10 recipients capture 87.4% of volume, all computable with one SQL GROUP BY.</div>
          </div>
          <div class="kv-item">
            <div class="kv-k">Solana x402 Settlements (same 7-day window)</div>
            <div class="kv-v">164,387 payments · $48,181.11 USDC · 444 payers · 1,499 payees — 12.8% of payers paid ≥2 distinct payees.</div>
          </div>
          <div class="kv-item">
            <div class="kv-k">BSC ERC-8004 Default Leakage</div>
            <div class="kv-v">Highest agentId 425,255 (block 140,019,644). agentWallet == owner in 3,828 / 3,835 (99.8%) and 50 / 50 random spot-checks.</div>
          </div>
          <div class="kv-item">
            <div class="kv-k">Reproducible 1-Hop Trace (BSC agentId 378587)</div>
            <div class="kv-v">Identity → agentWallet → 11 USDC transfers across 3 counterparties, all 3 also holding ERC-8004 identities (377452, 377465).</div>
          </div>
        </div>
      </section>
    </div>
  `;

  const filtersEl = container.querySelector<HTMLElement>("#vis-filters")!;
  const tbodyEl = container.querySelector<HTMLElement>("#vis-tbody")!;
  const btnShielded = container.querySelector<HTMLButtonElement>("#btn-public-shielded")!;

  function actorCell(fact: (typeof VISIBILITY_DATA.facts)[number], actor: string): string {
    if (fact.visible_to.includes(actor)) {
      return `<span class="pill pill--teal">VISIBLE</span>`;
    }
    if (fact.granted_to?.includes(actor)) {
      return `<span class="pill pill--amber">GRANTED</span>`;
    }
    return `<span class="pill">HIDDEN</span>`;
  }

  function render() {
    filtersEl.innerHTML = [
      `<button type="button" class="btn ${activeActor === "all" ? "btn--active" : ""}" data-actor="all">All Actors</button>`,
      ...VISIBILITY_DATA.actors.map(
        (a) =>
          `<button type="button" class="btn ${activeActor === a ? "btn--active" : ""}" data-actor="${esc(a)}">Visible to ${esc(a)}</button>`,
      ),
    ].join("");

    filtersEl.querySelectorAll<HTMLButtonElement>("[data-actor]").forEach((btn) => {
      btn.addEventListener("click", () => {
        activeActor = btn.dataset.actor ?? "all";
        render();
      });
    });

    btnShielded.className = onlyHiddenFromPublic ? "btn btn--active" : "btn";

    const filtered = VISIBILITY_DATA.facts.filter((f) => {
      if (onlyHiddenFromPublic && f.visible_to.includes("public")) return false;
      if (activeActor !== "all") {
        return f.visible_to.includes(activeActor) || Boolean(f.granted_to?.includes(activeActor));
      }
      return true;
    });

    tbodyEl.innerHTML = filtered
      .map(
        (f) => `
        <tr>
          <th>${esc(f.fact)}</th>
          ${VISIBILITY_DATA.actors
            .map((a) => `<td data-label="${esc(a)}">${actorCell(f, a)}</td>`)
            .join("")}
          <td data-label="Mechanism" style="color:var(--ink-secondary);min-width:260px;">${esc(f.how)}</td>
        </tr>`,
      )
      .join("");
  }

  btnShielded.addEventListener("click", () => {
    onlyHiddenFromPublic = !onlyHiddenFromPublic;
    render();
  });

  render();
}
