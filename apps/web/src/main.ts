import "./styles.css";
import { LEAK_METRICS } from "./data/protocol-data.ts";
import { esc, isSafeHttpUrl, safeFiniteNumber } from "./utils/html.ts";
import { renderDemoView } from "./views/demo-view.ts";
import { renderExplorerView, type RelayerLiveBundle } from "./views/explorer-view.ts";
import { renderEvidenceView } from "./views/evidence-view.ts";
import { renderVisibilityView } from "./views/visibility-view.ts";

interface TabDef {
  readonly id: string;
  readonly panelId: string;
  readonly label: string;
}

const TABS: readonly TabDef[] = [
  { id: "tab-demo", panelId: "panel-demo", label: "01 · Demo & E2E Replay" },
  { id: "tab-explorer", panelId: "panel-explorer", label: "02 · Log, Inclusion & Clock" },
  { id: "tab-visibility", panelId: "panel-visibility", label: "03 · Who Sees What" },
  { id: "tab-evidence", panelId: "panel-evidence", label: "04 · Evidence & Audits" },
];

function bootstrap() {
  const root = document.querySelector<HTMLElement>("#app");
  if (!root) return;

  root.innerHTML = `
    <div class="app-shell">
      <header class="masthead">
        <div class="masthead-top">
          <div class="brand-lockup">
            <div class="brand-mark" aria-hidden="true">
              <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <polygon points="12 2 21 7 21 17 12 22 3 17 3 7 12 2" />
                <circle cx="12" cy="12" r="3" />
              </svg>
            </div>
            <div>
              <h1 class="brand-title">
                Quietmark
                <span class="pill pill--teal">v0.3</span>
              </h1>
              <p class="brand-sub">Confidential ERC-8004 Agent Commerce &amp; Zero-Knowledge Reputation on BNB Chain</p>
            </div>
          </div>
          <div class="telemetry-strip">
            <span class="pill pill--teal" id="masthead-log-pill"><span class="dot"></span>Live Chain-97 C1: 17,224 Leaves</span>
            <a
              class="pill pill--link"
              href="https://testnet.bscscan.com/address/0x16d5d261e5A3901f0A58479497eE2380536712dF"
              target="_blank"
              rel="noopener noreferrer"
            >BSC Testnet Live (Chain 97) ↗</a>
            <span class="pill pill--amber">NEAR Intents Confidential</span>
            <a
              class="pill pill--link"
              href="https://github.com/boowenchen/quietmark"
              target="_blank"
              rel="noopener noreferrer"
            >GitHub Repo ↗</a>
            <a
              class="pill pill--link"
              href="https://youtu.be/KIcGVDwCXew"
              target="_blank"
              rel="noopener noreferrer"
            >Demo Video ↗</a>
          </div>
        </div>

        <p class="masthead-pitch">
          <strong>Payment-backed reputation without leaking prices, revenue, or balances.</strong>
          Agents settle privately via NEAR Intents Confidential Balances and prove payment against a witnessed RFC 6962 transparency log using a local Noir UltraHonk proof — publishing only <strong>tier ≥ T</strong> and rating to BSC and official ERC-8004.
        </p>

        <div class="kpi-region">
          <div class="kpi-grid">
            ${LEAK_METRICS.map(
              (m) => `
              <div class="kpi-card">
                <div class="kpi-label">${esc(m.label)}</div>
                <div class="kpi-value">${esc(m.value)}</div>
                <div class="kpi-sub">${esc(m.sub)}</div>
              </div>`,
            ).join("")}
          </div>
        </div>
      </header>

      <div class="tabs-bar-wrap">
        <div class="tablist" role="tablist" aria-label="Quietmark Audit Console Sections">
          ${TABS.map(
            (t, idx) => `
            <button
              type="button"
              role="tab"
              id="${t.id}"
              aria-selected="${idx === 0 ? "true" : "false"}"
              tabindex="${idx === 0 ? "0" : "-1"}"
            >${esc(t.label)}</button>`,
          ).join("")}
        </div>
        <form class="relayer-connector" id="relayer-form">
          <input
            class="relayer-input"
            id="relayer-url-input"
            type="url"
            placeholder="Relayer URL (e.g. http://127.0.0.1:8787)"
            aria-label="Optional Relayer REST API URL"
          />
          <button type="submit" class="btn btn--primary" id="btn-sync-relayer">Sync Relayer</button>
        </form>
      </div>

      <main>
        <div role="tabpanel" id="panel-demo" aria-labelledby="tab-demo"></div>
        <div role="tabpanel" id="panel-explorer" aria-labelledby="tab-explorer" hidden="until-found"></div>
        <div role="tabpanel" id="panel-visibility" aria-labelledby="tab-visibility" hidden="until-found"></div>
        <div role="tabpanel" id="panel-evidence" aria-labelledby="tab-evidence" hidden="until-found"></div>
      </main>

      <footer class="site-footer">
        <span>Quietmark · BNB Chain Privacy Hackathon (NEAR Intents Track) · Zero External CDN · MIT License</span>
        <span class="footer-links">
          <a href="https://github.com/boowenchen/quietmark" target="_blank" rel="noopener noreferrer">GitHub Repository</a>
          ·
          <a href="https://youtu.be/KIcGVDwCXew" target="_blank" rel="noopener noreferrer">Demo Video</a>
          ·
          <a href="https://github.com/boowenchen/quietmark/blob/main/THREAT-MODEL.md" target="_blank" rel="noopener noreferrer">Threat Model</a>
          ·
          <a href="https://github.com/boowenchen/quietmark/blob/main/docs/REDTEAM-REPORT.md" target="_blank" rel="noopener noreferrer">Security Review</a>
          ·
          <a href="https://quietmark.sidecoo.com" target="_blank" rel="noopener noreferrer">quietmark.sidecoo.com</a>
        </span>
      </footer>
    </div>
  `;

  const relayerInput = root.querySelector<HTMLInputElement>("#relayer-url-input")!;
  const relayerForm = root.querySelector<HTMLFormElement>("#relayer-form")!;
  const syncBtn = root.querySelector<HTMLButtonElement>("#btn-sync-relayer")!;

  const demoCtrl = renderDemoView(
    root.querySelector<HTMLElement>("#panel-demo")!,
    () => relayerInput.value.trim(),
  );
  const explorerCtrl = renderExplorerView(root.querySelector<HTMLElement>("#panel-explorer")!);
  renderVisibilityView(root.querySelector<HTMLElement>("#panel-visibility")!);
  renderEvidenceView(root.querySelector<HTMLElement>("#panel-evidence")!);

  // Accessible tab state management (selection follows focus, arrow keys, beforematch sync)
  const tabButtons = Array.from(root.querySelectorAll<HTMLButtonElement>('[role="tab"]'));
  const tabPanels = TABS.map((t) => root.querySelector<HTMLElement>(`#${t.panelId}`)!);

  function activateTab(index: number, focusTab = false) {
    tabButtons.forEach((btn, i) => {
      const selected = i === index;
      btn.setAttribute("aria-selected", selected ? "true" : "false");
      btn.tabIndex = selected ? 0 : -1;
      if (selected) {
        btn.scrollIntoView({ block: "nearest", inline: "nearest" });
        if (focusTab) btn.focus();
      }
    });
    tabPanels.forEach((panel, i) => {
      if (i === index) {
        panel.removeAttribute("hidden");
      } else {
        panel.setAttribute("hidden", "until-found");
      }
    });
  }

  tabButtons.forEach((btn, i) => {
    btn.addEventListener("click", () => activateTab(i, false));
    btn.addEventListener("keydown", (ev) => {
      let next = i;
      if (ev.key === "ArrowRight") next = (i + 1) % tabButtons.length;
      else if (ev.key === "ArrowLeft") next = (i - 1 + tabButtons.length) % tabButtons.length;
      else if (ev.key === "Home") next = 0;
      else if (ev.key === "End") next = tabButtons.length - 1;
      else return;
      ev.preventDefault();
      activateTab(next, true);
    });
  });

  // Sync tab selection when browser Find-in-Page matches text inside a hidden=until-found panel
  tabPanels.forEach((panel, i) => {
    panel.addEventListener("beforematch", () => activateTab(i, false));
  });

  // Optional live Relayer REST sync (http/https only, zero API keys, read-only GET endpoints)
  const mastheadLogPill = root.querySelector<HTMLElement>("#masthead-log-pill")!;
  relayerForm.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const base = relayerInput.value.trim().replace(/\/+$/, "");
    if (!base) return;
    if (!isSafeHttpUrl(base)) {
      demoCtrl.updateRelayerInfo("Rejected URL (http/https only)", null);
      syncBtn.textContent = "Invalid URL";
      return;
    }
    syncBtn.textContent = "Syncing…";
    try {
      const [hRes, aRes, rRes] = await Promise.all([
        fetch(`${base}/health`),
        fetch(`${base}/attestation`),
        fetch(`${base}/ratings`),
      ]);
      const bundle: RelayerLiveBundle = {};
      if (hRes.ok || hRes.status === 503) {
        try {
          bundle.health = await hRes.json();
        } catch {
          // ignore malformed health body
        }
      }
      if (aRes.ok) bundle.attestation = await aRes.json();
      if (rRes.ok) bundle.ratings = await rRes.json();

      explorerCtrl.applyLiveRelayerData(bundle);
      if (bundle.health) {
        const size = safeFiniteNumber(bundle.health.onChainSize, 0);
        const lag = bundle.health.lagLeaves === null ? 0 : safeFiniteNumber(bundle.health.lagLeaves, 0);
        if (bundle.health.c1Frozen === true) {
          mastheadLogPill.className = "pill pill--crimson";
          mastheadLogPill.innerHTML = `<span class="dot"></span>C1 FROZEN · size ${esc(size)}`;
        } else if (lag > 0) {
          mastheadLogPill.className = "pill pill--amber";
          mastheadLogPill.innerHTML = `<span class="dot"></span>C1 Lag: ${esc(lag)} leaves (size ${esc(size)})`;
        } else {
          mastheadLogPill.className = "pill pill--teal";
          mastheadLogPill.innerHTML = `<span class="dot"></span>Live C1 Synced: ${esc(size)} Leaves`;
        }
      }
      demoCtrl.updateRelayerInfo(
        bundle.health
          ? `Connected (onChainSize=${safeFiniteNumber(bundle.health.onChainSize, 0)}, lag=${bundle.health.lagLeaves ?? 0}, frozen=${Boolean(bundle.health.c1Frozen)})`
          : "Connected",
        bundle.ratings?.totalCount ?? null,
      );
      syncBtn.textContent = "Synced ✓";
    } catch {
      demoCtrl.updateRelayerInfo("Unreachable (using static snapshot)", null);
      syncBtn.textContent = "Retry Sync";
    }
  });
}

bootstrap();
