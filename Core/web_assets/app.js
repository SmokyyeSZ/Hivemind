/**
 * Core/web_assets/app.js — Orquestrador SPA do HIVEMIND Command Center (ADR-028).
 * Gerencia Topbar, Rail (1..6), Aba 2 (Grafo + Sidebar + Inspetor), Command Palette (Ctrl+K) e SSE.
 */

import {
  apiRequest,
  carregarSessao,
  clearNode,
  conectarSSE,
  copyText,
  el,
  showToast,
  stateSession,
} from "/assets/api.js";
import { renderProgressBar } from "/assets/charts.js";
import { AttackGraphController } from "/assets/graph.js";
import { DossiersTabController } from "/assets/tab_dossiers.js";
import {
  CveArsenalTabController,
  GovernanceLogsTabController,
  MlAcademyTabController,
} from "/assets/tab_ml_cve_gov.js";

const TAB_KEYS = {
  "1": "tab-ops",
  "2": "tab-graph",
  "3": "tab-dossiers",
  "4": "tab-ml",
  "5": "tab-cve",
  "6": "tab-gov",
};

const appState = {
  activeTab: "tab-graph",
  overview: null,
  dossiesList: [],
  currentGraphId: null,
  currentGraphPayload: null,
  loadedTabs: new Set(),
};

let graphCtrl = null;
let dossiersCtrl = null;
let mlCtrl = null;
let cveCtrl = null;
let govCtrl = null;

function setActiveTab(tabId, { forceReload = false } = {}) {
  appState.activeTab = tabId;
  if (window.location.hash !== `#${tabId}`) {
    window.history.replaceState(null, "", `#${tabId}`);
  }
  document.querySelectorAll(".tab-view").forEach((sec) => {
    sec.classList.toggle("active", sec.id === tabId);
  });
  document.querySelectorAll(".rail-btn").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.tab === tabId);
  });
  if (tabId === "tab-graph" && graphCtrl) {
    window.requestAnimationFrame(() => {
      if (!graphCtrl._userMoved) graphCtrl.fitToView({ animate: false });
    });
  }
  if (!appState.loadedTabs.has(tabId) || forceReload) {
    appState.loadedTabs.add(tabId);
    if (tabId === "tab-dossiers" && dossiersCtrl) dossiersCtrl.load();
    if (tabId === "tab-ml" && mlCtrl) mlCtrl.load();
    if (tabId === "tab-cve" && cveCtrl) cveCtrl.load();
    if (tabId === "tab-gov" && govCtrl) govCtrl.load();
  }
}

async function openDossierInTab3(dossieId) {
  setActiveTab("tab-dossiers");
  appState.loadedTabs.add("tab-dossiers");
  await dossiersCtrl.load(dossieId);
}

async function openDossierInGraph(dossieId) {
  setActiveTab("tab-graph");
  await loadGraphForDossier(dossieId);
}

async function loadGraphForDossier(ident) {
  try {
    const payload = await apiRequest(`/api/dossies/${encodeURIComponent(String(ident))}/grafo?max_nos=64`);
    appState.currentGraphId = payload.dossie_id;
    appState.currentGraphPayload = payload;
    const sel = document.getElementById("graph-dossier-select");
    if (sel) sel.value = String(payload.dossie_id);
    graphCtrl.setData(payload);
  } catch (err) {
    showToast(`Falha ao carregar grafo: ${err.message}`, "err");
  }
}

function renderTopbarAndSidebar(ov) {
  appState.overview = ov;
  const sd = ov.saude_ml || {};
  const tr = ov.triade || {};
  const yk = tr.yuki || {};
  const ny = tr.nythral || {};
  const mp = tr.murphy || {};
  const pol = ov.politicas_resumo || {};
  const cfg = pol.config_colonia || {};

  // Topbar
  const badgeMode = document.getElementById("badge-mode");
  if (badgeMode) {
    badgeMode.textContent = ov.modo_somente_leitura ? "SOMENTE LEITURA" : "WAL RO+CRUD";
    badgeMode.className = `status-badge ${ov.modo_somente_leitura ? "badge-amber" : "badge-emerald"}`;
  }
  const mlEl = document.getElementById("top-ml-status");
  if (mlEl) mlEl.textContent = sd.status || "OK";
  const mpEl = document.getElementById("top-murphy-status");
  if (mpEl) mpEl.textContent = `${mp.modo_ml || "WARMUP"} · b=${Number(mp.brier_medio || 0).toFixed(3)}`;
  const dosEl = document.getElementById("top-dossiers-count");
  if (dosEl) dosEl.textContent = String(ov.total_dossies || 0);
  const cveEl = document.getElementById("top-cve-count");
  if (cveEl) cveEl.textContent = String((ov.cve_resumo && ov.cve_resumo.total_cves) || 0);
  const spEl = document.getElementById("top-spores-cap");
  if (spEl) spEl.textContent = `MAX ${cfg.max_spores || 4} · POL ${pol.ativas || 0}`;
  const dbEl = document.getElementById("top-db-status");
  if (dbEl) dbEl.textContent = ov.db_integridade_ok ? "OK" : "CHECK";
  const footDb = document.getElementById("footer-db-path");
  if (footDb) footDb.textContent = `DB: ${ov.db_path || ""}`;

  // Sidebar Esquerda (Aba 2 — Tríade ML)
  const mlBadge = document.getElementById("side-ml-badge");
  if (mlBadge) mlBadge.textContent = sd.status || "OK";

  const sideTriade = document.getElementById("side-triade-body");
  if (sideTriade) {
    clearNode(sideTriade);
    const ykPct = Math.round((yk.peso_mlp_atual || 0) * 100);
    const nyPct = Math.round((ny.taxa_sucesso_global || 0) * 100);
    const mpPct = Math.min(100, Math.round(((mp.episodios_com_sinal || 0) / Math.max(1, mp.episodios_warmup || 20)) * 100));

    sideTriade.appendChild(
      el(
        "div",
        { className: "triad-row" },
        el("div", { className: "triad-head" }, el("span", { className: "triad-name yuki", text: "Yuki ML" }), el("span", { text: `ep=${yk.episodios_reais || 0} · MLP ${ykPct}%` })),
        renderProgressBar(ykPct, "bar-yuki"),
        el("div", { className: "triad-sub", text: `H_ctx=${Number(yk.entropia_mlp_contextual || 0).toFixed(3)} · ||W||=${Number(yk.norma_l2_pesos || 0).toFixed(2)}` })
      )
    );
    sideTriade.appendChild(
      el(
        "div",
        { className: "triad-row" },
        el("div", { className: "triad-head" }, el("span", { className: "triad-name nythral", text: "Nythral ML" }), el("span", { text: `${nyPct}% ok · ${ny.receitas_ativas || 0} rec` })),
        renderProgressBar(nyPct, "bar-nythral"),
        el("div", { className: "triad-sub", text: `execs=${ny.total_execucoes_aprendidas || 0} · pen=${ny.penalidades_flags_ativas || 0}` })
      )
    );
    sideTriade.appendChild(
      el(
        "div",
        { className: "triad-row" },
        el("div", { className: "triad-head" }, el("span", { className: "triad-name murphy", text: "Murphy ML" }), el("span", { text: `${mp.episodios_com_sinal || 0}/${mp.episodios_warmup || 20} sinal` })),
        renderProgressBar(mpPct, "bar-murphy"),
        el("div", { className: "triad-sub", text: `${mp.modo_ml || "WARMUP"} · brier=${Number(mp.brier_medio || 0).toFixed(3)}` })
      )
    );
  }

  // Sidebar Esquerda (Colônia Config & Labs N1..N4)
  const colBadge = document.getElementById("side-colony-badge");
  if (colBadge) colBadge.textContent = `Pol:${pol.ativas || 0}`;
  const sideColony = document.getElementById("side-colony-body");
  if (sideColony) {
    clearNode(sideColony);
    sideColony.appendChild(
      el("div", {
        className: "triad-sub",
        text: `Spores:${cfg.max_spores || 4} · Fila:${cfg.capacidade_fila || 64} · Timeout:${cfg.default_timeout_s || 30}s · CB:${cfg.cb_limiar_falhas || 3}`,
      })
    );
    const labsGrid = el(
      "div",
      { className: "labs-mini-grid" },
      (ov.labs_resumo || []).map((lv) =>
        el(
          "div",
          { className: `lab-mini-chip${lv.graduado ? " graduado" : ""}` },
          el("span", { text: `N${lv.nivel}` }),
          el("span", { text: `${Number(lv.melhor_score || 0).toFixed(0)}%${lv.graduado ? " ✓" : ""}` })
        )
      )
    );
    sideColony.appendChild(labsGrid);
  }

  // Sidebar Esquerda (Telemetria & Audit WAL)
  const sideAudit = document.getElementById("side-audit-body");
  if (sideAudit) {
    clearNode(sideAudit);
    const aud = ov.auditoria_recente || [];
    if (aud.length === 0) {
      sideAudit.appendChild(el("div", { className: "muted-text", text: "Sem entradas recentes em policy_audit_log." }));
    } else {
      for (const item of aud.slice(0, 8)) {
        sideAudit.appendChild(
          el(
            "div",
            { className: "audit-line" },
            el("span", { className: "audit-ts", text: `#${item.id}` }),
            el("span", { className: "audit-action", text: `${item.acao} ` }),
            el("span", { className: "muted-text", text: JSON.stringify(item.detalhe).slice(0, 95) })
          )
        );
      }
    }
  }
}

async function refreshGlobalData({ reloadGraph = false } = {}) {
  const [ov, dList] = await Promise.all([
    apiRequest("/api/overview"),
    apiRequest("/api/dossies?limit=120"),
  ]);
  appState.dossiesList = dList.dossies || [];
  renderTopbarAndSidebar(ov);

  // Atualiza seletor de dossiês da Aba 2
  const sel = document.getElementById("graph-dossier-select");
  if (sel) {
    clearNode(sel);
    for (const d of appState.dossiesList) {
      sel.appendChild(
        el("option", {
          value: d.id,
          selected: Number(d.id) === Number(appState.currentGraphId),
          text: `#${d.id} · ${d.alvo_canonico} (R=${Number(d.risco_score || 0).toFixed(2)}, CVEs=${d.cves_count})`,
        })
      );
    }
  }

  if (appState.dossiesList.length > 0 && (!appState.currentGraphId || reloadGraph)) {
    const targetId = appState.currentGraphId || appState.dossiesList[0].id;
    await loadGraphForDossier(targetId);
  }
}

/* ============================================================================
 * COMMAND PALETTE (Ctrl+K)
 * ========================================================================== */
function setupCommandPalette() {
  const modal = document.getElementById("cmd-modal");
  const input = document.getElementById("cmd-input");
  const results = document.getElementById("cmd-results");
  let activeIdx = 0;
  let currentItems = [];

  const buildCommands = (q) => {
    const ql = String(q || "").trim().toLowerCase();
    const cmds = [
      { label: "Aba 1 · Operações ReAct (ADR-029)", hint: "Tecla 1", run: () => setActiveTab("tab-ops") },
      { label: "Aba 2 · Grafo & Superfície", hint: "Tecla 2", run: () => setActiveTab("tab-graph") },
      { label: "Aba 3 · Dossiês & Análise Profunda", hint: "Tecla 3", run: () => setActiveTab("tab-dossiers") },
      { label: "Aba 4 · Cérebros ML & Academia", hint: "Tecla 4", run: () => setActiveTab("tab-ml") },
      { label: "Aba 5 · Base CVE Offline & Arsenal", hint: "Tecla 5", run: () => setActiveTab("tab-cve") },
      { label: "Aba 6 · Governança Policy CRUD & Logs", hint: "Tecla 6", run: () => setActiveTab("tab-gov") },
      { label: "Atualizar telemetria (?mode=ro)", hint: "Refresh", run: () => refreshGlobalData({ reloadGraph: true }) },
    ];
    for (const d of appState.dossiesList.slice(0, 20)) {
      cmds.push({
        label: `Grafo: Dossiê #${d.id} — ${d.alvo_canonico}`,
        hint: `R=${Number(d.risco_score || 0).toFixed(2)}`,
        run: () => openDossierInGraph(d.id),
      });
      cmds.push({
        label: `Dossiê Completo: #${d.id} — ${d.alvo_canonico}`,
        hint: "Aba 3",
        run: () => openDossierInTab3(d.id),
      });
    }
    return cmds.filter((c) => !ql || c.label.toLowerCase().includes(ql) || c.hint.toLowerCase().includes(ql));
  };

  const renderList = () => {
    clearNode(results);
    currentItems = buildCommands(input.value);
    activeIdx = Math.max(0, Math.min(activeIdx, currentItems.length - 1));
    currentItems.slice(0, 14).forEach((item, idx) => {
      results.appendChild(
        el(
          "button",
          {
            type: "button",
            className: `cmd-item${idx === activeIdx ? " selected" : ""}`,
            onClick: () => {
              closePalette();
              item.run();
            },
          },
          el("span", { text: item.label }),
          el("span", { className: "mono-dim", text: item.hint })
        )
      );
    });
  };

  const openPalette = () => {
    modal.classList.remove("hidden");
    input.value = "";
    activeIdx = 0;
    renderList();
    input.focus();
  };
  const closePalette = () => modal.classList.add("hidden");

  input.addEventListener("input", () => {
    activeIdx = 0;
    renderList();
  });
  input.addEventListener("keydown", (e) => {
    if (e.key === "Escape") {
      closePalette();
    } else if (e.key === "ArrowDown") {
      e.preventDefault();
      activeIdx = Math.min(currentItems.length - 1, activeIdx + 1);
      renderList();
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      activeIdx = Math.max(0, activeIdx - 1);
      renderList();
    } else if (e.key === "Enter" && currentItems[activeIdx]) {
      e.preventDefault();
      const chosen = currentItems[activeIdx];
      closePalette();
      chosen.run();
    }
  });
  modal.addEventListener("click", (e) => {
    if (e.target === modal) closePalette();
  });

  document.getElementById("btn-cmd-palette").addEventListener("click", openPalette);
  document.getElementById("quickbar-cmd-trigger").addEventListener("click", openPalette);

  return { openPalette, closePalette };
}

function bindGlobalUi(palette) {
  // Rail e atalhos de pulo
  document.querySelectorAll(".rail-btn").forEach((btn) => {
    btn.addEventListener("click", () => setActiveTab(btn.dataset.tab));
  });
  document.querySelectorAll("[data-jump-tab]").forEach((btn) => {
    btn.addEventListener("click", () => setActiveTab(btn.dataset.jumpTab));
  });

  // Botão copiar comando TUI (Aba 1)
  const copyTui = document.getElementById("btn-copy-tui-cmd");
  if (copyTui) {
    copyTui.addEventListener("click", () => {
      const txt = document.getElementById("tui-cmd-text").textContent;
      copyText(txt, "Comando TUI copiado.");
    });
  }

  // Botão refresh global
  document.getElementById("btn-refresh-all").addEventListener("click", async () => {
    await refreshGlobalData({ reloadGraph: true });
    if (appState.activeTab !== "tab-graph") {
      setActiveTab(appState.activeTab, { forceReload: true });
    }
    showToast("Telemetria atualizada (?mode=ro).", "ok", 2200);
  });

  // Controles do Grafo (Aba 2)
  const ws = document.getElementById("graph-workspace");
  document.getElementById("graph-dossier-select").addEventListener("change", (e) => {
    if (e.target.value) loadGraphForDossier(e.target.value);
  });
  document.getElementById("graph-search-input").addEventListener("input", (e) => {
    graphCtrl.setSearch(e.target.value);
  });
  document.getElementById("btn-toggle-left-col").addEventListener("click", () => {
    ws.classList.toggle("left-collapsed");
    window.requestAnimationFrame(() => graphCtrl.fitToView({ animate: true }));
  });
  document.getElementById("btn-close-inspector").addEventListener("click", () => {
    ws.classList.add("inspector-closed");
    window.requestAnimationFrame(() => graphCtrl.fitToView({ animate: true }));
  });

  const btnLr = document.getElementById("btn-layout-lr");
  const btnRad = document.getElementById("btn-layout-radial");
  btnLr.addEventListener("click", () => {
    btnLr.classList.add("active-toggle");
    btnRad.classList.remove("active-toggle");
    graphCtrl.setLayout("LR");
  });
  btnRad.addEventListener("click", () => {
    btnRad.classList.add("active-toggle");
    btnLr.classList.remove("active-toggle");
    graphCtrl.setLayout("RADIAL");
  });

  document.getElementById("btn-zoom-in").addEventListener("click", () => graphCtrl.zoomBy(1.24, { animate: true }));
  document.getElementById("btn-zoom-out").addEventListener("click", () => graphCtrl.zoomBy(0.8, { animate: true }));
  document.getElementById("btn-zoom-fit").addEventListener("click", () => graphCtrl.fitToView({ animate: true }));

  document.querySelectorAll("#graph-cat-filters .filter-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      pill.classList.toggle("active");
      graphCtrl.toggleCategory(pill.dataset.cat);
    });
  });
  document.querySelectorAll("#graph-sev-filters .filter-pill").forEach((pill) => {
    pill.addEventListener("click", () => {
      pill.classList.toggle("active");
      graphCtrl.toggleSeverity(pill.dataset.sev);
    });
  });

  document.getElementById("btn-graph-copy-mermaid").addEventListener("click", () => {
    const md = appState.currentGraphPayload && appState.currentGraphPayload.mermaid;
    if (!md) return showToast("Nenhum grafo carregado.", "warn");
    copyText(md, "Código Mermaid copiado.");
  });

  document.getElementById("btn-graph-export-svg").addEventListener("click", () => {
    if (!appState.currentGraphPayload) return showToast("Nenhum grafo carregado.", "warn");
    const svgText = graphCtrl.exportSvgString();
    const blob = new Blob([svgText], { type: "image/svg+xml;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = el("a", {
      href: url,
      download: `hivemind_grafo_dossie_${appState.currentGraphId || "alvo"}.svg`,
    });
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast("SVG exportado.", "ok");
  });

  document.getElementById("btn-graph-export-obsidian").addEventListener("click", async () => {
    if (!appState.currentGraphId) return;
    try {
      const res = await apiRequest(`/api/dossies/${encodeURIComponent(String(appState.currentGraphId))}/export-obsidian`, {
        method: "POST",
        body: {},
      });
      showToast(`Exportado para Vault Obsidian: ${res.arquivo_exportado}`, "ok", 4500);
    } catch (err) {
      showToast(`Erro na exportação Obsidian: ${err.message}`, "err");
    }
  });

  document.getElementById("btn-graph-open-dossier").addEventListener("click", () => {
    if (appState.currentGraphId) openDossierInTab3(appState.currentGraphId);
    else setActiveTab("tab-dossiers");
  });

  // Atalhos globais de teclado
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      palette.openPalette();
      return;
    }
    const tag = (e.target && e.target.tagName) || "";
    const inInput = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
    if (e.key === "Escape") {
      palette.closePalette();
      const polModal = document.getElementById("policy-modal");
      if (polModal) polModal.classList.add("hidden");
      if (!inInput && appState.activeTab === "tab-graph") {
        ws.classList.add("inspector-closed");
        window.requestAnimationFrame(() => graphCtrl.fitToView());
      }
      return;
    }
    if (inInput) return;
    if (e.key === "F2" && appState.activeTab === "tab-graph") {
      e.preventDefault();
      ws.classList.toggle("left-collapsed");
      ws.classList.toggle("inspector-closed");
      window.requestAnimationFrame(() => graphCtrl.fitToView());
      return;
    }
    if (!e.ctrlKey && !e.metaKey && !e.altKey && TAB_KEYS[e.key]) {
      setActiveTab(TAB_KEYS[e.key]);
    }
  });
}

async function bootstrap() {
  try {
    await carregarSessao();
  } catch (err) {
    showToast(`Falha de autenticação local: ${err.message}`, "err", 8000);
    return;
  }

  const ws = document.getElementById("graph-workspace");
  graphCtrl = new AttackGraphController({
    svgElRef: document.getElementById("attack-graph-svg"),
    wrapElRef: document.getElementById("graph-canvas-wrap"),
    inspectorElRef: document.getElementById("graph-inspector-body"),
    statsElRef: document.getElementById("graph-stats-inline"),
    zoomReadoutElRef: document.getElementById("graph-zoom-level"),
    onSelectNode: () => {
      ws.classList.remove("inspector-closed");
    },
    onJumpDossier: (id) => openDossierInTab3(id),
  });

  dossiersCtrl = new DossiersTabController({
    rootEl: document.getElementById("dossiers-root"),
    onOpenInGraph: (id) => openDossierInGraph(id),
  });
  mlCtrl = new MlAcademyTabController({
    rootEl: document.getElementById("ml-root"),
    onOpenDossier: (id) => openDossierInTab3(id),
    onMutated: () => refreshGlobalData(),
  });
  cveCtrl = new CveArsenalTabController({
    rootEl: document.getElementById("cve-root"),
    onMutated: () => refreshGlobalData({ reloadGraph: true }),
  });
  govCtrl = new GovernanceLogsTabController({
    rootEl: document.getElementById("gov-root"),
    onMutated: () => refreshGlobalData(),
  });

  const palette = setupCommandPalette();
  bindGlobalUi(palette);

  const btnObs = document.getElementById("btn-graph-export-obsidian");
  if (btnObs && stateSession.modoSomenteLeitura) {
    btnObs.disabled = true;
  }

  await refreshGlobalData({ reloadGraph: true });

  const initialHash = String(window.location.hash || "").replace(/^#/, "");
  if (Object.values(TAB_KEYS).includes(initialHash) && initialHash !== "tab-graph") {
    setActiveTab(initialHash);
  }

  conectarSSE({
    onStatus: (online) => {
      const dot = document.getElementById("top-sse-dot");
      if (dot) {
        dot.classList.toggle("online", online);
        dot.classList.toggle("offline", !online);
      }
    },
    onEvent: (evName, payload) => {
      if (mlCtrl) mlCtrl.handleSseEvent(evName, payload);
      if (evName === "policy_updated" || evName === "cve_imported" || evName === "ml_updated") {
        refreshGlobalData();
      }
    },
  });
}

bootstrap();
