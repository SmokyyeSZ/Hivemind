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
import { OpsTabController } from "/assets/tab_ops.js";
import { DossiersTabController } from "/assets/tab_dossiers.js";
import {
  CveArsenalTabController,
  GovernanceLogsTabController,
  MlAcademyTabController,
} from "/assets/tab_ml_cve_gov.js";
import { MissionsTabController } from "/assets/tab_missoes.js";

const TAB_KEYS = {
  "1": "tab-ops",
  "2": "tab-graph",
  "3": "tab-dossiers",
  "4": "tab-ml",
  "5": "tab-cve",
  "6": "tab-gov",
  "7": "tab-missions",
};

const appState = {
  activeTab: "tab-graph",
  overview: null,
  dossiesList: [],
  currentGraphId: null,
  currentGraphPayload: null,
  loadedTabs: new Set(),
  miniDrawerOpen: false,
};

let opsCtrl = null;
let graphCtrl = null;
let dossiersCtrl = null;
let mlCtrl = null;
let cveCtrl = null;
let govCtrl = null;
let missionsCtrl = null;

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
    if (tabId === "tab-ops" && opsCtrl) opsCtrl.load();
    if (tabId === "tab-dossiers" && dossiersCtrl) dossiersCtrl.load();
    if (tabId === "tab-ml" && mlCtrl) mlCtrl.load();
    if (tabId === "tab-cve" && cveCtrl) cveCtrl.load();
    if (tabId === "tab-gov" && govCtrl) govCtrl.load();
    if (tabId === "tab-missions" && missionsCtrl) missionsCtrl.load();
  } else if (
    tabId === "tab-dossiers" &&
    dossiersCtrl &&
    (dossiersCtrl.dossies.length !== appState.dossiesList.length || !dossiersCtrl.activeDetail)
  ) {
    dossiersCtrl.load();
  }
}

async function openDossierInTab3(dossieId) {
  setActiveTab("tab-dossiers");
  appState.loadedTabs.add("tab-dossiers");
  await dossiersCtrl.load(dossieId);
  if (dossiersCtrl.dossies.length > 0) {
    appState.dossiesList = [...dossiersCtrl.dossies];
    const dosEl = document.getElementById("top-dossiers-count");
    if (dosEl) dosEl.textContent = String(dossiersCtrl.dossies.length);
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
  }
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
    if (ov.modo_somente_leitura) {
      badgeMode.textContent = "READ-ONLY";
      badgeMode.title = "Somente leitura (?mode=ro · LLM desativado)";
      badgeMode.className = "status-badge badge-amber";
    } else if (stateSession.opsAtivo || ov.ops_ativo) {
      badgeMode.textContent = "ACTIVE";
      badgeMode.title = "Operacional ao vivo (ReAct + SSE + [× ABORT])";
      badgeMode.className = "status-badge badge-emerald";
    } else {
      badgeMode.textContent = "WAL RO+CRUD";
      badgeMode.className = "status-badge badge-emerald";
    }
  }
  const mlEl = document.getElementById("top-ml-status");
  if (mlEl) mlEl.textContent = sd.status || "INCOMPLETO";
  const mpEl = document.getElementById("top-murphy-status");
  if (mpEl) {
    const modoMpRaw = String(mp.modo_ml || "WARMUP");
    const modoMpCurto =
      modoMpRaw === "PREDITIVO_ATIVO"
        ? "PRED"
        : modoMpRaw === "OBSERVACAO_WARMUP"
          ? "WARMUP"
          : modoMpRaw;
    mpEl.textContent = `${modoMpCurto} · ${Number(mp.brier_medio || 0).toFixed(3)}`;
    mpEl.title = `${modoMpRaw} · brier=${Number(mp.brier_medio || 0).toFixed(4)}`;
  }
  const dosEl = document.getElementById("top-dossiers-count");
  if (dosEl) dosEl.textContent = String(ov.total_dossies || 0);
  const cveEl = document.getElementById("top-cve-count");
  if (cveEl) cveEl.textContent = String((ov.cve_resumo && ov.cve_resumo.total_cves) || 0);
  const spEl = document.getElementById("top-spores-cap");
  if (spEl) {
    if (ov.ops_resumo) {
      spEl.textContent = `${ov.ops_resumo.spores_executando}/${ov.ops_resumo.max_spores}${ov.ops_resumo.colonia_pausada ? " PAUS" : ""} · P${pol.ativas || 0}`;
    } else {
      spEl.textContent = `MAX ${cfg.max_spores || 4} · P${pol.ativas || 0}`;
    }
  }
  const dbEl = document.getElementById("top-db-status");
  if (dbEl) dbEl.textContent = ov.db_integridade_ok ? "OK" : "CHECK";
  const footDb = document.getElementById("footer-db-path");
  if (footDb) footDb.textContent = `DB: ${ov.db_path || ""}`;
  updateTopbarKvAndAbort(null);
  if (opsCtrl) opsCtrl.updateOverview(ov);

  // Sidebar Esquerda (Aba 2 — Tríade ML)
  const mlBadge = document.getElementById("side-ml-badge");
  if (mlBadge) {
    mlBadge.textContent = sd.status || "INCOMPLETO";
    mlBadge.title =
      Array.isArray(sd.motores_ausentes) && sd.motores_ausentes.length > 0
        ? `Auditoria parcial — ausente(s): ${sd.motores_ausentes.join(", ")}`
        : sd.recomendacao || "";
  }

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

async function refreshGlobalData({ reloadGraph = false, selectGraphId = null, createdDossierId = null } = {}) {
  const [ov, dList] = await Promise.all([
    apiRequest("/api/overview"),
    apiRequest("/api/dossies?limit=200"),
  ]);
  appState.dossiesList = dList.dossies || [];
  renderTopbarAndSidebar(ov);

  // Sincroniza imediatamente Aba 3 (lista, contador e seletores Diff A→B) sem precisar de F5
  if (dossiersCtrl) {
    dossiersCtrl.syncDossiers(appState.dossiesList, {
      createdId: createdDossierId || selectGraphId,
    });
  }

  // Atualiza seletor de dossiês da Aba 2
  const sel = document.getElementById("graph-dossier-select");
  if (sel) {
    clearNode(sel);
    for (const d of appState.dossiesList) {
      sel.appendChild(
        el("option", {
          value: d.id,
          selected: Number(d.id) === Number(selectGraphId || appState.currentGraphId),
          text: `#${d.id} · ${d.alvo_canonico} (R=${Number(d.risco_score || 0).toFixed(2)}, CVEs=${d.cves_count})`,
        })
      );
    }
  }

  if (appState.dossiesList.length > 0 && (!appState.currentGraphId || reloadGraph || selectGraphId)) {
    const targetId = selectGraphId || appState.currentGraphId || appState.dossiesList[0].id;
    await loadGraphForDossier(targetId);
  }
}

function updateTopbarKvAndAbort(tick) {
  const kvEl = document.getElementById("top-kv-status");
  const abortBtn = document.getElementById("btn-global-abort");
  const spEl = document.getElementById("top-spores-cap");
  const railBadge = document.getElementById("rail-ops-badge");

  const opsAtivo = Boolean(stateSession.opsAtivo || (tick && tick.ativo));
  const wu = (tick && tick.warmup) || stateSession.warmup || {};
  const stWu = String(wu.status || (opsAtivo ? "pendente" : "desativado_ro"));

  if (kvEl) {
    if (!opsAtivo) {
      kvEl.textContent = "RO";
    } else if (stWu === "pronto") {
      const tok = tick && tick.modelos && Number(tick.modelos.tok_s_ultimo || 0) > 0
        ? ` · ${Number(tick.modelos.tok_s_ultimo).toFixed(1)}t/s`
        : "";
      kvEl.textContent = `OK${tok}`;
    } else if (stWu === "aviso") {
      kvEl.textContent = "AVISO";
    } else {
      kvEl.textContent = "WARMUP…";
    }
  }

  if (spEl && tick && tick.colonia) {
    const c = tick.colonia;
    const polN = (tick.escudo_rta && tick.escudo_rta.politicas_ativas) || 0;
    spEl.textContent = `${c.spores_executando}/${c.max_spores}${c.pausado ? " PAUS" : ""} · P${polN}`;
  }

  if (abortBtn) {
    abortBtn.disabled = !opsAtivo;
    abortBtn.classList.toggle("abort-active", Boolean(tick && tick.processando));
  }

  if (railBadge) {
    const temDelib = Boolean(tick && tick.deliberacao_pendente);
    const emProc = Boolean(tick && tick.processando);
    if (temDelib) {
      railBadge.textContent = "!";
      railBadge.className = "rail-badge rail-badge-amber";
    } else if (emProc && appState.activeTab !== "tab-ops") {
      railBadge.textContent = "●";
      railBadge.className = "rail-badge rail-badge-purple";
    } else {
      railBadge.textContent = "";
      railBadge.className = "rail-badge hidden";
    }
  }
}

function renderMiniTerminalDrawer(summary) {
  const drawer = document.getElementById("mini-term-drawer");
  const input = document.getElementById("mini-term-input");
  const submit = document.getElementById("mini-term-submit");
  if (input && submit) {
    const ro = !summary.opsAtivo;
    input.disabled = ro;
    submit.disabled = ro || Boolean(summary.abortoEmDesarme);
    if (ro) {
      input.placeholder = "Mini-Terminal desativado em --somente-leitura (use Ctrl+K para navegar).";
    } else if (summary.deliberacaoPendente) {
      input.placeholder = "Portão Soberano aguarda escolha (1..4 ou cancelar)...";
    } else if (summary.processando) {
      input.placeholder = "MotherMind executando turno... (use [× ABORT] para interromper)";
    } else {
      input.placeholder = "mother> /status, /analisar <alvo> ou instrução à MotherMind...";
    }
  }
  if (!drawer) return;
  clearNode(drawer);

  const cards = summary.cards || {};
  const strip = el(
    "div",
    { className: "mini-react-row" },
    el(
      "span",
      { className: "mini-react-pill pill-thought" },
      `THOUGHT: ${((cards.thought && (cards.thought.justificativa || cards.thought.texto)) || "ocioso").slice(0, 72)}`
    ),
    el(
      "span",
      { className: "mini-react-pill pill-action" },
      `ACTION: ${((cards.action && ((cards.action.argv || []).join(" ") || cards.action.ferramenta)) || "ocioso").slice(0, 72)}`
    ),
    el(
      "span",
      { className: "mini-react-pill pill-obs" },
      `OBS: ${cards.observation ? `rc=${cards.observation.rc} (${Number(cards.observation.duracao_ms || 0).toFixed(0)}ms)` : "ocioso"}`
    )
  );
  drawer.appendChild(strip);

  if (summary.deliberacaoPendente) {
    const delib = summary.deliberacaoPendente;
    const rowBtns = el("div", { className: "action-row mini-delib-row" });
    rowBtns.appendChild(el("span", { className: "status-badge badge-amber", text: "ESCOLHA 1..4" }));
    for (const op of delib.opcoes || []) {
      rowBtns.appendChild(
        el("button", {
          type: "button",
          className: `btn btn-xs ${op.recomendada ? "btn-purple" : "btn-ghost"}`,
          text: `${op.indice}. ${op.rotulo.slice(0, 32)}`,
          onClick: () => opsCtrl && opsCtrl.submitPrompt(String(op.indice)),
        })
      );
    }
    rowBtns.appendChild(
      el("button", {
        type: "button",
        className: "btn btn-crimson btn-xs",
        text: "Cancelar",
        onClick: () => opsCtrl && opsCtrl.submitPrompt("cancelar"),
      })
    );
    drawer.appendChild(rowBtns);
  }

  const lt = summary.lastTurn;
  if (lt) {
    drawer.appendChild(
      el(
        "div",
        { className: "mini-last-turn mono" },
        el("span", { className: "audit-action", text: `#${lt.turno_id} ${lt.texto_enviado || lt.texto_original || ""} → ` }),
        el("span", { text: (lt.resumo_texto || "Executando...").slice(0, 260) })
      )
    );
  } else {
    drawer.appendChild(
      el("div", {
        className: "muted-text mono",
        text: summary.opsAtivo
          ? "Nenhum turno enviado ainda nesta sessão."
          : "Modo --somente-leitura ativo (motor LLM não instanciado).",
      })
    );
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
      { label: "Aba 1 · Operações ReAct Ao Vivo", hint: "Tecla 1", run: () => setActiveTab("tab-ops") },
      { label: "Aba 2 · Grafo & Superfície", hint: "Tecla 2", run: () => setActiveTab("tab-graph") },
      { label: "Aba 3 · Dossiês & Análise Profunda", hint: "Tecla 3", run: () => setActiveTab("tab-dossiers") },
      { label: "Aba 4 · Cérebros ML & Academia", hint: "Tecla 4", run: () => setActiveTab("tab-ml") },
      { label: "Aba 5 · Base CVE Offline & Arsenal", hint: "Tecla 5", run: () => setActiveTab("tab-cve") },
      { label: "Aba 6 · Governança Policy CRUD & Logs", hint: "Tecla 6", run: () => setActiveTab("tab-gov") },
      { label: "Aba 7 · Missões Estratégicas (SHA-256 & Spores)", hint: "Tecla 7", run: () => setActiveTab("tab-missions") },
      { label: "Abortar operação ativa [× ABORT]", hint: "Kill-Switch", run: () => opsCtrl && opsCtrl.triggerAbort("CMD_PALETTE_ABORT") },
      { label: "Pausar Colônia de Spores", hint: "Colônia", run: () => opsCtrl && opsCtrl.pauseColony() },
      { label: "Retomar Colônia de Spores", hint: "Colônia", run: () => opsCtrl && opsCtrl.resumeColony() },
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

  const btnPal = document.getElementById("btn-cmd-palette");
  if (btnPal) btnPal.addEventListener("click", openPalette);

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

  // Botão global [× ABORT] (1 clique imediato, sem modal bloqueante)
  const abortBtn = document.getElementById("btn-global-abort");
  if (abortBtn) {
    abortBtn.addEventListener("click", () => {
      if (opsCtrl) opsCtrl.triggerAbort("TOPBAR_ABORT_BUTTON");
    });
  }

  // Mini-Terminal retrátil da Aba 2
  const miniForm = document.getElementById("mini-term-form");
  const miniInput = document.getElementById("mini-term-input");
  const miniDrawer = document.getElementById("mini-term-drawer");
  const miniToggle = document.getElementById("btn-mini-term-toggle");
  const setMiniDrawerOpen = (open) => {
    appState.miniDrawerOpen = Boolean(open);
    if (miniDrawer) miniDrawer.classList.toggle("hidden", !appState.miniDrawerOpen);
    if (miniToggle) miniToggle.textContent = appState.miniDrawerOpen ? "▼ Saída" : "▲ Saída";
    if (graphCtrl) {
      window.requestAnimationFrame(() => {
        if (!graphCtrl._userMoved) graphCtrl.fitToView({ animate: false });
      });
    }
  };
  if (miniToggle) {
    miniToggle.addEventListener("click", () => setMiniDrawerOpen(!appState.miniDrawerOpen));
  }
  if (miniForm && miniInput) {
    miniForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const txt = String(miniInput.value || "").trim();
      if (!txt || !opsCtrl) return;
      setMiniDrawerOpen(true);
      const ok = await opsCtrl.submitPrompt(txt);
      if (ok) miniInput.value = "";
    });
  }

  // Botão refresh global
  document.getElementById("btn-refresh-all").addEventListener("click", async () => {
    await refreshGlobalData({ reloadGraph: true });
    if (opsCtrl) await opsCtrl.load();
    if (appState.activeTab !== "tab-graph" && appState.activeTab !== "tab-ops") {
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
  opsCtrl = new OpsTabController({
    rootEl: document.getElementById("ops-root"),
    onOpenDossierInGraph: (id) => openDossierInGraph(id),
    onOpenDossierInTab3: (id) => openDossierInTab3(id),
    onTelemetryUpdated: (tick) => updateTopbarKvAndAbort(tick),
    onDossierCreated: async (id) => {
      await refreshGlobalData({ reloadGraph: true, selectGraphId: id, createdDossierId: id });
      if (dossiersCtrl && appState.activeTab === "tab-dossiers") {
        await dossiersCtrl.load(id);
      }
    },
    onMiniUpdated: (summary) => renderMiniTerminalDrawer(summary),
  });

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
  missionsCtrl = new MissionsTabController({
    rootEl: document.getElementById("missions-root"),
    onOpenDossier: (id) => openDossierInTab3(id),
    onMutated: () => refreshGlobalData({ reloadGraph: true }),
  });

  const palette = setupCommandPalette();
  bindGlobalUi(palette);

  const btnObs = document.getElementById("btn-graph-export-obsidian");
  if (btnObs && stateSession.modoSomenteLeitura) {
    btnObs.disabled = true;
  }

  // Aba inicial inteligente: respeita #hash explícito; senão Aba 1 em modo ativo e Aba 2 em --somente-leitura
  const initialHash = String(window.location.hash || "").replace(/^#/, "");
  const defaultTab = stateSession.opsAtivo && !stateSession.modoSomenteLeitura ? "tab-ops" : "tab-graph";
  const chosenTab = Object.values(TAB_KEYS).includes(initialHash) ? initialHash : defaultTab;

  await Promise.all([
    refreshGlobalData({ reloadGraph: true }),
    opsCtrl.load(),
  ]);
  appState.loadedTabs.add("tab-ops");
  setActiveTab(chosenTab);

  conectarSSE({
    onStatus: (online) => {
      const dot = document.getElementById("top-sse-dot");
      if (dot) {
        dot.classList.toggle("online", online);
        dot.classList.toggle("offline", !online);
      }
    },
    onEvent: (evName, payload) => {
      if (opsCtrl) opsCtrl.handleSseEvent(evName, payload);
      if (mlCtrl) mlCtrl.handleSseEvent(evName, payload);
      if (missionsCtrl) missionsCtrl.handleSseEvent(evName, payload);
      if (evName === "policy_updated" || evName === "cve_imported" || evName === "ml_updated") {
        refreshGlobalData();
      }
    },
  });
}

bootstrap();
