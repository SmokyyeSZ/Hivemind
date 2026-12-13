/**
 * Core/web_assets/tab_ml_cve_gov.js — Controladores das Abas 4 (ML & Labs),
 * 5 (Base CVE & Arsenal) e 6 (Governança CRUD & Logs Forenses) — ADR-028.
 * Construção segura via DOM API, 100% dados reais do SQLite WAL e Logs_Operacionais.
 */

import {
  apiRequest,
  clearNode,
  el,
  openConfirmModal,
  severityBadgeClass,
  showToast,
  stateSession,
} from "/assets/api.js";
import {
  renderCalibrationScatterSVG,
  renderLabsEvolutionSVG,
  renderLineChartSVG,
  renderProgressBar,
} from "/assets/charts.js";

function kpiCard(label, value, sub = "") {
  return el(
    "div",
    { className: "kpi-card" },
    el("div", { className: "kpi-label", text: label }),
    el("div", { className: "kpi-value", text: String(value) }),
    sub ? el("div", { className: "kpi-sub", text: sub }) : null
  );
}

/* ============================================================================
 * ABA 4 — CÉREBROS ML & ACADEMIA DE LABS
 * ========================================================================== */
export class MlAcademyTabController {
  constructor({ rootEl, onOpenDossier, onMutated }) {
    this.root = rootEl;
    this.onOpenDossier = onOpenDossier;
    this.onMutated = onMutated;
    this.mlData = null;
    this.labsData = null;
    this.recipeFilter = "";
    this.calibLiveText = "";
  }

  async load() {
    const [ml, labs] = await Promise.all([
      apiRequest("/api/ml/status"),
      apiRequest("/api/labs/status"),
    ]);
    this.mlData = ml;
    this.labsData = labs;
    this.render();
  }

  handleSseEvent(evName, payload) {
    if (evName === "murphy_calibracao") {
      if (payload.fase === "ciclo") {
        this.calibLiveText =
          `Ciclo ${payload.ciclo} (Lab N${payload.lab}) · sinal=${payload.episodios_com_sinal} · modo=${payload.modo_ml} · brier=${Number(payload.brier_medio || 0).toFixed(3)}`;
        const liveEl = document.getElementById("murphy-calib-live");
        if (liveEl) liveEl.textContent = this.calibLiveText;
      } else if (payload.fase === "concluido") {
        this.calibLiveText = `Calibração concluída: ${payload.modo_ml} (sinal=${payload.episodios_com_sinal}, brier=${Number(payload.brier_medio || 0).toFixed(3)})`;
        showToast(this.calibLiveText, "ok", 5000);
        this.load();
        if (this.onMutated) this.onMutated();
      } else if (payload.fase === "erro") {
        this.calibLiveText = `Erro na calibração: ${payload.erro}`;
        showToast(this.calibLiveText, "err", 5000);
        this.load();
      }
    }
  }

  async _startCalibration() {
    const ok = await openConfirmModal({
      title: "CALIBRAR MURPHY ML EM LOOPBACK",
      message:
        "Disparar bateria controlada de calibração real nos Labs N3/N4 em loopback (127.0.0.12/13) com checkpoint WAL prévio? Yuki e Nythral permanecem intocadas.",
      confirmLabel: "Iniciar Calibração",
    });
    if (!ok) return;
    try {
      await apiRequest("/api/ml/calibrar-murphy", {
        method: "POST",
        body: { alvo_sinais: 20, max_ciclos: 25 },
      });
      this.calibLiveText = "Calibração iniciada em segundo plano (acompanhe via SSE)...";
      showToast("Calibração da Murphy ML iniciada.", "ok");
      await this.load();
    } catch (err) {
      showToast(`Não foi possível iniciar calibração: ${err.message}`, "err");
    }
  }

  async _restoreCheckpoint(ckpt) {
    const ok = await openConfirmModal({
      title: `RESTAURAR CHECKPOINT #${ckpt.id}`,
      message: `Confirmar rollback atômico da Tríade ML para o checkpoint #${ckpt.id} (${ckpt.motivo}, ${ckpt.criado_em}, SHA ${ckpt.sha256_prefix})?`,
      confirmLabel: "Restaurar Checkpoint",
    });
    if (!ok) return;
    try {
      const res = await apiRequest("/api/ml/rollback", {
        method: "POST",
        body: { checkpoint_id: ckpt.id, confirmar: true },
      });
      showToast(
        `Checkpoint #${res.checkpoint_id} restaurado (${(res.motores_restaurados || []).join(", ")}).`,
        "ok",
        4500
      );
      await this.load();
      if (this.onMutated) this.onMutated();
    } catch (err) {
      showToast(`Erro no rollback: ${err.message}`, "err");
    }
  }

  render() {
    clearNode(this.root);
    if (!this.mlData || !this.labsData) {
      this.root.appendChild(el("div", { className: "panel panel-body muted-text", text: "Carregando telemetria ML..." }));
      return;
    }

    const yk = this.mlData.yuki;
    const ny = this.mlData.nythral;
    const mp = this.mlData.murphy;
    const sd = this.mlData.saude;
    const ckpts = this.mlData.checkpoints || [];
    const calib = this.mlData.calibracao_murphy || {};

    // 1) Bloco Superior: 3 Cards dos Cérebros ML
    const triadeGrid = el("div", { className: "grid-3" });

    // Card Yuki
    const ykSt = yk.status || {};
    const ykPts = (yk.experiencias_recentes || []).map((e, i) => ({
      label: `#${e.id || i + 1} ${e.tatica_id}`,
      y: Number(e.recompensa || 0),
    }));
    triadeGrid.appendChild(
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: "YUKI ML · TÁTICAS" }),
          el("span", {
            className: `status-badge ${ykSt.integridade_sha256_ok ? "badge-emerald" : "badge-crimson"}`,
            text: ykSt.integridade_sha256_ok ? "SHA-256 OK" : "SHA VIOLADO",
          })
        ),
        el(
          "div",
          { className: "panel-body tab-container" },
          el(
            "div",
            { className: "kv-list" },
            this._kv("Episódios Reais", `${ykSt.episodios_reais || 0} (warmup=${ykSt.episodios_warmup || 25})`),
            this._kv("Peso MLP Atual", `${Math.round((ykSt.peso_mlp_atual || 0) * 100)}%`),
            this._kv("Entropia H / H_ctx", `${Number(ykSt.entropia_mlp_neutra || 0).toFixed(3)} / ${Number(ykSt.entropia_mlp_contextual || 0).toFixed(3)}`),
            this._kv("Norma ||W||_2", Number(ykSt.norma_l2_pesos || 0).toFixed(3))
          ),
          el(
            "div",
            { className: "chart-box" },
            el("div", { className: "chart-caption" }, el("span", { text: "Recompensas Recentes (ml_yuki_experiencias)" }), el("span", { text: `${ykPts.length} amostras` })),
            renderLineChartSVG(ykPts, { stroke: "#10b981", fill: "rgba(16,185,129,0.16)", height: 140 })
          )
        )
      )
    );

    // Card Nythral
    const nySt = ny.status || {};
    const nyPen = (ny.penalidades_flags || []).filter((p) => Number(p && p.penalidade) > 0);
    triadeGrid.appendChild(
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: "NYTHRAL ML · FERRAMENTAS (LinUCB)" }),
          el("span", {
            className: `status-badge ${nySt.matrizes_finitas ? "badge-cyan" : "badge-crimson"}`,
            text: `${Math.round((nySt.taxa_sucesso_global || 0) * 100)}% OK`,
          })
        ),
        el(
          "div",
          { className: "panel-body tab-container" },
          el(
            "div",
            { className: "kv-list" },
            this._kv("Receitas Ativas / Arq.", `${nySt.receitas_ativas || 0} / ${nySt.receitas_arquivadas || 0}`),
            this._kv("Execuções Aprendidas", nySt.total_execucoes_aprendidas || 0),
            this._kv("Flags Penalizadas", nySt.penalidades_flags_ativas || 0),
            this._kv("Matrizes LinUCB", nySt.matrizes_finitas ? "FINITAS OK" : "NaN/Inf DETECTADO")
          ),
          renderProgressBar((nySt.taxa_sucesso_global || 0) * 100, "bar-nythral"),
          el("div", { className: "inspector-section-title", text: "PENALIDADES DE FLAG ATIVAS" }),
          nyPen.length === 0
            ? el("div", { className: "muted-text", text: "Nenhuma flag penalizada." })
            : el(
                "div",
                { className: "kv-list" },
                nyPen.slice(0, 5).map((p) =>
                  this._kv(`${p.ferramenta} ${p.flag}`, `pen=${p.penalidade} (${p.ultima_causa || p.contexto})`)
                )
              )
        )
      )
    );

    // Card Murphy
    const mpSt = mp.status || {};
    const mpExps = mp.experiencias_recentes || [];
    const brierPts = mpExps.map((e) => ({
      label: `#${e.id} ${e.ferramenta}`,
      y: Number(e.brier_ep || 0),
    }));
    const modoBadge = mpSt.preditivo_ativo ? "badge-emerald" : "badge-amber";
    triadeGrid.appendChild(
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: "MURPHY ML · OPSEC & CADÊNCIA" }),
          el("span", { className: `status-badge ${modoBadge}`, text: mpSt.modo_ml || "WARMUP" })
        ),
        el(
          "div",
          { className: "panel-body tab-container" },
          el(
            "div",
            { className: "kv-list" },
            this._kv("Sinais Reais / Warmup", `${mpSt.episodios_com_sinal || 0} / ${mpSt.episodios_warmup || 20} (tot=${mpSt.episodios_totais || 0})`),
            this._kv("Brier Médio / Rec20", `${Number(mpSt.brier_medio || 0).toFixed(3)} / ${mpSt.brier_recente !== null && mpSt.brier_recente !== undefined ? Number(mpSt.brier_recente).toFixed(3) : "-"}`),
            this._kv("Norma ||W||_2 · SHA", `${Number(mpSt.norma_l2_pesos || 0).toFixed(3)} · ${mpSt.integridade_sha256_ok ? "OK" : "ERRO"}`),
            this._kv("Auditorias Limpeza", `${mpSt.auditorias_limpeza_ok || 0}/${mpSt.auditorias_limpeza_total || 0}`)
          ),
          el(
            "div",
            { className: "action-row" },
            el("button", {
              type: "button",
              className: "btn btn-purple btn-xs",
              text: calib.em_andamento ? "Calibrando em Loopback..." : "Calibrar em Loopback",
              disabled: stateSession.modoSomenteLeitura || Boolean(calib.em_andamento),
              onClick: () => this._startCalibration(),
            })
          ),
          this.calibLiveText
            ? el("div", { id: "murphy-calib-live", className: "mono-dim", text: this.calibLiveText })
            : el("div", { id: "murphy-calib-live", className: "mono-dim" }),
          el(
            "div",
            { className: "chart-box" },
            el("div", { className: "chart-caption" }, el("span", { text: "Erro Brier por Episódio (menor = melhor)" }), el("span", { text: `rec20=${mpSt.brier_recente ?? "-"}` })),
            renderLineChartSVG(brierPts, { stroke: "#a855f7", fill: "rgba(168,85,247,0.18)", minY: 0, maxY: 1, referenceY: 0.25, height: 135 })
          )
        )
      )
    );
    this.root.appendChild(triadeGrid);

    // 2) Calibração Murphy Scatter + Matriz de Transições Yuki + Receitas Nythral
    const midGrid = el("div", { className: "grid-2" });

    // Dispersão P(prev) vs Detecção Real + Auditorias Murphy
    midGrid.appendChild(
      el(
        "div",
        { className: "panel" },
        el("div", { className: "panel-header" }, el("span", { className: "panel-title", text: "CALIBRAÇÃO MURPHY: P(DETECÇÃO) × REAL & TÉCNICAS OPSEC" })),
        el(
          "div",
          { className: "panel-body tab-container" },
          el(
            "div",
            { className: "chart-box" },
            el("div", { className: "chart-caption" }, el("span", { text: "Eixo X: P(prev) · Eixo Y: Real (0/1) · Curva âmbar: 5 faixas vs ideal" }), el("span", { text: `${mpExps.length} episódios` })),
            renderCalibrationScatterSVG(mpExps, { height: 165 })
          ),
          this._renderTable(
            ["Técnica OPSEC", "Categoria", "Nível >=", "Ferramentas"],
            (mp.tecnicas || []).slice(0, 10).map((t) => [
              t.tecnica_id,
              t.categoria,
              String(t.nivel_minimo),
              (t.ferramentas || []).join(", "),
            ])
          )
        )
      )
    );

    // Receitas Nythral filtráveis + Transições Yuki
    const filterInp = el("input", {
      type: "search",
      className: "input-field input-sm",
      placeholder: "Filtrar receita/ferramenta...",
      value: this.recipeFilter,
      onInput: (e) => {
        this.recipeFilter = String(e.target.value || "").trim().toLowerCase();
        this._renderRecipesBody(recWrap, ny.receitas_ativas || []);
      },
    });
    const recWrap = el("div");
    this._renderRecipesBody(recWrap, ny.receitas_ativas || []);

    midGrid.appendChild(
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: "RECEITAS ATIVAS NYTHRAL & TRANSIÇÕES YUKI" }),
          filterInp
        ),
        el(
          "div",
          { className: "panel-body tab-container" },
          recWrap,
          el("div", { className: "inspector-section-title", text: "TOP TRANSIÇÕES BAYESIANAS YUKI" }),
          this._renderTable(
            ["De", "Para", "Usos", "P(Bayes)", "R Médio"],
            (yk.transicoes || []).slice(0, 8).map((t) => [
              t.de,
              t.para,
              String(t.usos),
              Number(t.p_bayes || 0).toFixed(3),
              Number(t.recompensa_media || 0).toFixed(3),
            ])
          )
        )
      )
    );
    this.root.appendChild(midGrid);

    // 3) Blindagem & Checkpoints WAL
    const saudeClass =
      sd.status === "SAUDAVEL"
        ? "badge-emerald"
        : sd.status === "ATENCAO"
          ? "badge-amber"
          : sd.status === "INCOMPLETO"
            ? "badge-cyan"
            : sd.status === "CORRUPCAO_CRITICA"
              ? "badge-crimson"
              : "badge-neutral";
    const saudeCalloutClass =
      sd.status === "SAUDAVEL"
        ? "callout-emerald"
        : sd.status === "ATENCAO"
          ? "callout-amber"
          : sd.status === "INCOMPLETO"
            ? "callout-cyan"
            : sd.status === "CORRUPCAO_CRITICA"
              ? "callout-crimson"
              : "";
    const ausentesTxt =
      Array.isArray(sd.motores_ausentes) && sd.motores_ausentes.length > 0
        ? ` | Ausentes: ${sd.motores_ausentes.join(", ")}`
        : "";
    const ckptBody = el("tbody");
    if (ckpts.length === 0) {
      ckptBody.appendChild(el("tr", null, el("td", { colSpan: "7", className: "muted-text", text: "Nenhum checkpoint persistido em ml_triade_checkpoints." })));
    } else {
      for (const c of ckpts) {
        ckptBody.appendChild(
          el(
            "tr",
            null,
            el("td", { text: `#${c.id}` }),
            el("td", { text: c.criado_em }),
            el("td", { text: c.motivo }),
            el("td", { text: `N${c.nivel_lab}` }),
            el("td", { text: `ep=${c.episodios_yuki} · H=${Number(c.entropia_yuki || 0).toFixed(3)}` }),
            el("td", { text: c.sha256_prefix }),
            el(
              "td",
              null,
              el("button", {
                type: "button",
                className: "btn btn-crimson btn-xs",
                text: "Restaurar",
                disabled: stateSession.modoSomenteLeitura,
                onClick: () => this._restoreCheckpoint(c),
              })
            )
          )
        );
      }
    }

    this.root.appendChild(
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: "BLINDAGEM CIENTÍFICA & CHECKPOINTS ASSINADOS (WAL)" }),
          el("span", { className: `status-badge ${saudeClass}`, text: sd.status || "DESCONHECIDO" })
        ),
        el(
          "div",
          { className: "panel-body tab-container" },
          el("div", {
            className: `callout-box${saudeCalloutClass ? " " + saudeCalloutClass : ""}`,
            text: `${sd.recomendacao || ""}${ausentesTxt}${(sd.achados || []).length ? " | Achados: " + sd.achados.join(" ; ") : ""}`,
          }),
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", { text: "ID" }), el("th", { text: "Data" }), el("th", { text: "Motivo" }), el("th", { text: "Lab" }), el("th", { text: "Estado Yuki" }), el("th", { text: "SHA-256" }), el("th", { text: "Ação" }))),
              ckptBody
            )
          )
        )
      )
    );

    // 4) Academia de Labs (Níveis 1..N)
    const niveis = this.labsData.niveis || [];
    const maxNivel = niveis.length > 0 ? Math.max(...niveis.map((lv) => Number(lv.nivel || 0))) : 5;
    const labsCards = el(
      "div",
      { className: "grid-labs" },
      niveis.map((lv) =>
        el(
          "div",
          { className: "kpi-card" },
          el(
            "div",
            { className: "dossier-item-top" },
            el("span", { className: "kpi-label", text: `NÍVEL ${lv.nivel} · ${lv.ip_padrao}` }),
            el("span", {
              className: `status-badge ${lv.graduado ? "badge-emerald" : lv.desbloqueado ? "badge-purple" : "badge-neutral"}`,
              text: lv.graduado ? "GRADUADO" : lv.desbloqueado ? "ATIVO" : "BLOQUEADO",
            })
          ),
          el("div", { className: "kpi-value", text: `${Number(lv.melhor_score || 0).toFixed(1)}%` }),
          el("div", { className: "kpi-sub", text: `${lv.nome}` }),
          el("div", { className: "kpi-sub", text: `Rodadas=${lv.total_rodadas} · Último=${Number(lv.ultimo_score || 0).toFixed(1)}% · Alertas=${lv.ultimo_alertas_blue}` })
        )
      )
    );

    const rodadasRec = this.labsData.historico_recente || [];
    const rodadasBody = el("tbody");
    for (const rd of rodadasRec.slice(0, 15)) {
      rodadasBody.appendChild(
        el(
          "tr",
          null,
          el("td", { text: `#${rd.id}` }),
          el("td", { text: `N${rd.nivel}` }),
          el("td", { text: `${Number(rd.score_total).toFixed(1)}%` }),
          el("td", { text: `${rd.score_portas}/${rd.score_evidencias}/${rd.score_higiene}/${rd.score_eficiencia}` }),
          el("td", { text: String(rd.alertas_deteccao_lab) }),
          el("td", { text: `${rd.duracao_s}s` }),
          el(
            "td",
            null,
            rd.dossie_id
              ? el("button", {
                  type: "button",
                  className: "btn-link",
                  text: `Dossiê #${rd.dossie_id} →`,
                  onClick: () => this.onOpenDossier && this.onOpenDossier(rd.dossie_id),
                })
              : el("span", { className: "mono-dim", text: "-" })
          ),
          el("td", { text: rd.timestamp })
        )
      );
    }

    this.root.appendChild(
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: `ACADEMIA DE LABS (N1–N${maxNivel}) — EVOLUÇÃO DE SCORE × ALERTAS BLUE TEAM` })
        ),
        el(
          "div",
          { className: "panel-body tab-container" },
          labsCards,
          el(
            "div",
            { className: "chart-box" },
            el("div", { className: "chart-caption" }, el("span", { text: "Linha Ciano: Score Total (0..100%) · Barras Vermelhas: Alertas Blue Team" }), el("span", { text: "Linha tracejada verde = 80% graduação" })),
            renderLabsEvolutionSVG(this.labsData.historico || [], { height: 185 })
          ),
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", { text: "ID" }), el("th", { text: "Nível" }), el("th", { text: "Score" }), el("th", { text: "P/E/H/Ef" }), el("th", { text: "Alertas Blue" }), el("th", { text: "Duração" }), el("th", { text: "Dossiê" }), el("th", { text: "Data" }))),
              rodadasBody
            )
          )
        )
      )
    );
  }

  _renderRecipesBody(container, receitas) {
    clearNode(container);
    const filt = receitas.filter((r) => {
      if (!this.recipeFilter) return true;
      return `${r.receita_id} ${r.ferramenta} ${(r.args_template || []).join(" ")}`.toLowerCase().includes(this.recipeFilter);
    });
    container.appendChild(
      this._renderTable(
        ["Receita", "Tool", "Usos", "OK", "R Médio", "Timeout"],
        filt.slice(0, 12).map((r) => [
          r.receita_id,
          r.ferramenta,
          String(r.usos),
          `${Math.round((r.taxa_sucesso || 0) * 100)}%`,
          Number(r.recompensa_media || 0).toFixed(3),
          `${r.timeout_sugerido_s}s`,
        ])
      )
    );
  }

  _kv(k, v) {
    return el("div", { className: "kv-row" }, el("span", { className: "kv-key", text: k }), el("span", { className: "kv-val", text: String(v) }));
  }

  _renderTable(headers, rows) {
    const tbody = el("tbody");
    if (!rows.length) {
      tbody.appendChild(el("tr", null, el("td", { colSpan: String(headers.length), className: "muted-text", text: "Sem registros." })));
    } else {
      for (const r of rows) {
        tbody.appendChild(el("tr", null, r.map((c) => el("td", { text: String(c) }))));
      }
    }
    return el(
      "div",
      { className: "table-wrap" },
      el("table", { className: "data-table" }, el("thead", null, el("tr", null, headers.map((h) => el("th", { text: h })))), tbody)
    );
  }
}

/* ============================================================================
 * ABA 5 — BASE CVE OFFLINE & ARSENAL
 * ========================================================================== */
export class CveArsenalTabController {
  constructor({ rootEl, onMutated }) {
    this.root = rootEl;
    this.onMutated = onMutated;
    this.status = null;
    this.searchRes = null;
    this.arsenal = null;
    this.bannerText = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6";
    this.bannerRes = null;
    this.query = "";
    this.toolQuery = "";
  }

  async load() {
    const [st, sr, ar] = await Promise.all([
      apiRequest("/api/cve/status"),
      apiRequest(`/api/cve/search?q=${encodeURIComponent(this.query)}`),
      apiRequest("/api/tools"),
    ]);
    this.status = st;
    this.searchRes = sr;
    this.arsenal = ar;
    this.render();
  }

  async _testBanner(txt = null) {
    const entrada = txt !== null ? txt : this.bannerText;
    this.bannerText = entrada;
    try {
      this.bannerRes = await apiRequest("/api/cve/test-banner", {
        method: "POST",
        body: { texto: entrada },
      });
      this.render();
    } catch (err) {
      showToast(`Erro no testador de banner: ${err.message}`, "err");
    }
  }

  async _searchCatalog(q) {
    this.query = String(q || "");
    try {
      this.searchRes = await apiRequest(`/api/cve/search?q=${encodeURIComponent(this.query)}`);
      this.render();
    } catch (err) {
      showToast(`Erro na busca CVE: ${err.message}`, "err");
    }
  }

  async _importJsonFile(file) {
    if (!file) return;
    try {
      const txt = await file.text();
      const parsed = JSON.parse(txt);
      const res = await apiRequest("/api/cve/import", {
        method: "POST",
        body: { arquivo: file.name, payload: parsed },
      });
      showToast(
        `Importação local concluída: +${res.importados} CVEs (${res.ignorados} ignoradas, total=${res.total_catalogo}).`,
        "ok",
        5000
      );
      await this.load();
      if (this.onMutated) this.onMutated();
    } catch (err) {
      showToast(`Falha ao importar JSON CVE: ${err.message}`, "err", 5000);
    }
  }

  render() {
    clearNode(this.root);
    if (!this.status || !this.arsenal) {
      this.root.appendChild(el("div", { className: "panel panel-body muted-text", text: "Carregando Base CVE & Arsenal..." }));
      return;
    }

    const st = this.status;
    const sevMap = st.por_severidade || {};
    this.root.appendChild(
      el(
        "div",
        { className: "kpi-grid" },
        kpiCard("CVEs Offline (Air-Gap)", st.total_cves || 0, `${(st.produtos_cobertos || []).length} produtos`),
        kpiCard("Críticas / Altas", `${sevMap.CRITICA || 0} / ${sevMap.ALTA || 0}`, `Médias=${sevMap.MEDIA || 0}`),
        kpiCard("Correlações em Dossiês", st.total_correlacoes_dossies || 0, "Regra 4 determinística"),
        kpiCard("Ferramentas CLI ($PATH)", this.arsenal.total_tools || 0, `${this.arsenal.total_skills || 0} skills registradas`)
      )
    );

    // Testador Instantâneo de Banner (< 1 ms) + Importador Local Air-Gapped
    const topGrid = el("div", { className: "grid-2" });

    // Card Testador de Banner
    const bannerInput = el("input", {
      type: "text",
      className: "input-field",
      value: this.bannerText,
      placeholder: "Cole banner SSH, Server: header, versão nmap -sV...",
      onInput: (e) => {
        this.bannerText = e.target.value;
      },
      onKeydown: (e) => {
        if (e.key === "Enter") {
          e.preventDefault();
          this._testBanner();
        }
      },
    });
    const bannerCardBody = el(
      "div",
      { className: "panel-body tab-container" },
      el(
        "div",
        { className: "action-row" },
        bannerInput,
        el("button", {
          type: "button",
          className: "btn btn-purple btn-sm",
          text: "Testar Banner (<1ms)",
          onClick: () => this._testBanner(),
        })
      ),
      el(
        "div",
        { className: "action-row" },
        el("span", { className: "mono-dim", text: "Presets reais:" }),
        ...[
          ["OpenSSH Ubuntu", "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"],
          ["Redis 6.2.6", "redis_version:6.2.6"],
          ["Apache 2.4.54", "Server: Apache/2.4.54 (Unix)"],
          ["Inexistente (Regra 4)", "CustomApp/9.9.9"],
        ].map(([lbl, sample]) =>
          el("button", {
            type: "button",
            className: "btn btn-ghost btn-xs",
            text: lbl,
            onClick: () => this._testBanner(sample),
          })
        )
      )
    );
    bannerInput.style.flex = "1 1 240px";

    if (this.bannerRes) {
      const br = this.bannerRes;
      if (br.total_matches === 0) {
        bannerCardBody.appendChild(el("div", { className: "callout-box callout-emerald", text: br.regra_4_aviso }));
      } else {
        const tb = el("tbody");
        for (const m of br.matches) {
          tb.appendChild(
            el(
              "tr",
              null,
              el("td", null, el("strong", { text: m.cve_id })),
              el("td", { text: `${m.produto} ${m.versao_detectada}` }),
              el("td", { text: Number(m.cvss_v3).toFixed(1) }),
              el("td", null, el("span", { className: `status-badge ${m.confianca_match === "POTENCIAL_BACKPORT_DISTRO" ? "badge-amber" : "badge-emerald"}`, text: m.confianca_match })),
              el("td", { text: m.faixa_casada || "" })
            )
          );
        }
        bannerCardBody.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", { text: "CVE" }), el("th", { text: "Software" }), el("th", { text: "CVSS" }), el("th", { text: "Confiança" }), el("th", { text: "Faixa" }))),
              tb
            )
          )
        );
      }
    }

    topGrid.appendChild(
      el(
        "div",
        { className: "panel" },
        el("div", { className: "panel-header" }, el("span", { className: "panel-title", text: "TESTADOR INSTANTÂNEO DE BANNER (REGRA 4)" })),
        bannerCardBody
      )
    );

    // Card Importador Local JSON
    const fileInput = el("input", {
      type: "file",
      accept: ".json,application/json",
      className: "input-field input-sm",
      disabled: stateSession.modoSomenteLeitura,
      onChange: (e) => {
        const f = e.target.files && e.target.files[0];
        if (f) this._importJsonFile(f);
      },
    });
    const fontesText = Object.entries(st.fontes || {})
      .map(([k, v]) => `${k}: ${v}`)
      .join(" · ");

    topGrid.appendChild(
      el(
        "div",
        { className: "panel" },
        el("div", { className: "panel-header" }, el("span", { className: "panel-title", text: "IMPORTADOR LOCAL AIR-GAPPED (HIVEMIND / NVD JSON 2.0)" })),
        el(
          "div",
          { className: "panel-body tab-container" },
          el("p", {
            className: "muted-text",
            text: "Importe catálogos CVE locais sem acesso à internet. Suporta schema nativo HIVEMIND e NVD JSON 2.0 oficial sob transação SQLite WAL.",
          }),
          fileInput,
          el("div", { className: "mono-dim", text: `Fontes ativas: ${fontesText || "seed_curado_airgap"}` })
        )
      )
    );
    this.root.appendChild(topGrid);

    // Catálogo CVE Pesquisável
    const qInput = el("input", {
      type: "search",
      className: "input-field input-sm",
      placeholder: "Buscar CVE-ID, produto, CWE ou resumo...",
      value: this.query,
      onKeydown: (e) => {
        if (e.key === "Enter") this._searchCatalog(e.target.value);
      },
    });
    const formatFaixaObj = (f) => {
      if (!f || typeof f !== "object") return String(f || "");
      if (f.eq) return `= ${f.eq}`;
      const p = [];
      if (f.min_inc) p.push(`>= ${f.min_inc}`);
      if (f.min_exc) p.push(`> ${f.min_exc}`);
      if (f.max_inc) p.push(`<= ${f.max_inc}`);
      if (f.max_exc) p.push(`< ${f.max_exc}`);
      return p.join(" e ") || "-";
    };
    const cveRows = (this.searchRes && this.searchRes.resultados) || [];
    const cveTbody = el("tbody");
    for (const c of cveRows.slice(0, 60)) {
      const faixasTxt = Array.isArray(c.faixas)
        ? c.faixas.map(formatFaixaObj).join(" ; ")
        : c.faixa_casada || "-";
      cveTbody.appendChild(
        el(
          "tr",
          null,
          el("td", { className: "nowrap" }, el("strong", { text: c.cve_id })),
          el("td", { className: "nowrap", text: c.produto }),
          el("td", { className: "nowrap", text: Number(c.cvss_v3 || 0).toFixed(1) }),
          el("td", { className: "nowrap" }, el("span", { className: `status-badge ${severityBadgeClass(c.severidade)}`, text: c.severidade })),
          el("td", { className: "nowrap", text: c.cwe || "-" }),
          el("td", { text: faixasTxt }),
          el("td", { text: c.resumo || "" })
        )
      );
    }

    this.root.appendChild(
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: `CATÁLOGO CVE OFFLINE (${cveRows.length} resultados)` }),
          el(
            "div",
            { className: "toolbar-group" },
            qInput,
            el("button", {
              type: "button",
              className: "btn btn-ghost btn-xs",
              text: "Buscar",
              onClick: () => this._searchCatalog(qInput.value),
            })
          )
        ),
        el(
          "div",
          { className: "panel-body" },
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", { text: "CVE" }), el("th", { text: "Produto" }), el("th", { text: "CVSS" }), el("th", { text: "Sev." }), el("th", { text: "CWE" }), el("th", { text: "Faixas" }), el("th", { text: "Resumo" }))),
              cveTbody
            )
          )
        )
      )
    );

    // Painel Arsenal (ToolRegistry + SkillRegistry)
    const toolsList = (this.arsenal.tools || []).filter((t) => {
      if (!this.toolQuery) return true;
      return `${t.nome} ${t.binario} ${t.descricao}`.toLowerCase().includes(this.toolQuery);
    });
    const toolsTbody = el("tbody");
    for (const t of toolsList.slice(0, 50)) {
      toolsTbody.appendChild(
        el(
          "tr",
          null,
          el("td", null, el("strong", { text: t.nome })),
          el("td", { text: t.caminho_resolvido || t.binario }),
          el("td", { text: `${t.usos} (${Math.round((t.taxa_sucesso || 0) * 100)}% ok)` }),
          el("td", { text: `${(t.flags_descobertas || []).length} flags` }),
          el("td", { text: (t.flags_descobertas || []).slice(0, 10).join(" ") || "-" })
        )
      );
    }

    const toolSearch = el("input", {
      type: "search",
      className: "input-field input-sm",
      placeholder: "Filtrar ferramenta...",
      value: this.toolQuery,
      onInput: (e) => {
        this.toolQuery = String(e.target.value || "").trim().toLowerCase();
        this.render();
      },
    });

    this.root.appendChild(
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: `ARSENAL CLI (${toolsList.length} ferramentas · ${this.arsenal.total_skills || 0} skills)` }),
          toolSearch
        ),
        el(
          "div",
          { className: "panel-body" },
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", { text: "Ferramenta" }), el("th", { text: "Caminho" }), el("th", { text: "Usos / Taxa" }), el("th", { text: "Flags" }), el("th", { text: "Amostra --help" }))),
              toolsTbody
            )
          )
        )
      )
    );
  }
}

/* ============================================================================
 * ABA 6 — GOVERNANÇA POLICYENGINE CRUD & LOGS FORENSES
 * ========================================================================== */
export class GovernanceLogsTabController {
  constructor({ rootEl, onMutated }) {
    this.root = rootEl;
    this.onMutated = onMutated;
    this.policiesData = null;
    this.logsIndex = null;
    this.selectedSessionFile = "";
    this.sessionEvents = null;
    this.logCategory = "TODOS";
    this.logSearch = "";
    this._bindPolicyModal();
  }

  _bindPolicyModal() {
    const modal = document.getElementById("policy-modal");
    const form = document.getElementById("policy-form");
    const btnClose = document.getElementById("policy-modal-close");
    const btnCancel = document.getElementById("policy-form-cancel");
    if (!modal || !form || modal.dataset.bound === "1") return;
    modal.dataset.bound = "1";

    const closeModal = () => modal.classList.add("hidden");
    btnClose.addEventListener("click", closeModal);
    btnCancel.addEventListener("click", closeModal);

    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const id = document.getElementById("pol-id").value.trim();
      const payload = {
        nome: document.getElementById("pol-nome").value.trim(),
        efeito: document.getElementById("pol-efeito").value,
        prioridade: Number(document.getElementById("pol-prioridade").value || 100),
        ativa: document.getElementById("pol-ativa").value === "true",
        escopo_alvos: document.getElementById("pol-alvos").value,
        portas: document.getElementById("pol-portas").value,
        ferramentas: document.getElementById("pol-ferramentas").value,
        rate_limit_por_min: Number(document.getElementById("pol-rate").value || 0),
        timeout_max_s: Number(document.getElementById("pol-timeout").value || 0),
        descricao: document.getElementById("pol-descricao").value.trim(),
      };
      try {
        if (id) {
          await apiRequest(`/api/policies/${encodeURIComponent(id)}`, { method: "PUT", body: payload });
          showToast(`Regra '${payload.nome}' atualizada.`, "ok");
        } else {
          await apiRequest("/api/policies", { method: "POST", body: payload });
          showToast(`Regra '${payload.nome}' criada.`, "ok");
        }
        closeModal();
        await this.load();
        if (this.onMutated) this.onMutated();
      } catch (err) {
        showToast(`Erro ao salvar regra: ${err.message}`, "err");
      }
    });
  }

  _openPolicyModal(regra = null) {
    const modal = document.getElementById("policy-modal");
    document.getElementById("policy-modal-title").textContent = regra
      ? `EDITAR REGRA #${regra.id}`
      : "NOVA REGRA DE POLÍTICA";
    document.getElementById("pol-id").value = regra ? String(regra.id) : "";
    document.getElementById("pol-nome").value = regra ? regra.nome : "";
    document.getElementById("pol-efeito").value = regra ? regra.efeito : "DENY";
    document.getElementById("pol-prioridade").value = regra ? String(regra.prioridade) : "100";
    document.getElementById("pol-ativa").value = regra ? String(Boolean(regra.ativa)) : "true";
    document.getElementById("pol-alvos").value = regra ? (regra.escopo_alvos || ["*"]).join(", ") : "*";
    document.getElementById("pol-portas").value = regra ? (regra.portas || []).join(", ") : "";
    document.getElementById("pol-ferramentas").value = regra ? (regra.ferramentas || ["*"]).join(", ") : "*";
    document.getElementById("pol-rate").value = regra ? String(regra.rate_limit_por_min || 0) : "0";
    document.getElementById("pol-timeout").value = regra ? String(regra.timeout_max_s || 0) : "0";
    document.getElementById("pol-descricao").value = regra ? regra.descricao || "" : "";
    modal.classList.remove("hidden");
    document.getElementById("pol-nome").focus();
  }

  async load() {
    const [pol, logs] = await Promise.all([
      apiRequest("/api/policies"),
      apiRequest("/api/logs/sessions"),
    ]);
    this.policiesData = pol;
    this.logsIndex = logs;
    const sessoes = logs.sessoes || [];
    if (!this.selectedSessionFile && sessoes.length > 0) {
      const firstJsonl = sessoes.find((s) => s.jsonl_existe && s.arquivo_jsonl);
      if (firstJsonl) this.selectedSessionFile = firstJsonl.arquivo_jsonl;
    }
    if (this.selectedSessionFile) {
      await this._loadSessionEvents();
    }
    this.render();
  }

  async _loadSessionEvents() {
    if (!this.selectedSessionFile) {
      this.sessionEvents = null;
      return;
    }
    try {
      const qs = new URLSearchParams();
      if (this.logCategory && this.logCategory !== "TODOS") qs.set("categoria", this.logCategory);
      if (this.logSearch) qs.set("q", this.logSearch);
      qs.set("limit", "250");
      this.sessionEvents = await apiRequest(
        `/api/logs/sessions/${encodeURIComponent(this.selectedSessionFile)}?${qs.toString()}`
      );
    } catch (err) {
      this.sessionEvents = null;
      showToast(`Erro ao ler sessão JSONL: ${err.message}`, "warn");
    }
  }

  async _toggleRule(regra) {
    try {
      await apiRequest(`/api/policies/${encodeURIComponent(String(regra.id))}`, {
        method: "PUT",
        body: { ativa: !regra.ativa },
      });
      showToast(`Regra '${regra.nome}' ${!regra.ativa ? "ativada" : "desativada"}.`, "ok");
      await this.load();
      if (this.onMutated) this.onMutated();
    } catch (err) {
      showToast(`Erro ao alternar regra: ${err.message}`, "err");
    }
  }

  async _deleteRule(regra) {
    const ok = await openConfirmModal({
      title: `REMOVER REGRA #${regra.id}`,
      message: `Remover permanentemente a regra '${regra.nome}' (${regra.efeito}) do PolicyEngine?`,
      confirmLabel: "Remover",
    });
    if (!ok) return;
    try {
      await apiRequest(`/api/policies/${encodeURIComponent(String(regra.id))}`, { method: "DELETE" });
      showToast(`Regra '${regra.nome}' removida.`, "ok");
      await this.load();
      if (this.onMutated) this.onMutated();
    } catch (err) {
      showToast(`Erro ao remover regra: ${err.message}`, "err");
    }
  }

  async _clearAllRules() {
    const ok = await openConfirmModal({
      title: "LIMPAR TODAS AS REGRAS DO POLICYENGINE",
      message: "Remover 100% das regras em policy_rules (deixando a política totalmente aberta conforme governança CRUD)?",
      confirmLabel: "Limpar Todas",
    });
    if (!ok) return;
    try {
      const res = await apiRequest("/api/policies/clear", { method: "POST", body: { confirmar: true } });
      showToast(`${res.removidas} regra(s) removida(s).`, "ok");
      await this.load();
      if (this.onMutated) this.onMutated();
    } catch (err) {
      showToast(`Erro ao limpar regras: ${err.message}`, "err");
    }
  }

  render() {
    clearNode(this.root);
    if (!this.policiesData || !this.logsIndex) {
      this.root.appendChild(el("div", { className: "panel panel-body muted-text", text: "Carregando Governança & Logs..." }));
      return;
    }

    const regras = this.policiesData.regras || [];
    const cfg = this.policiesData.config_colonia || {};
    const ro = stateSession.modoSomenteLeitura;

    // 1) Tabela PolicyEngine CRUD
    const polBody = el("tbody");
    if (regras.length === 0) {
      polBody.appendChild(
        el("tr", null, el("td", { colSpan: "8", className: "muted-text", text: "Nenhuma regra cadastrada (política aberta sob governança CRUD)." }))
      );
    } else {
      for (const r of regras) {
        polBody.appendChild(
          el(
            "tr",
            null,
            el("td", { text: `#${r.id}` }),
            el("td", null, el("strong", { text: r.nome })),
            el("td", null, el("span", { className: `status-badge ${r.efeito === "DENY" ? "badge-crimson" : "badge-emerald"}`, text: r.efeito })),
            el("td", { text: String(r.prioridade) }),
            el("td", { text: (r.escopo_alvos || ["*"]).join(", ") }),
            el("td", { text: `${(r.ferramentas || ["*"]).join(", ")}${(r.portas || []).length ? ` [p:${r.portas.join(",")}]` : ""}` }),
            el("td", null, el("span", { className: `status-badge ${r.ativa ? "badge-emerald" : "badge-neutral"}`, text: r.ativa ? "ATIVA" : "INATIVA" })),
            el(
              "td",
              null,
              el(
                "div",
                { className: "action-row" },
                el("button", {
                  type: "button",
                  className: "btn btn-ghost btn-xs",
                  text: r.ativa ? "Desativar" : "Ativar",
                  disabled: ro,
                  onClick: () => this._toggleRule(r),
                }),
                el("button", {
                  type: "button",
                  className: "btn btn-ghost btn-xs",
                  text: "Editar",
                  disabled: ro,
                  onClick: () => this._openPolicyModal(r),
                }),
                el("button", {
                  type: "button",
                  className: "btn btn-crimson btn-xs",
                  text: "Excluir",
                  disabled: ro,
                  onClick: () => this._deleteRule(r),
                })
              )
            )
          )
        );
      }
    }

    this.root.appendChild(
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: `6 : POLICY ENGINE CRUD (${this.policiesData.regras_ativas}/${this.policiesData.total_regras} ativas)` }),
          el(
            "div",
            { className: "toolbar-group" },
            el("button", {
              type: "button",
              className: "btn btn-purple btn-xs",
              text: "+ Nova Regra",
              disabled: ro,
              onClick: () => this._openPolicyModal(null),
            }),
            el("button", {
              type: "button",
              className: "btn btn-crimson btn-xs",
              text: "Limpar Todas",
              disabled: ro || regras.length === 0,
              onClick: () => this._clearAllRules(),
            })
          )
        ),
        el(
          "div",
          { className: "panel-body" },
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", { text: "ID" }), el("th", { text: "Nome" }), el("th", { text: "Efeito" }), el("th", { text: "Prio." }), el("th", { text: "Escopo Alvos" }), el("th", { text: "Ferramentas / Portas" }), el("th", { text: "Status" }), el("th", { text: "Ações" }))),
              polBody
            )
          )
        )
      )
    );

    // 2) Configuração Dinâmica da Colônia (`colony_runtime_config`)
    const cfgInputs = {};
    const fields = [
      ["max_spores", "Max Spores", "number", cfg.max_spores ?? 4],
      ["capacidade_fila", "Capacidade Fila", "number", cfg.capacidade_fila ?? 64],
      ["default_timeout_s", "Timeout Padrão (s)", "number", cfg.default_timeout_s ?? 30],
      ["rate_limit_global_por_min", "Rate Limit Global (/min)", "number", cfg.rate_limit_global_por_min ?? 0],
      ["cb_limiar_falhas", "Circuit Breaker Limiar", "number", cfg.cb_limiar_falhas ?? 3],
      ["cb_janela_reset_s", "CB Janela Reset (s)", "number", cfg.cb_janela_reset_s ?? 60],
      ["web_max_rotas_crawl", "Web Max Rotas (0=padrão)", "number", cfg.web_max_rotas_crawl ?? 0],
      ["web_profundidade_crawl", "Web Profundidade (0=padrão)", "number", cfg.web_profundidade_crawl ?? 0],
    ];
    const cfgGrid = el(
      "div",
      { className: "grid-4" },
      fields.map(([key, lbl, type, val]) => {
        const inp = el("input", {
          type,
          className: "input-field input-sm",
          value: String(val),
          disabled: ro,
        });
        cfgInputs[key] = inp;
        return el("label", { className: "form-field" }, el("span", { text: lbl }), inp);
      })
    );

    const cfgForm = el(
      "form",
      {
        className: "panel-body tab-container",
        onSubmit: async (ev) => {
          ev.preventDefault();
          const body = {};
          for (const [k, inp] of Object.entries(cfgInputs)) {
            body[k] = Number(inp.value);
          }
          try {
            await apiRequest("/api/policies/config", { method: "PUT", body });
            showToast("Configuração da Colônia atualizada.", "ok");
            await this.load();
            if (this.onMutated) this.onMutated();
          } catch (err) {
            showToast(`Erro ao salvar configuração: ${err.message}`, "err");
          }
        },
      },
      cfgGrid,
      el(
        "div",
        { className: "action-row action-end" },
        el("span", { className: "mono-dim", text: `Versão política: v${cfg.versao_politica || 1}` }),
        el("button", { type: "submit", className: "btn btn-emerald btn-xs", text: "Salvar Parâmetros da Colônia", disabled: ro })
      )
    );

    this.root.appendChild(
      el(
        "div",
        { className: "panel" },
        el("div", { className: "panel-header" }, el("span", { className: "panel-title", text: "PARÂMETROS RUNTIME DA COLÔNIA (colony_runtime_config)" })),
        cfgForm
      )
    );

    // 3) Explorador Forense de Sessões JSONL + Policy Audit Log
    const sessoes = this.logsIndex.sessoes || [];
    const sessSelect = el(
      "select",
      {
        className: "input-select input-sm",
        onChange: async (e) => {
          this.selectedSessionFile = e.target.value;
          await this._loadSessionEvents();
          this.render();
        },
      },
      sessoes.filter((s) => s.jsonl_existe && s.arquivo_jsonl).map((s) =>
        el("option", {
          value: s.arquivo_jsonl,
          selected: s.arquivo_jsonl === this.selectedSessionFile,
          text: `${s.session_id} (${s.modo || "op"} · ${Math.round((s.jsonl_bytes || 0) / 1024)} KB)`,
        })
      )
    );

    const searchLogInp = el("input", {
      type: "search",
      className: "input-field input-sm",
      placeholder: "Buscar texto no JSONL...",
      value: this.logSearch,
      onKeydown: async (e) => {
        if (e.key === "Enter") {
          this.logSearch = e.target.value;
          await this._loadSessionEvents();
          this.render();
        }
      },
    });

    const catPills = ["TODOS", "EXEC", "MURPHY", "ML", "LLM", "VETO", "POLICY"].map((c) =>
      el("button", {
        type: "button",
        className: `filter-pill${this.logCategory === c ? " active" : ""}`,
        text: c,
        onClick: async () => {
          this.logCategory = c;
          await this._loadSessionEvents();
          this.render();
        },
      })
    );

    const evRows = (this.sessionEvents && this.sessionEvents.eventos) || [];
    const evBody = el("tbody");
    if (evRows.length === 0) {
      evBody.appendChild(el("tr", null, el("td", { colSpan: "4", className: "muted-text", text: "Nenhum evento JSONL encontrado para este filtro." })));
    } else {
      for (const ev of evRows.slice(-120).reverse()) {
        evBody.appendChild(
          el(
            "tr",
            null,
            el("td", { text: `L${ev.linha}` }),
            el("td", null, el("span", { className: "status-badge badge-purple", text: ev.categoria })),
            el("td", { text: `${ev.tipo} (${ev.timestamp || "-"})` }),
            el("td", { text: JSON.stringify(ev.payload).slice(0, 260) })
          )
        );
      }
    }

    const audRows = this.logsIndex.policy_audit_log || [];
    const audBody = el("tbody");
    for (const a of audRows.slice(0, 30)) {
      audBody.appendChild(
        el(
          "tr",
          null,
          el("td", { className: "nowrap", text: `#${a.id}` }),
          el("td", { className: "nowrap", text: a.timestamp }),
          el("td", { className: "nowrap" }, el("strong", { text: a.acao })),
          el("td", { text: JSON.stringify(a.detalhe).slice(0, 220) })
        )
      );
    }

    this.root.appendChild(
      el(
        "div",
        { className: "grid-2" },
        el(
          "div",
          { className: "panel" },
          el(
            "div",
            { className: "panel-header" },
            el("span", { className: "panel-title", text: "EXPLORADOR FORENSE (Logs_Operacionais/*.jsonl)" }),
            el("div", { className: "toolbar-group" }, sessSelect, searchLogInp)
          ),
          el(
            "div",
            { className: "panel-body tab-container" },
            el("div", { className: "pill-group" }, catPills),
            el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", { text: "Linha" }), el("th", { text: "Cat." }), el("th", { text: "Tipo / Timestamp" }), el("th", { text: "Payload Sanitizado" }))),
                evBody
              )
            )
          )
        ),
        el(
          "div",
          { className: "panel" },
          el("div", { className: "panel-header" }, el("span", { className: "panel-title", text: `POLICY AUDIT LOG (${audRows.length} recentes)` })),
          el(
            "div",
            { className: "panel-body" },
            el(
              "div",
              { className: "table-wrap" },
              el(
                "table",
                { className: "data-table" },
                el("thead", null, el("tr", null, el("th", { text: "ID" }), el("th", { text: "Timestamp" }), el("th", { text: "Ação" }), el("th", { text: "Detalhes" }))),
                audBody
              )
            )
          )
        )
      )
    );
  }
}
