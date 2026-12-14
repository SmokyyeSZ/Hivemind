/**
 * Core/web_assets/tab_missoes.js — Aba 7: Missões Estratégicas (Control Plane + Data Plane — ADR-050).
 *
 * Construção 100% segura por DOM APIs explícitas (createElement / textContent via helpers de api.js).
 * Fluxo completo no navegador local:
 *   Ingestão (URL / Manual / Arquivo / Dossiê) -> Diagnóstico Interno vs. Externo + Handoff Manual ->
 *   Revisão de Estratégia DAG + Pre-Flight PolicyEngine -> Aprovação explícita por SHA-256 ->
 *   Despacho de Spores com SSE ao vivo -> Relatório Consolidado & Provas SHA-256.
 */

import {
  apiRequest,
  clearNode,
  copyText,
  el,
  openConfirmModal,
  riskBadgeClass,
  severityBadgeClass,
  showToast,
  stateSession,
} from "/assets/api.js";

function estadoBadgeClass(estado) {
  const s = String(estado || "").toUpperCase();
  if (s === "CONCLUIDA") return "badge-emerald";
  if (s === "DESPACHO_SPORES" || s === "CONSOLIDACAO_EVIDENCIAS") return "badge-cyan";
  if (s === "REVISAO_OPERADOR") return "badge-purple";
  if (s === "AGUARDANDO_ENUNCIADO_MANUAL" || s === "PRE_FLIGHT_POLICY") return "badge-amber";
  if (s === "ABORTADA") return "badge-crimson";
  return "badge-cyan";
}

function preflightBadgeClass(status) {
  const s = String(status || "").toUpperCase();
  if (s === "AUTORIZADA_POLICY") return "badge-emerald";
  if (s === "NEGADA_POLICY") return "badge-crimson";
  if (s === "DESABILITADA") return "badge-amber";
  return "badge-cyan";
}

export class MissionsTabController {
  constructor({ rootEl, onOpenDossier = null, onMutated = null }) {
    this.rootEl = rootEl;
    this.onOpenDossier = onOpenDossier;
    this.onMutated = onMutated;
    this.missoes = [];
    this.ativas = new Set();
    this.activeId = null;
    this.activeDetail = null;
    this.activeReport = null;
    this.emExecucao = false;
    this.sseFeed = [];
    this.draftTaskEnabled = new Map();
    this.loading = false;
    this.sourceMode = "url";
    this._renderSkeleton();
  }

  _renderSkeleton() {
    if (!this.rootEl) return;
    clearNode(this.rootEl);

    const leftCol = el("aside", { className: "missions-left-col" });
    const rightCol = el("div", { className: "missions-right-col" });

    // Painel 1: Nova Missão
    const newPanel = el("div", { className: "panel" });
    newPanel.appendChild(
      el(
        "div",
        { className: "panel-header" },
        el("span", { className: "panel-title", text: "NOVA MISSÃO ESTRATÉGICA" }),
        el("span", { className: "mono-dim", text: "ADR-050" })
      )
    );
    const form = el("form", { className: "panel-body mission-form", id: "mission-create-form" });

    const modeSelect = el(
      "select",
      { className: "input-select", id: "mission-source-mode", "aria-label": "Tipo de fonte" },
      el("option", { value: "url", text: "URL HTTP/HTTPS (Leitura Segura)" }),
      el("option", { value: "enunciado", text: "Enunciado Manual (Texto)" }),
      el("option", { value: "arquivo", text: "Arquivo Local" }),
      el("option", { value: "dossie_id", text: "Dossiê Existente (?mode=ro)" })
    );
    const postureSelect = el(
      "select",
      { className: "input-select", id: "mission-posture", "aria-label": "Postura operacional" },
      el("option", { value: "RED", text: "Postura RED (Ofensiva Controlada)" }),
      el("option", { value: "BLUE", text: "Postura BLUE (Defensiva / Auditoria)" })
    );
    const inputLine = el("input", {
      type: "text",
      className: "input-field",
      id: "mission-source-input",
      placeholder: "http://127.0.0.1:3000/enunciado",
      autocomplete: "off",
    });
    const inputArea = el("textarea", {
      className: "input-field mission-textarea hidden",
      id: "mission-source-textarea",
      rows: "4",
      placeholder: "Cole ou descreva o enunciado, escopo autorizado, alvos e objetivos...",
    });
    const submitBtn = el("button", {
      type: "submit",
      className: "btn btn-purple btn-sm",
      id: "mission-create-submit",
      disabled: stateSession.modoSomenteLeitura,
      text: stateSession.modoSomenteLeitura ? "Somente Leitura (?mode=ro)" : "Iniciar & Planejar",
    });

    modeSelect.addEventListener("change", () => {
      this.sourceMode = modeSelect.value;
      const isText = this.sourceMode === "enunciado";
      inputLine.classList.toggle("hidden", isText);
      inputArea.classList.toggle("hidden", !isText);
      if (this.sourceMode === "url") inputLine.placeholder = "http://127.0.0.1:3000/enunciado";
      else if (this.sourceMode === "arquivo") inputLine.placeholder = "/caminho/local/enunciado.txt";
      else if (this.sourceMode === "dossie_id") inputLine.placeholder = "ID numérico do dossiê (ex.: 50)";
    });

    form.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (stateSession.modoSomenteLeitura) return;
      const mode = modeSelect.value;
      const body = { postura: postureSelect.value };
      if (mode === "enunciado") {
        const txt = String(inputArea.value || "").trim();
        if (!txt) return showToast("Informe o enunciado da missão.", "warn");
        body.enunciado = txt;
      } else {
        const val = String(inputLine.value || "").trim();
        if (!val) return showToast("Informe a origem da missão.", "warn");
        if (mode === "dossie_id") body.dossie_id = Number(val);
        else body[mode] = val;
      }
      await this._createMission(body, submitBtn, inputLine, inputArea);
    });

    form.appendChild(el("div", { className: "mission-form-row" }, modeSelect, postureSelect));
    form.appendChild(inputLine);
    form.appendChild(inputArea);
    form.appendChild(el("div", { className: "action-row action-end" }, submitBtn));
    newPanel.appendChild(form);
    leftCol.appendChild(newPanel);

    // Painel 2: Lista de Missões
    const listPanel = el("div", { className: "panel mission-list-panel" });
    const btnReload = el("button", {
      type: "button",
      className: "btn btn-ghost btn-xs",
      text: "Atualizar",
      onClick: () => this.load(this.activeId),
    });
    listPanel.appendChild(
      el(
        "div",
        { className: "panel-header" },
        el("span", { className: "panel-title", text: "MISSÕES PERSISTIDAS (?mode=ro)" }),
        btnReload
      )
    );
    this.listBodyEl = el("div", { className: "panel-body scroll-y mission-list-body", id: "missions-list-body" });
    listPanel.appendChild(this.listBodyEl);
    leftCol.appendChild(listPanel);

    // Coluna Direita: Detalhe da Missão Ativa + Feed SSE
    this.detailRootEl = el("div", { className: "missions-detail-stack", id: "missions-detail-root" });
    rightCol.appendChild(this.detailRootEl);

    const grid = el("div", { className: "missions-layout" }, leftCol, rightCol);
    this.rootEl.appendChild(grid);
    this._renderDetail();
  }

  async _createMission(body, submitBtn, inputLine, inputArea) {
    submitBtn.disabled = true;
    const prevTxt = submitBtn.textContent;
    submitBtn.textContent = "Processando...";
    try {
      const res = await apiRequest("/api/missions", { method: "POST", body });
      inputLine.value = "";
      inputArea.value = "";
      if (res.missao_id) {
        this.activeId = res.missao_id;
      }
      if (res.aguardando_enunciado_manual) {
        showToast("Leitura bloqueada/externa: forneça o enunciado manual no painel ao lado.", "warn", 5000);
      } else {
        showToast(`Missão ${res.missao_id} em ${res.estado_fsm}.`, "ok");
      }
      await this.load(this.activeId);
    } catch (err) {
      const p = err.payload || {};
      if (p.missao_id) {
        this.activeId = p.missao_id;
        await this.load(this.activeId);
      }
      showToast(`Falha ao iniciar missão: ${err.message}`, "err", 5500);
    } finally {
      submitBtn.disabled = stateSession.modoSomenteLeitura;
      submitBtn.textContent = prevTxt;
    }
  }

  async load(selectId = null) {
    this.loading = true;
    try {
      const data = await apiRequest("/api/missions?limit=60");
      this.missoes = data.missoes || [];
      this.ativas = new Set(data.ativas || []);
      const alvoId = selectId || this.activeId || (this.missoes[0] ? this.missoes[0].missao_id : null);
      this._renderList();
      if (alvoId) {
        await this.selectMission(alvoId);
      } else {
        this.activeId = null;
        this.activeDetail = null;
        this.activeReport = null;
        this._renderDetail();
      }
    } catch (err) {
      showToast(`Erro ao carregar missões: ${err.message}`, "err");
    } finally {
      this.loading = false;
    }
  }

  async selectMission(missaoId) {
    this.activeId = missaoId;
    this._renderList();
    try {
      const [det, rep] = await Promise.all([
        apiRequest(`/api/missions/${encodeURIComponent(missaoId)}`),
        apiRequest(`/api/missions/${encodeURIComponent(missaoId)}/report`),
      ]);
      this.activeDetail = det.missao || null;
      this.emExecucao = Boolean(det.em_execucao);
      this.activeReport = rep || null;
      this.draftTaskEnabled.clear();
      const tarefas = (this.activeDetail && this.activeDetail.estrategia && this.activeDetail.estrategia.tarefas) || [];
      for (const t of tarefas) {
        this.draftTaskEnabled.set(t.tarefa_id, Boolean(t.habilitada));
      }
      this._renderDetail();
    } catch (err) {
      showToast(`Erro ao carregar missão ${missaoId}: ${err.message}`, "err");
    }
  }

  handleSseEvent(evName, payload) {
    if (!evName || !evName.startsWith("mission_")) return;
    const mid = payload && payload.missao_id ? String(payload.missao_id) : "";
    this.sseFeed.unshift({
      ts: (payload && payload.timestamp) || new Date().toLocaleTimeString(),
      evName,
      missao_id: mid,
      resumo: this._summarizeSse(evName, payload || {}),
    });
    if (this.sseFeed.length > 40) this.sseFeed.pop();

    if (evName === "mission_consolidated" && this.onMutated) {
      this.onMutated();
    }
    if (!this.activeId || mid === this.activeId) {
      this.load(this.activeId || mid || null);
    } else {
      this._renderSseFeedOnly();
    }
  }

  _summarizeSse(evName, p) {
    if (evName === "mission_state_change") {
      return `Estado -> ${p.estado_fsm || "?"} (v${p.versao_estrategia || 0}) ${p.detalhe || ""}`.trim();
    }
    if (evName === "mission_read_diagnostic") {
      return `[${p.origem_falha || "?"}] ${p.codigo_falha || "?"}: ${p.mensagem_operador || ""}`;
    }
    if (evName === "mission_strategy_ready") {
      return `Estratégia v${p.versao_estrategia || 0} pronta · ${p.total_tarefas || 0} tarefas · sha=${String(p.estrategia_sha256_atual || "").slice(0, 12)}`;
    }
    if (evName === "mission_spore_update") {
      return `Onda ${p.onda ?? 0} · ${p.tarefa_id || "-"} -> ${p.status || p.tipo || "?"} (provas=${p.provas ?? 0})`;
    }
    if (evName === "mission_consolidated") {
      return `Consolidada [${p.status_consolidado || "?"}] · provas=${p.total_provas_confirmadas ?? 0} · risco=${Number(p.risco_estimado || 0).toFixed(2)}`;
    }
    return JSON.stringify(p).slice(0, 140);
  }

  _renderList() {
    if (!this.listBodyEl) return;
    clearNode(this.listBodyEl);
    if (!this.missoes.length) {
      this.listBodyEl.appendChild(
        el("div", { className: "muted-text", text: "Nenhuma missão registrada ainda. Inicie uma acima." })
      );
      return;
    }
    for (const m of this.missoes) {
      const isSel = m.missao_id === this.activeId;
      const isRun = this.ativas.has(m.missao_id);
      const card = el(
        "button",
        {
          type: "button",
          className: `mission-list-item${isSel ? " selected" : ""}`,
          onClick: () => this.selectMission(m.missao_id),
        },
        el(
          "div",
          { className: "mission-item-top" },
          el("span", { className: "mono-strong", text: m.missao_id }),
          el("span", {
            className: `status-badge ${estadoBadgeClass(m.estado_fsm)}`,
            text: isRun ? `${m.estado_fsm} · RUN` : m.estado_fsm,
          })
        ),
        el(
          "div",
          { className: "mission-item-meta" },
          el("span", { text: `v${m.versao_estrategia || 0} · ${m.postura || "RED"} · tarefas=${m.total_tarefas || 0}` }),
          el("span", { className: "mono-dim", text: m.estrategia_sha256_atual ? `sha:${m.estrategia_sha256_atual.slice(0, 10)}` : (m.tipo_fonte || "") })
        )
      );
      this.listBodyEl.appendChild(card);
    }
  }

  _renderDetail() {
    if (!this.detailRootEl) return;
    clearNode(this.detailRootEl);

    if (!this.activeDetail) {
      this.detailRootEl.appendChild(
        el(
          "div",
          { className: "panel" },
          el("div", { className: "panel-header" }, el("span", { className: "panel-title", text: "CONTROL PLANE DE MISSÕES" })),
          el(
            "div",
            { className: "panel-body" },
            el("p", {
              className: "muted-text",
              text: "Selecione uma missão na lista à esquerda ou inicie uma nova missão para percorrer Ingestão -> Diagnóstico -> Revisão SHA-256 -> Despacho de Spores -> Relatório Consolidado.",
            })
          )
        )
      );
      return;
    }

    const m = this.activeDetail;
    const estado = String(m.estado_fsm || "");
    const ro = stateSession.modoSomenteLeitura;
    const shaAtual = String(m.estrategia_sha256_atual || "");
    const shaAprov = String(m.estrategia_sha256_aprovado || "");

    // 1) Cabeçalho da Missão
    const headActions = el("div", { className: "action-row" });
    if (shaAtual) {
      headActions.appendChild(
        el("button", {
          type: "button",
          className: "btn btn-ghost btn-xs",
          text: "Copiar SHA-256",
          onClick: () => copyText(shaAtual, "SHA-256 da estratégia copiado."),
        })
      );
    }
    if (m.dossie_id !== null && m.dossie_id !== undefined && this.onOpenDossier) {
      headActions.appendChild(
        el("button", {
          type: "button",
          className: "btn btn-ghost btn-xs",
          text: `Abrir Dossiê #${m.dossie_id}`,
          onClick: () => this.onOpenDossier(m.dossie_id),
        })
      );
    }
    if (!ro && estado !== "CONCLUIDA" && estado !== "ABORTADA") {
      headActions.appendChild(
        el("button", {
          type: "button",
          className: "btn btn-crimson btn-xs",
          text: "Abortar Missão",
          onClick: async () => {
            const ok = await openConfirmModal({
              title: "ABORTAR MISSÃO",
              message: `Deseja encerrar cooperativamente a missão ${m.missao_id} em ABORTADA?`,
              confirmLabel: "Abortar",
            });
            if (!ok) return;
            try {
              await apiRequest(`/api/missions/${encodeURIComponent(m.missao_id)}/abort`, {
                method: "POST",
                body: { motivo: "Aborto solicitado pelo operador no Command Center Web" },
              });
              showToast(`Missão ${m.missao_id} abortada.`, "warn");
              await this.load(m.missao_id);
            } catch (err) {
              showToast(`Erro ao abortar: ${err.message}`, "err");
            }
          },
        })
      );
    }

    const headerPanel = el(
      "div",
      { className: "panel" },
      el(
        "div",
        { className: "panel-header" },
        el(
          "div",
          { className: "toolbar-group" },
          el("span", { className: "panel-title", text: m.missao_id }),
          el("span", { className: `status-badge ${estadoBadgeClass(estado)}`, text: this.emExecucao ? `${estado} · EM EXECUÇÃO` : estado }),
          el("span", { className: "mono-dim", text: `v${m.versao_estrategia || 0} · ${m.postura || "RED"}` })
        ),
        headActions
      ),
      el(
        "div",
        { className: "panel-body mission-meta-grid" },
        el("div", { className: "kv-item" }, el("span", { className: "kv-k", text: "SHA-256 Atual" }), el("span", { className: "kv-v mono-break", text: shaAtual || "(não gerado)" })),
        el("div", { className: "kv-item" }, el("span", { className: "kv-k", text: "SHA-256 Aprovado" }), el("span", { className: "kv-v mono-break", text: shaAprov || "(pendente de revisão humana)" })),
        el("div", { className: "kv-item" }, el("span", { className: "kv-k", text: "Criada / Atualizada" }), el("span", { className: "kv-v", text: `${m.criado_em || "-"} / ${m.atualizado_em || "-"}` }))
      )
    );
    this.detailRootEl.appendChild(headerPanel);

    // 2) Diagnóstico de Leitura & Handoff Manual
    const diag = m.diagnostico_leitura;
    if ((diag && diag.codigo_falha) || estado === "AGUARDANDO_ENUNCIADO_MANUAL") {
      const ehInterna = diag && String(diag.origem_falha || "") === "FALHA_INTERNA_HIVEMIND";
      const diagPanel = el("div", { className: "panel mission-diag-panel" });
      diagPanel.appendChild(
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: "DIAGNÓSTICO DE LEITURA & HANDOFF MANUAL" }),
          el("span", {
            className: `status-badge ${ehInterna ? "badge-crimson" : "badge-amber"}`,
            text: (diag && diag.origem_falha) || "AGUARDANDO_ENUNCIADO_MANUAL",
          })
        )
      );
      const diagBody = el("div", { className: "panel-body" });
      if (diag && diag.codigo_falha) {
        diagBody.appendChild(
          el(
            "div",
            { className: "mission-diag-box" },
            el("div", { className: "mono-strong", text: `Código: ${diag.codigo_falha} · Bug Interno: ${diag.eh_possivel_bug_interno ? "SIM" : "NÃO"} · Ação: ${diag.acao_recomendada || "-"}` }),
            el("p", { text: diag.mensagem_operador || "" }),
            diag.evidencia_tecnica ? el("div", { className: "mono-dim", text: `Evidência: ${diag.evidencia_tecnica}` }) : null
          )
        );
      }
      if (estado === "AGUARDANDO_ENUNCIADO_MANUAL" && !ro) {
        const manTa = el("textarea", {
          className: "input-field mission-textarea",
          rows: "5",
          placeholder: "Escreva ou cole aqui o enunciado completo do desafio/auditoria para prosseguir...",
        });
        const manBtn = el("button", {
          type: "button",
          className: "btn btn-purple btn-sm",
          text: "Enviar Enunciado Manual & Planejar",
          onClick: async () => {
            const txt = String(manTa.value || "").trim();
            if (!txt) return showToast("Digite o enunciado manual antes de enviar.", "warn");
            manBtn.disabled = true;
            try {
              await apiRequest(`/api/missions/${encodeURIComponent(m.missao_id)}/manual`, {
                method: "POST",
                body: { enunciado: txt },
              });
              showToast("Enunciado manual ingerido e estratégia planejada.", "ok");
              await this.load(m.missao_id);
            } catch (err) {
              showToast(`Erro no handoff manual: ${err.message}`, "err", 5500);
            } finally {
              manBtn.disabled = false;
            }
          },
        });
        diagBody.appendChild(manTa);
        diagBody.appendChild(el("div", { className: "action-row action-end" }, manBtn));
      }
      diagPanel.appendChild(diagBody);
      this.detailRootEl.appendChild(diagPanel);
    }

    // 3) Estratégia DAG, Pre-Flight PolicyEngine e Porta de Revisão SHA-256
    const est = m.estrategia;
    if (est && Array.isArray(est.tarefas) && est.tarefas.length > 0) {
      const stratPanel = el("div", { className: "panel" });
      const orc = est.orcamento_global || {};
      stratPanel.appendChild(
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: `ESTRATÉGIA DAG (v${est.versao || m.versao_estrategia})` }),
          el("span", { className: "mono-dim", text: `max_spores=${orc.max_spores || 0} · timeout=${orc.timeout_total_s || 0}s` })
        )
      );
      const stratBody = el("div", { className: "panel-body" });
      if (est.racional_estrategico) {
        stratBody.appendChild(el("p", { className: "muted-text", text: est.racional_estrategico }));
      }

      const tbl = el("table", { className: "data-table" });
      tbl.appendChild(
        el(
          "thead",
          null,
          el(
            "tr",
            null,
            el("th", { text: "On" }),
            el("th", { text: "Onda" }),
            el("th", { text: "ID" }),
            el("th", { text: "Casta" }),
            el("th", { text: "Ferramenta" }),
            el("th", { text: "Alvo" }),
            el("th", { text: "Deps" }),
            el("th", { text: "Pre-Flight Policy" })
          )
        )
      );
      const tbody = el("tbody");
      const podeEditar = estado === "REVISAO_OPERADOR" && !ro;
      for (const t of est.tarefas) {
        const chk = el("input", {
          type: "checkbox",
          checked: this.draftTaskEnabled.has(t.tarefa_id) ? this.draftTaskEnabled.get(t.tarefa_id) : Boolean(t.habilitada),
          disabled: !podeEditar,
          onChange: () => this.draftTaskEnabled.set(t.tarefa_id, chk.checked),
        });
        const pf = t.preflight || {};
        const alvoTxt = t.porta !== null && t.porta !== undefined ? `${t.alvo_recurso}:${t.porta}` : String(t.alvo_recurso || "");
        const depsTxt = Array.isArray(t.depende_de) && t.depende_de.length ? t.depende_de.join(", ") : "-";
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", null, chk),
            el("td", { text: String(t.onda ?? 0) }),
            el("td", { className: "mono-strong", text: t.tarefa_id }),
            el("td", { text: t.casta_spore }),
            el("td", { text: t.ferramenta_ou_modo }),
            el("td", { className: "mono-dim", text: alvoTxt }),
            el("td", { text: depsTxt }),
            el(
              "td",
              null,
              el("span", { className: `status-badge ${preflightBadgeClass(pf.status)}`, text: pf.status || "PENDENTE" }),
              pf.motivo_policy ? el("div", { className: "mono-dim", text: pf.motivo_policy }) : null
            )
          )
        );
      }
      tbl.appendChild(tbody);
      stratBody.appendChild(el("div", { className: "table-wrap" }, tbl));

      if (podeEditar) {
        const editBar = el("div", { className: "action-row mission-edit-bar" });
        editBar.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-ghost btn-xs",
            text: "Aplicar Edição & Pre-Flight",
            onClick: async () => {
              const desab = [];
              const hab = [];
              for (const t of est.tarefas) {
                const novo = this.draftTaskEnabled.get(t.tarefa_id);
                if (novo === false && t.habilitada) desab.push(t.tarefa_id);
                if (novo === true && !t.habilitada) hab.push(t.tarefa_id);
              }
              try {
                await apiRequest(`/api/missions/${encodeURIComponent(m.missao_id)}/edit`, {
                  method: "POST",
                  body: {
                    desabilitar_tarefas: desab,
                    habilitar_tarefas: hab,
                    reexecutar_preflight: desab.length === 0 && hab.length === 0,
                  },
                });
                showToast("Estratégia e Pre-Flight atualizados.", "ok");
                await this.load(m.missao_id);
              } catch (err) {
                showToast(`Erro ao editar estratégia: ${err.message}`, "err", 5000);
              }
            },
          })
        );
        editBar.appendChild(
          el("button", {
            type: "button",
            className: "btn btn-ghost btn-xs",
            text: "Reexecutar Pre-Flight",
            onClick: async () => {
              try {
                await apiRequest(`/api/missions/${encodeURIComponent(m.missao_id)}/edit`, {
                  method: "POST",
                  body: { reexecutar_preflight: true },
                });
                showToast("Pre-Flight PolicyEngine reavaliado.", "ok");
                await this.load(m.missao_id);
              } catch (err) {
                showToast(`Erro no Pre-Flight: ${err.message}`, "err");
              }
            },
          })
        );
        stratBody.appendChild(editBar);

        // Replanejamento via LLM
        const replanInput = el("input", {
          type: "text",
          className: "input-field input-sm",
          placeholder: "Feedback para replanejamento LLM (gera versão v+1)...",
        });
        const replanBtn = el("button", {
          type: "button",
          className: "btn btn-ghost btn-sm",
          text: "Replanejar (v+1)",
          onClick: async () => {
            const fb = String(replanInput.value || "").trim();
            if (fb.length < 3) return showToast("Informe o feedback de replanejamento.", "warn");
            replanBtn.disabled = true;
            try {
              await apiRequest(`/api/missions/${encodeURIComponent(m.missao_id)}/replan`, {
                method: "POST",
                body: { feedback: fb },
              });
              replanInput.value = "";
              showToast("Nova versão de estratégia gerada para revisão.", "ok");
              await this.load(m.missao_id);
            } catch (err) {
              showToast(`Erro no replanejamento: ${err.message}`, "err", 5500);
            } finally {
              replanBtn.disabled = false;
            }
          },
        });
        stratBody.appendChild(el("div", { className: "mission-inline-form" }, replanInput, replanBtn));

        // Porta de Revisão Humana Obrigatória por SHA-256
        const shaInput = el("input", {
          type: "text",
          className: "input-field input-sm",
          placeholder: "Cole o SHA-256 canônico revisado para aprovar o despacho...",
        });
        const fillShaBtn = el("button", {
          type: "button",
          className: "btn btn-ghost btn-xs",
          text: "Preencher Hash Revisado",
          onClick: () => {
            shaInput.value = shaAtual;
          },
        });
        const approveBtn = el("button", {
          type: "button",
          className: "btn btn-purple btn-sm",
          text: "Aprovar Estratégia (SHA-256)",
          onClick: async () => {
            const shaConf = String(shaInput.value || "").trim();
            if (!shaConf) return showToast("Confirme o SHA-256 antes de aprovar.", "warn");
            try {
              await apiRequest(`/api/missions/${encodeURIComponent(m.missao_id)}/approve`, {
                method: "POST",
                body: { sha256: shaConf },
              });
              showToast("Estratégia aprovada! Pronta para despacho de Spores.", "ok");
              await this.load(m.missao_id);
            } catch (err) {
              showToast(`Aprovação bloqueada: ${err.message}`, "err", 5500);
            }
          },
        });
        stratBody.appendChild(
          el(
            "div",
            { className: "mission-review-gate" },
            el("div", { className: "mono-strong", text: "PORTA DE REVISÃO OBRIGATÓRIA (ZERO AUTO-APROVAÇÃO)" }),
            el("div", { className: "mission-inline-form" }, shaInput, fillShaBtn, approveBtn)
          )
        );
      }

      // Despacho de Spores (somente em DESPACHO_SPORES)
      if (estado === "DESPACHO_SPORES" && !ro) {
        const chkDossie = el("input", { type: "checkbox", id: "mission-save-dossier" });
        const execBtn = el("button", {
          type: "button",
          className: "btn btn-purple btn-sm",
          disabled: this.emExecucao,
          text: this.emExecucao ? "Executando Ondas de Spores..." : "Executar Spores Aprovados",
          onClick: async () => {
            execBtn.disabled = true;
            try {
              await apiRequest(`/api/missions/${encodeURIComponent(m.missao_id)}/execute`, {
                method: "POST",
                body: { salvar_dossie: chkDossie.checked, sincrono: false },
              });
              showToast("Despacho de Spores iniciado. Acompanhe o stream SSE abaixo.", "ok");
              await this.load(m.missao_id);
            } catch (err) {
              showToast(`Falha ao despachar Spores: ${err.message}`, "err", 5500);
              execBtn.disabled = false;
            }
          },
        });
        stratBody.appendChild(
          el(
            "div",
            { className: "mission-exec-bar" },
            el("label", { className: "mission-check-label" }, chkDossie, el("span", { text: "Salvar resumo no Dossiê (15 colunas)" })),
            execBtn
          )
        );
      }

      stratPanel.appendChild(stratBody);
      this.detailRootEl.appendChild(stratPanel);
    }

    // 4) Relatório Consolidado & Provas SHA-256
    if (this.activeReport && this.activeReport.relatorio) {
      const rel = this.activeReport.relatorio;
      const repPanel = el("div", { className: "panel" });
      repPanel.appendChild(
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: "RELATÓRIO CONSOLIDADO & PROVAS SHA-256" }),
          el(
            "div",
            { className: "toolbar-group" },
            el("span", { className: `status-badge ${riskBadgeClass(rel.risco_estimado)}`, text: `Risco ${Number(rel.risco_estimado || 0).toFixed(2)}` }),
            el("span", { className: "mono-dim", text: rel.status_consolidado || "" })
          )
        )
      );
      const repBody = el("div", { className: "panel-body" });
      repBody.appendChild(el("p", { text: rel.conclusao_final || "" }));
      if (rel.foi_reconciliada_anti_contradicao) {
        repBody.appendChild(
          el("div", {
            className: "status-badge badge-amber",
            text: `Guarda Anti-Contradição Aplicada (${rel.motivo_reconciliacao || ""})`,
          })
        );
      }
      const provas = Array.isArray(rel.provas_confirmadas) ? rel.provas_confirmadas : [];
      if (provas.length > 0) {
        const pTbl = el("table", { className: "data-table" });
        pTbl.appendChild(
          el(
            "thead",
            null,
            el(
              "tr",
              null,
              el("th", { text: "Origem" }),
              el("th", { text: "Sev" }),
              el("th", { text: "Categoria" }),
              el("th", { text: "Alvo / Sonda" }),
              el("th", { text: "SHA-256 Evidência" })
            )
          )
        );
        const pBody = el("tbody");
        for (const pv of provas) {
          const alvoS = pv.porta !== null && pv.porta !== undefined ? `${pv.alvo}:${pv.porta}` : String(pv.alvo || "");
          pBody.appendChild(
            el(
              "tr",
              null,
              el("td", { text: pv.origem || "" }),
              el("td", null, el("span", { className: `status-badge ${severityBadgeClass(pv.severidade)}`, text: pv.severidade || "MEDIA" })),
              el("td", { className: "mono-strong", text: pv.categoria || "" }),
              el("td", { text: `${alvoS} · ${pv.endpoint_ou_sonda || ""}` }),
              el("td", { className: "mono-dim", text: String(pv.evidencia_sha256 || "").slice(0, 20) })
            )
          );
        }
        pTbl.appendChild(pBody);
        repBody.appendChild(el("div", { className: "table-wrap" }, pTbl));
      }

      const blqs = Array.isArray(this.activeReport.bloqueios_politica) ? this.activeReport.bloqueios_politica : [];
      if (blqs.length > 0) {
        repBody.appendChild(el("div", { className: "mono-strong", text: `Bloqueios PolicyEngine (${blqs.length}):` }));
        for (const bl of blqs) {
          repBody.appendChild(
            el("div", {
              className: "mono-dim",
              text: `• ${bl.tarefa_id} (${bl.ferramenta} -> ${bl.alvo}): ${bl.motivo}`,
            })
          );
        }
      }
      repPanel.appendChild(repBody);
      this.detailRootEl.appendChild(repPanel);
    }

    // 5) Stream SSE da Missão
    const ssePanel = el("div", { className: "panel" });
    ssePanel.appendChild(
      el(
        "div",
        { className: "panel-header" },
        el("span", { className: "panel-title", text: "TELEMETRIA SSE DE MISSÕES" }),
        el("span", { className: "mono-dim", text: `${this.sseFeed.length} eventos` })
      )
    );
    this.sseFeedBodyEl = el("div", { className: "panel-body scroll-y mission-sse-feed" });
    ssePanel.appendChild(this.sseFeedBodyEl);
    this.detailRootEl.appendChild(ssePanel);
    this._renderSseFeedOnly();
  }

  _renderSseFeedOnly() {
    if (!this.sseFeedBodyEl) return;
    clearNode(this.sseFeedBodyEl);
    if (!this.sseFeed.length) {
      this.sseFeedBodyEl.appendChild(
        el("div", { className: "muted-text", text: "Aguardando eventos SSE (mission_state_change, mission_spore_update, mission_consolidated)..." })
      );
      return;
    }
    for (const item of this.sseFeed.slice(0, 20)) {
      this.sseFeedBodyEl.appendChild(
        el(
          "div",
          { className: "audit-line" },
          el("span", { className: "audit-ts", text: item.ts }),
          el("span", { className: "audit-action", text: `${item.evName} ` }),
          el("span", { className: "muted-text", text: `${item.missao_id ? `[${item.missao_id}] ` : ""}${item.resumo}` })
        )
      );
    }
  }
}
