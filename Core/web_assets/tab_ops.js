/**
 * Core/web_assets/tab_ops.js — Aba 1: Operações ReAct Ao Vivo & Human-on-the-Loop (ADR-029).
 * 100% DOM seguro (`el()`/`svgEl()`/`textContent`, zero injeção HTML bruta), 100% métricas reais (Regra 9).
 */

import {
  apiRequest,
  clearNode,
  copyText,
  el,
  showToast,
  stateSession,
} from "/assets/api.js";
import {
  renderMiniAttackGraphSVG,
  renderProgressBar,
  renderSegmentedMeter,
  renderSparklineSVG,
} from "/assets/charts.js";

function badgeClassForNivel(nivel) {
  const n = String(nivel || "INFO").toUpperCase();
  if (n === "ABORT" || n === "FALHA") return "badge-crimson";
  if (n === "AVISO") return "badge-amber";
  if (n === "SUCESSO") return "badge-emerald";
  if (n === "EXEC" || n === "VETOR") return "badge-cyan";
  if (n === "MOTHER" || n === "EPIGEN") return "badge-purple";
  return "badge-neutral";
}

function slotToneClass(estado) {
  const s = String(estado || "DORMINDO").toUpperCase();
  if (s === "EXECUTANDO") return "slot-running";
  if (s === "PAUSADO") return "slot-paused";
  if (s === "ERRO" || s === "BLOQUEADO_POLICY") return "slot-error";
  return "slot-idle";
}

export class OpsTabController {
  constructor({
    rootEl,
    onOpenDossierInGraph,
    onOpenDossierInTab3,
    onTelemetryUpdated,
    onDossierCreated,
    onMiniUpdated,
  }) {
    this.root = rootEl;
    this.onOpenDossierInGraph = onOpenDossierInGraph || null;
    this.onOpenDossierInTab3 = onOpenDossierInTab3 || null;
    this.onTelemetryUpdated = onTelemetryUpdated || null;
    this.onDossierCreated = onDossierCreated || null;
    this.onMiniUpdated = onMiniUpdated || null;

    this.overview = null;
    this.mlStatus = null;
    this.opsAtivo = Boolean(stateSession.opsAtivo);
    this.motivoInativo = "";
    this.telemetria = null;
    this.cards = { thought: null, action: null, observation: null };
    this.turnos = [];
    this.superficieViva = null;
    this.deliberacaoPendente = null;
    this.sparklineMode = "brier"; // "brier" | "tok_s"
    this.sparklineTokS = [];
    this.sparklineBrier = [];

    this.postura = "RED";
    this.modoWeb = "completa";
    this.cmdHistory = [];
    this.cmdHistIdx = -1;
    this.leftCollapsed = false;
    this.rightCollapsed = false;
    this.abortBusy = false;
    this.submitBusy = false;

    this.refs = {};
    this._buildScaffold();
  }

  _buildScaffold() {
    clearNode(this.root);
    this.root.className = "ops-workspace";

    // ---- COLUNA ESQUERDA: Tríade ML + Shield Metrics + Colônia Spores ----
    const leftTriadBody = el("div", { className: "panel-body" });
    const leftTriadBadge = el("span", { className: "mono-dim", text: "..." });
    const leftShieldBody = el("div", { className: "panel-body" });
    const leftHacBadge = el("span", { className: "status-badge badge-emerald", text: "NORMAL" });
    const leftColonyBody = el("div", { className: "panel-body scroll-y" });
    const leftColonyBadge = el("span", { className: "mono-dim", text: "0/0" });

    const btnPause = el("button", {
      type: "button",
      className: "btn btn-ghost btn-xs",
      text: "Pausar",
      onClick: () => this.pauseColony(),
    });
    const btnResume = el("button", {
      type: "button",
      className: "btn btn-emerald btn-xs",
      text: "Retomar",
      onClick: () => this.resumeColony(),
    });

    const leftCol = el(
      "aside",
      { className: "ops-left-col", "aria-label": "Telemetria Tríade, Escudo e Colônia" },
      el(
        "div",
        { className: "panel" },
        el("div", { className: "panel-header" }, el("span", { className: "panel-title", text: "1 : TRÍADE ML & LABS" }), leftTriadBadge),
        leftTriadBody
      ),
      el(
        "div",
        { className: "panel" },
        el("div", { className: "panel-header" }, el("span", { className: "panel-title", text: "2 : ML SHIELD METRICS" }), leftHacBadge),
        leftShieldBody
      ),
      el(
        "div",
        { className: "panel panel-grow" },
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: "3 : SPORES & CB" }),
          el("div", { className: "toolbar-group" }, leftColonyBadge, btnPause, btnResume)
        ),
        leftColonyBody
      )
    );

    // ---- COLUNA CENTRAL: Cards ReAct Ao Vivo + Console Soberano ----
    const btnToggleLeft = el("button", {
      type: "button",
      className: "btn btn-ghost btn-xs",
      text: "Painel Esq",
      onClick: () => {
        this.leftCollapsed = !this.leftCollapsed;
        this.root.classList.toggle("ops-left-collapsed", this.leftCollapsed);
      },
    });
    const btnToggleRight = el("button", {
      type: "button",
      className: "btn btn-ghost btn-xs",
      text: "Painel Dir",
      onClick: () => {
        this.rightCollapsed = !this.rightCollapsed;
        this.root.classList.toggle("ops-right-collapsed", this.rightCollapsed);
      },
    });
    const statusPill = el("span", { className: "status-badge badge-emerald", text: "PRONTO" });

    const cardThoughtBody = el("div", { className: "react-card-body" });
    const cardThoughtMeta = el("span", { className: "mono-dim", text: "aguardando" });
    const cardActionBody = el("div", { className: "react-card-body" });
    const cardActionMeta = el("span", { className: "mono-dim", text: "aguardando" });
    const cardObsBody = el("div", { className: "react-card-body" });
    const cardObsMeta = el("span", { className: "mono-dim", text: "aguardando" });

    const cardObs = el(
      "div",
      { className: "react-card react-card-observation" },
      el(
        "div",
        { className: "react-card-head" },
        el("span", { className: "react-card-title", text: "OBSERVATION" }),
        cardObsMeta
      ),
      cardObsBody
    );

    const reactStrip = el(
      "div",
      { className: "react-cards-strip", "aria-label": "Ciclo ReAct Ao Vivo" },
      el(
        "div",
        { className: "react-card react-card-thought" },
        el(
          "div",
          { className: "react-card-head" },
          el("span", { className: "react-card-title", text: "THOUGHT · YUKI" }),
          cardThoughtMeta
        ),
        cardThoughtBody
      ),
      el(
        "div",
        { className: "react-card react-card-action" },
        el(
          "div",
          { className: "react-card-head" },
          el("span", { className: "react-card-title", text: "ACTION · MURPHY" }),
          cardActionMeta
        ),
        cardActionBody
      ),
      cardObs
    );

    const warmupBanner = el("div", { className: "ops-warmup-banner" });
    const delibHost = el("div", { className: "ops-delib-host hidden" });
    const turnsScroll = el("div", { className: "ops-turns-scroll scroll-y" });

    const selPostura = el(
      "select",
      {
        className: "input-select input-sm ops-select-compact",
        "aria-label": "Postura operacional",
        onChange: (e) => {
          this.postura = e.target.value === "BLUE" ? "BLUE" : "RED";
        },
      },
      el("option", { value: "RED", text: "RED" }),
      el("option", { value: "BLUE", text: "BLUE" })
    );

    const selModoWeb = el(
      "select",
      {
        className: "input-select input-sm ops-select-compact",
        "aria-label": "Modo de varredura Web",
        onChange: (e) => {
          this.modoWeb = e.target.value;
        },
      },
      el("option", { value: "completa", text: "Web: Completa" }),
      el("option", { value: "rapida", text: "Web: Rápida" }),
      el("option", { value: "off", text: "Web: Off" })
    );

    const promptPrefix = el("span", { className: "ops-prompt-prefix", text: "mother[pronto]>" });
    const promptInput = el("input", {
      type: "text",
      id: "ops-prompt-input",
      className: "input-field ops-prompt-input",
      placeholder: "Digite comando (/status, /analisar 127.0.0.13, /ml) ou instrução natural à MotherMind...",
      autocomplete: "off",
      "aria-label": "Comando para MotherMind",
    });
    const btnSend = el("button", {
      type: "submit",
      id: "ops-prompt-submit",
      className: "btn btn-purple btn-sm",
      text: "Enviar",
    });

    promptInput.addEventListener("keydown", (e) => {
      if (e.key === "ArrowUp") {
        if (this.cmdHistory.length === 0) return;
        e.preventDefault();
        this.cmdHistIdx = Math.min(this.cmdHistory.length - 1, this.cmdHistIdx + 1);
        promptInput.value = this.cmdHistory[this.cmdHistory.length - 1 - this.cmdHistIdx] || "";
      } else if (e.key === "ArrowDown") {
        if (this.cmdHistory.length === 0) return;
        e.preventDefault();
        this.cmdHistIdx -= 1;
        if (this.cmdHistIdx < 0) {
          this.cmdHistIdx = -1;
          promptInput.value = "";
        } else {
          promptInput.value = this.cmdHistory[this.cmdHistory.length - 1 - this.cmdHistIdx] || "";
        }
      }
    });

    const inputForm = el(
      "form",
      {
        className: "ops-input-bar",
        onSubmit: async (e) => {
          e.preventDefault();
          const val = String(promptInput.value || "").trim();
          if (!val) return;
          const ok = await this.submitPrompt(val, {
            postura: this.postura,
            modoWeb: this.modoWeb,
          });
          if (ok) {
            promptInput.value = "";
            this.cmdHistIdx = -1;
          }
        },
      },
      el("div", { className: "ops-input-controls" }, selPostura, selModoWeb),
      el("div", { className: "ops-input-main" }, promptPrefix, promptInput, btnSend)
    );

    const quickShortcuts = el(
      "div",
      { className: "ops-shortcuts-bar" },
      ...[
        { label: "/status", cmd: "/status", submit: true },
        { label: "/ml", cmd: "/ml", submit: true },
        { label: "/help", cmd: "/help", submit: true },
        { label: "/analisar …", cmd: "/analisar ", submit: false },
      ].map((sc) =>
        el("button", {
          type: "button",
          className: "btn btn-ghost btn-xs",
          text: sc.label,
          onClick: () => {
            if (!this.opsAtivo) {
              showToast("Operações ativas desabilitadas em --somente-leitura.", "warn");
              return;
            }
            if (sc.submit) {
              this.submitPrompt(sc.cmd, { postura: this.postura, modoWeb: this.modoWeb });
            } else {
              promptInput.value = sc.cmd;
              promptInput.focus();
            }
          },
        })
      )
    );

    const centerCol = el(
      "div",
      { className: "ops-center-col" },
      el(
        "div",
        { className: "panel ops-toolbar-panel" },
        el(
          "div",
          { className: "panel-header ops-toolbar-head" },
          el(
            "div",
            { className: "toolbar-group" },
            el("span", { className: "panel-title", text: "1 : OPERAÇÕES REACT AO VIVO" }),
            statusPill
          ),
          el("div", { className: "toolbar-group" }, quickShortcuts, btnToggleLeft, btnToggleRight)
        )
      ),
      reactStrip,
      el(
        "div",
        { className: "panel ops-console-panel" },
        warmupBanner,
        delibHost,
        turnsScroll,
        inputForm
      )
    );

    // ---- COLUNA DIREITA: Telemetria Stream + Live Attack Surface/Mini-Grafo + Sparkline ----
    const rightTelBody = el("div", { className: "panel-body scroll-y" });
    const rightTelCount = el("span", { className: "mono-dim", text: "0 ev" });
    const rightSurfBody = el("div", { className: "panel-body" });
    const rightSurfTarget = el("span", { className: "mono-dim", text: "-" });
    const rightSparkBody = el("div", { className: "panel-body" });

    const btnSparkBrier = el("button", {
      type: "button",
      className: "btn btn-ghost btn-xs active-toggle",
      text: "Murphy Brier",
      onClick: () => {
        this.sparklineMode = "brier";
        btnSparkBrier.classList.add("active-toggle");
        btnSparkTok.classList.remove("active-toggle");
        this._renderSparkline();
      },
    });
    const btnSparkTok = el("button", {
      type: "button",
      className: "btn btn-ghost btn-xs",
      text: "Ollama tok/s",
      onClick: () => {
        this.sparklineMode = "tok_s";
        btnSparkTok.classList.add("active-toggle");
        btnSparkBrier.classList.remove("active-toggle");
        this._renderSparkline();
      },
    });

    const rightCol = el(
      "aside",
      { className: "ops-right-col", "aria-label": "Telemetria, Superfície Viva e Sparkline" },
      el(
        "div",
        { className: "panel panel-grow ops-tel-panel" },
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: "TELEMETRIA & AUDIT WAL" }),
          rightTelCount
        ),
        rightTelBody
      ),
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: "LIVE ATTACK SURFACE" }),
          rightSurfTarget
        ),
        rightSurfBody
      ),
      el(
        "div",
        { className: "panel" },
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: "SPARKLINE REAL" }),
          el("div", { className: "toolbar-group" }, btnSparkBrier, btnSparkTok)
        ),
        rightSparkBody
      )
    );

    this.root.appendChild(leftCol);
    this.root.appendChild(centerCol);
    this.root.appendChild(rightCol);

    this.refs = {
      leftTriadBody,
      leftTriadBadge,
      leftShieldBody,
      leftHacBadge,
      leftColonyBody,
      leftColonyBadge,
      btnPause,
      btnResume,
      statusPill,
      cardThoughtBody,
      cardThoughtMeta,
      cardActionBody,
      cardActionMeta,
      cardObs,
      cardObsBody,
      cardObsMeta,
      warmupBanner,
      delibHost,
      turnsScroll,
      selPostura,
      selModoWeb,
      promptPrefix,
      promptInput,
      btnSend,
      rightTelBody,
      rightTelCount,
      rightSurfBody,
      rightSurfTarget,
      rightSparkBody,
    };
  }

  async load() {
    try {
      const [opsState, mlData] = await Promise.all([
        apiRequest("/api/ops/state"),
        apiRequest("/api/ml/status").catch(() => null),
      ]);
      this.opsAtivo = Boolean(opsState.ops_ativo);
      this.motivoInativo = String(opsState.motivo || "");
      this.telemetria = opsState.telemetria || null;
      this.cards = opsState.cards_react || { thought: null, action: null, observation: null };
      this.turnos = Array.isArray(opsState.turnos) ? opsState.turnos : [];
      this.superficieViva = opsState.superficie_viva || null;
      this.deliberacaoPendente = (this.telemetria && this.telemetria.deliberacao_pendente) || null;

      if (this.telemetria && Array.isArray(this.telemetria.sparkline_tok_s)) {
        this.sparklineTokS = this.telemetria.sparkline_tok_s;
      } else if (Array.isArray(opsState.llm_metricas_recentes)) {
        this.sparklineTokS = opsState.llm_metricas_recentes
          .filter((m) => Number(m.tok_s || 0) > 0)
          .map((m) => ({
            label: String(m.timestamp || "").slice(-8),
            y: Number(m.tok_s || 0),
          }));
      }
      if (mlData) {
        this.mlStatus = mlData;
        const exps = (mlData.murphy && mlData.murphy.experiencias_recentes) || [];
        this.sparklineBrier = exps.slice(-20).map((e) => ({
          label: `#${e.id}`,
          y: Number(e.brier_ep || 0),
        }));
      }
      if (this.telemetria && this.telemetria.postura) {
        this.postura = this.telemetria.postura;
        this.refs.selPostura.value = this.postura;
      }
      if (this.telemetria && this.telemetria.modo_web) {
        this.modoWeb = this.telemetria.modo_web;
        this.refs.selModoWeb.value = this.modoWeb;
      }
      this.renderAll();
      if (this.onTelemetryUpdated && this.telemetria) {
        this.onTelemetryUpdated(this.telemetria);
      }
      if (this.onMiniUpdated) this.onMiniUpdated(this.getLatestMiniSummary());
    } catch (err) {
      showToast(`Falha ao carregar estado operacional: ${err.message}`, "err");
    }
  }

  updateOverview(ov) {
    this.overview = ov;
    this._renderLeftTriad();
    this._renderShieldMetrics();
    if (!this.telemetria) {
      this._renderRightTelemetry();
    }
  }

  renderAll() {
    this._renderLeftTriad();
    this._renderShieldMetrics();
    this._renderColonyPanel();
    this._renderWarmupBanner();
    this._renderReactCards();
    this._renderDeliberationCard();
    this._renderTurnsHistory();
    this._renderInputState();
    this._renderRightTelemetry();
    this._renderSurfacePanel();
    this._renderSparkline();
  }

  _renderLeftTriad() {
    const body = this.refs.leftTriadBody;
    clearNode(body);
    const ov = this.overview;
    if (!ov) {
      body.appendChild(el("div", { className: "muted-text", text: "Carregando Tríade ML..." }));
      return;
    }
    const sd = ov.saude_ml || {};
    const tr = ov.triade || {};
    const yk = tr.yuki || {};
    const ny = tr.nythral || {};
    const mp = tr.murphy || {};
    this.refs.leftTriadBadge.textContent = sd.status || "INCOMPLETO";

    const ykPct = Math.round((yk.peso_mlp_atual || 0) * 100);
    const nyPct = Math.round((ny.taxa_sucesso_global || 0) * 100);
    const mpPct = Math.min(
      100,
      Math.round(((mp.episodios_com_sinal || 0) / Math.max(1, mp.episodios_warmup || 20)) * 100)
    );

    body.appendChild(
      el(
        "div",
        { className: "triad-row" },
        el(
          "div",
          { className: "triad-head" },
          el("span", { className: "triad-name yuki", text: "Yuki ML" }),
          el("span", { text: `ep=${yk.episodios_reais || 0} · MLP ${ykPct}%` })
        ),
        renderProgressBar(ykPct, "bar-yuki"),
        el("div", { className: "triad-sub", text: `H_ctx=${Number(yk.entropia_mlp_contextual || 0).toFixed(3)}` })
      )
    );
    body.appendChild(
      el(
        "div",
        { className: "triad-row" },
        el(
          "div",
          { className: "triad-head" },
          el("span", { className: "triad-name nythral", text: "Nythral ML" }),
          el("span", { text: `${nyPct}% ok · ${ny.receitas_ativas || 0} rec` })
        ),
        renderProgressBar(nyPct, "bar-nythral"),
        el("div", { className: "triad-sub", text: `execs=${ny.total_execucoes_aprendidas || 0} · pen=${ny.penalidades_flags_ativas || 0}` })
      )
    );
    body.appendChild(
      el(
        "div",
        { className: "triad-row" },
        el(
          "div",
          { className: "triad-head" },
          el("span", { className: "triad-name murphy", text: "Murphy ML" }),
          el("span", { text: `${mp.episodios_com_sinal || 0}/${mp.episodios_warmup || 20}` })
        ),
        renderProgressBar(mpPct, "bar-murphy"),
        el("div", { className: "triad-sub", text: `${mp.modo_ml || "WARMUP"} · b=${Number(mp.brier_medio || 0).toFixed(3)}` })
      )
    );

    const labs = ov.labs_resumo || [];
    if (labs.length > 0) {
      body.appendChild(
        el(
          "div",
          { className: "labs-mini-grid" },
          labs.map((lv) =>
            el(
              "div",
              { className: `lab-mini-chip${lv.graduado ? " graduado" : ""}` },
              el("span", { text: `N${lv.nivel}` }),
              el("span", { text: `${Number(lv.melhor_score || 0).toFixed(0)}%${lv.graduado ? " ✓" : ""}` })
            )
          )
        )
      );
    }
  }

  _renderShieldMetrics() {
    const body = this.refs.leftShieldBody;
    clearNode(body);
    const esc = (this.telemetria && this.telemetria.escudo_rta) || null;
    const col = (this.telemetria && this.telemetria.colonia) || null;
    const ovPol = (this.overview && this.overview.politicas_resumo) || {};

    const paranoia = esc ? Number(esc.paranoia || 0) : 0;
    const djs = esc ? Number(esc.divergencia_js || 0) : 0;
    const conf = esc ? Number(esc.confianca_sprt || 0) : 0;
    const hac = esc ? String(esc.estado_hac || "NORMAL") : "PASSIVO";
    const latMs = col ? Number(col.latencia_media_ms || 0) : 0;
    const polAtivas = esc ? Number(esc.politicas_ativas || 0) : Number(ovPol.ativas || 0);

    this.refs.leftHacBadge.textContent = `HAC: ${hac}`;
    this.refs.leftHacBadge.className = `status-badge ${
      hac === "HAC" ? "badge-crimson" : hac === "CAUTELA" ? "badge-amber" : hac === "NORMAL" ? "badge-emerald" : "badge-neutral"
    }`;

    body.appendChild(
      el(
        "div",
        { className: "shield-metric-row" },
        el("div", { className: "triad-head" }, el("span", { text: "Paranoia SPRT" }), el("span", { className: "mono", text: paranoia.toFixed(2) })),
        renderSegmentedMeter(paranoia, 1.0, { segments: 16, tone: "emerald", warnAt: 0.4, critAt: 0.75 })
      )
    );
    body.appendChild(
      el(
        "div",
        { className: "shield-metric-row" },
        el("div", { className: "triad-head" }, el("span", { text: "Divergence D_JS" }), el("span", { className: "mono", text: djs.toFixed(2) })),
        renderSegmentedMeter(djs, 1.0, { segments: 16, tone: "cyan", warnAt: 0.25, critAt: 0.35 })
      )
    );
    body.appendChild(
      el(
        "div",
        { className: "shield-metric-row" },
        el("div", { className: "triad-head" }, el("span", { text: "Confiança SPRT" }), el("span", { className: "mono", text: conf.toFixed(2) })),
        renderSegmentedMeter(conf, 1.0, { segments: 16, tone: "emerald", invertTone: true })
      )
    );
    body.appendChild(
      el(
        "div",
        { className: "shield-kpi-strip" },
        el("span", {
          className: "shield-kpi-pill",
          text: `Exec Méd: ${latMs.toFixed(0)}ms`,
          title: "Latência média de execução dos comandos CLI despachados pelos Spores",
        }),
        el("span", { className: "shield-kpi-pill", text: `Pol: ${polAtivas}` }),
        esc && esc.chave_recurso
          ? el("span", { className: "shield-kpi-pill mono-dim", text: esc.chave_recurso.slice(0, 18) })
          : null
      )
    );
  }

  _renderColonyPanel() {
    const body = this.refs.leftColonyBody;
    clearNode(body);
    const col = (this.telemetria && this.telemetria.colonia) || null;
    this.refs.btnPause.disabled = !this.opsAtivo || !col || Boolean(col.pausado);
    this.refs.btnResume.disabled = !this.opsAtivo || !col || !Boolean(col.pausado);

    if (!col) {
      this.refs.leftColonyBadge.textContent = "RO";
      body.appendChild(
        el("div", {
          className: "muted-text",
          text: "Pool de Spores inativo em --somente-leitura. Inicie sem --somente-leitura para operar a colônia.",
        })
      );
      return;
    }

    const cbCount = (col.circuit_breakers_abertos || []).length;
    this.refs.leftColonyBadge.textContent = `${col.spores_executando}/${col.max_spores}${col.pausado ? " PAUS" : ""}`;
    body.appendChild(
      el("div", {
        className: "triad-sub colony-summary-line",
        text: `Fila:${col.fila_pendente}/${col.capacidade_fila} · OK:${col.concluidas} · Err:${col.falhas} · CB:${cbCount}`,
      })
    );
    if (cbCount > 0) {
      body.appendChild(
        el("div", {
          className: "callout-box callout-crimson",
          text: `CB abertos: ${col.circuit_breakers_abertos.join(", ")}`,
        })
      );
    }

    const slots = col.slots || [];
    if (slots.length === 0) {
      body.appendChild(el("div", { className: "muted-text", text: "Nenhum slot de Spore registrado." }));
      return;
    }
    const shortSlotState = (estadoRaw) => {
      const st = String(estadoRaw || "DORMINDO").toUpperCase();
      if (st === "DORMINDO") return "DORM";
      if (st === "EXECUTANDO") return "EXEC";
      if (st === "PAUSADO") return "PAUS";
      if (st === "BLOQUEADO_POLICY") return "VETO";
      if (st === "ENCERRADO") return "FIM";
      return st.slice(0, 4);
    };
    for (const s of slots.slice(0, 12)) {
      const idStr = `S${String(s.slot_id).padStart(2, "0")}`;
      const infoTxt = s.ferramenta
        ? `${s.ferramenta}${s.alvo_recurso ? `@${s.alvo_recurso}` : ""}`
        : s.casta || "ocioso";
      body.appendChild(
        el(
          "div",
          { className: `spore-slot-row ${slotToneClass(s.estado)}`, title: `${idStr} · ${s.estado} · ${infoTxt}` },
          el("span", { className: "spore-slot-id", text: idStr }),
          el("span", { className: "spore-slot-info", text: infoTxt }),
          el("span", { className: "spore-slot-state", text: shortSlotState(s.estado) })
        )
      );
    }
  }

  _renderWarmupBanner() {
    const banner = this.refs.warmupBanner;
    clearNode(banner);
    if (!this.opsAtivo) {
      banner.className = "ops-warmup-banner warmup-ro";
      banner.appendChild(el("span", { className: "status-badge badge-amber", text: "SOMENTE LEITURA" }));
      banner.appendChild(
        el("span", {
          className: "warmup-msg",
          text:
            this.motivoInativo ||
            "Motor LLM não instanciado em --somente-leitura. Envio de comandos retorna 409 Conflict (Regra 9).",
        })
      );
      return;
    }

    const wu = (this.telemetria && this.telemetria.warmup) || stateSession.warmup || {};
    const st = String(wu.status || "pendente");
    const cls =
      st === "pronto"
        ? "warmup-ok"
        : st === "aviso"
          ? "warmup-warn"
          : "warmup-loading";
    const badgeCls =
      st === "pronto" ? "badge-emerald" : st === "aviso" ? "badge-amber" : "badge-purple";
    const badgeTxt =
      st === "pronto" ? "KV PRONTO" : st === "aviso" ? "KV AVISO" : "AQUECENDO KV";

    banner.className = `ops-warmup-banner ${cls}`;
    banner.appendChild(el("span", { className: `status-badge ${badgeCls}`, text: badgeTxt }));
    banner.appendChild(
      el("span", {
        className: "warmup-msg",
        text: wu.mensagem || "Motor LLM ativo em 127.0.0.1:11434.",
      })
    );
    const mods = (this.telemetria && this.telemetria.modelos) || stateSession.modelosLlm || {};
    if (mods.principal) {
      const modTxt = mods.planejador ? `${mods.principal} + ${mods.planejador}` : mods.principal;
      banner.appendChild(el("span", { className: "mono-dim warmup-model", text: modTxt }));
    }
  }

  _renderReactCards() {
    // THOUGHT
    const th = this.cards.thought;
    clearNode(this.refs.cardThoughtBody);
    if (!th) {
      this.refs.cardThoughtMeta.textContent = "ocioso";
      this.refs.cardThoughtBody.appendChild(
        el("div", { className: "muted-text", text: "Aguardando raciocínio da MotherMind + Yuki ML..." })
      );
    } else {
      this.refs.cardThoughtMeta.textContent =
        th.tokens_stream > 0
          ? `P${th.passo}/${th.k_max} · ${th.tokens_stream}t · ${Number(th.elapsed_s || 0).toFixed(1)}s`
          : `P${th.passo}/${th.k_max}`;
      if (th.tatica_yuki) {
        this.refs.cardThoughtBody.appendChild(
          el("span", { className: "status-badge badge-purple react-inline-badge", text: th.tatica_yuki })
        );
      }
      this.refs.cardThoughtBody.appendChild(
        el("div", {
          className: "react-card-text",
          text: th.justificativa || th.texto || "Raciocinando próximo passo...",
        })
      );
      if (th.justificativa && th.texto && th.texto !== th.justificativa) {
        this.refs.cardThoughtBody.appendChild(
          el("div", {
            className: "mono-dim react-card-sub",
            text: th.texto,
          })
        );
      }
    }

    // ACTION
    const ac = this.cards.action;
    clearNode(this.refs.cardActionBody);
    if (!ac) {
      this.refs.cardActionMeta.textContent = "ocioso";
      this.refs.cardActionBody.appendChild(
        el("div", { className: "muted-text", text: "Aguardando despacho de ferramenta + OPSEC Murphy..." })
      );
    } else {
      this.refs.cardActionMeta.textContent = `P${ac.passo}/${ac.k_max}${ac.timeout_s ? ` · ${ac.timeout_s}s` : ""}`;
      const opsec = ac.murphy_opsec;
      const badgeRow = el("div", { className: "react-badge-row" });
      if (ac.ferramenta) {
        badgeRow.appendChild(el("span", { className: "status-badge badge-cyan", text: ac.ferramenta }));
      }
      if (opsec) {
        badgeRow.appendChild(
          el("span", {
            className: `status-badge ${opsec.modificado ? "badge-amber" : "badge-purple"}`,
            text: `OPSEC:${opsec.perfil_opsec} P=${Number(opsec.prob_deteccao_prevista || 0).toFixed(2)}`,
          })
        );
        if (opsec.modificado) {
          badgeRow.appendChild(el("span", { className: "status-badge badge-amber", text: "MODULADO" }));
        }
      }
      this.refs.cardActionBody.appendChild(badgeRow);
      const argvTxt = Array.isArray(ac.argv) && ac.argv.length > 0 ? ac.argv.join(" ") : ac.texto || "";
      this.refs.cardActionBody.appendChild(el("code", { className: "react-argv", text: argvTxt }));
    }

    // OBSERVATION
    const ob = this.cards.observation;
    clearNode(this.refs.cardObsBody);
    this.refs.cardObs.classList.remove("obs-ok", "obs-warn", "obs-err");
    if (!ob) {
      this.refs.cardObsMeta.textContent = "ocioso";
      this.refs.cardObsBody.appendChild(
        el("div", { className: "muted-text", text: "Aguardando retorno real de execução (rc, latência, evidências)..." })
      );
    } else {
      const okRc = Number(ob.rc) === 0;
      this.refs.cardObs.classList.add(okRc ? "obs-ok" : Number(ob.rc) < 0 ? "obs-err" : "obs-warn");
      this.refs.cardObsMeta.textContent = `rc=${ob.rc} · ${Number(ob.duracao_ms || 0).toFixed(0)}ms`;
      const chips = el(
        "div",
        { className: "react-badge-row" },
        el("span", { className: `status-badge ${okRc ? "badge-emerald" : "badge-crimson"}`, text: ob.causa || `rc=${ob.rc}` }),
        ob.novas_portas_open > 0
          ? el("span", { className: "status-badge badge-cyan", text: `+${ob.novas_portas_open} open` })
          : null,
        ob.novas_portas_filtered > 0
          ? el("span", { className: "status-badge badge-amber", text: `+${ob.novas_portas_filtered} filt` })
          : null,
        ob.novos_banners > 0
          ? el("span", { className: "status-badge badge-purple", text: `+${ob.novos_banners} banner` })
          : null
      );
      this.refs.cardObsBody.appendChild(chips);
      this.refs.cardObsBody.appendChild(
        el("div", {
          className: "react-card-text mono",
          text: (ob.stdout_preview || ob.stderr_preview || ob.texto || "").slice(0, 180),
        })
      );
    }
  }

  _renderDeliberationCard() {
    const host = this.refs.delibHost;
    clearNode(host);
    const delib = this.deliberacaoPendente;
    if (!delib) {
      host.classList.add("hidden");
      return;
    }
    host.classList.remove("hidden");

    const pre = delib.pre_testes || {};
    const t2Ok = pre.t2_ok !== undefined
      ? Boolean(pre.t2_ok)
      : Boolean(pre.t2_binario_ok !== false && pre.t2_cadastrado_registry !== false && pre.t2_anti_injection_ok !== false);
    const t3Ok = pre.t3_ok !== undefined
      ? Boolean(pre.t3_ok)
      : Boolean(pre.t3_colonia_saudavel !== false && !pre.t3_cb_aberto);
    const preTxt = `T1:${pre.t1_policy_ok ? "OK" : "VETO"} · T2:${t2Ok ? "OK" : "NO"} · T3:${t3Ok ? "OK" : "NO"} · T4:P=${Number(pre.t4_confianca_sprt || 0).toFixed(2)} Par=${Number(pre.t4_paranoia || 0).toFixed(2)} Djs=${Number(pre.t4_divergencia_js || 0).toFixed(2)}${pre.t4_hac_ativo ? " HAC" : ""}`;

    const btnRow = el("div", { className: "action-row delib-buttons" });
    for (const op of delib.opcoes || []) {
      btnRow.appendChild(
        el("button", {
          type: "button",
          className: `btn btn-sm ${op.recomendada ? "btn-purple" : "btn-ghost"}`,
          text: `${op.indice}. ${op.rotulo}${op.recomendada ? " ★" : ""}`,
          onClick: () => this.submitPrompt(String(op.indice), { postura: this.postura }),
        })
      );
    }
    btnRow.appendChild(
      el("button", {
        type: "button",
        className: "btn btn-crimson btn-sm",
        text: "Cancelar",
        onClick: () => this.submitPrompt("cancelar", { postura: this.postura }),
      })
    );

    host.appendChild(
      el(
        "div",
        { className: "delib-card" },
        el(
          "div",
          { className: "delib-head" },
          el("span", { className: "status-badge badge-amber", text: "PORTÃO SOBERANO · DELIBERAÇÃO CHOW-SIMPLEX" }),
          el("span", { className: "mono-dim", text: delib.deliberacao_id || "" })
        ),
        el("div", { className: "delib-reason", text: delib.justificativa_retencao || "Ação retida aguardando decisão humana." }),
        el("div", { className: "mono-dim delib-pre", text: `${delib.ferramenta || ""} -> ${delib.intencao_alvo || ""} | ${preTxt}` }),
        btnRow
      )
    );
  }

  _renderTurnsHistory() {
    const box = this.refs.turnsScroll;
    const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 60;
    clearNode(box);

    if (this.turnos.length === 0) {
      box.appendChild(
        el(
          "div",
          { className: "ops-empty-console" },
          el("div", { className: "ops-empty-title", text: "Console Soberano ReAct pronto" }),
          el("div", {
            className: "muted-text",
            text: this.opsAtivo
              ? "Envie um comando (/status, /ml, /analisar <alvo>) ou instrução em linguagem natural. Cada turno exibe THOUGHT, ACTION, OBSERVATION e saída real expansível."
              : "Servidor em --somente-leitura. A visualização passiva do último alvo permanece disponível no painel direito e nas Abas 2–6.",
          })
        )
      );
      return;
    }

    for (const t of this.turnos) {
      const st = String(t.status || "concluido");
      const badgeCls =
        st === "abortado"
          ? "badge-crimson"
          : st === "aguardando_escolha"
            ? "badge-amber"
            : st === "executando" || st === "enfileirado"
              ? "badge-purple"
              : "badge-emerald";

      const head = el(
        "div",
        { className: "turn-head" },
        el(
          "div",
          { className: "toolbar-group" },
          el("span", { className: "mono-dim", text: `#${t.turno_id}` }),
          el("span", { className: `status-badge ${t.postura === "BLUE" ? "badge-cyan" : "badge-crimson"}`, text: t.postura || "RED" }),
          el("code", { className: "turn-cmd", text: t.texto_enviado || t.texto_original || "" })
        ),
        el(
          "div",
          { className: "toolbar-group" },
          el("span", { className: `status-badge ${badgeCls}`, text: t.modo_motor || st.toUpperCase() }),
          el("button", {
            type: "button",
            className: "btn btn-ghost btn-xs",
            text: "Copiar",
            onClick: () => copyText(t.texto_enviado || t.texto_original || "", "Comando copiado."),
          })
        )
      );

      const bodyParts = [];
      if (t.resumo_texto) {
        bodyParts.push(el("div", { className: "turn-summary", text: t.resumo_texto }));
      } else if (st === "executando" || st === "enfileirado") {
        bodyParts.push(el("div", { className: "muted-text mono", text: "Processando na MotherMind..." }));
      }

      if (t.dossie_id) {
        bodyParts.push(
          el(
            "div",
            { className: "action-row turn-dossier-actions" },
            el("button", {
              type: "button",
              className: "btn btn-purple btn-xs",
              text: `Abrir Dossiê #${t.dossie_id} no Grafo →`,
              onClick: () => {
                if (this.onOpenDossierInGraph) this.onOpenDossierInGraph(t.dossie_id);
              },
            }),
            el("button", {
              type: "button",
              className: "btn btn-ghost btn-xs",
              text: `Ver Dossiê #${t.dossie_id}`,
              onClick: () => {
                if (this.onOpenDossierInTab3) this.onOpenDossierInTab3(t.dossie_id);
              },
            })
          )
        );
      }

      const linhas = Array.isArray(t.linhas_detalhe) ? t.linhas_detalhe : [];
      const resExec = t.resultado_execucao || null;
      const passos = Array.isArray(t.passos) ? t.passos : [];

      if (passos.length > 0 || linhas.length > 0 || (resExec && (resExec.stdout || resExec.stderr))) {
        const detBody = el("div", { className: "turn-details-body" });
        const stepLinesRendered = [];
        if (passos.length > 0) {
          for (const p of passos.slice(-16)) {
            const pLine =
              p.fase === "ACTION"
                ? `[ACTION P${p.passo}] ${(p.argv || []).join(" ") || p.ferramenta}`
                : p.fase === "OBSERVATION"
                  ? `[OBS P${p.passo}] ${p.ferramenta} rc=${p.rc} (${Number(p.duracao_ms || 0).toFixed(0)}ms)`
                  : `[THOUGHT P${p.passo}] ${p.justificativa || p.texto || ""}`;
            if (p.fase === "THOUGHT" && stepLinesRendered.length > 0 && stepLinesRendered[stepLinesRendered.length - 1] === pLine) {
              continue;
            }
            stepLinesRendered.push(pLine);
            detBody.appendChild(el("div", { className: "turn-step-line mono", text: pLine }));
          }
        }
        if (linhas.length > 0) {
          detBody.appendChild(el("pre", { className: "pre-block turn-pre", text: linhas.join("\n") }));
        }
        if (resExec && resExec.stdout) {
          detBody.appendChild(el("div", { className: "mono-dim", text: `STDOUT (rc=${resExec.returncode}):` }));
          detBody.appendChild(el("pre", { className: "pre-block turn-pre", text: resExec.stdout }));
        }
        if (resExec && resExec.stderr) {
          detBody.appendChild(el("div", { className: "mono-dim", text: "STDERR:" }));
          detBody.appendChild(el("pre", { className: "pre-block turn-pre", text: resExec.stderr }));
        }
        const det = el(
          "details",
          { className: "turn-details" },
          el("summary", {
            className: "turn-details-summary",
            text: `Detalhes & Saída (${stepLinesRendered.length} evento(s) · ${linhas.length} linha(s))`,
          }),
          detBody
        );
        bodyParts.push(det);
      }

      box.appendChild(el("article", { className: `turn-item turn-${st}` }, head, ...bodyParts));
    }

    if (atBottom) {
      box.scrollTop = box.scrollHeight;
    }
  }

  _renderInputState() {
    const proc = Boolean(this.telemetria && this.telemetria.processando);
    const desarme = Boolean(this.telemetria && this.telemetria.aborto_em_desarme);
    if (!this.opsAtivo) {
      this.refs.statusPill.textContent = "SOMENTE LEITURA";
      this.refs.statusPill.className = "status-badge badge-amber";
      this.refs.promptPrefix.textContent = "mother[ro]>";
      this.refs.promptInput.disabled = true;
      this.refs.btnSend.disabled = true;
      this.refs.selPostura.disabled = true;
      this.refs.selModoWeb.disabled = true;
      this.refs.promptInput.placeholder = "Desativado em --somente-leitura (LLM não instanciado).";
      return;
    }
    this.refs.promptInput.disabled = false;
    this.refs.selPostura.disabled = false;
    this.refs.selModoWeb.disabled = false;
    this.refs.btnSend.disabled = this.submitBusy || desarme;

    if (desarme) {
      this.refs.statusPill.textContent = "DESARMANDO ABORT";
      this.refs.statusPill.className = "status-badge badge-crimson";
      this.refs.promptPrefix.textContent = "mother[abort]>";
    } else if (this.deliberacaoPendente) {
      this.refs.statusPill.textContent = "AGUARDANDO ESCOLHA";
      this.refs.statusPill.className = "status-badge badge-amber";
      this.refs.promptPrefix.textContent = "mother[1..4]>";
    } else if (proc) {
      this.refs.statusPill.textContent = "EXECUTANDO";
      this.refs.statusPill.className = "status-badge badge-purple";
      this.refs.promptPrefix.textContent = "mother[ativo]>";
    } else {
      this.refs.statusPill.textContent = "PRONTO";
      this.refs.statusPill.className = "status-badge badge-emerald";
      this.refs.promptPrefix.textContent = "mother[pronto]>";
    }
  }

  _renderRightTelemetry() {
    const body = this.refs.rightTelBody;
    clearNode(body);
    const evs = (this.telemetria && this.telemetria.eventos_stream) || [];
    if (evs.length > 0) {
      this.refs.rightTelCount.textContent = `${evs.length} ev`;
      for (const ev of [...evs].reverse().slice(0, 26)) {
        body.appendChild(
          el(
            "div",
            { className: "tel-line" },
            el("span", { className: "audit-ts", text: ev.timestamp }),
            el("span", { className: `status-badge ${badgeClassForNivel(ev.nivel)} tel-badge`, text: ev.nivel }),
            el("span", { className: "tel-msg", text: ev.mensagem })
          )
        );
      }
      return;
    }

    const aud = (this.overview && this.overview.auditoria_recente) || [];
    this.refs.rightTelCount.textContent = `${aud.length} wal`;
    if (aud.length === 0) {
      body.appendChild(el("div", { className: "muted-text", text: "Sem eventos de telemetria ainda." }));
      return;
    }
    for (const item of aud.slice(0, 12)) {
      body.appendChild(
        el(
          "div",
          { className: "audit-line" },
          el("span", { className: "audit-ts", text: `#${item.id}` }),
          el("span", { className: "audit-action", text: `${item.acao} ` }),
          el("span", { className: "muted-text", text: JSON.stringify(item.detalhe).slice(0, 90) })
        )
      );
    }
  }

  _renderSurfacePanel() {
    const body = this.refs.rightSurfBody;
    clearNode(body);
    const sup = this.superficieViva || (this.telemetria && this.telemetria.superficie_viva) || null;
    if (!sup || (!sup.alvo && !sup.dossie_id)) {
      this.refs.rightSurfTarget.textContent = "-";
      body.appendChild(el("div", { className: "muted-text", text: "Nenhum alvo auditado ainda." }));
      return;
    }
    this.refs.rightSurfTarget.textContent = sup.dossie_id
      ? sup.alvo
        ? `#${sup.dossie_id} · ${sup.alvo}`
        : `#${sup.dossie_id}`
      : sup.alvo || "-";

    body.appendChild(
      el(
        "div",
        { className: "surface-kpi-grid" },
        el("span", { className: "shield-kpi-pill", text: `Open: ${sup.portas_open || 0}` }),
        el("span", { className: "shield-kpi-pill", text: `Filt: ${sup.portas_filtered || 0}` }),
        el("span", { className: "shield-kpi-pill", text: `Banners: ${sup.banners || 0}` }),
        el("span", { className: "shield-kpi-pill", text: `CVEs: ${sup.cves || 0}` }),
        el("span", { className: "shield-kpi-pill", text: `429: ${sup.alertas_429 || 0}` }),
        el("span", { className: "shield-kpi-pill", text: `403: ${sup.alertas_403 || 0}` })
      )
    );

    const openFull = () => {
      if (sup.dossie_id && this.onOpenDossierInGraph) {
        this.onOpenDossierInGraph(sup.dossie_id);
      }
    };
    const miniSvg = renderMiniAttackGraphSVG(sup.grafo, {
      width: 264,
      height: 148,
      onOpenFull: sup.dossie_id ? openFull : null,
    });
    body.appendChild(el("div", { className: "mini-graph-box" }, miniSvg));
    if (sup.dossie_id) {
      body.appendChild(
        el("button", {
          type: "button",
          className: "btn btn-ghost btn-xs full-width-btn",
          text: `Abrir Dossiê #${sup.dossie_id} no Grafo →`,
          onClick: openFull,
        })
      );
    }
  }

  _renderSparkline() {
    const body = this.refs.rightSparkBody;
    clearNode(body);
    if (this.sparklineMode === "brier") {
      body.appendChild(
        el("div", {
          className: "triad-sub spark-caption",
          text: "Murphy Brier (últimos 20 episódios reais · menor = melhor)",
        })
      );
      body.appendChild(
        renderSparklineSVG(this.sparklineBrier, {
          width: 260,
          height: 68,
          stroke: "#a855f7",
          fill: "rgba(168,85,247,0.16)",
          minY: 0,
          maxY: 0.5,
          emptyText: "Sem experiências Murphy no banco.",
        })
      );
    } else {
      body.appendChild(
        el("div", {
          className: "triad-sub spark-caption",
          text: "Ollama Throughput Real (tok/s · historico_llm_metricas)",
        })
      );
      body.appendChild(
        renderSparklineSVG(this.sparklineTokS, {
          width: 260,
          height: 68,
          stroke: "#22d3ee",
          fill: "rgba(34,211,238,0.16)",
          minY: 0,
          unit: " t/s",
          emptyText: "Sem amostras tok/s registradas.",
        })
      );
    }
  }

  _upsertTurn(turnoId, patchFn) {
    let rec = this.turnos.find((t) => Number(t.turno_id) === Number(turnoId));
    if (!rec) {
      rec = {
        turno_id: turnoId,
        texto_original: "",
        texto_enviado: "",
        postura: this.postura,
        modo_web: this.modoWeb,
        status: "executando",
        iniciado_em: "",
        concluido_em: "",
        modo_motor: "",
        resumo_texto: "",
        linhas_detalhe: [],
        passos: [],
        dossie_id: null,
        resultado_execucao: null,
        deliberacao_pendente: null,
        abortado: false,
      };
      this.turnos.push(rec);
      if (this.turnos.length > 40) this.turnos.shift();
    }
    patchFn(rec);
    return rec;
  }

  handleSseEvent(evName, payload) {
    if (!payload || typeof payload !== "object") return;

    if (evName === "warmup_status") {
      stateSession.warmup = payload;
      if (this.telemetria) this.telemetria.warmup = payload;
      this._renderWarmupBanner();
      if (this.onTelemetryUpdated && this.telemetria) this.onTelemetryUpdated(this.telemetria);
      return;
    }

    if (evName === "telemetry_tick") {
      this.telemetria = payload;
      this.opsAtivo = Boolean(payload.ativo);
      this.deliberacaoPendente = payload.deliberacao_pendente || null;
      if (Array.isArray(payload.sparkline_tok_s)) {
        this.sparklineTokS = payload.sparkline_tok_s;
      }
      if (payload.superficie_viva) {
        const grafoPrev = this.superficieViva && this.superficieViva.grafo;
        const mudouDossie =
          payload.superficie_viva.dossie_id &&
          (!this.superficieViva || this.superficieViva.dossie_id !== payload.superficie_viva.dossie_id);
        this.superficieViva = {
          ...payload.superficie_viva,
          grafo: mudouDossie ? null : grafoPrev,
        };
        if (mudouDossie) {
          this._carregarMiniGrafo(payload.superficie_viva.dossie_id);
        }
      }
      this._renderShieldMetrics();
      this._renderColonyPanel();
      this._renderWarmupBanner();
      this._renderDeliberationCard();
      this._renderInputState();
      this._renderRightTelemetry();
      this._renderSurfacePanel();
      if (this.sparklineMode === "tok_s") this._renderSparkline();
      if (this.onTelemetryUpdated) this.onTelemetryUpdated(payload);
      if (this.onMiniUpdated) this.onMiniUpdated(this.getLatestMiniSummary());
      return;
    }

    if (evName === "react_turn_start") {
      this._upsertTurn(payload.turno_id, (r) => {
        r.texto_original = payload.texto || r.texto_original;
        r.texto_enviado = payload.texto || r.texto_enviado;
        r.postura = payload.postura || this.postura;
        r.modo_web = payload.modo_web || this.modoWeb;
        if (r.status !== "concluido" && r.status !== "abortado" && r.status !== "aguardando_escolha") {
          r.status = "executando";
        }
        r.iniciado_em = payload.ts || "";
      });
      this._renderTurnsHistory();
      this._renderInputState();
      if (this.onMiniUpdated) this.onMiniUpdated(this.getLatestMiniSummary());
      return;
    }

    if (evName === "react_status") {
      const txtSt = String(payload.texto || "").trim();
      const detsSt = Array.isArray(payload.linhas_detalhe) ? payload.linhas_detalhe : [];
      this._upsertTurn(payload.turno_id, (r) => {
        if (!Array.isArray(r.linhas_detalhe)) r.linhas_detalhe = [];
        if (txtSt && r.linhas_detalhe[r.linhas_detalhe.length - 1] !== txtSt) {
          r.linhas_detalhe.push(txtSt);
        }
        for (const dl of detsSt) {
          const s = String(dl || "").trim();
          if (s && r.linhas_detalhe[r.linhas_detalhe.length - 1] !== s) {
            r.linhas_detalhe.push(s);
          }
        }
      });
      this._renderTurnsHistory();
      return;
    }

    if (evName === "react_thought") {
      const justNorm = String(payload.justificativa || "").trim();
      const txtNorm = String(payload.texto || "").trim();
      const ehLogPosProc =
        !justNorm &&
        Number(payload.tokens_stream || 0) === 0 &&
        /^\[(?:CORRELACAO|FASE[\s_-]|AVISO-SSH|LAB-|DEFENSOR_BLUE|POS-PROCESS)/i.test(txtNorm);
      if (ehLogPosProc) {
        this._upsertTurn(payload.turno_id, (r) => {
          if (!Array.isArray(r.linhas_detalhe)) r.linhas_detalhe = [];
          if (txtNorm && r.linhas_detalhe[r.linhas_detalhe.length - 1] !== txtNorm) {
            r.linhas_detalhe.push(txtNorm);
          }
        });
        this._renderTurnsHistory();
        return;
      }

      this.cards.thought = payload;
      this._upsertTurn(payload.turno_id, (r) => {
        r.status = "executando";
        if (justNorm) {
          const passoAlvo = Number(payload.passo || 1);
          let atualizado = false;
          for (let idx = r.passos.length - 1; idx >= 0; idx -= 1) {
            const prev = r.passos[idx];
            if (prev.fase !== "THOUGHT") continue;
            if (Number(prev.passo || 0) !== passoAlvo) continue;
            const prevTxt = String(prev.justificativa || prev.texto || "").trim();
            if (prevTxt === justNorm) {
              Object.assign(prev, { fase: "THOUGHT", ...payload });
              atualizado = true;
            }
            break;
          }
          if (!atualizado) {
            r.passos.push({ fase: "THOUGHT", ...payload });
          }
        }
      });
      this._renderReactCards();
      this._renderTurnsHistory();
      if (this.onMiniUpdated) this.onMiniUpdated(this.getLatestMiniSummary());
      return;
    }

    if (evName === "react_action") {
      this.cards.action = payload;
      this._upsertTurn(payload.turno_id, (r) => {
        r.status = "executando";
        r.passos.push({ fase: "ACTION", ...payload });
      });
      this._renderReactCards();
      this._renderTurnsHistory();
      if (this.onMiniUpdated) this.onMiniUpdated(this.getLatestMiniSummary());
      return;
    }

    if (evName === "react_observation") {
      this.cards.observation = payload;
      this._upsertTurn(payload.turno_id, (r) => {
        r.status = "executando";
        r.passos.push({ fase: "OBSERVATION", ...payload });
      });
      this._renderReactCards();
      this._renderTurnsHistory();
      if (this.onMiniUpdated) this.onMiniUpdated(this.getLatestMiniSummary());
      return;
    }

    if (evName === "react_deliberation") {
      this.deliberacaoPendente = payload;
      this._renderDeliberationCard();
      this._renderInputState();
      showToast("Portão Soberano aguarda escolha humana (1..4) na Aba 1.", "warn", 5000);
      if (this.onMiniUpdated) this.onMiniUpdated(this.getLatestMiniSummary());
      return;
    }

    if (evName === "react_final") {
      if (!payload.requer_escolha_operador) {
        this.deliberacaoPendente = null;
      } else if (payload.deliberacao_pendente) {
        this.deliberacaoPendente = payload.deliberacao_pendente;
      }
      this._upsertTurn(payload.turno_id, (r) => {
        r.status = payload.abortado
          ? "abortado"
          : payload.requer_escolha_operador
            ? "aguardando_escolha"
            : "concluido";
        r.modo_motor = payload.modo_motor || "";
        r.resumo_texto = payload.resumo_texto || "";
        r.linhas_detalhe = Array.isArray(payload.linhas_detalhe) ? payload.linhas_detalhe : [];
        r.dossie_id = payload.dossie_id || null;
        r.resultado_execucao = payload.resultado_execucao || null;
        r.deliberacao_pendente = payload.deliberacao_pendente || null;
        r.abortado = Boolean(payload.abortado);
        r.concluido_em = payload.ts || "";
      });
      this._renderDeliberationCard();
      this._renderTurnsHistory();
      this._renderInputState();
      if (payload.dossie_id) {
        this._carregarMiniGrafo(payload.dossie_id);
        if (this.onDossierCreated) this.onDossierCreated(payload.dossie_id);
      }
      if (this.onMiniUpdated) this.onMiniUpdated(this.getLatestMiniSummary());
      return;
    }

    if (evName === "ops_abort") {
      this.deliberacaoPendente = null;
      this._renderDeliberationCard();
      this._renderInputState();
      showToast("Operação abortada cooperativamente (auditado em policy_audit_log).", "warn", 4200);
      if (this.onMiniUpdated) this.onMiniUpdated(this.getLatestMiniSummary());
    }
  }

  async _carregarMiniGrafo(dossieId) {
    try {
      const grafo = await apiRequest(`/api/dossies/${encodeURIComponent(String(dossieId))}/grafo?max_nos=48`);
      if (!this.superficieViva) this.superficieViva = {};
      this.superficieViva.dossie_id = dossieId;
      this.superficieViva.grafo = grafo;
      this._renderSurfacePanel();
    } catch {
      // Silencioso se o dossiê ainda não estiver visível
    }
  }

  async submitPrompt(texto, { postura = null, modoWeb = null } = {}) {
    const limpo = String(texto || "").trim();
    if (!limpo) return false;
    this.submitBusy = true;
    this._renderInputState();
    try {
      const res = await apiRequest("/api/ops/prompt", {
        method: "POST",
        body: {
          texto: limpo,
          postura: postura || this.postura,
          modo_web: modoWeb || this.modoWeb,
        },
      });
      if (this.cmdHistory[this.cmdHistory.length - 1] !== limpo) {
        this.cmdHistory.push(limpo);
        if (this.cmdHistory.length > 50) this.cmdHistory.shift();
      }
      if (res && res.turno_id) {
        this._upsertTurn(res.turno_id, (r) => {
          r.texto_original = limpo;
          r.texto_enviado = res.texto_enviado || limpo;
          r.postura = res.postura || this.postura;
          r.modo_web = res.modo_web || this.modoWeb;
        });
        this._renderTurnsHistory();
      }
      return true;
    } catch (err) {
      const cod = err.payload && err.payload.codigo;
      if (err.status === 409 && cod === "ABORT_IN_PROGRESS") {
        showToast("Aborto anterior ainda concluindo desarme; aguarde um instante e reenvie.", "warn", 4200);
      } else if (err.status === 409 && cod === "READ_ONLY_LLM_DISABLED") {
        showToast("Modo --somente-leitura: motor LLM desativado (409 Conflict).", "warn", 4500);
      } else {
        showToast(`Erro ao enviar comando: ${err.message}`, "err", 4500);
      }
      return false;
    } finally {
      this.submitBusy = false;
      this._renderInputState();
    }
  }

  async triggerAbort(motivo = "TOPBAR_ABORT_BUTTON") {
    if (this.abortBusy) return null;
    if (!this.opsAtivo) {
      showToast("Nenhum motor operacional ativo em --somente-leitura.", "warn", 3200);
      return null;
    }
    this.abortBusy = true;
    try {
      const res = await apiRequest("/api/ops/abort", {
        method: "POST",
        body: { motivo },
      });
      this.deliberacaoPendente = null;
      this._renderDeliberationCard();
      this._renderInputState();
      return res;
    } catch (err) {
      showToast(`Falha ao acionar [× ABORT]: ${err.message}`, "err", 4500);
      return null;
    } finally {
      this.abortBusy = false;
    }
  }

  async pauseColony() {
    if (!this.opsAtivo) return;
    try {
      await apiRequest("/api/ops/colony/pause", { method: "POST", body: {} });
      showToast("Colônia de Spores pausada.", "warn", 2800);
    } catch (err) {
      showToast(`Falha ao pausar colônia: ${err.message}`, "err");
    }
  }

  async resumeColony() {
    if (!this.opsAtivo) return;
    try {
      await apiRequest("/api/ops/colony/resume", { method: "POST", body: {} });
      showToast("Colônia de Spores retomada.", "ok", 2800);
    } catch (err) {
      showToast(`Falha ao retomar colônia: ${err.message}`, "err");
    }
  }

  getLatestMiniSummary() {
    const lastTurn = this.turnos.length > 0 ? this.turnos[this.turnos.length - 1] : null;
    return {
      opsAtivo: this.opsAtivo,
      processando: Boolean(this.telemetria && this.telemetria.processando),
      abortoEmDesarme: Boolean(this.telemetria && this.telemetria.aborto_em_desarme),
      cards: this.cards,
      lastTurn,
      deliberacaoPendente: this.deliberacaoPendente,
    };
  }
}
