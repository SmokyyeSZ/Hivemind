/**
 * Core/web_assets/tab_dossiers.js — Aba 3: Dossiês & Análise Profunda + Diff (ADR-028).
 * Renderização estritamente segura via DOM API (createElement + textContent).
 */

import {
  apiRequest,
  clearNode,
  copyText,
  el,
  riskBadgeClass,
  severityBadgeClass,
  showToast,
  stateSession,
} from "/assets/api.js";

export class DossiersTabController {
  constructor({ rootEl, onOpenInGraph }) {
    this.root = rootEl;
    this.onOpenInGraph = onOpenInGraph;
    this.dossies = [];
    this.filterText = "";
    this.selectedId = null;
    this.activeDetail = null;
    this.activeSubtab = "resumo";
    this.diffA = null;
    this.diffB = null;
    this.diffResult = null;
    this.showDiffMode = false;
  }

  async load(selectId = null) {
    const prevNewestId = this.dossies.length > 0 ? Number(this.dossies[0].id) : null;
    const data = await apiRequest("/api/dossies?limit=200");
    this.dossies = data.dossies || [];
    if (selectId !== null && selectId !== undefined) {
      this.selectedId = Number(selectId);
      this.showDiffMode = false;
    } else if (!this.selectedId && this.dossies.length > 0) {
      this.selectedId = Number(this.dossies[0].id);
    }
    this._syncDiffSelectors({
      prevNewestId,
      preferredNewId: selectId !== null && selectId !== undefined ? Number(selectId) : null,
    });
    if (this.selectedId && !this.showDiffMode) {
      await this._loadDetail(this.selectedId);
    }
    this.render();
  }

  _syncDiffSelectors({ prevNewestId = null, preferredNewId = null } = {}) {
    if (this.dossies.length < 2) {
      this.diffA = null;
      this.diffB = null;
      return;
    }
    const idsSet = new Set(this.dossies.map((d) => Number(d.id)));
    const newestId = Number(this.dossies[0].id);
    const secondId = Number(this.dossies[1].id);
    const invalidCurrent = !this.diffA || !this.diffB || !idsSet.has(Number(this.diffA)) || !idsSet.has(Number(this.diffB));
    const novoDossieChegou =
      prevNewestId !== null && Number.isFinite(prevNewestId) && newestId > prevNewestId;
    const preferredValido =
      preferredNewId !== null &&
      Number.isFinite(Number(preferredNewId)) &&
      idsSet.has(Number(preferredNewId));

    if (invalidCurrent) {
      this.diffB = newestId;
      this.diffA = secondId;
    } else if (!this.showDiffMode && novoDossieChegou) {
      this.diffB = newestId;
      this.diffA = prevNewestId !== newestId && idsSet.has(prevNewestId) ? prevNewestId : secondId;
    } else if (!this.showDiffMode && preferredValido && Number(preferredNewId) === newestId && Number(this.diffB) !== newestId) {
      const prevB = Number(this.diffB);
      this.diffB = newestId;
      this.diffA = prevB !== newestId && idsSet.has(prevB) ? prevB : secondId;
    }
  }

  syncDossiers(dossiesList, { createdId = null } = {}) {
    const prevNewestId = this.dossies.length > 0 ? Number(this.dossies[0].id) : null;
    this.dossies = Array.isArray(dossiesList) ? [...dossiesList] : [];
    if (!this.selectedId && this.dossies.length > 0) {
      this.selectedId = Number(createdId || this.dossies[0].id);
    }
    this._syncDiffSelectors({ prevNewestId, preferredNewId: createdId });
    if (this.root && this.root.childNodes.length > 0) {
      this.render();
    }
  }

  async openDossier(id) {
    this.selectedId = Number(id);
    this.showDiffMode = false;
    await this._loadDetail(this.selectedId);
    this.render();
  }

  async _loadDetail(id) {
    try {
      this.activeDetail = await apiRequest(`/api/dossies/${encodeURIComponent(String(id))}`);
    } catch (err) {
      this.activeDetail = null;
      showToast(`Erro ao carregar dossiê #${id}: ${err.message}`, "err");
    }
  }

  async _runDiff() {
    if (!this.diffA || !this.diffB) {
      showToast("Selecione 2 dossiês (A e B) para comparar.", "warn");
      return;
    }
    try {
      this.diffResult = await apiRequest(
        `/api/dossies/diff?a=${encodeURIComponent(String(this.diffA))}&b=${encodeURIComponent(String(this.diffB))}`
      );
      this.showDiffMode = true;
      this.render();
    } catch (err) {
      showToast(`Erro ao calcular diff: ${err.message}`, "err");
    }
  }

  async _exportObsidian(id) {
    try {
      const res = await apiRequest(`/api/dossies/${encodeURIComponent(String(id))}/export-obsidian`, {
        method: "POST",
        body: {},
      });
      showToast(`Exportado para Vault: ${res.arquivo_exportado}`, "ok", 4500);
    } catch (err) {
      showToast(`Falha na exportação Obsidian: ${err.message}`, "err");
    }
  }

  render() {
    clearNode(this.root);

    // Barra superior de comparação Diff A x B
    const selA = el(
      "select",
      {
        className: "input-select input-sm",
        "aria-label": "Dossiê Baseline A",
        onChange: (e) => {
          this.diffA = Number(e.target.value);
        },
      },
      this.dossies.map((d) =>
        el("option", {
          value: d.id,
          selected: Number(d.id) === Number(this.diffA),
          text: `#${d.id} · ${d.alvo_canonico} (${d.criado_em})`,
        })
      )
    );
    const selB = el(
      "select",
      {
        className: "input-select input-sm",
        "aria-label": "Dossiê Comparado B",
        onChange: (e) => {
          this.diffB = Number(e.target.value);
        },
      },
      this.dossies.map((d) =>
        el("option", {
          value: d.id,
          selected: Number(d.id) === Number(this.diffB),
          text: `#${d.id} · ${d.alvo_canonico} (${d.criado_em})`,
        })
      )
    );

    const topPanel = el(
      "div",
      { className: "panel" },
      el(
        "div",
        { className: "panel-header" },
        el("span", { className: "panel-title", text: `3 : DOSSIÊS & ANÁLISE PROFUNDA (${this.dossies.length})` }),
        el(
          "div",
          { className: "toolbar-group" },
          el("span", { className: "mono-dim", text: "Diff A→B:" }),
          selA,
          selB,
          el("button", {
            type: "button",
            className: "btn btn-purple btn-xs",
            text: "Comparar Diff",
            disabled: this.dossies.length < 2,
            onClick: () => this._runDiff(),
          }),
          this.showDiffMode
            ? el("button", {
                type: "button",
                className: "btn btn-ghost btn-xs",
                text: "Voltar ao Dossiê",
                onClick: () => {
                  this.showDiffMode = false;
                  this.render();
                },
              })
            : null
        )
      )
    );
    this.root.appendChild(topPanel);

    const masterDetail = el("div", { className: "master-detail" });
    masterDetail.appendChild(this._renderMasterList());
    masterDetail.appendChild(this.showDiffMode ? this._renderDiffPanel() : this._renderDetailPanel());
    this.root.appendChild(masterDetail);
  }

  _renderMasterList() {
    const searchInput = el("input", {
      type: "search",
      className: "input-field input-sm",
      placeholder: "Filtrar por IP, ID ou modo...",
      value: this.filterText,
      onInput: (e) => {
        this.filterText = String(e.target.value || "").trim().toLowerCase();
        this._populateListRows(listContainer);
      },
    });
    const listContainer = el("div", { className: "scroll-y" });
    listContainer.style.maxHeight = "calc(100vh - 220px)";
    this._populateListRows(listContainer);

    return el(
      "div",
      { className: "panel" },
      el(
        "div",
        { className: "panel-header" },
        el("span", { className: "panel-title", text: "HISTÓRICO DE DOSSIÊS" }),
        searchInput
      ),
      listContainer
    );
  }

  _populateListRows(container) {
    clearNode(container);
    const filtrados = this.dossies.filter((d) => {
      if (!this.filterText) return true;
      const blob = `#${d.id} ${d.alvo_canonico} ${d.modo_interno} ${d.criado_em}`.toLowerCase();
      return blob.includes(this.filterText);
    });
    if (filtrados.length === 0) {
      container.appendChild(
        el("div", { className: "panel-body muted-text", text: "Nenhum dossiê corresponde ao filtro." })
      );
      return;
    }
    for (const d of filtrados) {
      const selected = !this.showDiffMode && Number(d.id) === Number(this.selectedId);
      const item = el(
        "div",
        {
          className: `dossier-list-item${selected ? " selected" : ""}`,
          onClick: () => this.openDossier(d.id),
        },
        el(
          "div",
          { className: "dossier-item-top" },
          el("strong", { text: `#${d.id} · ${d.alvo_canonico}` }),
          el("span", {
            className: `status-badge ${riskBadgeClass(d.risco_score)}`,
            text: `RISCO ${Number(d.risco_score || 0).toFixed(2)}`,
          })
        ),
        el(
          "div",
          { className: "dossier-item-meta" },
          el("span", { text: d.modo_interno }),
          el("span", { text: `Portas:${d.portas_externas}` }),
          el("span", { text: `JS:${d.endpoints_js}` }),
          el("span", { text: `Tok:${d.tokens_redigidos}` }),
          el("span", { text: `CVEs:${d.cves_count}` })
        ),
        el("div", { className: "mono-dim", text: d.criado_em })
      );
      container.appendChild(item);
    }
  }

  _renderDetailPanel() {
    if (!this.activeDetail || !this.activeDetail.dossie) {
      return el(
        "div",
        { className: "panel" },
        el("div", { className: "panel-body muted-text", text: "Selecione um dossiê na lista à esquerda." })
      );
    }
    const d = this.activeDetail.dossie;
    const cves = this.activeDetail.cves_offline || [];

    const header = el(
      "div",
      { className: "panel-header" },
      el(
        "div",
        { className: "toolbar-group" },
        el("span", { className: "panel-title", text: `DOSSIÊ #${d.id} — ${d.alvo_canonico}` }),
        el("span", {
          className: `status-badge ${riskBadgeClass(d.risco_score)}`,
          text: `RISCO ${Number(d.risco_score || 0).toFixed(2)}`,
        }),
        el("span", { className: "status-badge badge-neutral", text: d.modo_interno })
      ),
      el(
        "div",
        { className: "toolbar-group" },
        el("button", {
          type: "button",
          className: "btn btn-ghost btn-xs",
          text: "Abrir no Grafo →",
          onClick: () => this.onOpenInGraph && this.onOpenInGraph(d.id),
        }),
        el("button", {
          type: "button",
          className: "btn btn-purple btn-xs",
          text: "Exportar Vault Obsidian",
          disabled: stateSession.modoSomenteLeitura,
          onClick: () => this._exportObsidian(d.id),
        })
      )
    );

    const subtabs = [
      ["resumo", "1. Resumo & E × I"],
      ["web", "2. Fluxo Web (HTML/CSS/JS)"],
      ["cves", `3. CVEs Offline (${cves.length})`],
      ["interna", "4. Postura Interna"],
      ["markdown", "5. Obsidian MD & Mermaid"],
    ];

    const subBar = el(
      "div",
      { className: "subtab-bar" },
      subtabs.map(([key, lbl]) =>
        el("button", {
          type: "button",
          className: `subtab-btn${this.activeSubtab === key ? " active" : ""}`,
          text: lbl,
          onClick: () => {
            this.activeSubtab = key;
            this.render();
          },
        })
      )
    );

    const body = el("div", { className: "panel-body" });
    if (this.activeSubtab === "resumo") body.appendChild(this._renderSubResumo(d, cves));
    else if (this.activeSubtab === "web") body.appendChild(this._renderSubWeb(d));
    else if (this.activeSubtab === "cves") body.appendChild(this._renderSubCves(cves));
    else if (this.activeSubtab === "interna") body.appendChild(this._renderSubInterna(d));
    else body.appendChild(this._renderSubMarkdown());

    return el("div", { className: "panel" }, header, subBar, body);
  }

  _renderSubResumo(d, cves) {
    const corr = d.correlacao || {};
    const eps = d.superficie_externa || [];
    const expostos = corr.expostos || [];
    const ocultos = corr.loopback_ocultos || [];
    const filtrados = corr.filtrados || [];
    const nat = corr.nat_ou_efemeros || [];

    const wrap = el("div", { className: "tab-container" });
    wrap.appendChild(
      el(
        "div",
        { className: "kpi-grid" },
        this._kpi("Risco Score", Number(d.risco_score || 0).toFixed(2), `${d.passos_executados || 0} passos`),
        this._kpi("Expostos (E ∩ I)", expostos.length, `${eps.length} portas ext.`),
        this._kpi("Loopback Ocultos", ocultos.length, "internos só locais"),
        this._kpi("Filtrados / NAT", `${filtrados.length} / ${nat.length}`, `paranoia=${Number(d.paranoia_media || 0).toFixed(2)}`),
        this._kpi("CVEs Offline", cves.length, "Regra 4 determinística")
      )
    );

    // Tabela de Superfície Externa
    const tbody = el("tbody");
    if (eps.length === 0) {
      tbody.appendChild(el("tr", null, el("td", { colSpan: "5", className: "muted-text", text: "Nenhuma porta externa registrada." })));
    } else {
      for (const ep of eps) {
        tbody.appendChild(
          el(
            "tr",
            null,
            el("td", { text: `${ep.proto || "tcp"}/${ep.porta}` }),
            el("td", { text: ep.estado_porta || "open" }),
            el("td", { text: `${ep.servico || "-"} ${ep.versao || ""}`.trim() }),
            el("td", { text: ep.banner || "-" }),
            el("td", { text: (ep.achados_seguranca || []).join(" · ") || "-" })
          )
        );
      }
    }
    wrap.appendChild(
      el(
        "div",
        { className: "table-wrap" },
        el(
          "table",
          { className: "data-table" },
          el(
            "thead",
            null,
            el(
              "tr",
              null,
              el("th", { text: "Porta" }),
              el("th", { text: "Estado" }),
              el("th", { text: "Serviço / Versão" }),
              el("th", { text: "Banner" }),
              el("th", { text: "Achados" })
            )
          ),
          tbody
        )
      )
    );

    // Síntese Executiva LLM
    wrap.appendChild(
      el(
        "div",
        null,
        el("div", { className: "inspector-section-title", text: `SÍNTESE EXECUTIVA (${d.modelo_llm || "LLM"})` }),
        el("pre", { className: "pre-block", text: d.sintese_llm || "(sem síntese persistida)" })
      )
    );

    return wrap;
  }

  _renderSubWeb(d) {
    const eps = d.superficie_externa || [];
    const wrap = el("div", { className: "tab-container" });
    let encontrouAlgum = false;

    for (const ep of eps) {
      const sw = ep.superficie_web_resumo;
      if (!sw || typeof sw !== "object") continue;
      encontrouAlgum = true;
      const fp = sw.fluxo_profundo || {};
      const jsEps = fp.endpoints_js || [];
      const forms = fp.formularios || [];
      const tokens = fp.segredos_redigidos || [];
      const coms = fp.comentarios_dev || [];
      const refsInt = fp.referencias_internas || [];

      const rotasDesc = Array.isArray(sw.rotas_descobertas) ? sw.rotas_descobertas : [];
      const count2xxRotas = rotasDesc.filter((r) => {
        const st = Number(r && r.status_http);
        return st >= 200 && st < 300;
      }).length;
      const count403Rotas = rotasDesc.filter((r) => Number(r && r.status_http) === 403).length;
      const count2xx = Math.max(Number(sw.http_2xx_count || 0), count2xxRotas);
      const count403 = Math.max(Number(sw.http_403_count || 0), count403Rotas);

      const cardBody = el("div", { className: "panel-body tab-container" });
      cardBody.appendChild(
        el(
          "div",
          { className: "kpi-grid" },
          this._kpi("Rotas Testadas", sw.rotas_testadas || 0, `2xx=${count2xx} · 403=${count403}`),
          this._kpi("Endpoints JS", jsEps.length, "extração passiva"),
          this._kpi("Formulários", forms.length, `${(fp.parametros_entrada || []).length} parâmetros`),
          this._kpi("Tokens Redigidos", tokens.length, "Regra 4 / OPSEC")
        )
      );

      if (tokens.length > 0) {
        const tb = el("tbody");
        for (const sg of tokens) {
          tb.appendChild(
            el(
              "tr",
              null,
              el("td", null, el("span", { className: `status-badge ${severityBadgeClass(sg.severidade)}`, text: sg.severidade || "ALTA" })),
              el("td", { text: sg.tipo || "TOKEN" }),
              el("td", { text: sg.chave_contexto || "-" }),
              el("td", { text: sg.origem_pagina || "/" }),
              el("td", { text: `${sg.valor_redigido || "***"} (len=${sg.tamanho || 0}, sha256=${sg.sha256_prefix || ""})` })
            )
          );
        }
        cardBody.appendChild(el("div", { className: "inspector-section-title", text: "TOKENS / SEGREDOS EXPOSTOS (REDIGIDOS)" }));
        cardBody.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", { text: "Sev." }), el("th", { text: "Tipo" }), el("th", { text: "Contexto" }), el("th", { text: "Origem" }), el("th", { text: "Valor Redigido & Hash" }))),
              tb
            )
          )
        );
      }

      if (jsEps.length > 0) {
        const tb = el("tbody");
        for (const ej of jsEps) {
          tb.appendChild(
            el(
              "tr",
              null,
              el("td", { text: ej.metodo_inferido || "GET" }),
              el("td", { text: ej.rota || "" }),
              el("td", { text: ej.contexto || "js" }),
              el("td", { text: ej.origem_pagina || "/" }),
              el("td", { text: (ej.parametros_query || []).join(", ") || "-" })
            )
          );
        }
        cardBody.appendChild(el("div", { className: "inspector-section-title", text: "ENDPOINTS & APIS OCULTOS EM JS" }));
        cardBody.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", { text: "Método" }), el("th", { text: "Rota" }), el("th", { text: "Contexto" }), el("th", { text: "Página" }), el("th", { text: "Query Params" }))),
              tb
            )
          )
        );
      }

      if (forms.length > 0) {
        const tb = el("tbody");
        for (const fm of forms) {
          tb.appendChild(
            el(
              "tr",
              null,
              el("td", { text: fm.metodo || "GET" }),
              el("td", { text: fm.action || "/" }),
              el("td", { text: (fm.campos || []).join(", ") || "-" }),
              el("td", {
                text: [
                  fm.tem_senha ? "password" : "",
                  fm.tem_hidden ? "hidden" : "",
                  fm.tem_upload ? "upload" : "",
                ]
                  .filter(Boolean)
                  .join(", ") || "padrão",
              })
            )
          );
        }
        cardBody.appendChild(el("div", { className: "inspector-section-title", text: "FORMULÁRIOS & PARÂMETROS" }));
        cardBody.appendChild(
          el(
            "div",
            { className: "table-wrap" },
            el(
              "table",
              { className: "data-table" },
              el("thead", null, el("tr", null, el("th", { text: "Método" }), el("th", { text: "Action" }), el("th", { text: "Campos" }), el("th", { text: "Flags" }))),
              tb
            )
          )
        );
      }

      if (coms.length > 0 || refsInt.length > 0) {
        const lines = [];
        for (const c of coms) {
          lines.push(`[${c.linguagem || "html"}/${c.categoria || "dev"}] ${c.trecho || ""}`);
        }
        for (const r of refsInt) {
          lines.push(`[REF-INTERNA] ${r}`);
        }
        cardBody.appendChild(el("div", { className: "inspector-section-title", text: "COMENTÁRIOS DEV & REFERÊNCIAS INTERNAS" }));
        cardBody.appendChild(el("pre", { className: "pre-block", text: lines.join("\n") }));
      }

      wrap.appendChild(
        el(
          "div",
          { className: "panel" },
          el(
            "div",
            { className: "panel-header" },
            el("span", { className: "panel-title", text: `${ep.proto || "tcp"}/${ep.porta} (${ep.servico || "http"})` }),
            el("span", { className: "mono-dim", text: sw.waf_detectado ? "WAF DETECTADO" : "SEM WAF" })
          ),
          cardBody
        )
      );
    }

    if (!encontrouAlgum) {
      wrap.appendChild(
        el("div", { className: "callout-box", text: "Nenhuma superfície HTTP/HTTPS com análise profunda registrada neste dossiê." })
      );
    }
    return wrap;
  }

  _renderSubCves(cves) {
    const wrap = el("div", { className: "tab-container" });
    if (!cves || cves.length === 0) {
      wrap.appendChild(
        el("div", {
          className: "callout-box callout-emerald",
          text: "0 CVEs casadas na base offline para os banners/versões coletados neste dossiê (Regra 4 — zero alucinação).",
        })
      );
      return wrap;
    }

    const tbody = el("tbody");
    for (const c of cves) {
      const confBadge =
        c.confianca_match === "POTENCIAL_BACKPORT_DISTRO" ? "badge-amber" : "badge-emerald";
      tbody.appendChild(
        el(
          "tr",
          null,
          el("td", null, el("strong", { text: c.cve_id })),
          el("td", { text: `${c.produto} (${c.versao_detectada})` }),
          el("td", { text: c.porta > 0 ? `${c.proto}/${c.porta}` : "local" }),
          el("td", { text: Number(c.cvss_v3 || 0).toFixed(1) }),
          el("td", null, el("span", { className: `status-badge ${severityBadgeClass(c.severidade)}`, text: c.severidade })),
          el("td", null, el("span", { className: `status-badge ${confBadge}`, text: c.confianca_match })),
          el("td", { text: `${c.faixa_casada || ""} — ${c.resumo || ""}` })
        )
      );
    }
    wrap.appendChild(
      el(
        "div",
        { className: "table-wrap" },
        el(
          "table",
          { className: "data-table" },
          el(
            "thead",
            null,
            el(
              "tr",
              null,
              el("th", { text: "CVE" }),
              el("th", { text: "Produto & Versão" }),
              el("th", { text: "Porta" }),
              el("th", { text: "CVSS" }),
              el("th", { text: "Sev." }),
              el("th", { text: "Confiança" }),
              el("th", { text: "Faixa & Resumo" })
            )
          ),
          tbody
        )
      )
    );
    return wrap;
  }

  _renderSubInterna(d) {
    const post = d.postura_interna || {};
    const corr = d.correlacao || {};
    const wrap = el("div", { className: "tab-container" });
    const sockets = post.sockets || [];

    wrap.appendChild(
      el(
        "div",
        { className: "kpi-grid" },
        this._kpi("Status Coleta", post.status_coleta || "INDISPONIVEL", post.modo_coleta || d.modo_interno),
        this._kpi("SO / Kernel", post.sistema_operacional || "-", (post.kernel || "").slice(0, 34)),
        this._kpi("Usuário / Privilégio", post.usuario_atual || "-", post.uid_ou_priv || (post.sudo_nopasswd ? "sudo NOPASSWD" : "padrão")),
        this._kpi("Listeners Internos", sockets.length, `${(corr.loopback_ocultos || []).length} loopback`)
      )
    );

    if (sockets.length > 0) {
      const tb = el("tbody");
      for (const sk of sockets) {
        tb.appendChild(
          el(
            "tr",
            null,
            el("td", { text: `${sk.proto || "tcp"}/${sk.porta}` }),
            el("td", { text: `${sk.ip_bind || "-"} (${sk.escopo_bind || ""})` }),
            el("td", { text: sk.processo || "-" }),
            el("td", { text: sk.pid ? String(sk.pid) : "-" }),
            el("td", { text: sk.usuario || "-" })
          )
        );
      }
      wrap.appendChild(el("div", { className: "inspector-section-title", text: "SOCKETS LISTENING INTERNOS" }));
      wrap.appendChild(
        el(
          "div",
          { className: "table-wrap" },
          el(
            "table",
            { className: "data-table" },
            el("thead", null, el("tr", null, el("th", { text: "Porta" }), el("th", { text: "Bind" }), el("th", { text: "Processo" }), el("th", { text: "PID" }), el("th", { text: "Usuário" }))),
            tb
          )
        )
      );
    }

    const alertas = corr.alertas_hardening || [];
    const fatores = corr.fatores_risco || [];
    wrap.appendChild(el("div", { className: "inspector-section-title", text: `ALERTAS DE HARDENING (${alertas.length}) & FATORES DE RISCO` }));
    const lines = [];
    for (const a of alertas) lines.push(`[ALERTA] ${a}`);
    for (const f of fatores) {
      if (Array.isArray(f)) lines.push(`[+${Number(f[1] || 0).toFixed(2)}] (${f[0]}) ${f[2]}`);
    }
    wrap.appendChild(el("pre", { className: "pre-block", text: lines.join("\n") || "Nenhum alerta crítico registrado." }));
    return wrap;
  }

  _renderSubMarkdown() {
    const md = (this.activeDetail && this.activeDetail.markdown_obsidian) || "";
    const dId = this.activeDetail && this.activeDetail.dossie && this.activeDetail.dossie.id;
    return el(
      "div",
      { className: "tab-container" },
      el(
        "div",
        { className: "action-row" },
        el("button", {
          type: "button",
          className: "btn btn-ghost btn-xs",
          text: "Copiar Markdown + Mermaid",
          onClick: () => copyText(md, "Markdown Obsidian copiado."),
        }),
        el("button", {
          type: "button",
          className: "btn btn-purple btn-xs",
          text: "Exportar para Vault_HIVEMIND/",
          disabled: stateSession.modoSomenteLeitura,
          onClick: () => dId && this._exportObsidian(dId),
        })
      ),
      el("pre", { className: "pre-block", text: md })
    );
  }

  _renderDiffPanel() {
    if (!this.diffResult) {
      return el(
        "div",
        { className: "panel" },
        el("div", { className: "panel-body muted-text", text: "Clique em 'Comparar Diff' para auditar a evolução entre dois dossiês." })
      );
    }
    const r = this.diffResult;
    const delta = Number(r.delta_risco_score || 0);
    const deltaSign = delta > 0 ? `+${delta.toFixed(2)}` : delta.toFixed(2);
    const deltaBadge = delta > 0 ? "badge-crimson" : delta < 0 ? "badge-emerald" : "badge-neutral";

    const sec = (title, added, removed) => {
      const box = el("div", { className: "panel" });
      box.appendChild(
        el(
          "div",
          { className: "panel-header" },
          el("span", { className: "panel-title", text: title }),
          el("span", { className: "mono-dim", text: `+${added.length} / -${removed.length}` })
        )
      );
      const b = el("div", { className: "panel-body" });
      if (added.length === 0 && removed.length === 0) {
        b.appendChild(el("span", { className: "muted-text", text: "Sem alterações nesta camada." }));
      } else {
        for (const item of added) {
          const txt = typeof item === "object" ? `${item.chave} ${item.servico || ""} ${item.versao || ""}`.trim() : String(item);
          b.appendChild(el("div", { className: "diff-added", text: `+ ${txt}` }));
        }
        for (const item of removed) {
          const txt = typeof item === "object" ? `${item.chave} ${item.servico || ""} ${item.versao || ""}`.trim() : String(item);
          b.appendChild(el("div", { className: "diff-removed", text: `- ${txt}` }));
        }
      }
      box.appendChild(b);
      return box;
    };

    const body = el(
      "div",
      { className: "panel-body tab-container" },
      el(
        "div",
        { className: "kpi-grid" },
        this._kpi("Baseline A", `#${r.baseline.id} (${r.baseline.alvo_canonico})`, `risco=${r.baseline.risco_score.toFixed(2)}`),
        this._kpi("Comparado B", `#${r.comparado.id} (${r.comparado.alvo_canonico})`, `risco=${r.comparado.risco_score.toFixed(2)}`),
        el(
          "div",
          { className: "kpi-card" },
          el("div", { className: "kpi-label", text: "Δ Risco Score" }),
          el("div", { className: "kpi-value" }, el("span", { className: `status-badge ${deltaBadge}`, text: deltaSign })),
          el("div", { className: "kpi-sub", text: `${(r.portas_mantidas || []).length} porta(s) mantida(s)` })
        )
      ),
      el(
        "div",
        { className: "grid-2" },
        sec("PORTAS EXTERNAS", r.portas_adicionadas || [], r.portas_removidas || []),
        sec("CVEs OFFLINE (REGRA 4)", r.cves_adicionadas || [], r.cves_removidas || []),
        sec("ENDPOINTS JS OCULTOS", r.endpoints_js_adicionados || [], r.endpoints_js_removidos || []),
        sec("TOKENS REDIGIDOS", r.tokens_redigidos_adicionados || [], r.tokens_redigidos_removidos || []),
        sec("LISTENERS INTERNOS", r.listeners_adicionados || [], r.listeners_removidos || []),
        sec("ALERTAS DE HARDENING", r.alertas_adicionados || [], r.alertas_removidos || [])
      )
    );

    return el(
      "div",
      { className: "panel" },
      el(
        "div",
        { className: "panel-header" },
        el("span", { className: "panel-title", text: `DIFF FORENSE: DOSSIÊ #${r.baseline.id} → #${r.comparado.id}` })
      ),
      body
    );
  }

  _kpi(label, value, sub = "") {
    return el(
      "div",
      { className: "kpi-card" },
      el("div", { className: "kpi-label", text: label }),
      el("div", { className: "kpi-value", text: String(value) }),
      sub ? el("div", { className: "kpi-sub", text: sub }) : null
    );
  }
}
