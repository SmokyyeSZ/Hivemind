/**
 * Core/web_assets/graph.js — Engine SVG Interativa de Grafo de Superfície de Ataque (ADR-028).
 * Consome `GrafoSuperficieAtaque.to_dict()` + `cves_offline`, sem duplicar regras de correlação.
 */

import { clearNode, el, severityBadgeClass, svgEl } from "/assets/api.js";

const CAT_GROUP_MAP = {
  ALVO: "EXTERNA",
  PORTA_EXTERNA: "EXTERNA",
  SERVICO_VERSAO: "SERVICOS_CVES",
  CVE_OFFLINE: "SERVICOS_CVES",
  FLUXO_WEB: "FLUXO_WEB",
  LISTENER_INTERNO: "INTERNA_PERMS",
  PERMISSAO_POSTURA: "INTERNA_PERMS",
  POC_VALIDADA: "VALIDACAO_IMPACTO",
  IMPACTO_CONFIRMADO: "VALIDACAO_IMPACTO",
};

const COLUMN_DEFS = [
  { key: "EXTERNA", col: 0, title: "1. SUPERFÍCIE EXTERNA" },
  { key: "SERVICOS_CVES", col: 1, title: "2. SERVIÇOS & CVEs OFFLINE" },
  { key: "FLUXO_WEB", col: 2, title: "3. FLUXO WEB / JS / TOKENS" },
  { key: "INTERNA_PERMS", col: 3, title: "4. INTERNO & PERMISSÕES" },
  { key: "VALIDACAO_IMPACTO", col: 4, title: "5. IMPACTO CONFIRMADO" },
];

const SEV_STYLE = {
  critica: { fill: "#2d0b10", stroke: "#ef4444", badge: "#fca5a5", glow: "rgba(239,68,68,0.45)" },
  alta: { fill: "#2a1707", stroke: "#f59e0b", badge: "#fcd34d", glow: "rgba(245,158,11,0.4)" },
  media: { fill: "#231d07", stroke: "#eab308", badge: "#fef08a", glow: "rgba(234,179,8,0.35)" },
  info: { fill: "#0e1326", stroke: "#7c3aed", badge: "#c4b5fd", glow: "rgba(124,58,237,0.4)" },
};

const CAT_SHORT = {
  ALVO: "ALVO",
  PORTA_EXTERNA: "PORTA",
  SERVICO_VERSAO: "SERVIÇO",
  CVE_OFFLINE: "CVE",
  FLUXO_WEB: "WEB/JS",
  LISTENER_INTERNO: "LISTENER",
  PERMISSAO_POSTURA: "POSTURA",
  POC_VALIDADA: "POC OK",
  IMPACTO_CONFIRMADO: "IMPACTO",
};

function truncar(str, maxLen = 30) {
  const s = String(str || "");
  return s.length > maxLen ? `${s.slice(0, maxLen - 1)}…` : s;
}

export class AttackGraphController {
  constructor({ svgElRef, wrapElRef, inspectorElRef, statsElRef, zoomReadoutElRef, onSelectNode, onJumpDossier }) {
    this.svg = svgElRef;
    this.wrap = wrapElRef;
    this.inspectorBody = inspectorElRef;
    this.statsEl = statsElRef;
    this.zoomReadoutEl = zoomReadoutElRef || null;
    this.onSelectNode = onSelectNode || null;
    this.onJumpDossier = onJumpDossier || null;

    this.payload = null;
    this.layoutMode = "LR"; // "LR" | "RADIAL"
    this.searchTerm = "";
    this.activeCats = new Set(["EXTERNA", "SERVICOS_CVES", "FLUXO_WEB", "INTERNA_PERMS", "VALIDACAO_IMPACTO"]);
    this.activeSevs = new Set(["critica", "alta", "media", "info"]);
    this.selectedNodeId = null;
    this.inspectedNodeId = null;
    this.highlightSelection = false;

    this.scale = 1.0;
    this.tx = 24;
    this.ty = 24;
    this.bounds = { w: 1040, h: 640 };
    this._lastPositions = new Map();
    this._userMoved = false;
    this._rafTransform = 0;
    this._animRaf = 0;
    this._suppressNextClick = false;
    this._lastWrapW = 0;
    this._lastWrapH = 0;

    this.viewportGroup = null;
    this._bindInteractions();
    this._bindResizeObserver();
  }

  _cancelAnimation() {
    if (this._animRaf) {
      window.cancelAnimationFrame(this._animRaf);
      this._animRaf = 0;
    }
  }

  _scheduleTransform() {
    if (this._rafTransform) return;
    this._rafTransform = window.requestAnimationFrame(() => {
      this._rafTransform = 0;
      this._applyTransform();
    });
  }

  _animateTo(targetTx, targetTy, targetScale, durationMs = 175) {
    this._cancelAnimation();
    const startTx = this.tx;
    const startTy = this.ty;
    const startScale = this.scale;
    const dTx = targetTx - startTx;
    const dTy = targetTy - startTy;
    const dScale = targetScale - startScale;

    if (
      durationMs <= 0 ||
      (Math.abs(dTx) < 0.5 && Math.abs(dTy) < 0.5 && Math.abs(dScale) < 0.002)
    ) {
      this.tx = targetTx;
      this.ty = targetTy;
      this.scale = targetScale;
      this._applyTransform();
      return;
    }

    const t0 = performance.now();
    const step = (now) => {
      const elapsed = now - t0;
      const t = Math.min(1, elapsed / durationMs);
      const ease = 1 - Math.pow(1 - t, 3);
      this.tx = startTx + dTx * ease;
      this.ty = startTy + dTy * ease;
      this.scale = startScale + dScale * ease;
      this._applyTransform();
      if (t < 1) {
        this._animRaf = window.requestAnimationFrame(step);
      } else {
        this._animRaf = 0;
      }
    };
    this._animRaf = window.requestAnimationFrame(step);
  }

  _bindResizeObserver() {
    if (typeof window.ResizeObserver !== "function") return;
    this._resizeObserver = new window.ResizeObserver((entries) => {
      const entry = entries && entries[0];
      if (!entry) return;
      const w = entry.contentRect.width;
      const h = entry.contentRect.height;
      if (w < 40 || h < 40) return;
      if (Math.abs(w - this._lastWrapW) < 2 && Math.abs(h - this._lastWrapH) < 2) return;
      this._lastWrapW = w;
      this._lastWrapH = h;
      if (this.payload && !this._userMoved) {
        this.fitToView({ animate: false });
      }
    });
    this._resizeObserver.observe(this.wrap);
  }

  _bindInteractions() {
    const DRAG_THRESHOLD = 4;
    let pointerActive = false;
    let activePointerId = null;
    let didDrag = false;
    let startX = 0;
    let startY = 0;
    let origTx = 0;
    let origTy = 0;
    let startedOnNode = false;

    this.wrap.addEventListener("pointerdown", (e) => {
      if (e.button !== 0 && e.button !== 1) return;
      if (e.target.closest && e.target.closest(".graph-zoom-controls")) return;
      if (e.button === 1) e.preventDefault();
      pointerActive = true;
      activePointerId = e.pointerId;
      didDrag = false;
      startX = e.clientX;
      startY = e.clientY;
      origTx = this.tx;
      origTy = this.ty;
      startedOnNode = Boolean(e.target.closest && e.target.closest(".graph-node"));
    });

    this.wrap.addEventListener("pointermove", (e) => {
      if (!pointerActive || e.pointerId !== activePointerId) return;
      const dx = e.clientX - startX;
      const dy = e.clientY - startY;
      if (!didDrag) {
        if (Math.hypot(dx, dy) <= DRAG_THRESHOLD) return;
        didDrag = true;
        this._cancelAnimation();
        this._userMoved = true;
        this.wrap.classList.add("dragging");
        try {
          if (typeof this.wrap.setPointerCapture === "function") {
            this.wrap.setPointerCapture(e.pointerId);
          }
        } catch {
          // Ignora captura quando evento for sintético
        }
      }
      this.tx = origTx + dx;
      this.ty = origTy + dy;
      this._scheduleTransform();
    });

    const finishPointer = (e) => {
      if (!pointerActive || e.pointerId !== activePointerId) return;
      pointerActive = false;
      const wasDrag = didDrag;
      didDrag = false;
      activePointerId = null;

      if (wasDrag) {
        this.wrap.classList.remove("dragging");
        try {
          if (
            typeof this.wrap.hasPointerCapture === "function" &&
            this.wrap.hasPointerCapture(e.pointerId)
          ) {
            this.wrap.releasePointerCapture(e.pointerId);
          }
        } catch {
          // Sem captura ativa
        }
        this._suppressNextClick = true;
        window.setTimeout(() => {
          this._suppressNextClick = false;
        }, 0);
      } else if (e.type === "pointerup" && e.button === 0 && !startedOnNode) {
        if (this.highlightSelection) {
          this.clearSelection();
        }
      }
    };

    this.wrap.addEventListener("pointerup", finishPointer);
    this.wrap.addEventListener("pointercancel", finishPointer);

    this.wrap.addEventListener("dblclick", (e) => {
      if (e.target.closest && e.target.closest(".graph-zoom-controls")) return;
      if (e.target.closest && e.target.closest(".graph-node")) return;
      this.fitToView({ animate: true });
    });

    this.wrap.addEventListener(
      "wheel",
      (e) => {
        e.preventDefault();
        this._cancelAnimation();
        this._userMoved = true;
        const rect = this.wrap.getBoundingClientRect();
        const mx = e.clientX - rect.left;
        const my = e.clientY - rect.top;
        const rawDelta =
          e.deltaMode === 1 ? e.deltaY * 16 : e.deltaMode === 2 ? e.deltaY * 120 : e.deltaY;
        const clamped = Math.max(-140, Math.min(140, rawDelta));
        const factor = Math.exp(-clamped * 0.0022);
        this.zoomAt(factor, mx, my, { animate: false });
      },
      { passive: false }
    );
  }

  zoomAt(factor, cx, cy, { animate = false } = {}) {
    const next = Math.max(0.18, Math.min(3.2, this.scale * factor));
    const ratio = next / this.scale;
    const nextTx = cx - (cx - this.tx) * ratio;
    const nextTy = cy - (cy - this.ty) * ratio;
    if (animate) {
      this._animateTo(nextTx, nextTy, next, 150);
    } else {
      this.tx = nextTx;
      this.ty = nextTy;
      this.scale = next;
      this._scheduleTransform();
    }
  }

  zoomBy(factor, { animate = true } = {}) {
    this._userMoved = true;
    const rect = this.wrap.getBoundingClientRect();
    this.zoomAt(factor, rect.width / 2, rect.height / 2, { animate });
  }

  fitToView({ animate = false } = {}) {
    const rect = this.wrap.getBoundingClientRect();
    if (!rect || rect.width < 40 || rect.height < 40) return;
    const vw = rect.width;
    const vh = rect.height;
    const bw = Math.max(240, this.bounds.w);
    const bh = Math.max(180, this.bounds.h);
    const padX = Math.min(36, vw * 0.06);
    const padTop = 14;
    const padBottom = 34;
    const usableH = Math.max(120, vh - padTop - padBottom);
    const s = Math.max(0.18, Math.min((vw - padX) / bw, usableH / bh, 1.15));
    const nextTx = (vw - bw * s) / 2;
    const nextTy = padTop + (usableH - bh * s) / 2;
    this._userMoved = false;
    if (animate) {
      this._animateTo(nextTx, nextTy, s, 190);
    } else {
      this._cancelAnimation();
      this.scale = s;
      this.tx = nextTx;
      this.ty = nextTy;
      this._applyTransform();
    }
  }

  focusNode(nodeId, { animate = true } = {}) {
    const p = this._lastPositions.get(nodeId);
    if (!p) return;
    const rect = this.wrap.getBoundingClientRect();
    if (!rect || rect.width < 40 || rect.height < 40) return;
    const targetScale = Math.max(this.scale, 0.82);
    const nextTx = rect.width / 2 - p.x * targetScale;
    const nextTy = rect.height / 2 - p.y * targetScale;
    this._userMoved = true;
    this._animateTo(nextTx, nextTy, targetScale, animate ? 210 : 0);
  }

  _applyTransform() {
    if (this.viewportGroup) {
      this.viewportGroup.setAttribute(
        "transform",
        `translate(${this.tx.toFixed(1)}, ${this.ty.toFixed(1)}) scale(${this.scale.toFixed(4)})`
      );
    }
    if (this.zoomReadoutEl) {
      this.zoomReadoutEl.textContent = `${Math.round(this.scale * 100)}%`;
    }
  }

  setData(payload) {
    this.payload = payload;
    this.selectedNodeId = null;
    this.inspectedNodeId = null;
    this.highlightSelection = false;
    this._userMoved = false;
    this.render();
    this.fitToView({ animate: false });
    window.requestAnimationFrame(() => {
      if (!this._userMoved) this.fitToView({ animate: false });
    });
    const nos = (payload && payload.grafo && payload.grafo.nos) || [];
    if (nos.length > 0) {
      // Pré-carrega o nó de maior prioridade no Inspetor SEM escurecer o restante do grafo
      const prioritario =
        nos.find((n) => n.categoria === "CVE_OFFLINE") ||
        nos.find((n) => n.severidade === "critica") ||
        nos[0];
      this.inspectedNodeId = prioritario.no_id;
      this._renderInspector(prioritario);
    } else {
      this._renderEmptyInspector();
    }
  }

  setLayout(mode) {
    this.layoutMode = mode === "RADIAL" ? "RADIAL" : "LR";
    this._userMoved = false;
    this.render();
    this.fitToView({ animate: true });
  }

  setSearch(term) {
    this.searchTerm = String(term || "").trim().toLowerCase();
    this.render();
    this.fitToView({ animate: false });
  }

  toggleCategory(catKey) {
    if (this.activeCats.has(catKey)) this.activeCats.delete(catKey);
    else this.activeCats.add(catKey);
    this.render();
    this.fitToView({ animate: false });
  }

  toggleSeverity(sevKey) {
    if (this.activeSevs.has(sevKey)) this.activeSevs.delete(sevKey);
    else this.activeSevs.add(sevKey);
    this.render();
    this.fitToView({ animate: false });
  }

  clearSelection() {
    this.selectedNodeId = null;
    this.highlightSelection = false;
    this.render();
    if (this.inspectedNodeId) {
      const nos = (this.payload && this.payload.grafo && this.payload.grafo.nos) || [];
      const node = nos.find((n) => n.no_id === this.inspectedNodeId);
      if (node) this._renderInspector(node);
    }
  }

  _computeVisible() {
    const grafo = (this.payload && this.payload.grafo) || { nos: [], arestas: [], estatisticas: {} };
    const allNodes = grafo.nos || [];
    const allEdges = grafo.arestas || [];

    const visibleNodes = allNodes.filter((n) => {
      const grp = CAT_GROUP_MAP[n.categoria] || "EXTERNA";
      if (!this.activeCats.has(grp)) return false;
      const sev = String(n.severidade || "info").toLowerCase();
      if (!this.activeSevs.has(sev)) return false;
      if (this.searchTerm) {
        const blob = `${n.rotulo} ${n.categoria} ${JSON.stringify(n.metadados || {})}`.toLowerCase();
        if (!blob.includes(this.searchTerm)) return false;
      }
      return true;
    });

    const visIds = new Set(visibleNodes.map((n) => n.no_id));
    const visibleEdges = allEdges.filter((e) => visIds.has(e.origem_id) && visIds.has(e.destino_id));
    return { allNodes, allEdges, visibleNodes, visibleEdges };
  }

  _computeChainSet(nodeId, edges) {
    if (!nodeId) return { nodes: new Set(), edges: new Set() };
    const parents = new Map();
    const children = new Map();
    edges.forEach((e, idx) => {
      if (!children.has(e.origem_id)) children.set(e.origem_id, []);
      if (!parents.has(e.destino_id)) parents.set(e.destino_id, []);
      children.get(e.origem_id).push({ to: e.destino_id, idx });
      parents.get(e.destino_id).push({ to: e.origem_id, idx });
    });

    const chainNodes = new Set([nodeId]);
    const chainEdges = new Set();

    const bfs = (adj) => {
      const q = [nodeId];
      const seen = new Set([nodeId]);
      while (q.length > 0) {
        const cur = q.shift();
        for (const item of adj.get(cur) || []) {
          chainEdges.add(item.idx);
          chainNodes.add(item.to);
          if (!seen.has(item.to)) {
            seen.add(item.to);
            q.push(item.to);
          }
        }
      }
    };
    bfs(parents);
    bfs(children);
    return { nodes: chainNodes, edges: chainEdges };
  }

  _layoutNodes(nodes) {
    const pos = new Map();
    const nodeW = 204;
    const nodeH = 44;

    if (this.layoutMode === "RADIAL") {
      const center = nodes.find((n) => n.categoria === "ALVO") || nodes[0];
      const ring1 = nodes.filter((n) => n !== center && n.categoria === "PORTA_EXTERNA");
      const ring2 = nodes.filter(
        (n) => n !== center && (n.categoria === "SERVICO_VERSAO" || n.categoria === "LISTENER_INTERNO")
      );
      const ring3 = nodes.filter(
        (n) =>
          n !== center &&
          !ring1.includes(n) &&
          !ring2.includes(n)
      );
      const cx = 560;
      const cy = 380;
      if (center) pos.set(center.no_id, { x: cx, y: cy, w: nodeW, h: nodeH });

      const placeRing = (arr, radius, offsetAng = 0) => {
        if (!arr.length) return;
        const rEff = Math.max(radius, (arr.length * 86) / (2 * Math.PI));
        arr.forEach((n, idx) => {
          const ang = offsetAng + (idx / arr.length) * Math.PI * 2;
          pos.set(n.no_id, {
            x: cx + Math.cos(ang) * rEff,
            y: cy + Math.sin(ang) * rEff,
            w: nodeW,
            h: nodeH,
          });
        });
      };
      placeRing(ring1, 195, -Math.PI / 2);
      placeRing(ring2, 365, -Math.PI / 3);
      placeRing(ring3, 535, -Math.PI / 6);

      // Normaliza para origem positiva simétrica
      let minX = Infinity;
      let minY = Infinity;
      let maxX = -Infinity;
      let maxY = -Infinity;
      for (const p of pos.values()) {
        minX = Math.min(minX, p.x - p.w / 2);
        minY = Math.min(minY, p.y - p.h / 2);
        maxX = Math.max(maxX, p.x + p.w / 2);
        maxY = Math.max(maxY, p.y + p.h / 2);
      }
      if (Number.isFinite(minX)) {
        const dx = 28 - minX;
        const dy = 28 - minY;
        for (const p of pos.values()) {
          p.x += dx;
          p.y += dy;
        }
        this.bounds = { w: maxX - minX + 56, h: maxY - minY + 56 };
      }
      return { pos, colMeta: [] };
    }

    // Layout Camadas LR (até 5 colunas semânticas idênticas aos subgraphs do backend)
    const buckets = [[], [], [], [], []];
    const sevRank = { critica: 0, alta: 1, media: 2, info: 3 };
    const catRank = {
      ALVO: 0,
      PORTA_EXTERNA: 1,
      SERVICO_VERSAO: 0,
      CVE_OFFLINE: 1,
      FLUXO_WEB: 0,
      LISTENER_INTERNO: 0,
      PERMISSAO_POSTURA: 1,
      IMPACTO_CONFIRMADO: 0,
      POC_VALIDADA: 1,
    };

    for (const n of nodes) {
      const grp = CAT_GROUP_MAP[n.categoria] || "EXTERNA";
      const def = COLUMN_DEFS.find((c) => c.key === grp) || COLUMN_DEFS[0];
      buckets[def.col].push(n);
    }
    for (const b of buckets) {
      b.sort((a, z) => {
        const cDiff = (catRank[a.categoria] ?? 9) - (catRank[z.categoria] ?? 9);
        if (cDiff !== 0) return cDiff;
        const sDiff = (sevRank[a.severidade] ?? 9) - (sevRank[z.severidade] ?? 9);
        if (sDiff !== 0) return sDiff;
        return String(a.rotulo).localeCompare(String(z.rotulo));
      });
    }

    const colGap = 252;
    const rowGap = 54;
    const headerY = 12;
    const headerH = 22;
    const bodyTop = headerY + headerH + 34;
    const maxRows = Math.max(1, ...buckets.map((b) => b.length));
    const maxBlockH = maxRows * rowGap;

    const colMeta = [];
    let visibleColIdx = 0;
    buckets.forEach((b, origCol) => {
      if (b.length === 0) return;
      const colX = 124 + visibleColIdx * colGap;
      const blockH = b.length * rowGap;
      const offsetY = bodyTop + Math.max(0, (maxBlockH - blockH) / 2);
      colMeta.push({ x: colX, y: headerY, title: COLUMN_DEFS[origCol].title, count: b.length });
      b.forEach((n, rIdx) => {
        pos.set(n.no_id, {
          x: colX,
          y: offsetY + rIdx * rowGap,
          w: nodeW,
          h: nodeH,
        });
      });
      visibleColIdx += 1;
    });

    // Normaliza caixa delimitadora exata (cabeçalhos + nós) para centralização simétrica perfeita
    let minX = Infinity;
    let minY = Infinity;
    let maxX = -Infinity;
    let maxY = -Infinity;
    for (const cm of colMeta) {
      minX = Math.min(minX, cm.x - 108);
      maxX = Math.max(maxX, cm.x + 108);
      minY = Math.min(minY, cm.y);
      maxY = Math.max(maxY, cm.y + headerH);
    }
    for (const p of pos.values()) {
      minX = Math.min(minX, p.x - p.w / 2);
      maxX = Math.max(maxX, p.x + p.w / 2);
      minY = Math.min(minY, p.y - p.h / 2);
      maxY = Math.max(maxY, p.y + p.h / 2);
    }
    if (Number.isFinite(minX)) {
      const dx = 24 - minX;
      const dy = 18 - minY;
      for (const cm of colMeta) {
        cm.x += dx;
        cm.y += dy;
      }
      for (const p of pos.values()) {
        p.x += dx;
        p.y += dy;
      }
      this.bounds = { w: maxX - minX + 48, h: maxY - minY + 36 };
    }
    return { pos, colMeta };
  }

  render() {
    clearNode(this.svg);
    const { allNodes, visibleNodes, visibleEdges } = this._computeVisible();

    if (this.statsEl) {
      const cvesCount = ((this.payload && this.payload.cves_offline) || []).length;
      this.statsEl.textContent =
        `Nós: ${visibleNodes.length}/${allNodes.length} · Arestas: ${visibleEdges.length} · CVEs: ${cvesCount}`;
    }

    if (visibleNodes.length === 0) {
      this._lastPositions = new Map();
      this.svg.appendChild(
        svgEl("text", {
          x: "50%",
          y: "50%",
          "text-anchor": "middle",
          fill: "#9b95b6",
          "font-family": "monospace",
          "font-size": "13",
          text: "Nenhum nó corresponde aos filtros atuais neste dossiê.",
        })
      );
      return;
    }

    // Defs (setas SVG)
    const defs = svgEl("defs");
    for (const [id, color] of [
      ["arrow-default", "#5b3b96"],
      ["arrow-highlight", "#c084fc"],
      ["arrow-critica", "#ef4444"],
      ["arrow-alta", "#f59e0b"],
    ]) {
      defs.appendChild(
        svgEl(
          "marker",
          {
            id,
            viewBox: "0 0 10 10",
            refX: "8.5",
            refY: "5",
            markerWidth: "6",
            markerHeight: "6",
            orient: "auto-start-reverse",
          },
          svgEl("path", { d: "M 0 1.5 L 8.5 5 L 0 8.5 z", fill: color })
        )
      );
    }
    this.svg.appendChild(defs);

    const vp = svgEl("g", { id: "graph-viewport" });
    this.viewportGroup = vp;
    this.svg.appendChild(vp);

    const { pos, colMeta } = this._layoutNodes(visibleNodes);
    this._lastPositions = pos;
    const hasSelection = Boolean(this.highlightSelection && this.selectedNodeId && pos.has(this.selectedNodeId));
    const chain = hasSelection ? this._computeChainSet(this.selectedNodeId, visibleEdges) : { nodes: new Set(), edges: new Set() };

    // Cabeçalhos sutis de coluna no modo LR
    if (this.layoutMode === "LR") {
      for (const cm of colMeta) {
        vp.appendChild(
          svgEl("rect", {
            x: (cm.x - 108).toFixed(1),
            y: cm.y.toFixed(1),
            width: "216",
            height: "22",
            rx: "4",
            fill: "rgba(18, 14, 34, 0.9)",
            stroke: "#2d1d4f",
            "stroke-width": "1",
          })
        );
        vp.appendChild(
          svgEl("text", {
            x: cm.x.toFixed(1),
            y: (cm.y + 15).toFixed(1),
            "text-anchor": "middle",
            fill: "#a78bfa",
            "font-family": "monospace",
            "font-size": "9.5",
            "font-weight": "700",
            text: `${cm.title} (${cm.count})`,
          })
        );
      }
    }

    // Camada de arestas
    const edgeLayer = svgEl("g", { className: "edge-layer" });
    visibleEdges.forEach((edge, idx) => {
      const p1 = pos.get(edge.origem_id);
      const p2 = pos.get(edge.destino_id);
      if (!p1 || !p2) return;

      const isHl = hasSelection && chain.edges.has(idx);
      const isDim = hasSelection && !isHl;

      let x1 = p1.x;
      let y1 = p1.y;
      let x2 = p2.x;
      let y2 = p2.y;
      let dPath = "";

      if (this.layoutMode === "LR" && Math.abs(p2.x - p1.x) > 40) {
        const dir = p2.x >= p1.x ? 1 : -1;
        x1 = p1.x + dir * (p1.w / 2);
        x2 = p2.x - dir * (p2.w / 2);
        const mx = (x1 + x2) / 2;
        dPath = `M${x1.toFixed(1)},${y1.toFixed(1)} C${mx.toFixed(1)},${y1.toFixed(1)} ${mx.toFixed(1)},${y2.toFixed(1)} ${x2.toFixed(1)},${y2.toFixed(1)}`;
      } else {
        const dx = x2 - x1;
        const dy = y2 - y1;
        const dist = Math.max(1, Math.hypot(dx, dy));
        const ux = dx / dist;
        const uy = dy / dist;
        x1 += ux * 26;
        y1 += uy * 18;
        x2 -= ux * 26;
        y2 -= uy * 18;
        dPath = `M${x1.toFixed(1)},${y1.toFixed(1)} L${x2.toFixed(1)},${y2.toFixed(1)}`;
      }

      const sev = String(edge.severidade || "info").toLowerCase();
      let stroke = "#55388a";
      let marker = "url(#arrow-default)";
      if (isHl) {
        stroke = sev === "critica" ? "#ef4444" : sev === "alta" ? "#f59e0b" : "#c084fc";
        marker = sev === "critica" ? "url(#arrow-critica)" : sev === "alta" ? "url(#arrow-alta)" : "url(#arrow-highlight)";
      } else if (sev === "critica") {
        stroke = "rgba(239,68,68,0.72)";
        marker = "url(#arrow-critica)";
      } else if (sev === "alta") {
        stroke = "rgba(245,158,11,0.66)";
        marker = "url(#arrow-alta)";
      }

      const gEdge = svgEl("g", {
        className: `graph-edge${isHl ? " highlighted" : ""}${isDim ? " dimmed" : ""}`,
      });
      gEdge.appendChild(
        svgEl("path", {
          d: dPath,
          fill: "none",
          stroke,
          "stroke-width": isHl ? "2.2" : "1.35",
          "marker-end": marker,
        })
      );

      if (isHl || visibleEdges.length <= 24) {
        const lx = (x1 + x2) / 2;
        const ly = (y1 + y2) / 2 - 4;
        gEdge.appendChild(
          svgEl("text", {
            x: lx.toFixed(1),
            y: ly.toFixed(1),
            "text-anchor": "middle",
            fill: isHl ? "#eae8f5" : "#6f678f",
            "font-family": "monospace",
            "font-size": "8.5",
            text: truncar(edge.relacao, 22),
          })
        );
      }
      edgeLayer.appendChild(gEdge);
    });
    vp.appendChild(edgeLayer);

    // Camada de nós
    const nodeLayer = svgEl("g", { className: "node-layer" });
    for (const node of visibleNodes) {
      const p = pos.get(node.no_id);
      if (!p) continue;
      const sev = String(node.severidade || "info").toLowerCase();
      const st = SEV_STYLE[sev] || SEV_STYLE.info;
      const isSelected = hasSelection && node.no_id === this.selectedNodeId;
      const isHl = hasSelection && chain.nodes.has(node.no_id);
      const isDim = hasSelection && !isHl;

      const gNode = svgEl("g", {
        className: `graph-node${isSelected ? " selected" : ""}${isHl ? " highlighted" : ""}${isDim ? " dimmed" : ""}`,
        transform: `translate(${(p.x - p.w / 2).toFixed(1)}, ${(p.y - p.h / 2).toFixed(1)})`,
        onClick: (ev) => {
          ev.stopPropagation();
          if (this._suppressNextClick) return;
          this.selectNode(node.no_id, { openInspector: true, focus: false });
        },
      });

      gNode.appendChild(
        svgEl("rect", {
          className: "node-frame",
          x: "0",
          y: "0",
          width: p.w,
          height: p.h,
          rx: "5",
          fill: st.fill,
          stroke: st.stroke,
          "stroke-width": isSelected ? "2.4" : "1.4",
        })
      );

      // Faixa lateral de categoria
      gNode.appendChild(
        svgEl("rect", {
          x: "0",
          y: "0",
          width: "5",
          height: p.h,
          rx: "2",
          fill: st.stroke,
        })
      );

      const tagTxt = CAT_SHORT[node.categoria] || node.categoria;
      gNode.appendChild(
        svgEl("text", {
          x: "12",
          y: "15",
          fill: st.badge,
          "font-family": "monospace",
          "font-size": "9",
          "font-weight": "700",
          text: `${tagTxt} · ${sev.toUpperCase()}`,
        })
      );

      gNode.appendChild(
        svgEl("text", {
          x: "12",
          y: "31",
          fill: "#f1effa",
          "font-family": "monospace",
          "font-size": "10.5",
          text: truncar(node.rotulo, 26),
        })
      );

      gNode.appendChild(svgEl("title", { text: `[${node.categoria} | ${sev.toUpperCase()}] ${node.rotulo}` }));
      nodeLayer.appendChild(gNode);
    }
    vp.appendChild(nodeLayer);

    this._applyTransform();
  }

  selectNode(nodeId, { openInspector = true, focus = false } = {}) {
    this.selectedNodeId = nodeId;
    this.inspectedNodeId = nodeId;
    this.highlightSelection = true;
    this.render();
    const nos = (this.payload && this.payload.grafo && this.payload.grafo.nos) || [];
    const node = nos.find((n) => n.no_id === nodeId);
    if (node) {
      this._renderInspector(node);
      if (openInspector && this.onSelectNode) {
        this.onSelectNode(node);
      }
      if (focus) {
        window.requestAnimationFrame(() => this.focusNode(nodeId, { animate: true }));
      }
    }
  }

  _renderEmptyInspector() {
    if (!this.inspectorBody) return;
    clearNode(this.inspectorBody);
    this.inspectorBody.appendChild(
      el("p", {
        className: "muted-text",
        text: "Clique em qualquer nó do grafo para inspecionar metadados forenses reais e destacar toda a cadeia de ataque.",
      })
    );
  }

  _renderInspector(node) {
    if (!this.inspectorBody) return;
    clearNode(this.inspectorBody);

    const meta = node.metadados || {};
    const edges = (this.payload && this.payload.grafo && this.payload.grafo.arestas) || [];
    const nos = (this.payload && this.payload.grafo && this.payload.grafo.nos) || [];
    const nodeById = new Map(nos.map((n) => [n.no_id, n]));

    this.inspectorBody.appendChild(el("h3", { className: "inspector-title", text: node.rotulo }));

    const badges = el(
      "div",
      { className: "action-row" },
      el("span", { className: `status-badge ${severityBadgeClass(node.severidade)}`, text: node.severidade }),
      el("span", { className: "status-badge badge-neutral", text: node.categoria }),
      this.payload && this.payload.dossie_id
        ? el("span", { className: "status-badge badge-purple", text: `DOSSIÊ #${this.payload.dossie_id}` })
        : null
    );
    this.inspectorBody.appendChild(badges);

    const isFocused = Boolean(this.highlightSelection && this.selectedNodeId === node.no_id);
    this.inspectorBody.appendChild(
      el(
        "div",
        { className: "action-row inspector-section" },
        el("button", {
          type: "button",
          className: isFocused ? "btn btn-ghost btn-xs" : "btn btn-purple btn-xs",
          text: isFocused ? "Mostrar grafo completo" : "Destacar cadeia e focar",
          onClick: () => {
            if (isFocused) this.clearSelection();
            else this.selectNode(node.no_id, { openInspector: true, focus: true });
          },
        }),
        el("button", {
          type: "button",
          className: "btn btn-ghost btn-xs",
          text: "Ajustar tela (Fit)",
          onClick: () => this.fitToView({ animate: true }),
        })
      )
    );

    // Alerta explícito de Backport Distro (Regra 4) quando for CVE
    if (node.categoria === "CVE_OFFLINE" && meta.confianca_match === "POTENCIAL_BACKPORT_DISTRO") {
      this.inspectorBody.appendChild(
        el("div", {
          className: "callout-box callout-amber",
          text: "POTENCIAL_BACKPORT_DISTRO: versão com tag de distribuição Linux. Verificar patch aplicado no pacote local antes de confirmar explorabilidade.",
        })
      );
    }

    // Metadados forenses reais do nó
    const kvList = el("div", { className: "kv-list" });
    const entries = Object.entries(meta).filter(([, v]) => v !== null && v !== undefined && v !== "");
    if (entries.length === 0) {
      kvList.appendChild(el("div", { className: "muted-text", text: "Sem metadados extras anexados a este nó." }));
    } else {
      for (const [k, v] of entries) {
        const valStr = Array.isArray(v)
          ? v.join(", ")
          : typeof v === "object"
          ? JSON.stringify(v)
          : String(v);
        kvList.appendChild(
          el(
            "div",
            { className: "kv-row" },
            el("span", { className: "kv-key", text: k }),
            el("span", { className: "kv-val", text: valStr })
          )
        );
      }
    }
    this.inspectorBody.appendChild(
      el(
        "div",
        { className: "inspector-section" },
        el("div", { className: "inspector-section-title", text: "METADADOS FORENSES REAIS" }),
        kvList
      )
    );

    // Conexões diretas (Ancestrais e Filhos) clicáveis
    const incoming = edges.filter((e) => e.destino_id === node.no_id);
    const outgoing = edges.filter((e) => e.origem_id === node.no_id);
    const connWrap = el("div", { className: "kv-list" });

    for (const e of incoming) {
      const orig = nodeById.get(e.origem_id);
      if (!orig) continue;
      connWrap.appendChild(
        el(
          "button",
          {
            type: "button",
            className: "cmd-item",
            onClick: () => this.selectNode(orig.no_id, { openInspector: true, focus: true }),
          },
          el("span", { text: `← ${truncar(orig.rotulo, 26)}` }),
          el("span", { className: "mono-dim", text: e.relacao })
        )
      );
    }
    for (const e of outgoing) {
      const dest = nodeById.get(e.destino_id);
      if (!dest) continue;
      connWrap.appendChild(
        el(
          "button",
          {
            type: "button",
            className: "cmd-item",
            onClick: () => this.selectNode(dest.no_id, { openInspector: true, focus: true }),
          },
          el("span", { text: `→ ${truncar(dest.rotulo, 26)}` }),
          el("span", { className: "mono-dim", text: e.relacao })
        )
      );
    }

    if (incoming.length > 0 || outgoing.length > 0) {
      this.inspectorBody.appendChild(
        el(
          "div",
          { className: "inspector-section" },
          el("div", {
            className: "inspector-section-title",
            text: `CADEIA DIRETAMENTE LIGADA (${incoming.length} in / ${outgoing.length} out)`,
          }),
          connWrap
        )
      );
    }

    // Botão para abrir o dossiê completo na Aba 3
    if (this.payload && this.payload.dossie_id && this.onJumpDossier) {
      this.inspectorBody.appendChild(
        el(
          "div",
          { className: "inspector-section action-row" },
          el("button", {
            type: "button",
            className: "btn btn-purple btn-sm",
            text: "Ver evidência completa na Aba 3 →",
            onClick: () => this.onJumpDossier(this.payload.dossie_id),
          })
        )
      );
    }
  }

  exportSvgString() {
    const clone = this.svg.cloneNode(true);
    clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
    const w = Math.ceil(this.bounds.w + 40);
    const h = Math.ceil(this.bounds.h + 40);
    clone.setAttribute("viewBox", `0 0 ${w} ${h}`);
    clone.setAttribute("width", String(w));
    clone.setAttribute("height", String(h));
    const vpClone = clone.querySelector("#graph-viewport");
    if (vpClone) vpClone.setAttribute("transform", "translate(20, 20) scale(1)");
    const bg = document.createElementNS("http://www.w3.org/2000/svg", "rect");
    bg.setAttribute("x", "0");
    bg.setAttribute("y", "0");
    bg.setAttribute("width", String(w));
    bg.setAttribute("height", String(h));
    bg.setAttribute("fill", "#06050b");
    clone.insertBefore(bg, clone.firstChild);
    return new XMLSerializer().serializeToString(clone);
  }
}
