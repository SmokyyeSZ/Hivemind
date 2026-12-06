/**
 * Core/web_assets/charts.js — Visualizações SVG Nativas 100% Dados Reais (ADR-028).
 * Zero bibliotecas externas, zero injeção HTML direta, zero dados fictícios (Regra 9).
 */

import { clampPct, el, svgEl } from "/assets/api.js";

/** Barra horizontal limpa via CSSOM (compatível com CSP style-src 'self'). */
export function renderProgressBar(pct, barClass = "bar-murphy") {
  const fill = el("div", { className: `bar-fill ${barClass}` });
  fill.style.width = `${clampPct(pct).toFixed(1)}%`;
  return el("div", { className: "bar-track" }, fill);
}

/** Gráfico SVG linear/área de telemetria real (ex.: Brier Murphy, Recompensa Yuki). */
export function renderLineChartSVG(
  points,
  {
    width = 520,
    height = 170,
    stroke = "#a855f7",
    fill = "rgba(168,85,247,0.16)",
    minY = null,
    maxY = null,
    referenceY = null,
    referenceColor = "#f59e0b",
    emptyText = "Sem amostras reais registradas ainda.",
  } = {}
) {
  const padL = 38;
  const padR = 14;
  const padT = 14;
  const padB = 24;
  const svg = svgEl("svg", {
    className: "chart-svg",
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
  });

  if (!points || points.length === 0) {
    svg.appendChild(
      svgEl("text", {
        x: width / 2,
        y: height / 2,
        "text-anchor": "middle",
        fill: "#696387",
        "font-family": "monospace",
        "font-size": "11",
        text: emptyText,
      })
    );
    return svg;
  }

  const ys = points.map((p) => Number(p.y));
  let yMin = minY !== null ? Number(minY) : Math.min(...ys);
  let yMax = maxY !== null ? Number(maxY) : Math.max(...ys);
  if (Math.abs(yMax - yMin) < 1e-6) {
    yMin -= 0.1;
    yMax += 0.1;
  }
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const xOf = (idx) => (points.length === 1 ? padL + plotW / 2 : padL + (idx / (points.length - 1)) * plotW);
  const yOf = (val) => padT + plotH - ((val - yMin) / (yMax - yMin)) * plotH;

  // Linhas de grade horizontais + rótulos eixo Y
  for (let i = 0; i <= 3; i += 1) {
    const frac = i / 3;
    const yv = yMin + (yMax - yMin) * (1 - frac);
    const yp = padT + plotH * frac;
    svg.appendChild(
      svgEl("line", {
        x1: padL,
        y1: yp.toFixed(1),
        x2: width - padR,
        y2: yp.toFixed(1),
        stroke: "#23193b",
        "stroke-width": "1",
      })
    );
    svg.appendChild(
      svgEl("text", {
        x: padL - 6,
        y: (yp + 3).toFixed(1),
        "text-anchor": "end",
        fill: "#7c759a",
        "font-family": "monospace",
        "font-size": "9.5",
        text: yv.toFixed(2),
      })
    );
  }

  if (referenceY !== null && referenceY >= yMin && referenceY <= yMax) {
    const yr = yOf(referenceY);
    svg.appendChild(
      svgEl("line", {
        x1: padL,
        y1: yr.toFixed(1),
        x2: width - padR,
        y2: yr.toFixed(1),
        stroke: referenceColor,
        "stroke-width": "1",
        "stroke-dasharray": "4,4",
      })
    );
  }

  const coords = points.map((p, idx) => [xOf(idx), yOf(Number(p.y))]);
  const linePath = coords.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const areaPath =
    `${linePath} L${coords[coords.length - 1][0].toFixed(1)},${(padT + plotH).toFixed(1)} ` +
    `L${coords[0][0].toFixed(1)},${(padT + plotH).toFixed(1)} Z`;

  svg.appendChild(svgEl("path", { d: areaPath, fill }));
  svg.appendChild(
    svgEl("path", {
      d: linePath,
      fill: "none",
      stroke,
      "stroke-width": "2",
      "stroke-linejoin": "round",
      "stroke-linecap": "round",
    })
  );

  coords.forEach(([x, y], idx) => {
    const pt = points[idx];
    const dot = svgEl(
      "circle",
      {
        cx: x.toFixed(1),
        cy: y.toFixed(1),
        r: points.length > 35 ? "2.2" : "3.2",
        fill: stroke,
        stroke: "#07060d",
        "stroke-width": "1",
      },
      svgEl("title", { text: `${pt.label || `#${idx + 1}`}: ${Number(pt.y).toFixed(4)}` })
    );
    svg.appendChild(dot);
  });

  // Rótulos inicial e final no eixo X
  const firstLbl = String(points[0].label || "1").slice(0, 14);
  const lastLbl = String(points[points.length - 1].label || points.length).slice(0, 14);
  svg.appendChild(
    svgEl("text", {
      x: padL,
      y: height - 6,
      fill: "#7c759a",
      "font-family": "monospace",
      "font-size": "9.5",
      text: firstLbl,
    })
  );
  svg.appendChild(
    svgEl("text", {
      x: width - padR,
      y: height - 6,
      "text-anchor": "end",
      fill: "#7c759a",
      "font-family": "monospace",
      "font-size": "9.5",
      text: lastLbl,
    })
  );
  return svg;
}

/** Gráfico SVG duplo para Academia Labs: Score (0..100) + Barras de Alertas Blue Team. */
export function renderLabsEvolutionSVG(rodadas, { width = 620, height = 190 } = {}) {
  const padL = 38;
  const padR = 38;
  const padT = 16;
  const padB = 26;
  const svg = svgEl("svg", {
    className: "chart-svg",
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
  });

  if (!rodadas || rodadas.length === 0) {
    svg.appendChild(
      svgEl("text", {
        x: width / 2,
        y: height / 2,
        "text-anchor": "middle",
        fill: "#696387",
        "font-family": "monospace",
        "font-size": "11",
        text: "Nenhuma rodada de Lab registrada em ml_labs_historico.",
      })
    );
    return svg;
  }

  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const maxAlertas = Math.max(10, ...rodadas.map((r) => Number(r.alertas_deteccao_lab || 0)));
  const xOf = (idx) => (rodadas.length === 1 ? padL + plotW / 2 : padL + (idx / (rodadas.length - 1)) * plotW);
  const yScore = (s) => padT + plotH - (Math.max(0, Math.min(100, s)) / 100) * plotH;
  const yAlert = (a) => padT + plotH - (Math.max(0, a) / maxAlertas) * plotH;

  // Grade de score (0, 50, 80, 100)
  for (const sTick of [0, 50, 80, 100]) {
    const yp = yScore(sTick);
    svg.appendChild(
      svgEl("line", {
        x1: padL,
        y1: yp.toFixed(1),
        x2: width - padR,
        y2: yp.toFixed(1),
        stroke: sTick === 80 ? "rgba(16,185,129,0.45)" : "#23193b",
        "stroke-width": "1",
        "stroke-dasharray": sTick === 80 ? "4,4" : "none",
      })
    );
    svg.appendChild(
      svgEl("text", {
        x: padL - 6,
        y: (yp + 3).toFixed(1),
        "text-anchor": "end",
        fill: sTick === 80 ? "#34d399" : "#7c759a",
        "font-family": "monospace",
        "font-size": "9.5",
        text: `${sTick}%`,
      })
    );
  }

  // Rótulos eixo direito (Alertas Blue Team)
  for (const aTick of [0, Math.round(maxAlertas / 2), maxAlertas]) {
    const yp = yAlert(aTick);
    svg.appendChild(
      svgEl("text", {
        x: width - padR + 6,
        y: (yp + 3).toFixed(1),
        fill: "#f87171",
        "font-family": "monospace",
        "font-size": "9.5",
        text: `${aTick}`,
      })
    );
  }

  // Barras de alertas Blue Team
  const barW = Math.max(4, Math.min(14, (plotW / Math.max(1, rodadas.length)) * 0.45));
  rodadas.forEach((r, idx) => {
    const al = Number(r.alertas_deteccao_lab || 0);
    if (al <= 0) return;
    const x = xOf(idx) - barW / 2;
    const y = yAlert(al);
    const h = padT + plotH - y;
    svg.appendChild(
      svgEl(
        "rect",
        {
          x: x.toFixed(1),
          y: y.toFixed(1),
          width: barW.toFixed(1),
          height: Math.max(2, h).toFixed(1),
          rx: "2",
          fill: "rgba(239,68,68,0.34)",
          stroke: "rgba(239,68,68,0.7)",
          "stroke-width": "1",
        },
        svgEl("title", { text: `N${r.nivel} #${r.id} · Alertas Blue Team: ${al}` })
      )
    );
  });

  // Linha de score
  const pts = rodadas.map((r, idx) => [xOf(idx), yScore(Number(r.score_total || 0))]);
  const d = pts.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  svg.appendChild(
    svgEl("path", {
      d,
      fill: "none",
      stroke: "#22d3ee",
      "stroke-width": "2.2",
      "stroke-linejoin": "round",
    })
  );

  pts.forEach(([x, y], idx) => {
    const r = rodadas[idx];
    const cor = r.aprovado_rodada ? "#10b981" : "#f59e0b";
    svg.appendChild(
      svgEl(
        "circle",
        {
          cx: x.toFixed(1),
          cy: y.toFixed(1),
          r: "3.6",
          fill: cor,
          stroke: "#07060d",
          "stroke-width": "1.2",
        },
        svgEl("title", {
          text: `Lab N${r.nivel} (#${r.id}): ${Number(r.score_total).toFixed(1)}% · Alertas=${r.alertas_deteccao_lab} · ${r.timestamp}`,
        })
      )
    );
  });

  return svg;
}

/** Dispersão de Calibração Murphy: P(detecção) prevista (X) vs Detecção Real (Y) + curva por faixas (bins). */
export function renderCalibrationScatterSVG(experiencias, { width = 360, height = 170 } = {}) {
  const padL = 36;
  const padR = 16;
  const padT = 24;
  const padB = 24;
  const svg = svgEl("svg", {
    className: "chart-svg",
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
  });

  if (!experiencias || experiencias.length === 0) {
    svg.appendChild(
      svgEl("text", {
        x: width / 2,
        y: height / 2,
        "text-anchor": "middle",
        fill: "#696387",
        "font-family": "monospace",
        "font-size": "11",
        text: "Sem experiências registradas em ml_murphy_experiencias.",
      })
    );
    return svg;
  }

  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const xOf = (p) => padL + Math.max(0, Math.min(1, p)) * plotW;
  const yOf = (y) => padT + plotH - Math.max(0, Math.min(1, y)) * plotH;

  // Moldura + grades de faixas (bins de 0.2) + diagonal y = x (calibração ideal)
  svg.appendChild(
    svgEl("rect", {
      x: padL,
      y: padT,
      width: plotW,
      height: plotH,
      fill: "#0a0914",
      stroke: "#281b44",
      "stroke-width": "1",
    })
  );
  for (const edge of [0.2, 0.4, 0.6, 0.8]) {
    svg.appendChild(
      svgEl("line", {
        x1: xOf(edge).toFixed(1),
        y1: padT,
        x2: xOf(edge).toFixed(1),
        y2: padT + plotH,
        stroke: "#1d1433",
        "stroke-width": "0.8",
        "stroke-dasharray": "2,3",
      })
    );
  }
  svg.appendChild(
    svgEl("line", {
      x1: xOf(0),
      y1: yOf(0),
      x2: xOf(1),
      y2: yOf(1),
      stroke: "#4c3575",
      "stroke-width": "1.1",
      "stroke-dasharray": "4,4",
    })
  );

  for (const t of [0, 0.2, 0.4, 0.6, 0.8, 1]) {
    svg.appendChild(
      svgEl("text", {
        x: xOf(t).toFixed(1),
        y: height - 6,
        "text-anchor": "middle",
        fill: "#7c759a",
        "font-family": "monospace",
        "font-size": "9",
        text: t.toFixed(1),
      })
    );
  }
  for (const t of [0, 0.5, 1]) {
    svg.appendChild(
      svgEl("text", {
        x: padL - 6,
        y: (yOf(t) + 3).toFixed(1),
        "text-anchor": "end",
        fill: "#7c759a",
        "font-family": "monospace",
        "font-size": "9.5",
        text: t.toFixed(1),
      })
    );
  }

  // Pontos crus individuais (0 ou 1) + agregação em 5 faixas de 0.2
  const binCount = 5;
  const bins = Array.from({ length: binCount }, (_, bi) => ({
    lo: bi / binCount,
    hi: (bi + 1) / binCount,
    sumP: 0,
    sumY: 0,
    n: 0,
  }));

  experiencias.forEach((exp, idx) => {
    const p = Math.max(0, Math.min(1, Number(exp.prob_prevista || 0)));
    const y = Math.max(0, Math.min(1, Number(exp.deteccao_real || 0)));
    const bi = Math.min(binCount - 1, Math.floor(p * binCount));
    bins[bi].sumP += p;
    bins[bi].sumY += y;
    bins[bi].n += 1;

    // Pequeno deslocamento determinístico vertical quando y=0/1 para evitar empilhamento invisível
    const jitter = ((idx % 5) - 2) * 2.0;
    const cx = xOf(p);
    const cy = Math.max(padT + 4, Math.min(padT + plotH - 4, yOf(y) + jitter));
    const cor = y >= 0.5 ? "#ef4444" : "#10b981";
    svg.appendChild(
      svgEl(
        "circle",
        {
          cx: cx.toFixed(1),
          cy: cy.toFixed(1),
          r: "2.9",
          fill: cor,
          "fill-opacity": "0.62",
          stroke: "#07060d",
          "stroke-width": "0.7",
        },
        svgEl("title", {
          text: `#${exp.id} ${exp.ferramenta} (${exp.perfil_opsec}) · P(prev)=${p.toFixed(3)} · Real=${y.toFixed(1)} · Brier=${Number(exp.brier_ep || 0).toFixed(3)}`,
        })
      )
    );
  });

  // Curva de calibração agrupada por faixas (bins) comparável diretamente à diagonal tracejada
  const activeBins = bins
    .filter((b) => b.n > 0)
    .map((b) => ({
      ...b,
      meanP: b.sumP / b.n,
      meanY: b.sumY / b.n,
    }));

  if (activeBins.length >= 2) {
    const pathD = activeBins
      .map((b, i) => `${i === 0 ? "M" : "L"}${xOf(b.meanP).toFixed(1)},${yOf(b.meanY).toFixed(1)}`)
      .join(" ");
    svg.appendChild(
      svgEl("path", {
        className: "murphy-calib-bin-curve",
        d: pathD,
        fill: "none",
        stroke: "#f59e0b",
        "stroke-width": "2.2",
        "stroke-linecap": "round",
        "stroke-linejoin": "round",
      })
    );
  }

  activeBins.forEach((b) => {
    const bx = xOf(b.meanP);
    const by = yOf(b.meanY);
    const delta = b.meanY - b.meanP;
    const deltaTxt = `${delta >= 0 ? "+" : ""}${delta.toFixed(3)}`;
    const hiCh = b.hi >= 1.0 ? "]" : ")";
    svg.appendChild(
      svgEl(
        "circle",
        {
          className: "murphy-calib-bin-point",
          cx: bx.toFixed(1),
          cy: by.toFixed(1),
          r: "4.6",
          fill: "#0a0914",
          stroke: "#f59e0b",
          "stroke-width": "2.1",
        },
        svgEl("title", {
          text: `Faixa [${b.lo.toFixed(1)}, ${b.hi.toFixed(1)}${hiCh}: n=${b.n} · P(média)=${b.meanP.toFixed(3)} · Real=${b.meanY.toFixed(3)} (Δ=${deltaTxt})`,
        })
      )
    );
  });

  // Legenda compacta acima da moldura (DOM SVG puro, zero sobreposição com pontos)
  svg.appendChild(
    svgEl("line", {
      x1: (padL + 4).toFixed(1),
      y1: "11.0",
      x2: (padL + 18).toFixed(1),
      y2: "11.0",
      stroke: "#f59e0b",
      "stroke-width": "2.2",
    })
  );
  svg.appendChild(
    svgEl("text", {
      x: (padL + 22).toFixed(1),
      y: "14.0",
      fill: "#fcd34d",
      "font-family": "monospace",
      "font-size": "8.8",
      text: "Curva 5 faixas",
    })
  );
  svg.appendChild(
    svgEl("line", {
      x1: (padL + 108).toFixed(1),
      y1: "11.0",
      x2: (padL + 122).toFixed(1),
      y2: "11.0",
      stroke: "#4c3575",
      "stroke-width": "1.2",
      "stroke-dasharray": "3,2",
    })
  );
  svg.appendChild(
    svgEl("text", {
      x: (padL + 126).toFixed(1),
      y: "14.0",
      fill: "#9c94bd",
      "font-family": "monospace",
      "font-size": "8.8",
      text: "Ideal y=x",
    })
  );

  return svg;
}

/** Medidor segmentado estilo cockpit (Paranoia SPRT, Divergência D_JS, Confiança SPRT) — 100% real. */
export function renderSegmentedMeter(
  value,
  maxVal = 1.0,
  { segments = 16, tone = "emerald", warnAt = 0.45, critAt = 0.75, invertTone = false } = {}
) {
  const nSeg = Math.max(4, Math.min(24, Number(segments) || 16));
  const maxN = Math.max(1e-6, Number(maxVal) || 1.0);
  const ratio = Math.max(0, Math.min(1, Number(value || 0) / maxN));
  const filled = Math.round(ratio * nSeg);

  let activeTone = tone;
  if (invertTone) {
    if (ratio < 0.45) activeTone = "crimson";
    else if (ratio < 0.75) activeTone = "amber";
    else activeTone = "emerald";
  } else if (ratio >= critAt) {
    activeTone = "crimson";
  } else if (ratio >= warnAt) {
    activeTone = "amber";
  }

  const bars = [];
  for (let i = 0; i < nSeg; i += 1) {
    const cls = i < filled ? `seg-cell on tone-${activeTone}` : "seg-cell";
    bars.push(el("span", { className: cls }));
  }
  return el(
    "div",
    { className: "seg-meter", role: "meter", "aria-valuenow": String(Number(value || 0).toFixed(3)) },
    bars
  );
}

/** Sparkline SVG compacto para a coluna direita da Aba 1 (Murphy Brier ou Ollama tok/s — Regra 9). */
export function renderSparklineSVG(
  rawPoints,
  {
    width = 260,
    height = 68,
    stroke = "#a855f7",
    fill = "rgba(168,85,247,0.16)",
    minY = null,
    maxY = null,
    unit = "",
    emptyText = "Sem amostras reais registradas.",
  } = {}
) {
  const svg = svgEl("svg", {
    className: "chart-svg sparkline-svg",
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
  });
  const pts = (rawPoints || [])
    .map((p, idx) =>
      typeof p === "number"
        ? { label: `#${idx + 1}`, y: Number(p) }
        : { label: String(p.label || `#${idx + 1}`), y: Number(p.y) }
    )
    .filter((p) => Number.isFinite(p.y));

  if (pts.length === 0) {
    svg.appendChild(
      svgEl("text", {
        x: width / 2,
        y: height / 2 + 3,
        "text-anchor": "middle",
        fill: "#696387",
        "font-family": "monospace",
        "font-size": "10",
        text: emptyText,
      })
    );
    return svg;
  }

  const padL = 6;
  const padR = 6;
  const padT = 10;
  const padB = 16;
  const ys = pts.map((p) => p.y);
  let yMin = minY !== null ? Number(minY) : Math.min(...ys);
  let yMax = maxY !== null ? Number(maxY) : Math.max(...ys);
  if (Math.abs(yMax - yMin) < 1e-6) {
    yMin = Math.max(0, yMin - 0.1);
    yMax += 0.1;
  }
  const plotW = width - padL - padR;
  const plotH = height - padT - padB;
  const xOf = (idx) => (pts.length === 1 ? padL + plotW / 2 : padL + (idx / (pts.length - 1)) * plotW);
  const yOf = (val) => padT + plotH - ((val - yMin) / (yMax - yMin)) * plotH;

  const coords = pts.map((p, idx) => [xOf(idx), yOf(p.y)]);
  const linePath = coords.map(([x, y], i) => `${i === 0 ? "M" : "L"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const areaPath =
    `${linePath} L${coords[coords.length - 1][0].toFixed(1)},${(padT + plotH).toFixed(1)} ` +
    `L${coords[0][0].toFixed(1)},${(padT + plotH).toFixed(1)} Z`;

  svg.appendChild(svgEl("path", { d: areaPath, fill }));
  svg.appendChild(
    svgEl("path", {
      d: linePath,
      fill: "none",
      stroke,
      "stroke-width": "1.8",
      "stroke-linejoin": "round",
      "stroke-linecap": "round",
    })
  );

  const last = coords[coords.length - 1];
  const lastVal = pts[pts.length - 1];
  svg.appendChild(
    svgEl(
      "circle",
      {
        cx: last[0].toFixed(1),
        cy: last[1].toFixed(1),
        r: "3",
        fill: stroke,
        stroke: "#07060d",
        "stroke-width": "1",
      },
      svgEl("title", { text: `${lastVal.label}: ${lastVal.y.toFixed(2)}${unit}` })
    )
  );

  const vMin = Math.min(...ys);
  const vMax = Math.max(...ys);
  svg.appendChild(
    svgEl("text", {
      x: padL,
      y: height - 3,
      fill: "#9b95b6",
      "font-family": "monospace",
      "font-size": "9",
      text: `min ${vMin.toFixed(2)}${unit}`,
    })
  );
  svg.appendChild(
    svgEl("text", {
      x: (width / 2).toFixed(1),
      y: height - 3,
      "text-anchor": "middle",
      fill: "#c4b5fd",
      "font-family": "monospace",
      "font-size": "9",
      text: `max ${vMax.toFixed(2)}${unit}`,
    })
  );
  svg.appendChild(
    svgEl("text", {
      x: width - padR,
      y: height - 3,
      "text-anchor": "end",
      fill: "#eae8f5",
      "font-family": "monospace",
      "font-size": "9",
      text: `últ ${lastVal.y.toFixed(2)}${unit}`,
    })
  );
  return svg;
}

/** Mini-Grafo clicável da Superfície de Ataque (4 camadas reais de `GrafoSuperficieAtaque`). */
export function renderMiniAttackGraphSVG(grafoPayload, { width = 264, height = 148, onOpenFull = null } = {}) {
  const svg = svgEl("svg", {
    className: "chart-svg mini-graph-svg",
    viewBox: `0 0 ${width} ${height}`,
    role: "img",
    "aria-label": "Mini-grafo de superfície de ataque",
  });
  if (typeof onOpenFull === "function") {
    svg.addEventListener("click", onOpenFull);
  }

  const grafo = (grafoPayload && grafoPayload.grafo) || grafoPayload || null;
  const nos = grafo && Array.isArray(grafo.nos) ? grafo.nos : [];
  const arestas = grafo && Array.isArray(grafo.arestas) ? grafo.arestas : [];

  svg.appendChild(
    svgEl("rect", {
      x: "0.5",
      y: "0.5",
      width: String(width - 1),
      height: String(height - 1),
      rx: "4",
      fill: "#07060d",
      stroke: "#281b44",
      "stroke-width": "1",
    })
  );

  if (nos.length === 0) {
    svg.appendChild(
      svgEl("text", {
        x: width / 2,
        y: height / 2 + 3,
        "text-anchor": "middle",
        fill: "#9b95b6",
        "font-family": "monospace",
        "font-size": "10",
        text: "Sem superfície mapeada neste alvo.",
      })
    );
    return svg;
  }

  const catToCol = {
    ALVO: 0,
    PORTA_EXTERNA: 0,
    SERVICO_VERSAO: 1,
    CVE_OFFLINE: 1,
    FLUXO_WEB: 2,
    LISTENER_INTERNO: 3,
    PERMISSAO_POSTURA: 3,
    POC_VALIDADA: 4,
    IMPACTO_CONFIRMADO: 4,
  };
  const sevRank = { critica: 0, alta: 1, media: 2, info: 3 };
  const sevColor = {
    critica: "#ef4444",
    alta: "#f59e0b",
    media: "#eab308",
    info: "#a855f7",
  };
  const temImpacto = nos.some((n) => n.categoria === "POC_VALIDADA" || n.categoria === "IMPACTO_CONFIRMADO");
  const colNames = temImpacto ? ["EXT", "SVC", "WEB", "INT", "IMP"] : ["EXT", "SVC", "WEB", "INT"];
  const buckets = temImpacto ? [[], [], [], [], []] : [[], [], [], []];
  for (const n of nos) {
    const col = Math.min(buckets.length - 1, catToCol[n.categoria] ?? 0);
    buckets[col].push(n);
  }
  for (const b of buckets) {
    b.sort((a, z) => {
      if (a.categoria === "ALVO" && z.categoria !== "ALVO") return -1;
      if (z.categoria === "ALVO" && a.categoria !== "ALVO") return 1;
      const ra = sevRank[String(a.severidade || "info").toLowerCase()] ?? 3;
      const rz = sevRank[String(z.severidade || "info").toLowerCase()] ?? 3;
      return ra - rz;
    });
  }

  const pos = new Map();
  const padX = 28;
  const topY = 22;
  const bottomPad = 14;
  const usableH = Math.max(40, height - topY - bottomPad);
  const stepX = (width - padX * 2) / Math.max(1, buckets.length - 1);
  const maxPerCol = 14;

  buckets.forEach((b, colIdx) => {
    const cx = padX + colIdx * stepX;
    svg.appendChild(
      svgEl("line", {
        x1: cx.toFixed(1),
        y1: String(topY - 3),
        x2: cx.toFixed(1),
        y2: String(height - bottomPad + 2),
        stroke: "rgba(92,68,148,0.22)",
        "stroke-width": "1",
        "stroke-dasharray": "2,3",
      })
    );
    svg.appendChild(
      svgEl("text", {
        x: cx.toFixed(1),
        y: "13",
        "text-anchor": "middle",
        fill: b.length > 0 ? "#d8ccf9" : "#9b95b6",
        "font-family": "monospace",
        "font-size": "8.5",
        "font-weight": "700",
        "letter-spacing": "0.05em",
        text: colNames[colIdx],
      })
    );

    const lim = Math.min(b.length, maxPerCol);
    if (lim <= 6) {
      for (let i = 0; i < lim; i += 1) {
        const cy = topY + ((i + 0.5) / lim) * usableH;
        pos.set(b[i].no_id, { x: cx, y: cy, node: b[i] });
      }
    } else {
      const rows = Math.ceil(lim / 2);
      const xOffset = 10;
      for (let i = 0; i < lim; i += 1) {
        const subCol = i % 2;
        const rowIdx = Math.floor(i / 2);
        const nx = subCol === 0 ? cx - xOffset : cx + xOffset;
        const ny = topY + ((rowIdx + 0.5) / rows) * usableH + (subCol === 1 ? 2.0 : -2.0);
        const nyClamped = Math.max(topY + 4, Math.min(height - bottomPad - 2, ny));
        pos.set(b[i].no_id, { x: nx, y: nyClamped, node: b[i] });
      }
    }

    if (b.length > lim) {
      svg.appendChild(
        svgEl("text", {
          x: cx.toFixed(1),
          y: String(height - 3),
          "text-anchor": "middle",
          fill: "#b8b1d6",
          "font-family": "monospace",
          "font-size": "8",
          text: `+${b.length - lim}`,
        })
      );
    }
  });

  for (const e of arestas) {
    const p1 = pos.get(e.origem_id);
    const p2 = pos.get(e.destino_id);
    if (!p1 || !p2) continue;
    svg.appendChild(
      svgEl("line", {
        x1: p1.x.toFixed(1),
        y1: p1.y.toFixed(1),
        x2: p2.x.toFixed(1),
        y2: p2.y.toFixed(1),
        stroke: "rgba(124,58,237,0.38)",
        "stroke-width": "1",
      })
    );
  }

  for (const { x, y, node } of pos.values()) {
    const cor = sevColor[String(node.severidade || "info").toLowerCase()] || "#a855f7";
    svg.appendChild(
      svgEl(
        "circle",
        {
          cx: x.toFixed(1),
          cy: y.toFixed(1),
          r: node.categoria === "ALVO" ? "5.2" : node.categoria === "CVE_OFFLINE" ? "4.4" : "3.6",
          fill: cor,
          stroke: "#07060d",
          "stroke-width": "1",
        },
        svgEl("title", { text: `${node.categoria} · ${node.rotulo}` })
      )
    );
  }

  return svg;
}
