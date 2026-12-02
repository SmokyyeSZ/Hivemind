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

/** Dispersão de Calibração Murphy: P(detecção) prevista (X) vs Detecção Real (Y). */
export function renderCalibrationScatterSVG(experiencias, { width = 360, height = 170 } = {}) {
  const padL = 36;
  const padR = 16;
  const padT = 14;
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

  // Moldura + diagonal y = x (calibração perfeita)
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
  svg.appendChild(
    svgEl("line", {
      x1: xOf(0),
      y1: yOf(0),
      x2: xOf(1),
      y2: yOf(1),
      stroke: "#4c3575",
      "stroke-width": "1",
      "stroke-dasharray": "4,4",
    })
  );

  for (const t of [0, 0.5, 1]) {
    svg.appendChild(
      svgEl("text", {
        x: xOf(t).toFixed(1),
        y: height - 6,
        "text-anchor": "middle",
        fill: "#7c759a",
        "font-family": "monospace",
        "font-size": "9.5",
        text: t.toFixed(1),
      })
    );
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

  experiencias.forEach((exp, idx) => {
    const p = Number(exp.prob_prevista || 0);
    const y = Number(exp.deteccao_real || 0);
    // Pequeno deslocamento determinístico vertical quando y=0/1 para evitar empilhamento invisível
    const jitter = ((idx % 5) - 2) * 2.2;
    const cx = xOf(p);
    const cy = Math.max(padT + 4, Math.min(padT + plotH - 4, yOf(y) + jitter));
    const cor = y >= 0.5 ? "#ef4444" : "#10b981";
    svg.appendChild(
      svgEl(
        "circle",
        {
          cx: cx.toFixed(1),
          cy: cy.toFixed(1),
          r: "3.4",
          fill: cor,
          "fill-opacity": "0.82",
          stroke: "#07060d",
          "stroke-width": "0.8",
        },
        svgEl("title", {
          text: `#${exp.id} ${exp.ferramenta} (${exp.perfil_opsec}) · P(prev)=${p.toFixed(3)} · Real=${y.toFixed(1)} · Brier=${Number(exp.brier_ep || 0).toFixed(3)}`,
        })
      )
    );
  });

  return svg;
}
