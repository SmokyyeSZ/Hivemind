/**
 * Core/web_assets/api.js — Cliente HTTP/SSE Seguro + Construtores DOM Seguros (ADR-028).
 * Invariante XSS: nenhum dado dinâmico é injetado como HTML bruto; tudo usa createElement/textContent.
 */

const SVG_NS = "http://www.w3.org/2000/svg";

export const stateSession = {
  csrfToken: "",
  modoSomenteLeitura: false,
  opsAtivo: false,
  dbPath: "",
  urlBase: "",
  warmup: null,
  modelosLlm: { principal: "", planejador: "" },
};

/** Remove todos os filhos de um nó DOM com segurança. */
export function clearNode(node) {
  while (node && node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

/** Construtor DOM seguro estritamente via createElement + textContent. */
export function el(tag, attrs = null, ...children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [key, val] of Object.entries(attrs)) {
      if (val === undefined || val === null || val === false) continue;
      if (key === "className") {
        node.className = String(val);
      } else if (key === "text") {
        node.textContent = String(val);
      } else if (key === "dataset" && typeof val === "object") {
        for (const [dk, dv] of Object.entries(val)) {
          if (dv !== undefined && dv !== null) {
            node.dataset[dk] = String(dv);
          }
        }
      } else if (key.startsWith("on") && typeof val === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), val);
      } else if (key === "value") {
        node.value = String(val);
      } else if (key === "checked") {
        node.checked = Boolean(val);
      } else if (key === "disabled") {
        node.disabled = Boolean(val);
      } else if (key !== "style") {
        node.setAttribute(key, val === true ? "" : String(val));
      }
    }
  }
  const appendItem = (item) => {
    if (item === null || item === undefined || item === false) return;
    if (Array.isArray(item)) {
      for (const sub of item) appendItem(sub);
    } else if (item instanceof Node) {
      node.appendChild(item);
    } else {
      node.appendChild(document.createTextNode(String(item)));
    }
  };
  for (const ch of children) appendItem(ch);
  return node;
}

/** Construtor SVG seguro (createElementNS). */
export function svgEl(tag, attrs = null, ...children) {
  const node = document.createElementNS(SVG_NS, tag);
  if (attrs) {
    for (const [key, val] of Object.entries(attrs)) {
      if (val === undefined || val === null || val === false) continue;
      if (key === "text") {
        node.textContent = String(val);
      } else if (key === "className") {
        node.setAttribute("class", String(val));
      } else if (key.startsWith("on") && typeof val === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), val);
      } else if (key !== "style") {
        node.setAttribute(key, String(val));
      }
    }
  }
  for (const ch of children) {
    if (ch instanceof Node) node.appendChild(ch);
    else if (ch !== null && ch !== undefined && ch !== false) {
      node.appendChild(document.createTextNode(String(ch)));
    }
  }
  return node;
}

/** Wrapper fetch autenticado com injeção automática de X-Hivemind-CSRF. */
export async function apiRequest(path, { method = "GET", body = undefined, headers: extraHeaders = null } = {}) {
  const headers = { Accept: "application/json" };
  if (extraHeaders && typeof extraHeaders === "object") {
    for (const [hk, hv] of Object.entries(extraHeaders)) {
      if (hv !== undefined && hv !== null && String(hv).trim() !== "") {
        headers[String(hk)] = String(hv);
      }
    }
  }
  const upper = String(method || "GET").toUpperCase();
  if (upper !== "GET" && upper !== "HEAD") {
    headers["X-Hivemind-CSRF"] = stateSession.csrfToken || "";
    if (body !== undefined) {
      headers["Content-Type"] = "application/json; charset=utf-8";
    }
  }
  const resp = await fetch(path, {
    method: upper,
    credentials: "same-origin",
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = { ok: false, erro: `HTTP ${resp.status} ${resp.statusText}` };
  }
  if (!resp.ok) {
    const msg = (data && (data.erro || data.error)) || `HTTP ${resp.status}`;
    const err = new Error(msg);
    err.status = resp.status;
    err.payload = data;
    throw err;
  }
  return data;
}

export async function carregarSessao() {
  const data = await apiRequest("/api/session");
  stateSession.csrfToken = String(data.csrf_token || "");
  stateSession.modoSomenteLeitura = Boolean(data.modo_somente_leitura);
  stateSession.opsAtivo = Boolean(data.ops_ativo);
  stateSession.dbPath = String(data.db_path || "");
  stateSession.urlBase = String(data.url_base || "");
  stateSession.warmup = data.warmup || null;
  stateSession.modelosLlm = data.modelos_llm || { principal: "", planejador: "" };
  return data;
}

/** Conecta ao fluxo SSE `/api/stream` com reconexão controlada. */
export function conectarSSE(handlers = {}) {
  let es = null;
  let fechado = false;
  let retryMs = 1500;

  const abrir = () => {
    if (fechado) return;
    es = new EventSource("/api/stream");
    es.addEventListener("open", () => {
      retryMs = 1500;
      if (handlers.onStatus) handlers.onStatus(true);
    });
    es.addEventListener("error", () => {
      if (handlers.onStatus) handlers.onStatus(false);
      if (es) es.close();
      if (!fechado) {
        window.setTimeout(abrir, retryMs);
        retryMs = Math.min(12000, Math.round(retryMs * 1.6));
      }
    });
    for (const evName of [
      "hello",
      "heartbeat",
      "murphy_calibracao",
      "policy_updated",
      "cve_imported",
      "ml_updated",
      "obsidian_exported",
      "react_turn_start",
      "react_thought",
      "react_action",
      "react_observation",
      "react_status",
      "react_deliberation",
      "react_final",
      "telemetry_tick",
      "warmup_status",
      "ops_abort",
      "mission_state_change",
      "mission_read_diagnostic",
      "mission_strategy_ready",
      "mission_spore_update",
      "mission_consolidated",
      "mission_job_update",
      "mission_remediation_update",
    ]) {
      es.addEventListener(evName, (evt) => {
        let parsed = {};
        try {
          parsed = JSON.parse(evt.data || "{}");
        } catch {
          parsed = { raw: evt.data };
        }
        if (handlers.onEvent) handlers.onEvent(evName, parsed);
      });
    }
  };

  abrir();
  return () => {
    fechado = true;
    if (es) es.close();
  };
}

export function showToast(message, kind = "ok", ttlMs = 3600) {
  const stack = document.getElementById("toast-stack");
  if (!stack) return;
  const item = el("div", { className: `toast ${kind}`, text: message });
  stack.appendChild(item);
  window.setTimeout(() => {
    if (item.parentNode) item.parentNode.removeChild(item);
  }, ttlMs);
}

export function openConfirmModal({ title = "CONFIRMAÇÃO", message = "", confirmLabel = "Confirmar" }) {
  return new Promise((resolve) => {
    const modal = document.getElementById("confirm-modal");
    const titleEl = document.getElementById("confirm-title");
    const msgEl = document.getElementById("confirm-message");
    const okBtn = document.getElementById("confirm-ok");
    const cancelBtn = document.getElementById("confirm-cancel");
    const closeBtn = document.getElementById("confirm-close");
    if (!modal || !okBtn || !cancelBtn) {
      resolve(false);
      return;
    }
    titleEl.textContent = title;
    msgEl.textContent = message;
    okBtn.textContent = confirmLabel;
    modal.classList.remove("hidden");

    const cleanup = (answer) => {
      modal.classList.add("hidden");
      okBtn.removeEventListener("click", onOk);
      cancelBtn.removeEventListener("click", onCancel);
      closeBtn.removeEventListener("click", onCancel);
      document.removeEventListener("keydown", onKey);
      resolve(answer);
    };
    const onOk = () => cleanup(true);
    const onCancel = () => cleanup(false);
    const onKey = (e) => {
      if (e.key === "Escape") cleanup(false);
    };
    okBtn.addEventListener("click", onOk);
    cancelBtn.addEventListener("click", onCancel);
    closeBtn.addEventListener("click", onCancel);
    document.addEventListener("keydown", onKey);
    okBtn.focus();
  });
}

export async function copyText(text, okMsg = "Copiado para a área de transferência.") {
  try {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(String(text || ""));
    } else {
      const ta = el("textarea", { value: String(text || "") });
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
    }
    showToast(okMsg, "ok");
    return true;
  } catch (err) {
    showToast(`Falha ao copiar: ${err.message}`, "err");
    return false;
  }
}

export function severityBadgeClass(sev) {
  const s = String(sev || "info").trim().toLowerCase();
  if (s === "critica" || s === "critical") return "badge-crimson";
  if (s === "alta" || s === "high") return "badge-amber";
  if (s === "media" || s === "medium") return "badge-purple";
  return "badge-cyan";
}

export function riskBadgeClass(score) {
  const n = Number(score || 0);
  if (n >= 0.75) return "badge-crimson";
  if (n >= 0.45) return "badge-amber";
  if (n > 0.0) return "badge-purple";
  return "badge-emerald";
}

export function clampPct(val) {
  const n = Number(val);
  if (!Number.isFinite(n)) return 0;
  return Math.max(0, Math.min(100, n));
}
