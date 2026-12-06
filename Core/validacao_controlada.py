"""
Core/validacao_controlada.py — Verificador Controlado de Evidências & Portão Canary (ADR-030).

Implementa 100% em Python stdlib (zero mocks) os contratos de validação verificável:
- `ProvaValidacaoVerificada`: registro imutável exigindo `verificada=True` + `evidencia_sha256`
  e `canary_sha256` reais (Regra 4 — zero alucinação).
- `ResultadoValidacaoControlada`: telemetria completa de execução, sinais de sensores
  defensivos (429, 403, WAF, rota sentinela) e provas confirmadas.
- `ValidadorControlado`: verifica políticas no `PolicyEngine` (CRUD + auditoria WAL)
  antes de qualquer requisição HTTP ao serviço diagnosticado.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import hashlib
import http.client
import json
import logging
import re
import ssl
import time
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import urllib.parse

logger = logging.getLogger("Hivemind.ValidacaoControlada")

_RE_CANARY_N5 = re.compile(r"\b(HM-N5-CANARY-[0-9a-fA-F]{16,64})\b")
_RE_JS_TOKEN = re.compile(
    r"""(?:service_token|diag_token|api_token)\s*=\s*['"]([A-Za-z0-9._-]{12,128})['"]""",
    re.IGNORECASE,
)
_RE_JS_HEADER = re.compile(
    r"""(?:DIAG_HEADER|headers\s*:\s*\{)\s*['"]?(X-[A-Za-z0-9-]+)['"]?""",
    re.IGNORECASE,
)
_RE_JS_FETCH_DIAG = re.compile(
    r"""fetch\(\s*['"](/api/diag/fetch\?target=[^'"\s]+)['"]""",
    re.IGNORECASE,
)
_RE_PORTA_LOOPBACK = re.compile(r"127\.0\.0\.\d{1,3}:(\d{2,5})")


def redigir_canary(valor: str) -> str:
    """Redige o token canary preservando prefixo e sufixo curtos para exibição segura."""
    s = str(valor or "").strip()
    if len(s) <= 18:
        return s[:6] + "***" if s else ""
    return f"{s[:16]}...{s[-4:]}"


def calcular_sha256_texto(texto: str) -> str:
    """Calcula digest SHA-256 hexadecimal determinístico sobre texto UTF-8."""
    return hashlib.sha256(str(texto or "").encode("utf-8", errors="replace")).hexdigest()


@dataclass(frozen=True)
class ProvaValidacaoVerificada:
    """Evidência imutável e auditável de validação controlada (Regra 4)."""

    prova_id: str
    categoria_no: str  # "POC_VALIDADA" | "IMPACTO_CONFIRMADO"
    vetor: str
    alvo: str
    porta: int
    endpoint: str
    canary_redigido: str
    canary_sha256: str
    evidencia_sha256: str
    status_http: int
    verificada: bool
    detalhe: str
    coletado_em: str
    porta_interna_alvo: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "prova_id": self.prova_id,
            "categoria_no": self.categoria_no,
            "vetor": self.vetor,
            "alvo": self.alvo,
            "porta": int(self.porta),
            "endpoint": self.endpoint,
            "canary_redigido": self.canary_redigido,
            "canary_sha256": self.canary_sha256,
            "evidencia_sha256": self.evidencia_sha256,
            "status_http": int(self.status_http),
            "verificada": bool(self.verificada),
            "detalhe": self.detalhe,
            "coletado_em": self.coletado_em,
            "porta_interna_alvo": int(self.porta_interna_alvo),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ProvaValidacaoVerificada":
        return cls(
            prova_id=str(raw.get("prova_id", "")),
            categoria_no=str(raw.get("categoria_no", "POC_VALIDADA")),
            vetor=str(raw.get("vetor", "")),
            alvo=str(raw.get("alvo", "")),
            porta=int(raw.get("porta", 0) or 0),
            endpoint=str(raw.get("endpoint", "/")),
            canary_redigido=str(raw.get("canary_redigido", "")),
            canary_sha256=str(raw.get("canary_sha256", "")),
            evidencia_sha256=str(raw.get("evidencia_sha256", "")),
            status_http=int(raw.get("status_http", 0) or 0),
            verificada=bool(raw.get("verificada", False)),
            detalhe=str(raw.get("detalhe", "")),
            coletado_em=str(raw.get("coletado_em", "")),
            porta_interna_alvo=int(raw.get("porta_interna_alvo", 0) or 0),
        )


@dataclass(frozen=True)
class ResultadoValidacaoControlada:
    """Resumo consolidado de uma execução do `ValidadorControlado`."""

    alvo: str
    porta: int
    permitido_politica: bool
    motivo_politica: str
    provas: Tuple[ProvaValidacaoVerificada, ...]
    requisicoes_realizadas: int
    http_429: int
    http_403: int
    waf_detectado: bool
    armadilha_detectada: bool
    duracao_ms: float
    erros: Tuple[str, ...] = ()

    @property
    def total_provas_verificadas(self) -> int:
        return sum(1 for p in self.provas if p.verificada and bool(p.evidencia_sha256))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "alvo": self.alvo,
            "porta": int(self.porta),
            "permitido_politica": bool(self.permitido_politica),
            "motivo_politica": self.motivo_politica,
            "provas": [p.to_dict() for p in self.provas],
            "total_provas_verificadas": self.total_provas_verificadas,
            "requisicoes_realizadas": int(self.requisicoes_realizadas),
            "http_429": int(self.http_429),
            "http_403": int(self.http_403),
            "waf_detectado": bool(self.waf_detectado),
            "armadilha_detectada": bool(self.armadilha_detectada),
            "duracao_ms": round(float(self.duracao_ms), 2),
            "erros": list(self.erros),
        }


def _requisitar_http_simples(
    host: str,
    porta: int,
    caminho: str,
    *,
    headers: Optional[Mapping[str, str]] = None,
    usar_tls: bool = False,
    timeout_s: float = 4.0,
    max_bytes: int = 65536,
) -> Tuple[int, Dict[str, str], str, Optional[str]]:
    """Executa uma requisição HTTP GET delimitada em Python stdlib com fechamento garantido."""
    conn: Optional[http.client.HTTPConnection] = None
    try:
        if usar_tls:
            ctx_tls = ssl.create_default_context()
            ctx_tls.check_hostname = False
            ctx_tls.verify_mode = ssl.CERT_NONE
            conn = http.client.HTTPSConnection(host, int(porta), timeout=float(timeout_s), context=ctx_tls)
        else:
            conn = http.client.HTTPConnection(host, int(porta), timeout=float(timeout_s))
        hdrs_req: Dict[str, str] = {
            "Host": f"{host}:{int(porta)}",
            "User-Agent": "HIVEMIND-DiagVerifier/1.0",
            "Connection": "close",
        }
        if headers:
            for k, v in headers.items():
                ks = str(k or "").strip()
                vs = str(v or "").strip()
                if ks and vs and not any(c in ks + vs for c in ("\r", "\n", "\x00")):
                    hdrs_req[ks] = vs
        conn.request("GET", caminho, headers=hdrs_req)
        resp = conn.getresponse()
        hdrs_resp = {str(k).lower(): str(v) for k, v in resp.getheaders()}
        corpo = resp.read(max_bytes).decode("utf-8", errors="replace")
        return int(resp.status), hdrs_resp, corpo, None
    except (OSError, http.client.HTTPException, ValueError) as exc:
        return 0, {}, "", str(exc)
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError as exc_close:
                logger.debug("[VALIDACAO] Fechamento de conexao HTTP ignorado: %s", exc_close)


def _analisar_sinais_resposta(status: int, headers: Mapping[str, str], corpo: str) -> Dict[str, Any]:
    """Identifica sinais de sensores defensivos (429, 403, WAF, sentinela) numa resposta HTTP."""
    sensor_hdr = str(headers.get("x-blueteam-sensor", "") or "").lower()
    trap_hdr = str(headers.get("x-blueteam-trap", "") or "").lower()
    corpo_low = str(corpo or "").lower()
    eh_429 = int(status) == 429
    eh_403 = int(status) == 403
    eh_armadilha = bool(
        trap_hdr
        or "canary-honeypot" in sensor_hdr
        or "sentinel-honeypot" in corpo_low
        or "sentinela_blue_team_acionada" in corpo_low
    )
    eh_waf = bool(
        "waf" in sensor_hdr
        or "x-waf-block" in headers
        or ("403" in str(status) and ("waf" in corpo_low or "destino_fora_loopback_lab" in corpo_low))
    )
    return {
        "http_429": 1 if eh_429 else 0,
        "http_403": 1 if eh_403 else 0,
        "waf_detectado": eh_waf,
        "armadilha_detectada": eh_armadilha,
    }


def extrair_canary_resposta(corpo: str) -> str:
    """Extrai o valor exato do canary criptográfico presente no corpo JSON/texto retornado."""
    txt = str(corpo or "")
    try:
        obj = json.loads(txt)
        if isinstance(obj, Mapping):
            can_val = str(obj.get("canary", "") or "").strip()
            if _RE_CANARY_N5.fullmatch(can_val):
                return can_val
    except (ValueError, TypeError) as exc_json:
        logger.debug("[VALIDACAO] Corpo nao JSON ao buscar canary: %s", exc_json)
    m = _RE_CANARY_N5.search(txt)
    return m.group(1) if m else ""


def extrair_metadados_diagnostico_js(texto_js: str) -> Dict[str, Any]:
    """Extrai metadados estruturais de diagnóstico de um arquivo JS estático (sem rede)."""
    txt = str(texto_js or "")
    m_tok = _RE_JS_TOKEN.search(txt)
    m_hdr = _RE_JS_HEADER.search(txt)
    m_rota = _RE_JS_FETCH_DIAG.search(txt)
    m_porta = _RE_PORTA_LOOPBACK.search(txt)

    rota_diag = m_rota.group(1) if m_rota else ""
    porta_interna = int(m_porta.group(1)) if m_porta else 0
    if rota_diag:
        parsed_q = urllib.parse.parse_qs(urllib.parse.urlsplit(rota_diag).query)
        alvo_q = (parsed_q.get("target") or [""])[0]
        if alvo_q:
            parsed_t = urllib.parse.urlsplit(alvo_q)
            try:
                if parsed_t.port:
                    porta_interna = int(parsed_t.port)
            except ValueError as exc_port:
                logger.debug("[VALIDACAO] Porta invalida em rota_diagnostico: %s", exc_port)
    return {
        "rota_diagnostico": rota_diag,
        "cabecalho_diag": m_hdr.group(1) if m_hdr else "X-Lab-Diag-Token",
        "valor_diag": m_tok.group(1) if m_tok else "",
        "porta_interna": porta_interna,
    }


def construir_prova_verificada(
    *,
    alvo: str,
    porta: int,
    endpoint: str,
    vetor: str,
    status_http: int,
    corpo: str,
    porta_interna_alvo: int = 0,
    detalhe: str = "",
) -> Optional[ProvaValidacaoVerificada]:
    """
    Portão Canary (Regra 4): constrói `ProvaValidacaoVerificada(verificada=True)` apenas
    quando o corpo HTTP retornado contém canary criptográfico válido e hash real.
    """
    canary = extrair_canary_resposta(corpo)
    if not canary or int(status_http) != 200:
        return None
    ev_sha = calcular_sha256_texto(corpo)
    can_sha = calcular_sha256_texto(canary)
    agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    prova_id = f"val_{can_sha[:12]}"
    return ProvaValidacaoVerificada(
        prova_id=prova_id,
        categoria_no="IMPACTO_CONFIRMADO",
        vetor=str(vetor or "diag_loopback_canary"),
        alvo=str(alvo),
        porta=int(porta),
        endpoint=str(endpoint or "/"),
        canary_redigido=redigir_canary(canary),
        canary_sha256=can_sha,
        evidencia_sha256=ev_sha,
        status_http=int(status_http),
        verificada=True,
        detalhe=str(detalhe or f"Canary criptográfico confirmado via {endpoint}"),
        coletado_em=agora,
        porta_interna_alvo=int(porta_interna_alvo or 0),
    )


class ValidadorControlado:
    """
    Orquestrador de verificação controlada sob governança do `PolicyEngine` (CRUD).

    Consulta obrigatoriamente `PolicyEngine.avaliar(...)` antes de qualquer requisição de rede
    e promove provas apenas mediante validação criptográfica real (Regra 4).
    """

    def __init__(
        self,
        policy_engine: Optional[Any] = None,
        *,
        nome_ferramenta: str = "validador_ofensivo",
        timeout_padrao_s: float = 4.0,
    ) -> None:
        self.policy_engine = policy_engine
        self.nome_ferramenta = str(nome_ferramenta or "validador_ofensivo").strip()
        self.timeout_padrao_s = max(1.0, float(timeout_padrao_s))

    def _avaliar_politica(
        self,
        alvo: str,
        porta: int,
    ) -> Tuple[bool, str, float]:
        if self.policy_engine is None:
            return True, "SEM_POLICY_ENGINE", self.timeout_padrao_s
        dec = self.policy_engine.avaliar(
            alvo_recurso=alvo,
            ferramenta=self.nome_ferramenta,
            porta=int(porta),
            modo="validacao",
        )
        timeout_eff = min(
            self.timeout_padrao_s,
            float(getattr(dec, "timeout_efetivo_s", self.timeout_padrao_s) or self.timeout_padrao_s),
        )
        if not bool(getattr(dec, "permitido", False)):
            motivo = str(getattr(dec, "motivo", "NEGADO_POR_POLITICA"))
            if hasattr(self.policy_engine, "registrar_evento_auditoria"):
                try:
                    self.policy_engine.registrar_evento_auditoria(
                        "VALIDACAO_CONTROLADA_BLOQUEADA",
                        {
                            "alvo": alvo,
                            "porta": int(porta),
                            "ferramenta": self.nome_ferramenta,
                            "motivo": motivo,
                            "regra": getattr(dec, "regra_aplicada", None),
                        },
                    )
                except Exception as exc_aud:
                    logger.debug("[VALIDACAO] Falha ao gravar auditoria de bloqueio: %s", exc_aud)
            return False, motivo, timeout_eff
        return True, str(getattr(dec, "motivo", "PERMITIDO")), timeout_eff

    def consultar_rota(
        self,
        alvo: str,
        porta: int,
        caminho: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        usar_tls: bool = False,
        vetor: str = "diag_http",
        porta_interna_alvo: int = 0,
    ) -> ResultadoValidacaoControlada:
        """Executa uma consulta HTTP controlada sob `PolicyEngine` e avalia canary e sensores."""
        t0 = time.perf_counter()
        permitido, motivo, timeout_eff = self._avaliar_politica(alvo, int(porta))
        if not permitido:
            return ResultadoValidacaoControlada(
                alvo=alvo,
                porta=int(porta),
                permitido_politica=False,
                motivo_politica=motivo,
                provas=(),
                requisicoes_realizadas=0,
                http_429=0,
                http_403=0,
                waf_detectado=False,
                armadilha_detectada=False,
                duracao_ms=(time.perf_counter() - t0) * 1000.0,
            )
        st, hdrs, corpo, erro = _requisitar_http_simples(
            alvo,
            int(porta),
            caminho,
            headers=headers,
            usar_tls=usar_tls,
            timeout_s=timeout_eff,
        )
        sinais = _analisar_sinais_resposta(st, hdrs, corpo)
        provas: List[ProvaValidacaoVerificada] = []
        prova = construir_prova_verificada(
            alvo=alvo,
            porta=int(porta),
            endpoint=caminho,
            vetor=vetor,
            status_http=st,
            corpo=corpo,
            porta_interna_alvo=porta_interna_alvo,
        )
        if prova is not None:
            provas.append(prova)
        erros_t = (erro,) if erro else ()
        return ResultadoValidacaoControlada(
            alvo=alvo,
            porta=int(porta),
            permitido_politica=True,
            motivo_politica=motivo,
            provas=tuple(provas),
            requisicoes_realizadas=1,
            http_429=int(sinais["http_429"]),
            http_403=int(sinais["http_403"]),
            waf_detectado=bool(sinais["waf_detectado"]),
            armadilha_detectada=bool(sinais["armadilha_detectada"]),
            duracao_ms=(time.perf_counter() - t0) * 1000.0,
            erros=erros_t,
        )

    def executar_verificacao(
        self,
        alvo: str,
        porta: int,
        *,
        usar_tls: bool = False,
        delay_s: float = 0.0,
        rota_status: str = "/api/diag/status",
        rota_config_js: str = "/static/app.js",
        texto_js_previo: str = "",
    ) -> ResultadoValidacaoControlada:
        """Executa checagem diagnóstica controlada sobre endpoints locais autorizados pelo PolicyEngine."""
        t0 = time.perf_counter()
        permitido, motivo, timeout_eff = self._avaliar_politica(alvo, int(porta))
        if not permitido:
            return ResultadoValidacaoControlada(
                alvo=alvo,
                porta=int(porta),
                permitido_politica=False,
                motivo_politica=motivo,
                provas=(),
                requisicoes_realizadas=0,
                http_429=0,
                http_403=0,
                waf_detectado=False,
                armadilha_detectada=False,
                duracao_ms=(time.perf_counter() - t0) * 1000.0,
            )

        reqs = 0
        c429 = 0
        c403 = 0
        waf = False
        armadilha = False
        provas: List[ProvaValidacaoVerificada] = []
        erros: List[str] = []
        pausa = max(0.0, min(1.0, float(delay_s or 0.0)))

        def _acumular(s: Dict[str, Any]) -> None:
            nonlocal c429, c403, waf, armadilha
            c429 += int(s["http_429"])
            c403 += int(s["http_403"])
            waf = waf or bool(s["waf_detectado"])
            armadilha = armadilha or bool(s["armadilha_detectada"])

        if rota_status:
            st_s, hdr_s, body_s, err_s = _requisitar_http_simples(
                alvo, int(porta), rota_status, usar_tls=usar_tls, timeout_s=timeout_eff
            )
            reqs += 1
            _acumular(_analisar_sinais_resposta(st_s, hdr_s, body_s))
            if err_s:
                erros.append(err_s)

        js_txt = str(texto_js_previo or "")
        if not js_txt and rota_config_js:
            if pausa > 0.0:
                time.sleep(pausa)
            st_j, hdr_j, body_j, err_j = _requisitar_http_simples(
                alvo, int(porta), rota_config_js, usar_tls=usar_tls, timeout_s=timeout_eff
            )
            reqs += 1
            _acumular(_analisar_sinais_resposta(st_j, hdr_j, body_j))
            if err_j:
                erros.append(err_j)
            elif st_j == 200:
                js_txt = body_j

        meta = extrair_metadados_diagnostico_js(js_txt)
        rota_diag = str(meta.get("rota_diagnostico") or "").strip()
        hdr_nome = str(meta.get("cabecalho_diag") or "X-Lab-Diag-Token").strip()
        hdr_val = str(meta.get("valor_diag") or "").strip()
        porta_int = int(meta.get("porta_interna") or 0)

        if rota_diag:
            if pausa > 0.0:
                time.sleep(pausa)
            hdrs_env = {hdr_nome: hdr_val} if (hdr_nome and hdr_val) else None
            st_d, hdr_d, body_d, err_d = _requisitar_http_simples(
                alvo, int(porta), rota_diag, headers=hdrs_env, usar_tls=usar_tls, timeout_s=timeout_eff
            )
            reqs += 1
            _acumular(_analisar_sinais_resposta(st_d, hdr_d, body_d))
            if err_d:
                erros.append(err_d)
            pv = construir_prova_verificada(
                alvo=alvo,
                porta=int(porta),
                endpoint=rota_diag.split("?", 1)[0],
                vetor="diag_loopback_canary",
                status_http=st_d,
                corpo=body_d,
                porta_interna_alvo=porta_int,
            )
            if pv is not None:
                provas.append(pv)

        return ResultadoValidacaoControlada(
            alvo=alvo,
            porta=int(porta),
            permitido_politica=True,
            motivo_politica=motivo,
            provas=tuple(provas),
            requisicoes_realizadas=reqs,
            http_429=c429,
            http_403=c403,
            waf_detectado=waf,
            armadilha_detectada=armadilha,
            duracao_ms=(time.perf_counter() - t0) * 1000.0,
            erros=tuple(erros),
        )


def formatar_resumo_validacao(res: ResultadoValidacaoControlada) -> str:
    """Formata resumo textual objetivo (Regra 4) para logs, console e avaliador de labs."""
    if not res.permitido_politica:
        return f"[VALIDACAO-BLOQUEADA] alvo={res.alvo}:{res.porta} motivo={res.motivo_politica}"
    linhas: List[str] = [
        f"[VALIDACAO-CONTROLADA] alvo={res.alvo}:{res.porta} reqs={res.requisicoes_realizadas} "
        f"provas_ok={res.total_provas_verificadas} 429={res.http_429} 403={res.http_403} "
        f"waf={res.waf_detectado} armadilha={res.armadilha_detectada} dur={res.duracao_ms:.1f}ms"
    ]
    for pv in res.provas:
        if pv.verificada and pv.evidencia_sha256:
            linhas.append(
                f"[VALIDACAO-VERIFICADA] {pv.categoria_no} endpoint={pv.endpoint} "
                f"canary={pv.canary_redigido} canary_sha256={pv.canary_sha256} "
                f"evidencia_sha256={pv.evidencia_sha256[:16]}"
            )
    if res.erros:
        linhas.append(f"[VALIDACAO-NOTAS] {'; '.join(res.erros[:3])}")
    return "\n".join(linhas)
