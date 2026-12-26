"""
Core/validacao_controlada.py — Motor Declarativo de Verificação HTTP/API (`ProbeRunner`),
Síntese via Ollama Local & Portão Canary (ADR-030 + ADR-032 / Regra 5).

Implementa 100% em Python stdlib (zero mocks) os contratos de validação verificável:
- `ProvaValidacaoVerificada`: registro imutável exigindo `verificada=True` + `evidencia_sha256`
  e amostra redigida (Regra 4 — zero alucinação, zero segredo cru).
- `EspecificacaoSondaDeclarativa` & `validar_esquema_sonda_declarativa`: contrato JSON estrito
  orientado a dados (Regra 5 — zero lógica de verificação específica hardcoded no núcleo).
- `SessaoHTTPVerificacao` & `ProbeRunner`: executor HTTP/sessão (`GET`/`POST`/`PUT`/`HEAD`,
  cookies/Bearer, `body_json`), calibrador anti-Soft-404 e comparador diferencial (*Response Diff*).
- `SintetizadorSondasOllama`: sintetizador opcional que consulta o Ollama local, valida o
  esquema JSON antes de executar e persiste apenas receitas que confirmem evidência real.
- `ValidadorControlado`: orquestrador governado pelo `PolicyEngine` (CRUD + auditoria WAL)
  preservando 100% de retrocompatibilidade com o Lab Nível 5.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import difflib
import hashlib
import http.client
from http.cookies import SimpleCookie
import json
import logging
import math
import os
from pathlib import Path
import re
import secrets
import socket
import ssl
import threading
import time
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple
import unicodedata
import urllib.parse

try:
    from Core.analise_web_superficie import BaselineSoft404, calibrar_baseline_soft404
    from Core.deadline_context import DeadlineContext
    from Core.llm_gateway import LLMGateway
    from Core.opsec_redactor import OPSEC_REDACTOR_CANONICO, OPSEC_REDACTOR_WEB
    from Core.policy_engine import (
        MOTIVO_ERRO_AVALIACAO_POLITICA,
        MOTIVO_POLICY_ENGINE_AUSENTE,
    )
except ImportError:
    from analise_web_superficie import BaselineSoft404, calibrar_baseline_soft404  # type: ignore
    from deadline_context import DeadlineContext  # type: ignore
    from llm_gateway import LLMGateway  # type: ignore
    from opsec_redactor import OPSEC_REDACTOR_CANONICO, OPSEC_REDACTOR_WEB  # type: ignore
    from policy_engine import (  # type: ignore
        MOTIVO_ERRO_AVALIACAO_POLITICA,
        MOTIVO_POLICY_ENGINE_AUSENTE,
    )

logger = logging.getLogger("Hivemind.ValidacaoControlada")

DIRETORIO_SONDAS_PADRAO: Path = Path(__file__).resolve().parent / "sondas_declarativas"
METODOS_HTTP_PERMITIDOS: Tuple[str, ...] = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD")
CATEGORIAS_EVIDENCIA_PERMITIDAS: Tuple[str, ...] = ("POC_VALIDADA", "IMPACTO_CONFIRMADO")
MODOS_DIFF_PERMITIDOS: Tuple[str, ...] = ("DIFERENTE", "IGUAL", "STATUS_DIFERENTE")
FONTES_EXTRACAO_PERMITIDAS: Tuple[str, ...] = ("json", "header", "cookie", "regex")

ENV_TIMEOUT_SINTETIZADOR_S: str = "HIVEMIND_SINTETIZADOR_TIMEOUT_S"
TIMEOUT_SINTETIZADOR_PADRAO_S: float = 90.0
TIMEOUT_SINTETIZADOR_PROFUNDO_S: float = 120.0
TIMEOUT_SINTETIZADOR_MIN_S: float = 1.0
TIMEOUT_SINTETIZADOR_EXPLICITO_MIN_S: float = 0.2
TIMEOUT_SINTETIZADOR_MAX_S: float = 600.0


def resolver_timeout_sintetizador_s(
    timeout_explicito: Optional[Any] = None,
    *,
    timeout_instancia: Optional[Any] = None,
    modo_profundo: bool = False,
    env_valor: Optional[str] = None,
) -> Tuple[float, str]:
    """
    Resolve de forma segura o timeout efetivo (em segundos) do `SintetizadorSondasOllama`
    (ADR-046), priorizando:
      1) `timeout_explicito` informado na chamada;
      2) `timeout_instancia` configurado no construtor;
      3) variável de ambiente `HIVEMIND_SINTETIZADOR_TIMEOUT_S`;
      4) padrão resiliente para inferência local em CPU (`90.0s`, ou `120.0s` em `modo_profundo`).

    Rejeita valores booleanos, não-numéricos, `<= 0` ou não-finitos (`NaN`/`Inf`) fazendo
    fallback seguro e limitando valores positivos extremos ao teto `[MIN, MAX]`.
    Retorna `(timeout_efetivo_s, origem_timeout)`.
    """

    def _parse_positivo_finito(bruto: Any) -> Optional[float]:
        if bruto is None or isinstance(bruto, bool):
            return None
        if isinstance(bruto, str):
            s = bruto.strip()
            if not s:
                return None
            try:
                v = float(s)
            except ValueError:
                return None
        elif isinstance(bruto, (int, float)):
            v = float(bruto)
        else:
            return None
        if not math.isfinite(v) or v <= 0.0:
            return None
        return v

    val_exp = _parse_positivo_finito(timeout_explicito)
    if val_exp is not None:
        clamped = max(TIMEOUT_SINTETIZADOR_EXPLICITO_MIN_S, min(TIMEOUT_SINTETIZADOR_MAX_S, val_exp))
        origem = "explicito" if clamped == val_exp else "explicito_ajustado"
        return round(clamped, 3), origem

    val_inst = _parse_positivo_finito(timeout_instancia)
    if val_inst is not None:
        clamped = max(TIMEOUT_SINTETIZADOR_EXPLICITO_MIN_S, min(TIMEOUT_SINTETIZADOR_MAX_S, val_inst))
        origem = "instancia" if clamped == val_inst else "instancia_ajustado"
        return round(clamped, 3), origem

    bruto_env = env_valor if env_valor is not None else os.environ.get(ENV_TIMEOUT_SINTETIZADOR_S, "")
    if bruto_env is not None and str(bruto_env).strip():
        val_env = _parse_positivo_finito(str(bruto_env))
        if val_env is not None:
            clamped = max(TIMEOUT_SINTETIZADOR_MIN_S, min(TIMEOUT_SINTETIZADOR_MAX_S, val_env))
            origem = "env" if clamped == val_env else "env_ajustado"
            return round(clamped, 3), origem
        logger.debug(
            "[SINTESE-SONDAS] Ignorando %s inválido (%r); aplicando timeout padrão seguro.",
            ENV_TIMEOUT_SINTETIZADOR_S,
            bruto_env,
        )

    if modo_profundo:
        return TIMEOUT_SINTETIZADOR_PROFUNDO_S, "padrao_profundo"
    return TIMEOUT_SINTETIZADOR_PADRAO_S, "padrao"

_RE_ID_SONDA = re.compile(r"^[a-zA-Z0-9._:-]{3,64}$")
_RE_NOME_VAR_SESSAO = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]{0,39}$")
_RE_INTERP_VAR = re.compile(r"\{\{([a-zA-Z_][a-zA-Z0-9_]{0,39})\}\}")
_RE_CHAVES_DUPLAS_QUALQUER = re.compile(r"\{\{([^}]*)\}\}")
_PALAVRAS_VAR_SENSIVEL: Tuple[str, ...] = (
    "token", "auth", "jwt", "cookie", "secret", "pass", "pwd", "key", "session", "sid", "cred",
    "csrf", "email", "umail",
)
_VARIAVEIS_EFEMERAS_INTERNAS: Tuple[str, ...] = (
    "rand_hex", "rand_user", "rand_email", "rand_pass", "alt_id",
)
_HEADERS_SENSIVEIS_REDACAO: Tuple[str, ...] = (
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "x-access-token", "x-csrf-token", "x-session-token",
)
_RE_JWT_REDACAO = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_RE_BEARER_REDACAO = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}")
_RE_SEGREDO_KV_REDACAO = re.compile(
    r"(?i)(\"?(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|auth[_-]?token|jwt|private[_-]?key)\"?\s*[:=]\s*\"?)([^\"',\s}\]]{4,})(\"?)?"
)
_RE_EMAIL_REDACAO = re.compile(r"\b([A-Za-z0-9._%+-]{2})[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_RE_COOKIE_INLINE_REDACAO = re.compile(r"(?i)((?:set-)?cookie\"?\s*[:=]\s*\"?)([^\"'\r\n}]{3,})")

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
    """Redige o token canary preservando prefixo e sufixo curtos via `OpsecRedactor` canônico."""
    return OPSEC_REDACTOR_WEB.redigir_canary(valor)


def redigir_amostra_evidencia(texto: str, limite: int = 84) -> str:
    """
    Aplica redação OPSEC (Regra 4) via `OpsecRedactor` canônico sobre amostras de corpo/cabeçalhos:
    mascara JWTs, Bearer tokens, cookies, credenciais/segredos e endereços de e-mail.
    """
    return OPSEC_REDACTOR_WEB.redigir_texto(
        texto,
        limite=limite,
        colapsar_espacos=True,
        mascarar_email=True,
        mascarar_cookie_inline=True,
    )


def redigir_texto_com_segredos(texto: str, segredos: Iterable[str] = ()) -> str:
    """Remove valores secretos efêmeros conhecidos da sessão (`[REDIGIDO_OPSEC]`) via `OpsecRedactor`."""
    return OPSEC_REDACTOR_CANONICO.redigir_segredos_literais(texto, segredos)


def redigir_estrutura_com_segredos(
    obj: Any,
    segredos: Iterable[str] = (),
    *,
    limite_str: int = 1200,
) -> Any:
    """Aplica redação OPSEC estrutural + limpeza literal de segredos de sessão via `OpsecRedactor`."""
    itens = tuple(
        sorted(
            {str(seg).strip() for seg in (segredos or ()) if seg and len(str(seg).strip()) >= 4},
            key=len,
            reverse=True,
        )
    )
    if isinstance(obj, str):
        limpo = OPSEC_REDACTOR_CANONICO.redigir_segredos_literais(obj, itens)
        return redigir_amostra_evidencia(limpo, limite=limite_str)
    if isinstance(obj, Mapping):
        out_m: Dict[str, Any] = {}
        for k, v in obj.items():
            out_m[str(k)] = redigir_estrutura_com_segredos(v, itens, limite_str=limite_str)
        return redigir_estrutura_opsec(out_m, limite_str=limite_str)
    if isinstance(obj, (list, tuple)):
        return [redigir_estrutura_com_segredos(item, itens, limite_str=limite_str) for item in obj]
    if isinstance(obj, (int, float, bool)) or obj is None:
        return obj
    return redigir_amostra_evidencia(OPSEC_REDACTOR_CANONICO.redigir_segredos_literais(str(obj), itens), limite=limite_str)


def redigir_estrutura_opsec(obj: Any, *, limite_str: int = 1200) -> Any:
    """Aplica redação OPSEC recursiva (Regra 4) via `OpsecRedactor` canônico."""
    return OPSEC_REDACTOR_WEB.redigir_estrutura(
        obj,
        limite_str=limite_str,
        mascarar_email=True,
        mascarar_cookie_inline=True,
        colapsar_espacos=True,
        tratar_headers_dict=True,
    )


def redigir_cabecalhos_opsec(headers: Mapping[str, str]) -> Tuple[Tuple[str, str], ...]:
    """Redige valores de cabeçalhos sensíveis via `OpsecRedactor` canônico (Regra 4)."""
    return OPSEC_REDACTOR_WEB.redigir_cabecalhos(headers)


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
    metodo_http: str = "GET"
    headers_redigidos: Tuple[Tuple[str, str], ...] = ()
    etapas_executadas: Tuple[str, ...] = ()
    usar_tls: bool = False

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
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
            "metodo_http": str(self.metodo_http or "GET").upper(),
            "usar_tls": bool(self.usar_tls),
        }
        if self.headers_redigidos:
            out["headers_redigidos"] = [[str(k), str(v)] for k, v in self.headers_redigidos]
        if self.etapas_executadas:
            out["etapas_executadas"] = [str(e) for e in self.etapas_executadas]
        return out

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "ProvaValidacaoVerificada":
        hdrs_raw = raw.get("headers_redigidos", ())
        hdrs_t: List[Tuple[str, str]] = []
        if isinstance(hdrs_raw, Mapping):
            hdrs_t = [(str(k), str(v)) for k, v in hdrs_raw.items()]
        elif isinstance(hdrs_raw, (list, tuple)):
            for par in hdrs_raw:
                if isinstance(par, (list, tuple)) and len(par) >= 2:
                    hdrs_t.append((str(par[0]), str(par[1])))
        etapas_raw = raw.get("etapas_executadas", ())
        etapas_t = tuple(str(e) for e in (etapas_raw or ())) if isinstance(etapas_raw, (list, tuple)) else ()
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
            metodo_http=str(raw.get("metodo_http", "GET") or "GET").upper(),
            headers_redigidos=tuple(hdrs_t),
            etapas_executadas=etapas_t,
            usar_tls=bool(raw.get("usar_tls", False)),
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
    sondas_executadas: int = 0
    sondas_aprovadas: Tuple[str, ...] = ()
    esquemas_invalidos: int = 0
    sondas_sintetizadas_salvas: Tuple[str, ...] = ()
    tentativas_autocorrecao_schema: int = 0
    sondas_sintetizadas_geradas: int = 0
    sondas_sintetizadas_aprovadas: Tuple[str, ...] = ()
    sintetizador_indisponivel: bool = False
    modelo_sintetizador: str = ""
    trace_sintetizador: Optional[Dict[str, Any]] = None
    respostas_http_validas: int = 0
    incompativel_http: bool = False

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
            "sondas_executadas": int(self.sondas_executadas),
            "sondas_aprovadas": list(self.sondas_aprovadas),
            "esquemas_invalidos": int(self.esquemas_invalidos),
            "sondas_sintetizadas_salvas": list(self.sondas_sintetizadas_salvas),
            "tentativas_autocorrecao_schema": int(self.tentativas_autocorrecao_schema),
            "sondas_sintetizadas_geradas": int(self.sondas_sintetizadas_geradas),
            "sondas_sintetizadas_aprovadas": list(self.sondas_sintetizadas_aprovadas),
            "sintetizador_indisponivel": bool(self.sintetizador_indisponivel),
            "modelo_sintetizador": str(self.modelo_sintetizador or ""),
            "respostas_http_validas": int(self.respostas_http_validas),
            "incompativel_http": bool(self.incompativel_http),
            **(
                {"trace_sintetizador": dict(self.trace_sintetizador)}
                if isinstance(self.trace_sintetizador, Mapping)
                else {}
            ),
        }


@dataclass(frozen=True)
class RegraExtracaoVariavel:
    """Regra declarativa de captura de variável de sessão a partir de resposta HTTP."""

    nome: str
    fonte: str  # "json" | "header" | "cookie" | "regex"
    expressao: str
    obrigatoria: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "nome": self.nome,
            "fonte": self.fonte,
            "expressao": self.expressao,
            "obrigatoria": bool(self.obrigatoria),
        }


@dataclass(frozen=True)
class EtapaSondaDeclarativa:
    """Etapa individual de uma sonda declarativa multi-step com estado compartilhado."""

    nome: str
    metodo: str
    path_template: str
    headers: Tuple[Tuple[str, str], ...] = ()
    body_json: Optional[Dict[str, Any]] = None
    status_esperado: Tuple[int, ...] = ()
    content_type_esperado: str = ""
    regex_corpo: str = ""
    headers_esperados_presentes: Tuple[str, ...] = ()
    headers_esperados_ausentes: Tuple[str, ...] = ()
    cookie_sem_flags: Tuple[str, ...] = ()
    exigir_diferenca_soft404: bool = True
    comparar_com_path: str = ""
    diff_esperado: str = "DIFERENTE"
    extrair_variaveis: Tuple[RegraExtracaoVariavel, ...] = ()
    gerar_prova: bool = False
    body_form: Optional[Dict[str, str]] = None
    body_raw: Optional[str] = None
    manter_cookies: bool = True
    comparar_com_etapa: str = ""
    criterio_diferencial: Optional[Dict[str, Any]] = None
    continuar_ao_falhar: bool = False
    opcional: bool = False

    def to_dict(self) -> Dict[str, Any]:
        criterios: Dict[str, Any] = {
            "exigir_diferenca_soft404": bool(self.exigir_diferenca_soft404),
        }
        if self.status_esperado:
            criterios["status_esperado"] = [int(s) for s in self.status_esperado]
        if self.content_type_esperado:
            criterios["content_type_esperado"] = self.content_type_esperado
        if self.regex_corpo:
            criterios["regex_corpo"] = self.regex_corpo
        if self.headers_esperados_presentes:
            criterios["headers_esperados_presentes"] = list(self.headers_esperados_presentes)
        if self.headers_esperados_ausentes:
            criterios["headers_esperados_ausentes"] = list(self.headers_esperados_ausentes)
        if self.cookie_sem_flags:
            criterios["cookie_sem_flags"] = list(self.cookie_sem_flags)
        if self.comparar_com_path:
            criterios["comparar_com_path"] = self.comparar_com_path
            criterios["diff_esperado"] = self.diff_esperado
        if self.comparar_com_etapa:
            criterios["comparar_com_etapa"] = self.comparar_com_etapa
            criterios["diff_esperado"] = self.diff_esperado
        if self.criterio_diferencial is not None:
            criterios["criterio_diferencial"] = dict(self.criterio_diferencial)
        out: Dict[str, Any] = {
            "nome": self.nome,
            "metodo": self.metodo,
            "path_template": self.path_template,
            "headers": {k: v for k, v in self.headers},
            "criterios": criterios,
            "gerar_prova": bool(self.gerar_prova),
        }
        if self.body_json is not None:
            out["body_json"] = dict(self.body_json)
        if self.body_form is not None:
            out["body_form"] = dict(self.body_form)
        if self.body_raw is not None:
            out["body_raw"] = self.body_raw
        if not self.manter_cookies:
            out["manter_cookies"] = False
        if self.continuar_ao_falhar:
            out["continuar_ao_falhar"] = True
        if self.opcional:
            out["opcional"] = True
        if self.extrair_variaveis:
            out["extrair_variaveis"] = [r.to_dict() for r in self.extrair_variaveis]
        return out


@dataclass(frozen=True)
class EspecificacaoSondaDeclarativa:
    """Contrato JSON declarativo de verificação HTTP/API simples ou multi-step (Regra 5)."""

    id: str
    descricao: str
    metodo: str
    path_template: str
    headers: Tuple[Tuple[str, str], ...] = ()
    body_json: Optional[Dict[str, Any]] = None
    status_esperado: Tuple[int, ...] = ()
    content_type_esperado: str = ""
    regex_corpo: str = ""
    headers_esperados_presentes: Tuple[str, ...] = ()
    headers_esperados_ausentes: Tuple[str, ...] = ()
    cookie_sem_flags: Tuple[str, ...] = ()
    exigir_diferenca_soft404: bool = True
    comparar_com_path: str = ""
    diff_esperado: str = "DIFERENTE"
    categoria_evidencia: str = "POC_VALIDADA"
    vetor: str = ""
    origem: str = "catalogo_base"
    ativo: bool = True
    extrair_variaveis: Tuple[RegraExtracaoVariavel, ...] = ()
    etapas: Tuple[EtapaSondaDeclarativa, ...] = ()
    body_form: Optional[Dict[str, str]] = None
    body_raw: Optional[str] = None
    manter_cookies: bool = True
    comparar_com_etapa: str = ""
    criterio_diferencial: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "descricao": self.descricao,
            "categoria_evidencia": self.categoria_evidencia,
            "vetor": self.vetor or self.id,
            "origem": self.origem,
            "ativo": bool(self.ativo),
        }
        if not self.manter_cookies:
            out["manter_cookies"] = False
        if self.etapas:
            out["etapas"] = [et.to_dict() for et in self.etapas]
            return out
        criterios: Dict[str, Any] = {
            "exigir_diferenca_soft404": bool(self.exigir_diferenca_soft404),
        }
        if self.status_esperado:
            criterios["status_esperado"] = [int(s) for s in self.status_esperado]
        if self.content_type_esperado:
            criterios["content_type_esperado"] = self.content_type_esperado
        if self.regex_corpo:
            criterios["regex_corpo"] = self.regex_corpo
        if self.headers_esperados_presentes:
            criterios["headers_esperados_presentes"] = list(self.headers_esperados_presentes)
        if self.headers_esperados_ausentes:
            criterios["headers_esperados_ausentes"] = list(self.headers_esperados_ausentes)
        if self.cookie_sem_flags:
            criterios["cookie_sem_flags"] = list(self.cookie_sem_flags)
        if self.comparar_com_path:
            criterios["comparar_com_path"] = self.comparar_com_path
            criterios["diff_esperado"] = self.diff_esperado
        if self.criterio_diferencial is not None:
            criterios["criterio_diferencial"] = dict(self.criterio_diferencial)
        out["metodo"] = self.metodo
        out["path_template"] = self.path_template
        out["headers"] = {k: v for k, v in self.headers}
        out["criterios"] = criterios
        if self.body_json is not None:
            out["body_json"] = dict(self.body_json)
        if self.body_form is not None:
            out["body_form"] = dict(self.body_form)
        if self.body_raw is not None:
            out["body_raw"] = self.body_raw
        if self.extrair_variaveis:
            out["extrair_variaveis"] = [r.to_dict() for r in self.extrair_variaveis]
        return out


def _validar_caminho_sonda(caminho: str, nome_campo: str) -> Optional[str]:
    s = str(caminho or "").strip()
    if not s:
        return f"{nome_campo} obrigatorio"
    if len(s) > 256:
        return f"{nome_campo} excede 256 caracteres"
    if not (s.startswith("/") or s.startswith("{")):
        return f"{nome_campo} deve iniciar com '/' ou placeholder '{{...}}'"
    if any(ch in s for ch in ("\r", "\n", "\x00", " ", "\t")):
        return f"{nome_campo} contem caracteres proibidos"
    if ".." in s or "://" in s:
        return f"{nome_campo} contem travessia '..' ou esquema externo"
    for m_var in _RE_CHAVES_DUPLAS_QUALQUER.finditer(s):
        v_nm = m_var.group(1).strip()
        if not _RE_NOME_VAR_SESSAO.fullmatch(v_nm):
            return f"{nome_campo} contem variavel de sessao invalida: '{{{{{v_nm}}}}}'"
    return None


def _validar_regras_extracao(
    raw_regras: Any,
    erros: List[str],
    prefixo: str = "",
) -> Tuple[RegraExtracaoVariavel, ...]:
    if raw_regras in (None, (), []):
        return ()
    itens_raw: List[Tuple[str, Any]] = []
    if isinstance(raw_regras, Mapping):
        for k_m, v_m in list(raw_regras.items())[:8]:
            itens_raw.append((str(k_m or "").strip(), v_m))
        if len(raw_regras) > 8:
            erros.append(f"{prefixo}extrair_variaveis excede o limite de 8 regras")
    elif isinstance(raw_regras, (list, tuple)):
        if len(raw_regras) > 8:
            erros.append(f"{prefixo}extrair_variaveis excede o limite de 8 regras")
        for it in raw_regras[:8]:
            itens_raw.append(("", it))
    else:
        erros.append(f"{prefixo}extrair_variaveis deve ser lista ou mapeamento")
        return ()

    regras_ok: List[RegraExtracaoVariavel] = []
    for idx_r, (nome_map, item) in enumerate(itens_raw):
        if isinstance(item, str) and nome_map:
            nome_v = nome_map
            expr_bruta = item.strip()
            fonte_v = "json"
            obrig_v = False
        elif isinstance(item, Mapping):
            nome_v = str(item.get("nome", "") or nome_map).strip()
            fonte_v = str(item.get("fonte", "") or "").strip().lower()
            expr_bruta = str(item.get("expressao", "") or "").strip()
            obrig_v = bool(item.get("obrigatoria", False))
        else:
            erros.append(f"{prefixo}extrair_variaveis[{idx_r}] deve ser objeto JSON")
            continue

        if ":" in expr_bruta:
            pref_f, resto_f = expr_bruta.split(":", 1)
            pref_low = pref_f.strip().lower()
            if pref_low in FONTES_EXTRACAO_PERMITIDAS and (not fonte_v or fonte_v == pref_low):
                fonte_v = pref_low
                expr_bruta = resto_f.strip()
        if not fonte_v:
            fonte_v = "json"

        if not _RE_NOME_VAR_SESSAO.fullmatch(nome_v):
            erros.append(f"{prefixo}extrair_variaveis[{idx_r}].nome invalido: {nome_v!r}")
            continue
        if fonte_v not in FONTES_EXTRACAO_PERMITIDAS:
            erros.append(
                f"{prefixo}extrair_variaveis[{idx_r}].fonte invalida: {fonte_v!r} "
                f"(permitidas: {', '.join(FONTES_EXTRACAO_PERMITIDAS)})"
            )
            continue
        if not expr_bruta or len(expr_bruta) > 240:
            erros.append(f"{prefixo}extrair_variaveis[{idx_r}].expressao obrigatoria (1..240 chars)")
            continue
        if fonte_v == "regex":
            try:
                re.compile(expr_bruta)
            except re.error as exc_re:
                erros.append(f"{prefixo}extrair_variaveis[{idx_r}].expressao regex invalida: {exc_re}")
                continue
        regras_ok.append(
            RegraExtracaoVariavel(
                nome=nome_v,
                fonte=fonte_v,
                expressao=expr_bruta,
                obrigatoria=obrig_v,
            )
        )
    return tuple(regras_ok)


def _validar_bloco_http_e_criterios(
    raw: Mapping[str, Any],
    erros: List[str],
    *,
    prefixo: str = "",
    exigir_asserto_concreto: bool = True,
    manter_cookies_padrao: bool = True,
) -> Dict[str, Any]:
    metodo = str(raw.get("metodo", "GET") or "GET").strip().upper()
    if metodo not in METODOS_HTTP_PERMITIDOS:
        erros.append(
            f"{prefixo}metodo nao permitido: {metodo!r} (permitidos: {', '.join(METODOS_HTTP_PERMITIDOS)})"
        )

    path_tpl = str(raw.get("path_template", "") or "").strip()
    err_path = _validar_caminho_sonda(path_tpl, f"{prefixo}path_template")
    if err_path:
        erros.append(err_path)

    headers_raw = raw.get("headers", {})
    headers_norm: List[Tuple[str, str]] = []
    if headers_raw is not None:
        if not isinstance(headers_raw, Mapping):
            erros.append(f"{prefixo}headers deve ser um objeto chave-valor")
        elif len(headers_raw) > 12:
            erros.append(f"{prefixo}headers excede o limite de 12 cabecalhos")
        else:
            for hk, hv in headers_raw.items():
                ks = str(hk or "").strip()
                vs = str(hv or "").strip()
                if not ks or any(c in ks + vs for c in ("\r", "\n", "\x00")):
                    erros.append(f"{prefixo}header invalido: {ks!r}")
                    continue
                headers_norm.append((ks[:64], vs[:256]))

    body_raw = raw.get("body_json", None)
    body_norm: Optional[Dict[str, Any]] = None
    if body_raw is not None:
        if not isinstance(body_raw, Mapping):
            erros.append(f"{prefixo}body_json deve ser objeto JSON ou null")
        else:
            try:
                ser = json.dumps(dict(body_raw), ensure_ascii=False)
                if len(ser.encode("utf-8")) > 4096:
                    erros.append(f"{prefixo}body_json excede 4096 bytes")
                else:
                    body_norm = dict(body_raw)
            except (TypeError, ValueError) as exc_b:
                erros.append(f"{prefixo}body_json nao serializavel: {exc_b}")

    body_form_raw = raw.get("body_form", None)
    body_form_norm: Optional[Dict[str, str]] = None
    if body_form_raw is not None:
        if not isinstance(body_form_raw, Mapping):
            erros.append(f"{prefixo}body_form deve ser objeto chave-valor")
        else:
            bf_tmp: Dict[str, str] = {}
            for fk, fv in list(body_form_raw.items())[:24]:
                fks = str(fk or "").strip()
                if not fks or any(c in fks for c in ("\r", "\n", "\x00")):
                    erros.append(f"{prefixo}body_form chave invalida: {fks!r}")
                    continue
                if isinstance(fv, (dict, list)):
                    erros.append(f"{prefixo}body_form[{fks}] deve ser escalar")
                    continue
                fvs = "" if fv is None else str(fv)
                if "\x00" in fvs:
                    erros.append(f"{prefixo}body_form[{fks}] contem byte nulo")
                    continue
                bf_tmp[fks[:80]] = fvs[:512]
            if len(urllib.parse.urlencode(bf_tmp).encode("utf-8")) > 4096:
                erros.append(f"{prefixo}body_form excede 4096 bytes")
            else:
                body_form_norm = bf_tmp

    body_raw_in = raw.get("body_raw", None)
    body_raw_norm: Optional[str] = None
    if body_raw_in is not None:
        if not isinstance(body_raw_in, str):
            erros.append(f"{prefixo}body_raw deve ser string")
        elif "\x00" in body_raw_in or len(body_raw_in.encode("utf-8")) > 4096:
            erros.append(f"{prefixo}body_raw invalido ou excede 4096 bytes")
        else:
            body_raw_norm = body_raw_in

    n_bodies = sum(1 for x in (body_raw, body_form_raw, body_raw_in) if x is not None)
    if n_bodies > 1:
        erros.append(f"{prefixo}use apenas um dentre body_json, body_form ou body_raw")

    manter_ck = bool(raw.get("manter_cookies", manter_cookies_padrao))
    continuar_falhar = bool(raw.get("continuar_ao_falhar", False))
    opcional_et = bool(raw.get("opcional", False))

    crit_raw = raw.get("criterios")
    if not isinstance(crit_raw, Mapping):
        if exigir_asserto_concreto:
            erros.append(f"{prefixo}criterios obrigatorio como objeto JSON")
        crit_raw = {}

    status_list: List[int] = []
    st_raw = crit_raw.get("status_esperado", ())
    if isinstance(st_raw, int) and not isinstance(st_raw, bool):
        st_raw = [st_raw]
    if isinstance(st_raw, (list, tuple)):
        for st_it in st_raw:
            if isinstance(st_it, bool) or not isinstance(st_it, int) or not (100 <= st_it <= 599):
                erros.append(f"{prefixo}status_esperado invalido: {st_it!r}")
            else:
                status_list.append(int(st_it))
    elif st_raw not in (None, (), []):
        erros.append(f"{prefixo}status_esperado deve ser lista de inteiros HTTP (100..599)")

    ct_esp = str(crit_raw.get("content_type_esperado", "") or "").strip()[:80]
    regex_corpo = str(crit_raw.get("regex_corpo", "") or "").strip()
    if regex_corpo:
        if len(regex_corpo) > 240:
            erros.append(f"{prefixo}regex_corpo excede 240 caracteres")
        else:
            try:
                re.compile(regex_corpo)
            except re.error as exc_re:
                erros.append(f"{prefixo}regex_corpo invalida: {exc_re}")

    def _norm_str_list(val: Any, campo: str) -> Tuple[str, ...]:
        if val in (None, (), []):
            return ()
        if not isinstance(val, (list, tuple)):
            erros.append(f"{prefixo}{campo} deve ser lista de strings")
            return ()
        out_l: List[str] = []
        for it in val[:10]:
            s_it = str(it or "").strip().lower()
            if s_it:
                out_l.append(s_it[:64])
        return tuple(out_l)

    hdrs_pres = _norm_str_list(crit_raw.get("headers_esperados_presentes"), "headers_esperados_presentes")
    hdrs_aus = _norm_str_list(crit_raw.get("headers_esperados_ausentes"), "headers_esperados_ausentes")
    cookies_sem = _norm_str_list(crit_raw.get("cookie_sem_flags"), "cookie_sem_flags")

    exigir_s404 = bool(crit_raw.get("exigir_diferenca_soft404", True))
    comp_path = str(crit_raw.get("comparar_com_path", "") or "").strip()
    if comp_path:
        err_cp = _validar_caminho_sonda(comp_path, f"{prefixo}comparar_com_path")
        if err_cp:
            erros.append(err_cp)

    comp_etapa = str(crit_raw.get("comparar_com_etapa", "") or "").strip()[:48]
    if comp_etapa and any(c in comp_etapa for c in ("\r", "\n", "\x00", " ")):
        erros.append(f"{prefixo}comparar_com_etapa invalido: {comp_etapa!r}")

    crit_diff_raw = crit_raw.get("criterio_diferencial")
    crit_diff_norm: Optional[Dict[str, Any]] = None
    if crit_diff_raw is not None:
        if not isinstance(crit_diff_raw, Mapping):
            erros.append(f"{prefixo}criterio_diferencial deve ser objeto JSON")
        else:
            cd_tmp: Dict[str, Any] = {}
            if "status_igual" in crit_diff_raw:
                st_eq_in = crit_diff_raw.get("status_igual")
                if isinstance(st_eq_in, int) and not isinstance(st_eq_in, bool):
                    st_eq_in = [st_eq_in]
                if not isinstance(st_eq_in, (list, tuple)):
                    erros.append(f"{prefixo}criterio_diferencial.status_igual deve ser lista")
                else:
                    cd_tmp["status_igual"] = [
                        int(s) for s in st_eq_in if not isinstance(s, bool) and isinstance(s, int) and 100 <= s <= 599
                    ]
            for flag_b in ("status_diferente", "sha_corpo_diferente", "chaves_diferentes"):
                if flag_b in crit_diff_raw:
                    cd_tmp[flag_b] = bool(crit_diff_raw.get(flag_b))
            for lst_k in ("chaves_presentes", "chaves_ausentes"):
                if lst_k in crit_diff_raw:
                    v_lk = crit_diff_raw.get(lst_k)
                    if not isinstance(v_lk, (list, tuple)):
                        erros.append(f"{prefixo}criterio_diferencial.{lst_k} deve ser lista")
                    else:
                        cd_tmp[lst_k] = [str(x).strip()[:64] for x in v_lk[:12] if str(x).strip()]
            if "similaridade_maxima" in crit_diff_raw:
                try:
                    sm_v = float(crit_diff_raw.get("similaridade_maxima", 1.0))
                    if not (0.0 <= sm_v <= 1.0):
                        raise ValueError("fora [0,1]")
                    cd_tmp["similaridade_maxima"] = sm_v
                except (TypeError, ValueError):
                    erros.append(f"{prefixo}criterio_diferencial.similaridade_maxima invalido")
            crit_diff_norm = cd_tmp

    diff_esp = str(crit_raw.get("diff_esperado", "DIFERENTE") or "DIFERENTE").strip().upper()
    if diff_esp not in MODOS_DIFF_PERMITIDOS:
        erros.append(f"{prefixo}diff_esperado invalido: {diff_esp!r}")

    tem_asserto_concreto = bool(
        ct_esp or regex_corpo or hdrs_pres or hdrs_aus or cookies_sem or comp_path or comp_etapa or crit_diff_norm
    )
    if exigir_asserto_concreto and not tem_asserto_concreto:
        erros.append(
            f"{prefixo}criterios exige ao menos um criterio verificavel alem de status_esperado "
            "(content_type_esperado, regex_corpo, headers_esperados_*, cookie_sem_flags, comparar_com_path ou comparar_com_etapa)"
        )

    regras_ext = _validar_regras_extracao(raw.get("extrair_variaveis"), erros, prefixo=prefixo)

    return {
        "metodo": metodo,
        "path_template": path_tpl,
        "headers": tuple(headers_norm),
        "body_json": body_norm,
        "body_form": body_form_norm,
        "body_raw": body_raw_norm,
        "manter_cookies": manter_ck,
        "continuar_ao_falhar": continuar_falhar,
        "opcional": opcional_et,
        "status_esperado": tuple(status_list),
        "content_type_esperado": ct_esp,
        "regex_corpo": regex_corpo,
        "headers_esperados_presentes": hdrs_pres,
        "headers_esperados_ausentes": hdrs_aus,
        "cookie_sem_flags": cookies_sem,
        "exigir_diferenca_soft404": exigir_s404,
        "comparar_com_path": comp_path,
        "comparar_com_etapa": comp_etapa,
        "criterio_diferencial": crit_diff_norm,
        "diff_esperado": diff_esp,
        "extrair_variaveis": regras_ext,
        "tem_asserto_concreto": tem_asserto_concreto,
    }


def validar_esquema_sonda_declarativa(
    raw: Any,
) -> Tuple[Optional[EspecificacaoSondaDeclarativa], Tuple[str, ...]]:
    """
    Valida estritamente um contrato JSON de sonda declarativa (simples ou multi-step `etapas`)
    antes de qualquer execução de rede ou persistência (Regra 5). Retorna `(spec, ())` ou `(None, erros)`.
    """
    erros: List[str] = []
    if not isinstance(raw, Mapping):
        return None, ("especificacao deve ser um objeto JSON",)

    s_id = str(raw.get("id", "") or "").strip()
    if not _RE_ID_SONDA.fullmatch(s_id):
        erros.append("id invalido (esperado ^[a-zA-Z0-9._:-]{3,64}$)")

    desc = str(raw.get("descricao", "") or "").strip()
    if not desc or len(desc) > 240:
        erros.append("descricao obrigatoria (1..240 chars)")

    cat_ev = str(raw.get("categoria_evidencia", "POC_VALIDADA") or "POC_VALIDADA").strip().upper()
    if cat_ev not in CATEGORIAS_EVIDENCIA_PERMITIDAS:
        erros.append(f"categoria_evidencia invalida: {cat_ev!r}")

    vetor = str(raw.get("vetor", s_id) or s_id).strip()[:64]
    origem = str(raw.get("origem", "catalogo_base") or "catalogo_base").strip()[:40]
    ativo = bool(raw.get("ativo", True))
    manter_ck_spec = bool(raw.get("manter_cookies", True))

    etapas_raw = raw.get("etapas")
    if etapas_raw is not None:
        if not isinstance(etapas_raw, list) or not (1 <= len(etapas_raw) <= 6):
            erros.append("etapas deve ser uma lista com 1 a 6 etapas")
            return None, tuple(erros)
        etapas_norm: List[EtapaSondaDeclarativa] = []
        nomes_anteriores: set[str] = set()
        algum_asserto_prova = False
        alguma_marcada_prova = any(
            isinstance(et, Mapping) and bool(et.get("gerar_prova", False))
            for et in etapas_raw
        )
        for idx_et, et_raw in enumerate(etapas_raw):
            pref = f"etapas[{idx_et}]."
            if not isinstance(et_raw, Mapping):
                erros.append(f"etapas[{idx_et}] deve ser um objeto JSON")
                continue
            eh_prova_et = bool(et_raw.get("gerar_prova", False)) or (
                not alguma_marcada_prova and idx_et == len(etapas_raw) - 1
            )
            bloco = _validar_bloco_http_e_criterios(
                et_raw,
                erros,
                prefixo=pref,
                exigir_asserto_concreto=eh_prova_et,
                manter_cookies_padrao=manter_ck_spec,
            )
            if eh_prova_et and bloco["tem_asserto_concreto"]:
                algum_asserto_prova = True
            nome_et = str(et_raw.get("nome", f"etapa_{idx_et + 1}") or f"etapa_{idx_et + 1}").strip()[:48]
            comp_et = str(bloco.get("comparar_com_etapa") or "").strip()
            if comp_et and comp_et not in nomes_anteriores:
                erros.append(f"{pref}comparar_com_etapa referencia etapa anterior inexistente: {comp_et!r}")
            nomes_anteriores.add(nome_et)
            etapas_norm.append(
                EtapaSondaDeclarativa(
                    nome=nome_et,
                    metodo=bloco["metodo"],
                    path_template=bloco["path_template"],
                    headers=bloco["headers"],
                    body_json=bloco["body_json"],
                    status_esperado=bloco["status_esperado"],
                    content_type_esperado=bloco["content_type_esperado"],
                    regex_corpo=bloco["regex_corpo"],
                    headers_esperados_presentes=bloco["headers_esperados_presentes"],
                    headers_esperados_ausentes=bloco["headers_esperados_ausentes"],
                    cookie_sem_flags=bloco["cookie_sem_flags"],
                    exigir_diferenca_soft404=bloco["exigir_diferenca_soft404"],
                    comparar_com_path=bloco["comparar_com_path"],
                    diff_esperado=bloco["diff_esperado"],
                    extrair_variaveis=bloco["extrair_variaveis"],
                    gerar_prova=eh_prova_et,
                    body_form=bloco["body_form"],
                    body_raw=bloco["body_raw"],
                    manter_cookies=bool(bloco["manter_cookies"]),
                    comparar_com_etapa=comp_et,
                    criterio_diferencial=bloco["criterio_diferencial"],
                    continuar_ao_falhar=bool(bloco["continuar_ao_falhar"]),
                    opcional=bool(bloco["opcional"]),
                )
            )
        if not algum_asserto_prova:
            erros.append("etapas exige ao menos uma etapa final/gerar_prova com criterio verificavel concreto")
        if erros:
            return None, tuple(erros)
        et_ref = next((e for e in reversed(etapas_norm) if e.gerar_prova), etapas_norm[-1])
        return (
            EspecificacaoSondaDeclarativa(
                id=s_id,
                descricao=desc,
                metodo=et_ref.metodo,
                path_template=et_ref.path_template,
                headers=et_ref.headers,
                body_json=et_ref.body_json,
                status_esperado=et_ref.status_esperado,
                content_type_esperado=et_ref.content_type_esperado,
                regex_corpo=et_ref.regex_corpo,
                headers_esperados_presentes=et_ref.headers_esperados_presentes,
                headers_esperados_ausentes=et_ref.headers_esperados_ausentes,
                cookie_sem_flags=et_ref.cookie_sem_flags,
                exigir_diferenca_soft404=any(e.exigir_diferenca_soft404 for e in etapas_norm),
                comparar_com_path=et_ref.comparar_com_path,
                diff_esperado=et_ref.diff_esperado,
                categoria_evidencia=cat_ev,
                vetor=vetor,
                origem=origem,
                ativo=ativo,
                extrair_variaveis=(),
                etapas=tuple(etapas_norm),
                body_form=et_ref.body_form,
                body_raw=et_ref.body_raw,
                manter_cookies=manter_ck_spec,
                comparar_com_etapa=et_ref.comparar_com_etapa,
                criterio_diferencial=et_ref.criterio_diferencial,
            ),
            (),
        )

    bloco_s = _validar_bloco_http_e_criterios(
        raw,
        erros,
        prefixo="",
        exigir_asserto_concreto=True,
        manter_cookies_padrao=manter_ck_spec,
    )
    if bloco_s.get("comparar_com_etapa"):
        erros.append("comparar_com_etapa exige sonda multi-step com etapas")
    if erros:
        return None, tuple(erros)

    return (
        EspecificacaoSondaDeclarativa(
            id=s_id,
            descricao=desc,
            metodo=bloco_s["metodo"],
            path_template=bloco_s["path_template"],
            headers=bloco_s["headers"],
            body_json=bloco_s["body_json"],
            status_esperado=bloco_s["status_esperado"],
            content_type_esperado=bloco_s["content_type_esperado"],
            regex_corpo=bloco_s["regex_corpo"],
            headers_esperados_presentes=bloco_s["headers_esperados_presentes"],
            headers_esperados_ausentes=bloco_s["headers_esperados_ausentes"],
            cookie_sem_flags=bloco_s["cookie_sem_flags"],
            exigir_diferenca_soft404=bloco_s["exigir_diferenca_soft404"],
            comparar_com_path=bloco_s["comparar_com_path"],
            diff_esperado=bloco_s["diff_esperado"],
            categoria_evidencia=cat_ev,
            vetor=vetor,
            origem=origem,
            ativo=ativo,
            extrair_variaveis=bloco_s["extrair_variaveis"],
            etapas=(),
            body_form=bloco_s["body_form"],
            body_raw=bloco_s["body_raw"],
            manter_cookies=bool(bloco_s["manter_cookies"]),
            comparar_com_etapa="",
            criterio_diferencial=bloco_s["criterio_diferencial"],
        ),
        (),
    )


def calcular_assinatura_canonica_sonda(spec: EspecificacaoSondaDeclarativa) -> str:
    """Calcula assinatura SHA-256 canônica funcional da sonda para deduplicação independente de `id`."""
    if spec.etapas:
        nucleo: Any = {
            "tipo": "multi_step",
            "etapas": [
                {
                    "metodo": e.metodo.upper(),
                    "path_template": e.path_template.strip(),
                    "status_esperado": sorted(int(s) for s in e.status_esperado),
                    "content_type_esperado": e.content_type_esperado.lower(),
                    "regex_corpo": e.regex_corpo,
                    "headers_pres": sorted(e.headers_esperados_presentes),
                    "headers_aus": sorted(e.headers_esperados_ausentes),
                    "cookie_sem_flags": sorted(e.cookie_sem_flags),
                    "comparar_com_path": e.comparar_com_path.strip(),
                    "comparar_com_etapa": getattr(e, "comparar_com_etapa", "") or "",
                    "diff_esperado": e.diff_esperado.upper(),
                    "body_form": sorted(getattr(e, "body_form", None).items()) if getattr(e, "body_form", None) else None,
                    "body_raw": getattr(e, "body_raw", None),
                    "manter_cookies": bool(getattr(e, "manter_cookies", True)),
                    "extrair": [
                        (r.nome, r.fonte, r.expressao)
                        for r in e.extrair_variaveis
                    ],
                }
                for e in spec.etapas
            ],
        }
    else:
        nucleo = {
            "tipo": "single_step",
            "metodo": spec.metodo.upper(),
            "path_template": spec.path_template.strip(),
            "status_esperado": sorted(int(s) for s in spec.status_esperado),
            "content_type_esperado": spec.content_type_esperado.lower(),
            "regex_corpo": spec.regex_corpo,
            "headers_pres": sorted(spec.headers_esperados_presentes),
            "headers_aus": sorted(spec.headers_esperados_ausentes),
            "cookie_sem_flags": sorted(spec.cookie_sem_flags),
            "comparar_com_path": spec.comparar_com_path.strip(),
            "diff_esperado": spec.diff_esperado.upper(),
            "body_form": sorted(getattr(spec, "body_form", None).items()) if getattr(spec, "body_form", None) else None,
            "body_raw": getattr(spec, "body_raw", None),
            "manter_cookies": bool(getattr(spec, "manter_cookies", True)),
            "extrair": [(r.nome, r.fonte, r.expressao) for r in spec.extrair_variaveis],
        }
    canon = json.dumps(nucleo, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


_RE_EXT_ROTA_ESTRUTURAL = re.compile(r"\.[a-zA-Z0-9]{2,6}$")


@dataclass(frozen=True)
class AssinaturaEstruturalSonda:
    """Assinatura estrutural agnóstica de alvo para curiosidade na Nythral (ADR-037 / Regra 5)."""

    metodo: str
    eh_multistep: bool
    usa_response_diff: bool
    usa_extracao_var: bool
    tipo_criterio: str
    classe_rota: str
    usa_autenticacao: bool = False

    @property
    def chave(self) -> str:
        base = (
            f"{self.metodo}|ms={1 if self.eh_multistep else 0}"
            f"|diff={1 if self.usa_response_diff else 0}"
            f"|ext={1 if self.usa_extracao_var else 0}"
            f"|crit={self.tipo_criterio}|rota={self.classe_rota}"
        )
        return f"{base}|auth=1" if self.usa_autenticacao else base

    def como_tupla(self) -> Tuple[str, bool, bool, bool, str, str, bool]:
        return (
            self.metodo,
            self.eh_multistep,
            self.usa_response_diff,
            self.usa_extracao_var,
            self.tipo_criterio,
            self.classe_rota,
            self.usa_autenticacao,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "chave": self.chave,
            "metodo": self.metodo,
            "eh_multistep": self.eh_multistep,
            "usa_response_diff": self.usa_response_diff,
            "usa_extracao_var": self.usa_extracao_var,
            "tipo_criterio": self.tipo_criterio,
            "classe_rota": self.classe_rota,
            "usa_autenticacao": self.usa_autenticacao,
        }


def _classificar_rota_estrutural(path_template: str) -> str:
    """Classifica estruturalmente o formato de um path sem depender de nomes de alvo (Regra 5)."""
    p = str(path_template or "").strip()
    if "{{" in p and "}}" in p:
        return "var_interpolada"
    if "{" in p and "}" in p:
        return "template_placeholder"
    if "?" in p:
        return "query_param"
    sem_q = p.split("?", 1)[0]
    segmentos = [s for s in sem_q.split("/") if s]
    if segmentos and _RE_EXT_ROTA_ESTRUTURAL.search(segmentos[-1]):
        return "extensao_arquivo"
    if len(segmentos) >= 3:
        return "recurso_aninhado"
    return "colecao_ou_raiz"


def _bloco_usa_autenticacao(bloco: Any) -> bool:
    for hk, _ in (getattr(bloco, "headers", ()) or ()):
        if str(hk or "").strip().lower() in ("authorization", "cookie", "x-csrf-token", "x-xsrf-token"):
            return True
    if getattr(bloco, "body_form", None) is not None:
        return True
    for r in (getattr(bloco, "extrair_variaveis", ()) or ()):
        if getattr(r, "fonte", "") == "cookie":
            return True
        if any(t in str(getattr(r, "nome", "") or "").lower() for t in ("token", "session", "auth", "jwt", "csrf", "cookie", "sid", "own_")):
            return True
    p_tpl = str(getattr(bloco, "path_template", "") or "")
    if any(ph in p_tpl for ph in ("{login_endpoint}", "{register_endpoint}", "{auth_check_endpoint}", "{idor_base}", "{{session_token}}", "{{csrf")):
        return True
    b_js = getattr(bloco, "body_json", None)
    if isinstance(b_js, Mapping):
        txt_b = json.dumps(b_js, ensure_ascii=False)
        if any(v in txt_b for v in ("{{rand_pass}}", "{{rand_email}}", "{{csrf", "{{session_token}}")):
            return True
    return False


def extrair_assinatura_estrutural_sonda(
    spec: EspecificacaoSondaDeclarativa,
) -> AssinaturaEstruturalSonda:
    """Extrai assinatura estrutural agnóstica de alvo de uma `EspecificacaoSondaDeclarativa`."""
    if spec.etapas:
        etapas_prova = [e for e in spec.etapas if e.gerar_prova]
        et_foco: Any = etapas_prova[-1] if etapas_prova else spec.etapas[-1]
        eh_ms = len(spec.etapas) > 1
        usa_diff = any(
            bool(
                e.comparar_com_path
                or getattr(e, "comparar_com_etapa", "")
                or getattr(e, "criterio_diferencial", None)
            )
            for e in spec.etapas
        )
        usa_ext = any(bool(e.extrair_variaveis) for e in spec.etapas)
        tem_cookie = any(bool(e.cookie_sem_flags) for e in spec.etapas)
        tem_hdr = any(bool(e.headers_esperados_presentes or e.headers_esperados_ausentes) for e in spec.etapas)
        usa_auth = any(_bloco_usa_autenticacao(e) for e in spec.etapas)
    else:
        et_foco = spec
        eh_ms = False
        usa_diff = bool(
            spec.comparar_com_path
            or getattr(spec, "comparar_com_etapa", "")
            or getattr(spec, "criterio_diferencial", None)
        )
        usa_ext = bool(spec.extrair_variaveis)
        tem_cookie = bool(spec.cookie_sem_flags)
        tem_hdr = bool(spec.headers_esperados_presentes or spec.headers_esperados_ausentes)
        usa_auth = _bloco_usa_autenticacao(spec)

    metodo = str(getattr(et_foco, "metodo", "GET") or "GET").strip().upper()
    ct = str(getattr(et_foco, "content_type_esperado", "") or "").strip().lower()
    rx = str(getattr(et_foco, "regex_corpo", "") or "").strip()
    path_foco = str(getattr(et_foco, "path_template", "") or "").strip()

    if tem_cookie:
        tipo_crit = "cookie_flags"
    elif usa_diff:
        tipo_crit = "response_diff"
    elif tem_hdr:
        tipo_crit = "headers"
    elif "json" in ct and rx:
        tipo_crit = "json_regex"
    elif "json" in ct:
        tipo_crit = "json"
    elif rx:
        tipo_crit = "regex_corpo"
    elif ct:
        tipo_crit = "content_type"
    else:
        tipo_crit = "status_only"

    return AssinaturaEstruturalSonda(
        metodo=metodo,
        eh_multistep=eh_ms,
        usa_response_diff=usa_diff,
        usa_extracao_var=usa_ext,
        tipo_criterio=tipo_crit,
        classe_rota=_classificar_rota_estrutural(path_foco),
        usa_autenticacao=usa_auth,
    )


def inferir_assinatura_sonda_bruta(raw_obj: Any) -> Optional[AssinaturaEstruturalSonda]:
    """
    Infere de forma segura uma `AssinaturaEstruturalSonda` a partir de uma candidata bruta
    rejeitada na validação de esquema (ADR-040 Etapa 4), desde que a sonda seja identificável
    (`id`, `path_template` ou `etapas` presentes). Retorna `None` para payloads não identificáveis.
    """
    if isinstance(raw_obj, EspecificacaoSondaDeclarativa):
        return extrair_assinatura_estrutural_sonda(raw_obj)
    if not isinstance(raw_obj, Mapping):
        return None

    sonda_id = str(raw_obj.get("id") or "").strip()
    path_top = str(raw_obj.get("path_template") or "").strip()
    etapas_raw = raw_obj.get("etapas")
    etapas_m: List[Mapping[str, Any]] = (
        [e for e in etapas_raw if isinstance(e, Mapping)]
        if isinstance(etapas_raw, list)
        else []
    )
    if not sonda_id and not path_top and not etapas_m:
        return None

    if etapas_m:
        eh_ms = len(etapas_m) > 1
        et_foco: Mapping[str, Any] = next(
            (e for e in reversed(etapas_m) if bool(e.get("gerar_prova", False))),
            etapas_m[-1],
        )
        blocos: List[Mapping[str, Any]] = etapas_m
    else:
        eh_ms = False
        et_foco = raw_obj
        blocos = [raw_obj]

    def _crit_bloco(b: Mapping[str, Any]) -> Mapping[str, Any]:
        c = b.get("criterios")
        return c if isinstance(c, Mapping) else {}

    def _bloco_raw_auth(b: Mapping[str, Any]) -> bool:
        hdrs = b.get("headers")
        if isinstance(hdrs, Mapping):
            for hk in hdrs.keys():
                if str(hk or "").strip().lower() in ("authorization", "cookie", "x-csrf-token", "x-xsrf-token"):
                    return True
        if b.get("body_form") is not None:
            return True
        ext_r = b.get("extrair_variaveis")
        if isinstance(ext_r, list):
            for item_e in ext_r:
                if isinstance(item_e, Mapping):
                    fonte_e = str(item_e.get("fonte") or "").strip().lower()
                    nome_e = str(item_e.get("nome") or "").strip().lower()
                    exp_e = str(item_e.get("expressao") or "").strip().lower()
                    if fonte_e == "cookie" or exp_e.startswith("cookie:"):
                        return True
                    if any(t in nome_e for t in ("token", "session", "auth", "jwt", "csrf", "cookie", "sid", "own_")):
                        return True
        elif isinstance(ext_r, Mapping):
            for k_e, v_e in ext_r.items():
                if str(v_e or "").strip().lower().startswith("cookie:"):
                    return True
                if any(t in str(k_e or "").lower() for t in ("token", "session", "auth", "jwt", "csrf", "cookie", "sid", "own_")):
                    return True
        p_b = str(b.get("path_template") or "")
        if any(
            ph in p_b
            for ph in ("{login_endpoint}", "{register_endpoint}", "{auth_check_endpoint}", "{idor_base}", "{{session_token}}", "{{csrf")
        ):
            return True
        b_js = b.get("body_json")
        if isinstance(b_js, Mapping):
            try:
                txt_b = json.dumps(b_js, ensure_ascii=False)
            except (TypeError, ValueError):
                txt_b = str(b_js)
            if any(v in txt_b for v in ("{{rand_pass}}", "{{rand_email}}", "{{csrf", "{{session_token}}")):
                return True
        return False

    usa_diff = False
    usa_ext = False
    tem_cookie = False
    tem_hdr = False
    usa_auth = False
    for b in blocos:
        cb = _crit_bloco(b)
        if (
            bool(cb.get("comparar_com_path"))
            or bool(cb.get("comparar_com_etapa"))
            or bool(cb.get("criterio_diferencial"))
            or bool(b.get("comparar_com_path"))
            or bool(b.get("comparar_com_etapa"))
        ):
            usa_diff = True
        ext_b = b.get("extrair_variaveis")
        if (isinstance(ext_b, (list, Mapping)) and len(ext_b) > 0):
            usa_ext = True
        ck_b = cb.get("cookie_sem_flags")
        if isinstance(ck_b, list) and len(ck_b) > 0:
            tem_cookie = True
        hp_b = cb.get("headers_esperados_presentes")
        ha_b = cb.get("headers_esperados_ausentes")
        if (isinstance(hp_b, list) and len(hp_b) > 0) or (isinstance(ha_b, list) and len(ha_b) > 0):
            tem_hdr = True
        if _bloco_raw_auth(b):
            usa_auth = True

    metodo_raw = str(et_foco.get("metodo") or raw_obj.get("metodo") or "GET").strip().upper()
    metodo = metodo_raw if metodo_raw in METODOS_HTTP_PERMITIDOS else "GET"
    crit_f = _crit_bloco(et_foco)
    ct = str(crit_f.get("content_type_esperado") or "").strip().lower()
    rx = str(crit_f.get("regex_corpo") or "").strip()
    path_foco = str(et_foco.get("path_template") or path_top or "").strip()

    if tem_cookie:
        tipo_crit = "cookie_flags"
    elif usa_diff:
        tipo_crit = "response_diff"
    elif tem_hdr:
        tipo_crit = "headers"
    elif "json" in ct and rx:
        tipo_crit = "json_regex"
    elif "json" in ct:
        tipo_crit = "json"
    elif rx:
        tipo_crit = "regex_corpo"
    elif ct:
        tipo_crit = "content_type"
    else:
        tipo_crit = "status_only"

    return AssinaturaEstruturalSonda(
        metodo=metodo,
        eh_multistep=eh_ms,
        usa_response_diff=usa_diff,
        usa_extracao_var=usa_ext,
        tipo_criterio=tipo_crit,
        classe_rota=_classificar_rota_estrutural(path_foco),
        usa_autenticacao=usa_auth,
    )


def _propagar_erro_esquema_nythral(
    nythral_ml: Optional[Any],
    assinatura: Optional[AssinaturaEstruturalSonda],
) -> bool:
    """Propaga falha identificável de esquema à Nythral (`erro_esquema=True`) quando acoplada."""
    if nythral_ml is None or assinatura is None:
        return False
    reg_fn = getattr(nythral_ml, "registrar_resultado_sonda_padrao", None)
    if not callable(reg_fn):
        return False
    sig_arg = assinatura.como_tupla() if hasattr(assinatura, "como_tupla") else assinatura
    reg_fn(sig_arg, erro_esquema=True)
    return True


def _normalizar_memoria_negativa(
    entradas: Sequence[str],
    *,
    limite: int = 6,
) -> Tuple[str, ...]:
    """Sanitiza (Regra 4 OPSEC), deduplica e limita entradas compactas de memória negativa."""
    teto = max(1, min(12, int(limite or 6)))
    out: List[str] = []
    vistos: set[str] = set()
    for item in entradas or ():
        s_red = redigir_amostra_evidencia(str(item or "").strip(), limite=72)
        if not s_red:
            continue
        chave = s_red.lower()
        if chave in vistos:
            continue
        vistos.add(chave)
        out.append(s_red)
        if len(out) >= teto:
            break
    return tuple(out)


def extrair_memoria_negativa_probes(
    resultado_probes: Sequence[Mapping[str, Any]],
    *,
    limite: int = 6,
) -> Tuple[str, ...]:
    """
    Extrai até `limite` (padrão 6) tuplas compactas de falhas limpas do `ProbeRunner`/ADR-035
    (ex.: `'GET /api/x:404'`, `'POST /rest/y:403'`) com redação OPSEC da Regra 4.
    """
    itens: List[str] = []
    for p in resultado_probes or ():
        if not isinstance(p, Mapping):
            continue
        if bool(p.get("confirmada", False)) or bool(p.get("etapa_ok", False)):
            continue
        met = str(p.get("metodo") or "GET").strip().upper()
        path_raw = str(p.get("path") or "").strip()
        if not path_raw:
            continue
        path_red = redigir_amostra_evidencia(path_raw, limite=54)
        st = int(p.get("status_http", 0) or 0)
        motivo = str(p.get("motivo") or "falha").strip()[:24]
        if st == 200 and motivo and motivo != "falha":
            suf = f"200({motivo})"
        elif st > 0:
            suf = str(st)
        else:
            suf = motivo
        itens.append(f"{met} {path_red}:{suf}")
    return _normalizar_memoria_negativa(itens, limite=limite)


def avaliar_conselho_sondas_declarativas(
    specs: Sequence[EspecificacaoSondaDeclarativa],
    alvo: str,
    *,
    nythral_ml: Optional[Any] = None,
    murphy_ml: Optional[Any] = None,
    delay_base_s: float = 0.0,
    paranoia_atual: float = 0.0,
    postura_missao: str = "RED",
    lambda_opsec: float = 0.35,
) -> List[Dict[str, Any]]:
    """
    Gate Conselho (Nythral + Murphy) pré-`ProbeRunner` (ADR-037 / Regra 5):
    - Extrai assinatura estrutural agnóstica de alvo de cada candidata;
    - Consulta a Murphy (`MotorMLOpsecMurphy`) para estimar `P_det`, modular `delay_s`
      ou reter candidatas ruidosas sob `FURTIVO`/`FANTASMA`;
    - Pontua cada candidata na Nythral (`R_beta + B_nov - lambda_opsec * P_det`);
    - Ordena por `score_cand` decrescente.
    """
    pausa_base = max(0.0, min(1.0, float(delay_base_s or 0.0)))
    avaliadas: List[Dict[str, Any]] = []

    construir_ctx_opsec = None
    if murphy_ml is not None:
        try:
            from Core.ml_murphy_opsec import construir_contexto_opsec as _c_opsec
            construir_ctx_opsec = _c_opsec
        except ImportError:
            try:
                from ml_murphy_opsec import construir_contexto_opsec as _c_opsec  # type: ignore
                construir_ctx_opsec = _c_opsec
            except ImportError:
                construir_ctx_opsec = None

    for sp in specs:
        sig = extrair_assinatura_estrutural_sonda(sp)
        n_reqs_est = (len(sp.etapas) if sp.etapas else 1) + (1 if sig.usa_response_diff else 0)
        eh_mutacao = sig.metodo in ("POST", "PUT", "DELETE", "PATCH")
        eh_ruidosa = bool(eh_mutacao or n_reqs_est >= 3 or (sig.eh_multistep and sig.usa_response_diff))

        prob_det = 0.0
        perfil_opsec = "NORMAL"
        delay_eff = pausa_base
        retida = False
        decisao_murphy = "PERMITIDA"

        if murphy_ml is not None and hasattr(murphy_ml, "modular_comando_pre_execucao"):
            args_m: List[str] = ["--sonda", sp.id, "--metodo", sig.metodo]
            if sig.eh_multistep:
                args_m.append("--multistep")
            if sig.usa_response_diff:
                args_m.append("--diff")
            ctx_m = None
            if construir_ctx_opsec is not None:
                est_m = (
                    murphy_ml._obter_estado_sessao_alvo(alvo)
                    if hasattr(murphy_ml, "_obter_estado_sessao_alvo")
                    else {}
                )
                perf_nome_ant = (
                    murphy_ml.obter_perfil_atual_alvo(alvo)
                    if hasattr(murphy_ml, "obter_perfil_atual_alvo")
                    else "NORMAL"
                )
                perf_niv = {"NORMAL": 0, "CAUTELOSO": 1, "FURTIVO": 2, "FANTASMA": 3}.get(
                    str(perf_nome_ant or "NORMAL").upper(), 0
                )
                ctx_m = construir_ctx_opsec(
                    ferramenta="validador_ofensivo",
                    args=tuple(args_m),
                    alvo=alvo,
                    tatica_id="validacao_ofensiva_controlada",
                    tem_tls_ou_web=True,
                    waf_observado=bool(est_m.get("waf_detectado", False)),
                    rate_429_observado=int(est_m.get("sinais_429", 0) or 0),
                    paranoia_campo=max(float(paranoia_atual or 0.0), float(est_m.get("paranoia_max", 0.0) or 0.0)),
                    postura_missao=postura_missao,
                    perfil_atual_nivel=perf_niv,
                )
            dec_m = murphy_ml.modular_comando_pre_execucao(
                ferramenta="validador_ofensivo",
                args=tuple(args_m),
                alvo=alvo,
                ctx_opsec=ctx_m,
            )
            prob_raw = getattr(dec_m, "prob_deteccao_prevista", None)
            if prob_raw is None:
                prob_raw = getattr(dec_m, "prob_deteccao", 0.0)
            prob_det = max(0.0, min(1.0, float(prob_raw or 0.0)))
            perfil_opsec = str(getattr(dec_m, "perfil_opsec", "NORMAL") or "NORMAL").upper()
            delay_m = max(0.0, float(getattr(dec_m, "delay_web_s", 0.0) or 0.0))
            delay_eff = round(min(1.0, max(pausa_base, delay_m)), 3)

            if perfil_opsec == "FANTASMA" and (eh_ruidosa or prob_det >= 0.75):
                retida = True
                decisao_murphy = "RETIDA_OPSEC"
            elif perfil_opsec == "FURTIVO" and (eh_mutacao or n_reqs_est >= 3) and prob_det >= 0.65:
                retida = True
                decisao_murphy = "RETIDA_OPSEC"
            elif perfil_opsec == "CAUTELOSO" and eh_ruidosa and prob_det >= 0.88:
                retida = True
                decisao_murphy = "RETIDA_OPSEC"
            elif delay_eff > pausa_base:
                decisao_murphy = "MODULADA_DELAY"

        if nythral_ml is not None and hasattr(nythral_ml, "pontuar_candidata_sonda"):
            pont = nythral_ml.pontuar_candidata_sonda(
                sig.como_tupla(),
                prob_det_murphy=prob_det,
                lambda_opsec=lambda_opsec,
            )
        else:
            r_beta = 0.5
            b_nov = 0.25
            pen_op = max(0.0, float(lambda_opsec)) * prob_det
            pont = {
                "assinatura_chave": sig.chave,
                "assinatura": sig.to_dict(),
                "n_exec": 0,
                "k_provas": 0,
                "r_beta": r_beta,
                "b_nov": b_nov,
                "prob_det_murphy": round(prob_det, 4),
                "penalidade_opsec": round(pen_op, 4),
                "score_cand": round(r_beta + b_nov - pen_op, 4),
            }

        avaliadas.append(
            {
                "spec": sp,
                "sonda_id": sp.id,
                "sig": sig,
                "pontuacao": pont,
                "perfil_murphy": perfil_opsec,
                "delay_s_murphy": delay_eff,
                "decisao_murphy": decisao_murphy,
                "retida": retida,
                "eh_ruidosa": eh_ruidosa,
            }
        )

    avaliadas.sort(
        key=lambda d: (
            -float(d["pontuacao"]["score_cand"]),
            -float(d["pontuacao"]["b_nov"]),
            str(d["sonda_id"]),
        )
    )
    return avaliadas


def _localizar_sonda_canonica_equivalente(
    spec: EspecificacaoSondaDeclarativa,
    raiz: Path,
) -> Optional[Path]:
    alvo_sig = calcular_assinatura_canonica_sonda(spec)
    candidatos_arq: List[Path] = sorted(raiz.glob("*.json"))
    sub_sint = raiz / "sintetizadas"
    if sub_sint.is_dir():
        candidatos_arq.extend(sorted(sub_sint.glob("*.json")))
    for arq in candidatos_arq:
        try:
            with open(arq, "r", encoding="utf-8") as f:
                raw_o = json.load(f)
        except (OSError, ValueError):
            continue
        sp_ex, _ = validar_esquema_sonda_declarativa(raw_o)
        if sp_ex is not None and calcular_assinatura_canonica_sonda(sp_ex) == alvo_sig:
            return arq.resolve()
    return None


def carregar_catalogo_sondas(
    diretorio: Optional[Path] = None,
    *,
    incluir_sintetizadas: bool = True,
    nythral_ml: Optional[Any] = None,
) -> Tuple[Tuple[EspecificacaoSondaDeclarativa, ...], Tuple[str, ...]]:
    """Carrega e valida todas as receitas declarativas JSON de `Core/sondas_declarativas/`."""
    raiz = Path(diretorio) if diretorio is not None else DIRETORIO_SONDAS_PADRAO
    if not raiz.is_dir():
        return (), (f"diretorio de sondas ausente: {raiz}",)

    arquivos: List[Path] = sorted(raiz.glob("*.json"))
    if incluir_sintetizadas:
        sub_sint = raiz / "sintetizadas"
        if sub_sint.is_dir():
            arquivos.extend(sorted(sub_sint.glob("*.json")))

    specs: List[EspecificacaoSondaDeclarativa] = []
    ids_vistos: set[str] = set()
    erros: List[str] = []
    for arq in arquivos:
        try:
            with open(arq, "r", encoding="utf-8") as f:
                raw_obj = json.load(f)
        except (OSError, ValueError) as exc_r:
            erros.append(f"{arq.name}: falha ao ler JSON ({exc_r})")
            continue
        spec, errs_v = validar_esquema_sonda_declarativa(raw_obj)
        if spec is None:
            erros.append(f"{arq.name}: {'; '.join(errs_v)}")
            if nythral_ml is not None:
                _propagar_erro_esquema_nythral(nythral_ml, inferir_assinatura_sonda_bruta(raw_obj))
            continue
        if not spec.ativo or spec.id in ids_vistos:
            continue
        ids_vistos.add(spec.id)
        specs.append(spec)
    return tuple(specs), tuple(erros)


def persistir_sonda_sintetizada(
    spec: EspecificacaoSondaDeclarativa,
    diretorio: Optional[Path] = None,
) -> Path:
    """
    Persiste uma receita sintetizada validada e comprovada em `<diretorio>/sintetizadas/`.
    Executa deduplicação canônica prévia (Regra 5): se já existir receita funcionalmente
    equivalente no catálogo base ou em `sintetizadas/`, retorna o caminho existente sem duplicar.
    """
    raiz = (Path(diretorio) if diretorio is not None else DIRETORIO_SONDAS_PADRAO).resolve()
    pasta_sint = (raiz / "sintetizadas").resolve()
    if not pasta_sint.is_relative_to(raiz):
        raise ValueError("Diretorio sintetizadas fora da raiz autorizada.")
    existente = _localizar_sonda_canonica_equivalente(spec, raiz)
    if existente is not None:
        return existente
    pasta_sint.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^a-zA-Z0-9._-]+", "_", spec.id).strip("._-")[:56] or "sonda_auto"
    destino = (pasta_sint / f"{slug}.json").resolve()
    if destino.parent != pasta_sint:
        raise ValueError(f"Caminho de sonda sintetizada fora do confinamento: {destino}")
    payload = spec.to_dict()
    payload["origem"] = "sintese_ollama"
    dados_txt = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    tmp_path = pasta_sint / f".{slug}.tmp"
    with open(tmp_path, "w", encoding="utf-8", newline="\n") as f:
        f.write(dados_txt)
    os.replace(tmp_path, destino)
    try:
        os.chmod(destino, 0o600)
    except OSError as exc_ch:
        logger.debug("[VALIDACAO] chmod 0600 ignorado em %s: %s", destino, exc_ch)
    return destino


def _extrair_valor_caminho_json(obj: Any, caminho: str) -> Optional[str]:
    """Navega caminho pontuado em JSON com suporte a fallback via `|` (ex.: `authentication.token|token`)."""
    alternativas = [alt.strip() for alt in str(caminho or "").split("|") if alt.strip()]
    for alt in alternativas:
        atual = obj
        valido = True
        for seg in alt.split("."):
            if not seg:
                continue
            if isinstance(atual, Mapping):
                if seg not in atual:
                    valido = False
                    break
                atual = atual[seg]
            elif isinstance(atual, list):
                if not seg.isdigit():
                    valido = False
                    break
                idx = int(seg)
                if idx < 0 or idx >= len(atual):
                    valido = False
                    break
                atual = atual[idx]
            else:
                valido = False
                break
        if valido and atual is not None and not isinstance(atual, (dict, list)):
            s_val = str(atual).strip()
            if s_val:
                return s_val
    return None


def _interpolar_variaveis_texto(
    texto: str,
    variaveis: Mapping[str, str],
) -> Tuple[str, Tuple[str, ...]]:
    """Substitui `{{var}}` em texto usando o contexto da sessão; reporta nomes faltantes."""
    s = str(texto or "")
    if "{{" not in s:
        return s, ()
    faltantes: List[str] = []

    def _rep(m: re.Match[str]) -> str:
        nome = m.group(1)
        if nome in variaveis and str(variaveis[nome]).strip() != "":
            return str(variaveis[nome])
        if nome not in faltantes:
            faltantes.append(nome)
        return m.group(0)

    res = _RE_INTERP_VAR.sub(_rep, s)
    return res, tuple(faltantes)


def _interpolar_variaveis_obj(
    obj: Any,
    variaveis: Mapping[str, str],
) -> Tuple[Any, Tuple[str, ...]]:
    """Interpola `{{var}}` recursivamente em dicts/lists/strings (ex.: `body_json`)."""
    if obj is None:
        return None, ()
    if isinstance(obj, str):
        return _interpolar_variaveis_texto(obj, variaveis)
    if isinstance(obj, list):
        out_l: List[Any] = []
        falt: List[str] = []
        for it in obj:
            v_i, f_i = _interpolar_variaveis_obj(it, variaveis)
            out_l.append(v_i)
            for fn in f_i:
                if fn not in falt:
                    falt.append(fn)
        return out_l, tuple(falt)
    if isinstance(obj, Mapping):
        out_d: Dict[str, Any] = {}
        falt_d: List[str] = []
        for k, v in obj.items():
            v_i, f_i = _interpolar_variaveis_obj(v, variaveis)
            out_d[str(k)] = v_i
            for fn in f_i:
                if fn not in falt_d:
                    falt_d.append(fn)
        return out_d, tuple(falt_d)
    return obj, ()


class SessaoHTTPVerificacao:
    """Sessão HTTP stdlib stateful (cookies, Bearer, variáveis efêmeras/multi-step, cleanup garantido)."""

    def __init__(
        self,
        *,
        cookies_iniciais: Optional[Mapping[str, str]] = None,
        bearer_token: str = "",
        headers_padrao: Optional[Mapping[str, str]] = None,
        variaveis_iniciais: Optional[Mapping[str, str]] = None,
        manter_cookies: bool = True,
    ) -> None:
        self.manter_cookies: bool = bool(manter_cookies)
        self.cookies: Dict[str, str] = {
            str(k).strip(): str(v).strip()
            for k, v in (cookies_iniciais or {}).items()
            if str(k).strip()
        }
        self.bearer_token: str = str(bearer_token or "").strip()
        self.headers_padrao: Dict[str, str] = {
            str(k).strip(): str(v).strip()
            for k, v in (headers_padrao or {}).items()
            if str(k).strip()
        }
        self._segredos_runtime: set[str] = set()
        for cv in self.cookies.values():
            if len(cv) >= 4:
                self._segredos_runtime.add(cv)
        if len(self.bearer_token) >= 4:
            self._segredos_runtime.add(self.bearer_token)

        rand_hex = secrets.token_hex(5)
        self.variaveis: Dict[str, str] = {
            "rand_hex": rand_hex,
            "rand_user": f"probe_{rand_hex}",
            "rand_email": f"probe_{rand_hex}@lab.invalid",
            "rand_pass": f"Hm!{rand_hex}9Aa",
        }
        for seg_ef in (self.variaveis["rand_user"], self.variaveis["rand_email"], self.variaveis["rand_pass"]):
            self._segredos_runtime.add(seg_ef)

        for k, v in (variaveis_iniciais or {}).items():
            ks = str(k).strip()
            vs = str(v).strip()[:512]
            if _RE_NOME_VAR_SESSAO.fullmatch(ks) and vs:
                self.definir_variavel(ks, vs)

    def definir_variavel(self, nome: str, valor: str) -> None:
        nm = str(nome or "").strip()
        vl = str(valor or "").replace("\r", "").replace("\n", "").replace("\x00", "").strip()[:512]
        if _RE_NOME_VAR_SESSAO.fullmatch(nm) and vl:
            self.variaveis[nm] = vl
            kl = nm.lower()
            if any(tok in kl for tok in _PALAVRAS_VAR_SENSIVEL) and len(vl) >= 4:
                self._segredos_runtime.add(vl)
            if nm in ("own_id", "own_bid") and "alt_id" not in self.variaveis:
                self.variaveis["alt_id"] = "2" if vl == "1" else "1"

    def registrar_segredo(self, valor: str) -> None:
        s = str(valor or "").strip()
        if len(s) >= 4:
            self._segredos_runtime.add(s)

    def segredos_em_memoria(self) -> Tuple[str, ...]:
        """Retorna valores efêmeros/sensíveis vistos na sessão para redação OPSEC (Regra 4)."""
        out = set(self._segredos_runtime)
        if len(self.bearer_token) >= 4:
            out.add(self.bearer_token)
        for cv in self.cookies.values():
            if len(cv) >= 4:
                out.add(cv)
        return tuple(sorted(out, key=len, reverse=True))

    def clonar_limpa(self, *, manter_cookies: Optional[bool] = None) -> "SessaoHTTPVerificacao":
        """Cria sessão isolada por sonda preservando apenas `headers_padrao` e gerando novas credenciais efêmeras."""
        return SessaoHTTPVerificacao(
            headers_padrao=self.headers_padrao,
            manter_cookies=self.manter_cookies if manter_cookies is None else bool(manter_cookies),
        )

    def obter_variaveis_redigidas(self) -> Dict[str, str]:
        """Retorna visão redigida (Regra 4 OPSEC) das variáveis armazenadas na sessão."""
        out: Dict[str, str] = {}
        for k, v in self.variaveis.items():
            kl = k.lower()
            if any(tok in kl for tok in _PALAVRAS_VAR_SENSIVEL):
                out[k] = f"[REDIGIDO_OPSEC len={len(v)} sha={calcular_sha256_texto(v)[:8]}]"
            else:
                out[k] = redigir_amostra_evidencia(v, limite=48)
        return out

    def extrair_variaveis_de_resposta(
        self,
        regras: Sequence[RegraExtracaoVariavel],
        *,
        headers: Mapping[str, str],
        set_cookies: Sequence[str],
        corpo_txt: str,
    ) -> Tuple[Dict[str, str], Tuple[str, ...]]:
        """
        Extrai variáveis declaradas (`json`, `header`, `cookie`, `regex`) para `self.variaveis`.
        Retorna `(extraidas_redigidas, obrigatorias_faltantes)`.
        """
        if not regras:
            return {}, ()
        parsed_json: Optional[Any] = None
        json_tentado = False
        extraidas_red: Dict[str, str] = {}
        faltantes_obrig: List[str] = []

        for regra in regras:
            valor: Optional[str] = None
            if regra.fonte == "json":
                if not json_tentado:
                    json_tentado = True
                    try:
                        parsed_json = json.loads(corpo_txt) if corpo_txt else None
                    except ValueError:
                        parsed_json = None
                if parsed_json is not None:
                    valor = _extrair_valor_caminho_json(parsed_json, regra.expressao)
            elif regra.fonte == "header":
                exp_low = regra.expressao.lower()
                if exp_low == "set-cookie" and set_cookies:
                    valor = "; ".join(str(sc).strip() for sc in set_cookies if str(sc).strip())
                else:
                    hdr_val = headers.get(exp_low)
                    if hdr_val is not None and str(hdr_val).strip():
                        valor = str(hdr_val).strip()
            elif regra.fonte == "cookie":
                alvo_ck = regra.expressao.strip()
                for raw_sc in set_cookies:
                    jar = SimpleCookie()
                    try:
                        jar.load(str(raw_sc))
                        if alvo_ck in jar and jar[alvo_ck].value:
                            valor = str(jar[alvo_ck].value)
                            break
                    except Exception:
                        continue
                if valor is None and alvo_ck in self.cookies:
                    valor = self.cookies[alvo_ck]
            elif regra.fonte == "regex":
                try:
                    m_r = re.search(regra.expressao, corpo_txt)
                    if m_r is not None:
                        valor = m_r.group(1) if m_r.lastindex else m_r.group(0)
                except re.error:
                    valor = None

            if valor:
                self.definir_variavel(regra.nome, valor)
                if regra.fonte in ("cookie", "header") or any(tok in regra.nome.lower() for tok in _PALAVRAS_VAR_SENSIVEL):
                    self.registrar_segredo(valor)
                if regra.nome.lower() in ("session_token", "access_token", "bearer_token", "jwt", "auth_token"):
                    self.bearer_token = str(valor).strip()
                    self.registrar_segredo(self.bearer_token)
                extraidas_red[regra.nome] = self.obter_variaveis_redigidas().get(regra.nome, "[REDIGIDO_OPSEC]")
            elif regra.obrigatoria:
                faltantes_obrig.append(regra.nome)

        if extraidas_red:
            logger.debug("[VALIDACAO] Variaveis de sessao capturadas (redigidas): %s", extraidas_red)
        return extraidas_red, tuple(faltantes_obrig)

    def _registrar_segredos_set_cookies(self, set_cookies: Sequence[str]) -> None:
        for raw_sc in set_cookies:
            jar = SimpleCookie()
            try:
                jar.load(str(raw_sc))
                for _, morsel in jar.items():
                    if morsel.value:
                        self.registrar_segredo(str(morsel.value))
            except Exception as exc_ck:
                logger.debug("[VALIDACAO] Set-Cookie ignorado ao catalogar segredo: %s", exc_ck)

    def _atualizar_cookies_de_resposta(self, set_cookies: Sequence[str]) -> None:
        for raw_sc in set_cookies:
            jar = SimpleCookie()
            try:
                jar.load(str(raw_sc))
                for nome_c, morsel in jar.items():
                    if nome_c and morsel.value is not None:
                        v_ck = str(morsel.value)
                        self.cookies[str(nome_c)] = v_ck
                        self.registrar_segredo(v_ck)
            except Exception as exc_ck:
                logger.debug("[VALIDACAO] Set-Cookie ignorado ao atualizar sessao: %s", exc_ck)

    def requisitar(
        self,
        host: str,
        porta: int,
        metodo: str,
        caminho: str,
        *,
        headers: Optional[Mapping[str, str]] = None,
        body_json: Optional[Mapping[str, Any]] = None,
        body_form: Optional[Mapping[str, Any]] = None,
        body_raw: Optional[str] = None,
        manter_cookies: Optional[bool] = None,
        usar_tls: bool = False,
        timeout_s: float = 4.0,
        max_bytes: int = 65536,
    ) -> Tuple[int, Dict[str, str], Tuple[str, ...], bytes, str, Optional[str]]:
        """Executa requisição HTTP(S) delimitada com cookies isolados e suporte JSON/Form/Raw."""
        conn: Optional[http.client.HTTPConnection] = None
        met_u = str(metodo or "GET").strip().upper()
        if met_u not in METODOS_HTTP_PERMITIDOS:
            return 0, {}, (), b"", "", f"metodo HTTP nao permitido: {met_u}"
        manter_ck_eff = self.manter_cookies if manter_cookies is None else bool(manter_cookies)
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
                "User-Agent": "HIVEMIND-ProbeRunner/1.0",
                "Connection": "close",
            }
            for src_map in (self.headers_padrao, headers or {}):
                for k, v in src_map.items():
                    ks = str(k or "").strip()
                    vs = str(v or "").strip()
                    if ks and vs and not any(c in ks + vs for c in ("\r", "\n", "\x00")):
                        hdrs_req[ks] = vs

            hdrs_low_keys = {k.lower() for k in hdrs_req}
            if self.bearer_token and "authorization" not in hdrs_low_keys:
                hdrs_req["Authorization"] = f"Bearer {self.bearer_token}"
            if manter_ck_eff and self.cookies and "cookie" not in hdrs_low_keys:
                hdrs_req["Cookie"] = "; ".join(f"{k}={v}" for k, v in sorted(self.cookies.items()))

            payload_bytes: Optional[bytes] = None
            if met_u in ("POST", "PUT", "PATCH", "DELETE"):
                if body_json is not None:
                    payload_bytes = json.dumps(dict(body_json), ensure_ascii=False).encode("utf-8")
                    if "content-type" not in hdrs_low_keys:
                        hdrs_req["Content-Type"] = "application/json"
                elif body_form is not None:
                    pares_form = [(str(k), "" if v is None else str(v)) for k, v in body_form.items()]
                    payload_bytes = urllib.parse.urlencode(pares_form).encode("utf-8")
                    if "content-type" not in hdrs_low_keys:
                        hdrs_req["Content-Type"] = "application/x-www-form-urlencoded"
                elif body_raw is not None:
                    payload_bytes = str(body_raw).encode("utf-8")
                    if "content-type" not in hdrs_low_keys:
                        hdrs_req["Content-Type"] = "text/plain; charset=utf-8"

            conn.request(met_u, caminho, body=payload_bytes, headers=hdrs_req)
            resp = conn.getresponse()
            hdrs_pares = resp.getheaders()
            hdrs_resp = {str(k).lower(): str(v) for k, v in hdrs_pares}
            set_cookies = tuple(str(v) for k, v in hdrs_pares if str(k).lower() == "set-cookie")
            if set_cookies:
                self._registrar_segredos_set_cookies(set_cookies)
                if manter_ck_eff:
                    self._atualizar_cookies_de_resposta(set_cookies)
            corpo_bytes = b"" if met_u == "HEAD" else resp.read(max_bytes)
            corpo_txt = corpo_bytes.decode("utf-8", errors="replace")
            return int(resp.status), hdrs_resp, set_cookies, corpo_bytes, corpo_txt, None
        except (OSError, http.client.HTTPException, ValueError) as exc:
            return 0, {}, (), b"", "", str(exc)
        finally:
            if conn is not None:
                try:
                    conn.close()
                except OSError as exc_close:
                    logger.debug("[VALIDACAO] Fechamento de conexao HTTP ignorado: %s", exc_close)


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
        or any(
            str(k).lower().startswith(("x-waf", "x-firewall"))
            or str(k).lower() in ("x-security-block", "x-denied-reason", "x-block-reason")
            for k in headers
        )
        or (
            int(status) in (403, 406, 429, 503)
            and (
                "waf" in corpo_low
                or "web application firewall" in corpo_low
                or "destino_fora_loopback_lab" in corpo_low
            )
        )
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


_RE_AUTH_LOGIN_ROTA = re.compile(r"/(?:login|signin|sign-in|authenticate|auth/form-login|auth/token|oauth/token|sessions?)/?$", re.IGNORECASE)
_RE_AUTH_REG_ROTA = re.compile(r"/(?:register|signup|sign-up|create-account|register-user)/?$", re.IGNORECASE)
_RE_AUTH_USER_COLL = re.compile(r"^/(?:(?:api|rest)(?:/v\d+)?|v\d+)/?(?:users?|accounts?|members?)/?$", re.IGNORECASE)
_RE_AUTH_CHECK_ROTA = re.compile(r"(?:whoami|/(?:me|profile|account|current-?user|user/info|session/me))/?$", re.IGNORECASE)
_RECURSOS_IDOR_PRIORITARIOS: Tuple[str, ...] = (
    "basket", "cart", "order", "invoice", "wallet", "account", "profile",
    "user", "address", "card", "ticket", "message", "document", "item",
)


def _coletar_rotas_metodos_contexto(ctx: Mapping[str, Any]) -> Tuple[List[Tuple[str, str, int]], List[str]]:
    """Extrai pares `(metodo, rota, bonus_fonte)` normalizados do `contexto_alvo` (100% Regra 5)."""
    pares: List[Tuple[str, str, int]] = []
    vistas: set[Tuple[str, str]] = set()

    def _add(met: str, rota_raw: str, bonus: int) -> None:
        r = str(rota_raw or "").strip().split("#", 1)[0].strip()
        if not r or not r.startswith("/") or ".." in r or "://" in r or " " in r:
            return
        m = str(met or "GET").strip().upper()
        ch = (m, r)
        if ch not in vistas:
            vistas.add(ch)
            pares.append((m, r, bonus))

    for fm in (ctx.get("formularios", ()) or ()):
        if isinstance(fm, Mapping):
            act = str(fm.get("action") or "").strip()
            met_f = str(fm.get("metodo") or "POST").strip().upper()
            bonus_f = 30 if fm.get("tem_password") else 12
            if act:
                _add(met_f, act, bonus_f)

    eps_pm = ctx.get("endpoints_js_por_metodo")
    if isinstance(eps_pm, Mapping):
        for met_k, lst in eps_pm.items():
            if not isinstance(lst, (list, tuple)):
                continue
            for r in lst:
                _add(str(met_k), str(r), 18)

    for r_ep in (ctx.get("endpoints_js", ()) or ()):
        if isinstance(r_ep, Mapping):
            _add(str(r_ep.get("metodo_inferido") or "GET"), str(r_ep.get("rota") or ""), 10)
        else:
            _add("GET", str(r_ep), 10)

    for r_oa in (ctx.get("openapi_paths", ()) or ()):
        _add("GET", str(r_oa), 8)

    query_prefixes: List[str] = []
    for p_in in (ctx.get("parametros_entrada", ()) or ()):
        if isinstance(p_in, Mapping):
            rt_d = str(p_in.get("rota_destino") or "").strip()
            nm_p = str(p_in.get("nome") or "").strip()
            if rt_d.startswith("/") and nm_p and "{" not in rt_d and ".." not in rt_d:
                qp = f"{rt_d.split('?', 1)[0]}?{nm_p}="
                if qp not in query_prefixes:
                    query_prefixes.append(qp)
    return pares, query_prefixes


def _resolver_tokens_semanticos_alvo(ctx: Mapping[str, Any], *, max_candidatos: int = 4) -> Dict[str, Tuple[str, ...]]:
    """Classifica dinamicamente endpoints descobertos em papéis REST genéricos sem hardcoding de alvo."""
    pares, query_extra = _coletar_rotas_metodos_contexto(ctx)
    login_cands: List[Tuple[int, str]] = []
    reg_cands: List[Tuple[int, str]] = []
    chk_cands: List[Tuple[int, str]] = []
    idor_cands: List[Tuple[int, str]] = []
    q_cands: List[Tuple[int, str]] = []

    for met, rota, bonus in pares:
        r_sem_q = rota.split("?", 1)[0]
        r_low = r_sem_q.lower()
        tem_param = ("{param}" in r_sem_q) or ("{id}" in r_sem_q) or bool(re.search(r"/:\w+", r_sem_q))

        if not tem_param and "?" not in rota:
            if not any(b in r_low for b in ("logout", "forgot", "reset", "change-pass", "register", "signup")):
                if _RE_AUTH_LOGIN_ROTA.search(r_sem_q) or "/login" in r_low or "/signin" in r_low:
                    sc = bonus + (25 if met == "POST" else 5)
                    login_cands.append((sc, r_sem_q))
            if not any(b in r_low for b in ("login", "logout", "forgot", "reset", "whoami", "profile", "password")):
                if _RE_AUTH_REG_ROTA.search(r_sem_q):
                    sc = bonus + (28 if met == "POST" else 10)
                    reg_cands.append((sc, r_sem_q))
                elif _RE_AUTH_USER_COLL.fullmatch(r_sem_q):
                    sc = bonus + (22 if met == "POST" else 8)
                    reg_cands.append((sc, r_sem_q))
            if not any(b in r_low for b in ("login", "logout", "register", "signup")):
                if _RE_AUTH_CHECK_ROTA.search(r_sem_q):
                    sc = bonus + (20 if met == "GET" else 4)
                    chk_cands.append((sc, r_sem_q))

        if tem_param and not any(b in r_low for b in ("login", "logout", "register", "search", "static", "assets", "metrics", "health")):
            base_id = re.sub(r"/(?:\{param\}|\{id\}|:[a-zA-Z0-9_]+)/?$", "", r_sem_q).rstrip("/")
            if base_id and base_id.startswith("/") and "{" not in base_id:
                sc = bonus + (16 if met == "GET" else 0)
                if any(re_id in base_id.lower() for re_id in _RECURSOS_IDOR_PRIORITARIOS):
                    sc += 24
                idor_cands.append((sc, base_id))

        if "?" in rota and "=" in rota:
            pref_q = re.sub(r"\{param\}$", "", rota.strip())
            if pref_q.startswith("/") and "{" not in pref_q and "}" not in pref_q:
                sc = bonus + (20 if any(t in pref_q.lower() for t in ("search", "query", "find", "filter", "q=", "id=")) else 6)
                q_cands.append((sc, pref_q))

    for qp in query_extra:
        sc = 15 if any(t in qp.lower() for t in ("search", "query", "find", "q=", "id=")) else 6
        q_cands.append((sc, qp))

    def _top_dedup(itens: List[Tuple[int, str]]) -> Tuple[str, ...]:
        melhor: Dict[str, int] = {}
        for sc_i, val_i in itens:
            if val_i not in melhor or sc_i > melhor[val_i]:
                melhor[val_i] = sc_i
        return tuple(k for k, _ in sorted(melhor.items(), key=lambda kv: (-kv[1], kv[0]))[:max_candidatos])

    r403_norm: List[str] = []
    for r4 in (ctx.get("rotas_403", ()) or ()):
        rs = str(r4 or "").strip().split("?", 1)[0].rstrip("/")
        if rs and rs.startswith("/") and ".." not in rs and "://" not in rs and rs not in r403_norm:
            r403_norm.append(rs)

    return {
        "login_endpoint": _top_dedup(login_cands),
        "register_endpoint": _top_dedup(reg_cands),
        "auth_check_endpoint": _top_dedup(chk_cands),
        "idor_base": _top_dedup(idor_cands),
        "query_param_prefix": _top_dedup(q_cands),
        "rota_403": tuple(r403_norm[:max_candidatos]),
    }


def _expandir_caminhos_sonda(
    template: str,
    contexto_alvo: Optional[Mapping[str, Any]],
    *,
    max_candidatos: int = 4,
    preservar_vars_sessao: bool = True,
) -> Tuple[str, ...]:
    """Expande placeholders declarativos (`{api_endpoint}`, `{login_endpoint}`, `{idor_base}`, `{rota_403}`, `{query_param_prefix}`, etc.) preservando `{{var}}`."""
    tpl = str(template or "").strip()
    if not tpl:
        return ()

    # Protege placeholders de sessão `{{var}}` durante a expansão estática de `{placeholder}`
    mapa_sessao: Dict[str, str] = {}
    tpl_work = tpl
    if preservar_vars_sessao and "{{" in tpl_work:
        def _prot(m: re.Match[str]) -> str:
            chave_tok = f"__HM_SVAR_{len(mapa_sessao)}__"
            mapa_sessao[chave_tok] = m.group(0)
            return chave_tok
        tpl_work = _RE_INTERP_VAR.sub(_prot, tpl_work)

    def _restaurar(s: str) -> str:
        out = s
        for k_t, orig in mapa_sessao.items():
            out = out.replace(k_t, orig)
        return out

    if "{" not in tpl_work:
        res_u = _restaurar(tpl_work)
        return (res_u,) if res_u.startswith("/") else ()

    ctx = contexto_alvo if isinstance(contexto_alvo, Mapping) else {}
    vars_map = ctx.get("variaveis") if isinstance(ctx.get("variaveis"), Mapping) else {}

    def _norm_lista_rotas(chave: str) -> List[str]:
        out: List[str] = []
        for item in ctx.get(chave, ()) or ():
            if isinstance(item, Mapping):
                val = str(item.get("rota") or item.get("caminho") or "").strip()
            else:
                val = str(item or "").strip()
            if val and val.startswith("/") and ".." not in val and "://" not in val:
                base_v = val.split("#", 1)[0].strip()
                if base_v and base_v not in out:
                    out.append(base_v)
        return out

    endpoints_js = _norm_lista_rotas("endpoints_js")
    rotas_desc = _norm_lista_rotas("rotas_descobertas")
    todas_rotas = list(dict.fromkeys([*endpoints_js, *rotas_desc]))

    # Substitui primeiro variáveis escalares explícitas (ex.: {id}, {session_init_endpoint}, {idor_base})
    tpl_sub = tpl_work
    for k_v, v_v in vars_map.items():
        ph = "{" + str(k_v).strip() + "}"
        if ph in tpl_sub:
            tpl_sub = tpl_sub.replace(ph, str(v_v).strip())
    if "{" not in tpl_sub:
        res_u = _restaurar(tpl_sub)
        return (res_u,) if res_u.startswith("/") else ()

    candidatos: List[str] = []
    tokens_sem = _resolver_tokens_semanticos_alvo(ctx, max_candidatos=max_candidatos)
    substituido_sem = False
    for nome_sem, lista_sem in tokens_sem.items():
        ph_sem = "{" + nome_sem + "}"
        if ph_sem in tpl_sub:
            substituido_sem = True
            for val_sem in lista_sem[:max_candidatos]:
                cand = tpl_sub.replace(ph_sem, val_sem)
                if cand not in candidatos:
                    candidatos.append(cand)
            break

    if substituido_sem:
        pass
    elif "{api_endpoint}" in tpl_sub:
        for r in todas_rotas:
            r_sem_q = r.split("?", 1)[0]
            r_low = r_sem_q.lower()
            if r_sem_q.endswith("/") or "{param}" in r_sem_q:
                continue
            if any(r_low.startswith(p) for p in ("/api/", "/rest/", "/v1/", "/v2/", "/v3/", "/b2b/")):
                cand = tpl_sub.replace("{api_endpoint}", r_sem_q)
                if cand not in candidatos:
                    candidatos.append(cand)
            if len(candidatos) >= max_candidatos:
                break
    elif "{openapi_endpoint}" in tpl_sub:
        descobertos_oa = [
            r for r in todas_rotas
            if any(tok in r.lower() for tok in ("openapi", "swagger", "api-docs"))
        ]
        pool_oa = descobertos_oa or ["/openapi.json", "/swagger.json"]
        for r in pool_oa[:max_candidatos]:
            cand = tpl_sub.replace("{openapi_endpoint}", r)
            if cand not in candidatos:
                candidatos.append(cand)
    elif "{endpoint}" in tpl_sub or "{rota}" in tpl_sub:
        ph_alvo = "{endpoint}" if "{endpoint}" in tpl_sub else "{rota}"
        for r in todas_rotas:
            if r != "/" and "{param}" not in r:
                cand = tpl_sub.replace(ph_alvo, r)
                if cand not in candidatos:
                    candidatos.append(cand)
            if len(candidatos) >= max_candidatos:
                break
    out_final: List[str] = []
    for c in candidatos:
        if c.startswith("/") and "{" not in c:
            out_final.append(_restaurar(c))
    return tuple(out_final)


def _avaliar_cookie_sem_flags(
    set_cookies: Sequence[str],
    flags_exigidas: Sequence[str],
) -> Tuple[bool, str]:
    """Retorna `(True, detalhe)` quando existe Set-Cookie real faltando ao menos uma flag exigida."""
    if not set_cookies or not flags_exigidas:
        return False, ""
    for raw_sc in set_cookies:
        partes = [p.strip().lower() for p in str(raw_sc).split(";") if p.strip()]
        if not partes:
            continue
        nome_cookie = partes[0].split("=", 1)[0].strip() or "cookie"
        attrs_set = {p.split("=", 1)[0].strip() for p in partes[1:]}
        ausentes = [fl for fl in flags_exigidas if fl.lower() not in attrs_set]
        if ausentes:
            return True, f"cookie '{nome_cookie}' sem flag(s) {', '.join(ausentes)}"
    return False, ""


def _try_parse_json_dict_or_list(texto: str) -> Tuple[bool, Any]:
    s = str(texto or "").strip()
    if not s or s[0] not in ("{", "["):
        return False, None
    try:
        return True, json.loads(s)
    except ValueError:
        return False, None


def _coletar_chaves_json_planas(obj: Any, prefixo: str = "") -> set[str]:
    out: set[str] = set()
    if isinstance(obj, Mapping):
        for k, v in list(obj.items())[:40]:
            ks = f"{prefixo}.{k}" if prefixo else str(k)
            out.add(str(k))
            out.add(ks)
            if isinstance(v, (Mapping, list)):
                out.update(_coletar_chaves_json_planas(v, ks))
    elif isinstance(obj, list):
        for idx, it in enumerate(obj[:6]):
            if isinstance(it, (Mapping, list)):
                out.update(_coletar_chaves_json_planas(it, f"{prefixo}.{idx}" if prefixo else str(idx)))
    return out


def _avaliar_criterio_diferencial(
    *,
    st_atual: int,
    corpo_txt: str,
    st_ref: int,
    txt_ref: str,
    sha_ref: str,
    diff_esperado: str,
    criterio_diferencial: Optional[Mapping[str, Any]],
) -> Tuple[bool, str, float, str, str]:
    """Valida comparação diferencial entre etapas (ex.: BOLA/IDOR recurso próprio vs terceiro)."""
    sha_atual = calcular_sha256_texto(corpo_txt)
    sim_ab = difflib.SequenceMatcher(None, txt_ref[:4096], corpo_txt[:4096]).ratio()
    eh_js_a, js_a = _try_parse_json_dict_or_list(corpo_txt)
    eh_js_b, js_b = _try_parse_json_dict_or_list(txt_ref)
    js_distinto = bool(eh_js_a and eh_js_b and js_a != js_b)

    if diff_esperado == "DIFERENTE":
        if sha_atual == sha_ref:
            return False, "diff_nao_diferente", sim_ab, sha_atual, sha_ref
        if criterio_diferencial is None and not js_distinto and sim_ab >= 0.98:
            return False, "diff_nao_diferente", sim_ab, sha_atual, sha_ref
    elif diff_esperado == "IGUAL":
        if sha_atual != sha_ref and sim_ab < 0.98:
            return False, "diff_nao_igual", sim_ab, sha_atual, sha_ref
    elif diff_esperado == "STATUS_DIFERENTE":
        if st_atual == st_ref:
            return False, "diff_status_igual", sim_ab, sha_atual, sha_ref

    if isinstance(criterio_diferencial, Mapping):
        st_ig = criterio_diferencial.get("status_igual")
        if isinstance(st_ig, (list, tuple)) and st_ig:
            st_set = {int(s) for s in st_ig}
            if st_atual not in st_set or st_ref not in st_set or st_atual != st_ref:
                return False, "diff_criterio_status_igual_falhou", sim_ab, sha_atual, sha_ref
        if bool(criterio_diferencial.get("status_diferente", False)) and st_atual == st_ref:
            return False, "diff_criterio_status_igual", sim_ab, sha_atual, sha_ref
        if bool(criterio_diferencial.get("sha_corpo_diferente", False)) and sha_atual == sha_ref:
            return False, "diff_criterio_sha_igual", sim_ab, sha_atual, sha_ref
        if bool(criterio_diferencial.get("chaves_diferentes", False)):
            if eh_js_a and eh_js_b:
                if js_a == js_b:
                    return False, "diff_criterio_json_identico", sim_ab, sha_atual, sha_ref
            elif sha_atual == sha_ref:
                return False, "diff_criterio_sha_igual", sim_ab, sha_atual, sha_ref
        pres = criterio_diferencial.get("chaves_presentes")
        if isinstance(pres, (list, tuple)) and pres:
            chaves_a = _coletar_chaves_json_planas(js_a) if eh_js_a else set()
            if any(str(c) not in chaves_a for c in pres):
                return False, "diff_criterio_chave_ausente", sim_ab, sha_atual, sha_ref
        aus = criterio_diferencial.get("chaves_ausentes")
        if isinstance(aus, (list, tuple)) and aus:
            chaves_a = _coletar_chaves_json_planas(js_a) if eh_js_a else set()
            if any(str(c) in chaves_a for c in aus):
                return False, "diff_criterio_chave_indevida", sim_ab, sha_atual, sha_ref
        if "similaridade_maxima" in criterio_diferencial:
            if sim_ab > float(criterio_diferencial["similaridade_maxima"]):
                return False, "diff_criterio_similaridade_alta", sim_ab, sha_atual, sha_ref

    return True, "ok", sim_ab, sha_atual, sha_ref


def _porta_segura_resultado(porta: Any) -> int:
    """Normaliza porta para telemetria sem aceitar bool nem levantar exceção."""
    if isinstance(porta, bool):
        return 0
    try:
        return int(porta)
    except (TypeError, ValueError):
        return 0


def _avaliar_politica_validacao_fail_closed(
    policy_engine: Optional[Any],
    *,
    alvo: str,
    porta: int,
    nome_ferramenta: str,
    timeout_padrao_s: float,
    origem: str,
    consumir_cota: bool = True,
    auditar_negacao: bool = True,
) -> Tuple[bool, str, float]:
    """
    Avaliador PDP fail-closed compartilhado por `ProbeRunner` e `ValidadorControlado` (ADR-040).
    Nega imediatamente sem `PolicyEngine` válido, porta booleana/inválida, exceção real do PDP,
    decisão ausente, `permitido is not True` ou `efeito == DENY`.
    """
    if policy_engine is None:
        return False, MOTIVO_POLICY_ENGINE_AUSENTE, timeout_padrao_s
    avaliar_fn = getattr(policy_engine, "avaliar", None)
    if not callable(avaliar_fn):
        return False, MOTIVO_POLICY_ENGINE_AUSENTE, timeout_padrao_s
    try:
        if isinstance(porta, bool):
            raise ValueError(f"Porta inválida: {porta!r}")
        porta_int = int(porta)
        dec = avaliar_fn(
            alvo_recurso=alvo,
            ferramenta=nome_ferramenta,
            porta=porta_int,
            modo="validacao",
            consumir_cota=bool(consumir_cota),
        )
    except Exception as exc:
        logger.warning(
            "[VALIDACAO] Falha ao avaliar PolicyEngine em %s (fail-closed): %s",
            origem,
            exc,
        )
        return False, f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:{type(exc).__name__}", timeout_padrao_s

    if dec is None:
        return False, "NEGADO_POR_POLITICA", timeout_padrao_s

    raw_to = getattr(dec, "timeout_efetivo_s", timeout_padrao_s)
    try:
        to_dec = float(raw_to) if raw_to is not None else timeout_padrao_s
    except (TypeError, ValueError):
        to_dec = timeout_padrao_s
    timeout_eff = min(timeout_padrao_s, to_dec) if to_dec > 0.0 else timeout_padrao_s

    efeito_raw = getattr(dec, "efeito_aplicado", None)
    efeito_str = str(getattr(efeito_raw, "value", efeito_raw or "")).strip().upper()
    permitido = getattr(dec, "permitido", False) is True and efeito_str != "DENY"
    if not permitido:
        motivo = str(getattr(dec, "motivo", "") or "NEGADO_POR_POLITICA")
        if auditar_negacao and hasattr(policy_engine, "registrar_evento_auditoria"):
            try:
                policy_engine.registrar_evento_auditoria(
                    "VALIDACAO_CONTROLADA_BLOQUEADA",
                    {
                        "alvo": alvo,
                        "porta": porta_int,
                        "ferramenta": nome_ferramenta,
                        "motivo": motivo,
                        "regra": getattr(dec, "regra_aplicada", None),
                        "origem": origem,
                    },
                )
            except Exception as exc_aud:
                logger.debug("[VALIDACAO] Falha ao gravar auditoria de bloqueio em %s: %s", origem, exc_aud)
        return False, motivo, timeout_eff
    return True, str(getattr(dec, "motivo", "") or "PERMITIDO"), timeout_eff


class ProbeRunner:
    """
    Motor genérico e determinístico de execução de sondas declarativas JSON (Regra 5).
    Executa HTTP/sessão, calibragem Soft-404, Response Diff e grava evidências SHA-256 redigidas.
    Opera estritamente em modo fail-closed (ADR-040): sem `PolicyEngine` ativo e autorização
    explícita, aborta antes de qualquer operação de rede ou I/O de catálogo.
    """

    def __init__(
        self,
        policy_engine: Optional[Any] = None,
        *,
        diretorio_sondas: Optional[Path] = None,
        nome_ferramenta: str = "validador_ofensivo",
        timeout_padrao_s: float = 4.0,
    ) -> None:
        self.policy_engine = policy_engine
        self.diretorio_sondas = Path(diretorio_sondas) if diretorio_sondas is not None else DIRETORIO_SONDAS_PADRAO
        self.nome_ferramenta = str(nome_ferramenta or "validador_ofensivo").strip()
        self.timeout_padrao_s = max(1.0, float(timeout_padrao_s))

    def _avaliar_politica(
        self,
        alvo: str,
        porta: int,
        *,
        consumir_cota: bool = True,
        auditar_negacao: bool = True,
    ) -> Tuple[bool, str, float]:
        return _avaliar_politica_validacao_fail_closed(
            self.policy_engine,
            alvo=alvo,
            porta=porta,
            nome_ferramenta=self.nome_ferramenta,
            timeout_padrao_s=self.timeout_padrao_s,
            origem="ProbeRunner",
            consumir_cota=consumir_cota,
            auditar_negacao=auditar_negacao,
        )

    def _executar_etapa_unica(
        self,
        *,
        spec_id: str,
        spec_desc: str,
        categoria_evidencia: str,
        vetor: str,
        metodo: str,
        caminho_tpl: str,
        headers_raw: Sequence[Tuple[str, str]],
        body_json_raw: Optional[Mapping[str, Any]],
        status_esperado: Sequence[int],
        content_type_esperado: str,
        regex_corpo: str,
        headers_esperados_presentes: Sequence[str],
        headers_esperados_ausentes: Sequence[str],
        cookie_sem_flags: Sequence[str],
        exigir_diferenca_soft404: bool,
        comparar_com_path: str,
        diff_esperado: str,
        regras_extracao: Sequence[RegraExtracaoVariavel],
        alvo: str,
        porta: int,
        usar_tls: bool,
        pausa: float,
        contexto_alvo: Optional[Mapping[str, Any]],
        sess: SessaoHTTPVerificacao,
        baseline_soft404: Optional[BaselineSoft404],
        sinais_tot: Dict[str, Any],
        erros: List[str],
        reqs_previos: int,
        gerar_prova: bool,
        etapas_anteriores: Sequence[str] = (),
        trace_execucoes: Optional[List[Dict[str, Any]]] = None,
        origem_sonda: str = "catalogo",
        body_form_raw: Optional[Mapping[str, str]] = None,
        body_raw_tpl: Optional[str] = None,
        manter_cookies: bool = True,
        comparar_com_etapa: str = "",
        criterio_diferencial: Optional[Mapping[str, Any]] = None,
        historico_etapas: Optional[Dict[str, Dict[str, Any]]] = None,
        etapa_nome: str = "",
    ) -> Tuple[bool, Optional[ProvaValidacaoVerificada], int, str]:
        """Executa uma requisição HTTP interpolada com sessão, valida critérios e extrai variáveis."""
        def _reg_trace(
            *,
            path_tr: str,
            status_tr: int,
            etapa_ok_tr: bool,
            confirmada_tr: bool,
            motivo_tr: str,
            ct_tr: str = "",
            motivo_politica_tr: str = "",
        ) -> None:
            if trace_execucoes is None or len(trace_execucoes) >= 60:
                return
            path_limpo = redigir_texto_com_segredos(path_tr, sess.segredos_em_memoria())
            item_tr: Dict[str, Any] = {
                "sonda_id": str(spec_id),
                "origem": str(origem_sonda or "catalogo"),
                "metodo": str(metodo or "GET").upper(),
                "path": redigir_amostra_evidencia(path_limpo, limite=120),
                "status_http": int(status_tr),
                "etapa_ok": bool(etapa_ok_tr),
                "confirmada": bool(confirmada_tr),
                "motivo": str(motivo_tr),
                "content_type": str(ct_tr or "").split(";", 1)[0].strip()[:60],
            }
            if motivo_politica_tr:
                item_tr["motivo_politica"] = str(motivo_politica_tr)
            trace_execucoes.append(item_tr)

        perm_pre, mot_pre, _ = self._avaliar_politica(alvo, porta, consumir_cota=False)
        if not perm_pre:
            erros.append(f"sonda {spec_id} bloqueada: {mot_pre}")
            _reg_trace(
                path_tr=caminho_tpl,
                status_tr=0,
                etapa_ok_tr=False,
                confirmada_tr=False,
                motivo_tr="politica_negada",
                motivo_politica_tr=mot_pre,
            )
            return False, None, 0, ""

        caminho_interp, falt_p = _interpolar_variaveis_texto(caminho_tpl, sess.variaveis)
        if falt_p or not caminho_interp.startswith("/") or ".." in caminho_interp or "://" in caminho_interp:
            _reg_trace(path_tr=caminho_tpl, status_tr=0, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="path_ou_variavel_pendente")
            return False, None, 0, ""

        hdrs_interp: Dict[str, str] = {}
        for hk, hv in headers_raw:
            hv_i, falt_h = _interpolar_variaveis_texto(hv, sess.variaveis)
            if falt_h:
                _reg_trace(path_tr=caminho_interp, status_tr=0, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="header_variavel_pendente")
                return False, None, 0, ""
            hdrs_interp[hk] = hv_i

        body_interp: Optional[Dict[str, Any]] = None
        if body_json_raw is not None:
            b_i, falt_b = _interpolar_variaveis_obj(dict(body_json_raw), sess.variaveis)
            if falt_b or not isinstance(b_i, Mapping):
                _reg_trace(path_tr=caminho_interp, status_tr=0, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="body_variavel_pendente")
                return False, None, 0, ""
            body_interp = dict(b_i)

        body_form_interp: Optional[Dict[str, str]] = None
        if body_form_raw is not None:
            bf_i, falt_bf = _interpolar_variaveis_obj(dict(body_form_raw), sess.variaveis)
            if falt_bf or not isinstance(bf_i, Mapping):
                _reg_trace(path_tr=caminho_interp, status_tr=0, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="body_variavel_pendente")
                return False, None, 0, ""
            body_form_interp = {str(k): str(v) for k, v in bf_i.items()}

        body_raw_interp: Optional[str] = None
        if body_raw_tpl is not None:
            br_i, falt_br = _interpolar_variaveis_texto(body_raw_tpl, sess.variaveis)
            if falt_br:
                _reg_trace(path_tr=caminho_interp, status_tr=0, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="body_variavel_pendente")
                return False, None, 0, ""
            body_raw_interp = br_i

        perm, mot_p, to_eff = self._avaliar_politica(alvo, porta)
        if not perm:
            erros.append(f"sonda {spec_id} bloqueada: {mot_p}")
            _reg_trace(
                path_tr=caminho_interp,
                status_tr=0,
                etapa_ok_tr=False,
                confirmada_tr=False,
                motivo_tr="politica_negada",
                motivo_politica_tr=mot_p,
            )
            return False, None, 0, ""
        if pausa > 0.0 and reqs_previos > 0:
            time.sleep(pausa)

        st, hdrs_r, set_cookies, corpo_b, corpo_txt, err_r = sess.requisitar(
            alvo,
            int(porta),
            metodo,
            caminho_interp,
            headers=hdrs_interp,
            body_json=body_interp,
            body_form=body_form_interp,
            body_raw=body_raw_interp,
            manter_cookies=manter_cookies,
            usar_tls=usar_tls,
            timeout_s=to_eff,
        )
        reqs_et = 1
        ct_resp = str(hdrs_r.get("content-type", "") or "")
        sin = _analisar_sinais_resposta(st, hdrs_r, corpo_txt)
        sinais_tot["http_429"] += int(sin["http_429"])
        sinais_tot["http_403"] += int(sin["http_403"])
        sinais_tot["waf_detectado"] = bool(sinais_tot["waf_detectado"] or sin["waf_detectado"])
        sinais_tot["armadilha_detectada"] = bool(sinais_tot["armadilha_detectada"] or sin["armadilha_detectada"])
        if err_r or st <= 0:
            if err_r:
                erros.append(f"{spec_id}({caminho_interp}): {err_r[:100]}")
            _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="erro_rede", ct_tr=ct_resp)
            return False, None, reqs_et, ""

        if 100 <= int(st) <= 599:
            sinais_tot["respostas_http_validas"] = int(sinais_tot.get("respostas_http_validas", 0) or 0) + 1
            if 200 <= int(st) < 300 and "json" in ct_resp.lower() and corpo_txt:
                rotas_spec = _extrair_rotas_especificacao_json(corpo_txt, ct_resp, limite=12)
                if rotas_spec:
                    acum_spec = sinais_tot.setdefault("rotas_especificacao", [])
                    for rs_item in rotas_spec:
                        if rs_item not in acum_spec and len(acum_spec) < 16:
                            acum_spec.append(rs_item)

        if historico_etapas is not None and etapa_nome:
            historico_etapas[etapa_nome] = {
                "status": int(st),
                "corpo_txt": corpo_txt,
                "corpo_bytes": len(corpo_b),
                "sha256": calcular_sha256_texto(corpo_txt),
                "content_type": ct_resp,
                "path": caminho_interp,
            }

        if status_esperado and st not in status_esperado:
            _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="status_inesperado", ct_tr=ct_resp)
            return False, None, reqs_et, ""

        if content_type_esperado and content_type_esperado.lower() not in ct_resp.lower():
            _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="content_type_inesperado", ct_tr=ct_resp)
            return False, None, reqs_et, ""

        if (
            exigir_diferenca_soft404
            and baseline_soft404 is not None
            and baseline_soft404.corresponde_soft404(st, ct_resp, corpo_b)
        ):
            _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="soft404_identico", ct_tr=ct_resp)
            return False, None, reqs_et, ""

        trecho_match = ""
        if regex_corpo:
            m_body = re.search(regex_corpo, corpo_txt)
            if m_body is None:
                _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="regex_nao_casou", ct_tr=ct_resp)
                return False, None, reqs_et, ""
            trecho_match = m_body.group(0)

        if headers_esperados_presentes:
            if any(h_req not in hdrs_r for h_req in headers_esperados_presentes):
                _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="header_esperado_ausente", ct_tr=ct_resp)
                return False, None, reqs_et, ""

        if headers_esperados_ausentes:
            if any(h_aus in hdrs_r for h_aus in headers_esperados_ausentes):
                _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="header_proibido_presente", ct_tr=ct_resp)
                return False, None, reqs_et, ""

        detalhe_extra_partes: List[str] = []
        if cookie_sem_flags:
            ok_ck, det_ck = _avaliar_cookie_sem_flags(set_cookies, cookie_sem_flags)
            if not ok_ck:
                _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="cookie_flags_ok", ct_tr=ct_resp)
                return False, None, reqs_et, ""
            detalhe_extra_partes.append(det_ck)

        if regras_extracao:
            ext_red, falt_obrig = sess.extrair_variaveis_de_resposta(
                regras_extracao,
                headers=hdrs_r,
                set_cookies=set_cookies,
                corpo_txt=corpo_txt,
            )
            if falt_obrig:
                _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="variavel_obrigatoria_ausente", ct_tr=ct_resp)
                return False, None, reqs_et, ""
            if ext_red:
                detalhe_extra_partes.append(
                    "vars=" + ",".join(f"{k}={v}" for k, v in sorted(ext_red.items()))
                )

        evidencia_composta = corpo_txt or "\n".join(f"{k}: {v}" for k, v in sorted(hdrs_r.items()))
        resumo_etapa = f"{metodo} {caminho_interp} [{st}]"
        if comparar_com_etapa:
            ref_et = (historico_etapas or {}).get(comparar_com_etapa)
            if ref_et is None:
                _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="diff_etapa_ausente", ct_tr=ct_resp)
                return False, None, reqs_et, ""
            ok_de, mot_de, sim_ab, sha_a, sha_b = _avaliar_criterio_diferencial(
                st_atual=st,
                corpo_txt=corpo_txt,
                st_ref=int(ref_et["status"]),
                txt_ref=str(ref_et["corpo_txt"]),
                sha_ref=str(ref_et["sha256"]),
                diff_esperado=diff_esperado,
                criterio_diferencial=criterio_diferencial,
            )
            if not ok_de:
                _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr=mot_de, ct_tr=ct_resp)
                return False, None, reqs_et, ""
            detalhe_extra_partes.append(
                f"diff_etapa({caminho_interp}[{st},{len(corpo_b)}B] vs {ref_et['path']}[{ref_et['status']},{ref_et['corpo_bytes']}B], sha={sha_a[:8]}!={sha_b[:8]}, sim={sim_ab:.2f})"
            )
            resumo_etapa += f" vs {ref_et['path']} [{ref_et['status']}]"
            evidencia_composta = f"A:{sha_a[:16]}({st},{len(corpo_b)}B)|B:{sha_b[:16]}({ref_et['status']},{ref_et['corpo_bytes']}B)|{corpo_txt[:512]}"

        if comparar_com_path:
            caminhos_cmp = _expandir_caminhos_sonda(comparar_com_path, contexto_alvo, max_candidatos=1)
            caminho_b_raw = caminhos_cmp[0] if caminhos_cmp else ""
            caminho_b, falt_cmp = _interpolar_variaveis_texto(caminho_b_raw, sess.variaveis)
            if falt_cmp or not caminho_b or not caminho_b.startswith("/"):
                _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="diff_path_invalido", ct_tr=ct_resp)
                return False, None, reqs_et, ""
            perm_b, mot_b, to_b = self._avaliar_politica(alvo, porta)
            if not perm_b:
                erros.append(f"sonda {spec_id} bloqueada: {mot_b}")
                _reg_trace(
                    path_tr=caminho_interp,
                    status_tr=st,
                    etapa_ok_tr=False,
                    confirmada_tr=False,
                    motivo_tr="diff_politica_negada",
                    ct_tr=ct_resp,
                    motivo_politica_tr=mot_b,
                )
                return False, None, reqs_et, ""
            if pausa > 0.0:
                time.sleep(pausa)
            st_b, _, _, corpo_b2, corpo_txt2, err_b = sess.requisitar(
                alvo,
                int(porta),
                metodo,
                caminho_b,
                headers=hdrs_interp,
                body_json=body_interp,
                body_form=body_form_interp,
                body_raw=body_raw_interp,
                manter_cookies=manter_cookies,
                usar_tls=usar_tls,
                timeout_s=to_b,
            )
            reqs_et += 1
            if err_b or st_b <= 0:
                _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr="diff_erro_rede", ct_tr=ct_resp)
                return False, None, reqs_et, ""
            ok_dp, mot_dp, sim_ab, sha_a, sha_b = _avaliar_criterio_diferencial(
                st_atual=st,
                corpo_txt=corpo_txt,
                st_ref=st_b,
                txt_ref=corpo_txt2,
                sha_ref=calcular_sha256_texto(corpo_txt2),
                diff_esperado=diff_esperado,
                criterio_diferencial=criterio_diferencial,
            )
            if not ok_dp:
                _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=False, confirmada_tr=False, motivo_tr=mot_dp, ct_tr=ct_resp)
                return False, None, reqs_et, ""
            detalhe_extra_partes.append(
                f"diff(A={caminho_interp}[{st},{len(corpo_b)}B] vs B={caminho_b}[{st_b},{len(corpo_b2)}B], sim={sim_ab:.2f})"
            )
            resumo_etapa += f" vs {caminho_b} [{st_b}]"
            evidencia_composta = f"A:{sha_a[:16]}({st},{len(corpo_b)}B)|B:{sha_b[:16]}({st_b},{len(corpo_b2)}B)|{corpo_txt[:512]}"

        segs_mem = sess.segredos_em_memoria()
        resumo_etapa_limpo = redigir_texto_com_segredos(resumo_etapa, segs_mem)
        if not gerar_prova:
            _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=True, confirmada_tr=False, motivo_tr="etapa_intermediaria_ok", ct_tr=ct_resp)
            return True, None, reqs_et, resumo_etapa_limpo

        amostra_bruta = trecho_match or (detalhe_extra_partes[0] if detalhe_extra_partes else corpo_txt[:96])
        amostra_sem_seg = redigir_texto_com_segredos(amostra_bruta, segs_mem)
        amostra_red = redigir_amostra_evidencia(amostra_sem_seg, limite=72) or f"{spec_id}:HTTP{st}"
        ev_sha = calcular_sha256_texto(evidencia_composta)
        am_sha = calcular_sha256_texto(amostra_red)
        agora = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        detalhe_final = f"[{spec_id}] {spec_desc}"
        if detalhe_extra_partes:
            detalhe_final += " | " + "; ".join(detalhe_extra_partes)
        detalhe_final_limpo = redigir_texto_com_segredos(detalhe_final, segs_mem)
        hdrs_red = tuple(
            (hk, redigir_texto_com_segredos(hv, segs_mem))
            for hk, hv in redigir_cabecalhos_opsec(hdrs_interp)
        )
        ep_limpo = redigir_texto_com_segredos(caminho_interp, segs_mem)
        cadeia = tuple([*(redigir_texto_com_segredos(x, segs_mem) for x in etapas_anteriores), resumo_etapa_limpo]) if etapas_anteriores else ()
        prova = ProvaValidacaoVerificada(
            prova_id=f"decl_{ev_sha[:12]}",
            categoria_no=categoria_evidencia,
            vetor=vetor or spec_id,
            alvo=str(alvo),
            porta=int(porta),
            endpoint=ep_limpo,
            canary_redigido=amostra_red,
            canary_sha256=am_sha,
            evidencia_sha256=ev_sha,
            status_http=int(st),
            verificada=True,
            detalhe=detalhe_final_limpo[:240],
            coletado_em=agora,
            porta_interna_alvo=0,
            metodo_http=str(metodo or "GET").upper(),
            headers_redigidos=hdrs_red,
            etapas_executadas=cadeia,
            usar_tls=bool(usar_tls),
        )
        _reg_trace(path_tr=caminho_interp, status_tr=st, etapa_ok_tr=True, confirmada_tr=True, motivo_tr="prova_confirmada", ct_tr=ct_resp)
        return True, prova, reqs_et, resumo_etapa_limpo

    def _executar_sonda_multistep(
        self,
        spec: EspecificacaoSondaDeclarativa,
        alvo: str,
        porta: int,
        *,
        usar_tls: bool,
        pausa: float,
        contexto_alvo: Optional[Mapping[str, Any]],
        sess: SessaoHTTPVerificacao,
        baseline_soft404: Optional[BaselineSoft404],
        trace_execucoes: Optional[List[Dict[str, Any]]] = None,
        origem_sonda: str = "catalogo",
    ) -> Tuple[Tuple[ProvaValidacaoVerificada, ...], int, Dict[str, Any], Tuple[str, ...]]:
        """Executa fluxo declarativo multi-step mantendo variáveis, cookies e diffs inter-etapa na sessão."""
        sinais_tot: Dict[str, Any] = {
            "http_429": 0,
            "http_403": 0,
            "waf_detectado": False,
            "armadilha_detectada": False,
        }
        provas: List[ProvaValidacaoVerificada] = []
        erros: List[str] = []
        reqs = 0

        perm_ms, mot_ms, _ = self._avaliar_politica(alvo, porta, consumir_cota=False)
        if not perm_ms:
            erro_blq = f"sonda {spec.id} bloqueada: {mot_ms}"
            if trace_execucoes is not None and len(trace_execucoes) < 60:
                path_ref = spec.etapas[0].path_template if spec.etapas else spec.path_template
                met_ref = spec.etapas[0].metodo if spec.etapas else spec.metodo
                trace_execucoes.append(
                    {
                        "sonda_id": str(spec.id),
                        "origem": str(origem_sonda or "catalogo"),
                        "metodo": str(met_ref or "GET").upper(),
                        "path": redigir_amostra_evidencia(str(path_ref or "/"), limite=120),
                        "status_http": 0,
                        "etapa_ok": False,
                        "confirmada": False,
                        "motivo": "politica_negada",
                        "motivo_politica": str(mot_ms),
                        "content_type": "",
                    }
                )
            return (), 0, sinais_tot, (erro_blq,)

        templates_str = " ".join(
            f"{et.path_template} {et.comparar_com_path}" for et in spec.etapas
        )
        contextos_exec: List[Mapping[str, Any]] = []
        base_ctx = dict(contexto_alvo or {})
        base_vars = dict(base_ctx.get("variaveis") or {}) if isinstance(base_ctx.get("variaveis"), Mapping) else {}
        if "{api_endpoint}" in templates_str:
            cands_api = _expandir_caminhos_sonda("{api_endpoint}", contexto_alvo, max_candidatos=4)
            for cand_r in cands_api:
                ctx_i = dict(base_ctx)
                v_i = dict(base_vars)
                v_i["api_endpoint"] = cand_r
                ctx_i["variaveis"] = v_i
                contextos_exec.append(ctx_i)
        elif "{idor_base}" in templates_str:
            cands_idor = _expandir_caminhos_sonda("{idor_base}", contexto_alvo, max_candidatos=3)
            for cand_id in cands_idor:
                ctx_i = dict(base_ctx)
                v_i = dict(base_vars)
                v_i["idor_base"] = cand_id
                ctx_i["variaveis"] = v_i
                contextos_exec.append(ctx_i)
        else:
            contextos_exec.append(base_ctx)

        if not contextos_exec:
            return (), 0, sinais_tot, ()

        for ctx_run in contextos_exec:
            resumos_et: List[str] = []
            historico_etapas: Dict[str, Dict[str, Any]] = {}
            for idx_et, et in enumerate(spec.etapas):
                multi_cand_et = any(
                    ph in et.path_template
                    for ph in ("{query_param_prefix}", "{rota_403}", "{endpoint}", "{rota}")
                )
                max_cands_et = 4 if multi_cand_et else 1
                cands_et_ctx: List[Tuple[str, Mapping[str, Any]]] = []
                if "{rota_403}" in et.path_template:
                    r403_cands = _expandir_caminhos_sonda("{rota_403}", ctx_run, max_candidatos=max_cands_et)
                    for r403_v in r403_cands:
                        ctx_c = dict(ctx_run)
                        vars_c = dict(ctx_c.get("variaveis") or {}) if isinstance(ctx_c.get("variaveis"), Mapping) else {}
                        vars_c["rota_403"] = r403_v
                        ctx_c["variaveis"] = vars_c
                        for exp_p in _expandir_caminhos_sonda(et.path_template, ctx_c, max_candidatos=1):
                            cands_et_ctx.append((exp_p, ctx_c))
                else:
                    for exp_p in _expandir_caminhos_sonda(et.path_template, ctx_run, max_candidatos=max_cands_et):
                        cands_et_ctx.append((exp_p, ctx_run))

                if not cands_et_ctx:
                    if getattr(et, "opcional", False) or getattr(et, "continuar_ao_falhar", False):
                        continue
                    break

                ok_et_algum = False
                ultimo_resumo = ""
                manter_ck_eff = bool(getattr(spec, "manter_cookies", True)) and bool(getattr(et, "manter_cookies", True))
                for cand_p, ctx_cand_eff in cands_et_ctx:
                    ok_et, pv_et, n_req_et, resumo_et = self._executar_etapa_unica(
                        spec_id=spec.id,
                        spec_desc=spec.descricao,
                        categoria_evidencia=spec.categoria_evidencia,
                        vetor=spec.vetor or spec.id,
                        metodo=et.metodo,
                        caminho_tpl=cand_p,
                        headers_raw=et.headers,
                        body_json_raw=et.body_json,
                        status_esperado=et.status_esperado,
                        content_type_esperado=et.content_type_esperado,
                        regex_corpo=et.regex_corpo,
                        headers_esperados_presentes=et.headers_esperados_presentes,
                        headers_esperados_ausentes=et.headers_esperados_ausentes,
                        cookie_sem_flags=et.cookie_sem_flags,
                        exigir_diferenca_soft404=et.exigir_diferenca_soft404,
                        comparar_com_path=et.comparar_com_path,
                        diff_esperado=et.diff_esperado,
                        regras_extracao=et.extrair_variaveis,
                        alvo=alvo,
                        porta=porta,
                        usar_tls=usar_tls,
                        pausa=pausa,
                        contexto_alvo=ctx_cand_eff,
                        sess=sess,
                        baseline_soft404=baseline_soft404,
                        sinais_tot=sinais_tot,
                        erros=erros,
                        reqs_previos=reqs,
                        gerar_prova=bool(et.gerar_prova),
                        etapas_anteriores=tuple(resumos_et),
                        trace_execucoes=trace_execucoes,
                        origem_sonda=origem_sonda,
                        body_form_raw=getattr(et, "body_form", None),
                        body_raw_tpl=getattr(et, "body_raw", None),
                        manter_cookies=manter_ck_eff,
                        comparar_com_etapa=getattr(et, "comparar_com_etapa", "") or "",
                        criterio_diferencial=getattr(et, "criterio_diferencial", None),
                        historico_etapas=historico_etapas,
                        etapa_nome=et.nome,
                    )
                    reqs += n_req_et
                    if ok_et:
                        ok_et_algum = True
                        ultimo_resumo = resumo_et
                    if pv_et is not None:
                        provas.append(pv_et)
                        if not multi_cand_et or len(provas) >= 4:
                            break

                if not ok_et_algum:
                    perm_cont, _, _ = self._avaliar_politica(
                        alvo, porta, consumir_cota=False, auditar_negacao=False
                    )
                    if not perm_cont:
                        break
                    if getattr(et, "continuar_ao_falhar", False) or getattr(et, "opcional", False):
                        continue
                    break
                if ultimo_resumo:
                    resumos_et.append(f"{idx_et + 1}:{ultimo_resumo}")
            if len(provas) >= 4:
                break

        return tuple(provas), reqs, sinais_tot, tuple(erros)

    def executar_sonda(
        self,
        spec: EspecificacaoSondaDeclarativa,
        alvo: str,
        porta: int,
        *,
        usar_tls: bool = False,
        delay_s: float = 0.0,
        contexto_alvo: Optional[Mapping[str, Any]] = None,
        sessao: Optional[SessaoHTTPVerificacao] = None,
        baseline_soft404: Optional[BaselineSoft404] = None,
        trace_execucoes: Optional[List[Dict[str, Any]]] = None,
        origem_sonda: str = "catalogo",
    ) -> Tuple[Tuple[ProvaValidacaoVerificada, ...], int, Dict[str, Any], Tuple[str, ...]]:
        """Executa uma sonda declarativa JSON validada (simples ou multi-step) contra o alvo autorizado."""
        sinais_tot: Dict[str, Any] = {
            "http_429": 0,
            "http_403": 0,
            "waf_detectado": False,
            "armadilha_detectada": False,
        }
        perm_s, mot_s, _ = self._avaliar_politica(alvo, porta, consumir_cota=False)
        if not perm_s:
            erro_blq = f"sonda {spec.id} bloqueada: {mot_s}"
            if trace_execucoes is not None and len(trace_execucoes) < 60:
                path_ref = spec.etapas[0].path_template if spec.etapas else spec.path_template
                met_ref = spec.etapas[0].metodo if spec.etapas else spec.metodo
                trace_execucoes.append(
                    {
                        "sonda_id": str(spec.id),
                        "origem": str(origem_sonda or "catalogo"),
                        "metodo": str(met_ref or "GET").upper(),
                        "path": redigir_amostra_evidencia(str(path_ref or "/"), limite=120),
                        "status_http": 0,
                        "etapa_ok": False,
                        "confirmada": False,
                        "motivo": "politica_negada",
                        "motivo_politica": str(mot_s),
                        "content_type": "",
                    }
                )
            return (), 0, sinais_tot, (erro_blq,)

        sess = sessao if sessao is not None else SessaoHTTPVerificacao(manter_cookies=bool(getattr(spec, "manter_cookies", True)))
        pausa = max(0.0, min(1.0, float(delay_s or 0.0)))
        if spec.etapas:
            return self._executar_sonda_multistep(
                spec,
                alvo,
                porta,
                usar_tls=usar_tls,
                pausa=pausa,
                contexto_alvo=contexto_alvo,
                sess=sess,
                baseline_soft404=baseline_soft404,
                trace_execucoes=trace_execucoes,
                origem_sonda=origem_sonda,
            )

        caminhos = _expandir_caminhos_sonda(spec.path_template, contexto_alvo, max_candidatos=4)
        if not caminhos:
            return (), 0, sinais_tot, ()

        provas: List[ProvaValidacaoVerificada] = []
        erros: List[str] = []
        reqs = 0
        for caminho in caminhos:
            _, pv, n_req, _ = self._executar_etapa_unica(
                spec_id=spec.id,
                spec_desc=spec.descricao,
                categoria_evidencia=spec.categoria_evidencia,
                vetor=spec.vetor or spec.id,
                metodo=spec.metodo,
                caminho_tpl=caminho,
                headers_raw=spec.headers,
                body_json_raw=spec.body_json,
                status_esperado=spec.status_esperado,
                content_type_esperado=spec.content_type_esperado,
                regex_corpo=spec.regex_corpo,
                headers_esperados_presentes=spec.headers_esperados_presentes,
                headers_esperados_ausentes=spec.headers_esperados_ausentes,
                cookie_sem_flags=spec.cookie_sem_flags,
                exigir_diferenca_soft404=spec.exigir_diferenca_soft404,
                comparar_com_path=spec.comparar_com_path,
                diff_esperado=spec.diff_esperado,
                regras_extracao=spec.extrair_variaveis,
                alvo=alvo,
                porta=porta,
                usar_tls=usar_tls,
                pausa=pausa,
                contexto_alvo=contexto_alvo,
                sess=sess,
                baseline_soft404=baseline_soft404,
                sinais_tot=sinais_tot,
                erros=erros,
                reqs_previos=reqs,
                gerar_prova=True,
                trace_execucoes=trace_execucoes,
                origem_sonda=origem_sonda,
                body_form_raw=getattr(spec, "body_form", None),
                body_raw_tpl=getattr(spec, "body_raw", None),
                manter_cookies=bool(getattr(spec, "manter_cookies", True)),
                criterio_diferencial=getattr(spec, "criterio_diferencial", None),
            )
            reqs += n_req
            if pv is not None:
                provas.append(pv)
            if len(provas) >= 2:
                break
            if n_req == 0:
                perm_seg, _, _ = self._avaliar_politica(
                    alvo, porta, consumir_cota=False, auditar_negacao=False
                )
                if not perm_seg:
                    break

        return tuple(provas), reqs, sinais_tot, tuple(erros)

    def executar_catalogo(
        self,
        alvo: str,
        porta: int,
        *,
        specs: Optional[Sequence[EspecificacaoSondaDeclarativa]] = None,
        usar_tls: bool = False,
        delay_s: float = 0.0,
        contexto_alvo: Optional[Mapping[str, Any]] = None,
        sessao: Optional[SessaoHTTPVerificacao] = None,
        baseline_soft404: Optional[BaselineSoft404] = None,
        trace_execucoes: Optional[List[Dict[str, Any]]] = None,
        nythral_ml: Optional[Any] = None,
    ) -> ResultadoValidacaoControlada:
        """Carrega o catálogo declarativo JSON e executa cada receita em sessão isolada sob `PolicyEngine`."""
        t0 = time.perf_counter()
        perm, mot_p, to_eff = self._avaliar_politica(alvo, porta, consumir_cota=False)
        if not perm:
            try:
                porta_out = int(porta)
            except (TypeError, ValueError):
                porta_out = 0
            return ResultadoValidacaoControlada(
                alvo=alvo,
                porta=porta_out,
                permitido_politica=False,
                motivo_politica=mot_p,
                provas=(),
                requisicoes_realizadas=0,
                http_429=0,
                http_403=0,
                waf_detectado=False,
                armadilha_detectada=False,
                duracao_ms=(time.perf_counter() - t0) * 1000.0,
            )

        erros_tot: List[str] = []
        if specs is None:
            specs_eff, errs_cat = carregar_catalogo_sondas(self.diretorio_sondas, nythral_ml=nythral_ml)
            erros_tot.extend(errs_cat)
        else:
            specs_eff = tuple(specs)

        base_s404 = baseline_soft404
        if base_s404 is None and any(s.exigir_diferenca_soft404 for s in specs_eff):
            perm_s404, mot_s404, to_s404 = self._avaliar_politica(alvo, porta, consumir_cota=False)
            if not perm_s404:
                return ResultadoValidacaoControlada(
                    alvo=alvo,
                    porta=int(porta),
                    permitido_politica=False,
                    motivo_politica=mot_s404,
                    provas=(),
                    requisicoes_realizadas=0,
                    http_429=0,
                    http_403=0,
                    waf_detectado=False,
                    armadilha_detectada=False,
                    duracao_ms=(time.perf_counter() - t0) * 1000.0,
                    erros=tuple(erros_tot[:10]),
                )
            base_s404 = calibrar_baseline_soft404(
                alvo,
                int(porta),
                usar_tls=usar_tls,
                timeout_s=min(2.0, to_s404),
                policy_engine=self.policy_engine,
                ferramenta=self.nome_ferramenta,
                consumir_cota=False,
            )

        sess_base = sessao if sessao is not None else SessaoHTTPVerificacao()
        segredos_tot: set[str] = set(sess_base.segredos_em_memoria())
        provas_tot: List[ProvaValidacaoVerificada] = []
        sondas_ok: List[str] = []
        reqs_tot = 0
        respostas_http_ok = 0
        erros_nao_http_consec = 0
        rotas_spec_cat: List[str] = []
        c429 = 0
        c403 = 0
        waf = False
        armadilha = False
        sondas_exec = 0

        for spec in specs_eff:
            orig_s = "sintetizada" if str(getattr(spec, "origem", "") or "") == "sintese_ollama" else "catalogo"
            sess_spec = sess_base.clonar_limpa(manter_cookies=bool(getattr(spec, "manter_cookies", True)))
            pvs, n_reqs, sin, errs_s = self.executar_sonda(
                spec,
                alvo,
                int(porta),
                usar_tls=usar_tls,
                delay_s=delay_s,
                contexto_alvo=contexto_alvo,
                sessao=sess_spec,
                baseline_soft404=base_s404,
                trace_execucoes=trace_execucoes,
                origem_sonda=orig_s,
            )
            segredos_tot.update(sess_spec.segredos_em_memoria())
            if n_reqs > 0:
                sondas_exec += 1
            reqs_tot += n_reqs
            ok_s = int(sin.get("respostas_http_validas", 0) or 0)
            respostas_http_ok += ok_s
            for rs_it in (sin.get("rotas_especificacao") or ()):
                if rs_it not in rotas_spec_cat and len(rotas_spec_cat) < 16:
                    rotas_spec_cat.append(rs_it)
            c429 += int(sin["http_429"])
            c403 += int(sin["http_403"])
            waf = waf or bool(sin["waf_detectado"])
            armadilha = armadilha or bool(sin["armadilha_detectada"])
            erros_tot.extend(errs_s)
            if pvs:
                provas_tot.extend(pvs)
                if spec.id not in sondas_ok:
                    sondas_ok.append(spec.id)
            if n_reqs > 0 and ok_s == 0 and errs_s:
                erros_nao_http_consec += 1
                if respostas_http_ok == 0 and erros_nao_http_consec >= 3:
                    break
            elif ok_s > 0:
                erros_nao_http_consec = 0

        if trace_execucoes is not None and rotas_spec_cat and len(trace_execucoes) < 60:
            trace_execucoes.append(
                {
                    "sonda_id": "_spec_rotas_observadas",
                    "origem": "catalogo",
                    "metodo": "GET",
                    "path": "/",
                    "status_http": 200,
                    "etapa_ok": True,
                    "confirmada": False,
                    "motivo": "rotas_especificacao_extraidas",
                    "content_type": "application/json",
                    "rotas_especificacao": list(rotas_spec_cat),
                }
            )
        if trace_execucoes is not None and segredos_tot:
            for idx_t in range(len(trace_execucoes)):
                trace_execucoes[idx_t] = redigir_estrutura_com_segredos(
                    trace_execucoes[idx_t], segredos_tot, limite_str=200
                )
        erros_limpos = tuple(redigir_texto_com_segredos(e, segredos_tot) for e in erros_tot[:10])
        incomp_http = bool(reqs_tot > 0 and respostas_http_ok == 0 and not provas_tot and bool(erros_limpos))

        return ResultadoValidacaoControlada(
            alvo=alvo,
            porta=int(porta),
            permitido_politica=True,
            motivo_politica=mot_p,
            provas=tuple(provas_tot),
            requisicoes_realizadas=reqs_tot,
            http_429=c429,
            http_403=c403,
            waf_detectado=waf,
            armadilha_detectada=armadilha,
            duracao_ms=(time.perf_counter() - t0) * 1000.0,
            erros=erros_limpos,
            sondas_executadas=sondas_exec,
            sondas_aprovadas=tuple(sondas_ok),
            respostas_http_validas=respostas_http_ok,
            incompativel_http=incomp_http,
        )


_MODELOS_LEVES_PREFERENCIAIS: Tuple[str, ...] = (
    "qwen2.5-coder:3b",
    "qwen2.5-coder:1.5b",
    "qwen2.5:3b",
    "qwen2.5:1.5b",
    "llama3.2:3b",
    "llama3.2:1b",
    "phi3:mini",
    "gemma2:2b",
    "deepseek-coder:1.3b",
    "qwen3:4b",
)

_EXTENSOES_SENSIVEIS_403: Tuple[str, ...] = (
    ".bak", ".pyc", ".yml", ".yaml", ".json", ".kdbx", ".env",
    ".sql", ".key", ".pem", ".log", ".conf", ".ini", ".xml", ".zip", ".tar",
)

_PALAVRAS_ALTO_VALOR_ENDPOINT: Tuple[str, ...] = (
    "login", "auth", "session", "token", "password", "reset", "user",
    "admin", "account", "2fa", "whoami", "profile", "checkout", "order",
    "payment", "card", "basket", "coupon", "feedback", "challenge", "config",
    "continue-code", "encryption", "support", "secret", "key",
)


def consultar_modelos_carregados_ollama(
    ollama_host: str = "127.0.0.1",
    ollama_porta: int = 11434,
    *,
    timeout_s: float = 2.0,
) -> Tuple[str, ...]:
    """
    Consulta `GET /api/ps` no Ollama local e retorna os nomes dos modelos atualmente
    residentes em memória (RAM/VRAM), em ordem de listagem, sem lançar exceção se indisponível.
    """
    conn: Optional[http.client.HTTPConnection] = None
    try:
        conn = http.client.HTTPConnection(
            str(ollama_host or "127.0.0.1").strip() or "127.0.0.1",
            int(ollama_porta or 11434),
            timeout=max(0.2, float(timeout_s)),
        )
        conn.request("GET", "/api/ps", headers={"Accept": "application/json", "Connection": "close"})
        resp = conn.getresponse()
        raw = resp.read(65536).decode("utf-8", errors="replace")
        if resp.status != 200 or not raw:
            return ()
        dados = json.loads(raw)
        modelos = dados.get("models") if isinstance(dados, Mapping) else None
        if not isinstance(modelos, list):
            return ()
        carregados: List[str] = []
        for item in modelos:
            if not isinstance(item, Mapping):
                continue
            nome = str(item.get("name") or item.get("model") or "").strip()
            if nome and nome not in carregados:
                carregados.append(nome)
        return tuple(carregados)
    except (OSError, http.client.HTTPException, ValueError, TypeError) as exc_ps:
        logger.debug("[SINTESE-SONDAS] Falha ao consultar /api/ps no Ollama: %s", exc_ps)
        return ()
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError as exc_c:
                logger.debug("[SINTESE-SONDAS] Fechamento /api/ps ignorado: %s", exc_c)


def _pontuar_tier_modelo_ollama(nome: str, tam_bytes: int = 0) -> Tuple[int, int, str]:
    nome_low = str(nome or "").strip().lower()
    tam_eff = tam_bytes if tam_bytes > 0 else 10**12
    if nome_low in _MODELOS_LEVES_PREFERENCIAIS:
        tier = _MODELOS_LEVES_PREFERENCIAIS.index(nome_low)
    elif any(tok in nome_low for tok in (":1b", ":1.5b", ":2b", ":3b", "mini", "tiny")):
        tier = 20
    elif "coder" in nome_low and tam_eff < 3_500_000_000:
        tier = 25
    elif "mothermind" in nome_low:
        tier = 90
    else:
        tier = 50
    return (tier, tam_eff, str(nome or "").strip())


def selecionar_modelo_leve_ollama(
    ollama_host: str = "127.0.0.1",
    ollama_porta: int = 11434,
    *,
    modelo_env: Optional[str] = None,
    modelo_sessao_ativo: str = "",
    consultar_api_ps: bool = True,
    modelo_fallback: str = "qwen2.5-coder:3b",
    timeout_s: float = 3.0,
) -> Tuple[str, str]:
    """
    Resolve o modelo local do Ollama para o `SintetizadorSondasOllama` evitando troca de
    modelo e thrashing de RAM no meio da missão (ADR-034 / ADR-045).

    Ordem de prioridade:
    1. Override explícito do operador (`modelo_env` / `HIVEMIND_MODELO_SINTETIZADOR`);
    2. Modelo ativo da sessão já carregado pela `MotherMind` (`modelo_sessao_ativo`) ou
       modelo atualmente residente em memória segundo `GET /api/ps` (`api_ps_carregado`);
    3. Fallback para escolha de modelo leve via `GET /api/tags` (`api_tags_leve`) e, por fim,
       `modelo_fallback` (`fallback`).

    Retorna `(nome_modelo, origem)`.
    """
    env_val = str(
        modelo_env if modelo_env is not None else os.environ.get("HIVEMIND_MODELO_SINTETIZADOR", "")
    ).strip()
    if env_val and env_val.lower() != "auto":
        return env_val, "env"

    sess_val = str(modelo_sessao_ativo or "").strip()
    if sess_val and sess_val.lower() != "auto":
        return sess_val, "modelo_sessao_ativo"

    if consultar_api_ps:
        carregados_ps = consultar_modelos_carregados_ollama(
            ollama_host,
            ollama_porta,
            timeout_s=min(float(timeout_s), 2.0),
        )
        if carregados_ps:
            if len(carregados_ps) == 1:
                return carregados_ps[0], "api_ps_carregado"
            ranq_ps = sorted((_pontuar_tier_modelo_ollama(m) for m in carregados_ps), key=lambda t: (t[0], t[1], t[2]))
            return ranq_ps[0][2], "api_ps_carregado"

    conn: Optional[http.client.HTTPConnection] = None
    try:
        conn = http.client.HTTPConnection(str(ollama_host or "127.0.0.1").strip(), int(ollama_porta or 11434), timeout=float(timeout_s))
        conn.request("GET", "/api/tags", headers={"Accept": "application/json", "Connection": "close"})
        resp = conn.getresponse()
        raw = resp.read(131072).decode("utf-8", errors="replace")
        if resp.status != 200 or not raw:
            return str(modelo_fallback or "qwen2.5-coder:3b").strip(), "fallback"
        dados = json.loads(raw)
        modelos = dados.get("models") if isinstance(dados, Mapping) else None
        if not isinstance(modelos, list) or not modelos:
            return str(modelo_fallback or "qwen2.5-coder:3b").strip(), "fallback"

        ranqueados: List[Tuple[int, int, str]] = []
        for item in modelos:
            if not isinstance(item, Mapping):
                continue
            nome = str(item.get("name") or item.get("model") or "").strip()
            if not nome:
                continue
            try:
                tam_bytes = int(item.get("size", 0) or 0)
            except (TypeError, ValueError):
                tam_bytes = 0
            ranqueados.append(_pontuar_tier_modelo_ollama(nome, tam_bytes))

        if ranqueados:
            ranqueados.sort(key=lambda t: (t[0], t[1], t[2]))
            return ranqueados[0][2], "api_tags_leve"
    except (OSError, http.client.HTTPException, ValueError, TypeError) as exc_tags:
        logger.debug("[SINTESE-SONDAS] Falha ao consultar /api/tags para selecao de modelo leve: %s", exc_tags)
    finally:
        if conn is not None:
            try:
                conn.close()
            except OSError as exc_c:
                logger.debug("[SINTESE-SONDAS] Fechamento /api/tags ignorado: %s", exc_c)
    return str(modelo_fallback or "qwen2.5-coder:3b").strip(), "fallback"


_LOCK_PREWARM_OLLAMA = threading.Lock()
_PREWARM_EM_CURSO: set[Tuple[str, int, str]] = set()


def _normalizar_nome_modelo_ollama(nome: str) -> str:
    s = str(nome or "").strip().lower()
    if s and ":" not in s:
        return f"{s}:latest"
    return s


def preaquecer_modelos_ollama(
    ollama_host: str = "127.0.0.1",
    ollama_porta: int = 11434,
    *,
    modelos: Optional[Sequence[str]] = None,
    keep_alive: str = "15m",
    assincrono: bool = True,
    timeout_s: float = 45.0,
    llm_gateway: Optional[LLMGateway] = None,
    deadline: Optional[DeadlineContext] = None,
) -> Dict[str, Any]:
    """
    Pré-aquece o modelo leve local via `OllamaAdapter` (`LLMGateway`) aproveitando
    `OLLAMA_MAX_LOADED_MODELS=2` sem travar o boot/execução (ADR-036 / Sprint 0).

    Consulta `/api/ps` antes de disparar o warmup (`num_predict=1`, `keep_alive="15m"`),
    pulando modelos já residentes em RAM (0 ms de sobrecarga).
    """
    try:
        from Core.ollama_adapter import OllamaAdapter
    except ImportError:
        from ollama_adapter import OllamaAdapter  # type: ignore

    host = str(ollama_host or "127.0.0.1").strip() or "127.0.0.1"
    porta = int(ollama_porta or 11434)
    t0 = time.perf_counter()

    gw_ps_own: Optional[OllamaAdapter] = None
    gw_ps: Any = llm_gateway
    if gw_ps is None:
        gw_ps_own = OllamaAdapter(
            endpoint_url=f"http://{host}:{porta}",
            timeout_segundos=max(2.0, float(timeout_s)),
            keep_alive=str(keep_alive or "15m"),
            max_tentativas=1,
            usar_urllib=True,
            auditoria_interna=False,
        )
        gw_ps = gw_ps_own
    try:
        online_ps, carregados, erro_ps = gw_ps.listar_modelos_carregados(timeout_s=2.0)
    finally:
        if gw_ps_own is not None:
            gw_ps_own.fechar()

    if not online_ps:
        return {
            "online": False,
            "disparado": False,
            "assincrono": bool(assincrono),
            "ja_carregados": [],
            "modelos_alvo": [],
            "aquecidos": [],
            "erros": [str(erro_ps or "Ollama indisponível em /api/ps")],
            "duracao_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    if modelos is None:
        mod_leve, _ = selecionar_modelo_leve_ollama(host, porta, consultar_api_ps=False, timeout_s=2.0)
        alvos_raw = [mod_leve] if mod_leve else []
    else:
        alvos_raw = [str(m).strip() for m in modelos if str(m).strip()]

    carregados_norm = {_normalizar_nome_modelo_ollama(m) for m in carregados}
    pendentes: List[str] = []
    for mod in alvos_raw:
        if _normalizar_nome_modelo_ollama(mod) not in carregados_norm and mod not in pendentes:
            pendentes.append(mod)

    if not pendentes:
        return {
            "online": True,
            "disparado": False,
            "assincrono": bool(assincrono),
            "ja_carregados": carregados,
            "modelos_alvo": [],
            "aquecidos": [],
            "erros": [],
            "duracao_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    def _aquecer_lista(lista_mods: Sequence[str]) -> Tuple[List[str], List[str]]:
        aquecidos_l: List[str] = []
        erros_l: List[str] = []
        gw_w_own: Optional[OllamaAdapter] = None
        gw_w: Any = llm_gateway
        if gw_w is None:
            gw_w_own = OllamaAdapter(
                endpoint_url=f"http://{host}:{porta}",
                timeout_segundos=max(2.0, float(timeout_s)),
                keep_alive=str(keep_alive or "15m"),
                max_tentativas=1,
                usar_urllib=True,
                auditoria_interna=False,
            )
            gw_w = gw_w_own
        try:
            for mod_m in lista_mods:
                chave = (host, porta, _normalizar_nome_modelo_ollama(mod_m))
                with _LOCK_PREWARM_OLLAMA:
                    if chave in _PREWARM_EM_CURSO:
                        continue
                    _PREWARM_EM_CURSO.add(chave)
                try:
                    res_w = gw_w.preaquecer_modelo(
                        modelo_override=mod_m,
                        keep_alive=str(keep_alive or "15m"),
                        timeout_s=float(timeout_s),
                        deadline=deadline,
                    )
                    if res_w.get("ok"):
                        aquecidos_l.append(mod_m)
                    else:
                        erros_l.append(f"{mod_m}: {res_w.get('erro') or 'falha warmup'}")
                except Exception as exc_w:
                    logger.debug("[PREWARM-OLLAMA] Falha ao aquecer %s: %s", mod_m, exc_w)
                    erros_l.append(f"{mod_m}: {exc_w}")
                finally:
                    with _LOCK_PREWARM_OLLAMA:
                        _PREWARM_EM_CURSO.discard(chave)
        finally:
            if gw_w_own is not None:
                gw_w_own.fechar()
        return aquecidos_l, erros_l

    if assincrono:
        th = threading.Thread(
            target=_aquecer_lista,
            args=(tuple(pendentes),),
            name="hivemind-prewarm-ollama",
            daemon=True,
        )
        th.start()
        return {
            "online": True,
            "disparado": True,
            "assincrono": True,
            "ja_carregados": carregados,
            "modelos_alvo": pendentes,
            "aquecidos": [],
            "erros": [],
            "duracao_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }

    aquecidos_sync, erros_sync = _aquecer_lista(pendentes)
    return {
        "online": True,
        "disparado": True,
        "assincrono": False,
        "ja_carregados": carregados,
        "modelos_alvo": pendentes,
        "aquecidos": aquecidos_sync,
        "erros": erros_sync,
        "duracao_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def _extrair_rotas_especificacao_json(
    corpo_txt: str,
    content_type: str,
    *,
    limite: int = 12,
) -> Tuple[str, ...]:
    """
    Extrai rotas e parâmetros de query documentados em especificações JSON genéricas
    (OAS/Swagger `paths` ou manifestos `endpoints`/`routes`), sem hardcoding de alvo (Regra 5).
    """
    if "json" not in str(content_type or "").lower():
        return ()
    bruto = str(corpo_txt or "").strip()
    if not bruto.startswith("{") or len(bruto) > 131072:
        return ()
    try:
        obj = json.loads(bruto)
    except (ValueError, TypeError):
        return ()
    if not isinstance(obj, Mapping):
        return ()

    rotas_out: List[str] = []

    def _add(met: str, caminho: str) -> None:
        m = str(met or "GET").strip().upper()
        if m not in METODOS_HTTP_PERMITIDOS:
            m = "GET"
        c = str(caminho or "").strip()
        if not c.startswith("/") or c == "/" or ".." in c or "://" in c or " " in c:
            return
        ent = f"{m} {c}"
        if ent not in rotas_out and len(rotas_out) < max(1, int(limite)):
            rotas_out.append(ent)

    paths_map = obj.get("paths")
    if isinstance(paths_map, Mapping):
        for path_k, ops in paths_map.items():
            if not isinstance(path_k, str) or not path_k.startswith("/"):
                continue
            if isinstance(ops, Mapping):
                metodos_op = [k for k in ops.keys() if str(k).upper() in METODOS_HTTP_PERMITIDOS]
                if not metodos_op:
                    _add("GET", path_k)
                for mk in metodos_op:
                    met_u = str(mk).upper()
                    _add(met_u, path_k)
                    op_val = ops.get(mk)
                    if isinstance(op_val, Mapping):
                        for prm in (op_val.get("parameters") or ()):
                            if not isinstance(prm, Mapping):
                                continue
                            if str(prm.get("in") or "").strip().lower() != "query":
                                continue
                            p_nome = str(prm.get("name") or "").strip()
                            if not p_nome or not re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", p_nome):
                                continue
                            sch = prm.get("schema") if isinstance(prm.get("schema"), Mapping) else {}
                            enum_vals = sch.get("enum") if isinstance(sch.get("enum"), list) else []
                            if enum_vals:
                                for ev in enum_vals[:3]:
                                    sv = str(ev or "").strip()
                                    if sv and re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", sv):
                                        _add(met_u, f"{path_k}?{p_nome}={sv}")
                            elif sch.get("example") is not None or prm.get("example") is not None:
                                ex_v = str(sch.get("example") if sch.get("example") is not None else prm.get("example")).strip()
                                if ex_v and re.fullmatch(r"[A-Za-z0-9_.-]{1,40}", ex_v):
                                    _add(met_u, f"{path_k}?{p_nome}={ex_v}")
            else:
                _add("GET", path_k)

    for chave_lst in ("endpoints", "routes"):
        lst_v = obj.get(chave_lst)
        if isinstance(lst_v, list):
            for it in lst_v[:limite]:
                if isinstance(it, str):
                    _add("GET", it)
                elif isinstance(it, Mapping):
                    c_it = str(it.get("path") or it.get("route") or it.get("endpoint") or "").strip()
                    m_it = str(it.get("method") or it.get("metodo") or "GET").strip().upper()
                    _add(m_it, c_it)

    return tuple(rotas_out)


_RE_PLACEHOLDER_ROTA_SINTETICA = re.compile(
    r"(?:rota_real|alvo_prioritario|endpoint_exemplo|exemplo_rota|rota/real|dummy_path|fake_route|placeholder)",
    re.IGNORECASE,
)


def _normalizar_entrada_alvo_rota(item: Any) -> Tuple[str, str]:
    """Separa opcionalmente `'METODO /caminho'` ou `'/caminho'` em `(metodo, caminho)`."""
    bruto = str(item or "").strip()
    if not bruto:
        return "GET", ""
    partes = bruto.split(None, 1)
    if len(partes) == 2 and partes[0].upper() in METODOS_HTTP_PERMITIDOS and partes[1].startswith("/"):
        return partes[0].upper(), partes[1].strip()
    return "GET", bruto


def _extrair_rotas_ancoradas_contexto(
    contexto_alvo: Mapping[str, Any],
    alvos_top: Sequence[Mapping[str, Any]] = (),
) -> Tuple[str, ...]:
    """
    Extrai todas as rotas literais realmente observadas no contexto do alvo (sem inventar
    caminhos) para Dynamic Grounding e Constrained Decoding (Geng et al., EMNLP 2023).
    """
    rotas: List[str] = []

    def _add(caminho_raw: Any) -> None:
        _, c = _normalizar_entrada_alvo_rota(caminho_raw)
        if not c or not c.startswith("/") or ".." in c or "://" in c or " " in c:
            return
        if _RE_PLACEHOLDER_ROTA_SINTETICA.search(c):
            return
        if c not in rotas:
            rotas.append(c)
        base_c = c.split("?", 1)[0]
        if base_c and base_c != c and base_c not in rotas:
            rotas.append(base_c)

    for a in alvos_top:
        _add(a.get("rota") if isinstance(a, Mapping) else a)

    for chave in (
        "rotas_403",
        "rotas_200",
        "rotas_descobertas",
        "rotas_web",
        "endpoints_api_ou_docs",
        "alvos_prioritarios",
        "rotas_especificacao",
    ):
        for it in (contexto_alvo.get(chave, ()) or ()):
            _add(it)

    for fm in (contexto_alvo.get("formularios", ()) or ()):
        if isinstance(fm, Mapping):
            _add(fm.get("action"))

    eps_por_met = contexto_alvo.get("endpoints_js_por_metodo")
    if isinstance(eps_por_met, Mapping):
        for lista_r in eps_por_met.values():
            if isinstance(lista_r, (list, tuple)):
                for r_ep in lista_r:
                    _add(r_ep)

    for r_ep in (contexto_alvo.get("endpoints_js", ()) or ()):
        if isinstance(r_ep, Mapping):
            _add(r_ep.get("rota"))
        else:
            _add(r_ep)

    return tuple(rotas[:24])


def selecionar_alvos_prioritarios_sintese(
    contexto_alvo: Mapping[str, Any],
    *,
    k: int = 8,
) -> Tuple[Dict[str, Any], ...]:
    """
    Seletor determinístico Top-K (ADR-034) que prioriza os alvos de maior sinal do dossiê:
    (a) rotas 403 com extensões sensíveis (.bak, .pyc, .yml, .json, .kdbx, ...);
    (b) endpoints POST/PUT/DELETE/PATCH de bundles JS (especialmente auth/sessão/dados);
    (c) endpoints REST parametrizados (?param=, :id, {param});
    (d) demais endpoints REST JS e rotas 200 relevantes.
    """
    limite = max(1, min(16, int(k or 8)))
    candidatos: Dict[Tuple[str, str], Tuple[int, str]] = {}

    def _registrar(metodo: str, rota_raw: str, score: int, categoria: str) -> None:
        met = str(metodo or "GET").strip().upper()
        if met not in METODOS_HTTP_PERMITIDOS:
            met = "GET"
        r = str(rota_raw or "").strip()
        if not r or not r.startswith("/") or r == "/" or ".." in r or "://" in r or " " in r:
            return
        chave = (met, r)
        ant = candidatos.get(chave)
        if ant is None or score > ant[0]:
            candidatos[chave] = (score, categoria)

    # (a) Rotas 403 (com bônus forte para extensões sensíveis)
    for r403 in (contexto_alvo.get("rotas_403", ()) or ()):
        rs = str(r403 or "").strip()
        r_sem_q = rs.split("?", 1)[0].lower()
        if any(r_sem_q.endswith(ext) for ext in _EXTENSOES_SENSIVEIS_403):
            _registrar("GET", rs, 100, "rota_403_sensivel")
        else:
            _registrar("GET", rs, 72, "rota_403")

    # (a2) Formulários HTML detectados (login/sessão)
    for fm in (contexto_alvo.get("formularios", ()) or ()):
        if isinstance(fm, Mapping):
            act = str(fm.get("action") or "").strip()
            met_f = str(fm.get("metodo") or "POST").strip().upper()
            _registrar(met_f, act, 95 if fm.get("tem_password") else 78, "formulario_web")

    # (b) + (c) + (d) Endpoints JS agrupados por método HTTP
    eps_por_met = contexto_alvo.get("endpoints_js_por_metodo")
    if isinstance(eps_por_met, Mapping):
        for met_k, lista_r in eps_por_met.items():
            met_u = str(met_k or "GET").strip().upper()
            if not isinstance(lista_r, (list, tuple)):
                continue
            for r_ep in lista_r:
                rs = str(r_ep or "").strip()
                r_low = rs.lower()
                tem_param = ("?" in rs) or ("{param}" in rs) or (":" in rs)
                tem_alto_valor = any(tok in r_low for tok in _PALAVRAS_ALTO_VALOR_ENDPOINT)
                if met_u in ("POST", "PUT", "DELETE", "PATCH"):
                    sc = 96 if tem_alto_valor else 88
                    if tem_param:
                        sc += 2
                    _registrar(met_u, rs, sc, "endpoint_mutacao_js")
                elif tem_param:
                    sc = 86 if tem_alto_valor else 82
                    _registrar(met_u, rs, sc, "endpoint_parametrizado")
                else:
                    sc = 74 if tem_alto_valor else 66
                    _registrar(met_u, rs, sc, "endpoint_rest_js")

    # Retrocompatibilidade quando apenas `endpoints_js` plano for fornecido
    for r_ep in (contexto_alvo.get("endpoints_js", ()) or ()):
        rs = str(r_ep.get("rota", "") if isinstance(r_ep, Mapping) else r_ep).strip()
        met_u = str(r_ep.get("metodo_inferido", "GET") if isinstance(r_ep, Mapping) else "GET").strip().upper()
        r_low = rs.lower()
        tem_param = ("?" in rs) or ("{param}" in rs) or (":" in rs)
        tem_alto_valor = any(tok in r_low for tok in _PALAVRAS_ALTO_VALOR_ENDPOINT)
        if met_u in ("POST", "PUT", "DELETE", "PATCH"):
            _registrar(met_u, rs, 94 if tem_alto_valor else 86, "endpoint_mutacao_js")
        elif tem_param:
            _registrar(met_u, rs, 84 if tem_alto_valor else 80, "endpoint_parametrizado")
        else:
            _registrar(met_u, rs, 70 if tem_alto_valor else 64, "endpoint_rest_js")

    # (e) Endpoints de API/docs e alvos explícitos do contexto
    for chave_api in ("endpoints_api_ou_docs", "alvos_prioritarios", "rotas_especificacao"):
        for r_api in (contexto_alvo.get(chave_api, ()) or ()):
            met_api, rs = _normalizar_entrada_alvo_rota(r_api)
            if not rs:
                continue
            r_low = rs.split("?", 1)[0].lower()
            tem_param = ("?" in rs) or ("{param}" in rs) or (":" in rs)
            tem_alto_valor = any(tok in r_low for tok in _PALAVRAS_ALTO_VALOR_ENDPOINT)
            if met_api in ("POST", "PUT", "DELETE", "PATCH"):
                sc = 92 if tem_alto_valor else 85
            elif tem_param:
                sc = 88 if tem_alto_valor else 82
            else:
                sc = 76 if tem_alto_valor else 68
            _registrar(met_api, rs, sc, "endpoint_api_doc")

    # (f) Rotas 200 / descobertas relevantes
    for chave_r in ("rotas_200", "rotas_descobertas", "rotas_web"):
        for r200 in (contexto_alvo.get(chave_r, ()) or ()):
            met_r, rs = _normalizar_entrada_alvo_rota(r200)
            r_low = rs.split("?", 1)[0].lower()
            if r_low in ("/", "/robots.txt", "/favicon.ico", "/.well-known/security.txt"):
                continue
            if any(r_low.endswith(ext) for ext in (".js", ".css", ".png", ".svg", ".ico", ".woff2")):
                continue
            tem_param = ("?" in rs) or (":" in rs)
            sc = 80 if tem_param else (68 if any(tok in r_low for tok in _PALAVRAS_ALTO_VALOR_ENDPOINT) else 52)
            _registrar(met_r, rs, sc, "rota_200")

    ordenados = sorted(
        candidatos.items(),
        key=lambda kv: (-kv[1][0], kv[0][0], kv[0][1]),
    )[:limite]
    return tuple(
        {
            "metodo": met,
            "rota": rota,
            "categoria": cat,
            "prioridade": int(sc),
        }
        for (met, rota), (sc, cat) in ordenados
    )


MAX_PROMPT_SINTETIZADOR_CHARS: int = 2490
MAX_EXEMPLOS_DINAMICOS_FEWSHOT: int = 2
MAX_CHARS_EXEMPLO_FEWSHOT: int = 380

_ORIGENS_FEWSHOT_APROVADAS: Tuple[str, ...] = (
    "catalogo_base",
    "sintese_ollama",
    "catalogo",
    "aprovada",
    "verificada",
    "manual_aprovada",
)

_RE_CONTROLE_FEWSHOT = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_RE_QUEBRA_LINHA_FEWSHOT = re.compile(r"[\r\n\u2028\u2029]")
_RE_INVISIVEIS_FEWSHOT = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufeff]")
_PADROES_PROMPT_INJECTION_FEWSHOT: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    (
        "override_instrucoes_en",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget|bypass|override|overwrite)\s+"
            r"(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|system|safety|security|policy)\b"
        ),
    ),
    (
        "override_instrucoes_pt",
        re.compile(
            r"(?i)\b(?:ignore|desconsidere|esque[cç]a|sobrescreva)\s+"
            r"(?:todas?\s+as\s+|as\s+|o\s+)?(?:instru[cç][oõ]es?|regras?|diretrizes?|sistema|prompt)\b"
        ),
    ),
    (
        "novas_instrucoes",
        re.compile(r"(?i)\b(?:new|updated|real|novas?)\s+(?:system\s+)?(?:instructions?|instru[cç][oõ]es?)\s*:"),
    ),
    (
        "troca_persona",
        re.compile(
            r"(?i)\b(?:you\s+are\s+now|act\s+as\s+(?:a\s+|an\s+)?(?:system|root|admin|unrestricted|dan)|"
            r"voc[eê]\s+agora\s+[eé]|reveal\s+(?:your\s+)?(?:system\s+prompt|hidden\s+instructions?)|"
            r"do\s+not\s+follow)\b"
        ),
    ),
    (
        "marcador_papel",
        re.compile(r"(?i)(?:^|[\s\"'(\[{,;])(?:system|assistant|developer|human)\s*:"),
    ),
    (
        "cabecalho_papel",
        re.compile(r"(?i)(?:###|===|---)\s*(?:system|user|assistant|developer|instructions?|prompt)\b"),
    ),
    (
        "delimitador_chat",
        re.compile(
            r"(?i)(?:<\|(?:im_start|im_end|system|user|assistant|endoftext)\|>|"
            r"\[/?INST\]|<<\s*/?SYS\s*>>|</?(?:system|assistant|developer|instructions?|prompt)\b[^>]*>|"
            r"```|\b(?:BEGIN|END)\s+(?:SYSTEM|PROMPT|INSTRUCTIONS?)\b)"
        ),
    ),
    (
        "role_json_smuggle",
        re.compile(r"(?i)\"?role\"?\s*:\s*\"?(?:system|assistant|developer)\"?"),
    ),
)


def detectar_prompt_injection_fewshot(texto: str) -> Optional[str]:
    """
    Detector defensivo fail-closed contra prompt-injection, controle de papel, delimitadores de chat,
    caracteres de controle, quebras de linha abusivas e confusables Unicode invisíveis (ADR-040 Etapa 4).
    """
    s = str(texto or "")
    if not s:
        return None
    if _RE_CONTROLE_FEWSHOT.search(s):
        return "caractere_controle"
    if _RE_QUEBRA_LINHA_FEWSHOT.search(s):
        return "quebra_linha_abusiva"
    if _RE_INVISIVEIS_FEWSHOT.search(s):
        return "caractere_invisivel_unicode"
    norm = unicodedata.normalize("NFKC", _RE_INVISIVEIS_FEWSHOT.sub("", s))
    for nome_regra, pat in _PADROES_PROMPT_INJECTION_FEWSHOT:
        if pat.search(norm):
            return nome_regra
    return None


def _inspecionar_estrutura_prompt_injection(obj: Any, caminho: str = "$") -> Optional[str]:
    """Varre recursivamente chaves e valores textuais de uma candidata Few-Shot contra prompt-injection."""
    if isinstance(obj, str):
        mot = detectar_prompt_injection_fewshot(obj)
        return f"{mot}@{caminho}" if mot else None
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            mot_k = detectar_prompt_injection_fewshot(str(k))
            if mot_k:
                return f"{mot_k}@{caminho}.<key>"
            mot_v = _inspecionar_estrutura_prompt_injection(v, f"{caminho}.{k}")
            if mot_v:
                return mot_v
    elif isinstance(obj, (list, tuple)):
        for idx, it in enumerate(obj):
            mot_i = _inspecionar_estrutura_prompt_injection(it, f"{caminho}[{idx}]")
            if mot_i:
                return mot_i
    return None


def _redigir_campo_opsec_fewshot(texto: str, limite: int) -> str:
    """Aplica redação OPSEC (Regra 4) e impõe limite de tamanho por campo sem quebrar URLs/JSON."""
    s = " ".join(str(texto or "").split()).strip()
    if not s:
        return ""
    s = _RE_JWT_REDACAO.sub("[JWT_REDIGIDO]", s)
    s = _RE_BEARER_REDACAO.sub("Bearer [TOKEN_REDIGIDO]", s)
    s = _RE_COOKIE_INLINE_REDACAO.sub(r"\1[COOKIE_REDIGIDO]", s)
    s = _RE_SEGREDO_KV_REDACAO.sub(lambda m: f"{m.group(1)}[REDIGIDO]{m.group(3) or ''}", s)
    s = _RE_EMAIL_REDACAO.sub(r"\1***@\2", s)
    if len(s) > limite:
        return s[: max(4, limite)]
    return s


def _projetar_criterios_fewshot(
    *,
    status_esperado: Sequence[int],
    content_type_esperado: str,
    regex_corpo: str,
    cookie_sem_flags: Sequence[str],
    headers_esperados_presentes: Sequence[str],
    headers_esperados_ausentes: Sequence[str],
    comparar_com_path: str,
    comparar_com_etapa: str,
    diff_esperado: str,
    exigir_diferenca_soft404: bool,
    incluir_regex: bool = True,
) -> Dict[str, Any]:
    crit: Dict[str, Any] = {
        "status_esperado": [int(s) for s in list(status_esperado or (200,))[:3]],
    }
    ct = _redigir_campo_opsec_fewshot(content_type_esperado, 32)
    if ct:
        crit["content_type_esperado"] = ct
    if incluir_regex and regex_corpo:
        rx_red = _redigir_campo_opsec_fewshot(regex_corpo, 64)
        # Só mantém regex se não foi truncada no meio da expressão (evita padrão quebrado)
        if rx_red and len(rx_red) == len(" ".join(str(regex_corpo).split()).strip()) and len(rx_red) <= 64:
            crit["regex_corpo"] = rx_red
    if cookie_sem_flags:
        ck_list = [_redigir_campo_opsec_fewshot(str(fl), 16) for fl in list(cookie_sem_flags)[:3] if str(fl).strip()]
        if ck_list:
            crit["cookie_sem_flags"] = ck_list
    if headers_esperados_presentes:
        hp_list = [_redigir_campo_opsec_fewshot(str(h), 24) for h in list(headers_esperados_presentes)[:2] if str(h).strip()]
        if hp_list:
            crit["headers_esperados_presentes"] = hp_list
    if headers_esperados_ausentes:
        ha_list = [_redigir_campo_opsec_fewshot(str(h), 24) for h in list(headers_esperados_ausentes)[:2] if str(h).strip()]
        if ha_list:
            crit["headers_esperados_ausentes"] = ha_list
    cmp_p = _redigir_campo_opsec_fewshot(comparar_com_path, 48)
    if cmp_p and len(cmp_p) == len(" ".join(str(comparar_com_path).split()).strip()):
        crit["comparar_com_path"] = cmp_p
    cmp_e = _redigir_campo_opsec_fewshot(comparar_com_etapa, 20)
    if cmp_e:
        crit["comparar_com_etapa"] = cmp_e
    if ("comparar_com_path" in crit or cmp_e) and diff_esperado:
        crit["diff_esperado"] = str(diff_esperado).strip().upper()[:20]
    crit["exigir_diferenca_soft404"] = bool(exigir_diferenca_soft404)
    return crit


def sanitizar_receita_para_fewshot(
    candidata: Any,
    *,
    nythral_ml: Optional[Any] = None,
) -> Tuple[Optional[str], Optional[str], Optional[EspecificacaoSondaDeclarativa]]:
    """
    Valida proveniência, bloqueia prompt-injection (mesmo sob schema JSON válido),
    redige segredos (Regra 4) e projeta uma receita aprovada em JSON compacto de 1 linha
    dentro de `MAX_CHARS_EXEMPLO_FEWSHOT` (ADR-040 Etapa 4).
    Retorna `(json_compacto, motivo_rejeicao, spec)`.
    """
    raw_inspecao: Any = None
    spec: Optional[EspecificacaoSondaDeclarativa] = None

    if isinstance(candidata, EspecificacaoSondaDeclarativa):
        spec = candidata
        raw_inspecao = candidata.to_dict()
        origem_norm = str(getattr(candidata, "origem", "") or "catalogo_base").strip().lower()
        if not bool(getattr(candidata, "ativo", True)):
            return None, "receita_inativa", None
        if origem_norm and origem_norm not in _ORIGENS_FEWSHOT_APROVADAS:
            return None, f"origem_nao_aprovada:{origem_norm}", None
    elif isinstance(candidata, Mapping):
        if candidata.get("ativo") is False:
            return None, "receita_inativa", None
        if candidata.get("aprovada") is False or candidata.get("verificada") is False:
            return None, "receita_nao_aprovada", None
        origem_raw = candidata.get("origem")
        origem_norm = str(origem_raw or "aprovada").strip().lower()
        if origem_norm not in _ORIGENS_FEWSHOT_APROVADAS:
            return None, f"origem_nao_aprovada:{origem_norm}", None
        raw_inspecao = candidata
    else:
        return None, "tipo_candidata_invalido", None

    # 1) Varredura fail-closed de prompt-injection ANTES de qualquer projeção/uso
    mot_inj = _inspecionar_estrutura_prompt_injection(raw_inspecao)
    if mot_inj is not None:
        return None, f"prompt_injection_detectado:{mot_inj}", None

    # 2) Validação estrita de esquema declarativo + placeholders concretos
    if spec is None:
        spec, errs_v = validar_esquema_sonda_declarativa(candidata)
        if spec is None:
            return None, f"esquema_invalido:{'; '.join(errs_v[:2])}", None

    caminhos_chk = [spec.path_template] + [e.path_template for e in spec.etapas]
    if any("ROTA_REAL" in str(c or "") for c in caminhos_chk):
        return None, "placeholder_rota_real", None
    err_ph = SintetizadorSondasOllama._erro_placeholder_nao_resolvido(spec)
    if err_ph is not None:
        return None, "placeholder_nao_concreto", None

    # 3) Filtragem por histórico negativo de erros de esquema na Nythral (quando acoplada)
    if nythral_ml is not None and callable(getattr(nythral_ml, "pontuar_candidata_sonda", None)):
        sig = extrair_assinatura_estrutural_sonda(spec)
        pont = nythral_ml.pontuar_candidata_sonda(sig.como_tupla())
        n_err = int(pont.get("n_erros_esquema", 0) or 0)
        k_pr = int(pont.get("k_provas", 0) or 0)
        if n_err >= 2 or (n_err > 0 and k_pr == 0):
            return None, "nythral_historico_erros_esquema", None

    def _headers_seguros(hdrs: Sequence[Tuple[str, str]]) -> Dict[str, str]:
        out_h: Dict[str, str] = {}
        for hk, hv in redigir_cabecalhos_opsec(dict(hdrs))[:2]:
            if hk.lower() in _HEADERS_SENSIVEIS_REDACAO and "{{" not in hv:
                continue
            v_limpo = _redigir_campo_opsec_fewshot(hv, 40)
            if v_limpo:
                out_h[_redigir_campo_opsec_fewshot(hk, 24)] = v_limpo
        return out_h

    def _montar_projecao(*, incluir_headers: bool, incluir_regex: bool, lim_desc: int = 48) -> Dict[str, Any]:
        proj: Dict[str, Any] = {
            "id": _redigir_campo_opsec_fewshot(spec.id, 32),
            "descricao": _redigir_campo_opsec_fewshot(spec.descricao, lim_desc),
            "categoria_evidencia": spec.categoria_evidencia,
            "vetor": _redigir_campo_opsec_fewshot(spec.vetor or spec.id, 28),
        }
        if spec.etapas:
            etapas_proj: List[Dict[str, Any]] = []
            for et in spec.etapas[:2]:
                p_et = _redigir_campo_opsec_fewshot(et.path_template, 48)
                if not p_et.startswith("/") or len(et.path_template) > 80:
                    return {}
                item_et: Dict[str, Any] = {
                    "nome": _redigir_campo_opsec_fewshot(et.nome, 16),
                    "metodo": et.metodo,
                    "path_template": p_et,
                    "criterios": _projetar_criterios_fewshot(
                        status_esperado=et.status_esperado,
                        content_type_esperado=et.content_type_esperado,
                        regex_corpo=et.regex_corpo,
                        cookie_sem_flags=et.cookie_sem_flags,
                        headers_esperados_presentes=et.headers_esperados_presentes,
                        headers_esperados_ausentes=et.headers_esperados_ausentes,
                        comparar_com_path=et.comparar_com_path,
                        comparar_com_etapa=getattr(et, "comparar_com_etapa", "") or "",
                        diff_esperado=et.diff_esperado,
                        exigir_diferenca_soft404=et.exigir_diferenca_soft404,
                        incluir_regex=incluir_regex,
                    ),
                    "gerar_prova": bool(et.gerar_prova),
                }
                if et.extrair_variaveis:
                    reg0 = et.extrair_variaveis[0]
                    item_et["extrair_variaveis"] = [
                        {
                            "nome": _redigir_campo_opsec_fewshot(reg0.nome, 20),
                            "fonte": reg0.fonte,
                            "expressao": _redigir_campo_opsec_fewshot(reg0.expressao, 28),
                        }
                    ]
                etapas_proj.append(item_et)
            proj["etapas"] = etapas_proj
        else:
            p_sp = _redigir_campo_opsec_fewshot(spec.path_template, 56)
            if not p_sp.startswith("/") or len(spec.path_template) > 96:
                return {}
            proj["metodo"] = spec.metodo
            proj["path_template"] = p_sp
            if incluir_headers:
                hdrs_s = _headers_seguros(spec.headers)
                if hdrs_s:
                    proj["headers"] = hdrs_s
            proj["criterios"] = _projetar_criterios_fewshot(
                status_esperado=spec.status_esperado,
                content_type_esperado=spec.content_type_esperado,
                regex_corpo=spec.regex_corpo,
                cookie_sem_flags=spec.cookie_sem_flags,
                headers_esperados_presentes=spec.headers_esperados_presentes,
                headers_esperados_ausentes=spec.headers_esperados_ausentes,
                comparar_com_path=spec.comparar_com_path,
                comparar_com_etapa=getattr(spec, "comparar_com_etapa", "") or "",
                diff_esperado=spec.diff_esperado,
                exigir_diferenca_soft404=spec.exigir_diferenca_soft404,
                incluir_regex=incluir_regex,
            )
        return proj

    json_final = ""
    for inc_h, inc_r, lim_d in ((True, True, 48), (False, True, 48), (False, True, 28), (False, False, 28)):
        proj = _montar_projecao(incluir_headers=inc_h, incluir_regex=inc_r, lim_desc=lim_d)
        if not proj:
            return None, "path_excede_limite_fewshot", None
        cand_js = json.dumps(proj, ensure_ascii=False, separators=(",", ":"))
        if len(cand_js) <= MAX_CHARS_EXEMPLO_FEWSHOT:
            sp_chk, _ = validar_esquema_sonda_declarativa(proj)
            if sp_chk is not None:
                json_final = cand_js
                break

    if not json_final:
        return None, "exemplo_excede_limite_chars", None

    mot_pos = detectar_prompt_injection_fewshot(json_final)
    if mot_pos is not None:
        return None, f"prompt_injection_pos_serializacao:{mot_pos}", None

    return json_final, None, spec


class SintetizadorSondasOllama:
    """
    Sintetizador leve guiado por exemplos (few-shot) via Ollama local com roteamento dedicado
    de modelo leve (`/api/tags`, zero evicção de KV cache), seleção Top-K (< 2.500 chars),
    Few-Shot dinâmico sanitizado, 1 tentativa de autocorreção de esquema e deduplicação
    canônica (Regra 5 — ADR-034 / ADR-040).
    """

    _SYSTEM_PROMPT_SINTESE: str = (
        "Engenheiro de verificacao HTTP/API (Regra 5). Proponha 1 ou 2 receitas JSON nao destrutivas "
        "(postura, JSON, headers, body_form, manter_cookies ou Response Diff) usando APENAS rotas reais de alvos_prioritarios, "
        "sem duplicar ids_ja_existentes nem copiar o exemplo. Suporta {{rand_email}}/{{rand_pass}}, body_form, manter_cookies, comparar_com_etapa e regex:/header:/cookie:. "
        "Responda EXCLUSIVAMENTE JSON COMPACTO em 1 unica linha sem indentacao.\n"
        'Exemplo 1 (simples): {"sondas":[{"id":"api_alvo_json","descricao":"Valida JSON em rota real",'
        '"categoria_evidencia":"POC_VALIDADA","vetor":"api_json_verificado","metodo":"GET",'
        '"path_template":"/ROTA_REAL_A","headers":{"Accept":"application/json"},'
        '"criterios":{"status_esperado":[200],"content_type_esperado":"application/json",'
        '"regex_corpo":"\\"[a-zA-Z0-9_]+\\"\\s*:","exigir_diferenca_soft404":true}}]}\n'
        'Exemplo 2 (multi-step): {"sondas":[{"id":"diff_alvo_api","descricao":"Extrai ID/CSRF/token, envia body_form/cookies e valida diff",'
        '"categoria_evidencia":"POC_VALIDADA","vetor":"api_diff_verificado","manter_cookies":true,"etapas":['
        '{"nome":"s1","metodo":"GET","path_template":"/ROTA_REAL_B","headers":{"Accept":"application/json"},'
        '"criterios":{"status_esperado":[200],"content_type_esperado":"application/json"},'
        '"extrair_variaveis":[{"nome":"rid","fonte":"json","expressao":"data.0.id","obrigatoria":true}],"gerar_prova":false},'
        '{"nome":"s2","metodo":"GET","path_template":"/ROTA_REAL_B/{{rid}}","headers":{"Accept":"application/json"},'
        '"criterios":{"status_esperado":[200],"content_type_esperado":"application/json",'
        '"comparar_com_path":"/ROTA_REAL_B/999999","comparar_com_etapa":"s1","diff_esperado":"DIFERENTE","exigir_diferenca_soft404":true},"gerar_prova":true}]}]}'
    )

    def __init__(
        self,
        llm_adapter: Optional[Any] = None,
        *,
        llm_gateway: Optional[LLMGateway] = None,
        ollama_host: str = "127.0.0.1",
        ollama_porta: int = 11434,
        modelo: str = "qwen2.5-coder:3b",
        modelo_fallback: str = "qwen2.5-coder:3b",
        modelo_sessao_ativo: str = "",
        keep_alive: str = "10m",
        auto_selecionar_modelo: bool = False,
        modo_divergente: bool = False,
        temperatura_divergente: float = 0.32,
        exemplos_aprovados: Sequence[Any] = (),
        nythral_ml: Optional[Any] = None,
        timeout_s: Optional[float] = None,
    ) -> None:
        self.llm_adapter = llm_adapter
        self.llm_gateway: Optional[LLMGateway] = llm_gateway if llm_gateway is not None else (
            llm_adapter if isinstance(llm_adapter, LLMGateway) else None
        )
        self.ollama_host = str(ollama_host or "127.0.0.1").strip()
        self.ollama_porta = int(ollama_porta or 11434)
        self.modelo_fallback = str(modelo_fallback or "qwen2.5-coder:3b").strip()
        self.modelo_sessao_ativo = str(modelo_sessao_ativo or "").strip()
        self.keep_alive = str(keep_alive or "10m").strip()
        self.modo_divergente = bool(modo_divergente)
        self.temperatura_divergente = round(max(0.1, min(0.8, float(temperatura_divergente))), 2)
        mod_in = str(modelo or "").strip()
        self._auto_selecionar = bool(auto_selecionar_modelo or not mod_in or mod_in.lower() == "auto")
        self.modelo = mod_in if (mod_in and mod_in.lower() != "auto") else self.modelo_fallback
        self.origem_modelo: str = "explicito" if not self._auto_selecionar else "pendente"
        self.exemplos_aprovados: Tuple[Any, ...] = tuple(exemplos_aprovados or ())
        self.nythral_ml: Optional[Any] = nythral_ml
        self.timeout_s: Optional[float] = timeout_s
        self.ultimo_timeout_efetivo_s: float = 0.0
        self.ultima_origem_timeout: str = ""
        self._ultimo_erro_ollama_direto: str = ""
        self.ultimas_tentativas_autocorrecao: int = 0
        self.ultimo_erro_indisponibilidade: bool = False
        self.ultimo_prompt_chars: int = 0
        self.ultimas_assinaturas_esquema_invalido: Tuple[Tuple[Any, ...], ...] = ()
        self.ultimos_fewshot_dinamicos: Tuple[str, ...] = ()
        self.ultimos_fewshot_rejeitados: Tuple[Dict[str, str], ...] = ()
        self.ultimos_fewshot_omitidos_orcamento: Tuple[str, ...] = ()
        self.ultimo_trace_sintese: Dict[str, Any] = {}
        self.ultimo_format_schema_usado: bool = False

    _SCHEMA_SINTESE_SONDAS: Dict[str, Any] = {
        "type": "object",
        "properties": {
            "sondas": {
                "type": "array",
                "minItems": 1,
                "maxItems": 4,
                "items": {
                    "type": "object",
                    "properties": {
                        "id": {"type": "string", "minLength": 1},
                        "descricao": {"type": "string"},
                        "categoria_evidencia": {"type": "string"},
                        "vetor": {"type": "string"},
                        "metodo": {"type": "string"},
                        "path_template": {"type": "string"},
                        "headers": {"type": "object"},
                        "body_json": {"type": "object"},
                        "body_form": {"type": "object"},
                        "manter_cookies": {"type": "boolean"},
                        "criterios": {"type": "object"},
                        "etapas": {"type": "array", "items": {"type": "object"}},
                    },
                    "required": ["id", "descricao"],
                },
            }
        },
        "required": ["sondas"],
    }

    def resolver_modelo_efetivo(self) -> str:
        """
        Resolve e memoriza o modelo local priorizando override explícito, modelo ativo da sessão
        ou residente em `/api/ps`, com fallback em `/api/tags` (ADR-034 / ADR-045).
        """
        if not self._auto_selecionar and self.origem_modelo != "pendente":
            env_override = os.environ.get("HIVEMIND_MODELO_SINTETIZADOR", "").strip()
            if env_override and env_override.lower() != "auto":
                self.modelo = env_override
                self.origem_modelo = "env"
            return self.modelo
        escolhido, origem = selecionar_modelo_leve_ollama(
            self.ollama_host,
            self.ollama_porta,
            modelo_sessao_ativo=self.modelo_sessao_ativo,
            consultar_api_ps=True,
            modelo_fallback=self.modelo_fallback,
        )
        self.modelo = escolhido
        self.origem_modelo = origem
        self._auto_selecionar = False
        return self.modelo

    @classmethod
    def _construir_schema_sintese_dinamico(
        cls,
        rotas_ancoradas: Sequence[str] = (),
        *,
        permitir_multistep: bool = True,
    ) -> Dict[str, Any]:
        """
        Constrói JSON Schema dinâmico para Constrained Decoding no Ollama (Geng et al., EMNLP 2023):
        - Usa `enum` plano direto em `path_template` raiz quando houver rotas literais ancoradas
          (evitando `anyOf` que degrada o compilador GBNF do Ollama);
        - Mantém `type: "string"` em `etapas[].path_template` para permitir templates multi-step
          com `{{var}}`, sempre validados deterministicamente pelo verificador de grounding.
        """
        schema_dyn = json.loads(json.dumps(cls._SCHEMA_SINTESE_SONDAS))
        rotas_literais = [
            str(r).strip()
            for r in rotas_ancoradas
            if isinstance(r, str)
            and str(r).strip().startswith("/")
            and "{" not in str(r)
            and "}" not in str(r)
            and not _RE_PLACEHOLDER_ROTA_SINTETICA.search(str(r))
        ]
        rotas_unicas: List[str] = []
        for rl in rotas_literais:
            if rl not in rotas_unicas:
                rotas_unicas.append(rl)
            if len(rotas_unicas) >= 16:
                break
        if rotas_unicas and not permitir_multistep:
            schema_dyn["properties"]["sondas"]["items"]["properties"]["path_template"] = {
                "type": "string",
                "enum": rotas_unicas,
            }
        elif rotas_unicas:
            # No modo híbrido (single-step + multi-step), `path_template` raiz aplica enum plano
            # direto sobre as rotas literais observadas; sondas multi-step usam `etapas[].path_template`
            # (string livre validada deterministicamente com suporte a `{{var}}`).
            schema_dyn["properties"]["sondas"]["items"]["properties"]["path_template"] = {
                "type": "string",
                "enum": rotas_unicas,
            }
        return schema_dyn

    def _consultar_ollama_direto(
        self,
        prompt_ou_mensagens: Any,
        timeout_s: float,
        *,
        temperature: float = 0.1,
        num_predict: int = 450,
        deadline: Optional[DeadlineContext] = None,
        schema_override: Optional[Mapping[str, Any]] = None,
    ) -> Optional[Dict[str, Any]]:
        try:
            from Core.ollama_adapter import OllamaAdapter
        except ImportError:
            from ollama_adapter import OllamaAdapter  # type: ignore

        self._ultimo_erro_ollama_direto = ""
        self.ultimo_format_schema_usado = False
        modelo_eff = self.resolver_modelo_efetivo()
        if isinstance(prompt_ou_mensagens, str):
            msgs_user = [{"role": "user", "content": prompt_ou_mensagens}]
        else:
            msgs_user = [dict(m) for m in prompt_ou_mensagens]
        temp_eff = round(max(0.0, min(1.0, float(temperature))), 2)
        np_eff = max(120, min(1024, int(num_predict or 450)))

        gw_own: Optional[OllamaAdapter] = None
        gw_eff: Any = self.llm_gateway
        if gw_eff is None:
            gw_own = OllamaAdapter(
                endpoint_url=f"http://{self.ollama_host}:{self.ollama_porta}",
                modelo=modelo_eff,
                timeout_segundos=max(0.5, float(timeout_s)),
                keep_alive=self.keep_alive,
                max_tentativas=1,
                usar_urllib=True,
                auditoria_interna=False,
            )
            gw_eff = gw_own

        schema_eff = dict(schema_override) if isinstance(schema_override, Mapping) else self._SCHEMA_SINTESE_SONDAS
        try:
            resp = gw_eff.chamar_chat_schema(
                self._SYSTEM_PROMPT_SINTESE,
                msgs_user,
                schema_eff,
                modelo_override=modelo_eff,
                timeout_s=max(0.5, float(timeout_s)),
                deadline=deadline,
                num_predict_override=np_eff,
                temperature=temp_eff,
                think=False,
                keep_alive_override=self.keep_alive,
                tipo_auditoria="sintese_sondas_ollama",
            )
            self.ultimo_format_schema_usado = bool(resp.get("constrained_decoding_schema", False))
            dados = resp.get("dados")
            if isinstance(dados, dict):
                return dados
            self._ultimo_erro_ollama_direto = "payload JSON nao e objeto"
            return None
        except Exception as exc_gw:
            logger.debug("[SINTESE-SONDAS] Falha via LLMGateway/OllamaAdapter (%s): %s", modelo_eff, exc_gw)
            self._ultimo_erro_ollama_direto = str(exc_gw) or type(exc_gw).__name__
            return None
        finally:
            if gw_own is not None:
                gw_own.fechar()

    def _invocar_modelo(
        self,
        mensagens: Sequence[Mapping[str, str]],
        timeout_s: float,
        *,
        temperature: float = 0.1,
        num_predict: int = 450,
        schema_override: Optional[Mapping[str, Any]] = None,
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        if self.llm_adapter is not None and hasattr(self.llm_adapter, "planejar_passo_cognitivo"):
            try:
                obj_raw = self.llm_adapter.planejar_passo_cognitivo(
                    system_prompt=self._SYSTEM_PROMPT_SINTESE,
                    mensagens=[dict(m) for m in mensagens],
                    timeout_s=float(timeout_s),
                    num_predict_override=int(num_predict),
                    temperature_override=float(temperature),
                )
                if isinstance(obj_raw, Mapping):
                    return dict(obj_raw), None
                return None, "sintetizador nao retornou objeto JSON"
            except (RuntimeError, ValueError, OSError, TypeError) as exc_adp:
                logger.debug("[SINTESE-SONDAS] Falha via llm_adapter: %s", exc_adp)
                return None, f"sintetizador indisponivel: {exc_adp}"
        obj = self._consultar_ollama_direto(
            mensagens,
            timeout_s=float(timeout_s),
            temperature=float(temperature),
            num_predict=int(num_predict),
            schema_override=schema_override,
        )
        if not isinstance(obj, Mapping):
            det_ol = str(self._ultimo_erro_ollama_direto or "").strip()
            if det_ol:
                return None, f"sintetizador indisponivel ({det_ol})"
            return None, "sintetizador indisponivel ou resposta JSON invalida"
        return dict(obj), None

    @staticmethod
    def _erro_placeholder_nao_resolvido(spec: EspecificacaoSondaDeclarativa) -> Optional[str]:
        """Rejeita variáveis `{{var}}` não extraídas em etapa anterior ou placeholders `{...}` literais."""
        def _vars_usadas(texto: str) -> List[str]:
            return [m.group(1) for m in _RE_INTERP_VAR.finditer(str(texto or ""))]

        def _tem_chave_simples(path_s: str) -> bool:
            sem_duplas = _RE_INTERP_VAR.sub("", str(path_s or ""))
            return ("{" in sem_duplas) or ("}" in sem_duplas)

        etapas_chk: Sequence[Any] = spec.etapas if spec.etapas else (spec,)
        vars_definidas: set[str] = set(_VARIAVEIS_EFEMERAS_INTERNAS)
        for et in etapas_chk:
            p_tpl = str(getattr(et, "path_template", "") or "")
            p_cmp = str(getattr(et, "comparar_com_path", "") or "")
            if _tem_chave_simples(p_tpl) or _tem_chave_simples(p_cmp):
                return "path_template contem placeholder literal '{...}'; use rota concreta iniciada por '/'"
            textos_et = [p_tpl, p_cmp]
            for _, hv in (getattr(et, "headers", ()) or ()):
                textos_et.append(str(hv or ""))
            b_js = getattr(et, "body_json", None)
            if b_js is not None:
                textos_et.append(json.dumps(b_js, ensure_ascii=False))
            b_fm = getattr(et, "body_form", None)
            if b_fm is not None:
                textos_et.append(json.dumps(b_fm, ensure_ascii=False))
            b_rw = getattr(et, "body_raw", None)
            if b_rw is not None:
                textos_et.append(str(b_rw))
            for txt_e in textos_et:
                for vn in _vars_usadas(txt_e):
                    if vn not in vars_definidas:
                        return (
                            f"variavel '{{{{{vn}}}}}' usada sem extracao previa; "
                            "use rota literal iniciada por '/' de alvos_prioritarios"
                        )
            for reg in (getattr(et, "extrair_variaveis", ()) or ()):
                nm_reg = str(reg.nome)
                vars_definidas.add(nm_reg)
                if nm_reg in ("own_id", "own_bid"):
                    vars_definidas.add("alt_id")
        return None

    @staticmethod
    def _erro_grounding_caminhos(
        spec: EspecificacaoSondaDeclarativa,
        rotas_ancoradas: Sequence[str],
    ) -> Optional[str]:
        """
        Valida deterministicamente que todas as rotas propostas estão livres de placeholders
        sintéticos (Min et al., EMNLP 2022) e ancoradas no conjunto observado `rotas_ancoradas`.
        """
        caminhos_chk: List[str] = []
        if spec.etapas:
            for et in spec.etapas:
                if et.path_template:
                    caminhos_chk.append(str(et.path_template))
                if et.comparar_com_path:
                    caminhos_chk.append(str(et.comparar_com_path))
        else:
            if spec.path_template:
                caminhos_chk.append(str(spec.path_template))
            if spec.comparar_com_path:
                caminhos_chk.append(str(spec.comparar_com_path))

        for cam in caminhos_chk:
            if _RE_PLACEHOLDER_ROTA_SINTETICA.search(cam):
                return (
                    f"rota sintetica/placeholder proibida ({cam!r}); "
                    "use exclusivamente rotas reais de rotas_ancoradas/alvos_prioritarios"
                )

        if not rotas_ancoradas:
            return None

        anc_bases: set[str] = set()
        for r_anc in rotas_ancoradas:
            rb = str(r_anc or "").strip().split("?", 1)[0].rstrip("/") or "/"
            anc_bases.add(rb)

        def _ancorada(cam_raw: str) -> bool:
            c_sem_q = str(cam_raw or "").strip().split("?", 1)[0]
            if not c_sem_q:
                return False
            c_norm = c_sem_q.rstrip("/") or "/"
            if c_norm in anc_bases:
                return True
            if "{{" in c_sem_q:
                pref_var = c_sem_q.split("{{", 1)[0].rstrip("/") or "/"
                if pref_var in anc_bases:
                    return True
                for anc in anc_bases:
                    if anc != "/" and (pref_var.startswith(anc + "/") or anc.startswith(pref_var + "/")):
                        return True
            for anc in anc_bases:
                if anc != "/" and c_norm.startswith(anc + "/"):
                    return True
            return False

        # Em sondas single-step, todas as rotas precisam estar ancoradas.
        # Em cadeias multi-step, toda etapa geradora de prova (`gerar_prova=True`) e seu
        # `comparar_com_path` precisam estar ancorados, permitindo etapa preparatória
        # (`gerar_prova=False`, ex.: coleta de CSRF de formulário) livre de placeholders.
        if spec.etapas:
            caminhos_obrigatorios: List[str] = []
            for et in spec.etapas:
                if bool(getattr(et, "gerar_prova", False)):
                    if et.path_template:
                        caminhos_obrigatorios.append(str(et.path_template))
                    if et.comparar_com_path:
                        caminhos_obrigatorios.append(str(et.comparar_com_path))
            if not caminhos_obrigatorios:
                caminhos_obrigatorios = list(caminhos_chk)
            for cam in caminhos_obrigatorios:
                if not _ancorada(cam):
                    amostra_anc = ", ".join(list(rotas_ancoradas)[:6])
                    return f"rota {cam!r} fora de rotas_ancoradas ({amostra_anc})"
            return None

        for cam in caminhos_chk:
            if not _ancorada(cam):
                amostra_anc = ", ".join(list(rotas_ancoradas)[:6])
                return f"rota {cam!r} fora de rotas_ancoradas ({amostra_anc})"
        return None

    @staticmethod
    def _avaliar_envelope_propostas(
        obj_resp: Mapping[str, Any],
        *,
        existentes_ids: set[str],
        existentes_sigs: set[str],
        max_sondas: int,
        deduplicar_estrutural: bool = False,
        assinaturas_invalidas_out: Optional[List[AssinaturaEstruturalSonda]] = None,
        rotas_ancoradas: Sequence[str] = (),
    ) -> Tuple[List[EspecificacaoSondaDeclarativa], int, List[str], int]:
        lista_raw = obj_resp.get("sondas")
        if lista_raw is None and "id" in obj_resp and ("path_template" in obj_resp or "etapas" in obj_resp):
            lista_raw = [obj_resp]
        if not isinstance(lista_raw, list):
            if assinaturas_invalidas_out is not None:
                sig_env = inferir_assinatura_sonda_bruta(obj_resp)
                if sig_env is not None:
                    assinaturas_invalidas_out.append(sig_env)
            return [], 1, ["resposta JSON sem lista 'sondas'"], 0

        validas: List[EspecificacaoSondaDeclarativa] = []
        erros: List[str] = []
        n_invalidas = 0
        dups_estruturais = 0
        sigs_estruturais_lote: set[str] = set()
        for idx_s, item in enumerate(lista_raw[: max(1, int(max_sondas)) + 3]):
            spec, errs_v = validar_esquema_sonda_declarativa(item)
            if spec is None:
                n_invalidas += 1
                erros.append(f"proposta[{idx_s}] invalida: {'; '.join(errs_v)}")
                if assinaturas_invalidas_out is not None:
                    sig_inv = inferir_assinatura_sonda_bruta(item)
                    if sig_inv is not None:
                        assinaturas_invalidas_out.append(sig_inv)
                continue
            # Rejeita cópias literais do placeholder do exemplo e rotas fora do grounding observado
            caminhos_chk = [spec.path_template] + [e.path_template for e in spec.etapas]
            if any("ROTA_REAL" in c for c in caminhos_chk):
                n_invalidas += 1
                erros.append(f"proposta[{idx_s}] invalida: substitua /ROTA_REAL por uma rota real de alvos_prioritarios")
                if assinaturas_invalidas_out is not None:
                    assinaturas_invalidas_out.append(extrair_assinatura_estrutural_sonda(spec))
                continue
            err_ground = SintetizadorSondasOllama._erro_grounding_caminhos(spec, rotas_ancoradas)
            if err_ground is not None:
                n_invalidas += 1
                erros.append(f"proposta[{idx_s}] invalida: {err_ground}")
                if assinaturas_invalidas_out is not None:
                    assinaturas_invalidas_out.append(extrair_assinatura_estrutural_sonda(spec))
                continue
            err_ph = SintetizadorSondasOllama._erro_placeholder_nao_resolvido(spec)
            if err_ph is not None:
                n_invalidas += 1
                erros.append(f"proposta[{idx_s}] invalida: {err_ph}")
                if assinaturas_invalidas_out is not None:
                    assinaturas_invalidas_out.append(extrair_assinatura_estrutural_sonda(spec))
                continue
            sig_c = calcular_assinatura_canonica_sonda(spec)
            if spec.id.lower() in existentes_ids or sig_c in existentes_sigs:
                continue
            if deduplicar_estrutural:
                sig_est = extrair_assinatura_estrutural_sonda(spec).chave
                if sig_est in sigs_estruturais_lote:
                    dups_estruturais += 1
                    continue
                sigs_estruturais_lote.add(sig_est)
            existentes_ids.add(spec.id.lower())
            existentes_sigs.add(sig_c)
            validas.append(
                EspecificacaoSondaDeclarativa(
                    **{**spec.__dict__, "origem": "sintese_ollama"}
                )
            )
            if len(validas) >= max(1, int(max_sondas)):
                break
        return validas, n_invalidas, erros, dups_estruturais

    def _selecionar_fewshot_dinamicos(
        self,
        candidatas: Sequence[Any],
        *,
        alvos_top: Sequence[Mapping[str, Any]],
        nythral_ml: Optional[Any],
    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
        """Sanitiza, filtra e ordena candidatas aprovadas de Few-Shot por relevância e histórico Nythral."""
        metodos_alvo = {str(a.get("metodo") or "GET").strip().upper() for a in alvos_top}
        classes_alvo = {_classificar_rota_estrutural(str(a.get("rota") or "")) for a in alvos_top}
        aprovados: List[Dict[str, Any]] = []
        rejeitados: List[Dict[str, str]] = []
        vistos_ids: set[str] = set()

        for idx_c, cand in enumerate(candidatas or ()):
            cand_id_raw = (
                str(cand.id)
                if isinstance(cand, EspecificacaoSondaDeclarativa)
                else str(cand.get("id", f"cand_{idx_c}")) if isinstance(cand, Mapping) else f"cand_{idx_c}"
            )
            cand_id_red = redigir_amostra_evidencia(cand_id_raw, limite=40) or f"cand_{idx_c}"
            js_compacto, mot_rej, spec = sanitizar_receita_para_fewshot(cand, nythral_ml=nythral_ml)
            if js_compacto is None or spec is None:
                rejeitados.append({"id": cand_id_red, "motivo": str(mot_rej or "rejeitada")})
                continue
            id_low = spec.id.lower()
            if id_low in vistos_ids:
                continue
            vistos_ids.add(id_low)

            sig = extrair_assinatura_estrutural_sonda(spec)
            peso = 0.0
            if str(getattr(spec, "origem", "") or "").strip().lower() == "sintese_ollama":
                peso += 15.0
            if sig.metodo in metodos_alvo:
                peso += 10.0
            if sig.classe_rota in classes_alvo:
                peso += 6.0
            if nythral_ml is not None and callable(getattr(nythral_ml, "pontuar_candidata_sonda", None)):
                pont = nythral_ml.pontuar_candidata_sonda(sig.como_tupla())
                k_pr = int(pont.get("k_provas", 0) or 0)
                n_err = int(pont.get("n_erros_esquema", 0) or 0)
                if k_pr > 0 and n_err == 0:
                    peso += 30.0 + 10.0 * min(k_pr, 5)
                peso += float(pont.get("r_beta", 0.5) or 0.5) * 5.0

            aprovados.append(
                {
                    "id": spec.id,
                    "json_compacto": js_compacto,
                    "peso": peso,
                    "tamanho": len(js_compacto),
                }
            )

        aprovados.sort(key=lambda d: (-float(d["peso"]), int(d["tamanho"]), str(d["id"])))
        return aprovados, rejeitados

    def construir_prompt_usuario(
        self,
        contexto_alvo: Mapping[str, Any],
        *,
        ids_existentes: Sequence[str] = (),
        memoria_negativa: Sequence[str] = (),
        top_k: int = 8,
        modo_divergente: bool = False,
        max_sondas: int = 2,
        exemplos_aprovados: Optional[Sequence[Any]] = None,
        nythral_ml: Optional[Any] = None,
    ) -> str:
        """
        Constrói prompt compacto (`<= MAX_PROMPT_SINTETIZADOR_CHARS < 2.500` chars somado ao
        system prompt) com Top-K, `ja_falhou` e Few-Shot dinâmico sanitizado (ADR-034 / ADR-040).
        Os 2 exemplos estáticos de `_SYSTEM_PROMPT_SINTESE` têm prioridade absoluta.
        """
        alvos_top = selecionar_alvos_prioritarios_sintese(contexto_alvo, k=top_k)
        orcamento_u = max(320, MAX_PROMPT_SINTETIZADOR_CHARS - len(self._SYSTEM_PROMPT_SINTESE))

        mem_ctx: List[str] = list(memoria_negativa or ())
        for chave_m in ("ja_falhou", "memoria_negativa"):
            val_m = contexto_alvo.get(chave_m)
            if isinstance(val_m, (list, tuple)):
                mem_ctx.extend(str(x) for x in val_m)
        ja_falhou_norm = _normalizar_memoria_negativa(mem_ctx, limite=6)

        alvos_formatados: List[str] = []
        for a in alvos_top:
            if "{" not in str(a.get("rota") or ""):
                ent = f"{a['metodo']} {a['rota']}"
                if ent not in alvos_formatados:
                    alvos_formatados.append(ent)
        if len(alvos_formatados) < 4:
            for a in alvos_top:
                ent = f"{a['metodo']} {a['rota']}"
                if ent not in alvos_formatados:
                    alvos_formatados.append(ent)

        rotas_spa_unicas: List[str] = []
        for r_spa in (contexto_alvo.get("rotas_spa", ()) or ()):
            s_spa = str(r_spa or "").strip()
            if s_spa and s_spa not in rotas_spa_unicas:
                rotas_spa_unicas.append(s_spa)
            if len(rotas_spa_unicas) >= 6:
                break

        ids_unicos: List[str] = []
        for id_e in ids_existentes:
            s_id = str(id_e or "").strip()
            if s_id and s_id not in ids_unicos:
                ids_unicos.append(s_id)
            if len(ids_unicos) >= 12:
                break

        prefixo = (
            "REGRA: Use EXCLUSIVAMENTE caminhos de rotas_ancoradas/alvos_prioritarios; "
            "NUNCA invente rotas genericas.\nContexto Top-8:\n"
        )
        n_hip = max(1, min(3, int(max_sondas or 2)))
        if modo_divergente and n_hip >= 2:
            sufixo = (
                f"\nGere EXATAMENTE {n_hip} sondas estruturalmente distintas no array sondas "
                "(ex: 1 GET simples + 1 outro verbo ou multi-step/diff), com path_template literal "
                "iniciado por '/' de alvos_prioritarios (sem {{r}} nem {param}) evitando ja_falhou."
            )
        else:
            sufixo = "\nGere 1 ou 2 sondas novas em JSON compacto de 1 linha usando rotas de alvos_prioritarios."

        folga_total = max(96, orcamento_u - len(prefixo) - len(sufixo))

        cands_fs = self.exemplos_aprovados if exemplos_aprovados is None else exemplos_aprovados
        ny_eff = self.nythral_ml if nythral_ml is None else nythral_ml
        aprovados_fs: List[Dict[str, Any]] = []
        rejeitados_fs: List[Dict[str, str]] = []
        if cands_fs:
            aprovados_fs, rejeitados_fs = self._selecionar_fewshot_dinamicos(
                cands_fs,
                alvos_top=alvos_top,
                nythral_ml=ny_eff,
            )

        min_ctx_json = 96
        reserva_fs = 0
        for item_cand in aprovados_fs:
            bloco_len = len(f"\nEx_aprov_1:{item_cand['json_compacto']}")
            if folga_total - bloco_len >= min_ctx_json:
                reserva_fs = bloco_len
                break

        max_json = max(min_ctx_json, folga_total - reserva_fs)

        def _dump_ctx(d: Mapping[str, Any]) -> str:
            return json.dumps(d, ensure_ascii=False, separators=(",", ":"))

        rotas_anc_u = list(_extrair_rotas_ancoradas_contexto(contexto_alvo, alvos_top)[:top_k])
        resumo_ctx: Dict[str, Any] = {
            "rotas_ancoradas": rotas_anc_u,
            "alvos_prioritarios": alvos_formatados[:top_k],
        }
        if rotas_spa_unicas:
            resumo_ctx["rotas_spa"] = list(rotas_spa_unicas)
        if ids_unicos:
            resumo_ctx["ids_ja_existentes"] = list(ids_unicos)
        if ja_falhou_norm:
            resumo_ctx["ja_falhou"] = list(ja_falhou_norm)

        corpo_json = _dump_ctx(resumo_ctx)
        if len(corpo_json) > max_json and "rotas_ancoradas" in resumo_ctx:
            resumo_ctx.pop("rotas_ancoradas", None)
            corpo_json = _dump_ctx(resumo_ctx)
        if len(corpo_json) > max_json and "rotas_spa" in resumo_ctx:
            resumo_ctx.pop("rotas_spa", None)
            corpo_json = _dump_ctx(resumo_ctx)
        if len(corpo_json) > max_json and "ids_ja_existentes" in resumo_ctx:
            resumo_ctx["ids_ja_existentes"] = ids_unicos[:4]
            corpo_json = _dump_ctx(resumo_ctx)
        if len(corpo_json) > max_json and "ids_ja_existentes" in resumo_ctx:
            resumo_ctx.pop("ids_ja_existentes", None)
            corpo_json = _dump_ctx(resumo_ctx)
        if len(corpo_json) > max_json and "ja_falhou" in resumo_ctx:
            jf_curto: List[str] = []
            for item_jf in ja_falhou_norm:
                tok_jf = re.sub(r"\s*\([^)]*\)\s*$", "", str(item_jf)).strip()
                if len(tok_jf) > 36:
                    tok_jf = tok_jf[:36]
                if tok_jf and tok_jf not in jf_curto:
                    jf_curto.append(tok_jf)
            for lim_jf in (4, 2, 1):
                resumo_ctx["ja_falhou"] = jf_curto[:lim_jf]
                corpo_json = _dump_ctx(resumo_ctx)
                if len(corpo_json) <= max_json:
                    break
        if len(corpo_json) > max_json and "ja_falhou" in resumo_ctx:
            resumo_ctx.pop("ja_falhou", None)
            corpo_json = _dump_ctx(resumo_ctx)
        if len(corpo_json) > max_json:
            alvos_curtos: List[str] = []
            for ent_a in alvos_formatados:
                limpo_a = ent_a.split("?", 1)[0] if len(ent_a) > 40 else ent_a
                if limpo_a not in alvos_curtos:
                    alvos_curtos.append(limpo_a)
            for lim_a in (6, 5, 4, 3, 2, 1):
                resumo_ctx["alvos_prioritarios"] = alvos_curtos[:lim_a]
                corpo_json = _dump_ctx(resumo_ctx)
                if len(corpo_json) <= max_json:
                    break
        if len(corpo_json) > max_json:
            prim_a = (alvos_formatados[0] if alvos_formatados else "GET /").split("?", 1)[0]
            lim_str = max(12, max_json - 28)
            resumo_ctx = {"alvos_prioritarios": [prim_a[:lim_str]]}
            corpo_json = _dump_ctx(resumo_ctx)
            if len(corpo_json) > max_json:
                corpo_json = "{}"

        prompt_u = f"{prefixo}{corpo_json}{sufixo}"

        injetados_ids: List[str] = []
        omitidos_orc: List[str] = []

        if aprovados_fs:
            for item_fs in aprovados_fs:
                if len(injetados_ids) >= MAX_EXEMPLOS_DINAMICOS_FEWSHOT:
                    omitidos_orc.append(str(item_fs["id"]))
                    continue
                idx_lbl = len(injetados_ids) + 1
                bloco_fs = f"\nEx_aprov_{idx_lbl}:{item_fs['json_compacto']}"
                if (
                    len(self._SYSTEM_PROMPT_SINTESE) + len(prompt_u) + len(bloco_fs)
                    <= MAX_PROMPT_SINTETIZADOR_CHARS
                ):
                    prompt_u += bloco_fs
                    injetados_ids.append(str(item_fs["id"]))
                else:
                    omitidos_orc.append(str(item_fs["id"]))

        self.ultimos_fewshot_dinamicos = tuple(injetados_ids)
        self.ultimos_fewshot_rejeitados = tuple(rejeitados_fs[:12])
        self.ultimos_fewshot_omitidos_orcamento = tuple(omitidos_orc[:12])
        self.ultimo_prompt_chars = len(self._SYSTEM_PROMPT_SINTESE) + len(prompt_u)
        return prompt_u

    def propor_sondas(
        self,
        contexto_alvo: Mapping[str, Any],
        *,
        ids_existentes: Sequence[str] = (),
        assinaturas_existentes: Sequence[str] = (),
        memoria_negativa: Sequence[str] = (),
        max_sondas: int = 2,
        timeout_s: Optional[float] = None,
        permitir_autocorrecao: bool = True,
        modo_divergente: Optional[bool] = None,
        modo_profundo: bool = False,
        deduplicar_assinatura_estrutural: Optional[bool] = None,
        nythral_ml: Optional[Any] = None,
        exemplos_aprovados: Optional[Sequence[Any]] = None,
        exigir_grounding_rotas: bool = True,
    ) -> Tuple[Tuple[EspecificacaoSondaDeclarativa, ...], int, Tuple[str, ...]]:
        """
        Consulta o modelo leve do Ollama local com seleção Top-K (< 2.500 chars), Few-Shot dinâmico
        sanitizado, geração divergente multi-hipótese (`temperature=0.32`, retry `0.1`), memória
        negativa compacta (`ja_falhou` <= 6), deduplicação por assinatura estrutural e propagação
        de `erro_esquema` à Nythral (ADR-037 / ADR-040 / Regra 5).
        """
        self.ultimas_tentativas_autocorrecao = 0
        self.ultimo_erro_indisponibilidade = False
        self.ultimas_assinaturas_esquema_invalido = ()
        t0_sint = time.perf_counter()
        ny_eff = nythral_ml if nythral_ml is not None else self.nythral_ml

        mem_comb: List[str] = list(memoria_negativa or ())
        for chave_m in ("ja_falhou", "memoria_negativa"):
            val_m = contexto_alvo.get(chave_m)
            if isinstance(val_m, (list, tuple)):
                mem_comb.extend(str(x) for x in val_m)
        ja_falhou_in = _normalizar_memoria_negativa(mem_comb, limite=6)

        div_ativo = (
            bool(modo_divergente)
            if modo_divergente is not None
            else bool(self.modo_divergente or modo_profundo or bool(ja_falhou_in))
        )
        max_sondas_eff = max(3, int(max_sondas or 3)) if modo_profundo else max(1, int(max_sondas or 2))
        num_predict_eff = 680 if (modo_profundo or max_sondas_eff >= 3) else 450
        timeout_eff, origem_timeout = resolver_timeout_sintetizador_s(
            timeout_explicito=timeout_s,
            timeout_instancia=self.timeout_s,
            modo_profundo=bool(modo_profundo),
        )
        self.ultimo_timeout_efetivo_s = float(timeout_eff)
        self.ultima_origem_timeout = str(origem_timeout)
        temp_inicial = self.temperatura_divergente if div_ativo else 0.1
        dedup_est = (
            bool(deduplicar_assinatura_estrutural)
            if deduplicar_assinatura_estrutural is not None
            else bool(div_ativo)
        )

        alvos_top = selecionar_alvos_prioritarios_sintese(contexto_alvo, k=8)
        rotas_ancoradas = _extrair_rotas_ancoradas_contexto(contexto_alvo, alvos_top)

        # Abstinência determinística (Zero Hallucination on Empty Grounding):
        # sem nenhuma rota real observada no alvo, não invoca o SLM 3B.
        if exigir_grounding_rotas and not rotas_ancoradas:
            self.ultimo_prompt_chars = 0
            self.ultimo_trace_sintese = {
                "modelo_escolhido": str(self.modelo or ""),
                "origem_modelo": str(self.origem_modelo or ""),
                "timeout_efetivo_s": round(float(timeout_eff), 2),
                "origem_timeout": str(origem_timeout),
                "modo_divergente": bool(div_ativo),
                "temperatura_usada": float(temp_inicial),
                "num_predict_usado": int(num_predict_eff),
                "ja_falhou_entrada": list(ja_falhou_in),
                "duplicatas_estruturais_removidas": 0,
                "top_k_alvos": [],
                "rotas_ancoradas": [],
                "motivo_abstinencia": "sem_rotas_observadas",
                "prompt_chars": 0,
                "proposta_raw_redigida": "",
                "erros_schema": [],
                "retry_usado": False,
                "tentativas_autocorrecao": 0,
                "sondas_validas_ids": [],
                "esquemas_invalidos": 0,
                "erros_esquema_propagados_nythral": 0,
                "indisponivel": False,
                "latencia_ms": round((time.perf_counter() - t0_sint) * 1000.0, 2),
            }
            return (), 0, ()

        prompt_u = self.construir_prompt_usuario(
            contexto_alvo,
            ids_existentes=ids_existentes,
            memoria_negativa=ja_falhou_in,
            top_k=8,
            modo_divergente=div_ativo,
            max_sondas=max_sondas_eff,
            exemplos_aprovados=exemplos_aprovados,
            nythral_ml=ny_eff,
        )
        schema_dinamico = self._construir_schema_sintese_dinamico(
            rotas_ancoradas,
            permitir_multistep=True,
        )
        if self.llm_adapter is not None:
            mod_adp = str(getattr(self.llm_adapter, "modelo", "") or "").strip()
            modelo_eff = mod_adp or self.modelo
            if mod_adp and self.origem_modelo in ("", "pendente"):
                self.origem_modelo = "modelo_sessao_ativo"
        else:
            modelo_eff = self.resolver_modelo_efetivo()

        def _propagar_sigs_invalidas(sigs_falhas: Sequence[AssinaturaEstruturalSonda]) -> int:
            self.ultimas_assinaturas_esquema_invalido = tuple(s.como_tupla() for s in sigs_falhas)
            propagadas = 0
            if ny_eff is not None:
                for sig_f in sigs_falhas:
                    if _propagar_erro_esquema_nythral(ny_eff, sig_f):
                        propagadas += 1
            return propagadas

        def _gravar_trace(
            *,
            proposta_obj: Optional[Mapping[str, Any]],
            retry_obj: Optional[Mapping[str, Any]],
            validas_out: Sequence[EspecificacaoSondaDeclarativa],
            n_inv_out: int,
            erros_out: Sequence[str],
            dups_est_out: int,
            erros_esquema_propagados: int = 0,
        ) -> None:
            prop_red = ""
            if isinstance(proposta_obj, Mapping):
                prop_san = redigir_estrutura_opsec(dict(proposta_obj), limite_str=300)
                prop_red = redigir_amostra_evidencia(
                    json.dumps(prop_san, ensure_ascii=False, separators=(",", ":")),
                    limite=1000,
                )
            retry_red = ""
            if isinstance(retry_obj, Mapping):
                ret_san = redigir_estrutura_opsec(dict(retry_obj), limite_str=300)
                retry_red = redigir_amostra_evidencia(
                    json.dumps(ret_san, ensure_ascii=False, separators=(",", ":")),
                    limite=600,
                )
            self.ultimo_trace_sintese = {
                "modelo_escolhido": str(modelo_eff or self.modelo),
                "origem_modelo": str(self.origem_modelo or ""),
                "timeout_efetivo_s": round(float(timeout_eff), 2),
                "origem_timeout": str(origem_timeout),
                "modo_divergente": bool(div_ativo),
                "temperatura_usada": float(temp_inicial),
                "num_predict_usado": int(num_predict_eff),
                "ja_falhou_entrada": list(ja_falhou_in),
                "duplicatas_estruturais_removidas": int(dups_est_out),
                "fewshot_dinamicos_ids": list(self.ultimos_fewshot_dinamicos),
                "fewshot_dinamicos_rejeitados": list(self.ultimos_fewshot_rejeitados),
                "fewshot_dinamicos_omitidos_orcamento": list(self.ultimos_fewshot_omitidos_orcamento),
                "top_k_alvos": [
                    {
                        "metodo": str(a.get("metodo", "GET")),
                        "rota": redigir_amostra_evidencia(str(a.get("rota", "")), limite=120),
                        "categoria": str(a.get("categoria", "")),
                        "prioridade": int(a.get("prioridade", 0)),
                    }
                    for a in alvos_top
                ],
                "prompt_chars": int(self.ultimo_prompt_chars),
                "proposta_raw_redigida": prop_red,
                **({"retry_proposta_raw_redigida": retry_red} if retry_red else {}),
                "erros_schema": [redigir_amostra_evidencia(str(e), limite=180) for e in list(erros_out)[:10]],
                "retry_usado": bool(self.ultimas_tentativas_autocorrecao > 0),
                "tentativas_autocorrecao": int(self.ultimas_tentativas_autocorrecao),
                "sondas_validas_ids": [str(s.id) for s in validas_out],
                "esquemas_invalidos": int(n_inv_out),
                "erros_esquema_propagados_nythral": int(erros_esquema_propagados),
                "indisponivel": bool(self.ultimo_erro_indisponibilidade),
                "latencia_ms": round((time.perf_counter() - t0_sint) * 1000.0, 2),
            }

        mensagens: List[Dict[str, str]] = [{"role": "user", "content": prompt_u}]
        obj_resp, err_inv = self._invocar_modelo(
            mensagens,
            timeout_s=timeout_eff,
            temperature=temp_inicial,
            num_predict=num_predict_eff,
            schema_override=schema_dinamico,
        )
        if obj_resp is None:
            self.ultimo_erro_indisponibilidade = True
            err_final = (err_inv or "sintetizador indisponivel",)
            _gravar_trace(
                proposta_obj=None,
                retry_obj=None,
                validas_out=(),
                n_inv_out=0,
                erros_out=err_final,
                dups_est_out=0,
            )
            return (), 0, err_final

        existentes_ids = {str(i).strip().lower() for i in ids_existentes if str(i).strip()}
        existentes_sigs = {str(s).strip() for s in assinaturas_existentes if str(s).strip()}

        sigs_inv_1: List[AssinaturaEstruturalSonda] = []
        validas, n_invalidas, erros, dups_est = self._avaliar_envelope_propostas(
            obj_resp,
            existentes_ids=existentes_ids,
            existentes_sigs=existentes_sigs,
            max_sondas=max_sondas_eff,
            deduplicar_estrutural=dedup_est,
            assinaturas_invalidas_out=sigs_inv_1,
            rotas_ancoradas=rotas_ancoradas if exigir_grounding_rotas else (),
        )

        # 1 tentativa de autocorreção devolvendo os erros exatos de esquema ao modelo leve (temperature=0.1)
        obj_retry_cap: Optional[Mapping[str, Any]] = None
        sigs_inv_finais: List[AssinaturaEstruturalSonda] = list(sigs_inv_1)
        if permitir_autocorrecao and not validas and n_invalidas > 0 and erros:
            self.ultimas_tentativas_autocorrecao = 1
            prev_json = json.dumps(obj_resp, ensure_ascii=False, separators=(",", ":"))[:1000]
            msg_correcao = (
                "Erros de esquema/grounding na resposta anterior:\n- "
                + "\n- ".join(erros[:5])
                + (
                    f"\nUse EXCLUSIVAMENTE caminhos de rotas_ancoradas: {list(rotas_ancoradas[:8])}"
                    if rotas_ancoradas
                    else ""
                )
                + '\nRetorne apenas JSON compacto em 1 linha corrigido no envelope {"sondas":[...]}.'
            )
            msgs_retry = [
                {"role": "user", "content": prompt_u},
                {"role": "assistant", "content": prev_json},
                {"role": "user", "content": msg_correcao},
            ]
            obj_retry, err_retry_inv = self._invocar_modelo(
                msgs_retry,
                timeout_s=timeout_eff,
                temperature=0.1,
                num_predict=num_predict_eff,
                schema_override=schema_dinamico,
            )
            if obj_retry is not None:
                obj_retry_cap = obj_retry
                sigs_inv_r: List[AssinaturaEstruturalSonda] = []
                validas_r, n_inv_r, erros_r, dups_est_r = self._avaliar_envelope_propostas(
                    obj_retry,
                    existentes_ids=existentes_ids,
                    existentes_sigs=existentes_sigs,
                    max_sondas=max_sondas_eff,
                    deduplicar_estrutural=dedup_est,
                    assinaturas_invalidas_out=sigs_inv_r,
                    rotas_ancoradas=rotas_ancoradas if exigir_grounding_rotas else (),
                )
                dups_est += dups_est_r
                if validas_r:
                    prop_r = _propagar_sigs_invalidas(sigs_inv_r)
                    _gravar_trace(
                        proposta_obj=obj_resp,
                        retry_obj=obj_retry_cap,
                        validas_out=validas_r,
                        n_inv_out=n_inv_r,
                        erros_out=erros + [f"retry_ok: {len(validas_r)}"] if erros else erros_r,
                        dups_est_out=dups_est,
                        erros_esquema_propagados=prop_r,
                    )
                    return tuple(validas_r), n_inv_r, tuple(erros_r)
                erros.extend(f"retry: {e}" for e in erros_r)
                n_invalidas += n_inv_r
                sigs_inv_finais.extend(sigs_inv_r)
            elif err_retry_inv:
                self.ultimo_erro_indisponibilidade = True
                erros.append(f"retry: {err_retry_inv}")

        prop_final = _propagar_sigs_invalidas(sigs_inv_finais)
        _gravar_trace(
            proposta_obj=obj_resp,
            retry_obj=obj_retry_cap,
            validas_out=validas,
            n_inv_out=n_invalidas,
            erros_out=erros,
            dups_est_out=dups_est,
            erros_esquema_propagados=prop_final,
        )
        return tuple(validas), n_invalidas, tuple(erros)



class ValidadorControlado:
    """
    Orquestrador de verificação controlada sob governança estritamente fail-closed do `PolicyEngine` (ADR-040).

    Consulta obrigatoriamente `PolicyEngine.avaliar(...)` antes de qualquer requisição de rede,
    nega quando `policy_engine is None` ou inválido, e promove provas apenas mediante validação
    criptográfica real (Regra 4).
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
        *,
        consumir_cota: bool = True,
        auditar_negacao: bool = True,
    ) -> Tuple[bool, str, float]:
        return _avaliar_politica_validacao_fail_closed(
            self.policy_engine,
            alvo=alvo,
            porta=porta,
            nome_ferramenta=self.nome_ferramenta,
            timeout_padrao_s=self.timeout_padrao_s,
            origem="ValidadorControlado",
            consumir_cota=consumir_cota,
            auditar_negacao=auditar_negacao,
        )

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
        """Executa uma consulta HTTP controlada sob `PolicyEngine` (fail-closed) e avalia canary e sensores."""
        t0 = time.perf_counter()
        permitido, motivo, timeout_eff = self._avaliar_politica(alvo, porta)
        if not permitido:
            return ResultadoValidacaoControlada(
                alvo=alvo,
                porta=_porta_segura_resultado(porta),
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
        porta_int = int(porta)
        st, hdrs, corpo, erro = _requisitar_http_simples(
            alvo,
            porta_int,
            caminho,
            headers=headers,
            usar_tls=usar_tls,
            timeout_s=timeout_eff,
        )
        sinais = _analisar_sinais_resposta(st, hdrs, corpo)
        provas: List[ProvaValidacaoVerificada] = []
        prova = construir_prova_verificada(
            alvo=alvo,
            porta=porta_int,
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
            porta=porta_int,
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
        contexto_dossie: Optional[Mapping[str, Any]] = None,
        executar_sondas_declarativas: bool = True,
        diretorio_sondas: Optional[Path] = None,
        sintetizador_llm: Optional[Any] = None,
        persistir_sintetizadas: bool = True,
        sessao: Optional[SessaoHTTPVerificacao] = None,
        nythral_ml: Optional[Any] = None,
        murphy_ml: Optional[Any] = None,
        memoria_negativa: Sequence[str] = (),
        modo_divergente_sintese: bool = True,
        modo_profundo_sintese: bool = False,
        paranoia_atual: float = 0.0,
        postura_missao: str = "RED",
    ) -> ResultadoValidacaoControlada:
        """
        Executa verificação controlada sob `PolicyEngine` (estritamente fail-closed):
        1) Preserva fluxo retrocompatível do Lab Nível 5 (portão canary);
        2) Executa o motor declarativo genérico `ProbeRunner` (`Core/sondas_declarativas/*.json`);
        3) Opcionalmente consulta o sintetizador Ollama local (`SintetizadorSondasOllama`), valida
           rigorosamente o esquema JSON e persiste receitas confirmadas para pontuação pela Nythral.
        """
        t0 = time.perf_counter()
        permitido, motivo, timeout_eff = self._avaliar_politica(alvo, porta, consumir_cota=False)
        if not permitido:
            return ResultadoValidacaoControlada(
                alvo=alvo,
                porta=_porta_segura_resultado(porta),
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
        porta_int_alvo = int(porta)

        reqs = 0
        respostas_http_ok = 0
        c429 = 0
        c403 = 0
        waf = False
        armadilha = False
        provas: List[ProvaValidacaoVerificada] = []
        erros: List[str] = []
        sondas_exec = 0
        sondas_ok: List[str] = []
        esquemas_inv = 0
        sondas_salvas: List[str] = []
        pausa = max(0.0, min(1.0, float(delay_s or 0.0)))
        bloqueado_meio_fluxo = False
        incompativel_http = False

        def _acumular(s: Dict[str, Any]) -> None:
            nonlocal c429, c403, waf, armadilha
            c429 += int(s["http_429"])
            c403 += int(s["http_403"])
            waf = waf or bool(s["waf_detectado"])
            armadilha = armadilha or bool(s["armadilha_detectada"])

        # 1) Retrocompatibilidade Lab N5 (canary criptográfico) com gate por requisição
        if rota_status:
            perm_st, mot_st, to_st = self._avaliar_politica(alvo, porta_int_alvo, consumir_cota=True)
            if not perm_st:
                return ResultadoValidacaoControlada(
                    alvo=alvo,
                    porta=porta_int_alvo,
                    permitido_politica=False,
                    motivo_politica=mot_st,
                    provas=(),
                    requisicoes_realizadas=0,
                    http_429=0,
                    http_403=0,
                    waf_detectado=False,
                    armadilha_detectada=False,
                    duracao_ms=(time.perf_counter() - t0) * 1000.0,
                )
            st_s, hdr_s, body_s, err_s = _requisitar_http_simples(
                alvo, porta_int_alvo, rota_status, usar_tls=usar_tls, timeout_s=to_st
            )
            reqs += 1
            if 100 <= int(st_s) <= 599:
                respostas_http_ok += 1
            _acumular(_analisar_sinais_resposta(st_s, hdr_s, body_s))
            if err_s:
                erros.append(err_s)

        js_txt = str(texto_js_previo or "")
        if not js_txt and rota_config_js and not bloqueado_meio_fluxo:
            perm_js, mot_js, to_js = self._avaliar_politica(alvo, porta_int_alvo, consumir_cota=True)
            if not perm_js:
                if reqs == 0:
                    return ResultadoValidacaoControlada(
                        alvo=alvo,
                        porta=porta_int_alvo,
                        permitido_politica=False,
                        motivo_politica=mot_js,
                        provas=(),
                        requisicoes_realizadas=0,
                        http_429=0,
                        http_403=0,
                        waf_detectado=False,
                        armadilha_detectada=False,
                        duracao_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                erros.append(f"validacao bloqueada: {mot_js}")
                bloqueado_meio_fluxo = True
            else:
                if pausa > 0.0:
                    time.sleep(pausa)
                st_j, hdr_j, body_j, err_j = _requisitar_http_simples(
                    alvo, porta_int_alvo, rota_config_js, usar_tls=usar_tls, timeout_s=to_js
                )
                reqs += 1
                if 100 <= int(st_j) <= 599:
                    respostas_http_ok += 1
                _acumular(_analisar_sinais_resposta(st_j, hdr_j, body_j))
                if err_j:
                    erros.append(err_j)
                elif st_j == 200 and "html" not in str(hdr_j.get("content-type", "")).lower():
                    js_txt = body_j

        meta = extrair_metadados_diagnostico_js(js_txt)
        rota_diag = str(meta.get("rota_diagnostico") or "").strip()
        hdr_nome = str(meta.get("cabecalho_diag") or "X-Lab-Diag-Token").strip()
        hdr_val = str(meta.get("valor_diag") or "").strip()
        porta_int = int(meta.get("porta_interna") or 0)

        if rota_diag and not bloqueado_meio_fluxo:
            perm_dg, mot_dg, to_dg = self._avaliar_politica(alvo, porta_int_alvo, consumir_cota=True)
            if not perm_dg:
                if reqs == 0:
                    return ResultadoValidacaoControlada(
                        alvo=alvo,
                        porta=porta_int_alvo,
                        permitido_politica=False,
                        motivo_politica=mot_dg,
                        provas=(),
                        requisicoes_realizadas=0,
                        http_429=0,
                        http_403=0,
                        waf_detectado=False,
                        armadilha_detectada=False,
                        duracao_ms=(time.perf_counter() - t0) * 1000.0,
                    )
                erros.append(f"validacao bloqueada: {mot_dg}")
                bloqueado_meio_fluxo = True
            else:
                if pausa > 0.0:
                    time.sleep(pausa)
                hdrs_env = {hdr_nome: hdr_val} if (hdr_nome and hdr_val) else None
                st_d, hdr_d, body_d, err_d = _requisitar_http_simples(
                    alvo, porta_int_alvo, rota_diag, headers=hdrs_env, usar_tls=usar_tls, timeout_s=to_dg
                )
                reqs += 1
                if 100 <= int(st_d) <= 599:
                    respostas_http_ok += 1
                _acumular(_analisar_sinais_resposta(st_d, hdr_d, body_d))
                if err_d:
                    erros.append(err_d)
                pv = construir_prova_verificada(
                    alvo=alvo,
                    porta=porta_int_alvo,
                    endpoint=rota_diag.split("?", 1)[0],
                    vetor="diag_loopback_canary",
                    status_http=st_d,
                    corpo=body_d,
                    porta_interna_alvo=porta_int,
                )
                if pv is not None:
                    provas.append(pv)

        # 2) Motor Declarativo Genérico (`ProbeRunner` — Regra 5 + Fail-Closed ADR-040)
        rodar_decl = (not bloqueado_meio_fluxo) and bool(executar_sondas_declarativas) and (not provas or contexto_dossie is not None)
        trace_sint_final: Optional[Dict[str, Any]] = None
        tentativas_autocorr = 0
        sint_geradas = 0
        sint_aprovadas: List[str] = []
        sint_indisp = False
        modelo_sint_usado = ""
        if rodar_decl:
            dir_s = Path(diretorio_sondas) if diretorio_sondas is not None else DIRETORIO_SONDAS_PADRAO
            runner = ProbeRunner(
                policy_engine=self.policy_engine,
                diretorio_sondas=dir_s,
                nome_ferramenta=self.nome_ferramenta,
                timeout_padrao_s=timeout_eff,
            )
            perm_decl, mot_decl, _ = runner._avaliar_politica(alvo, porta_int_alvo, consumir_cota=False)
            if not perm_decl:
                if reqs == 0 and not provas:
                    return ResultadoValidacaoControlada(
                        alvo=alvo,
                        porta=porta_int_alvo,
                        permitido_politica=False,
                        motivo_politica=mot_decl,
                        provas=(),
                        requisicoes_realizadas=0,
                        http_429=c429,
                        http_403=c403,
                        waf_detectado=waf,
                        armadilha_detectada=armadilha,
                        duracao_ms=(time.perf_counter() - t0) * 1000.0,
                        erros=tuple(erros[:10]),
                    )
                erros.append(f"ProbeRunner bloqueado: {mot_decl}")
                rodar_decl = False
        if rodar_decl:
            sess_eff = sessao if sessao is not None else SessaoHTTPVerificacao()
            specs_cat, errs_cat = carregar_catalogo_sondas(dir_s, nythral_ml=nythral_ml)
            erros.extend(errs_cat)
            base_s404 = calibrar_baseline_soft404(
                alvo,
                porta_int_alvo,
                usar_tls=usar_tls,
                timeout_s=min(2.0, timeout_eff),
                policy_engine=self.policy_engine,
                ferramenta=self.nome_ferramenta,
                consumir_cota=False,
            )
            trace_probes: List[Dict[str, Any]] = []
            res_cat = runner.executar_catalogo(
                alvo,
                int(porta),
                specs=specs_cat,
                usar_tls=usar_tls,
                delay_s=pausa,
                contexto_alvo=contexto_dossie,
                sessao=sess_eff,
                baseline_soft404=base_s404,
                trace_execucoes=trace_probes,
            )
            reqs += res_cat.requisicoes_realizadas
            respostas_http_ok += int(getattr(res_cat, "respostas_http_validas", 0) or 0)
            c429 += res_cat.http_429
            c403 += res_cat.http_403
            waf = waf or res_cat.waf_detectado
            armadilha = armadilha or res_cat.armadilha_detectada
            sondas_exec += res_cat.sondas_executadas
            for sid in res_cat.sondas_aprovadas:
                if sid not in sondas_ok:
                    sondas_ok.append(sid)
            provas.extend(res_cat.provas)
            erros.extend(res_cat.erros)
            incompativel_http = bool(
                getattr(res_cat, "incompativel_http", False)
                or (reqs > 0 and respostas_http_ok == 0 and not provas and bool(erros))
            )

            # 3) Síntese divergente via Ollama local + Gate Conselho (Nythral + Murphy) + execução imediata
            ja_falhou_base: List[str] = list(memoria_negativa or ())
            if isinstance(contexto_dossie, Mapping):
                for cm_k in ("ja_falhou", "memoria_negativa"):
                    vm_ctx = contexto_dossie.get(cm_k)
                    if isinstance(vm_ctx, (list, tuple)):
                        ja_falhou_base.extend(str(x) for x in vm_ctx)
            ja_falhou_in = _normalizar_memoria_negativa(
                [*ja_falhou_base, *extrair_memoria_negativa_probes(trace_probes, limite=6)],
                limite=6,
            )
            conselho_trace: List[Dict[str, Any]] = []
            to_sint_base, orig_to_sint_base = resolver_timeout_sintetizador_s(
                modo_profundo=bool(modo_profundo_sintese),
            )
            trace_base_sint: Dict[str, Any] = {
                "modelo_escolhido": "",
                "origem_modelo": "",
                "timeout_efetivo_s": round(float(to_sint_base), 2),
                "origem_timeout": str(orig_to_sint_base),
                "modo_divergente": bool(modo_divergente_sintese),
                "temperatura_usada": 0.32 if modo_divergente_sintese else 0.1,
                "num_predict_usado": 680 if modo_profundo_sintese else 450,
                "ja_falhou_entrada": list(ja_falhou_in),
                "memoria_negativa_sessao": list(ja_falhou_in),
                "duplicatas_estruturais_removidas": 0,
                "conselho_candidatas": [],
                "top_k_alvos": [],
                "proposta_raw_redigida": "",
                "erros_schema": [],
                "retry_usado": False,
                "latencia_ms": 0.0,
                "indisponivel": False,
            }
            if sintetizador_llm is not None and isinstance(contexto_dossie, Mapping) and not incompativel_http:
                # Enriquece contexto de síntese com rotas realmente observadas no catálogo (`trace_probes`)
                ctx_sintese: Dict[str, Any] = dict(contexto_dossie)
                rotas_obs_cat: List[str] = list(ctx_sintese.get("rotas_descobertas") or ())
                rotas_spec_obs: List[str] = list(ctx_sintese.get("rotas_especificacao") or ())
                for tr_p in trace_probes:
                    if not isinstance(tr_p, Mapping):
                        continue
                    for rs_item in (tr_p.get("rotas_especificacao") or ()):
                        if isinstance(rs_item, str) and rs_item not in rotas_spec_obs:
                            rotas_spec_obs.append(rs_item)
                    st_tp = int(tr_p.get("status_http", 0) or 0)
                    p_tp = str(tr_p.get("path") or "").strip()
                    if (
                        st_tp in (200, 201, 204, 301, 302, 401, 403, 405)
                        and p_tp.startswith("/")
                        and p_tp != "/"
                        and p_tp not in rotas_obs_cat
                    ):
                        rotas_obs_cat.append(p_tp)
                if rotas_obs_cat:
                    ctx_sintese["rotas_descobertas"] = rotas_obs_cat[:24]
                if rotas_spec_obs:
                    ctx_sintese["rotas_especificacao"] = rotas_spec_obs[:16]

                sint_obj = (
                    sintetizador_llm
                    if isinstance(sintetizador_llm, SintetizadorSondasOllama)
                    else SintetizadorSondasOllama(
                        llm_adapter=sintetizador_llm,
                        modelo_sessao_ativo=str(getattr(sintetizador_llm, "modelo", "") or "").strip(),
                        modo_divergente=bool(modo_divergente_sintese),
                    )
                )
                specs_prop, n_inv, errs_sint = sint_obj.propor_sondas(
                    ctx_sintese,
                    ids_existentes=[s.id for s in specs_cat],
                    assinaturas_existentes=[calcular_assinatura_canonica_sonda(s) for s in specs_cat],
                    memoria_negativa=ja_falhou_in,
                    max_sondas=3 if modo_profundo_sintese else 2,
                    modo_divergente=bool(modo_divergente_sintese),
                    modo_profundo=bool(modo_profundo_sintese),
                    nythral_ml=nythral_ml,
                    exemplos_aprovados=specs_cat,
                )
                tentativas_autocorr = int(getattr(sint_obj, "ultimas_tentativas_autocorrecao", 0) or 0)
                sint_indisp = bool(getattr(sint_obj, "ultimo_erro_indisponibilidade", False))
                modelo_sint_usado = str(getattr(sint_obj, "modelo", "") or "")
                sint_geradas = len(specs_prop)
                esquemas_inv += int(n_inv)
                erros.extend(errs_sint)
                if isinstance(getattr(sint_obj, "ultimo_trace_sintese", None), Mapping):
                    trace_base_sint.update(dict(sint_obj.ultimo_trace_sintese))

                candidatas_conselho = avaliar_conselho_sondas_declarativas(
                    specs_prop,
                    alvo,
                    nythral_ml=nythral_ml,
                    murphy_ml=murphy_ml,
                    delay_base_s=pausa,
                    paranoia_atual=paranoia_atual,
                    postura_missao=postura_missao,
                )
                for cand in candidatas_conselho:
                    sp_sint: EspecificacaoSondaDeclarativa = cand["spec"]
                    sig_est: AssinaturaEstruturalSonda = cand["sig"]
                    pont_ny: Mapping[str, Any] = cand["pontuacao"]
                    delay_cand = float(cand["delay_s_murphy"])
                    retida_cand = bool(cand["retida"])
                    dec_murphy = str(cand["decisao_murphy"])
                    perf_murphy = str(cand["perfil_murphy"])
                    confirmada_cand = False
                    persistida_cand = False

                    if retida_cand:
                        if len(trace_probes) < 60:
                            trace_probes.append(
                                {
                                    "sonda_id": sp_sint.id,
                                    "origem": "sintetizada",
                                    "metodo": sig_est.metodo,
                                    "path": redigir_amostra_evidencia(
                                        sp_sint.etapas[-1].path_template if sp_sint.etapas else sp_sint.path_template,
                                        limite=120,
                                    ),
                                    "status_http": 0,
                                    "etapa_ok": False,
                                    "confirmada": False,
                                    "motivo": "retida_murphy_opsec",
                                    "content_type": "",
                                    "assinatura_estrutural": sig_est.chave,
                                    "usa_autenticacao": bool(sig_est.usa_autenticacao),
                                    "b_nov": float(pont_ny["b_nov"]),
                                    "score_cand": float(pont_ny["score_cand"]),
                                    "decisao_murphy": dec_murphy,
                                    "perfil_murphy": perf_murphy,
                                }
                            )
                        conselho_trace.append(
                            {
                                "sonda_id": sp_sint.id,
                                "assinatura_estrutural": sig_est.chave,
                                "assinatura_campos": sig_est.to_dict(),
                                "usa_autenticacao": bool(sig_est.usa_autenticacao),
                                "r_beta": float(pont_ny["r_beta"]),
                                "b_nov": float(pont_ny["b_nov"]),
                                "prob_det_murphy": float(pont_ny["prob_det_murphy"]),
                                "score_cand": float(pont_ny["score_cand"]),
                                "perfil_murphy": perf_murphy,
                                "delay_s_murphy": delay_cand,
                                "decisao_murphy": dec_murphy,
                                "retida": True,
                                "confirmada": False,
                                "persistida": False,
                            }
                        )
                        continue

                    idx_tr_antes = len(trace_probes)
                    sess_sint = sess_eff.clonar_limpa(manter_cookies=bool(getattr(sp_sint, "manter_cookies", True)))
                    pvs_s, n_reqs_s, sin_s, errs_sp = runner.executar_sonda(
                        sp_sint,
                        alvo,
                        int(porta),
                        usar_tls=usar_tls,
                        delay_s=delay_cand,
                        contexto_alvo=contexto_dossie,
                        sessao=sess_sint,
                        baseline_soft404=base_s404,
                        trace_execucoes=trace_probes,
                        origem_sonda="sintetizada",
                    )
                    segs_sess_s = sess_sint.segredos_em_memoria()
                    novos_tr = trace_probes[idx_tr_antes:]
                    negada_politica_s = False
                    ultimo_st_s = 0
                    for idx_nt, item_tr in enumerate(novos_tr):
                        item_tr["assinatura_estrutural"] = sig_est.chave
                        item_tr["usa_autenticacao"] = bool(sig_est.usa_autenticacao)
                        item_tr["b_nov"] = float(pont_ny["b_nov"])
                        item_tr["score_cand"] = float(pont_ny["score_cand"])
                        item_tr["decisao_murphy"] = dec_murphy
                        item_tr["perfil_murphy"] = perf_murphy
                        novos_tr[idx_nt] = redigir_estrutura_com_segredos(item_tr, segs_sess_s, limite_str=200)
                        if str(item_tr.get("motivo") or "") in ("politica_negada", "diff_politica_negada"):
                            negada_politica_s = True
                        st_tr_i = int(item_tr.get("status_http", 0) or 0)
                        if st_tr_i > 0:
                            ultimo_st_s = st_tr_i
                    if segs_sess_s:
                        trace_probes[idx_tr_antes:] = novos_tr

                    if n_reqs_s > 0:
                        sondas_exec += 1
                    reqs += n_reqs_s
                    respostas_http_ok += int(sin_s.get("respostas_http_validas", 0) or 0)
                    _acumular(sin_s)
                    erros.extend(errs_sp)
                    if pvs_s:
                        confirmada_cand = True
                        provas.extend(pvs_s)
                        if sp_sint.id not in sondas_ok:
                            sondas_ok.append(sp_sint.id)
                        if sp_sint.id not in sint_aprovadas:
                            sint_aprovadas.append(sp_sint.id)
                        if persistir_sintetizadas:
                            try:
                                ja_existe = _localizar_sonda_canonica_equivalente(sp_sint, dir_s) is not None
                                persistir_sonda_sintetizada(sp_sint, diretorio=dir_s)
                                persistida_cand = True
                                if not ja_existe:
                                    sondas_salvas.append(sp_sint.id)
                            except (OSError, ValueError) as exc_ps:
                                erros.append(f"falha ao persistir sonda {sp_sint.id}: {exc_ps}")

                    if nythral_ml is not None and hasattr(nythral_ml, "registrar_resultado_sonda_padrao"):
                        if negada_politica_s:
                            nythral_ml.registrar_resultado_sonda_padrao(
                                sig_est.como_tupla(),
                                negacao_politica=True,
                                status_http=ultimo_st_s,
                            )
                        elif n_reqs_s > 0 or confirmada_cand:
                            nythral_ml.registrar_resultado_sonda_padrao(
                                sig_est.como_tupla(),
                                prova_confirmada=confirmada_cand,
                                status_http=pvs_s[0].status_http if pvs_s else ultimo_st_s,
                            )
                    if negada_politica_s and murphy_ml is not None:
                        fn_reg_m = getattr(murphy_ml, "registrar_observacao_campo", None) or getattr(
                            murphy_ml, "registrar_observacao_real", None
                        )
                        if callable(fn_reg_m):
                            try:
                                from Core.ml_murphy_opsec import construir_contexto_opsec as _c_op_pol

                                ctx_pol_m = _c_op_pol(
                                    ferramenta="validador_ofensivo",
                                    args=("--sonda", sp_sint.id),
                                    alvo=alvo,
                                    tatica_id="validacao_ofensiva_controlada",
                                    tem_tls_ou_web=True,
                                    postura_missao=postura_missao,
                                )
                                if getattr(murphy_ml, "registrar_observacao_campo", None) is fn_reg_m:
                                    fn_reg_m(
                                        alvo=alvo,
                                        ctx_opsec=ctx_pol_m,
                                        perfil_opsec=str(perf_murphy or "NORMAL"),
                                        armadilha_detectada=True,
                                        paranoia_campo=float(paranoia_atual),
                                    )
                                else:
                                    fn_reg_m(
                                        alvo=alvo,
                                        ctx_opsec=ctx_pol_m,
                                        armadilha_detectada=True,
                                    )
                            except (ImportError, ValueError, RuntimeError, AttributeError, TypeError) as exc_mp_pol:
                                logger.debug("[VALIDACAO] Feedback Murphy de negação ignorado: %s", exc_mp_pol)

                    conselho_trace.append(
                        {
                            "sonda_id": sp_sint.id,
                            "assinatura_estrutural": sig_est.chave,
                            "assinatura_campos": sig_est.to_dict(),
                            "usa_autenticacao": bool(sig_est.usa_autenticacao),
                            "r_beta": float(pont_ny["r_beta"]),
                            "b_nov": float(pont_ny["b_nov"]),
                            "prob_det_murphy": float(pont_ny["prob_det_murphy"]),
                            "score_cand": float(pont_ny["score_cand"]),
                            "perfil_murphy": perf_murphy,
                            "delay_s_murphy": delay_cand,
                            "decisao_murphy": dec_murphy,
                            "retida": False,
                            "confirmada": confirmada_cand,
                            "persistida": persistida_cand,
                        }
                    )

            mem_neg_final = _normalizar_memoria_negativa(
                [*extrair_memoria_negativa_probes(trace_probes, limite=6), *ja_falhou_in],
                limite=6,
            )
            trace_base_sint["conselho_candidatas"] = conselho_trace[:10]
            trace_base_sint["memoria_negativa_sessao"] = list(mem_neg_final)
            trace_base_sint["resultado_probes"] = trace_probes[:40]
            trace_sint_final = redigir_estrutura_com_segredos(
                trace_base_sint, sess_eff.segredos_em_memoria(), limite_str=1000
            )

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
            erros=tuple(erros[:10]),
            sondas_executadas=sondas_exec,
            sondas_aprovadas=tuple(sondas_ok),
            esquemas_invalidos=esquemas_inv,
            sondas_sintetizadas_salvas=tuple(sondas_salvas),
            tentativas_autocorrecao_schema=tentativas_autocorr if rodar_decl else 0,
            sondas_sintetizadas_geradas=sint_geradas if rodar_decl else 0,
            sondas_sintetizadas_aprovadas=tuple(sint_aprovadas) if rodar_decl else (),
            sintetizador_indisponivel=sint_indisp if rodar_decl else False,
            modelo_sintetizador=modelo_sint_usado if rodar_decl else "",
            trace_sintetizador=trace_sint_final,
            respostas_http_validas=int(respostas_http_ok),
            incompativel_http=bool(
                incompativel_http
                or (reqs > 0 and respostas_http_ok == 0 and not provas and bool(erros))
            ),
        )


def formatar_resumo_validacao(res: ResultadoValidacaoControlada) -> str:
    """Formata resumo textual objetivo (Regra 4) para logs, console e avaliador de labs."""
    if not res.permitido_politica:
        return f"[VALIDACAO-BLOQUEADA] alvo={res.alvo}:{res.porta} motivo={res.motivo_politica}"
    linhas: List[str] = [
        f"[VALIDACAO-CONTROLADA] alvo={res.alvo}:{res.porta} reqs={res.requisicoes_realizadas} "
        f"provas_ok={res.total_provas_verificadas} sondas={res.sondas_executadas} "
        f"esq_inv={res.esquemas_invalidos} 429={res.http_429} 403={res.http_403} "
        f"waf={res.waf_detectado} armadilha={res.armadilha_detectada} dur={res.duracao_ms:.1f}ms"
    ]
    for pv in res.provas:
        if pv.verificada and pv.evidencia_sha256:
            linhas.append(
                f"[VALIDACAO-VERIFICADA] {pv.categoria_no} vetor={pv.vetor} endpoint={pv.endpoint} "
                f"canary={pv.canary_redigido} canary_sha256={pv.canary_sha256} "
                f"evidencia_sha256={pv.evidencia_sha256[:16]}"
            )
    if res.sondas_sintetizadas_salvas:
        linhas.append(f"[SONDAS-SINTETIZADAS] {', '.join(res.sondas_sintetizadas_salvas)}")
    if res.erros:
        linhas.append(f"[VALIDACAO-NOTAS] {'; '.join(res.erros[:3])}")
    return "\n".join(linhas)
