"""
========================================================================================
HIVEMIND — DESPACHANTE OODA DE SPORES & TRÍADE ML EM RUNTIME (ADR-049 / ADR-052)
Arquivo: Core/despachante_spores_missao.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Responsabilidades:
- Despachar exclusivamente estratégias aprovadas no estado `DESPACHO_SPORES` com
  integridade criptográfica `SHA-256` verificada (`fsm.validar_pronto_para_despacho()`);
- Fechar o ciclo OODA real (Observar -> Orientar -> Decidir -> Agir) dentro do
  `EnvelopeMandatoMissao` aprovado (Regra 15), mantendo um Grafo Vivo de Hipóteses
  (`PENDENTE`, `EM_TESTE`, `CONFIRMADA`, `REFUTADA`, `SATURADA`) e escalando fail-closed
  para `REVISAO_OPERADOR` com 0 ações fora do Envelope ao detectar novo alvo, porta,
  casta ou salto de privilégio;
- Parar deterministicamente por saturação epistêmica (`SATURACAO_EPISTEMICA`) após
  `N = 2` ciclos consecutivos sem ganho material, normalizando ruído volátil
  (timestamps, UUIDs, nonces/ETags e jitter de tamanho `< 2%`);
- Acoplar em runtime a Tríade ML real:
    * Yuki: prioriza hipóteses `PENDENTE` (`aprofundar` vs `pivotar`);
    * Nythral: filtra memória negativa, pontua primitivas e executa portão síncrono
      de 4 filtros (`esquema válido` + `prova SHA-256 verificada` + `OPSEC Regra 4` +
      `anti-prompt-injection ADR-040`) antes de promover receitas em `sintetizadas/`;
    * Murphy: reage a `403`/`429`/WAF/latência modulando cadência (`delay_s`) e
      concorrência (`max_spores_efetivo`);
- Remover travas hardcoded de `persistir_sintetizadas` e `max_passos_react_host`,
  subordinando ambas à governança do `EnvelopeMandatoMissao` selado por `SHA-256`;
- Produzir trilha audível e OPSEC-redigida (`OODATraceEntry`: hipótese -> ação ->
  evidência -> decisão) e reutilizar exclusivamente `OrquestradorColoniaViva` +
  `SporeChassis` sem criar pools paralelos de threads.
========================================================================================
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from enum import Enum
import hashlib
import json
import logging
import math
from pathlib import Path
import re
import shutil
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

try:
    from Core.analise_web_superficie import (
        MODO_WEB_BLOQUEADO,
        MODO_WEB_RAPIDA,
        analisar_superficie_web_alvo,
        normalizar_alvo_web,
    )
    from Core.cofre_artefatos import CofreArtefatosMissao
    from Core.colonia_viva import DominioOperacional, OrquestradorColoniaViva, TarefaColonia
    from Core.conselho_tenentes import ErroConselhoLLMIndisponivel
    from Core.coordenador_triade_ml import (
        ContextoFerramentaML,
        EstadoSituacionalAlvo,
    )
    from Core.deadline_context import (
        DeadlineContext,
        ErroDeadlineExpirado,
        ErroOperacaoCancelada,
    )
    from Core.executor_unificado_spore import (
        ContextoExecucaoCampo,
        ExecutorUnificadoSpore,
        RegistroExecutoresSpore,
        construir_tarefas_de_decisao_mothermind,
    )
    from Core.genoma_spores import (
        GenomaOperacionalSpore,
        MotorEvolutivoGenoma,
        inferir_nicho_operacional,
    )
    from Core.ml_murphy_opsec import construir_contexto_opsec
    from Core.motor_host_declarativo import (
        HostProbeRunner,
        TIMEOUT_TOTAL_REACT_HOST_MAX_S,
        redigir_evidencia_host_opsec,
    )
    from Core.motor_missao_fsm import (
        HipotesePendenteEscalacao,
        MotorMissaoFSM,
    )
    from Core.planejador_estrategia_missao import (
        CastaSporeMissao,
        EnvelopeMandatoMissao,
        ErroLLMPlanejadorIndisponivel,
        ErroValidacaoEstrategia,
        NivelPrivilegioMandato,
        PropostaAcaoOODA,
        TarefaSporePlanejada,
        avaliar_coerencia_proposta_ooda,
        extrair_alvo_porta_esquema,
        inferir_nivel_privilegio_tarefa,
        normalizar_alvo_envelope,
        resolver_timeout_planejador_s,
    )
    from Core.policy_engine import (
        MOTIVO_ERRO_AVALIACAO_POLITICA,
        avaliar_politica_fail_closed,
    )
    from Core.politica_sintese_adapter import (
        HardDenyPolicyError,
        HitlApprovalDeniedError,
    )
    from Core.session_transport import (
        EstadoSessaoHost,
        SessaoPTYLocal,
        SessaoSSHPersistente,
    )
    from Core.sintetizador_payloads import (
        ArtefatoSintetizado,
        ExecutionDenied,
        GatewayError,
        ModoExecucao,
        ResultadoExecucaoSintese,
        ScopeViolation,
        SinteseError,
        SinteseValidationError,
        SintetizadorVerificacaoOODA,
        SolicitacaoSintese,
    )
    from Core.terminal_harness import (
        CausaErroTerminal,
        ClassificacaoCausaEpigenetica,
        ResultadoExecucaoTerminal,
        TerminalToolHarness,
    )
    from Core.validacao_controlada import (
        DIRETORIO_SONDAS_PADRAO,
        EspecificacaoSondaDeclarativa,
        SintetizadorSondasOllama,
        ValidadorControlado,
        detectar_prompt_injection_fewshot,
        extrair_assinatura_estrutural_sonda,
        persistir_sonda_sintetizada,
        redigir_estrutura_opsec,
        resolver_timeout_sintetizador_s,
        sanitizar_receita_para_fewshot,
        validar_esquema_sonda_declarativa,
    )
except ImportError:
    from analise_web_superficie import (  # type: ignore
        MODO_WEB_BLOQUEADO,
        MODO_WEB_RAPIDA,
        analisar_superficie_web_alvo,
        normalizar_alvo_web,
    )
    from cofre_artefatos import CofreArtefatosMissao  # type: ignore
    from colonia_viva import DominioOperacional, OrquestradorColoniaViva, TarefaColonia  # type: ignore
    from conselho_tenentes import ErroConselhoLLMIndisponivel  # type: ignore
    from coordenador_triade_ml import (  # type: ignore
        ContextoFerramentaML,
        EstadoSituacionalAlvo,
    )
    from deadline_context import (  # type: ignore
        DeadlineContext,
        ErroDeadlineExpirado,
        ErroOperacaoCancelada,
    )
    from executor_unificado_spore import (  # type: ignore
        ContextoExecucaoCampo,
        ExecutorUnificadoSpore,
        RegistroExecutoresSpore,
        construir_tarefas_de_decisao_mothermind,
    )
    from genoma_spores import (  # type: ignore
        GenomaOperacionalSpore,
        MotorEvolutivoGenoma,
        inferir_nicho_operacional,
    )
    from ml_murphy_opsec import construir_contexto_opsec  # type: ignore
    from motor_host_declarativo import (  # type: ignore
        HostProbeRunner,
        TIMEOUT_TOTAL_REACT_HOST_MAX_S,
        redigir_evidencia_host_opsec,
    )
    from motor_missao_fsm import (  # type: ignore
        HipotesePendenteEscalacao,
        MotorMissaoFSM,
    )
    from planejador_estrategia_missao import (  # type: ignore
        CastaSporeMissao,
        EnvelopeMandatoMissao,
        ErroLLMPlanejadorIndisponivel,
        ErroValidacaoEstrategia,
        NivelPrivilegioMandato,
        PropostaAcaoOODA,
        TarefaSporePlanejada,
        avaliar_coerencia_proposta_ooda,
        extrair_alvo_porta_esquema,
        inferir_nivel_privilegio_tarefa,
        normalizar_alvo_envelope,
        resolver_timeout_planejador_s,
    )
    from policy_engine import (  # type: ignore
        MOTIVO_ERRO_AVALIACAO_POLITICA,
        avaliar_politica_fail_closed,
    )
    from politica_sintese_adapter import (  # type: ignore
        HardDenyPolicyError,
        HitlApprovalDeniedError,
    )
    from session_transport import (  # type: ignore
        EstadoSessaoHost,
        SessaoPTYLocal,
        SessaoSSHPersistente,
    )
    from sintetizador_payloads import (  # type: ignore
        ArtefatoSintetizado,
        ExecutionDenied,
        GatewayError,
        ModoExecucao,
        ResultadoExecucaoSintese,
        ScopeViolation,
        SinteseError,
        SinteseValidationError,
        SintetizadorVerificacaoOODA,
        SolicitacaoSintese,
    )
    from terminal_harness import (  # type: ignore
        CausaErroTerminal,
        ClassificacaoCausaEpigenetica,
        ResultadoExecucaoTerminal,
        TerminalToolHarness,
    )
    from validacao_controlada import (  # type: ignore
        DIRETORIO_SONDAS_PADRAO,
        EspecificacaoSondaDeclarativa,
        SintetizadorSondasOllama,
        ValidadorControlado,
        detectar_prompt_injection_fewshot,
        extrair_assinatura_estrutural_sonda,
        persistir_sonda_sintetizada,
        redigir_estrutura_opsec,
        resolver_timeout_sintetizador_s,
        sanitizar_receita_para_fewshot,
        validar_esquema_sonda_declarativa,
    )

logger = logging.getLogger("Hivemind.DespachanteSporesMissao")

STATUS_TAREFA_CONCLUIDA: str = "CONCLUIDA"
STATUS_TAREFA_BLOQUEADA_POLITICA: str = "BLOQUEADA_POLITICA"
STATUS_TAREFA_ERRO_CONEXAO: str = "ERRO_CONEXAO"
STATUS_TAREFA_FALHA_EXECUCAO: str = "FALHA_EXECUCAO"
STATUS_TAREFA_DEPENDENCIA_NAO_ATENDIDA: str = "DEPENDENCIA_NAO_ATENDIDA"
STATUS_TAREFA_DESABILITADA: str = "DESABILITADA"
STATUS_TAREFA_ABORTADA: str = "ABORTADA"
STATUS_TAREFA_TIMEOUT: str = "TIMEOUT"

LIMIAR_CICLOS_SATURACAO_EPISTEMICA: int = 2
TOLERANCIA_VARIACAO_TAMANHO_RUIDO: float = 0.02

MOTIVO_PARADA_OBJETIVO_PROVADO: str = "OBJETIVO_PROVADO"
MOTIVO_PARADA_SATURACAO_EPISTEMICA: str = "SATURACAO_EPISTEMICA"
MOTIVO_PARADA_GRAFO_ESGOTADO: str = "GRAFO_HIPOTESES_ESGOTADO"
MOTIVO_PARADA_ESCALACAO_ENVELOPE: str = "ESCALACAO_ENVELOPE"
MOTIVO_PARADA_LIMITE_CICLOS: str = "LIMITE_CICLOS_OODA"
MOTIVO_PARADA_ABORTO: str = "ABORTO_OPERADOR"
MOTIVO_PARADA_TIMEOUT: str = "TIMEOUT_GLOBAL"

_MAPA_CASTA_CHASSIS: Dict[CastaSporeMissao, str] = {
    CastaSporeMissao.SPORE_WEB_SUPERFICIE: "operador_web",
    CastaSporeMissao.SPORE_WEB_VALIDACAO: "operador_web",
    CastaSporeMissao.SPORE_HOST_LPE: "operador_ssh",
    CastaSporeMissao.SPORE_CLI_RECON: "batedor",
}

_MAPA_DOMINIO_CASTA: Dict[CastaSporeMissao, DominioOperacional] = {
    CastaSporeMissao.SPORE_WEB_SUPERFICIE: DominioOperacional.REDE_SONDA,
    CastaSporeMissao.SPORE_WEB_VALIDACAO: DominioOperacional.REDE_SONDA,
    CastaSporeMissao.SPORE_HOST_LPE: DominioOperacional.CLI_TERMINAL,
    CastaSporeMissao.SPORE_CLI_RECON: DominioOperacional.CLI_TERMINAL,
}

_MAPA_CASTA_TATICA_YUKI: Dict[CastaSporeMissao, str] = {
    CastaSporeMissao.SPORE_WEB_SUPERFICIE: "mapeamento_web_wahh2e",
    CastaSporeMissao.SPORE_WEB_VALIDACAO: "validacao_ofensiva_controlada",
    CastaSporeMissao.SPORE_HOST_LPE: "coleta_interna_ssh_postura",
    CastaSporeMissao.SPORE_CLI_RECON: "enum_servicos_banners",
}

# Padrões de normalização de ruído volátil para fingerprint epistêmico (ADR-052)
_RE_ISO_TIMESTAMP = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b"
)
_RE_HTTP_DATE = re.compile(
    r"\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s+\d{1,2}\s+"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\s+"
    r"\d{2}:\d{2}:\d{2}\s+GMT\b",
    re.IGNORECASE,
)
_RE_UUID_VOLATIL = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_RE_KV_VOLATIL = re.compile(
    r"(?i)(\"?(?:nonce|csrf[_-]?token|request[_-]?id|req[_-]?id|trace[_-]?id|"
    r"x-request-id|etag|cf-ray|timestamp|server[_-]?time|generated[_-]?at|uptime|expires)\"?"
    r"\s*[:=]\s*\"?)([^\"',\s}\]]+)(\"?)"
)
_RE_EPOCH_VOLATIL = re.compile(r"\b1[5-9]\d{8,11}\b")
_RE_HEX_LONGO_VOLATIL = re.compile(r"(?<!sha256=)\b[0-9a-fA-F]{24,64}\b")

# Padrões de detecção de vazamento de segredo bruto no Portão Nythral (Regra 4)
_RE_TEMPLATE_VAR_SOMA = re.compile(r"\{\{[a-zA-Z_][a-zA-Z0-9_]{0,39}\}\}")
_RE_SEGREDO_JWT_BRUTO = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_RE_SEGREDO_BEARER_BRUTO = re.compile(r"(?i)\bBearer\s+(?!<VAR>|\[TOKEN_REDIGIDO\]|\[REDIGIDO_OPSEC\])[A-Za-z0-9._~+/=-]{8,}")
_RE_SEGREDO_KV_BRUTO = re.compile(
    r"(?i)\"?(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|private[_-]?key)\"?"
    r"\s*[:=]\s*\"?(?!<VAR>|\[REDIGIDO\]|\[REDIGIDO_OPSEC\]|\[TOKEN_REDIGIDO\]|\{\{)([^\"',\s}\]]{5,})\"?"
)
_RE_COOKIE_BRUTO = re.compile(
    r"(?i)\"?(?:set-)?cookie\"?\s*[:=]\s*\"?(?!<VAR>|\[COOKIE_REDIGIDO\]|\[REDIGIDO_OPSEC\])[A-Za-z0-9_.-]{2,}=[^\"';\r\n}]{4,}"
)
_RE_SHA256_HEX = re.compile(r"^[0-9a-fA-F]{64}$")


def _agora_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _normalizar_rc_opcional(rc: Any) -> Optional[int]:
    if rc is None or isinstance(rc, bool):
        return None
    try:
        return int(rc)
    except (TypeError, ValueError):
        return None


def normalizar_texto_sem_ruido_volatil(texto: str) -> str:
    """
    Remove ruído volátil (timestamps ISO/HTTP/epoch, UUIDs, nonces/ETags/CF-Ray/request-id
    e tokens hexadecimais efêmeros) para comparação epistêmica fiel entre ciclos OODA.
    """
    s = " ".join(str(texto or "").split()).strip()
    if not s:
        return ""
    s = _RE_ISO_TIMESTAMP.sub("<TS>", s)
    s = _RE_HTTP_DATE.sub("<HTTP_DATE>", s)
    s = _RE_UUID_VOLATIL.sub("<UUID>", s)
    s = _RE_KV_VOLATIL.sub(r"\1<VOLATIL>\3", s)
    s = _RE_EPOCH_VOLATIL.sub("<EPOCH>", s)
    s = _RE_HEX_LONGO_VOLATIL.sub("<HEX>", s)
    return s


def calcular_fingerprint_epistemico_sinal(
    *,
    alvo: str,
    porta: Optional[int],
    status_http: Sequence[int] = (),
    rotas: Sequence[str] = (),
    endpoints_js: Sequence[str] = (),
    formularios: Sequence[Mapping[str, Any]] = (),
    provas_sha256: Sequence[str] = (),
    chaves_json: Sequence[str] = (),
    corpo_amostra: str = "",
    tamanho_corpo_bytes: int = 0,
) -> Tuple[str, int]:
    """
    Computa `(core_sha256, tamanho_corpo_bytes)` de uma observação de campo, ignorando
    ruído volátil para permitir detecção objetiva de saturação epistêmica (ADR-052).
    """
    nucleo = {
        "alvo": str(alvo or "").strip().lower(),
        "porta": int(porta) if (porta is not None and not isinstance(porta, bool)) else None,
        "status_http": sorted({int(s) for s in status_http if not isinstance(s, bool)}),
        "rotas": sorted({normalizar_texto_sem_ruido_volatil(str(r)) for r in rotas if str(r).strip()}),
        "endpoints_js": sorted({normalizar_texto_sem_ruido_volatil(str(e)) for e in endpoints_js if str(e).strip()}),
        "formularios": sorted(
            {
                (
                    str(f.get("method") or f.get("metodo") or "GET").upper(),
                    normalizar_texto_sem_ruido_volatil(str(f.get("action") or "/")),
                    tuple(sorted(str(c) for c in (f.get("campos") or ()))),
                )
                for f in formularios
                if isinstance(f, Mapping)
            }
        ),
        "provas_sha256": sorted({str(p).strip().lower() for p in provas_sha256 if str(p).strip()}),
        "chaves_json": sorted({str(k).strip() for k in chaves_json if str(k).strip()}),
        "corpo_norm": normalizar_texto_sem_ruido_volatil(corpo_amostra)[:600],
    }
    canon = json.dumps(nucleo, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    tam_eff = max(0, int(tamanho_corpo_bytes or 0))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest(), tam_eff


class EstadoHipoteseOODA(str, Enum):
    """Estados canônicos dos nós do Grafo Vivo de Hipóteses do Control Plane (ADR-052)."""

    PENDENTE = "PENDENTE"
    EM_TESTE = "EM_TESTE"
    CONFIRMADA = "CONFIRMADA"
    REFUTADA = "REFUTADA"
    SATURADA = "SATURADA"


@dataclass
class NoHipoteseMissao:
    """Nó vivo de hipótese mantido pelo Control Plane ao longo dos ciclos OODA."""

    hipotese_id: str
    tarefa_id: str
    objetivo_id: str
    hipotese: str
    casta_spore: str
    ferramenta_ou_modo: str
    alvo_recurso: str
    porta: Optional[int]
    estado: EstadoHipoteseOODA = EstadoHipoteseOODA.PENDENTE
    depende_de: Tuple[str, ...] = ()
    origem: str = "PLANO_APROVADO"
    ciclo_criacao: int = 0
    ciclo_ultima_acao: int = 0
    tentativas: int = 0
    score_prioridade_yuki: float = 0.5
    evidencias_sha256: List[str] = field(default_factory=list)
    motivo_estado: str = ""
    escalacao_pendente: bool = False
    marcacao: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hipotese_id": self.hipotese_id,
            "tarefa_id": self.tarefa_id,
            "objetivo_id": self.objetivo_id,
            "hipotese": redigir_evidencia_host_opsec(self.hipotese, limite=260, colapsar_linhas=True),
            "casta_spore": self.casta_spore,
            "ferramenta_ou_modo": self.ferramenta_ou_modo,
            "alvo_recurso": self.alvo_recurso,
            "porta": self.porta,
            "estado": self.estado.value,
            "depende_de": list(self.depende_de),
            "origem": self.origem,
            "ciclo_criacao": int(self.ciclo_criacao),
            "ciclo_ultima_acao": int(self.ciclo_ultima_acao),
            "tentativas": int(self.tentativas),
            "score_prioridade_yuki": round(float(self.score_prioridade_yuki), 4),
            "evidencias_sha256": list(self.evidencias_sha256),
            "motivo_estado": redigir_evidencia_host_opsec(self.motivo_estado, limite=200, colapsar_linhas=True),
            "escalacao_pendente": bool(self.escalacao_pendente),
            "marcacao": self.marcacao,
        }


@dataclass(frozen=True)
class OODATraceEntry:
    """Registro audível e OPSEC-redigido de um passo cognitivo OODA (hipótese -> ação -> evidência -> decisão)."""

    ciclo: int
    timestamp: str
    hipotese_id: str
    hipotese: str
    acao: str
    casta_ferramenta: str
    alvo_porta: str
    evidencia_resumo: str
    evidencia_sha256: str
    triade_ml: Dict[str, Any]
    decisao_seguinte: str
    motivo_decisao: str
    dentro_envelope: bool = True

    def to_dict(self) -> Dict[str, Any]:
        tri_red = redigir_estrutura_opsec(dict(self.triade_ml or {}), limite_str=160)
        return {
            "ciclo": int(self.ciclo),
            "timestamp": str(self.timestamp or _agora_iso()),
            "hipotese_id": str(self.hipotese_id),
            "hipotese": redigir_evidencia_host_opsec(self.hipotese, limite=220, colapsar_linhas=True),
            "acao": str(self.acao),
            "casta_ferramenta": redigir_evidencia_host_opsec(self.casta_ferramenta, limite=96, colapsar_linhas=True),
            "alvo_porta": redigir_evidencia_host_opsec(self.alvo_porta, limite=120, colapsar_linhas=True),
            "evidencia_resumo": redigir_evidencia_host_opsec(self.evidencia_resumo, limite=240, colapsar_linhas=True),
            "evidencia_sha256": str(self.evidencia_sha256 or ""),
            "triade_ml": tri_red if isinstance(tri_red, dict) else {},
            "decisao_seguinte": str(self.decisao_seguinte),
            "motivo_decisao": redigir_evidencia_host_opsec(self.motivo_decisao, limite=200, colapsar_linhas=True),
            "dentro_envelope": bool(self.dentro_envelope),
        }


@dataclass(frozen=True)
class ResultadoPortaoPromocaoNythral:
    """Auditoria do portão síncrono de 4 filtros da Nythral para promoção de sondas sintetizadas."""

    sonda_id: str
    promovida: bool
    persistida_em_disco: bool
    caminho_arquivo: str
    filtros_aprovados: Dict[str, bool]
    motivo_rejeicao: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sonda_id": self.sonda_id,
            "promovida": bool(self.promovida),
            "persistida_em_disco": bool(self.persistida_em_disco),
            "caminho_arquivo": self.caminho_arquivo,
            "filtros_aprovados": {str(k): bool(v) for k, v in self.filtros_aprovados.items()},
            "motivo_rejeicao": redigir_evidencia_host_opsec(self.motivo_rejeicao, limite=200, colapsar_linhas=True),
        }


def _detectar_prompt_injection_recursivo(obj: Any, caminho: str = "$") -> Optional[str]:
    if isinstance(obj, str):
        mot = detectar_prompt_injection_fewshot(obj)
        return f"{mot}@{caminho}" if mot else None
    if isinstance(obj, Mapping):
        for k, v in obj.items():
            mk = detectar_prompt_injection_fewshot(str(k))
            if mk:
                return f"{mk}@{caminho}.<key>"
            mv = _detectar_prompt_injection_recursivo(v, f"{caminho}.{k}")
            if mv:
                return mv
    elif isinstance(obj, (list, tuple)):
        for i, item in enumerate(obj):
            mi = _detectar_prompt_injection_recursivo(item, f"{caminho}[{i}]")
            if mi:
                return mi
    return None


def _detectar_segredo_bruto_receita(raw_spec: Mapping[str, Any]) -> Optional[str]:
    """
    Detecta vazamento literal de credenciais/tokens (JWT, Bearer, password/secret/api_key,
    Cookie literal) numa especificação de sonda, preservando placeholders declarativos `{{var}}`.
    """
    try:
        blob = json.dumps(dict(raw_spec), ensure_ascii=False, sort_keys=True)
    except (TypeError, ValueError):
        return "serializacao_json_invalida"
    blob_sem_vars = _RE_TEMPLATE_VAR_SOMA.sub("<VAR>", blob)
    if _RE_SEGREDO_JWT_BRUTO.search(blob_sem_vars):
        return "jwt_bruto_na_receita"
    if _RE_SEGREDO_BEARER_BRUTO.search(blob_sem_vars):
        return "bearer_token_bruto_na_receita"
    if _RE_COOKIE_BRUTO.search(blob_sem_vars):
        return "cookie_bruto_na_receita"
    if _RE_SEGREDO_KV_BRUTO.search(blob_sem_vars):
        return "credencial_literal_na_receita"
    return None


def _prova_corresponde_a_sonda(
    spec: EspecificacaoSondaDeclarativa,
    provas_confirmadas: Sequence[Any],
) -> bool:
    """Confirma vínculo real entre a especificação da sonda e ao menos 1 prova SHA-256 verificada."""
    caminhos_spec: Set[str] = set()
    if spec.path_template:
        caminhos_spec.add(spec.path_template.split("?", 1)[0].strip())
    for et in spec.etapas:
        if et.path_template:
            caminhos_spec.add(et.path_template.split("?", 1)[0].strip())
    vet_low = str(spec.vetor or "").strip().lower()
    sid_low = str(spec.id or "").strip().lower()

    for pv in provas_confirmadas:
        verif = bool(getattr(pv, "verificada", False))
        sha = str(getattr(pv, "evidencia_sha256", "") or "").strip()
        if not verif or not _RE_SHA256_HEX.fullmatch(sha):
            continue
        pv_ep = str(getattr(pv, "endpoint_ou_sonda", getattr(pv, "endpoint", "")) or "").split("?", 1)[0].strip()
        pv_cat = str(getattr(pv, "categoria", getattr(pv, "vetor", "")) or "").strip().lower()
        pv_id = str(getattr(pv, "prova_id", "") or "").strip().lower()
        if sid_low and (sid_low in pv_id or sid_low == pv_ep.lower()):
            return True
        if vet_low and vet_low == pv_cat:
            return True
        if pv_ep and any(c and (pv_ep == c or pv_ep.startswith(c.split("{{", 1)[0])) for c in caminhos_spec):
            return True
    return False


def avaliar_portao_promocao_nythral_4_filtros(
    raw_spec: Mapping[str, Any] | EspecificacaoSondaDeclarativa,
    provas_confirmadas: Sequence[Any],
    *,
    diretorio_sondas: Optional[Path] = None,
    esquemas_invalidos_lote: int = 0,
    nythral_ml: Optional[Any] = None,
    persistir_em_disco: bool = True,
) -> ResultadoPortaoPromocaoNythral:
    """
    Portão síncrono de 4 filtros da Nythral (ADR-052 / Regra 4 / Regra 5 / ADR-040):
    1. Esquema JSON declarativo válido e 0 erros de esquema no lote;
    2. Prova criptográfica `SHA-256` verificada vinculada à sonda;
    3. Higiene OPSEC Regra 4 limpa (zero JWT/Bearer/cookie/credencial literal);
    4. Anti-prompt-injection fail-closed (`detectar_prompt_injection_fewshot` +
       `sanitizar_receita_para_fewshot`).

    Somente quando 4/4 filtros são aprovados e `persistir_em_disco=True` (governado por
    `envelope_mandato.persistir_sintetizadas`) grava a receita via `persistir_sonda_sintetizada()`.
    """
    if isinstance(raw_spec, EspecificacaoSondaDeclarativa):
        raw_dict: Dict[str, Any] = raw_spec.to_dict()
        spec_prev: Optional[EspecificacaoSondaDeclarativa] = raw_spec
    elif isinstance(raw_spec, Mapping):
        raw_dict = dict(raw_spec)
        spec_prev = None
    else:
        return ResultadoPortaoPromocaoNythral(
            sonda_id="(invalida)",
            promovida=False,
            persistida_em_disco=False,
            caminho_arquivo="",
            filtros_aprovados={
                "esquema_valido": False,
                "prova_sha256_verificada": False,
                "opsec_regra4_limpa": False,
                "anti_prompt_injection": False,
            },
            motivo_rejeicao="raw_spec_nao_mapeamento",
        )

    sonda_id = str(raw_dict.get("id") or (spec_prev.id if spec_prev else "") or "(sem_id)").strip()
    motivos_rej: List[str] = []

    # Filtro 1: esquema JSON declarativo válido + zero erros de esquema no lote + sem placeholders soltos
    spec_ok: Optional[EspecificacaoSondaDeclarativa] = None
    if int(esquemas_invalidos_lote or 0) > 0:
        motivos_rej.append(f"esquemas_invalidos_no_lote={int(esquemas_invalidos_lote)}")
    else:
        spec_val, errs_v = validar_esquema_sonda_declarativa(raw_dict)
        if spec_val is None or errs_v:
            motivos_rej.append(f"esquema_invalido:{'; '.join(errs_v[:2])}")
        else:
            err_ph = SintetizadorSondasOllama._erro_placeholder_nao_resolvido(spec_val)
            if err_ph is not None:
                motivos_rej.append(f"placeholder_invalido:{err_ph}")
            else:
                spec_ok = spec_val
    f1_esquema = spec_ok is not None

    # Filtro 2: prova SHA-256 verificada vinculada à sonda
    f2_prova = bool(spec_ok is not None and _prova_corresponde_a_sonda(spec_ok, provas_confirmadas))
    if not f2_prova:
        motivos_rej.append("sem_prova_sha256_verificada_vinculada")

    # Filtro 3: higiene OPSEC Regra 4 (zero segredo bruto na receita)
    mot_seg = _detectar_segredo_bruto_receita(raw_dict)
    f3_opsec = mot_seg is None
    if mot_seg is not None:
        motivos_rej.append(f"opsec_violada:{mot_seg}")

    # Filtro 4: anti-prompt-injection fail-closed (ADR-040)
    mot_pi_rec = _detectar_prompt_injection_recursivo(raw_dict)
    f4_anti_pi = mot_pi_rec is None
    if mot_pi_rec is not None:
        motivos_rej.append(f"prompt_injection:{mot_pi_rec}")
    elif spec_ok is not None:
        # Normaliza origem para checagem no sanitizador few-shot oficial da ADR-040
        cand_chk = dict(raw_dict)
        if not str(cand_chk.get("origem") or "").strip():
            cand_chk["origem"] = "sintese_ollama"
        _, mot_san, _ = sanitizar_receita_para_fewshot(cand_chk, nythral_ml=nythral_ml)
        if mot_san is not None and (
            mot_san.startswith("prompt_injection")
            or mot_san.startswith("placeholder_")
            or mot_san.startswith("esquema_invalido")
        ):
            f4_anti_pi = False
            motivos_rej.append(f"sanitizador_fewshot_rejeitou:{mot_san}")

    filtros = {
        "esquema_valido": f1_esquema,
        "prova_sha256_verificada": f2_prova,
        "opsec_regra4_limpa": f3_opsec,
        "anti_prompt_injection": f4_anti_pi,
    }
    todos_ok = all(filtros.values())

    if not todos_ok or spec_ok is None:
        if nythral_ml is not None and hasattr(nythral_ml, "registrar_resultado_sonda_padrao"):
            try:
                sig_r = extrair_assinatura_estrutural_sonda(spec_ok).como_tupla() if spec_ok is not None else (
                    str(raw_dict.get("metodo") or "GET").upper(), False, False, False, "status", "generica", False
                )
                nythral_ml.registrar_resultado_sonda_padrao(
                    sig_r,
                    erro_esquema=(not f1_esquema),
                    negacao_politica=(not f3_opsec or not f4_anti_pi),
                )
            except (ValueError, RuntimeError, AttributeError) as exc_ny:
                logger.debug("[PORTAO-NYTHRAL] Feedback de rejeição ignorado: %s", exc_ny)
        return ResultadoPortaoPromocaoNythral(
            sonda_id=sonda_id,
            promovida=False,
            persistida_em_disco=False,
            caminho_arquivo="",
            filtros_aprovados=filtros,
            motivo_rejeicao="; ".join(motivos_rej) or "rejeitada_portao_4_filtros",
        )

    if not persistir_em_disco:
        return ResultadoPortaoPromocaoNythral(
            sonda_id=spec_ok.id,
            promovida=False,
            persistida_em_disco=False,
            caminho_arquivo="",
            filtros_aprovados=filtros,
            motivo_rejeicao="PERSISTENCIA_DESABILITADA_ENVELOPE",
        )

    dir_eff = Path(diretorio_sondas) if diretorio_sondas is not None else DIRETORIO_SONDAS_PADRAO
    try:
        arq_salvo = persistir_sonda_sintetizada(spec_ok, diretorio=dir_eff)
    except (OSError, ValueError) as exc_ps:
        return ResultadoPortaoPromocaoNythral(
            sonda_id=spec_ok.id,
            promovida=False,
            persistida_em_disco=False,
            caminho_arquivo="",
            filtros_aprovados=filtros,
            motivo_rejeicao=f"falha_persistencia_disco:{exc_ps}",
        )

    return ResultadoPortaoPromocaoNythral(
        sonda_id=spec_ok.id,
        promovida=True,
        persistida_em_disco=True,
        caminho_arquivo=str(arq_salvo),
        filtros_aprovados=filtros,
        motivo_rejeicao="",
    )


class _ObservadorSintetizadorOODA(SintetizadorSondasOllama):
    """
    Envoltório transparente real de `SintetizadorSondasOllama` que preserva todas as
    chamadas ao sintetizador real e captura as `EspecificacaoSondaDeclarativa` geradas
    (sem truncamento) para auditoria síncrona no portão de 4 filtros da Nythral.
    """

    def __init__(self, delegado: Any, *, modo_divergente: bool = True) -> None:
        if isinstance(delegado, SintetizadorSondasOllama):
            self._delegado = delegado
        else:
            self._delegado = SintetizadorSondasOllama(
                llm_adapter=delegado,
                modelo_sessao_ativo=str(getattr(delegado, "modelo", "") or "").strip(),
                modo_divergente=bool(modo_divergente),
            )
        self.modelo = str(getattr(self._delegado, "modelo", "") or "")
        self.origem_modelo = str(getattr(self._delegado, "origem_modelo", "") or "")
        self.ultimas_tentativas_autocorrecao: int = 0
        self.ultimo_erro_indisponibilidade: bool = False
        self.ultimo_trace_sintese: Dict[str, Any] = {}
        self.ultimas_specs_geradas: Tuple[EspecificacaoSondaDeclarativa, ...] = ()

    def propor_sondas(self, *args: Any, **kwargs: Any) -> Tuple[Tuple[EspecificacaoSondaDeclarativa, ...], int, Tuple[str, ...]]:
        specs, n_inv, errs = self._delegado.propor_sondas(*args, **kwargs)
        self.ultimas_specs_geradas = tuple(specs)
        self.modelo = str(getattr(self._delegado, "modelo", self.modelo) or "")
        self.origem_modelo = str(getattr(self._delegado, "origem_modelo", self.origem_modelo) or "")
        self.ultimas_tentativas_autocorrecao = int(getattr(self._delegado, "ultimas_tentativas_autocorrecao", 0) or 0)
        self.ultimo_erro_indisponibilidade = bool(getattr(self._delegado, "ultimo_erro_indisponibilidade", False))
        tr = getattr(self._delegado, "ultimo_trace_sintese", None)
        self.ultimo_trace_sintese = dict(tr) if isinstance(tr, Mapping) else {}
        return specs, n_inv, errs


@dataclass(frozen=True)
class ProvaMissaoConsolidada:
    """Evidência criptográfica verificada (Web, Host ou CLI) normalizada sob Regra 4 OPSEC."""

    prova_id: str
    tarefa_id: str
    casta_spore: str
    origem: str  # "WEB" | "HOST" | "CLI"
    categoria: str
    severidade: str
    alvo: str
    porta: Optional[int]
    endpoint_ou_sonda: str
    evidencia_sha256: str
    amostra_redigida: str
    verificada: bool = True
    coletado_em: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "prova_id": self.prova_id,
            "tarefa_id": self.tarefa_id,
            "casta_spore": self.casta_spore,
            "origem": self.origem,
            "categoria": self.categoria,
            "severidade": self.severidade,
            "alvo": self.alvo,
            "porta": self.porta,
            "endpoint_ou_sonda": self.endpoint_ou_sonda,
            "evidencia_sha256": self.evidencia_sha256,
            "amostra_redigida": self.amostra_redigida,
            "verificada": bool(self.verificada),
            "coletado_em": self.coletado_em,
        }


@dataclass(frozen=True)
class ResultadoTarefaSpore:
    """Resultado imutável, tipado e OPSEC-redigido da execução de uma tarefa do DAG/OODA."""

    tarefa_id: str
    onda: int
    casta_spore: str
    ferramenta: str
    alvo_recurso: str
    porta: Optional[int]
    status_execucao: str
    sucesso: bool
    permitido_politica: bool
    motivo_politica: str = ""
    returncode: Optional[int] = None
    duracao_ms: float = 0.0
    provas_confirmadas: Tuple[ProvaMissaoConsolidada, ...] = ()
    rotas_descobertas: Tuple[str, ...] = ()
    amostras_rotas_web: Tuple[Dict[str, Any], ...] = ()
    endpoints_js_descobertos: Tuple[str, ...] = ()
    formularios_descobertos: Tuple[Dict[str, Any], ...] = ()
    resumo_redigido: str = ""
    erro_redigido: str = ""
    spore_dna: str = ""
    evidencias_novas: int = 0
    depende_de_recebido: Tuple[str, ...] = ()
    contexto_propagado_chaves: Tuple[str, ...] = ()
    http_403_observados: int = 0
    http_429_observados: int = 0
    waf_detectado: bool = False
    armadilha_detectada: bool = False
    sinais_estruturais: Tuple[Dict[str, Any], ...] = ()
    memoria_negativa_tarefa: Tuple[str, ...] = ()
    promocoes_nythral: Tuple[Dict[str, Any], ...] = ()
    react_host_passos: int = 0
    react_host_motivo_parada: str = ""
    ganho_epistemico: bool = False
    evidencia_cli_sha256: str = ""
    argv_executado: Tuple[str, ...] = ()
    genoma_id: str = ""
    genoma_geracao: int = 0
    anticorpos_aplicados: Tuple[str, ...] = ()
    flags_banidas_aprendidas: Tuple[str, ...] = ()
    reparo_cli_executado: bool = False
    pivotou_para: str = ""
    skill_voyager_promovida: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tarefa_id": self.tarefa_id,
            "onda": int(self.onda),
            "casta_spore": self.casta_spore,
            "ferramenta": self.ferramenta,
            "alvo_recurso": self.alvo_recurso,
            "porta": self.porta,
            "status_execucao": self.status_execucao,
            "sucesso": bool(self.sucesso),
            "permitido_politica": bool(self.permitido_politica),
            "motivo_politica": self.motivo_politica,
            "returncode": self.returncode,
            "duracao_ms": round(float(self.duracao_ms), 2),
            "provas_confirmadas": [p.to_dict() for p in self.provas_confirmadas],
            "rotas_descobertas": list(self.rotas_descobertas),
            "amostras_rotas_web": [dict(a) for a in self.amostras_rotas_web],
            "endpoints_js_descobertos": list(self.endpoints_js_descobertos),
            "formularios_descobertos": [dict(f) for f in self.formularios_descobertos],
            "resumo_redigido": self.resumo_redigido,
            "erro_redigido": self.erro_redigido,
            "spore_dna": self.spore_dna,
            "evidencias_novas": int(self.evidencias_novas),
            "depende_de_recebido": list(self.depende_de_recebido),
            "contexto_propagado_chaves": list(self.contexto_propagado_chaves),
            "http_403_observados": int(self.http_403_observados),
            "http_429_observados": int(self.http_429_observados),
            "waf_detectado": bool(self.waf_detectado),
            "armadilha_detectada": bool(self.armadilha_detectada),
            "sinais_estruturais": [dict(s) for s in self.sinais_estruturais],
            "memoria_negativa_tarefa": list(self.memoria_negativa_tarefa),
            "promocoes_nythral": [dict(p) for p in self.promocoes_nythral],
            "react_host_passos": int(self.react_host_passos),
            "react_host_motivo_parada": self.react_host_motivo_parada,
            "ganho_epistemico": bool(self.ganho_epistemico),
            "evidencia_cli_sha256": self.evidencia_cli_sha256,
            "argv_executado": list(self.argv_executado),
            "genoma_id": self.genoma_id,
            "genoma_geracao": int(self.genoma_geracao),
            "anticorpos_aplicados": list(self.anticorpos_aplicados),
            "flags_banidas_aprendidas": list(self.flags_banidas_aprendidas),
            "reparo_cli_executado": bool(self.reparo_cli_executado),
            "pivotou_para": self.pivotou_para,
            "skill_voyager_promovida": self.skill_voyager_promovida,
        }


@dataclass(frozen=True)
class ResultadoDespachoMissao:
    """Resumo consolidado do despacho OODA/ondas da estratégia aprovada."""

    missao_id: str
    versao_estrategia: int
    estrategia_sha256_aprovado: str
    abortada: bool
    motivo_aborto: str
    ondas_executadas: int
    resultados_tarefas: Tuple[ResultadoTarefaSpore, ...]
    provas_confirmadas: Tuple[ProvaMissaoConsolidada, ...]
    bloqueios_politica: Tuple[Dict[str, Any], ...]
    falhas_conexao: Tuple[Dict[str, Any], ...]
    duracao_total_ms: float
    snapshot_quadro: Dict[str, Any] = field(default_factory=dict)
    ciclos_ooda_executados: int = 0
    motivo_parada_ooda: str = ""
    escalada_operador: bool = False
    hipoteses_pendentes_escalacao: Tuple[Dict[str, Any], ...] = ()
    grafo_hipoteses: Tuple[Dict[str, Any], ...] = ()
    trace_ooda: Tuple[OODATraceEntry, ...] = ()
    promocoes_nythral_auditadas: Tuple[Dict[str, Any], ...] = ()
    sinais_murphy_ciclos: Tuple[Dict[str, Any], ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "missao_id": self.missao_id,
            "versao_estrategia": int(self.versao_estrategia),
            "estrategia_sha256_aprovado": self.estrategia_sha256_aprovado,
            "abortada": bool(self.abortada),
            "motivo_aborto": self.motivo_aborto,
            "ondas_executadas": int(self.ondas_executadas),
            "resultados_tarefas": [r.to_dict() for r in self.resultados_tarefas],
            "provas_confirmadas": [p.to_dict() for p in self.provas_confirmadas],
            "bloqueios_politica": [dict(b) for b in self.bloqueios_politica],
            "falhas_conexao": [dict(f) for f in self.falhas_conexao],
            "duracao_total_ms": round(float(self.duracao_total_ms), 2),
            "snapshot_quadro": dict(self.snapshot_quadro),
            "ciclos_ooda_executados": int(self.ciclos_ooda_executados),
            "motivo_parada_ooda": self.motivo_parada_ooda,
            "escalada_operador": bool(self.escalada_operador),
            "hipoteses_pendentes_escalacao": [dict(h) for h in self.hipoteses_pendentes_escalacao],
            "grafo_hipoteses": [dict(g) for g in self.grafo_hipoteses],
            "trace_ooda": [t.to_dict() for t in self.trace_ooda],
            "promocoes_nythral_auditadas": [dict(p) for p in self.promocoes_nythral_auditadas],
            "sinais_murphy_ciclos": [dict(m) for m in self.sinais_murphy_ciclos],
        }


class QuadroEvidenciasMissao:
    """
    Quadro somente-anexo de evidências tipadas e redigidas por OPSEC (Regra 4)
    propagadas de forma controlada entre ondas e ciclos OODA, com rastreamento de
    fingerprints epistêmicos (normalizando ruído volátil), memória negativa e telemetria OPSEC.
    """

    def __init__(self, missao_id: str) -> None:
        self.missao_id = missao_id
        self._lock = threading.RLock()
        self._rotas_web_por_chave: Dict[str, List[str]] = {}
        self._amostras_rotas_por_chave: Dict[str, List[Dict[str, Any]]] = {}
        self._endpoints_js_por_chave: Dict[str, List[str]] = {}
        self._formularios_por_chave: Dict[str, List[Dict[str, Any]]] = {}
        self._provas_por_chave: Dict[Tuple[str, str], ProvaMissaoConsolidada] = {}
        self._bloqueios: List[Dict[str, Any]] = []
        self._falhas_conexao: List[Dict[str, Any]] = []
        self._resumos_tarefas: Dict[str, Dict[str, Any]] = {}
        self._fingerprints_estruturais: Dict[str, List[int]] = {}
        self._memoria_negativa: List[str] = []
        self._sinais_opsec: Dict[str, Any] = {
            "http_403": 0,
            "http_429": 0,
            "waf_detectado": False,
            "armadilha_detectada": False,
            "latencia_total_ms": 0.0,
            "amostras": 0,
        }

    @staticmethod
    def _chave_alvo(alvo: str, porta: Optional[int]) -> str:
        bruto = str(alvo or "").strip()
        if not bruto:
            return ""
        try:
            host_extr, porta_extr, esquema, eh_url = extrair_alvo_porta_esquema(bruto, "QuadroEvidencias")
        except Exception:
            host_extr, porta_extr, esquema, eh_url = bruto, None, "", False
        host_norm = (host_extr or bruto).strip().lower()
        porta_eff: Optional[int]
        if porta_extr is not None:
            porta_eff = porta_extr
        elif porta is not None and not isinstance(porta, bool):
            porta_eff = int(porta)
        elif eh_url and esquema in ("http", "https"):
            porta_eff = 443 if esquema == "https" else 80
        else:
            porta_eff = None
        return f"{host_norm}:{porta_eff}" if porta_eff is not None else host_norm

    def _registrar_fingerprint_locked(self, core_sha: str, tamanho_bytes: int) -> bool:
        """
        Retorna True somente se o núcleo estrutural for inédito ou se o tamanho variar
        em `>= TOLERANCIA_VARIACAO_TAMANHO_RUIDO` (2%) em relação aos tamanhos já vistos.
        """
        tamanhos = self._fingerprints_estruturais.get(core_sha)
        if tamanhos is None:
            self._fingerprints_estruturais[core_sha] = [int(max(0, tamanho_bytes))]
            return True
        if tamanho_bytes > 0 and tamanhos:
            menor_delta = min(
                abs(int(tamanho_bytes) - ref) / float(max(1, ref))
                for ref in tamanhos
                if ref > 0
            ) if any(ref > 0 for ref in tamanhos) else 1.0
            if menor_delta >= TOLERANCIA_VARIACAO_TAMANHO_RUIDO:
                if len(tamanhos) < 16:
                    tamanhos.append(int(tamanho_bytes))
                return True
        return False

    def avaliar_sinal_epistemico_bruto(
        self,
        *,
        alvo: str,
        porta: Optional[int],
        status_http: Sequence[int] = (),
        rotas: Sequence[str] = (),
        endpoints_js: Sequence[str] = (),
        formularios: Sequence[Mapping[str, Any]] = (),
        provas_sha256: Sequence[str] = (),
        chaves_json: Sequence[str] = (),
        corpo_amostra: str = "",
        tamanho_corpo_bytes: int = 0,
    ) -> Tuple[bool, str]:
        """Avalia e registra um sinal estrutural bruto, ignorando ruído volátil e jitter < 2%."""
        fp, tam = calcular_fingerprint_epistemico_sinal(
            alvo=alvo,
            porta=porta,
            status_http=status_http,
            rotas=rotas,
            endpoints_js=endpoints_js,
            formularios=formularios,
            provas_sha256=provas_sha256,
            chaves_json=chaves_json,
            corpo_amostra=corpo_amostra,
            tamanho_corpo_bytes=tamanho_corpo_bytes,
        )
        with self._lock:
            eh_novo = self._registrar_fingerprint_locked(fp, tam)
        return eh_novo, fp

    def registrar_memoria_negativa(self, itens: Sequence[str]) -> None:
        with self._lock:
            for item in itens:
                limpo = redigir_evidencia_host_opsec(str(item or "").strip(), limite=160, colapsar_linhas=True)
                if limpo and limpo not in self._memoria_negativa:
                    self._memoria_negativa.append(limpo)
            if len(self._memoria_negativa) > 48:
                self._memoria_negativa = self._memoria_negativa[-48:]

    def obter_memoria_negativa(self, limite: int = 16) -> Tuple[str, ...]:
        with self._lock:
            return tuple(self._memoria_negativa[-max(1, int(limite)) :])

    def obter_sinais_opsec(self) -> Dict[str, Any]:
        with self._lock:
            amostras = max(1, int(self._sinais_opsec["amostras"]))
            return {
                "http_403": int(self._sinais_opsec["http_403"]),
                "http_429": int(self._sinais_opsec["http_429"]),
                "waf_detectado": bool(self._sinais_opsec["waf_detectado"]),
                "armadilha_detectada": bool(self._sinais_opsec["armadilha_detectada"]),
                "latencia_media_ms": round(float(self._sinais_opsec["latencia_total_ms"]) / float(amostras), 2),
                "amostras": int(self._sinais_opsec["amostras"]),
            }

    def registrar_resultado_tarefa(self, res: ResultadoTarefaSpore) -> bool:
        """
        Registra o resultado de uma tarefa no quadro de evidências e retorna
        `ganho_epistemico: bool` (True apenas se houve evidência estruturalmente nova).
        """
        chave = self._chave_alvo(res.alvo_recurso, res.porta)
        ganho_material = False
        with self._lock:
            self._resumos_tarefas[res.tarefa_id] = {
                "tarefa_id": res.tarefa_id,
                "onda": res.onda,
                "casta_spore": res.casta_spore,
                "status_execucao": res.status_execucao,
                "alvo": res.alvo_recurso,
                "porta": res.porta,
                "provas": len(res.provas_confirmadas),
                "rotas": len(res.rotas_descobertas),
                "resumo": redigir_evidencia_host_opsec(res.resumo_redigido, limite=260, colapsar_linhas=True),
            }
            if res.rotas_descobertas:
                dest_r = self._rotas_web_por_chave.setdefault(chave, [])
                for r in res.rotas_descobertas:
                    r_limpo = redigir_evidencia_host_opsec(str(r), limite=200, colapsar_linhas=True)
                    if r_limpo and r_limpo not in dest_r and len(dest_r) < 128:
                        dest_r.append(r_limpo)
                        ganho_material = True
            if res.amostras_rotas_web:
                dest_am = self._amostras_rotas_por_chave.setdefault(chave, [])
                vistos_am = {
                    (str(x.get("caminho") or ""), int(x.get("status_http") or 0))
                    for x in dest_am
                }
                for am in res.amostras_rotas_web:
                    if not isinstance(am, Mapping):
                        continue
                    cam_a = redigir_evidencia_host_opsec(str(am.get("caminho") or ""), limite=180, colapsar_linhas=True)
                    st_a = int(am.get("status_http") or 0)
                    tr_a = redigir_evidencia_host_opsec(
                        str(am.get("trecho_nao_confiavel") or ""), limite=320, colapsar_linhas=True
                    )
                    if not cam_a or not tr_a:
                        continue
                    if (cam_a, st_a) not in vistos_am and len(dest_am) < 16:
                        vistos_am.add((cam_a, st_a))
                        dest_am.append(
                            {
                                "caminho": cam_a,
                                "status_http": st_a,
                                "content_type": str(am.get("content_type") or "")[:60],
                                "trecho_nao_confiavel": tr_a,
                            }
                        )
                        ganho_material = True
            if res.endpoints_js_descobertos:
                dest_e = self._endpoints_js_por_chave.setdefault(chave, [])
                for ep in res.endpoints_js_descobertos:
                    ep_limpo = redigir_evidencia_host_opsec(str(ep), limite=200, colapsar_linhas=True)
                    if ep_limpo and ep_limpo not in dest_e and len(dest_e) < 128:
                        dest_e.append(ep_limpo)
                        ganho_material = True
            if res.formularios_descobertos:
                dest_f = self._formularios_por_chave.setdefault(chave, [])
                vistos_f = {
                    (str(x.get("method") or "GET").upper(), str(x.get("action") or "/"), tuple(x.get("campos") or ()))
                    for x in dest_f
                }
                for fm in res.formularios_descobertos:
                    item_f = {
                        "action": redigir_evidencia_host_opsec(str(fm.get("action") or "/"), limite=180, colapsar_linhas=True),
                        "method": str(fm.get("method") or "GET").upper()[:12],
                        "campos": [
                            redigir_evidencia_host_opsec(str(c), limite=64, colapsar_linhas=True)
                            for c in (fm.get("campos") or [])[:12]
                        ],
                    }
                    chave_f = (item_f["method"], item_f["action"], tuple(item_f["campos"]))
                    if chave_f not in vistos_f and len(dest_f) < 32:
                        vistos_f.add(chave_f)
                        dest_f.append(item_f)
                        ganho_material = True
            for pv in res.provas_confirmadas:
                if pv.verificada and pv.evidencia_sha256:
                    ch_pv = (pv.endpoint_ou_sonda, pv.evidencia_sha256)
                    if ch_pv not in self._provas_por_chave:
                        ganho_material = True
                    self._provas_por_chave[ch_pv] = pv

            # Avalia sinais estruturais por rota/sonda tolerando ruído volátil e < 2% de jitter
            for sig in res.sinais_estruturais:
                if not isinstance(sig, Mapping):
                    continue
                st_i = int(sig.get("status_http", 0) or 0)
                tam_i = int(sig.get("tamanho_bytes", 0) or 0)
                fp_s, tam_s = calcular_fingerprint_epistemico_sinal(
                    alvo=chave,
                    porta=res.porta,
                    status_http=(st_i,) if st_i > 0 else (),
                    rotas=(str(sig.get("caminho") or ""),),
                    chaves_json=tuple(sig.get("chaves_json") or ()),
                    corpo_amostra=str(sig.get("amostra_norm") or sig.get("content_type") or ""),
                    tamanho_corpo_bytes=tam_i,
                )
                if self._registrar_fingerprint_locked(fp_s, tam_s):
                    ganho_material = True

            # Fallback de fingerprint para tarefas CLI/Host concluídas com saída textual limpa
            if (
                res.status_execucao == STATUS_TAREFA_CONCLUIDA
                and not res.sinais_estruturais
                and not res.provas_confirmadas
                and not res.rotas_descobertas
                and res.resumo_redigido.strip()
                and not res.resumo_redigido.startswith("DRY_RUN")
                and res.casta_spore in (CastaSporeMissao.SPORE_CLI_RECON.value, CastaSporeMissao.SPORE_HOST_LPE.value)
            ):
                fp_c, tam_c = calcular_fingerprint_epistemico_sinal(
                    alvo=f"{chave}|{res.casta_spore}|{res.ferramenta}",
                    porta=res.porta,
                    corpo_amostra=res.resumo_redigido,
                    tamanho_corpo_bytes=len(res.resumo_redigido),
                )
                if self._registrar_fingerprint_locked(fp_c, tam_c):
                    ganho_material = True

            # Acumula sinais OPSEC para a Murphy ML
            if res.status_execucao not in (
                STATUS_TAREFA_DESABILITADA,
                STATUS_TAREFA_DEPENDENCIA_NAO_ATENDIDA,
            ):
                self._sinais_opsec["http_403"] += int(max(0, res.http_403_observados))
                self._sinais_opsec["http_429"] += int(max(0, res.http_429_observados))
                if res.waf_detectado:
                    self._sinais_opsec["waf_detectado"] = True
                if res.armadilha_detectada:
                    self._sinais_opsec["armadilha_detectada"] = True
                self._sinais_opsec["latencia_total_ms"] += float(max(0.0, res.duracao_ms))
                self._sinais_opsec["amostras"] += 1

            # Acumula memória negativa compacta para a Nythral / LLM OODA
            if res.memoria_negativa_tarefa:
                for mn in res.memoria_negativa_tarefa:
                    mn_limpo = redigir_evidencia_host_opsec(str(mn).strip(), limite=160, colapsar_linhas=True)
                    if mn_limpo and mn_limpo not in self._memoria_negativa:
                        self._memoria_negativa.append(mn_limpo)
            elif (
                res.status_execucao == STATUS_TAREFA_CONCLUIDA
                and not ganho_material
                and not res.provas_confirmadas
            ):
                mn_auto = f"{res.casta_spore}@{chave}:SEM_GANHO"
                if mn_auto not in self._memoria_negativa:
                    self._memoria_negativa.append(mn_auto)
            if len(self._memoria_negativa) > 48:
                self._memoria_negativa = self._memoria_negativa[-48:]

            if res.status_execucao == STATUS_TAREFA_BLOQUEADA_POLITICA:
                self._bloqueios.append(
                    {
                        "tarefa_id": res.tarefa_id,
                        "alvo": res.alvo_recurso,
                        "porta": res.porta,
                        "ferramenta": res.ferramenta,
                        "motivo": redigir_evidencia_host_opsec(res.motivo_politica, limite=180, colapsar_linhas=True),
                    }
                )
            elif res.status_execucao == STATUS_TAREFA_ERRO_CONEXAO:
                self._falhas_conexao.append(
                    {
                        "tarefa_id": res.tarefa_id,
                        "alvo": res.alvo_recurso,
                        "porta": res.porta,
                        "ferramenta": res.ferramenta,
                        "erro": redigir_evidencia_host_opsec(res.erro_redigido, limite=200, colapsar_linhas=True),
                    }
                )
        return ganho_material

    def obter_contexto_para_tarefa(
        self,
        alvo_recurso: str,
        porta: Optional[int],
        depende_de: Sequence[str],
    ) -> Dict[str, Any]:
        """Retorna cópia imutável/sanitizada de evidências upstream relevantes para o alvo da tarefa."""
        chave = self._chave_alvo(alvo_recurso, porta)
        with self._lock:
            rotas = list(self._rotas_web_por_chave.get(chave, ()))
            amostras_rotas = [dict(a) for a in self._amostras_rotas_por_chave.get(chave, ())]
            endpoints_js = list(self._endpoints_js_por_chave.get(chave, ()))
            formularios = [dict(f) for f in self._formularios_por_chave.get(chave, ())]
            resumos_up = {
                tid: dict(self._resumos_tarefas[tid])
                for tid in depende_de
                if tid in self._resumos_tarefas
            }
            if not resumos_up:
                resumos_up = {
                    tid: dict(info_r)
                    for tid, info_r in self._resumos_tarefas.items()
                    if self._chave_alvo(str(info_r.get("alvo") or ""), info_r.get("porta")) == chave
                }
            return {
                "rotas_descobertas": rotas,
                "amostras_rotas_web": amostras_rotas,
                "endpoints_js": endpoints_js,
                "formularios": formularios,
                "upstream_resumos": resumos_up,
            }

    def listar_provas(self) -> Tuple[ProvaMissaoConsolidada, ...]:
        with self._lock:
            return tuple(self._provas_por_chave.values())

    def listar_bloqueios(self) -> Tuple[Dict[str, Any], ...]:
        with self._lock:
            return tuple(dict(b) for b in self._bloqueios)

    def listar_falhas_conexao(self) -> Tuple[Dict[str, Any], ...]:
        with self._lock:
            return tuple(dict(f) for f in self._falhas_conexao)

    def snapshot(self) -> Dict[str, Any]:
        with self._lock:
            return {
                "missao_id": self.missao_id,
                "rotas_web_por_alvo": {k: list(v) for k, v in self._rotas_web_por_chave.items()},
                "amostras_rotas_web_por_alvo": {
                    k: [dict(a) for a in v] for k, v in self._amostras_rotas_por_chave.items()
                },
                "endpoints_js_por_alvo": {k: list(v) for k, v in self._endpoints_js_por_chave.items()},
                "total_provas_confirmadas": len(self._provas_por_chave),
                "total_bloqueios_politica": len(self._bloqueios),
                "total_falhas_conexao": len(self._falhas_conexao),
                "resumos_tarefas": {k: dict(v) for k, v in self._resumos_tarefas.items()},
                "memoria_negativa": list(self._memoria_negativa[-16:]),
                "sinais_opsec": self.obter_sinais_opsec(),
                "total_fingerprints_epistemicos": len(self._fingerprints_estruturais),
            }


class _ContextoColoniaGerenciada:
    """Contêiner leve real de recursos do gateway/policy quando nenhuma Colônia externa é fornecida."""

    def __init__(
        self,
        *,
        db_gateway: Any,
        policy_engine: Any,
        terminal_harness: Optional[TerminalToolHarness] = None,
    ) -> None:
        self.db_gateway = db_gateway
        self.db_path = getattr(db_gateway, "db_path", ":memory:")
        self.policy_engine = policy_engine
        self.terminal_harness = terminal_harness or TerminalToolHarness(
            db_gateway=db_gateway,
            policy_engine=policy_engine,
        )
        self._state_lock = threading.RLock()
        self.telemetria_stream = None
        self.llm_adapter = None


class DespachanteSporesMissao:
    """
    Despachante OODA controlado do Data Plane de Missões (ADR-049 / ADR-052).

    Reutiliza exclusivamente `OrquestradorColoniaViva` + `SporeChassis` via `executor_campo`
    e `executar_lote_campo`, garantindo revalidação `PolicyEngine` + `EnvelopeMandatoMissao`
    fail-closed em runtime, Tríade ML ativa por ciclo, saturação epistêmica determinística
    e escalação automática ao operador em descobertas fora do Envelope.
    """

    def __init__(
        self,
        *,
        policy_engine: Optional[Any],
        colonia: Optional[OrquestradorColoniaViva] = None,
        terminal_harness: Optional[TerminalToolHarness] = None,
        yuki_ml: Optional[Any] = None,
        nythral_ml: Optional[Any] = None,
        murphy_ml: Optional[Any] = None,
        coordenador_ml: Optional[Any] = None,
        sintetizador_llm: Optional[Any] = None,
        planejador_ooda: Optional[Any] = None,
        mother_mind: Optional[Any] = None,
        llm_adapter_react_host: Optional[Any] = None,
        ollama_host_react: Optional[str] = None,
        ollama_porta_react: Optional[int] = None,
        timeout_llm_s: Optional[float] = None,
        modelo_llm_react: str = "auto",
        modelo_sessao_ativo_react: str = "",
        ssh_configs_por_alvo: Optional[Mapping[str, Any]] = None,
        diretorio_sondas_web: Optional[Path] = None,
        diretorio_sondas_host: Optional[Path] = None,
        memoria_coletiva: Optional[Any] = None,
        motor_evolutivo: Optional[MotorEvolutivoGenoma] = None,
        motor_ooda: str = "mothermind",
        habilitar_ooda_llm: bool = True,
        llm_gateway_sintese: Optional[Any] = None,
        cofre_artefatos: Optional[Any] = None,
        diretorio_cofre: Optional[Path] = None,
        politica_sintese_execucao: Optional[Any] = None,
        habilitar_execucao_sintese_controlada: bool = False,
        sessoes_sintese_por_alvo: Optional[Mapping[str, Any]] = None,
        diretorio_staging_sintese: Optional[str] = None,
        max_tentativas_reparo_sintese: int = 1,
        sintese_somente_argv: Optional[bool] = None,
    ) -> None:
        motor_ooda_norm = str(motor_ooda or "mothermind").strip().lower()
        if motor_ooda_norm not in ("mothermind", "legado_planejador"):
            raise ValueError(
                f"motor_ooda inválido: {motor_ooda!r} (esperado 'mothermind' ou 'legado_planejador')."
            )
        if isinstance(habilitar_execucao_sintese_controlada, bool) is False:
            raise TypeError("habilitar_execucao_sintese_controlada deve ser booleano.")
        if isinstance(max_tentativas_reparo_sintese, bool) or not isinstance(max_tentativas_reparo_sintese, int) or max_tentativas_reparo_sintese < 0:
            raise ValueError("max_tentativas_reparo_sintese deve ser inteiro >= 0.")
        self.motor_ooda: str = motor_ooda_norm
        self.habilitar_ooda_llm: bool = bool(habilitar_ooda_llm)
        self.policy_engine = policy_engine
        self._colonia_externa = colonia
        self._harness_externo = terminal_harness
        self.mother_mind = mother_mind
        self.memoria_coletiva = (
            memoria_coletiva
            if memoria_coletiva is not None
            else (getattr(mother_mind, "memoria_coletiva", None) if mother_mind is not None else None)
        )
        self.motor_evolutivo: MotorEvolutivoGenoma = (
            motor_evolutivo
            if motor_evolutivo is not None
            else MotorEvolutivoGenoma(memoria_coletiva=self.memoria_coletiva)
        )
        self.ultimo_contexto_colonia_tipo: str = ""
        self.coordenador_ml = coordenador_ml
        self.yuki_ml = yuki_ml or (
            coordenador_ml._obter_yuki_ml()
            if (coordenador_ml is not None and hasattr(coordenador_ml, "_obter_yuki_ml"))
            else None
        )
        self.nythral_ml = nythral_ml or (
            coordenador_ml._obter_nythral_ml()
            if (coordenador_ml is not None and hasattr(coordenador_ml, "_obter_nythral_ml"))
            else None
        )
        self.murphy_ml = murphy_ml or (
            coordenador_ml._obter_murphy_ml()
            if (coordenador_ml is not None and hasattr(coordenador_ml, "_obter_murphy_ml"))
            else None
        )
        self.sintetizador_llm = sintetizador_llm
        self.planejador_ooda = planejador_ooda
        self.llm_adapter_react_host = llm_adapter_react_host
        self.ollama_host_react = str(
            ollama_host_react
            or (getattr(planejador_ooda, "ollama_host", "") if planejador_ooda is not None else "")
            or "127.0.0.1"
        )
        self.ollama_porta_react = int(
            ollama_porta_react
            if ollama_porta_react is not None
            else (getattr(planejador_ooda, "ollama_porta", 11434) if planejador_ooda is not None else 11434)
        )
        if timeout_llm_s is not None:
            if isinstance(timeout_llm_s, bool) or not isinstance(timeout_llm_s, (int, float)):
                raise ValueError(f"timeout_llm_s inválido: {timeout_llm_s!r}.")
            to_llm_val = float(timeout_llm_s)
            if not math.isfinite(to_llm_val) or to_llm_val <= 0.0:
                raise ValueError(f"timeout_llm_s deve ser finito e positivo: {timeout_llm_s!r}.")
            self.timeout_llm_s: Optional[float] = to_llm_val
        else:
            self.timeout_llm_s = None
        mod_plan = (
            str(
                getattr(planejador_ooda, "modelo_explicito", "")
                or getattr(planejador_ooda, "modelo_sessao_ativo", "")
                or ""
            ).strip()
            if planejador_ooda is not None
            else ""
        )
        mod_react_in = str(modelo_llm_react or "").strip()
        self.modelo_llm_react = (
            mod_react_in if (mod_react_in and mod_react_in.lower() != "auto") else (mod_plan or "auto")
        )
        self.modelo_sessao_ativo_react = str(modelo_sessao_ativo_react or "").strip() or mod_plan
        self.ssh_configs_por_alvo = dict(ssh_configs_por_alvo or {})
        self.diretorio_sondas_web = diretorio_sondas_web
        self.diretorio_sondas_host = diretorio_sondas_host
        self.llm_gateway_sintese = llm_gateway_sintese
        self._cofre_artefatos = cofre_artefatos
        self.diretorio_cofre = Path(diretorio_cofre) if diretorio_cofre is not None else None
        self.politica_sintese_execucao = politica_sintese_execucao
        self.habilitar_execucao_sintese_controlada: bool = habilitar_execucao_sintese_controlada
        self.sessoes_sintese_por_alvo: Dict[str, Any] = dict(sessoes_sintese_por_alvo or {})
        self.diretorio_staging_sintese: Optional[str] = diretorio_staging_sintese
        self.max_tentativas_reparo_sintese: int = max_tentativas_reparo_sintese
        if sintese_somente_argv is not None and isinstance(sintese_somente_argv, bool) is False:
            raise TypeError("sintese_somente_argv deve ser booleano ou None.")
        self.sintese_somente_argv: Optional[bool] = sintese_somente_argv
        self._missao_id_atual: str = ""

        # Registro plugável de capacidades (Onda 3 — desmonta a esteira fixa de 4 castas)
        self.registro_executores = RegistroExecutoresSpore()
        self.registro_executores.registrar(
            "web_sonda",
            self._plugin_web_superficie,
            aliases=("superficie_web", "analise_web_superficie"),
        )
        self.registro_executores.registrar(
            "validador_ofensivo",
            self._plugin_web_validacao,
            aliases=("probe_runner", "validacao_controlada"),
        )
        self.registro_executores.registrar(
            "host_declarativo",
            self._plugin_host_lpe,
            aliases=("host_probe_runner", "motor_host_declarativo"),
        )
        self.registro_executores.registrar(
            "sintetizador_verificacao",
            self._plugin_sintetizador_verificacao,
            aliases=("sintetizador_ooda", "verificacao_sintetizada"),
        )
        self.executor_unificado = ExecutorUnificadoSpore(
            registro=self.registro_executores,
            policy_engine=self.policy_engine,
            motor_evolutivo=self.motor_evolutivo,
            memoria_coletiva=self.memoria_coletiva,
            fabrica_resultado_cli=self._fabrica_resultado_cli_unificado,
        )

    def _plugin_web_superficie(self, ctx: ContextoExecucaoCampo) -> ResultadoTarefaSpore:
        return self._executar_tarefa_web_superficie(
            ctx.tarefa,
            ctx.contexto_up,
            ctx.stop_event,
            ctx.prazo_global,
            delay_ciclo_s=ctx.delay_efetivo_s,
        )

    def _plugin_web_validacao(self, ctx: ContextoExecucaoCampo) -> ResultadoTarefaSpore:
        return self._executar_tarefa_web_validacao(
            ctx.tarefa,
            ctx.contexto_up,
            ctx.stop_event,
            ctx.prazo_global,
            envelope_mandato=ctx.envelope_mandato,
            delay_ciclo_s=ctx.delay_efetivo_s,
            memoria_negativa=ctx.memoria_negativa,
            paranoia_atual=ctx.paranoia_atual,
            postura_missao=ctx.postura,
        )

    def _plugin_host_lpe(self, ctx: ContextoExecucaoCampo) -> ResultadoTarefaSpore:
        return self._executar_tarefa_host_lpe(
            ctx.tarefa,
            ctx.contexto_up,
            ctx.harness,
            ctx.stop_event,
            envelope_mandato=ctx.envelope_mandato,
            prazo_global=ctx.prazo_global,
        )

    def _plugin_sintetizador_verificacao(self, ctx: ContextoExecucaoCampo) -> ResultadoTarefaSpore:
        return self.executar_verificacao_sintetizada(
            ctx.tarefa,
            envelope_mandato=ctx.envelope_mandato,
            contexto_up=ctx.contexto_up,
            stop_event=ctx.stop_event,
            prazo_global=ctx.prazo_global,
            missao_id=self._missao_id_atual or "MISSAO-OODA",
        )

    @staticmethod
    def _fabrica_resultado_cli_unificado(
        *,
        tarefa: TarefaSporePlanejada,
        ctx: ContextoExecucaoCampo,
        meta: Mapping[str, Any],
    ) -> ResultadoTarefaSpore:
        status_ex = str(meta.get("status_execucao") or STATUS_TAREFA_FALHA_EXECUCAO)
        ferr = str(meta.get("ferramenta") or tarefa.ferramenta_policy_efetiva())
        ok_cli = bool(meta.get("ok_cli", False))
        bloq = bool(meta.get("bloqueado_por_politica", False))
        mot_pol = str(meta.get("motivo_politica") or "")
        rc_safe = _normalizar_rc_opcional(meta.get("rc"))
        dur_ms = float(meta.get("duracao_ms") or 0.0)
        stdout_red = str(meta.get("stdout_red") or "")
        stderr_red = str(meta.get("stderr_red") or "")
        ev_sha = str(meta.get("evidencia_cli_sha256") or "")
        causa = str(meta.get("causa") or "RUNTIME_ERROR")
        return ResultadoTarefaSpore(
            tarefa_id=tarefa.tarefa_id,
            onda=tarefa.onda,
            casta_spore=tarefa.casta_spore.value,
            ferramenta=ferr,
            alvo_recurso=tarefa.alvo_recurso,
            porta=tarefa.porta,
            status_execucao=status_ex,
            sucesso=ok_cli,
            permitido_politica=(not bloq),
            motivo_politica=mot_pol if bloq else "",
            returncode=rc_safe,
            duracao_ms=dur_ms,
            resumo_redigido=(
                stdout_red or f"{ferr} finalizado com rc={rc_safe}"
                if ok_cli
                else (
                    "Comando CLI interrompido cooperativamente."
                    if status_ex == STATUS_TAREFA_ABORTADA
                    else ""
                )
            ),
            erro_redigido=(
                ""
                if ok_cli or status_ex == STATUS_TAREFA_ABORTADA
                else (
                    redigir_evidencia_host_opsec(mot_pol or stderr_red, limite=220, colapsar_linhas=True)
                    if bloq
                    else (
                        f"Timeout CLI ({ferr}) rc={rc_safe}"
                        if status_ex == STATUS_TAREFA_TIMEOUT
                        else (stderr_red or f"{causa} rc={rc_safe}")
                    )
                )
            ),
            evidencias_novas=1 if (ok_cli and bool(stdout_red.strip())) else 0,
            depende_de_recebido=tarefa.depende_de,
            contexto_propagado_chaves=tuple(sorted(k for k, v in ctx.contexto_up.items() if v)),
            evidencia_cli_sha256=ev_sha,
            argv_executado=tuple(str(a) for a in (meta.get("argv_efetivo") or ())),
            genoma_id=ctx.genoma.genoma_id,
            genoma_geracao=ctx.genoma.geracao,
            anticorpos_aplicados=tuple(str(a) for a in (meta.get("anticorpos_aplicados") or ())),
            flags_banidas_aprendidas=tuple(str(a) for a in (meta.get("flags_banidas_aprendidas") or ())),
            reparo_cli_executado=bool(meta.get("reparo_cli_executado", False)),
        )

    def _resolver_timeout_llm_ooda_s(self, restante_global_s: float) -> float:
        """
        Resolve o timeout efetivo para o ciclo OODA (`planejador_ooda.propor_acoes_ciclo_ooda`),
        propagando `timeout_llm_s` explícito ou `_timeout_instancia` do planejador sem teto
        artificial de 20s, limitado apenas pelo prazo global restante da missão.
        """
        restante = max(0.5, float(restante_global_s))
        to_inst = getattr(self.planejador_ooda, "_timeout_instancia", None)
        to_base, _ = resolver_timeout_planejador_s(
            self.timeout_llm_s,
            timeout_instancia=to_inst,
        )
        return round(max(0.2, min(float(to_base), restante)), 3)

    def _resolver_orcamento_react_host_s(
        self,
        tarefa: TarefaSporePlanejada,
        max_passos_react_eff: int,
        restante_global_s: float,
    ) -> Tuple[float, float]:
        """
        Calcula `(timeout_total_react_s, timeout_llm_react_s)` para `HostReactInvestigator`,
        eliminando tetos artificiais de 10s/30s sobre inferência CPU local e respeitando o
        prazo global da estratégia aprovada (`prazo_global`).
        """
        restante = max(1.0, float(restante_global_s))
        if max_passos_react_eff <= 0:
            to_base = max(1.0, min(float(tarefa.orcamento.timeout_s), restante))
            return round(to_base, 3), round(to_base, 3)

        to_inst = getattr(self.planejador_ooda, "_timeout_instancia", None)
        to_llm_base, _ = resolver_timeout_sintetizador_s(
            timeout_explicito=self.timeout_llm_s,
            timeout_instancia=to_inst,
            modo_profundo=False,
        )
        orc_react_desejado = max(
            float(tarefa.orcamento.timeout_s),
            float(to_llm_base) * float(max(1, int(max_passos_react_eff))),
        )
        timeout_total_react_eff = max(
            1.0,
            min(orc_react_desejado, restante, float(TIMEOUT_TOTAL_REACT_HOST_MAX_S)),
        )
        timeout_llm_react_eff = max(0.2, min(float(to_llm_base), timeout_total_react_eff))
        return round(timeout_total_react_eff, 3), round(timeout_llm_react_eff, 3)

    def _emitir_evento(
        self,
        callback: Optional[Callable[[Dict[str, Any]], None]],
        evento: Dict[str, Any],
    ) -> None:
        if callback is None:
            return
        try:
            callback(evento)
        except Exception as exc_cb:
            logger.debug("[DESPACHANTE-MISSAO] Callback de evento ignorou erro: %s", exc_cb)

    @staticmethod
    def _resolver_alvo_web_tarefa(tarefa: TarefaSporePlanejada) -> Tuple[str, int, bool]:
        """Normaliza `(hostname, porta_efetiva, usar_tls)` de tarefa web a partir de URL/host:porta/host."""
        params = tarefa.parametros or {}
        usar_tls_param = bool(params.get("usar_tls", False))
        host_limpo, porta_eff, usar_tls_eff, _ = normalizar_alvo_web(
            tarefa.alvo_recurso,
            tarefa.porta,
            usar_tls=usar_tls_param,
        )
        if isinstance(porta_eff, bool):
            raise ValueError(f"Porta booleana proibida na tarefa {tarefa.tarefa_id}: {porta_eff!r}")
        porta_int = int(porta_eff) if porta_eff is not None else (443 if usar_tls_eff else 80)
        if not (1 <= porta_int <= 65535):
            raise ValueError(f"Porta fora da faixa [1, 65535] na tarefa {tarefa.tarefa_id}: {porta_int}")
        return host_limpo, porta_int, bool(usar_tls_eff)

    def _revalidar_policy_runtime(self, tarefa: TarefaSporePlanejada) -> Tuple[bool, str]:
        """
        Revalidação fail-closed em runtime no `PolicyEngine` (sem dupla cobrança de cota,
        pois o executor subjacente consome a cota real ao abrir rede/processo).
        """
        alvo_eval = tarefa.alvo_recurso
        porta_eval = tarefa.porta
        if tarefa.casta_spore in (
            CastaSporeMissao.SPORE_WEB_SUPERFICIE,
            CastaSporeMissao.SPORE_WEB_VALIDACAO,
        ):
            try:
                alvo_eval, porta_eval, _ = self._resolver_alvo_web_tarefa(tarefa)
            except ValueError:
                return False, f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:ValueError (fail-closed)"

        permitido, motivo, _ = avaliar_politica_fail_closed(
            self.policy_engine,
            alvo_recurso=alvo_eval,
            ferramenta=tarefa.ferramenta_policy_efetiva(),
            porta=porta_eval,
            modo=tarefa.modo_policy_efetivo(),
            consumir_cota=False,
            auditar_negacao=True,
            acao_auditoria="MISSAO_SPORE_RUNTIME_BLOQUEADO",
            origem=f"despachante_spores_missao.{tarefa.tarefa_id}",
        )
        return permitido, motivo

    # -------------------------------------------------------------------------
    # Acoplamento em runtime da Tríade ML (Murphy, Yuki, Nythral) — ADR-052
    # -------------------------------------------------------------------------

    def _avaliar_murphy_ciclo(
        self,
        *,
        alvo_ref: str,
        ferramenta_ref: str,
        postura: str,
        max_spores_base: int,
        sinais_opsec: Mapping[str, Any],
    ) -> Dict[str, Any]:
        """Consulta a Murphy ML (ou sinais OPSEC reais) para modular cadência e concorrência do ciclo."""
        c403 = int(sinais_opsec.get("http_403", 0) or 0)
        c429 = int(sinais_opsec.get("http_429", 0) or 0)
        waf = bool(sinais_opsec.get("waf_detectado", False))
        arm = bool(sinais_opsec.get("armadilha_detectada", False))
        paranoia_est = min(1.0, (0.35 if waf else 0.0) + (0.45 if c429 > 0 else 0.0) + (0.10 * min(4, c403)) + (0.50 if arm else 0.0))

        perfil = "NORMAL"
        delay_ciclo_s = 0.0
        prob_det = round(paranoia_est * 0.75, 4)
        modo_ml = "SINAL_DIRETO"

        if self.murphy_ml is not None and hasattr(self.murphy_ml, "modular_comando_pre_execucao"):
            try:
                ctx_op = construir_contexto_opsec(
                    ferramenta=ferramenta_ref or "web_sonda",
                    args=("--ciclo-ooda",),
                    alvo=alvo_ref or "127.0.0.1",
                    tatica_id="validacao_ofensiva_controlada",
                    tem_tls_ou_web=True,
                    waf_observado=waf,
                    rate_429_observado=c429,
                    paranoia_campo=paranoia_est,
                    postura_missao=postura,
                )
                dec_m = self.murphy_ml.modular_comando_pre_execucao(
                    ferramenta_ref or "web_sonda",
                    ("--ciclo-ooda",),
                    alvo_ref or "127.0.0.1",
                    ctx_opsec=ctx_op,
                )
                perfil = str(getattr(dec_m, "perfil_opsec", "NORMAL") or "NORMAL").upper()
                delay_ciclo_s = min(
                    0.50,
                    max(
                        float(getattr(dec_m, "delay_web_s", 0.0) or 0.0),
                        float(getattr(dec_m, "jitter_s", 0.0) or 0.0),
                    ),
                )
                prob_det = round(float(getattr(dec_m, "prob_deteccao_prevista", prob_det) or prob_det), 4)
                modo_ml = str(getattr(dec_m, "modo_ml", "PREDITIVO") or "PREDITIVO")
            except (ValueError, RuntimeError, AttributeError) as exc_m:
                logger.debug("[OODA-MURPHY] Modulação de ciclo degradada: %s", exc_m)
        else:
            if arm or c429 >= 2 or (waf and c429 >= 1):
                perfil = "FURTIVO"
                delay_ciclo_s = 0.25
            elif c429 >= 1 or waf or c403 >= 3:
                perfil = "CAUTELOSO"
                delay_ciclo_s = 0.12

        if perfil in ("FURTIVO", "FANTASMA"):
            max_spores_eff = 1
            delay_ciclo_s = max(delay_ciclo_s, 0.18)
        elif perfil == "CAUTELOSO":
            max_spores_eff = max(1, min(max_spores_base, max_spores_base - 1 if max_spores_base > 1 else 1))
            delay_ciclo_s = max(delay_ciclo_s, 0.08)
        else:
            max_spores_eff = max(1, int(max_spores_base))

        return {
            "perfil_murphy": perfil,
            "delay_ciclo_s": round(float(delay_ciclo_s), 4),
            "prob_det_murphy": prob_det,
            "max_spores_efetivo": int(max_spores_eff),
            "paranoia_estimada": round(paranoia_est, 4),
            "modo_ml": modo_ml,
            "http_403": c403,
            "http_429": c429,
            "waf_detectado": waf,
        }

    def _alimentar_murphy_resultado(
        self,
        res: ResultadoTarefaSpore,
        *,
        postura: str,
        sinais_opsec_globais: Mapping[str, Any],
        perfil_opsec: str = "NORMAL",
        paranoia_campo: float = 0.0,
        session_id: str = "",
    ) -> None:
        if self.murphy_ml is None:
            return
        fn_campo = getattr(self.murphy_ml, "registrar_observacao_campo", None)
        fn_legado = getattr(self.murphy_ml, "registrar_observacao_real", None)
        if not callable(fn_campo) and not callable(fn_legado):
            return
        # Grava observação real (y=1 e y=0) apenas para tarefas efetivamente executadas em campo;
        # exclui tarefas não executadas (política negada, desabilitada, abortada ou erro puro de conexão).
        if not res.permitido_politica or res.status_execucao not in (
            STATUS_TAREFA_CONCLUIDA,
            STATUS_TAREFA_FALHA_EXECUCAO,
            STATUS_TAREFA_TIMEOUT,
        ):
            return
        try:
            ctx_m = construir_contexto_opsec(
                ferramenta=res.ferramenta or "web_sonda",
                args=(res.casta_spore.lower(),),
                alvo=res.alvo_recurso or "127.0.0.1",
                tatica_id=_MAPA_CASTA_TATICA_YUKI.get(CastaSporeMissao(res.casta_spore), "validacao_ofensiva_controlada"),
                tem_tls_ou_web=(res.casta_spore in (
                    CastaSporeMissao.SPORE_WEB_SUPERFICIE.value,
                    CastaSporeMissao.SPORE_WEB_VALIDACAO.value,
                )),
                waf_observado=bool(res.waf_detectado or sinais_opsec_globais.get("waf_detectado")),
                rate_429_observado=int(res.http_429_observados),
                postura_missao=postura,
            )
            if callable(fn_campo):
                fn_campo(
                    alvo=res.alvo_recurso or "127.0.0.1",
                    ctx_opsec=ctx_m,
                    perfil_opsec=str(perfil_opsec or "NORMAL"),
                    http_429=int(res.http_429_observados),
                    http_403=int(res.http_403_observados),
                    waf_detectado=bool(res.waf_detectado),
                    timeouts=1 if res.status_execucao == STATUS_TAREFA_TIMEOUT else 0,
                    armadilha_detectada=bool(res.armadilha_detectada),
                    paranoia_campo=float(paranoia_campo or 0.0),
                    session_id=str(session_id or ""),
                )
            elif callable(fn_legado):
                fn_legado(
                    alvo=res.alvo_recurso or "127.0.0.1",
                    ctx_opsec=ctx_m,
                    http_429=int(res.http_429_observados),
                    http_403=int(res.http_403_observados),
                    waf_detectado=bool(res.waf_detectado),
                    armadilha_detectada=bool(res.armadilha_detectada),
                )
        except (ValueError, RuntimeError, AttributeError, TypeError) as exc_mr:
            logger.debug("[OODA-MURPHY] Feedback de observação ignorado: %s", exc_mr)

    def _ranquear_hipoteses_yuki(
        self,
        candidatas: Sequence[Tuple[TarefaSporePlanejada, NoHipoteseMissao]],
        *,
        quadro: QuadroEvidenciasMissao,
        postura: str,
        taticas_ja_executadas: Sequence[str],
    ) -> Tuple[List[Tuple[TarefaSporePlanejada, NoHipoteseMissao]], str, Dict[str, float]]:
        """
        Consulta Yuki ML em runtime para priorizar hipóteses `PENDENTE` prontas para execução
        e sugerir postura tática (`aprofundar` vs `pivotar`).
        """
        if not candidatas:
            return [], "pivotar", {}

        scores_por_tatica: Dict[str, float] = {}
        snap_q = quadro.snapshot()
        tem_web_rotas = any(bool(v) for v in (snap_q.get("rotas_web_por_alvo") or {}).values())
        sinais_op = quadro.obter_sinais_opsec()
        tem_web = any(
            t.casta_spore in (CastaSporeMissao.SPORE_WEB_SUPERFICIE, CastaSporeMissao.SPORE_WEB_VALIDACAO)
            for t, _ in candidatas
        )
        tem_host = any(t.casta_spore == CastaSporeMissao.SPORE_HOST_LPE for t, _ in candidatas)

        if self.yuki_ml is not None and hasattr(self.yuki_ml, "recomendar_taticas"):
            try:
                estado_y = EstadoSituacionalAlvo(
                    tem_ip_alvo=1.0,
                    alvo_local=1.0 if any(t.alvo_recurso in ("127.0.0.1", "localhost", "::1", "local") for t, _ in candidatas) else 0.0,
                    portas_abertas_norm=0.35 if any(t.porta is not None for t, _ in candidatas) else 0.0,
                    tem_http=1.0 if tem_web else 0.0,
                    tem_ssh=1.0 if tem_host else 0.0,
                    waf_ou_403=1.0 if (sinais_op.get("waf_detectado") or int(sinais_op.get("http_403", 0) or 0) >= 3) else 0.0,
                    fase_ext_feita=1.0 if tem_web_rotas else 0.0,
                    postura_red=1.0 if postura == "RED" else 0.0,
                    taticas_ja_executadas=tuple(taticas_ja_executadas),
                    tem_superficie_web_mapeada=tem_web_rotas if tem_web else None,
                )
                recs, _ = self.yuki_ml.recomendar_taticas(estado_y, top_k=12)
                for rec in recs:
                    tid = str(getattr(rec, "tatica_id", "") or "")
                    prob = float(getattr(rec, "probabilidade", getattr(rec, "score", 0.5)) or 0.5)
                    if tid:
                        scores_por_tatica[tid] = round(prob, 4)
            except (ValueError, RuntimeError, AttributeError) as exc_yk:
                logger.debug("[OODA-YUKI] Ranqueamento tático degradado: %s", exc_yk)

        for t, no in candidatas:
            tid_y = _MAPA_CASTA_TATICA_YUKI.get(t.casta_spore, "enum_servicos_banners")
            no.score_prioridade_yuki = float(scores_por_tatica.get(tid_y, no.score_prioridade_yuki or 0.5))

        ordenadas = sorted(
            candidatas,
            key=lambda par: (
                -float(par[1].score_prioridade_yuki),
                int(par[0].onda),
                int(par[0].ordem_topologica),
                par[0].tarefa_id,
            ),
        )
        dec_tatica = "aprofundar" if (tem_web_rotas or len(quadro.listar_provas()) > 0) else "pivotar"
        return ordenadas, dec_tatica, scores_por_tatica

    def _pontuar_nythral_tarefa(
        self,
        tarefa: TarefaSporePlanejada,
        *,
        prob_det_murphy: float,
    ) -> Dict[str, float]:
        """Consulta a Nythral ML (bônus de curiosidade/score) para telemetria e ranqueamento."""
        out = {"nythral_score": 0.5, "nythral_b_nov": 0.0}
        if self.nythral_ml is None:
            return out
        try:
            ferr_pol_ny = tarefa.ferramenta_policy_efetiva()
            if (
                ferr_pol_ny in ("sintetizador_verificacao", "sintetizador_ooda", "verificacao_sintetizada")
                and hasattr(self.nythral_ml, "pontuar_candidata_sonda")
            ):
                sig_s = ("HOST", False, False, False, "sintese_argv", "verificacao_ooda", False)
                pont_s = self.nythral_ml.pontuar_candidata_sonda(sig_s, prob_det_murphy=prob_det_murphy)
                if isinstance(pont_s, Mapping):
                    out["nythral_score"] = round(float(pont_s.get("score_cand", 0.5) or 0.5), 4)
                    out["nythral_b_nov"] = round(float(pont_s.get("b_nov", 0.0) or 0.0), 4)
            elif (
                tarefa.casta_spore == CastaSporeMissao.SPORE_WEB_VALIDACAO
                and hasattr(self.nythral_ml, "pontuar_candidata_sonda")
            ):
                sig_t = ("GET", False, False, False, "status", "generica", False)
                pont = self.nythral_ml.pontuar_candidata_sonda(sig_t, prob_det_murphy=prob_det_murphy)
                if isinstance(pont, Mapping):
                    out["nythral_score"] = round(float(pont.get("score_cand", 0.5) or 0.5), 4)
                    out["nythral_b_nov"] = round(float(pont.get("b_nov", 0.0) or 0.0), 4)
            elif hasattr(self.nythral_ml, "recomendar_receita"):
                ctx_f = ContextoFerramentaML(
                    alvo_local=1.0 if tarefa.alvo_recurso in ("127.0.0.1", "localhost", "local") else 0.0,
                    tem_http=1.0 if tarefa.casta_spore in (
                        CastaSporeMissao.SPORE_WEB_SUPERFICIE,
                        CastaSporeMissao.SPORE_WEB_VALIDACAO,
                    ) else 0.0,
                    tem_ssh=1.0 if tarefa.casta_spore == CastaSporeMissao.SPORE_HOST_LPE else 0.0,
                    portas_conhecidas=1 if tarefa.porta is not None else 0,
                    porta_http_alvo=tarefa.porta,
                )
                rec_n = self.nythral_ml.recomendar_receita(tarefa.ferramenta_policy_efetiva(), ctx_f)
                if rec_n is not None:
                    out["nythral_score"] = round(float(getattr(rec_n, "score_ucb", 0.5) or 0.5), 4)
        except (ValueError, RuntimeError, AttributeError) as exc_ny:
            logger.debug("[OODA-NYTHRAL] Pontuação da tarefa %s ignorada: %s", tarefa.tarefa_id, exc_ny)
        return out

    # -------------------------------------------------------------------------
    # Executores de Castas de Spores (sob Envelope + PolicyEngine + Tríade ML)
    # -------------------------------------------------------------------------

    def _executar_tarefa_web_superficie(
        self,
        tarefa: TarefaSporePlanejada,
        contexto_up: Mapping[str, Any],
        stop_event: threading.Event,
        prazo_global: float,
        *,
        delay_ciclo_s: float = 0.0,
    ) -> ResultadoTarefaSpore:
        t0 = time.monotonic()
        params = tarefa.parametros or {}
        try:
            host_web, porta_eff, usar_tls = self._resolver_alvo_web_tarefa(tarefa)
        except ValueError as exc_alvo:
            mot_inv = f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:ValueError (fail-closed)"
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=tarefa.ferramenta_policy_efetiva(),
                alvo_recurso=tarefa.alvo_recurso,
                porta=tarefa.porta if not isinstance(tarefa.porta, bool) else None,
                status_execucao=STATUS_TAREFA_BLOQUEADA_POLITICA,
                sucesso=False,
                permitido_politica=False,
                motivo_politica=mot_inv,
                returncode=None,
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                erro_redigido=redigir_evidencia_host_opsec(str(exc_alvo), limite=220, colapsar_linhas=True),
                depende_de_recebido=tarefa.depende_de,
            )
        modo_web = str(params.get("modo_web") or MODO_WEB_RAPIDA).strip().lower()
        rotas_extras = list(params.get("rotas_extras") or [])
        for r_up in contexto_up.get("rotas_descobertas") or ():
            if isinstance(r_up, str) and r_up.startswith("/") and r_up not in rotas_extras:
                rotas_extras.append(r_up)
        timeout_req = max(0.5, min(float(tarefa.orcamento.timeout_s), max(0.5, prazo_global - time.monotonic()), 10.0))

        def _controlador(_ev: Dict[str, Any]) -> str:
            if stop_event.is_set() or time.monotonic() >= prazo_global:
                return "ABORTAR"
            return "CONTINUAR"

        resumo = analisar_superficie_web_alvo(
            host_web,
            porta_eff,
            usar_tls=usar_tls,
            modo_web=modo_web,
            rotas_extras=tuple(rotas_extras[:32]),
            policy_engine=self.policy_engine,
            timeout_s=timeout_req,
            delay_inicial_entre_reqs_s=max(0.0, min(0.50, float(delay_ciclo_s or 0.0))),
            controlador_campo=_controlador,
        )
        dur_ms = round((time.monotonic() - t0) * 1000.0, 2)

        if resumo.bloqueado_por_politica or resumo.modo_execucao == MODO_WEB_BLOQUEADO:
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=tarefa.ferramenta_policy_efetiva(),
                alvo_recurso=tarefa.alvo_recurso,
                porta=porta_eff,
                status_execucao=STATUS_TAREFA_BLOQUEADA_POLITICA,
                sucesso=False,
                permitido_politica=False,
                motivo_politica=str(resumo.motivo_bloqueio or "BLOQUEADO_POLICY"),
                returncode=None,
                duracao_ms=dur_ms,
                erro_redigido=redigir_evidencia_host_opsec(resumo.motivo_bloqueio, limite=220, colapsar_linhas=True),
                depende_de_recebido=tarefa.depende_de,
            )

        if stop_event.is_set():
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=tarefa.ferramenta_policy_efetiva(),
                alvo_recurso=tarefa.alvo_recurso,
                porta=porta_eff,
                status_execucao=STATUS_TAREFA_ABORTADA,
                sucesso=False,
                permitido_politica=True,
                returncode=None,
                duracao_ms=dur_ms,
                resumo_redigido="Análise de superfície web interrompida cooperativamente.",
                depende_de_recebido=tarefa.depende_de,
            )

        rotas_ok = tuple(
            redigir_evidencia_host_opsec(str(r.caminho), limite=180, colapsar_linhas=True)
            for r in resumo.rotas_descobertas
            if int(getattr(r, "status_http", 0) or 0) not in (404, 410)
        )
        amostras_rotas = tuple(
            {
                "caminho": redigir_evidencia_host_opsec(str(r.caminho), limite=180, colapsar_linhas=True),
                "status_http": int(getattr(r, "status_http", 0) or 0),
                "content_type": str(getattr(r, "content_type", "") or "").split(";", 1)[0].strip().lower()[:60],
                "trecho_nao_confiavel": redigir_evidencia_host_opsec(
                    str(getattr(r, "trecho_corpo_sanitizado", "") or ""),
                    limite=320,
                    colapsar_linhas=True,
                ),
            }
            for r in resumo.rotas_descobertas[:16]
            if int(getattr(r, "status_http", 0) or 0) not in (404, 410)
            and str(getattr(r, "trecho_corpo_sanitizado", "") or "").strip()
        )
        endpoints_js = tuple(
            redigir_evidencia_host_opsec(str(ep), limite=180, colapsar_linhas=True)
            for ep in resumo.endpoints_api_ou_docs
        )
        forms = tuple(
            {
                "action": redigir_evidencia_host_opsec(str(getattr(f, "action", "/")), limite=160, colapsar_linhas=True),
                "method": str(getattr(f, "metodo", getattr(f, "method", "GET"))).upper(),
                "campos": [str(c) for c in (getattr(f, "campos", ()) or ())[:10]],
            }
            for f in resumo.formularios
        )
        sinais_est = tuple(
            {
                "caminho": str(r.caminho),
                "status_http": int(getattr(r, "status_http", 0) or 0),
                "content_type": str(getattr(r, "content_type", "") or "").split(";", 1)[0].strip().lower(),
                "tamanho_bytes": int(getattr(r, "tamanho_bytes", 0) or 0),
                "amostra_norm": normalizar_texto_sem_ruido_volatil(
                    f"{getattr(r, 'titulo', '')} {getattr(r, 'categoria', '')} {getattr(r, 'motivo', '')}"
                )[:180],
            }
            for r in resumo.rotas_descobertas[:32]
        )
        c403_obs = max(
            int(getattr(resumo, "http_403_count", 0) or 0),
            sum(1 for r in resumo.rotas_descobertas if int(getattr(r, "status_http", 0) or 0) == 403),
        )
        c429_obs = max(
            int(getattr(resumo, "http_429_count", 0) or 0),
            sum(1 for r in resumo.rotas_descobertas if int(getattr(r, "status_http", 0) or 0) == 429)
            + sum(1 for e in resumo.erros_nao_fatais if "429" in str(e))
            + sum(1 for a in resumo.achados_web if "429" in str(a) or "rate limit" in str(a).lower()),
        )
        waf_obs = bool(getattr(resumo, "waf_detectado", False)) or (c429_obs > 0)
        mem_neg_t = tuple(
            f"GET {r.caminho}:{int(r.status_http)}"
            for r in resumo.rotas_descobertas
            if int(getattr(r, "status_http", 0) or 0) in (403, 429)
        )[:8]

        ev_novas = len(rotas_ok) + len(endpoints_js) + len(forms)
        resp_http_validas = int(
            getattr(resumo, "respostas_http_validas", len(rotas_ok) + c403_obs + c429_obs) or 0
        )
        if resumo.rotas_testadas == 0 and resumo.erros_nao_fatais:
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=tarefa.ferramenta_policy_efetiva(),
                alvo_recurso=tarefa.alvo_recurso,
                porta=porta_eff,
                status_execucao=STATUS_TAREFA_ERRO_CONEXAO,
                sucesso=False,
                permitido_politica=True,
                returncode=None,
                duracao_ms=dur_ms,
                erro_redigido=redigir_evidencia_host_opsec("; ".join(resumo.erros_nao_fatais[:3]), limite=240, colapsar_linhas=True),
                depende_de_recebido=tarefa.depende_de,
                http_403_observados=c403_obs,
                http_429_observados=c429_obs,
                waf_detectado=waf_obs,
            )

        if (
            resumo.rotas_testadas > 0
            and resp_http_validas == 0
            and not rotas_ok
            and c403_obs == 0
            and c429_obs == 0
        ):
            err_proto = (
                "; ".join(resumo.erros_nao_fatais[:2])
                if resumo.erros_nao_fatais
                else "protocolo_nao_http_ou_sem_status_valido"
            )
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=tarefa.ferramenta_policy_efetiva(),
                alvo_recurso=tarefa.alvo_recurso,
                porta=porta_eff,
                status_execucao=STATUS_TAREFA_FALHA_EXECUCAO,
                sucesso=False,
                permitido_politica=True,
                returncode=1,
                duracao_ms=dur_ms,
                erro_redigido=redigir_evidencia_host_opsec(
                    f"Servico nao respondeu HTTP valido ({err_proto}); considerar reconhecimento via SPORE_CLI_RECON.",
                    limite=240,
                    colapsar_linhas=True,
                ),
                resumo_redigido=redigir_evidencia_host_opsec(
                    f"Incompatibilidade HTTP em {host_web}:{porta_eff}: rotas_testadas={resumo.rotas_testadas}, respostas_http_validas=0.",
                    limite=300,
                    colapsar_linhas=True,
                ),
                depende_de_recebido=tarefa.depende_de,
                http_403_observados=c403_obs,
                http_429_observados=c429_obs,
                waf_detectado=waf_obs,
            )

        resumo_txt = (
            f"Superficie web mapeada em {host_web}:{porta_eff}: "
            f"rotas_testadas={resumo.rotas_testadas}, rotas_validas={len(rotas_ok)}, "
            f"endpoints_api={len(endpoints_js)}, formularios={len(forms)}"
        )
        return ResultadoTarefaSpore(
            tarefa_id=tarefa.tarefa_id,
            onda=tarefa.onda,
            casta_spore=tarefa.casta_spore.value,
            ferramenta=tarefa.ferramenta_policy_efetiva(),
            alvo_recurso=tarefa.alvo_recurso,
            porta=porta_eff,
            status_execucao=STATUS_TAREFA_CONCLUIDA,
            sucesso=True,
            permitido_politica=True,
            returncode=0,
            duracao_ms=dur_ms,
            rotas_descobertas=rotas_ok,
            amostras_rotas_web=amostras_rotas,
            endpoints_js_descobertos=endpoints_js,
            formularios_descobertos=forms,
            resumo_redigido=redigir_evidencia_host_opsec(resumo_txt, limite=300, colapsar_linhas=True),
            evidencias_novas=ev_novas,
            depende_de_recebido=tarefa.depende_de,
            contexto_propagado_chaves=tuple(sorted(k for k, v in contexto_up.items() if v)),
            http_403_observados=c403_obs,
            http_429_observados=c429_obs,
            waf_detectado=waf_obs,
            sinais_estruturais=sinais_est,
            memoria_negativa_tarefa=mem_neg_t,
        )

    def _executar_tarefa_web_validacao(
        self,
        tarefa: TarefaSporePlanejada,
        contexto_up: Mapping[str, Any],
        stop_event: threading.Event,
        prazo_global: float,
        *,
        envelope_mandato: EnvelopeMandatoMissao,
        delay_ciclo_s: float = 0.0,
        memoria_negativa: Sequence[str] = (),
        paranoia_atual: float = 0.0,
        postura_missao: str = "RED",
    ) -> ResultadoTarefaSpore:
        t0 = time.monotonic()
        params = tarefa.parametros or {}
        try:
            host_web, porta_eff, usar_tls = self._resolver_alvo_web_tarefa(tarefa)
        except ValueError as exc_alvo:
            mot_inv = f"{MOTIVO_ERRO_AVALIACAO_POLITICA}:ValueError (fail-closed)"
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=tarefa.ferramenta_policy_efetiva(),
                alvo_recurso=tarefa.alvo_recurso,
                porta=tarefa.porta if not isinstance(tarefa.porta, bool) else None,
                status_execucao=STATUS_TAREFA_BLOQUEADA_POLITICA,
                sucesso=False,
                permitido_politica=False,
                motivo_politica=mot_inv,
                returncode=None,
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                erro_redigido=redigir_evidencia_host_opsec(str(exc_alvo), limite=220, colapsar_linhas=True),
                depende_de_recebido=tarefa.depende_de,
            )
        timeout_req = max(0.5, min(float(tarefa.orcamento.timeout_s), max(0.5, prazo_global - time.monotonic()), 15.0))

        rotas_up = list(contexto_up.get("rotas_descobertas") or [])
        endpoints_up = list(contexto_up.get("endpoints_js") or [])
        forms_up = list(contexto_up.get("formularios") or [])
        for r_param in (params.get("rotas_extras") or ()):
            if isinstance(r_param, str) and r_param.startswith("/") and r_param not in rotas_up:
                rotas_up.append(r_param)
        ctx_dossie: Dict[str, Any] = {
            "rotas_descobertas": rotas_up,
            "endpoints_api_ou_docs": endpoints_up,
            "formularios": forms_up,
            "ja_falhou": list(memoria_negativa[:8]),
        }
        dir_sondas_param = params.get("diretorio_sondas")
        dir_sondas = Path(str(dir_sondas_param)) if dir_sondas_param else self.diretorio_sondas_web
        usar_decl = bool(params.get("declarativo", True))

        # Governança real via EnvelopeMandatoMissao (Regra 15): sem trava hardcoded;
        # a gravação em disco é delegada ao portão síncrono de 4 filtros da Nythral abaixo.
        persistir_governado_envelope = bool(envelope_mandato.persistir_sintetizadas)
        if params.get("persistir_sintetizadas") is False:
            persistir_governado_envelope = False
        observador_sint: Optional[_ObservadorSintetizadorOODA] = (
            _ObservadorSintetizadorOODA(self.sintetizador_llm) if self.sintetizador_llm is not None else None
        )
        delegar_gravacao_ao_portao_nythral = False

        val = ValidadorControlado(policy_engine=self.policy_engine, timeout_padrao_s=timeout_req)
        res_v = val.executar_verificacao(
            host_web,
            porta_eff,
            usar_tls=usar_tls,
            delay_s=max(0.0, min(0.50, float(delay_ciclo_s or 0.0))),
            rota_status=str(params.get("rota_status") or "/api/diag/status"),
            rota_config_js=str(params.get("rota_config_js") or "/static/app.js"),
            contexto_dossie=ctx_dossie,
            executar_sondas_declarativas=usar_decl,
            diretorio_sondas=dir_sondas,
            sintetizador_llm=observador_sint,
            persistir_sintetizadas=delegar_gravacao_ao_portao_nythral,
            nythral_ml=self.nythral_ml,
            murphy_ml=self.murphy_ml,
            memoria_negativa=tuple(memoria_negativa[:8]),
            paranoia_atual=float(paranoia_atual),
            postura_missao=postura_missao,
        )
        dur_ms = round((time.monotonic() - t0) * 1000.0, 2)

        if not res_v.permitido_politica:
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=tarefa.ferramenta_policy_efetiva(),
                alvo_recurso=tarefa.alvo_recurso,
                porta=porta_eff,
                status_execucao=STATUS_TAREFA_BLOQUEADA_POLITICA,
                sucesso=False,
                permitido_politica=False,
                motivo_politica=str(res_v.motivo_politica or "NEGADO_POR_POLITICA"),
                returncode=None,
                duracao_ms=dur_ms,
                erro_redigido=redigir_evidencia_host_opsec(res_v.motivo_politica, limite=220, colapsar_linhas=True),
                depende_de_recebido=tarefa.depende_de,
            )

        if stop_event.is_set():
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=tarefa.ferramenta_policy_efetiva(),
                alvo_recurso=tarefa.alvo_recurso,
                porta=porta_eff,
                status_execucao=STATUS_TAREFA_ABORTADA,
                sucesso=False,
                permitido_politica=True,
                returncode=None,
                duracao_ms=dur_ms,
                resumo_redigido="Validação web interrompida cooperativamente.",
                depende_de_recebido=tarefa.depende_de,
            )

        provas: List[ProvaMissaoConsolidada] = []
        for pv in res_v.provas:
            if pv.verificada and pv.evidencia_sha256:
                provas.append(
                    ProvaMissaoConsolidada(
                        prova_id=str(pv.prova_id or f"WEB-{tarefa.tarefa_id}-{pv.evidencia_sha256[:8]}"),
                        tarefa_id=tarefa.tarefa_id,
                        casta_spore=tarefa.casta_spore.value,
                        origem="WEB",
                        categoria=str(pv.vetor or pv.categoria_no or "validacao_web"),
                        severidade="ALTA" if str(pv.categoria_no).upper() == "IMPACTO_CONFIRMADO" else "MEDIA",
                        alvo=host_web,
                        porta=porta_eff,
                        endpoint_ou_sonda=redigir_evidencia_host_opsec(str(pv.endpoint or "/"), limite=180, colapsar_linhas=True),
                        evidencia_sha256=str(pv.evidencia_sha256),
                        amostra_redigida=redigir_evidencia_host_opsec(
                            f"HTTP {pv.status_http} {pv.detalhe}", limite=260, colapsar_linhas=True
                        ),
                        verificada=True,
                        coletado_em=str(pv.coletado_em or _agora_iso()),
                    )
                )

        # Portão síncrono de 4 filtros da Nythral sobre todas as sondas sintetizadas capturadas
        promocoes_aud: List[Dict[str, Any]] = []
        if observador_sint is not None and observador_sint.ultimas_specs_geradas:
            for sp_cand in observador_sint.ultimas_specs_geradas:
                res_portao = avaliar_portao_promocao_nythral_4_filtros(
                    sp_cand,
                    provas,
                    diretorio_sondas=dir_sondas,
                    esquemas_invalidos_lote=int(res_v.esquemas_invalidos or 0),
                    nythral_ml=self.nythral_ml,
                    persistir_em_disco=persistir_governado_envelope,
                )
                promocoes_aud.append(res_portao.to_dict())

        tr_sint = res_v.trace_sintetizador if isinstance(res_v.trace_sintetizador, Mapping) else {}
        mem_neg_v = tuple(str(x) for x in (tr_sint.get("memoria_negativa_sessao") or ())[:10])
        sinais_probes: List[Dict[str, Any]] = []
        for item_p in (tr_sint.get("resultado_probes") or ())[:24]:
            if isinstance(item_p, Mapping) and bool(item_p.get("confirmada", False)):
                sinais_probes.append(
                    {
                        "caminho": f"{item_p.get('metodo', 'GET')} {item_p.get('path', '/')}",
                        "status_http": int(item_p.get("status_http", 0) or 0),
                        "content_type": str(item_p.get("content_type", "") or "").split(";", 1)[0].strip().lower(),
                        "tamanho_bytes": 0,
                        "amostra_norm": f"confirmada=True|motivo={item_p.get('motivo', '')}",
                    }
                )

        incomp_http_val = bool(
            getattr(res_v, "incompativel_http", False)
            or (
                int(res_v.requisicoes_realizadas or 0) > 0
                and int(getattr(res_v, "respostas_http_validas", 1) or 0) == 0
                and not provas
                and bool(res_v.erros)
            )
        )
        if incomp_http_val:
            err_proto_v = "; ".join(str(e) for e in (res_v.erros or ())[:2]) or "protocolo_nao_http"
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=tarefa.ferramenta_policy_efetiva(),
                alvo_recurso=tarefa.alvo_recurso,
                porta=porta_eff,
                status_execucao=STATUS_TAREFA_FALHA_EXECUCAO,
                sucesso=False,
                permitido_politica=True,
                returncode=1,
                duracao_ms=dur_ms,
                erro_redigido=redigir_evidencia_host_opsec(
                    f"Servico nao respondeu HTTP valido (incompativel_http: {err_proto_v}); pivotar para SPORE_CLI_RECON.",
                    limite=240,
                    colapsar_linhas=True,
                ),
                resumo_redigido=redigir_evidencia_host_opsec(
                    f"Validacao HTTP incompativel em {host_web}:{porta_eff}: requisicoes={res_v.requisicoes_realizadas}, respostas_http_validas=0, provas=0",
                    limite=300,
                    colapsar_linhas=True,
                ),
                evidencias_novas=0,
                depende_de_recebido=tarefa.depende_de,
                contexto_propagado_chaves=tuple(sorted(k for k, v in contexto_up.items() if v)),
                http_403_observados=int(res_v.http_403 or 0),
                http_429_observados=int(res_v.http_429 or 0),
                waf_detectado=bool(res_v.waf_detectado),
                armadilha_detectada=bool(res_v.armadilha_detectada),
                memoria_negativa_tarefa=mem_neg_v,
                promocoes_nythral=tuple(promocoes_aud),
            )

        resumo_txt = (
            f"Validacao web em {host_web}:{porta_eff}: "
            f"provas_verificadas={len(provas)}, requisicoes={res_v.requisicoes_realizadas}, "
            f"rotas_upstream={len(rotas_up)}, promocoes_nythral={sum(1 for p in promocoes_aud if p.get('promovida'))}"
        )
        return ResultadoTarefaSpore(
            tarefa_id=tarefa.tarefa_id,
            onda=tarefa.onda,
            casta_spore=tarefa.casta_spore.value,
            ferramenta=tarefa.ferramenta_policy_efetiva(),
            alvo_recurso=tarefa.alvo_recurso,
            porta=porta_eff,
            status_execucao=STATUS_TAREFA_CONCLUIDA,
            sucesso=True,
            permitido_politica=True,
            returncode=0,
            duracao_ms=dur_ms,
            provas_confirmadas=tuple(provas),
            resumo_redigido=redigir_evidencia_host_opsec(resumo_txt, limite=300, colapsar_linhas=True),
            evidencias_novas=len(provas),
            depende_de_recebido=tarefa.depende_de,
            contexto_propagado_chaves=tuple(sorted(k for k, v in contexto_up.items() if v)),
            http_403_observados=int(res_v.http_403 or 0),
            http_429_observados=int(res_v.http_429 or 0),
            waf_detectado=bool(res_v.waf_detectado),
            armadilha_detectada=bool(res_v.armadilha_detectada),
            sinais_estruturais=tuple(sinais_probes),
            memoria_negativa_tarefa=mem_neg_v,
            promocoes_nythral=tuple(promocoes_aud),
        )

    def _executar_tarefa_host_lpe(
        self,
        tarefa: TarefaSporePlanejada,
        contexto_up: Mapping[str, Any],
        harness: TerminalToolHarness,
        stop_event: threading.Event,
        *,
        envelope_mandato: EnvelopeMandatoMissao,
        prazo_global: float,
    ) -> ResultadoTarefaSpore:
        t0 = time.monotonic()
        params = tarefa.parametros or {}
        sonda_ids = params.get("sondas") or params.get("sonda_ids")
        sonda_ids_seq = [str(s) for s in sonda_ids] if isinstance(sonda_ids, list) and sonda_ids else None
        dir_param = params.get("diretorio")
        dir_host = Path(str(dir_param)) if dir_param else self.diretorio_sondas_host
        ssh_cfg = self.ssh_configs_por_alvo.get(tarefa.alvo_recurso)

        # Governança real de max_passos_react_host via EnvelopeMandatoMissao (Regra 15 — sem trava hardcoded=0)
        teto_react_envelope = max(0, int(envelope_mandato.max_passos_react_host))
        req_passos_param = params.get("max_passos_react_host")
        if req_passos_param is not None and not isinstance(req_passos_param, bool):
            try:
                max_passos_react_eff = max(0, min(teto_react_envelope, int(req_passos_param)))
            except (TypeError, ValueError):
                max_passos_react_eff = teto_react_envelope
        else:
            max_passos_react_eff = teto_react_envelope

        timeout_total_react_eff, timeout_llm_react_eff = self._resolver_orcamento_react_host_s(
            tarefa,
            max_passos_react_eff,
            prazo_global - time.monotonic(),
        )
        evidencias_up = [
            redigir_evidencia_host_opsec(str(v.get("resumo") or ""), limite=220, colapsar_linhas=True)
            for v in (contexto_up.get("upstream_resumos") or {}).values()
            if isinstance(v, Mapping) and str(v.get("resumo") or "").strip()
        ]

        conector_ssh = None
        if ssh_cfg is not None:
            try:
                from Core.analisador_servidor import ConectorInternoServidor
            except ImportError:
                from analisador_servidor import ConectorInternoServidor  # type: ignore
            conector_ssh = ConectorInternoServidor(harness=harness, policy_engine=self.policy_engine)

        runner = HostProbeRunner(
            policy_engine=self.policy_engine,
            harness=harness,
            conector_ssh=conector_ssh,
        )
        res_h = runner.executar_catalogo(
            alvo_recurso=tarefa.alvo_recurso,
            porta=tarefa.porta,
            ssh_config=ssh_cfg,
            diretorio=dir_host,
            sonda_ids=sonda_ids_seq,
            nythral_ml=self.nythral_ml,
            max_passos_react_host=max_passos_react_eff,
            timeout_total_react_s=timeout_total_react_eff,
            timeout_llm_react_s=timeout_llm_react_eff,
            llm_adapter_react=self.llm_adapter_react_host,
            ollama_host_react=self.ollama_host_react,
            ollama_porta_react=self.ollama_porta_react,
            modelo_llm_react=self.modelo_llm_react,
            modelo_sessao_ativo_react=self.modelo_sessao_ativo_react,
            evidencias_extras_react=tuple(evidencias_up[:8]),
        )
        dur_ms = round((time.monotonic() - t0) * 1000.0, 2)

        if not res_h.permitido_politica:
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=tarefa.ferramenta_policy_efetiva(),
                alvo_recurso=tarefa.alvo_recurso,
                porta=tarefa.porta,
                status_execucao=STATUS_TAREFA_BLOQUEADA_POLITICA,
                sucesso=False,
                permitido_politica=False,
                motivo_politica=str(res_h.motivo_politica or "NEGADO_POR_POLITICA"),
                returncode=None,
                duracao_ms=dur_ms,
                erro_redigido=redigir_evidencia_host_opsec(res_h.motivo_politica, limite=220, colapsar_linhas=True),
                depende_de_recebido=tarefa.depende_de,
            )

        if stop_event.is_set():
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=tarefa.ferramenta_policy_efetiva(),
                alvo_recurso=tarefa.alvo_recurso,
                porta=tarefa.porta,
                status_execucao=STATUS_TAREFA_ABORTADA,
                sucesso=False,
                permitido_politica=True,
                returncode=None,
                duracao_ms=dur_ms,
                resumo_redigido="Auditoria declarativa de host interrompida cooperativamente.",
                depende_de_recebido=tarefa.depende_de,
            )

        if res_h.sondas_erro_conexao > 0 and res_h.sondas_executadas == 0:
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=tarefa.ferramenta_policy_efetiva(),
                alvo_recurso=tarefa.alvo_recurso,
                porta=tarefa.porta,
                status_execucao=STATUS_TAREFA_ERRO_CONEXAO,
                sucesso=False,
                permitido_politica=True,
                returncode=255,
                duracao_ms=dur_ms,
                erro_redigido=redigir_evidencia_host_opsec("; ".join(res_h.erros[:3]), limite=240, colapsar_linhas=True),
                depende_de_recebido=tarefa.depende_de,
            )

        provas: List[ProvaMissaoConsolidada] = []
        shas_vistos: Set[str] = set()
        lista_provas_brutas = list(res_h.provas)
        inv_react = getattr(res_h, "investigacao_react", None)
        react_passos = int(getattr(inv_react, "passos_executados", 0) or 0) if inv_react is not None else 0
        react_motivo = str(getattr(inv_react, "motivo_parada", "") or "") if inv_react is not None else ""
        if inv_react is not None and getattr(inv_react, "provas", None):
            lista_provas_brutas.extend(list(inv_react.provas))

        for pv in lista_provas_brutas:
            sha_h = str(getattr(pv, "evidencia_sha256", getattr(pv, "sha256_evidencia", "")) or "").strip()
            if getattr(pv, "verificada", True) and sha_h and sha_h not in shas_vistos:
                shas_vistos.add(sha_h)
                provas.append(
                    ProvaMissaoConsolidada(
                        prova_id=str(getattr(pv, "prova_id", "") or f"HOST-{tarefa.tarefa_id}-{sha_h[:8]}"),
                        tarefa_id=tarefa.tarefa_id,
                        casta_spore=tarefa.casta_spore.value,
                        origem="HOST",
                        categoria=str(getattr(pv, "categoria_lpe", getattr(pv, "sonda_id", "host_lpe"))),
                        severidade=str(getattr(pv, "severidade", "ALTA") or "ALTA").upper(),
                        alvo=tarefa.alvo_recurso,
                        porta=tarefa.porta,
                        endpoint_ou_sonda=str(getattr(pv, "sonda_id", "host_probe")),
                        evidencia_sha256=sha_h,
                        amostra_redigida=redigir_evidencia_host_opsec(
                            str(getattr(pv, "amostra_evidencia", "")), limite=260, colapsar_linhas=True
                        ),
                        verificada=True,
                        coletado_em=str(getattr(pv, "coletado_em", "") or _agora_iso()),
                    )
                )

        resumo_txt = (
            f"Host declarativo em {tarefa.alvo_recurso}: sondas_executadas={res_h.sondas_executadas}, "
            f"provas_confirmadas={len(provas)}, react_passos={react_passos}/{max_passos_react_eff}"
            + (f" ({react_motivo})" if react_motivo else "")
            + f", erros_conexao={res_h.sondas_erro_conexao}"
        )
        return ResultadoTarefaSpore(
            tarefa_id=tarefa.tarefa_id,
            onda=tarefa.onda,
            casta_spore=tarefa.casta_spore.value,
            ferramenta=tarefa.ferramenta_policy_efetiva(),
            alvo_recurso=tarefa.alvo_recurso,
            porta=tarefa.porta,
            status_execucao=STATUS_TAREFA_CONCLUIDA,
            sucesso=True,
            permitido_politica=True,
            returncode=0,
            duracao_ms=dur_ms,
            provas_confirmadas=tuple(provas),
            resumo_redigido=redigir_evidencia_host_opsec(resumo_txt, limite=300, colapsar_linhas=True),
            evidencias_novas=len(provas),
            depende_de_recebido=tarefa.depende_de,
            contexto_propagado_chaves=tuple(sorted(k for k, v in contexto_up.items() if v)),
            react_host_passos=react_passos,
            react_host_motivo_parada=react_motivo,
        )

    def _executar_tarefa_cli_recon(
        self,
        tarefa: TarefaSporePlanejada,
        contexto_up: Mapping[str, Any],
        harness: TerminalToolHarness,
        stop_event: threading.Event,
        prazo_global: float,
    ) -> ResultadoTarefaSpore:
        t0 = time.monotonic()
        params = tarefa.parametros or {}
        ferr = tarefa.ferramenta_policy_efetiva()
        argv_raw = params.get("argv")
        argv = [str(a) for a in argv_raw] if isinstance(argv_raw, list) and argv_raw else [ferr]
        timeout_cmd = max(0.5, min(float(tarefa.orcamento.timeout_s), max(0.5, prazo_global - time.monotonic())))

        res_cli = harness.executar_comando(
            argv,
            timeout_s=timeout_cmd,
            alvo_recurso=tarefa.alvo_recurso,
            porta=tarefa.porta,
            consumir_cota=True,
            ferramenta_politica=ferr,
            modo_politica="cli",
        )
        dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
        rc_safe = _normalizar_rc_opcional(res_cli.returncode)

        if getattr(res_cli, "bloqueado_por_politica", False):
            mot = str(getattr(res_cli, "motivo_politica", "") or res_cli.stderr or "BLOQUEADO_POLICY")
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=ferr,
                alvo_recurso=tarefa.alvo_recurso,
                porta=tarefa.porta,
                status_execucao=STATUS_TAREFA_BLOQUEADA_POLITICA,
                sucesso=False,
                permitido_politica=False,
                motivo_politica=mot,
                returncode=rc_safe,
                duracao_ms=dur_ms,
                erro_redigido=redigir_evidencia_host_opsec(mot, limite=220, colapsar_linhas=True),
                depende_de_recebido=tarefa.depende_de,
            )

        if stop_event.is_set():
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=ferr,
                alvo_recurso=tarefa.alvo_recurso,
                porta=tarefa.porta,
                status_execucao=STATUS_TAREFA_ABORTADA,
                sucesso=False,
                permitido_politica=True,
                returncode=rc_safe,
                duracao_ms=dur_ms,
                resumo_redigido="Comando CLI interrompido cooperativamente.",
                depende_de_recebido=tarefa.depende_de,
            )

        if res_cli.timed_out or res_cli.causa == CausaErroTerminal.TIMEOUT_OR_STALL:
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=ferr,
                alvo_recurso=tarefa.alvo_recurso,
                porta=tarefa.porta,
                status_execucao=STATUS_TAREFA_TIMEOUT,
                sucesso=False,
                permitido_politica=True,
                returncode=rc_safe,
                duracao_ms=dur_ms,
                erro_redigido=redigir_evidencia_host_opsec(
                    f"Timeout CLI ({ferr}) rc={rc_safe}", limite=200, colapsar_linhas=True
                ),
                depende_de_recebido=tarefa.depende_de,
            )

        stdout_red = redigir_evidencia_host_opsec(res_cli.stdout or "", limite=400, colapsar_linhas=True)
        stderr_red = redigir_evidencia_host_opsec(res_cli.stderr or "", limite=240, colapsar_linhas=True)
        ok_cli = res_cli.causa == CausaErroTerminal.SUCESSO and (rc_safe == 0)
        return ResultadoTarefaSpore(
            tarefa_id=tarefa.tarefa_id,
            onda=tarefa.onda,
            casta_spore=tarefa.casta_spore.value,
            ferramenta=ferr,
            alvo_recurso=tarefa.alvo_recurso,
            porta=tarefa.porta,
            status_execucao=STATUS_TAREFA_CONCLUIDA if ok_cli else STATUS_TAREFA_FALHA_EXECUCAO,
            sucesso=ok_cli,
            permitido_politica=True,
            returncode=rc_safe,
            duracao_ms=dur_ms,
            resumo_redigido=stdout_red or f"{ferr} finalizado com rc={rc_safe}",
            erro_redigido="" if ok_cli else (stderr_red or f"{res_cli.causa.value} rc={rc_safe}"),
            evidencias_novas=1 if (ok_cli and bool(stdout_red.strip())) else 0,
            depende_de_recebido=tarefa.depende_de,
            contexto_propagado_chaves=tuple(sorted(k for k, v in contexto_up.items() if v)),
        )

    def _registrar_feedback_nythral_sintese(
        self,
        *,
        linguagem: str,
        eh_multistep: bool,
        usa_codigo_fonte: bool,
        eh_sessao_ssh: bool,
        prova_confirmada: bool = False,
        erro_esquema: bool = False,
        negacao_politica: bool = False,
    ) -> None:
        """
        Alimenta `ml_nythral_sondas_padroes` (ADR-037) com assinatura estrutural agnóstica de alvo
        sem poluir `ml_nythral_receitas` nem `ml_nythral_flag_penalidades`.
        """
        if self.nythral_ml is None or not hasattr(self.nythral_ml, "registrar_resultado_sonda_padrao"):
            return
        sig = (
            "HOST",
            bool(eh_multistep),
            False,
            bool(usa_codigo_fonte),
            f"sintese_{str(linguagem or 'desconhecida').strip().lower()}",
            "verificacao_ooda",
            bool(eh_sessao_ssh),
        )
        try:
            self.nythral_ml.registrar_resultado_sonda_padrao(
                sig,
                prova_confirmada=bool(prova_confirmada),
                erro_esquema=bool(erro_esquema),
                negacao_politica=bool(negacao_politica),
            )
        except (ValueError, RuntimeError, AttributeError) as exc_ny:
            logger.debug("[OODA-SINTESE-NYTHRAL] Feedback ignorado: %s", exc_ny)

    def _obter_sessao_sintese_injetada(self, alvo_recurso: str) -> Optional[Any]:
        if not self.sessoes_sintese_por_alvo:
            return None
        if alvo_recurso in self.sessoes_sintese_por_alvo:
            return self.sessoes_sintese_por_alvo[alvo_recurso]
        alvo_norm = normalizar_alvo_envelope(alvo_recurso)
        for chave, sess in self.sessoes_sintese_por_alvo.items():
            if normalizar_alvo_envelope(str(chave)) == alvo_norm:
                return sess
        return None

    def executar_verificacao_sintetizada(
        self,
        tarefa: TarefaSporePlanejada,
        *,
        envelope_mandato: EnvelopeMandatoMissao,
        contexto_up: Mapping[str, Any],
        stop_event: threading.Event,
        prazo_global: float,
        missao_id: str = "MISSAO-OODA",
    ) -> ResultadoTarefaSpore:
        """
        Executa uma hipótese via `SintetizadorVerificacaoOODA` sob dupla governança fail-closed:
        - `ModoExecucao.DRY_RUN` é o padrão operacional;
        - `ModoExecucao.CONTROLLED` exige `habilitar_execucao_sintese_controlada=True` E
          `politica_sintese_execucao` explicitamente injetada.
        """
        t0 = time.monotonic()
        ferr = tarefa.ferramenta_policy_efetiva() or "sintetizador_verificacao"
        params = tarefa.parametros or {}

        if self.habilitar_execucao_sintese_controlada and self.politica_sintese_execucao is None:
            mot_sem_pol = "CONTROLLED exige PoliticaExecucaoPort injetada; nenhuma política foi fornecida."
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=ferr,
                alvo_recurso=tarefa.alvo_recurso,
                porta=tarefa.porta,
                status_execucao=STATUS_TAREFA_BLOQUEADA_POLITICA,
                sucesso=False,
                permitido_politica=False,
                motivo_politica=mot_sem_pol,
                returncode=None,
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                erro_redigido=redigir_evidencia_host_opsec(mot_sem_pol, limite=220, colapsar_linhas=True),
                depende_de_recebido=tarefa.depende_de,
            )

        modo_eff = (
            ModoExecucao.CONTROLLED
            if (self.habilitar_execucao_sintese_controlada and self.politica_sintese_execucao is not None)
            else ModoExecucao.DRY_RUN
        )

        llm_gw = (
            self.llm_gateway_sintese
            or self.llm_adapter_react_host
            or (getattr(self.mother_mind, "ollama_adapter", None) if self.mother_mind is not None else None)
        )
        if llm_gw is None:
            msg_gw = "LLMGateway indisponível para SintetizadorVerificacaoOODA."
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=ferr,
                alvo_recurso=tarefa.alvo_recurso,
                porta=tarefa.porta,
                status_execucao=STATUS_TAREFA_FALHA_EXECUCAO,
                sucesso=False,
                permitido_politica=True,
                returncode=None,
                duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                erro_redigido=msg_gw,
                depende_de_recebido=tarefa.depende_de,
            )

        cofre_eff = (
            self._cofre_artefatos
            if self._cofre_artefatos is not None
            else CofreArtefatosMissao(missao_id, diretorio_cofre=self.diretorio_cofre)
        )
        somente_argv_eff = (
            bool(self.sintese_somente_argv)
            if self.sintese_somente_argv is not None
            else bool(self.habilitar_ooda_llm)
        )
        cli_disp = tuple(
            bin_nm
            for bin_nm in ("curl", "nmap", "ncat", "dig", "openssl", "ss", "whois", "head", "id", "uname")
            if shutil.which(bin_nm)
        )
        sintetizador = SintetizadorVerificacaoOODA(
            llm_gateway=llm_gw,
            cofre=cofre_eff,
            envelope=envelope_mandato,
            politica_execucao=self.politica_sintese_execucao,
            diretorio_staging=self.diretorio_staging_sintese,
            permitir_fallback_json=False,
            max_tentativas_reparo=self.max_tentativas_reparo_sintese,
            somente_argv=somente_argv_eff,
            ferramentas_cli_disponiveis=cli_disp,
        )

        deadline_t = DeadlineContext.de_prazo_monotonic(
            prazo_global,
            cancel_event=stop_event,
            origem=f"sintese_ooda:{tarefa.tarefa_id}",
        )
        restante_s = max(1.0, prazo_global - time.monotonic())
        timeout_exec_s = max(1.0, min(float(tarefa.orcamento.timeout_s), restante_s))

        partes_ctx: List[str] = []
        ctx_param = str(params.get("contexto_observado") or "").strip()
        if ctx_param:
            partes_ctx.append(ctx_param)
        for v_up in (contexto_up.get("upstream_resumos") or {}).values():
            if isinstance(v_up, Mapping) and str(v_up.get("resumo") or "").strip():
                partes_ctx.append(str(v_up.get("resumo")))
        rotas_up = contexto_up.get("rotas_descobertas") or ()
        if rotas_up:
            partes_ctx.append("rotas=" + ",".join(str(r) for r in list(rotas_up)[:10]))
        amostras_up = contexto_up.get("amostras_rotas_web") or ()
        if amostras_up:
            resumos_am = [
                f"{a.get('caminho')}({a.get('status_http')}): {str(a.get('trecho_nao_confiavel') or '')[:160]}"
                for a in list(amostras_up)[:6]
                if isinstance(a, Mapping) and a.get("trecho_nao_confiavel")
            ]
            if resumos_am:
                partes_ctx.append("amostras_http_nao_confiaveis=" + " ; ".join(resumos_am))
        ctx_obs_red = redigir_evidencia_host_opsec(" | ".join(partes_ctx), limite=1200, colapsar_linhas=True)

        objetivo_ver = str(params.get("objetivo_verificacao") or tarefa.hipotese or f"Verificar {tarefa.tarefa_id}").strip()
        sol = SolicitacaoSintese(
            missao_id=missao_id,
            hipotese_id=f"H-{tarefa.tarefa_id}",
            alvo=tarefa.alvo_recurso,
            porta=tarefa.porta,
            objetivo_verificacao=objetivo_ver,
            contexto_observado=ctx_obs_red,
            timeout_execucao_s=timeout_exec_s,
        )

        sessao_injetada = self._obter_sessao_sintese_injetada(tarefa.alvo_recurso)
        ssh_cfg = self.ssh_configs_por_alvo.get(tarefa.alvo_recurso)
        alvo_norm = normalizar_alvo_envelope(tarefa.alvo_recurso)
        if ssh_cfg is None and alvo_norm:
            ssh_cfg = self.ssh_configs_por_alvo.get(alvo_norm)

        sessao_propria: Optional[Any] = None
        sessao_eff: Any = sessao_injetada
        eh_sessao_ssh = ssh_cfg is not None
        estado_sessao: Any

        try:
            if sessao_eff is not None:
                estado_sessao = sessao_eff.estado_atual()
                eh_sessao_ssh = eh_sessao_ssh or (getattr(estado_sessao, "tipo_transporte", "") == "ssh_persistente")
            elif modo_eff == ModoExecucao.DRY_RUN:
                sessao_eff = SessaoPTYLocal(
                    policy_engine=self.policy_engine,
                    alvo=tarefa.alvo_recurso,
                    porta=tarefa.porta,
                )
                estado_sessao = sessao_eff.estado_atual()
            else:
                if ssh_cfg is not None:
                    sessao_propria = SessaoSSHPersistente(
                        ssh_config=ssh_cfg,
                        policy_engine=self.policy_engine,
                    )
                    sessao_propria.abrir(deadline=deadline_t)
                    sessao_eff = sessao_propria
                    estado_sessao = sessao_eff.estado_atual()
                    eh_sessao_ssh = True
                elif alvo_norm in ("127.0.0.1", "localhost", "::1", "local"):
                    sessao_propria = SessaoPTYLocal(
                        policy_engine=self.policy_engine,
                        alvo=tarefa.alvo_recurso,
                        porta=tarefa.porta,
                    )
                    sessao_propria.abrir(deadline=deadline_t)
                    sessao_eff = sessao_propria
                    estado_sessao = sessao_eff.estado_atual()
                else:
                    msg_conn = f"Alvo remoto '{tarefa.alvo_recurso}' sem SessionTransport ou credencial SSH para modo CONTROLLED."
                    return ResultadoTarefaSpore(
                        tarefa_id=tarefa.tarefa_id,
                        onda=tarefa.onda,
                        casta_spore=tarefa.casta_spore.value,
                        ferramenta=ferr,
                        alvo_recurso=tarefa.alvo_recurso,
                        porta=tarefa.porta,
                        status_execucao=STATUS_TAREFA_ERRO_CONEXAO,
                        sucesso=False,
                        permitido_politica=True,
                        returncode=None,
                        duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                        erro_redigido=redigir_evidencia_host_opsec(msg_conn, limite=220, colapsar_linhas=True),
                        depende_de_recebido=tarefa.depende_de,
                    )

            try:
                artefato = sintetizador.sintetizar(sol, estado_sessao, deadline=deadline_t)
            except SinteseValidationError as exc_val:
                self._registrar_feedback_nythral_sintese(
                    linguagem="invalida",
                    eh_multistep=False,
                    usa_codigo_fonte=False,
                    eh_sessao_ssh=eh_sessao_ssh,
                    erro_esquema=True,
                )
                return ResultadoTarefaSpore(
                    tarefa_id=tarefa.tarefa_id,
                    onda=tarefa.onda,
                    casta_spore=tarefa.casta_spore.value,
                    ferramenta=ferr,
                    alvo_recurso=tarefa.alvo_recurso,
                    porta=tarefa.porta,
                    status_execucao=STATUS_TAREFA_FALHA_EXECUCAO,
                    sucesso=False,
                    permitido_politica=True,
                    returncode=None,
                    duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    erro_redigido=redigir_evidencia_host_opsec(str(exc_val), limite=220, colapsar_linhas=True),
                    depende_de_recebido=tarefa.depende_de,
                    memoria_negativa_tarefa=(f"SINTESE_ESQUEMA_INVALIDO@{alvo_norm or tarefa.alvo_recurso}",),
                )
            except ScopeViolation as exc_sc:
                self._registrar_feedback_nythral_sintese(
                    linguagem="escopo",
                    eh_multistep=False,
                    usa_codigo_fonte=False,
                    eh_sessao_ssh=eh_sessao_ssh,
                    negacao_politica=True,
                )
                return ResultadoTarefaSpore(
                    tarefa_id=tarefa.tarefa_id,
                    onda=tarefa.onda,
                    casta_spore=tarefa.casta_spore.value,
                    ferramenta=ferr,
                    alvo_recurso=tarefa.alvo_recurso,
                    porta=tarefa.porta,
                    status_execucao=STATUS_TAREFA_BLOQUEADA_POLITICA,
                    sucesso=False,
                    permitido_politica=False,
                    motivo_politica=str(exc_sc),
                    returncode=None,
                    duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    erro_redigido=redigir_evidencia_host_opsec(str(exc_sc), limite=220, colapsar_linhas=True),
                    depende_de_recebido=tarefa.depende_de,
                )
            except (ErroOperacaoCancelada, ErroDeadlineExpirado, TimeoutError) as exc_dl:
                eh_ab = stop_event.is_set() or isinstance(exc_dl, ErroOperacaoCancelada)
                return ResultadoTarefaSpore(
                    tarefa_id=tarefa.tarefa_id,
                    onda=tarefa.onda,
                    casta_spore=tarefa.casta_spore.value,
                    ferramenta=ferr,
                    alvo_recurso=tarefa.alvo_recurso,
                    porta=tarefa.porta,
                    status_execucao=STATUS_TAREFA_ABORTADA if eh_ab else STATUS_TAREFA_TIMEOUT,
                    sucesso=False,
                    permitido_politica=True,
                    returncode=None,
                    duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    erro_redigido=redigir_evidencia_host_opsec(str(exc_dl), limite=220, colapsar_linhas=True),
                    depende_de_recebido=tarefa.depende_de,
                )
            except (GatewayError, SinteseError) as exc_gw:
                return ResultadoTarefaSpore(
                    tarefa_id=tarefa.tarefa_id,
                    onda=tarefa.onda,
                    casta_spore=tarefa.casta_spore.value,
                    ferramenta=ferr,
                    alvo_recurso=tarefa.alvo_recurso,
                    porta=tarefa.porta,
                    status_execucao=STATUS_TAREFA_FALHA_EXECUCAO,
                    sucesso=False,
                    permitido_politica=True,
                    returncode=None,
                    duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    erro_redigido=redigir_evidencia_host_opsec(str(exc_gw), limite=220, colapsar_linhas=True),
                    depende_de_recebido=tarefa.depende_de,
                )

            try:
                res_sint: ResultadoExecucaoSintese = sintetizador.executar(
                    sol,
                    artefato,
                    sessao_eff,
                    modo=modo_eff,
                    deadline=deadline_t,
                )
            except HitlApprovalDeniedError as exc_hitl:
                self._registrar_feedback_nythral_sintese(
                    linguagem=artefato.linguagem,
                    eh_multistep=bool(artefato.argv_compilacao),
                    usa_codigo_fonte=bool(artefato.codigo_fonte),
                    eh_sessao_ssh=eh_sessao_ssh,
                    negacao_politica=True,
                )
                return ResultadoTarefaSpore(
                    tarefa_id=tarefa.tarefa_id,
                    onda=tarefa.onda,
                    casta_spore=tarefa.casta_spore.value,
                    ferramenta=ferr,
                    alvo_recurso=tarefa.alvo_recurso,
                    porta=tarefa.porta,
                    status_execucao=STATUS_TAREFA_BLOQUEADA_POLITICA,
                    sucesso=False,
                    permitido_politica=False,
                    motivo_politica=str(exc_hitl),
                    returncode=None,
                    duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    erro_redigido=redigir_evidencia_host_opsec(str(exc_hitl), limite=220, colapsar_linhas=True),
                    depende_de_recebido=tarefa.depende_de,
                    memoria_negativa_tarefa=(f"HITL_NEGADO:{artefato.linguagem}@{alvo_norm or tarefa.alvo_recurso}",),
                )
            except (HardDenyPolicyError, ExecutionDenied, ScopeViolation) as exc_deny:
                self._registrar_feedback_nythral_sintese(
                    linguagem=artefato.linguagem,
                    eh_multistep=bool(artefato.argv_compilacao),
                    usa_codigo_fonte=bool(artefato.codigo_fonte),
                    eh_sessao_ssh=eh_sessao_ssh,
                    negacao_politica=True,
                )
                return ResultadoTarefaSpore(
                    tarefa_id=tarefa.tarefa_id,
                    onda=tarefa.onda,
                    casta_spore=tarefa.casta_spore.value,
                    ferramenta=ferr,
                    alvo_recurso=tarefa.alvo_recurso,
                    porta=tarefa.porta,
                    status_execucao=STATUS_TAREFA_BLOQUEADA_POLITICA,
                    sucesso=False,
                    permitido_politica=False,
                    motivo_politica=str(exc_deny),
                    returncode=None,
                    duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    erro_redigido=redigir_evidencia_host_opsec(str(exc_deny), limite=220, colapsar_linhas=True),
                    depende_de_recebido=tarefa.depende_de,
                    memoria_negativa_tarefa=(f"HARD_DENY:{artefato.linguagem}@{alvo_norm or tarefa.alvo_recurso}",),
                )
            except (ErroOperacaoCancelada, ErroDeadlineExpirado, TimeoutError) as exc_dl2:
                eh_ab2 = stop_event.is_set() or isinstance(exc_dl2, ErroOperacaoCancelada)
                return ResultadoTarefaSpore(
                    tarefa_id=tarefa.tarefa_id,
                    onda=tarefa.onda,
                    casta_spore=tarefa.casta_spore.value,
                    ferramenta=ferr,
                    alvo_recurso=tarefa.alvo_recurso,
                    porta=tarefa.porta,
                    status_execucao=STATUS_TAREFA_ABORTADA if eh_ab2 else STATUS_TAREFA_TIMEOUT,
                    sucesso=False,
                    permitido_politica=True,
                    returncode=None,
                    duracao_ms=round((time.monotonic() - t0) * 1000.0, 2),
                    erro_redigido=redigir_evidencia_host_opsec(str(exc_dl2), limite=220, colapsar_linhas=True),
                    depende_de_recebido=tarefa.depende_de,
                )
        finally:
            if sessao_propria is not None:
                try:
                    sessao_propria.fechar()
                except Exception as exc_fech:
                    logger.debug("[OODA-SINTESE] Falha ao fechar sessão própria: %s", exc_fech)

        dur_ms = round((time.monotonic() - t0) * 1000.0, 2)
        if res_sint.modo == ModoExecucao.DRY_RUN:
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=ferr,
                alvo_recurso=tarefa.alvo_recurso,
                porta=tarefa.porta,
                status_execucao=STATUS_TAREFA_CONCLUIDA,
                sucesso=True,
                permitido_politica=True,
                returncode=None,
                duracao_ms=dur_ms,
                provas_confirmadas=(),
                resumo_redigido=redigir_evidencia_host_opsec(
                    f"DRY_RUN sintese_ooda ({artefato.linguagem}): custodiado sha256={res_sint.artefato_fonte_sha256[:12]}",
                    limite=280,
                    colapsar_linhas=True,
                ),
                evidencias_novas=0,
                depende_de_recebido=tarefa.depende_de,
                contexto_propagado_chaves=tuple(sorted(k for k, v in contexto_up.items() if v)),
                ganho_epistemico=False,
            )

        if res_sint.confirmado and len(str(res_sint.evidencia_verificacao_sha256 or "")) == 64:
            self._registrar_feedback_nythral_sintese(
                linguagem=artefato.linguagem,
                eh_multistep=bool(artefato.argv_compilacao),
                usa_codigo_fonte=bool(artefato.codigo_fonte),
                eh_sessao_ssh=eh_sessao_ssh,
                prova_confirmada=True,
            )
            prova_s = ProvaMissaoConsolidada(
                prova_id=f"SINT-{tarefa.tarefa_id}-{res_sint.evidencia_verificacao_sha256[:8]}",
                tarefa_id=tarefa.tarefa_id,
                casta_spore=tarefa.casta_spore.value,
                origem="HOST",
                categoria=f"verificacao_sintetizada_{artefato.linguagem}",
                severidade="ALTA",
                alvo=tarefa.alvo_recurso,
                porta=tarefa.porta,
                endpoint_ou_sonda=f"sintetizador_verificacao:{artefato.linguagem}",
                evidencia_sha256=res_sint.evidencia_verificacao_sha256,
                amostra_redigida=redigir_evidencia_host_opsec(
                    res_sint.saida_resumida, limite=260, colapsar_linhas=True
                ),
                verificada=True,
                coletado_em=_agora_iso(),
            )
            return ResultadoTarefaSpore(
                tarefa_id=tarefa.tarefa_id,
                onda=tarefa.onda,
                casta_spore=tarefa.casta_spore.value,
                ferramenta=ferr,
                alvo_recurso=tarefa.alvo_recurso,
                porta=tarefa.porta,
                status_execucao=STATUS_TAREFA_CONCLUIDA,
                sucesso=True,
                permitido_politica=True,
                returncode=res_sint.returncode,
                duracao_ms=dur_ms,
                provas_confirmadas=(prova_s,),
                resumo_redigido=redigir_evidencia_host_opsec(
                    f"Sintese OODA confirmada ({artefato.linguagem}): sha256={res_sint.evidencia_verificacao_sha256[:12]} | {res_sint.saida_resumida}",
                    limite=300,
                    colapsar_linhas=True,
                ),
                evidencias_novas=1,
                depende_de_recebido=tarefa.depende_de,
                contexto_propagado_chaves=tuple(sorted(k for k, v in contexto_up.items() if v)),
                ganho_epistemico=True,
            )

        self._registrar_feedback_nythral_sintese(
            linguagem=artefato.linguagem,
            eh_multistep=bool(artefato.argv_compilacao),
            usa_codigo_fonte=bool(artefato.codigo_fonte),
            eh_sessao_ssh=eh_sessao_ssh,
            prova_confirmada=False,
        )
        ok_rc = res_sint.returncode == 0
        return ResultadoTarefaSpore(
            tarefa_id=tarefa.tarefa_id,
            onda=tarefa.onda,
            casta_spore=tarefa.casta_spore.value,
            ferramenta=ferr,
            alvo_recurso=tarefa.alvo_recurso,
            porta=tarefa.porta,
            status_execucao=STATUS_TAREFA_CONCLUIDA if ok_rc else STATUS_TAREFA_FALHA_EXECUCAO,
            sucesso=ok_rc,
            permitido_politica=True,
            returncode=res_sint.returncode,
            duracao_ms=dur_ms,
            provas_confirmadas=(),
            resumo_redigido=redigir_evidencia_host_opsec(
                res_sint.saida_resumida or f"Sintese OODA ({artefato.linguagem}) sem confirmacao (rc={res_sint.returncode})",
                limite=280,
                colapsar_linhas=True,
            ),
            erro_redigido=redigir_evidencia_host_opsec(res_sint.erro, limite=220, colapsar_linhas=True),
            evidencias_novas=0,
            depende_de_recebido=tarefa.depende_de,
            contexto_propagado_chaves=tuple(sorted(k for k, v in contexto_up.items() if v)),
            memoria_negativa_tarefa=(f"SINTESE_SEM_PROVA:{artefato.linguagem}@{alvo_norm or tarefa.alvo_recurso}",),
        )

    def _construir_tarefa_colonia(
        self,
        tarefa: TarefaSporePlanejada,
        *,
        postura: str,
        envelope_mandato: EnvelopeMandatoMissao,
        contexto_up: Dict[str, Any],
        harness: TerminalToolHarness,
        stop_event: threading.Event,
        prazo_global: float,
        delay_ciclo_s: float,
        memoria_negativa: Sequence[str],
        paranoia_atual: float,
        caixa_resultados: Dict[str, ResultadoTarefaSpore],
        lock_caixa: threading.Lock,
    ) -> TarefaColonia:
        ferr_pol = tarefa.ferramenta_policy_efetiva()
        casta_chassis = _MAPA_CASTA_CHASSIS.get(tarefa.casta_spore, "batedor")
        dominio = _MAPA_DOMINIO_CASTA.get(tarefa.casta_spore, DominioOperacional.CLI_TERMINAL)
        restante_col = max(0.5, prazo_global - time.monotonic())
        if (
            tarefa.casta_spore == CastaSporeMissao.SPORE_HOST_LPE
            and int(envelope_mandato.max_passos_react_host) > 0
        ):
            to_react_col, _ = self._resolver_orcamento_react_host_s(
                tarefa,
                int(envelope_mandato.max_passos_react_host),
                restante_col,
            )
            timeout_t = max(0.5, min(max(float(tarefa.orcamento.timeout_s), to_react_col), restante_col))
        else:
            timeout_t = max(0.5, min(float(tarefa.orcamento.timeout_s), restante_col))

        # Forja/seleciona Genoma Operacional ativo via Wilson Upper Bound (anti-cold-start evolutivo)
        nicho_tarefa = inferir_nicho_operacional(
            ferramenta=ferr_pol,
            casta=tarefa.casta_spore.value,
            porta=tarefa.porta,
        )
        skills_verif_nicho: List[str] = []
        if self.memoria_coletiva is not None and callable(
            getattr(self.memoria_coletiva, "listar_skills_voyager", None)
        ):
            try:
                skills_verif_nicho = [
                    sk.nome
                    for sk in self.memoria_coletiva.listar_skills_voyager(apenas_verificadas=True, limite=8)
                ]
            except Exception as exc_sk:
                logger.debug("[DESPACHANTE-MISSAO] Listagem de skills Voyager para genoma ignorada: %s", exc_sk)

        anticorpos_ferr = harness.obter_anticorpos_flags_tool(ferr_pol) if hasattr(harness, "obter_anticorpos_flags_tool") else ()
        perfil_m = str((tarefa.parametros or {}).get("perfil_opsec_mothermind") or "NORMAL").upper()
        delay_m = max(float(delay_ciclo_s or 0.0), float((tarefa.parametros or {}).get("delay_mothermind_s") or 0.0))
        genoma_op = self.motor_evolutivo.forjar_ou_selecionar_para_campo(
            dominio_nicho=nicho_tarefa,
            ferramenta_primaria=ferr_pol,
            skills_voyager=skills_verif_nicho,
            perfil_opsec=perfil_m,
            delay_s=delay_m,
            timeout_s=timeout_t,
            anticorpos_flags={ferr_pol: anticorpos_ferr} if anticorpos_ferr else None,
            rotas_refutadas=memoria_negativa,
            aprender_flags_ativo=True,
        )

        def _executor_campo(ctx_spore: Dict[str, Any]) -> Dict[str, Any]:
            dna_spore = str(ctx_spore.get("dna") or "")
            if stop_event.is_set():
                res_ab = ResultadoTarefaSpore(
                    tarefa_id=tarefa.tarefa_id,
                    onda=tarefa.onda,
                    casta_spore=tarefa.casta_spore.value,
                    ferramenta=ferr_pol,
                    alvo_recurso=tarefa.alvo_recurso,
                    porta=tarefa.porta,
                    status_execucao=STATUS_TAREFA_ABORTADA,
                    sucesso=False,
                    permitido_politica=True,
                    returncode=None,
                    resumo_redigido="Tarefa cancelada antes da execução (stop_event ativo).",
                    spore_dna=dna_spore,
                    depende_de_recebido=tarefa.depende_de,
                    genoma_id=genoma_op.genoma_id,
                    genoma_geracao=genoma_op.geracao,
                )
                with lock_caixa:
                    caixa_resultados[tarefa.tarefa_id] = res_ab
                return {"sucesso": False, "concluido": True, "resumo": res_ab.resumo_redigido}

            # Revalidação fail-closed em runtime no Envelope + PolicyEngine ANTES de qualquer rede/subprocesso
            ok_env_rt, mot_env_rt = envelope_mandato.avaliar_conformidade_tarefa(tarefa)
            if not ok_env_rt:
                res_env_blk = ResultadoTarefaSpore(
                    tarefa_id=tarefa.tarefa_id,
                    onda=tarefa.onda,
                    casta_spore=tarefa.casta_spore.value,
                    ferramenta=ferr_pol,
                    alvo_recurso=tarefa.alvo_recurso,
                    porta=tarefa.porta,
                    status_execucao=STATUS_TAREFA_BLOQUEADA_POLITICA,
                    sucesso=False,
                    permitido_politica=False,
                    motivo_politica=mot_env_rt,
                    returncode=None,
                    erro_redigido=redigir_evidencia_host_opsec(
                        f"Bloqueado pelo Envelope de Mandato: {mot_env_rt}", limite=220, colapsar_linhas=True
                    ),
                    spore_dna=dna_spore,
                    depende_de_recebido=tarefa.depende_de,
                    genoma_id=genoma_op.genoma_id,
                    genoma_geracao=genoma_op.geracao,
                )
                with lock_caixa:
                    caixa_resultados[tarefa.tarefa_id] = res_env_blk
                return {"sucesso": False, "concluido": True, "resumo": f"BLOQUEADA_ENVELOPE:{mot_env_rt}"}

            perm_rt, mot_rt = self._revalidar_policy_runtime(tarefa)
            if not perm_rt:
                res_blk = ResultadoTarefaSpore(
                    tarefa_id=tarefa.tarefa_id,
                    onda=tarefa.onda,
                    casta_spore=tarefa.casta_spore.value,
                    ferramenta=ferr_pol,
                    alvo_recurso=tarefa.alvo_recurso,
                    porta=tarefa.porta,
                    status_execucao=STATUS_TAREFA_BLOQUEADA_POLITICA,
                    sucesso=False,
                    permitido_politica=False,
                    motivo_politica=mot_rt,
                    returncode=None,
                    erro_redigido=redigir_evidencia_host_opsec(
                        f"Bloqueado em runtime pelo PolicyEngine: {mot_rt}", limite=220, colapsar_linhas=True
                    ),
                    spore_dna=dna_spore,
                    depende_de_recebido=tarefa.depende_de,
                    genoma_id=genoma_op.genoma_id,
                    genoma_geracao=genoma_op.geracao,
                )
                with lock_caixa:
                    caixa_resultados[tarefa.tarefa_id] = res_blk
                res_term_blk = ResultadoExecucaoTerminal(
                    comando=(ferr_pol, tarefa.alvo_recurso),
                    binario=ferr_pol,
                    returncode=None,
                    stdout="",
                    stderr=f"POLITICA_NEGADA: {mot_rt}",
                    duracao_ms=0.0,
                    timed_out=False,
                    causa=CausaErroTerminal.PERMISSION_DENIED,
                    classe_epigenetica=ClassificacaoCausaEpigenetica.POLICY_BLOCKED,
                    flags_invalidas_detectadas=(),
                    arvore_encerrada_limpa=True,
                    bloqueado_por_politica=True,
                    motivo_politica=mot_rt,
                )
                return {
                    "sucesso": False,
                    "concluido": True,
                    "recompensa": -4.0,
                    "resumo": f"BLOQUEADA_POLITICA:{mot_rt}",
                    "resultado_terminal": res_term_blk,
                }

            # Despacho unificado governado pelo GenomaOperacionalSpore + RegistroExecutoresSpore (zero if/elif de 4 castas)
            res_unif = self.executor_unificado.executar(
                tarefa=tarefa,
                genoma=genoma_op,
                postura=postura,
                envelope_mandato=envelope_mandato,
                contexto_up=contexto_up,
                harness=harness,
                stop_event=stop_event,
                prazo_global=prazo_global,
                delay_ciclo_s=delay_ciclo_s,
                memoria_negativa=memoria_negativa,
                paranoia_atual=paranoia_atual,
                dna_spore=dna_spore,
                evoluir_genoma=True,
            )
            res_exec = res_unif.resultado_tarefa
            gen_final_ref = res_unif.genoma_atualizado or res_unif.genoma_usado
            res_com_dna = replace(
                res_exec,
                spore_dna=dna_spore,
                genoma_id=gen_final_ref.genoma_id,
                genoma_geracao=gen_final_ref.geracao,
                argv_executado=res_unif.argv_efetivo or res_exec.argv_executado,
                anticorpos_aplicados=res_unif.anticorpos_aplicados or res_exec.anticorpos_aplicados,
                flags_banidas_aprendidas=res_unif.flags_banidas_aprendidas or res_exec.flags_banidas_aprendidas,
                reparo_cli_executado=res_unif.reparo_cli_executado or res_exec.reparo_cli_executado,
                pivotou_para=res_unif.pivotou_para or res_exec.pivotou_para,
                skill_voyager_promovida=res_unif.skill_voyager_promovida or res_exec.skill_voyager_promovida,
            )
            with lock_caixa:
                caixa_resultados[tarefa.tarefa_id] = res_com_dna

            causa_term = (
                CausaErroTerminal.SUCESSO
                if res_com_dna.sucesso
                else (
                    CausaErroTerminal.PERMISSION_DENIED
                    if res_com_dna.status_execucao == STATUS_TAREFA_BLOQUEADA_POLITICA
                    else (
                        CausaErroTerminal.TIMEOUT_OR_STALL
                        if res_com_dna.status_execucao in (STATUS_TAREFA_TIMEOUT, STATUS_TAREFA_ABORTADA)
                        else CausaErroTerminal.RUNTIME_ERROR
                    )
                )
            )
            res_term = ResultadoExecucaoTerminal(
                comando=res_com_dna.argv_executado or (ferr_pol, tarefa.alvo_recurso),
                binario=ferr_pol,
                returncode=res_com_dna.returncode,
                stdout=res_com_dna.resumo_redigido,
                stderr=res_com_dna.erro_redigido,
                duracao_ms=res_com_dna.duracao_ms,
                timed_out=(res_com_dna.status_execucao == STATUS_TAREFA_TIMEOUT),
                causa=causa_term,
                classe_epigenetica=(
                    ClassificacaoCausaEpigenetica.POLICY_BLOCKED
                    if not res_com_dna.permitido_politica
                    else ClassificacaoCausaEpigenetica.TRANSIENT_LOCAL
                ),
                flags_invalidas_detectadas=res_com_dna.flags_banidas_aprendidas,
                arvore_encerrada_limpa=True,
                bloqueado_por_politica=(not res_com_dna.permitido_politica),
                motivo_politica=res_com_dna.motivo_politica,
            )
            return {
                "sucesso": res_com_dna.sucesso,
                "concluido": True,
                "recompensa": 10.0 if res_com_dna.sucesso else -3.0,
                "resumo": res_com_dna.resumo_redigido or res_com_dna.status_execucao,
                "resultado_terminal": res_term,
                "payload": {
                    "tarefa_id": tarefa.tarefa_id,
                    "status_execucao": res_com_dna.status_execucao,
                    "provas_confirmadas": len(res_com_dna.provas_confirmadas),
                    "genoma_operacional": gen_final_ref.to_dict(),
                    "genoma_proxima_geracao": (
                        res_unif.genoma_proxima_geracao.to_dict()
                        if res_unif.genoma_proxima_geracao is not None
                        else None
                    ),
                },
            }

        return TarefaColonia(
            tarefa_id=f"{tarefa.tarefa_id}_{hashlib.sha256(tarefa.tarefa_id.encode()).hexdigest()[:6]}",
            ferramenta=ferr_pol or tarefa.casta_spore.value.lower(),
            argv=(ferr_pol, tarefa.alvo_recurso),
            alvo_recurso=tarefa.alvo_recurso,
            porta=tarefa.porta,
            dominio=dominio,
            timeout_s=timeout_t,
            aprender_flags=bool(genoma_op.aprender_flags_ativo),
            casta=casta_chassis,
            postura=postura,
            missao_desc=f"{tarefa.tarefa_id}:{ferr_pol}@{tarefa.alvo_recurso}",
            executor_campo=_executor_campo,
            genoma_operacional=genoma_op.to_dict(),
        )

    def _persistir_resultados_tarefas_db(
        self,
        fsm: MotorMissaoFSM,
        resultados_por_id: Mapping[str, ResultadoTarefaSpore],
        tarefas_dinamicas_ooda: Sequence[TarefaSporePlanejada] = (),
    ) -> None:
        if fsm.estrategia is None or fsm.versao_estrategia <= 0:
            return
        agora = _agora_iso()
        linhas: List[Dict[str, Any]] = []
        vistos_ids: Set[str] = set()
        for t in list(fsm.estrategia.tarefas) + list(tarefas_dinamicas_ooda):
            if t.tarefa_id in vistos_ids:
                continue
            vistos_ids.add(t.tarefa_id)
            r = resultados_por_id.get(t.tarefa_id)
            linhas.append(
                {
                    "tarefa_id": t.tarefa_id,
                    "ordem_topologica": t.ordem_topologica,
                    "onda": t.onda,
                    "casta_spore": t.casta_spore.value,
                    "ferramenta_ou_modo": t.ferramenta_ou_modo,
                    "alvo_recurso": t.alvo_recurso,
                    "porta": t.porta,
                    "habilitada": t.habilitada,
                    "depende_de": list(t.depende_de),
                    "parametros": t.parametros,
                    "orcamento": t.orcamento.to_dict(),
                    "preflight_status": t.preflight.status,
                    "preflight_motivo": t.preflight.motivo_policy,
                    "preflight_regra": t.preflight.regra_aplicada,
                    "status_execucao": r.status_execucao if r is not None else ("PLANEJADA" if t.habilitada else STATUS_TAREFA_DESABILITADA),
                    "resultado": r.to_dict() if r is not None else {},
                    "atualizado_em": agora,
                }
            )
        fsm.db_gateway.salvar_tarefas_spores_missao(fsm.missao_id, fsm.versao_estrategia, linhas)

    @staticmethod
    def _assinatura_acao_ooda(
        casta: CastaSporeMissao,
        alvo: str,
        porta: Optional[int],
        ferramenta: str,
        parametros: Mapping[str, Any],
    ) -> str:
        chave_al = QuadroEvidenciasMissao._chave_alvo(alvo, porta)
        nucleo = {
            "casta": casta.value,
            "alvo": chave_al,
            "ferr": str(ferramenta or "").strip().lower(),
            "params": dict(parametros or {}),
        }
        return hashlib.sha256(
            json.dumps(nucleo, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()[:20]

    @staticmethod
    def _formatar_alvo_porta(alvo: str, porta: Optional[int]) -> str:
        return f"{alvo}:{porta}" if porta is not None else alvo

    def despachar(
        self,
        fsm: MotorMissaoFSM,
        *,
        stop_event: Optional[threading.Event] = None,
        deadline: Optional[DeadlineContext] = None,
        callback_evento: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> ResultadoDespachoMissao:
        """
        Executa o ciclo fechado OODA sobre a estratégia aprovada através de
        `OrquestradorColoniaViva` + `SporeChassis`. Bloqueia fail-closed se a missão
        não estiver em `DESPACHO_SPORES` ou se o SHA-256 divergir de `estrategia_sha256_aprovado`.
        """
        # 1. Portão criptográfico e de estado obrigatório (zero execução se falhar!)
        fsm.validar_pronto_para_despacho()
        assert fsm.estrategia is not None
        self._missao_id_atual = fsm.missao_id

        t0_global = time.monotonic()
        estrategia = fsm.estrategia
        envelope = estrategia.obter_envelope_mandato()
        sha_aprovado = fsm.estrategia_sha256_aprovado
        stop_ev = (
            stop_event
            if stop_event is not None
            else (
                deadline.cancel_event
                if (deadline is not None and deadline.cancel_event is not None)
                else threading.Event()
            )
        )
        prazo_estrategia = t0_global + float(estrategia.orcamento_global.timeout_total_s)
        if deadline is not None:
            # DeadlineContext propagado pelo chamador (ex.: override explícito --timeout do operador) é soberano
            prazo_global = float(deadline.expires_at)
            deadline_missao = DeadlineContext.de_prazo_monotonic(
                prazo_global,
                cancel_event=stop_ev,
                origem=deadline.origem or f"missao:{fsm.missao_id}",
            )
            orcamento_global_efetivo_s = round(max(0.0, prazo_global - t0_global), 2)
        else:
            prazo_global = prazo_estrategia
            deadline_missao = DeadlineContext.de_prazo_monotonic(
                prazo_global,
                cancel_event=stop_ev,
                origem=f"missao:{fsm.missao_id}",
            )
            orcamento_global_efetivo_s = round(float(estrategia.orcamento_global.timeout_total_s), 2)
        max_spores_est = max(1, int(estrategia.orcamento_global.max_spores))
        max_ciclos_ooda = max(1, int(envelope.max_ciclos_ooda))
        obj_padrao_id = estrategia.objetivos[0].objetivo_id if estrategia.objetivos else "OBJ1"

        quadro = QuadroEvidenciasMissao(fsm.missao_id)
        resultados_por_id: Dict[str, ResultadoTarefaSpore] = {}
        tarefas_ativas: Dict[str, TarefaSporePlanejada] = {}
        tarefas_dinamicas_ooda: List[TarefaSporePlanejada] = []
        grafo: Dict[str, NoHipoteseMissao] = {}
        trace_ooda: List[OODATraceEntry] = []
        hipoteses_escaladas: List[HipotesePendenteEscalacao] = []
        promocoes_auditadas: List[Dict[str, Any]] = []
        sinais_murphy_ciclos: List[Dict[str, Any]] = []
        assinaturas_executadas: Set[str] = set()
        taticas_executadas: List[str] = []

        # Semeia o Grafo Vivo de Hipóteses a partir do plano aprovado
        for t in estrategia.tarefas:
            tarefas_ativas[t.tarefa_id] = t
            hid = f"H-{t.tarefa_id}"
            grafo[t.tarefa_id] = NoHipoteseMissao(
                hipotese_id=hid,
                tarefa_id=t.tarefa_id,
                objetivo_id=t.objetivo_id,
                hipotese=t.hipotese,
                casta_spore=t.casta_spore.value,
                ferramenta_ou_modo=t.ferramenta_policy_efetiva(),
                alvo_recurso=t.alvo_recurso,
                porta=t.porta,
                estado=EstadoHipoteseOODA.PENDENTE,
                depende_de=t.depende_de,
                origem="PLANO_APROVADO",
                ciclo_criacao=0,
            )

        # Checagem pré-despacho contra o Envelope (fail-closed antes de abrir Colônia/rede!)
        for t in estrategia.tarefas:
            if not t.habilitada:
                continue
            ok_env, mot_env = envelope.avaliar_conformidade_tarefa(t)
            if not ok_env:
                no_e = grafo[t.tarefa_id]
                no_e.escalacao_pendente = True
                no_e.marcacao = "ESCALACAO_PENDENTE"
                no_e.motivo_estado = mot_env
                hipoteses_escaladas.append(
                    HipotesePendenteEscalacao(
                        hipotese_id=no_e.hipotese_id,
                        ciclo_origem=0,
                        hipotese=t.hipotese,
                        casta_spore=t.casta_spore.value,
                        alvo_recurso=t.alvo_recurso,
                        porta=t.porta,
                        ferramenta_ou_modo=t.ferramenta_policy_efetiva(),
                        parametros=dict(t.parametros),
                        nivel_privilegio_requerido=inferir_nivel_privilegio_tarefa(t.casta_spore, t.parametros).value,
                        motivo_fora_envelope=mot_env,
                        registrado_em=_agora_iso(),
                    )
                )
                trace_ooda.append(
                    OODATraceEntry(
                        ciclo=0,
                        timestamp=_agora_iso(),
                        hipotese_id=no_e.hipotese_id,
                        hipotese=t.hipotese,
                        acao="ESCALAR_ENVELOPE",
                        casta_ferramenta=f"{t.casta_spore.value}:{t.ferramenta_policy_efetiva()}",
                        alvo_porta=self._formatar_alvo_porta(t.alvo_recurso, t.porta),
                        evidencia_resumo="Verificacao previa de Envelope",
                        evidencia_sha256="",
                        triade_ml={},
                        decisao_seguinte="ESCALAR_OPERADOR",
                        motivo_decisao=mot_env,
                        dentro_envelope=False,
                    )
                )

        if hipoteses_escaladas:
            grafo_dicts = [n.to_dict() for n in grafo.values()]
            trace_dicts = [tr.to_dict() for tr in trace_ooda]
            fsm.escalar_para_revisao_operador(
                hipoteses_escaladas,
                motivo=hipoteses_escaladas[0].motivo_fora_envelope,
                grafo_hipoteses=grafo_dicts,
                trace_ooda=trace_dicts,
            )
            return ResultadoDespachoMissao(
                missao_id=fsm.missao_id,
                versao_estrategia=fsm.versao_estrategia,
                estrategia_sha256_aprovado=sha_aprovado,
                abortada=False,
                motivo_aborto="",
                ondas_executadas=0,
                resultados_tarefas=(),
                provas_confirmadas=(),
                bloqueios_politica=(),
                falhas_conexao=(),
                duracao_total_ms=round((time.monotonic() - t0_global) * 1000.0, 2),
                snapshot_quadro=quadro.snapshot(),
                ciclos_ooda_executados=0,
                motivo_parada_ooda=MOTIVO_PARADA_ESCALACAO_ENVELOPE,
                escalada_operador=True,
                hipoteses_pendentes_escalacao=tuple(h.to_dict() for h in hipoteses_escaladas),
                grafo_hipoteses=tuple(grafo_dicts),
                trace_ooda=tuple(trace_ooda),
                promocoes_nythral_auditadas=(),
                sinais_murphy_ciclos=(),
            )

        colonia_gerenciada = False
        colonia = self._colonia_externa
        harness_eff = self._harness_externo
        if colonia is None:
            if self.mother_mind is not None:
                ctx_col: Any = self.mother_mind
                if getattr(ctx_col, "policy_engine", None) is None:
                    ctx_col.policy_engine = self.policy_engine
                if harness_eff is None:
                    harness_eff = getattr(ctx_col, "terminal_harness", None) or TerminalToolHarness(
                        db_gateway=fsm.db_gateway,
                        policy_engine=self.policy_engine,
                    )
                    ctx_col.terminal_harness = harness_eff
                self.ultimo_contexto_colonia_tipo = type(ctx_col).__name__
            else:
                ctx_col = _ContextoColoniaGerenciada(
                    db_gateway=fsm.db_gateway,
                    policy_engine=self.policy_engine,
                    terminal_harness=harness_eff,
                )
                harness_eff = ctx_col.terminal_harness
                self.ultimo_contexto_colonia_tipo = type(ctx_col).__name__
            colonia = OrquestradorColoniaViva(ctx_col, harness=harness_eff)
            colonia.iniciar()
            colonia_gerenciada = True
        else:
            self.ultimo_contexto_colonia_tipo = "colonia_externa"
            if harness_eff is None:
                harness_eff = getattr(colonia, "_harness", None) or TerminalToolHarness(
                    db_gateway=fsm.db_gateway,
                    policy_engine=self.policy_engine,
                )

        abortada = False
        motivo_aborto = ""
        escalada_operador = False
        ondas_executadas = 0
        ciclos_executados = 0
        ciclos_sem_ganho_consecutivos = 0
        motivo_parada_ooda = ""
        seq_dinamica = 0
        ondas_plan_distintas = sorted({int(t.onda) for t in estrategia.tarefas})
        teto_ciclos_eff = max(max_ciclos_ooda, len(ondas_plan_distintas))

        def _marcar_pendentes_interrompidas(status_fim: str, msg_fim: str) -> None:
            for tid_p, no_p in grafo.items():
                if tid_p in resultados_por_id or no_p.escalacao_pendente:
                    continue
                t_p = tarefas_ativas.get(tid_p)
                if t_p is None:
                    continue
                r_int = ResultadoTarefaSpore(
                    tarefa_id=t_p.tarefa_id,
                    onda=t_p.onda,
                    casta_spore=t_p.casta_spore.value,
                    ferramenta=t_p.ferramenta_policy_efetiva(),
                    alvo_recurso=t_p.alvo_recurso,
                    porta=t_p.porta,
                    status_execucao=status_fim,
                    sucesso=False,
                    permitido_politica=True,
                    returncode=None,
                    resumo_redigido=msg_fim if status_fim == STATUS_TAREFA_ABORTADA else "",
                    erro_redigido=msg_fim if status_fim != STATUS_TAREFA_ABORTADA else "",
                    depende_de_recebido=t_p.depende_de,
                )
                resultados_por_id[tid_p] = r_int
                no_p.estado = EstadoHipoteseOODA.REFUTADA
                no_p.motivo_estado = status_fim

        try:
            for ciclo_ooda in range(1, teto_ciclos_eff + 1):
                # 1) Verificação de aborto cooperativo e orçamento temporal global
                if stop_ev.is_set() or deadline_missao.cancelado():
                    abortada = True
                    motivo_aborto = "Aborto cooperativo solicitado pelo operador antes da onda."
                    motivo_parada_ooda = MOTIVO_PARADA_ABORTO
                    _marcar_pendentes_interrompidas(STATUS_TAREFA_ABORTADA, motivo_aborto)
                    break

                if deadline_missao.expirado() or time.monotonic() >= prazo_global:
                    abortada = True
                    motivo_aborto = (
                        f"Orçamento global timeout_total_s={orcamento_global_efetivo_s}s "
                        f"(estrategia={estrategia.orcamento_global.timeout_total_s}s) excedido."
                    )
                    motivo_parada_ooda = MOTIVO_PARADA_TIMEOUT
                    _marcar_pendentes_interrompidas(STATUS_TAREFA_TIMEOUT, motivo_aborto)
                    break

                # 2) Liquida tarefas desabilitadas ou com dependências falhas no Grafo Vivo
                for tid_c, t_c in list(tarefas_ativas.items()):
                    if tid_c in resultados_por_id:
                        continue
                    no_c = grafo[tid_c]
                    if no_c.estado != EstadoHipoteseOODA.PENDENTE or no_c.escalacao_pendente:
                        continue
                    if not t_c.habilitada:
                        r_des = ResultadoTarefaSpore(
                            tarefa_id=t_c.tarefa_id,
                            onda=t_c.onda,
                            casta_spore=t_c.casta_spore.value,
                            ferramenta=t_c.ferramenta_policy_efetiva(),
                            alvo_recurso=t_c.alvo_recurso,
                            porta=t_c.porta,
                            status_execucao=STATUS_TAREFA_DESABILITADA,
                            sucesso=False,
                            permitido_politica=False,
                            motivo_politica="TAREFA_DESABILITADA_OPERADOR",
                            returncode=None,
                            depende_de_recebido=t_c.depende_de,
                        )
                        resultados_por_id[tid_c] = r_des
                        quadro.registrar_resultado_tarefa(r_des)
                        no_c.estado = EstadoHipoteseOODA.REFUTADA
                        no_c.motivo_estado = "TAREFA_DESABILITADA_OPERADOR"
                        continue

                    deps_resolvidas = [d for d in t_c.depende_de if d in resultados_por_id]
                    if len(deps_resolvidas) == len(t_c.depende_de) and t_c.depende_de:
                        deps_falhas = [
                            f"{d}:{resultados_por_id[d].status_execucao}"
                            for d in t_c.depende_de
                            if resultados_por_id[d].status_execucao != STATUS_TAREFA_CONCLUIDA
                        ]
                        if deps_falhas:
                            r_dep = ResultadoTarefaSpore(
                                tarefa_id=t_c.tarefa_id,
                                onda=t_c.onda,
                                casta_spore=t_c.casta_spore.value,
                                ferramenta=t_c.ferramenta_policy_efetiva(),
                                alvo_recurso=t_c.alvo_recurso,
                                porta=t_c.porta,
                                status_execucao=STATUS_TAREFA_DEPENDENCIA_NAO_ATENDIDA,
                                sucesso=False,
                                permitido_politica=True,
                                returncode=None,
                                erro_redigido=f"Pré-requisitos não concluídos: {', '.join(deps_falhas)}",
                                depende_de_recebido=t_c.depende_de,
                            )
                            resultados_por_id[tid_c] = r_dep
                            quadro.registrar_resultado_tarefa(r_dep)
                            no_c.estado = EstadoHipoteseOODA.REFUTADA
                            no_c.motivo_estado = "DEPENDENCIA_NAO_ATENDIDA"

                # 3) Coleta hipóteses PENDENTE prontas (todas as dependências concluídas)
                prontas_pares: List[Tuple[TarefaSporePlanejada, NoHipoteseMissao]] = []
                for tid_c, t_c in tarefas_ativas.items():
                    if tid_c in resultados_por_id:
                        continue
                    no_c = grafo[tid_c]
                    if no_c.estado != EstadoHipoteseOODA.PENDENTE or no_c.escalacao_pendente:
                        continue
                    if all(
                        d in resultados_por_id and resultados_por_id[d].status_execucao == STATUS_TAREFA_CONCLUIDA
                        for d in t_c.depende_de
                    ):
                        prontas_pares.append((t_c, no_c))

                # Preserva agrupamento topológico estrito de ondas para o plano inicial aprovado
                onda_exec_atual: Optional[int] = None
                if prontas_pares:
                    ondas_prontas = sorted({int(t.onda) for t, _ in prontas_pares})
                    onda_exec_atual = ondas_prontas[0]
                    prontas_pares = [(t, n) for t, n in prontas_pares if int(t.onda) == onda_exec_atual]

                # 4) Fase Orient->Decide adaptativa via MotherMind+Conselho (Strangler Fig — Sprint 0) ou Planejador legado
                if not prontas_pares:
                    if quadro.listar_bloqueios() and not any(
                        r.status_execucao == STATUS_TAREFA_CONCLUIDA for r in resultados_por_id.values()
                    ):
                        motivo_parada_ooda = MOTIVO_PARADA_GRAFO_ESGOTADO
                        break
                    usar_mothermind_ooda = (
                        self.habilitar_ooda_llm
                        and self.motor_ooda == "mothermind"
                        and self.mother_mind is not None
                        and callable(getattr(self.mother_mind, "deliberar_ciclo_ooda", None))
                    )
                    usar_legado_ooda = (
                        self.habilitar_ooda_llm
                        and (not usar_mothermind_ooda)
                        and self.planejador_ooda is not None
                        and (self.motor_ooda == "legado_planejador" or self.mother_mind is None)
                    )
                    if (not usar_mothermind_ooda and not usar_legado_ooda) or ciclo_ooda > max_ciclos_ooda:
                        motivo_parada_ooda = (
                            MOTIVO_PARADA_OBJETIVO_PROVADO
                            if quadro.listar_provas()
                            else MOTIVO_PARADA_GRAFO_ESGOTADO
                        )
                        break

                    if ciclos_sem_ganho_consecutivos >= LIMIAR_CICLOS_SATURACAO_EPISTEMICA:
                        motivo_parada_ooda = MOTIVO_PARADA_SATURACAO_EPISTEMICA
                        break

                    # Briefing compacto da Tríade ML para o ciclo OODA
                    sinais_op_pre = quadro.obter_sinais_opsec()
                    murphy_brief = self._avaliar_murphy_ciclo(
                        alvo_ref=estrategia.tarefas[0].alvo_recurso if estrategia.tarefas else "127.0.0.1",
                        ferramenta_ref="validador_ofensivo",
                        postura=estrategia.postura,
                        max_spores_base=max_spores_est,
                        sinais_opsec=sinais_op_pre,
                    )
                    motor_rotulo_ooda = "mothermind_conselho" if usar_mothermind_ooda else "planejador_ooda"
                    briefing_triade = {
                        "ciclo": ciclo_ooda,
                        "motor_cognitivo": motor_rotulo_ooda,
                        "ciclos_sem_ganho_consecutivos": ciclos_sem_ganho_consecutivos,
                        "murphy_perfil": murphy_brief["perfil_murphy"],
                        "murphy_delay_s": murphy_brief["delay_ciclo_s"],
                        "murphy_max_spores": murphy_brief["max_spores_efetivo"],
                        "taticas_executadas": list(taticas_executadas[-8:]),
                        "total_provas_confirmadas": len(quadro.listar_provas()),
                    }
                    to_ciclo_ooda = self._resolver_timeout_llm_ooda_s(deadline_missao.restante_s())
                    sub_dl_ooda = deadline_missao.sub_deadline(
                        max_timeout_s=to_ciclo_ooda,
                        origem=f"ooda_c{ciclo_ooda}:{motor_rotulo_ooda}",
                    )
                    try:
                        if usar_mothermind_ooda:
                            # Sem fallback silencioso para legado em erro LLM (fail-fast explícito!)
                            assert self.mother_mind is not None
                            dec_ooda = self.mother_mind.deliberar_ciclo_ooda(
                                ciclo_atual=ciclo_ooda,
                                envelope_mandato=envelope,
                                objetivos=estrategia.objetivos,
                                grafo_hipoteses=[n.to_dict() for n in grafo.values()],
                                evidencias_observadas=quadro.snapshot(),
                                memoria_negativa=quadro.obter_memoria_negativa(12),
                                briefing_triade=briefing_triade,
                                sinais_opsec_campo=sinais_op_pre,
                                postura=estrategia.postura,
                                max_propostas=min(3, max_spores_est),
                                timeout_s=to_ciclo_ooda,
                                deadline=sub_dl_ooda,
                                permitir_estudo_crag=True,
                                destilar_estudo_llm=False,
                                habilitar_sintetizador_verificacao=bool(
                                    self.habilitar_execucao_sintese_controlada
                                    and self.politica_sintese_execucao is not None
                                ),
                            )
                        else:
                            import inspect as _inspect_ooda

                            assert self.planejador_ooda is not None
                            ctx_mothermind_ooda: Optional[Dict[str, Any]] = None
                            if self.mother_mind is not None and callable(
                                getattr(self.mother_mind, "enriquecer_contexto_ooda", None)
                            ):
                                try:
                                    obj_resumo_mm = "; ".join(o.descricao for o in estrategia.objetivos[:3])
                                    ctx_mothermind_ooda = self.mother_mind.enriquecer_contexto_ooda(
                                        objetivo=obj_resumo_mm or fsm.missao_id,
                                        evidencias_observadas=quadro.snapshot(),
                                    )
                                except Exception as exc_mm:
                                    logger.debug("[DESPACHANTE-MISSAO] Enriquecimento MotherMind OODA ignorado: %s", exc_mm)
                            kwargs_ooda: Dict[str, Any] = {
                                "ciclo_atual": ciclo_ooda,
                                "envelope_mandato": envelope,
                                "objetivos": estrategia.objetivos,
                                "grafo_hipoteses": [n.to_dict() for n in grafo.values()],
                                "evidencias_observadas": quadro.snapshot(),
                                "memoria_negativa": quadro.obter_memoria_negativa(12),
                                "briefing_triade": briefing_triade,
                                "max_propostas": min(3, max_spores_est),
                                "timeout_s": to_ciclo_ooda,
                            }
                            sig_ooda = _inspect_ooda.signature(self.planejador_ooda.propor_acoes_ciclo_ooda)
                            tem_varkw = any(
                                p.kind == _inspect_ooda.Parameter.VAR_KEYWORD
                                for p in sig_ooda.parameters.values()
                            )
                            if "deadline" in sig_ooda.parameters or tem_varkw:
                                kwargs_ooda["deadline"] = sub_dl_ooda
                            if ctx_mothermind_ooda is not None and (
                                "contexto_mothermind" in sig_ooda.parameters or tem_varkw
                            ):
                                kwargs_ooda["contexto_mothermind"] = ctx_mothermind_ooda
                            dec_ooda = self.planejador_ooda.propor_acoes_ciclo_ooda(**kwargs_ooda)
                    except (ErroLLMPlanejadorIndisponivel, ErroConselhoLLMIndisponivel, ErroValidacaoEstrategia) as exc_ooda:
                        trace_ooda.append(
                            OODATraceEntry(
                                ciclo=ciclo_ooda,
                                timestamp=_agora_iso(),
                                hipotese_id=f"H-OODA-C{ciclo_ooda}",
                                hipotese="Expansao adaptativa OODA via LLM",
                                acao="LLM_OODA_INDISPONIVEL",
                                casta_ferramenta=motor_rotulo_ooda,
                                alvo_porta="-",
                                evidencia_resumo=str(exc_ooda),
                                evidencia_sha256="",
                                triade_ml=briefing_triade,
                                decisao_seguinte="CONCLUIR",
                                motivo_decisao=f"fail_fast_llm:{type(exc_ooda).__name__}",
                                dentro_envelope=True,
                            )
                        )
                        motivo_parada_ooda = (
                            MOTIVO_PARADA_OBJETIVO_PROVADO
                            if quadro.listar_provas()
                            else MOTIVO_PARADA_GRAFO_ESGOTADO
                        )
                        break

                    briefing_triade["motor_cognitivo"] = str(
                        getattr(dec_ooda, "motor_cognitivo", "") or motor_rotulo_ooda
                    )
                    if getattr(dec_ooda, "modo_conselho", ""):
                        briefing_triade["modo_conselho"] = str(dec_ooda.modo_conselho)
                    if getattr(dec_ooda, "estudo_crag_executado", False):
                        briefing_triade["estudo_crag_executado"] = True
                    dec_mm_d = getattr(dec_ooda, "decisao_mothermind", None)
                    av_crag_d = dec_mm_d.get("avaliacao_crag") if isinstance(dec_mm_d, Mapping) else None
                    if isinstance(av_crag_d, Mapping):
                        if av_crag_d.get("estado"):
                            briefing_triade["crag_estado"] = str(av_crag_d.get("estado"))
                        if isinstance(av_crag_d.get("confianca"), (int, float)):
                            briefing_triade["crag_confianca"] = round(float(av_crag_d["confianca"]), 4)
                    tel_ttc_d = dec_mm_d.get("telemetria_ttc") if isinstance(dec_mm_d, Mapping) else None
                    if isinstance(tel_ttc_d, Mapping):
                        briefing_triade["ttc"] = {
                            "modo": tel_ttc_d.get("modo_ttc"),
                            "faixa_estimada": tel_ttc_d.get("faixa_estimada"),
                            "faixa_efetiva": tel_ttc_d.get("faixa_efetiva"),
                            "dificuldade_score": tel_ttc_d.get("dificuldade_score"),
                            "chamadas_llm_total": tel_ttc_d.get("chamadas_llm_total"),
                            "revisoes": tel_ttc_d.get("revisoes_executadas"),
                            "rebaixamento_cpu": tel_ttc_d.get("rebaixamento_orcamento_cpu"),
                            "score_verificador_final": tel_ttc_d.get("score_verificador_final"),
                        }
                    veto_sat_d = dec_mm_d.get("veto_saturacao_precoce") if isinstance(dec_mm_d, Mapping) else None
                    if isinstance(veto_sat_d, Mapping):
                        briefing_triade["veto_saturacao_precoce"] = dict(veto_sat_d)

                    if dec_ooda.decisao_ciclo == "ENCERRAR_SATURADO":
                        for n_st in grafo.values():
                            if n_st.estado == EstadoHipoteseOODA.PENDENTE and not n_st.escalacao_pendente:
                                n_st.estado = EstadoHipoteseOODA.SATURADA
                                n_st.motivo_estado = "ENCERRAR_SATURADO_OODA"
                        trace_ooda.append(
                            OODATraceEntry(
                                ciclo=ciclo_ooda,
                                timestamp=_agora_iso(),
                                hipotese_id=f"H-OODA-C{ciclo_ooda}",
                                hipotese="Encerramento epistêmico proposto pelo ciclo OODA",
                                acao="PARAR_SATURACAO",
                                casta_ferramenta=briefing_triade["motor_cognitivo"],
                                alvo_porta="-",
                                evidencia_resumo=dec_ooda.racional or "Sem novos vetores dentro do Envelope",
                                evidencia_sha256="",
                                triade_ml=briefing_triade,
                                decisao_seguinte="ENCERRAR_SATURADO",
                                motivo_decisao="decisao_ciclo_encerrar_saturado",
                                dentro_envelope=True,
                            )
                        )
                        motivo_parada_ooda = MOTIVO_PARADA_SATURACAO_EPISTEMICA
                        break

                    # Avalia cada proposta do LLM contra o Envelope + Verificador Pós-Reflexion (Fail-Closed!)
                    propostas_dentro_envelope: List[PropostaAcaoOODA] = []
                    novas_escalacoes_ciclo: List[HipotesePendenteEscalacao] = []
                    triade_ooda_trace = dict(briefing_triade)
                    if getattr(dec_ooda, "retry_reflexion_usado", False):
                        triade_ooda_trace["reflexion_retry"] = True
                        triade_ooda_trace["reflexion_motivos"] = list(
                            getattr(dec_ooda, "motivos_retry_reflexion", ())[:4]
                        )

                    for idx_p, prop in enumerate(dec_ooda.propostas, start=1):
                        diag_p = avaliar_coerencia_proposta_ooda(prop, envelope)
                        if diag_p.dentro_envelope:
                            propostas_dentro_envelope.append(prop)
                            continue

                        mot_prop = diag_p.motivo_envelope
                        just_efetiva = (
                            str(getattr(prop, "justificativa_escalacao", "") or "").strip()
                            or str(dec_ooda.racional or "").strip()
                        )
                        if diag_p.casta_incompativel or not just_efetiva:
                            mot_aluc = ";".join(diag_p.erros[:3]) or mot_prop
                            trace_ooda.append(
                                OODATraceEntry(
                                    ciclo=ciclo_ooda,
                                    timestamp=_agora_iso(),
                                    hipotese_id=f"H-ALUC-C{ciclo_ooda}-P{idx_p}",
                                    hipotese=prop.hipotese,
                                    acao="DESCARTAR_ALUCINACAO_OODA",
                                    casta_ferramenta=f"{prop.casta_spore.value}:{prop.ferramenta_ou_modo}",
                                    alvo_porta=self._formatar_alvo_porta(prop.alvo_recurso, prop.porta),
                                    evidencia_resumo=just_efetiva
                                    or "Proposta fora do Envelope sem justificativa factual ou com casta incompatível",
                                    evidencia_sha256="",
                                    triade_ml=triade_ooda_trace,
                                    decisao_seguinte="PIVOTAR",
                                    motivo_decisao=mot_aluc,
                                    dentro_envelope=False,
                                )
                            )
                            continue

                        hid_esc = f"H-ESC-C{ciclo_ooda}-P{idx_p}"
                        no_esc = NoHipoteseMissao(
                            hipotese_id=hid_esc,
                            tarefa_id=hid_esc,
                            objetivo_id=obj_padrao_id,
                            hipotese=prop.hipotese,
                            casta_spore=prop.casta_spore.value,
                            ferramenta_ou_modo=prop.ferramenta_ou_modo,
                            alvo_recurso=prop.alvo_recurso,
                            porta=prop.porta,
                            estado=EstadoHipoteseOODA.PENDENTE,
                            origem="OODA_LLM",
                            ciclo_criacao=ciclo_ooda,
                            motivo_estado=mot_prop,
                            escalacao_pendente=True,
                            marcacao="ESCALACAO_PENDENTE",
                        )
                        grafo[hid_esc] = no_esc
                        novas_escalacoes_ciclo.append(
                            HipotesePendenteEscalacao(
                                hipotese_id=hid_esc,
                                ciclo_origem=ciclo_ooda,
                                hipotese=prop.hipotese,
                                casta_spore=prop.casta_spore.value,
                                alvo_recurso=prop.alvo_recurso,
                                porta=prop.porta,
                                ferramenta_ou_modo=prop.ferramenta_ou_modo,
                                parametros=dict(prop.parametros),
                                nivel_privilegio_requerido=prop.nivel_privilegio_requerido.value,
                                motivo_fora_envelope=mot_prop,
                                registrado_em=_agora_iso(),
                            )
                        )
                        trace_ooda.append(
                            OODATraceEntry(
                                ciclo=ciclo_ooda,
                                timestamp=_agora_iso(),
                                hipotese_id=hid_esc,
                                hipotese=prop.hipotese,
                                acao="ESCALAR_ENVELOPE",
                                casta_ferramenta=f"{prop.casta_spore.value}:{prop.ferramenta_ou_modo}",
                                alvo_porta=self._formatar_alvo_porta(prop.alvo_recurso, prop.porta),
                                evidencia_resumo=just_efetiva,
                                evidencia_sha256="",
                                triade_ml=triade_ooda_trace,
                                decisao_seguinte="ESCALAR_OPERADOR",
                                motivo_decisao=mot_prop,
                                dentro_envelope=False,
                            )
                        )

                    if novas_escalacoes_ciclo:
                        hipoteses_escaladas.extend(novas_escalacoes_ciclo)
                        escalada_operador = True
                        motivo_parada_ooda = MOTIVO_PARADA_ESCALACAO_ENVELOPE
                        self._persistir_resultados_tarefas_db(fsm, resultados_por_id, tarefas_dinamicas_ooda)
                        fsm.escalar_para_revisao_operador(
                            novas_escalacoes_ciclo,
                            motivo=novas_escalacoes_ciclo[0].motivo_fora_envelope,
                            grafo_hipoteses=[n.to_dict() for n in grafo.values()],
                            trace_ooda=[tr.to_dict() for tr in trace_ooda],
                        )
                        self._emitir_evento(
                            callback_evento,
                            {
                                "tipo": "escalacao_envelope",
                                "missao_id": fsm.missao_id,
                                "ciclo": ciclo_ooda,
                                "hipoteses": [h.to_dict() for h in novas_escalacoes_ciclo],
                            },
                        )
                        break

                    # Converte apenas propostas validadas dentro do Envelope em tarefas OODA
                    mem_neg_atual = set(quadro.obter_memoria_negativa(24))
                    for prop in propostas_dentro_envelope:
                        sig_p = self._assinatura_acao_ooda(
                            prop.casta_spore,
                            prop.alvo_recurso,
                            prop.porta,
                            prop.ferramenta_ou_modo,
                            prop.parametros,
                        )
                        chave_al_p = QuadroEvidenciasMissao._chave_alvo(prop.alvo_recurso, prop.porta)
                        rotas_p = [str(r) for r in (prop.parametros.get("rotas_extras") or ()) if isinstance(r, str)]
                        bloqueada_mem_neg = any(
                            f"GET {rp}:404" in mem_neg_atual or f"POST {rp}:403" in mem_neg_atual
                            for rp in rotas_p
                        )
                        if sig_p in assinaturas_executadas or bloqueada_mem_neg:
                            mot_desc = "acao_ja_executada_sem_novidade" if sig_p in assinaturas_executadas else "filtrada_memoria_negativa_nythral"
                            trace_ooda.append(
                                OODATraceEntry(
                                    ciclo=ciclo_ooda,
                                    timestamp=_agora_iso(),
                                    hipotese_id=f"H-DESC-C{ciclo_ooda}",
                                    hipotese=prop.hipotese,
                                    acao="DESCARTAR_MEMORIA_NEGATIVA",
                                    casta_ferramenta=f"{prop.casta_spore.value}:{prop.ferramenta_ou_modo}",
                                    alvo_porta=self._formatar_alvo_porta(prop.alvo_recurso, prop.porta),
                                    evidencia_resumo=f"{chave_al_p} ja explorado",
                                    evidencia_sha256="",
                                    triade_ml=briefing_triade,
                                    decisao_seguinte="PIVOTAR",
                                    motivo_decisao=mot_desc,
                                    dentro_envelope=True,
                                )
                            )
                            continue

                        seq_dinamica += 1
                        tid_din = f"OD{ciclo_ooda:02d}{seq_dinamica:02d}"
                        t_din = TarefaSporePlanejada(
                            tarefa_id=tid_din,
                            objetivo_id=obj_padrao_id,
                            casta_spore=prop.casta_spore,
                            hipotese=prop.hipotese,
                            alvo_recurso=prop.alvo_recurso,
                            porta=prop.porta,
                            ferramenta_ou_modo=prop.ferramenta_ou_modo,
                            parametros=dict(prop.parametros),
                            depende_de=(),
                            orcamento=prop.orcamento,
                            criterio_evidencia=prop.criterio_evidencia or "Evidencia verificavel no ciclo OODA.",
                            habilitada=True,
                            ordem_topologica=len(tarefas_ativas),
                            onda=max(0, ciclo_ooda - 1),
                        )
                        no_din = NoHipoteseMissao(
                            hipotese_id=f"H-{tid_din}",
                            tarefa_id=tid_din,
                            objetivo_id=obj_padrao_id,
                            hipotese=prop.hipotese,
                            casta_spore=prop.casta_spore.value,
                            ferramenta_ou_modo=prop.ferramenta_ou_modo,
                            alvo_recurso=prop.alvo_recurso,
                            porta=prop.porta,
                            estado=EstadoHipoteseOODA.PENDENTE,
                            origem="OODA_LLM",
                            ciclo_criacao=ciclo_ooda,
                        )
                        tarefas_ativas[tid_din] = t_din
                        tarefas_dinamicas_ooda.append(t_din)
                        grafo[tid_din] = no_din
                        prontas_pares.append((t_din, no_din))

                    if not prontas_pares:
                        ciclos_sem_ganho_consecutivos += 1
                        if ciclos_sem_ganho_consecutivos >= LIMIAR_CICLOS_SATURACAO_EPISTEMICA:
                            motivo_parada_ooda = MOTIVO_PARADA_SATURACAO_EPISTEMICA
                            break
                        motivo_parada_ooda = (
                            MOTIVO_PARADA_OBJETIVO_PROVADO
                            if quadro.listar_provas()
                            else MOTIVO_PARADA_SATURACAO_EPISTEMICA
                        )
                        break
                    onda_exec_atual = max(0, ciclo_ooda - 1)

                # 5) Execução do ciclo OODA com Tríade ML ativa (Murphy -> Yuki -> Nythral)
                ciclos_executados += 1
                ondas_executadas += 1
                onda_evento = onda_exec_atual if onda_exec_atual is not None else (ondas_executadas - 1)

                sinais_op_ciclo = quadro.obter_sinais_opsec()
                t_ref = prontas_pares[0][0]
                murphy_info = self._avaliar_murphy_ciclo(
                    alvo_ref=t_ref.alvo_recurso,
                    ferramenta_ref=t_ref.ferramenta_policy_efetiva(),
                    postura=estrategia.postura,
                    max_spores_base=max_spores_est,
                    sinais_opsec=sinais_op_ciclo,
                )
                sinais_murphy_ciclos.append({"ciclo": ciclo_ooda, **murphy_info})
                delay_ciclo_s = float(murphy_info["delay_ciclo_s"])
                max_spores_eff = max(1, int(murphy_info["max_spores_efetivo"]))

                prontas_ranqueadas, dec_yuki, _ = self._ranquear_hipoteses_yuki(
                    prontas_pares,
                    quadro=quadro,
                    postura=estrategia.postura,
                    taticas_ja_executadas=taticas_executadas,
                )
                nythral_por_tid: Dict[str, Dict[str, float]] = {
                    t_r.tarefa_id: self._pontuar_nythral_tarefa(
                        t_r, prob_det_murphy=float(murphy_info["prob_det_murphy"])
                    )
                    for t_r, _ in prontas_ranqueadas
                }

                self._emitir_evento(
                    callback_evento,
                    {
                        "tipo": "onda_iniciada",
                        "missao_id": fsm.missao_id,
                        "onda": onda_evento,
                        "ciclo_ooda": ciclo_ooda,
                        "tarefas": [t.tarefa_id for t, _ in prontas_ranqueadas],
                        "murphy": murphy_info,
                    },
                )

                prontas_com_ctx: List[Tuple[TarefaSporePlanejada, NoHipoteseMissao, Dict[str, Any]]] = []
                for t_r, no_r in prontas_ranqueadas:
                    no_r.estado = EstadoHipoteseOODA.EM_TESTE
                    no_r.tentativas += 1
                    no_r.ciclo_ultima_acao = ciclo_ooda
                    ctx_up = quadro.obter_contexto_para_tarefa(t_r.alvo_recurso, t_r.porta, t_r.depende_de)
                    prontas_com_ctx.append((t_r, no_r, ctx_up))

                ganho_ciclo = False
                mem_neg_snapshot = quadro.obter_memoria_negativa(12)

                for idx_lote in range(0, len(prontas_com_ctx), max_spores_eff):
                    sub_lote = prontas_com_ctx[idx_lote : idx_lote + max_spores_eff]
                    caixa_lote: Dict[str, ResultadoTarefaSpore] = {}
                    lock_caixa = threading.Lock()
                    tarefas_col: List[TarefaColonia] = [
                        self._construir_tarefa_colonia(
                            t_s,
                            postura=estrategia.postura,
                            envelope_mandato=envelope,
                            contexto_up=ctx_s,
                            harness=harness_eff,
                            stop_event=stop_ev,
                            prazo_global=prazo_global,
                            delay_ciclo_s=delay_ciclo_s,
                            memoria_negativa=mem_neg_snapshot,
                            paranoia_atual=float(murphy_info["paranoia_estimada"]),
                            caixa_resultados=caixa_lote,
                            lock_caixa=lock_caixa,
                        )
                        for t_s, _, ctx_s in sub_lote
                    ]
                    restante_lote = max(0.5, prazo_global - time.monotonic())
                    lote_out = colonia.executar_lote_campo(
                        tarefas_col,
                        timeout_lote_s=restante_lote,
                        stop_event=stop_ev,
                    )

                    for (t_s, no_s, _), (res_term, extra_c) in zip(sub_lote, lote_out):
                        with lock_caixa:
                            r_cap = caixa_lote.get(t_s.tarefa_id)
                        if r_cap is None:
                            sp_info = extra_c.get("spore_ciclo") if isinstance(extra_c.get("spore_ciclo"), Mapping) else {}
                            eh_ab = stop_ev.is_set() or "ABORTADO_OPERADOR" in (res_term.stderr or "")
                            r_cap = ResultadoTarefaSpore(
                                tarefa_id=t_s.tarefa_id,
                                onda=t_s.onda,
                                casta_spore=t_s.casta_spore.value,
                                ferramenta=t_s.ferramenta_policy_efetiva(),
                                alvo_recurso=t_s.alvo_recurso,
                                porta=t_s.porta,
                                status_execucao=STATUS_TAREFA_ABORTADA if eh_ab else STATUS_TAREFA_TIMEOUT,
                                sucesso=False,
                                permitido_politica=(not getattr(res_term, "bloqueado_por_politica", False)),
                                returncode=_normalizar_rc_opcional(res_term.returncode),
                                duracao_ms=float(res_term.duracao_ms or 0.0),
                                erro_redigido=redigir_evidencia_host_opsec(
                                    res_term.stderr or "Execução interrompida.", limite=220, colapsar_linhas=True
                                ),
                                spore_dna=str(sp_info.get("dna") or ""),
                                depende_de_recebido=t_s.depende_de,
                            )

                        ganho_t = quadro.registrar_resultado_tarefa(r_cap)
                        r_cap = replace(r_cap, ganho_epistemico=ganho_t)
                        resultados_por_id[t_s.tarefa_id] = r_cap
                        assinaturas_executadas.add(
                            self._assinatura_acao_ooda(
                                t_s.casta_spore,
                                t_s.alvo_recurso,
                                t_s.porta,
                                t_s.ferramenta_policy_efetiva(),
                                t_s.parametros,
                            )
                        )
                        tatica_t = _MAPA_CASTA_TATICA_YUKI.get(t_s.casta_spore, "enum_servicos_banners")
                        taticas_executadas.append(tatica_t)
                        if r_cap.promocoes_nythral:
                            promocoes_auditadas.extend(dict(p) for p in r_cap.promocoes_nythral)

                        self._alimentar_murphy_resultado(
                            r_cap,
                            postura=estrategia.postura,
                            sinais_opsec_globais=quadro.obter_sinais_opsec(),
                            perfil_opsec=str(murphy_info.get("perfil_murphy") or "NORMAL"),
                            paranoia_campo=float(murphy_info.get("paranoia_estimada") or 0.0),
                            session_id=str(fsm.missao_id),
                        )

                        if ganho_t:
                            ganho_ciclo = True

                        # Atualiza estado do nó no Grafo Vivo de Hipóteses
                        shas_t = [p.evidencia_sha256 for p in r_cap.provas_confirmadas if p.verificada and p.evidencia_sha256]
                        if shas_t:
                            no_s.estado = EstadoHipoteseOODA.CONFIRMADA
                            no_s.evidencias_sha256.extend(s for s in shas_t if s not in no_s.evidencias_sha256)
                            no_s.motivo_estado = f"PROVA_SHA256_CONFIRMADA({len(shas_t)})"
                            dec_seg = "APROFUNDAR"
                            mot_dec = f"prova_verificada:{shas_t[0][:12]}"
                        elif r_cap.status_execucao == STATUS_TAREFA_CONCLUIDA and ganho_t:
                            no_s.estado = EstadoHipoteseOODA.CONFIRMADA
                            no_s.motivo_estado = "EVIDENCIA_ESTRUTURAL_NOVA"
                            dec_seg = "APROFUNDAR"
                            mot_dec = f"ganho_epistemico:{dec_yuki}"
                        elif r_cap.status_execucao == STATUS_TAREFA_CONCLUIDA and not ganho_t:
                            no_s.estado = EstadoHipoteseOODA.SATURADA
                            no_s.motivo_estado = "SEM_GANHO_EPISTEMICO"
                            dec_seg = "PIVOTAR"
                            mot_dec = "sem_ganho_estrutural_ruido_ou_repeticao"
                        else:
                            no_s.estado = EstadoHipoteseOODA.REFUTADA
                            no_s.motivo_estado = r_cap.status_execucao
                            dec_seg = "PIVOTAR"
                            mot_dec = f"falha_ou_bloqueio:{r_cap.status_execucao}"

                        ny_t = nythral_por_tid.get(t_s.tarefa_id, {"nythral_score": 0.5, "nythral_b_nov": 0.0})
                        trace_ooda.append(
                            OODATraceEntry(
                                ciclo=ciclo_ooda,
                                timestamp=_agora_iso(),
                                hipotese_id=no_s.hipotese_id,
                                hipotese=no_s.hipotese,
                                acao="EXECUTAR_SPORE",
                                casta_ferramenta=f"{t_s.casta_spore.value}:{t_s.ferramenta_policy_efetiva()}",
                                alvo_porta=self._formatar_alvo_porta(t_s.alvo_recurso, t_s.porta),
                                evidencia_resumo=r_cap.resumo_redigido or r_cap.erro_redigido or r_cap.status_execucao,
                                evidencia_sha256=shas_t[0] if shas_t else "",
                                triade_ml={
                                    "yuki_score": round(float(no_s.score_prioridade_yuki), 4),
                                    "yuki_sinal": dec_yuki,
                                    "nythral_score": ny_t["nythral_score"],
                                    "nythral_b_nov": ny_t["nythral_b_nov"],
                                    "murphy_perfil": murphy_info["perfil_murphy"],
                                    "murphy_delay_s": murphy_info["delay_ciclo_s"],
                                    "murphy_prob_det": murphy_info["prob_det_murphy"],
                                    "max_spores_efetivo": max_spores_eff,
                                },
                                decisao_seguinte=dec_seg,
                                motivo_decisao=mot_dec,
                                dentro_envelope=True,
                            )
                        )

                        self._emitir_evento(
                            callback_evento,
                            {
                                "tipo": "tarefa_concluida",
                                "missao_id": fsm.missao_id,
                                "tarefa_id": t_s.tarefa_id,
                                "onda": t_s.onda,
                                "ciclo_ooda": ciclo_ooda,
                                "status": r_cap.status_execucao,
                                "provas": len(r_cap.provas_confirmadas),
                                "ganho_epistemico": ganho_t,
                                "spore_dna": r_cap.spore_dna,
                            },
                        )

                    if stop_ev.is_set():
                        abortada = True
                        motivo_aborto = "Aborto cooperativo durante execução de onda."
                        motivo_parada_ooda = MOTIVO_PARADA_ABORTO
                        _marcar_pendentes_interrompidas(STATUS_TAREFA_ABORTADA, motivo_aborto)
                        break

                # Persiste progresso da onda e telemetria OODA na thread do Control Plane
                self._persistir_resultados_tarefas_db(fsm, resultados_por_id, tarefas_dinamicas_ooda)
                fsm.registrar_telemetria_ooda(
                    grafo_hipoteses=[n.to_dict() for n in grafo.values()],
                    trace_ooda=[tr.to_dict() for tr in trace_ooda],
                )

                if abortada:
                    break

                # 6) Atualiza contador de saturação epistêmica (ignora ruído volátil e jitter < 2%)
                if ganho_ciclo:
                    ciclos_sem_ganho_consecutivos = 0
                else:
                    ciclos_sem_ganho_consecutivos += 1

                if ciclos_sem_ganho_consecutivos >= LIMIAR_CICLOS_SATURACAO_EPISTEMICA:
                    pendentes_restantes = [
                        n for n in grafo.values()
                        if n.estado == EstadoHipoteseOODA.PENDENTE and not n.escalacao_pendente
                    ]
                    for n_sat in pendentes_restantes:
                        if n_sat.origem == "OODA_LLM":
                            n_sat.estado = EstadoHipoteseOODA.SATURADA
                            n_sat.motivo_estado = f"SATURACAO_EPISTEMICA_N={LIMIAR_CICLOS_SATURACAO_EPISTEMICA}"
                    pendentes_pos_sat = [
                        n for n in grafo.values()
                        if n.estado == EstadoHipoteseOODA.PENDENTE and not n.escalacao_pendente
                    ]
                    if not pendentes_pos_sat:
                        trace_ooda.append(
                            OODATraceEntry(
                                ciclo=ciclo_ooda,
                                timestamp=_agora_iso(),
                                hipotese_id=f"H-SAT-C{ciclo_ooda}",
                                hipotese="Parada por saturacao epistemica do alvo no Envelope",
                                acao="PARAR_SATURACAO",
                                casta_ferramenta="control_plane_ooda",
                                alvo_porta="-",
                                evidencia_resumo=(
                                    f"{ciclos_sem_ganho_consecutivos} ciclos consecutivos sem ganho material "
                                    "(ruido volatil e jitter < 2% normalizados)"
                                ),
                                evidencia_sha256="",
                                triade_ml={
                                    "murphy_perfil": murphy_info["perfil_murphy"],
                                    "murphy_delay_s": murphy_info["delay_ciclo_s"],
                                    "max_spores_efetivo": max_spores_eff,
                                },
                                decisao_seguinte="ENCERRAR_SATURADO",
                                motivo_decisao=f"saturacao_epistemica_n={ciclos_sem_ganho_consecutivos}",
                                dentro_envelope=True,
                            )
                        )
                        fsm.registrar_telemetria_ooda(
                            grafo_hipoteses=[n.to_dict() for n in grafo.values()],
                            trace_ooda=[tr.to_dict() for tr in trace_ooda],
                        )
                        motivo_parada_ooda = MOTIVO_PARADA_SATURACAO_EPISTEMICA
                        break
            else:
                if not motivo_parada_ooda:
                    motivo_parada_ooda = (
                        MOTIVO_PARADA_OBJETIVO_PROVADO
                        if quadro.listar_provas()
                        else MOTIVO_PARADA_LIMITE_CICLOS
                    )
        finally:
            self._missao_id_atual = ""
            if colonia_gerenciada and colonia is not None:
                colonia.parar(aguardar_s=5.0)

        if not motivo_parada_ooda:
            motivo_parada_ooda = (
                MOTIVO_PARADA_OBJETIVO_PROVADO
                if quadro.listar_provas()
                else MOTIVO_PARADA_GRAFO_ESGOTADO
            )

        ordem_ids = [t.tarefa_id for t in estrategia.tarefas] + [t.tarefa_id for t in tarefas_dinamicas_ooda]
        resultados_ord = tuple(
            resultados_por_id[tid]
            for tid in ordem_ids
            if tid in resultados_por_id
        )
        return ResultadoDespachoMissao(
            missao_id=fsm.missao_id,
            versao_estrategia=fsm.versao_estrategia,
            estrategia_sha256_aprovado=sha_aprovado,
            abortada=abortada,
            motivo_aborto=motivo_aborto,
            ondas_executadas=ondas_executadas,
            resultados_tarefas=resultados_ord,
            provas_confirmadas=quadro.listar_provas(),
            bloqueios_politica=quadro.listar_bloqueios(),
            falhas_conexao=quadro.listar_falhas_conexao(),
            duracao_total_ms=round((time.monotonic() - t0_global) * 1000.0, 2),
            snapshot_quadro=quadro.snapshot(),
            ciclos_ooda_executados=ciclos_executados,
            motivo_parada_ooda=motivo_parada_ooda,
            escalada_operador=escalada_operador,
            hipoteses_pendentes_escalacao=tuple(h.to_dict() for h in hipoteses_escaladas),
            grafo_hipoteses=tuple(n.to_dict() for n in grafo.values()),
            trace_ooda=tuple(trace_ooda),
            promocoes_nythral_auditadas=tuple(promocoes_auditadas),
            sinais_murphy_ciclos=tuple(sinais_murphy_ciclos),
        )
