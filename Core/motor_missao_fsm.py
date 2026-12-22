"""
========================================================================================
HIVEMIND — MÁQUINA DE ESTADOS FINITOS (FSM) DO CONTROL PLANE DE MISSÕES (ADR-048)
Arquivo: Core/motor_missao_fsm.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Responsabilidades:
- Orquestração determinística e auditável do ciclo de vida de uma missão estratégica:
  `INGESTAO_CONTEXTO` -> `AGUARDANDO_ENUNCIADO_MANUAL` -> `INTERPRETACAO_LLM` ->
  `PLANEJAMENTO_ESTRATEGIA` -> `PRE_FLIGHT_POLICY` -> `REVISAO_OPERADOR` ->
  `DESPACHO_SPORES` -> `CONSOLIDACAO_EVIDENCIAS` -> `CONCLUIDA` / `ABORTADA`;
- Tabela explícita de transições válidas (`TRANSICOES_VALIDAS_FSM`) com bloqueio
  mecânico de saltos irregulares (impossível alcançar `DESPACHO_SPORES` sem passar por
  `PRE_FLIGHT_POLICY` + `REVISAO_OPERADOR` + aprovação SHA-256);
- Persistência atômica a cada transição em SQLite WAL (`missoes_estrategicas` e
  `missao_tarefas_spores` via `GerenciadorSQLiteWAL`), garantindo preservação integral
  do enunciado/interpretação em caso de timeout ou queda do LLM em CPU;
- `PRE_FLIGHT_POLICY` avaliando cada tarefa via `avaliar_politica_fail_closed(...,
  consumir_cota=False)` sem queimar cota de `rate_limit_por_min`;
- Porta de revisão humana obrigatória para estratégias novas (`aprovar_estrategia`,
  `editar_estrategia`, `reexecutar_preflight`, `replanejar_estrategia`, `abortar`) e
  verificação determinística `carregar_e_validar_plano_aprovado(caminho, sha256)` para
  modo não-interativo (proibida qualquer flag `--auto-aprovar`).
========================================================================================
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime
from enum import Enum
import hashlib
import hmac
import json
import logging
from pathlib import Path
import re
import secrets
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

try:
    from Core.classificador_risco_operacional import ClasseRiscoOperacional
    from Core.leitor_contexto_missao import (
        AcaoRecomendadaLeitura,
        CodigoFalhaLeitura,
        DiagnosticoFalhaLeitura,
        FonteContextoMissao,
        LeitorContextoMissao,
        NivelConfiancaContexto,
        OrigemFalhaLeitura,
        PacoteContextoMissao,
        ResultadoLeituraContexto,
        TipoFonteContexto,
    )
    from Core.motor_host_declarativo import redigir_evidencia_host_opsec
    from Core.planejador_estrategia_missao import (
        CastaSporeMissao,
        EnvelopeMandatoMissao,
        ErroLLMPlanejadorIndisponivel,
        ErroValidacaoEstrategia,
        EstrategiaMissao,
        InterpretacaoEnunciado,
        MAX_CICLOS_OODA_LIMITE,
        MAX_PASSOS_REACT_HOST_LIMITE_ENVELOPE,
        MAX_SPORES_LIMITE,
        NivelPrivilegioMandato,
        OrcamentoGlobalMissao,
        OrcamentoTarefa,
        PlanejadorEstrategiaMissao,
        ResultadoPreFlightTarefa,
        TIMEOUT_GLOBAL_MAX_S,
        TIMEOUT_GLOBAL_MIN_S,
        TarefaSporePlanejada,
        calcular_sha256_estrategia,
        normalizar_alvo_envelope,
        validar_e_ordenar_dag_estrategia,
        validar_esquema_estrategia_bruta,
    )
    from Core.policy_engine import avaliar_politica_fail_closed
    from Core.sqlite_gateway import GerenciadorSQLiteWAL
except ImportError:
    from classificador_risco_operacional import ClasseRiscoOperacional  # type: ignore
    from leitor_contexto_missao import (  # type: ignore
        AcaoRecomendadaLeitura,
        CodigoFalhaLeitura,
        DiagnosticoFalhaLeitura,
        FonteContextoMissao,
        LeitorContextoMissao,
        NivelConfiancaContexto,
        OrigemFalhaLeitura,
        PacoteContextoMissao,
        ResultadoLeituraContexto,
        TipoFonteContexto,
    )
    from motor_host_declarativo import redigir_evidencia_host_opsec  # type: ignore
    from planejador_estrategia_missao import (  # type: ignore
        CastaSporeMissao,
        EnvelopeMandatoMissao,
        ErroLLMPlanejadorIndisponivel,
        ErroValidacaoEstrategia,
        EstrategiaMissao,
        InterpretacaoEnunciado,
        MAX_CICLOS_OODA_LIMITE,
        MAX_PASSOS_REACT_HOST_LIMITE_ENVELOPE,
        MAX_SPORES_LIMITE,
        NivelPrivilegioMandato,
        OrcamentoGlobalMissao,
        OrcamentoTarefa,
        PlanejadorEstrategiaMissao,
        ResultadoPreFlightTarefa,
        TIMEOUT_GLOBAL_MAX_S,
        TIMEOUT_GLOBAL_MIN_S,
        TarefaSporePlanejada,
        calcular_sha256_estrategia,
        normalizar_alvo_envelope,
        validar_e_ordenar_dag_estrategia,
        validar_esquema_estrategia_bruta,
    )
    from policy_engine import avaliar_politica_fail_closed  # type: ignore
    from sqlite_gateway import GerenciadorSQLiteWAL  # type: ignore

logger = logging.getLogger("Hivemind.MotorMissaoFSM")

MAX_BYTES_PLANO_ARQUIVO: int = 512 * 1024
_RE_SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")


class EstadoMissaoFSM(str, Enum):
    """Estados formais do Control Plane de Missões Estratégicas (ADR-048)."""

    INGESTAO_CONTEXTO = "INGESTAO_CONTEXTO"
    AGUARDANDO_ENUNCIADO_MANUAL = "AGUARDANDO_ENUNCIADO_MANUAL"
    INTERPRETACAO_LLM = "INTERPRETACAO_LLM"
    PLANEJAMENTO_ESTRATEGIA = "PLANEJAMENTO_ESTRATEGIA"
    PRE_FLIGHT_POLICY = "PRE_FLIGHT_POLICY"
    REVISAO_OPERADOR = "REVISAO_OPERADOR"
    DESPACHO_SPORES = "DESPACHO_SPORES"
    CONSOLIDACAO_EVIDENCIAS = "CONSOLIDACAO_EVIDENCIAS"
    CONCLUIDA = "CONCLUIDA"
    ABORTADA = "ABORTADA"


TRANSICOES_VALIDAS_FSM: Dict[EstadoMissaoFSM, frozenset[EstadoMissaoFSM]] = {
    EstadoMissaoFSM.INGESTAO_CONTEXTO: frozenset(
        {
            EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL,
            EstadoMissaoFSM.INTERPRETACAO_LLM,
            EstadoMissaoFSM.ABORTADA,
        }
    ),
    EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL: frozenset(
        {
            EstadoMissaoFSM.INTERPRETACAO_LLM,
            EstadoMissaoFSM.INGESTAO_CONTEXTO,
            EstadoMissaoFSM.ABORTADA,
        }
    ),
    EstadoMissaoFSM.INTERPRETACAO_LLM: frozenset(
        {
            EstadoMissaoFSM.PLANEJAMENTO_ESTRATEGIA,
            EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL,
            EstadoMissaoFSM.ABORTADA,
        }
    ),
    EstadoMissaoFSM.PLANEJAMENTO_ESTRATEGIA: frozenset(
        {
            EstadoMissaoFSM.PRE_FLIGHT_POLICY,
            EstadoMissaoFSM.REVISAO_OPERADOR,
            EstadoMissaoFSM.ABORTADA,
        }
    ),
    EstadoMissaoFSM.PRE_FLIGHT_POLICY: frozenset(
        {
            EstadoMissaoFSM.REVISAO_OPERADOR,
            EstadoMissaoFSM.ABORTADA,
        }
    ),
    EstadoMissaoFSM.REVISAO_OPERADOR: frozenset(
        {
            EstadoMissaoFSM.PLANEJAMENTO_ESTRATEGIA,
            EstadoMissaoFSM.PRE_FLIGHT_POLICY,
            EstadoMissaoFSM.DESPACHO_SPORES,
            EstadoMissaoFSM.ABORTADA,
        }
    ),
    EstadoMissaoFSM.DESPACHO_SPORES: frozenset(
        {
            EstadoMissaoFSM.CONSOLIDACAO_EVIDENCIAS,
            EstadoMissaoFSM.REVISAO_OPERADOR,
            EstadoMissaoFSM.ABORTADA,
        }
    ),
    EstadoMissaoFSM.CONSOLIDACAO_EVIDENCIAS: frozenset(
        {
            EstadoMissaoFSM.CONCLUIDA,
            EstadoMissaoFSM.ABORTADA,
        }
    ),
    EstadoMissaoFSM.CONCLUIDA: frozenset(),
    EstadoMissaoFSM.ABORTADA: frozenset(),
}


class ErroTransicaoFSMInvalida(RuntimeError):
    """Lançado quando se tenta executar uma transição de estado proibida pela FSM."""


class ErroAprovacaoEstrategia(PermissionError):
    """Lançado quando há tentativa de aprovação ou despacho sem hash/revisão/policy válidos."""


@dataclass(frozen=True)
class HipotesePendenteEscalacao:
    """Descoberta/proposta fora do Envelope aprovado mantida fail-closed até decisão do operador."""

    hipotese_id: str
    ciclo_origem: int
    hipotese: str
    casta_spore: str
    alvo_recurso: str
    porta: Optional[int]
    ferramenta_ou_modo: str
    parametros: Dict[str, Any]
    nivel_privilegio_requerido: str
    motivo_fora_envelope: str
    evidencia_origem_sha256: str = ""
    registrado_em: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "hipotese_id": self.hipotese_id,
            "ciclo_origem": int(self.ciclo_origem),
            "hipotese": self.hipotese,
            "casta_spore": self.casta_spore,
            "alvo_recurso": self.alvo_recurso,
            "porta": self.porta,
            "ferramenta_ou_modo": self.ferramenta_ou_modo,
            "parametros": dict(self.parametros),
            "nivel_privilegio_requerido": self.nivel_privilegio_requerido,
            "motivo_fora_envelope": self.motivo_fora_envelope,
            "evidencia_origem_sha256": self.evidencia_origem_sha256,
            "registrado_em": self.registrado_em,
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> "HipotesePendenteEscalacao":
        porta_raw = raw.get("porta")
        porta_ok: Optional[int] = None
        if porta_raw is not None and not isinstance(porta_raw, bool):
            try:
                p_int = int(porta_raw)
                if 1 <= p_int <= 65535:
                    porta_ok = p_int
            except (TypeError, ValueError):
                porta_ok = None
        params_raw = raw.get("parametros")
        return cls(
            hipotese_id=str(raw.get("hipotese_id") or "H-ESC-00").strip()[:32],
            ciclo_origem=max(0, int(raw.get("ciclo_origem", 0) or 0)),
            hipotese=redigir_evidencia_host_opsec(str(raw.get("hipotese") or ""), limite=320, colapsar_linhas=True),
            casta_spore=str(raw.get("casta_spore") or CastaSporeMissao.SPORE_WEB_SUPERFICIE.value).strip().upper(),
            alvo_recurso=redigir_evidencia_host_opsec(str(raw.get("alvo_recurso") or ""), limite=220, colapsar_linhas=True),
            porta=porta_ok,
            ferramenta_ou_modo=str(raw.get("ferramenta_ou_modo") or "").strip()[:64],
            parametros=dict(params_raw) if isinstance(params_raw, Mapping) else {},
            nivel_privilegio_requerido=str(
                raw.get("nivel_privilegio_requerido") or NivelPrivilegioMandato.PADRAO.value
            ).strip().upper(),
            motivo_fora_envelope=redigir_evidencia_host_opsec(
                str(raw.get("motivo_fora_envelope") or "FORA_ENVELOPE"), limite=220, colapsar_linhas=True
            ),
            evidencia_origem_sha256=str(raw.get("evidencia_origem_sha256") or "")[:64],
            registrado_em=str(raw.get("registrado_em") or _agora_iso()),
        )


@dataclass(frozen=True)
class SnapshotMissaoFSM:
    """Instantâneo imutável e serializável do estado atual da missão no Control Plane."""

    missao_id: str
    estado: EstadoMissaoFSM
    versao_estrategia: int
    postura: str
    estrategia_sha256_atual: str
    estrategia_sha256_aprovado: str
    aprovado_em: str
    pacote_contexto: Optional[PacoteContextoMissao]
    diagnostico_leitura: Optional[DiagnosticoFalhaLeitura]
    interpretacao: Optional[InterpretacaoEnunciado]
    estrategia: Optional[EstrategiaMissao]
    historico_transicoes: Tuple[Dict[str, str], ...]
    ultimo_erro: str
    dossie_id: Optional[int]
    criado_em: str
    atualizado_em: str
    hipoteses_pendentes_escalacao: Tuple[HipotesePendenteEscalacao, ...] = ()
    grafo_hipoteses_resumo: Tuple[Dict[str, Any], ...] = ()
    trace_ooda: Tuple[Dict[str, Any], ...] = ()

    def to_dict(self) -> Dict[str, Any]:
        return {
            "missao_id": self.missao_id,
            "estado_fsm": self.estado.value,
            "versao_estrategia": int(self.versao_estrategia),
            "postura": self.postura,
            "estrategia_sha256_atual": self.estrategia_sha256_atual,
            "estrategia_sha256_aprovado": self.estrategia_sha256_aprovado,
            "aprovado_em": self.aprovado_em,
            "pacote_contexto": self.pacote_contexto.to_dict() if self.pacote_contexto else {},
            "diagnostico_leitura": self.diagnostico_leitura.to_dict() if self.diagnostico_leitura else {},
            "interpretacao": self.interpretacao.to_dict() if self.interpretacao else {},
            "estrategia": self.estrategia.to_dict() if self.estrategia else {},
            "historico_transicoes": [dict(h) for h in self.historico_transicoes],
            "ultimo_erro": self.ultimo_erro,
            "dossie_id": self.dossie_id,
            "criado_em": self.criado_em,
            "atualizado_em": self.atualizado_em,
            "hipoteses_pendentes_escalacao": [h.to_dict() for h in self.hipoteses_pendentes_escalacao],
            "grafo_hipoteses_resumo": [dict(g) for g in self.grafo_hipoteses_resumo],
            "trace_ooda": [dict(t) for t in self.trace_ooda],
        }


def _agora_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _gerar_missao_id() -> str:
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    suf = secrets.token_hex(3).upper()
    return f"MISSAO-{ts}-{suf}"


def _reconstruir_pacote_contexto(raw: Mapping[str, Any]) -> Optional[PacoteContextoMissao]:
    if not raw or not isinstance(raw, Mapping) or not raw.get("pacote_id"):
        return None
    hdrs = tuple((str(p[0]), str(p[1])) for p in (raw.get("cabecalhos_redigidos") or []) if isinstance(p, (list, tuple)) and len(p) >= 2)
    meta_op = tuple((str(p[0]), str(p[1])) for p in (raw.get("metadados_operador") or []) if isinstance(p, (list, tuple)) and len(p) >= 2)
    return PacoteContextoMissao(
        pacote_id=str(raw.get("pacote_id") or ""),
        tipo_fonte=TipoFonteContexto(str(raw.get("tipo_fonte") or TipoFonteContexto.TEXTO_MANUAL.value)),
        origem_confianca=NivelConfiancaContexto(
            str(raw.get("origem_confianca") or NivelConfiancaContexto.OPERADOR_MANUAL.value)
        ),
        referencia_canonica=str(raw.get("referencia_canonica") or ""),
        titulo=str(raw.get("titulo") or ""),
        texto_limpo=str(raw.get("texto_limpo") or ""),
        bloco_isolado_llm=str(raw.get("bloco_isolado_llm") or ""),
        conteudo_sha256=str(raw.get("conteudo_sha256") or ""),
        status_http=int(raw["status_http"]) if raw.get("status_http") is not None else None,
        content_type=str(raw.get("content_type") or ""),
        bytes_lidos=int(raw.get("bytes_lidos", 0) or 0),
        truncado=bool(raw.get("truncado", False)),
        headings=tuple(str(x) for x in (raw.get("headings") or ())),
        links_mesmo_host=tuple(str(x) for x in (raw.get("links_mesmo_host") or ())),
        blocos_codigo=tuple(str(x) for x in (raw.get("blocos_codigo") or ())),
        sinais_prompt_injection=tuple(str(x) for x in (raw.get("sinais_prompt_injection") or ())),
        cabecalhos_redigidos=hdrs,
        cadeia_redirects=tuple(str(x) for x in (raw.get("cadeia_redirects") or ())),
        metadados_dossie=dict(raw["metadados_dossie"]) if isinstance(raw.get("metadados_dossie"), Mapping) else None,
        metadados_operador=meta_op,
        coletado_em=str(raw.get("coletado_em") or ""),
        versao_esquema=str(raw.get("versao_esquema") or "adr-047.v1"),
    )


def _reconstruir_diagnostico(raw: Mapping[str, Any]) -> Optional[DiagnosticoFalhaLeitura]:
    if not raw or not isinstance(raw, Mapping) or not raw.get("codigo_falha"):
        return None
    return DiagnosticoFalhaLeitura(
        origem_falha=OrigemFalhaLeitura(str(raw["origem_falha"])),
        codigo_falha=CodigoFalhaLeitura(str(raw["codigo_falha"])),
        eh_possivel_bug_interno=bool(raw.get("eh_possivel_bug_interno", False)),
        retomavel_manual=bool(raw.get("retomavel_manual", True)),
        acao_recomendada=AcaoRecomendadaLeitura(str(raw["acao_recomendada"])),
        mensagem_operador=str(raw.get("mensagem_operador") or ""),
        evidencia_tecnica=str(raw.get("evidencia_tecnica") or ""),
        url_ou_referencia=str(raw.get("url_ou_referencia") or ""),
        status_http=int(raw["status_http"]) if raw.get("status_http") is not None else None,
        motivo_politica=str(raw.get("motivo_politica") or ""),
        retry_after_s=int(raw["retry_after_s"]) if raw.get("retry_after_s") is not None else None,
        cadeia_redirects=tuple(str(x) for x in (raw.get("cadeia_redirects") or ())),
        pacote_bug_interno=dict(raw["pacote_bug_interno"]) if isinstance(raw.get("pacote_bug_interno"), Mapping) else None,
        criado_em=str(raw.get("criado_em") or ""),
    )


def _normalizar_sha256_confirmado(valor: Any) -> str:
    txt = str(valor or "").strip().lower()
    if not _RE_SHA256_HEX.match(txt):
        raise ErroAprovacaoEstrategia(
            f"Hash SHA-256 de confirmação inválido (esperado 64 dígitos hexadecimais): {valor!r}."
        )
    return txt


def carregar_e_validar_plano_aprovado(
    caminho_arquivo: str | Path,
    sha256_confirmado: str,
) -> Tuple[EstrategiaMissao, str]:
    """
    Carrega e valida um plano estratégico previamente revisado para modo não-interativo
    (`--plano-arquivo <estrategia.json> --confirmar-hash <sha256>`, sem `--auto-aprovar`).

    Rejeita fail-closed:
    - arquivo inexistente, não regular ou acima do limite seguro (`512 KiB`);
    - JSON malformado ou fora do esquema/DAG válido (ciclos, casta inválida, `porta=bool`, shell);
    - hash `sha256_confirmado` ausente, malformado ou divergente do digest canônico calculado.
    """
    sha_esperado = _normalizar_sha256_confirmado(sha256_confirmado)
    caminho = Path(str(caminho_arquivo or "").strip()).expanduser().resolve()
    if not caminho.is_file():
        raise ErroAprovacaoEstrategia(f"Arquivo de plano não encontrado: '{caminho}'.")
    tam = caminho.stat().st_size
    if tam > MAX_BYTES_PLANO_ARQUIVO:
        raise ErroAprovacaoEstrategia(
            f"Arquivo de plano excede o limite seguro ({tam} > {MAX_BYTES_PLANO_ARQUIVO} bytes)."
        )
    try:
        bruto = caminho.read_text(encoding="utf-8")
        dados = json.loads(bruto)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ErroAprovacaoEstrategia(f"Falha ao ler/decodificar JSON do plano '{caminho.name}': {exc}") from exc

    if not isinstance(dados, Mapping):
        raise ErroAprovacaoEstrategia("Arquivo de plano deve conter um objeto JSON de EstrategiaMissao.")

    # Aceita tanto o objeto direto de EstrategiaMissao quanto um envelope contendo chave "estrategia"
    payload_est = dados.get("estrategia") if isinstance(dados.get("estrategia"), Mapping) else dados
    estrategia = validar_esquema_estrategia_bruta(payload_est)
    sha_calculado = calcular_sha256_estrategia(estrategia)

    if not hmac.compare_digest(sha_calculado, sha_esperado):
        raise ErroAprovacaoEstrategia(
            f"Divergência de integridade SHA-256 no plano '{caminho.name}': "
            f"esperado={sha_esperado[:16]}... calculado={sha_calculado[:16]}..."
        )
    return estrategia, sha_calculado


class MotorMissaoFSM:
    """
    Control Plane FSM de Missões Estratégicas (ADR-048).

    Invariantes:
    - Sem flag `--auto-aprovar` ou atalho de bypass de revisão humana;
    - Toda transição é validada em `TRANSICOES_VALIDAS_FSM` e persistida em SQLite WAL;
    - `PRE_FLIGHT_POLICY` usa estritamente `consumir_cota=False` no `PolicyEngine`;
    - Impossível alcançar `DESPACHO_SPORES` sem passar por `REVISAO_OPERADOR` e selar
      `estrategia_sha256_aprovado == calcular_sha256_estrategia(estrategia)`.
    """

    def __init__(
        self,
        *,
        db_gateway: GerenciadorSQLiteWAL,
        policy_engine: Optional[Any],
        leitor: Optional[LeitorContextoMissao] = None,
        planejador: Optional[PlanejadorEstrategiaMissao] = None,
        missao_id: str = "",
        postura: str = "RED",
        postura_forcada: bool = False,
    ) -> None:
        if db_gateway is None:
            raise ValueError("db_gateway (GerenciadorSQLiteWAL) é obrigatório em MotorMissaoFSM.")
        self.db_gateway = db_gateway
        self.policy_engine = policy_engine
        self.leitor = leitor or LeitorContextoMissao(policy_engine=policy_engine)
        self.planejador = planejador or PlanejadorEstrategiaMissao()

        self.db_gateway.inicializar_tabelas_missoes()

        postura_norm = str(postura or "RED").strip().upper()
        if postura_norm not in ("RED", "BLUE"):
            raise ValueError(f"Postura inválida: {postura!r} (esperado RED ou BLUE).")

        agora = _agora_iso()
        self.missao_id: str = str(missao_id or "").strip() or _gerar_missao_id()
        self.estado: EstadoMissaoFSM = EstadoMissaoFSM.INGESTAO_CONTEXTO
        self.versao_estrategia: int = 0
        self.postura: str = postura_norm
        self.postura_soberana: Optional[str] = postura_norm if bool(postura_forcada) else None
        self.estrategia_sha256_atual: str = ""
        self.estrategia_sha256_aprovado: str = ""
        self.aprovado_em: str = ""
        self.pacote_contexto: Optional[PacoteContextoMissao] = None
        self.diagnostico_leitura: Optional[DiagnosticoFalhaLeitura] = None
        self.interpretacao: Optional[InterpretacaoEnunciado] = None
        self.estrategia: Optional[EstrategiaMissao] = None
        self.relatorio_consolidado: Optional[Dict[str, Any]] = None
        self.hipoteses_pendentes_escalacao: List[HipotesePendenteEscalacao] = []
        self.grafo_hipoteses_resumo: List[Dict[str, Any]] = []
        self.trace_ooda: List[Dict[str, Any]] = []
        self.historico_transicoes: List[Dict[str, str]] = []
        self.ultimo_erro: str = ""
        self.dossie_id: Optional[int] = None
        self.criado_em: str = agora
        self.atualizado_em: str = agora
        self._persistir()

    @classmethod
    def carregar(
        cls,
        missao_id: str,
        *,
        db_gateway: GerenciadorSQLiteWAL,
        policy_engine: Optional[Any],
        leitor: Optional[LeitorContextoMissao] = None,
        planejador: Optional[PlanejadorEstrategiaMissao] = None,
    ) -> "MotorMissaoFSM":
        """Rehidrata uma missão previamente persistida em SQLite WAL preservando todo o contexto."""
        reg = db_gateway.obter_missao_estrategica(missao_id)
        if reg is None:
            raise FileNotFoundError(f"Missão '{missao_id}' não encontrada em missoes_estrategicas.")

        inst = cls.__new__(cls)
        inst.db_gateway = db_gateway
        inst.policy_engine = policy_engine
        inst.leitor = leitor or LeitorContextoMissao(policy_engine=policy_engine)
        inst.planejador = planejador or PlanejadorEstrategiaMissao()
        inst.missao_id = str(reg["missao_id"])
        inst.estado = EstadoMissaoFSM(str(reg["estado_fsm"]))
        inst.versao_estrategia = int(reg.get("versao_estrategia", 0) or 0)
        inst.postura = str(reg.get("postura") or "RED").upper()
        inst.estrategia_sha256_atual = str(reg.get("estrategia_sha256_atual") or "")
        inst.estrategia_sha256_aprovado = str(reg.get("estrategia_sha256_aprovado") or "")
        inst.aprovado_em = str(reg.get("aprovado_em") or "")
        inst.pacote_contexto = _reconstruir_pacote_contexto(reg.get("pacote_contexto") or {})
        inst.diagnostico_leitura = _reconstruir_diagnostico(reg.get("diagnostico_leitura") or {})

        interp_raw = reg.get("interpretacao") or {}
        inst.interpretacao = InterpretacaoEnunciado.from_dict(interp_raw) if interp_raw.get("resumo_objetivo") else None

        est_raw = dict(reg.get("estrategia") or {}) if isinstance(reg.get("estrategia"), Mapping) else {}
        rel_cons_raw = est_raw.pop("_relatorio_consolidado", None)
        esc_raw = est_raw.pop("_hipoteses_pendentes_escalacao", None)
        grafo_raw = est_raw.pop("_grafo_hipoteses", None)
        trace_raw = est_raw.pop("_trace_ooda", None)
        postura_sob_raw = est_raw.pop("_postura_soberana", None)
        postura_sob_norm = str(postura_sob_raw or "").strip().upper()
        inst.postura_soberana = postura_sob_norm if postura_sob_norm in ("RED", "BLUE") else None
        inst.relatorio_consolidado = dict(rel_cons_raw) if isinstance(rel_cons_raw, Mapping) else None
        inst.hipoteses_pendentes_escalacao = [
            HipotesePendenteEscalacao.from_dict(h)
            for h in (esc_raw or [])
            if isinstance(h, Mapping)
        ]
        inst.grafo_hipoteses_resumo = [dict(g) for g in (grafo_raw or []) if isinstance(g, Mapping)]
        inst.trace_ooda = [dict(t) for t in (trace_raw or []) if isinstance(t, Mapping)]
        inst.estrategia = EstrategiaMissao.from_dict(est_raw) if est_raw.get("tarefas") else None

        hist_raw = reg.get("historico_transicoes") or []
        inst.historico_transicoes = [
            {str(k): str(v) for k, v in h.items()} for h in hist_raw if isinstance(h, Mapping)
        ]
        inst.ultimo_erro = str(reg.get("ultimo_erro") or "")
        inst.dossie_id = reg.get("dossie_id")
        inst.criado_em = str(reg.get("criado_em") or "")
        inst.atualizado_em = str(reg.get("atualizado_em") or "")
        return inst

    def snapshot(self) -> SnapshotMissaoFSM:
        return SnapshotMissaoFSM(
            missao_id=self.missao_id,
            estado=self.estado,
            versao_estrategia=self.versao_estrategia,
            postura=self.postura,
            estrategia_sha256_atual=self.estrategia_sha256_atual,
            estrategia_sha256_aprovado=self.estrategia_sha256_aprovado,
            aprovado_em=self.aprovado_em,
            pacote_contexto=self.pacote_contexto,
            diagnostico_leitura=self.diagnostico_leitura,
            interpretacao=self.interpretacao,
            estrategia=self.estrategia,
            historico_transicoes=tuple(dict(h) for h in self.historico_transicoes),
            ultimo_erro=self.ultimo_erro,
            dossie_id=self.dossie_id,
            criado_em=self.criado_em,
            atualizado_em=self.atualizado_em,
            hipoteses_pendentes_escalacao=tuple(self.hipoteses_pendentes_escalacao),
            grafo_hipoteses_resumo=tuple(dict(g) for g in self.grafo_hipoteses_resumo),
            trace_ooda=tuple(dict(t) for t in self.trace_ooda),
        )

    def _persistir(self) -> None:
        self.atualizado_em = _agora_iso()
        snap = self.snapshot()
        payload_db = snap.to_dict()
        est_env = dict(payload_db.get("estrategia") or {})
        if self.relatorio_consolidado is not None:
            est_env["_relatorio_consolidado"] = dict(self.relatorio_consolidado)
        if self.hipoteses_pendentes_escalacao:
            est_env["_hipoteses_pendentes_escalacao"] = [h.to_dict() for h in self.hipoteses_pendentes_escalacao]
        if self.grafo_hipoteses_resumo:
            est_env["_grafo_hipoteses"] = [dict(g) for g in self.grafo_hipoteses_resumo[:64]]
        if self.trace_ooda:
            est_env["_trace_ooda"] = [dict(t) for t in self.trace_ooda[:128]]
        if self.postura_soberana in ("RED", "BLUE"):
            est_env["_postura_soberana"] = self.postura_soberana
        payload_db["estrategia"] = est_env
        self.db_gateway.salvar_missao_estrategica(payload_db)
        if self.estrategia is not None and self.versao_estrategia > 0:
            existentes: Dict[str, Dict[str, Any]] = {}
            if self.estado in (
                EstadoMissaoFSM.PRE_FLIGHT_POLICY,
                EstadoMissaoFSM.REVISAO_OPERADOR,
                EstadoMissaoFSM.DESPACHO_SPORES,
                EstadoMissaoFSM.CONSOLIDACAO_EVIDENCIAS,
                EstadoMissaoFSM.CONCLUIDA,
                EstadoMissaoFSM.ABORTADA,
            ):
                for item_ex in self.db_gateway.listar_tarefas_spores_missao(
                    self.missao_id,
                    versao_estrategia=self.versao_estrategia,
                ):
                    tid_ex = str(item_ex.get("tarefa_id") or "").strip()
                    if tid_ex:
                        existentes[tid_ex] = item_ex
            tarefas_rows = []
            ids_est: Set[str] = set()
            for t in self.estrategia.tarefas:
                ids_est.add(t.tarefa_id)
                prev = existentes.get(t.tarefa_id)
                st_exec = "PLANEJADA"
                res_exec: Any = {}
                if prev is not None and (
                    str(prev.get("status_execucao") or "PLANEJADA") != "PLANEJADA"
                    or bool(prev.get("resultado"))
                ):
                    st_exec = str(prev.get("status_execucao") or "PLANEJADA")
                    res_exec = prev.get("resultado") if isinstance(prev.get("resultado"), Mapping) else {}
                tarefas_rows.append(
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
                        "status_execucao": st_exec,
                        "resultado": res_exec,
                        "atualizado_em": (
                            str(prev.get("atualizado_em") or self.atualizado_em)
                            if (prev is not None and st_exec != "PLANEJADA")
                            else self.atualizado_em
                        ),
                    }
                )
            for tid_ex, prev_dyn in existentes.items():
                if tid_ex in ids_est:
                    continue
                if (
                    str(prev_dyn.get("status_execucao") or "PLANEJADA") != "PLANEJADA"
                    or bool(prev_dyn.get("resultado"))
                ):
                    tarefas_rows.append(
                        {
                            "tarefa_id": tid_ex,
                            "ordem_topologica": int(prev_dyn.get("ordem_topologica", 0) or 0),
                            "onda": int(prev_dyn.get("onda", 0) or 0),
                            "casta_spore": str(prev_dyn.get("casta_spore") or ""),
                            "ferramenta_ou_modo": str(prev_dyn.get("ferramenta_ou_modo") or ""),
                            "alvo_recurso": str(prev_dyn.get("alvo_recurso") or ""),
                            "porta": prev_dyn.get("porta"),
                            "habilitada": bool(prev_dyn.get("habilitada", True)),
                            "depende_de": list(prev_dyn.get("depende_de") or ()),
                            "parametros": dict(prev_dyn.get("parametros") or {}),
                            "orcamento": dict(prev_dyn.get("orcamento") or {}),
                            "preflight_status": str(prev_dyn.get("preflight_status") or "AUTORIZADA_POLICY"),
                            "preflight_motivo": str(prev_dyn.get("preflight_motivo") or ""),
                            "preflight_regra": str(prev_dyn.get("preflight_regra") or ""),
                            "status_execucao": str(prev_dyn.get("status_execucao") or "PLANEJADA"),
                            "resultado": prev_dyn.get("resultado")
                            if isinstance(prev_dyn.get("resultado"), Mapping)
                            else {},
                            "atualizado_em": str(prev_dyn.get("atualizado_em") or self.atualizado_em),
                        }
                    )
            self.db_gateway.salvar_tarefas_spores_missao(
                self.missao_id,
                self.versao_estrategia,
                tarefas_rows,
            )

    def _transitar(self, destino: EstadoMissaoFSM, motivo: str) -> None:
        permitidos = TRANSICOES_VALIDAS_FSM.get(self.estado, frozenset())
        if destino not in permitidos:
            raise ErroTransicaoFSMInvalida(
                f"Transição FSM proibida: {self.estado.value} -> {destino.value} "
                f"(permitidos: {sorted(e.value for e in permitidos)})."
            )
        origem = self.estado
        self.estado = destino
        self.historico_transicoes.append(
            {
                "de": origem.value,
                "para": destino.value,
                "motivo": redigir_evidencia_host_opsec(motivo, limite=220, colapsar_linhas=True),
                "em": _agora_iso(),
            }
        )
        # Mantém histórico compacto e limitado
        if len(self.historico_transicoes) > 100:
            self.historico_transicoes = self.historico_transicoes[-100:]
        self._persistir()

    def transitar_para(self, destino: EstadoMissaoFSM, motivo: str = "") -> SnapshotMissaoFSM:
        """
        Interface controlada de transição explícita; impede bypass da porta de revisão
        para `DESPACHO_SPORES` e proíbe saltar `PRE_FLIGHT_POLICY` diretamente para revisão.
        """
        if destino == EstadoMissaoFSM.DESPACHO_SPORES:
            raise ErroAprovacaoEstrategia(
                "Transição direta para DESPACHO_SPORES proibida. Use aprovar_estrategia(sha256) "
                "ou aprovar_plano_arquivo_verificado(caminho, sha256)."
            )
        if self.estado == EstadoMissaoFSM.PLANEJAMENTO_ESTRATEGIA and destino == EstadoMissaoFSM.REVISAO_OPERADOR:
            raise ErroTransicaoFSMInvalida(
                "Transição direta PLANEJAMENTO_ESTRATEGIA -> REVISAO_OPERADOR proibida sem PRE_FLIGHT_POLICY."
            )
        self._transitar(destino, motivo or f"transicao_explicita:{destino.value}")
        return self.snapshot()

    # -------------------------------------------------------------------------
    # Etapa 1: Ingestão de Contexto e Handoff Manual (integração ADR-047)
    # -------------------------------------------------------------------------

    def ingerir_fonte(self, fonte: FonteContextoMissao) -> Tuple[ResultadoLeituraContexto, SnapshotMissaoFSM]:
        """Executa `INGESTAO_CONTEXTO` (ou retentativa a partir de `AGUARDANDO_ENUNCIADO_MANUAL`)."""
        if self.estado == EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL:
            self._transitar(EstadoMissaoFSM.INGESTAO_CONTEXTO, "retentativa_leitura_fonte")
        elif self.estado != EstadoMissaoFSM.INGESTAO_CONTEXTO:
            raise ErroTransicaoFSMInvalida(
                f"ingerir_fonte só é permitido em INGESTAO_CONTEXTO ou AGUARDANDO_ENUNCIADO_MANUAL "
                f"(estado atual: {self.estado.value})."
            )

        res = self.leitor.ler(fonte)
        if res.sucesso and res.pacote is not None:
            self.pacote_contexto = res.pacote
            self.diagnostico_leitura = None
            self.ultimo_erro = ""
            if res.pacote.metadados_dossie and res.pacote.metadados_dossie.get("dossie_id") is not None:
                self.dossie_id = int(res.pacote.metadados_dossie["dossie_id"])
            self._transitar(
                EstadoMissaoFSM.INTERPRETACAO_LLM,
                f"contexto_ingerido:{res.pacote.tipo_fonte.value}:{res.pacote.pacote_id}",
            )
            return res, self.snapshot()

        self.diagnostico_leitura = res.diagnostico
        self.ultimo_erro = (
            f"{res.diagnostico.codigo_falha.value}: {res.diagnostico.evidencia_tecnica}"
            if res.diagnostico is not None
            else "Falha na leitura da fonte."
        )
        if res.diagnostico is not None and res.diagnostico.retomavel_manual:
            self._transitar(
                EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL,
                f"falha_leitura:{res.diagnostico.codigo_falha.value}",
            )
        else:
            self._transitar(
                EstadoMissaoFSM.ABORTADA,
                f"falha_fatal_leitura:{res.diagnostico.codigo_falha.value if res.diagnostico else 'DESCONHECIDA'}",
            )
        return res, self.snapshot()

    def fornecer_enunciado_manual(
        self,
        texto_manual: str,
        *,
        metadados_operador: Optional[Mapping[str, str]] = None,
    ) -> Tuple[ResultadoLeituraContexto, SnapshotMissaoFSM]:
        """Handoff manual do operador a partir de `AGUARDANDO_ENUNCIADO_MANUAL` ou `INGESTAO_CONTEXTO`."""
        if self.estado not in (
            EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL,
            EstadoMissaoFSM.INGESTAO_CONTEXTO,
        ):
            raise ErroTransicaoFSMInvalida(
                f"fornecer_enunciado_manual exige estado AGUARDANDO_ENUNCIADO_MANUAL ou INGESTAO_CONTEXTO "
                f"(atual: {self.estado.value})."
            )
        fonte = FonteContextoMissao.de_texto_manual(texto_manual, metadados_operador=metadados_operador)
        res = self.leitor.ler(fonte)
        if res.sucesso and res.pacote is not None:
            self.pacote_contexto = res.pacote
            self.ultimo_erro = ""
            self._transitar(EstadoMissaoFSM.INTERPRETACAO_LLM, f"enunciado_manual_recebido:{res.pacote.pacote_id}")
            return res, self.snapshot()

        self.diagnostico_leitura = res.diagnostico
        self.ultimo_erro = (
            f"{res.diagnostico.codigo_falha.value}: {res.diagnostico.evidencia_tecnica}"
            if res.diagnostico is not None
            else "Enunciado manual inválido."
        )
        if self.estado == EstadoMissaoFSM.INGESTAO_CONTEXTO:
            self._transitar(EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL, "enunciado_manual_invalido")
        else:
            self._persistir()
        return res, self.snapshot()

    # -------------------------------------------------------------------------
    # Etapa 2: Interpretação LLM & Montagem de Estratégia (Fail-Fast sem LLM)
    # -------------------------------------------------------------------------

    def interpretar_contexto(
        self,
        *,
        timeout_s: Optional[float] = None,
        deadline: Optional[Any] = None,
    ) -> SnapshotMissaoFSM:
        """Executa `INTERPRETACAO_LLM` via motor IA ativo; preserva `pacote_contexto` se LLM falhar."""
        if self.estado != EstadoMissaoFSM.INTERPRETACAO_LLM:
            raise ErroTransicaoFSMInvalida(
                f"interpretar_contexto exige estado INTERPRETACAO_LLM (atual: {self.estado.value})."
            )
        if self.pacote_contexto is None:
            raise ErroTransicaoFSMInvalida("Nenhum PacoteContextoMissao disponível para interpretação.")

        try:
            kwargs_i: Dict[str, Any] = {"timeout_s": timeout_s}
            if deadline is not None:
                kwargs_i["deadline"] = deadline
            interp = self.planejador.interpretar_enunciado(self.pacote_contexto, **kwargs_i)
        except ErroLLMPlanejadorIndisponivel as exc_llm:
            self.diagnostico_leitura = exc_llm.diagnostico
            self.ultimo_erro = f"{CodigoFalhaLeitura.ERRO_MOTOR_LLM_INDISPONIVEL.value}: {exc_llm}"
            self._persistir()
            raise
        except ErroValidacaoEstrategia as exc_val:
            self.ultimo_erro = f"ERRO_INTERPRETACAO_ESQUEMA: {exc_val}"
            self._persistir()
            raise

        self.interpretacao = interp
        self.postura = self.postura_soberana if self.postura_soberana in ("RED", "BLUE") else interp.postura_sugerida
        self.ultimo_erro = ""
        self._transitar(EstadoMissaoFSM.PLANEJAMENTO_ESTRATEGIA, f"interpretacao_ok:{interp.modelo_llm}")
        return self.snapshot()

    def planejar_estrategia(
        self,
        *,
        timeout_s: Optional[float] = None,
        deadline: Optional[Any] = None,
        contexto_memoria_coletiva: Optional[Mapping[str, Any]] = None,
    ) -> SnapshotMissaoFSM:
        """
        Executa `PLANEJAMENTO_ESTRATEGIA` -> `PRE_FLIGHT_POLICY` -> `REVISAO_OPERADOR`.
        Se o LLM sofrer timeout/indisponibilidade, preserva integralmente `pacote_contexto` e
        `interpretacao` persistidos em SQLite para retomada sem perda de dados.
        """
        if self.estado != EstadoMissaoFSM.PLANEJAMENTO_ESTRATEGIA:
            raise ErroTransicaoFSMInvalida(
                f"planejar_estrategia exige estado PLANEJAMENTO_ESTRATEGIA (atual: {self.estado.value})."
            )
        if self.pacote_contexto is None or self.interpretacao is None:
            raise ErroTransicaoFSMInvalida(
                "planejar_estrategia requer pacote_contexto e interpretacao previamente persistidos."
            )

        proxima_versao = max(1, self.versao_estrategia + 1)
        try:
            kwargs_m: Dict[str, Any] = {
                "versao": proxima_versao,
                "estrategia_id": self.estrategia.estrategia_id if self.estrategia else "",
                "postura_forcada": self.postura_soberana,
                "timeout_s": timeout_s,
            }
            if deadline is not None:
                kwargs_m["deadline"] = deadline
            if contexto_memoria_coletiva is not None:
                kwargs_m["contexto_memoria_coletiva"] = contexto_memoria_coletiva
            est = self.planejador.montar_estrategia(
                self.pacote_contexto,
                self.interpretacao,
                **kwargs_m,
            )
        except ErroLLMPlanejadorIndisponivel as exc_llm:
            self.diagnostico_leitura = exc_llm.diagnostico
            self.ultimo_erro = f"{CodigoFalhaLeitura.ERRO_MOTOR_LLM_INDISPONIVEL.value}: {exc_llm}"
            self._persistir()
            raise
        except ErroValidacaoEstrategia as exc_val:
            self.ultimo_erro = f"ERRO_ESTRATEGIA_ESQUEMA: {exc_val}"
            self._persistir()
            raise

        if self.postura_soberana in ("RED", "BLUE") and est.postura != self.postura_soberana:
            est = replace(est, postura=self.postura_soberana)
        self.estrategia = est
        self.versao_estrategia = est.versao
        self.postura = self.postura_soberana if self.postura_soberana in ("RED", "BLUE") else est.postura
        self.estrategia_sha256_atual = calcular_sha256_estrategia(est)
        self.estrategia_sha256_aprovado = ""
        self.aprovado_em = ""
        self.ultimo_erro = ""
        self._transitar(
            EstadoMissaoFSM.PRE_FLIGHT_POLICY,
            f"estrategia_v{est.versao}_gerada:{self.estrategia_sha256_atual[:12]}",
        )
        return self.executar_preflight_policy()

    # -------------------------------------------------------------------------
    # Etapa 3: Pre-Flight PolicyEngine (dry-run com consumir_cota=False)
    # -------------------------------------------------------------------------

    def executar_preflight_policy(self) -> SnapshotMissaoFSM:
        """
        Avalia todas as tarefas da estratégia contra o `PolicyEngine` usando estritamente
        `consumir_cota=False` (dry-run sem queimar `rate_limit_por_min`) e avança para
        `REVISAO_OPERADOR`.
        """
        if self.estado != EstadoMissaoFSM.PRE_FLIGHT_POLICY:
            raise ErroTransicaoFSMInvalida(
                f"executar_preflight_policy exige estado PRE_FLIGHT_POLICY (atual: {self.estado.value})."
            )
        if self.estrategia is None:
            raise ErroTransicaoFSMInvalida("Nenhuma estratégia carregada para Pre-Flight.")

        tarefas_avaliadas: List[TarefaSporePlanejada] = []
        n_ok = 0
        n_negadas = 0
        for tarefa in self.estrategia.tarefas:
            ferr = tarefa.ferramenta_policy_efetiva()
            modo = tarefa.modo_policy_efetivo()
            if not tarefa.habilitada:
                pf = ResultadoPreFlightTarefa(
                    status="DESABILITADA",
                    permitido=False,
                    motivo_policy="TAREFA_DESABILITADA_OPERADOR",
                    regra_aplicada="",
                    ferramenta_avaliada=ferr,
                    alvo_avaliado=tarefa.alvo_recurso,
                    porta_avaliada=tarefa.porta,
                )
            else:
                permitido, motivo_pol, dec = avaliar_politica_fail_closed(
                    self.policy_engine,
                    alvo_recurso=tarefa.alvo_recurso,
                    ferramenta=ferr,
                    porta=tarefa.porta,
                    modo=modo,
                    consumir_cota=False,
                    auditar_negacao=False,
                    origem="motor_missao_fsm.preflight",
                )
                regra_nome = str(getattr(dec, "regra_aplicada", "") or "")
                if permitido:
                    n_ok += 1
                    pf = ResultadoPreFlightTarefa(
                        status="AUTORIZADA_POLICY",
                        permitido=True,
                        motivo_policy=str(getattr(dec, "motivo", "") or motivo_pol or "PERMITIDO"),
                        regra_aplicada=regra_nome,
                        ferramenta_avaliada=ferr,
                        alvo_avaliado=tarefa.alvo_recurso,
                        porta_avaliada=tarefa.porta,
                    )
                else:
                    n_negadas += 1
                    pf = ResultadoPreFlightTarefa(
                        status="NEGADA_POLICY",
                        permitido=False,
                        motivo_policy=motivo_pol,
                        regra_aplicada=regra_nome,
                        ferramenta_avaliada=ferr,
                        alvo_avaliado=tarefa.alvo_recurso,
                        porta_avaliada=tarefa.porta,
                    )
            tarefas_avaliadas.append(replace(tarefa, preflight=pf))

        self.estrategia = replace(self.estrategia, tarefas=tuple(tarefas_avaliadas))
        self.estrategia_sha256_atual = calcular_sha256_estrategia(self.estrategia)
        self._transitar(
            EstadoMissaoFSM.REVISAO_OPERADOR,
            f"preflight_concluido:ok={n_ok},negadas={n_negadas}",
        )
        return self.snapshot()

    # -------------------------------------------------------------------------
    # Etapa 4: Porta de Revisão Obrigatória do Operador (Aprovar / Editar / Replanejar / Abortar)
    # -------------------------------------------------------------------------

    def aprovar_estrategia(self, sha256_esperado: str) -> SnapshotMissaoFSM:
        """
        Sela a estratégia em `REVISAO_OPERADOR` mediante confirmação exata do SHA-256
        exibido ao operador e libera a transição para `DESPACHO_SPORES`.
        """
        if self.estado != EstadoMissaoFSM.REVISAO_OPERADOR:
            raise ErroAprovacaoEstrategia(
                f"Aprovação só é permitida no estado REVISAO_OPERADOR (atual: {self.estado.value})."
            )
        if self.estrategia is None:
            raise ErroAprovacaoEstrategia("Nenhuma estratégia disponível para aprovação.")

        sha_confirmado = _normalizar_sha256_confirmado(sha256_esperado)
        sha_atual = calcular_sha256_estrategia(self.estrategia)
        if not hmac.compare_digest(sha_atual, sha_confirmado):
            raise ErroAprovacaoEstrategia(
                f"SHA-256 de aprovação divergente: esperado={sha_confirmado[:16]}... "
                f"atual={sha_atual[:16]}... Revise a estratégia atual antes de aprovar."
            )

        habilitadas = [t for t in self.estrategia.tarefas if t.habilitada]
        if not habilitadas:
            raise ErroAprovacaoEstrategia(
                "Não é possível aprovar estratégia sem nenhuma tarefa habilitada."
            )

        pendentes = [t.tarefa_id for t in habilitadas if t.preflight.status == "PENDENTE"]
        if pendentes:
            raise ErroAprovacaoEstrategia(
                f"Tarefas habilitadas ainda sem Pre-Flight concluído: {', '.join(pendentes)}."
            )

        negadas = [f"{t.tarefa_id}({t.preflight.motivo_policy})" for t in habilitadas if t.preflight.status == "NEGADA_POLICY"]
        if negadas:
            raise ErroAprovacaoEstrategia(
                "Existem tarefas habilitadas negadas pelo PolicyEngine no Pre-Flight: "
                f"{', '.join(negadas)}. Desabilite-as em editar_estrategia() ou ajuste as regras "
                "do PolicyEngine via CRUD e execute reexecutar_preflight()."
            )

        self.estrategia_sha256_atual = sha_atual
        self.estrategia_sha256_aprovado = sha_atual
        self.aprovado_em = _agora_iso()
        self.ultimo_erro = ""
        self._transitar(EstadoMissaoFSM.DESPACHO_SPORES, f"estrategia_aprovada_sha256:{sha_atual[:16]}")
        return self.snapshot()

    def editar_estrategia(
        self,
        *,
        desabilitar_tarefas: Sequence[str] = (),
        habilitar_tarefas: Sequence[str] = (),
        max_spores: Optional[int] = None,
        timeout_total_s: Optional[float] = None,
        postura: Optional[str] = None,
        adicionar_alvos_envelope: Sequence[str] = (),
        adicionar_portas_envelope: Sequence[int] = (),
        permitir_alvo_sem_porta: Optional[bool] = None,
        adicionar_castas_envelope: Sequence[str] = (),
        nivel_privilegio_max: Optional[str] = None,
        max_ciclos_ooda: Optional[int] = None,
        max_passos_react_host: Optional[int] = None,
        persistir_sintetizadas: Optional[bool] = None,
        risco_operacional_max: Optional[str] = None,
        permitir_remediacao_blue: Optional[bool] = None,
        promover_hipoteses_escaladas: Sequence[str] = (),
    ) -> SnapshotMissaoFSM:
        """
        Aplica ajustes controlados do operador na estratégia e no `EnvelopeMandatoMissao`
        durante `REVISAO_OPERADOR`, invalida qualquer aprovação anterior e retorna
        obrigatoriamente por `PRE_FLIGHT_POLICY` -> `REVISAO_OPERADOR`.
        """
        if self.estado != EstadoMissaoFSM.REVISAO_OPERADOR:
            raise ErroTransicaoFSMInvalida(
                f"editar_estrategia exige estado REVISAO_OPERADOR (atual: {self.estado.value})."
            )
        if self.estrategia is None:
            raise ErroTransicaoFSMInvalida("Nenhuma estratégia disponível para edição.")

        ids_validos = {t.tarefa_id for t in self.estrategia.tarefas}
        desab_set = {str(x).strip().upper() for x in desabilitar_tarefas if str(x).strip()}
        hab_set = {str(x).strip().upper() for x in habilitar_tarefas if str(x).strip()}
        for tid in desab_set | hab_set:
            if tid not in ids_validos:
                raise ErroValidacaoEstrategia(f"Tarefa '{tid}' não existe na estratégia atual.")
        conflito = desab_set & hab_set
        if conflito:
            raise ErroValidacaoEstrategia(f"Conflito ao habilitar e desabilitar simultaneamente: {sorted(conflito)}.")

        novas_tarefas: List[TarefaSporePlanejada] = []
        estado_hab: Dict[str, bool] = {}
        for t in self.estrategia.tarefas:
            hab_novo = t.habilitada
            if t.tarefa_id in desab_set:
                hab_novo = False
            elif t.tarefa_id in hab_set:
                hab_novo = True
            estado_hab[t.tarefa_id] = hab_novo
            novas_tarefas.append(
                replace(t, habilitada=hab_novo, preflight=ResultadoPreFlightTarefa(status="PENDENTE"))
            )

        # Garante integridade de pré-requisitos entre tarefas habilitadas
        for t in novas_tarefas:
            if t.habilitada:
                for dep in t.depende_de:
                    if not estado_hab.get(dep, False):
                        raise ErroValidacaoEstrategia(
                            f"Tarefa habilitada '{t.tarefa_id}' depende de '{dep}', que está desabilitada."
                        )

        orc = self.estrategia.orcamento_global
        if max_spores is not None:
            if isinstance(max_spores, bool) or not isinstance(max_spores, int) or not (1 <= max_spores <= MAX_SPORES_LIMITE):
                raise ErroValidacaoEstrategia(f"max_spores inválido: {max_spores!r}.")
            orc = replace(orc, max_spores=max_spores)
        if timeout_total_s is not None:
            if (
                isinstance(timeout_total_s, bool)
                or not isinstance(timeout_total_s, (int, float))
                or not (TIMEOUT_GLOBAL_MIN_S <= float(timeout_total_s) <= TIMEOUT_GLOBAL_MAX_S)
            ):
                raise ErroValidacaoEstrategia(f"timeout_total_s inválido: {timeout_total_s!r}.")
            orc = replace(orc, timeout_total_s=round(float(timeout_total_s), 3))

        postura_nova = self.estrategia.postura
        postura_editada_operador = False
        if postura is not None:
            p_norm = str(postura).strip().upper()
            if p_norm not in ("RED", "BLUE"):
                raise ErroValidacaoEstrategia(f"postura inválida: {postura!r}.")
            postura_nova = p_norm
            postura_editada_operador = True

        env_atual = self.estrategia.obter_envelope_mandato()
        alvos_env = list(env_atual.alvos_autorizados)
        for a_add in adicionar_alvos_envelope:
            a_norm = normalizar_alvo_envelope(str(a_add or "").strip())
            if a_norm and a_norm not in alvos_env:
                alvos_env.append(a_norm)

        portas_env = list(env_atual.portas_autorizadas)
        for p_add in adicionar_portas_envelope:
            if isinstance(p_add, bool) or not isinstance(p_add, int) or not (1 <= p_add <= 65535):
                raise ErroValidacaoEstrategia(f"Porta inválida para Envelope: {p_add!r}.")
            if p_add not in portas_env:
                portas_env.append(int(p_add))

        castas_env = list(env_atual.castas_autorizadas)
        for c_add in adicionar_castas_envelope:
            try:
                c_enum = CastaSporeMissao(str(c_add or "").strip().upper())
            except ValueError as exc:
                raise ErroValidacaoEstrategia(f"Casta inválida para Envelope: {c_add!r}.") from exc
            if c_enum not in castas_env:
                castas_env.append(c_enum)

        priv_novo = env_atual.nivel_privilegio_max
        if nivel_privilegio_max is not None:
            try:
                priv_novo = NivelPrivilegioMandato(str(nivel_privilegio_max).strip().upper())
            except ValueError as exc:
                raise ErroValidacaoEstrategia(f"nivel_privilegio_max inválido: {nivel_privilegio_max!r}.") from exc

        ciclos_novo = env_atual.max_ciclos_ooda
        if max_ciclos_ooda is not None:
            if isinstance(max_ciclos_ooda, bool) or not isinstance(max_ciclos_ooda, int) or not (1 <= max_ciclos_ooda <= MAX_CICLOS_OODA_LIMITE):
                raise ErroValidacaoEstrategia(f"max_ciclos_ooda inválido: {max_ciclos_ooda!r}.")
            ciclos_novo = int(max_ciclos_ooda)

        react_novo = env_atual.max_passos_react_host
        if max_passos_react_host is not None:
            if isinstance(max_passos_react_host, bool) or not isinstance(max_passos_react_host, int) or not (0 <= max_passos_react_host <= MAX_PASSOS_REACT_HOST_LIMITE_ENVELOPE):
                raise ErroValidacaoEstrategia(f"max_passos_react_host inválido: {max_passos_react_host!r}.")
            react_novo = int(max_passos_react_host)

        pers_novo = env_atual.persistir_sintetizadas
        if persistir_sintetizadas is not None:
            if not isinstance(persistir_sintetizadas, bool):
                raise ErroValidacaoEstrategia(f"persistir_sintetizadas deve ser booleano: {persistir_sintetizadas!r}.")
            pers_novo = persistir_sintetizadas

        sem_porta_novo = env_atual.permitir_alvo_sem_porta
        if permitir_alvo_sem_porta is not None:
            if not isinstance(permitir_alvo_sem_porta, bool):
                raise ErroValidacaoEstrategia("permitir_alvo_sem_porta deve ser booleano.")
            sem_porta_novo = permitir_alvo_sem_porta

        risco_novo = env_atual.risco_operacional_max
        if risco_operacional_max is not None:
            try:
                risco_novo = ClasseRiscoOperacional(str(risco_operacional_max).strip().upper())
            except ValueError as exc:
                raise ErroValidacaoEstrategia(
                    f"risco_operacional_max inválido: {risco_operacional_max!r}."
                ) from exc
            if risco_novo == ClasseRiscoOperacional.DESCONHECIDO:
                raise ErroValidacaoEstrategia(
                    "risco_operacional_max não pode ser DESCONHECIDO (fail-closed)."
                )

        perm_blue_novo = env_atual.permitir_remediacao_blue
        if permitir_remediacao_blue is not None:
            if not isinstance(permitir_remediacao_blue, bool):
                raise ErroValidacaoEstrategia("permitir_remediacao_blue deve ser booleano.")
            perm_blue_novo = permitir_remediacao_blue

        novo_env = EnvelopeMandatoMissao(
            alvos_autorizados=tuple(alvos_env),
            portas_autorizadas=tuple(portas_env),
            permitir_alvo_sem_porta=sem_porta_novo,
            castas_autorizadas=tuple(castas_env),
            nivel_privilegio_max=priv_novo,
            max_ciclos_ooda=ciclos_novo,
            max_passos_react_host=react_novo,
            persistir_sintetizadas=pers_novo,
            risco_operacional_max=risco_novo,
            permitir_remediacao_blue=perm_blue_novo,
        )

        # Promoção explícita de hipóteses escaladas (somente se agora cobertas pelo novo Envelope!)
        prom_req = [str(x).strip().upper() for x in promover_hipoteses_escaladas if str(x).strip()]
        if prom_req:
            mapa_esc = {h.hipotese_id.upper(): h for h in self.hipoteses_pendentes_escalacao}
            if "ALL" in prom_req:
                ids_prom = list(mapa_esc.keys())
            else:
                for hid in prom_req:
                    if hid not in mapa_esc:
                        raise ErroValidacaoEstrategia(f"Hipótese escalada '{hid}' não encontrada na fila pendente.")
                ids_prom = prom_req

            obj_padrao = self.estrategia.objetivos[0].objetivo_id
            usados_tids = {t.tarefa_id for t in novas_tarefas}
            seq_idx = len(novas_tarefas) + 1
            for hid in ids_prom:
                h_esc = mapa_esc[hid]
                casta_h = CastaSporeMissao(h_esc.casta_spore)
                priv_h = NivelPrivilegioMandato(h_esc.nivel_privilegio_requerido)
                ok_env, mot_env = novo_env.avaliar_conformidade(
                    alvo_recurso=h_esc.alvo_recurso,
                    porta=h_esc.porta,
                    casta_spore=casta_h,
                    nivel_privilegio_requerido=priv_h,
                    parametros=h_esc.parametros,
                )
                if not ok_env:
                    raise ErroValidacaoEstrategia(
                        f"Não é possível promover '{h_esc.hipotese_id}': ainda fora do Envelope ({mot_env}). "
                        "Amplie o Envelope explicitamente na mesma edição."
                    )
                while f"T{seq_idx:02d}" in usados_tids:
                    seq_idx += 1
                novo_tid = f"T{seq_idx:02d}"
                usados_tids.add(novo_tid)
                seq_idx += 1
                novas_tarefas.append(
                    TarefaSporePlanejada.from_dict(
                        {
                            "tarefa_id": novo_tid,
                            "objetivo_id": obj_padrao,
                            "casta_spore": casta_h.value,
                            "hipotese": h_esc.hipotese,
                            "alvo_recurso": h_esc.alvo_recurso,
                            "porta": h_esc.porta,
                            "ferramenta_ou_modo": h_esc.ferramenta_ou_modo,
                            "parametros": dict(h_esc.parametros),
                            "depende_de": [],
                            "orcamento": OrcamentoTarefa(timeout_s=30.0, max_passos=3).to_dict(),
                            "criterio_evidencia": f"Validar hipótese escalada {h_esc.hipotese_id}.",
                            "habilitada": True,
                        }
                    )
                )
            prom_set = set(ids_prom)
            self.hipoteses_pendentes_escalacao = [
                h for h in self.hipoteses_pendentes_escalacao if h.hipotese_id.upper() not in prom_set
            ]

        ordenadas, _ = validar_e_ordenar_dag_estrategia(novas_tarefas)
        self.estrategia = replace(
            self.estrategia,
            postura=postura_nova,
            tarefas=ordenadas,
            orcamento_global=orc,
            envelope_mandato=novo_env,
        )
        self.postura = postura_nova
        if postura_editada_operador:
            self.postura_soberana = postura_nova
        self.estrategia_sha256_atual = calcular_sha256_estrategia(self.estrategia)
        self.estrategia_sha256_aprovado = ""
        self.aprovado_em = ""
        self._transitar(EstadoMissaoFSM.PRE_FLIGHT_POLICY, f"estrategia_editada:{self.estrategia_sha256_atual[:12]}")
        return self.executar_preflight_policy()

    def escalar_para_revisao_operador(
        self,
        hipoteses_escaladas: Sequence[HipotesePendenteEscalacao | Mapping[str, Any]],
        motivo: str = "",
        *,
        grafo_hipoteses: Sequence[Mapping[str, Any]] = (),
        trace_ooda: Sequence[Mapping[str, Any]] = (),
    ) -> SnapshotMissaoFSM:
        """
        Escalação Fail-Closed (Regra 15): ao descobrir vetor fora do Envelope aprovado,
        registra as hipóteses pendentes, invalida o hash de aprovação corrente e transita
        `DESPACHO_SPORES -> REVISAO_OPERADOR` exigindo nova aprovação SHA-256 do operador.
        """
        if self.estado != EstadoMissaoFSM.DESPACHO_SPORES:
            raise ErroTransicaoFSMInvalida(
                f"escalar_para_revisao_operador exige estado DESPACHO_SPORES (atual: {self.estado.value})."
            )
        existentes_chaves = {
            (h.alvo_recurso, h.porta, h.casta_spore, h.ferramenta_ou_modo, h.motivo_fora_envelope)
            for h in self.hipoteses_pendentes_escalacao
        }
        for item in hipoteses_escaladas:
            h_obj = (
                item
                if isinstance(item, HipotesePendenteEscalacao)
                else HipotesePendenteEscalacao.from_dict(item)
            )
            ch = (
                h_obj.alvo_recurso,
                h_obj.porta,
                h_obj.casta_spore,
                h_obj.ferramenta_ou_modo,
                h_obj.motivo_fora_envelope,
            )
            if ch not in existentes_chaves:
                existentes_chaves.add(ch)
                self.hipoteses_pendentes_escalacao.append(h_obj)

        if grafo_hipoteses:
            self.grafo_hipoteses_resumo = [dict(g) for g in grafo_hipoteses[:64]]
        if trace_ooda:
            self.trace_ooda = [dict(t) for t in trace_ooda[:128]]

        self.estrategia_sha256_aprovado = ""
        self.aprovado_em = ""
        motivo_limpo = redigir_evidencia_host_opsec(
            motivo or "descoberta_fora_envelope_mandato", limite=180, colapsar_linhas=True
        )
        self._transitar(EstadoMissaoFSM.REVISAO_OPERADOR, f"escalacao_envelope:{motivo_limpo}")
        return self.snapshot()

    def registrar_telemetria_ooda(
        self,
        *,
        grafo_hipoteses: Sequence[Mapping[str, Any]] = (),
        trace_ooda: Sequence[Mapping[str, Any]] = (),
    ) -> None:
        """Persiste o Grafo Vivo de Hipóteses e o Trace OODA no registro SQLite da missão."""
        if grafo_hipoteses:
            self.grafo_hipoteses_resumo = [dict(g) for g in grafo_hipoteses[:64]]
        if trace_ooda:
            self.trace_ooda = [dict(t) for t in trace_ooda[:128]]
        self._persistir()

    def reexecutar_preflight(self) -> SnapshotMissaoFSM:
        """Reavalia `PRE_FLIGHT_POLICY` (`consumir_cota=False`) após ajuste de regras CRUD no PolicyEngine."""
        if self.estado != EstadoMissaoFSM.REVISAO_OPERADOR:
            raise ErroTransicaoFSMInvalida(
                f"reexecutar_preflight exige estado REVISAO_OPERADOR (atual: {self.estado.value})."
            )
        self._transitar(EstadoMissaoFSM.PRE_FLIGHT_POLICY, "reexecucao_preflight_operador")
        return self.executar_preflight_policy()

    def replanejar_estrategia(
        self,
        feedback_operador: str,
        *,
        timeout_s: Optional[float] = None,
        deadline: Optional[Any] = None,
        contexto_memoria_coletiva: Optional[Mapping[str, Any]] = None,
    ) -> SnapshotMissaoFSM:
        """
        Solicita ao LLM uma nova versão (`versao + 1`) incorporando `feedback_operador`,
        invalida aprovação prévia e passa obrigatoriamente por `PRE_FLIGHT_POLICY` -> `REVISAO_OPERADOR`.
        """
        if self.estado != EstadoMissaoFSM.REVISAO_OPERADOR:
            raise ErroTransicaoFSMInvalida(
                f"replanejar_estrategia exige estado REVISAO_OPERADOR (atual: {self.estado.value})."
            )
        fb = str(feedback_operador or "").strip()
        if len(fb) < 3:
            raise ErroValidacaoEstrategia("feedback_operador obrigatório para replanejamento.")
        if self.pacote_contexto is None or self.interpretacao is None:
            raise ErroTransicaoFSMInvalida("Contexto/interpretação ausentes para replanejamento.")

        est_anterior = self.estrategia
        versao_nova = max(1, self.versao_estrategia) + 1
        self._transitar(EstadoMissaoFSM.PLANEJAMENTO_ESTRATEGIA, f"replanejamento_v{versao_nova}")
        try:
            kwargs_r: Dict[str, Any] = {
                "versao": versao_nova,
                "estrategia_id": est_anterior.estrategia_id if est_anterior else "",
                "feedback_replanejamento": fb,
                "estrategia_anterior": est_anterior,
                "postura_forcada": self.postura_soberana,
                "timeout_s": timeout_s,
            }
            if deadline is not None:
                kwargs_r["deadline"] = deadline
            if contexto_memoria_coletiva is not None:
                kwargs_r["contexto_memoria_coletiva"] = contexto_memoria_coletiva
            est_nova = self.planejador.montar_estrategia(
                self.pacote_contexto,
                self.interpretacao,
                **kwargs_r,
            )
        except (ErroLLMPlanejadorIndisponivel, ErroValidacaoEstrategia) as exc:
            if isinstance(exc, ErroLLMPlanejadorIndisponivel):
                self.diagnostico_leitura = exc.diagnostico
            self.ultimo_erro = f"ERRO_REPLANEJAMENTO_V{versao_nova}: {exc}"
            # Restaura REVISAO_OPERADOR preservando estratégia anterior intacta
            self._transitar(EstadoMissaoFSM.REVISAO_OPERADOR, f"falha_replanejamento_v{versao_nova}")
            raise

        if self.postura_soberana in ("RED", "BLUE") and est_nova.postura != self.postura_soberana:
            est_nova = replace(est_nova, postura=self.postura_soberana)
        self.estrategia = est_nova
        self.versao_estrategia = est_nova.versao
        self.postura = self.postura_soberana if self.postura_soberana in ("RED", "BLUE") else est_nova.postura
        self.estrategia_sha256_atual = calcular_sha256_estrategia(est_nova)
        self.estrategia_sha256_aprovado = ""
        self.aprovado_em = ""
        self.ultimo_erro = ""
        self._transitar(
            EstadoMissaoFSM.PRE_FLIGHT_POLICY,
            f"replanejamento_v{est_nova.versao}_gerado:{self.estrategia_sha256_atual[:12]}",
        )
        return self.executar_preflight_policy()

    def aprovar_plano_arquivo_verificado(
        self,
        caminho_arquivo: str | Path,
        sha256_confirmado: str,
    ) -> SnapshotMissaoFSM:
        """
        Fluxo não-interativo determinístico (`--plano-arquivo <estrategia.json> --confirmar-hash <sha256>`):
        valida schema/DAG + digest SHA-256, executa `PRE_FLIGHT_POLICY` (`consumir_cota=False`)
        e libera `DESPACHO_SPORES` somente se tudo passar. Sem `--auto-aprovar`.
        """
        if self.estado in (
            EstadoMissaoFSM.CONCLUIDA,
            EstadoMissaoFSM.ABORTADA,
            EstadoMissaoFSM.DESPACHO_SPORES,
            EstadoMissaoFSM.CONSOLIDACAO_EVIDENCIAS,
        ):
            raise ErroTransicaoFSMInvalida(
                f"aprovar_plano_arquivo_verificado inválido no estado {self.estado.value}."
            )
        estrategia, sha_calc = carregar_e_validar_plano_aprovado(caminho_arquivo, sha256_confirmado)
        self.estrategia = estrategia
        self.versao_estrategia = estrategia.versao
        self.postura = estrategia.postura
        self.estrategia_sha256_atual = sha_calc
        self.estrategia_sha256_aprovado = ""
        self.aprovado_em = ""

        # Caminha estritamente pelos estados intermediários da FSM até PRE_FLIGHT_POLICY -> REVISAO_OPERADOR
        if self.estado == EstadoMissaoFSM.INGESTAO_CONTEXTO:
            self._transitar(EstadoMissaoFSM.INTERPRETACAO_LLM, "plano_arquivo_verificado_carregado")
        if self.estado == EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL:
            self._transitar(EstadoMissaoFSM.INTERPRETACAO_LLM, "plano_arquivo_verificado_carregado")
        if self.estado == EstadoMissaoFSM.INTERPRETACAO_LLM:
            self._transitar(EstadoMissaoFSM.PLANEJAMENTO_ESTRATEGIA, "plano_arquivo_verificado_carregado")
        if self.estado in (EstadoMissaoFSM.PLANEJAMENTO_ESTRATEGIA, EstadoMissaoFSM.REVISAO_OPERADOR):
            self._transitar(EstadoMissaoFSM.PRE_FLIGHT_POLICY, f"preflight_plano_arquivo:{sha_calc[:12]}")

        self.executar_preflight_policy()
        return self.aprovar_estrategia(sha_calc)

    def abortar(self, motivo: str = "Cancelado pelo operador") -> SnapshotMissaoFSM:
        """Encerra a missão limpo em `ABORTADA`, com 0 Spores despachados e estado persistido."""
        if self.estado in (EstadoMissaoFSM.CONCLUIDA, EstadoMissaoFSM.ABORTADA):
            return self.snapshot()
        self.estrategia_sha256_aprovado = ""
        self.aprovado_em = ""
        self._transitar(EstadoMissaoFSM.ABORTADA, motivo)
        return self.snapshot()

    def validar_pronto_para_despacho(self) -> None:
        """
        Guarda fail-closed invocada antes de qualquer criação/despacho de Spore (Fase 3):
        assegura estado `DESPACHO_SPORES` e integridade intacta do SHA-256 aprovado.
        """
        if self.estado != EstadoMissaoFSM.DESPACHO_SPORES:
            raise ErroAprovacaoEstrategia(
                f"Despacho bloqueado: missão em estado {self.estado.value} (esperado DESPACHO_SPORES)."
            )
        if self.estrategia is None:
            raise ErroAprovacaoEstrategia("Despacho bloqueado: nenhuma estratégia associada.")
        if not self.estrategia_sha256_aprovado:
            raise ErroAprovacaoEstrategia("Despacho bloqueado: estrategia_sha256_aprovado ausente.")
        sha_atual = calcular_sha256_estrategia(self.estrategia)
        if not hmac.compare_digest(sha_atual, self.estrategia_sha256_aprovado):
            raise ErroAprovacaoEstrategia(
                "Despacho bloqueado: estratégia foi alterada após aprovação "
                f"(aprovado={self.estrategia_sha256_aprovado[:16]}... atual={sha_atual[:16]}...)."
            )

    def formatar_resumo_revisao_terminal(self) -> str:
        """Formata painel legível para a etapa `REVISAO_OPERADOR` (CLI/Terminal)."""
        linhas = [
            f"=== REVISAO DE ESTRATEGIA — {self.missao_id} ===",
            f"Estado      : {self.estado.value} | Postura: {self.postura} | Versao: v{self.versao_estrategia}",
            f"SHA-256     : {self.estrategia_sha256_atual or '(nao gerado)'}",
        ]
        if self.estrategia is None:
            linhas.append("Estrategia  : (nenhuma estrategia gerada)")
            return "\n".join(linhas)

        orc = self.estrategia.orcamento_global
        env = self.estrategia.obter_envelope_mandato()
        linhas.append(
            f"Orcamento   : max_spores={orc.max_spores} | max_ondas={orc.max_ondas} | timeout_total={orc.timeout_total_s}s"
        )
        linhas.append(
            f"Envelope    : alvos={list(env.alvos_autorizados)} | portas={list(env.portas_autorizadas)} | "
            f"priv_max={env.nivel_privilegio_max.value} | max_ciclos_ooda={env.max_ciclos_ooda} | "
            f"max_passos_react_host={env.max_passos_react_host} | persistir_sintetizadas={env.persistir_sintetizadas}"
        )
        if self.hipoteses_pendentes_escalacao:
            linhas.append("Escalacoes Pendentes (Fora do Envelope):")
            for h_esc in self.hipoteses_pendentes_escalacao:
                linhas.append(
                    f"  - [{h_esc.hipotese_id}] {h_esc.casta_spore} -> {h_esc.alvo_recurso}"
                    f"{f':{h_esc.porta}' if h_esc.porta is not None else ''} "
                    f"({h_esc.motivo_fora_envelope}) | {h_esc.hipotese}"
                )
        if self.estrategia.racional_estrategico:
            linhas.append(f"Racional    : {self.estrategia.racional_estrategico}")
        linhas.append("Objetivos   :")
        for obj in self.estrategia.objetivos:
            linhas.append(f"  - [{obj.objetivo_id}] (P{obj.prioridade}) {obj.descricao}")
        linhas.append("DAG de Spores (ordenado por onda):")
        for t in self.estrategia.tarefas:
            deps = ",".join(t.depende_de) if t.depende_de else "-"
            if t.porta is None:
                alvo_fmt = t.alvo_recurso
            elif "://" in t.alvo_recurso:
                autoridade = t.alvo_recurso.split("://", 1)[1].split("/", 1)[0]
                alvo_fmt = t.alvo_recurso if f":{t.porta}" in autoridade else f"{t.alvo_recurso} (porta {t.porta})"
            elif t.alvo_recurso.endswith(f":{t.porta}"):
                alvo_fmt = t.alvo_recurso
            else:
                alvo_fmt = f"{t.alvo_recurso}:{t.porta}"
            estado_hab = "ON" if t.habilitada else "OFF"
            linhas.append(
                f"  - Onda {t.onda} | {t.tarefa_id} [{estado_hab}] {t.casta_spore.value} -> {alvo_fmt} "
                f"(ferr={t.ferramenta_policy_efetiva()}, deps={deps}) | Policy={t.preflight.status}"
                + (f" ({t.preflight.motivo_policy})" if t.preflight.motivo_policy else "")
            )
        linhas.append(
            f"Acao        : Para aprovar, confirme o hash completo '{self.estrategia_sha256_atual}' "
            "ou use editar/replanejar/abortar."
        )
        return "\n".join(linhas)
