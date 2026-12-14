"""
========================================================================================
HIVEMIND — DESPACHANTE CONTROLADO DE SPORES POR ONDAS (ADR-049)
Arquivo: Core/despachante_spores_missao.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Responsabilidades:
- Despachar exclusivamente estratégias aprovadas no estado `DESPACHO_SPORES` com
  integridade criptográfica `SHA-256` verificada (`fsm.validar_pronto_para_despacho()`);
- Reutilizar o Data Plane existente (`OrquestradorColoniaViva` + `SporeChassis` via
  `TarefaColonia.executor_campo` e `executar_lote_campo`) sem criar pools de threads
  paralelos fora do orquestrador;
- Executar ondas topológicas do DAG (`onda = 0, 1, ...`) respeitando `depende_de`,
  `orcamento_global.max_spores`, `orcamento_global.timeout_total_s` e cancelamento
  cooperativo (`stop_event`);
- Revalidar `PolicyEngine` fail-closed em runtime dentro de cada tarefa/Spore antes de
  qualquer I/O de rede ou subprocesso (defesa em profundidade contra revogação de regras
  após o Pre-Flight);
- Propagar evidências tipadas e redigidas por OPSEC (Regra 4) entre ondas através de
  `QuadroEvidenciasMissao`, sem vazar segredos nem alterar escopo fora da estratégia;
- Tratar `returncode=None` / timeouts sem `TypeError` e garantir encerramento limpo sem
  `ResourceWarning` nem vazamento de threads.
========================================================================================
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import logging
from pathlib import Path
import threading
import time
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from Core.analise_web_superficie import (
        MODO_WEB_BLOQUEADO,
        MODO_WEB_RAPIDA,
        analisar_superficie_web_alvo,
    )
    from Core.colonia_viva import OrquestradorColoniaViva, TarefaColonia
    from Core.escudo_simplex import DominioOperacional
    from Core.motor_host_declarativo import (
        HostProbeRunner,
        redigir_evidencia_host_opsec,
    )
    from Core.motor_missao_fsm import MotorMissaoFSM
    from Core.planejador_estrategia_missao import (
        CastaSporeMissao,
        TarefaSporePlanejada,
    )
    from Core.policy_engine import avaliar_politica_fail_closed
    from Core.terminal_harness import (
        CausaErroTerminal,
        ClassificacaoCausaEpigenetica,
        ResultadoExecucaoTerminal,
        TerminalToolHarness,
    )
    from Core.validacao_controlada import ValidadorControlado
except ImportError:
    from analise_web_superficie import (  # type: ignore
        MODO_WEB_BLOQUEADO,
        MODO_WEB_RAPIDA,
        analisar_superficie_web_alvo,
    )
    from colonia_viva import OrquestradorColoniaViva, TarefaColonia  # type: ignore
    from escudo_simplex import DominioOperacional  # type: ignore
    from motor_host_declarativo import (  # type: ignore
        HostProbeRunner,
        redigir_evidencia_host_opsec,
    )
    from motor_missao_fsm import MotorMissaoFSM  # type: ignore
    from planejador_estrategia_missao import (  # type: ignore
        CastaSporeMissao,
        TarefaSporePlanejada,
    )
    from policy_engine import avaliar_politica_fail_closed  # type: ignore
    from terminal_harness import (  # type: ignore
        CausaErroTerminal,
        ClassificacaoCausaEpigenetica,
        ResultadoExecucaoTerminal,
        TerminalToolHarness,
    )
    from validacao_controlada import ValidadorControlado  # type: ignore

logger = logging.getLogger("Hivemind.DespachanteSporesMissao")

STATUS_TAREFA_CONCLUIDA: str = "CONCLUIDA"
STATUS_TAREFA_BLOQUEADA_POLITICA: str = "BLOQUEADA_POLITICA"
STATUS_TAREFA_ERRO_CONEXAO: str = "ERRO_CONEXAO"
STATUS_TAREFA_FALHA_EXECUCAO: str = "FALHA_EXECUCAO"
STATUS_TAREFA_DEPENDENCIA_NAO_ATENDIDA: str = "DEPENDENCIA_NAO_ATENDIDA"
STATUS_TAREFA_DESABILITADA: str = "DESABILITADA"
STATUS_TAREFA_ABORTADA: str = "ABORTADA"
STATUS_TAREFA_TIMEOUT: str = "TIMEOUT"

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


def _agora_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _normalizar_rc_opcional(rc: Any) -> Optional[int]:
    if rc is None or isinstance(rc, bool):
        return None
    try:
        return int(rc)
    except (TypeError, ValueError):
        return None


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
    """Resultado imutável, tipado e OPSEC-redigido da execução de uma tarefa do DAG."""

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
    endpoints_js_descobertos: Tuple[str, ...] = ()
    formularios_descobertos: Tuple[Dict[str, Any], ...] = ()
    resumo_redigido: str = ""
    erro_redigido: str = ""
    spore_dna: str = ""
    evidencias_novas: int = 0
    depende_de_recebido: Tuple[str, ...] = ()
    contexto_propagado_chaves: Tuple[str, ...] = ()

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
            "endpoints_js_descobertos": list(self.endpoints_js_descobertos),
            "formularios_descobertos": [dict(f) for f in self.formularios_descobertos],
            "resumo_redigido": self.resumo_redigido,
            "erro_redigido": self.erro_redigido,
            "spore_dna": self.spore_dna,
            "evidencias_novas": int(self.evidencias_novas),
            "depende_de_recebido": list(self.depende_de_recebido),
            "contexto_propagado_chaves": list(self.contexto_propagado_chaves),
        }


@dataclass(frozen=True)
class ResultadoDespachoMissao:
    """Resumo consolidado do despacho por ondas da estratégia aprovada."""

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
        }


class QuadroEvidenciasMissao:
    """
    Quadro somente-anexo de evidências tipadas e redigidas por OPSEC (Regra 4)
    propagadas de forma controlada entre ondas do DAG, sem mutar o escopo aprovado.
    """

    def __init__(self, missao_id: str) -> None:
        self.missao_id = missao_id
        self._lock = threading.RLock()
        self._rotas_web_por_chave: Dict[str, List[str]] = {}
        self._endpoints_js_por_chave: Dict[str, List[str]] = {}
        self._formularios_por_chave: Dict[str, List[Dict[str, Any]]] = {}
        self._provas_por_chave: Dict[Tuple[str, str], ProvaMissaoConsolidada] = {}
        self._bloqueios: List[Dict[str, Any]] = []
        self._falhas_conexao: List[Dict[str, Any]] = []
        self._resumos_tarefas: Dict[str, Dict[str, Any]] = {}

    @staticmethod
    def _chave_alvo(alvo: str, porta: Optional[int]) -> str:
        a = str(alvo or "").strip().lower()
        return f"{a}:{int(porta)}" if porta is not None else a

    def registrar_resultado_tarefa(self, res: ResultadoTarefaSpore) -> None:
        chave = self._chave_alvo(res.alvo_recurso, res.porta)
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
            if res.endpoints_js_descobertos:
                dest_e = self._endpoints_js_por_chave.setdefault(chave, [])
                for ep in res.endpoints_js_descobertos:
                    ep_limpo = redigir_evidencia_host_opsec(str(ep), limite=200, colapsar_linhas=True)
                    if ep_limpo and ep_limpo not in dest_e and len(dest_e) < 128:
                        dest_e.append(ep_limpo)
            if res.formularios_descobertos:
                dest_f = self._formularios_por_chave.setdefault(chave, [])
                for fm in res.formularios_descobertos:
                    if len(dest_f) < 32:
                        dest_f.append(
                            {
                                "action": redigir_evidencia_host_opsec(str(fm.get("action") or "/"), limite=180, colapsar_linhas=True),
                                "method": str(fm.get("method") or "GET").upper()[:12],
                                "campos": [
                                    redigir_evidencia_host_opsec(str(c), limite=64, colapsar_linhas=True)
                                    for c in (fm.get("campos") or [])[:12]
                                ],
                            }
                        )
            for pv in res.provas_confirmadas:
                if pv.verificada and pv.evidencia_sha256:
                    self._provas_por_chave[(pv.endpoint_ou_sonda, pv.evidencia_sha256)] = pv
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
            endpoints_js = list(self._endpoints_js_por_chave.get(chave, ()))
            formularios = [dict(f) for f in self._formularios_por_chave.get(chave, ())]
            resumos_up = {
                tid: dict(self._resumos_tarefas[tid])
                for tid in depende_de
                if tid in self._resumos_tarefas
            }
            return {
                "rotas_descobertas": rotas,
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
                "endpoints_js_por_alvo": {k: list(v) for k, v in self._endpoints_js_por_chave.items()},
                "total_provas_confirmadas": len(self._provas_por_chave),
                "total_bloqueios_politica": len(self._bloqueios),
                "total_falhas_conexao": len(self._falhas_conexao),
                "resumos_tarefas": {k: dict(v) for k, v in self._resumos_tarefas.items()},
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
    Despachante controlado do Data Plane de Missões (ADR-049).

    Reutiliza exclusivamente `OrquestradorColoniaViva` + `SporeChassis` via `executor_campo`
    e `executar_lote_campo`, garantindo revalidação `PolicyEngine` fail-closed em runtime,
    isolamento de ondas do DAG e aborto cooperativo sem vazamento de recursos.
    """

    def __init__(
        self,
        *,
        policy_engine: Optional[Any],
        colonia: Optional[OrquestradorColoniaViva] = None,
        terminal_harness: Optional[TerminalToolHarness] = None,
        nythral_ml: Optional[Any] = None,
        murphy_ml: Optional[Any] = None,
        sintetizador_llm: Optional[Any] = None,
        ssh_configs_por_alvo: Optional[Mapping[str, Any]] = None,
        diretorio_sondas_web: Optional[Path] = None,
        diretorio_sondas_host: Optional[Path] = None,
    ) -> None:
        self.policy_engine = policy_engine
        self._colonia_externa = colonia
        self._harness_externo = terminal_harness
        self.nythral_ml = nythral_ml
        self.murphy_ml = murphy_ml
        self.sintetizador_llm = sintetizador_llm
        self.ssh_configs_por_alvo = dict(ssh_configs_por_alvo or {})
        self.diretorio_sondas_web = diretorio_sondas_web
        self.diretorio_sondas_host = diretorio_sondas_host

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

    def _revalidar_policy_runtime(self, tarefa: TarefaSporePlanejada) -> Tuple[bool, str]:
        """
        Revalidação fail-closed em runtime no `PolicyEngine` (sem dupla cobrança de cota,
        pois o executor subjacente consome a cota real ao abrir rede/processo).
        """
        permitido, motivo, _ = avaliar_politica_fail_closed(
            self.policy_engine,
            alvo_recurso=tarefa.alvo_recurso,
            ferramenta=tarefa.ferramenta_policy_efetiva(),
            porta=tarefa.porta,
            modo=tarefa.modo_policy_efetivo(),
            consumir_cota=False,
            auditar_negacao=True,
            acao_auditoria="MISSAO_SPORE_RUNTIME_BLOQUEADO",
            origem=f"despachante_spores_missao.{tarefa.tarefa_id}",
        )
        return permitido, motivo

    def _executar_tarefa_web_superficie(
        self,
        tarefa: TarefaSporePlanejada,
        contexto_up: Mapping[str, Any],
        stop_event: threading.Event,
        prazo_global: float,
    ) -> ResultadoTarefaSpore:
        t0 = time.monotonic()
        params = tarefa.parametros or {}
        usar_tls = bool(params.get("usar_tls", False))
        porta_eff = int(tarefa.porta) if tarefa.porta is not None else (443 if usar_tls else 80)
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
            tarefa.alvo_recurso,
            porta_eff,
            usar_tls=usar_tls,
            modo_web=modo_web,
            rotas_extras=tuple(rotas_extras[:32]),
            policy_engine=self.policy_engine,
            timeout_s=timeout_req,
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
        ev_novas = len(rotas_ok) + len(endpoints_js) + len(forms)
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
            )

        resumo_txt = (
            f"Superficie web mapeada em {tarefa.alvo_recurso}:{porta_eff}: "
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
            endpoints_js_descobertos=endpoints_js,
            formularios_descobertos=forms,
            resumo_redigido=redigir_evidencia_host_opsec(resumo_txt, limite=300, colapsar_linhas=True),
            evidencias_novas=ev_novas,
            depende_de_recebido=tarefa.depende_de,
            contexto_propagado_chaves=tuple(sorted(k for k, v in contexto_up.items() if v)),
        )

    def _executar_tarefa_web_validacao(
        self,
        tarefa: TarefaSporePlanejada,
        contexto_up: Mapping[str, Any],
        stop_event: threading.Event,
        prazo_global: float,
    ) -> ResultadoTarefaSpore:
        t0 = time.monotonic()
        params = tarefa.parametros or {}
        usar_tls = bool(params.get("usar_tls", False))
        porta_eff = int(tarefa.porta) if tarefa.porta is not None else (443 if usar_tls else 80)
        timeout_req = max(0.5, min(float(tarefa.orcamento.timeout_s), max(0.5, prazo_global - time.monotonic()), 15.0))

        rotas_up = list(contexto_up.get("rotas_descobertas") or [])
        endpoints_up = list(contexto_up.get("endpoints_js") or [])
        forms_up = list(contexto_up.get("formularios") or [])
        ctx_dossie: Dict[str, Any] = {
            "rotas_descobertas": rotas_up,
            "endpoints_api_ou_docs": endpoints_up,
            "formularios": forms_up,
        }
        dir_sondas_param = params.get("diretorio_sondas")
        dir_sondas = Path(str(dir_sondas_param)) if dir_sondas_param else self.diretorio_sondas_web
        usar_decl = bool(params.get("declarativo", True))

        val = ValidadorControlado(policy_engine=self.policy_engine, timeout_padrao_s=timeout_req)
        res_v = val.executar_verificacao(
            tarefa.alvo_recurso,
            porta_eff,
            usar_tls=usar_tls,
            rota_status=str(params.get("rota_status") or "/api/diag/status"),
            rota_config_js=str(params.get("rota_config_js") or "/static/app.js"),
            contexto_dossie=ctx_dossie,
            executar_sondas_declarativas=usar_decl,
            diretorio_sondas=dir_sondas,
            sintetizador_llm=self.sintetizador_llm,
            persistir_sintetizadas=False,
            nythral_ml=self.nythral_ml,
            murphy_ml=self.murphy_ml,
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
                        alvo=tarefa.alvo_recurso,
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

        resumo_txt = (
            f"Validacao web em {tarefa.alvo_recurso}:{porta_eff}: "
            f"provas_verificadas={len(provas)}, requisicoes={res_v.requisicoes_realizadas}, "
            f"rotas_upstream={len(rotas_up)}"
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
        )

    def _executar_tarefa_host_lpe(
        self,
        tarefa: TarefaSporePlanejada,
        contexto_up: Mapping[str, Any],
        harness: TerminalToolHarness,
        stop_event: threading.Event,
    ) -> ResultadoTarefaSpore:
        t0 = time.monotonic()
        params = tarefa.parametros or {}
        sonda_ids = params.get("sondas") or params.get("sonda_ids")
        sonda_ids_seq = [str(s) for s in sonda_ids] if isinstance(sonda_ids, list) and sonda_ids else None
        dir_param = params.get("diretorio")
        dir_host = Path(str(dir_param)) if dir_param else self.diretorio_sondas_host
        ssh_cfg = self.ssh_configs_por_alvo.get(tarefa.alvo_recurso)

        runner = HostProbeRunner(policy_engine=self.policy_engine, harness=harness)
        res_h = runner.executar_catalogo(
            alvo_recurso=tarefa.alvo_recurso,
            porta=tarefa.porta,
            ssh_config=ssh_cfg,
            diretorio=dir_host,
            sonda_ids=sonda_ids_seq,
            nythral_ml=self.nythral_ml,
            max_passos_react_host=0,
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
        for pv in res_h.provas:
            if getattr(pv, "verificada", False) and getattr(pv, "evidencia_sha256", ""):
                provas.append(
                    ProvaMissaoConsolidada(
                        prova_id=str(pv.prova_id or f"HOST-{tarefa.tarefa_id}-{pv.evidencia_sha256[:8]}"),
                        tarefa_id=tarefa.tarefa_id,
                        casta_spore=tarefa.casta_spore.value,
                        origem="HOST",
                        categoria=str(pv.categoria_lpe or pv.sonda_id),
                        severidade=str(pv.severidade or "ALTA").upper(),
                        alvo=tarefa.alvo_recurso,
                        porta=tarefa.porta,
                        endpoint_ou_sonda=str(pv.sonda_id),
                        evidencia_sha256=str(pv.evidencia_sha256),
                        amostra_redigida=redigir_evidencia_host_opsec(
                            str(pv.amostra_evidencia), limite=260, colapsar_linhas=True
                        ),
                        verificada=True,
                        coletado_em=str(pv.coletado_em or _agora_iso()),
                    )
                )

        resumo_txt = (
            f"Host declarativo em {tarefa.alvo_recurso}: sondas_executadas={res_h.sondas_executadas}, "
            f"provas_confirmadas={len(provas)}, erros_conexao={res_h.sondas_erro_conexao}"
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

    def _construir_tarefa_colonia(
        self,
        tarefa: TarefaSporePlanejada,
        *,
        postura: str,
        contexto_up: Dict[str, Any],
        harness: TerminalToolHarness,
        stop_event: threading.Event,
        prazo_global: float,
        caixa_resultados: Dict[str, ResultadoTarefaSpore],
        lock_caixa: threading.Lock,
    ) -> TarefaColonia:
        ferr_pol = tarefa.ferramenta_policy_efetiva()
        casta_chassis = _MAPA_CASTA_CHASSIS.get(tarefa.casta_spore, "batedor")
        dominio = _MAPA_DOMINIO_CASTA.get(tarefa.casta_spore, DominioOperacional.CLI_TERMINAL)
        timeout_t = max(0.5, min(float(tarefa.orcamento.timeout_s), max(0.5, prazo_global - time.monotonic())))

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
                )
                with lock_caixa:
                    caixa_resultados[tarefa.tarefa_id] = res_ab
                return {"sucesso": False, "concluido": True, "resumo": res_ab.resumo_redigido}

            # Revalidação fail-closed em runtime no PolicyEngine ANTES de qualquer rede/subprocesso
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

            if tarefa.casta_spore == CastaSporeMissao.SPORE_WEB_SUPERFICIE:
                res_exec = self._executar_tarefa_web_superficie(tarefa, contexto_up, stop_event, prazo_global)
            elif tarefa.casta_spore == CastaSporeMissao.SPORE_WEB_VALIDACAO:
                res_exec = self._executar_tarefa_web_validacao(tarefa, contexto_up, stop_event, prazo_global)
            elif tarefa.casta_spore == CastaSporeMissao.SPORE_HOST_LPE:
                res_exec = self._executar_tarefa_host_lpe(tarefa, contexto_up, harness, stop_event)
            else:
                res_exec = self._executar_tarefa_cli_recon(tarefa, contexto_up, harness, stop_event, prazo_global)

            res_com_dna = ResultadoTarefaSpore(
                **{**res_exec.__dict__, "spore_dna": dna_spore}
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
                comando=(ferr_pol, tarefa.alvo_recurso),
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
                flags_invalidas_detectadas=(),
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
            aprender_flags=False,
            casta=casta_chassis,
            postura=postura,
            missao_desc=f"{tarefa.tarefa_id}:{tarefa.casta_spore.value}@{tarefa.alvo_recurso}",
            executor_campo=_executor_campo,
        )

    def _persistir_resultados_tarefas_db(
        self,
        fsm: MotorMissaoFSM,
        resultados_por_id: Mapping[str, ResultadoTarefaSpore],
    ) -> None:
        if fsm.estrategia is None or fsm.versao_estrategia <= 0:
            return
        agora = _agora_iso()
        linhas: List[Dict[str, Any]] = []
        for t in fsm.estrategia.tarefas:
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

    def despachar(
        self,
        fsm: MotorMissaoFSM,
        *,
        stop_event: Optional[threading.Event] = None,
        callback_evento: Optional[Callable[[Dict[str, Any]], None]] = None,
    ) -> ResultadoDespachoMissao:
        """
        Executa todas as ondas da estratégia aprovada através de `OrquestradorColoniaViva` +
        `SporeChassis`. Bloqueia fail-closed se a missão não estiver em `DESPACHO_SPORES`
        ou se o SHA-256 da estratégia divergir de `estrategia_sha256_aprovado`.
        """
        # 1. Portão criptográfico e de estado obrigatório (zero execução se falhar!)
        fsm.validar_pronto_para_despacho()
        assert fsm.estrategia is not None

        t0_global = time.monotonic()
        estrategia = fsm.estrategia
        sha_aprovado = fsm.estrategia_sha256_aprovado
        stop_ev = stop_event if stop_event is not None else threading.Event()
        prazo_global = t0_global + float(estrategia.orcamento_global.timeout_total_s)
        max_spores_est = max(1, int(estrategia.orcamento_global.max_spores))

        quadro = QuadroEvidenciasMissao(fsm.missao_id)
        resultados_por_id: Dict[str, ResultadoTarefaSpore] = {}

        # Agrupa tarefas por onda topológica preservando ordem canônica
        ondas_map: Dict[int, List[TarefaSporePlanejada]] = {}
        for t in estrategia.tarefas:
            ondas_map.setdefault(int(t.onda), []).append(t)

        colonia_gerenciada = False
        colonia = self._colonia_externa
        harness_eff = self._harness_externo
        if colonia is None:
            ctx_col = _ContextoColoniaGerenciada(
                db_gateway=fsm.db_gateway,
                policy_engine=self.policy_engine,
                terminal_harness=harness_eff,
            )
            harness_eff = ctx_col.terminal_harness
            colonia = OrquestradorColoniaViva(ctx_col, harness=harness_eff)
            colonia.iniciar()
            colonia_gerenciada = True
        else:
            if harness_eff is None:
                harness_eff = getattr(colonia, "_harness", None) or TerminalToolHarness(
                    db_gateway=fsm.db_gateway,
                    policy_engine=self.policy_engine,
                )

        abortada = False
        motivo_aborto = ""
        ondas_executadas = 0

        try:
            for onda_idx in sorted(ondas_map.keys()):
                tarefas_onda = ondas_map[onda_idx]
                if stop_ev.is_set():
                    abortada = True
                    motivo_aborto = "Aborto cooperativo solicitado pelo operador antes da onda."
                    for t_pend in tarefas_onda:
                        resultados_por_id[t_pend.tarefa_id] = ResultadoTarefaSpore(
                            tarefa_id=t_pend.tarefa_id,
                            onda=t_pend.onda,
                            casta_spore=t_pend.casta_spore.value,
                            ferramenta=t_pend.ferramenta_policy_efetiva(),
                            alvo_recurso=t_pend.alvo_recurso,
                            porta=t_pend.porta,
                            status_execucao=STATUS_TAREFA_ABORTADA,
                            sucesso=False,
                            permitido_politica=True,
                            returncode=None,
                            resumo_redigido=motivo_aborto,
                            depende_de_recebido=t_pend.depende_de,
                        )
                    continue

                if time.monotonic() >= prazo_global:
                    abortada = True
                    motivo_aborto = f"Orçamento global timeout_total_s={estrategia.orcamento_global.timeout_total_s}s excedido."
                    for t_pend in tarefas_onda:
                        resultados_por_id[t_pend.tarefa_id] = ResultadoTarefaSpore(
                            tarefa_id=t_pend.tarefa_id,
                            onda=t_pend.onda,
                            casta_spore=t_pend.casta_spore.value,
                            ferramenta=t_pend.ferramenta_policy_efetiva(),
                            alvo_recurso=t_pend.alvo_recurso,
                            porta=t_pend.porta,
                            status_execucao=STATUS_TAREFA_TIMEOUT,
                            sucesso=False,
                            permitido_politica=True,
                            returncode=None,
                            erro_redigido=motivo_aborto,
                            depende_de_recebido=t_pend.depende_de,
                        )
                    continue

                ondas_executadas += 1
                self._emitir_evento(
                    callback_evento,
                    {
                        "tipo": "onda_iniciada",
                        "missao_id": fsm.missao_id,
                        "onda": onda_idx,
                        "tarefas": [t.tarefa_id for t in tarefas_onda],
                    },
                )

                prontas_onda: List[Tuple[TarefaSporePlanejada, Dict[str, Any]]] = []
                for t in tarefas_onda:
                    if not t.habilitada:
                        r_des = ResultadoTarefaSpore(
                            tarefa_id=t.tarefa_id,
                            onda=t.onda,
                            casta_spore=t.casta_spore.value,
                            ferramenta=t.ferramenta_policy_efetiva(),
                            alvo_recurso=t.alvo_recurso,
                            porta=t.porta,
                            status_execucao=STATUS_TAREFA_DESABILITADA,
                            sucesso=False,
                            permitido_politica=False,
                            motivo_politica="TAREFA_DESABILITADA_OPERADOR",
                            returncode=None,
                            depende_de_recebido=t.depende_de,
                        )
                        resultados_por_id[t.tarefa_id] = r_des
                        quadro.registrar_resultado_tarefa(r_des)
                        continue

                    deps_falhas = [
                        f"{d}:{resultados_por_id[d].status_execucao}"
                        for d in t.depende_de
                        if d not in resultados_por_id or resultados_por_id[d].status_execucao != STATUS_TAREFA_CONCLUIDA
                    ]
                    if deps_falhas:
                        r_dep = ResultadoTarefaSpore(
                            tarefa_id=t.tarefa_id,
                            onda=t.onda,
                            casta_spore=t.casta_spore.value,
                            ferramenta=t.ferramenta_policy_efetiva(),
                            alvo_recurso=t.alvo_recurso,
                            porta=t.porta,
                            status_execucao=STATUS_TAREFA_DEPENDENCIA_NAO_ATENDIDA,
                            sucesso=False,
                            permitido_politica=True,
                            returncode=None,
                            erro_redigido=f"Pré-requisitos não concluídos: {', '.join(deps_falhas)}",
                            depende_de_recebido=t.depende_de,
                        )
                        resultados_por_id[t.tarefa_id] = r_dep
                        quadro.registrar_resultado_tarefa(r_dep)
                        continue

                    ctx_up = quadro.obter_contexto_para_tarefa(t.alvo_recurso, t.porta, t.depende_de)
                    prontas_onda.append((t, ctx_up))

                # Sub-lotes limitados a orcamento_global.max_spores (respeitando teto da estratégia)
                for idx_lote in range(0, len(prontas_onda), max_spores_est):
                    sub_lote = prontas_onda[idx_lote : idx_lote + max_spores_est]
                    caixa_lote: Dict[str, ResultadoTarefaSpore] = {}
                    lock_caixa = threading.Lock()
                    tarefas_col: List[TarefaColonia] = [
                        self._construir_tarefa_colonia(
                            t,
                            postura=estrategia.postura,
                            contexto_up=ctx_up,
                            harness=harness_eff,
                            stop_event=stop_ev,
                            prazo_global=prazo_global,
                            caixa_resultados=caixa_lote,
                            lock_caixa=lock_caixa,
                        )
                        for t, ctx_up in sub_lote
                    ]
                    restante_lote = max(0.5, prazo_global - time.monotonic())
                    lote_out = colonia.executar_lote_campo(
                        tarefas_col,
                        timeout_lote_s=restante_lote,
                        stop_event=stop_ev,
                    )

                    for (t, _), (res_term, extra_c) in zip(sub_lote, lote_out):
                        with lock_caixa:
                            r_cap = caixa_lote.get(t.tarefa_id)
                        if r_cap is None:
                            # Cancelamento ou timeout antes de entrar no executor_campo
                            sp_info = extra_c.get("spore_ciclo") if isinstance(extra_c.get("spore_ciclo"), Mapping) else {}
                            eh_ab = stop_ev.is_set() or "ABORTADO_OPERADOR" in (res_term.stderr or "")
                            r_cap = ResultadoTarefaSpore(
                                tarefa_id=t.tarefa_id,
                                onda=t.onda,
                                casta_spore=t.casta_spore.value,
                                ferramenta=t.ferramenta_policy_efetiva(),
                                alvo_recurso=t.alvo_recurso,
                                porta=t.porta,
                                status_execucao=STATUS_TAREFA_ABORTADA if eh_ab else STATUS_TAREFA_TIMEOUT,
                                sucesso=False,
                                permitido_politica=(not getattr(res_term, "bloqueado_por_politica", False)),
                                returncode=_normalizar_rc_opcional(res_term.returncode),
                                duracao_ms=float(res_term.duracao_ms or 0.0),
                                erro_redigido=redigir_evidencia_host_opsec(
                                    res_term.stderr or "Execução interrompida.", limite=220, colapsar_linhas=True
                                ),
                                spore_dna=str(sp_info.get("dna") or ""),
                                depende_de_recebido=t.depende_de,
                            )
                        resultados_por_id[t.tarefa_id] = r_cap
                        quadro.registrar_resultado_tarefa(r_cap)
                        self._emitir_evento(
                            callback_evento,
                            {
                                "tipo": "tarefa_concluida",
                                "missao_id": fsm.missao_id,
                                "tarefa_id": t.tarefa_id,
                                "onda": t.onda,
                                "status": r_cap.status_execucao,
                                "provas": len(r_cap.provas_confirmadas),
                                "spore_dna": r_cap.spore_dna,
                            },
                        )

                    if stop_ev.is_set():
                        abortada = True
                        motivo_aborto = "Aborto cooperativo durante execução de onda."
                        break

                # Persiste progresso da onda na thread do Control Plane (zero SQLite em worker Spore)
                self._persistir_resultados_tarefas_db(fsm, resultados_por_id)
        finally:
            if colonia_gerenciada and colonia is not None:
                colonia.parar(aguardar_s=5.0)

        resultados_ord = tuple(
            resultados_por_id[t.tarefa_id]
            for t in estrategia.tarefas
            if t.tarefa_id in resultados_por_id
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
        )
