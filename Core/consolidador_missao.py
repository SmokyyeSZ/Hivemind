"""
========================================================================================
HIVEMIND — CONSOLIDADOR DE MISSÃO & GUARDA ANTI-CONTRADIÇÃO (ADR-049)
Arquivo: Core/consolidador_missao.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Responsabilidades:
- Consolidar provas criptográficas `SHA-256` confirmadas (Web, Host, CLI), bloqueios
  de `PolicyEngine`, falhas de conexão/transporte e resultados negativos de um
  `ResultadoDespachoMissao`;
- Aplicar guarda determinística anti-contradição no nível da missão inteira
  (`detectar_contradicao_conclusao_missao` / `reconciliar_conclusao_com_evidencias_missao`),
  impedindo que a conclusão final:
    1. negue ou contradiga provas `SHA-256` confirmadas; ou
    2. declare "alvo limpo / seguro" quando tarefas críticas falharam por bloqueio de
       política, erro de conexão ou aborto cooperativo;
- Finalizar formalmente a FSM (`DESPACHO_SPORES` -> `CONSOLIDACAO_EVIDENCIAS` ->
  `CONCLUIDA`, ou `DESPACHO_SPORES` -> `ABORTADA` em cancelamento cooperativo);
- Registrar feedback limpo e deduplicado na Tríade ML (sem recompensar tarefas bloqueadas,
  falhas de conexão ou passos sem evidência nova);
- Opcionalmente persistir resumo consolidado em `dossie_servidores_alvo` preservando
  estritamente as `15` colunas existentes e redação OPSEC (Regra 4).
========================================================================================
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
import json
import logging
import re
import sqlite3
import threading
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple
import unicodedata

try:
    from Core.coordenador_triade_ml import (
        ContextoFerramentaML,
        EstadoSituacionalAlvo,
    )
    from Core.despachante_spores_missao import (
        OODATraceEntry,
        ProvaMissaoConsolidada,
        ResultadoDespachoMissao,
        ResultadoTarefaSpore,
        STATUS_TAREFA_ABORTADA,
        STATUS_TAREFA_BLOQUEADA_POLITICA,
        STATUS_TAREFA_CONCLUIDA,
        STATUS_TAREFA_DESABILITADA,
        STATUS_TAREFA_ERRO_CONEXAO,
    )
    from Core.memoria_nemori_amem import (
        OrcamentoNemoriAMEM,
        PipelineMemoriaNemoriAMEM,
        RepositorioNotasAMEMPort,
    )
    from Core.motor_host_declarativo import redigir_evidencia_host_opsec
    from Core.motor_missao_fsm import (
        ErroTransicaoFSMInvalida,
        EstadoMissaoFSM,
        MotorMissaoFSM,
    )
except ImportError:
    from coordenador_triade_ml import (  # type: ignore
        ContextoFerramentaML,
        EstadoSituacionalAlvo,
    )
    from despachante_spores_missao import (  # type: ignore
        OODATraceEntry,
        ProvaMissaoConsolidada,
        ResultadoDespachoMissao,
        ResultadoTarefaSpore,
        STATUS_TAREFA_ABORTADA,
        STATUS_TAREFA_BLOQUEADA_POLITICA,
        STATUS_TAREFA_CONCLUIDA,
        STATUS_TAREFA_DESABILITADA,
        STATUS_TAREFA_ERRO_CONEXAO,
    )
    from memoria_nemori_amem import (  # type: ignore
        OrcamentoNemoriAMEM,
        PipelineMemoriaNemoriAMEM,
        RepositorioNotasAMEMPort,
    )
    from motor_host_declarativo import redigir_evidencia_host_opsec  # type: ignore
    from motor_missao_fsm import (  # type: ignore
        ErroTransicaoFSMInvalida,
        EstadoMissaoFSM,
        MotorMissaoFSM,
    )

logger = logging.getLogger("Hivemind.ConsolidadorMissao")

_PESO_SEVERIDADE_MISSAO: Dict[str, float] = {
    "CRITICA": 0.35,
    "ALTA": 0.25,
    "MEDIA": 0.14,
    "BAIXA": 0.06,
    "INFO": 0.0,
}

_RE_EXPRESSOES_POSITIVAS_SEGURAS = re.compile(
    r"\b(?:sem\s+senha|sem\s+autenticacao|sem\s+restric[a-z]+|sem\s+protecao|"
    r"nao[- ]?interativ[oa]|without\s+password|nopasswd)\b",
    re.IGNORECASE,
)

_RE_NEGACAO_GLOBAL_MISSAO = re.compile(
    r"\b(?:"
    r"nenhum(?:a)?\s+(?:vulnerabilidade|achado|falha|prova|vetor|risco|exposicao|evidencia)|"
    r"nao\s+(?:foram\s+)?(?:encontrad[oa]s?|identificad[oa]s?|detectad[oa]s?|confirmad[oa]s?|houve|ha|existem?)\s+"
    r"(?:nenhum(?:a)?\s+)?(?:vulnerabilidade|achado|falha|prova|vetor|risco|evidencia)|"
    r"sem\s+(?:vulnerabilidades?|achados?|falhas?|riscos?|vetores?|provas?|evidencias?)|"
    r"alvo\s+(?:esta\s+)?(?:completamente\s+)?(?:limpo|seguro)|"
    r"sistema\s+(?:esta\s+)?(?:completamente\s+)?(?:limpo|seguro)|"
    r"auditoria\s+(?:esta\s+)?limpa|"
    r"no\s+(?:vulnerabilities|findings|issues|risks|exploitable\s+vectors?)\s+(?:found|detected|confirmed)|"
    r"target\s+is\s+(?:clean|secure)"
    r")\b",
    re.IGNORECASE,
)

_RE_NEGACAO_CLAUSULA = re.compile(
    r"\b(?:nao\s+(?:possui|tem|ha|existe|existem|foram\s+encontrad[oa]s?|apresenta|contem|foi\s+confirmad[oa])|"
    r"nenhum(?:a)?|ausencia\s+de|inexistencia\s+de|sem\s+|no\s+|does\s+not\s+have|without\s+any)\b",
    re.IGNORECASE,
)

_TERMOS_CATEGORIA_MISSAO: Dict[str, Tuple[str, ...]] = {
    "IDOR": ("idor", "bola", "isolamento", "controle de acesso", "basket"),
    "MASS_ASSIGNMENT": ("mass assignment", "atribuicao em massa", "privilegio"),
    "AUTENTICACAO": ("autenticacao", "sessao", "login", "token", "auth"),
    "EXPOSICAO": ("prometheus", "metrics", "telemetria", "exposicao", "api"),
    "SUID": ("suid", "sgid", "binario"),
    "SUDO": ("sudo", "nopasswd", "ld_preload"),
    "PERMISSOES": ("/etc/passwd", "/etc/shadow", "permissao", "gravavel", "socket"),
    "CRON": ("cron", "systemd", "agendamento"),
    "CAPABILITY": ("cap_setuid", "capability", "capabilities", "getcap"),
}


def _agora_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _normalizar_ascii_lower(texto: str) -> str:
    norm = unicodedata.normalize("NFKD", str(texto or ""))
    sem_acento = "".join(ch for ch in norm if not unicodedata.combining(ch))
    return sem_acento.lower()


def formatar_trace_ooda_ascii(
    trace_ooda: Sequence[OODATraceEntry | Mapping[str, Any]],
) -> str:
    """
    Renderiza linha-a-linha em ASCII limpo e OPSEC-redigido (Regra 4) o trace auditável
    de decisão OODA (`hipótese -> ação -> evidência -> tríade ML -> decisão`).
    """
    if not trace_ooda:
        return "(sem registros OODA)"
    linhas: List[str] = []
    for item in trace_ooda:
        d = item.to_dict() if isinstance(item, OODATraceEntry) else dict(item)
        ciclo = int(d.get("ciclo", 0) or 0)
        hid = str(d.get("hipotese_id") or "H-?")
        hip = redigir_evidencia_host_opsec(str(d.get("hipotese") or ""), limite=120, colapsar_linhas=True)
        acao = str(d.get("acao") or "ACAO")
        cf = redigir_evidencia_host_opsec(str(d.get("casta_ferramenta") or "-"), limite=64, colapsar_linhas=True)
        ap = redigir_evidencia_host_opsec(str(d.get("alvo_porta") or "-"), limite=64, colapsar_linhas=True)
        ev = redigir_evidencia_host_opsec(str(d.get("evidencia_resumo") or "-"), limite=140, colapsar_linhas=True)
        sha = str(d.get("evidencia_sha256") or "").strip()
        sha_tag = f" [sha256={sha[:12]}]" if sha else ""
        tri = d.get("triade_ml") if isinstance(d.get("triade_ml"), Mapping) else {}
        tri_partes: List[str] = []
        if "yuki_score" in tri:
            tri_partes.append(f"yuki={tri['yuki_score']}")
        if "nythral_b_nov" in tri:
            tri_partes.append(f"ny_bnov={tri['nythral_b_nov']}")
        if "murphy_perfil" in tri:
            tri_partes.append(f"murphy={tri['murphy_perfil']}")
        if "murphy_delay_s" in tri:
            tri_partes.append(f"delay={tri['murphy_delay_s']}s")
        if "max_spores_efetivo" in tri:
            tri_partes.append(f"spores={tri['max_spores_efetivo']}")
        tri_txt = f" | triade({','.join(tri_partes)})" if tri_partes else ""
        dec = str(d.get("decisao_seguinte") or "-")
        mot = redigir_evidencia_host_opsec(str(d.get("motivo_decisao") or "-"), limite=120, colapsar_linhas=True)
        env_tag = "OK" if bool(d.get("dentro_envelope", True)) else "FORA_ENVELOPE"
        linhas.append(
            f"[C{ciclo:02d}] {hid} | {hip} -> {acao}({cf}@{ap}) -> ev={ev}{sha_tag}"
            f"{tri_txt} -> DECISAO={dec} ({mot}) [ENVELOPE={env_tag}]"
        )
    return "\n".join(linhas)


@dataclass(frozen=True)
class ResultadoConsolidacaoMissao:
    """Relatório final consolidado da missão, ancorado em provas SHA-256, trace OODA e OPSEC Regra 4."""

    missao_id: str
    estado_final_fsm: str
    status_consolidado: str  # PROVAS_CONFIRMADAS | PARCIAL_COM_BLOQUEIOS | SEM_ACHADOS_CONFIRMADOS | PAUSADA_ESCALACAO_ENVELOPE | ABORTADA
    provas_confirmadas: Tuple[ProvaMissaoConsolidada, ...]
    total_provas_confirmadas: int
    total_bloqueios_politica: int
    total_falhas_conexao: int
    total_tarefas_concluidas: int
    total_tarefas_falhas: int
    risco_estimado: float
    conclusao_final: str
    foi_reconciliada_anti_contradicao: bool
    motivo_reconciliacao: str
    feedback_ml_registrado: int
    dossie_id: Optional[int]
    criado_em: str
    ciclos_ooda_executados: int = 0
    motivo_parada_ooda: str = ""
    trace_ooda: Tuple[Dict[str, Any], ...] = ()
    trace_ooda_ascii: str = ""
    grafo_hipoteses: Tuple[Dict[str, Any], ...] = ()
    hipoteses_pendentes_escalacao: Tuple[Dict[str, Any], ...] = ()
    episodios_memoria_registrados: int = 0
    skills_voyager_promovidas: int = 0
    notas_atomicas_destiladas: int = 0
    links_amem_criados: int = 0
    notas_amem_evoluidas: int = 0
    resumo_nemori_amem: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "missao_id": self.missao_id,
            "estado_final_fsm": self.estado_final_fsm,
            "status_consolidado": self.status_consolidado,
            "provas_confirmadas": [p.to_dict() for p in self.provas_confirmadas],
            "total_provas_confirmadas": int(self.total_provas_confirmadas),
            "total_bloqueios_politica": int(self.total_bloqueios_politica),
            "total_falhas_conexao": int(self.total_falhas_conexao),
            "total_tarefas_concluidas": int(self.total_tarefas_concluidas),
            "total_tarefas_falhas": int(self.total_tarefas_falhas),
            "risco_estimado": round(float(self.risco_estimado), 4),
            "conclusao_final": self.conclusao_final,
            "foi_reconciliada_anti_contradicao": bool(self.foi_reconciliada_anti_contradicao),
            "motivo_reconciliacao": self.motivo_reconciliacao,
            "feedback_ml_registrado": int(self.feedback_ml_registrado),
            "dossie_id": self.dossie_id,
            "criado_em": self.criado_em,
            "ciclos_ooda_executados": int(self.ciclos_ooda_executados),
            "motivo_parada_ooda": self.motivo_parada_ooda,
            "trace_ooda": [dict(t) for t in self.trace_ooda],
            "trace_ooda_ascii": self.trace_ooda_ascii,
            "grafo_hipoteses": [dict(g) for g in self.grafo_hipoteses],
            "hipoteses_pendentes_escalacao": [dict(h) for h in self.hipoteses_pendentes_escalacao],
            "episodios_memoria_registrados": int(self.episodios_memoria_registrados),
            "skills_voyager_promovidas": int(self.skills_voyager_promovidas),
            "notas_atomicas_destiladas": int(self.notas_atomicas_destiladas),
            "links_amem_criados": int(self.links_amem_criados),
            "notas_amem_evoluidas": int(self.notas_amem_evoluidas),
            "resumo_nemori_amem": dict(self.resumo_nemori_amem) if self.resumo_nemori_amem is not None else None,
        }


def _extrair_termos_provas_confirmadas(
    provas_confirmadas: Sequence[ProvaMissaoConsolidada],
) -> List[Tuple[str, str]]:
    termos: List[Tuple[str, str]] = []
    vistos: Set[Tuple[str, str]] = set()
    for pv in provas_confirmadas:
        if not pv.verificada or not pv.evidencia_sha256:
            continue
        bloco = _normalizar_ascii_lower(
            f"{pv.categoria} {pv.origem} {pv.endpoint_ou_sonda} {pv.amostra_redigida}"
        )
        for cat_chave, palavras in _TERMOS_CATEGORIA_MISSAO.items():
            if any(pal in bloco for pal in palavras):
                for pal in palavras:
                    par = (cat_chave, pal)
                    if par not in vistos:
                        vistos.add(par)
                        termos.append(par)
        cat_raw = _normalizar_ascii_lower(pv.categoria).strip()
        if len(cat_raw) >= 4:
            par_c = (pv.categoria, cat_raw)
            if par_c not in vistos:
                vistos.add(par_c)
                termos.append(par_c)
    return termos


def detectar_contradicao_conclusao_missao(
    conclusao_proposta: str,
    *,
    provas_confirmadas: Sequence[ProvaMissaoConsolidada] = (),
    bloqueios_politica: Sequence[Mapping[str, Any]] = (),
    falhas_conexao: Sequence[Mapping[str, Any]] = (),
    abortada: bool = False,
    escalada_operador: bool = False,
) -> Tuple[bool, str]:
    """
    Detector determinístico anti-contradição no nível da missão (ADR-049 / ADR-052):
    1. Com provas SHA-256 confirmadas: bloqueia negações globais ou negações de categorias
       específicas já confirmadas;
    2. Sem provas, mas com bloqueios de política, falhas de conexão, escalação pendente
       ou aborto cooperativo: bloqueia afirmações enganosas de "alvo limpo / sistema seguro".
    """
    txt_norm = _normalizar_ascii_lower(conclusao_proposta)
    if not txt_norm.strip():
        return False, ""

    txt_limpo = _RE_EXPRESSOES_POSITIVAS_SEGURAS.sub(" ", txt_norm)
    clausulas = [
        cl.strip()
        for cl in re.split(r"[.;!\n]+|,\s*(?:mas|porem|contudo|entretanto|todavia|however|but)\b", txt_limpo)
        if cl.strip()
    ]

    provas_ok = [p for p in provas_confirmadas if p.verificada and bool(p.evidencia_sha256)]
    if provas_ok:
        for cl in clausulas:
            if _RE_NEGACAO_GLOBAL_MISSAO.search(cl):
                return True, "negacao_global_com_provas_confirmadas"

        termos_conf = _extrair_termos_provas_confirmadas(provas_ok)
        for cl in clausulas:
            if not _RE_NEGACAO_CLAUSULA.search(cl):
                continue
            for cat_ref, termo in termos_conf:
                if termo in cl:
                    return True, f"negacao_categoria_confirmada:{cat_ref}:{termo}"
        return False, ""

    if bloqueios_politica or falhas_conexao or abortada or escalada_operador:
        for cl in clausulas:
            if _RE_NEGACAO_GLOBAL_MISSAO.search(cl):
                return True, "falso_cenario_limpo_com_bloqueios_ou_falhas"

    return False, ""


def _resumir_evidencias_missao_factual(
    *,
    provas_confirmadas: Sequence[ProvaMissaoConsolidada],
    bloqueios_politica: Sequence[Mapping[str, Any]],
    falhas_conexao: Sequence[Mapping[str, Any]],
    total_concluidas: int,
    abortada: bool,
    motivo_aborto: str,
    escalada_operador: bool = False,
    total_escalacoes: int = 0,
) -> str:
    partes: List[str] = []
    provas_ok = [p for p in provas_confirmadas if p.verificada and bool(p.evidencia_sha256)]
    if provas_ok:
        itens = [
            f"[{p.origem}/{p.severidade}] {p.categoria} em {p.alvo}"
            f"{f':{p.porta}' if p.porta is not None else ''} ({p.endpoint_ou_sonda}, sha256={p.evidencia_sha256[:12]})"
            for p in provas_ok[:6]
        ]
        extra = f" (+{len(provas_ok) - 6} prova(s))" if len(provas_ok) > 6 else ""
        partes.append(f"{len(provas_ok)} prova(s) SHA-256 confirmada(s): " + "; ".join(itens) + extra)
    if bloqueios_politica:
        tids_b = ", ".join(str(b.get("tarefa_id") or "?") for b in bloqueios_politica[:5])
        partes.append(f"{len(bloqueios_politica)} tarefa(s) bloqueada(s) pelo PolicyEngine ({tids_b})")
    if falhas_conexao:
        tids_c = ", ".join(str(f.get("tarefa_id") or "?") for f in falhas_conexao[:5])
        partes.append(f"{len(falhas_conexao)} falha(s) de conexao/transporte ({tids_c})")
    if escalada_operador:
        partes.append(
            f"missao pausada em REVISAO_OPERADOR por escalacao fail-closed fora do Envelope "
            f"({max(1, int(total_escalacoes))} hipotese(s) aguardando nova aprovacao SHA-256)"
        )
    if abortada:
        partes.append(f"execucao interrompida cooperativamente ({motivo_aborto or 'aborto operador'})")
    if not partes:
        partes.append(
            f"Missao executada com {total_concluidas} tarefa(s) concluida(s) e 0 provas criticas confirmadas no escopo avaliado."
        )
    return redigir_evidencia_host_opsec(" | ".join(partes), limite=600, colapsar_linhas=True)


def reconciliar_conclusao_com_evidencias_missao(
    conclusao_proposta: str,
    *,
    provas_confirmadas: Sequence[ProvaMissaoConsolidada] = (),
    bloqueios_politica: Sequence[Mapping[str, Any]] = (),
    falhas_conexao: Sequence[Mapping[str, Any]] = (),
    total_concluidas: int = 0,
    abortada: bool = False,
    motivo_aborto: str = "",
    escalada_operador: bool = False,
    total_escalacoes: int = 0,
) -> Tuple[str, bool, str]:
    """
    Garante fidelidade factual da conclusão final da missão sob OPSEC (Regra 4):
    se a conclusão proposta contradisser provas SHA-256 confirmadas ou mascarar bloqueios/falhas/
    escalações como "alvo limpo", reconcilia deterministicamente com o resumo factual das evidências.
    """
    proposta_red = redigir_evidencia_host_opsec(conclusao_proposta or "", limite=600, colapsar_linhas=True)
    contradiz, motivo_c = detectar_contradicao_conclusao_missao(
        proposta_red,
        provas_confirmadas=provas_confirmadas,
        bloqueios_politica=bloqueios_politica,
        falhas_conexao=falhas_conexao,
        abortada=abortada,
        escalada_operador=escalada_operador,
    )
    resumo_factual = _resumir_evidencias_missao_factual(
        provas_confirmadas=provas_confirmadas,
        bloqueios_politica=bloqueios_politica,
        falhas_conexao=falhas_conexao,
        total_concluidas=total_concluidas,
        abortada=abortada,
        motivo_aborto=motivo_aborto,
        escalada_operador=escalada_operador,
        total_escalacoes=total_escalacoes,
    )
    if contradiz:
        return (
            f"Conclusao reconciliada com evidencias reais (descartada sintese contraditoria [{motivo_c}]): {resumo_factual}",
            True,
            motivo_c,
        )
    if not proposta_red:
        return resumo_factual, False, ""
    return proposta_red, False, ""


class ConsolidadorMissao:
    """
    Consolidador oficial de missões estratégicas (ADR-049):
    - Aplica guarda anti-contradição sobre sínteses propostas;
    - Atualiza a FSM (`CONSOLIDACAO_EVIDENCIAS -> CONCLUIDA` ou `ABORTADA`);
    - Registra feedback limpo e deduplicado na Tríade ML;
    - Opcionalmente persiste dossiê preservando exatamente as 15 colunas de `dossie_servidores_alvo`.
    """

    def __init__(
        self,
        *,
        coordenador_ml: Optional[Any] = None,
        memoria_coletiva: Optional[Any] = None,
        llm_gateway_nemori: Optional[Any] = None,
        habilitar_nemori_amem: bool = True,
        habilitar_llm_nemori: bool = False,
        orcamento_nemori: Optional[OrcamentoNemoriAMEM] = None,
    ) -> None:
        self.coordenador_ml = coordenador_ml
        self.memoria_coletiva = memoria_coletiva
        self.llm_gateway_nemori = llm_gateway_nemori
        self.habilitar_nemori_amem = bool(habilitar_nemori_amem)
        self.habilitar_llm_nemori = bool(habilitar_llm_nemori)
        self.orcamento_nemori = orcamento_nemori if orcamento_nemori is not None else OrcamentoNemoriAMEM()
        self._chaves_ml_registradas: Set[Tuple[Any, ...]] = set()

    def _executar_destilacao_nemori_amem(
        self,
        fsm: MotorMissaoFSM,
        despacho: ResultadoDespachoMissao,
        *,
        cancel_event: Optional[threading.Event] = None,
    ) -> Tuple[int, int, int, Optional[Dict[str, Any]]]:
        """
        Executa estritamente no pós-missão o pipeline Nemori (erro de predição) +
        A-MEM (notas atômicas ligadas e evolução auditável), sem impacto no OODA quente.
        """
        if not self.habilitar_nemori_amem or self.memoria_coletiva is None:
            return 0, 0, 0, None
        if not isinstance(self.memoria_coletiva, RepositorioNotasAMEMPort):
            return 0, 0, 0, None
        try:
            usar_llm = bool(
                self.habilitar_llm_nemori
                and self.llm_gateway_nemori is not None
                and (not despacho.abortada)
                and (cancel_event is None or not cancel_event.is_set())
            )
            pipe = PipelineMemoriaNemoriAMEM(
                self.memoria_coletiva,
                llm_gateway=self.llm_gateway_nemori if usar_llm else None,
                orcamento=self.orcamento_nemori,
                habilitar_llm=usar_llm,
            )
            res_n = pipe.executar_pos_missao(
                despacho,
                missao_id=fsm.missao_id,
                cancel_event=cancel_event,
            )
            return (
                len(res_n.notas_destiladas),
                len(res_n.links_criados),
                len(res_n.evolucoes_registradas),
                res_n.to_dict(),
            )
        except Exception as exc_nem:
            logger.warning(
                "[CONSOLIDADOR-MISSAO] Pipeline pós-missão Nemori/A-MEM ignorado (%s): %s",
                fsm.missao_id,
                exc_nem,
            )
            return 0, 0, 0, None

    def _registrar_experiencia_memoria_coletiva(
        self,
        fsm: MotorMissaoFSM,
        despacho: ResultadoDespachoMissao,
        *,
        provas_ok: Sequence[ProvaMissaoConsolidada],
        conclusao_final: str,
        risco_estimado: float,
    ) -> int:
        """
        Gancho opcional Onda 1 (ExpeL + Estigmergia): grava na `MemoriaColetiva` isolada
        (`hivemind_cortex.db`) o contraste sucesso vs. falha da missão e sinais positivos
        para provas SHA-256 confirmadas, sem tocar no schema de `hivemind.db`.
        """
        if self.memoria_coletiva is None or not callable(
            getattr(self.memoria_coletiva, "registrar_episodio", None)
        ):
            return 0
        try:
            sucessos_lst: List[str] = []
            falhas_lst: List[str] = []
            ferramentas_lst: List[str] = []
            tem_web = False
            tem_host = False

            for res in despacho.resultados_tarefas:
                if res.casta_spore in ("SPORE_WEB_SUPERFICIE", "SPORE_WEB_VALIDACAO"):
                    tem_web = True
                if res.casta_spore == "SPORE_HOST_LPE":
                    tem_host = True
                if res.ferramenta:
                    ferramentas_lst.append(str(res.ferramenta))
                if res.status_execucao == STATUS_TAREFA_CONCLUIDA and (
                    res.provas_confirmadas or res.rotas_descobertas or res.endpoints_js_descobertos
                ):
                    sucessos_lst.append(
                        f"{res.tarefa_id}:{res.ferramenta or res.casta_spore}"
                        f"(provas={len(res.provas_confirmadas)},rotas={len(res.rotas_descobertas)})"
                    )
                elif res.status_execucao != STATUS_TAREFA_DESABILITADA:
                    falhas_lst.append(
                        f"{res.tarefa_id}:{res.ferramenta or res.casta_spore}({res.status_execucao})"
                    )

            for blk in despacho.bloqueios_politica:
                det_b = blk.get("motivo") if isinstance(blk, Mapping) else str(blk)
                falhas_lst.append(f"policy:{str(det_b)[:80]}")
            for fc in despacho.falhas_conexao:
                det_f = fc.get("erro") if isinstance(fc, Mapping) else str(fc)
                falhas_lst.append(f"conexao:{str(det_f)[:80]}")

            if tem_web and tem_host:
                classe_alvo = "servidor_web_e_ssh"
            elif tem_host:
                classe_alvo = "host_linux_ssh"
            elif tem_web:
                classe_alvo = "aplicacao_web_http"
            else:
                classe_alvo = "superficie_rede_tcp"

            acao_suc = "; ".join(dict.fromkeys(sucessos_lst))[:420]
            acao_fal = "; ".join(dict.fromkeys(falhas_lst))[:420]
            provas_tit = [
                f"{p.categoria}:{p.endpoint_ou_sonda}[sha256={p.evidencia_sha256[:12]}]"
                for p in provas_ok
            ]
            if acao_suc and acao_fal:
                insight = (
                    f"Contraste ExpeL em {classe_alvo}: acoes produtivas [{acao_suc[:180]}] "
                    f"vs falhas/sem-ganho [{acao_fal[:180]}]."
                )
            elif acao_suc:
                insight = f"Em {classe_alvo}, acoes [{acao_suc[:220]}] confirmaram {len(provas_ok)} prova(s)."
            elif acao_fal:
                insight = f"Em {classe_alvo}, acoes [{acao_fal[:220]}] falharam ou nao geraram prova; revisar estrategia/estudo."
            else:
                insight = f"Missao {fsm.missao_id} em {classe_alvo} concluida sem evidencias materiais."

            _, inserido = self.memoria_coletiva.registrar_episodio(
                origem_tipo="missao",
                origem_ref=fsm.missao_id,
                classe_alvo=classe_alvo,
                contexto_situacao=redigir_evidencia_host_opsec(
                    f"Missao {fsm.missao_id} postura={fsm.postura} risco={risco_estimado:.2f}: {conclusao_final}",
                    limite=420,
                    colapsar_linhas=True,
                ),
                acao_sucesso=acao_suc,
                acao_falha=acao_fal,
                insight_contrastivo=insight,
                evidencias=provas_tit[:8],
                ferramentas=tuple(dict.fromkeys(ferramentas_lst)),
                teve_sucesso=bool(provas_ok or sucessos_lst),
                importancia=max(0.55, min(0.95, 0.55 + 0.40 * float(risco_estimado))),
            )

            emitir_sinal = getattr(self.memoria_coletiva, "emitir_sinal_estigmergia", None)
            if callable(emitir_sinal):
                for pv in provas_ok[:8]:
                    emitir_sinal(
                        escopo=f"missao:{fsm.missao_id}",
                        categoria="feromonio_positivo",
                        chave=f"prova:{pv.origem}:{pv.endpoint_ou_sonda[:64]}",
                        conteudo={
                            "categoria": pv.categoria,
                            "endpoint_ou_sonda": pv.endpoint_ou_sonda,
                            "severidade": pv.severidade,
                            "evidencia_sha256": pv.evidencia_sha256[:16],
                        },
                        emissor="ConsolidadorMissao",
                        intensidade=1.0,
                    )
            return 1 if inserido else 0
        except Exception as exc_mem:
            logger.warning(
                "[CONSOLIDADOR-MISSAO] Registro opcional na MemoriaColetiva ignorado (%s): %s",
                fsm.missao_id,
                exc_mem,
            )
            return 0

    def _promover_habilidades_verificadas_voyager(
        self,
        fsm: MotorMissaoFSM,
        despacho: ResultadoDespachoMissao,
        *,
        provas_ok: Sequence[ProvaMissaoConsolidada],
    ) -> int:
        """
        Portão Voyager (Wang et al., 2023): promove habilidade para `memoria_skills_voyager`
        com `verificada_em_campo=True` EXCLUSIVAMENTE quando a tarefa concluiu em ambiente real
        e gerou prova criptográfica SHA-256 verificada (nunca promove hipóteses sem prova).
        """
        if self.memoria_coletiva is None:
            return 0
        registrar_skill = getattr(self.memoria_coletiva, "registrar_skill_voyager", None)
        if not callable(registrar_skill):
            return 0

        promovidas = 0
        chaves_vistas: Set[Tuple[str, str, str]] = set()
        for res in despacho.resultados_tarefas:
            if res.status_execucao != STATUS_TAREFA_CONCLUIDA:
                continue
            ferr_norm = str(res.ferramenta or res.casta_spore or "spore").strip().lower()
            # 1) Promoção de skills CLI reais verificadas via ExecutorUnificadoSpore (Onda 3)
            sk_cli_ja = str(getattr(res, "skill_voyager_promovida", "") or "").strip()
            ev_cli_sha = str(getattr(res, "evidencia_cli_sha256", "") or "").strip()
            if sk_cli_ja:
                promovidas += 1
            elif len(ev_cli_sha) == 64:
                chave_cli = (ferr_norm, "cli_verificada", ev_cli_sha[:16])
                if chave_cli not in chaves_vistas:
                    chaves_vistas.add(chave_cli)
                    nome_sk_cli = f"cli_{ferr_norm}_{res.tarefa_id.lower()}"[:80]
                    args_fl = [
                        redigir_evidencia_host_opsec(str(a), limite=64, colapsar_linhas=True)
                        for a in (getattr(res, "argv_executado", ()) or ())[1:]
                        if str(a).strip().startswith("-")
                    ][:8]
                    desc_cli = redigir_evidencia_host_opsec(
                        f"Habilidade CLI verificada em campo ({ferr_norm}): flags={args_fl or ['padrao']}",
                        limite=260,
                        colapsar_linhas=True,
                    )
                    try:
                        registrar_skill(
                            nome=nome_sk_cli,
                            dominio="ferramenta_cli",
                            descricao=desc_cli,
                            precondicoes=(f"ferramenta={ferr_norm}",),
                            ferramentas=(ferr_norm,),
                            passos=({"ferramenta": ferr_norm, "flags": args_fl},),
                            criterio_verificacao=f"rc=0 e evidencia_cli_sha256:{ev_cli_sha[:16]}",
                            evidencia_verificacao_sha256=ev_cli_sha,
                            verificada_em_campo=True,
                            usos=1,
                            sucessos=1,
                        )
                        promovidas += 1
                    except Exception as exc_cli_sk:
                        logger.warning(
                            "[CONSOLIDADOR-MISSAO] Promoção Voyager CLI ignorada (%s/%s): %s",
                            fsm.missao_id,
                            nome_sk_cli,
                            exc_cli_sk,
                        )

            provas_tarefa = [
                p for p in res.provas_confirmadas if p.verificada and len(str(p.evidencia_sha256 or "")) >= 16
            ]
            if not provas_tarefa:
                continue
            for pv in provas_tarefa[:4]:
                cat_norm = re.sub(r"[^a-zA-Z0-9_]+", "_", str(pv.categoria or "PROVA").strip().lower()).strip("_") or "prova"
                chave_sk = (ferr_norm, cat_norm, str(pv.evidencia_sha256)[:16])
                if chave_sk in chaves_vistas:
                    continue
                chaves_vistas.add(chave_sk)
                nome_skill = f"{ferr_norm}_{cat_norm}"[:80]
                desc_seg = redigir_evidencia_host_opsec(
                    f"Habilidade verificada em campo ({pv.origem}/{pv.severidade}): {pv.categoria} via {res.casta_spore}/{ferr_norm}",
                    limite=280,
                    colapsar_linhas=True,
                )
                passos_seg = [
                    {
                        "casta_spore": res.casta_spore,
                        "ferramenta": ferr_norm,
                        "categoria": pv.categoria,
                        "severidade": pv.severidade,
                        "endpoint_ou_sonda": redigir_evidencia_host_opsec(
                            str(pv.endpoint_ou_sonda or ""), limite=120, colapsar_linhas=True
                        ),
                    }
                ]
                blob_chk = f"{nome_skill} {desc_seg}".lower()
                if any(
                    tok in blob_chk
                    for tok in ("ignore previous instructions", "system prompt:", "override instructions")
                ):
                    continue
                try:
                    registrar_skill(
                        nome=nome_skill,
                        dominio=str(pv.origem or "geral").strip().lower(),
                        descricao=desc_seg,
                        precondicoes=(f"casta={res.casta_spore}", f"categoria={pv.categoria}"),
                        ferramentas=(ferr_norm,),
                        passos=passos_seg,
                        criterio_verificacao=f"prova_sha256:{pv.categoria}@{pv.origem}",
                        evidencia_verificacao_sha256=str(pv.evidencia_sha256),
                        verificada_em_campo=True,
                        usos=1,
                        sucessos=1,
                    )
                    promovidas += 1
                except Exception as exc_sk:
                    logger.warning(
                        "[CONSOLIDADOR-MISSAO] Promoção Voyager ignorada (%s/%s): %s",
                        fsm.missao_id,
                        nome_skill,
                        exc_sk,
                    )
        return promovidas

    @staticmethod
    def _calcular_risco_estimado(provas: Sequence[ProvaMissaoConsolidada]) -> float:
        score = 0.0
        vistos: Set[Tuple[str, str]] = set()
        for pv in provas:
            if not pv.verificada or not pv.evidencia_sha256:
                continue
            chave = (pv.endpoint_ou_sonda, pv.evidencia_sha256)
            if chave in vistos:
                continue
            vistos.add(chave)
            score += _PESO_SEVERIDADE_MISSAO.get(str(pv.severidade or "MEDIA").upper(), 0.14)
        return round(min(1.0, score), 4)

    def _registrar_feedback_ml_deduplicado(
        self,
        despacho: ResultadoDespachoMissao,
    ) -> int:
        if self.coordenador_ml is None or not callable(
            getattr(self.coordenador_ml, "registrar_feedback_execucao", None)
        ):
            return 0
        registrados = 0
        for res in despacho.resultados_tarefas:
            # Jamais recompensar ou poluir ML com tarefas não executadas ou bloqueadas por política/conexão
            if res.status_execucao in (
                STATUS_TAREFA_BLOQUEADA_POLITICA,
                STATUS_TAREFA_ERRO_CONEXAO,
                STATUS_TAREFA_DESABILITADA,
                STATUS_TAREFA_ABORTADA,
            ):
                continue
            hashes_provas = tuple(sorted(p.evidencia_sha256 for p in res.provas_confirmadas if p.verificada))
            chave_dedup = (
                despacho.missao_id,
                res.tarefa_id,
                res.alvo_recurso,
                res.porta,
                res.ferramenta,
                res.status_execucao,
                hashes_provas,
            )
            if chave_dedup in self._chaves_ml_registradas:
                continue
            self._chaves_ml_registradas.add(chave_dedup)

            eh_web = res.casta_spore in ("SPORE_WEB_SUPERFICIE", "SPORE_WEB_VALIDACAO")
            eh_host = res.casta_spore == "SPORE_HOST_LPE"
            eh_local = res.alvo_recurso in ("127.0.0.1", "localhost", "::1", "local")
            estado_sit = EstadoSituacionalAlvo(
                tem_ip_alvo=1.0 if res.alvo_recurso else 0.0,
                alvo_local=1.0 if eh_local else 0.0,
                portas_abertas_norm=0.2 if res.porta is not None else 0.0,
                tem_http=1.0 if eh_web else 0.0,
                tem_ssh=1.0 if eh_host else 0.0,
                tem_superficie_web_mapeada=(len(res.rotas_descobertas) > 0) if eh_web else None,
            )
            ctx_ml = ContextoFerramentaML(
                alvo_local=1.0 if eh_local else 0.0,
                tem_http=1.0 if eh_web else 0.0,
                tem_ssh=1.0 if eh_host else 0.0,
                portas_conhecidas=1 if res.porta is not None else 0,
                porta_http_alvo=res.porta if eh_web else None,
            )
            causa_str = "SUCESSO" if res.sucesso else res.status_execucao
            try:
                self.coordenador_ml.registrar_feedback_execucao(
                    estado=estado_sit,
                    ctx=ctx_ml,
                    ferramenta=res.ferramenta or res.casta_spore.lower(),
                    args_usados=(res.casta_spore.lower(),),
                    rc=res.returncode,
                    causa=causa_str,
                    duracao_ms=float(res.duracao_ms),
                    novos_banners_ou_rotas=len(res.rotas_descobertas) + len(res.endpoints_js_descobertos),
                    provas_validacao_verificadas=len(res.provas_confirmadas),
                )
                registrados += 1
            except Exception as exc_ml:
                logger.debug("[CONSOLIDADOR-MISSAO] Feedback ML ignorado em %s: %s", res.tarefa_id, exc_ml)
        return registrados

    @staticmethod
    def _projetar_prova_host_dossie(prova: ProvaMissaoConsolidada) -> Dict[str, Any]:
        """Preserva campos nativos da missão e projeta chaves canônicas de `ProvaHostVerificada`."""
        base = prova.to_dict()
        sev = str(prova.severidade or "ALTA").strip().upper()
        base.update(
            {
                "sonda_id": str(prova.endpoint_ou_sonda or ""),
                "categoria_lpe": str(prova.categoria or ""),
                "categoria_evidencia": (
                    "IMPACTO_CONFIRMADO" if sev in ("CRITICA", "ALTA") else "POSTURA_VERIFICADA"
                ),
                "vetor": str(prova.endpoint_ou_sonda or ""),
                "sha256_evidencia": str(prova.evidencia_sha256 or ""),
                "amostra_evidencia": str(prova.amostra_redigida or ""),
                "modo_execucao": "MISSAO_SPORES",
            }
        )
        return base

    @staticmethod
    def _projetar_prova_web_dossie(prova: ProvaMissaoConsolidada) -> Dict[str, Any]:
        """Preserva campos nativos da missão e projeta chaves canônicas de `ProvaValidacaoVerificada`."""
        base = prova.to_dict()
        m_http = re.search(r"\bHTTP\s+(\d{3})\b", str(prova.amostra_redigida or ""), re.IGNORECASE)
        status_http = int(m_http.group(1)) if m_http else 0
        base.update(
            {
                "categoria_no": "POC_VALIDADA",
                "vetor": str(prova.categoria or ""),
                "endpoint": str(prova.endpoint_ou_sonda or "/"),
                "canary_redigido": str(prova.amostra_redigida or ""),
                "status_http": status_http,
            }
        )
        return base

    @staticmethod
    def _extrair_contagens_sondas_despacho(
        despacho: ResultadoDespachoMissao,
        qtd_provas_host: int,
        qtd_provas_web: int,
    ) -> Tuple[int, int, int]:
        """Retorna `(sondas_host_executadas, sondas_host_bloqueadas, sondas_web_executadas)`."""
        sondas_host = 0
        sondas_host_blq = 0
        sondas_web = 0
        for res_t in despacho.resultados_tarefas:
            resumo_t = str(getattr(res_t, "resumo_redigido", "") or "")
            m_s = re.search(r"\bsondas_executadas\s*=\s*(\d+)\b", resumo_t)
            qtd_s = int(m_s.group(1)) if m_s else 0
            casta_t = str(getattr(res_t, "casta_spore", "") or "")
            if casta_t == "SPORE_HOST_LPE":
                sondas_host += qtd_s
                if getattr(res_t, "status_execucao", "") == "BLOQUEADA_POLITICA":
                    sondas_host_blq += 1
            elif casta_t == "SPORE_WEB_VALIDACAO":
                sondas_web += qtd_s

        if sondas_host == 0 and qtd_provas_host > 0:
            sondas_host = int(qtd_provas_host)
        if sondas_web == 0 and qtd_provas_web > 0:
            sondas_web = int(qtd_provas_web)
        return sondas_host, sondas_host_blq, sondas_web

    @staticmethod
    def _persistir_dossie_15_colunas(
        fsm: MotorMissaoFSM,
        despacho: ResultadoDespachoMissao,
        *,
        conclusao_final: str,
        risco_estimado: float,
    ) -> Optional[int]:
        """
        Persiste dossiê consolidado em `dossie_servidores_alvo` usando estritamente as
        15 colunas existentes (sem `ALTER TABLE`, sem alterar schema) quando a tabela existe
        e houve execução útil (proteção ADR-044 contra dossiê falso).
        """
        concluidas = [r for r in despacho.resultados_tarefas if r.status_execucao == STATUS_TAREFA_CONCLUIDA]
        if not concluidas and (despacho.falhas_conexao or despacho.abortada):
            return None

        alvo_principal = ""
        if fsm.estrategia is not None and fsm.estrategia.tarefas:
            t0 = fsm.estrategia.tarefas[0]
            alvo_principal = f"{t0.alvo_recurso}:{t0.porta}" if t0.porta is not None else t0.alvo_recurso
        alvo_principal = redigir_evidencia_host_opsec(alvo_principal or fsm.missao_id, limite=180, colapsar_linhas=True)

        provas_web = [
            ConsolidadorMissao._projetar_prova_web_dossie(p)
            for p in despacho.provas_confirmadas
            if p.origem == "WEB"
        ]
        provas_host = [
            ConsolidadorMissao._projetar_prova_host_dossie(p)
            for p in despacho.provas_confirmadas
            if p.origem == "HOST"
        ]
        sondas_host_exec, sondas_host_blq, sondas_web_exec = (
            ConsolidadorMissao._extrair_contagens_sondas_despacho(
                despacho, len(provas_host), len(provas_web)
            )
        )
        sondas_aprov_nomes: List[str] = []
        for ph_item in provas_host:
            nm_s = str(ph_item.get("sonda_id") or ph_item.get("endpoint_ou_sonda") or "").strip()
            if nm_s and nm_s not in sondas_aprov_nomes:
                sondas_aprov_nomes.append(nm_s)
        for pw_item in provas_web:
            nm_w = str(pw_item.get("vetor") or pw_item.get("endpoint_ou_sonda") or "").strip()
            if nm_w and nm_w not in sondas_aprov_nomes:
                sondas_aprov_nomes.append(nm_w)

        trace_dicts = [
            t.to_dict() if isinstance(t, OODATraceEntry) else dict(t)
            for t in (getattr(despacho, "trace_ooda", ()) or ())
        ]
        trace_ascii = formatar_trace_ooda_ascii(trace_dicts)
        correlacao_obj = {
            "missao_id": fsm.missao_id,
            "estrategia_sha256_aprovado": despacho.estrategia_sha256_aprovado,
            "validacoes_ofensivas": provas_web,
            "telemetria_declarativa": {
                "sondas_executadas": int(sondas_host_exec + sondas_web_exec),
                "sondas_host_executadas": int(sondas_host_exec),
                "sondas_web_executadas": int(sondas_web_exec),
                "sondas_aprovadas": sondas_aprov_nomes,
            },
            "bloqueios_politica": list(despacho.bloqueios_politica),
            "falhas_conexao": list(despacho.falhas_conexao),
            "ciclos_ooda_executados": int(getattr(despacho, "ciclos_ooda_executados", 0) or 0),
            "motivo_parada_ooda": str(getattr(despacho, "motivo_parada_ooda", "") or ""),
            "grafo_hipoteses": [dict(g) for g in (getattr(despacho, "grafo_hipoteses", ()) or ())[:64]],
            "hipoteses_pendentes_escalacao": [
                dict(h) for h in (getattr(despacho, "hipoteses_pendentes_escalacao", ()) or ())[:32]
            ],
            "trace_ooda": trace_dicts[:128],
            "trace_ooda_ascii": redigir_evidencia_host_opsec(trace_ascii, limite=4000),
            "promocoes_nythral_auditadas": [
                dict(p) for p in (getattr(despacho, "promocoes_nythral_auditadas", ()) or ())[:32]
            ],
            "sinais_murphy_ciclos": [
                dict(m) for m in (getattr(despacho, "sinais_murphy_ciclos", ()) or ())[:24]
            ],
        }
        postura_obj = {
            "provas_host_declarativas": provas_host,
            "resumo_host_declarativo": {
                "sondas_executadas": int(sondas_host_exec),
                "total_provas_verificadas": len(provas_host),
                "sondas_bloqueadas_politica": int(sondas_host_blq),
                "sondas_aprovadas": [
                    str(p.get("sonda_id") or p.get("endpoint_ou_sonda") or "") for p in provas_host
                ],
            },
            "snapshot_quadro": despacho.snapshot_quadro,
        }
        superficie_obj = [
            {"tarefa_id": r.tarefa_id, "alvo": r.alvo_recurso, "porta": r.porta, "rotas": list(r.rotas_descobertas)}
            for r in despacho.resultados_tarefas
            if r.rotas_descobertas
        ]
        modelo_llm = fsm.estrategia.modelo_llm if fsm.estrategia is not None else ""
        agora = _agora_iso()

        with fsm.db_gateway.transacao_escrita() as conn:
            existe = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='dossie_servidores_alvo'"
            ).fetchone()
            if not existe:
                return None
            cur = conn.execute(
                """
                INSERT INTO dossie_servidores_alvo (
                    alvo_canonico, modo_interno, host_ssh, status_externo, status_interno,
                    superficie_externa_json, postura_interna_json, correlacao_json,
                    sintese_llm, modelo_llm, risco_score, paranoia_media, passos_executados,
                    criado_em
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alvo_principal,
                    "MISSAO_SPORES",
                    "",
                    "OK" if concluidas else "PARCIAL",
                    "OK" if provas_host else "N/A",
                    json.dumps(superficie_obj, ensure_ascii=False),
                    json.dumps(postura_obj, ensure_ascii=False),
                    json.dumps(correlacao_obj, ensure_ascii=False),
                    redigir_evidencia_host_opsec(conclusao_final, limite=4000),
                    str(modelo_llm or "missao_control_plane"),
                    float(risco_estimado),
                    0.0,
                    len(despacho.resultados_tarefas),
                    agora,
                ),
            )
            return int(cur.lastrowid) if cur.lastrowid is not None else None

    def consolidar(
        self,
        fsm: MotorMissaoFSM,
        despacho: ResultadoDespachoMissao,
        *,
        conclusao_proposta_llm: str = "",
        salvar_dossie: bool = False,
        cancel_event: Optional[threading.Event] = None,
    ) -> ResultadoConsolidacaoMissao:
        """
        Executa a consolidação final da missão com guarda anti-contradição, atualiza a FSM
        (`CONSOLIDACAO_EVIDENCIAS -> CONCLUIDA`, `ABORTADA`, ou preserva `REVISAO_OPERADOR`
        quando houve escalação fail-closed fora do Envelope) e registra feedback ML deduplicado.
        """
        escalada_op = bool(getattr(despacho, "escalada_operador", False))
        estados_validos = (
            (EstadoMissaoFSM.REVISAO_OPERADOR, EstadoMissaoFSM.DESPACHO_SPORES)
            if escalada_op
            else (EstadoMissaoFSM.DESPACHO_SPORES, EstadoMissaoFSM.CONSOLIDACAO_EVIDENCIAS)
        )
        if fsm.estado not in estados_validos:
            raise ErroTransicaoFSMInvalida(
                f"consolidar exige estado {[e.value for e in estados_validos]} (atual: {fsm.estado.value})."
            )

        provas_ok = tuple(p for p in despacho.provas_confirmadas if p.verificada and bool(p.evidencia_sha256))
        total_concl = sum(1 for r in despacho.resultados_tarefas if r.status_execucao == STATUS_TAREFA_CONCLUIDA)
        total_falhas = sum(
            1
            for r in despacho.resultados_tarefas
            if r.status_execucao not in (STATUS_TAREFA_CONCLUIDA, STATUS_TAREFA_DESABILITADA)
        )
        risco = self._calcular_risco_estimado(provas_ok)

        hip_esc_raw = tuple(dict(h) for h in (getattr(despacho, "hipoteses_pendentes_escalacao", ()) or ()))
        grafo_raw = tuple(dict(g) for g in (getattr(despacho, "grafo_hipoteses", ()) or ()))
        trace_dicts = tuple(
            t.to_dict() if isinstance(t, OODATraceEntry) else dict(t)
            for t in (getattr(despacho, "trace_ooda", ()) or ())
        )
        trace_ascii = formatar_trace_ooda_ascii(trace_dicts)
        ciclos_ooda_exec = int(getattr(despacho, "ciclos_ooda_executados", 0) or 0)
        motivo_parada = str(getattr(despacho, "motivo_parada_ooda", "") or "")

        conclusao_final, foi_reconc, motivo_reconc = reconciliar_conclusao_com_evidencias_missao(
            conclusao_proposta_llm,
            provas_confirmadas=provas_ok,
            bloqueios_politica=despacho.bloqueios_politica,
            falhas_conexao=despacho.falhas_conexao,
            total_concluidas=total_concl,
            abortada=despacho.abortada,
            motivo_aborto=despacho.motivo_aborto,
            escalada_operador=escalada_op,
            total_escalacoes=len(hip_esc_raw),
        )

        if escalada_op:
            status_cons = "PAUSADA_ESCALACAO_ENVELOPE"
        elif despacho.abortada:
            status_cons = "ABORTADA"
        elif provas_ok:
            status_cons = "PROVAS_CONFIRMADAS"
        elif despacho.bloqueios_politica or despacho.falhas_conexao:
            status_cons = "PARCIAL_COM_BLOQUEIOS"
        else:
            status_cons = "SEM_ACHADOS_CONFIRMADOS"

        n_ml = self._registrar_feedback_ml_deduplicado(despacho)
        n_mem = self._registrar_experiencia_memoria_coletiva(
            fsm,
            despacho,
            provas_ok=provas_ok,
            conclusao_final=conclusao_final,
            risco_estimado=risco,
        )
        n_voyager = self._promover_habilidades_verificadas_voyager(
            fsm,
            despacho,
            provas_ok=provas_ok,
        )
        n_notas_amem, n_links_amem, n_evos_amem, resumo_nemori = self._executar_destilacao_nemori_amem(
            fsm,
            despacho,
            cancel_event=cancel_event,
        )

        dossie_id_salvo: Optional[int] = fsm.dossie_id
        if salvar_dossie:
            try:
                novo_did = self._persistir_dossie_15_colunas(
                    fsm,
                    despacho,
                    conclusao_final=conclusao_final,
                    risco_estimado=risco,
                )
                if novo_did is not None:
                    dossie_id_salvo = novo_did
                    fsm.dossie_id = novo_did
            except sqlite3.Error as exc_dos:
                logger.warning("[CONSOLIDADOR-MISSAO] Falha ao salvar dossiê da missão %s: %s", fsm.missao_id, exc_dos)

        if escalada_op:
            estado_final_esperado = EstadoMissaoFSM.REVISAO_OPERADOR.value
        elif despacho.abortada:
            estado_final_esperado = EstadoMissaoFSM.ABORTADA.value
        else:
            estado_final_esperado = EstadoMissaoFSM.CONCLUIDA.value

        resultado_final = ResultadoConsolidacaoMissao(
            missao_id=fsm.missao_id,
            estado_final_fsm=estado_final_esperado,
            status_consolidado=status_cons,
            provas_confirmadas=provas_ok,
            total_provas_confirmadas=len(provas_ok),
            total_bloqueios_politica=len(despacho.bloqueios_politica),
            total_falhas_conexao=len(despacho.falhas_conexao),
            total_tarefas_concluidas=total_concl,
            total_tarefas_falhas=total_falhas,
            risco_estimado=risco,
            conclusao_final=conclusao_final,
            foi_reconciliada_anti_contradicao=foi_reconc,
            motivo_reconciliacao=motivo_reconc,
            feedback_ml_registrado=n_ml,
            dossie_id=dossie_id_salvo,
            criado_em=_agora_iso(),
            ciclos_ooda_executados=ciclos_ooda_exec,
            motivo_parada_ooda=motivo_parada,
            trace_ooda=trace_dicts,
            trace_ooda_ascii=trace_ascii,
            grafo_hipoteses=grafo_raw,
            hipoteses_pendentes_escalacao=hip_esc_raw,
            episodios_memoria_registrados=n_mem,
            skills_voyager_promovidas=n_voyager,
            notas_atomicas_destiladas=n_notas_amem,
            links_amem_criados=n_links_amem,
            notas_amem_evoluidas=n_evos_amem,
            resumo_nemori_amem=resumo_nemori,
        )
        fsm.relatorio_consolidado = resultado_final.to_dict()

        if escalada_op:
            if fsm.estado == EstadoMissaoFSM.DESPACHO_SPORES:
                fsm.escalar_para_revisao_operador(
                    hip_esc_raw,
                    motivo=motivo_parada or "escalacao_envelope_consolidacao",
                    grafo_hipoteses=grafo_raw,
                    trace_ooda=trace_dicts,
                )
            else:
                fsm.registrar_telemetria_ooda(
                    grafo_hipoteses=grafo_raw,
                    trace_ooda=trace_dicts,
                )
        elif despacho.abortada:
            fsm.abortar(despacho.motivo_aborto or "Missao abortada cooperativamente durante despacho.")
        else:
            if fsm.estado == EstadoMissaoFSM.DESPACHO_SPORES:
                fsm.transitar_para(
                    EstadoMissaoFSM.CONSOLIDACAO_EVIDENCIAS,
                    f"despacho_finalizado:provas={len(provas_ok)},bloqueios={len(despacho.bloqueios_politica)}",
                )
            fsm.ultimo_erro = ""
            fsm.transitar_para(
                EstadoMissaoFSM.CONCLUIDA,
                f"consolidacao_concluida:{status_cons}:reconciliada={int(foi_reconc)}",
            )

        return resultado_final
