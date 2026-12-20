"""
========================================================================================
HIVEMIND — SERVIÇOS UNIFICADOS DE MISSÕES ESTRATÉGICAS (ADR-050)
Arquivo: Core/servicos_missao.py
Ambiente: FACOM / UFU — Laboratório de Redes, Segurança e Sistemas

Responsabilidades:
- Fachada enxuta e coesa do Control Plane + Data Plane de Missões compartilhada entre
  a CLI (`main.py missao`) e o Command Center Web (`Core/web_command_center.py`), sem
  inflar `Core/console_soberano.py`;
- Leituras estritamente `?mode=ro` (`listar_missoes_ro`, `obter_missao_ro`,
  `obter_relatorio_missao_ro`) compatíveis com bancos somente leitura (`0o444`) e com
  `main.py web --somente-leitura`;
- Orquestração ponta a ponta de ingestão, diagnóstico interno vs. externo, handoff
  manual, interpretação/planejamento LLM (fail-fast sem heurísticas), Pre-Flight
  `PolicyEngine`, revisão obrigatória por `SHA-256` (zero `--auto-aprovar`), despacho
  via `OrquestradorColoniaViva` + `SporeChassis` e consolidação anti-contradição;
- Coordenação thread-safe de execuções Web em segundo plano (`GerenciadorMissoesWeb`)
  com cancelamento cooperativo (`stop_event`), publicação de eventos SSE sob OPSEC
  (Regra 4) e encerramento limpo livre de `ResourceWarning`.
========================================================================================
"""

from __future__ import annotations

from datetime import datetime
import ipaddress
import logging
from pathlib import Path
import threading
import urllib.parse
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

try:
    from Core.consolidador_missao import (
        ConsolidadorMissao,
        ResultadoConsolidacaoMissao,
        formatar_trace_ooda_ascii,
    )
    from Core.coordenador_triade_ml import CoordenadorTriadeML
    from Core.despachante_spores_missao import (
        DespachanteSporesMissao,
        ResultadoDespachoMissao,
        STATUS_TAREFA_BLOQUEADA_POLITICA,
        STATUS_TAREFA_CONCLUIDA,
        STATUS_TAREFA_DESABILITADA,
        STATUS_TAREFA_ERRO_CONEXAO,
    )
    from Core.leitor_contexto_missao import (
        CodigoFalhaLeitura,
        FonteContextoMissao,
        LeitorContextoMissao,
        ResultadoLeituraContexto,
    )
    from Core.ml_murphy_opsec import MotorMLOpsecMurphy
    from Core.ml_nythral_ferramentas import MotorMLFerramentasNythral
    from Core.ml_yuki_taticas import MotorMLTaticasYuki
    from Core.mother_mind import MotherMindSoberana
    from Core.motor_host_declarativo import redigir_evidencia_host_opsec
    from Core.motor_missao_fsm import (
        ErroAprovacaoEstrategia,
        ErroTransicaoFSMInvalida,
        EstadoMissaoFSM,
        MotorMissaoFSM,
        SnapshotMissaoFSM,
    )
    from Core.planejador_estrategia_missao import (
        CastaSporeMissao,
        ErroLLMPlanejadorIndisponivel,
        ErroValidacaoEstrategia,
        PlanejadorEstrategiaMissao,
        normalizar_alvo_envelope,
    )
    from Core.policy_engine import PolicyEngine
    from Core.sqlite_gateway import GerenciadorSQLiteWAL
    from Core.validacao_controlada import SintetizadorSondasOllama
except ImportError:
    from consolidador_missao import (  # type: ignore
        ConsolidadorMissao,
        ResultadoConsolidacaoMissao,
        formatar_trace_ooda_ascii,
    )
    from coordenador_triade_ml import CoordenadorTriadeML  # type: ignore
    from despachante_spores_missao import (  # type: ignore
        DespachanteSporesMissao,
        ResultadoDespachoMissao,
        STATUS_TAREFA_BLOQUEADA_POLITICA,
        STATUS_TAREFA_CONCLUIDA,
        STATUS_TAREFA_DESABILITADA,
        STATUS_TAREFA_ERRO_CONEXAO,
    )
    from leitor_contexto_missao import (  # type: ignore
        CodigoFalhaLeitura,
        FonteContextoMissao,
        LeitorContextoMissao,
        ResultadoLeituraContexto,
    )
    from ml_murphy_opsec import MotorMLOpsecMurphy  # type: ignore
    from ml_nythral_ferramentas import MotorMLFerramentasNythral  # type: ignore
    from ml_yuki_taticas import MotorMLTaticasYuki  # type: ignore
    from mother_mind import MotherMindSoberana  # type: ignore
    from motor_host_declarativo import redigir_evidencia_host_opsec  # type: ignore
    from motor_missao_fsm import (  # type: ignore
        ErroAprovacaoEstrategia,
        ErroTransicaoFSMInvalida,
        EstadoMissaoFSM,
        MotorMissaoFSM,
        SnapshotMissaoFSM,
    )
    from planejador_estrategia_missao import (  # type: ignore
        CastaSporeMissao,
        ErroLLMPlanejadorIndisponivel,
        ErroValidacaoEstrategia,
        PlanejadorEstrategiaMissao,
        normalizar_alvo_envelope,
    )
    from policy_engine import PolicyEngine  # type: ignore
    from sqlite_gateway import GerenciadorSQLiteWAL  # type: ignore
    from validacao_controlada import SintetizadorSondasOllama  # type: ignore

logger = logging.getLogger("Hivemind.ServicosMissao")

MAX_BYTES_ARQUIVO_ENUNCIADO: int = 256 * 1024

EVENTOS_SSE_MISSAO: Tuple[str, ...] = (
    "mission_state_change",
    "mission_read_diagnostic",
    "mission_strategy_ready",
    "mission_spore_update",
    "mission_consolidated",
)


def _agora_iso() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


class _PortadorTriadeMissao:
    """Contêiner leve real da Tríade ML (Yuki, Nythral, Murphy) sobre um GerenciadorSQLiteWAL."""

    def __init__(self, gateway: GerenciadorSQLiteWAL) -> None:
        self.db_gateway = gateway
        self.yuki = type("_EnvoltorioYuki", (), {"ml_taticas": MotorMLTaticasYuki(db_gateway=gateway)})()
        self.nythral = type("_EnvoltorioNythral", (), {"ml_ferramentas": MotorMLFerramentasNythral(db_gateway=gateway)})()
        self.murphy = MotorMLOpsecMurphy(db_gateway=gateway)


def _construir_triade_ml_para_gateway(gateway: GerenciadorSQLiteWAL) -> CoordenadorTriadeML:
    """Instancia `CoordenadorTriadeML` real (< 5 ms CPU, 100% stdlib, sem carregar MotherMind/LLM)."""
    return CoordenadorTriadeML(_PortadorTriadeMissao(gateway))


def _normalizar_mapa_ssh_missao(
    ssh_configs_por_alvo: Optional[Mapping[str, Any]],
    tarefas_missao: Sequence[Any],
) -> Dict[str, Any]:
    """
    Normaliza o mapa `alvo -> ConfigConexaoSSH` cobrindo chaves equivalentes (`host`, `user@host`,
    `host:porta`) e tarefas `SPORE_HOST_LPE` cujo host canônico corresponda ao host SSH informado.
    """
    mapa: Dict[str, Any] = {}
    if not ssh_configs_por_alvo:
        return mapa
    por_host_norm: Dict[str, Any] = {}
    for chave_raw, cfg in ssh_configs_por_alvo.items():
        if cfg is None:
            continue
        k_s = str(chave_raw or "").strip()
        if k_s:
            mapa[k_s] = cfg
        host_cfg = str(getattr(cfg, "host", "") or "").strip()
        usr_cfg = str(getattr(cfg, "usuario", "") or "").strip()
        porta_cfg = getattr(cfg, "porta", None)
        if host_cfg:
            h_low = host_cfg.lower()
            mapa.setdefault(host_cfg, cfg)
            mapa.setdefault(h_low, cfg)
            por_host_norm[h_low] = cfg
            if usr_cfg:
                mapa.setdefault(f"{usr_cfg}@{host_cfg}", cfg)
                mapa.setdefault(f"{usr_cfg}@{h_low}", cfg)
            if porta_cfg is not None and not isinstance(porta_cfg, bool):
                mapa.setdefault(f"{host_cfg}:{int(porta_cfg)}", cfg)
                if usr_cfg:
                    mapa.setdefault(f"{usr_cfg}@{host_cfg}:{int(porta_cfg)}", cfg)
    for t in tarefas_missao:
        if getattr(t, "casta_spore", None) != CastaSporeMissao.SPORE_HOST_LPE:
            continue
        alvo_t = str(getattr(t, "alvo_recurso", "") or "").strip()
        if not alvo_t or alvo_t in mapa:
            continue
        try:
            host_t = normalizar_alvo_envelope(alvo_t)
        except Exception:
            host_t = alvo_t.lower()
        if host_t in por_host_norm:
            mapa[alvo_t] = por_host_norm[host_t]
    return mapa


def parsear_endpoint_ollama_loopback(endpoint: Optional[str]) -> Tuple[str, int]:
    """
    Valida e normaliza endpoint Ollama estritamente para IPv4 loopback (`127.0.0.1`),
    impedindo SSRF via parâmetros CLI/Web e respeitando Linux Hardened (IPv4 explícito).
    """
    bruto = str(endpoint or "").strip()
    if not bruto:
        return "127.0.0.1", 11434

    if "://" not in bruto:
        bruto = f"http://{bruto}"
    parsed = urllib.parse.urlsplit(bruto)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError(f"Esquema inválido para endpoint Ollama: {parsed.scheme!r} (use http://127.0.0.1:<porta>).")
    host_raw = str(parsed.hostname or "").strip()
    if not host_raw:
        raise ValueError("Host ausente no endpoint Ollama.")

    if host_raw.lower() == "localhost":
        host_ok = "127.0.0.1"
    else:
        try:
            ip_obj = ipaddress.ip_address(host_raw)
        except ValueError as exc:
            raise ValueError(
                f"Endpoint Ollama '{host_raw}' rejeitado: utilize exclusivamente IPv4 loopback (127.0.0.1)."
            ) from exc
        if not isinstance(ip_obj, ipaddress.IPv4Address) or not ip_obj.is_loopback:
            raise ValueError(
                f"Endpoint Ollama '{host_raw}' rejeitado: restrito a IPv4 loopback (127.0.0.1)."
            )
        host_ok = str(ip_obj)

    try:
        porta_raw = parsed.port
    except ValueError as exc:
        raise ValueError(f"Porta inválida no endpoint Ollama: {exc}") from exc
    if isinstance(porta_raw, bool):
        raise ValueError("Porta booleana inválida no endpoint Ollama.")
    porta_ok = int(porta_raw) if porta_raw is not None else 11434
    if not (1 <= porta_ok <= 65535):
        raise ValueError(f"Porta fora do intervalo permitido (1..65535): {porta_ok}")
    return host_ok, porta_ok


def construir_planejador_missao(
    *,
    ollama_endpoint: Optional[str] = None,
    modelo: str = "",
    modelo_sessao_ativo: str = "",
    timeout_s: Optional[float] = None,
) -> PlanejadorEstrategiaMissao:
    """Constrói `PlanejadorEstrategiaMissao` apontando exclusivamente para Ollama loopback."""
    host, porta = parsear_endpoint_ollama_loopback(ollama_endpoint)
    if timeout_s is not None and isinstance(timeout_s, bool):
        raise ValueError("timeout_s não pode ser booleano.")
    return PlanejadorEstrategiaMissao(
        ollama_host=host,
        ollama_porta=porta,
        modelo=str(modelo or "").strip(),
        modelo_sessao_ativo=str(modelo_sessao_ativo or "").strip(),
        timeout_s=float(timeout_s) if timeout_s is not None else None,
    )


def _publicar_evento_sse(
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]],
    evento: str,
    payload: Mapping[str, Any],
) -> None:
    if publicar_sse is None:
        return
    try:
        publicar_sse(str(evento), dict(payload))
    except Exception as exc:
        logger.debug("[SERVICOS-MISSAO] Falha não fatal ao publicar SSE '%s': %s", evento, exc)


def _emitir_estado_sse(
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]],
    snap: SnapshotMissaoFSM,
    *,
    detalhe: str = "",
) -> None:
    _publicar_evento_sse(
        publicar_sse,
        "mission_state_change",
        {
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "versao_estrategia": int(snap.versao_estrategia),
            "postura": snap.postura,
            "estrategia_sha256_atual": snap.estrategia_sha256_atual,
            "estrategia_sha256_aprovado": snap.estrategia_sha256_aprovado,
            "detalhe": redigir_evidencia_host_opsec(detalhe, limite=180, colapsar_linhas=True),
            "timestamp": _agora_iso(),
        },
    )


def _emitir_diagnostico_sse(
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]],
    snap: SnapshotMissaoFSM,
) -> None:
    diag = snap.diagnostico_leitura
    if diag is None:
        return
    _publicar_evento_sse(
        publicar_sse,
        "mission_read_diagnostic",
        {
            "missao_id": snap.missao_id,
            "origem_falha": diag.origem_falha.value,
            "codigo_falha": diag.codigo_falha.value,
            "eh_possivel_bug_interno": bool(diag.eh_possivel_bug_interno),
            "retomavel_manual": bool(diag.retomavel_manual),
            "acao_recomendada": diag.acao_recomendada.value,
            "mensagem_operador": redigir_evidencia_host_opsec(
                diag.mensagem_operador, limite=260, colapsar_linhas=True
            ),
            "timestamp": _agora_iso(),
        },
    )


def _emitir_estrategia_pronta_sse(
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]],
    snap: SnapshotMissaoFSM,
) -> None:
    if snap.estrategia is None:
        return
    negadas = sum(
        1
        for t in snap.estrategia.tarefas
        if t.habilitada and t.preflight.status == "NEGADA_POLICY"
    )
    _publicar_evento_sse(
        publicar_sse,
        "mission_strategy_ready",
        {
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "versao_estrategia": int(snap.versao_estrategia),
            "estrategia_sha256_atual": snap.estrategia_sha256_atual,
            "total_tarefas": len(snap.estrategia.tarefas),
            "preflight_negadas": negadas,
            "timestamp": _agora_iso(),
        },
    )


def _formatar_resumo_revisao_de_dict(dados: Mapping[str, Any]) -> str:
    """Formata resumo de revisão para terminal diretamente de um dict `?mode=ro`."""
    mid = str(dados.get("missao_id") or "")
    estado = str(dados.get("estado_fsm") or "")
    postura = str(dados.get("postura") or "RED")
    versao = int(dados.get("versao_estrategia") or 0)
    sha_atual = str(dados.get("estrategia_sha256_atual") or "")
    sha_aprov = str(dados.get("estrategia_sha256_aprovado") or "")

    linhas = [
        f"=== REVISAO DE ESTRATEGIA — {mid} ===",
        f"Estado      : {estado} | Postura: {postura} | Versao: v{versao}",
        f"SHA-256     : {sha_atual or '(nao gerado)'}",
    ]
    if sha_aprov:
        linhas.append(f"SHA Aprovado: {sha_aprov}")

    est = dados.get("estrategia")
    if not isinstance(est, Mapping) or not est.get("tarefas"):
        diag = dados.get("diagnostico_leitura")
        if isinstance(diag, Mapping) and diag.get("codigo_falha"):
            linhas.append(
                f"Diagnostico : [{diag.get('origem_falha')}] {diag.get('codigo_falha')} — {diag.get('mensagem_operador', '')}"
            )
            if diag.get("retomavel_manual"):
                linhas.append(
                    f"Proximo     : python3 main.py missao fornecer-enunciado {mid} --enunciado \"...\""
                )
        else:
            linhas.append("(Nenhuma estrategia gerada ate o momento)")
        return "\n".join(linhas)

    orc = est.get("orcamento_global") if isinstance(est.get("orcamento_global"), Mapping) else {}
    linhas.append(
        f"Orcamento   : max_spores={orc.get('max_spores', 0)} | timeout_total={orc.get('timeout_total_s', 0)}s"
    )
    env = est.get("envelope_mandato") if isinstance(est.get("envelope_mandato"), Mapping) else None
    if env is not None:
        linhas.append(
            f"Envelope    : alvos={list(env.get('alvos_autorizados') or ())} | "
            f"portas={list(env.get('portas_autorizadas') or ())} | "
            f"priv_max={env.get('nivel_privilegio_max', 'PADRAO')} | "
            f"max_ciclos_ooda={env.get('max_ciclos_ooda', 4)} | "
            f"max_passos_react_host={env.get('max_passos_react_host', 2)} | "
            f"persistir_sintetizadas={bool(env.get('persistir_sintetizadas', True))}"
        )
    esc_raw = dados.get("hipoteses_pendentes_escalacao") or est.get("_hipoteses_pendentes_escalacao") or []
    if isinstance(esc_raw, list) and esc_raw:
        linhas.append("Escalacoes Pendentes (Fora do Envelope):")
        for h_esc in esc_raw:
            if not isinstance(h_esc, Mapping):
                continue
            p_esc = h_esc.get("porta")
            al_esc = f"{h_esc.get('alvo_recurso', '')}:{p_esc}" if p_esc is not None else str(h_esc.get("alvo_recurso", ""))
            linhas.append(
                f"  - [{h_esc.get('hipotese_id', '?')}] {h_esc.get('casta_spore', '')} -> {al_esc} "
                f"({h_esc.get('motivo_fora_envelope', '')}) | {h_esc.get('hipotese', '')}"
            )
    if est.get("racional_estrategico"):
        linhas.append(f"Racional    : {est.get('racional_estrategico')}")

    linhas.append("Tarefas (ordem topologica / ondas):")
    tarefas = est.get("tarefas") if isinstance(est.get("tarefas"), list) else []
    for t in tarefas:
        if not isinstance(t, Mapping):
            continue
        deps_raw = t.get("depende_de") or []
        deps = ",".join(str(d) for d in deps_raw) if deps_raw else "-"
        porta = t.get("porta")
        alvo_str = f"{t.get('alvo_recurso', '')}:{porta}" if porta is not None else str(t.get("alvo_recurso", ""))
        pf = t.get("preflight") if isinstance(t.get("preflight"), Mapping) else {}
        pf_st = str(pf.get("status") or "PENDENTE")
        pf_mot = str(pf.get("motivo_policy") or "")
        hab = "ON" if bool(t.get("habilitada", True)) else "OFF"
        linhas.append(
            f"  [Onda {t.get('onda', 0)}] {t.get('tarefa_id', '?')} ({hab}) | "
            f"{t.get('casta_spore', '')} | {t.get('ferramenta_ou_modo', '')} -> {alvo_str} | "
            f"deps=[{deps}] | PreFlight={pf_st}"
            + (f" ({pf_mot})" if pf_mot else "")
        )
    if estado == EstadoMissaoFSM.REVISAO_OPERADOR.value and sha_atual:
        linhas.append(f"Aprovar     : python3 main.py missao aprovar {mid} {sha_atual}")
    return "\n".join(linhas)


def _construir_relatorio_de_registro_ro(dados: Mapping[str, Any]) -> Dict[str, Any]:
    """Extrai o relatório consolidado persistido ou reconstrói visão factual `?mode=ro`."""
    mid = str(dados.get("missao_id") or "")
    estado = str(dados.get("estado_fsm") or "")
    tarefas = list(dados.get("tarefas_spores") or [])
    rel_pers = dados.get("relatorio_consolidado")

    bloqueios: List[Dict[str, Any]] = []
    falhas_conn: List[Dict[str, Any]] = []
    provas_tarefas: List[Dict[str, Any]] = []
    concluidas = 0
    falhas = 0

    for t in tarefas:
        if not isinstance(t, Mapping):
            continue
        st = str(t.get("status_execucao") or "PLANEJADA")
        res = t.get("resultado") if isinstance(t.get("resultado"), Mapping) else {}
        if st == STATUS_TAREFA_CONCLUIDA:
            concluidas += 1
        elif st not in ("PLANEJADA", STATUS_TAREFA_DESABILITADA):
            falhas += 1
        if st == STATUS_TAREFA_BLOQUEADA_POLITICA:
            bloqueios.append(
                {
                    "tarefa_id": t.get("tarefa_id"),
                    "alvo": t.get("alvo_recurso"),
                    "porta": t.get("porta"),
                    "ferramenta": res.get("ferramenta") or t.get("ferramenta_ou_modo"),
                    "motivo": res.get("motivo_politica") or t.get("preflight_motivo") or "BLOQUEADO_POLICY",
                }
            )
        elif st == STATUS_TAREFA_ERRO_CONEXAO:
            falhas_conn.append(
                {
                    "tarefa_id": t.get("tarefa_id"),
                    "alvo": t.get("alvo_recurso"),
                    "porta": t.get("porta"),
                    "erro": res.get("erro_redigido") or "Falha de conexão",
                }
            )
        for pv in res.get("provas_confirmadas") or []:
            if isinstance(pv, Mapping) and pv.get("verificada") and pv.get("evidencia_sha256"):
                provas_tarefas.append(dict(pv))

    est_d = dados.get("estrategia") if isinstance(dados.get("estrategia"), Mapping) else {}
    trace_raw = (
        (rel_pers.get("trace_ooda") if isinstance(rel_pers, Mapping) else None)
        or dados.get("trace_ooda")
        or est_d.get("_trace_ooda")
        or []
    )
    trace_list = [dict(t) for t in trace_raw if isinstance(t, Mapping)] if isinstance(trace_raw, list) else []
    trace_ascii = (
        str(rel_pers.get("trace_ooda_ascii") or "")
        if isinstance(rel_pers, Mapping) and rel_pers.get("trace_ooda_ascii")
        else (formatar_trace_ooda_ascii(trace_list) if trace_list else "")
    )
    grafo_raw = (
        (rel_pers.get("grafo_hipoteses") if isinstance(rel_pers, Mapping) else None)
        or dados.get("grafo_hipoteses")
        or est_d.get("_grafo_hipoteses")
        or []
    )
    grafo_list = [dict(g) for g in grafo_raw if isinstance(g, Mapping)] if isinstance(grafo_raw, list) else []
    esc_raw = (
        (rel_pers.get("hipoteses_pendentes_escalacao") if isinstance(rel_pers, Mapping) else None)
        or dados.get("hipoteses_pendentes_escalacao")
        or est_d.get("_hipoteses_pendentes_escalacao")
        or []
    )
    esc_list = [dict(h) for h in esc_raw if isinstance(h, Mapping)] if isinstance(esc_raw, list) else []

    if isinstance(rel_pers, Mapping) and rel_pers.get("status_consolidado"):
        relatorio = dict(rel_pers)
        relatorio.setdefault("provas_confirmadas", provas_tarefas)
        relatorio.setdefault("trace_ooda", trace_list)
        relatorio.setdefault("trace_ooda_ascii", trace_ascii)
        relatorio.setdefault("grafo_hipoteses", grafo_list)
        relatorio.setdefault("hipoteses_pendentes_escalacao", esc_list)
    else:
        if estado == EstadoMissaoFSM.ABORTADA.value:
            status_cons = "ABORTADA"
            conclusao = f"Missao abortada ({dados.get('ultimo_erro') or 'cancelamento operador'})."
        elif estado == EstadoMissaoFSM.CONCLUIDA.value:
            status_cons = (
                "PROVAS_CONFIRMADAS"
                if provas_tarefas
                else ("PARCIAL_COM_BLOQUEIOS" if (bloqueios or falhas_conn) else "SEM_ACHADOS_CONFIRMADOS")
            )
            conclusao = (
                f"Missao concluida com {len(provas_tarefas)} prova(s) SHA-256 confirmada(s), "
                f"{len(bloqueios)} bloqueio(s) de politica e {len(falhas_conn)} falha(s) de conexao."
            )
        elif estado == EstadoMissaoFSM.REVISAO_OPERADOR.value and esc_list:
            status_cons = "PAUSADA_ESCALACAO_ENVELOPE"
            conclusao = (
                f"Missao pausada em REVISAO_OPERADOR com {len(esc_list)} hipotese(s) fora do Envelope "
                "aguardando nova aprovacao SHA-256."
            )
        else:
            status_cons = f"PENDENTE_{estado}"
            conclusao = f"Missao ainda em estado {estado}; relatorio final disponivel apos execucao."

        relatorio = {
            "missao_id": mid,
            "estado_final_fsm": estado,
            "status_consolidado": status_cons,
            "provas_confirmadas": provas_tarefas,
            "total_provas_confirmadas": len(provas_tarefas),
            "total_bloqueios_politica": len(bloqueios),
            "total_falhas_conexao": len(falhas_conn),
            "total_tarefas_concluidas": concluidas,
            "total_tarefas_falhas": falhas,
            "risco_estimado": 0.0,
            "conclusao_final": redigir_evidencia_host_opsec(conclusao, limite=600, colapsar_linhas=True),
            "foi_reconciliada_anti_contradicao": False,
            "motivo_reconciliacao": "",
            "feedback_ml_registrado": 0,
            "dossie_id": dados.get("dossie_id"),
            "criado_em": str(dados.get("atualizado_em") or ""),
            "ciclos_ooda_executados": 0,
            "motivo_parada_ooda": "",
            "trace_ooda": trace_list,
            "trace_ooda_ascii": trace_ascii,
            "grafo_hipoteses": grafo_list,
            "hipoteses_pendentes_escalacao": esc_list,
        }

    return {
        "ok": True,
        "missao_id": mid,
        "estado_fsm": estado,
        "versao_estrategia": int(dados.get("versao_estrategia") or 0),
        "postura": str(dados.get("postura") or "RED"),
        "estrategia_sha256_atual": str(dados.get("estrategia_sha256_atual") or ""),
        "estrategia_sha256_aprovado": str(dados.get("estrategia_sha256_aprovado") or ""),
        "aprovado_em": str(dados.get("aprovado_em") or ""),
        "dossie_id": dados.get("dossie_id"),
        "relatorio": relatorio,
        "bloqueios_politica": bloqueios,
        "falhas_conexao": falhas_conn,
        "tarefas_spores": tarefas,
        "historico_transicoes": list(dados.get("historico_transicoes") or []),
        "trace_ooda": trace_list,
        "trace_ooda_ascii": trace_ascii,
        "grafo_hipoteses": grafo_list,
        "hipoteses_pendentes_escalacao": esc_list,
    }


def listar_missoes_ro(
    db_path: str,
    *,
    estado_fsm: Optional[str] = None,
    limite: int = 50,
) -> Dict[str, Any]:
    """Lista missões estratégicas em modo `?mode=ro` sem criar/modificar o banco."""
    itens = GerenciadorSQLiteWAL.listar_missoes_estrategicas_ro(
        db_path,
        estado_fsm=estado_fsm,
        limite=limite,
    )
    resumos: List[Dict[str, Any]] = []
    for d in itens:
        est = d.get("estrategia") if isinstance(d.get("estrategia"), Mapping) else {}
        diag = d.get("diagnostico_leitura") if isinstance(d.get("diagnostico_leitura"), Mapping) else {}
        rel = d.get("relatorio_consolidado") if isinstance(d.get("relatorio_consolidado"), Mapping) else {}
        pac = d.get("pacote_contexto") if isinstance(d.get("pacote_contexto"), Mapping) else {}
        resumos.append(
            {
                "missao_id": d["missao_id"],
                "estado_fsm": d["estado_fsm"],
                "versao_estrategia": d["versao_estrategia"],
                "postura": d["postura"],
                "estrategia_sha256_atual": d["estrategia_sha256_atual"],
                "estrategia_sha256_aprovado": d["estrategia_sha256_aprovado"],
                "aprovado_em": d["aprovado_em"],
                "tipo_fonte": str(pac.get("tipo_fonte") or ""),
                "origem_referencia": str(pac.get("origem_referencia") or ""),
                "total_tarefas": len(est.get("tarefas") or []) if isinstance(est.get("tarefas"), list) else 0,
                "codigo_falha_leitura": str(diag.get("codigo_falha") or ""),
                "origem_falha_leitura": str(diag.get("origem_falha") or ""),
                "status_consolidado": str(rel.get("status_consolidado") or ""),
                "total_provas_confirmadas": int(rel.get("total_provas_confirmadas") or 0),
                "risco_estimado": float(rel.get("risco_estimado") or 0.0),
                "dossie_id": d.get("dossie_id"),
                "ultimo_erro": d.get("ultimo_erro", ""),
                "criado_em": d["criado_em"],
                "atualizado_em": d["atualizado_em"],
            }
        )
    return {"ok": True, "total": len(resumos), "missoes": resumos}


def obter_missao_ro(db_path: str, missao_id: str) -> Dict[str, Any]:
    """Obtém snapshot completo de uma missão em modo `?mode=ro`."""
    dados = GerenciadorSQLiteWAL.ler_missao_estrategica_ro(db_path, missao_id)
    if dados is None:
        raise LookupError(f"Missão '{missao_id}' não encontrada.")
    est_d = dados.get("estrategia")
    if isinstance(est_d, dict):
        esc_r = est_d.pop("_hipoteses_pendentes_escalacao", None)
        gr_r = est_d.pop("_grafo_hipoteses", None)
        tr_r = est_d.pop("_trace_ooda", None)
        ps_r = est_d.pop("_postura_soberana", None)
        dados["hipoteses_pendentes_escalacao"] = [dict(h) for h in esc_r if isinstance(h, Mapping)] if isinstance(esc_r, list) else []
        dados["grafo_hipoteses"] = [dict(g) for g in gr_r if isinstance(g, Mapping)] if isinstance(gr_r, list) else []
        dados["trace_ooda"] = [dict(t) for t in tr_r if isinstance(t, Mapping)] if isinstance(tr_r, list) else []
        ps_norm = str(ps_r or "").strip().upper()
        dados["postura_soberana"] = ps_norm if ps_norm in ("RED", "BLUE") else None
    else:
        dados.setdefault("hipoteses_pendentes_escalacao", [])
        dados.setdefault("grafo_hipoteses", [])
        dados.setdefault("trace_ooda", [])
        dados.setdefault("postura_soberana", None)
    dados["resumo_revisao_terminal"] = _formatar_resumo_revisao_de_dict(dados)
    return {"ok": True, "missao": dados}


def obter_relatorio_missao_ro(db_path: str, missao_id: str) -> Dict[str, Any]:
    """Obtém o relatório consolidado de uma missão em modo `?mode=ro`."""
    dados = GerenciadorSQLiteWAL.ler_missao_estrategica_ro(db_path, missao_id)
    if dados is None:
        raise LookupError(f"Missão '{missao_id}' não encontrada.")
    return _construir_relatorio_de_registro_ro(dados)


def _ler_arquivo_enunciado_manual(caminho: str | Path) -> str:
    p = Path(caminho).expanduser().resolve()
    if not p.is_file():
        raise FileNotFoundError(f"Arquivo de enunciado não encontrado: {p}")
    bruto = p.read_bytes()
    if len(bruto) > MAX_BYTES_ARQUIVO_ENUNCIADO:
        raise ValueError(
            f"Arquivo de enunciado excede o limite de {MAX_BYTES_ARQUIVO_ENUNCIADO} bytes."
        )
    return bruto.decode("utf-8", errors="replace")


def iniciar_missao(
    db_path: str,
    *,
    url: Optional[str] = None,
    arquivo: Optional[str] = None,
    enunciado: Optional[str] = None,
    enunciado_arquivo: Optional[str] = None,
    dossie_id: Optional[int] = None,
    plano_arquivo: Optional[str] = None,
    confirmar_hash: Optional[str] = None,
    postura: str = "RED",
    postura_forcada: bool = False,
    somente_ingestao: bool = False,
    ollama_endpoint: Optional[str] = None,
    modelo: str = "",
    modelo_sessao_ativo: str = "",
    timeout_s: Optional[float] = None,
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
    callback_progresso: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """
    Cria e inicia uma nova missão estratégica através da FSM oficial (`MotorMissaoFSM`),
    garantindo revisão obrigatória por `SHA-256` (zero `--auto-aprovar`).
    """
    def _log(msg: str) -> None:
        if callback_progresso is not None:
            callback_progresso(msg)

    if dossie_id is not None and isinstance(dossie_id, bool):
        raise ValueError("dossie_id não pode ser booleano.")

    tem_plano = bool(str(plano_arquivo or "").strip())
    tem_hash = bool(str(confirmar_hash or "").strip())
    if tem_plano != tem_hash:
        raise ErroAprovacaoEstrategia(
            "O modo não-interativo exige obrigatoriamente --plano-arquivo <estrategia.json> "
            "junto de --confirmar-hash <sha256> (sem bypass ou auto-aprovação)."
        )

    fontes_padrao = [
        nome
        for nome, val in (
            ("url", url),
            ("arquivo", arquivo),
            ("enunciado", enunciado),
            ("enunciado_arquivo", enunciado_arquivo),
            ("dossie_id", dossie_id),
        )
        if val is not None and str(val).strip() != ""
    ]
    if tem_plano and fontes_padrao:
        raise ValueError(
            f"Não combine --plano-arquivo com fontes de ingestão ({', '.join(fontes_padrao)})."
        )
    if not tem_plano and len(fontes_padrao) == 0:
        raise ValueError(
            "Informe exatamente uma fonte: --url, --arquivo, --enunciado, --enunciado-arquivo, --stdin, --dossie-id ou --plano-arquivo + --confirmar-hash."
        )
    if len(fontes_padrao) > 1:
        raise ValueError(
            f"Informe apenas uma fonte de contexto por missão (recebidas: {', '.join(fontes_padrao)})."
        )

    planejador = construir_planejador_missao(
        ollama_endpoint=ollama_endpoint,
        modelo=modelo,
        modelo_sessao_ativo=modelo_sessao_ativo,
        timeout_s=timeout_s,
    )

    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        leitor = LeitorContextoMissao(policy_engine=pe)
        fsm = MotorMissaoFSM(
            db_gateway=gw,
            policy_engine=pe,
            leitor=leitor,
            planejador=planejador,
            postura=postura,
            postura_forcada=bool(postura_forcada),
        )
        _emitir_estado_sse(publicar_sse, fsm.snapshot(), detalhe="missao_criada")

        if tem_plano:
            _log(f"[MISSAO] Validando plano aprovado em arquivo e Pre-Flight Policy ({fsm.missao_id})...")
            snap = fsm.aprovar_plano_arquivo_verificado(
                str(plano_arquivo),
                str(confirmar_hash),
            )
            _emitir_estrategia_pronta_sse(publicar_sse, snap)
            _emitir_estado_sse(publicar_sse, snap, detalhe="plano_arquivo_verificado_aprovado")
            return {
                "ok": True,
                "missao_id": snap.missao_id,
                "estado_fsm": snap.estado.value,
                "aguardando_enunciado_manual": False,
                "bloqueado_politica_local": False,
                "missao": snap.to_dict(),
                "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
            }

        # Constrói FonteContextoMissao conforme tipo solicitado (preservando endpoint Ollama loopback nos metadados)
        meta_op_ep: Optional[Dict[str, str]] = None
        if ollama_endpoint is not None and str(ollama_endpoint).strip():
            meta_op_ep = {"ollama_endpoint": f"http://{planejador.ollama_host}:{planejador.ollama_porta}"}

        if url is not None and str(url).strip():
            fonte = FonteContextoMissao.de_url(str(url).strip(), metadados_operador=meta_op_ep)
        elif arquivo is not None and str(arquivo).strip():
            fonte = FonteContextoMissao.de_arquivo_local(str(arquivo).strip(), metadados_operador=meta_op_ep)
        elif enunciado_arquivo is not None and str(enunciado_arquivo).strip():
            txt_enunc = _ler_arquivo_enunciado_manual(str(enunciado_arquivo).strip())
            fonte = FonteContextoMissao.de_texto_manual(txt_enunc, metadados_operador=meta_op_ep)
        elif dossie_id is not None:
            fonte = FonteContextoMissao.de_dossie_existente(int(dossie_id), db_path=db_path, metadados_operador=meta_op_ep)
        else:
            fonte = FonteContextoMissao.de_texto_manual(str(enunciado or ""), metadados_operador=meta_op_ep)

        _log(f"[MISSAO] Ingerindo contexto ({fonte.tipo.value}) em {fsm.missao_id}...")
        res_leitura, snap = fsm.ingerir_fonte(fonte)
        _emitir_estado_sse(publicar_sse, snap, detalhe="ingestao_concluida")

        if not res_leitura.sucesso:
            _emitir_diagnostico_sse(publicar_sse, snap)
            diag = res_leitura.diagnostico
            bloq_local = bool(
                diag is not None and diag.codigo_falha == CodigoFalhaLeitura.POLITICA_LOCAL_BLOQUEADA
            )
            return {
                "ok": False,
                "missao_id": snap.missao_id,
                "estado_fsm": snap.estado.value,
                "aguardando_enunciado_manual": snap.estado == EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL,
                "bloqueado_politica_local": bloq_local,
                "diagnostico_leitura": diag.to_dict() if diag else None,
                "missao": snap.to_dict(),
                "proximo_passo": (
                    f"python3 main.py missao fornecer-enunciado {snap.missao_id} --enunciado \"...\""
                    if snap.estado == EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL
                    else ""
                ),
            }

        if somente_ingestao:
            return {
                "ok": True,
                "missao_id": snap.missao_id,
                "estado_fsm": snap.estado.value,
                "aguardando_enunciado_manual": False,
                "bloqueado_politica_local": False,
                "missao": snap.to_dict(),
                "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
            }

        _log(f"[MISSAO] Interpretando contexto via LLM local ({fsm.missao_id})...")
        snap = fsm.interpretar_contexto(timeout_s=timeout_s)
        _emitir_estado_sse(publicar_sse, snap, detalhe="interpretacao_concluida")

        _log(f"[MISSAO] Montando estratégia DAG + Pre-Flight PolicyEngine ({fsm.missao_id})...")
        snap = fsm.planejar_estrategia(timeout_s=timeout_s)
        _emitir_estrategia_pronta_sse(publicar_sse, snap)
        _emitir_estado_sse(publicar_sse, snap, detalhe="estrategia_pronta_para_revisao")

        return {
            "ok": True,
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "aguardando_enunciado_manual": False,
            "bloqueado_politica_local": False,
            "missao": snap.to_dict(),
            "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
        }
    finally:
        gw.fechar()


def fornecer_enunciado_missao(
    db_path: str,
    missao_id: str,
    texto_manual: str,
    *,
    somente_ingestao: bool = False,
    ollama_endpoint: Optional[str] = None,
    modelo: str = "",
    modelo_sessao_ativo: str = "",
    timeout_s: Optional[float] = None,
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
    callback_progresso: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """Recebe enunciado manual para missão em `AGUARDANDO_ENUNCIADO_MANUAL` e planeja até `REVISAO_OPERADOR`."""
    def _log(msg: str) -> None:
        if callback_progresso is not None:
            callback_progresso(msg)

    planejador = construir_planejador_missao(
        ollama_endpoint=ollama_endpoint,
        modelo=modelo,
        modelo_sessao_ativo=modelo_sessao_ativo,
        timeout_s=timeout_s,
    )

    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        leitor = LeitorContextoMissao(policy_engine=pe)
        try:
            fsm = MotorMissaoFSM.carregar(
                missao_id,
                db_gateway=gw,
                policy_engine=pe,
                leitor=leitor,
                planejador=planejador,
            )
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc

        _log(f"[MISSAO] Registrando enunciado manual para {fsm.missao_id}...")
        meta_op_man: Optional[Dict[str, str]] = None
        if ollama_endpoint is not None and str(ollama_endpoint).strip():
            meta_op_man = {"ollama_endpoint": f"http://{planejador.ollama_host}:{planejador.ollama_porta}"}
        res_leitura, snap = fsm.fornecer_enunciado_manual(texto_manual, metadados_operador=meta_op_man)
        _emitir_estado_sse(publicar_sse, snap, detalhe="enunciado_manual_recebido")

        if not res_leitura.sucesso:
            _emitir_diagnostico_sse(publicar_sse, snap)
            return {
                "ok": False,
                "missao_id": snap.missao_id,
                "estado_fsm": snap.estado.value,
                "aguardando_enunciado_manual": snap.estado == EstadoMissaoFSM.AGUARDANDO_ENUNCIADO_MANUAL,
                "diagnostico_leitura": res_leitura.diagnostico.to_dict() if res_leitura.diagnostico else None,
                "missao": snap.to_dict(),
            }

        if somente_ingestao:
            return {
                "ok": True,
                "missao_id": snap.missao_id,
                "estado_fsm": snap.estado.value,
                "missao": snap.to_dict(),
                "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
            }

        _log(f"[MISSAO] Interpretando enunciado manual via LLM local ({fsm.missao_id})...")
        snap = fsm.interpretar_contexto(timeout_s=timeout_s)
        _emitir_estado_sse(publicar_sse, snap, detalhe="interpretacao_concluida")

        _log(f"[MISSAO] Montando estratégia DAG + Pre-Flight PolicyEngine ({fsm.missao_id})...")
        snap = fsm.planejar_estrategia(timeout_s=timeout_s)
        _emitir_estrategia_pronta_sse(publicar_sse, snap)
        _emitir_estado_sse(publicar_sse, snap, detalhe="estrategia_pronta_para_revisao")

        return {
            "ok": True,
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "missao": snap.to_dict(),
            "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
        }
    finally:
        gw.fechar()


def editar_missao(
    db_path: str,
    missao_id: str,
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
    promover_hipoteses_escaladas: Sequence[str] = (),
    reexecutar_preflight: bool = False,
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Edita tarefas, Envelope de Mandato, promoções escaladas ou reexecuta Pre-Flight em `REVISAO_OPERADOR`."""
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        try:
            fsm = MotorMissaoFSM.carregar(missao_id, db_gateway=gw, policy_engine=pe)
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc

        tem_edicao = bool(
            desabilitar_tarefas
            or habilitar_tarefas
            or max_spores is not None
            or timeout_total_s is not None
            or postura is not None
            or adicionar_alvos_envelope
            or adicionar_portas_envelope
            or permitir_alvo_sem_porta is not None
            or adicionar_castas_envelope
            or nivel_privilegio_max is not None
            or max_ciclos_ooda is not None
            or max_passos_react_host is not None
            or persistir_sintetizadas is not None
            or promover_hipoteses_escaladas
        )
        if reexecutar_preflight and not tem_edicao:
            snap = fsm.reexecutar_preflight()
            det = "preflight_reexecutado"
        else:
            if not tem_edicao:
                raise ValueError(
                    "Informe ao menos uma alteração (tarefas, orçamento, Envelope, --promover-escaladas "
                    "ou --reexecutar-preflight)."
                )
            snap = fsm.editar_estrategia(
                desabilitar_tarefas=desabilitar_tarefas,
                habilitar_tarefas=habilitar_tarefas,
                max_spores=max_spores,
                timeout_total_s=timeout_total_s,
                postura=postura,
                adicionar_alvos_envelope=adicionar_alvos_envelope,
                adicionar_portas_envelope=adicionar_portas_envelope,
                permitir_alvo_sem_porta=permitir_alvo_sem_porta,
                adicionar_castas_envelope=adicionar_castas_envelope,
                nivel_privilegio_max=nivel_privilegio_max,
                max_ciclos_ooda=max_ciclos_ooda,
                max_passos_react_host=max_passos_react_host,
                persistir_sintetizadas=persistir_sintetizadas,
                promover_hipoteses_escaladas=promover_hipoteses_escaladas,
            )
            det = "estrategia_editada"

        _emitir_estrategia_pronta_sse(publicar_sse, snap)
        _emitir_estado_sse(publicar_sse, snap, detalhe=det)
        return {
            "ok": True,
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "missao": snap.to_dict(),
            "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
        }
    finally:
        gw.fechar()


def replanejar_missao(
    db_path: str,
    missao_id: str,
    feedback_operador: str,
    *,
    ollama_endpoint: Optional[str] = None,
    modelo: str = "",
    modelo_sessao_ativo: str = "",
    timeout_s: Optional[float] = None,
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
    callback_progresso: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """Solicita nova versão (`versao + 1`) da estratégia ao LLM local incorporando feedback do operador."""
    planejador = construir_planejador_missao(
        ollama_endpoint=ollama_endpoint,
        modelo=modelo,
        modelo_sessao_ativo=modelo_sessao_ativo,
        timeout_s=timeout_s,
    )
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        try:
            fsm = MotorMissaoFSM.carregar(
                missao_id,
                db_gateway=gw,
                policy_engine=pe,
                planejador=planejador,
            )
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc

        if callback_progresso is not None:
            callback_progresso(f"[MISSAO] Replanejando estratégia de {fsm.missao_id} via LLM local...")
        snap = fsm.replanejar_estrategia(feedback_operador, timeout_s=timeout_s)
        _emitir_estrategia_pronta_sse(publicar_sse, snap)
        _emitir_estado_sse(publicar_sse, snap, detalhe=f"replanejado_v{snap.versao_estrategia}")
        return {
            "ok": True,
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "missao": snap.to_dict(),
            "resumo_revisao_terminal": fsm.formatar_resumo_revisao_terminal(),
        }
    finally:
        gw.fechar()


def aprovar_missao(
    db_path: str,
    missao_id: str,
    sha256_esperado: str,
    *,
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Aprova explicitamente a estratégia em `REVISAO_OPERADOR` exigindo match exato do `SHA-256`."""
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        try:
            fsm = MotorMissaoFSM.carregar(missao_id, db_gateway=gw, policy_engine=pe)
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc

        snap = fsm.aprovar_estrategia(sha256_esperado)
        _emitir_estado_sse(publicar_sse, snap, detalhe="estrategia_aprovada")
        return {
            "ok": True,
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "estrategia_sha256_aprovado": snap.estrategia_sha256_aprovado,
            "aprovado_em": snap.aprovado_em,
            "missao": snap.to_dict(),
        }
    finally:
        gw.fechar()


def abortar_missao(
    db_path: str,
    missao_id: str,
    *,
    motivo: str = "Cancelado pelo operador",
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
) -> Dict[str, Any]:
    """Transita a missão de forma segura para `ABORTADA`."""
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        try:
            fsm = MotorMissaoFSM.carregar(missao_id, db_gateway=gw, policy_engine=pe)
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc

        snap = fsm.abortar(motivo)
        _emitir_estado_sse(publicar_sse, snap, detalhe=motivo)
        return {
            "ok": True,
            "missao_id": snap.missao_id,
            "estado_fsm": snap.estado.value,
            "missao": snap.to_dict(),
        }
    finally:
        gw.fechar()


def validar_missao_pronta_para_execucao(db_path: str, missao_id: str) -> SnapshotMissaoFSM:
    """Valida sincronamente que a missão existe, está em `DESPACHO_SPORES` e com `SHA-256` íntegro."""
    gw = GerenciadorSQLiteWAL(db_path)
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        try:
            fsm = MotorMissaoFSM.carregar(missao_id, db_gateway=gw, policy_engine=pe)
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc
        fsm.validar_pronto_para_despacho()
        return fsm.snapshot()
    finally:
        gw.fechar()


def _resolver_cortex_db_para_missao(
    db_path: str,
    cortex_db_path: Optional[str],
) -> Optional[str]:
    """
    Resolve caminho isolado de `hivemind_cortex.db` para a missão:
    - Se `cortex_db_path` for informado explicitamente, usa-o;
    - Se `db_path` for um arquivo local (inclusive em diretório temporário de teste),
      posiciona `hivemind_cortex.db` ao lado de `db_path` para isolamento limpo;
    - Para `:memory:`, retorna `:memory:`.
    """
    if cortex_db_path is not None and str(cortex_db_path).strip():
        return str(cortex_db_path).strip()
    bruto = str(db_path or "").strip()
    if not bruto or bruto == ":memory:":
        return ":memory:"
    return str(Path(bruto).expanduser().resolve().parent / "hivemind_cortex.db")


def executar_missao(
    db_path: str,
    missao_id: str,
    *,
    salvar_dossie: bool = False,
    diretorio_sondas_web: Optional[Path] = None,
    diretorio_sondas_host: Optional[Path] = None,
    stop_event: Optional[threading.Event] = None,
    coordenador_ml: Optional[Any] = None,
    colonia: Optional[Any] = None,
    ollama_endpoint: Optional[str] = None,
    modelo: str = "",
    modelo_sessao_ativo: str = "",
    timeout_llm_s: Optional[float] = None,
    cortex_db_path: Optional[str] = None,
    dual_model: bool = False,
    planejador_ooda: Optional[Any] = None,
    sintetizador_llm: Optional[Any] = None,
    llm_adapter_react_host: Optional[Any] = None,
    ssh_configs_por_alvo: Optional[Mapping[str, Any]] = None,
    habilitar_ooda_llm: bool = True,
    habilitar_sintetizador: bool = True,
    publicar_sse: Optional[Callable[[str, Mapping[str, Any]], None]] = None,
    callback_progresso: Optional[Callable[[str], None]] = None,
) -> Dict[str, Any]:
    """
    Executa o ciclo OODA e ondas de Spores de uma missão estritamente aprovada
    (`DESPACHO_SPORES` + SHA-256 íntegro), sob comando hierárquico de `MotherMindSoberana`
    + Tríade ML (Yuki/Nythral/Murphy) + `MemoriaColetiva` (`hivemind_cortex.db`),
    injetando `planejador_ooda`, `sintetizador_llm`, `llm_adapter_react_host` e
    `ssh_configs_por_alvo`, e consolidando evidências com guarda anti-contradição,
    contraste ExpeL e Portão Voyager (ADR-050 / ADR-052b / Onda 2).
    """
    gw = GerenciadorSQLiteWAL(db_path)
    mother_mind: Optional[MotherMindSoberana] = None
    try:
        gw.inicializar_tabelas_missoes()
        pe = PolicyEngine(gw)
        try:
            fsm = MotorMissaoFSM.carregar(missao_id, db_gateway=gw, policy_engine=pe)
        except FileNotFoundError as exc:
            raise LookupError(str(exc)) from exc

        # Portão obrigatório antes de instanciar Data Plane ou Spores
        fsm.validar_pronto_para_despacho()

        # Precedência de endpoint Ollama loopback: explícito > metadados da missão > padrão 127.0.0.1:11434
        ep_herdado = ""
        if fsm.pacote_contexto is not None and fsm.pacote_contexto.metadados_operador:
            try:
                meta_op_d = dict(fsm.pacote_contexto.metadados_operador)
                ep_herdado = str(meta_op_d.get("ollama_endpoint") or "").strip()
            except (TypeError, ValueError):
                ep_herdado = ""
        ep_raw = str(ollama_endpoint or "").strip() or ep_herdado or "http://127.0.0.1:11434"
        host_ol, porta_ol = parsear_endpoint_ollama_loopback(ep_raw)
        ep_eff = f"http://{host_ol}:{porta_ol}"

        mod_est = str(fsm.estrategia.modelo_llm or "").strip() if fsm.estrategia is not None else ""
        mod_eff = str(modelo or modelo_sessao_ativo or mod_est or "").strip()

        coord_eff = coordenador_ml if coordenador_ml is not None else _construir_triade_ml_para_gateway(gw)
        yuki_eff = coord_eff._obter_yuki_ml() if hasattr(coord_eff, "_obter_yuki_ml") else None
        nythral_eff = coord_eff._obter_nythral_ml() if hasattr(coord_eff, "_obter_nythral_ml") else None
        murphy_eff = coord_eff._obter_murphy_ml() if hasattr(coord_eff, "_obter_murphy_ml") else None

        if timeout_llm_s is not None and isinstance(timeout_llm_s, bool):
            raise ValueError("timeout_llm_s não pode ser booleano.")
        timeout_llm_eff = float(timeout_llm_s) if timeout_llm_s is not None else None

        cortex_eff = _resolver_cortex_db_para_missao(db_path, cortex_db_path)
        mother_mind = MotherMindSoberana(
            db_gateway=gw,
            policy_engine=pe,
            cortex_db_path=cortex_eff,
            ml_yuki=yuki_eff,
            ml_nythral=nythral_eff,
            ml_murphy=murphy_eff,
            ollama_endpoint=ep_eff,
            modelo=mod_eff or None,
            dual_model=bool(dual_model),
            timeout_padrao_s=float(timeout_llm_eff) if timeout_llm_eff is not None else 240.0,
        )

        plan_ooda_eff = planejador_ooda
        if plan_ooda_eff is None and habilitar_ooda_llm:
            plan_ooda_eff = construir_planejador_missao(
                ollama_endpoint=ep_eff,
                modelo=mod_eff,
                modelo_sessao_ativo=mod_eff,
                timeout_s=timeout_llm_eff,
            )

        sint_eff = sintetizador_llm
        if sint_eff is None and habilitar_sintetizador:
            sint_eff = SintetizadorSondasOllama(
                ollama_host=host_ol,
                ollama_porta=porta_ol,
                modelo=mod_eff or "auto",
                modelo_sessao_ativo=mod_eff,
                modo_divergente=True,
                nythral_ml=nythral_eff,
                timeout_s=timeout_llm_eff,
            )

        tarefas_est = fsm.estrategia.tarefas if fsm.estrategia is not None else ()
        ssh_map_eff = _normalizar_mapa_ssh_missao(ssh_configs_por_alvo, tarefas_est)

        def _cb_despacho(ev: Dict[str, Any]) -> None:
            tipo_ev = str(ev.get("tipo") or "progresso")
            ev_seguro = {
                "missao_id": fsm.missao_id,
                "tipo": tipo_ev,
                "tarefa_id": str(ev.get("tarefa_id") or ""),
                "onda": int(ev.get("onda") or 0),
                "ciclo_ooda": int(ev.get("ciclo_ooda") or ev.get("ciclo") or 0),
                "status": str(ev.get("status") or ""),
                "provas": int(ev.get("provas") or 0),
                "ganho_epistemico": bool(ev.get("ganho_epistemico", False)),
                "spore_dna": redigir_evidencia_host_opsec(
                    str(ev.get("spore_dna") or ""), limite=64, colapsar_linhas=True
                ),
                "timestamp": _agora_iso(),
            }
            _publicar_evento_sse(publicar_sse, "mission_spore_update", ev_seguro)
            if callback_progresso is not None:
                if tipo_ev == "escalacao_envelope":
                    n_hip = len(ev.get("hipoteses") or ())
                    callback_progresso(
                        f"[MISSAO] Ciclo OODA {ev_seguro['ciclo_ooda']} | ESCALACAO_ENVELOPE "
                        f"({n_hip} hipotese(s) fora do Envelope -> REVISAO_OPERADOR)"
                    )
                else:
                    callback_progresso(
                        f"[MISSAO] Onda {ev_seguro['onda']} (C{ev_seguro['ciclo_ooda']:02d}) | "
                        f"{ev_seguro['tarefa_id']} -> {ev_seguro['status']} (provas={ev_seguro['provas']})"
                    )

        if callback_progresso is not None:
            callback_progresso(
                f"[MISSAO] Despachando ciclo OODA para {fsm.missao_id} "
                f"(sha256={fsm.estrategia_sha256_aprovado[:12]}, ooda_llm={'ON' if plan_ooda_eff else 'OFF'}, "
                f"ssh_alvos={len(ssh_map_eff)})..."
            )

        despachante = DespachanteSporesMissao(
            policy_engine=pe,
            colonia=colonia,
            coordenador_ml=coord_eff,
            sintetizador_llm=sint_eff,
            planejador_ooda=plan_ooda_eff,
            mother_mind=mother_mind,
            memoria_coletiva=mother_mind.memoria_coletiva,
            llm_adapter_react_host=llm_adapter_react_host,
            ollama_host_react=host_ol,
            ollama_porta_react=porta_ol,
            timeout_llm_s=timeout_llm_eff,
            modelo_llm_react=mod_eff or "auto",
            modelo_sessao_ativo_react=mod_eff,
            ssh_configs_por_alvo=ssh_map_eff,
            diretorio_sondas_web=diretorio_sondas_web,
            diretorio_sondas_host=diretorio_sondas_host,
        )
        despacho: ResultadoDespachoMissao = despachante.despachar(
            fsm,
            stop_event=stop_event,
            callback_evento=_cb_despacho,
        )

        consolidador = ConsolidadorMissao(
            coordenador_ml=coord_eff,
            memoria_coletiva=mother_mind.memoria_coletiva,
        )
        cons: ResultadoConsolidacaoMissao = consolidador.consolidar(
            fsm,
            despacho,
            salvar_dossie=salvar_dossie,
        )
        snap_final = fsm.snapshot()

        _publicar_evento_sse(
            publicar_sse,
            "mission_consolidated",
            {
                "missao_id": cons.missao_id,
                "estado_final_fsm": cons.estado_final_fsm,
                "status_consolidado": cons.status_consolidado,
                "ciclos_ooda_executados": int(cons.ciclos_ooda_executados),
                "motivo_parada_ooda": str(cons.motivo_parada_ooda),
                "escalada_operador": bool(despacho.escalada_operador),
                "total_provas_confirmadas": cons.total_provas_confirmadas,
                "total_bloqueios_politica": cons.total_bloqueios_politica,
                "total_falhas_conexao": cons.total_falhas_conexao,
                "risco_estimado": cons.risco_estimado,
                "conclusao_final": redigir_evidencia_host_opsec(
                    cons.conclusao_final, limite=400, colapsar_linhas=True
                ),
                "dossie_id": cons.dossie_id,
                "timestamp": _agora_iso(),
            },
        )
        _emitir_estado_sse(publicar_sse, snap_final, detalhe=f"consolidada:{cons.status_consolidado}")

        habilitadas = [
            r for r in despacho.resultados_tarefas if r.status_execucao != STATUS_TAREFA_DESABILITADA
        ]
        bloqueado_total_politica = bool(
            habilitadas
            and cons.total_tarefas_concluidas == 0
            and cons.total_bloqueios_politica > 0
            and not despacho.abortada
            and not despacho.escalada_operador
        )

        return {
            "ok": not bloqueado_total_politica and not despacho.abortada,
            "missao_id": fsm.missao_id,
            "estado_fsm": snap_final.estado.value,
            "escalada_operador": bool(despacho.escalada_operador),
            "bloqueado_total_politica": bloqueado_total_politica,
            "abortada": bool(despacho.abortada),
            "mother_mind_ativa": True,
            "contexto_colonia_tipo": despachante.ultimo_contexto_colonia_tipo,
            "skills_voyager_promovidas": int(cons.skills_voyager_promovidas),
            "despacho": despacho.to_dict(),
            "consolidacao": cons.to_dict(),
            "missao": snap_final.to_dict(),
        }
    finally:
        if mother_mind is not None:
            mother_mind.fechar()
        gw.fechar()


class GerenciadorMissoesWeb:
    """
    Coordenador thread-safe de execuções de missões no Command Center Web (ADR-050):
    - Mantém registro de workers ativos e `stop_event` cooperativo por `missao_id`;
    - Publica transições, ondas e consolidação via `sse.publicar(...)`;
    - Garante `join()` limpo em `encerrar()` sem vazamento de threads nem `ResourceWarning`.
    """

    def __init__(self, *, db_path: str, sse: Any) -> None:
        self.db_path = str(db_path)
        self.sse = sse
        self._lock = threading.Lock()
        self._ativas: Dict[str, Tuple[threading.Thread, threading.Event]] = {}
        self._ultimos_erros: Dict[str, str] = {}

    def publicar_sse(self, evento: str, payload: Mapping[str, Any]) -> None:
        if self.sse is not None and hasattr(self.sse, "publicar"):
            self.sse.publicar(evento, payload)

    def listar_ativas(self) -> List[str]:
        with self._lock:
            return [mid for mid, (th, _) in self._ativas.items() if th.is_alive()]

    def esta_em_execucao(self, missao_id: str) -> bool:
        with self._lock:
            item = self._ativas.get(str(missao_id))
            return bool(item is not None and item[0].is_alive())

    def iniciar_execucao(
        self,
        missao_id: str,
        *,
        salvar_dossie: bool = False,
        sincrono: bool = False,
        diretorio_sondas_web: Optional[Path] = None,
        diretorio_sondas_host: Optional[Path] = None,
        coordenador_ml: Optional[Any] = None,
        ollama_endpoint: Optional[str] = None,
        modelo: str = "",
        modelo_sessao_ativo: str = "",
        timeout_llm_s: Optional[float] = None,
        planejador_ooda: Optional[Any] = None,
        sintetizador_llm: Optional[Any] = None,
        llm_adapter_react_host: Optional[Any] = None,
        ssh_configs_por_alvo: Optional[Mapping[str, Any]] = None,
        habilitar_ooda_llm: bool = True,
        habilitar_sintetizador: bool = True,
    ) -> Dict[str, Any]:
        mid = str(missao_id or "").strip()
        # Valida sincronamente existência + DESPACHO_SPORES + SHA-256 íntegro antes de qualquer thread
        validar_missao_pronta_para_execucao(self.db_path, mid)

        if sincrono:
            with self._lock:
                existente = self._ativas.get(mid)
                if existente is not None and existente[0].is_alive():
                    raise RuntimeError(f"Missão '{mid}' já está em execução.")
            return executar_missao(
                self.db_path,
                mid,
                salvar_dossie=salvar_dossie,
                diretorio_sondas_web=diretorio_sondas_web,
                diretorio_sondas_host=diretorio_sondas_host,
                coordenador_ml=coordenador_ml,
                ollama_endpoint=ollama_endpoint,
                modelo=modelo,
                modelo_sessao_ativo=modelo_sessao_ativo,
                timeout_llm_s=timeout_llm_s,
                planejador_ooda=planejador_ooda,
                sintetizador_llm=sintetizador_llm,
                llm_adapter_react_host=llm_adapter_react_host,
                ssh_configs_por_alvo=ssh_configs_por_alvo,
                habilitar_ooda_llm=habilitar_ooda_llm,
                habilitar_sintetizador=habilitar_sintetizador,
                publicar_sse=self.publicar_sse,
            )

        stop_ev = threading.Event()
        with self._lock:
            existente = self._ativas.get(mid)
            if existente is not None and existente[0].is_alive():
                raise RuntimeError(f"Missão '{mid}' já está em execução.")

            def _worker() -> None:
                try:
                    executar_missao(
                        self.db_path,
                        mid,
                        salvar_dossie=salvar_dossie,
                        diretorio_sondas_web=diretorio_sondas_web,
                        diretorio_sondas_host=diretorio_sondas_host,
                        stop_event=stop_ev,
                        coordenador_ml=coordenador_ml,
                        ollama_endpoint=ollama_endpoint,
                        modelo=modelo,
                        modelo_sessao_ativo=modelo_sessao_ativo,
                        timeout_llm_s=timeout_llm_s,
                        planejador_ooda=planejador_ooda,
                        sintetizador_llm=sintetizador_llm,
                        llm_adapter_react_host=llm_adapter_react_host,
                        ssh_configs_por_alvo=ssh_configs_por_alvo,
                        habilitar_ooda_llm=habilitar_ooda_llm,
                        habilitar_sintetizador=habilitar_sintetizador,
                        publicar_sse=self.publicar_sse,
                    )
                except Exception as exc:
                    msg_err = redigir_evidencia_host_opsec(
                        f"{type(exc).__name__}: {exc}", limite=240, colapsar_linhas=True
                    )
                    logger.error("[WEB-MISSAO] Falha na execução assíncrona de %s: %s", mid, msg_err)
                    with self._lock:
                        self._ultimos_erros[mid] = msg_err
                    self.publicar_sse(
                        "mission_spore_update",
                        {
                            "missao_id": mid,
                            "tipo": "erro_execucao",
                            "status": "FALHA_EXECUCAO",
                            "erro": msg_err,
                            "timestamp": _agora_iso(),
                        },
                    )
                finally:
                    with self._lock:
                        atual = self._ativas.get(mid)
                        if atual is not None and atual[1] is stop_ev:
                            self._ativas.pop(mid, None)

            th = threading.Thread(target=_worker, name=f"HivemindMissao-{mid[-6:]}", daemon=True)
            self._ativas[mid] = (th, stop_ev)
            th.start()

        return {
            "ok": True,
            "missao_id": mid,
            "em_execucao": True,
            "estado_fsm": EstadoMissaoFSM.DESPACHO_SPORES.value,
        }

    def solicitar_aborto(self, missao_id: str, *, motivo: str = "Cancelado pelo operador") -> Dict[str, Any]:
        mid = str(missao_id or "").strip()
        th_ativo: Optional[threading.Thread] = None
        with self._lock:
            item = self._ativas.get(mid)
            if item is not None:
                th_ativo, stop_ev = item
                stop_ev.set()
        if th_ativo is not None and th_ativo.is_alive():
            th_ativo.join(timeout=3.0)
        return abortar_missao(
            self.db_path,
            mid,
            motivo=motivo,
            publicar_sse=self.publicar_sse,
        )

    def encerrar(self, aguardar_s: float = 5.0) -> None:
        with self._lock:
            itens = list(self._ativas.values())
        for _, stop_ev in itens:
            stop_ev.set()
        for th, _ in itens:
            if th.is_alive():
                th.join(timeout=max(0.2, float(aguardar_s)))
        with self._lock:
            self._ativas.clear()


__all__ = [
    "EVENTOS_SSE_MISSAO",
    "GerenciadorMissoesWeb",
    "abortar_missao",
    "aprovar_missao",
    "construir_planejador_missao",
    "editar_missao",
    "executar_missao",
    "fornecer_enunciado_missao",
    "iniciar_missao",
    "listar_missoes_ro",
    "obter_missao_ro",
    "obter_relatorio_missao_ro",
    "parsear_endpoint_ollama_loopback",
    "replanejar_missao",
    "validar_missao_pronta_para_execucao",
]
